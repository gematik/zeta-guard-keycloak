/*-
 * #%L
 * keycloak-zeta
 * %%
 * (C) tech@Spree GmbH, 2026, licensed for gematik GmbH
 * %%
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * *******
 *
 * For additional notes and disclaimer from gematik and in case of changes by gematik find details in the "Readme" file.
 * #L%
 */
package de.gematik.zeta.zetaguard.keycloak.plugins.sekidp

import arrow.core.Either
import arrow.core.raise.either
import arrow.core.raise.ensure
import com.github.benmanes.caffeine.cache.Cache
import com.github.benmanes.caffeine.cache.Caffeine
import de.gematik.zeta.zetaguard.keycloak.commons.server.ENV_SEKIDP_REJECTION_CACHE_SECONDS
import de.gematik.zeta.zetaguard.keycloak.commons.server.OPENID_FEDERATION_PATH
import de.gematik.zeta.zetaguard.keycloak.commons.server.Success
import de.gematik.zeta.zetaguard.keycloak.commons.server.TYPE_ENTITY_STATEMENT
import de.gematik.zeta.zetaguard.keycloak.commons.server.TYPE_IDP_LIST
import de.gematik.zeta.zetaguard.keycloak.commons.server.logger
import de.gematik.zeta.zetaguard.keycloak.commons.server.positiveIntFromEnv
import de.gematik.zeta.zetaguard.keycloak.plugins.sekidp.SekIDPFederationError.InvalidHttpStatus
import de.gematik.zeta.zetaguard.keycloak.plugins.sekidp.SekIDPFederationError.NoKeys
import de.gematik.zeta.zetaguard.keycloak.plugins.sekidp.SekIDPFederationError.UnsupportedHeader
import java.net.HttpURLConnection.HTTP_BAD_REQUEST
import java.net.HttpURLConnection.HTTP_NOT_FOUND
import java.time.Duration
import org.keycloak.OAuth2Constants.ISSUER
import org.keycloak.OID4VCConstants.CLAIM_NAME_ISSUER
import org.keycloak.OID4VCConstants.CLAIM_NAME_SUB
import org.keycloak.jose.jwk.JWK
import org.keycloak.jose.jws.JWSInput
import org.keycloak.models.KeycloakSession

/**
 * How long an issuer the Federation Master did not vouch for is rejected without asking it again.
 *
 * `idp_iss` is chosen by the client; this absorbs repeated requests naming the same made-up issuer. Only the Federation
 * Master's definitive "no" about the issuer is remembered ([SekIDPFederationError.Repudiated]: HTTP 400/404 of the fetch
 * endpoint, or a valid statement vouching for no key). A timeout, 5xx, a rejected mTLS client, a statement that fails
 * verification or a failure of the Federation Master's own entity statement is not the issuer's fault, and the next
 * request asks again.
 * Configurable via [ENV_SEKIDP_REJECTION_CACHE_SECONDS], default 300 s: kept short so that a SekIDP newly vouched for
 * by the Federation Master is not locked out for long.
 */
internal val REJECTION_CACHE_SECONDS = positiveIntFromEnv(ENV_SEKIDP_REJECTION_CACHE_SECONDS, 300)

/**
 * Statuses of the Federation Master's fetch endpoint that mean "no statement about this `sub`" (OpenID Federation 1.0
 * §8.9: 404 `not_found`, 400 `invalid_request`). Everything else — 401/403, 408, 429, 5xx — says nothing about the issuer.
 */
private val REPUDIATED_STATUSES = setOf(HTTP_BAD_REQUEST, HTTP_NOT_FOUND)

/** Upper bound for [fedmasterEntityStatementCache]: one Federation Master is configured, a few leave room for a change of it. */
private const val MAX_CACHED_FEDMASTERS = 10L

/**
 * The federation as seen from here: the only way to reach a sectoral IDP.
 *
 * A_29660, A_28848. [sekIdp] returns only after the Federation Master has vouched for the issuer — nothing is fetched
 * from the IDP's own address before that.
 */
class Federation(private val session: KeycloakSession, private val fedmasterUrl: String) {
  /** A_29660: the sectoral IDP behind [sekIdpIssuer]; a [SekIDPFederationError] unless the Federation Master vouches for it. */
  fun sekIdp(sekIdpIssuer: String): Either<SekIDPFederationError, VouchedSekIDP> = either {
    ensure(sekIdpIssuer.isValidIssuer()) { SekIDPFederationError.InvalidIssuer(sekIdpIssuer) }

    val trustedIdpKeys = trustedIdpKeys(sekIdpIssuer).bind()

    VouchedSekIDP(session, sekIdpIssuer, trustedIdpKeys)
  }

  private fun fedmasterEntityStatement(): Either<SekIDPFederationError, EntityStatement> = either {
    fedmasterEntityStatementCache.getIfPresent(fedmasterUrl)?.let {
      return@either it
    }

    // No lock, like the other caches: concurrent misses after expiry fetch the statement once each, which is harmless.
    val what = "Federation Master entity statement of »$fedmasterUrl«"
    val statement = session.fetch("$fedmasterUrl/.well-known/$OPENID_FEDERATION_PATH", what).bind().body()
    val input = Either.catch { JWSInput(statement) }.mapLeft { SekIDPFederationError.MalformedJws(what, it) }.bind()

    ensure(!input.header.otherClaims.containsKey("crit")) { UnsupportedHeader(what, "crit") }
    ensure(input.header.contentType == null) { UnsupportedHeader(what, "cty") }

    val body = decode<EntityStatement>(input.content, what).bind()

    rejectExpired(body.exp, what).bind()

    fedmasterEntityStatementCache.putUntil(fedmasterUrl, body, cacheUntil(body.exp))
    body
  }

  /**
   * The federation key(s) the Federation Master signs off for one sectoral IDP.
   *
   * No lock: `idp_iss` is chosen by the client, and a lock held during the fetch would let one slow lookup stall every
   * other. Concurrent misses for the same issuer may fetch twice, which is harmless. An issuer the Federation Master
   * refused to vouch for ([SekIDPFederationError.Repudiated]) is rejected from [rejectedIssuers] for
   * [REJECTION_CACHE_SECONDS] without asking again; every other failure is retried by the next request.
   */
  private fun trustedIdpKeys(sekIdpIssuer: String): Either<SekIDPFederationError, Map<String, JWK>> = either {
    trustedIdpKeyCache.getIfPresent(sekIdpIssuer)?.let {
      return@either it // Cache hit
    }
    rejectedIssuers.getIfPresent(sekIdpIssuer)?.let { raise(it) } // Checked before, but failed

    val fedmasterWhat = "Federation Master entity statement of »$fedmasterUrl«"
    val fedmaster = fedmasterEntityStatement().bind()
    val fedmasterIssuer = fedmaster.iss ?: raise(SekIDPFederationError.MissingClaim(fedmasterWhat, CLAIM_NAME_ISSUER))

    // The Federation Master publishes its endpoints as absolute URLs and they are used exactly as published.
    val federationEntity = fedmaster.metadata?.federationEntity
      ?: raise(SekIDPFederationError.MissingClaim(fedmasterWhat, "metadata.federation_entity"))
    val fetchEndpoint = federationEntity.federationFetchEndpoint
      ?: raise(SekIDPFederationError.MissingClaim(fedmasterWhat, "metadata.federation_entity.federation_fetch_endpoint"))
    val idpListEndpoint = federationEntity.idpListEndpoint
      ?: raise(SekIDPFederationError.MissingClaim(fedmasterWhat, "metadata.federation_entity.idp_list_endpoint"))
    val fedmasterKeys = keysByKid(fedmaster.jwks?.keys?.asList())

    ensure(fedmasterKeys.isNotEmpty()) { NoKeys(fedmasterWhat) }

    // Only a repudiation of this issuer is remembered. A failure of the Federation Master's own statement above, a
    // timeout, 5xx, a rejected mTLS client or a statement that does not verify (e.g. after a key rotation of the
    // Federation Master) is not the issuer's fault. Attached here and not to
    // the whole block, so a rejection raised from the cache above is not put again — that would extend it forever.
    //
    // Ihe issuer must be on the Federation Master's signed IdP list; checked before anything is fetched from
    // the issuer's own address — and the Federation Master's statement about it must vouch for it as an IDP
    // (fetchEntityStatement). Both are a Repudiated of the issuer, so both are cached here.
    val (keysByKid, validUntil) = either {
      ensureListedAsIdp(sekIdpIssuer, idpListEndpoint, fedmasterIssuer, fedmasterKeys).bind()
      fetchEntityStatement(sekIdpIssuer, fetchEndpoint, fedmasterIssuer, fedmasterKeys).bind()
    }.onLeft {
      if (it is SekIDPFederationError.Repudiated) {
        rejectedIssuers.put(sekIdpIssuer, it)
      }
    }.bind()

    trustedIdpKeyCache.putUntil(sekIdpIssuer, keysByKid, validUntil)
    logger.infof("Federation Master vouches for »%s« with key(s): %s", sekIdpIssuer, keysByKid.keys)

    keysByKid
  }

  private fun idpListIssuers(
      idpListEndpoint: String,
      fedmasterIssuer: String,
      fedmasterKeys: Map<String, JWK>
  ): Either<SekIDPFederationError, Set<String>> = either {
    idpListCache.getIfPresent(fedmasterUrl)?.let {
      return@either it
    }

    val what = "Federation Master IdP list of »$fedmasterUrl«"
    val statement = session.fetch(idpListEndpoint, what).bind().body()
    val body = verifyAndDecode<IdpList>(statement, fedmasterKeys, what, TYPE_IDP_LIST).bind()

    rejectExpired(body.exp, what).bind()

    // The list is only trusted as the Federation Master's own.
    ensure(body.iss?.trimEnd('/') == fedmasterIssuer.trimEnd('/')) { SekIDPFederationError.IssuerMismatch(what, fedmasterIssuer, body.iss) }

    val issuers = body.idpEntity.orEmpty().mapNotNull { it.iss?.trimEnd('/') }.toSet()

    idpListCache.putUntil(fedmasterUrl, issuers, cacheUntil(body.exp))
    issuers
  }

  private fun ensureListedAsIdp(
      sekIdpIssuer: String,
      idpListEndpoint: String,
      fedmasterIssuer: String,
      fedmasterKeys: Map<String, JWK>
  ): Either<SekIDPFederationError, Unit> = either {
    val listed = idpListIssuers(idpListEndpoint, fedmasterIssuer, fedmasterKeys).bind()
    val what = "Federation Master IdP list of »$fedmasterUrl«"

    ensure(sekIdpIssuer.trimEnd('/') in listed) {
      SekIDPFederationError.InvalidIdp(what, "does not list »$sekIdpIssuer« as a sectoral identity provider")
    }
  }

  private fun fetchEntityStatement(
      sekIdpIssuer: String,
      fetchEndpoint: String,
      fedmasterIssuer: String,
      fedmasterKeys: Map<String, JWK>
  ): Either<SekIDPFederationError, SekIDPJWKS> = either {
    val what = "Federation Master's statement about »$sekIdpIssuer«"
    val statement = session.fetch(fetchEndpoint, what, mapOf(ISSUER to fedmasterIssuer, CLAIM_NAME_SUB to sekIdpIssuer))
        .mapLeft {
          it.toRepudiatedError(what)
        }.bind().body()
    val body = verifyAndDecode<EntityStatement>(statement, fedmasterKeys, what, TYPE_ENTITY_STATEMENT).bind()

    rejectExpired(body.exp, what).bind()

    // gemKPT_TI-Föderation 1.0.0 §10.3.3 Tabelle 37: the statement must be the Federation Master's, about this issuer.
    ensure(body.iss?.trimEnd('/') == fedmasterIssuer.trimEnd('/')) { SekIDPFederationError.IssuerMismatch(what, fedmasterIssuer, body.iss) }
    ensure(body.sub?.trimEnd('/') == sekIdpIssuer.trimEnd('/')) {
      SekIDPFederationError.InvalidIdp(what, "is about »${body.sub}«, not »$sekIdpIssuer«")
    }
    // the Federation Master must vouch for this issuer as an IDP
    ensure(body.metadata?.openidProvider != null) {
      SekIDPFederationError.InvalidIdp(what, "is not vouched for as an identity provider (no metadata.openid_provider)")
    }

    val keysByKid = keysByKid(body.jwks?.keys?.asList())

    ensure(keysByKid.isNotEmpty()) { NoKeys(what) }

    SekIDPJWKS(keysByKid, cacheUntil(body.exp))
  }

  private data class SekIDPJWKS(val keysByKid: Map<String, JWK>, val validUntil: Long) : Success

  private fun SekIDPFederationError.toRepudiatedError(scope: String): SekIDPFederationError = when {
    this is InvalidHttpStatus && statusCode in REPUDIATED_STATUSES -> SekIDPFederationError.Repudiated(
        scope,
        statusCode!!
    )

    else -> this
  }
}

// The caches are shared by every request: Keycloak builds a new provider — and with it a new Federation — per request,
// so an instance cache would be empty every time.

/** Keyed by Federation Master URL: only one is configured today, but the cache must not survive a change of it. */
private val fedmasterEntityStatementCache = documentCache<EntityStatement>(MAX_CACHED_FEDMASTERS)

/** The set of issuers the Federation Master lists as sectoral IDPs, keyed by Federation Master URL. */
private val idpListCache = documentCache<Set<String>>(MAX_CACHED_FEDMASTERS)

/** The key(s) the Federation Master vouches for one sectoral IDP, keyed by SekIDP issuer. */
private val trustedIdpKeyCache = documentCache<Map<String, JWK>>(MAX_CACHED_ISSUERS)

/** Issuers the Federation Master refused to vouch for ([SekIDPFederationError.Repudiated]), keyed by SekIDP issuer; see [REJECTION_CACHE_SECONDS]. */
private val rejectedIssuers: Cache<String, SekIDPFederationError> =
    Caffeine.newBuilder()
        .ticker(keycloakTicker)
        .maximumSize(MAX_CACHED_ISSUERS)
        .expireAfterWrite(Duration.ofSeconds(REJECTION_CACHE_SECONDS.toLong()))
        .build()

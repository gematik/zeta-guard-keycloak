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
import arrow.core.recover
import de.gematik.zeta.zetaguard.keycloak.commons.server.OPENID_FEDERATION_PATH
import de.gematik.zeta.zetaguard.keycloak.commons.server.TYPE_ENTITY_STATEMENT
import de.gematik.zeta.zetaguard.keycloak.commons.server.logger
import org.keycloak.jose.jwk.JWK
import org.keycloak.models.KeycloakSession
import org.keycloak.representations.IDToken

/** SekIDP endpoints taken from the IDP's entity statement, verified against the keys the Federation Master vouches for. */
data class SekIDPEndpoints(
    val pushedAuthorizationRequestEndpoint: String,
    val authorizationEndpoint: String,
    val tokenEndpoint: String,
    val signedJwksUri: String,
)

/**
 * A sectoral IDP the Federation Master has vouched for — holding one is the proof that it did.
 *
 * A_28848, A_22861. [vouchedKeys] is what the Federation Master signed off: the IDP's *federation* key. That key signs
 * both the entity statement behind [resolveEndpoints] and the JWK set at `signed_jwks_uri`, and only the latter carries
 * the keys used for the OIDC protocol itself ([verifyIdToken]). Keeping those two apart is the substance of the chain.
 */
class VouchedSekIDP(
    private val session: KeycloakSession,
    val issuer: String,
    private val vouchedKeys: Map<String, JWK>,
) {
  /** A_29660: PAR and authorization endpoints, taken from an entity statement signed by a vouched key. */
  fun resolveEndpoints(): Either<SekIDPFederationError, SekIDPEndpoints> = either {
    endpointCache.getIfPresent(issuer)?.let {
      return@either it
    }

    val what = "SekIDP entity statement of »$issuer«"
    val statement = session.fetch("$issuer/.well-known/${OPENID_FEDERATION_PATH}", what).bind().body()
    val body = verifyAndDecode<EntityStatement>(statement, vouchedKeys, what, TYPE_ENTITY_STATEMENT).bind()

    rejectExpired(body.exp, what).bind()

    // entity statement must be self-issued and carry exactly the keys the Federation Master vouched for
    ensure(body.iss?.trimEnd('/') == issuer.trimEnd('/')) { SekIDPFederationError.IssuerMismatch(what, issuer, body.iss) }
    ensure(body.sub?.trimEnd('/') == issuer.trimEnd('/')) {
      SekIDPFederationError.InvalidIdp(what, "is about »${body.sub}«, not the issuer »$issuer«")
    }
    ensure(keysByKid(body.jwks?.keys?.asList()).keys == vouchedKeys.keys) {
      SekIDPFederationError.InvalidIdp(what, "carries keys other than the ones the Federation Master vouched for")
    }

    val openidProvider = body.metadata?.openidProvider

    fun endpoint(name: String, value: OpenIdProviderMetadata.() -> String?): String =
        openidProvider?.value() ?: raise(SekIDPFederationError.MissingClaim(what, "metadata.openid_provider.$name"))

    val endpoints =
        SekIDPEndpoints(
            pushedAuthorizationRequestEndpoint = endpoint("pushed_authorization_request_endpoint") { pushedAuthorizationRequestEndpoint },
            authorizationEndpoint = endpoint("authorization_endpoint") { authorizationEndpoint },
            tokenEndpoint = endpoint("token_endpoint") { tokenEndpoint },
            signedJwksUri = endpoint("signed_jwks_uri") { signedJwksUri },
        )

    endpointCache.putUntil(issuer, endpoints, cacheUntil(body.exp))
    logger.infof(
        "SekIDP endpoint discovery for »%s«: PAR=%s (trust chain verified)", issuer, endpoints.pushedAuthorizationRequestEndpoint
    )

    endpoints
  }

  /**
   * A_29672, A_22861: verifies an ID token against this IDP's protocol keys.
   *
   * A kid this IDP has not published yet means it may have rotated its keys, so A_22861 asks for its entity statement
   * and signed JWK set to be fetched again before the token is rejected.
   *
   */
  fun verifyIdToken(jws: String): Either<SekIDPFederationError, IDToken> = either {
    val what = "SekIDP token of »$issuer«"
    // Resolved outside the recover: only an unknown kid in the token itself is A_22861's case, not one in the documents.
    val knownKeys = idTokenSigningKeys().bind()
    val token = verifyAndDecode<IDToken>(jws, knownKeys, what).recover {
      when (it) {
        is SekIDPFederationError.UnknownKid -> {
          forgetSekIdpDocuments(issuer)
          verifyAndDecode<IDToken>(jws, idTokenSigningKeys().bind(), what).bind()
        }

        else -> raise(it)
      }
    }.bind()

    val tokenIssuer = token.issuer?.trimEnd('/')

    ensure(tokenIssuer == issuer) { SekIDPFederationError.IssuerMismatch(what, expected = issuer, actual = tokenIssuer) }

    token
  }

  /**
   * The keys this IDP signs its ID tokens with.
   *
   * A_22861: resolved from the entity statement and the keys behind its `signed_jwks_uri`.
   */
  private fun idTokenSigningKeys(): Either<SekIDPFederationError, Map<String, JWK>> = either {
    idTokenSigningKeyCache.getIfPresent(issuer)?.let {
      return@either it
    }

    val what = "SekIDP signed JWK set of »$issuer«"
    val signedJwksUri = resolveEndpoints().bind().signedJwksUri
    val signedJwks = session.fetch(signedJwksUri, what).bind().body()
    val body = verifyAndDecode<SignedJwks>(signedJwks, vouchedKeys, what).bind()

    rejectExpired(body.exp, what).bind()

    // The entity statement names the URL; the document itself has to say whose keys these are.
    val declaredIssuer = body.iss?.trimEnd('/')
    ensure(declaredIssuer == issuer) { SekIDPFederationError.IssuerMismatch(what, expected = issuer, actual = declaredIssuer) }

    val keysByKid = keysByKid(body.keys)
    ensure(keysByKid.isNotEmpty()) { SekIDPFederationError.NoKeys(what) }
    idTokenSigningKeyCache.putUntil(issuer, keysByKid, cacheUntil(body.exp))
    logger.infof("SekIDP »%s« signs ID tokens with key(s): %s", issuer, keysByKid.keys)

    keysByKid
  }
}

/** Keyed by SekIDP issuer — several entries ARE expected once more SekIDPs are configured. */
private val endpointCache = documentCache<SekIDPEndpoints>(MAX_CACHED_ISSUERS)

/** The ID-token signing key(s) from one sectoral IDP's `signed_jwks_uri`, keyed by SekIDP issuer. */
private val idTokenSigningKeyCache = documentCache<Map<String, JWK>>(MAX_CACHED_ISSUERS)

/**
 * A_22861: drops what came out of one SekIDP's own documents, so both are fetched again.
 *
 * The Federation Master's vouch stays. It is the trust anchor the reload is verified against, and a token nobody can
 * verify is no reason to give it up.
 */
private fun forgetSekIdpDocuments(issuer: String) {
  endpointCache.invalidate(issuer)
  idTokenSigningKeyCache.invalidate(issuer)
}

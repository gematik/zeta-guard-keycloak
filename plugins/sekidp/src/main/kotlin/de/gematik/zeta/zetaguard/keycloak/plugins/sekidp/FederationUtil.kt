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
import arrow.core.flatMap
import arrow.core.raise.either
import arrow.core.raise.ensure
import com.github.benmanes.caffeine.cache.Cache
import com.github.benmanes.caffeine.cache.Caffeine
import com.github.benmanes.caffeine.cache.Expiry
import com.github.benmanes.caffeine.cache.Ticker
import de.gematik.zeta.zetaguard.keycloak.commons.server.ENV_SEKIDP_DOCUMENT_CACHE_SECONDS
import de.gematik.zeta.zetaguard.keycloak.commons.server.SEKIDP_MTLS_HTTP_CLIENT_ID
import de.gematik.zeta.zetaguard.keycloak.commons.server.createVerifierContext
import de.gematik.zeta.zetaguard.keycloak.commons.server.lookupHttpClient
import de.gematik.zeta.zetaguard.keycloak.commons.server.positiveIntFromEnv
import de.gematik.zeta.zetaguard.keycloak.commons.server.toPublicKey
import de.gematik.zeta.zetaguard.keycloak.plugins.sekidp.SekIDPFederationError.Expired
import de.gematik.zeta.zetaguard.keycloak.plugins.sekidp.SekIDPFederationError.InvalidHttpStatus
import de.gematik.zeta.zetaguard.keycloak.plugins.sekidp.SekIDPFederationError.MalformedPayload
import de.gematik.zeta.zetaguard.keycloak.plugins.sekidp.SekIDPFederationError.UnknownKid
import de.gematik.zeta.zetaguard.keycloak.plugins.sekidp.SekIDPFederationError.UnsupportedAlgorithm
import de.gematik.zeta.zetaguard.keycloak.plugins.sekidp.SekIDPFederationError.UnsupportedHeader
import de.gematik.zeta.zetaguard.keycloak.plugins.sekidp.SekIDPFederationError.UnsupportedKey
import java.net.HttpURLConnection.HTTP_OK
import java.net.URI
import java.nio.charset.StandardCharsets
import java.time.Duration
import java.util.concurrent.TimeUnit
import org.keycloak.common.util.Time
import org.keycloak.crypto.Algorithm
import org.keycloak.crypto.KeyType
import org.keycloak.http.simple.SimpleHttp
import org.keycloak.http.simple.SimpleHttpResponse
import org.keycloak.jose.jwk.JWK
import org.keycloak.jose.jws.JWSInput
import org.keycloak.models.KeycloakSession
import org.keycloak.validate.validators.UriValidator

// Building blocks shared by Federation and VouchedSekIDP: fetching, verifying and caching federation documents.

/**
 * Cap for the cached statements so a long-lived one cannot pin stale endpoints or keys.
 *
 * A_28848 requires the entity statement to be fetched again within 24 h (12 h recommended); this cap is our own, far
 * stricter bound on top of that. Configurable via [ENV_SEKIDP_DOCUMENT_CACHE_SECONDS], default 2 h.
 */
internal val MAX_CACHE_SECONDS = positiveIntFromEnv(ENV_SEKIDP_DOCUMENT_CACHE_SECONDS, 2 * 60 * 60)

/**
 * Upper bound for the entries of each issuer-keyed cache. `idp_iss` is chosen by the client, so made-up issuers must
 * not grow [rejectedIssuers] without limit; beyond it, the least valuable entries are evicted.
 */
internal const val MAX_CACHED_ISSUERS = 1000L

/** Schemes an `idp_iss` may use. */
private val ISSUER_SCHEMES = setOf("http", "https")

/**
 * Whether [this] is usable as `idp_iss`: a syntactically valid http(s) URI with a non-empty host and without query,
 * fragment or userinfo (Entity Identifier, OpenID Federation 1.0 §1.2).
 *
 * Keycloak's [UriValidator] checks scheme, fragment and URL syntax, but accepts a URI without scheme, host or with
 * query/userinfo, hence the checks around it. `toURL()` inside it throws for a relative URI, which counts as invalid.
 */
internal fun String.isValidIssuer(): Boolean =
    Either.catch {
      val uri = URI(this)

      uri.scheme in ISSUER_SCHEMES && !uri.host.isNullOrEmpty() && uri.rawQuery == null && uri.rawUserInfo == null &&
          UriValidator.INSTANCE.validateUri(uri, ISSUER_SCHEMES, false, true)
    }.getOrNull() == true

/** Keycloak's clock, so that `Time.setOffset` moves the expiry of the caches too. */
internal val keycloakTicker = Ticker { TimeUnit.MILLISECONDS.toNanos(Time.currentTimeMillis()) }

/**
 * A cache of federation documents. Documents carry their own `exp`, so no single TTL fits: each entry is stored with
 * [putUntil] and expires at the time given there. [MAX_CACHE_SECONDS] applies only to a plain `put`, which is not used.
 *
 * Entries are only read and written, never loaded through the cache: a loader would run while Caffeine locks a hash
 * bin, and a slow fetch could then hold up issuers in the same bin. Concurrent misses for one key however may fetch twice.
 */
internal fun <V : Any> documentCache(maximumSize: Long): Cache<String, V> =
    Caffeine.newBuilder()
        .ticker(keycloakTicker)
        .maximumSize(maximumSize)
        .expireAfter(Expiry.writing<String, V> { _, _ -> Duration.ofSeconds(MAX_CACHE_SECONDS.toLong()) })
        .build()

/** Stores [value] until [validUntil] (epoch seconds, Keycloak time), see [cacheUntil]. */
internal fun <V : Any> Cache<String, V>.putUntil(key: String, value: V, validUntil: Long) {
  val remainingNanos = (TimeUnit.SECONDS.toNanos(validUntil) - keycloakTicker.read()).coerceAtLeast(0)

  policy().expireVariably().orElseThrow().put(key, value, remainingNanos, TimeUnit.NANOSECONDS)
}

/**
 * How long a document may be cached: its own `exp`, capped by [MAX_CACHE_SECONDS].
 *
 * A signed JWK set carries no `exp` — only `iss`, `iat` and `keys` — so a missing one means "no bound of its own" and
 * the cap alone applies. Read as zero it would expire the keys the moment they arrive, and every token check would
 * fetch them again.
 */
internal fun cacheUntil(exp: Long?): Long {
  val cap = Time.currentTimeSeconds() + MAX_CACHE_SECONDS

  return if (exp == null) cap else minOf(exp, cap)
}

/**
 * GETs a federation document over the SekIDP mTLS client.
 *
 * Only 200 carries a document. Any other status is [SekIDPFederationError.InvalidHttpStatus] instead of handing an error body
 * on to the JWS parser; a failed exchange (connect, timeout, TLS) is [SekIDPFederationError.ConnectionError].
 */
internal fun KeycloakSession.fetch(
    url: String,
    what: String,
    params: Map<String, String> = emptyMap()
): Either<SekIDPFederationError, SekIDPFederationResponse> = either {
  val httpResponse = Either.catch {
    SimpleHttp.create(lookupHttpClient(SEKIDP_MTLS_HTTP_CLIENT_ID)).doGet(url).params(params).asResponse()
  }.mapLeft { SekIDPFederationError.ConnectionError(what, it) }.bind()
  val sekidpResponse = httpResponse.toSekIDPResponse(what).bind()

  ensure(sekidpResponse.statusCode == HTTP_OK) { InvalidHttpStatus(what, sekidpResponse.statusCode) }

  sekidpResponse
}

private fun SimpleHttpResponse.toSekIDPResponse(what: String): Either<SekIDPFederationError, SekIDPFederationResponse> = Either.catch {
  use {
    SekIDPFederationResponse(it.status, { it.asString() })
  }
}.mapLeft { SekIDPFederationError.ConnectionError(what, it) }

/** Turns a document's keys into a lookup map by `kid`, skipping keys without one; missing keys read as an empty map. */
internal fun keysByKid(keys: List<JWK>?): Map<String, JWK> =
    keys.orEmpty().mapNotNull { jwk -> jwk.keyId?.let { it to jwk } }.toMap()

/** Reads a JWS payload into [T]; a payload that does not fit is [SekIDPFederationError.MalformedPayload]. */
internal inline fun <reified T> decode(content: ByteArray, what: String): Either<SekIDPFederationError, T> =
    Either.catch { FEDERATION_MAPPER.readValue(content, T::class.java) }.mapLeft { MalformedPayload(what, it) }

internal inline fun <reified T> verifyAndDecode(
    jws: String,
    trustedKeys: Map<String, JWK>,
    what: String,
    expectedType: String? = null,
): Either<SekIDPFederationError, T> =
    verifySignature(jws, trustedKeys, what, expectedType).flatMap { decode<T>(it.content, what) }

private fun verifySignature(
    jws: String,
    trustedKeys: Map<String, JWK>,
    what: String,
    expectedType: String? = null,
): Either<SekIDPFederationError, JWSInput> = either {
  val input = Either.catch { JWSInput(jws) }.mapLeft { SekIDPFederationError.MalformedJws(what, it) }.bind()
  val kid = input.header.keyId ?: raise(SekIDPFederationError.MissingKid(what))
  val jwk = trustedKeys[kid] ?: raise(UnknownKid(what, kid))
  val algorithm = input.header.rawAlgorithm

  // A_27802-03: reject JWS with unsupported crit extensions (RFC 7515 §5.2 step 5)
  ensure(!input.header.otherClaims.containsKey("crit")) { UnsupportedHeader(what, "crit") }
  // A_27802-03: no contentType is currently supported — reject any cty value (RFC 7519 §7.2 step 8)
  ensure(input.header.contentType == null) { UnsupportedHeader(what, "cty") }

  // The document kind is pinned by its typ header where the caller knows which kind it must be (OpenID Federation
  // 1.0 §3 fixes a distinct typ per document kind). A wrong typ is rejected like any other bad header value.
  if (expectedType != null) {
    ensure(input.header.type == expectedType) { UnsupportedHeader(what, "typ=${input.header.type}, expected $expectedType") }
  }

  // A_23034-02 fixes ES256 as the entity statement's JWS algorithm.
  ensure(algorithm == Algorithm.ES256) { UnsupportedAlgorithm(what, algorithm) }
  val curve = jwk.otherClaims["crv"] as? String

  // A_23196 allows EC P-256 only — an issuer-side rule we mirror when verifying.
  ensure(jwk.keyType == KeyType.EC && curve == "P-256") { UnsupportedKey(what, kid, jwk.keyType, curve) }

  // Verify the signature with Keycloak's verifier context; broken signature bytes are rejected like a wrong signature.
  val publicKey = jwk.toPublicKey()
  val signedContent = input.encodedSignatureInput.toByteArray(StandardCharsets.UTF_8)

  val validSignature = Either.catch {
    publicKey.createVerifierContext().verify(signedContent, input.signature)
  }.mapLeft { SekIDPFederationError.InvalidSignature(what, it) }.bind()

  ensure(validSignature) { SekIDPFederationError.InvalidSignature(what) }

  input
}

/**
 * A trust-chain document must not be trusted past its `exp`, even with a valid signature — called for every document
 * of the chain right after it is decoded.
 *
 * ID tokens are NOT checked here: their `exp` is checked by Keycloak's `validateToken`, which honors the configured
 * `allowedClockSkew`.
 */
internal fun rejectExpired(exp: Long?, what: String): Either<SekIDPFederationError, Unit> = either {
  if (exp != null && exp <= Time.currentTimeSeconds()) {
    raise(Expired(what, exp))
  }
}

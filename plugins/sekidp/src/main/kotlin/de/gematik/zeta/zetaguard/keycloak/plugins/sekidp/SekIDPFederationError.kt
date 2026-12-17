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

import de.gematik.zeta.zetaguard.keycloak.commons.server.Success
import org.keycloak.broker.provider.IdentityBrokerException

class SekIDPFederationResponse(val statusCode: Int, val body: () -> String) : Success

sealed class SekIDPFederationError(
    val scope: String,
    val statusCode: Int? = null,
    val exception: Throwable? = null
) {
  abstract val message: String

  /** The document could not be fetched at all: connection refused, timeout, TLS failure. */
  class ConnectionError(scope: String, exception: Throwable) : SekIDPFederationError(scope = scope, exception = exception) {
    override val message: String get() = "$scope could not be fetched: ${exception?.message}"
  }

  /** The server answered, but not with 200 — e.g. 5xx or 429 while it is unavailable, 401/403 for a rejected mTLS client. */
  class InvalidHttpStatus(scope: String, status: Int) : SekIDPFederationError(scope = scope, statusCode = status) {
    override val message: String get() = "$scope could not be fetched: HTTP $statusCode"
  }

  /**
   * A definitive "no" the issuer itself is to blame for: as such, the Federation Master's fetch endpoint answered that it
   * has no statement about the issuer (OpenID Federation 1.0 §8.1.1, §8.9: 404 `not_found`, 400 `invalid_request` for a
   * `sub` it cannot handle); the subclasses are a statement about the issuer that is valid, but vouches for nothing usable.
   *
   * Only these are remembered in the rejection cache, and only for the Federation Master's statement about the issuer.
   * Everything else derives from [SekIDPFederationError] directly: transport failures and broken documents — format,
   * `kid`, algorithm, key, signature, header, `exp` — are the doing of whoever serves or signs the document (for the
   * statement about the issuer: the Federation Master), not of the issuer.
   */
  open class Repudiated(scope: String, status: Int? = null, exception: Throwable? = null) :
    SekIDPFederationError(scope = scope, statusCode = status, exception = exception) {
    override val message: String get() = "$scope was refused with HTTP $statusCode: the Federation Master does not vouch for this issuer"
  }

  /**
   * The `idp_iss` named by the client is no valid issuer URI, see [isValidIssuer]. Raised before anything is fetched,
   * hence neither a [Repudiated] nor remembered in the rejection cache.
   */
  class InvalidIssuer(issuer: String) : SekIDPFederationError(scope = "»$issuer«") {
    override val message: String get() = "$scope is no valid issuer: an http(s) URI with host and without query, fragment or userinfo is required"
  }

  /** The response is not a compact JWS. */
  class MalformedJws(scope: String, exception: Throwable) : SekIDPFederationError(scope = scope, exception = exception) {
    override val message: String get() = "$scope is not a JWS"
  }

  /** The JWS header names no `kid` to look the signing key up by. */
  class MissingKid(what: String) : SekIDPFederationError(scope = what) {
    override val message: String = "$scope has no »kid« in its JWS header"
  }

  /**
   * The `kid` is not among the keys trusted for the document.
   *
   * Told apart from the other rejections so [VouchedSekIDP.verifyIdToken] can distinguish a rotated key from a broken
   * signature — A_22861 asks for a reload only in the first case.
   */
  class UnknownKid(what: String, val kid: String) : SekIDPFederationError(scope = what) {
    override val message: String get() = "$scope is signed with unknown kid »$kid«"
  }

  /** A_23034-02: only ES256 is accepted. */
  class UnsupportedAlgorithm(what: String, val algorithm: String) : SekIDPFederationError(scope = what) {
    override val message: String get() = "$scope is signed with: $algorithm — only ES256 is supported (A_23034-02)"
  }

  /** A_23196: only EC P-256 keys are accepted. */
  class UnsupportedKey(scope: String, val kid: String, val keyType: String?, val curve: String?) : SekIDPFederationError(scope = scope) {
    override val message: String get() = "$scope: key »$kid« is not an EC/P-256 key (kty=$keyType, crv=$curve) — A_23196"
  }

  /** The signature does not verify; broken signature bytes are reported the same way. */
  class InvalidSignature(scope: String, exception: Throwable? = null) : SekIDPFederationError(scope = scope, exception = exception) {
    override val message: String get() = "$scope has an invalid signature"
  }

  /** A_28848: a trust-chain document is not trusted past its `exp`. */
  class Expired(scope: String, val expiredAt: Long) : SekIDPFederationError(scope = scope) {
    override val message: String get() = "$scope expired at $expiredAt"
  }

  /**
   * The document lacks a claim the chain needs, given as its JSON path.
   *
   * Not a [Repudiated]: raised for the Federation Master's own entity statement (`iss`, fetch endpoint) as well, and
   * there the issuer is not to blame.
   */
  class MissingClaim(scope: String, val path: String) : SekIDPFederationError(scope = scope) {
    override val message: String get() = "$scope has no $path"
  }

  /** The JWS payload is not JSON, or a claim has the wrong type — e.g. a `jwks` that cannot be read as a JWK set. */
  class MalformedPayload(scope: String, exception: Throwable) : SekIDPFederationError(scope = scope, exception = exception) {
    override val message: String get() = "$scope carries an unreadable payload: ${exception?.message}"
  }

  /**
   * The document carries no key with a `kid`, so nothing could ever be verified against it.
   *
   * A [Repudiated]: in a valid statement about the issuer, the Federation Master vouches for no key of it.
   */
  class NoKeys(scope: String) : Repudiated(scope = scope) {
    override val message: String get() = "$scope carries no keys"
  }

  /** A_27802-03: the JWS header carries an unsupported parameter (e.g. crit, cty) or an unexpected `typ`. */
  class UnsupportedHeader(scope: String, val parameter: String) : SekIDPFederationError(scope = scope) {
    override val message: String get() = "$scope contains unsupported header parameter »$parameter«"
  }

  /** The document is issued by or for another issuer than the one the chain leads to; a [Repudiated] of the issuer. */
  class IssuerMismatch(scope: String, val expected: String, val actual: String?) : Repudiated(scope = scope) {
    override val message: String
      get() = "$scope is issued by »$actual«, not »$expected«"
  }

  /** The Federation Master does not vouch for the issuer as a sectoral IDP; a [Repudiated] of the issuer. */
  class InvalidIdp(scope: String, val reason: String) : Repudiated(scope = scope) {
    override val message: String get() = "$scope $reason"
  }

  override fun equals(other: Any?): Boolean {
    if (this === other) return true
    if (other !is SekIDPFederationError) return false

    if (statusCode != other.statusCode) return false
    if (scope != other.scope) return false
    if (exception != other.exception) return false
    if (javaClass != other.javaClass) return false

    return true
  }

  override fun hashCode(): Int {
    var result = statusCode.hashCode()
    result = 31 * result + scope.hashCode()
    result = 31 * result + exception.hashCode()
    return result
  }
}

/** The one place a chain failure becomes what Keycloak's broker API expects. */
fun SekIDPFederationError.toIdentityBrokerException(): IdentityBrokerException =
    exception?.let { IdentityBrokerException(message, it) } ?: IdentityBrokerException(message)

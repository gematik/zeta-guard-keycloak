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
package de.gematik.zeta.zetaguard.keycloak.commons.clientregistration

import arrow.core.Either
import arrow.core.raise.either
import arrow.core.raise.ensure
import com.fasterxml.jackson.annotation.JsonProperty
import com.fasterxml.jackson.annotation.JsonPropertyDescription
import de.gematik.zeta.zetaguard.keycloak.client_assertion.PROPERTY_KEY_ATTESTATION_CERTIFICATE_CHAIN
import de.gematik.zeta.zetaguard.keycloak.client_assertion.PROPERTY_PLAY_INTEGRITY_TOKEN
import de.gematik.zeta.zetaguard.keycloak.commons.server.toCertificate
import java.security.cert.X509Certificate

/**
 * Android Hardware Attestation (Android Keystore Key Attestation, TEE / StrongBox).
 *
 * https://github.com/gematik/zeta/blob/feature/zeta-stufe-2/src/schemas/dcr-request.yaml
 */
class AndroidRegistrationRequest : ZetaGuardOIDCClientRequestRepresentation(AttestationType.ANDROID) {
  @field:JsonPropertyDescription(
      """Selbstsignatur: Signatur des SHA-256-Hashes von puk_client_sig,
          erstellt mit prk_client_sig (Proof-of-Possession des Client
          Instance Keys). Base64url-kodiert, Signaturformat:
          definitions/hash_signature. Die Bindung
          AK ↔ puk_client_sig weist bereits die attestationChallenge im
          Blatt-Zertifikat der android_key_attestation_certificate_chain
          nach (attestationChallenge == SHA-256(puk_client_sig)); eine
          AK-Signatur ist hier daher nicht erforderlich.

          Der signierte Hash ist SHA-256(puk_client_sig || nonce), sofern das
          Feld nonce gesetzt ist, andernfalls SHA-256(puk_client_sig)
          (Legacy-Form). Der AuthS akzeptiert bis zum Stichtag (Vorschlag:
          01.01.2028, wie die übrigen Legacy-Formen in A_30193) beide Formen
          und wählt anhand der An-/Abwesenheit von nonce. Ohne nonce ist die
          Signatur statisch und von jedem wiederverwendbar, der einen
          Registrierungs-Request gesehen hat (client_key_binding =
          pop_static); neue Clients SOLLEN die nonce setzen."""
  )
  @field:JsonProperty(PROPERTY_KEY_ATTESTATION_CERTIFICATE_CHAIN)
  var androidKeyAttestationCertificateChain: List<String>? = null

  @field:JsonPropertyDescription(
      "Optionales Token der Google Play Integrity API (Base64-kodiert). Ermöglicht dem AuthS die zusätzliche App-Integritätsprüfung (meets_basic_integrity, meets_device_integrity)."
  )
  @field:JsonProperty(PROPERTY_PLAY_INTEGRITY_TOKEN)
  var playIntegrityToken: String? = null
}

/**
 * Parsed key attestation certificate chain, leaf (attested key) first. A chain consists at least of the leaf and one issuer certificate.
 */
fun ZetaGuardOIDCClientRequestRepresentation.androidCertificateChain(): Either<Throwable, List<X509Certificate>> = either {
  if (this@androidCertificateChain is AndroidRegistrationRequest) {
    val chain = this@androidCertificateChain.androidKeyAttestationCertificateChain
      ?: raise(IllegalStateException("No Android key attestation certificate chain found"))

    ensure(chain.size >= 2) { IllegalStateException("Invalid Android key attestation certificate chain") }

    Either.catch { chain.map { it.toCertificate() } }.mapLeft { IllegalStateException("Invalid Android key attestation certificate: ${it.message}") }.bind()
  } else {
    raise(IllegalStateException("Android attestation object type mismatch"))
  }
}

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
package de.gematik.zeta.zetaguard.keycloak.plugins.clientmanagement

import de.gematik.zeta.zetaguard.keycloak.commons.server.toHash
import java.security.MessageDigest
import org.keycloak.Config
import org.keycloak.models.KeycloakSession

/** Header in which the PEP presents the secret it shares with the authserver, on its authserver locations only. */
const val HEADER_ZETA_PEP_AUTH = "zeta-pep-auth"

/** SPI option of the `zeta` realm resource; env `KC_SPI_REALM_RESTAPI_EXTENSION__ZETA__PEP_SHARED_SECRET`. */
const val CONFIG_PEP_SHARED_SECRET = "pepSharedSecret"

/** Shortest shared secret accepted. */
const val MIN_PEP_SHARED_SECRET_LENGTH = 32

/**
 * Whether the current request was sent by the PEP. The endpoints that take their caller from [HEADER_ZETA_CLIENT_DATA] may only
 * believe that header from the PEP, which derives it from the access token, DPoP proof and scope it verified. Anybody else who
 * reaches the authserver past the PEP — an admin hostname, another ingress, the cluster network — could otherwise name any client.
 */
fun interface PepCheck {
  fun isFromPep(session: KeycloakSession): Boolean

  companion object {
    /** Without a configured secret no request counts as the PEP's: the endpoints fail closed. */
    val NONE = PepCheck { false }

    /** The check for the configured [CONFIG_PEP_SHARED_SECRET], or [NONE]. */
    fun from(config: Config.Scope): PepCheck = config[CONFIG_PEP_SHARED_SECRET]?.takeIf { it.isNotBlank() }?.let(::SharedSecretPepCheck) ?: NONE
  }
}

/**
 * Authenticates the PEP by the secret it shares with the authserver ([HEADER_ZETA_PEP_AUTH]). Compared as SHA-256 digests in
 * constant time, so neither the content nor the length of the secret leaks through timing.
 */
class SharedSecretPepCheck(secret: String) : PepCheck {
  init {
    require(secret.length >= MIN_PEP_SHARED_SECRET_LENGTH) { "$CONFIG_PEP_SHARED_SECRET must have at least $MIN_PEP_SHARED_SECRET_LENGTH characters" }
  }

  private val expected = secret.toByteArray().toHash()

  override fun isFromPep(session: KeycloakSession): Boolean {
    val presented = session.context?.requestHeaders?.getHeaderString(HEADER_ZETA_PEP_AUTH) ?: return false

    return MessageDigest.isEqual(expected, presented.toByteArray().toHash())
  }
}

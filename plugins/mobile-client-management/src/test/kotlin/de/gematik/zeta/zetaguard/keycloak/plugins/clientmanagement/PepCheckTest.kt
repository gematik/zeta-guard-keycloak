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

import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.mockk.every
import io.mockk.mockk
import jakarta.ws.rs.core.HttpHeaders
import org.keycloak.Config
import org.keycloak.models.KeycloakContext
import org.keycloak.models.KeycloakSession

private const val SECRET = "0123456789abcdefghijklmnopqrstuvwxyzABCD"

private fun sessionWith(pepAuth: String?): KeycloakSession {
  val headers = mockk<HttpHeaders> { every { getHeaderString(HEADER_ZETA_PEP_AUTH) } returns pepAuth }
  val context = mockk<KeycloakContext> { every { requestHeaders } returns headers }
  return mockk { every { this@mockk.context } returns context }
}

private fun scope(secret: String?): Config.Scope = mockk<Config.Scope>().also { every { it.get(CONFIG_PEP_SHARED_SECRET) } returns secret }

class PepCheckTest :
    StringSpec({
      "the configured secret identifies the PEP" { SharedSecretPepCheck(SECRET).isFromPep(sessionWith(SECRET)) shouldBe true }

      "a wrong secret, a prefix of it or none at all does not" {
        val check = SharedSecretPepCheck(SECRET)

        check.isFromPep(sessionWith("${SECRET}x")) shouldBe false
        check.isFromPep(sessionWith(SECRET.dropLast(1))) shouldBe false
        check.isFromPep(sessionWith("")) shouldBe false
        check.isFromPep(sessionWith(null)) shouldBe false
      }

      "a secret shorter than the minimum is refused at start-up" { shouldThrow<IllegalArgumentException> { SharedSecretPepCheck("too-short") } }

      "without a configured secret no request counts as the PEP's" {
        PepCheck.from(scope(null)) shouldBe PepCheck.NONE
        PepCheck.from(scope("  ")) shouldBe PepCheck.NONE
        PepCheck.NONE.isFromPep(sessionWith(SECRET)) shouldBe false
      }

      "a configured secret yields the shared-secret check" {
        val check = PepCheck.from(scope(SECRET))

        check.shouldBeInstanceOf<SharedSecretPepCheck>()
        check.isFromPep(sessionWith(SECRET)) shouldBe true
      }
    })

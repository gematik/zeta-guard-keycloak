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

import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.shouldBe
import io.mockk.every
import io.mockk.mockk
import jakarta.ws.rs.core.PathSegment
import org.keycloak.models.KeycloakContext
import org.keycloak.models.KeycloakSession
import org.keycloak.models.KeycloakUriInfo

/** A request for [path] that Keycloak resolved to the realm named [resolvedRealm] (the database collation decides). */
private fun session(resolvedRealm: String?, path: String): KeycloakSession {
  val segments = path.trim('/').split('/').map { segment -> mockk<PathSegment> { every { this@mockk.path } returns segment } }
  val uri = mockk<KeycloakUriInfo> { every { pathSegments } returns segments }
  val context =
      mockk<KeycloakContext> {
        every { realm } returns resolvedRealm?.let { name -> mockk { every { this@mockk.name } returns name } }
        every { this@mockk.uri } returns uri
      }
  return mockk { every { this@mockk.context } returns context }
}

class ZetaRealmRequestTest :
    StringSpec({
      "the zeta resource exists in the zeta-guard realm" {
        isZetaRealmRequest(session("zeta-guard", "/realms/zeta-guard/zeta/clients")) shouldBe true
      }

      "it does not exist in master or any other realm" {
        isZetaRealmRequest(session("master", "/realms/master/zeta/clients")) shouldBe false
        isZetaRealmRequest(session("other", "/realms/other/zeta/identity/email")) shouldBe false
      }

      "a spelling that a case-insensitive collation resolves is refused, also for zeta-guard itself" {
        isZetaRealmRequest(session("master", "/realms/MASTER/zeta/clients")) shouldBe false
        isZetaRealmRequest(session("zeta-guard", "/realms/ZETA-GUARD/zeta/clients")) shouldBe false
        isZetaRealmRequest(session("zeta-guard", "/realms/Zeta-Guard/zeta/clients")) shouldBe false
      }

      "without a resolved realm there is no resource" { isZetaRealmRequest(session(null, "/realms/zeta-guard/zeta/clients")) shouldBe false }
    })

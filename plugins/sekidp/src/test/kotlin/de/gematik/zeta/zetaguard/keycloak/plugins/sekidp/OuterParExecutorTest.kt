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

import de.gematik.zeta.zetaguard.keycloak.commons.server.SEKIDP_PARAM_IDP_ISS
import de.gematik.zeta.zetaguard.keycloak.commons.server.SEKIDP_PARAM_OIDC_REDIRECT_URI
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.mockk.mockk
import jakarta.ws.rs.core.MultivaluedHashMap
import org.keycloak.OAuth2Constants.CODE_CHALLENGE
import org.keycloak.OAuth2Constants.CODE_CHALLENGE_METHOD
import org.keycloak.OAuth2Constants.SCOPE
import org.keycloak.OAuth2Constants.STATE
import org.keycloak.models.ClientModel
import org.keycloak.protocol.oidc.endpoints.request.AuthorizationEndpointRequest
import org.keycloak.protocol.oidc.par.clientpolicy.context.PushedAuthorizationRequestContext
import org.keycloak.services.clientpolicy.ClientPolicyException
import org.keycloak.services.clientpolicy.context.PreAuthorizationRequestContext

class OuterParExecutorTest :
    FunSpec({
      val client = mockk<ClientModel>()
      val executor = OuterParExecutor(mockk())

      fun par(vararg overrides: Pair<String, String?>): PushedAuthorizationRequestContext {
        val params =
            mutableMapOf<String, String?>(
                "redirect_uri" to "https://app.example/callback",
                SEKIDP_PARAM_OIDC_REDIRECT_URI to "https://app.example/oidc",
                SEKIDP_PARAM_IDP_ISS to "https://idp.example",
                SCOPE to "openid",
                STATE to "state_app",
                CODE_CHALLENGE to "challenge",
                CODE_CHALLENGE_METHOD to "S256",
            )
        params.putAll(overrides)
        val form = MultivaluedHashMap<String, String>().apply { params.forEach { (k, v) -> v?.let { add(k, it) } } }
        return PushedAuthorizationRequestContext(client, AuthorizationEndpointRequest(), form)
      }

      fun shouldReject(context: PushedAuthorizationRequestContext) = shouldThrow<ClientPolicyException> { executor.executeOnEvent(context) }

      test("ignores events other than the PAR") { executor.executeOnEvent(PreAuthorizationRequestContext("client", MultivaluedHashMap())) }

      test("rejects a missing parameter") { shouldReject(par(SEKIDP_PARAM_IDP_ISS to null)) }

      test("rejects a blank parameter") { shouldReject(par(STATE to " ")) }

      test("rejects a code_challenge_method other than S256") { shouldReject(par(CODE_CHALLENGE_METHOD to "plain")) }

      test("rejects an idp_iss that is no valid issuer URI") { shouldReject(par(SEKIDP_PARAM_IDP_ISS to "idp.example")) }
    })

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
package de.gematik.zeta.zetaguard.keycloak.plugins.refresh_token

import de.gematik.zeta.zetaguard.keycloak.commons.server.ATTRIBUTE_REQUESTED_SCOPES
import de.gematik.zeta.zetaguard.keycloak.commons.server.ATTRIBUTE_SESSION_END
import de.gematik.zeta.zetaguard.keycloak.commons.server.ZETA_REALM
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkStatic
import io.mockk.unmockkStatic
import io.mockk.verify
import java.util.AbstractMap.SimpleEntry
import java.util.stream.Stream
import org.keycloak.TokenCategory
import org.keycloak.models.AuthenticatedClientSessionModel
import org.keycloak.models.ClientSessionContext
import org.keycloak.models.KeycloakSession
import org.keycloak.models.ProtocolMapperModel
import org.keycloak.models.RealmModel
import org.keycloak.models.UserSessionModel
import org.keycloak.models.utils.SessionExpirationUtils
import org.keycloak.protocol.ProtocolMapper
import org.keycloak.protocol.ProtocolMapperUtils
import org.keycloak.protocol.oidc.TokenManager
import org.keycloak.protocol.oidc.mappers.OIDCRefreshTokenMapper
import org.keycloak.protocol.oidc.refresh.InitialRefreshTokenContext
import org.keycloak.representations.AccessToken
import org.keycloak.representations.RefreshToken

private const val NOW = 1_800_000_000L
private const val REALM_SESSION_END = NOW + 3_600

class ZetaGuardRefreshTokenProviderTest : FunSpec() {
  init {
    beforeTest {
      mockkStatic(ProtocolMapperUtils::class, SessionExpirationUtils::class)
      every { SessionExpirationUtils.calculateClientSessionIdleTimestamp(any(), any(), any(), any(), any()) } returns REALM_SESSION_END * 1000
      every { SessionExpirationUtils.calculateClientSessionMaxLifespanTimestamp(any(), any(), any(), any(), any(), any()) } returns -1
      every { SessionExpirationUtils.calculateUserSessionIdleTimestamp(any(), any(), any(), any()) } returns REALM_SESSION_END * 1000
    }

    afterTest { unmockkStatic(ProtocolMapperUtils::class, SessionExpirationUtils::class) }

    test("supports the 𝝵-Guard realm only") {
      val fixture = Fixture()
      val provider = ZetaGuardRefreshTokenProvider(fixture.session)

      provider.supports(fixture.context) shouldBe true

      every { fixture.realm.name } returns "master"
      provider.supports(fixture.context) shouldBe false
    }

    test("initial issuance applies refresh token mappers and stores the session end") {
      val fixture = Fixture(mapperExp = NOW + 600)

      val refreshToken = ZetaGuardRefreshTokenProvider(fixture.session).generateRefreshToken(fixture.context)

      refreshToken.shouldBeInstanceOf<ZetaGuardRefreshToken>()
      refreshToken.category shouldBe TokenCategory.ID
      refreshToken.provider shouldBe "default"
      refreshToken.exp shouldBe NOW + 600
      verify { fixture.userSession.setNote(ATTRIBUTE_SESSION_END, (NOW + 600).toString()) }
    }

    test("initial issuance caps the PDP TTL at the realm session end") {
      val fixture = Fixture(mapperExp = REALM_SESSION_END + 600)

      val refreshToken = ZetaGuardRefreshTokenProvider(fixture.session).generateRefreshToken(fixture.context)

      refreshToken.exp shouldBe REALM_SESSION_END
    }

    test("initial issuance keeps an existing session end") {
      val fixture = Fixture(mapperExp = NOW + 600, sessionEnd = NOW + 300)

      val refreshToken = ZetaGuardRefreshTokenProvider(fixture.session).generateRefreshToken(fixture.context)

      refreshToken.exp shouldBe NOW + 600
      verify(exactly = 0) { fixture.userSession.setNote(ATTRIBUTE_SESSION_END, any()) }
    }

    test("rotation does not extend the session beyond its end (A_25662)") {
      val fixture = Fixture(mapperExp = NOW + 600, sessionEnd = NOW + 300)
      every { fixture.session.getAttribute(ATTRIBUTE_REFRESH_TOKEN_ROTATION) } returns true

      val refreshToken = ZetaGuardRefreshTokenProvider(fixture.session).generateRefreshToken(fixture.context)

      refreshToken.exp shouldBe NOW + 300
      verify(exactly = 0) { fixture.userSession.setNote(ATTRIBUTE_SESSION_END, any()) }
    }

    test("widenScope adds requested scopes not originally granted (A_29843)") {
      val session = mockk<KeycloakSession>(relaxed = true)
      every { session.getAttribute(ATTRIBUTE_REQUESTED_SCOPES) } returns "openid zero:audience"
      val refreshToken = RefreshToken(AccessToken().apply { scope = "openid email" }, null, "default")

      ZetaGuardRefreshTokenProvider(session).widenScope(refreshToken)

      refreshToken.scope.split(" ").toSet() shouldBe setOf("openid", "email", "zero:audience")
    }

    test("widenScope leaves the scope untouched without requested scopes") {
      val session = mockk<KeycloakSession>(relaxed = true)
      every { session.getAttribute(ATTRIBUTE_REQUESTED_SCOPES) } returns null
      val refreshToken = RefreshToken(AccessToken().apply { scope = "openid email" }, null, "default")

      ZetaGuardRefreshTokenProvider(session).widenScope(refreshToken)

      refreshToken.scope shouldBe "openid email"
    }
  }

  private class Fixture(mapperExp: Long? = null, sessionEnd: Long? = null) {
    val session = mockk<KeycloakSession>(relaxed = true)
    val realm = mockk<RealmModel>(relaxed = true)
    val userSession = mockk<UserSessionModel>(relaxed = true)
    private val clientSession = mockk<AuthenticatedClientSessionModel>(relaxed = true)
    private val clientSessionCtx = mockk<ClientSessionContext>(relaxed = true)
    private val responseBuilder = mockk<TokenManager.AccessTokenResponseBuilder>()
    val context = InitialRefreshTokenContext(clientSessionCtx, responseBuilder, mockk(relaxed = true), false, null)

    init {
      every { realm.name } returns ZETA_REALM
      every { clientSession.realm } returns realm
      every { clientSession.userSession } returns userSession
      every { clientSession.client.realm } returns realm
      every { clientSessionCtx.clientSession } returns clientSession
      every { clientSessionCtx.getAttribute(any(), ClientModelArray) } returns null
      every { userSession.getNote(ATTRIBUTE_SESSION_END) } returns sessionEnd?.toString()
      every { responseBuilder.accessToken } returns AccessToken().apply {
        subject = "subject"
        scope = "openid"
        iat(NOW)
      }
      every { session.getAttribute(ATTRIBUTE_REFRESH_TOKEN_ROTATION) } returns null

      val mapper = object : ProtocolMapper by mockk(relaxed = true), OIDCRefreshTokenMapper {
        override fun transformRefreshToken(
            token: RefreshToken,
            mappingModel: ProtocolMapperModel,
            session: KeycloakSession,
            userSession: UserSessionModel,
            clientSessionCtx: ClientSessionContext,
        ): RefreshToken = token.apply { mapperExp?.let { exp(it) } }
      }
      every { ProtocolMapperUtils.getSortedProtocolMappers(session, clientSessionCtx) } answers {
        Stream.of(SimpleEntry<ProtocolMapperModel, ProtocolMapper>(ProtocolMapperModel(), mapper))
      }
    }
  }
}

private val ClientModelArray = Array<org.keycloak.models.ClientModel>::class.java

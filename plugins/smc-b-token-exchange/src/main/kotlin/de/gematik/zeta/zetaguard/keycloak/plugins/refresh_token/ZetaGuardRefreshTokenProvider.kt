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

import com.fasterxml.jackson.annotation.JacksonInject
import com.fasterxml.jackson.annotation.JsonCreator
import de.gematik.zeta.zetaguard.keycloak.commons.JsonUtil.toJSON
import de.gematik.zeta.zetaguard.keycloak.commons.JsonUtil.toObjectWithCreator
import de.gematik.zeta.zetaguard.keycloak.commons.server.ATTRIBUTE_REQUESTED_SCOPES
import de.gematik.zeta.zetaguard.keycloak.commons.server.ATTRIBUTE_SESSION_END
import de.gematik.zeta.zetaguard.keycloak.commons.server.REFRESH_TOKEN_PROVIDER_ID
import de.gematik.zeta.zetaguard.keycloak.commons.server.ZETA_REALM
import de.gematik.zeta.zetaguard.keycloak.commons.server.toScope
import de.gematik.zeta.zetaguard.keycloak.commons.server.toScopes
import org.keycloak.Config
import org.keycloak.OAuth2Constants.REFRESH_TOKEN
import org.keycloak.TokenCategory
import org.keycloak.models.ClientSessionContext
import org.keycloak.models.KeycloakSession
import org.keycloak.models.KeycloakSessionFactory
import org.keycloak.models.UserSessionModel
import org.keycloak.protocol.ProtocolMapperUtils
import org.keycloak.protocol.oidc.TokenManager
import org.keycloak.protocol.oidc.mappers.OIDCRefreshTokenMapper
import org.keycloak.protocol.oidc.refresh.DefaultRefreshTokenProvider
import org.keycloak.protocol.oidc.refresh.InitialRefreshTokenContext
import org.keycloak.protocol.oidc.refresh.RefreshTokenContext
import org.keycloak.protocol.oidc.refresh.RefreshTokenProvider
import org.keycloak.protocol.oidc.refresh.RefreshTokenProviderFactory
import org.keycloak.representations.RefreshToken

/**
 * Refresh token provider of the 𝝵-Guard realm, enabling [OIDCRefreshTokenMapper] support and issuing [ZetaGuardRefreshToken]s.
 *
 * Keycloak picks it for initial issuance (authorization code, token exchange) and for refresh token grants, since its factory has a higher order
 * than the default one. Everything else (session validation, token reuse, revocation) is inherited from [DefaultRefreshTokenProvider], so tokens
 * keep the `provider` claim »default« and the revocation endpoint handles them as usual.
 *
 * See also: https://gemspec.gematik.de/docs/gemSpec/gemSpec_ZETA/latest/#A_28527
 */
class ZetaGuardRefreshTokenProvider(session: KeycloakSession) : DefaultRefreshTokenProvider(session) {
  override fun supports(initialRefreshTokenCtx: InitialRefreshTokenContext) = initialRefreshTokenCtx.clientSessionCtx.clientSession.realm.name == ZETA_REALM

  override fun supports(ctx: RefreshTokenContext) = ctx.grantContext.realm.name == ZETA_REALM && super.supports(ctx)

  override fun generateRefreshToken(initialRefreshTokenCtx: InitialRefreshTokenContext): RefreshToken {
    val clientSessionCtx = initialRefreshTokenCtx.clientSessionCtx
    val userSession = clientSessionCtx.clientSession.userSession
    val refreshToken = createZetaGuardRefreshToken(super.generateRefreshToken(initialRefreshTokenCtx))
    val realmSessionEnd = refreshToken.exp

    transformRefreshToken(refreshToken, clientSessionCtx, userSession)

    if (session.getAttribute(ATTRIBUTE_REFRESH_TOKEN_ROTATION) == true) {
      // Rotation must not extend the session beyond the first refresh token's exp (A_25662)
      refreshToken.capExpiration(realmSessionEnd, userSession.getNote(ATTRIBUTE_SESSION_END)?.toLongOrNull())
    } else {
      refreshToken.capExpiration(realmSessionEnd)

      // First refresh token after full authentication: its exp ends the session (A_25662)
      refreshToken.exp?.let {
        if (userSession.getNote(ATTRIBUTE_SESSION_END) == null) {
          userSession.setNote(ATTRIBUTE_SESSION_END, it.toString())
        }
      }
    }

    return refreshToken
  }

  override fun refreshAccessToken(ctx: RefreshTokenContext): TokenManager.AccessTokenResponseBuilder {
    widenScope(ctx.oldRefreshToken)
    session.setAttribute(ATTRIBUTE_REFRESH_TOKEN_ROTATION, true)

    try {
      return super.refreshAccessToken(ctx)
    } finally {
      session.removeAttribute(ATTRIBUTE_REFRESH_TOKEN_ROTATION)
    }
  }

  override fun getProviderId() = REFRESH_TOKEN_PROVIDER_ID

  /**
   * A_29843: Allow requesting scopes in a refresh token grant that were not originally granted.
   *
   * [RefreshTokenProvider.refreshAccessToken] intersects the requested scopes with the scope of the refresh token (RFC 6749, section 6), thus
   * dropping all new scopes. Widening the scope of the verified refresh token makes the new access token contain exactly the requested
   * scopes, while all other checks (session, consent, token reuse, protocol mappers) are still performed by Keycloak.
   */
  internal fun widenScope(refreshToken: RefreshToken) {
    // Set by ZetaGuardRefreshTokenGrantType to pass validated request scopes, otherwise proceed as usual
    val rawRequestedScopes = session.getAttribute(ATTRIBUTE_REQUESTED_SCOPES) as? String ?: return
    val requestedScopes = rawRequestedScopes.toScopes()
    val originalScopes = refreshToken.scope.toScopes()
    val newScopes = requestedScopes - originalScopes

    refreshToken.scope = (originalScopes + newScopes).toScope()
  }

  /**
   * Apply transformations to refresh token.
   *
   * Analogous to use of [org.keycloak.protocol.oidc.mappers.OIDCAccessTokenMapper]
   */
  private fun transformRefreshToken(refreshToken: RefreshToken, clientSessionCtx: ClientSessionContext, userSession: UserSessionModel) {
    ProtocolMapperUtils.getSortedProtocolMappers(session, clientSessionCtx)
        .filter { it.value is OIDCRefreshTokenMapper }
        .forEach {
          val mapper = it.value as OIDCRefreshTokenMapper

          mapper.transformRefreshToken(refreshToken, it.key, session, userSession, clientSessionCtx)
        }
  }
}

/**
 * Keep the refresh token from outliving its session.
 *
 * The PDP TTL set by the mappers replaces the exp Keycloak derived from the realm's session idle/max limits. Without this
 * cap the token (and refresh_expires_in) promised more than the session delivers, and a refresh past the session end
 * failed with "Session not active". Rotation must not extend the session beyond the first refresh token's exp either
 * (A_25662).
 */
internal fun RefreshToken.capExpiration(vararg sessionEnds: Long?) {
  listOfNotNull(exp, *sessionEnds).minOrNull()?.let { exp(it) }
}

/**
 * Create ZetaGuardRefreshToken from RefreshToken by serializing and deserializing the original token.
 *
 * This way all relevant fields are copied.
 */
internal fun createZetaGuardRefreshToken(refreshToken: RefreshToken) =
    refreshToken.toJSON().toObjectWithCreator<ZetaGuardRefreshToken>(mapOf(REFRESH_TOKEN to refreshToken))

class ZetaGuardRefreshTokenProviderFactory : RefreshTokenProviderFactory {
  override fun create(session: KeycloakSession): RefreshTokenProvider = ZetaGuardRefreshTokenProvider(session)

  override fun getId() = REFRESH_TOKEN_PROVIDER_ID

  override fun order() = 20 // Higher than default or OID4VCIRefreshTokenProviderFactory

  override fun init(config: Config.Scope) {
    // No-op
  }

  override fun postInit(factory: KeycloakSessionFactory) {
    // No-op
  }

  override fun close() {
    // No-op
  }
}

/** Marks initial issuance of a refresh token as rotation within a refresh token grant */
internal const val ATTRIBUTE_REFRESH_TOKEN_ROTATION = "zetaguard.refresh.rotation"

class ZetaGuardRefreshToken @JsonCreator constructor(@JacksonInject(REFRESH_TOKEN) token: RefreshToken) : RefreshToken(token, token.confirmation, token.provider) {
  /**
   * See https://ey-fp-dev.atlassian.net/browse/ZETAP-959
   *
   * Override default value INTERNAL, causing the refresh token to be signed with the hard-coded "HS512" algorithm. Effectively, this makes the
   * algorithm configurable via the client's ID token configuration parameter
   * [org.keycloak.protocol.oidc.OIDCConfigAttributes.ID_TOKEN_SIGNED_RESPONSE_ALG].
   */
  override fun getCategory(): TokenCategory = TokenCategory.ID
}

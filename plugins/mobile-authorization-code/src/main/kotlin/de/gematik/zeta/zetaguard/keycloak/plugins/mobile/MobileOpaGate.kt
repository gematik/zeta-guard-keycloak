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
package de.gematik.zeta.zetaguard.keycloak.plugins.mobile

import de.gematik.zeta.zetaguard.keycloak.client_assertion.PROPERTY_PLATFORM
import de.gematik.zeta.zetaguard.keycloak.client_assertion.PROPERTY_PRODUCT_ID
import de.gematik.zeta.zetaguard.keycloak.client_assertion.PROPERTY_PRODUCT_VERSION
import de.gematik.zeta.zetaguard.keycloak.client_assertion.PostureType
import de.gematik.zeta.zetaguard.keycloak.commons.JsonUtil.toJSON
import de.gematik.zeta.zetaguard.keycloak.commons.Platform
import de.gematik.zeta.zetaguard.keycloak.commons.opa.OpaDeviceInfo
import de.gematik.zeta.zetaguard.keycloak.commons.opa.OpaSessionContext
import de.gematik.zeta.zetaguard.keycloak.commons.opa.opaTtlDurations
import de.gematik.zeta.zetaguard.keycloak.commons.orElseUnknown
import de.gematik.zeta.zetaguard.keycloak.commons.server.ATTRIBUTE_MOBILEUSER_ACR
import de.gematik.zeta.zetaguard.keycloak.commons.server.ATTRIBUTE_MOBILEUSER_AMR
import de.gematik.zeta.zetaguard.keycloak.commons.server.ATTRIBUTE_MOBILEUSER_BIRTHDATE
import de.gematik.zeta.zetaguard.keycloak.commons.server.ATTRIBUTE_MOBILEUSER_DISPLAY_NAME
import de.gematik.zeta.zetaguard.keycloak.commons.server.ATTRIBUTE_MOBILEUSER_KVNR
import de.gematik.zeta.zetaguard.keycloak.commons.server.ATTRIBUTE_MOBILEUSER_ORGANIZATION
import de.gematik.zeta.zetaguard.keycloak.commons.server.ATTRIBUTE_MOBILEUSER_PROFESSION_OID
import de.gematik.zeta.zetaguard.keycloak.commons.server.ATTRIBUTE_MOBILE_OPA_CONTEXT
import de.gematik.zeta.zetaguard.keycloak.commons.server.KeycloakError
import de.gematik.zeta.zetaguard.keycloak.commons.server.OPA_HTTP_CLIENT_ID
import de.gematik.zeta.zetaguard.keycloak.commons.server.clientIP
import de.gematik.zeta.zetaguard.keycloak.commons.server.lookupHttpClient
import de.gematik.zeta.zetaguard.keycloak.commons.server.permitMobileIssuance
import de.gematik.zeta.zetaguard.keycloak.plugins.clientregistration.model.ZF_0263_DEVICE_INFO
import de.gematik.zeta.zetaguard.keycloak.plugins.clientregistration.model.ZetaGuardClientData
import de.gematik.zeta.zetaguard.keycloak.plugins.opa.OPAConfig
import de.gematik.zeta.zetaguard.keycloak.plugins.opa.OpaGateEnforcer
import de.gematik.zeta.zetaguard.keycloak.plugins.opa.OpaGateInput
import de.gematik.zeta.zetaguard.keycloak.plugins.toCorsException
import jakarta.ws.rs.core.MultivaluedMap
import jakarta.ws.rs.core.Response
import java.time.ZoneId
import org.keycloak.OAuth2Constants
import org.keycloak.OAuthErrorException.UNSUPPORTED_GRANT_TYPE
import org.keycloak.events.EventBuilder
import org.keycloak.models.AuthenticatedClientSessionModel
import org.keycloak.models.ClientModel
import org.keycloak.models.KeycloakSession
import org.keycloak.models.UserSessionModel
import org.keycloak.services.cors.Cors

class MobileOpaGate(private val opaConfig: OPAConfig) {
  data class Request(
      val session: KeycloakSession,
      val client: ClientModel,
      val userSession: UserSessionModel,
      val grantType: String,
      val scopes: List<String>,
      val audiences: List<String>?,
      val clientData: ZetaGuardClientData,
      val cors: Cors,
      val event: EventBuilder,
  )

  fun enforce(request: Request) {
    val input = buildInput(request)

    when (val outcome = OpaGateEnforcer.enforce(request.session.lookupHttpClient(OPA_HTTP_CLIENT_ID), input, opaConfig)) {
      is OpaGateEnforcer.Outcome.Skip -> {
        val keycloakError = KeycloakError(UNSUPPORTED_GRANT_TYPE, "Unsupported grant type", Response.Status.BAD_REQUEST)

        throw keycloakError.toCorsException(request.cors, request.event)
      }

      is OpaGateEnforcer.Outcome.Allow -> {
        storeContext(request.userSession, input, outcome.accessTokenTtl, outcome.refreshTokenTtl)
        storeClientData(request, outcome.payload)
        request.session.permitMobileIssuance(request.client)
      }

      is OpaGateEnforcer.Outcome.Deny -> throw outcome.error.toCorsException(request.cors, request.event)
      is OpaGateEnforcer.Outcome.Error -> throw outcome.error.toCorsException(request.cors, request.event)
    }
  }

  /**
   * Persist the OPA Allow snapshot on the user session.
   *
   * Token issuance and refresh do not share in-memory state: `ZetaGuardAccessTokenMapper` later
   * reads the TTLs to set `exp`, and refresh rebuilds [OpaGateInput] from this note instead of
   * re-collecting client statement / KVNR / scopes from the original request.
   */
  private fun storeContext(userSession: UserSessionModel, input: OpaGateInput, accessTtl: Int?, refreshTtl: Int?) {
    val ttls = opaTtlDurations(accessTtl, refreshTtl) ?: return
    userSession.setNote(
        ATTRIBUTE_MOBILE_OPA_CONTEXT,
        OpaSessionContext(
            accessTokenTTL = ttls.first,
            refreshTokenTTL = ttls.second,
            scopes = input.scopes,
            audiences = input.audiences,
            clientId = input.clientId,
            clientPlatform = input.clientPlatform,
            clientRegistrationTimestamp = input.clientRegistrationTimestamp,
            postureType = input.postureType,
            clientProductID = input.clientProductID,
            clientProductVersion = input.clientProductVersion,
            authenticationMethodsReferences = input.authenticationMethodsReferences,
            authenticationContextClassReference = input.authenticationContextClassReference,
            userIdentifier = input.userIdentifier,
            userProfessionOid = input.userProfessionOid,
            userCommonName = input.userCommonName,
            userOrganizationName = input.userOrganizationName,
            userBirthdate = input.userBirthdate,
            deviceInfo = input.deviceInfo,
            attestationTimestamp = input.attestationTimestamp,
        ).toJSON(),
    )
  }

  /** Persist client data (A_26585-02) and the OPA input as session data (A_26586-01) */
  private fun storeClientData(request: Request, opaInput: String?) {
    request.clientData.updateFrom(request.client)
    opaInput?.let(request.clientData::storeSessionData)
  }

  private fun buildInput(request: Request): OpaGateInput {
    val kvnr = request.userSession.getNote(ATTRIBUTE_MOBILEUSER_KVNR)
    val clientPlatform = request.client.getAttribute(PROPERTY_PLATFORM)!!

    return OpaGateInput(
        clientId = request.client.id,
        clientPlatform = clientPlatform,
        clientProductID = request.client.getAttribute(PROPERTY_PRODUCT_ID)!!,
        clientProductVersion = request.client.getAttribute(PROPERTY_PRODUCT_VERSION)!!,
        clientRegistrationTimestamp = request.clientData.createdAt.atZone(ZoneId.systemDefault()).toEpochSecond(),
        grantType = request.grantType,
        scopes = request.scopes,
        authenticationMethodsReferences = splitSpaceSeparated(request.userSession.getNote(ATTRIBUTE_MOBILEUSER_AMR)),
        authenticationContextClassReference = request.userSession.getNote(ATTRIBUTE_MOBILEUSER_ACR),
        audiences = request.audiences,
        ipAddress = request.session.clientIP,
        previousIpAddress = request.clientData.clientIP.orElseUnknown(),
        // A_26973-03 id_token user-data mapping: identifier from »urn:telematik:claims:id«,
        userIdentifier = kvnr,
        // A_26973-03 professionOID from »urn:telematik:claims:profession«.
        userProfessionOid = request.userSession.getNote(ATTRIBUTE_MOBILEUSER_PROFESSION_OID),
        // A_26973-03 commonName from »urn:telematik:claims:display_name«.
        userCommonName = request.userSession.getNote(ATTRIBUTE_MOBILEUSER_DISPLAY_NAME),
        // organizationName from »urn:telematik:claims:organization«, birthdate (consent-dependent) from »birthdate«.
        userOrganizationName = request.userSession.getNote(ATTRIBUTE_MOBILEUSER_ORGANIZATION),
        userBirthdate = request.userSession.getNote(ATTRIBUTE_MOBILEUSER_BIRTHDATE),

        // Default values for backward compatibility
        postureType = clientPlatform.lowercase().toPostureType(),
        deviceInfo = ZF_0263_DEVICE_INFO,
        attestationTimestamp = System.currentTimeMillis()
    )
  }

  companion object {
    fun splitSpaceSeparated(value: String?): List<String> = value?.split(' ')?.filter { it.isNotBlank() }.orEmpty()

    /**
     * Two sources only — both are the scopes the client asked for at authorize, not the token-request body:
     * - `requested` — confirmed auth-code (`Issuance.Full`); Keycloak passes the authorize `scope` into
     *   `createTokenResponseBuilder`
     * - client-session note `SCOPE` — email-binding token exchange, when the current token only has the
     *   reduced binding scopes and the original authorize scope must be restored
     */
    fun scopesOf(requested: String?, clientSession: AuthenticatedClientSessionModel?): List<String> {
      val fromRequest = splitSpaceSeparated(requested)
      if (fromRequest.isNotEmpty()) return fromRequest
      return splitSpaceSeparated(clientSession?.getNote(OAuth2Constants.SCOPE))
    }

    /**
     * Audience from the client-session note written during email-binding issuance
     * (`persistRequestedAudience`). Used when exchanging the reduced binding token for a full token:
     * the original `audience` is no longer on the request.
     */
    fun audiencesOf(clientSession: AuthenticatedClientSessionModel): List<String>? =
        parseAudiences(clientSession.getNote(OAuth2Constants.AUDIENCE))

    /**
     * Two sources only:
     * - token-request body `audience` — confirmed auth-code (`Issuance.Full`)
     * - client-session note — email-binding token exchange, after the body param is gone
     */
    fun audiencesOf(formParams: MultivaluedMap<String, String>, clientSession: AuthenticatedClientSessionModel?): List<String>? =
        parseAudiences(formParams.getFirst(OAuth2Constants.AUDIENCE)) ?: clientSession?.let { audiencesOf(it) }

    private fun parseAudiences(raw: String?): List<String>? {
      if (raw.isNullOrBlank()) return null
      return raw.split(',', ' ').map { it.trim() }.filter { it.isNotBlank() }.ifEmpty { null }
    }
  }
}

private fun String.toPostureType(): String = when (this) {
  Platform.ANDROID.value -> PostureType.ANDROID.value
  Platform.APPLE.value -> PostureType.APPLE.value
  else -> PostureType.SOFTWARE.value
}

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
package de.gematik.zeta.zetaguard.keycloak.commons.server

import de.gematik.zeta.zetaguard.keycloak.commons.server.opentelemetry.ClientRegistrationAttributes
import de.gematik.zeta.zetaguard.keycloak.commons.server.opentelemetry.SecurityTelemetry
import de.gematik.zeta.zetaguard.keycloak.commons.server.opentelemetry.UserAttributes
import io.opentelemetry.api.common.AttributeKey
import io.opentelemetry.api.common.Attributes
import io.opentelemetry.api.logs.Severity

private val CLIENT_ID: AttributeKey<String> = AttributeKey.stringKey("auth.client_id")

@Deprecated("Use the OpenTelemetry event name of the security event instead; event_type will be removed in a future release")
private val EVENT_TYPE: AttributeKey<String> = AttributeKey.stringKey("event_type")

private val REASON: AttributeKey<String> = AttributeKey.stringKey("zeta-client.reason")

/** Instrumentation scope of the security event log records */
const val SECURITY_EVENT_SCOPE = "zetaguard.securityEvents"

/**
 * Logs security events. They are emitted as OpenTelemetry log records only and never appear in the console log.
 *
 * @see [SecurityTelemetry]
 * @see [https://gemspec.gematik.de/docs/gemSpec/gemSpec_ZETA/gemSpec_ZETA_V1.3.2/#A_25738]
 * @see [https://cheatsheetseries.owasp.org/cheatsheets/Logging_Vocabulary_Cheat_Sheet.html]
 */
object SecurityEventLogger {
  fun logEmailChanged(clientId: String) =
      emit(
          event = SecurityEvent.EMAIL_CHANGED,
          attributes =
              Attributes.of(
                  CLIENT_ID, clientId,
              ),
      )

  fun logClientRegistered(clientId: String) =
      emit(
          event = SecurityEvent.CLIENT_REGISTERED,
          attributes =
              Attributes.of(
                  CLIENT_ID, clientId,
              ),
      )

  /**
   * Logs failed client registration attempts.
   *
   * @see [https://gemspec.gematik.de/docs/gemSpec/gemSpec_ZETA/latest/#A_25484-03]
   */
  fun logClientRegistrationFail(clientId: String, reason: String, userRole: UserRole) =
      emit(
          event = SecurityEvent.CLIENT_REGISTRATION_FAILED,
          attributes =
              Attributes.of(
                  CLIENT_ID, clientId,
                  REASON, reason,
                  UserAttributes.ROLES, userRole.toLoggableString(),
              ),
      )

  /**
   * Logs the deletion of a client registration by ZETA Guard, e.g. the eviction of the
   * least-recently-used client after the maximum number of clients per user has been exceeded.
   *
   * @see [https://gemspec.gematik.de/docs/gemSpec/gemSpec_ZETA/latest/#A_25748-02]
   */
  fun logClientDeleted(clientId: String, reason: String) =
      emit(
          event = SecurityEvent.CLIENT_DELETED,
          attributes =
              Attributes.of(
                  CLIENT_ID, clientId,
                  REASON, reason,
              ),
      )

  fun logTokenExchanged(
      clientId: String,
      clientOsName: String,
      registrationResult: String,
      registrationTimestamp: Long,
  ) =
      emit(
          event = SecurityEvent.TOKEN_CREATED,
          attributes =
              Attributes.of(
                  CLIENT_ID, clientId,
                  ClientRegistrationAttributes.CLIENT_OS_NAME, clientOsName,
                  ClientRegistrationAttributes.DATETIME, registrationTimestamp,
                  ClientRegistrationAttributes.RESULT, registrationResult,
              ),
      )

  /**
   * Logs an invalid authorization code intended for a sectoral identity provider.
   *
   * @see [https://gemspec.gematik.de/docs/gemSpec/gemSpec_ZETA/latest/#A_25484-03]
   */
  fun logInvalidAuthorizationCode(reason: String) =
      emit(
          event = SecurityEvent.AUTHORIZATION_CODE_INVALID,
          attributes =
              Attributes.of(
                  REASON, reason,
              ),
      )

  /**
   * Emits a security [event] with its OpenTelemetry event name. Its event type is sent in the deprecated attribute
   * `event_type` (see [EVENT_TYPE]) and in the body, which follows the OWASP logging vocabulary: `<eventType>:<client id>`,
   * or just `<eventType>` without a client id. All events logged here have an event type.
   */
  @Suppress("DEPRECATION") // event_type is sent on purpose until its consumers have switched to the event name
  private fun emit(event: SecurityEvent, attributes: Attributes) {
    val eventType = checkNotNull(event.eventType) { "Security event »$event« has no event type" }

    SecurityTelemetry.emit(
        scope = SECURITY_EVENT_SCOPE,
        severity = Severity.INFO,
        body = listOfNotNull(eventType, attributes.get(CLIENT_ID)).joinToString(":"),
        attributes = attributes.toBuilder().put(EVENT_TYPE, eventType).build(),
        eventName = event.eventName,
    )
  }
}

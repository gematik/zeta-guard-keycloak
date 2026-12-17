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

import de.gematik.zeta.zetaguard.keycloak.commons.orElseUnknown
import de.gematik.zeta.zetaguard.keycloak.commons.server.CapecAttackMechanics.AUTHENTICATION_BYPASS
import de.gematik.zeta.zetaguard.keycloak.commons.server.opentelemetry.AttackDetectionAttributes
import de.gematik.zeta.zetaguard.keycloak.commons.server.opentelemetry.SecurityTelemetry
import de.gematik.zeta.zetaguard.keycloak.commons.server.opentelemetry.UserAttributes
import io.opentelemetry.api.common.Attributes
import io.opentelemetry.api.logs.Severity
import io.opentelemetry.semconv.ServerAttributes
import java.time.ZoneId
import org.keycloak.models.KeycloakSession

enum class CapecAttackMechanics(val id: Int, val attackName: String) {
  AUTHENTICATION_BYPASS(115, "Authentication Bypass"),
  FLOODING(125, "Flooding"),
}

const val ATTACK_TRACER = "zetaguard.attackDetection"

/**
 * Logs suspected attacks. They are emitted as OpenTelemetry log records only (instrumentation scope [ATTACK_TRACER]) and
 * never appear in the console log.
 *
 * @see [SecurityTelemetry]
 */
object AttackDetectionLogger {
  fun report(attack: CapecAttackMechanics, message: String, cause: Any?, clientIP: String, userRole: UserRole) = SecurityTelemetry.emit(
      scope = ATTACK_TRACER,
      severity = Severity.WARN,
      body = "Possible attack detected",
      attributes = Attributes.builder()
          .put(AttackDetectionAttributes.CAPEC_ID, attack.id.toLong())
          .put(AttackDetectionAttributes.CAPEC_NAME, attack.attackName)
          .put(AttackDetectionAttributes.DETAIL, message)
          .put(AttackDetectionAttributes.ORIGIN, cause?.toString() ?: "no details available")
          .put(AttackDetectionAttributes.CLIENT_IP, clientIP)
          .put(UserAttributes.ROLES, userRole.toLoggableString())
          .build(),
      eventName = SecurityEvent.ATTACK_DETECTED.eventName,
  )
}

fun KeycloakSession.reportAuthenticationBypassAttack(cause: Throwable, clientIP: String, userRole: UserRole = UserRole.Unbekannt) {
  val message = cause.message.orElseUnknown()
  val cause = cause.stackTrace.firstOrNull()

  AttackDetectionLogger.report(AUTHENTICATION_BYPASS, message, cause, clientIP, userRole)
  reportAttack(AUTHENTICATION_BYPASS, message, clientIP, userRole)
}

fun KeycloakSession.reportAuthenticationBypassAttack(cause: KeycloakError, clientIP: String, userRole: UserRole = UserRole.Unbekannt) {
  val message = cause.errorDescription

  AttackDetectionLogger.report(AUTHENTICATION_BYPASS, message, cause, clientIP, userRole)
  reportAttack(AUTHENTICATION_BYPASS, message, clientIP, userRole)
}

/** A client exceeded its request rate limit, see CAPEC-125. */
fun KeycloakSession.reportFloodingAttack(message: String, clientIP: String, userRole: UserRole = UserRole.Unbekannt) {
  AttackDetectionLogger.report(CapecAttackMechanics.FLOODING, message, null, clientIP, userRole)
  reportAttack(CapecAttackMechanics.FLOODING, message, clientIP, userRole)
}

private fun KeycloakSession.reportAttack(attack: CapecAttackMechanics, message: String, clientIP: String, userRole: UserRole) {
  val span = getTracer(ATTACK_TRACER)
      .spanBuilder(attack.name)
      .setAttribute(AttackDetectionAttributes.CAPEC_NAME, attack.attackName)
      .setAttribute(AttackDetectionAttributes.CAPEC_ID, attack.id.toLong())
      .setAttribute(AttackDetectionAttributes.DETAIL, message)
      .setAttribute(AttackDetectionAttributes.ORIGIN, "no details available")
      .setAttribute(AttackDetectionAttributes.CLIENT_IP, clientIP)
      .setAttribute(ServerAttributes.SERVER_ADDRESS, serverHost)
      .setAttribute(UserAttributes.ROLES, userRole.toLoggableString())
      .startSpan()
      .addEvent(attack.attackName, currentTime().atZone(ZoneId.systemDefault()).toInstant())

  span.end()
}

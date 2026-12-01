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
package de.gematik.zeta.zetaguard.keycloak.commons.server.opentelemetry

import de.gematik.zeta.zetaguard.keycloak.commons.server.ATTACK_TRACER
import de.gematik.zeta.zetaguard.keycloak.commons.server.AttackDetectionLogger
import de.gematik.zeta.zetaguard.keycloak.commons.server.CapecAttackMechanics.AUTHENTICATION_BYPASS
import de.gematik.zeta.zetaguard.keycloak.commons.server.SECURITY_EVENT_SCOPE
import de.gematik.zeta.zetaguard.keycloak.commons.server.SecurityEvent
import de.gematik.zeta.zetaguard.keycloak.commons.server.SecurityEventLogger
import de.gematik.zeta.zetaguard.keycloak.commons.server.UserRole
import io.kotest.assertions.throwables.shouldNotThrowAny
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.collections.shouldContain
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.maps.shouldContainExactly
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldNotContain
import io.opentelemetry.api.OpenTelemetry
import io.opentelemetry.api.common.Attributes
import io.opentelemetry.api.logs.LoggerProvider
import io.opentelemetry.api.logs.Severity
import io.opentelemetry.api.trace.TracerProvider
import io.opentelemetry.context.propagation.ContextPropagators
import io.opentelemetry.sdk.OpenTelemetrySdk
import io.opentelemetry.sdk.logs.LogRecordProcessor
import io.opentelemetry.sdk.logs.SdkLoggerProvider
import io.opentelemetry.sdk.logs.data.LogRecordData
import java.util.concurrent.CopyOnWriteArrayList
import java.util.logging.Handler
import java.util.logging.LogRecord
import java.util.logging.Logger

class SecurityTelemetryTest : FunSpec({
  val otelRecords = CopyOnWriteArrayList<LogRecordData>()
  val consoleRecords = CopyOnWriteArrayList<LogRecord>()

  val otelProcessor = LogRecordProcessor { _, logRecord -> otelRecords += logRecord.toLogRecordData() }
  val consoleHandler = object : Handler() {
    override fun publish(record: LogRecord) {
      consoleRecords += record
    }

    override fun flush() = Unit
    override fun close() = Unit
  }
  val openTelemetry = OpenTelemetrySdk.builder()
      .setLoggerProvider(SdkLoggerProvider.builder().addLogRecordProcessor(otelProcessor).build())
      .build()

  beforeSpec {
    SecurityTelemetry.use(openTelemetry)
    Logger.getLogger("").addHandler(consoleHandler)
  }

  afterSpec {
    Logger.getLogger("").removeHandler(consoleHandler)
    SecurityTelemetry.use(null)
    openTelemetry.close()
  }

  val defaultTelemetryLogsEnabled = SecurityTelemetry.telemetryLogsEnabled
  val defaultLookup = SecurityTelemetry.lookup

  fun securityTelemetryWarnings() = consoleRecords.filter { it.loggerName == SecurityTelemetry::class.java.name }

  beforeTest {
    otelRecords.clear()
    consoleRecords.clear()
  }

  afterTest {
    SecurityTelemetry.telemetryLogsEnabled = defaultTelemetryLogsEnabled
    SecurityTelemetry.lookup = defaultLookup
    SecurityTelemetry.use(openTelemetry)
  }

  test("sanity check: JBoss logging reaches the captured console handler") {
    org.jboss.logging.Logger.getLogger(SecurityEventLogger::class.java).info("canary")

    consoleRecords.map { it.message } shouldContain "canary"
  }

  test("security events are emitted as OpenTelemetry log records, not via the log manager") {
    SecurityEventLogger.logClientRegistrationFail("client-1", "too_many_clients_registered", UserRole.Leistungserbringer)

    otelRecords shouldHaveSize 1
    with(otelRecords.single()) {
      instrumentationScopeInfo.name shouldBe SECURITY_EVENT_SCOPE
      eventName shouldBe "zeta.authn.client_registration_failed"
      severity shouldBe Severity.INFO
      severityText shouldBe "INFO"
      bodyValue?.asString() shouldBe "authn_client_registration_fail:client-1"
      attributes.toMap() shouldContainExactly mapOf(
          "auth.client_id" to "client-1",
          "event_type" to "authn_client_registration_fail",
          "zeta-client.reason" to "too_many_clients_registered",
          "user.roles" to "Leistungserbringer",
      )
    }
    consoleRecords.shouldBeEmpty()
  }

  test("token exchange events carry the registration timestamp as a number") {
    SecurityEventLogger.logTokenExchanged("client-2", "android", "VALID", 1784561340L)

    otelRecords.single().eventName shouldBe "zeta.authn.token_created"
    otelRecords.single().attributes.toMap() shouldContainExactly mapOf(
        "auth.client_id" to "client-2",
        "event_type" to "authn_token_created",
        "client_registration.datetime" to 1784561340L,
        "client_registration.client.os.name" to "android",
        "client_registration.result" to "VALID",
    )
    consoleRecords.shouldBeEmpty()
  }

  test("the body of security events without a client id is the event type") {
    SecurityEventLogger.logInvalidAuthorizationCode("code expired")

    with(otelRecords.single()) {
      eventName shouldBe "zeta.authn.authorization_code_invalid"
      bodyValue?.asString() shouldBe "authn_authorization_code_invalid"
      attributes.toMap() shouldContainExactly mapOf(
          "event_type" to "authn_authorization_code_invalid",
          "zeta-client.reason" to "code expired",
      )
    }
  }

  test("attack detection events are emitted as OpenTelemetry log records, not via the log manager") {
    AttackDetectionLogger.report(AUTHENTICATION_BYPASS, "Expected audience not available in the token", null, "127.0.0.1", UserRole.Unbekannt)

    otelRecords shouldHaveSize 1
    with(otelRecords.single()) {
      instrumentationScopeInfo.name shouldBe ATTACK_TRACER
      eventName shouldBe SecurityEvent.ATTACK_DETECTED.eventName
      severity shouldBe Severity.WARN
      bodyValue?.asString() shouldBe "Possible attack detected"
      attributes.toMap() shouldContainExactly mapOf(
          "attackDetection.capecId" to 115L,
          "attackDetection.capecName" to "Authentication Bypass",
          "attackDetection.detail" to "Expected audience not available in the token",
          "attackDetection.origin" to "no details available",
          "attackDetection.clientIP" to "127.0.0.1",
          "user.roles" to "Unbekannt",
      )
    }
    consoleRecords.shouldBeEmpty()
  }

  test("with telemetry logs disabled the events are discarded and a warning is logged once") {
    SecurityTelemetry.telemetryLogsEnabled = { false }
    SecurityTelemetry.lookup = { openTelemetry }
    SecurityTelemetry.use(null)

    SecurityTelemetry.initialize()
    SecurityEventLogger.logClientDeleted("client-3", "expired")
    SecurityEventLogger.logClientDeleted("client-4", "expired")

    otelRecords.shouldBeEmpty()
    securityTelemetryWarnings() shouldHaveSize 1
  }

  test("an unavailable OpenTelemetry is looked up once, logged once and does not fail the caller") {
    var lookups = 0
    SecurityTelemetry.telemetryLogsEnabled = { true }
    SecurityTelemetry.lookup = { lookups++; error("CDI is not available") }
    SecurityTelemetry.use(null)

    shouldNotThrowAny {
      SecurityEventLogger.logClientDeleted("client-3", "expired")
      SecurityEventLogger.logClientDeleted("client-4", "expired")
    }

    lookups shouldBe 1
    securityTelemetryWarnings() shouldHaveSize 1
  }

  test("a failing OpenTelemetry SDK does not fail the caller and does not leak the event to the console") {
    SecurityTelemetry.use(object : OpenTelemetry {
      override fun getTracerProvider(): TracerProvider = TracerProvider.noop()
      override fun getPropagators(): ContextPropagators = ContextPropagators.noop()
      override fun getLogsBridge(): LoggerProvider = throw IllegalStateException("broken SDK")
    })

    shouldNotThrowAny {
      SecurityEventLogger.logClientDeleted("client-3", "expired")
      AttackDetectionLogger.report(AUTHENTICATION_BYPASS, "detail", null, "127.0.0.1", UserRole.Unbekannt)
    }

    securityTelemetryWarnings().map { it.message }.single() shouldBe "Security events could not be emitted: »broken SDK«"
    consoleRecords.map { it.message }.forEach { it shouldNotContain "client-3" }
  }
})

/** The attributes keyed by their names, so map matchers can be used */
private fun Attributes.toMap(): Map<String, Any> = asMap().mapKeys { (key, _) -> key.key }

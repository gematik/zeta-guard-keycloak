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

import arrow.core.Either
import arrow.core.getOrElse
import io.opentelemetry.api.OpenTelemetry
import io.opentelemetry.api.common.Attributes
import io.opentelemetry.api.logs.Severity
import jakarta.enterprise.inject.spi.CDI
import java.time.Instant
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import org.jboss.logging.Logger
import org.keycloak.common.Profile
import org.keycloak.config.TelemetryOptions
import org.keycloak.quarkus.runtime.configuration.Configuration
import io.opentelemetry.api.logs.Logger as OtelLogger

/**
 * Emits security events as OpenTelemetry log records through the OpenTelemetry Logs API.
 *
 * The records bypass the JBoss log manager entirely, so they never appear in the console (or any other) log handler visible
 * to operations, but are exported via OTLP by Keycloak's OpenTelemetry SDK. This requires the feature `opentelemetry-logs`
 * and telemetry logs to be enabled (`KC_TELEMETRY_LOGS_ENABLED=true`); otherwise the events are discarded and a warning is
 * logged once, at startup (see [initialize]). `KC_LOG_LEVEL` and `KC_TELEMETRY_LOGS_LEVEL` do not affect these records.
 */
object SecurityTelemetry {
  private val logger = Logger.getLogger(SecurityTelemetry::class.java)
  private val emitFailureReported = AtomicBoolean(false)

  /** Whether Keycloak exports logs via OTLP; replaceable for tests */
  internal var telemetryLogsEnabled: () -> Boolean = {
    Profile.isFeatureEnabled(Profile.Feature.OPENTELEMETRY_LOGS) && Configuration.isTrue(TelemetryOptions.TELEMETRY_LOGS_ENABLED)
  }

  /** Looks up Keycloak's OpenTelemetry instance, like Keycloak's OTelTracingProviderFactory does; replaceable for tests */
  internal var lookup: () -> OpenTelemetry = { CDI.current().select(OpenTelemetry::class.java).get() }

  @Volatile
  private var loggers: ScopedLoggers? = null

  /**
   * Resolves the OpenTelemetry instance and checks the configuration, so a missing prerequisite is reported at startup
   * rather than with the first security event. Call it from a provider factory's `postInit`.
   */
  fun initialize() {
    scopedLoggers()
  }

  /**
   * Emits a log record. Failures are logged once and never propagate, so telemetry cannot break the calling flow.
   *
   * @param scope the instrumentation scope name, used by the telemetry gateway to route security events
   * @param severity the severity
   * @param body the log message
   * @param attributes the attributes of the security event
   * @param eventName the OpenTelemetry event name, which makes the log record an event
   */
  fun emit(scope: String, severity: Severity, body: String, attributes: Attributes, eventName: String? = null) {
    Either.catch {
      scopedLoggers()[scope]
          .logRecordBuilder()
          .apply { eventName?.let(::setEventName) }
          .setTimestamp(Instant.now())
          .setSeverity(severity)
          .setSeverityText(severity.name)
          .setBody(body)
          .setAllAttributes(attributes)
          .emit()
    }.onLeft {
      // Only the failure is logged, never the event itself: it must not show up in the console log
      if (emitFailureReported.compareAndSet(false, true)) {
        logger.warn("Security events could not be emitted: »${it.message}«")
      }
    }
  }

  /** Uses [openTelemetry] instead of the lookup, `null` restores the lookup on the next event. Meant for tests only. */
  internal fun use(openTelemetry: OpenTelemetry?) {
    loggers = openTelemetry?.let(::ScopedLoggers)
    emitFailureReported.set(false)
  }

  // Resolved once, a failure included: an unavailable OpenTelemetry stays unavailable, retrying would only cost each event
  private fun scopedLoggers(): ScopedLoggers =
      loggers ?: synchronized(this) { loggers ?: ScopedLoggers(resolve()).also { loggers = it } }

  private fun resolve(): OpenTelemetry =
      Either.catch {
        if (telemetryLogsEnabled()) {
          lookup()
        } else {
          logger.warn("Telemetry logs are disabled (feature opentelemetry-logs, KC_TELEMETRY_LOGS_ENABLED), security events are discarded")
          OpenTelemetry.noop()
        }
      }.getOrElse {
        logger.warn("OpenTelemetry is not available, security events are discarded: »${it.message}«")
        OpenTelemetry.noop()
      }

  /** The OpenTelemetry loggers per instrumentation scope */
  private class ScopedLoggers(private val openTelemetry: OpenTelemetry) {
    private val loggers = ConcurrentHashMap<String, OtelLogger>()

    operator fun get(scope: String): OtelLogger = loggers.computeIfAbsent(scope) { openTelemetry.logsBridge.get(it) }
  }
}

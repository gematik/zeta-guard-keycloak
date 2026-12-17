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
package de.gematik.zeta.zetaguard.keycloak.plugins.ratelimit

import arrow.core.Either
import arrow.core.raise.either
import arrow.core.raise.ensure
import arrow.core.raise.ensureNotNull
import de.gematik.zeta.zetaguard.keycloak.commons.orElseUnknown
import de.gematik.zeta.zetaguard.keycloak.commons.server.CLIENT_RATE_LIMIT_PROVIDER_ID
import de.gematik.zeta.zetaguard.keycloak.commons.server.EMAIL_RATE_LIMIT_PROVIDER_ID
import de.gematik.zeta.zetaguard.keycloak.commons.server.KeycloakError
import de.gematik.zeta.zetaguard.keycloak.commons.server.RATE_LIMIT_SPI_NAME
import de.gematik.zeta.zetaguard.keycloak.commons.server.clientIP
import de.gematik.zeta.zetaguard.keycloak.commons.server.logger
import de.gematik.zeta.zetaguard.keycloak.commons.server.reportFloodingAttack
import de.gematik.zeta.zetaguard.keycloak.plugins.ZetaError
import de.gematik.zeta.zetaguard.keycloak.plugins.createRetryAfterHeader
import jakarta.ws.rs.core.Response.Status.INTERNAL_SERVER_ERROR
import jakarta.ws.rs.core.Response.Status.TOO_MANY_REQUESTS
import org.keycloak.Config
import org.keycloak.OAuthErrorException.SERVER_ERROR
import org.keycloak.models.KeycloakSession
import org.keycloak.models.KeycloakSessionFactory
import org.keycloak.models.SingleUseObjectProvider
import org.keycloak.provider.Provider
import org.keycloak.provider.ProviderFactory
import org.keycloak.provider.Spi

/** SPI option: requests a client is granted per window and service. */
const val CONFIG_RATE_LIMIT_MAX_REQUESTS = "max-requests"

/** SPI option: length of the sliding window in seconds. */
const val CONFIG_RATE_LIMIT_WINDOW_SECONDS = "window-seconds"

/**
 * SPI giving every 𝛇-Guard plugin [RateLimitService]s. Several implementations may be registered, each selected by its provider id via
 * `session.getProvider(RateLimitService::class.java, providerId)`, e.g. [CLIENT_RATE_LIMIT_PROVIDER_ID].
 */
class RateLimitSpi : Spi {
  override fun isInternal() = false

  override fun getName() = RATE_LIMIT_SPI_NAME

  override fun getProviderClass() = RateLimitService::class.java

  override fun getProviderFactoryClass() = RateLimitServiceFactory::class.java
}

/** Grants a subject (e.g. a client) at most [maxRequests] requests per [windowSeconds] for a service. */
open class RateLimitService(
    session: KeycloakSession,
    /** Requests a subject is granted per window and service. */
    val maxRequests: Int,
    /** Length of the window in seconds. */
    val windowSeconds: Long,
    /** Prefix for storing key. */
    private val storeId: String
) : Provider {
  private val store: SingleUseObjectProvider = session.singleUseObjects()

  fun tryAcquire(subject: String, service: String) =
      (0 until maxRequests).any { slot -> store.putIfAbsent(key(subject, service, slot), windowSeconds) }

  fun remainingRequests(subject: String, service: String) =
      (0 until maxRequests).count { slot -> !store.contains(key(subject, service, slot)) }

  /** How [subject] is stored and reported, e.g. a hash instead of personal data. */
  open fun subjectId(subject: String) = subject

  // The length prefix keeps the key unambiguous, whatever characters service and client id contain
  private fun key(subject: String, service: String, slot: Int) = "$storeId:${service.length}:$service:${subjectId(subject)}:$slot"

  override fun close() {
    // No-op
  }
}

/**
 * Base of [RateLimitService] factories: reads the limits from the SPI options [CONFIG_RATE_LIMIT_MAX_REQUESTS] and
 * [CONFIG_RATE_LIMIT_WINDOW_SECONDS], by default [defaultMaxRequests] requests per [defaultWindowSeconds] seconds.
 */
abstract class RateLimitServiceFactory(private val defaultMaxRequests: Int, private val defaultWindowSeconds: Long) :
  ProviderFactory<RateLimitService> {
  internal var maxRequests = defaultMaxRequests
    private set

  internal var windowSeconds = defaultWindowSeconds
    private set

  override fun init(config: Config.Scope) {
    maxRequests = config.getInt(CONFIG_RATE_LIMIT_MAX_REQUESTS, defaultMaxRequests)
    windowSeconds = config.getLong(CONFIG_RATE_LIMIT_WINDOW_SECONDS, defaultWindowSeconds)

    require(maxRequests > 0) { "»$CONFIG_RATE_LIMIT_MAX_REQUESTS« must be positive, but is »$maxRequests«" }
    require(windowSeconds > 0) { "»$CONFIG_RATE_LIMIT_WINDOW_SECONDS« must be positive, but is »$windowSeconds«" }

    logger.info("🛠️ »$id« rate limit: $maxRequests requests per $windowSeconds seconds")
  }

  override fun postInit(factory: KeycloakSessionFactory) {
    // No-op
  }

  override fun close() {
    // No-op
  }
}

/**
 * Consumes one request of [subject] for [service] from the [RateLimitService] with id [providerId]. If the subject exceeded its limit, a
 * flooding attack (CAPEC-125) is reported and the request is denied with HTTP 429.
 */
fun KeycloakSession.checkRateLimit(providerId: String, subject: String, service: String): Either<KeycloakError, Unit> = either {
  val rateLimitService = ensureNotNull(getProvider(RateLimitService::class.java, providerId)) {
    KeycloakError(SERVER_ERROR, "Rate limit provider »$providerId« is not available", INTERNAL_SERVER_ERROR.statusCode)
  }

  ensure(rateLimitService.tryAcquire(subject, service)) {
    reportFloodingAttack(
        "»${rateLimitService.subjectId(subject)}« exceeded the rate limit »$providerId« of »${rateLimitService.maxRequests}« requests per »${rateLimitService.windowSeconds}« seconds for »$service«",
        clientIP.orElseUnknown(),
    )

    KeycloakError(
        ZetaError.ERROR_TOO_MANY_REQUESTS, "Too many requests, try again later",
        TOO_MANY_REQUESTS.statusCode, createRetryAfterHeader(rateLimitService.windowSeconds)
    )
  }
}

/** Consumes one request of [clientId] for [service] from the client rate limit ([CLIENT_RATE_LIMIT_PROVIDER_ID]), see [checkRateLimit]. */
fun KeycloakSession.checkClientRateLimit(clientId: String, service: String) = checkRateLimit(CLIENT_RATE_LIMIT_PROVIDER_ID, clientId, service)

/** Consumes one request of [email] for [service] from the e-mail rate limit ([EMAIL_RATE_LIMIT_PROVIDER_ID]), see [checkRateLimit]. */
fun KeycloakSession.checkEmailRateLimit(email: String, service: String) = checkRateLimit(EMAIL_RATE_LIMIT_PROVIDER_ID, email, service)

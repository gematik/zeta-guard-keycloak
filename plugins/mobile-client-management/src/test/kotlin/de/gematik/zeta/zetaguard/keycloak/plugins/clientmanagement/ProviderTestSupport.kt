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
@file:Suppress("unused")

package de.gematik.zeta.zetaguard.keycloak.plugins.clientmanagement

import de.gematik.zeta.zetaguard.keycloak.commons.server.CLIENT_RATE_LIMIT_PROVIDER_ID
import de.gematik.zeta.zetaguard.keycloak.commons.server.EMAIL_RATE_LIMIT_PROVIDER_ID
import de.gematik.zeta.zetaguard.keycloak.plugins.email.EmailOTPService
import de.gematik.zeta.zetaguard.keycloak.plugins.ratelimit.RateLimitService
import io.mockk.every
import io.mockk.mockk
import org.keycloak.models.KeycloakSession

/** File class of the attack detection extension functions, e.g. `reportFloodingAttack`, for `mockkStatic`. */
internal const val ATTACK_DETECTION_LOGGER = "de.gematik.zeta.zetaguard.keycloak.commons.server.AttackDetectionLoggerKt"

/** The session's client rate limit grants (or, with [granted] `false`, denies) every request; its e-mail rate limit grants every request. */
internal fun KeycloakSession.stubClientRateLimit(granted: Boolean = true): RateLimitService {
  stubRateLimit(EMAIL_RATE_LIMIT_PROVIDER_ID, true)

  return stubRateLimit(CLIENT_RATE_LIMIT_PROVIDER_ID, granted)
}

/** The session's e-mail rate limit grants (or, with [granted] `false`, denies) every request; its client rate limit grants every request. */
internal fun KeycloakSession.stubEmailRateLimit(granted: Boolean = true): RateLimitService {
  stubRateLimit(CLIENT_RATE_LIMIT_PROVIDER_ID, true)

  return stubRateLimit(EMAIL_RATE_LIMIT_PROVIDER_ID, granted)
}

/** The session's [RateLimitService] [providerId] grants (or, with [granted] `false`, denies) every request. */
internal fun KeycloakSession.stubRateLimit(providerId: String, granted: Boolean = true): RateLimitService {
  val session = this
  val rateLimit =
      mockk<RateLimitService> {
        every { tryAcquire(any(), any()) } returns granted
        every { subjectId(any()) } answers { firstArg() }
        every { maxRequests } returns 5
        every { windowSeconds } returns 3600L
      }

  every { session.getProvider(RateLimitService::class.java, providerId) } returns rateLimit

  return rateLimit
}

/** The session's [EmailOTPService], by default a relaxed mock. */
internal fun KeycloakSession.stubEmailOTPService(service: EmailOTPService = mockk(relaxed = true)): EmailOTPService {
  val session = this
  every { session.getProvider(EmailOTPService::class.java) } returns service

  return service
}

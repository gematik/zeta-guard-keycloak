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

import de.gematik.zeta.zetaguard.keycloak.commons.server.CLIENT_RATE_LIMIT_PROVIDER_ID
import org.keycloak.models.KeycloakSession

const val CLIENT_RATE_LIMIT_MAX_REQUESTS = 5
const val CLIENT_RATE_LIMIT_WINDOW_SECONDS = 3600L

/** Key prefix in Keycloak's single-use object store. */
const val CLIENT_RATE_LIMIT_STORE_ID = "client-rate-limit"

/** Service: requests that issue and mail an e-mail OTP (token endpoint, `bind-email`, `identity/email` and their `resend`). */
const val RATE_LIMIT_SERVICE_EMAIL_OTP = "email-otp"

/** Service: requests that verify an e-mail OTP (`bind-email/verify`, `identity/email/verify`). */
const val RATE_LIMIT_SERVICE_EMAIL_OTP_VERIFY = "email-otp-verify"

/**
 * [RateLimitService] granting a client at most [maxRequests] requests per [windowSeconds] for a service, e.g. 5 requests per hour.
 *
 * The window is sliding: every granted request occupies one of [maxRequests] slots in Keycloak's single-use object store
 * for [windowSeconds]. A slot is taken with `putIfAbsent`, which is atomic cluster-wide, so concurrent requests (on
 * the same or different nodes) can never be granted more than [maxRequests] requests within any period of [windowSeconds].
 */
class ClientRateLimitService(session: KeycloakSession, maxRequests: Int, windowSeconds: Long) :
  RateLimitService(session, maxRequests, windowSeconds, CLIENT_RATE_LIMIT_STORE_ID)

/**
 * Creates [ClientRateLimitService]s with the limits configured via the SPI options [CONFIG_RATE_LIMIT_MAX_REQUESTS]
 * and [CONFIG_RATE_LIMIT_WINDOW_SECONDS], by default [CLIENT_RATE_LIMIT_MAX_REQUESTS] requests per
 * [CLIENT_RATE_LIMIT_WINDOW_SECONDS] seconds.
 */
open class ClientRateLimitServiceFactory : RateLimitServiceFactory(CLIENT_RATE_LIMIT_MAX_REQUESTS, CLIENT_RATE_LIMIT_WINDOW_SECONDS) {
  override fun create(session: KeycloakSession) = ClientRateLimitService(session, maxRequests, windowSeconds)

  override fun getId() = CLIENT_RATE_LIMIT_PROVIDER_ID
}

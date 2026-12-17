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

import de.gematik.zeta.zetaguard.keycloak.commons.server.EMAIL_RATE_LIMIT_PROVIDER_ID
import de.gematik.zeta.zetaguard.keycloak.plugins.email.emailFingerprint
import org.keycloak.models.KeycloakSession

const val EMAIL_RATE_LIMIT_MAX_REQUESTS = 10
const val EMAIL_RATE_LIMIT_WINDOW_SECONDS = 3600L

/** Key prefix in Keycloak's single-use object store. */
const val EMAIL_RATE_LIMIT_STORE_ID = "email-rate-limit"

const val EMAIL_RATE_LIMIT = EMAIL_RATE_LIMIT_STORE_ID

/**
 * [RateLimitService] granting an e-mail address at most [maxRequests] requests per [windowSeconds] for a service, e.g. 10 requests per
 * hour, whichever client sends them. The subject is the e-mail address; it is counted case-insensitively and without surrounding
 * whitespace, and only its hash is stored and reported.
 */
class EmailRateLimitService(session: KeycloakSession, maxRequests: Int, windowSeconds: Long) :
    RateLimitService(session, maxRequests, windowSeconds, EMAIL_RATE_LIMIT) {
  override fun subjectId(subject: String) = subject.emailFingerprint()
}

/**
 * Creates [EmailRateLimitService]s with the limits configured via the SPI options [CONFIG_RATE_LIMIT_MAX_REQUESTS]
 * and [CONFIG_RATE_LIMIT_WINDOW_SECONDS], by default [EMAIL_RATE_LIMIT_MAX_REQUESTS] requests per
 * [EMAIL_RATE_LIMIT_WINDOW_SECONDS] seconds.
 */
open class EmailRateLimitServiceFactory : RateLimitServiceFactory(EMAIL_RATE_LIMIT_MAX_REQUESTS, EMAIL_RATE_LIMIT_WINDOW_SECONDS) {
  override fun create(session: KeycloakSession) = EmailRateLimitService(session, maxRequests, windowSeconds)

  override fun getId() = EMAIL_RATE_LIMIT_PROVIDER_ID
}

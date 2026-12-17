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
package de.gematik.zeta.zetaguard.keycloak.plugins

import de.gematik.zeta.zetaguard.keycloak.commons.server.KeycloakError
import de.gematik.zeta.zetaguard.keycloak.commons.server.ProblemCode
import de.gematik.zeta.zetaguard.keycloak.commons.server.RETRY_AFTER_SECONDS
import de.gematik.zeta.zetaguard.keycloak.commons.server.createRFC9457Response
import jakarta.ws.rs.core.Response
import org.keycloak.models.UserModel
import org.keycloak.models.cache.CachedUserModel

// See [org.keycloak.models.cache.infinispan.UserAdapter]: Changes will not be persisted without direct access
fun UserModel.toWritableUser(): UserModel = if (this is CachedUserModel) delegateForUpdate else this

/**
 * The e-mail change endpoints answer problem+json like the client endpoints; the registration endpoints (`bind-email`, its
 * `resend` and `verify`) keep their `{status}` body, which the SDK already parses. Error ids of the shared OTP mechanics are
 * mapped to problem codes here.
 */
fun KeycloakError.toRFC9457Response(): Response = createRFC9457Response(status, toProblemCode(), errorDescription ?: error, responseHeaders = responseHeaders)

fun createRetryAfterHeader(period: Long = RETRY_AFTER_SECONDS) = mapOf("Retry-After" to period.toString())

private fun KeycloakError.toProblemCode(): ProblemCode = when (error) {
  ZetaError.UNAUTHORIZED -> ProblemCode.UNAUTHORIZED
  ZetaError.INVALID_OTP -> ProblemCode.INVALID_OTP
  ZetaError.NO_PENDING_CHALLENGE -> ProblemCode.NO_PENDING_CHALLENGE
  ZetaError.UNSUPPORTED_VERIFY_TYPE -> ProblemCode.UNSUPPORTED_VERIFY_TYPE
  ZetaError.ERROR_TOO_MANY_REQUESTS -> ProblemCode.TOO_MANY_REQUESTS
  else -> ProblemCode.INVALID_REQUEST
}

/** Contains values for [KeycloakError.error]. */
object ZetaError {
  const val INVALID_OTP = "invalid_otp"
  const val NO_PENDING_CHALLENGE = "no_pending_challenge"
  const val UNAUTHORIZED = "unauthorized"
  const val UNSUPPORTED_VERIFY_TYPE = "unsupported_verify_type"
  const val ERROR_TOO_MANY_REQUESTS = "too_many_requests"
}

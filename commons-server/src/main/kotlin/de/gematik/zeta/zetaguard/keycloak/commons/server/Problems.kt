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

package de.gematik.zeta.zetaguard.keycloak.commons.server

import jakarta.ws.rs.core.Response

/**
 * Machine-readable failure codes carried in the `code` member of a problem response.
 *
 * Taken from the `Error` schema of [zeta-guard-client-management]. [INVALID_REQUEST] is not part of that enum (which has no
 * generic validation code yet) — flagged for feedback to the spec.
 *
 * @see [https://github.com/gematik/zeta/blob/v2.0.0/src/openapi/zeta-guard-client-management.yaml#L1044]
 */
enum class ProblemCode(val value: String) {
  INVALID_REQUEST("invalidRequest"),
  INVALID_BINDING("invalidBinding"),
  INVALID_SIGNATURE("invalidSignature"),
  WRONG_AUDIENCE("wrongAudience"),
  STALE_REQUEST("staleRequest"),
  POP_REQUIRED("popRequired"),
  FACTOR_REQUIRED("factorRequired"),
  UNAUTHORIZED("unauthorized"),
  NOT_FOUND("notFound"),
  INTERNAL_ERROR("internal"),

  // OTP challenge of the e-mail change (identity/email/verify|resend)
  INVALID_OTP("invalid_otp"),
  NO_PENDING_CHALLENGE("noPendingChallenge"),
  UNSUPPORTED_VERIFY_TYPE("unsupportedVerifyType"),

  // client rate limit exceeded (HTTP 429)
  TOO_MANY_REQUESTS("tooManyRequests"),
}

/**
 * Builds an RFC 9457 `application/problem+json` response. The `type` member is omitted and thus defaults to `about:blank`;
 * [code] carries the machine-readable reason per the Error schema of [zeta-guard-client-management].
 *
 * @see [https://github.com/gematik/zeta/blob/v2.0.0/src/openapi/zeta-guard-client-management.yaml#L1037]
 */
fun createRFC9457Response(
    status: Response.Status,
    code: ProblemCode,
    title: String,
    detail: String? = null,
    responseHeaders: Map<String, String> = emptyMap()
): Response = Response.status(status)
    .type(MediaTypes.PROBLEM_JSON)
    .entity(
        buildMap {
          put("status", status.statusCode)
          put("code", code.value)
          put("title", title)
          detail?.let { put("detail", it) }
        }
    ).apply { responseHeaders.forEach { (name, value) -> header(name, value) } }.build()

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

/**
 * Security events.
 *
 * @property eventName the OpenTelemetry event name, following OpenTelemetry's naming conventions (namespaced, dot-separated,
 *   lower snake case)
 * @property eventType the event type of the OWASP logging vocabulary, sent in the body and in the deprecated attribute
 *   `event_type`; `null` for events that never had one
 * @see [https://opentelemetry.io/docs/specs/semconv/general/naming/]
 */
enum class SecurityEvent(val eventName: String, val eventType: String? = null) {
  ATTACK_DETECTED("zeta.attack_detected"),
  AUTHORIZATION_CODE_INVALID("zeta.authn.authorization_code_invalid", "authn_authorization_code_invalid"),
  CLIENT_DELETED("zeta.authn.client_deleted", "authn_client_deleted"),
  CLIENT_REGISTERED("zeta.authn.client_registered", "authn_client_registered"),
  CLIENT_REGISTRATION_FAILED("zeta.authn.client_registration_failed", "authn_client_registration_fail"),
  EMAIL_CHANGED("zeta.authn.email_changed", "authn_email_change"),
  TOKEN_CREATED("zeta.authn.token_created", "authn_token_created"),
}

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
package de.gematik.zeta.zetaguard.keycloak.plugins.sekidp

import arrow.core.raise.either
import org.keycloak.models.KeycloakSession

/** Key prefix of the entries in Keycloak's single-use object store, followed by the entity id; also the statement's key within an entry. */
internal const val ENTITY_STATEMENT_KEY = "zeta-entity-statement"

/**
 * Caches the signed entity statement per realm for [maxAgeSeconds] in Keycloak's single-use object store, so all nodes of a cluster
 * share it.
 *
 * The endpoint is unauthenticated; without the cache every request signs a new statement (with the HSM key that also signs the access
 * tokens) and queries the redirect URIs of all SekIDP clients, so a flood of requests could starve token issuance.
 *
 * - Failures are not cached. `maxAgeSeconds = 0` disables caching.
 * - The entity id (`iss`/`sub`) is derived from the request's frontend URL. Unless the host name is configured, it follows the `Host`
 *   header, so statements are cached per entity id and served only to requests with the entity id they were issued for. Otherwise a
 *   single request with a forged host name could have its statement served to everyone, the SekIDP included.
 */
internal class EntityStatementCache(
    private val session: KeycloakSession,
    private val maxAgeSeconds: Long,
    private val provider: ZetaGuardEntityStatementProvider
) {
  fun getEntityStatement(entityId: String) = either {
    val singleUseObjectProvider = session.singleUseObjects()
    val key = "$ENTITY_STATEMENT_KEY:$entityId"

    singleUseObjectProvider.get(key)?.get(ENTITY_STATEMENT_KEY)
      ?: provider.createStatement(entityId).bind().also { statement ->
        singleUseObjectProvider.put(key, maxAgeSeconds, mapOf(ENTITY_STATEMENT_KEY to statement))
      }
  }
}

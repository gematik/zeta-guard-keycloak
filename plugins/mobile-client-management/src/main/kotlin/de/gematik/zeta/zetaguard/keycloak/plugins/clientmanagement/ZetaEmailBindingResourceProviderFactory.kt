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
package de.gematik.zeta.zetaguard.keycloak.plugins.clientmanagement

import de.gematik.zeta.zetaguard.keycloak.commons.server.OidcFlowSettings
import de.gematik.zeta.zetaguard.keycloak.commons.server.ZETA_REALM
import de.gematik.zeta.zetaguard.keycloak.commons.server.ZETA_RESOURCE_ID
import de.gematik.zeta.zetaguard.keycloak.commons.server.logger
import de.gematik.zeta.zetaguard.keycloak.plugins.clientmanagement.userinfo.ResourceServerCertificateValidator
import de.gematik.zeta.zetaguard.keycloak.plugins.clientmanagement.userinfo.ResourceServerTruststore
import org.keycloak.Config
import org.keycloak.models.KeycloakSession
import org.keycloak.models.KeycloakSessionFactory
import org.keycloak.services.resource.RealmResourceProvider
import org.keycloak.services.resource.RealmResourceProviderFactory

/**
 * Whether the request addresses the [ZETA_REALM] realm, exactly. Keycloak serves a realm resource in every realm, and the
 * client records this resource works on are not scoped by realm, so it must not answer in `master` or any other realm.
 * The realm lookup follows the database collation — a case-insensitive one resolves `MASTER` to `master` or `ZETA-GUARD`
 * to `zeta-guard` — so the realm segment of the request path must match as well: a spelling the ingress does not route
 * to the PEP must not reach the resource either.
 */
internal fun isZetaRealmRequest(session: KeycloakSession): Boolean {
  val context = session.context ?: return false
  if (context.realm?.name != ZETA_REALM) return false

  val segments = context.uri?.pathSegments?.map { it.path } ?: return false
  val realmsIndex = segments.indexOf("realms")

  return realmsIndex >= 0 && segments.getOrNull(realmsIndex + 1) == ZETA_REALM
}

/**
 * Registers the [ZetaEmailBindingResourceProvider] under `.../realms/zeta-guard/zeta/...`
 * ([ZETA_RESOURCE_ID] is the first path segment / provider id); in any other realm the resource does not exist
 * ([isZetaRealmRequest]).
 */
class ZetaEmailBindingResourceProviderFactory : RealmResourceProviderFactory {
  private var resourceServerValidator = ResourceServerCertificateValidator(emptySet())
  private var pepCheck = PepCheck.NONE

  override fun getId() = ZETA_RESOURCE_ID

  /** `null` makes Keycloak answer 404 for the whole resource: with the OIDC flow off, and outside [ZETA_REALM]. */
  override fun create(session: KeycloakSession): RealmResourceProvider? =
      if (OidcFlowSettings.isEnabled() && isZetaRealmRequest(session)) ZetaEmailBindingResourceProvider(session, pepCheck, resourceServerValidator)
      else null

  /**
   * A configured but unreadable truststore, or a too short PEP secret, fails here, at start-up. No truststore at all leaves
   * `userinfo/email` answering 401, no PEP secret every endpoint behind the PEP.
   */
  override fun init(config: Config.Scope) {
    if (!OidcFlowSettings.isEnabled()) return

    pepCheck = PepCheck.from(config)

    if (pepCheck === PepCheck.NONE) {
      logger.warn("No PEP shared secret configured ($CONFIG_PEP_SHARED_SECRET), the endpoints behind the PEP reject every request")
    }

    val location = ResourceServerTruststore.resolveLocation(config)

    if (location == null) {
      logger.warn("No resource server truststore configured, userinfo/email rejects every request")
      return
    }

    val certificates = ResourceServerTruststore.load(location)
    resourceServerValidator = ResourceServerCertificateValidator(certificates)

    logger.infof("Resource server truststore »%s« (%s) loaded with %d certificates", location.file, location.option, certificates.size)
  }

  override fun postInit(factory: KeycloakSessionFactory) {
    // No-op
  }

  override fun close() {
    // No-op
  }
}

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

import arrow.core.Either
import arrow.core.getOrElse
import arrow.core.raise.either
import arrow.core.raise.ensure
import de.gematik.zeta.zetaguard.keycloak.commons.server.HSM_PROVIDER_ID
import de.gematik.zeta.zetaguard.keycloak.commons.server.SEKIDP_IDENTITY_PROVIDER_ID
import de.gematik.zeta.zetaguard.keycloak.commons.server.TYPE_ENTITY_STATEMENT
import de.gematik.zeta.zetaguard.keycloak.commons.server.ZETA_REALM
import de.gematik.zeta.zetaguard.keycloak.commons.server.safeGetenv
import de.gematik.zeta.zetaguard.keycloak.plugins.clientregistration.ZetaGuardDataService
import de.spree.keycloak.commons.getEnvironment
import jakarta.ws.rs.BadRequestException
import jakarta.ws.rs.NotFoundException
import jakarta.ws.rs.ServiceUnavailableException
import java.security.cert.X509Certificate
import org.keycloak.broker.provider.IdentityProvider
import org.keycloak.common.util.KeyUtils
import org.keycloak.common.util.Time
import org.keycloak.crypto.Algorithm
import org.keycloak.crypto.KeyStatus
import org.keycloak.crypto.KeyType
import org.keycloak.crypto.KeyUse
import org.keycloak.crypto.KeyWrapper
import org.keycloak.crypto.SignatureProvider
import org.keycloak.jose.jwk.JWK
import org.keycloak.jose.jwk.JWKBuilder
import org.keycloak.jose.jws.JWSBuilder
import org.keycloak.keys.KeyProvider
import org.keycloak.models.IdentityProviderModel
import org.keycloak.models.KeycloakSession
import org.keycloak.models.RealmModel
import org.keycloak.urls.UrlType
import org.keycloak.wellknown.WellKnownProvider

/** Entity-statement TTL. Kept short so realm key rotations propagate quickly to the federation. */
internal const val ENTITY_STATEMENT_TTL_SECONDS = 3600L

private const val ENV_ENTITY_STATEMENT_ID_TOKEN_VERSION = "ENTITY_STATEMENT_ID_TOKEN_VERSION"
private const val ENV_ENTITY_STATEMENT_CLIENT_NAME = "ENTITY_STATEMENT_CLIENT_NAME"
private const val ENV_ENTITY_STATEMENT_ORGANIZATION_NAME = "ENTITY_STATEMENT_ORGANIZATION_NAME"
private const val ENV_ENTITY_STATEMENT_CONTACT_EMAIL = "ENTITY_STATEMENT_CONTACT_EMAIL"
private const val ENV_ENTITY_STATEMENT_PRODUCT_TYPE_VERSION = "ENTITY_STATEMENT_PRODUCT_TYPE_VERSION"
private const val ENV_ENTITY_STATEMENT_REDIRECT_URIS = "ENTITY_STATEMENT_REDIRECT_URIS"
private const val ENV_ENTITY_STATEMENT_CACHE_SECONDS = "ENTITY_STATEMENT_CACHE_SECONDS"

/** How long a signed entity statement is served from [EntityStatementCache], must be less than [ENTITY_STATEMENT_TTL_SECONDS]. */
internal const val DEFAULT_ENTITY_STATEMENT_CACHE_SECONDS = 300L
internal const val MAX_ENTITY_STATEMENT_CACHE_SECONDS = ENTITY_STATEMENT_TTL_SECONDS - 1

private const val DEFAULT_PRODUCT_TYPE_VERSION = "1.0.0"

internal data class EntityStatementConfig(
    val idTokenVersions: List<String>,
    val clientName: String,
    val organizationName: String,
    val contactEmail: String,
    val productTypeVersion: String,
    val redirectUris: List<String> = emptyList(),
    /** `null` if the configured value is not a number, see [validateEntityStatementConfig]. */
    val cacheSeconds: Long? = DEFAULT_ENTITY_STATEMENT_CACHE_SECONDS,
)

/** `0` disables the cache; the single-use object store accepts only positive lifespans anyway. */
internal fun EntityStatementConfig.cacheEntityStatement(): Boolean = (cacheSeconds ?: 0) > 0

internal fun resolveEntityStatementConfig(
    env: (String, String) -> String = ::getEnvironment,
    requireEnv: (String) -> String = ::safeGetenv,
): EntityStatementConfig = EntityStatementConfig(
    idTokenVersions = env(ENV_ENTITY_STATEMENT_ID_TOKEN_VERSION, "1.0.0")
        .split(",").map { it.trim() }.filter { it.isNotEmpty() },
    clientName = requireEnv(ENV_ENTITY_STATEMENT_CLIENT_NAME),
    organizationName = requireEnv(ENV_ENTITY_STATEMENT_ORGANIZATION_NAME),
    contactEmail = requireEnv(ENV_ENTITY_STATEMENT_CONTACT_EMAIL),
    productTypeVersion = env(ENV_ENTITY_STATEMENT_PRODUCT_TYPE_VERSION, DEFAULT_PRODUCT_TYPE_VERSION),
    redirectUris = env(ENV_ENTITY_STATEMENT_REDIRECT_URIS, "")
        .split(",").map { it.trim() }.filter { it.isNotEmpty() }.distinct(),
    cacheSeconds = env(ENV_ENTITY_STATEMENT_CACHE_SECONDS, DEFAULT_ENTITY_STATEMENT_CACHE_SECONDS.toString()).trim().toLongOrNull()
)

/**
 * A statically configured list replaces the redirect URIs derived from the realm's SekIDP clients completely; those are
 * only used when no list is configured.
 */
internal fun effectiveRedirectUris(configured: List<String>, derived: () -> List<String>): List<String> = configured.ifEmpty(derived)

internal val entityStatementConfig: EntityStatementConfig by lazy { resolveEntityStatementConfig() }

private const val productType = "ZETA Guard"

/**
 * Serves the ZETA Guard's own OpenID-Federation entity statement (A_23034-02) under
 * `/realms/{realm}/.well-known/openid-federation`. The realm URL is the federation entity id and
 * the `client_id` towards the SekIDP, which fetches this statement during automatic registration.
 */
class ZetaGuardEntityStatementProvider(private val session: KeycloakSession, private val fedmasterUrl: String) : WellKnownProvider {
  // Lazy: reading the configuration requires the ENTITY_STATEMENT_* environment variables
  private val entityStatementCache by lazy { EntityStatementCache(session, entityStatementConfig.cacheSeconds ?: 0, this) }

  override fun getConfig(): String = either {
    val realm = session.context.realm
    val entityId = entityId()

    ensure(realm.name == ZETA_REALM) { BadRequestException("SekIDP identity provider not available in realm »${realm.name}«") }

    if (entityStatementConfig.cacheEntityStatement()) {
      // Signing and collecting the redirect URIs is expensive
      entityStatementCache.getEntityStatement(entityId).bind()
    } else {
      createStatement(entityId).bind()
    }
  }.getOrElse { throw it }

  internal fun createStatement(entityId: String) = either {
    val realm = session.context.realm
    val idp = session.identityProviders().getByAlias(SEKIDP_IDENTITY_PROVIDER_ID)
      ?: raise(NotFoundException("SekIDP identity provider »$SEKIDP_IDENTITY_PROVIDER_ID« is not configured in realm »${realm.name}«"))

    // A_23034-02
    val sigKey = realm.lookupSigningKey().bind()
    val encKey = realm.lookupEncryptionKey().bind()

    // Federation-entity keys (top level): ONLY the key that self-signs this entity statement.
    // The enc key is protocol material and belongs solely into the openid_relying_party metadata.
    val federationJwks = getFederationJwks(sigKey)

    // RP protocol keys: the ECDH-ES key the SekIDP encrypts the ID token with, plus — when mTLS is
    // enabled — the self-signed TLS client certificate the SekIDP matches at PAR/token (A_23183).
    val sekIDPIdentityProviderFactory = session.keycloakSessionFactory
        .getProviderFactory(IdentityProvider::class.java, SEKIDP_IDENTITY_PROVIDER_ID) as SekIDPIdentityProviderFactory
    val mtlsCertificate = sekIDPIdentityProviderFactory.mtlsConfig()?.clientCertificate
    val relyingPartyJwks = relyingPartyJwks(encKey, mtlsCertificate)

    // gemSpec_IDP_Sek, Tab. 28: the entity statement of a Fachdienst carries a federation_entity block.
    val federationEntity = federationEntity()

    // Field set per A_23034-02 — everything below is REQUIRED,
    // including `scope`: the SekIDP validates the PAR scopes against this list A_29660.
    val openidRelyingParty = openidRelyingParty(realm, idp, relyingPartyJwks)
    val now = Time.currentTimeSeconds()
    val body = createBody(entityId, now, federationJwks, federationEntity, openidRelyingParty)
    val signer = session.getProvider(SignatureProvider::class.java, sigKey.algorithmOrDefault).signer(sigKey)

    JWSBuilder().type(TYPE_ENTITY_STATEMENT).kid(sigKey.kid).jsonContent(body).sign(signer)
  }

  /** The realm URL, derived from the frontend URL of the request; `iss` and `sub` of the statement. */
  private fun entityId(): String = session.context
      .getUri(UrlType.FRONTEND).baseUriBuilder
      .path("realms").path(session.context.realm.name)
      .build().toString()

  internal fun RealmModel.lookupSigningKey(): Either<Exception, KeyWrapper> = either {
    val hsmComponentIds = hsmKeyProviderComponentIds()

    // Strict only with HSM token signing; otherwise any active ES256 key signs
    if (hsmComponentIds.isEmpty()) {
      return@either session.keys().getActiveKey(this@lookupSigningKey, KeyUse.SIG, Algorithm.ES256)
        ?: raise(NotFoundException("No active ES256 signing key in realm »${name}« — add an »ecdsa-generated« key provider (ecdsaEllipticCurveKey=P-256)"))
    }

    val key = session.keys().getKeysStream(this@lookupSigningKey).toList().firstOrNull {
      it.providerId in hsmComponentIds
          && it.use == KeyUse.SIG
          && it.algorithm == Algorithm.ES256
          && it.status == KeyStatus.ACTIVE
    } ?: raise(NotFoundException("HSM signing key for realm »${name}« is unavailable"))

    // The placeholder key exposed while the HSM is unavailable has no key material. See HsmTokenSigningKeyProvider.unavailable()
    ensure(key.publicKey != null && key.privateKey != null) { ServiceUnavailableException("HSM signing key for realm »${name}« is unavailable") }

    key
  }

  /** Ids of the realm's HSM key provider components. [KeyWrapper.providerId] holds the component id, not the factory id [HSM_PROVIDER_ID]. */
  private fun RealmModel.hsmKeyProviderComponentIds(): Set<String> = getComponentsStream(id, KeyProvider::class.java.name)
      .filter { it.providerId == HSM_PROVIDER_ID }
      .map { it.id }
      .toList().toSet()

  private fun RealmModel.lookupEncryptionKey(): Either<Exception, KeyWrapper> = either {
    session.keys().getKeysStream(this@lookupEncryptionKey).toList().firstOrNull {
      it.use == KeyUse.ENC
          && it.type == KeyType.EC
          && it.status == KeyStatus.ACTIVE
    }
      ?: raise(NotFoundException("No active EC key found for encryption in realm »${name}« — add an »ecdh-generated« key provider (ecdhAlgorithm=ECDH-ES)"))
  }

  private fun getFederationJwks(sigKey: KeyWrapper): Map<String, List<JWK>> = mapOf(
      "keys" to listOf(
          JWKBuilder.create().kid(sigKey.kid).algorithm(sigKey.algorithm).ec(sigKey.publicKey, KeyUse.SIG),
      )
  )

  private fun relyingPartyJwks(encKey: KeyWrapper, mtlsCertificate: X509Certificate?): Map<String, List<JWK>> = mapOf(
      "keys" to
          buildList {
            add(JWKBuilder.create().kid(encKey.kid).algorithm(encKey.algorithm).ec(encKey.publicKey, KeyUse.ENC))
            mtlsCertificate?.let { add(JWKBuilder.create().kid(KeyUtils.createKeyId(it.publicKey)).ec(it.publicKey, listOf(it), KeyUse.SIG)) }
          })

  private fun federationEntity(): Map<String, String> = mapOf(
      "name" to entityStatementConfig.clientName,
      "organization_name" to entityStatementConfig.organizationName,
  )

  private fun createBody(
      entityId: String,
      now: Long,
      federationJwks: Map<String, List<JWK>>,
      federationEntity: Map<String, String>,
      openidRelyingParty: Map<String, Any?>
  ): Map<String, Any> = mapOf(
      "iss" to entityId,
      "sub" to entityId,
      "iat" to now,
      "exp" to now + ENTITY_STATEMENT_TTL_SECONDS,
      "jwks" to federationJwks,
      "authority_hints" to listOf(fedmasterUrl),
      "metadata" to mapOf(
          "federation_entity" to federationEntity,
          "openid_relying_party" to openidRelyingParty,
      ),
  )

  private fun openidRelyingParty(realm: RealmModel, idp: IdentityProviderModel, relyingPartyJwks: Map<String, List<JWK>>): Map<String, Any?> = mapOf(
      "redirect_uris" to redirectUris(realm),
      "response_types" to listOf("code"),
      "grant_types" to listOf("authorization_code"),
      "client_registration_types" to listOf("automatic"),
      "require_pushed_authorization_requests" to true,
      "token_endpoint_auth_method" to "self_signed_tls_client_auth",
      "id_token_signed_response_alg" to Algorithm.ES256,
      "id_token_encrypted_response_alg" to "ECDH-ES",
      "id_token_encrypted_response_enc" to "A256GCM",
      "scope" to idp.config["defaultScope"],
      "jwks" to relyingPartyJwks,
      "ti_features_supported" to mapOf(
          "id_token_version_supported" to entityStatementConfig.idTokenVersions
      ),
      "client_name" to entityStatementConfig.clientName,
      "organization_name" to entityStatementConfig.organizationName,
      "keywords" to listOf(
          "product_type_version:${entityStatementConfig.productTypeVersion}",
          "product_type:$productType",
      ),
      "contacts" to listOf(entityStatementConfig.contactEmail),
      "default_acr_values" to listOf(SEKIDP_DEFAULT_ACR),
  )

  // A_25656: the redirect URLs of all permitted SekIDP clients.
  private fun redirectUris(realm: RealmModel): List<String> =
      effectiveRedirectUris(entityStatementConfig.redirectUris) { clientRedirectUris(realm) }

  private fun clientRedirectUris(realm: RealmModel): List<String> =
      ZetaGuardDataService(session).findSekIdpRedirectUris(realm.id)

  override fun close() {
    // No-op
  }
}

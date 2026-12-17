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

import com.fasterxml.jackson.annotation.JsonProperty
import com.fasterxml.jackson.databind.DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES
import com.fasterxml.jackson.databind.ObjectMapper
import com.fasterxml.jackson.module.kotlin.jacksonObjectMapper
import org.keycloak.jose.jwk.JSONWebKeySet
import org.keycloak.jose.jwk.JWK

// The federation documents read by [Federation], restricted to the claims the trust chain needs; everything else is
// ignored. Every claim is nullable on purpose: a missing one is reported by the caller as
// [SekIdpFederationError.MissingClaim] naming the claim, not as a generic parse failure.

/** Reads the federation documents: unknown claims are skipped, since the documents carry far more than the chain needs. */
internal val FEDERATION_MAPPER: ObjectMapper = jacksonObjectMapper().configure(FAIL_ON_UNKNOWN_PROPERTIES, false)

/**
 * An OpenID Federation entity statement: the self-signed one of the Federation Master or a SekIDP, as well as the
 * statement the Federation Master's fetch endpoint issues about a SekIDP.
 */
internal data class EntityStatement(
    val iss: String? = null,
    val sub: String? = null,
    val iat: Long? = null,
    val exp: Long? = null,
    val jwks: JSONWebKeySet? = null,
    val metadata: EntityMetadata? = null,
)

internal data class EntityMetadata(
    @param:JsonProperty("federation_entity") val federationEntity: FederationEntityMetadata? = null,
    @param:JsonProperty("openid_provider") val openidProvider: OpenIdProviderMetadata? = null,
)

/** `metadata.federation_entity` — of interest only in the Federation Master's statement. */
internal data class FederationEntityMetadata(
    @param:JsonProperty("federation_fetch_endpoint") val federationFetchEndpoint: String? = null,
    @param:JsonProperty("idp_list_endpoint") val idpListEndpoint: String? = null,
)

/** Authoritative IdP list from `idp_list_endpoint` of the Federation Master. */
internal data class IdpList(
    val iss: String? = null,
    val iat: Long? = null,
    val exp: Long? = null,
    @param:JsonProperty("idp_entity") val idpEntity: List<IdpListEntry>? = null,
)

/** An entry in the [IdpList]; only its issuer is needed here for verification. */
internal data class IdpListEntry(
    val iss: String? = null,
)

/** `metadata.openid_provider` of a SekIDP's entity statement. */
internal data class OpenIdProviderMetadata(
    @param:JsonProperty("pushed_authorization_request_endpoint") val pushedAuthorizationRequestEndpoint: String? = null,
    @param:JsonProperty("authorization_endpoint") val authorizationEndpoint: String? = null,
    @param:JsonProperty("token_endpoint") val tokenEndpoint: String? = null,
    @param:JsonProperty("signed_jwks_uri") val signedJwksUri: String? = null,
)

/** The document behind a SekIDP's `signed_jwks_uri`: its ID-token signing keys. Real ones carry no `exp`. */
internal data class SignedJwks(
    val iss: String? = null,
    val iat: Long? = null,
    val exp: Long? = null,
    val keys: List<JWK>? = null,
)

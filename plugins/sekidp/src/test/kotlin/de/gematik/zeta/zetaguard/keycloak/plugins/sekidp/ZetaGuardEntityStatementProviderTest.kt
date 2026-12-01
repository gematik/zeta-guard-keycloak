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
import de.gematik.zeta.zetaguard.keycloak.commons.ZetaGuardFunSpec
import de.gematik.zeta.zetaguard.keycloak.commons.server.HSM_PROVIDER_ID
import de.gematik.zeta.zetaguard.keycloak.commons.server.ZETA_REALM
import io.kotest.assertions.arrow.core.shouldBeLeft
import io.kotest.assertions.arrow.core.shouldBeRight
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.types.shouldBeInstanceOf
import io.mockk.every
import io.mockk.mockk
import jakarta.ws.rs.NotFoundException
import jakarta.ws.rs.ServiceUnavailableException
import java.security.KeyPairGenerator
import org.keycloak.component.ComponentModel
import org.keycloak.crypto.Algorithm
import org.keycloak.crypto.KeyStatus
import org.keycloak.crypto.KeyType
import org.keycloak.crypto.KeyUse
import org.keycloak.crypto.KeyWrapper
import org.keycloak.keys.KeyProvider
import org.keycloak.models.KeyManager
import org.keycloak.models.KeycloakSession
import org.keycloak.models.RealmModel

private val REQUIRED_ENV = mapOf(
    "ENTITY_STATEMENT_CLIENT_NAME" to "zeta-guard",
    "ENTITY_STATEMENT_ORGANIZATION_NAME" to "zeta-guard",
    "ENTITY_STATEMENT_CONTACT_EMAIL" to "noreply@localhost",
)

private const val HSM_COMPONENT_ID = "hsm-component-id"
private const val SOFTWARE_COMPONENT_ID = "ecdsa-generated-component-id"

class ZetaGuardEntityStatementProviderTest : ZetaGuardFunSpec() {
  init {
    test("defaults are used when no optional environment variables are set") {
      val cfg = resolveEntityStatementConfig(
          env = { _, default -> default },
          requireEnv = requireFrom(REQUIRED_ENV),
      )

      cfg.idTokenVersions shouldBe listOf("1.0.0")
      cfg.clientName shouldBe "zeta-guard"
      cfg.organizationName shouldBe "zeta-guard"
      cfg.contactEmail shouldBe "noreply@localhost"
      cfg.productTypeVersion shouldBe "1.0.0"
      cfg.redirectUris shouldBe emptyList()
    }

    test("custom environment values are picked up") {
      val env = mapOf(
          "ENTITY_STATEMENT_ID_TOKEN_VERSION" to "2.0.0",
          "ENTITY_STATEMENT_CLIENT_NAME" to "my-app",
          "ENTITY_STATEMENT_ORGANIZATION_NAME" to "my-org",
          "ENTITY_STATEMENT_CONTACT_EMAIL" to "ops@example.com",
          "ENTITY_STATEMENT_PRODUCT_TYPE_VERSION" to "2.1",
      )
      val cfg = resolveEntityStatementConfig(
          env = { name, default -> env[name] ?: default },
          requireEnv = requireFrom(env),
      )

      cfg.idTokenVersions shouldBe listOf("2.0.0")
      cfg.clientName shouldBe "my-app"
      cfg.organizationName shouldBe "my-org"
      cfg.contactEmail shouldBe "ops@example.com"
      cfg.productTypeVersion shouldBe "2.1"
    }

    test("comma-separated id_token_version is split into a list") {
      val cfg = resolveEntityStatementConfig(
          env = { name, default -> if (name == "ENTITY_STATEMENT_ID_TOKEN_VERSION") "1.0.0, 2.0.0" else default },
          requireEnv = requireFrom(REQUIRED_ENV),
      )

      cfg.idTokenVersions shouldBe listOf("1.0.0", "2.0.0")
    }

    test("trailing comma and whitespace in id_token_version are handled") {
      val cfg = resolveEntityStatementConfig(
          env = { name, default -> if (name == "ENTITY_STATEMENT_ID_TOKEN_VERSION") " 1.0.0 , 2.0.0 , " else default },
          requireEnv = requireFrom(REQUIRED_ENV),
      )

      cfg.idTokenVersions shouldBe listOf("1.0.0", "2.0.0")
    }

    test("product_type_version defaults to 1.0.0 when not configured") {
      val cfg = resolveEntityStatementConfig(
          env = { _, default -> default },
          requireEnv = requireFrom(REQUIRED_ENV),
      )

      cfg.productTypeVersion shouldBe "1.0.0"
    }

    test("product_type_version can be overridden via environment variable") {
      val cfg = resolveEntityStatementConfig(
          env = { name, default -> if (name == "ENTITY_STATEMENT_PRODUCT_TYPE_VERSION") "99.0" else default },
          requireEnv = requireFrom(REQUIRED_ENV),
      )

      cfg.productTypeVersion shouldBe "99.0"
    }

    test("comma-separated redirect_uris are split into a list") {
      val cfg = resolveEntityStatementConfig(
          env = { name, default ->
            if (name == "ENTITY_STATEMENT_REDIRECT_URIS") "https://a.example/cb,https://b.example/cb" else default
          },
          requireEnv = requireFrom(REQUIRED_ENV),
      )

      cfg.redirectUris shouldBe listOf("https://a.example/cb", "https://b.example/cb")
    }

    test("whitespace, empty entries and duplicates in redirect_uris are dropped") {
      val cfg = resolveEntityStatementConfig(
          env = { name, default ->
            if (name == "ENTITY_STATEMENT_REDIRECT_URIS") " https://a.example/cb , ,https://b.example/cb,https://a.example/cb, " else default
          },
          requireEnv = requireFrom(REQUIRED_ENV),
      )

      cfg.redirectUris shouldBe listOf("https://a.example/cb", "https://b.example/cb")
    }

    test("blank redirect_uris yield an empty list, so they are derived from the realm's SekIDP clients") {
      val cfg = resolveEntityStatementConfig(
          env = { name, default -> if (name == "ENTITY_STATEMENT_REDIRECT_URIS") " , " else default },
          requireEnv = requireFrom(REQUIRED_ENV),
      )

      cfg.redirectUris shouldBe emptyList()
    }

    test("configured redirect_uris replace the SekIDP clients' redirect URIs completely") {
      var derivedCalled = false
      val uris = effectiveRedirectUris(listOf("https://a.example/cb")) {
        derivedCalled = true
        listOf("https://client.example/cb")
      }

      uris shouldBe listOf("https://a.example/cb")
      derivedCalled shouldBe false
    }

    test("without configured redirect_uris the SekIDP clients' redirect URIs are used") {
      effectiveRedirectUris(emptyList()) { listOf("https://client.example/cb") } shouldBe listOf("https://client.example/cb")
    }

    // ── lookupSigningKey ────────────────────────────────────────────────────

    test("lookupSigningKey returns the HSM key, even if a software key comes first") {
      val software = signingKey(SOFTWARE_COMPONENT_ID)
      val hsm = signingKey(HSM_COMPONENT_ID)

      lookupSigningKey(components = listOf(hsmComponent(), softwareComponent()), keys = listOf(software, hsm)).shouldBeRight() shouldBe hsm
    }

    test("lookupSigningKey returns the active software key when the realm has no HSM key provider") {
      val software = signingKey(SOFTWARE_COMPONENT_ID)

      lookupSigningKey(components = listOf(softwareComponent()), keys = listOf(software)).shouldBeRight() shouldBe software
    }

    test("lookupSigningKey yields 404 when the realm has neither an HSM key provider nor an active ES256 key") {
      val passive = signingKey(SOFTWARE_COMPONENT_ID).apply { status = KeyStatus.PASSIVE }

      lookupSigningKey(components = listOf(softwareComponent()), keys = listOf(passive))
          .shouldBeLeft().shouldBeInstanceOf<NotFoundException>().message shouldContain "ecdsa-generated"
    }

    test("lookupSigningKey yields 503 when only a software key is available") {
      lookupSigningKey(components = listOf(hsmComponent(), softwareComponent()), keys = listOf(signingKey(SOFTWARE_COMPONENT_ID)))
          .shouldBeLeft().shouldBeInstanceOf<NotFoundException>().message shouldContain ZETA_REALM
    }

    test("lookupSigningKey yields 503 for the HSM placeholder key without key material") {
      val placeholder = signingKey(HSM_COMPONENT_ID).apply {
        privateKey = null
        publicKey = null
      }

      lookupSigningKey(components = listOf(hsmComponent()), keys = listOf(placeholder))
          .shouldBeLeft().shouldBeInstanceOf<ServiceUnavailableException>()
    }

    test("lookupSigningKey yields 503 for a passive or disabled HSM key") {
      listOf(KeyStatus.PASSIVE, KeyStatus.DISABLED).forEach { keyStatus ->
        val hsm = signingKey(HSM_COMPONENT_ID).apply { status = keyStatus }

        lookupSigningKey(components = listOf(hsmComponent()), keys = listOf(hsm))
            .shouldBeLeft().shouldBeInstanceOf<NotFoundException>()
      }
    }

    test("lookupSigningKey ignores HSM keys with another use or algorithm") {
      val encKey = signingKey(HSM_COMPONENT_ID).apply { use = KeyUse.ENC }
      val es384Key = signingKey(HSM_COMPONENT_ID).apply { algorithm = Algorithm.ES384 }

      lookupSigningKey(components = listOf(hsmComponent()), keys = listOf(encKey, es384Key))
          .shouldBeLeft().shouldBeInstanceOf<NotFoundException>()
    }

    test("missing ENTITY_STATEMENT_CLIENT_NAME throws") {
      shouldThrow<IllegalStateException> {
        resolveEntityStatementConfig(
            requireEnv = requireFrom(REQUIRED_ENV - "ENTITY_STATEMENT_CLIENT_NAME"),
        )
      }.message shouldContain "ENTITY_STATEMENT_CLIENT_NAME"
    }

    test("missing ENTITY_STATEMENT_ORGANIZATION_NAME throws") {
      shouldThrow<IllegalStateException> {
        resolveEntityStatementConfig(
            requireEnv = requireFrom(REQUIRED_ENV - "ENTITY_STATEMENT_ORGANIZATION_NAME"),
        )
      }.message shouldContain "ENTITY_STATEMENT_ORGANIZATION_NAME"
    }

    test("missing ENTITY_STATEMENT_CONTACT_EMAIL throws") {
      shouldThrow<IllegalStateException> {
        resolveEntityStatementConfig(
            requireEnv = requireFrom(REQUIRED_ENV - "ENTITY_STATEMENT_CONTACT_EMAIL"),
        )
      }.message shouldContain "ENTITY_STATEMENT_CONTACT_EMAIL"
    }
  }
}

private fun hsmComponent() = ComponentModel().apply {
  id = HSM_COMPONENT_ID
  providerId = HSM_PROVIDER_ID
}

private fun softwareComponent() = ComponentModel().apply {
  id = SOFTWARE_COMPONENT_ID
  providerId = "ecdsa-generated"
}

private fun signingKey(componentId: String): KeyWrapper {
  val keyPair = KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair()

  return KeyWrapper().apply {
    providerId = componentId
    kid = "kid-$componentId"
    algorithm = Algorithm.ES256
    type = KeyType.EC
    use = KeyUse.SIG
    status = KeyStatus.ACTIVE
    privateKey = keyPair.private
    publicKey = keyPair.public
  }
}

/** Calls [ZetaGuardEntityStatementProvider.lookupSigningKey] on a realm with the given key provider [components] and [keys]. */
private fun lookupSigningKey(components: List<ComponentModel>, keys: List<KeyWrapper>): Either<Exception, KeyWrapper> {
  val realm = mockk<RealmModel> {
    every { id } returns "realm-id"
    every { name } returns ZETA_REALM
    every { getComponentsStream("realm-id", KeyProvider::class.java.name) } answers { components.stream() }
  }
  val keyManager = mockk<KeyManager> {
    every { getKeysStream(realm) } answers { keys.stream() }
    every { getActiveKey(realm, KeyUse.SIG, Algorithm.ES256) } answers {
      keys.firstOrNull { it.use == KeyUse.SIG && it.algorithm == Algorithm.ES256 && it.status == KeyStatus.ACTIVE }
    }
  }
  val session = mockk<KeycloakSession> { every { keys() } returns keyManager }

  return with(ZetaGuardEntityStatementProvider(session, "http://fedmaster")) { realm.lookupSigningKey() }
}

private fun requireFrom(env: Map<String, String>): (String) -> String = { name ->
  env[name] ?: error("Missing environment variable »$name«")
}

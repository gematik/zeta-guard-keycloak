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
@file:Suppress("CanBeVal")

package de.gematik.zeta.zetaguard.keycloak.plugins.hsm.tokensigning

import arrow.core.Either
import de.gematik.zeta.zetaguard.keycloak.commons.server.HSM_PROVIDER_ID
import io.kotest.assertions.arrow.core.shouldBeLeft
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.string.shouldNotStartWith
import io.kotest.matchers.types.shouldBeInstanceOf
import io.mockk.every
import io.mockk.mockk
import java.security.KeyStore
import java.security.KeyStoreException
import org.keycloak.Config
import org.keycloak.component.ComponentModel
import org.keycloak.crypto.Algorithm
import org.keycloak.crypto.ECDSASignatureSignerContext
import org.keycloak.crypto.KeyStatus
import org.keycloak.crypto.KeyUse
import org.keycloak.crypto.KeyWrapper
import org.keycloak.crypto.SignatureException
import org.keycloak.models.KeycloakSession
import org.keycloak.provider.ProviderConfigProperty

class HsmTokenSigningKeyProviderFactoryTest : FunSpec() {
  init {
    test("getId returns expected provider ID") { HSMTokenSigningKeyProviderFactory().getId() shouldBe HSM_PROVIDER_ID }

    test("getHelpText returns non-empty string") { HSMTokenSigningKeyProviderFactory().getHelpText() shouldNotBe "" }

    test("init reads failClosed=true by default and close is a no-op") {
      val f = HSMTokenSigningKeyProviderFactory()
      val scope = mockk<Config.Scope> { every { getBoolean(HSMTokenSigningKeyProviderFactory.CONFIG_FAIL_CLOSED, true) } returns true }
      f.init(scope)
      f.failClosed shouldBe true
      f.close()
    }

    test("init reads failClosed=false from SPI scope (operator opt-out)") {
      val f = HSMTokenSigningKeyProviderFactory()
      val scope = mockk<Config.Scope> { every { getBoolean(HSMTokenSigningKeyProviderFactory.CONFIG_FAIL_CLOSED, true) } returns false }
      f.init(scope)
      f.failClosed shouldBe false
    }

    // ── Config properties (Admin UI support) ────────────────────────────────

    test("getConfigProperties returns endpoint, keyId, and priority") {
      val props = HSMTokenSigningKeyProviderFactory().getConfigProperties()
      props shouldHaveSize 3

      val names = props.map { it.name }
      names shouldBe
          listOf(
              HSMTokenSigningKeyProviderFactory.CONFIG_PRIORITY,
              HSMTokenSigningKeyProviderFactory.CONFIG_ENDPOINT,
              HSMTokenSigningKeyProviderFactory.CONFIG_KEY_ID,
          )
    }

    test("priority config has default value 200") {
      val priorityProp =
          HSMTokenSigningKeyProviderFactory().getConfigProperties().first { it.name == HSMTokenSigningKeyProviderFactory.CONFIG_PRIORITY }
      priorityProp.defaultValue shouldBe HSMTokenSigningKeyProviderFactory.HSM_PROVIDER_PRIORITY.toString()
    }

    test("all config properties are string type") {
      HSMTokenSigningKeyProviderFactory().getConfigProperties().forEach { prop -> prop.type shouldBe ProviderConfigProperty.STRING_TYPE }
    }

    // ── create ──────────────────────────────────────────────────────────────

    test("create returns HsmTokenSigningKeyProvider") {
      val factory = testableFactory()
      val model =
          ComponentModel().apply {
            id = "model-id"
            put(HSMTokenSigningKeyProviderFactory.CONFIG_ENDPOINT, "localhost:50051")
            put(HSMTokenSigningKeyProviderFactory.CONFIG_KEY_ID, "token-key.p256")
            put(HSMTokenSigningKeyProviderFactory.CONFIG_PRIORITY, "200")
          }

      factory.create(mockk(), model).shouldBeInstanceOf<HSMTokenSigningKeyProvider>()
    }

    test("create throws when endpoint is missing and failClosed=false") {
      val factory = testableFactory().also { it.failClosed = false }
      val model =
          ComponentModel().apply {
            id = "model-id"
            put(HSMTokenSigningKeyProviderFactory.CONFIG_KEY_ID, "token-key.p256")
          }

      Either.catch { factory.create(mockk<KeycloakSession>(), model) }
          .shouldBeLeft().message shouldBe "HSM endpoint not configured"
    }

    test("create throws when keyId is missing and failClosed=false") {
      val factory = testableFactory().also { it.failClosed = false }
      val model =
          ComponentModel().apply {
            id = "model-id"
            put(HSMTokenSigningKeyProviderFactory.CONFIG_ENDPOINT, "localhost:50051")
          }

      Either.catch { factory.create(mockk(), model) }
          .shouldBeLeft().message shouldBe "HSM keyId not configured"
    }

    test("create returns a placeholder key without key material when the configuration is incomplete and failClosed") {
      val model = ComponentModel().apply { id = "model-id" }

      testableFactory().create(mockk(), model).getKeysStream().toList().single().shouldBeUnavailablePlaceholder(model)
    }

    test("create returns a placeholder key when the HSM is unreachable and failClosed") {
      val factory = unreachableHsmFactory()
      val key = factory.create(mockk(), hsmModel()).getKeysStream().toList().single()

      key.shouldBeUnavailablePlaceholder(hsmModel())
      key.providerPriority shouldBe 200L
    }

    test("create rethrows when the HSM is unreachable and failClosed=false (operator opt-out)") {
      val factory = unreachableHsmFactory().also { it.failClosed = false }

      Either.catch { factory.create(mockk(), hsmModel()) }.shouldBeLeft().message shouldBe "HSM unreachable"
    }

    test("create retries the HSM after a failure and returns the real key once it is reachable") {
      var reachable = false
      val factory = testableFactory { reachable }

      factory.create(mockk(), hsmModel()).getKeysStream().toList().single().privateKey shouldBe null

      reachable = true
      val key = factory.create(mockk(), hsmModel()).getKeysStream().toList().single()
      key.privateKey shouldNotBe null
      key.publicKey shouldNotBe null
      key.kid shouldNotStartWith UNAVAILABLE_KID_PREFIX
    }

    test("signing with the placeholder key fails instead of producing a signature") {
      val key = unreachableHsmFactory().create(mockk(), hsmModel()).getKeysStream().toList().single()

      shouldThrow<SignatureException> { ECDSASignatureSignerContext(key).sign("payload".toByteArray()) }
    }

    // ── createFallbackKeys (fail-closed guard) ──────────────────────────────

    test("createFallbackKeys returns false when failClosed=false (operator opt-out)") {
      val factory = guardFactory(failClosed = false)
      factory.createFallbackKeys(mockk(), KeyUse.SIG, Algorithm.ES256) shouldBe false
    }

    test("createFallbackKeys returns false when realm has no HSM provider component (bootstrap fall-through)") {
      val factory = guardFactory(failClosed = true, realmHasHsmProvider = false)
      factory.createFallbackKeys(mockk(), KeyUse.SIG, Algorithm.ES256) shouldBe false
    }

    test("createFallbackKeys returns false for non-SIG key use (e.g. ENC)") {
      val factory = guardFactory(failClosed = true)
      factory.createFallbackKeys(mockk(), KeyUse.ENC, Algorithm.ES256) shouldBe false
    }

    test("createFallbackKeys throws HsmUnavailableException for ES256 SIG when failClosed") {
      val factory = guardFactory(failClosed = true)
      val ex = shouldThrow<HSMUnavailableException> { factory.createFallbackKeys(mockk(), KeyUse.SIG, Algorithm.ES256) }
      ex.message shouldContain "ES256"
      ex.message shouldContain "Software fallback is disabled by policy"
    }

    test("createFallbackKeys throws HsmUnavailableException for RS256 SIG when failClosed (no RSA software fallback)") {
      val factory = guardFactory(failClosed = true)
      val ex = shouldThrow<HSMUnavailableException> { factory.createFallbackKeys(mockk(), KeyUse.SIG, Algorithm.RS256) }
      ex.message shouldContain "RS256"
    }

    test("createFallbackKeys throws HsmUnavailableException for any SIG algorithm when failClosed") {
      val factory = guardFactory(failClosed = true)
      listOf(Algorithm.PS256, Algorithm.ES384, "EdDSA").forEach { alg ->
        shouldThrow<HSMUnavailableException> { factory.createFallbackKeys(mockk(), KeyUse.SIG, alg) }
      }
    }
  }

  /** Test factory: overrides `hsmEnforcingRealmName` to bypass mockk's KeycloakContext proxy issue. */
  private fun guardFactory(failClosed: Boolean, realmHasHsmProvider: Boolean = true): HSMTokenSigningKeyProviderFactory =
      object : HSMTokenSigningKeyProviderFactory() {
        override fun hsmEnforcingRealmName(session: KeycloakSession): String? = if (realmHasHsmProvider) "<test>" else null
      }
          .also { it.failClosed = failClosed }

  private fun hsmModel() = ComponentModel().apply {
    id = "hsm-model-id"
    put(HSMTokenSigningKeyProviderFactory.CONFIG_ENDPOINT, "localhost:50051")
    put(HSMTokenSigningKeyProviderFactory.CONFIG_KEY_ID, "token-key.p256")
    put(HSMTokenSigningKeyProviderFactory.CONFIG_PRIORITY, "200")
  }

  private fun unreachableHsmFactory() = testableFactory { false }

  private fun KeyWrapper.shouldBeUnavailablePlaceholder(model: ComponentModel) {
    providerId shouldBe model.id
    kid shouldBe "$UNAVAILABLE_KID_PREFIX${model.id}"
    algorithm shouldBe Algorithm.ES256
    use shouldBe KeyUse.SIG
    status shouldBe KeyStatus.ACTIVE
    privateKey shouldBe null
    publicKey shouldBe null
  }

  /** Creates a factory with buildKeyStore stubbed to avoid real gRPC; throws like a failing gRPC call while [reachable] is false. */
  private fun testableFactory(reachable: () -> Boolean = { true }): HSMTokenSigningKeyProviderFactory {
    return object : HSMTokenSigningKeyProviderFactory() {
      override fun buildKeyStore(endpoint: String, keyId: String): KeyStore {
        if (!reachable()) {
          throw KeyStoreException("HSM unreachable")
        }

        val kp = java.security.KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair()
        val cert = mockk<java.security.cert.X509Certificate>(relaxed = true) { every { publicKey } returns kp.public }

        return mockk {
          every { getKey(any(), any()) } returns kp.private
          every { getCertificate(any()) } returns cert
        }
      }
    }
  }
}

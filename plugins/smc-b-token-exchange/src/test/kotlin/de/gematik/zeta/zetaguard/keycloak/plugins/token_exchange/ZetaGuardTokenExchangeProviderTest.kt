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
package de.gematik.zeta.zetaguard.keycloak.plugins.token_exchange

import de.gematik.zeta.zetaguard.keycloak.commons.captureLog
import de.gematik.zeta.zetaguard.keycloak.commons.server.CLAIM_CLIENT_STATEMENT
import de.gematik.zeta.zetaguard.keycloak.commons.server.KeycloakError
import de.gematik.zeta.zetaguard.keycloak.commons.server.SecurityProviderUtil.setupSecurityProviders
import de.gematik.zeta.zetaguard.keycloak.commons.server.generateKeyPair
import de.gematik.zeta.zetaguard.keycloak.commons.server.reportAuthenticationBypassAttack
import de.gematik.zeta.zetaguard.keycloak.commons.server.toDER
import de.gematik.zeta.zetaguard.keycloak.commons.shouldContainAll
import de.gematik.zeta.zetaguard.keycloak.commons.shouldNotContainAnyOf
import de.gematik.zeta.zetaguard.keycloak.commons.signedCertificate
import de.gematik.zeta.zetaguard.keycloak.pkcs12.KeystoreMetaService
import de.gematik.zeta.zetaguard.keycloak.plugins.trust.TrustMaterial
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.shouldBe
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkStatic
import io.mockk.unmockkStatic
import jakarta.ws.rs.core.MultivaluedHashMap
import java.security.KeyPair
import org.bouncycastle.asn1.x500.X500Name
import org.keycloak.OAuth2Constants.ACCESS_TOKEN_TYPE
import org.keycloak.OAuth2Constants.JWT_TOKEN_TYPE
import org.keycloak.common.crypto.CryptoIntegration
import org.keycloak.models.ClientModel
import org.keycloak.models.KeycloakSession
import org.keycloak.protocol.oidc.OIDCAdvancedConfigWrapper
import org.keycloak.protocol.oidc.TokenExchangeContext

private fun exchangeContext(subjectTokenType: String): TokenExchangeContext {
  val client = mockk<ClientModel>(relaxed = true)
  val wrapper = mockk<OIDCAdvancedConfigWrapper>()
  every { wrapper.isStandardTokenExchangeEnabled } returns true
  every { OIDCAdvancedConfigWrapper.fromClientModel(client) } returns wrapper

  val params = mockk<TokenExchangeContext.Params>()
  every { params.subjectToken } returns "subject-token"
  every { params.subjectTokenType } returns subjectTokenType

  val context = mockk<TokenExchangeContext>(relaxed = true)
  every { context.client } returns client
  every { context.params } returns params
  every { context.formParams } returns MultivaluedHashMap()
  every { context.unsupportedReason } returns null
  every { context.unsupportedReason = any() } answers { every { context.unsupportedReason } returns firstArg() }
  return context
}

/** SMC-B certificate as it is sent in the x5c header: subject with practice name, organization id, serial number and Telematik-ID. */
private const val SMCB_SERIAL = 987654321L
private const val SMCB_CN = "Marker-Praxis Dr. Test"
private const val SMCB_O = "Marker-Organisation 1-2-3"
private const val SMCB_TELEMATIK_ID = "1-MARKER-TELEMATIK-ID"

private fun smcbCertificate(subjectKeys: KeyPair, signerKeys: KeyPair, issuer: String) =
    signedCertificate(subjectKeys, signerKeys, X500Name("CN=$SMCB_CN,O=$SMCB_O,C=DE"), X500Name(issuer), SMCB_SERIAL, SMCB_TELEMATIK_ID)

/** Sets the protected `session` field, which Keycloak normally fills in `init`. Looked up through the class hierarchy. */
private fun ZetaGuardTokenExchangeProvider.setSession(session: KeycloakSession) {
  val field = generateSequence<Class<*>>(javaClass) { it.superclass }.flatMap { it.declaredFields.asSequence() }.first { it.name == "session" }
  field.isAccessible = true
  field.set(this, session)
}

private fun provider() = ZetaGuardTokenExchangeProvider(mockk(), mockk(), mockk(), mockk(), mockk())

class ZetaGuardTokenExchangeProviderTest : StringSpec({
  beforeSpec {
    setupSecurityProviders()
    CryptoIntegration.init(ZetaGuardTokenExchangeProviderTest::class.java.classLoader)
  }
  beforeTest { mockkStatic(OIDCAdvancedConfigWrapper::class) }
  afterTest { unmockkStatic(OIDCAdvancedConfigWrapper::class) }

  "supports JWT subject tokens (SMC-B)" {
    val context = exchangeContext(JWT_TOKEN_TYPE)

    provider().supports(context) shouldBe true
    context.unsupportedReason shouldBe null
  }

  // Keycloak's standard token exchange is disabled in the image: without a reason Keycloak would answer HTTP 500
  "declines access-token subjects with a reason" {
    val context = exchangeContext(ACCESS_TOKEN_TYPE)

    provider().supports(context) shouldBe false
    context.unsupportedReason shouldBe "Subject token type »$ACCESS_TOKEN_TYPE« is not supported"
  }

  "readClientStatement returns the map when the claim is a proper object" {
    val statement = mapOf("sub" to "abc")
    val claims = mapOf(CLAIM_CLIENT_STATEMENT to statement)
    claims.readClientStatement() shouldBe statement
  }

  "readClientStatement returns null when the claim is absent" {
    val claims = emptyMap<String, Any>()
    claims.readClientStatement() shouldBe null
  }

  // A_26661: a client_statement re-encoded as a JSON string (e.g. "{}") instead of an object must be rejected
  // with a normal validation error (-> HTTP 400), not crash the request with an uncaught ClassCastException
  // (-> HTTP 500 "unknown_error").
  "readClientStatement returns null, not a ClassCastException, when the claim is a JSON string instead of an object" {
    val claims = mapOf(CLAIM_CLIENT_STATEMENT to "{}")
    claims.readClientStatement() shouldBe null
  }

  // A_25744: the SMC-B certificate from the x5c header identifies an institution; a failed check must not write it to the log
  "verifyCertificate with an invalid SMC-B signature does not log DN, serial number, Telematik-ID or public key" {
    val issuerDN = "CN=GEM.SMCB-CA-Test,O=gematik Test,C=DE"
    val issuerKeys = generateKeyPair()
    val leafKeys = generateKeyPair()
    // known issuer, but the signature was made with another key
    val certificate = smcbCertificate(leafKeys, signerKeys = generateKeyPair(), issuer = issuerDN)
    val issuerCertificate = signedCertificate(issuerKeys, issuerKeys, X500Name(issuerDN), X500Name(issuerDN), 4711L)

    val smcb = mockk<KeystoreMetaService> { every { findIssuerCertificate(certificate) } returns issuerCertificate }
    val trustMaterial = mockk<TrustMaterial> { every { this@mockk.smcb } returns smcb }
    val exchangeProvider = ZetaGuardTokenExchangeProvider(mockk(), mockk(), trustMaterial, mockk(), mockk())
    exchangeProvider.setSession(mockk(relaxed = true))
    val context = mockk<ZetaGuardTokenExchangeContext> {
      every { this@mockk.certificate } returns certificate
      every { clientIP } returns "127.0.0.1"
    }

    val reported = mutableListOf<KeycloakError>()
    mockkStatic("de.gematik.zeta.zetaguard.keycloak.commons.server.AttackDetectionLoggerKt")
    try {
      every { any<KeycloakSession>().reportAuthenticationBypassAttack(capture(reported), any(), any()) } returns Unit
      val log = captureLog { exchangeProvider.verifyCertificate(context).isLeft() shouldBe true }

      // the log and the error reported as security event must not contain certificate data
      reported.size shouldBe 1
      val forbidden = listOf(SMCB_CN, SMCB_O, SMCB_TELEMATIK_ID, SMCB_SERIAL.toString(), certificate.toDER(), certificate.publicKey.toDER())
      log shouldNotContainAnyOf forbidden
      reported.single().toString() shouldNotContainAnyOf forbidden
      log shouldContainAll listOf("GEM.SMCB-CA-Test", "SignatureException")
    } finally {
      unmockkStatic("de.gematik.zeta.zetaguard.keycloak.commons.server.AttackDetectionLoggerKt")
    }
  }
})

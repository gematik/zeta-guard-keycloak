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
package de.gematik.zeta.zetaguard.keycloak.commons

import de.gematik.zeta.zetaguard.keycloak.commons.server.admission
import de.gematik.zeta.zetaguard.keycloak.commons.server.extractExtension
import de.gematik.zeta.zetaguard.keycloak.commons.server.firstAdmission
import de.gematik.zeta.zetaguard.keycloak.commons.server.firstProfession
import de.gematik.zeta.zetaguard.keycloak.commons.server.firstProfessionInfo
import de.gematik.zeta.zetaguard.keycloak.commons.server.isIntermediate
import de.gematik.zeta.zetaguard.keycloak.commons.server.isRoot
import de.gematik.zeta.zetaguard.keycloak.commons.server.subjectCommonName
import de.gematik.zeta.zetaguard.keycloak.commons.server.subjectOrganisationName
import de.gematik.zeta.zetaguard.keycloak.commons.server.validateCertificateChain
import de.gematik.zeta.zetaguard.keycloak.pkcs12.KeystoreService
import de.gematik.zeta.zetaguard.keycloak.pkcs12.RSA_ALLOW_UNSAFE_MOD
import io.kotest.assertions.arrow.core.shouldBeRight
import io.kotest.assertions.throwables.shouldNotThrowAny
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.collections.shouldContainAll
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.string.shouldNotContain
import io.kotest.matchers.string.shouldStartWith
import java.io.IOException
import java.math.BigInteger
import java.security.SecureRandom
import java.security.SignatureException
import org.bouncycastle.asn1.isismtt.x509.AdmissionSyntax
import org.bouncycastle.crypto.params.RSAKeyParameters
import org.bouncycastle.util.Properties as BcProperties

const val KEYSTORE_PASSWORD = "tyqvHpFoHdu68yRE+0F4q/I"

class KeystoreServiceTest : ZetaGuardFunSpec() {
  init {
    val stream = SMCBTokenHelper::class.java.getResourceAsStream("/smcb-certificates.p12")!!
    val objectUnderTest = KeystoreService("SMC-B", stream, KEYSTORE_PASSWORD)
    val intermediateCertificate = objectUnderTest.findCertificate(CRT_GEMATIK_INTERMEDIATE)!!
    val smcb = SMCBTokenHelper()

    test("Wrong password") {
      val stream = KeystoreServiceTest::class.java.getResourceAsStream("/smcb-certificates.p12")!!
      val message = shouldThrow<IOException> { KeystoreService("SMC-B", stream, "wrong").aliases() }.message!!

      message shouldContain "password"
    }

    test("Read certificates") {
      val aliases = objectUnderTest.aliases()

      aliases shouldContainAll listOf(CRT_GEMATIK_LEAF.uppercase(), CRT_GEMATIK_INTERMEDIATE.uppercase())

      objectUnderTest.hasCertificate("jens.smcb-ca21_test-only") shouldBe false
      objectUnderTest.hasCertificate(CRT_GEMATIK_ROOT) shouldBe true

      objectUnderTest.hasCertificate(intermediateCertificate) shouldBe true

      val gematik = objectUnderTest.findCertificate(CRT_GEMATIK_ROOT).shouldNotBeNull()
      gematik.isRoot() shouldBe true
      gematik.isIntermediate() shouldBe false
      gematik.publicKey.algorithm shouldBe "EC"

      intermediateCertificate.isRoot() shouldBe false
      intermediateCertificate.isIntermediate() shouldBe true
      smcb.leafCertificate.issuerX500Principal shouldBe intermediateCertificate.subjectX500Principal
      objectUnderTest.findIssuerCertificate(smcb.leafCertificate) shouldBe intermediateCertificate
    }

    test("Checking gematik certificates") {
      smcb.leafCertificate.subjectCommonName() shouldStartWith CRT_GEMATIK_LEAF_NAME
      smcb.leafCertificate.subjectOrganisationName() shouldBe CRT_GEMATIK_LEAF_ORGANISATION

      val professionInfo = smcb.leafCertificate.extractExtension<AdmissionSyntax>(admission)?.firstAdmission()?.firstProfessionInfo()!!
      val professionIdentifier = professionInfo.firstProfession()!!
      val professionOID = professionIdentifier.id
      val telematikID = professionInfo.registrationNumber

      professionOID shouldBe betriebsstaetteArzt.id
      telematikID shouldStartWith TELEMATIK_ID

      validateCertificateChain(intermediateCertificate, listOf(smcb.leafCertificate)).shouldBeRight()
    }

    test("Checking zipped certificates") {
      smcb.clientCertificateService.getPrivateKey(10).shouldNotBeNull()
      smcb.clientCertificateService.getPrivateKey(100).shouldNotBeNull()

      validateCertificateChain(intermediateCertificate, listOf(smcb.clientCertificateService.getCertificate(10))).shouldBeRight()
      validateCertificateChain(intermediateCertificate, listOf(smcb.clientCertificateService.getCertificate(100))).shouldBeRight()
    }

    test("Check public key validation") {
      intermediateCertificate.javaClass.name shouldStartWith "org.bouncycastle"

      val exception = shouldThrow<SignatureException> { intermediateCertificate.verify(intermediateCertificate.publicKey) }.message

      exception shouldNotContain "Curve not supported"
      exception shouldBe "certificate does not verify with supplied key"
    }

    test("Leaf certificate private key") { smcb.publicKey shouldBe smcb.leafCertificate.publicKey }

    // The two tests below guard the startup time of the TPM truststore, see KeystoreService.keystore. Both pin
    // behaviour rather than a timing, so they stay stable in CI — a BouncyCastle upgrade that drops or renames the
    // override would otherwise leave the fix silently ineffective and put the 40-65 s back on the readiness path.
    test("The override switches off BouncyCastle's Miller-Rabin test over an RSA modulus") {
      // A prime "modulus" is exactly what enhancedMRProbablePrimeTest rejects, and the only cheap way to observe
      // from the outside whether that test ran at all.
      val prime = BigInteger.probablePrime(512, SecureRandom())
      val exponent = BigInteger.valueOf(65537)

      shouldThrow<IllegalArgumentException> { RSAKeyParameters(false, prime, exponent) }
          .message shouldBe "RSA modulus is not composite"

      BcProperties.setThreadOverride(RSA_ALLOW_UNSAFE_MOD, true)

      try {
        shouldNotThrowAny { RSAKeyParameters(false, prime, exponent) }
      } finally {
        BcProperties.removeThreadOverride(RSA_ALLOW_UNSAFE_MOD)
      }
    }

    test("Loading a keystore leaves no override behind on the loading thread") {
      // Without the finally in KeystoreService the override would stick to whichever thread happened to trigger the
      // lazy load — a Keycloak worker or the reload timer — and weaken every later RSA key parsed there.
      val stream = KeystoreServiceTest::class.java.getResourceAsStream("/smcb-certificates.p12")!!

      KeystoreService("SMC-B", stream, KEYSTORE_PASSWORD).aliases().shouldNotBeNull()

      BcProperties.isOverrideSet(RSA_ALLOW_UNSAFE_MOD) shouldBe false
    }
  }
}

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
package de.gematik.zeta.zetaguard.keycloak.pkcs12

import java.io.InputStream
import java.security.KeyStore
import java.security.KeyStoreException
import java.security.PrivateKey
import java.security.cert.X509Certificate
import javax.security.auth.x500.X500Principal
import org.bouncycastle.jce.provider.BouncyCastleProvider.PROVIDER_NAME
import org.bouncycastle.util.Properties as BcProperties
import org.keycloak.common.util.KeystoreUtil.KeystoreFormat.PKCS12

/**
 * BouncyCastle switch that turns off the sanity checks on an RSA modulus — see [KeystoreService.keystore].
 *
 * Public so a test can pin the behaviour this name buys us; nothing but [KeystoreService] should set it.
 */
const val RSA_ALLOW_UNSAFE_MOD = "org.bouncycastle.rsa.allow_unsafe_mod"

open class KeystoreService(name: String, stream: InputStream, password: String) {
  /**
   * The parsed PKCS12, with BouncyCastle's RSA modulus validation switched off for the duration of the load.
   *
   * `PKCS12KeyStoreSpi.engineLoad` calls `getPublicKey()` on every bag to derive a `SubjectKeyIdentifier`. With BC as
   * the default provider that runs `RSAKeyParameters.validate()`, whose Miller-Rabin test over a 2048 bit modulus
   * dominates the cost of loading the TPM truststore with its ~2000 certificates — right on the startup and readiness
   * path, where it has been seen to take up to 40-65 s.
   *
   * The override is thread local and lifted again in `finally`, so it covers this load and nothing else:
   * client-supplied certificates keep going through the full validation. Giving up the »modulus is even / has a small
   * prime factor / is itself prime« checks for our own trust roots is acceptable — the material comes from
   * provisioning and is trusted by definition.
   *
   * The switch is undocumented upstream; it only exists in `RSAKeyParameters.java` and in BC's own tests, so
   * KeystoreServiceTest pins its effect rather than its name. Verified identical in 1.85 and in 1.87.
   *
   * BouncyCastle also stays the parser here on purpose. These certificates end up as `TrustAnchor` in BC's PKIX
   * (`validateCertificateChain`), and `RSAUtil.generatePublicKeyParameter` only reuses the parameters built here when
   * the key is a `BCRSAPublicKey` — a certificate parsed by another provider would be validated again on its first
   * use. More importantly, another provider would also change alias handling and how strictly certificates are
   * parsed, against a file produced outside this repository.
   */
  private val keystore: KeyStore by lazy {
    stream.use {
      BcProperties.setThreadOverride(RSA_ALLOW_UNSAFE_MOD, true)

      try {
        KeyStore.getInstance(PKCS12.name, PROVIDER_NAME).apply { load(stream, password.toCharArray()) }
      } finally {
        BcProperties.removeThreadOverride(RSA_ALLOW_UNSAFE_MOD)
      }
    }
  }

  private val certificates: Map<String, X509Certificate> by lazy {
    val aliases = keystore.aliases().toList().map { it.uppercase() }.toSet()

    if (aliases.isEmpty()) {
      throw KeyStoreException("Keystore »${name}« does not contain any certificates with CA friendly names (aka aliases)")
    }

    aliases.associateWith { getCertificate(it) }
  }

  private val certificatesBySubject: Map<X500Principal, X509Certificate> by lazy {
    certificates.values.associateBy {
      it.subjectX500Principal
    }
  }

  protected val aliasBySubject: Map<X500Principal, String> by lazy { certificates.map { it.value.subjectX500Principal to it.key }.toMap() }

  fun aliases() = certificates.keys

  fun hasCertificate(name: String) = aliases().contains(name.uppercase())

  fun hasCertificate(certificate: X509Certificate) = certificatesBySubject[certificate.subjectX500Principal] == certificate

  fun getPrivateKey(name: String, password: String): PrivateKey {
    val key = keystore.getKey(name.uppercase(), password.toCharArray()) ?: keystore.getCertificate(name)

    requireNotNull(key) { "Private key »$name« not found." }

    return key as PrivateKey
  }

  fun findCertificate(name: String): X509Certificate? = certificates[name.uppercase()]

  fun findIssuerCertificate(certificate: X509Certificate): X509Certificate? = certificatesBySubject[certificate.issuerX500Principal]

  private fun getCertificate(name: String): X509Certificate {
    val certificate = keystore.getCertificate(name.uppercase())
      ?: keystore.getCertificate(name)
      ?: error("Certificate »$name« not found.")

    return certificate as X509Certificate
  }
}

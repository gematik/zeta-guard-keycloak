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
import de.gematik.zeta.zetaguard.keycloak.commons.server.signingAlgorithm
import java.math.BigInteger
import java.security.KeyPair
import java.security.cert.X509Certificate
import java.util.Date
import java.util.concurrent.TimeUnit
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.isismtt.x509.AdmissionSyntax
import org.bouncycastle.asn1.isismtt.x509.Admissions
import org.bouncycastle.asn1.isismtt.x509.ProfessionInfo
import org.bouncycastle.asn1.x500.DirectoryString
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder

/**
 * Creates a certificate for [subjectKeys] with the given subject and issuer, signed with [signerKeys]. Test scope only, shared via the commons-server
 * test-jar.
 *
 * Passing other keys than the issuer's as [signerKeys] yields a certificate with an invalid signature. With [telematikId] an admission extension
 * carrying it as registration number is added.
 */
fun signedCertificate(
    subjectKeys: KeyPair,
    signerKeys: KeyPair,
    subject: X500Name,
    issuer: X500Name,
    serial: Long,
    telematikId: String? = null,
): X509Certificate {
  val now = System.currentTimeMillis()
  val builder = JcaX509v3CertificateBuilder(
      issuer,
      BigInteger.valueOf(serial),
      Date(now),
      Date(now + TimeUnit.DAYS.toMillis(1)),
      subject,
      subjectKeys.public
  )
  if (telematikId != null) {
    val professionInfo = ProfessionInfo(
        null,
        arrayOf(DirectoryString("Arzt")),
        arrayOf(ASN1ObjectIdentifier("1.2.276.0.76.4.30")),
        telematikId,
        null,
    )
    val admissions = Admissions(
        null,
        null,
        arrayOf(professionInfo),
    )
    builder.addExtension(
        admission,
        false,
        AdmissionSyntax(null, DERSequence(admissions)),
    )
  }

  return JcaX509CertificateConverter().getCertificate(builder.build(JcaContentSignerBuilder(signerKeys.signingAlgorithm()).build(signerKeys.private)))
}

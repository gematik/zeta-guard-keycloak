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

import io.kotest.core.spec.style.FunSpec
import io.kotest.datatest.withData
import io.kotest.matchers.shouldBe

class FederationUtilTest :
    FunSpec({
      context("isValidIssuer accepts") {
        withData(
            nameFn = { "»$it«" },
            "https://idp.example",
            "http://idp.example",
            "https://idp.example:8443",
            "https://idp.example/path/to/idp",
            "https://127.0.0.1:8443/idp",
        ) {
          it.isValidIssuer() shouldBe true
        }
      }

      context("isValidIssuer rejects") {
        withData(
            nameFn = { "»$it«" },
            "",
            "idp.example",
            "/idp",
            "//idp.example",
            "ftp://idp.example",
            "file:///etc/passwd",
            "https://",
            "https:///path",
            "https://idp.example?x=1",
            "https://idp.example?",
            "https://idp.example#frag",
            "https://idp.example#",
            "https://user@idp.example",
            "https://user:secret@idp.example",
            "https://idp example",
            "https://idp.example:notaport",
        ) {
          it.isValidIssuer() shouldBe false
        }
      }
    })

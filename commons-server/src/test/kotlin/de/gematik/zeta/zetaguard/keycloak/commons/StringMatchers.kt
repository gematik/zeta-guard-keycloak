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

import io.kotest.assertions.assertSoftly
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.string.shouldNotContain

/**
 * Kotest has no String variants of `shouldContainAll` / `shouldNotContainAnyOf` (only for collections). These soft assertions report every
 * deviation of the list in one failure message instead of stopping at the first. Test scope only, shared via the commons-server test-jar.
 */
infix fun String.shouldContainAll(expected: List<String>) = assertSoftly(this) { expected.forEach { shouldContain(it) } }

infix fun String.shouldNotContainAnyOf(forbidden: List<String>) = assertSoftly(this) { forbidden.forEach { shouldNotContain(it) } }

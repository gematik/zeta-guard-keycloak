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
import arrow.core.left
import arrow.core.right
import de.gematik.zeta.zetaguard.keycloak.commons.ZetaGuardFunSpec
import io.kotest.assertions.arrow.core.shouldBeLeft
import io.kotest.assertions.arrow.core.shouldBeRight
import io.kotest.matchers.maps.shouldBeEmpty
import io.kotest.matchers.maps.shouldContainExactly
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.mockk.every
import io.mockk.mockk
import io.mockk.verify
import jakarta.ws.rs.ServiceUnavailableException
import org.keycloak.models.KeycloakSession
import org.keycloak.models.SingleUseObjectProvider

private const val STATEMENT = ENTITY_STATEMENT_KEY
private const val ENTITY_ID = "https://zeta.example/realms/zeta-guard"
private const val OTHER_ENTITY_ID = "https://forged.example/realms/zeta-guard"

/** Key of the store entry for [entityId]. */
private fun key(entityId: String = ENTITY_ID) = "$STATEMENT:$entityId"

/** A store entry as the cache writes it. */
private fun entry(statement: String) = mapOf(STATEMENT to statement)

/** A provider whose `createStatement` returns [statements] on consecutive calls, for any entity id. */
private fun provider(vararg statements: Either<Exception, String>) = mockk<ZetaGuardEntityStatementProvider> {
  if (statements.isNotEmpty()) every { createStatement(any()) } returnsMany statements.toList()
}

/** Keycloak's single-use object store, backed by [entries]; [lifespans] records the lifespan of each `put`. */
private class Store {
  val entries = mutableMapOf<String, Map<String, String>>()
  val lifespans = mutableMapOf<String, Long>()

  val singleUse = mockk<SingleUseObjectProvider> {
    every { this@mockk[any()] } answers { entries[firstArg()] }
    every { put(any(), any(), any()) } answers {
      entries[firstArg()] = thirdArg()
      lifespans[firstArg()] = secondArg()
    }
  }
  val session = mockk<KeycloakSession> { every { singleUseObjects() } returns singleUse }

  fun cache(provider: ZetaGuardEntityStatementProvider) = EntityStatementCache(session, DEFAULT_ENTITY_STATEMENT_CACHE_SECONDS, provider)
}

class EntityStatementCacheTest : ZetaGuardFunSpec() {
  init {
    test("a missing statement is created for the entity id and stored with the cache's max age") {
      val store = Store()
      val provider = provider("statement".right())

      store.cache(provider).getEntityStatement(ENTITY_ID).shouldBeRight() shouldBe "statement"

      verify(exactly = 1) { provider.createStatement(ENTITY_ID) }
      store.entries shouldContainExactly mapOf(key() to entry("statement"))
      store.lifespans[key()] shouldBe DEFAULT_ENTITY_STATEMENT_CACHE_SECONDS
    }

    test("a stored statement is served without creating a new one") {
      val store = Store().apply { entries[key()] = entry("cached") }
      val provider = provider()

      store.cache(provider).getEntityStatement(ENTITY_ID).shouldBeRight() shouldBe "cached"

      verify(exactly = 0) { provider.createStatement(any()) }
      verify(exactly = 0) { store.singleUse.put(any(), any(), any()) }
    }

    test("the statement is created only once for consecutive requests") {
      val store = Store()
      val provider = provider("first".right(), "second".right())

      repeat(3) { store.cache(provider).getEntityStatement(ENTITY_ID).shouldBeRight() shouldBe "first" }

      verify(exactly = 1) { provider.createStatement(ENTITY_ID) }
    }

    test("an expired statement, i.e. one missing in the store, is created anew") {
      val store = Store()
      val cache = store.cache(provider("first".right(), "second".right()))

      cache.getEntityStatement(ENTITY_ID).shouldBeRight() shouldBe "first"
      store.entries.clear()
      cache.getEntityStatement(ENTITY_ID).shouldBeRight() shouldBe "second"
    }

    test("an entry without a statement is ignored") {
      val store = Store().apply { entries[key()] = emptyMap() }

      store.cache(provider("statement".right())).getEntityStatement(ENTITY_ID).shouldBeRight() shouldBe "statement"
      store.entries[key()] shouldBe entry("statement")
    }

    test("an entry of the previous version without the entity id in its key is not served") {
      val store = Store().apply { entries[STATEMENT] = entry("old") }

      store.cache(provider("statement".right())).getEntityStatement(ENTITY_ID).shouldBeRight() shouldBe "statement"
    }

    test("a request with a forged host name does not get the regular statement, nor is its statement served to others") {
      val store = Store()
      val provider = provider("regular".right(), "forged".right())
      val cache = store.cache(provider)

      cache.getEntityStatement(ENTITY_ID).shouldBeRight() shouldBe "regular"
      cache.getEntityStatement(OTHER_ENTITY_ID).shouldBeRight() shouldBe "forged"
      cache.getEntityStatement(ENTITY_ID).shouldBeRight() shouldBe "regular"
      cache.getEntityStatement(OTHER_ENTITY_ID).shouldBeRight() shouldBe "forged"

      verify(exactly = 1) { provider.createStatement(ENTITY_ID) }
      verify(exactly = 1) { provider.createStatement(OTHER_ENTITY_ID) }
      store.entries shouldContainExactly mapOf(key() to entry("regular"), key(OTHER_ENTITY_ID) to entry("forged"))
    }

    test("failures are passed on and not cached") {
      val store = Store()
      val cache = store.cache(provider(ServiceUnavailableException("HSM unavailable").left(), "statement".right()))

      cache.getEntityStatement(ENTITY_ID).shouldBeLeft().shouldBeInstanceOf<ServiceUnavailableException>()
      store.entries.shouldBeEmpty()

      cache.getEntityStatement(ENTITY_ID).shouldBeRight() shouldBe "statement"
    }
  }
}

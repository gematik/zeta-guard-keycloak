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
package de.gematik.zeta.zetaguard.keycloak.plugins

import de.gematik.zeta.zetaguard.keycloak.plugins.ratelimit.CONFIG_RATE_LIMIT_MAX_REQUESTS
import de.gematik.zeta.zetaguard.keycloak.plugins.ratelimit.CONFIG_RATE_LIMIT_WINDOW_SECONDS
import de.gematik.zeta.zetaguard.keycloak.plugins.ratelimit.ClientRateLimitService
import de.gematik.zeta.zetaguard.keycloak.plugins.ratelimit.ClientRateLimitServiceFactory
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.mockk.every
import io.mockk.mockk
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import org.keycloak.Config
import org.keycloak.models.KeycloakSession
import org.keycloak.models.SingleUseObjectProvider

private const val CLIENT = "mobile-client"
private const val SERVICE = "email-otp"

@Suppress("BlockingMethodInNonBlockingContext")
class ClientRateLimitServiceTest : FunSpec() {
  private var now = 1000L

  init {
    beforeTest { now = 1000L }

    test("by default the factory creates a service granting 5 requests per hour, then denies") {
      val rateLimit = rateLimit(sessionWithStore())

      rateLimit.maxRequests shouldBe 5
      rateLimit.windowSeconds shouldBe 3600L
      repeat(5) { rateLimit.tryAcquire(CLIENT, SERVICE) shouldBe true }
      rateLimit.tryAcquire(CLIENT, SERVICE) shouldBe false
      rateLimit.remainingRequests(CLIENT, SERVICE) shouldBe 0
    }

    test("an request becomes available again one window after it was used (sliding window)") {
      val rateLimit = rateLimit(sessionWithStore())

      rateLimit.tryAcquire(CLIENT, SERVICE) shouldBe true
      now += 1800
      repeat(4) { rateLimit.tryAcquire(CLIENT, SERVICE) shouldBe true }
      rateLimit.tryAcquire(CLIENT, SERVICE) shouldBe false

      // the first request expires, the other four are still within the hour
      now += 1800
      rateLimit.remainingRequests(CLIENT, SERVICE) shouldBe 1
      rateLimit.tryAcquire(CLIENT, SERVICE) shouldBe true
      rateLimit.tryAcquire(CLIENT, SERVICE) shouldBe false

      now += 1800
      rateLimit.remainingRequests(CLIENT, SERVICE) shouldBe 4
    }

    test("requests are counted per client and per service") {
      val rateLimit = rateLimit(sessionWithStore())

      repeat(5) { rateLimit.tryAcquire(CLIENT, SERVICE) shouldBe true }

      rateLimit.tryAcquire("other-client", SERVICE) shouldBe true
      rateLimit.tryAcquire(CLIENT, "other-service") shouldBe true
      // service and client id can't be combined into a colliding key
      rateLimit.tryAcquire("otp:$CLIENT", "email") shouldBe true
      rateLimit.remainingRequests("otp:$CLIENT", "email") shouldBe 4
    }

    test("limit and window are configured via the factory's SPI options") {
      val rateLimit = rateLimit(sessionWithStore(), config(maxRequests = 2, windowSeconds = 60))

      rateLimit.maxRequests shouldBe 2
      rateLimit.windowSeconds shouldBe 60L
      repeat(2) { rateLimit.tryAcquire(CLIENT, SERVICE) shouldBe true }
      rateLimit.tryAcquire(CLIENT, SERVICE) shouldBe false
      now += 60
      rateLimit.tryAcquire(CLIENT, SERVICE) shouldBe true
    }

    test("invalid SPI options fail the factory's init") {
      shouldThrow<IllegalArgumentException> { ClientRateLimitServiceFactory().init(config(maxRequests = 0)) }
      shouldThrow<IllegalArgumentException> { ClientRateLimitServiceFactory().init(config(windowSeconds = -1)) }
    }

    test("concurrent requests never get more than the allowed requests") {
      val rateLimit = rateLimit(sessionWithStore())
      val granted = AtomicInteger()
      val executor = Executors.newFixedThreadPool(16)

      repeat(200) { executor.submit { if (rateLimit.tryAcquire(CLIENT, SERVICE)) granted.incrementAndGet() } }
      executor.shutdown()
      executor.awaitTermination(10, TimeUnit.SECONDS) shouldBe true

      granted.get() shouldBe 5
    }
  }

  private fun rateLimit(session: KeycloakSession, config: Config.Scope = config()): ClientRateLimitService =
      ClientRateLimitServiceFactory().apply { init(config) }.create(session)

  /** Like Keycloak's scope: an option that isn't set yields the given default. */
  private fun config(maxRequests: Int? = null, windowSeconds: Long? = null) =
      mockk<Config.Scope>().also {
        every { it.getInt(CONFIG_RATE_LIMIT_MAX_REQUESTS, any()) } answers { maxRequests ?: secondArg() }
        every { it.getLong(CONFIG_RATE_LIMIT_WINDOW_SECONDS, any()) } answers { windowSeconds ?: secondArg() }
      }

  /** In-memory store with atomic putIfAbsent and lifespan-based expiry, like Keycloak's Infinispan-backed store. */
  private fun sessionWithStore(): KeycloakSession {
    val expiresAt = ConcurrentHashMap<String, Long>()
    val singleUse = mockk<SingleUseObjectProvider>()
    val session = mockk<KeycloakSession>()

    every { singleUse.putIfAbsent(any(), any()) } answers {
      val lifespan = secondArg<Long>()
      var stored = false
      expiresAt.compute(firstArg()) { _, expiry -> if (expiry != null && expiry > now) expiry else (now + lifespan).also { stored = true } }
      stored
    }
    every { singleUse.contains(any()) } answers { (expiresAt[firstArg()] ?: 0) > now }
    every { session.singleUseObjects() } returns singleUse

    return session
  }
}

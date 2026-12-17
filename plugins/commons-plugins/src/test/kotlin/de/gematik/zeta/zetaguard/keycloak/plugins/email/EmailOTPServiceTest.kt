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
package de.gematik.zeta.zetaguard.keycloak.plugins.email

import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.longs.shouldBeLessThan
import io.kotest.matchers.maps.shouldBeEmpty
import io.kotest.matchers.maps.shouldContain
import io.kotest.matchers.maps.shouldContainAll
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldHaveLength
import io.kotest.matchers.string.shouldMatch
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkStatic
import io.mockk.slot
import io.mockk.unmockkStatic
import io.mockk.verify
import java.util.concurrent.ConcurrentHashMap
import org.keycloak.Config
import org.keycloak.common.util.Time
import org.keycloak.models.KeycloakSession
import org.keycloak.models.SingleUseObjectProvider

private const val MOBILE_CLIENT = "mobile-client"
private const val STORE_KEY = "${EMAIL_OTP_STORE_PREFIX}${MOBILE_CLIENT}"

class EmailOTPServiceTest : FunSpec() {
  var time = 1000L

  init {
    beforeTest {
      mockkStatic(Time::currentTimeSeconds)
      every { Time.currentTimeSeconds() } answers { time++ }
    }

    afterTest {
      unmockkStatic(Time::currentTimeSeconds)
    }

    test("issue stores a numeric OTP and verify consumes it once") {
      val (session, singleUse) = sessionWithStore()
      val otp = issueOTP(session, MOBILE_CLIENT, "alice@example.de")

      otp.shouldHaveLength(6)
      otp shouldMatch Regex("\\d{6}")
      // the address itself is not stored
      verify { singleUse.put("zeta-email-otp:mobile-client", 300L, match { it["otp"] == otp && it["email"] != "alice@example.de" }) }

      verifyOTP(session, MOBILE_CLIENT, otp, "alice@example.de") shouldBe true
      verifyOTP(session, MOBILE_CLIENT, otp, "alice@example.de") shouldBe false
    }

    test("verify accepts the code only for the address it was issued for") {
      val (session) = sessionWithStore()
      val otp = issueOTP(session, MOBILE_CLIENT, "alice@example.de")

      verifyOTP(session, MOBILE_CLIENT, otp, "mallory@example.de") shouldBe false
      verifyOTP(session, MOBILE_CLIENT, otp, null) shouldBe false
      // the challenge stays open, spelling of the address does not matter
      verifyOTP(session, MOBILE_CLIENT, otp, " Alice@Example.de ") shouldBe true
    }

    test("verify rejects blank and wrong codes") {
      val (session) = sessionWithStore()
      issueOTP(session, MOBILE_CLIENT, "alice@example.de")

      verifyOTP(session, MOBILE_CLIENT, null, "alice@example.de") shouldBe false
      verifyOTP(session, MOBILE_CLIENT, " ", "alice@example.de") shouldBe false
      verifyOTP(session, MOBILE_CLIENT, "abcdef", "alice@example.de") shouldBe false
    }

    test("every failed attempt increments the stored attempt counter") {
      val (session, _, store) = sessionWithStore()
      val otp = issueOTP(session, MOBILE_CLIENT, "alice@example.de")
      store[STORE_KEY]!! shouldContain ("attempts" to "0")

      verifyOTP(session, MOBILE_CLIENT, wrongCode(otp), "alice@example.de") shouldBe false
      store[STORE_KEY]!! shouldContain ("attempts" to "1")

      // a wrong address counts as a failed attempt, too
      verifyOTP(session, MOBILE_CLIENT, otp, "mallory@example.de") shouldBe false
      store[STORE_KEY]!! shouldContainAll mapOf("attempts" to "2", "otp" to otp)
    }

    test("blank input is rejected without consuming an attempt") {
      val (session, _, store) = sessionWithStore()
      issueOTP(session, MOBILE_CLIENT, "alice@example.de")

      repeat(EMAIL_OTP_MAX_ATTEMPTS + 1) {
        verifyOTP(session, MOBILE_CLIENT, null, "alice@example.de") shouldBe false
        verifyOTP(session, MOBILE_CLIENT, "123456", " ") shouldBe false
      }

      store[STORE_KEY]!! shouldContain ("attempts" to "0")
    }

    test("the correct code is accepted on the last allowed attempt") {
      val (session, _, store) = sessionWithStore()
      val otp = issueOTP(session, MOBILE_CLIENT, "alice@example.de")

      repeat(EMAIL_OTP_MAX_ATTEMPTS - 1) { verifyOTP(session, MOBILE_CLIENT, wrongCode(otp), "alice@example.de") shouldBe false }

      verifyOTP(session, MOBILE_CLIENT, otp, "alice@example.de") shouldBe true
      store.shouldBeEmpty()
    }

    test("after the maximum number of failed attempts even the correct code is rejected and the challenge is dropped") {
      val (session, _, store) = sessionWithStore()
      val otp = issueOTP(session, MOBILE_CLIENT, "alice@example.de")

      repeat(EMAIL_OTP_MAX_ATTEMPTS - 1) { verifyOTP(session, MOBILE_CLIENT, wrongCode(otp), "alice@example.de") shouldBe false }
      store[STORE_KEY]!! shouldContain ("attempts" to (EMAIL_OTP_MAX_ATTEMPTS - 1).toString())

      // the last failure is not written back
      verifyOTP(session, MOBILE_CLIENT, wrongCode(otp), "alice@example.de") shouldBe false
      store.shouldBeEmpty()

      // nothing left to verify against
      verifyOTP(session, MOBILE_CLIENT, otp, "alice@example.de") shouldBe false
    }

    test("a stored challenge with exhausted attempts rejects even the correct code") {
      val (session, _, store) = sessionWithStore()
      val otp = issueOTP(session, MOBILE_CLIENT, "alice@example.de")
      store[STORE_KEY] = EmailOTPRequest(store[STORE_KEY]!!).apply { attempts = EMAIL_OTP_MAX_ATTEMPTS }

      verifyOTP(session, MOBILE_CLIENT, otp, "alice@example.de") shouldBe false
      store.shouldBeEmpty()
    }

    test("the correct code is rejected after the expiry time even if the store still holds it") {
      val (session, _, store) = sessionWithStore()
      val otp = issueOTP(session, MOBILE_CLIENT, "alice@example.de")

      withTimeOffset(EMAIL_OTP_TTL_SECONDS.toInt()) { verifyOTP(session, MOBILE_CLIENT, otp, "alice@example.de") shouldBe false }

      store.shouldBeEmpty()
    }

    test("the correct code is accepted until just before the expiry time") {
      val (session) = sessionWithStore()
      val otp = issueOTP(session, MOBILE_CLIENT, "alice@example.de")

      withTimeOffset(EMAIL_OTP_TTL_SECONDS.toInt() - 2) { verifyOTP(session, MOBILE_CLIENT, otp, "alice@example.de") shouldBe true }
    }

    test("issuing a new code resets the attempt counter") {
      val (session, _, store) = sessionWithStore()
      val first = issueOTP(session, MOBILE_CLIENT, "alice@example.de")
      repeat(EMAIL_OTP_MAX_ATTEMPTS) { verifyOTP(session, MOBILE_CLIENT, wrongCode(first), "alice@example.de") shouldBe false }

      val second = issueOTP(session, MOBILE_CLIENT, "alice@example.de")
      store[STORE_KEY]!! shouldContain ("attempts" to "0")
      verifyOTP(session, MOBILE_CLIENT, second, "alice@example.de") shouldBe true
    }

    test("issue stores the absolute expiry time of the code") {
      val (session, _, store) = sessionWithStore()

      issueOTP(session, MOBILE_CLIENT, "alice@example.de")

      EmailOTPRequest(store[STORE_KEY]!!).expiresAt shouldBe time - 1 + EMAIL_OTP_TTL_SECONDS
    }

    test("a failed attempt keeps the remaining lifetime of the code") {
      val (session, singleUse) = sessionWithStore()
      val otp = issueOTP(session, MOBILE_CLIENT, "alice@example.de")
      val lifespan = slot<Long>()

      every { singleUse.put(STORE_KEY, capture(lifespan), any()) } answers { }

      withTimeOffset(100) { verifyOTP(session, MOBILE_CLIENT, wrongCode(otp), "alice@example.de") shouldBe false }

      lifespan.captured shouldBeLessThan EMAIL_OTP_TTL_SECONDS
    }

    test("a failed attempt after the expiry time drops the challenge") {
      val (session, _, store) = sessionWithStore()
      val otp = issueOTP(session, MOBILE_CLIENT, "alice@example.de")

      withTimeOffset(EMAIL_OTP_TTL_SECONDS.toInt()) { verifyOTP(session, MOBILE_CLIENT, wrongCode(otp), "alice@example.de") shouldBe false }

      store.shouldBeEmpty()
      verifyOTP(session, MOBILE_CLIENT, otp, "alice@example.de") shouldBe false
    }

    test("verify takes the challenge with an atomic remove and never reads it separately") {
      val (session, singleUse) = sessionWithStore()
      val otp = issueOTP(session, MOBILE_CLIENT, "alice@example.de")

      verifyOTP(session, MOBILE_CLIENT, wrongCode(otp), "alice@example.de") shouldBe false
      verifyOTP(session, MOBILE_CLIENT, otp, "alice@example.de") shouldBe true

      verify(exactly = 0) { singleUse[any()] }
      verify(exactly = 2) { singleUse.remove(STORE_KEY) }
    }

    test("a malformed stored challenge fails and is dropped") {
      val corruptions: List<MutableMap<String, String>.() -> Unit> = listOf(
          { remove("attempts") },
          { put("attempts", "not-a-number") },
          { remove("otp") },
          { remove("email") },
          { remove("expires_at") },
          { put("expires_at", "") },
      )

      corruptions.forEach { corrupt ->
        val (session, _, store) = sessionWithStore()
        val otp = issueOTP(session, MOBILE_CLIENT, "alice@example.de")
        store[STORE_KEY] = store[STORE_KEY]!!.toMutableMap().apply(corrupt)

        // the correct code, so that every field is evaluated
        shouldThrow<IllegalStateException> { verifyOTP(session, MOBILE_CLIENT, otp, "alice@example.de") }
        store.shouldBeEmpty()
      }
    }

    test("invalidate drops an open challenge") {
      val (session, _, store) = sessionWithStore()
      val otp = issueOTP(session, MOBILE_CLIENT, "alice@example.de")

      service(session).invalidate(MOBILE_CLIENT)

      store.shouldBeEmpty()
      verifyOTP(session, MOBILE_CLIENT, otp, "alice@example.de") shouldBe false
    }

    test("by default the factory creates a service with 3 attempts within 5 minutes") {
      val (session, singleUse) = sessionWithStore()
      val service = DefaultEmailOTPServiceFactory().apply { init(config()) }.create(session)

      service.maxAttempts shouldBe 3
      service.ttlSeconds shouldBe 300L
      service.issueOTP(MOBILE_CLIENT, "alice@example.de")
      verify { singleUse.put(STORE_KEY, 300L, any()) }
    }

    test("attempts and lifetime are configured via the factory's SPI options") {
      val (session, singleUse, store) = sessionWithStore()
      val service = DefaultEmailOTPServiceFactory().apply { init(config(maxAttempts = 1, ttlSeconds = 60)) }.create(session)

      val otp = service.issueOTP(MOBILE_CLIENT, "alice@example.de")
      verify { singleUse.put(STORE_KEY, 60L, any()) }
      EmailOTPRequest(store[STORE_KEY]!!).expiresAt shouldBe time - 1 + 60

      // the first wrong code uses up the only attempt
      service.verifyOTP(MOBILE_CLIENT, wrongCode(otp), "alice@example.de") shouldBe false
      store.shouldBeEmpty()
      service.verifyOTP(MOBILE_CLIENT, otp, "alice@example.de") shouldBe false
    }

    test("invalid SPI options fail the factory's init") {
      shouldThrow<IllegalArgumentException> { DefaultEmailOTPServiceFactory().init(config(maxAttempts = 0)) }
      shouldThrow<IllegalArgumentException> { DefaultEmailOTPServiceFactory().init(config(ttlSeconds = -1)) }
    }

    test("EmailOTPRequest.incrementAttempts returns a copy and leaves the original untouched") {
      val request = EmailOTPRequest("fingerprint", "123456", 1)
      val incremented = request.incrementAttempts()

      incremented.attempts shouldBe 2
      incremented.otp shouldBe "123456"
      incremented.email shouldBe "fingerprint"
      request.attempts shouldBe 1
    }
  }

  private fun service(session: KeycloakSession) = EmailOTPService(session, EMAIL_OTP_MAX_ATTEMPTS, EMAIL_OTP_TTL_SECONDS)

  private fun issueOTP(session: KeycloakSession, clientId: String, email: String) = service(session).issueOTP(clientId, email)

  private fun verifyOTP(session: KeycloakSession, clientId: String, code: String?, email: String?) = service(session).verifyOTP(clientId, code, email)

  /** Like Keycloak's scope: an option that isn't set yields the given default. */
  private fun config(maxAttempts: Int? = null, ttlSeconds: Long? = null) =
      mockk<Config.Scope>().also {
        every { it.getInt(CONFIG_EMAIL_OTP_MAX_ATTEMPTS, any()) } answers { maxAttempts ?: secondArg() }
        every { it.getLong(CONFIG_EMAIL_OTP_TTL_SECONDS, any()) } answers { ttlSeconds ?: secondArg() }
      }

  private fun wrongCode(otp: String) = if (otp == "000000") "111111" else "000000"

  private inline fun <T> withTimeOffset(seconds: Int, block: () -> T): T {
    time += seconds
    try {
      return block()
    } finally {
      time -= seconds
    }
  }

  private fun sessionWithStore(): Triple<KeycloakSession, SingleUseObjectProvider, MutableMap<String, Map<String, String>>> {
    // like the real store, remove() hands an entry to one caller only
    val store = ConcurrentHashMap<String, Map<String, String>>()
    val singleUse = mockk<SingleUseObjectProvider>()
    val session = mockk<KeycloakSession>()

    every { singleUse.put(STORE_KEY, any(), any()) } answers { store[STORE_KEY] = thirdArg() }
    every { singleUse[STORE_KEY] } answers { store[STORE_KEY] }
    every { singleUse.remove(STORE_KEY) } answers { store.remove(STORE_KEY) }
    every { session.singleUseObjects() } returns singleUse

    return Triple(session, singleUse, store)
  }
}

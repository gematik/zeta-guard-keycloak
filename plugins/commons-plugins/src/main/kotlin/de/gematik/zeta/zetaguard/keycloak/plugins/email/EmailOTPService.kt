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

import de.gematik.zeta.zetaguard.keycloak.commons.server.EMAIL_OTP_PROVIDER_ID
import de.gematik.zeta.zetaguard.keycloak.commons.server.EMAIL_OTP_SPI_NAME
import de.gematik.zeta.zetaguard.keycloak.commons.server.logger
import de.gematik.zeta.zetaguard.keycloak.commons.server.toSpicyHash
import de.gematik.zeta.zetaguard.keycloak.plugins.email.OTPUtil.createOTP
import org.keycloak.Config
import org.keycloak.common.util.Time
import org.keycloak.models.KeycloakSession
import org.keycloak.models.KeycloakSessionFactory
import org.keycloak.models.SingleUseObjectProvider
import org.keycloak.provider.Provider
import org.keycloak.provider.ProviderFactory
import org.keycloak.provider.Spi

const val EMAIL_OTP_MAX_ATTEMPTS = 3
const val EMAIL_OTP_TTL_SECONDS = 300L

/** SPI option: attempts to enter a mailed code before it is rejected. */
const val CONFIG_EMAIL_OTP_MAX_ATTEMPTS = "max-attempts"

/** SPI option: lifetime of a mailed code in seconds. */
const val CONFIG_EMAIL_OTP_TTL_SECONDS = "ttl-seconds"

/** Key prefix in Keycloak's single-use object store; the entry of one client is `PREFIX + clientId`. */
const val EMAIL_OTP_STORE_PREFIX = "zeta-email-otp:"

private const val KEY_OTP = "otp"
private const val KEY_EMAIL = "email"
private const val KEY_ATTEMPTS = "attempts"
private const val KEY_EXPIRES_AT = "expires_at"

internal class EmailOTPRequest(map: Map<String, String>) : HashMap<String, String>(map) {
  fun incrementAttempts() = EmailOTPRequest(this).apply { attempts++ }

  constructor(email: String, otp: String, attempts: Int = 0, expiresAt: Long = Time.currentTimeSeconds() + EMAIL_OTP_TTL_SECONDS)
      : this(mapOf(KEY_EMAIL to email, KEY_OTP to otp, KEY_ATTEMPTS to attempts.toString(), KEY_EXPIRES_AT to expiresAt.toString()))

  val otp: String get() = get(KEY_OTP) ?: error("$KEY_OTP invalid")
  val email: String get() = get(KEY_EMAIL) ?: error("$KEY_EMAIL invalid")
  val expiresAt: Long get() = get(KEY_EXPIRES_AT)?.toLongOrNull() ?: error("$KEY_EXPIRES_AT invalid")
  var attempts: Int
    get() = get(KEY_ATTEMPTS)?.toIntOrNull() ?: error("$KEY_ATTEMPTS invalid")
    set(value) {
      set(KEY_ATTEMPTS, value.toString())
    }
}

/** SPI giving every 𝛇-Guard plugin an [EmailOTPService] via [KeycloakSession.emailOTPService]. */
class EmailOTPSpi : Spi {
  override fun isInternal() = false

  override fun getName() = EMAIL_OTP_SPI_NAME

  override fun getProviderClass() = EmailOTPService::class.java

  override fun getProviderFactoryClass() = EmailOTPServiceFactory::class.java
}

/** The [EmailOTPService] of this session. */
val KeycloakSession.emailOTPService: EmailOTPService get() = getProvider(EmailOTPService::class.java)

/**
 * Issues and verifies the one-time codes mailed to confirm an e-mail address. A code is valid for [ttlSeconds] and may be
 * entered at most [maxAttempts] times; each client has at most one open challenge, kept in Keycloak's single-use object store.
 */
class EmailOTPService(session: KeycloakSession, val maxAttempts: Int, val ttlSeconds: Long) : Provider {
  private val store: SingleUseObjectProvider = session.singleUseObjects()

  /** The code is bound to [email], the address it is sent to. */
  fun issueOTP(clientId: String, email: String) = createOTP().also {
    store.put(key(clientId), ttlSeconds, EmailOTPRequest(email.emailFingerprint(), it, expiresAt = Time.currentTimeSeconds() + ttlSeconds))
  }

  /** A code only confirms [email] if it was sent there. */
  fun verifyOTP(clientId: String, code: String?, email: String?): Boolean {
    if (code.isNullOrBlank() || email.isNullOrBlank()) {
      return false
    }

    val key = key(clientId)
    // As per the SingleUseObjectProvider contract, remove(key) must guarantee single-use semantics, aka atomic read
    val stored = store.remove(key)?.let { EmailOTPRequest(it) } ?: return false

    return when {
      stored.attempts >= maxAttempts -> false

      // don't rely on the store evicting the entry in time
      stored.expiresAt <= Time.currentTimeSeconds() -> false

      stored.otp != code || stored.email != email.emailFingerprint() -> {
        val remaining = stored.expiresAt - Time.currentTimeSeconds() // Maintain the original TTL
        val next = stored.incrementAttempts()

        if (remaining > 0 && next.attempts < maxAttempts) {
          store.put(key, remaining, next)
        }

        false
      }

      else -> true
    }
  }

  /** Drops an open challenge of [clientId], if any, e.g. when the client is deleted. */
  fun invalidate(clientId: String) {
    store.remove(key(clientId))
  }

  override fun close() {
    // No-op
  }

  private fun key(clientId: String) = EMAIL_OTP_STORE_PREFIX + clientId

  // only the hash is kept in the store
}

internal fun String.emailFingerprint() = trim().lowercase().toSpicyHash()

interface EmailOTPServiceFactory : ProviderFactory<EmailOTPService>

/**
 * Creates [EmailOTPService]s with the limits configured via the SPI options [CONFIG_EMAIL_OTP_MAX_ATTEMPTS] and
 * [CONFIG_EMAIL_OTP_TTL_SECONDS], by default [EMAIL_OTP_MAX_ATTEMPTS] attempts within [EMAIL_OTP_TTL_SECONDS] seconds.
 */
open class DefaultEmailOTPServiceFactory : EmailOTPServiceFactory {
  internal var maxAttempts = EMAIL_OTP_MAX_ATTEMPTS
    private set

  internal var ttlSeconds = EMAIL_OTP_TTL_SECONDS
    private set

  override fun create(session: KeycloakSession) = EmailOTPService(session, maxAttempts, ttlSeconds)

  /** An invalid option fails the startup rather than the first request. */
  override fun init(config: Config.Scope) {
    maxAttempts = config.getInt(CONFIG_EMAIL_OTP_MAX_ATTEMPTS, EMAIL_OTP_MAX_ATTEMPTS)
    ttlSeconds = config.getLong(CONFIG_EMAIL_OTP_TTL_SECONDS, EMAIL_OTP_TTL_SECONDS)

    require(maxAttempts > 0) { "»$CONFIG_EMAIL_OTP_MAX_ATTEMPTS« must be positive, but is »$maxAttempts«" }
    require(ttlSeconds > 0) { "»$CONFIG_EMAIL_OTP_TTL_SECONDS« must be positive, but is »$ttlSeconds«" }

    logger.info("🛠️ E-mail OTP: $maxAttempts attempts within $ttlSeconds seconds")
  }

  override fun postInit(factory: KeycloakSessionFactory) {
    // No-op
  }

  override fun getId() = EMAIL_OTP_PROVIDER_ID

  override fun close() {
    // No-op
  }
}

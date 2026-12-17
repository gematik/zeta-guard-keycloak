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

import java.util.logging.Handler
import java.util.logging.Level
import java.util.logging.LogRecord
import java.util.logging.Logger

/**
 * Runs [block] and returns everything it wrote to the `zeta-guard` logger (messages and stack traces).
 *
 * Fails if nothing was logged, so a test can't pass just because the log capture is not hooked up. Test scope only, shared via the commons-server
 * test-jar.
 */
fun captureLog(block: () -> Unit): String {
  val jul = Logger.getLogger("zeta-guard")
  val records = mutableListOf<String>()
  val handler = object : Handler() {
    override fun publish(record: LogRecord) {
      records += record.message.orEmpty() + record.thrown?.let { " " + it.stackTraceToString() }.orEmpty()
    }

    override fun flush() {}

    override fun close() {}
  }
  val oldLevel = jul.level
  jul.level = Level.ALL
  jul.addHandler(handler)
  try {
    block()
  } finally {
    jul.removeHandler(handler)
    jul.level = oldLevel
  }
  return records.joinToString("\n").also { check(it.isNotEmpty()) { "no log record captured" } }
}

package app.privacyscope.explain

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Replays the libmatrix results through [LibMatrix]: for every measured connection the rule must
 * predict the label that was observed. Keeps the app's explanations tied to the data.
 * results/matrix.csv: emulators, Android 14 to 18 beta. results/phone-android17/matrix.csv: a real phone.
 */
class LibMatrixCsvTest {
    private val csv = File("../research/libmatrix/results/matrix.csv")
    private val phoneCsv = File("../research/libmatrix/results/phone-android17/matrix.csv")

    /** Minimal CSV reader: libmatrix fields contain commas only inside double quotes. */
    private fun parse(line: String): List<String> {
        val out = ArrayList<String>()
        val cur = StringBuilder()
        var quoted = false
        var i = 0
        while (i < line.length) {
            val c = line[i]
            when {
                c == '"' && quoted && i + 1 < line.length && line[i + 1] == '"' -> { cur.append('"'); i++ }
                c == '"' -> quoted = !quoted
                c == ',' && !quoted -> { out += cur.toString(); cur.clear() }
                else -> cur.append(c)
            }
            i++
        }
        out += cur.toString()
        return out
    }

    private fun android(name: String): AndroidVersion {
        val release = Regex("""Android (\d+)""").find(name)!!.groupValues[1].toInt()
        val beta = "beta" in name
        return AndroidVersion(release + 20 - if (beta) 1 else 0, preview = beta)
    }

    @Test
    fun everyMeasuredLabelIsWhatTheRulesPredict() {
        val seen = HashMap<String, Int>()
        val checked = replay(csv, seen)
        assertTrue("only $checked rows checked", checked >= 250)
        assertEquals(
            setOf("httpurlconnection", "okhttp", "react_native_fetch", "okhttp_conscrypt", "cronet_bundled", "cronet_gms",
                "httpengine", "webview", "flutter_dart_io", "ktor_cio"),
            seen.keys,
        )
    }

    @Test
    fun theAndroid17PhoneIsPredictedToo() {
        val seen = HashMap<String, Int>()
        val checked = replay(phoneCsv, seen)
        // 9 clients x 3 runs (Ktor CIO fails against this server: nothing to explain), plus React Native's
        // Conscrypt opt-in x 3. The setNamedGroups and cronet_http opt-ins are not replayed.
        assertEquals(30, checked)
        // Android's own TLS on the phone's module (370549380) must be predicted classical, not untested.
        assertEquals(3, seen["httpurlconnection"])
        assertEquals(3, seen["okhttp"])
        assertEquals(6, seen["react_native_fetch"]) // 3 default (platform) + 3 opt-in (bundled Conscrypt)
    }

    /** Checks every labelled row of [file]; returns the number checked and counts rows per client in [seen]. */
    private fun replay(file: File, seen: MutableMap<String, Int>): Int {
        assertTrue("missing ${file.absolutePath}", file.exists())
        val lines = file.readLines().filter { it.isNotBlank() }
        val head = parse(lines.first())
        fun col(row: List<String>, name: String) = row[head.indexOf(name)]
        var checked = 0
        for (line in lines.drop(1)) {
            val r = parse(line)
            val label = col(r, "label")
            val observed = when (label) {
                "PQ_PROTECTED" -> Outcome.PQ
                "CLASSICAL_ONLY" -> Outcome.CLASSICAL
                else -> continue // failures, timeouts: nothing to explain
            }
            val client = col(r, "client")
            val variant = col(r, "variant")
            val av = android(col(r, "android"))
            val module = Regex("""\((\d+)\)""").find(col(r, "conscrypt_module"))?.groupValues?.get(1)?.toLong()
            val libVersion = col(r, "library_version")
            val predicted = when {
                variant == "default" && client in setOf("httpurlconnection", "okhttp", "react_native_fetch") ->
                    LibMatrix.platform(module, av)
                client == "okhttp_conscrypt" || (client == "react_native_fetch" && variant == "optin") ->
                    LibMatrix.bundledConscrypt(Regex("""conscrypt (\d+(\.\d+)+)""").find(libVersion)!!.groupValues[1])
                client == "cronet_bundled" -> LibMatrix.chromium(LibMatrix.major(libVersion.substringAfter("provider ")))
                client == "cronet_gms" -> LibMatrix.playServicesCronet(col(r, "gms"))
                client == "httpengine" -> LibMatrix.chromium(LibMatrix.major(libVersion))
                client == "webview" -> LibMatrix.chromium(LibMatrix.major(libVersion.substringAfter(' ')))
                client == "flutter_dart_io" && variant == "default" -> LibMatrix.flutter
                client == "ktor_cio" -> LibMatrix.ktorCio
                else -> continue // opt-ins through setNamedGroups or cronet_http: not something an APK shows
            }
            assertEquals("${col(r, "server_config")} $client/$variant on ${col(r, "android")} ($libVersion)", observed, predicted)
            seen[client] = (seen[client] ?: 0) + 1
            checked++
        }
        return checked
    }
}

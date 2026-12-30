package app.privacyscope.explain

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

class DexStringsTest {
    companion object {
        /** A minimal dex: header (0x70 bytes), string_ids, string_data. Enough for the string pool. */
        fun dex(strings: List<String>): ByteArray {
            val header = ByteArray(0x70)
            "dex\n035\u0000".toByteArray(Charsets.US_ASCII).copyInto(header)
            val idsOff = 0x70
            val dataStart = idsOff + strings.size * 4
            val data = ByteArrayOutputStream()
            val offsets = strings.map { s ->
                val off = dataStart + data.size()
                val bytes = s.toByteArray(Charsets.UTF_8) // ASCII in these tests: MUTF-8 and UTF-8 agree
                var n = s.length // ULEB128 of the UTF-16 length
                do {
                    var b = n and 0x7F
                    n = n ushr 7
                    if (n != 0) b = b or 0x80
                    data.write(b)
                } while (n != 0)
                data.write(bytes)
                data.write(0)
                off
            }
            putU32(header, 0x38, strings.size)
            putU32(header, 0x3C, idsOff)
            val ids = ByteArray(strings.size * 4)
            offsets.forEachIndexed { i, o -> putU32(ids, i * 4, o) }
            return header + ids + data.toByteArray()
        }

        private fun putU32(b: ByteArray, at: Int, v: Int) {
            for (i in 0..3) b[at + i] = (v ushr (8 * i)).toByte()
        }
    }

    @Test
    fun findsStringsByPrefixOnly() {
        val bytes = dex(listOf("Landroid/app/Activity;", "Lokhttp3/OkHttpClient;", "okhttp/4.12.0", "hello", "okhttp"))
        assertTrue(DexStrings.isDex(bytes))
        assertEquals(
            listOf("Lokhttp3/OkHttpClient;", "okhttp/4.12.0"),
            DexStrings.matching(bytes, listOf("okhttp/", "Lokhttp3/")),
        )
    }

    @Test
    fun handlesMultiByteLengths() {
        val long = "Lio/ktor/client/" + "x".repeat(300) // length needs two ULEB128 bytes
        assertEquals(listOf(long), DexStrings.matching(dex(listOf("a", long)), listOf("Lio/ktor/client/")))
    }

    @Test
    fun rejectsWhatIsNotADexAndSurvivesBadOffsets() {
        assertFalse(DexStrings.isDex("PK\u0003\u0004".toByteArray()))
        assertEquals(emptyList<String>(), DexStrings.matching(ByteArray(10), listOf("okhttp/")))
        val bad = dex(listOf("okhttp/1.0"))
        bad[0x3C] = 0x7F; bad[0x3D] = 0x7F // string_ids_off far past the end
        assertEquals(emptyList<String>(), DexStrings.matching(bad, listOf("okhttp/")))
        val truncated = dex(listOf("okhttp/5.5.1")).copyOf(0x70 + 4 + 3)
        assertEquals(emptyList<String>(), DexStrings.matching(truncated, listOf("okhttp/")))
    }
}

package app.privacyscope.explain

/**
 * Reads the string pool of a .dex file (class names, method names and string constants) and
 * returns the strings that start with one of [prefixes]. Nothing else of the file is interpreted.
 *
 * Format (https://source.android.com/docs/core/runtime/dex-format): magic "dex\n0xx\0";
 * string_ids_size at 0x38 and string_ids_off at 0x3C (little-endian uint32); each string_id is a
 * uint32 offset to a string_data_item: a ULEB128 UTF-16 length, then MUTF-8 bytes ending in 0.
 * Prefixes are ASCII, so matching the raw bytes is exact.
 */
object DexStrings {
    fun isDex(bytes: ByteArray): Boolean =
        bytes.size >= 0x70 && bytes[0] == 'd'.code.toByte() && bytes[1] == 'e'.code.toByte() &&
            bytes[2] == 'x'.code.toByte() && bytes[3] == '\n'.code.toByte()

    /** Strings starting with any of [prefixes]. Empty for anything that is not a well-formed dex. */
    fun matching(bytes: ByteArray, prefixes: Collection<String>): List<String> {
        if (!isDex(bytes)) return emptyList()
        val wanted = prefixes.map { it.toByteArray(Charsets.US_ASCII) }
        val firstBytes = wanted.map { it[0] }.toSet()
        val count = u32(bytes, 0x38) ?: return emptyList()
        val idsOff = u32(bytes, 0x3C) ?: return emptyList()
        if (count < 0 || idsOff < 0 || idsOff.toLong() + count.toLong() * 4 > bytes.size) return emptyList()
        val out = ArrayList<String>()
        for (i in 0 until count) {
            val dataOff = u32(bytes, idsOff + i * 4) ?: return out
            if (dataOff < 0 || dataOff >= bytes.size) continue
            // Skip the ULEB128 length.
            var p = dataOff
            while (p < bytes.size && bytes[p].toInt() and 0x80 != 0) p++
            p++
            if (p >= bytes.size || bytes[p] !in firstBytes) continue
            if (wanted.none { startsWith(bytes, p, it) }) continue
            var end = p
            while (end < bytes.size && bytes[end] != 0.toByte()) end++
            out += String(bytes, p, end - p, Charsets.ISO_8859_1) // prefixes are ASCII; the rest is kept byte for byte
        }
        return out
    }

    private fun startsWith(b: ByteArray, at: Int, prefix: ByteArray): Boolean {
        if (at + prefix.size > b.size) return false
        for (i in prefix.indices) if (b[at + i] != prefix[i]) return false
        return true
    }

    private fun u32(b: ByteArray, off: Int): Int? {
        if (off < 0 || off + 4 > b.size) return null
        return (b[off].toInt() and 0xFF) or ((b[off + 1].toInt() and 0xFF) shl 8) or
            ((b[off + 2].toInt() and 0xFF) shl 16) or ((b[off + 3].toInt() and 0xFF) shl 24)
    }
}

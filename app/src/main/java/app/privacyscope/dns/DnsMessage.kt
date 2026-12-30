package app.privacyscope.dns

class DnsQuestion(
    val id: Int,
    val flags: Int,
    /** Lower-cased query name without the trailing dot. */
    val name: String,
    val type: Int,
    val dnsClass: Int,
    /** Bytes from the start of the message to the end of the question section's first entry. */
    internal val questionEnd: Int,
)

class DnsAnswer(
    /** The name the app asked for (not any CNAME target). */
    val name: String,
    val type: Int,
    /** IPv4 addresses from the A records. */
    val addresses: List<Int>,
    /** Number of HTTPS/SVCB records in the answer section. */
    val serviceRecords: Int = 0,
    /** ECH public names from the `ech` parameter of HTTPS/SVCB records: the SNI a client shows when it uses real ECH. */
    val echPublicNames: List<String> = emptyList(),
)

/** Just enough DNS to see what an app resolves and to refuse a lookup. Never throws on bad input. */
object DnsMessage {
    const val TYPE_A = 1
    const val TYPE_AAAA = 28
    const val TYPE_SVCB = 64
    const val TYPE_HTTPS = 65

    private const val SVC_PARAM_ECH = 5
    private const val ECH_CONFIG_VERSION = 0xFE0D

    private const val HEADER = 12
    private const val MAX_NAME = 253
    private const val MAX_POINTER_JUMPS = 16
    private const val MAX_RECORDS = 64

    private class Name(val value: String?, val end: Int) // end < 0: structurally broken

    private fun u16(b: ByteArray, i: Int) = ((b[i].toInt() and 0xFF) shl 8) or (b[i + 1].toInt() and 0xFF)

    /** Reads a (possibly compressed) name. [value] is null if it contains characters we do not accept as a host name. */
    private fun readName(buf: ByteArray, start: Int, end: Int, from: Int): Name {
        var p = from
        var after = -1
        var jumps = 0
        var valid = true
        val sb = StringBuilder()
        while (true) {
            if (p >= end) return Name(null, -1)
            val b = buf[p].toInt() and 0xFF
            when {
                b == 0 -> {
                    if (after < 0) after = p + 1
                    return Name(if (valid) sb.toString().trimEnd('.') else null, after)
                }
                (b and 0xC0) == 0xC0 -> {
                    if (p + 1 >= end) return Name(null, -1)
                    val target = start + (((b and 0x3F) shl 8) or (buf[p + 1].toInt() and 0xFF))
                    if (after < 0) after = p + 2
                    if (++jumps > MAX_POINTER_JUMPS || target >= end) return Name(null, -1)
                    p = target
                }
                (b and 0xC0) != 0 -> return Name(null, -1)
                else -> {
                    if (p + 1 + b > end) return Name(null, -1)
                    for (i in 0 until b) {
                        val c = (buf[p + 1 + i].toInt() and 0xFF).toChar()
                        when {
                            c in 'a'..'z' || c in '0'..'9' || c == '-' || c == '_' -> sb.append(c)
                            c in 'A'..'Z' -> sb.append(c + 32)
                            else -> valid = false
                        }
                    }
                    sb.append('.')
                    if (sb.length > MAX_NAME + 1) return Name(null, -1)
                    p += 1 + b
                }
            }
        }
    }

    /** The first question of a standard query, or null if this is not a well-formed query. */
    fun parseQuery(buf: ByteArray, off: Int, len: Int): DnsQuestion? {
        if (len < HEADER || off < 0 || off + len > buf.size) return null
        val flags = u16(buf, off + 2)
        if ((flags and 0x8000) != 0) return null // a response
        if (((flags ushr 11) and 0xF) != 0) return null // not a standard query
        if (u16(buf, off + 4) < 1) return null
        val end = off + len
        val name = readName(buf, off, end, off + HEADER)
        if (name.end < 0 || name.value == null || name.end + 4 > end) return null
        return DnsQuestion(
            id = u16(buf, off),
            flags = flags,
            name = name.value,
            type = u16(buf, name.end),
            dnsClass = u16(buf, name.end + 2),
            questionEnd = name.end + 4 - off,
        )
    }

    /** The queried name and the IPv4 addresses a successful response carries, or null if unusable. */
    fun parseResponse(buf: ByteArray, off: Int, len: Int): DnsAnswer? {
        if (len < HEADER || off < 0 || off + len > buf.size) return null
        val flags = u16(buf, off + 2)
        if ((flags and 0x8000) == 0 || (flags and 0xF) != 0) return null // not a response, or an error
        val questions = u16(buf, off + 4)
        val answers = minOf(u16(buf, off + 6), MAX_RECORDS)
        if (questions < 1) return null
        val end = off + len

        var p = off + HEADER
        var queried: String? = null
        var queryType = 0
        for (i in 0 until minOf(questions, MAX_RECORDS)) {
            val name = readName(buf, off, end, p)
            if (name.end < 0 || name.end + 4 > end) return null
            if (i == 0) {
                queried = name.value
                queryType = u16(buf, name.end)
            }
            p = name.end + 4
        }
        if (queried == null) return null

        val addresses = ArrayList<Int>()
        val echNames = ArrayList<String>()
        var serviceRecords = 0
        for (i in 0 until answers) {
            val owner = readName(buf, off, end, p)
            if (owner.end < 0 || owner.end + 10 > end) break
            val type = u16(buf, owner.end)
            val rdLength = u16(buf, owner.end + 8)
            val rdata = owner.end + 10
            if (rdata + rdLength > end) break
            if (type == TYPE_A && rdLength == 4) {
                addresses += ((buf[rdata].toInt() and 0xFF) shl 24) or ((buf[rdata + 1].toInt() and 0xFF) shl 16) or
                    ((buf[rdata + 2].toInt() and 0xFF) shl 8) or (buf[rdata + 3].toInt() and 0xFF)
            } else if (type == TYPE_HTTPS || type == TYPE_SVCB) {
                serviceRecords++
                readServiceEchNames(buf, off, rdata, rdata + rdLength, echNames)
            }
            p = rdata + rdLength
        }
        return DnsAnswer(queried, queryType, addresses, serviceRecords, echNames.distinct())
    }

    /** RFC 9460 RDATA: priority, target name, then key/length/value parameters. Collects ECH public names. */
    private fun readServiceEchNames(buf: ByteArray, msgStart: Int, from: Int, end: Int, out: MutableList<String>) {
        if (from + 2 > end) return
        if (u16(buf, from) == 0) return // AliasMode: no parameters
        val target = readName(buf, msgStart, end, from + 2)
        if (target.end < 0) return
        var p = target.end
        while (p + 4 <= end) {
            val key = u16(buf, p)
            val len = u16(buf, p + 2)
            val value = p + 4
            if (value + len > end) return
            if (key == SVC_PARAM_ECH) readEchConfigList(buf, value, value + len, out)
            p = value + len
        }
    }

    /** ECHConfigList: u16 length, then ECHConfig { u16 version, u16 length, contents }. Unknown versions are skipped. */
    private fun readEchConfigList(buf: ByteArray, from: Int, end: Int, out: MutableList<String>) {
        if (from + 2 > end) return
        val listEnd = minOf(end, from + 2 + u16(buf, from))
        var p = from + 2
        while (p + 4 <= listEnd && out.size < MAX_RECORDS) {
            val version = u16(buf, p)
            val contents = p + 4
            val next = contents + u16(buf, p + 2)
            if (next > listEnd) return
            if (version == ECH_CONFIG_VERSION) readEchPublicName(buf, contents, next)?.let(out::add)
            p = next
        }
    }

    /** ECHConfigContents: config_id, kem_id, public_key<u16>, cipher_suites<u16>, maximum_name_length, public_name<u8>, ... */
    private fun readEchPublicName(buf: ByteArray, from: Int, end: Int): String? {
        var p = from + 3 // config_id (1), kem_id (2)
        if (p + 2 > end) return null
        p += 2 + u16(buf, p) // public_key
        if (p + 2 > end) return null
        p += 2 + u16(buf, p) // cipher_suites
        p += 1 // maximum_name_length
        if (p + 1 > end) return null
        val len = buf[p].toInt() and 0xFF
        if (len == 0 || p + 1 + len > end) return null
        val sb = StringBuilder(len)
        for (i in 0 until len) {
            val c = (buf[p + 1 + i].toInt() and 0xFF).toChar()
            when {
                c in 'a'..'z' || c in '0'..'9' || c == '-' || c == '_' || c == '.' -> sb.append(c)
                c in 'A'..'Z' -> sb.append(c + 32)
                else -> return null
            }
        }
        return sb.toString().trimEnd('.')
    }

    /** An NXDOMAIN reply to [question], so the app fails at once instead of waiting for a timeout. */
    fun nxdomain(buf: ByteArray, off: Int, question: DnsQuestion): ByteArray {
        val questionBytes = buf.copyOfRange(off + HEADER, off + question.questionEnd)
        val out = ByteArray(HEADER + questionBytes.size)
        out[0] = (question.id ushr 8).toByte()
        out[1] = question.id.toByte()
        // QR, same opcode and RD as the query, RA, RCODE 3 (name does not exist)
        val flags = 0x8000 or (question.flags and 0x7800) or (question.flags and 0x0100) or 0x0080 or 3
        out[2] = (flags ushr 8).toByte()
        out[3] = flags.toByte()
        out[5] = 1 // one question, no records
        System.arraycopy(questionBytes, 0, out, HEADER, questionBytes.size)
        return out
    }
}

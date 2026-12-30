package app.privacyscope.dns

import kotlin.random.Random
import org.junit.Test
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue

class DnsMessageTest {
    private fun name(n: String): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        for (label in n.split('.')) { out.write(label.length); out.write(label.toByteArray()) }
        out.write(0)
        return out.toByteArray()
    }

    private fun u16(v: Int) = byteArrayOf((v ushr 8).toByte(), v.toByte())

    private fun query(n: String, type: Int = 1, id: Int = 0x1234, flags: Int = 0x0100): ByteArray =
        u16(id) + u16(flags) + u16(1) + u16(0) + u16(0) + u16(0) + name(n) + u16(type) + u16(1)

    /** A response whose answers use a compression pointer to the question name. */
    private fun response(n: String, ips: List<IntArray>, rcode: Int = 0, cname: Boolean = false): ByteArray {
        var out = u16(0x1234) + u16(0x8180 or rcode) + u16(1) + u16(ips.size + if (cname) 1 else 0) + u16(0) + u16(0) +
            name(n) + u16(1) + u16(1)
        if (cname) out += byteArrayOf(0xC0.toByte(), 12) + u16(5) + u16(1) + byteArrayOf(0, 0, 0, 60) + u16(name("c.example").size) + name("c.example")
        for (ip in ips) {
            out += byteArrayOf(0xC0.toByte(), 12) + u16(1) + u16(1) + byteArrayOf(0, 0, 0, 60) + u16(4) +
                ByteArray(4) { ip[it].toByte() }
        }
        return out
    }

    /** ECHConfig (version 0xfe0d) with the given public name; key and suites are filler. */
    private fun echConfig(publicName: String, version: Int = 0xFE0D): ByteArray {
        val contents = byteArrayOf(7) + u16(0x0020) + u16(32) + ByteArray(32) + u16(4) + u16(1) + u16(1) +
            byteArrayOf(0) + byteArrayOf(publicName.length.toByte()) + publicName.toByteArray() + u16(0)
        return u16(version) + u16(contents.size) + contents
    }

    /** An HTTPS (type 65) response for [n]: one ServiceMode record with alpn and, if given, ech params. */
    private fun httpsResponse(n: String, configs: List<ByteArray>?, priority: Int = 1): ByteArray {
        var params = u16(1) + u16(3) + byteArrayOf(2) + "h2".toByteArray() // alpn
        if (configs != null) {
            val list = configs.fold(ByteArray(0)) { a, c -> a + c }
            params += u16(5) + u16(list.size + 2) + u16(list.size) + list
        }
        val rdata = if (priority == 0) u16(0) + name("target.example") else u16(priority) + byteArrayOf(0) + params
        return u16(0x1234) + u16(0x8180) + u16(1) + u16(1) + u16(0) + u16(0) + name(n) + u16(65) + u16(1) +
            byteArrayOf(0xC0.toByte(), 12) + u16(65) + u16(1) + byteArrayOf(0, 0, 0, 60) + u16(rdata.size) + rdata
    }

    @Test fun readsEchPublicNamesFromHttpsRecords() {
        val r = httpsResponse("pq.example.com", listOf(echConfig("ECH.Example.net"), echConfig("ignored.example", version = 0xFE0A)))
        val a = DnsMessage.parseResponse(r, 0, r.size)!!
        assertEquals(DnsMessage.TYPE_HTTPS, a.type)
        assertEquals(1, a.serviceRecords)
        assertEquals(listOf("ech.example.net"), a.echPublicNames)
    }

    @Test fun readsARealCloudflareHttpsRecord() {
        // RDATA of pq.cloudflareresearch.com's HTTPS record, as returned by dig on 29/12/2026.
        val rdata = hex(
            "000100000100030268320004000868121EDC68121FDC000500470045" +
                "FE0D00416500200020555697FB67787527A36051411EF4BC6F8534E6" +
                "09AD6F15B43542C61FF76B92130004000100010012636C6F7564666C" +
                "6172652D6563682E636F6D0000000600202606470000000000000000" +
                "0068121EDC26064700000000000000000068121FDC",
        )
        val n = "pq.cloudflareresearch.com"
        val r = u16(0x1234) + u16(0x8180) + u16(1) + u16(1) + u16(0) + u16(0) + name(n) + u16(65) + u16(1) +
            byteArrayOf(0xC0.toByte(), 12) + u16(65) + u16(1) + byteArrayOf(0, 0, 1, 44) + u16(rdata.size) + rdata
        val a = DnsMessage.parseResponse(r, 0, r.size)!!
        assertEquals(n, a.name)
        assertEquals(listOf("cloudflare-ech.com"), a.echPublicNames)
    }

    private fun hex(s: String) = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }

    @Test fun httpsRecordWithoutEchHasNoPublicNames() {
        val r = httpsResponse("plain.example.com", null)
        val a = DnsMessage.parseResponse(r, 0, r.size)!!
        assertEquals(1, a.serviceRecords)
        assertTrue(a.echPublicNames.isEmpty())
        val alias = httpsResponse("alias.example.com", null, priority = 0)
        assertTrue(DnsMessage.parseResponse(alias, 0, alias.size)!!.echPublicNames.isEmpty())
    }

    @Test fun truncatedEchConfigIsIgnoredNotFatal() {
        val r = httpsResponse("x.example.com", listOf(echConfig("ech.example.net")))
        for (cut in r.size - 30 until r.size) {
            val a = DnsMessage.parseResponse(r, 0, cut)
            if (a != null) assertTrue(a.echPublicNames.isEmpty() || a.echPublicNames == listOf("ech.example.net"))
        }
        val bad = httpsResponse("x.example.com", listOf(echConfig("bad name!")))
        assertTrue(DnsMessage.parseResponse(bad, 0, bad.size)!!.echPublicNames.isEmpty())
    }

    @Test fun parsesQuery() {
        val q = DnsMessage.parseQuery(query("WWW.Example.com"), 0, query("WWW.Example.com").size)!!
        assertEquals("www.example.com", q.name)
        assertEquals(1, q.type)
        assertEquals(0x1234, q.id)
    }

    @Test fun parsesQueryAtOffset() {
        val m = query("a.example.org")
        val buf = ByteArray(5) + m + ByteArray(3)
        assertEquals("a.example.org", DnsMessage.parseQuery(buf, 5, m.size)?.name)
    }

    @Test fun rejectsResponsesAndNonStandardQueries() {
        val r = response("x.com", emptyList())
        assertNull(DnsMessage.parseQuery(r, 0, r.size))
        val notify = query("x.com", flags = 0x2000)
        assertNull(DnsMessage.parseQuery(notify, 0, notify.size))
    }

    @Test fun parsesAnswers() {
        val r = response("x.example.com", listOf(intArrayOf(1, 2, 3, 4), intArrayOf(10, 0, 0, 1)))
        val a = DnsMessage.parseResponse(r, 0, r.size)!!
        assertEquals("x.example.com", a.name)
        assertEquals(listOf(0x01020304, 0x0A000001), a.addresses)
    }

    @Test fun skipsCnameAndKeepsQueriedName() {
        val r = response("www.example.com", listOf(intArrayOf(9, 9, 9, 9)), cname = true)
        val a = DnsMessage.parseResponse(r, 0, r.size)
        assertEquals("www.example.com", a?.name)
        assertEquals(listOf(0x09090909), a?.addresses)
    }

    @Test fun errorResponsesAreIgnored() {
        val r = response("gone.example", emptyList(), rcode = 3)
        assertNull(DnsMessage.parseResponse(r, 0, r.size))
    }

    @Test fun compressionLoopIsRejected() {
        // The question name is a pointer to itself.
        val loop = u16(1) + u16(0x0100) + u16(1) + u16(0) + u16(0) + u16(0) + byteArrayOf(0xC0.toByte(), 12) + u16(1) + u16(1)
        assertNull(DnsMessage.parseQuery(loop, 0, loop.size))
    }

    @Test fun truncatedInputIsRejected() {
        val q = query("example.com")
        for (n in 0 until q.size) assertNull("length $n", DnsMessage.parseQuery(q, 0, n))
    }

    @Test fun nonHostCharactersAreRejected() {
        val q = query("bad name.com")
        assertNull(DnsMessage.parseQuery(q, 0, q.size))
    }

    @Test fun nxdomainEchoesTheQuestion() {
        val q = query("blocked.example.com", id = 0xBEEF)
        val question = DnsMessage.parseQuery(q, 0, q.size)!!
        val reply = DnsMessage.nxdomain(q, 0, question)
        assertEquals(q.size, reply.size)
        assertEquals(0xBE.toByte(), reply[0]); assertEquals(0xEF.toByte(), reply[1])
        val flags = ((reply[2].toInt() and 0xFF) shl 8) or (reply[3].toInt() and 0xFF)
        assertTrue("QR set", flags and 0x8000 != 0)
        assertEquals(3, flags and 0xF)
        assertEquals("RD copied", 0x0100, flags and 0x0100)
        // Not a valid query any more, and the question section is intact.
        assertNull(DnsMessage.parseQuery(reply, 0, reply.size))
        assertTrue(reply.copyOfRange(12, reply.size).contentEquals(q.copyOfRange(12, q.size)))
    }

    @Test fun randomBytesNeverThrow() {
        val rnd = Random(7)
        repeat(2000) {
            val b = rnd.nextBytes(rnd.nextInt(0, 80))
            DnsMessage.parseQuery(b, 0, b.size)
            DnsMessage.parseResponse(b, 0, b.size)
        }
        val base = response("a.example.com", listOf(intArrayOf(1, 1, 1, 1)))
        repeat(2000) {
            val b = base.copyOf()
            b[rnd.nextInt(b.size)] = rnd.nextInt().toByte()
            DnsMessage.parseResponse(b, 0, rnd.nextInt(b.size + 1))
        }
    }
}

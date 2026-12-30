package app.privacyscope.capture

import app.privacyscope.dns.DnsAnswer
import app.privacyscope.tls.EchKind
import app.privacyscope.dns.DnsMessage
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class DnsLogTest {
    private val ip = ipv4(93, 184, 216, 34)

    @Test fun countsOnlyAQueriesAsLookups() {
        val log = DnsLog()
        log.recordQuery(1, "p", "a.example.com", DnsMessage.TYPE_A, false)
        log.recordQuery(1, "p", "a.example.com", DnsMessage.TYPE_AAAA, false)
        log.recordQuery(1, "p", "a.example.com", 65, false)
        val n = log.namesByUid().getValue(1).single()
        assertEquals(1, n.lookups)
        assertEquals(0, n.blockedLookups)
    }

    @Test fun refusalsAreCountedOncePerResolutionNotPerRecordType() {
        val log = DnsLog()
        log.recordQuery(1, "p", "t.example.com", DnsMessage.TYPE_A, true)
        log.recordQuery(1, "p", "t.example.com", DnsMessage.TYPE_AAAA, true)
        log.recordQuery(1, "p", "t.example.com", 65, true)
        val n = log.namesByUid().getValue(1).single()
        assertEquals(1, n.lookups)
        assertEquals(1, n.blockedLookups)
    }

    @Test fun answersMapAnAddressBackToTheNameForThatAppOnly() {
        val log = DnsLog()
        log.recordAnswer(1, DnsAnswer("www.example.com", 1, listOf(ip)))
        assertEquals("www.example.com", log.nameFor(1, ip))
        assertNull(log.nameFor(2, ip))
        assertNull(log.nameFor(1, ip + 1))
    }

    @Test fun answerWithoutAddressesIsIgnored() {
        val log = DnsLog()
        log.recordAnswer(1, DnsAnswer("x.example.com", 1, emptyList()))
        assertNull(log.nameFor(1, ip))
    }

    @Test fun memoryIsBounded() {
        val log = DnsLog(maxNamesPerApp = 5, maxAddresses = 5)
        for (i in 0 until 50) {
            log.recordQuery(1, "p", "n$i.example.com", DnsMessage.TYPE_A, false)
            log.recordAnswer(1, DnsAnswer("n$i.example.com", 1, listOf(i)))
        }
        assertEquals(5, log.namesByUid().getValue(1).size)
        assertNull(log.nameFor(1, 0))
        assertEquals("n49.example.com", log.nameFor(1, 49))
    }

    @Test fun remembersThePackageForAUid() {
        val log = DnsLog()
        log.recordQuery(7, "com.x", "a.example.com", DnsMessage.TYPE_A, false)
        assertEquals("com.x", log.packageOf(7))
        assertNull(log.packageOf(8))
    }

    @Test fun echKindComesFromWhatDnsPublished() {
        val log = DnsLog()
        log.recordAnswer(1, DnsAnswer("pq.example.com", 65, emptyList(), 1, listOf("ech.example.net")))
        log.recordAnswer(1, DnsAnswer("plain.example.com", 65, emptyList(), 1, emptyList()))
        log.recordAnswer(1, DnsAnswer("nodata.example.com", 65, emptyList(), 0, emptyList()))
        assertEquals(EchKind.NONE, log.echKind("ech.example.net", hasEchExtension = false))
        assertEquals("public name in the SNI", EchKind.REAL, log.echKind("ech.example.net", true))
        assertEquals("site has no ECH config", EchKind.GREASE, log.echKind("plain.example.com", true))
        assertEquals("NODATA: no HTTPS record at all", EchKind.GREASE, log.echKind("nodata.example.com", true))
        assertEquals("real name shown although a config exists", EchKind.GREASE, log.echKind("pq.example.com", true))
        assertEquals("never looked up", EchKind.UNVERIFIED, log.echKind("other.example.com", true))
        assertEquals(EchKind.UNVERIFIED, log.echKind(null, true))
    }

    @Test fun aRecordsSayNothingAboutEch() {
        val log = DnsLog()
        log.recordAnswer(1, DnsAnswer("a.example.com", 1, listOf(1)))
        assertEquals(EchKind.UNVERIFIED, log.echKind("a.example.com", true))
    }
}

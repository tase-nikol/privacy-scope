package app.privacyscope.dns

import org.junit.Test
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue

class DomainSetTest {
    private val set = DomainSet(listOf("Example.com", "tracker.net.", "*.ads.org", "a.b.co"))

    @Test fun matchesExactAndSubdomains() {
        assertEquals("example.com", set.match("example.com"))
        assertEquals("example.com", set.match("WWW.Example.COM."))
        assertEquals("ads.org", set.match("x.y.ads.org"))
        assertEquals("tracker.net", set.match("cdn.tracker.net"))
    }

    @Test fun matchesWholeLabelsOnly() {
        assertNull(set.match("notexample.com"))
        assertNull(set.match("example.com.evil.io"))
        assertNull(set.match("b.co"))
    }

    @Test fun mostSpecificEntryWins() {
        val s = DomainSet(listOf("example.com", "api.example.com"))
        assertEquals("api.example.com", s.match("v1.api.example.com"))
        assertEquals("example.com", s.match("www.example.com"))
    }

    @Test fun ignoresBlankEntriesAndHosts() {
        val s = DomainSet(listOf("", "  ", "."))
        assertTrue(s.isEmpty())
        assertFalse(s.contains(""))
        assertNull(set.match(""))
    }
}

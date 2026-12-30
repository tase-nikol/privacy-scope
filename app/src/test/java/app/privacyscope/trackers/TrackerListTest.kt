package app.privacyscope.trackers

import org.junit.Test
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue

class TrackerListTest {
    private fun parse(text: String) = TrackerList.parse(text.lineSequence())

    @Test fun parsesHostsFormat() {
        val l = parse("""
            # comment
            127.0.0.1 localhost
            0.0.0.0 ads.example.com   # trailing comment
            0.0.0.0 Track.Example.NET
        """.trimIndent())
        assertNotNull(l.match("ads.example.com"))
        assertNotNull(l.match("x.track.example.net"))
        assertNull(l.match("localhost"))
        assertEquals(2, l.size)
    }

    @Test fun parsesPlainListAndRejectsGarbage() {
        val l = parse("tracker.io\n1.2.3.4\nnot a domain with spaces\n\n!adblock comment\n-bad-.com\n")
        assertEquals(1, l.size)
        assertNotNull(l.match("tracker.io"))
    }

    @Test fun parsesCsvWithCategoryAndCompany() {
        val l = parse("metrics.example,analytics,Acme\nads.example,Advertising,\nodd.example,nonsense,X")
        val a = l.match("metrics.example")!!
        assertEquals(TrackerCategory.ANALYTICS, a.category)
        assertEquals("Acme", a.company)
        assertEquals(TrackerCategory.ADVERTISING, l.match("ads.example")!!.category)
        assertEquals(TrackerCategory.OTHER_TRACKING, l.match("odd.example")!!.category)
        assertNull(l.match("ads.example")!!.company)
    }

    @Test fun mostSpecificEntryWinsAndFirstDuplicateKept() {
        val l = parse("example.com,analytics,A\napi.example.com,advertising,B\nexample.com,social,C")
        assertEquals("B", l.match("v1.api.example.com")!!.company)
        assertEquals("A", l.match("www.example.com")!!.company)
    }

    @Test fun unrelatedHostsDoNotMatch() {
        val l = parse("example.com")
        assertNull(l.match("notexample.com"))
        assertNull(l.match("example.org"))
    }

    @Test fun seedListLoadsAndMatches() {
        val l = SeedTrackers.load()
        assertTrue(l.size >= 30)
        assertEquals(TrackerCategory.ADVERTISING, l.match("securepubads.g.doubleclick.net")!!.category)
        assertNull(l.match("www.wikipedia.org"))
    }

    @Test fun trackerAwareClassifierUsesAnalyticsTierForTrackersOnly() {
        val c = TrackerAwareClassifier(SeedTrackers.load(), SeedDestinationClassifier())
        assertEquals(DestinationCategory.ANALYTICS, c.categorize("www.google-analytics.com"))
        assertEquals(DestinationCategory.MESSAGING, c.categorize("signal.org"))
    }
}

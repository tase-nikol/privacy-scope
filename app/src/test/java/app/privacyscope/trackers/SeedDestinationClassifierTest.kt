package app.privacyscope.trackers

import org.junit.Assert.assertEquals
import org.junit.Test

class SeedDestinationClassifierTest {
    private val c = SeedDestinationClassifier()

    @Test
    fun matchesDomainAndSubdomains() {
        assertEquals(DestinationCategory.MESSAGING, c.categorize("whatsapp.net"))
        assertEquals(DestinationCategory.MESSAGING, c.categorize("mmg.whatsapp.net"))
        assertEquals(DestinationCategory.CDN, c.categorize("d111.cloudfront.net"))
        assertEquals(DestinationCategory.ANALYTICS, c.categorize("www.google-analytics.com"))
    }

    @Test
    fun matchesWholeLabelsOnly() {
        assertEquals(DestinationCategory.OTHER, c.categorize("notwhatsapp.net"))
        assertEquals(DestinationCategory.OTHER, c.categorize("whatsapp.net.evil.example"))
    }

    @Test
    fun ignoresCaseAndTrailingDot() {
        assertEquals(DestinationCategory.FINANCE, c.categorize("API.PayPal.com."))
    }

    @Test
    fun unknownHostsAndIpsAreOther() {
        assertEquals(DestinationCategory.OTHER, c.categorize("example.org"))
        assertEquals(DestinationCategory.OTHER, c.categorize("93.184.216.34"))
        assertEquals(DestinationCategory.OTHER, c.categorize("localhost"))
    }

    @Test
    fun customRulesReplaceTheSeed() {
        val custom = SeedDestinationClassifier(mapOf(DestinationCategory.HEALTH to setOf("clinic.example")))
        assertEquals(DestinationCategory.HEALTH, custom.categorize("app.clinic.example"))
        assertEquals(DestinationCategory.OTHER, custom.categorize("whatsapp.net"))
    }
}

package app.privacyscope.trackers

enum class DestinationCategory { HEALTH, FINANCE, MESSAGING, ANALYTICS, CDN, OTHER }

/** Decides what kind of service a destination host is. Replaceable by a real tracker list later. */
fun interface DestinationClassifier {
    fun categorize(host: String): DestinationCategory
}

/**
 * A deliberately small, illustrative seed list so scoring has something to weigh. It is NOT a
 * complete or curated data set: hosts it does not know fall back to [DestinationCategory.OTHER].
 * Replace with a proper open tracker list once its licence has been checked.
 */
class SeedDestinationClassifier(
    rules: Map<DestinationCategory, Set<String>> = DEFAULT_RULES,
) : DestinationClassifier {
    private val suffixes: Map<String, DestinationCategory> =
        rules.flatMap { (category, domains) -> domains.map { it.lowercase() to category } }.toMap()

    override fun categorize(host: String): DestinationCategory {
        val h = host.lowercase().trimEnd('.')
        var domain = h
        while (true) {
            suffixes[domain]?.let { return it }
            val dot = domain.indexOf('.')
            if (dot < 0) return DestinationCategory.OTHER
            domain = domain.substring(dot + 1) // "a.b.c" -> "b.c": whole labels only, so "notexample.com" never matches "example.com"
        }
    }

    companion object {
        val DEFAULT_RULES: Map<DestinationCategory, Set<String>> = mapOf(
            DestinationCategory.MESSAGING to setOf("whatsapp.net", "whatsapp.com", "signal.org", "telegram.org", "t.me"),
            DestinationCategory.FINANCE to setOf("paypal.com", "stripe.com", "revolut.com", "wise.com"),
            DestinationCategory.HEALTH to setOf("fitbit.com", "myfitnesspal.com"),
            DestinationCategory.ANALYTICS to setOf(
                "google-analytics.com", "googletagmanager.com", "doubleclick.net", "app-measurement.com",
                "crashlytics.com", "appsflyer.com", "adjust.com", "branch.io", "mixpanel.com", "amplitude.com",
            ),
            DestinationCategory.CDN to setOf(
                "cloudfront.net", "akamaized.net", "akamaihd.net", "edgesuite.net", "fastly.net",
                "azureedge.net", "gstatic.com", "jsdelivr.net",
            ),
        )
    }
}

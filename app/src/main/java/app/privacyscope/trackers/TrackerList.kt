package app.privacyscope.trackers

import app.privacyscope.dns.DomainSet

enum class TrackerCategory { ADVERTISING, ANALYTICS, SOCIAL, CRASH_REPORTING, FINGERPRINTING, OTHER_TRACKING }

class TrackerEntry(val domain: String, val category: TrackerCategory, val company: String?)

class TrackerMatch(val domain: String, val category: TrackerCategory, val company: String?)

/**
 * Matches hosts against a list of tracker domains (and their subdomains).
 *
 * The list is data, not code: [parse] reads hosts files ("0.0.0.0 example.com"), plain domain
 * lists and "domain,category,company" lines, so a curated list can be dropped in. Check the
 * licence of any list before bundling it with the app.
 */
class TrackerList(entries: Collection<TrackerEntry>) {
    private val byDomain: Map<String, TrackerEntry> = entries.associateBy { it.domain }
    private val domains = DomainSet(byDomain.keys)

    val size: Int get() = byDomain.size

    /** The most specific entry covering [host], or null if it is not a known tracker. */
    fun match(host: String): TrackerMatch? {
        val domain = domains.match(host) ?: return null
        val e = byDomain.getValue(domain)
        return TrackerMatch(e.domain, e.category, e.company)
    }

    companion object {
        private val DOMAIN = Regex("^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)+$")
        private val IPV4 = Regex("^[0-9.]+$")
        private val HOSTS_ADDRESSES = setOf("0.0.0.0", "127.0.0.1", "::1", "::", "0")

        fun parse(lines: Sequence<String>, defaultCategory: TrackerCategory = TrackerCategory.OTHER_TRACKING): TrackerList {
            val entries = LinkedHashMap<String, TrackerEntry>()
            for (raw in lines) {
                val line = raw.substringBefore('#').substringBefore('!').trim()
                if (line.isEmpty()) continue
                val entry = parseLine(line, defaultCategory) ?: continue
                entries.putIfAbsent(entry.domain, entry)
            }
            return TrackerList(entries.values)
        }

        private fun parseLine(line: String, defaultCategory: TrackerCategory): TrackerEntry? {
            if (',' in line) {
                val parts = line.split(',').map { it.trim() }
                val domain = cleanDomain(parts[0]) ?: return null
                val category = parts.getOrNull(1)?.let { parseCategory(it) } ?: defaultCategory
                return TrackerEntry(domain, category, parts.getOrNull(2)?.ifEmpty { null })
            }
            val tokens = line.split(Regex("\\s+"))
            val domain = if (tokens.size >= 2 && tokens[0] in HOSTS_ADDRESSES) tokens[1] else tokens[0]
            return cleanDomain(domain)?.let { TrackerEntry(it, defaultCategory, null) }
        }

        private fun cleanDomain(raw: String): String? {
            val d = DomainSet.normalize(raw) ?: return null
            if (d.length > 253 || IPV4.matches(d) || !DOMAIN.matches(d)) return null
            return d
        }

        private fun parseCategory(s: String): TrackerCategory? =
            TrackerCategory.entries.firstOrNull { it.name.equals(s.replace(' ', '_').replace('-', '_'), ignoreCase = true) }
    }
}

/**
 * A small hand-written starter list so the feature works out of the box. It is NOT complete.
 * Written for this project (no third-party list is copied), so it carries no licence terms.
 */
object SeedTrackers {
    val TEXT = """
        # domain,category,company
        google-analytics.com,analytics,Google
        googletagmanager.com,analytics,Google
        app-measurement.com,analytics,Google
        doubleclick.net,advertising,Google
        googlesyndication.com,advertising,Google
        googleadservices.com,advertising,Google
        crashlytics.com,crash_reporting,Google
        connect.facebook.net,social,Meta
        appsflyer.com,analytics,AppsFlyer
        adjust.com,analytics,Adjust
        adjust.io,analytics,Adjust
        branch.io,analytics,Branch
        mixpanel.com,analytics,Mixpanel
        amplitude.com,analytics,Amplitude
        segment.io,analytics,Twilio Segment
        segment.com,analytics,Twilio Segment
        flurry.com,analytics,Flurry
        scorecardresearch.com,analytics,Comscore
        hotjar.com,analytics,Hotjar
        sentry.io,crash_reporting,Sentry
        bugsnag.com,crash_reporting,Bugsnag
        applovin.com,advertising,AppLovin
        applvn.com,advertising,AppLovin
        unityads.unity3d.com,advertising,Unity
        supersonicads.com,advertising,ironSource
        vungle.com,advertising,Vungle
        chartboost.com,advertising,Chartboost
        mopub.com,advertising,MoPub
        criteo.com,advertising,Criteo
        criteo.net,advertising,Criteo
        taboola.com,advertising,Taboola
        outbrain.com,advertising,Outbrain
        adnxs.com,advertising,Xandr
        rubiconproject.com,advertising,Magnite
        pubmatic.com,advertising,PubMatic
    """.trimIndent()

    fun load(): TrackerList = TrackerList.parse(TEXT.lineSequence())
}

/** Marks tracker domains as the analytics tier for scoring, otherwise defers to [base]. */
class TrackerAwareClassifier(private val trackers: TrackerList, private val base: DestinationClassifier) : DestinationClassifier {
    override fun categorize(host: String): DestinationCategory =
        if (trackers.match(host) != null) DestinationCategory.ANALYTICS else base.categorize(host)
}

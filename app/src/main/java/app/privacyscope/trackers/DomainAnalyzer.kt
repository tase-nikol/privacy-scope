package app.privacyscope.trackers

import app.privacyscope.capture.DnsName
import app.privacyscope.capture.FlowSnapshot
import app.privacyscope.capture.Protocol
import app.privacyscope.capture.ipToString

/** One destination an app talks to or looked up. */
data class AppDomain(
    /** A host name, or an IP address if no name was ever seen for it. */
    val name: String,
    val isIp: Boolean,
    /** Connections that went through. Blocked attempts are counted separately. */
    val connections: Int,
    val dnsLookups: Int,
    val blockedAttempts: Int,
    val tracker: TrackerMatch?,
    val lastSeenMs: Long,
)

data class AppDomains(val uid: Int, val packageName: String?, val domains: List<AppDomain>) {
    val trackerCount: Int get() = domains.count { it.tracker != null }
    val blockedAttempts: Int get() = domains.sumOf { it.blockedAttempts }
}

/** Per-app destinations from SNI, the app's own DNS lookups and the IP as a last resort, matched against a tracker list. */
class DomainAnalyzer(private val trackers: TrackerList) {
    private class Acc(val name: String, val isIp: Boolean) {
        var connections = 0
        var lookups = 0
        var blocked = 0
        var lastSeen = 0L
    }

    fun byApp(flows: List<FlowSnapshot>, dns: Map<Int, List<DnsName>>, packageOf: (Int) -> String?): List<AppDomains> {
        val perUid = HashMap<Int, HashMap<String, Acc>>()
        val packages = HashMap<Int, String>()

        fun acc(uid: Int, name: String, isIp: Boolean) = perUid.getOrPut(uid) { HashMap() }.getOrPut(name) { Acc(name, isIp) }

        for (f in flows) {
            if (f.key.protocol == Protocol.UDP && f.key.dstPort == 53) continue // DNS itself is not a destination
            f.packageName?.let { packages[f.uid] = it }
            val name = (f.handshake?.clientHello?.serverName ?: f.dnsName)?.lowercase()
            val a = if (name != null) acc(f.uid, name, false) else acc(f.uid, ipToString(f.key.dstIp), true)
            if (f.blocked != null) a.blocked++ else a.connections++
            a.lastSeen = maxOf(a.lastSeen, f.lastSeenMs)
        }
        for ((uid, names) in dns) {
            for (n in names) {
                val a = acc(uid, n.name, false)
                a.lookups += n.lookups
                a.blocked += n.blockedLookups
                a.lastSeen = maxOf(a.lastSeen, n.lastSeenMs)
            }
        }
        return perUid.map { (uid, map) ->
            AppDomains(
                uid = uid,
                packageName = packages[uid] ?: packageOf(uid),
                domains = map.values.map {
                    AppDomain(it.name, it.isIp, it.connections, it.lookups, it.blocked, if (it.isIp) null else trackers.match(it.name), it.lastSeen)
                }.sortedWith(
                    compareByDescending<AppDomain> { it.tracker != null }
                        .thenByDescending { it.connections + it.dnsLookups }
                        .thenBy { it.name },
                ),
            )
        }.sortedWith(compareByDescending<AppDomains> { it.trackerCount }.thenByDescending { it.domains.size })
    }
}

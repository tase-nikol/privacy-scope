package app.privacyscope.capture

import app.privacyscope.dns.DnsAnswer
import app.privacyscope.dns.DnsMessage
import app.privacyscope.tls.EchKind

/** What one app asked DNS for. Names and counts only; no payloads. */
data class DnsName(val name: String, val lookups: Int, val blockedLookups: Int, val lastSeenMs: Long)

/**
 * The names apps resolve, kept in memory and bounded. Also remembers which name an IPv4 address
 * was resolved from (per app), so connections that carry no SNI can still be labelled, and which
 * names publish an ECH config, to tell real ECH from GREASE.
 */
class DnsLog(
    private val clock: () -> Long = System::currentTimeMillis,
    private val maxNamesPerApp: Int = 500,
    private val maxAddresses: Int = 4096,
) {
    private class Stat(var lookups: Int = 0, var blocked: Int = 0, var lastSeenMs: Long = 0)

    private val lock = Any()
    private val names = HashMap<Int, LinkedHashMap<String, Stat>>() // uid -> name -> stat (access order)
    private val packages = HashMap<Int, String>()
    private val addresses = object : LinkedHashMap<Long, String>(256, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<Long, String>?) = size > maxAddresses
    }

    /** ECH public names seen in HTTPS/SVCB records. */
    private val echPublicNames = lru<Boolean>(maxAddresses)

    /** Names whose HTTPS record was seen, and whether it carried an ECH config. */
    private val hasEchConfig = lru<Boolean>(maxAddresses)

    private fun <V> lru(max: Int) = object : LinkedHashMap<String, V>(64, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, V>?) = size > max
    }

    private fun addrKey(uid: Int, ip: Int): Long = (uid.toLong() shl 32) or (ip.toLong() and 0xFFFFFFFFL)

    /** Records a lookup. Only A queries are counted (lookups and refusals alike), so one resolution is not counted once per record type. */
    fun recordQuery(uid: Int, packageName: String?, name: String, type: Int, blocked: Boolean) {
        synchronized(lock) {
            if (packageName != null) packages[uid] = packageName
            val perApp = names.getOrPut(uid) {
                object : LinkedHashMap<String, Stat>(64, 0.75f, true) {
                    override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Stat>?) = size > maxNamesPerApp
                }
            }
            val s = perApp.getOrPut(name) { Stat() }
            if (type == DnsMessage.TYPE_A) {
                s.lookups++
                if (blocked) s.blocked++
            }
            s.lastSeenMs = clock()
        }
    }

    fun recordAnswer(uid: Int, answer: DnsAnswer) {
        synchronized(lock) {
            answer.addresses.forEach { addresses[addrKey(uid, it)] = answer.name }
            answer.echPublicNames.forEach { echPublicNames[it] = true }
            if (answer.type == DnsMessage.TYPE_HTTPS) hasEchConfig[answer.name] = answer.echPublicNames.isNotEmpty()
        }
    }

    /**
     * Tells real ECH from GREASE for a hello with SNI [sni] (see [EchKind]). Uses what any app's DNS
     * showed, since ECH configs and public names are public facts about a site, not about an app.
     */
    fun echKind(sni: String?, hasEchExtension: Boolean): EchKind = when {
        !hasEchExtension -> EchKind.NONE
        sni == null -> EchKind.UNVERIFIED
        else -> synchronized(lock) {
            when {
                echPublicNames.containsKey(sni) -> EchKind.REAL
                hasEchConfig.containsKey(sni) -> EchKind.GREASE // the client showed the real name: not using ECH
                else -> EchKind.UNVERIFIED
            }
        }
    }

    /** The name [uid] last resolved to [ip], or null. */
    fun nameFor(uid: Int, ip: Int): String? = synchronized(lock) { addresses[addrKey(uid, ip)] }

    fun namesByUid(): Map<Int, List<DnsName>> = synchronized(lock) {
        names.mapValues { (_, m) -> m.map { (n, s) -> DnsName(n, s.lookups, s.blocked, s.lastSeenMs) } }
    }

    fun packageOf(uid: Int): String? = synchronized(lock) { packages[uid] }
}

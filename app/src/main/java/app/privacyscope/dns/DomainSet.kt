package app.privacyscope.dns

/** A set of domains where an entry also covers every subdomain ("example.com" matches "a.b.example.com"). */
class DomainSet(domains: Collection<String>) {
    private val entries: Set<String> = domains.mapNotNull(::normalize).toHashSet()

    val size: Int get() = entries.size
    fun isEmpty(): Boolean = entries.isEmpty()

    /** The entry that covers [host] (the host itself or its nearest parent domain), or null. Whole labels only. */
    fun match(host: String): String? {
        var domain = normalize(host) ?: return null
        while (true) {
            if (domain in entries) return domain
            val dot = domain.indexOf('.')
            if (dot < 0) return null
            domain = domain.substring(dot + 1)
        }
    }

    fun contains(host: String): Boolean = match(host) != null

    companion object {
        fun normalize(raw: String): String? {
            val d = raw.trim().lowercase().trimEnd('.').removePrefix("*.").removePrefix(".")
            return d.ifEmpty { null }
        }
    }
}

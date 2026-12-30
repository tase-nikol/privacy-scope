package app.privacyscope.blocking

import app.privacyscope.dns.DomainSet

/** Why a flow was stopped. */
enum class BlockReason {
    /** The whole app is blocked. */
    APP_RULE,

    /** The destination (from SNI) matched a domain rule. */
    DOMAIN_RULE,

    /** A DNS lookup for a blocked domain was refused. */
    DNS_RULE,
}

/**
 * One rule. [appPackage] is [ALL_APPS] for every app; [domain] is [WHOLE_APP] to block the app
 * entirely, otherwise a domain that also covers its subdomains.
 */
data class BlockRule(val appPackage: String, val domain: String) {
    companion object {
        const val ALL_APPS = "*"
        const val WHOLE_APP = ""
    }
}

/** An immutable, cheap-to-query snapshot of the rules, read from the VPN loop. */
class BlockRules(rules: Collection<BlockRule> = emptyList()) {
    private val blockedApps: Set<String> = rules.filter { it.domain == BlockRule.WHOLE_APP }.map { it.appPackage }.toHashSet()
    private val domainsByApp: Map<String, DomainSet> =
        rules.filter { it.domain != BlockRule.WHOLE_APP }.groupBy({ it.appPackage }, { it.domain }).mapValues { DomainSet(it.value) }

    val isEmpty: Boolean = blockedApps.isEmpty() && domainsByApp.isEmpty()

    /** Whether any domain rule exists, so connections need inspecting before they are let through. */
    val hasDomainRules: Boolean = domainsByApp.isNotEmpty()

    /** [appPackage] is null when the owner of a flow is unknown; only rules for all apps can apply then. */
    fun appBlocked(appPackage: String?): Boolean =
        BlockRule.ALL_APPS in blockedApps || (appPackage != null && appPackage in blockedApps)

    fun domainBlocked(appPackage: String?, host: String): Boolean {
        domainsByApp[BlockRule.ALL_APPS]?.let { if (it.contains(host)) return true }
        if (appPackage == null) return false
        return domainsByApp[appPackage]?.contains(host) == true
    }

    private val exact: Set<BlockRule> =
        rules.mapNotNull { r ->
            if (r.domain == BlockRule.WHOLE_APP) r else DomainSet.normalize(r.domain)?.let { BlockRule(r.appPackage, it) }
        }.toHashSet()

    /** True if exactly this rule exists (a rule for a parent domain does not count). */
    fun hasRule(appPackage: String, domain: String): Boolean {
        val d = if (domain == BlockRule.WHOLE_APP) domain else DomainSet.normalize(domain) ?: return false
        return BlockRule(appPackage, d) in exact
    }

    companion object {
        val EMPTY = BlockRules()
    }
}

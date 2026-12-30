package app.privacyscope.blocking

import app.privacyscope.data.BlockRuleDao
import app.privacyscope.data.BlockRuleEntity
import app.privacyscope.dns.DomainSet
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch

/**
 * The block rules, kept in Room and mirrored in memory for the VPN loop. Until the first load
 * finishes the rules are empty, so nothing is blocked (fail-open) rather than the network hanging.
 */
class RuleStore(private val dao: BlockRuleDao, private val scope: CoroutineScope) {
    private val state = MutableStateFlow(BlockRules.EMPTY)
    val rules: StateFlow<BlockRules> = state

    init {
        scope.launch {
            dao.observeAll().collect { list -> state.value = BlockRules(list.map { BlockRule(it.appPackage, it.domain) }) }
        }
    }

    fun setAppBlocked(appPackage: String, blocked: Boolean) = set(appPackage, BlockRule.WHOLE_APP, blocked)

    fun setDomainBlocked(appPackage: String, domain: String, blocked: Boolean) {
        val d = DomainSet.normalize(domain) ?: return
        set(appPackage, d, blocked)
    }

    private fun set(appPackage: String, domain: String, blocked: Boolean) {
        scope.launch {
            if (blocked) dao.insert(BlockRuleEntity(appPackage, domain)) else dao.delete(appPackage, domain)
        }
    }
}

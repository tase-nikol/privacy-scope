package app.privacyscope.blocking

import org.junit.Test
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue

class BlockRulesTest {
    private val rules = BlockRules(
        listOf(
            BlockRule("com.bad.app", BlockRule.WHOLE_APP),
            BlockRule("com.chat", "Ads.Example.com"),
            BlockRule(BlockRule.ALL_APPS, "tracker.net"),
        ),
    )

    @Test fun emptyRulesBlockNothing() {
        assertTrue(BlockRules.EMPTY.isEmpty)
        assertFalse(BlockRules.EMPTY.appBlocked("com.bad.app"))
        assertFalse(BlockRules.EMPTY.domainBlocked("com.bad.app", "x.com"))
        assertFalse(BlockRules.EMPTY.hasDomainRules)
    }

    @Test fun appRule() {
        assertTrue(rules.appBlocked("com.bad.app"))
        assertFalse(rules.appBlocked("com.good.app"))
        assertFalse(rules.appBlocked(null))
    }

    @Test fun appRuleDoesNotImplyDomainRules() {
        assertFalse(rules.domainBlocked("com.bad.app", "example.org"))
    }

    @Test fun domainRuleIsPerAppAndCoversSubdomains() {
        assertTrue(rules.domainBlocked("com.chat", "ads.example.com"))
        assertTrue(rules.domainBlocked("com.chat", "x.ads.example.com"))
        assertFalse(rules.domainBlocked("com.chat", "example.com"))
        assertFalse(rules.domainBlocked("com.other", "ads.example.com"))
    }

    @Test fun globalDomainRuleAppliesToEveryoneIncludingUnknownOwners() {
        assertTrue(rules.domainBlocked("com.other", "a.tracker.net"))
        assertTrue(rules.domainBlocked(null, "tracker.net"))
        assertFalse(rules.domainBlocked(null, "ads.example.com"))
    }

    @Test fun globalAppRule() {
        val all = BlockRules(listOf(BlockRule(BlockRule.ALL_APPS, BlockRule.WHOLE_APP)))
        assertTrue(all.appBlocked("anything"))
        assertTrue(all.appBlocked(null))
    }

    @Test fun hasRuleIsExact() {
        assertTrue(rules.hasRule("com.bad.app", BlockRule.WHOLE_APP))
        assertTrue(rules.hasRule("com.chat", "ads.example.com"))
        assertTrue(rules.hasRule("com.chat", "ADS.example.com."))
        assertFalse(rules.hasRule("com.chat", "x.ads.example.com"))
        assertFalse(rules.hasRule("com.chat", BlockRule.WHOLE_APP))
        assertFalse(rules.hasRule("com.good", "ads.example.com"))
    }

    @Test fun hasDomainRules() {
        assertTrue(rules.hasDomainRules)
        assertFalse(BlockRules(listOf(BlockRule("a", BlockRule.WHOLE_APP))).hasDomainRules)
    }
}

package app.privacyscope.data

import androidx.room.Entity

/** One block rule. [domain] is empty for "block the whole app"; [appPackage] is "*" for every app. */
@Entity(tableName = "block_rule", primaryKeys = ["appPackage", "domain"])
data class BlockRuleEntity(val appPackage: String, val domain: String)

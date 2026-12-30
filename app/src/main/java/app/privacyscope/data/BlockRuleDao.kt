package app.privacyscope.data

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface BlockRuleDao {
    @Query("SELECT * FROM block_rule")
    fun observeAll(): Flow<List<BlockRuleEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(rule: BlockRuleEntity)

    @Query("DELETE FROM block_rule WHERE appPackage = :appPackage AND domain = :domain")
    suspend fun delete(appPackage: String, domain: String)
}

package app.privacyscope.data

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.Query
import app.privacyscope.readiness.HandshakeCount
import kotlinx.coroutines.flow.Flow

/** Blocking calls: use from a background thread. */
@Dao
interface HandshakeDao {
    @Insert
    fun insertAll(rows: List<HandshakeEntity>)

    @Query("SELECT * FROM handshake ORDER BY timestampMs, id")
    fun all(): List<HandshakeEntity>

    @Query("DELETE FROM handshake WHERE id <= :maxId")
    fun deleteUpTo(maxId: Long): Int

    @Query("DELETE FROM handshake WHERE timestampMs < :cutoffMs")
    fun deleteOlderThan(cutoffMs: Long): Int

    @Query("SELECT COUNT(*) FROM handshake")
    fun observeCount(): Flow<Int>

    /** What the Home and app screens need: counts only, no row-level data. */
    @Query(
        "SELECT appPackage, host, pqLabel, selectedGroup, COUNT(*) AS n FROM handshake " +
            "GROUP BY appPackage, host, pqLabel, selectedGroup",
    )
    fun observeCounts(): Flow<List<HandshakeCount>>

    @Query("SELECT MIN(timestampMs) FROM handshake")
    fun observeOldest(): Flow<Long?>

    @Query("DELETE FROM handshake")
    fun deleteAll(): Int
}

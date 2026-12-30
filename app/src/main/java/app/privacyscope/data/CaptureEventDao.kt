package app.privacyscope.data

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.Query

/** Blocking calls: use from a background thread. */
@Dao
interface CaptureEventDao {
    @Insert
    fun insert(event: CaptureEventEntity)

    @Query("SELECT * FROM capture_event ORDER BY timestampMs, id")
    fun all(): List<CaptureEventEntity>

    @Query("DELETE FROM capture_event WHERE id <= :maxId")
    fun deleteUpTo(maxId: Long): Int

    @Query("DELETE FROM capture_event WHERE timestampMs < :cutoffMs")
    fun deleteOlderThan(cutoffMs: Long): Int

    @Query("DELETE FROM capture_event")
    fun deleteAll(): Int
}

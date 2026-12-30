package app.privacyscope.data

import app.privacyscope.readiness.HandshakeCount
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow

/** In-memory DAOs with Room's autoincrement behaviour, for JVM tests. */
class FakeHandshakeDao : HandshakeDao {
    val rows = mutableListOf<HandshakeEntity>()
    private var nextId = 1L
    private val count = MutableStateFlow(0)

    override fun insertAll(rows: List<HandshakeEntity>) {
        rows.forEach { this.rows += it.copy(id = nextId++) }
        count.value = this.rows.size
    }
    override fun all() = rows.sortedWith(compareBy({ it.timestampMs }, { it.id }))
    override fun deleteUpTo(maxId: Long) = rows.count { it.id <= maxId }.also { rows.removeAll { r -> r.id <= maxId } }
    override fun deleteOlderThan(cutoffMs: Long) =
        rows.count { it.timestampMs < cutoffMs }.also { rows.removeAll { r -> r.timestampMs < cutoffMs } }
    override fun observeCount(): Flow<Int> = count
    override fun observeCounts(): Flow<List<HandshakeCount>> = MutableStateFlow(
        rows.groupBy { listOf(it.appPackage, it.host, it.pqLabel, it.selectedGroup) }
            .map { (k, v) -> HandshakeCount(k[0], k[1], k[2], k[3], v.size) },
    )
    override fun observeOldest(): Flow<Long?> = MutableStateFlow(rows.minOfOrNull { it.timestampMs })
    override fun deleteAll() = rows.size.also { rows.clear(); count.value = 0 }
}

class FakeCaptureEventDao : CaptureEventDao {
    val rows = mutableListOf<CaptureEventEntity>()
    private var nextId = 1L

    override fun insert(event: CaptureEventEntity) {
        rows += event.copy(id = nextId++)
    }
    override fun all() = rows.sortedWith(compareBy({ it.timestampMs }, { it.id }))
    override fun deleteUpTo(maxId: Long) = rows.count { it.id <= maxId }.also { rows.removeAll { r -> r.id <= maxId } }
    override fun deleteOlderThan(cutoffMs: Long) =
        rows.count { it.timestampMs < cutoffMs }.also { rows.removeAll { r -> r.timestampMs < cutoffMs } }
    override fun deleteAll() = rows.size.also { rows.clear() }
}

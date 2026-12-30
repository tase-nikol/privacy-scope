package app.privacyscope.data

import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey

/**
 * One row per TLS/QUIC handshake, holding exactly the columns of the CSV export (see
 * research/paperA/README.md) and nothing else: no payloads, no URLs beyond SNI, no byte counts.
 * Values are stored as exported; an empty string means "not seen". Kept in app-private storage,
 * deleted after export or after the retention period (at most [Retention.MAX_AGE_MS]).
 */
@Entity(tableName = "handshake", indices = [Index("timestampMs")])
data class HandshakeEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val timestampMs: Long,
    val appPackage: String,
    val host: String,
    val hostSource: String,
    val dstIp: String,
    val dstPort: Int,
    val transport: String,
    val tlsVersion: String,
    /** Offered named groups as exported: ";"-separated hex (e.g. "0x11ec;0x001d"). */
    val offeredGroups: String,
    val selectedGroup: String,
    val helloRetry: String,
    val retryRequestedGroup: String,
    val ech: String,
    val echKind: String,
    val handshakeState: String,
    val pqLabel: String,
    val legacyDraft: String,
    val unknownReason: String,
)

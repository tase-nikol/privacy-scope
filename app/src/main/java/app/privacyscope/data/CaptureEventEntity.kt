package app.privacyscope.data

import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey

enum class CaptureEventType {
    /** Capture began. Detail: who started it ("user", "always_on", "restart"). */
    START,

    /** The user stopped capture. */
    STOP,

    /** The system took the VPN away (another VPN app, or the user revoked it in Settings). */
    REVOKED,

    /** The previous capture ended without a stop: the process died. Timestamp = last time it was seen alive. */
    UNEXPECTED_END,

    /** An automatic (re)start was refused because VPN consent is no longer valid. */
    RESTART_BLOCKED,

    /** The VPN interface could not be created. */
    ESTABLISH_FAILED,

    /**
     * The stored records were exported (and then deleted). Detail "capture_running" if capture
     * went on: the next export then starts with a START whose detail is "after_export".
     */
    EXPORT,
}

/** When capture ran, so analyses can see gaps in coverage. No user data. */
@Entity(tableName = "capture_event", indices = [Index("timestampMs")])
data class CaptureEventEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val timestampMs: Long,
    val type: String,
    val detail: String,
)

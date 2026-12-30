package app.privacyscope.export

import app.privacyscope.data.CaptureEventEntity
import java.time.Instant

/**
 * Writes the capture start/stop events, so an analysis can tell "no handshakes" from "not capturing".
 * The format is documented in research/paperA/README.md; change the two together.
 */
object CaptureEventCsv {
    val COLUMNS = listOf("timestamp_utc", "timestamp_ms", "event", "detail")

    fun write(out: Appendable, events: List<CaptureEventEntity>): Int {
        out.append(COLUMNS.joinToString(",")).append(HandshakeCsv.EOL)
        for (e in events.sortedWith(compareBy({ it.timestampMs }, { it.id }))) {
            val fields = listOf(Instant.ofEpochMilli(e.timestampMs).toString(), e.timestampMs.toString(), e.type, e.detail)
            out.append(fields.joinToString(",") { HandshakeCsv.escape(it) }).append(HandshakeCsv.EOL)
        }
        return events.size
    }
}

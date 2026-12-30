package app.privacyscope.export

import app.privacyscope.data.CaptureEventDao
import app.privacyscope.data.CaptureEventEntity
import app.privacyscope.data.CaptureEventType
import app.privacyscope.data.HandshakeDao
import java.io.Writer

/**
 * Exports the stored handshakes and capture events to two CSV files, then deletes what was
 * exported. Rows stored while the export runs are kept for the next one. Blocking: run it on the
 * storage thread so it cannot interleave with capture writes.
 */
class StoreExport(
    private val handshakes: HandshakeDao,
    private val events: CaptureEventDao,
    private val clock: () -> Long = System::currentTimeMillis,
) {
    data class Result(val handshakes: Int, val events: Int)

    /**
     * [open] creates a file with the given name and returns a writer for it. Nothing is deleted
     * unless both files were written.
     */
    fun export(captureRunning: Boolean, open: (name: String) -> Writer): Result {
        val now = clock()
        events.insert(
            CaptureEventEntity(
                timestampMs = now,
                type = CaptureEventType.EXPORT.name,
                detail = if (captureRunning) "capture_running" else "",
            ),
        )
        val hs = handshakes.all()
        val ev = events.all()
        val stamp = fileStamp(now)
        open("privacyscope-handshakes-$stamp.csv").use { HandshakeCsv.writeRecords(it, hs) }
        open("privacyscope-capture-events-$stamp.csv").use { CaptureEventCsv.write(it, ev) }
        hs.maxOfOrNull { it.id }?.let(handshakes::deleteUpTo)
        ev.maxOfOrNull { it.id }?.let(events::deleteUpTo)
        if (captureRunning) {
            // Coverage of the next export starts here.
            events.insert(CaptureEventEntity(timestampMs = now, type = CaptureEventType.START.name, detail = "after_export"))
        }
        return Result(hs.size, ev.size)
    }

    private fun fileStamp(ms: Long): String =
        java.time.format.DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss")
            .withZone(java.time.ZoneOffset.UTC)
            .format(java.time.Instant.ofEpochMilli(ms)) + "Z"
}

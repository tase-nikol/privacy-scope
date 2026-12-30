package app.privacyscope.export

import app.privacyscope.data.CaptureEventEntity
import app.privacyscope.data.FakeCaptureEventDao
import app.privacyscope.data.FakeHandshakeDao
import app.privacyscope.data.RetentionTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.io.StringWriter
import java.io.Writer

class StoreExportTest {
    private val hs = FakeHandshakeDao()
    private val ev = FakeCaptureEventDao()
    private val now = 1_767_052_800_000L // 30/12/2025 00:00 UTC
    private val files = linkedMapOf<String, StringWriter>()
    private fun open(name: String): Writer = StringWriter().also { files[name] = it }

    init {
        hs.insertAll(listOf(RetentionTest.handshake(now - 2_000, "b.example"), RetentionTest.handshake(now - 3_000, "a.example")))
        ev.insert(CaptureEventEntity(timestampMs = now - 5_000, type = "START", detail = "user"))
    }

    @Test
    fun writesBothFilesThenDeletesWhatWasExported() {
        val result = StoreExport(hs, ev) { now }.export(captureRunning = false, ::open)

        assertEquals(StoreExport.Result(handshakes = 2, events = 2), result)
        assertEquals(
            listOf("privacyscope-handshakes-20251230-000000Z.csv", "privacyscope-capture-events-20251230-000000Z.csv"),
            files.keys.toList(),
        )
        val handshakeLines = files.values.first().toString().split("\r\n").filter { it.isNotEmpty() }
        assertEquals(HandshakeCsv.COLUMNS.joinToString(","), handshakeLines[0])
        assertTrue(handshakeLines[1].contains("a.example")) // oldest first
        assertEquals(
            listOf("timestamp_utc,timestamp_ms,event,detail", "2025-12-29T23:59:55Z,1767052795000,START,user", "2025-12-30T00:00:00Z,1767052800000,EXPORT,"),
            files.values.last().toString().split("\r\n").filter { it.isNotEmpty() },
        )
        assertEquals(0, hs.rows.size)
        assertEquals(0, ev.rows.size)
    }

    @Test
    fun whileCapturingTheNextExportStartsWithAStartEvent() {
        StoreExport(hs, ev) { now }.export(captureRunning = true, ::open)
        assertTrue(files.values.last().toString().contains("EXPORT,capture_running"))
        assertEquals(listOf("START after_export"), ev.all().map { "${it.type} ${it.detail}" })
    }

    @Test
    fun nothingIsDeletedIfAFileCannotBeWritten() {
        val failing = runCatching {
            StoreExport(hs, ev) { now }.export(captureRunning = false) { name ->
                if (name.contains("events")) throw IOException("disk full") else open(name)
            }
        }
        assertTrue(failing.isFailure)
        assertEquals(2, hs.rows.size)
        assertEquals(listOf("START", "EXPORT"), ev.all().map { it.type })
    }
}

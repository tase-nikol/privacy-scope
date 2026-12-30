package app.privacyscope.data

import org.junit.Assert.assertEquals
import org.junit.Test

class RetentionTest {
    @Test
    fun deletesOnlyRecordsOlderThanThirtyDays() {
        val now = 100L * 24 * 3600 * 1000
        val day = 24L * 3600 * 1000
        val hs = FakeHandshakeDao()
        val ev = FakeCaptureEventDao()
        hs.insertAll(listOf(handshake(now - 31 * day), handshake(now - 30 * day), handshake(now - day)))
        ev.insert(CaptureEventEntity(timestampMs = now - 40 * day, type = "START", detail = "user"))
        ev.insert(CaptureEventEntity(timestampMs = now, type = "STOP", detail = "user"))

        assertEquals(1 to 1, Retention.purge(hs, ev, now))
        assertEquals(listOf(now - 30 * day, now - day), hs.all().map { it.timestampMs })
        assertEquals(listOf("STOP"), ev.all().map { it.type })
    }

    companion object {
        fun handshake(ts: Long, host: String = "example.org") = HandshakeEntity(
            timestampMs = ts, appPackage = "com.example", host = host, hostSource = "sni", dstIp = "192.0.2.10",
            dstPort = 443, transport = "tcp", tlsVersion = "TLS1.3", offeredGroups = "0x11ec;0x001d",
            selectedGroup = "0x11ec", helloRetry = "false", retryRequestedGroup = "", ech = "false", echKind = "none",
            handshakeState = "COMPLETE", pqLabel = "PQ_PROTECTED", legacyDraft = "false", unknownReason = "",
        )
    }
}

package app.privacyscope.capture

import app.privacyscope.data.HandshakeEntity
import app.privacyscope.readiness.ReadinessAnalyzer
import app.privacyscope.tls.ClientHello
import app.privacyscope.tls.EchKind
import app.privacyscope.tls.HandshakeObservation
import app.privacyscope.tls.HandshakeState
import app.privacyscope.tls.NamedGroup
import app.privacyscope.tls.ServerHello
import app.privacyscope.trackers.SeedDestinationClassifier
import org.junit.Assert.assertEquals
import org.junit.Test

class HandshakeRecorderTest {
    private val saved = mutableListOf<HandshakeEntity>()
    private val recorder = HandshakeRecorder(ReadinessAnalyzer(SeedDestinationClassifier())) { saved += it }

    private fun flow(port: Int, state: HandshakeState?, closed: Boolean = false, started: Long = 1_000): FlowSnapshot {
        val hs = state?.let {
            val ch = ClientHello(0x0303, "example.org", listOf(0x0304), listOf(NamedGroup.X25519), listOf(NamedGroup.X25519), false)
            val sh = if (it == HandshakeState.COMPLETE) ServerHello(false, 0x0303, 0x0304, 0x1301, NamedGroup.X25519, false) else null
            HandshakeObservation(it, null, ch, null, null, sh, 300)
        }
        return FlowSnapshot(
            key = FlowKey(Protocol.TCP, ipv4(10, 0, 0, 2), port, ipv4(192, 0, 2, 10), 443),
            uid = 10001, packageName = "com.example", startedAtMs = started, lastSeenMs = started, closedAtMs = if (closed) started + 1 else null,
            bytesUp = 1, bytesDown = 1, packetsUp = 1, packetsDown = 1, handshake = hs, echKind = hs?.let { EchKind.NONE },
        )
    }

    @Test
    fun savesEachFlowOnceWhenItsHandshakeIsSettled() {
        val pending = flow(40001, HandshakeState.IN_PROGRESS)
        assertEquals(1, recorder.record(listOf(flow(40000, HandshakeState.COMPLETE), pending)))
        assertEquals(0, recorder.record(listOf(flow(40000, HandshakeState.COMPLETE), pending)))
        assertEquals(1, recorder.record(listOf(flow(40000, HandshakeState.COMPLETE), flow(40001, HandshakeState.COMPLETE))))
        assertEquals(listOf("CLASSICAL_ONLY", "CLASSICAL_ONLY"), saved.map { it.pqLabel })
    }

    @Test
    fun aClosedFlowIsSavedEvenIfTheHandshakeNeverFinished() {
        recorder.record(listOf(flow(40000, HandshakeState.TRUNCATED, closed = true)))
        assertEquals("UNKNOWN", saved.single().pqLabel)
    }

    @Test
    fun theFinalFlushSavesWhatIsStillInProgress() {
        assertEquals(0, recorder.record(listOf(flow(40000, HandshakeState.IN_PROGRESS))))
        assertEquals(1, recorder.record(listOf(flow(40000, HandshakeState.IN_PROGRESS)), final = true))
        assertEquals("IN_PROGRESS" to "", saved.single().handshakeState to saved.single().pqLabel) // stored as it was
    }

    @Test
    fun aNewFlowOnTheSameFiveTupleIsANewRecord() {
        recorder.record(listOf(flow(40000, HandshakeState.COMPLETE, started = 1_000)))
        recorder.record(listOf(flow(40000, HandshakeState.COMPLETE, started = 9_000)))
        assertEquals(listOf(1_000L, 9_000L), saved.map { it.timestampMs })
    }
}

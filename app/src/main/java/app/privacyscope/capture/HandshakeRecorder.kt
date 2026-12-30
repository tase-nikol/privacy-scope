package app.privacyscope.capture

import app.privacyscope.data.HandshakeEntity
import app.privacyscope.export.HandshakeCsv
import app.privacyscope.readiness.ReadinessAnalyzer
import app.privacyscope.tls.HandshakeState

/**
 * Turns flows into stored handshake records, each flow once. A flow is saved as soon as its
 * handshake is settled (the ServerHello or a failure was seen) or the flow closed, so a process
 * kill loses at most the handshakes of the last tick. Not thread-safe: call from one thread.
 */
class HandshakeRecorder(
    private val analyzer: ReadinessAnalyzer,
    private val save: (List<HandshakeEntity>) -> Unit,
) {
    private var saved = HashSet<Pair<FlowKey, Long>>()

    /** Saves the settled flows not saved yet; with [final], every remaining flow. Returns how many were saved. */
    fun record(flows: List<FlowSnapshot>, final: Boolean = false): Int {
        val batch = ArrayList<HandshakeEntity>()
        val seen = HashSet<Pair<FlowKey, Long>>(flows.size)
        for (flow in flows) {
            val id = flow.key to flow.startedAtMs
            seen += id
            if (id in saved || !(final || settled(flow))) continue
            val record = HandshakeCsv.record(flow, analyzer) ?: continue
            batch += record
            saved += id
        }
        saved.retainAll(seen) // flows gone from the table cannot come back
        if (batch.isNotEmpty()) save(batch)
        return batch.size
    }

    private fun settled(flow: FlowSnapshot): Boolean =
        !flow.isActive || (flow.handshake != null && flow.handshake.state != HandshakeState.IN_PROGRESS)
}

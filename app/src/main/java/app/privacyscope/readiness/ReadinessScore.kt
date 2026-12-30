package app.privacyscope.readiness

import app.privacyscope.capture.FlowSnapshot
import app.privacyscope.capture.Protocol
import app.privacyscope.capture.ipToString
import app.privacyscope.trackers.DestinationCategory
import app.privacyscope.trackers.DestinationClassifier

/**
 * How much a connection counts towards an app's score, by destination category.
 * CLAUDE.md fixes only the order (health, finance, messaging > analytics > CDN/static); the
 * numbers, and where uncategorised destinations sit, are PROVISIONAL defaults to be confirmed.
 */
data class SensitivityWeights(
    val health: Double = 3.0,
    val finance: Double = 3.0,
    val messaging: Double = 3.0,
    val analytics: Double = 2.0,
    val other: Double = 2.0,
    val cdn: Double = 1.0,
) {
    fun of(category: DestinationCategory): Double = when (category) {
        DestinationCategory.HEALTH -> health
        DestinationCategory.FINANCE -> finance
        DestinationCategory.MESSAGING -> messaging
        DestinationCategory.ANALYTICS -> analytics
        DestinationCategory.OTHER -> other
        DestinationCategory.CDN -> cdn
    }
}

/** One connection that counts towards readiness. */
data class ConnectionAssessment(
    /** SNI if the client sent one, otherwise the destination IP. */
    val host: String,
    val category: DestinationCategory,
    val weight: Double,
    /** Null while the handshake is still in progress. */
    val classification: Classification?,
    val isQuic: Boolean,
    val tlsVersion: Int?,
    val selectedGroup: Int?,
    val retried: Boolean,
    val startedAtMs: Long,
)

/** All connections to one host for one app. */
data class DestinationReadiness(
    val host: String,
    val category: DestinationCategory,
    val connections: Int,
    val labelCounts: Map<PqLabel, Int>,
    val selectedGroups: Set<Int>,
)

data class AppReadiness(
    val uid: Int,
    val packageName: String?,
    val connections: List<ConnectionAssessment>,
) {
    /** Handshakes still running: not yet counted either way. */
    val pending: Int = connections.count { it.classification == null }

    private val decided = connections.mapNotNull { c -> c.classification?.let { c to it } }

    val labelCounts: Map<PqLabel, Int> =
        PqLabel.entries.associateWith { label -> decided.count { it.second.label == label } }

    /** Connections that could be given a PQ verdict (everything except UNKNOWN). */
    val assessed: Int = decided.count { it.second.label != PqLabel.UNKNOWN }

    /** Connections with a verdict of any kind, including UNKNOWN. */
    val decidedCount: Int = decided.size

    val legacyDraftConnections: Int = decided.count { it.second.legacyDraft }

    /**
     * Weighted share (0..1) of assessed connections that used a post-quantum key exchange.
     * UNKNOWN and pending connections are left out and reported through [coverage] instead.
     * Null when nothing could be assessed.
     */
    val score: Double? = run {
        val judged = decided.filter { it.second.label != PqLabel.UNKNOWN }
        val total = judged.sumOf { it.first.weight }
        if (total <= 0.0) null
        else judged.filter { it.second.label == PqLabel.PQ_PROTECTED }.sumOf { it.first.weight } / total
    }

    /** Share (0..1) of decided connections that could be assessed. Null when there are none. */
    val coverage: Double? = if (decidedCount == 0) null else assessed.toDouble() / decidedCount

    val unknownReasons: Map<UnknownReason, Int> =
        decided.mapNotNull { it.second.unknownReason }.groupingBy { it }.eachCount()

    val destinations: List<DestinationReadiness> = connections
        .groupBy { it.host }
        .map { (host, list) ->
            DestinationReadiness(
                host = host,
                category = list.first().category,
                connections = list.size,
                labelCounts = list.mapNotNull { it.classification?.label }.groupingBy { it }.eachCount(),
                selectedGroups = list.mapNotNull { it.selectedGroup }.toSet(),
            )
        }
        .sortedByDescending { it.connections }
}

/**
 * Turns flows into per-app readiness. TCP connections that sent data count, as do QUIC flows whose
 * Initial was read and UDP/443 flows (UNKNOWN if the handshake could not be read). DNS and other UDP
 * are not connections of interest.
 */
class ReadinessAnalyzer(
    private val destinations: DestinationClassifier,
    private val weights: SensitivityWeights = SensitivityWeights(),
) {
    fun assess(flow: FlowSnapshot): ConnectionAssessment? {
        if (flow.blocked != null) return null // stopped by a rule: not a connection that happened
        val key = flow.key
        val hs = flow.handshake
        val sni = hs?.clientHello?.serverName
        val classification: Classification?
        when (key.protocol) {
            Protocol.TCP -> {
                if (hs != null && hs.clientBytesSeen == 0L) return null // never sent data (refused, idle)
                classification = if (hs == null) PqClassifier.unknown(UnknownReason.NOT_OBSERVED) else PqClassifier.classify(hs)
            }
            Protocol.UDP -> {
                // A QUIC handshake we could read counts wherever it ran; otherwise only UDP/443 is
                // assumed to be QUIC. DNS and other UDP are not connections of interest.
                val readQuic = hs != null && hs.clientBytesSeen > 0
                if (!readQuic && key.dstPort != 443) return null
                classification = if (readQuic) PqClassifier.classify(hs!!) else PqClassifier.unknown(UnknownReason.QUIC_NOT_PARSED)
            }
            else -> return null
        }
        val name = sni ?: flow.dnsName // the name from SNI, else from the app's own DNS lookup
        val host = name ?: ipToString(key.dstIp)
        val category = if (name != null) destinations.categorize(name) else DestinationCategory.OTHER
        return ConnectionAssessment(
            host = host,
            category = category,
            weight = weights.of(category),
            classification = classification,
            isQuic = key.protocol == Protocol.UDP,
            tlsVersion = hs?.negotiatedVersion,
            selectedGroup = hs?.selectedGroup,
            retried = hs?.retried ?: false,
            startedAtMs = flow.startedAtMs,
        )
    }

    fun byApp(flows: List<FlowSnapshot>): List<AppReadiness> =
        flows.groupBy { it.uid }
            .mapNotNull { (uid, appFlows) ->
                val connections = appFlows.mapNotNull(::assess)
                if (connections.isEmpty()) null
                else AppReadiness(uid, appFlows.firstNotNullOfOrNull { it.packageName }, connections)
            }
            .sortedByDescending { it.connections.size }
}

package app.privacyscope.export

import app.privacyscope.capture.FlowSnapshot
import app.privacyscope.capture.Protocol
import app.privacyscope.capture.ipToString
import app.privacyscope.data.HandshakeEntity
import app.privacyscope.readiness.ReadinessAnalyzer
import app.privacyscope.tls.HandshakeObservation
import app.privacyscope.tls.TlsVersion
import java.time.Instant

/**
 * Writes one CSV row per TLS/QUIC handshake, for the analysis in research/paperA.
 *
 * Only the fields the ground rules allow: app package, destination, port, timestamp, TLS version,
 * offered groups, selected group, plus the derived label. No payload and nothing beyond the SNI.
 * Flows stopped by a blocking rule are left out, as in the readiness score: they were not connections.
 * The format is documented in research/paperA/README.md; change the two together.
 */
object HandshakeCsv {
    val COLUMNS = listOf(
        "timestamp_utc", "timestamp_ms", "app_package", "host", "host_source", "dst_ip", "dst_port",
        "transport", "tls_version", "offered_groups", "selected_group", "hello_retry",
        "retry_requested_group", "ech", "ech_kind", "handshake_state", "pq_label", "legacy_draft", "unknown_reason",
    )

    /** Writes the header and a row per handshake, oldest first. Returns the number of rows. */
    fun write(out: Appendable, flows: List<FlowSnapshot>, analyzer: ReadinessAnalyzer): Int =
        writeRecords(out, flows.mapNotNull { record(it, analyzer) })

    /** Writes the header and the given stored records, oldest first. Returns the number of rows. */
    fun writeRecords(out: Appendable, records: List<HandshakeEntity>): Int {
        out.append(COLUMNS.joinToString(",")).append(EOL)
        for (r in records.sortedWith(compareBy({ it.timestampMs }, { it.id }))) {
            out.append(fields(r).joinToString(",") { escape(it) }).append(EOL)
        }
        return records.size
    }

    fun toCsv(flows: List<FlowSnapshot>, analyzer: ReadinessAnalyzer): String =
        StringBuilder().also { write(it, flows, analyzer) }.toString()

    /** The stored form of a handshake: exactly the export columns. Null for flows that are not connections of interest. */
    fun record(flow: FlowSnapshot, analyzer: ReadinessAnalyzer): HandshakeEntity? {
        val assessment = analyzer.assess(flow) ?: return null
        val hs: HandshakeObservation? = flow.handshake
        val sni = hs?.clientHello?.serverName
        val hostSource = when {
            sni != null -> "sni"
            flow.dnsName != null -> "dns"
            else -> "ip"
        }
        val label = assessment.classification
        return HandshakeEntity(
            timestampMs = flow.startedAtMs,
            appPackage = flow.packageName ?: if (flow.uid >= 0) "uid:${flow.uid}" else "unknown",
            host = assessment.host,
            hostSource = hostSource,
            dstIp = ipToString(flow.key.dstIp),
            dstPort = flow.key.dstPort,
            transport = if (flow.key.protocol == Protocol.UDP) "quic" else "tcp",
            tlsVersion = hs?.negotiatedVersion?.let(::versionName).orEmpty(),
            offeredGroups = hs?.offeredGroups.orEmpty().joinToString(";", transform = ::hex),
            selectedGroup = hs?.selectedGroup?.let(::hex).orEmpty(),
            helloRetry = hs?.retried?.toString().orEmpty(),
            retryRequestedGroup = hs?.retryRequestedGroup?.let(::hex).orEmpty(),
            ech = hs?.clientHello?.hasEch?.toString().orEmpty(),
            echKind = flow.echKind?.name?.lowercase().orEmpty(),
            handshakeState = hs?.state?.name.orEmpty(),
            pqLabel = label?.label?.name.orEmpty(),
            legacyDraft = if (label?.label?.name == "PQ_PROTECTED") label.legacyDraft.toString() else "",
            unknownReason = label?.unknownReason?.name.orEmpty(),
        )
    }

    /** The CSV fields of a record, in [COLUMNS] order. */
    internal fun fields(r: HandshakeEntity): List<String> = listOf(
        Instant.ofEpochMilli(r.timestampMs).toString(),
        r.timestampMs.toString(),
        r.appPackage,
        r.host,
        r.hostSource,
        r.dstIp,
        r.dstPort.toString(),
        r.transport,
        r.tlsVersion,
        r.offeredGroups,
        r.selectedGroup,
        r.helloRetry,
        r.retryRequestedGroup,
        r.ech,
        r.echKind,
        r.handshakeState,
        r.pqLabel,
        r.legacyDraft,
        r.unknownReason,
    )

    /** Null for flows that are not connections of interest. */
    internal fun row(flow: FlowSnapshot, analyzer: ReadinessAnalyzer): List<String>? =
        record(flow, analyzer)?.let(::fields)

    private fun versionName(v: Int) = when (v) {
        TlsVersion.TLS_1_3 -> "TLS1.3"
        TlsVersion.TLS_1_2 -> "TLS1.2"
        else -> hex(v)
    }

    private fun hex(v: Int) = "0x%04x".format(v)

    /** RFC 4180 quoting. */
    internal fun escape(s: String): String =
        if (s.any { it == ',' || it == '"' || it == '\r' || it == '\n' }) "\"" + s.replace("\"", "\"\"") + "\"" else s

    internal const val EOL = "\r\n"
}

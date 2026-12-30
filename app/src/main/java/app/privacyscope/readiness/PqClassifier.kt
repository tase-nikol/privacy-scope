package app.privacyscope.readiness

import app.privacyscope.tls.HandshakeObservation
import app.privacyscope.tls.HandshakeState
import app.privacyscope.tls.NamedGroup
import app.privacyscope.tls.TlsVersion

/** TLS named groups that carry a post-quantum (ML-KEM) component. Verify against the IANA registry before release. */
object PqGroups {
    /** Hybrids: a classical group combined with ML-KEM. 0x11ED is not listed in CLAUDE.md; added to avoid misreading it as classical. */
    val HYBRID_MLKEM = setOf(NamedGroup.SECP256R1_MLKEM768, NamedGroup.X25519_MLKEM768, 0x11ED)

    /** Standalone ML-KEM groups (MLKEM512/768/1024). Not in CLAUDE.md; same reason as above. */
    val PURE_MLKEM = setOf(0x0200, 0x0201, 0x0202)

    /** Obsolete draft hybrid. Still post-quantum, but flagged legacy. */
    const val LEGACY_DRAFT = NamedGroup.X25519_KYBER768_DRAFT00

    fun isPostQuantum(group: Int) = group in HYBRID_MLKEM || group in PURE_MLKEM || group == LEGACY_DRAFT
    fun isLegacyDraft(group: Int) = group == LEGACY_DRAFT
}

enum class PqLabel { PQ_PROTECTED, PQ_CAPABLE_NOT_USED, CLASSICAL_ONLY, UNKNOWN }

enum class UnknownReason {
    CLIENT_HELLO_NOT_SEEN,
    TRUNCATED,
    NOT_TLS,
    MALFORMED,
    ABORTED,

    /** TLS 1.3 ServerHello without a key share (PSK-only resumption): no key exchange to judge. */
    NO_KEY_SHARE,

    /** UDP/443 traffic whose QUIC v1 Initial was never read (another QUIC version, or not QUIC). */
    QUIC_NOT_PARSED,

    /** Handshake tracking failed internally. */
    NOT_OBSERVED,
}

data class Classification(
    val label: PqLabel,
    /** The key exchange used the obsolete Kyber draft. Only set with [PqLabel.PQ_PROTECTED]. */
    val legacyDraft: Boolean = false,
    /** Only set with [PqLabel.UNKNOWN]. */
    val unknownReason: UnknownReason? = null,
)

/**
 * Applies the readiness table from CLAUDE.md to one observed handshake.
 *
 * The negotiated group is read from the real ServerHello only, so a HelloRetryRequest's
 * requested group is never mistaken for the outcome.
 */
object PqClassifier {
    /** Returns null while the handshake is still in progress and no verdict is possible. */
    fun classify(obs: HandshakeObservation): Classification? {
        when (obs.state) {
            HandshakeState.IN_PROGRESS -> return null
            HandshakeState.NOT_TLS -> return unknown(UnknownReason.NOT_TLS)
            HandshakeState.MALFORMED -> return unknown(UnknownReason.MALFORMED)
            HandshakeState.ABORTED -> return unknown(UnknownReason.ABORTED)
            HandshakeState.TRUNCATED -> return unknown(UnknownReason.TRUNCATED)
            HandshakeState.COMPLETE -> Unit
        }
        val client = obs.clientHello ?: return unknown(UnknownReason.CLIENT_HELLO_NOT_SEEN)
        val server = obs.serverHello ?: return unknown(UnknownReason.MALFORMED)

        val group = server.keyShareGroup
        val usedPostQuantum = group != null && PqGroups.isPostQuantum(group)

        // ECH does not make a connection UNKNOWN: the ServerHello's key share is cleartext either way and
        // shows the key exchange that happened. With real ECH the offer is judged from the visible (outer)
        // hello; FlowSnapshot.echKind tells real ECH from GREASE so analyses can separate the two.
        if (server.negotiatedVersion == TlsVersion.TLS_1_3 && group == null) return unknown(UnknownReason.NO_KEY_SHARE)
        if (usedPostQuantum) return protectedBy(group!!)
        // Not post-quantum on the wire. Did the (visible) client hello at least offer it? (Also covers TLS 1.2.)
        val offered = client.offeredGroups.any(PqGroups::isPostQuantum)
        return Classification(if (offered) PqLabel.PQ_CAPABLE_NOT_USED else PqLabel.CLASSICAL_ONLY)
    }

    private fun protectedBy(group: Int) = Classification(PqLabel.PQ_PROTECTED, legacyDraft = PqGroups.isLegacyDraft(group))

    fun unknown(reason: UnknownReason) = Classification(PqLabel.UNKNOWN, unknownReason = reason)
}

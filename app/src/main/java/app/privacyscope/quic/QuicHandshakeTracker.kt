package app.privacyscope.quic

import app.privacyscope.tls.Framing
import app.privacyscope.tls.HandshakeObservation
import app.privacyscope.tls.TlsHandshakeTracker

/**
 * Follows a QUIC v1 handshake from the datagrams of both directions: decrypts the Initial packets,
 * rebuilds each direction's CRYPTO stream and feeds it to the same TLS tracker the TCP path uses,
 * so HelloRetryRequest, ECH and the classifier behave identically.
 *
 * Only Initial packets are read (their keys are public by design). Handshake and 1-RTT packets are
 * never touched, and nothing here can decrypt application data.
 */
class QuicHandshakeTracker {
    private val tls = TlsHandshakeTracker(Framing.RAW_HANDSHAKE)
    private val clientCrypto = QuicCryptoStream()
    private val serverCrypto = QuicCryptoStream()

    /** DCID of the client's most recent Initial: the server's Initial keys derive from it. */
    private var clientDcid: ByteArray? = null
    private var clientDatagrams = 0
    private var serverDatagrams = 0

    @Synchronized
    fun onClientDatagram(buf: ByteArray, off: Int, len: Int) {
        if (clientDatagrams >= MAX_DATAGRAMS_PER_DIRECTION || tls.isFinished()) return
        if (!isLongHeader(buf, off, len)) return
        clientDatagrams++
        for (initial in QuicInitialDecoder.decodeDatagram(buf, off, len, fromClient = true).initials) {
            clientDcid = initial.dcid // a Retry makes the client pick a new DCID, and with it new keys
            for (frame in initial.crypto) {
                val bytes = clientCrypto.add(frame.offset, frame.data)
                if (bytes.isNotEmpty()) tls.onClientBytes(bytes)
            }
        }
    }

    @Synchronized
    fun onServerDatagram(buf: ByteArray, off: Int, len: Int) {
        val dcid = clientDcid ?: return // cannot derive the server's keys before seeing the client's Initial
        if (serverDatagrams >= MAX_DATAGRAMS_PER_DIRECTION || tls.isFinished()) return
        if (!isLongHeader(buf, off, len)) return
        serverDatagrams++
        for (initial in QuicInitialDecoder.decodeDatagram(buf, off, len, fromClient = false, clientDcid = dcid).initials) {
            for (frame in initial.crypto) {
                val bytes = serverCrypto.add(frame.offset, frame.data)
                if (bytes.isNotEmpty()) tls.onServerBytes(bytes)
            }
        }
    }

    @Synchronized
    fun onConnectionClosed() = tls.onConnectionClosed()

    /** True once nothing more can be learned, so callers can stop feeding datagrams. */
    @Synchronized
    fun isFinished(): Boolean =
        tls.isFinished() || (clientDatagrams >= MAX_DATAGRAMS_PER_DIRECTION && serverDatagrams >= MAX_DATAGRAMS_PER_DIRECTION)

    @Synchronized
    fun observation(): HandshakeObservation = tls.observation()

    private fun isLongHeader(buf: ByteArray, off: Int, len: Int) = len > 0 && (buf[off].toInt() and 0x80) != 0

    companion object {
        /** Datagrams examined per direction before giving up on a flow that never completes. */
        private const val MAX_DATAGRAMS_PER_DIRECTION = 32

        /** Whether a datagram starts a QUIC v1 client handshake, so a tracker is worth creating. */
        fun startsClientHandshake(buf: ByteArray, off: Int, len: Int) = QuicInitialDecoder.looksLikeClientInitial(buf, off, len)
    }
}

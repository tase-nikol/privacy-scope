package app.privacyscope.tls

enum class HandshakeState {
    /** Waiting for more bytes. */
    IN_PROGRESS,

    /** The final ServerHello was seen. [HandshakeObservation.clientHello] may still be null if we joined mid-stream. */
    COMPLETE,

    /** The first bytes are not TLS. */
    NOT_TLS,

    /** TLS framing or a hello message is invalid. */
    MALFORMED,

    /** An alert or encrypted data arrived before the handshake could be read. */
    ABORTED,

    /** The connection closed before the handshake could be read. */
    TRUNCATED,
}

/** Everything learned about the handshake so far. Contains no payload or key material. */
data class HandshakeObservation(
    val state: HandshakeState,
    /** Why [state] is NOT_TLS or MALFORMED. */
    val failure: String?,
    /** The first ClientHello. */
    val clientHello: ClientHello?,
    /** The ClientHello resent after a HelloRetryRequest. */
    val retryClientHello: ClientHello?,
    val helloRetryRequest: ServerHello?,
    /** The real ServerHello. Never a HelloRetryRequest. */
    val serverHello: ServerHello?,
    /** Client bytes examined. Zero means the client never sent anything (e.g. the connection was refused). */
    val clientBytesSeen: Long = 0,
) {
    val retried: Boolean get() = helloRetryRequest != null

    /** The group the server asked for in a HelloRetryRequest. Not necessarily what ends up negotiated. */
    val retryRequestedGroup: Int? get() = helloRetryRequest?.keyShareGroup

    /** The group used for the key exchange. Comes only from the real ServerHello, so it stays null after a bare HRR. */
    val selectedGroup: Int? get() = serverHello?.keyShareGroup

    val negotiatedVersion: Int? get() = serverHello?.negotiatedVersion

    /** Groups the client offered, from its first hello. */
    val offeredGroups: List<Int> get() = clientHello?.offeredGroups.orEmpty()
}

/**
 * Follows one connection's handshake from the cleartext bytes of both directions.
 *
 * Feed in-order stream bytes for each direction as they pass; read [observation] at any point.
 * Never decrypts anything: it stops reading each direction once the hellos are in hand or the
 * traffic turns encrypted.
 *
 * Handles hellos split across records and TCP segments, several messages per record, TLS 1.3
 * compatibility ChangeCipherSpec records, and HelloRetryRequest (ClientHello, HRR, ClientHello,
 * ServerHello). The two directions are independent, so they may be fed in any interleaving and
 * from different threads.
 *
 * For QUIC, use [Framing.RAW_HANDSHAKE] and feed the reassembled CRYPTO stream.
 */
class TlsHandshakeTracker(framing: Framing = Framing.TLS_RECORDS) {
    private val clientStream = HandshakeStream(framing, skipApplicationData = true)
    private val serverStream = HandshakeStream(framing, skipApplicationData = false)

    private var clientHello: ClientHello? = null
    private var retryClientHello: ClientHello? = null
    private var helloRetryRequest: ServerHello? = null
    private var serverHello: ServerHello? = null

    private var failureKind: TlsParseException.Kind? = null
    private var failureReason: String? = null
    private var clientEnded = false
    private var serverEnded = false
    private var closed = false
    private var clientBytesSeen = 0L

    @Synchronized
    fun onClientBytes(buf: ByteArray, off: Int = 0, len: Int = buf.size) {
        if (clientEnded) return
        clientBytesSeen += len
        pump(clientStream, isClient = true, buf, off, len)
    }

    @Synchronized
    fun onServerBytes(buf: ByteArray, off: Int = 0, len: Int = buf.size) {
        if (!serverEnded) pump(serverStream, isClient = false, buf, off, len)
    }

    /** Call when the connection ends. An unfinished handshake becomes TRUNCATED. */
    @Synchronized
    fun onConnectionClosed() {
        closed = true
    }

    /** True once nothing more can be learned, so callers can stop feeding bytes. */
    @Synchronized
    fun isFinished(): Boolean = clientEnded && serverEnded

    @Synchronized
    fun observation(): HandshakeObservation = HandshakeObservation(
        state = state(),
        failure = failureReason,
        clientHello = clientHello,
        // A second ClientHello only means something if the server asked for it.
        retryClientHello = if (helloRetryRequest != null) retryClientHello else null,
        helloRetryRequest = helloRetryRequest,
        serverHello = serverHello,
        clientBytesSeen = clientBytesSeen,
    )

    private fun state(): HandshakeState = when {
        failureKind == TlsParseException.Kind.NOT_TLS -> HandshakeState.NOT_TLS
        failureKind == TlsParseException.Kind.MALFORMED -> HandshakeState.MALFORMED
        serverHello != null -> HandshakeState.COMPLETE
        serverEnded || (clientEnded && clientHello == null) -> HandshakeState.ABORTED
        closed -> HandshakeState.TRUNCATED
        else -> HandshakeState.IN_PROGRESS
    }

    private fun pump(stream: HandshakeStream, isClient: Boolean, buf: ByteArray, off: Int, len: Int) {
        try {
            stream.feed(buf, off, len)
            while (true) {
                val message = stream.nextMessage() ?: break
                if (isClient) acceptClientMessage(message) else acceptServerMessage(message)
                if (if (isClient) clientEnded else serverEnded) break
            }
            if (stream.terminated != null) {
                if (isClient) clientEnded = true else serverEnded = true
            }
        } catch (e: TlsParseException) {
            fail(e, isClient)
        }
        refreshEnded()
    }

    private fun acceptClientMessage(message: HandshakeMessage) {
        if (message.type != TlsHandshakeParser.CLIENT_HELLO) malformed("expected ClientHello, got handshake type ${message.type}")
        val hello = TlsHandshakeParser.parseClientHello(message.body).getOrThrow()
        when {
            clientHello == null -> clientHello = hello
            retryClientHello == null -> retryClientHello = hello
            else -> clientEnded = true
        }
    }

    private fun acceptServerMessage(message: HandshakeMessage) {
        if (message.type != TlsHandshakeParser.SERVER_HELLO) malformed("expected ServerHello, got handshake type ${message.type}")
        val hello = TlsHandshakeParser.parseServerHello(message.body).getOrThrow()
        if (hello.isHelloRetryRequest) {
            if (helloRetryRequest != null) malformed("second HelloRetryRequest")
            helloRetryRequest = hello
        } else {
            serverHello = hello
            serverEnded = true
        }
    }

    private fun fail(e: TlsParseException, isClient: Boolean) {
        if (isClient) clientEnded = true else serverEnded = true
        // Once the ServerHello is in, later junk on the client side changes nothing we report.
        if (serverHello != null) return
        failureKind = e.kind
        failureReason = e.message
        clientEnded = true
        serverEnded = true
    }

    private fun refreshEnded() {
        if (serverHello != null) serverEnded = true
        if (retryClientHello != null) clientEnded = true
        if (serverHello != null && clientHello != null && helloRetryRequest == null) clientEnded = true
    }
}

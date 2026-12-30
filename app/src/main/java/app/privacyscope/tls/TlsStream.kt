package app.privacyscope.tls

/** How handshake bytes arrive: inside TLS records (TCP) or as a bare CRYPTO stream (QUIC). */
enum class Framing { TLS_RECORDS, RAW_HANDSHAKE }

internal class TlsRecord(val type: Int, val fragment: ByteArray)

internal object ContentType {
    const val CHANGE_CIPHER_SPEC = 20
    const val ALERT = 21
    const val HANDSHAKE = 22
    const val APPLICATION_DATA = 23
}

/** Splits an in-order TCP byte stream into TLS records. Records may span any number of feeds. */
internal class TlsRecordReader {
    private val queue = ByteQueue()
    private var recordsSeen = 0

    fun append(data: ByteArray, off: Int, len: Int) = queue.append(data, off, len)

    /** Next complete record, or null if more bytes are needed. Rejects bad headers as early as possible. */
    fun next(): TlsRecord? {
        val n = queue.size
        if (n >= 1 && queue.u8(0) !in ContentType.CHANGE_CIPHER_SPEC..ContentType.APPLICATION_DATA) bad("not a TLS record type")
        if (n >= 2 && queue.u8(1) != 3) bad("not a TLS record version")
        if (n >= 3 && queue.u8(2) > 4) bad("not a TLS record version")
        if (n < HEADER) return null
        val length = (queue.u8(3) shl 8) or queue.u8(4)
        if (length > MAX_FRAGMENT) malformed("record too large") // looks like TLS but is broken
        if (n < HEADER + length) return null
        val header = queue.take(HEADER)
        val fragment = queue.take(length)
        recordsSeen++
        return TlsRecord(header[0].toInt() and 0xFF, fragment)
    }

    /** A bad type or version on the first record means the stream is not TLS; on a later one, TLS gone wrong. */
    private fun bad(message: String): Nothing = throw TlsParseException(
        if (recordsSeen == 0) TlsParseException.Kind.NOT_TLS else TlsParseException.Kind.MALFORMED,
        message,
    )

    private companion object {
        const val HEADER = 5

        /** 2^14 plaintext + 2048 expansion allowed for protected records (RFC 8446 section 5.2). */
        const val MAX_FRAGMENT = 16384 + 2048
    }
}

internal class HandshakeMessage(val type: Int, val body: ByteArray)

/** Joins handshake bytes, which may be split across records or share one, into whole messages. */
internal class HandshakeReassembler {
    private val queue = ByteQueue()

    fun append(data: ByteArray, off: Int, len: Int) = queue.append(data, off, len)

    fun next(): HandshakeMessage? {
        if (queue.size < HEADER) return null
        val length = (queue.u8(1) shl 16) or (queue.u8(2) shl 8) or queue.u8(3)
        // Checked as soon as the header is known, so a huge declared length is never buffered.
        if (length > MAX_MESSAGE) malformed("handshake message too large")
        if (queue.size < HEADER + length) return null
        val type = queue.take(HEADER)[0].toInt() and 0xFF
        return HandshakeMessage(type, queue.take(length))
    }

    private companion object {
        const val HEADER = 4
        const val MAX_MESSAGE = 65_536
    }
}

internal enum class Termination { ALERT, ENCRYPTED_DATA, SCAN_LIMIT, ERROR }

/**
 * One direction of a connection: bytes in, whole handshake messages out.
 *
 * Messages parsed before an error or a terminating record are still delivered; the error is
 * raised only once they have been drained.
 */
internal class HandshakeStream(
    private val framing: Framing,
    /** Client side: 0-RTT early data may sit between ClientHello and a retried ClientHello. */
    private val skipApplicationData: Boolean,
) {
    private val records = TlsRecordReader()
    private val reassembler = HandshakeReassembler()
    private var consumed = 0L
    private var error: TlsParseException? = null

    var terminated: Termination? = null
        private set

    fun feed(data: ByteArray, off: Int, len: Int) {
        if (terminated != null) return
        consumed += len
        try {
            when (framing) {
                Framing.RAW_HANDSHAKE -> reassembler.append(data, off, len)
                Framing.TLS_RECORDS -> {
                    records.append(data, off, len)
                    drainRecords()
                }
            }
        } catch (e: TlsParseException) {
            error = e
            terminated = Termination.ERROR
            return
        }
        if (terminated == null && consumed > SCAN_LIMIT_BYTES) terminated = Termination.SCAN_LIMIT
    }

    private fun drainRecords() {
        while (terminated == null) {
            val record = records.next() ?: return
            when (record.type) {
                ContentType.HANDSHAKE -> reassembler.append(record.fragment, 0, record.fragment.size)
                ContentType.CHANGE_CIPHER_SPEC -> Unit // TLS 1.3 middlebox-compatibility, carries nothing
                ContentType.ALERT -> terminated = Termination.ALERT
                ContentType.APPLICATION_DATA -> if (!skipApplicationData) terminated = Termination.ENCRYPTED_DATA
            }
        }
    }

    fun nextMessage(): HandshakeMessage? {
        reassembler.next()?.let { return it }
        error?.let {
            error = null
            throw it
        }
        return null
    }

    private companion object {
        /** Give up on a direction after this much input without a decision. */
        const val SCAN_LIMIT_BYTES = 128 * 1024
    }
}

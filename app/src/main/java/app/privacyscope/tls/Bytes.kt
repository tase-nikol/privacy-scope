package app.privacyscope.tls

import kotlin.math.max

/** Input is not valid TLS. [kind] separates "not TLS at all" from "TLS that is broken". */
class TlsParseException(val kind: Kind, message: String) : Exception(message) {
    enum class Kind { NOT_TLS, MALFORMED }
}

internal fun malformed(message: String): Nothing = throw TlsParseException(TlsParseException.Kind.MALFORMED, message)

/** Bounds-checked big-endian reader over a slice of an array. Every overrun is a [TlsParseException]. */
internal class ByteReader(private val buf: ByteArray, private var pos: Int, private val end: Int) {
    constructor(buf: ByteArray) : this(buf, 0, buf.size)

    val remaining: Int get() = end - pos

    private fun need(n: Int) {
        if (n < 0 || n > end - pos) malformed("truncated")
    }

    fun u8(): Int {
        need(1)
        return buf[pos++].toInt() and 0xFF
    }

    fun u16(): Int {
        need(2)
        val v = ((buf[pos].toInt() and 0xFF) shl 8) or (buf[pos + 1].toInt() and 0xFF)
        pos += 2
        return v
    }

    fun skip(n: Int) {
        need(n)
        pos += n
    }

    fun bytes(n: Int): ByteArray {
        need(n)
        return buf.copyOfRange(pos, pos + n).also { pos += n }
    }

    /** Consumes [n] bytes and returns a reader limited to exactly them. */
    fun sub(n: Int): ByteReader {
        need(n)
        return ByteReader(buf, pos, pos + n).also { pos += n }
    }

    fun requireEnd(what: String) {
        if (remaining != 0) malformed("trailing bytes in $what")
    }
}

/** Growable FIFO of bytes. Callers bound how much they let accumulate. */
internal class ByteQueue {
    private var data = ByteArray(2048)
    private var head = 0
    private var tail = 0

    val size: Int get() = tail - head

    /** Byte at [index] from the front, without consuming. */
    fun u8(index: Int): Int = data[head + index].toInt() and 0xFF

    fun append(src: ByteArray, off: Int, len: Int) {
        if (tail + len > data.size) {
            if (head > 0) {
                val oldTail = tail
                System.arraycopy(data, head, data, 0, size)
                tail -= head
                head = 0
                data.fill(0, tail, oldTail) // no stale copy left behind the live bytes
            }
            if (tail + len > data.size) {
                val old = data
                data = data.copyOf(max(data.size * 2, tail + len))
                old.fill(0)
            }
        }
        System.arraycopy(src, off, data, tail, len)
        tail += len
    }

    fun take(n: Int): ByteArray {
        val out = data.copyOfRange(head, head + n)
        data.fill(0, head, head + n) // consumed handshake bytes are not left behind in the buffer
        head += n
        if (head == tail) {
            head = 0
            tail = 0
        }
        return out
    }
}

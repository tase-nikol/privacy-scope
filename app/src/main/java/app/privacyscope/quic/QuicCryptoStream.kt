package app.privacyscope.quic

import java.io.ByteArrayOutputStream
import java.util.TreeMap

/**
 * Rebuilds one direction of the QUIC CRYPTO stream from frames that may arrive in any order, be
 * duplicated or overlap (a ClientHello with a post-quantum key share is bigger than one packet).
 * Hands back only the newly contiguous bytes. Bounded, so hostile offsets cannot grow it.
 */
class QuicCryptoStream(
    private val maxOffset: Long = 256 * 1024,
    private val maxPendingBytes: Int = 128 * 1024,
) {
    private var next = 0L
    private val pending = TreeMap<Long, ByteArray>()
    private var pendingBytes = 0

    fun add(offset: Long, data: ByteArray): ByteArray {
        if (data.isEmpty() || offset < 0) return EMPTY
        val end = offset + data.size
        if (end <= next) return EMPTY // already have all of it
        if (end > maxOffset) return EMPTY // no handshake is this large; refuse to buffer towards it

        var start = offset
        var bytes = data
        if (start < next) { // partial overlap with what we already delivered
            bytes = bytes.copyOfRange((next - start).toInt(), bytes.size)
            start = next
        }
        if (start > next) { // a gap: park it until the missing part arrives
            val existing = pending[start]
            if (existing == null || existing.size < bytes.size) {
                pendingBytes += bytes.size - (existing?.size ?: 0)
                pending[start] = bytes
            }
            if (pendingBytes > maxPendingBytes) {
                pending.clear()
                pendingBytes = 0
            }
            return EMPTY
        }

        val out = ByteArrayOutputStream(bytes.size)
        out.write(bytes)
        next += bytes.size
        while (true) {
            val entry = pending.firstEntry() ?: break
            if (entry.key > next) break
            pending.remove(entry.key)
            pendingBytes -= entry.value.size
            val skip = (next - entry.key).toInt()
            if (skip < entry.value.size) {
                out.write(entry.value, skip, entry.value.size - skip)
                next += entry.value.size - skip
            }
        }
        return out.toByteArray()
    }

    private companion object {
        val EMPTY = ByteArray(0)
    }
}

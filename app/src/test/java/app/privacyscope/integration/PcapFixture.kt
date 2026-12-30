package app.privacyscope.integration

import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Reads the one-connection fixtures in src/test/resources/pcap (classic pcap, raw IPv4, written by
 * research/paperA/cut_fixtures.py). Test-side code, independent of the app's packet parser.
 */
class PcapFixture private constructor(val packets: List<Packet>) {
    class Packet(val fromClient: Boolean, val protocol: Int, val seq: Long, val syn: Boolean, val payload: ByteArray)

    /** TCP payload segments of one direction in stream order, without duplicates or overlaps. */
    fun tcpSegments(fromClient: Boolean): List<ByteArray> {
        val dir = packets.filter { it.protocol == TCP && it.fromClient == fromClient }
        val isn = (dir.first { it.syn }.seq + 1) and 0xFFFFFFFFL
        val out = ArrayList<ByteArray>()
        var next = 0L
        for (p in dir.filter { it.payload.isNotEmpty() }.sortedBy { (it.seq - isn) and 0xFFFFFFFFL }) {
            val rel = (p.seq - isn) and 0xFFFFFFFFL
            val end = rel + p.payload.size
            if (end <= next) continue
            out += p.payload.copyOfRange((next - rel).toInt().coerceAtLeast(0), p.payload.size)
            next = end
        }
        return out
    }

    /** UDP payloads of one direction, in capture order. */
    fun datagrams(fromClient: Boolean): List<ByteArray> =
        packets.filter { it.protocol == UDP && it.fromClient == fromClient }.map { it.payload }

    companion object {
        const val TCP = 6
        const val UDP = 17
        private const val CLIENT = (192 shl 24) or (0 shl 16) or (2 shl 8) or 1 // 192.0.2.1, the anonymised client

        fun load(name: String): PcapFixture {
            val bytes = PcapFixture::class.java.getResourceAsStream("/pcap/$name.pcap")?.readBytes()
                ?: error("missing fixture $name")
            val b = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
            check(b.getInt(0) == 0xA1B2C3D4.toInt()) { "not a little-endian pcap" }
            check(b.getInt(20) == 101) { "expected raw IPv4" }
            var off = 24
            val out = ArrayList<Packet>()
            while (off + 16 <= bytes.size) {
                val incl = b.getInt(off + 8)
                val ip = ByteBuffer.wrap(bytes, off + 16, incl).slice().order(ByteOrder.BIG_ENDIAN)
                off += 16 + incl
                val ihl = (ip.get(0).toInt() and 0x0F) * 4
                val total = ip.getShort(2).toInt() and 0xFFFF
                val proto = ip.get(9).toInt() and 0xFF
                val fromClient = ip.getInt(12) == CLIENT
                when (proto) {
                    TCP -> {
                        val dataOff = ihl + ((ip.get(ihl + 12).toInt() and 0xF0) ushr 4) * 4
                        out += Packet(
                            fromClient, TCP, ip.getInt(ihl + 4).toLong() and 0xFFFFFFFFL,
                            (ip.get(ihl + 13).toInt() and 0x02) != 0, slice(ip, dataOff, total),
                        )
                    }
                    UDP -> out += Packet(fromClient, UDP, 0, false, slice(ip, ihl + 8, total))
                }
            }
            return PcapFixture(out)
        }

        private fun slice(b: ByteBuffer, from: Int, to: Int) = ByteArray(to - from) { b.get(from + it) }
    }
}

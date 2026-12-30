package app.privacyscope.capture

import org.junit.Assert.assertEquals
import org.junit.Test

class ProcNetParserTest {
    private val lines = """
          sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
           0: 0200000A:9C40 22D8B85D:01BB 01 00000000:00000000 02:000A7214 00000000 10123        0 12345 2 0000000000000000 21 4 30 10 -1
           1: 0200000A:9C41 0101A8C0:0050 01 00000000:00000000 00:00000000 00000000 10456        0 12346 1 0000000000000000 21 4 30 10 -1
    """.trimIndent().lines()

    @Test
    fun findsUidByLocalPort() {
        assertEquals(10123, ProcNetParser.findUid(lines, 0x9C40))
        assertEquals(10456, ProcNetParser.findUid(lines, 0x9C41))
    }

    @Test
    fun missingPortAndGarbageGiveMinusOne() {
        assertEquals(-1, ProcNetParser.findUid(lines, 1234))
        assertEquals(-1, ProcNetParser.findUid(listOf("", "garbage", "x: y"), 1234))
    }
}

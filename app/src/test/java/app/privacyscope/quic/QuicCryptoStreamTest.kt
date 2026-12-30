package app.privacyscope.quic

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test

class QuicCryptoStreamTest {
    private fun bytes(range: IntRange) = ByteArray(range.count()) { (range.first + it).toByte() }

    @Test
    fun inOrderFramesPassStraightThrough() {
        val s = QuicCryptoStream()
        assertArrayEquals(bytes(0..9), s.add(0, bytes(0..9)))
        assertArrayEquals(bytes(10..14), s.add(10, bytes(10..14)))
    }

    @Test
    fun outOfOrderFramesAreHeldUntilTheGapFills() {
        val s = QuicCryptoStream()
        assertEquals(0, s.add(10, bytes(10..19)).size)
        assertEquals(0, s.add(30, bytes(30..39)).size)
        assertArrayEquals(bytes(0..19), s.add(0, bytes(0..9))) // releases the frame at 10 as well
        assertArrayEquals(bytes(20..39), s.add(20, bytes(20..29))) // and then the one at 30
    }

    @Test
    fun duplicatesAndRetransmissionsAreIgnored() {
        val s = QuicCryptoStream()
        s.add(0, bytes(0..9))
        assertEquals(0, s.add(0, bytes(0..9)).size)
        assertEquals(0, s.add(3, bytes(3..7)).size)
    }

    @Test
    fun overlapDeliversOnlyTheNewTail() {
        val s = QuicCryptoStream()
        s.add(0, bytes(0..9))
        assertArrayEquals(bytes(10..14), s.add(5, bytes(5..14)))
    }

    @Test
    fun overlappingParkedFramesAreStitched() {
        val s = QuicCryptoStream()
        s.add(10, bytes(10..19))
        s.add(15, bytes(15..24))
        assertArrayEquals(bytes(0..24), s.add(0, bytes(0..9)))
    }

    @Test
    fun implausibleOffsetsAreRefused() {
        val s = QuicCryptoStream(maxOffset = 1000)
        assertEquals(0, s.add(5_000, bytes(0..9)).size)
        assertEquals(0, s.add(995, bytes(0..9)).size) // would end past the limit
        assertArrayEquals(bytes(0..9), s.add(0, bytes(0..9))) // still usable
    }

    @Test
    fun tooMuchParkedDataIsDroppedInsteadOfGrowingForever() {
        val s = QuicCryptoStream(maxPendingBytes = 100)
        for (i in 1..20) s.add(1000L + i * 100, ByteArray(50))
        // The parked frames were discarded, so filling the first gap releases nothing extra.
        assertArrayEquals(bytes(0..9), s.add(0, bytes(0..9)))
    }

    @Test
    fun emptyAndNegativeAreIgnored() {
        val s = QuicCryptoStream()
        assertEquals(0, s.add(0, ByteArray(0)).size)
        assertEquals(0, s.add(-1, bytes(0..3)).size)
    }
}

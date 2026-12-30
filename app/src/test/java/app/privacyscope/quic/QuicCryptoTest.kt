package app.privacyscope.quic

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Test

private fun hex(s: String) = QuicCrypto.hex(s)

/** Anchored on the key schedule and header-protection values published in RFC 9001 Appendix A. */
class QuicCryptoTest {
    @Test
    fun clientInitialKeysMatchRfc9001A1() {
        val k = QuicCrypto.deriveInitialKeys(QuicCrypto.VERSION_1, QuicTestPackets.RFC_DCID, fromClient = true)
        assertArrayEquals(hex("c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea"), k.secret)
        assertArrayEquals(hex("1f369613dd76d5467730efcbe3b1a22d"), k.key)
        assertArrayEquals(hex("fa044b2f42a3fd3b46fb255c"), k.iv)
        assertArrayEquals(hex("9f50449e04a0e810283a1e9933adedd2"), k.hp)
    }

    @Test
    fun serverInitialKeysMatchRfc9001A1() {
        val k = QuicCrypto.deriveInitialKeys(QuicCrypto.VERSION_1, QuicTestPackets.RFC_DCID, fromClient = false)
        assertArrayEquals(hex("3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b"), k.secret)
        assertArrayEquals(hex("cf3a5331653c364c88f0f379b6067e37"), k.key)
        assertArrayEquals(hex("0ac1493ca1905853b0bba03e"), k.iv)
        assertArrayEquals(hex("c206b8d9b9f0f37644430b490eeaa314"), k.hp)
    }

    @Test
    fun headerProtectionMaskMatchesRfc9001A2() {
        val mask = QuicCrypto.headerProtectionMask(hex("9f50449e04a0e810283a1e9933adedd2"), hex("d1b1c98dd7689fb8ec11d242b123dc9b"))
        assertArrayEquals(hex("437b9aec36"), mask.copyOf(5))
    }

    @Test
    fun removingProtectionFromTheRfcHeaderGivesTheRfcPacketNumber() {
        // RFC 9001 A.2: protected header c0 ... 7b9aec34 becomes c3 ... 00000002 under mask 437b9aec36.
        val mask = hex("437b9aec36")
        assertEquals(0xC3, 0xC0 xor (mask[0].toInt() and 0x0F))
        val pn = hex("7b9aec34").mapIndexed { i, b -> (b.toInt() xor mask[1 + i].toInt()) and 0xFF }
        assertEquals(listOf(0, 0, 0, 2), pn)
    }

    @Test
    fun differentConnectionIdsGiveDifferentKeys() {
        val a = QuicCrypto.deriveInitialKeys(1, byteArrayOf(1, 2, 3, 4), true)
        val b = QuicCrypto.deriveInitialKeys(1, byteArrayOf(1, 2, 3, 5), true)
        assertFalse(a.key.contentEquals(b.key))
        assertFalse(a.hp.contentEquals(b.hp))
    }

    @Test
    fun otherQuicVersionsAreRefused() {
        assertThrows(IllegalArgumentException::class.java) { QuicCrypto.deriveInitialKeys(0x6b3343cf, byteArrayOf(1), true) }
    }
}

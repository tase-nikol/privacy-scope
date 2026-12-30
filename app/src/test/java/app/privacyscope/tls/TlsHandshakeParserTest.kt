package app.privacyscope.tls

import app.privacyscope.tls.TlsBuilder.ext
import app.privacyscope.tls.TlsBuilder.u16
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.random.Random

class TlsHandshakeParserTest {
    private fun client(body: ByteArray) = TlsHandshakeParser.parseClientHello(body)
    private fun server(body: ByteArray) = TlsHandshakeParser.parseServerHello(body)

    private fun assertMalformed(r: Result<*>) {
        val e = r.exceptionOrNull()
        assertTrue("expected TlsParseException but got $e", e is TlsParseException)
        assertEquals(TlsParseException.Kind.MALFORMED, (e as TlsParseException).kind)
    }

    // --- ClientHello -------------------------------------------------------------------------

    @Test
    fun parsesClientHello() {
        val h = client(TlsBuilder.clientHelloBody()).getOrThrow()
        assertEquals(0x0303, h.legacyVersion)
        assertEquals("example.com", h.serverName)
        assertEquals(listOf(0x0304, 0x0303), h.supportedVersions)
        assertEquals(listOf(0x11EC, 0x001D, 0x0017), h.supportedGroups)
        assertEquals(listOf(0x11EC, 0x001D), h.keyShareGroups)
        assertTrue(h.offersTls13)
        assertFalse(h.hasEch)
    }

    @Test
    fun offeredGroupsIsTheUnionInFirstSeenOrder() {
        val h = client(TlsBuilder.clientHelloBody(groups = listOf(0x001D, 0x0017), keyShares = listOf(0x11EB, 0x001D))).getOrThrow()
        assertEquals(listOf(0x001D, 0x0017, 0x11EB), h.offeredGroups)
    }

    @Test
    fun greaseValuesAreRemoved() {
        val h = client(
            TlsBuilder.clientHelloBody(
                versions = listOf(0x3A3A, 0x0304),
                groups = listOf(0x0A0A, 0x11EC, 0xFAFA),
                keyShares = listOf(0x0A0A, 0x11EC),
            ),
        ).getOrThrow()
        assertEquals(listOf(0x0304), h.supportedVersions)
        assertEquals(listOf(0x11EC), h.supportedGroups)
        assertEquals(listOf(0x11EC), h.keyShareGroups)
    }

    @Test
    fun recognisesGrease() {
        assertTrue(NamedGroup.isGrease(0x0A0A))
        assertTrue(NamedGroup.isGrease(0xDADA))
        assertFalse(NamedGroup.isGrease(0x0A1A))
        assertFalse(NamedGroup.isGrease(0x11EC))
        assertFalse(NamedGroup.isGrease(0x001D))
    }

    @Test
    fun flagsEncryptedClientHello() {
        assertTrue(client(TlsBuilder.clientHelloBody(ech = true)).getOrThrow().hasEch)
    }

    @Test
    fun missingSniIsNull() {
        assertNull(client(TlsBuilder.clientHelloBody(sni = null)).getOrThrow().serverName)
    }

    @Test
    fun sniIsLowerCasedAndValidated() {
        assertEquals("api.example.com", client(TlsBuilder.clientHelloBody(sni = "API.Example.COM")).getOrThrow().serverName)
        assertNull(client(TlsBuilder.clientHelloBody(sni = "bad host")).getOrThrow().serverName)
        assertNull(client(TlsBuilder.clientHelloBody(sni = "evil\u0001.com")).getOrThrow().serverName)
        assertNull(client(TlsBuilder.clientHelloBody(sni = "a".repeat(254))).getOrThrow().serverName)
    }

    @Test
    fun clientHelloWithoutExtensionsParses() {
        val h = client(TlsBuilder.clientHelloBody(withExtensions = false)).getOrThrow()
        assertNull(h.serverName)
        assertTrue(h.supportedGroups.isEmpty())
        assertFalse(h.offersTls13)
    }

    @Test
    fun unknownExtensionsAreIgnored() {
        val body = TlsBuilder.clientHelloBody(extraExtensions = listOf(ext(0x1234, ByteArray(5)), ext(16, byteArrayOf(0, 3, 2, 'h'.code.toByte(), '2'.code.toByte()))))
        assertEquals("example.com", client(body).getOrThrow().serverName)
    }

    @Test
    fun rejectsStructuralErrors() {
        val good = TlsBuilder.clientHelloBody()
        // session id length 33
        assertMalformed(client(good.copyOf().also { it[34] = 33 }))
        // odd cipher suites length
        assertMalformed(client(good.copyOf().also { it[34 + 1 + 32 + 1] = 3 }))
        // trailing byte after the extensions block
        assertMalformed(client(good + byteArrayOf(0)))
        // duplicate extension
        assertMalformed(client(TlsBuilder.clientHelloBody(extraExtensions = listOf(ext(10, u16(2) + u16(0x001D))))))
        // supported_groups with an odd list length
        val oddGroups = ext(10, u16(3) + byteArrayOf(0, 0x1D, 0))
        assertMalformed(client(minimalHello(oddGroups)))
    }

    /** A ClientHello carrying only the given raw extension bytes. */
    private fun minimalHello(extensions: ByteArray) =
        u16(0x0303) + ByteArray(32) + byteArrayOf(0) + u16(2) + u16(0x1301) + byteArrayOf(1, 0) +
            u16(extensions.size) + extensions

    @Test
    fun everyPrefixFailsCleanlyOrParses() {
        val body = TlsBuilder.clientHelloBody()
        for (n in body.indices) {
            val r = client(body.copyOf(n))
            assertTrue("prefix $n threw something other than TlsParseException", r.isSuccess || r.exceptionOrNull() is TlsParseException)
        }
    }

    @Test
    fun randomInputNeverCrashesTheParsers() {
        val rnd = Random(1234)
        repeat(3000) {
            val bytes = rnd.nextBytes(rnd.nextInt(0, 200))
            for (r in listOf(client(bytes), server(bytes))) {
                assertTrue(r.isSuccess || r.exceptionOrNull() is TlsParseException)
            }
        }
        // Mutated valid hellos exercise deeper paths than pure noise.
        val ch = TlsBuilder.clientHelloBody()
        val sh = TlsBuilder.serverHelloBody()
        repeat(3000) {
            for ((base, parse) in listOf<Pair<ByteArray, (ByteArray) -> Result<*>>>(ch to ::client, sh to ::server)) {
                val m = base.copyOf()
                repeat(rnd.nextInt(1, 4)) { m[rnd.nextInt(m.size)] = rnd.nextInt().toByte() }
                val r = parse(m)
                assertTrue(r.isSuccess || r.exceptionOrNull() is TlsParseException)
            }
        }
    }

    // --- ServerHello -------------------------------------------------------------------------

    @Test
    fun parsesTls13ServerHello() {
        val h = server(TlsBuilder.serverHelloBody(group = NamedGroup.X25519_MLKEM768)).getOrThrow()
        assertFalse(h.isHelloRetryRequest)
        assertEquals(0x0303, h.legacyVersion)
        assertEquals(0x0304, h.negotiatedVersion)
        assertEquals(0x1301, h.cipherSuite)
        assertEquals(NamedGroup.X25519_MLKEM768, h.keyShareGroup)
        assertFalse(h.hasPreSharedKey)
    }

    @Test
    fun tls12ServerHelloHasNoGroup() {
        val h = server(TlsBuilder.serverHelloBody(group = null, version = TlsVersion.TLS_1_2, cipher = 0xC02F)).getOrThrow()
        assertEquals(TlsVersion.TLS_1_2, h.negotiatedVersion)
        assertNull(h.keyShareGroup)
        assertEquals(0xC02F, h.cipherSuite)
    }

    @Test
    fun pskOnlyServerHelloHasNoGroup() {
        val h = server(TlsBuilder.serverHelloBody(group = null, psk = true)).getOrThrow()
        assertTrue(h.hasPreSharedKey)
        assertNull(h.keyShareGroup)
    }

    @Test
    fun detectsHelloRetryRequestByItsRandom() {
        val h = server(TlsBuilder.serverHelloBody(group = NamedGroup.X25519_MLKEM768, hrr = true)).getOrThrow()
        assertTrue(h.isHelloRetryRequest)
        assertEquals(NamedGroup.X25519_MLKEM768, h.keyShareGroup)
        assertEquals(0x0304, h.negotiatedVersion)
    }

    @Test
    fun hrrRandomIsSha256OfItsName() {
        assertArrayEquals(TlsBuilder.HRR_RANDOM, TlsHandshakeParser.HRR_RANDOM)
    }

    @Test
    fun hrrKeyShareMustBeJustAGroup() {
        // A normal-looking key_share (group + length + data) is invalid inside an HRR.
        val body = TlsBuilder.serverHelloBody(group = NamedGroup.X25519, hrr = false).copyOf()
        System.arraycopy(TlsBuilder.HRR_RANDOM, 0, body, 2, 32)
        assertMalformed(server(body))
    }

    @Test
    fun rejectsBadServerHellos() {
        val good = TlsBuilder.serverHelloBody()
        assertMalformed(server(good.copyOf(40)))
        assertMalformed(server(good + byteArrayOf(0)))
        assertMalformed(server(good.copyOf().also { it[34] = 33 }))
    }
}

package app.privacyscope.tls

/** Builds TLS bytes for tests. Sizes of key shares match the real algorithms. */
internal object TlsBuilder {
    const val HANDSHAKE = 22
    const val CCS = 20
    const val ALERT = 21
    const val APPLICATION_DATA = 23

    // RFC 8446 section 4.1.3, written out independently of the production code.
    val HRR_RANDOM = hex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")

    fun hex(s: String) = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }

    fun u16(v: Int) = byteArrayOf((v shr 8).toByte(), v.toByte())
    private fun u24(v: Int) = byteArrayOf((v shr 16).toByte(), (v shr 8).toByte(), v.toByte())
    private fun u16s(values: List<Int>) = values.fold(ByteArray(0)) { acc, v -> acc + u16(v) }
    fun ext(type: Int, data: ByteArray) = u16(type) + u16(data.size) + data

    private fun clientKeyLength(group: Int) = when (group) {
        NamedGroup.X25519 -> 32
        NamedGroup.SECP256R1 -> 65
        NamedGroup.X25519_MLKEM768, NamedGroup.X25519_KYBER768_DRAFT00 -> 1216
        NamedGroup.SECP256R1_MLKEM768 -> 1249
        else -> 1
    }

    private fun serverKeyLength(group: Int) = when (group) {
        NamedGroup.X25519_MLKEM768, NamedGroup.X25519_KYBER768_DRAFT00 -> 1120
        NamedGroup.SECP256R1_MLKEM768 -> 1153
        else -> clientKeyLength(group)
    }

    fun handshake(type: Int, body: ByteArray) = byteArrayOf(type.toByte()) + u24(body.size) + body

    fun record(type: Int, payload: ByteArray, version: Int = 0x0303) =
        byteArrayOf(type.toByte()) + u16(version) + u16(payload.size) + payload

    /** Splits [payload] over several records of at most [chunk] bytes. */
    fun records(type: Int, payload: ByteArray, chunk: Int): ByteArray =
        payload.toList().chunked(chunk).fold(ByteArray(0)) { acc, part -> acc + record(type, part.toByteArray()) }

    fun clientHelloBody(
        sni: String? = "example.com",
        versions: List<Int> = listOf(TlsVersion.TLS_1_3, TlsVersion.TLS_1_2),
        groups: List<Int> = listOf(NamedGroup.X25519_MLKEM768, NamedGroup.X25519, NamedGroup.SECP256R1),
        keyShares: List<Int> = listOf(NamedGroup.X25519_MLKEM768, NamedGroup.X25519),
        ech: Boolean = false,
        extraExtensions: List<ByteArray> = emptyList(),
        withExtensions: Boolean = true,
    ): ByteArray {
        val exts = mutableListOf<ByteArray>()
        if (sni != null) {
            val name = sni.toByteArray()
            exts += ext(0, u16(name.size + 3) + byteArrayOf(0) + u16(name.size) + name)
        }
        exts += ext(10, u16(groups.size * 2) + u16s(groups))
        exts += ext(43, byteArrayOf((versions.size * 2).toByte()) + u16s(versions))
        val shares = keyShares.fold(ByteArray(0)) { acc, g ->
            val len = clientKeyLength(g)
            acc + u16(g) + u16(len) + ByteArray(len) { 1 }
        }
        exts += ext(51, u16(shares.size) + shares)
        if (ech) exts += ext(0xFE0D, ByteArray(10))
        exts += extraExtensions
        val extBytes = exts.fold(ByteArray(0)) { a, b -> a + b }

        return u16(0x0303) + ByteArray(32) { 7 } + byteArrayOf(32) + ByteArray(32) { 9 } +
            u16(4) + u16(0x1301) + u16(0x1302) + byteArrayOf(1, 0) +
            if (withExtensions) u16(extBytes.size) + extBytes else ByteArray(0)
    }

    fun clientHelloMessage(
        sni: String? = "example.com",
        versions: List<Int> = listOf(TlsVersion.TLS_1_3, TlsVersion.TLS_1_2),
        groups: List<Int> = listOf(NamedGroup.X25519_MLKEM768, NamedGroup.X25519, NamedGroup.SECP256R1),
        keyShares: List<Int> = listOf(NamedGroup.X25519_MLKEM768, NamedGroup.X25519),
        ech: Boolean = false,
    ) = handshake(1, clientHelloBody(sni, versions, groups, keyShares, ech))

    fun serverHelloBody(
        group: Int? = NamedGroup.X25519,
        version: Int = TlsVersion.TLS_1_3,
        hrr: Boolean = false,
        psk: Boolean = false,
        cipher: Int = 0x1301,
    ): ByteArray {
        val exts = mutableListOf<ByteArray>()
        if (version == TlsVersion.TLS_1_3) exts += ext(43, u16(version))
        if (group != null) {
            exts += if (hrr) ext(51, u16(group)) else {
                val len = serverKeyLength(group)
                ext(51, u16(group) + u16(len) + ByteArray(len) { 2 })
            }
        }
        if (psk) exts += ext(41, u16(0))
        if (version != TlsVersion.TLS_1_3) exts += ext(0xFF01, byteArrayOf(0)) // renegotiation_info
        val extBytes = exts.fold(ByteArray(0)) { a, b -> a + b }
        val random = if (hrr) HRR_RANDOM else ByteArray(32) { 3 }
        return u16(0x0303) + random + byteArrayOf(32) + ByteArray(32) { 9 } + u16(cipher) + byteArrayOf(0) +
            u16(extBytes.size) + extBytes
    }

    fun serverHelloMessage(
        group: Int? = NamedGroup.X25519,
        version: Int = TlsVersion.TLS_1_3,
        hrr: Boolean = false,
        psk: Boolean = false,
    ) = handshake(2, serverHelloBody(group, version, hrr, psk))
}

internal fun TlsHandshakeTracker.client(bytes: ByteArray) = onClientBytes(bytes, 0, bytes.size)
internal fun TlsHandshakeTracker.server(bytes: ByteArray) = onServerBytes(bytes, 0, bytes.size)

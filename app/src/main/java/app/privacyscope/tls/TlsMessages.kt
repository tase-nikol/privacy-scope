package app.privacyscope.tls

import java.security.MessageDigest

/**
 * What a ClientHello says. Only fields needed for readiness analysis are kept; key material,
 * random, session id and cipher suites are discarded. GREASE values are removed from all lists.
 */
data class ClientHello(
    val legacyVersion: Int,
    /** Lower-cased SNI host name, or null if absent or not a plausible host name. */
    val serverName: String?,
    val supportedVersions: List<Int>,
    val supportedGroups: List<Int>,
    /** Groups the client actually sent a key share for. */
    val keyShareGroups: List<Int>,
    /** An Encrypted Client Hello extension is present: either real ECH (this is only the outer hello) or a GREASE decoy. See EchKind. */
    val hasEch: Boolean,
) {
    /** Every group the client offered, in the order first seen. */
    val offeredGroups: List<Int> get() = (supportedGroups + keyShareGroups).distinct()
    val offersTls13: Boolean get() = TlsVersion.TLS_1_3 in supportedVersions
}

data class ServerHello(
    val isHelloRetryRequest: Boolean,
    val legacyVersion: Int,
    /** From supported_versions when present (TLS 1.3), otherwise the legacy version field. */
    val negotiatedVersion: Int,
    val cipherSuite: Int,
    /**
     * In a real ServerHello: the group of the server's key share. In a HelloRetryRequest: the group
     * the server is asking the client to retry with, which is not yet the negotiated group.
     * Null when no key_share is present (TLS 1.2, or PSK-only).
     */
    val keyShareGroup: Int?,
    val hasPreSharedKey: Boolean,
)

/** Parses the body of a handshake message (the bytes after the 4-byte handshake header). */
object TlsHandshakeParser {
    const val CLIENT_HELLO = 1
    const val SERVER_HELLO = 2

    private const val EXT_SERVER_NAME = 0
    private const val EXT_SUPPORTED_GROUPS = 10
    private const val EXT_PRE_SHARED_KEY = 41
    private const val EXT_SUPPORTED_VERSIONS = 43
    private const val EXT_KEY_SHARE = 51
    private const val EXT_ECH = 0xFE0D

    /** RFC 8446 section 4.1.3: a ServerHello whose random is SHA-256("HelloRetryRequest") is an HRR. */
    internal val HRR_RANDOM: ByteArray =
        MessageDigest.getInstance("SHA-256").digest("HelloRetryRequest".toByteArray(Charsets.US_ASCII))

    fun parseClientHello(body: ByteArray): Result<ClientHello> = parsing { readClientHello(body) }

    fun parseServerHello(body: ByteArray): Result<ServerHello> = parsing { readServerHello(body) }

    private inline fun <T> parsing(block: () -> T): Result<T> =
        try {
            Result.success(block())
        } catch (e: TlsParseException) {
            Result.failure(e)
        }

    private fun readClientHello(body: ByteArray): ClientHello {
        val r = ByteReader(body)
        val legacyVersion = r.u16()
        r.skip(32) // random
        val sessionIdLength = r.u8()
        if (sessionIdLength > 32) malformed("session id too long")
        r.skip(sessionIdLength)
        val suitesLength = r.u16()
        if (suitesLength < 2 || suitesLength % 2 != 0) malformed("bad cipher suites length")
        r.skip(suitesLength)
        val compressionLength = r.u8()
        if (compressionLength < 1) malformed("no compression methods")
        r.skip(compressionLength)

        var serverName: String? = null
        var versions = emptyList<Int>()
        var groups = emptyList<Int>()
        var shares = emptyList<Int>()
        var ech = false
        forEachExtension(r) { type, data ->
            when (type) {
                EXT_SERVER_NAME -> serverName = readServerName(data)
                EXT_SUPPORTED_GROUPS -> groups = readSupportedGroups(data)
                EXT_SUPPORTED_VERSIONS -> versions = readClientVersions(data)
                EXT_KEY_SHARE -> shares = readClientKeyShares(data)
                EXT_ECH -> ech = true
            }
        }
        return ClientHello(legacyVersion, serverName, versions, groups, shares, ech)
    }

    private fun readServerHello(body: ByteArray): ServerHello {
        val r = ByteReader(body)
        val legacyVersion = r.u16()
        val random = r.bytes(32)
        val isHrr = random.contentEquals(HRR_RANDOM)
        val sessionIdLength = r.u8()
        if (sessionIdLength > 32) malformed("session id too long")
        r.skip(sessionIdLength)
        val cipherSuite = r.u16()
        r.skip(1) // compression method

        var version: Int? = null
        var group: Int? = null
        var psk = false
        forEachExtension(r) { type, data ->
            when (type) {
                EXT_SUPPORTED_VERSIONS -> {
                    version = data.u16()
                    data.requireEnd("supported_versions")
                }
                EXT_KEY_SHARE -> group = readServerKeyShare(data, isHrr)
                EXT_PRE_SHARED_KEY -> psk = true
            }
        }
        return ServerHello(isHrr, legacyVersion, version ?: legacyVersion, cipherSuite, group, psk)
    }

    /** Walks the extensions block; a missing block (TLS 1.2 and earlier) is fine. Duplicates are illegal. */
    private inline fun forEachExtension(r: ByteReader, handler: (type: Int, data: ByteReader) -> Unit) {
        if (r.remaining == 0) return
        val length = r.u16()
        if (length != r.remaining) malformed("extensions length mismatch")
        val extensions = r.sub(length)
        val seen = HashSet<Int>()
        while (extensions.remaining > 0) {
            val type = extensions.u16()
            val data = extensions.sub(extensions.u16())
            if (!seen.add(type)) malformed("duplicate extension $type")
            handler(type, data)
        }
    }

    private fun readServerName(data: ByteReader): String? {
        val list = data.sub(data.u16())
        data.requireEnd("server_name")
        var name: String? = null
        while (list.remaining > 0) {
            val nameType = list.u8()
            val host = list.bytes(list.u16())
            if (nameType != 0) break // structure of other name types is undefined
            if (name == null) name = sanitizeHostName(host)
        }
        return name
    }

    /** The SNI comes from the network, so only accept something that looks like a host name. */
    private fun sanitizeHostName(raw: ByteArray): String? {
        if (raw.isEmpty() || raw.size > 253) return null
        val sb = StringBuilder(raw.size)
        for (b in raw) {
            val c = (b.toInt() and 0xFF).toChar()
            if (c in 'a'..'z' || c in '0'..'9' || c == '.' || c == '-' || c == '_') sb.append(c)
            else if (c in 'A'..'Z') sb.append(c + 32)
            else return null
        }
        return sb.toString()
    }

    private fun readSupportedGroups(data: ByteReader): List<Int> {
        val list = data.sub(data.u16())
        data.requireEnd("supported_groups")
        if (list.remaining % 2 != 0) malformed("odd supported_groups length")
        val out = ArrayList<Int>()
        while (list.remaining > 0) out += list.u16()
        return out.filterNot(NamedGroup::isGrease)
    }

    private fun readClientVersions(data: ByteReader): List<Int> {
        val length = data.u8()
        if (length % 2 != 0) malformed("odd supported_versions length")
        val list = data.sub(length)
        data.requireEnd("supported_versions")
        val out = ArrayList<Int>()
        while (list.remaining > 0) out += list.u16()
        return out.filterNot(NamedGroup::isGrease)
    }

    /** Records which groups have a key share; the key exchange bytes themselves are discarded. */
    private fun readClientKeyShares(data: ByteReader): List<Int> {
        val list = data.sub(data.u16())
        data.requireEnd("key_share")
        val out = ArrayList<Int>()
        while (list.remaining > 0) {
            out += list.u16()
            list.skip(list.u16())
        }
        return out.filterNot(NamedGroup::isGrease)
    }

    private fun readServerKeyShare(data: ByteReader, isHrr: Boolean): Int {
        val group = data.u16()
        if (!isHrr) data.skip(data.u16()) // the server's key exchange bytes
        data.requireEnd("key_share")
        return group
    }
}

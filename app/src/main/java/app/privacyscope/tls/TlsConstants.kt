package app.privacyscope.tls

/** IANA TLS Supported Groups used by the readiness classifier. Verify against the registry before release. */
object NamedGroup {
    const val SECP256R1 = 0x0017
    const val X25519 = 0x001D
    const val SECP256R1_MLKEM768 = 0x11EB
    const val X25519_MLKEM768 = 0x11EC

    /** Obsolete draft of the hybrid; treated as PQ but flagged legacy. */
    const val X25519_KYBER768_DRAFT00 = 0x6399

    /** RFC 8701 GREASE values (0x0A0A, 0x1A1A ... 0xFAFA): placeholders with no meaning. */
    fun isGrease(value: Int): Boolean {
        val hi = value ushr 8
        val lo = value and 0xFF
        return hi == lo && (lo and 0x0F) == 0x0A
    }

    fun name(id: Int): String = when (id) {
        SECP256R1 -> "secp256r1"
        X25519 -> "x25519"
        SECP256R1_MLKEM768 -> "SecP256r1MLKEM768"
        X25519_MLKEM768 -> "X25519MLKEM768"
        X25519_KYBER768_DRAFT00 -> "X25519Kyber768Draft00"
        0x11ED -> "SecP384r1MLKEM1024"
        0x0200 -> "MLKEM512"
        0x0201 -> "MLKEM768"
        0x0202 -> "MLKEM1024"
        else -> "0x%04X".format(id)
    }
}

object TlsVersion {
    const val TLS_1_2 = 0x0303
    const val TLS_1_3 = 0x0304
}

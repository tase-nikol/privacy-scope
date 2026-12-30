package app.privacyscope.quic

import java.security.GeneralSecurityException
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** Packet protection keys for one direction of the Initial space (RFC 9001 section 5). */
class InitialKeys(val secret: ByteArray, val key: ByteArray, val iv: ByteArray, val hp: ByteArray)

/**
 * The cryptography QUIC applies to Initial packets. Initial keys come from a public salt and the
 * Destination Connection ID, so anyone on the path can derive them: this is obfuscation, not
 * confidentiality, and reading Initials does not touch the keys that protect application data.
 */
internal object QuicCrypto {
    const val VERSION_1 = 0x00000001

    /** RFC 9001 section 5.2. */
    private val INITIAL_SALT_V1 = hex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")

    private const val HMAC = "HmacSHA256"
    private const val HASH_LENGTH = 32
    const val TAG_LENGTH = 16
    const val HP_SAMPLE_LENGTH = 16

    fun deriveInitialKeys(version: Int, dcid: ByteArray, fromClient: Boolean): InitialKeys {
        require(version == VERSION_1) { "unsupported QUIC version 0x%08x".format(version) }
        val initialSecret = hkdfExtract(INITIAL_SALT_V1, dcid)
        val secret = hkdfExpandLabel(initialSecret, if (fromClient) "client in" else "server in", HASH_LENGTH)
        return InitialKeys(
            secret = secret,
            key = hkdfExpandLabel(secret, "quic key", 16),
            iv = hkdfExpandLabel(secret, "quic iv", 12),
            hp = hkdfExpandLabel(secret, "quic hp", 16),
        )
    }

    fun hkdfExtract(salt: ByteArray, ikm: ByteArray): ByteArray = hmac(salt, ikm)

    /** TLS 1.3 HKDF-Expand-Label with an empty context, as QUIC uses it (RFC 8446 section 7.1). */
    fun hkdfExpandLabel(secret: ByteArray, label: String, length: Int): ByteArray {
        val full = "tls13 $label".toByteArray(Charsets.US_ASCII)
        val info = byteArrayOf((length ushr 8).toByte(), length.toByte(), full.size.toByte()) + full + byteArrayOf(0)
        return hkdfExpand(secret, info, length)
    }

    private fun hkdfExpand(prk: ByteArray, info: ByteArray, length: Int): ByteArray {
        val out = ByteArray(length)
        var previous = ByteArray(0)
        var produced = 0
        var counter = 1
        while (produced < length) {
            previous = hmac(prk, previous + info + byteArrayOf(counter.toByte()))
            val n = minOf(previous.size, length - produced)
            System.arraycopy(previous, 0, out, produced, n)
            produced += n
            counter++
        }
        return out
    }

    private fun hmac(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance(HMAC)
        mac.init(SecretKeySpec(key, HMAC))
        return mac.doFinal(data)
    }

    /** Header protection mask for AES-128 (RFC 9001 section 5.4.3): AES-ECB of the 16-byte sample. */
    fun headerProtectionMask(hp: ByteArray, sample: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/ECB/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(hp, "AES"))
        return cipher.doFinal(sample)
    }

    /** AES-128-GCM open. Throws [GeneralSecurityException] if the tag does not verify. */
    fun decrypt(key: ByteArray, nonce: ByteArray, aad: ByteArray, data: ByteArray, off: Int, len: Int): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_LENGTH * 8, nonce))
        cipher.updateAAD(aad)
        return cipher.doFinal(data, off, len)
    }

    fun hex(s: String) = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
}

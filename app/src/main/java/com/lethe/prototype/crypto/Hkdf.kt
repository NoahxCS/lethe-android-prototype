package com.lethe.prototype.crypto

import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * HKDF-SHA256 (RFC 5869) implemented with HmacSHA256 — no platform HKDF
 * dependency. Mirrors the repo: salt = session_id bytes,
 * info = ASCII "LETHE:AES256-GCM:v1", output 32 bytes
 * (lethe/keys.py `derive_aes_keys`).
 */
object Hkdf {
    const val AES_KEY_LEN = 32
    val LETHE_INFO: ByteArray = "LETHE:AES256-GCM:v1".toByteArray(Charsets.US_ASCII)

    private fun hmac(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    /** RFC 5869 extract + expand. */
    fun derive(ikm: ByteArray, salt: ByteArray?, info: ByteArray?, length: Int): ByteArray {
        require(length in 1..(255 * 32)) { "HKDF length out of range" }
        val effectiveSalt = if (salt == null || salt.isEmpty()) ByteArray(32) else salt
        val prk = hmac(effectiveSalt, ikm)
        val infoBytes = info ?: ByteArray(0)
        val out = ByteArray(length)
        var t = ByteArray(0)
        var pos = 0
        var counter = 1
        while (pos < length) {
            val data = t + infoBytes + byteArrayOf(counter.toByte())
            t = hmac(prk, data)
            val n = minOf(t.size, length - pos)
            System.arraycopy(t, 0, out, pos, n)
            pos += n
            counter++
        }
        return out
    }

    /** lethe/keys.py derive_aes_keys(shared_secret, session_id). */
    fun deriveAesKey(sharedSecret: ByteArray, sessionId: ByteArray): ByteArray {
        require(sharedSecret.size == 32) { "shared secret must be 32 bytes" }
        require(sessionId.isNotEmpty()) { "session id (HKDF salt) must not be empty" }
        return derive(sharedSecret, sessionId, LETHE_INFO, AES_KEY_LEN)
    }
}

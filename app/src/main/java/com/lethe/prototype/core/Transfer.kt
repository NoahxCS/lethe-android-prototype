package com.lethe.prototype.core

import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

class TransferError(message: String) : Exception(message)

/**
 * AES-256-GCM transfer (lethe/transfer.py), repo-compatible:
 * one session key, 64 KiB plaintext chunks, fresh 96-bit nonce per chunk,
 * frame = nonce(12) || length(4 BE, of ciphertext+tag) || ciphertext+tag(16).
 * SHA-256 manifest is over the concatenated ciphertext frames and is checked
 * BEFORE any decryption; any chunk tag failure rejects the whole file.
 */
object Transfer {
    const val CHUNK = 64 * 1024
    const val NONCE_LEN = 12
    const val TAG_BITS = 128

    fun sha256Hex(data: ByteArray): String {
        val d = MessageDigest.getInstance("SHA-256").digest(data)
        return d.joinToString("") { "%02x".format(it) }
    }

    fun sealAll(key: ByteArray, plaintext: ByteArray): ByteArray {
        require(key.size == 32) { "AES session key must be 32 bytes" }
        if (plaintext.isEmpty()) return ByteArray(0) // mirrors repo seal_stream
        val out = ArrayList<ByteArray>()
        var offset = 0
        while (offset < plaintext.size) {
            val end = minOf(offset + CHUNK, plaintext.size)
            out.add(sealChunk(key, plaintext.copyOfRange(offset, end)))
            offset = end
        }
        return out.fold(ByteArray(0)) { acc, b -> acc + b }
    }

    fun sealChunk(key: ByteArray, piece: ByteArray): ByteArray {
        require(key.size == 32) { "AES session key must be 32 bytes" }
        val nonce = ByteArray(NONCE_LEN).also { SecureRandom().nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_BITS, nonce))
        val sealed = cipher.doFinal(piece) // ciphertext || 16-byte tag
        val len = ByteArray(4)
        len[0] = (sealed.size ushr 24).toByte()
        len[1] = (sealed.size ushr 16).toByte()
        len[2] = (sealed.size ushr 8).toByte()
        len[3] = sealed.size.toByte()
        return nonce + len + sealed
    }

    /** Manifest check first (fail-closed), then per-chunk tag verification. */
    fun openAll(key: ByteArray, ciphertextFrames: ByteArray, expectedManifestHex: String?): ByteArray {
        require(key.size == 32) { "AES session key must be 32 bytes" }
        if (expectedManifestHex != null) {
            val actual = sha256Hex(ciphertextFrames)
            if (actual != expectedManifestHex) {
                throw TransferError("ciphertext manifest mismatch -- file rejected")
            }
        }
        if (ciphertextFrames.isEmpty()) return ByteArray(0)
        val out = ArrayList<ByteArray>()
        var offset = 0
        while (offset < ciphertextFrames.size) {
            if (ciphertextFrames.size - offset < NONCE_LEN + 4) {
                throw TransferError("truncated chunk header")
            }
            val nonce = ciphertextFrames.copyOfRange(offset, offset + NONCE_LEN)
            val n = ((ciphertextFrames[offset + 12].toInt() and 0xff) shl 24) or
                ((ciphertextFrames[offset + 13].toInt() and 0xff) shl 16) or
                ((ciphertextFrames[offset + 14].toInt() and 0xff) shl 8) or
                (ciphertextFrames[offset + 15].toInt() and 0xff)
            if (n < 16) throw TransferError("chunk body shorter than GCM tag")
            val bodyStart = offset + NONCE_LEN + 4
            if (ciphertextFrames.size - bodyStart < n) {
                throw TransferError("truncated chunk body")
            }
            val body = ciphertextFrames.copyOfRange(bodyStart, bodyStart + n)
            out.add(openChunk(key, nonce, body))
            offset = bodyStart + n
        }
        return out.fold(ByteArray(0)) { acc, b -> acc + b }
    }

    fun openChunk(key: ByteArray, nonce: ByteArray, body: ByteArray): ByteArray {
        require(nonce.size == NONCE_LEN) { "GCM nonce must be 12 bytes" }
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_BITS, nonce))
            cipher.doFinal(body)
        } catch (e: Exception) {
            throw TransferError("chunk tag failed -- file was tampered in flight")
        }
    }

    /** Open a single repo frame: nonce(12) || len(4 BE) || ciphertext+tag. */
    fun openFrame(key: ByteArray, frame: ByteArray): ByteArray {
        if (frame.size < NONCE_LEN + 4) throw TransferError("truncated chunk header")
        val nonce = frame.copyOfRange(0, NONCE_LEN)
        val n = ((frame[12].toInt() and 0xff) shl 24) or
            ((frame[13].toInt() and 0xff) shl 16) or
            ((frame[14].toInt() and 0xff) shl 8) or
            (frame[15].toInt() and 0xff)
        val body = frame.copyOfRange(16, frame.size)
        if (body.size != n) throw TransferError("truncated chunk body")
        return openChunk(key, nonce, body)
    }
}

package com.lethe.prototype.crypto

import java.math.BigInteger
import java.security.SecureRandom

/**
 * Pure-Kotlin X25519 (RFC 7748) with BigInteger Montgomery ladder.
 * Byte-compatible with the Python repo's `cryptography` X25519.
 *
 * [sharedSecret] is the LETHE-facing entry point mirroring lethe/keys.py
 * `shared_x25519`: it rejects non-32-byte peers, all-zero peers and
 * all-zero shared secrets before any key can be derived.
 */
object X25519 {
    private val P: BigInteger = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19))
    private val A24: BigInteger = BigInteger.valueOf(121665)

    fun generatePrivate(): ByteArray {
        val b = ByteArray(32)
        SecureRandom().nextBytes(b)
        return b
    }

    private fun decodeU(b: ByteArray): BigInteger {
        require(b.size == 32) { "X25519 values must be 32 bytes" }
        val copy = b.copyOf()
        copy[31] = (copy[31].toInt() and 0x7f).toByte() // mask top bit (X25519)
        var v = BigInteger.ZERO
        for (i in 31 downTo 0) {
            v = v.shiftLeft(8).or(BigInteger.valueOf((copy[i].toInt() and 0xff).toLong()))
        }
        return v.mod(P)
    }

    private fun decodeScalar(b: ByteArray): BigInteger {
        require(b.size == 32) { "X25519 scalar must be 32 bytes" }
        val k = b.copyOf()
        k[0] = (k[0].toInt() and 248).toByte()
        k[31] = (k[31].toInt() and 127).toByte()
        k[31] = (k[31].toInt() or 64).toByte()
        var v = BigInteger.ZERO
        for (i in 31 downTo 0) {
            v = v.shiftLeft(8).or(BigInteger.valueOf((k[i].toInt() and 0xff).toLong()))
        }
        return v
    }

    private fun encodeU(vIn: BigInteger): ByteArray {
        var v = vIn.mod(P)
        val out = ByteArray(32)
        for (i in 0 until 32) {
            out[i] = v.and(BigInteger.valueOf(0xff)).toInt().toByte()
            v = v.shiftRight(8)
        }
        return out
    }

    /** Raw RFC 7748 scalarmult (clamping applied to the scalar). */
    fun scalarmult(scalar32: ByteArray, u32: ByteArray): ByteArray {
        val k = decodeScalar(scalar32)
        val x1 = decodeU(u32)
        var x2 = BigInteger.ONE
        var z2 = BigInteger.ZERO
        var x3 = x1
        var z3 = BigInteger.ONE
        var swap = 0
        // Montgomery ladder, bits 254..0 of the clamped scalar.
        for (t in 254 downTo 0) {
            val bit = if (k.testBit(t)) 1 else 0
            swap = swap xor bit
            if (swap == 1) {
                var tmp = x2; x2 = x3; x3 = tmp
                tmp = z2; z2 = z3; z3 = tmp
            }
            swap = bit
            val a = x2.add(z2).mod(P)
            val aa = a.multiply(a).mod(P)
            val b = x2.subtract(z2).mod(P)
            val bb = b.multiply(b).mod(P)
            val e = aa.subtract(bb).mod(P)
            val c = x3.add(z3).mod(P)
            val d = x3.subtract(z3).mod(P)
            val da = d.multiply(a).mod(P)
            val cb = c.multiply(b).mod(P)
            val daPlusCb = da.add(cb).mod(P)
            val daMinusCb = da.subtract(cb).mod(P)
            x3 = daPlusCb.multiply(daPlusCb).mod(P)
            z3 = x1.multiply(daMinusCb).multiply(daMinusCb).mod(P)
            x2 = aa.multiply(bb).mod(P)
            z2 = e.multiply(aa.add(A24.multiply(e)).mod(P)).mod(P)
        }
        if (swap == 1) {
            var tmp = x2; x2 = x3; x3 = tmp
            tmp = z2; z2 = z3; z3 = tmp
        }
        // Low-order peer points land here with z2 == 0; encode the zero
        // result so sharedSecret() can reject it cleanly (never invert 0).
        if (z2.signum() == 0) return ByteArray(32)
        val result = x2.multiply(z2.modInverse(P)).mod(P)
        return encodeU(result)
    }

    fun publicFromPrivate(priv32: ByteArray): ByteArray {
        val base = ByteArray(32)
        base[0] = 9
        return scalarmult(priv32, base)
    }

    /**
     * Repo-compatible shared secret: lethe/keys.py `shared_x25519`.
     * Rejects non-32-byte and all-zero peer keys, and all-zero results.
     */
    fun sharedSecret(priv32: ByteArray, peerPub32: ByteArray): ByteArray {
        require(priv32.size == 32) { "X25519 private key must be 32 bytes" }
        if (peerPub32.size != 32) throw IllegalArgumentException("X25519 public keys are 32 bytes")
        if (peerPub32.all { it == 0.toByte() }) {
            throw IllegalArgumentException("X25519 peer public key must not be all zero")
        }
        val shared = scalarmult(priv32, peerPub32)
        if (shared.all { it == 0.toByte() }) {
            throw IllegalArgumentException("X25519 shared secret is all zero -- aborting")
        }
        return shared
    }
}

package com.lethe.prototype.crypto

import java.math.BigInteger
import java.security.MessageDigest

/**
 * Pure-Kotlin Ed25519 (RFC 8032), BigInteger extended twisted-Edwards
 * coordinates (a = -1). No platform crypto variation between JVM unit tests,
 * Android API 31 and newer phones: signatures are byte-for-byte the same as
 * the Python `cryptography` library used by the reference repo.
 *
 * Software fallback signer for Android Keystore-unavailable devices uses this
 * implementation from a 32-byte seed; the Keystore path (IdentityStore) uses
 * the platform signer when it validates, and falls back here.
 */
object Ed25519 {
    private val P: BigInteger = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19))
    private val L: BigInteger =
        BigInteger.ONE.shiftLeft(252)
            .add(BigInteger("27742317777372353535851937790883648493"))
    private val D: BigInteger =
        BigInteger.valueOf(-121665)
            .multiply(BigInteger.valueOf(121666).modInverse(P)).mod(P)
    private val I: BigInteger =
        BigInteger.valueOf(2).modPow(P.subtract(BigInteger.ONE).divide(BigInteger.valueOf(4)), P)

    // Compressed base point 0x586666...66 decoded once.
    private val BASE: Point by lazy { decodePoint(BASE_ENC) }
    private val BASE_ENC: ByteArray = ByteArray(32) { 0x66 }.also { it[0] = 0x58 }

    private data class Point(val x: BigInteger, val y: BigInteger, val z: BigInteger, val t: BigInteger)

    private fun identity(): Point = Point(BigInteger.ZERO, BigInteger.ONE, BigInteger.ONE, BigInteger.ZERO)

    private fun BigInteger.modP(): BigInteger = mod(P)

    private fun add(p: Point, q: Point): Point {
        val a = (p.y.subtract(p.x)).modP().multiply((q.y.subtract(q.x)).modP()).modP()
        val b = (p.y.add(p.x)).modP().multiply((q.y.add(q.x)).modP()).modP()
        val c = BigInteger.valueOf(2).multiply(D).modP().multiply(p.t).modP().multiply(q.t).modP()
        val d = BigInteger.valueOf(2).multiply(p.z).modP().multiply(q.z).modP()
        val e = b.subtract(a).modP()
        val f = d.subtract(c).modP()
        val g = d.add(c).modP()
        val h = b.add(a).modP()
        return Point(e.multiply(f).modP(), g.multiply(h).modP(), f.multiply(g).modP(), e.multiply(h).modP())
    }

    // Doubling via the (verified) addition formula: add(p, p). An extended-
    // coordinate doubling shortcut was tried first and produced wrong points
    // (caught by the RFC 8032 vectors); doubling through add() is only
    // marginally slower at this scale and is the auditable choice.
    private fun double(p: Point): Point = add(p, p)

    private fun scalarMult(point: Point, scalar: BigInteger): Point {
        var result = identity()
        var addend = point
        var s = scalar
        while (s.signum() > 0) {
            if (s.testBit(0)) result = add(result, addend)
            addend = double(addend)
            s = s.shiftRight(1)
        }
        return result
    }

    private fun encodePoint(p: Point): ByteArray {
        val zInv = p.z.modInverse(P)
        val x = p.x.multiply(zInv).modP()
        val y = p.y.multiply(zInv).modP()
        val out = encodeLE(y, 32)
        if (x.testBit(0)) out[31] = (out[31].toInt() or 0x80).toByte()
        return out
    }

    private fun decodePoint(enc: ByteArray): Point {
        require(enc.size == 32) { "Ed25519 point encoding must be 32 bytes" }
        val sign = enc[31].toInt() and 0x80 != 0
        val yBytes = enc.copyOf()
        yBytes[31] = (yBytes[31].toInt() and 0x7f).toByte()
        val y = decodeLE(yBytes)
        require(y < P) { "Ed25519 point y out of range" }
        // x^2 = (y^2 - 1) / (d y^2 + 1)
        val y2 = y.multiply(y).modP()
        val u = y2.subtract(BigInteger.ONE).modP()
        val v = D.multiply(y2).add(BigInteger.ONE).modP()
        val xx = u.multiply(v.modInverse(P)).modP()
        var x = xx.modPow(P.add(BigInteger.valueOf(3)).divide(BigInteger.valueOf(8)), P)
        if (x.multiply(x).modP() != xx) {
            x = x.multiply(I).modP()
            require(x.multiply(x).modP() == xx) { "Ed25519 point is not on curve" }
        }
        // x == 0 with sign bit set is invalid per RFC 8032.
        if (x.signum() == 0 && sign) throw IllegalArgumentException("Ed25519 x=0 with sign bit")
        if (x.testBit(0) != sign) x = P.subtract(x).modP()
        return Point(x, y, BigInteger.ONE, x.multiply(y).modP())
    }

    internal fun encodeLE(v: BigInteger, len: Int): ByteArray {
        require(v.signum() >= 0) { "negative value" }
        val out = ByteArray(len)
        var cur = v
        for (i in 0 until len) {
            out[i] = cur.and(BigInteger.valueOf(0xff)).toInt().toByte()
            cur = cur.shiftRight(8)
        }
        require(cur.signum() == 0) { "value does not fit $len bytes" }
        return out
    }

    internal fun decodeLE(bytes: ByteArray): BigInteger {
        var v = BigInteger.ZERO
        for (i in bytes.indices.reversed()) {
            v = v.shiftLeft(8).or(BigInteger.valueOf((bytes[i].toInt() and 0xff).toLong()))
        }
        return v
    }

    private fun sha512(vararg parts: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("SHA-512")
        for (p in parts) md.update(p)
        return md.digest()
    }

    private fun clampedScalar(h32: ByteArray): BigInteger {
        val a = h32.copyOf()
        a[0] = (a[0].toInt() and 248).toByte()
        a[31] = (a[31].toInt() and 63).toByte()
        a[31] = (a[31].toInt() or 64).toByte()
        return decodeLE(a)
    }

    /** RFC 8032 public key from a 32-byte seed. */
    fun publicFromSeed(seed: ByteArray): ByteArray {
        require(seed.size == 32) { "Ed25519 seed must be 32 bytes" }
        val h = sha512(seed)
        val a = clampedScalar(h.copyOfRange(0, 32))
        return encodePoint(scalarMult(BASE, a))
    }

    /** RFC 8032 signing with a 32-byte seed. Returns 64 bytes. */
    fun sign(seed: ByteArray, message: ByteArray): ByteArray {
        require(seed.size == 32) { "Ed25519 seed must be 32 bytes" }
        val h = sha512(seed)
        val aBytes = h.copyOfRange(0, 32)
        val prefix = h.copyOfRange(32, 64)
        val a = clampedScalar(aBytes)
        val pub = encodePoint(scalarMult(BASE, a))
        val r = decodeLE(sha512(prefix, message)).mod(L)
        val rEnc = encodePoint(scalarMult(BASE, r))
        val k = decodeLE(sha512(rEnc, pub, message)).mod(L)
        val s = r.add(k.multiply(a)).mod(L)
        return rEnc + encodeLE(s, 32)
    }

    /** RFC 8032 verification. Returns false (never throws) on any bad input. */
    fun verify(publicKey: ByteArray, signature: ByteArray, message: ByteArray): Boolean {
        return try {
            if (publicKey.size != 32 || signature.size != 64) return false
            val rEnc = signature.copyOfRange(0, 32)
            val s = decodeLE(signature.copyOfRange(32, 64))
            if (s >= L) return false
            val aPoint = decodePoint(publicKey)
            val rPoint = decodePoint(rEnc)
            // Reject the identity as public key / R (small-order triviality).
            if (isIdentity(aPoint) || isIdentity(rPoint)) return false
            val k = decodeLE(sha512(rEnc, publicKey, message)).mod(L)
            val left = scalarMult(BASE, s)
            val right = add(rPoint, scalarMult(aPoint, k))
            // Compare affine (cross-multiply by Z) without inversion.
            left.x.multiply(right.z).modP() == right.x.multiply(left.z).modP() &&
                left.y.multiply(right.z).modP() == right.y.multiply(left.z).modP()
        } catch (e: Exception) {
            false
        }
    }

    private fun isIdentity(p: Point): Boolean {
        // Affine identity is (0, 1): X == 0 and Y == Z (mod p).
        return p.x.modP().signum() == 0 && p.y.subtract(p.z).modP().signum() == 0
    }
}

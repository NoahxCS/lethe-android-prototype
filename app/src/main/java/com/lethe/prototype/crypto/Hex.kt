package com.lethe.prototype.crypto

/** Lowercase hex helpers shared by crypto code, tests and UI. */
fun ByteArray.toHex(): String {
    val sb = StringBuilder(size * 2)
    for (b in this) {
        val v = b.toInt() and 0xff
        sb.append(Character.forDigit(v ushr 4, 16))
        sb.append(Character.forDigit(v and 0x0f, 16))
    }
    return sb.toString()
}

fun String.hexToBytes(): ByteArray {
    require(length % 2 == 0) { "hex string must have even length" }
    val out = ByteArray(length / 2)
    for (i in out.indices) {
        val hi = Character.digit(this[i * 2], 16)
        val lo = Character.digit(this[i * 2 + 1], 16)
        require(hi >= 0 && lo >= 0) { "invalid hex character" }
        out[i] = ((hi shl 4) or lo).toByte()
    }
    return out
}

/** First 6 bytes of a session key as hex (12 hex chars) — the visual fingerprint. */
fun ByteArray.keyFingerprint(): String {
    require(size >= 6) { "key too short for fingerprint" }
    return copyOfRange(0, 6).toHex()
}

/**
 * Base64 via java.util.Base64 (available on Android API 26+ and on the JVM,
 * so the same code runs under unit tests; minSdk here is 31).
 */
fun ByteArray.b64Encode(): String = java.util.Base64.getEncoder().encodeToString(this)

fun String.b64Decode(): ByteArray = java.util.Base64.getDecoder().decode(this)

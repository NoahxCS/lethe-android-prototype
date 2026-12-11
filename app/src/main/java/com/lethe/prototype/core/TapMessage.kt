package com.lethe.prototype.core

import com.lethe.prototype.crypto.Ed25519
import com.lethe.prototype.crypto.MiniJson
import com.lethe.prototype.crypto.b64Decode
import com.lethe.prototype.crypto.b64Encode

/**
 * Tap envelope metadata (lethe/tap.py + handshake.py meta dicts).
 * JSON keys in canon() order are sorted by Python sort_keys:
 * receiver, sender, session, trust_score, ts.
 */
data class TapMeta(
    val receiver: String,
    val sender: String,
    val sessionHex: String, // 16 random bytes as 32 lowercase hex chars
    val ts: Long,           // unix seconds
    val trustScore: Double = 1.0,
) {
    fun toMap(): Map<String, Any?> = linkedMapOf(
        "receiver" to receiver,
        "sender" to sender,
        "session" to sessionHex,
        "ts" to ts,
        "trust_score" to trustScore,
    )

    companion object {
        fun fromMap(m: Map<*, *>): TapMeta = TapMeta(
            receiver = m["receiver"].toString(),
            sender = m["sender"].toString(),
            sessionHex = m["session"].toString(),
            ts = (m["ts"] as Number).toLong(),
            trustScore = (m["trust_score"] as Number).toDouble(),
        )
    }
}

/**
 * Signed tap message (lethe/tap.py TapMessage).
 *
 * canon() byte order (repo, must match exactly):
 *   tag.utf8 || sender_id.utf8 || ring.pack() || eph_pub || nonce ||
 *   challenge || json.dumps(meta, sort_keys=True).encode()
 *   [ || response ]                                   (tap2 only)
 * Note Python default separators (", ", ": ") — with spaces — in tap canon.
 */
class TapMessage(
    val tag: String, // "tap1" | "tap2"
    val senderId: String,
    val ring: Ring,
    val ephPub: ByteArray,
    val nonce: ByteArray,     // 16 bytes
    val challenge: ByteArray, // 32 bytes
    val meta: TapMeta,
    var signature: ByteArray,
    val response: ByteArray? = null,
) {
    fun canon(): ByteArray {
        var out = tag.toByteArray(Charsets.UTF_8) +
            senderId.toByteArray(Charsets.UTF_8) +
            ring.pack() + ephPub + nonce + challenge +
            pythonMetaJson(meta).toByteArray(Charsets.UTF_8)
        if (response != null) out += response
        return out
    }

    fun verify(): Boolean = Ed25519.verify(ring.devicePub, signature, canon())

    fun toDict(): Map<String, Any?> = linkedMapOf(
        "tag" to tag,
        "sender_id" to senderId,
        "ring" to ring.pack().b64Encode(),
        "eph_pub" to ephPub.b64Encode(),
        "nonce" to nonce.b64Encode(),
        "challenge" to challenge.b64Encode(),
        "meta" to meta.toMap(),
        "signature" to signature.b64Encode(),
        "response" to response?.b64Encode(),
    )

    fun toJson(): String = MiniJson.dumpsSorted(toDict(), "," to ":")

    companion object {
        /** json.dumps(meta, sort_keys=True) with Python default separators. */
        fun pythonMetaJson(meta: TapMeta): String =
            MiniJson.dumpsSorted(meta.toMap(), ", " to ": ")

        fun fromDict(d: Map<String, Any?>): TapMessage {
            val metaMap = d["meta"] as Map<*, *>
            val resp = d["response"] as? String
            return TapMessage(
                tag = d["tag"].toString(),
                senderId = d["sender_id"].toString(),
                ring = Ring.unpack((d["ring"].toString()).b64Decode()),
                ephPub = (d["eph_pub"].toString()).b64Decode(),
                nonce = (d["nonce"].toString()).b64Decode(),
                challenge = (d["challenge"].toString()).b64Decode(),
                meta = TapMeta.fromMap(metaMap),
                signature = (d["signature"].toString()).b64Decode(),
                response = if (resp.isNullOrEmpty()) null else resp.b64Decode(),
            )
        }

        fun fromJson(json: String): TapMessage = fromDict(MiniJson.parseObject(json))
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is TapMessage) return false
        return tag == other.tag && senderId == other.senderId && ring == other.ring &&
            ephPub.contentEquals(other.ephPub) && nonce.contentEquals(other.nonce) &&
            challenge.contentEquals(other.challenge) && meta == other.meta &&
            signature.contentEquals(other.signature) &&
            ((response == null && other.response == null) ||
                (response != null && other.response != null && response.contentEquals(other.response)))
    }

    override fun hashCode(): Int {
        var r = tag.hashCode()
        r = 31 * r + senderId.hashCode()
        r = 31 * r + ring.hashCode()
        r = 31 * r + ephPub.contentHashCode()
        r = 31 * r + nonce.contentHashCode()
        r = 31 * r + challenge.contentHashCode()
        r = 31 * r + meta.hashCode()
        r = 31 * r + signature.contentHashCode()
        r = 31 * r + (response?.contentHashCode() ?: 0)
        return r
    }
}

/** Build + sign a TapMessage like repo tap.sign_message(). */
fun signTapMessage(
    tag: String,
    senderId: String,
    signer: com.lethe.prototype.crypto.Signer,
    ring: Ring,
    ephPub: ByteArray,
    nonce: ByteArray,
    challenge: ByteArray,
    meta: TapMeta,
    response: ByteArray? = null,
): TapMessage {
    val msg = TapMessage(tag, senderId, ring, ephPub, nonce, challenge, meta, ByteArray(64), response)
    msg.signature = signer.sign(msg.canon())
    return msg
}

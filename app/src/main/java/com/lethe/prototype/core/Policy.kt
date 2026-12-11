package com.lethe.prototype.core

import com.lethe.prototype.crypto.Ed25519
import com.lethe.prototype.crypto.MiniJson
import com.lethe.prototype.crypto.hexToBytes
import com.lethe.prototype.crypto.toHex

class PolicyError(message: String) : Exception(message)

/** PCCP policy (lethe/policy.py Policy). */
data class Policy(
    val maxViews: Int = 1,
    val expiresAt: Long? = null,
    val recipient: String = "*",
    val destruction: String = "cryptographic_erasure",
    val note: String = "",
) {
    fun toMap(): Map<String, Any?> = linkedMapOf(
        "max_views" to maxViews.toLong(),
        "expires_at" to expiresAt,
        "recipient" to recipient,
        "destruction" to destruction,
        "note" to note,
    )

    companion object {
        fun fromMap(m: Map<*, *>): Policy = Policy(
            maxViews = (m["max_views"] as Number).toInt(),
            expiresAt = (m["expires_at"] as? Number)?.toLong(),
            recipient = m["recipient"]?.toString() ?: "*",
            destruction = m["destruction"]?.toString() ?: "cryptographic_erasure",
            note = m["note"]?.toString() ?: "",
        )
    }
}

/**
 * Signed PCCP envelope (lethe/policy.py SignedEnvelope), repo-compatible:
 * canon = json {filename, policy, sender_pub(hex), integrity_hash}
 * with sort_keys and separators (",", ":"), signed with sender Ed25519.
 * to_dict includes sender_pub + signature ("ed25519:<hex>"), and
 * integrity_hash = "sha256:<hex of ciphertext>".
 */
class SignedEnvelope(
    val filename: String,
    val policy: Policy,
    val senderPub: ByteArray,
    var integrityHash: String? = null,
    var signature: String? = null,
) {
    fun canon(): ByteArray {
        val obj = linkedMapOf<String, Any?>(
            "filename" to filename,
            "policy" to policy.toMap(),
            "sender_pub" to senderPub.toHex(),
            "integrity_hash" to integrityHash,
        )
        return MiniJson.dumpsSorted(obj, "," to ":").toByteArray(Charsets.UTF_8)
    }

    fun verifySignature(): Boolean {
        val sigStr = signature ?: return false
        if (integrityHash == null) return false
        if (!sigStr.startsWith(SIG_PREFIX)) return false
        return try {
            val sig = sigStr.removePrefix(SIG_PREFIX).hexToBytes()
            Ed25519.verify(senderPub, sig, canon())
        } catch (e: Exception) {
            false
        }
    }

    fun checkIntegrity(ciphertext: ByteArray): Boolean {
        val ih = integrityHash ?: return false
        if (!ih.startsWith(INTEGRITY_PREFIX)) return false
        return Transfer.sha256Hex(ciphertext) == ih.removePrefix(INTEGRITY_PREFIX)
    }

    fun toDict(): Map<String, Any?> = linkedMapOf(
        "filename" to filename,
        "policy" to policy.toMap(),
        "sender_pub" to senderPub.toHex(),
        "integrity_hash" to integrityHash,
        "signature" to signature,
    )

    fun toJson(): String = MiniJson.dumpsSorted(toDict(), "," to ":")

    companion object {
        const val INTEGRITY_PREFIX = "sha256:"
        const val SIG_PREFIX = "ed25519:"

        fun fromDict(d: Map<String, Any?>): SignedEnvelope = SignedEnvelope(
            filename = d["filename"].toString(),
            policy = Policy.fromMap(d["policy"] as Map<*, *>),
            senderPub = (d["sender_pub"].toString()).hexToBytes(),
            integrityHash = d["integrity_hash"] as? String,
            signature = d["signature"] as? String,
        )

        fun fromJson(json: String): SignedEnvelope = fromDict(MiniJson.parseObject(json))
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is SignedEnvelope) return false
        return filename == other.filename && policy == other.policy &&
            senderPub.contentEquals(other.senderPub) &&
            integrityHash == other.integrityHash && signature == other.signature
    }

    override fun hashCode(): Int {
        var r = filename.hashCode()
        r = 31 * r + policy.hashCode()
        r = 31 * r + senderPub.contentHashCode()
        r = 31 * r + (integrityHash?.hashCode() ?: 0)
        r = 31 * r + (signature?.hashCode() ?: 0)
        return r
    }
}

/** Build a signed envelope over [ciphertext] (repo seal_package). */
fun sealPackage(
    filename: String,
    policy: Policy,
    ciphertext: ByteArray,
    signer: com.lethe.prototype.crypto.Signer,
): SignedEnvelope {
    val env = SignedEnvelope(filename, policy, signer.publicKey.copyOf())
    env.integrityHash = SignedEnvelope.INTEGRITY_PREFIX + Transfer.sha256Hex(ciphertext)
    env.signature = SignedEnvelope.SIG_PREFIX + signer.sign(env.canon()).toHex()
    return env
}

/**
 * Repo enforce_policy(): signature, expiry, recipient, view limit.
 * A later integrity check against the actual ciphertext happens in
 * [SignedEnvelope.checkIntegrity] (and again as the transfer manifest).
 */
fun enforcePolicy(env: SignedEnvelope, viewerId: String, now: Long) {
    if (!env.verifySignature()) {
        throw PolicyError("envelope signature invalid -- policy tampered")
    }
    val p = env.policy
    if (p.expiresAt != null && now > p.expiresAt) {
        throw PolicyError("policy expired -- access denied by timestamp")
    }
    if (p.recipient != "*" && p.recipient != viewerId) {
        throw PolicyError("recipient '$viewerId' not authorised -- access denied")
    }
    if (p.maxViews < 1) {
        throw PolicyError("view limit exhausted -- access denied")
    }
}

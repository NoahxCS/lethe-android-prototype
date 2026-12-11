package com.lethe.prototype.core

import com.lethe.prototype.crypto.Ed25519
import com.lethe.prototype.crypto.Issuer
import com.lethe.prototype.crypto.Signer
import java.security.MessageDigest
import java.security.SecureRandom

/** Whether a ring lives on the physical NTAG213 or only in software. */
enum class RingKind { PHYSICAL, VIRTUAL }

/** Receiver-side ring selection (symmetric with the sender's mandatory tap). */
enum class ReceiverRingMode { PHYSICAL, VIRTUAL }

/**
 * Chooses the receiver's ring for a ceremony, fail-closed:
 *  - PHYSICAL mode REQUIRES a ring freshly tapped from its NTAG213 this
 *    ceremony (a stored copy alone is not accepted), mirroring the sender.
 *  - VIRTUAL mode uses the stored software ring and needs no tag tap.
 */
object ReceiverRingChooser {
    fun choose(
        mode: ReceiverRingMode,
        tappedPhysical: Ring?,
        storedVirtual: Ring?,
    ): Ring = when (mode) {
        ReceiverRingMode.PHYSICAL -> {
            val t = tappedPhysical
                ?: throw IllegalStateException(
                    "PHYSICAL mode: no valid tapped tag ring — tap this phone's NTAG213 first (fail-closed)"
                )
            t.withKind(RingKind.PHYSICAL)
        }
        ReceiverRingMode.VIRTUAL -> {
            val v = storedVirtual
                ?: throw IllegalStateException(
                    "VIRTUAL mode: no stored virtual ring — generate one in receiver setup first"
                )
            v.withKind(RingKind.VIRTUAL)
        }
    }
}

/**
 * LETHE ring pack — exactly 128 bytes, struct `>16s32s16s64s`
 * (lethe/ring.py):
 *   owner_id(16 random) || device_pub(32) || recovery_hash(16) || issuer_signature(64)
 * recovery_hash = SHA256(recovery_code_utf8)[:16]
 * issuer signature = Ed25519 over owner_id || device_pub || recovery_hash.
 *
 * Physical/virtual is a property of the ring record, not hard-coded per
 * phone role: a second tag later lets Phone B provision PHYSICAL the same way.
 */
data class Ring(
    val ownerId: ByteArray,
    val devicePub: ByteArray,
    val recoveryHash: ByteArray,
    val signature: ByteArray,
    val kind: RingKind = RingKind.VIRTUAL,
) {
    init {
        require(ownerId.size == 16) { "Owner ID must be 16 bytes" }
        require(devicePub.size == 32) { "Device public key must be 32 bytes (ed25519)" }
        require(recoveryHash.size == 16) { "Recovery code hash must be 16 bytes" }
        require(signature.size == 64) { "Signature must be 64 bytes (ed25519)" }
    }

    fun pack(): ByteArray = ownerId + devicePub + recoveryHash + signature

    /** Bytes the issuer signed: owner_id || device_pub || recovery_hash. */
    fun canon(): ByteArray = ownerId + devicePub + recoveryHash

    fun verify(issuerPub: ByteArray = Issuer.TEST_PUB): Boolean =
        Ed25519.verify(issuerPub, signature, canon())

    fun withKind(k: RingKind): Ring = copy(kind = k)

    companion object {
        const val PACK_SIZE = 128
        const val OWNER_LEN = 16
        const val PUB_LEN = 32
        const val REC_LEN = 16
        const val SIG_LEN = 64

        fun unpack(pack: ByteArray): Ring {
            require(pack.size >= PACK_SIZE) { "truncated ring image (${pack.size} bytes)" }
            return Ring(
                pack.copyOfRange(0, 16),
                pack.copyOfRange(16, 48),
                pack.copyOfRange(48, 64),
                pack.copyOfRange(64, 128),
            )
        }

        fun recoveryHash(recoveryCode: String): ByteArray =
            MessageDigest.getInstance("SHA-256")
                .digest(recoveryCode.toByteArray(Charsets.UTF_8))
                .copyOfRange(0, REC_LEN)

        /**
         * Provision a ring for [signer], signed by the issuer private seed.
         * Mirrors lethe/ring.py provision_ring(). The issuer seed is supplied
         * explicitly so only the debug/test UI path (BuildConfig.DEBUG /
         * TestIssuerPriv from the debug source set) can ever call this with
         * the throwaway test key.
         */
        fun provision(
            signer: Signer,
            recoveryCode: String,
            issuerPrivSeed: ByteArray,
            kind: RingKind = RingKind.VIRTUAL,
        ): Ring {
            require(issuerPrivSeed.size == 32) { "issuer private key must be a 32-byte seed" }
            val ownerId = ByteArray(16).also { SecureRandom().nextBytes(it) }
            val recHash = recoveryHash(recoveryCode)
            val canon = ownerId + signer.publicKey + recHash
            val sig = Ed25519.sign(issuerPrivSeed, canon)
            return Ring(ownerId, signer.publicKey.copyOf(), recHash, sig, kind)
        }

        fun short(pub: ByteArray): String =
            pub.copyOfRange(0, minOf(4, pub.size)).joinToString("") { "%02x".format(it) } + "..."
    }

    // ByteArray fields need content-based equality for tests/UI comparisons.
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is Ring) return false
        return ownerId.contentEquals(other.ownerId) &&
            devicePub.contentEquals(other.devicePub) &&
            recoveryHash.contentEquals(other.recoveryHash) &&
            signature.contentEquals(other.signature) &&
            kind == other.kind
    }

    override fun hashCode(): Int {
        var r = ownerId.contentHashCode()
        r = 31 * r + devicePub.contentHashCode()
        r = 31 * r + recoveryHash.contentHashCode()
        r = 31 * r + signature.contentHashCode()
        r = 31 * r + kind.hashCode()
        return r
    }
}

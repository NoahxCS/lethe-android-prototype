package com.lethe.prototype.crypto

import java.security.SecureRandom

/**
 * A device identity: an Ed25519 signer whose 32-byte public key is the only
 * part that ever leaves the device (mirrors lethe/identity.py DeviceIdentity).
 *
 * Two backing implementations exist:
 *  - [SoftwareSigner]: pure-Kotlin Ed25519 from a 32-byte seed held in
 *    app-private storage. Always available (JVM tests, API 31/32 devices,
 *    emulators). The UI must label it "software key, demo only".
 *  - KeystoreSigner (android/IdentityStore.kt): AndroidKeyStore-backed
 *    Ed25519 where the platform supports it, self-validated before use.
 */
interface Signer {
    val publicKey: ByteArray
    val isKeystoreBacked: Boolean
    fun sign(data: ByteArray): ByteArray
}

class SoftwareSigner(seed: ByteArray) : Signer {
    // Defensive copy; the seed is the private key material for this demo.
    private val seed: ByteArray = seed.copyOf()

    init {
        require(this.seed.size == 32) { "Ed25519 seed must be 32 bytes" }
    }

    override val publicKey: ByteArray = Ed25519.publicFromSeed(this.seed)
    override val isKeystoreBacked: Boolean = false

    override fun sign(data: ByteArray): ByteArray = Ed25519.sign(seed, data)

    companion object {
        fun generate(): SoftwareSigner =
            SoftwareSigner(ByteArray(32).also { SecureRandom().nextBytes(it) })
    }
}

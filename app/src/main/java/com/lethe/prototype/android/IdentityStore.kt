package com.lethe.prototype.android

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import com.lethe.prototype.crypto.Ed25519
import com.lethe.prototype.crypto.Signer
import com.lethe.prototype.crypto.SoftwareSigner
import com.lethe.prototype.crypto.toHex
import java.io.File
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.spec.NamedParameterSpec

/**
 * Android identity persistence.
 *
 * Strategy (per spec: "try Keystore, fall back to app-private storage with a
 * visible software-key warning; never crash solely for that"):
 *  1. On API 33+ try an AndroidKeyStore Ed25519 keypair and SELF-VALIDATE it
 *     (extract the 32-byte raw public key, sign a test message, verify with
 *     the pure-Kotlin Ed25519). Only a validated keystore identity is kept.
 *  2. Anything else (API 31/32, missing algorithm, any exception) falls back
 *     to a software seed in app-private storage (filesDir), and the UI shows
 *     "software key, demo only".
 * A previously stored identity is reloaded and re-validated on each launch;
 * if a keystore identity was recorded but can no longer be loaded, we fail
 * closed with a clear error instead of silently minting a different identity
 * under an existing ring.
 */
object IdentityStore {
    private const val ALIAS = "lethe_identity_v1"
    private const val PREFS = "lethe_identity"
    private const val KEY_MODE = "mode" // "keystore" | "software"
    private const val KEY_PUB = "pub_hex"
    private const val SEED_FILE = "identity_seed.bin"

    data class Loaded(val signer: Signer, val mode: String, val warning: String?)

    private class KeystoreSigner(
        val privateKey: PrivateKey,
        override val publicKey: ByteArray,
    ) : Signer {
        override val isKeystoreBacked: Boolean = true
        override fun sign(data: ByteArray): ByteArray {
            val sig = Signature.getInstance("Ed25519")
            sig.initSign(privateKey)
            sig.update(data)
            return sig.sign()
        }
    }

    fun loadOrCreate(context: Context): Loaded {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val mode = prefs.getString(KEY_MODE, null)
        if (mode == "keystore") {
            val loaded = tryLoadKeystore(context)
            if (loaded != null) return loaded
            // Recorded keystore identity is gone/unusable: fail closed so the
            // user does not silently end up with a new key under an old ring.
            throw IllegalStateException(
                "Stored Android Keystore identity could not be loaded. " +
                    "Clear app data to re-provision, or restore the keystore key."
            )
        }
        if (mode == "software") {
            val seedFile = File(context.filesDir, SEED_FILE)
            if (seedFile.exists()) {
                val seed = seedFile.readBytes()
                if (seed.size == 32) {
                    return Loaded(SoftwareSigner(seed), "software", SOFTWARE_WARNING)
                }
            }
            // Seed file lost: fall through and create a fresh software identity.
        }

        // No stored identity (or software seed lost): try Keystore, else software.
        val ks = tryCreateKeystore()
        if (ks != null) {
            prefs.edit().putString(KEY_MODE, "keystore")
                .putString(KEY_PUB, ks.publicKey.toHex()).apply()
            return Loaded(ks, "keystore", null)
        }

        val seed = generateSeed()
        val signer = SoftwareSigner(seed)
        val seedFile = File(context.filesDir, SEED_FILE)
        seedFile.writeBytes(seed)
        prefs.edit().putString(KEY_MODE, "software")
            .putString(KEY_PUB, signer.publicKey.toHex()).apply()
        return Loaded(signer, "software", SOFTWARE_WARNING)
    }

    /** Recovery for the fail-closed case: wipe stored identity pointers/seed. */
    fun forget(context: Context) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().clear().apply()
        try { File(context.filesDir, SEED_FILE).delete() } catch (_: Exception) {}
        try {
            val ks = KeyStore.getInstance("AndroidKeyStore")
            ks.load(null)
            if (ks.containsAlias(ALIAS)) ks.deleteEntry(ALIAS)
        } catch (_: Exception) {
        }
    }

    private fun tryLoadKeystore(context: Context): Loaded? {
        return try {
            if (Build.VERSION.SDK_INT < 33) return null
            val ks = KeyStore.getInstance("AndroidKeyStore")
            ks.load(null)
            val priv = ks.getKey(ALIAS, null) as? PrivateKey ?: return null
            val cert = ks.getCertificate(ALIAS) ?: return null
            val pub = rawEd25519Public(cert.publicKey) ?: return null
            val signer = KeystoreSigner(priv, pub)
            if (!selfTest(signer)) return null
            Loaded(signer, "keystore", null)
        } catch (t: Throwable) {
            null
        }
    }

    private fun tryCreateKeystore(): KeystoreSigner? {
        return try {
            if (Build.VERSION.SDK_INT < 33) return null
            val gen = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
            val spec = KeyGenParameterSpec.Builder(
                ALIAS,
                KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
            )
                .setAlgorithmParameterSpec(NamedParameterSpec.ED25519)
                .setDigests(KeyProperties.DIGEST_NONE)
                .build()
            gen.initialize(spec)
            val kp = gen.generateKeyPair()
            val pub = rawEd25519Public(kp.public) ?: return null
            val signer = KeystoreSigner(kp.private, pub)
            if (!selfTest(signer)) {
                // Delete the unusable keystore entry and fall back.
                try {
                    val ks = KeyStore.getInstance("AndroidKeyStore")
                    ks.load(null)
                    if (ks.containsAlias(ALIAS)) ks.deleteEntry(ALIAS)
                } catch (_: Exception) {
                }
                return null
            }
            signer
        } catch (t: Throwable) {
            null
        }
    }

    private fun selfTest(signer: Signer): Boolean {
        return try {
            val msg = "LETHE-KEYSTORE-SELFTEST".toByteArray(Charsets.UTF_8)
            val sig = signer.sign(msg)
            sig.size == 64 && Ed25519.verify(signer.publicKey, sig, msg)
        } catch (t: Throwable) {
            false
        }
    }

    private fun rawEd25519Public(pub: PublicKey): ByteArray? {
        val enc = pub.encoded ?: return null
        // SubjectPublicKeyInfo for Ed25519 is 44 bytes; raw key is the last 32.
        if (enc.size < 32) return null
        return enc.copyOfRange(enc.size - 32, enc.size)
    }

    const val SOFTWARE_WARNING = "software key, demo only"

    fun generateSeed(): ByteArray =
        ByteArray(32).also { java.security.SecureRandom().nextBytes(it) }
}

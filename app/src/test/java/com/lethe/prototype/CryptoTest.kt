package com.lethe.prototype

import com.lethe.prototype.crypto.Ed25519
import com.lethe.prototype.crypto.Hkdf
import com.lethe.prototype.crypto.X25519
import com.lethe.prototype.crypto.hexToBytes
import com.lethe.prototype.crypto.toHex
import org.junit.Assert.*
import org.junit.Test

class CryptoTest {

    // RFC 8032 §7.1 TEST 1 / TEST 2 (verified against Python cryptography).
    @Test fun ed25519Rfc8032Vector1EmptyMessage() {
        val seed = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60".hexToBytes()
        val pub = Ed25519.publicFromSeed(seed)
        assertEquals("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", pub.toHex())
        val sig = Ed25519.sign(seed, ByteArray(0))
        assertEquals(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            sig.toHex()
        )
        assertTrue(Ed25519.verify(pub, sig, ByteArray(0)))
    }

    @Test fun ed25519Rfc8032Vector2() {
        val seed = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb".hexToBytes()
        val pub = Ed25519.publicFromSeed(seed)
        assertEquals("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", pub.toHex())
        val msg = "af82".hexToBytes()
        val sig = Ed25519.sign(seed, msg)
        assertEquals(
            "ab13db465cd6652625c5a4d91d05a28b2981e90a7042ccac1d33d161831be561e7af3691f8448e90765acab905474bf6b0d0aa68432aee2c68b56378c50d7e06",
            sig.toHex()
        )
        assertTrue(Ed25519.verify(pub, sig, msg))
    }

    @Test fun ed25519TamperedMessageAndSignatureRejected() {
        val seed = ByteArray(32) { (it * 7 + 3).toByte() }
        val pub = Ed25519.publicFromSeed(seed)
        val sig = Ed25519.sign(seed, "hello".toByteArray())
        assertTrue(Ed25519.verify(pub, sig, "hello".toByteArray()))
        assertFalse(Ed25519.verify(pub, sig, "hellp".toByteArray()))
        val bad = sig.copyOf(); bad[10] = (bad[10].toInt() xor 1).toByte()
        assertFalse(Ed25519.verify(pub, bad, "hello".toByteArray()))
        // S >= L and short inputs reject, never throw.
        assertFalse(Ed25519.verify(pub, ByteArray(64) { 0xff.toByte() }, "hello".toByteArray()))
        assertFalse(Ed25519.verify(ByteArray(0), sig, "hello".toByteArray()))
    }

    // RFC 7748 §5.2 Diffie-Hellman example (values cross-checked with Python).
    @Test fun x25519Rfc7748DiffieHellman() {
        val aPriv = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a".hexToBytes()
        val bPriv = "5dab087ebb8a8934cf25d43a4088d0dc0c62d0a3be6eea9a0ca0bfa9d7180da2".hexToBytes()
        val aPub = X25519.publicFromPrivate(aPriv)
        val bPub = X25519.publicFromPrivate(bPriv)
        assertEquals("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", aPub.toHex())
        assertEquals("f293cf8475c8ff49816b27502ad30489a500f271b7abd48ed4d4d9d5caf4084d", bPub.toHex())
        val s1 = X25519.sharedSecret(aPriv, bPub)
        val s2 = X25519.sharedSecret(bPriv, aPub)
        assertArrayEquals(s1, s2)
        assertEquals("588d5b42334aba3a537fa4021c98bac27d432ae5e9a8ab284542fa2f48d3de3f", s1.toHex())
    }

    @Test fun x25519SingleVector() {
        val scalar = "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4".hexToBytes()
        val u = "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c".hexToBytes()
        assertEquals(
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
            X25519.sharedSecret(scalar, u).toHex()
        )
    }

    @Test fun x25519AllZeroPeerRejected() {
        val priv = ByteArray(32) { 9 }
        try {
            X25519.sharedSecret(priv, ByteArray(32))
            fail("all-zero peer must be rejected")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("all zero"))
        }
        try {
            X25519.sharedSecret(priv, ByteArray(31))
            fail("non-32 peer must be rejected")
        } catch (e: IllegalArgumentException) {
        }
        // Low-order point u=1 yields an all-zero shared secret -> rejected.
        try {
            X25519.sharedSecret(priv, ByteArray(32).also { it[0] = 1 })
            fail("low-order peer must be rejected")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("all zero"))
        }
    }

    // RFC 5869 SHA-256 test cases 1-3.
    @Test fun hkdfRfc5869Case1() {
        val okm = Hkdf.derive(
            ByteArray(22) { 0x0b }, ByteArray(13) { it.toByte() },
            ByteArray(10) { (0xf0 + it).toByte() }, 42
        )
        assertEquals(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
            okm.toHex()
        )
    }

    @Test fun hkdfRfc5869Case2() {
        val okm = Hkdf.derive(
            ByteArray(80) { it.toByte() }, ByteArray(32) { (0x60 + it).toByte() },
            ByteArray(16) { (0xb0 + it).toByte() }, 82
        )
        assertEquals(
            "71c66dac8cdbc03efc55b46049d4140f4ac0e5ff91611f4dd43c2f35260f131962cb6a5aea8744e09ea4931309dc95eb68b62db781970c0294d953cae9497ccc2441c719362d3b5acf500ab31f7a1a5e3129",
            okm.toHex()
        )
    }

    @Test fun hkdfRfc5869Case3EmptySaltAndInfo() {
        val okm = Hkdf.derive(ByteArray(22) { 0xff.toByte() }, ByteArray(0), ByteArray(0), 42)
        assertEquals(
            "66c1f8d68752d2eaff4bafb4d409b78285aa015bc1fa73b626a47e6afac03941320f74336fbbc6ac966b",
            okm.toHex()
        )
    }

    @Test fun hkdfLetheInfoAndSessionSaltAreDeterministic() {
        val secret = ByteArray(32) { it.toByte() }
        val session = ByteArray(16) { (it * 3).toByte() }
        val k1 = Hkdf.deriveAesKey(secret, session)
        val k2 = Hkdf.deriveAesKey(secret, session)
        assertArrayEquals(k1, k2)
        assertEquals(32, k1.size)
        val other = Hkdf.deriveAesKey(secret, ByteArray(16) { (it * 3 + 1).toByte() })
        assertFalse(k1.contentEquals(other))
    }
}

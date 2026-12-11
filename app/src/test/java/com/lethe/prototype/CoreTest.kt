package com.lethe.prototype

import com.lethe.prototype.core.*
import com.lethe.prototype.crypto.*
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.nio.file.Files

private fun fixedSigner(n: Int): SoftwareSigner =
    SoftwareSigner(ByteArray(32) { i -> (n * 31 + i * 7 + 1).toByte() })

private fun testIssuerSeed(): ByteArray = TestIssuerPriv.privHex!!.hexToBytes()

class CoreTest {

    // ---- Ring pack layout (128 bytes, >16s32s16s64s) ----
    @Test fun ringPackUnpackRoundtrip() {
        val signer = fixedSigner(1)
        val ring = Ring.provision(signer, "recovery-secret-alpha", testIssuerSeed(), RingKind.PHYSICAL)
        val pack = ring.pack()
        assertEquals(128, pack.size)
        assertArrayEquals(ring.ownerId, pack.copyOfRange(0, 16))
        assertArrayEquals(ring.devicePub, pack.copyOfRange(16, 48))
        assertArrayEquals(ring.recoveryHash, pack.copyOfRange(48, 64))
        assertArrayEquals(ring.signature, pack.copyOfRange(64, 128))
        assertEquals(ring.copy(kind = RingKind.VIRTUAL), Ring.unpack(pack))
        assertTrue(ring.verify())
        // recovery hash is SHA256(code)[:16]
        assertArrayEquals(Ring.recoveryHash("recovery-secret-alpha"), ring.recoveryHash)
    }

    @Test fun ringTamperedFieldsRejected() {
        val signer = fixedSigner(2)
        val ring = Ring.provision(signer, "code", testIssuerSeed())
        fun tampered(idx: Int): Ring {
            val p = ring.pack(); p[idx] = (p[idx].toInt() xor 1).toByte()
            return Ring.unpack(p)
        }
        assertFalse("owner tamper", tampered(0).verify())
        assertFalse("device_pub tamper", tampered(20).verify())
        assertFalse("recovery_hash tamper", tampered(50).verify())
        assertFalse("signature tamper", tampered(100).verify())
        // Different pinned issuer rejects.
        assertFalse(ring.verify(ByteArray(32) { 5 }))
    }

    @Test fun ringUnpackTruncatedRejected() {
        try {
            Ring.unpack(ByteArray(127))
            fail("truncated ring must reject")
        } catch (e: IllegalArgumentException) {
        }
    }

    @Test fun receiverRingChooserSymmetricFailClosed() {
        val signer = fixedSigner(7)
        val tapped = Ring.provision(signer, "code", testIssuerSeed(), RingKind.PHYSICAL)
        val storedVirtual = Ring.provision(signer, "code", testIssuerSeed(), RingKind.VIRTUAL)
        // PHYSICAL uses the freshly tapped ring (kind normalised), ignores stored virtual.
        assertEquals(
            tapped,
            ReceiverRingChooser.choose(ReceiverRingMode.PHYSICAL, tapped, storedVirtual)
        )
        // PHYSICAL without a tap fails closed even if a virtual ring exists.
        try {
            ReceiverRingChooser.choose(ReceiverRingMode.PHYSICAL, null, storedVirtual)
            fail("PHYSICAL mode without tapped ring must fail closed")
        } catch (e: IllegalStateException) {
            assertTrue(e.message!!.contains("fail-closed"))
        }
        // VIRTUAL uses the stored ring and ignores any tapped ring.
        assertEquals(
            storedVirtual,
            ReceiverRingChooser.choose(ReceiverRingMode.VIRTUAL, tapped, storedVirtual)
        )
        try {
            ReceiverRingChooser.choose(ReceiverRingMode.VIRTUAL, tapped, null)
            fail("VIRTUAL mode without stored ring must fail")
        } catch (e: IllegalStateException) {
        }
    }

    @Test fun issuerPubMatchesTestSeed() {
        // Pins Issuer.TEST_PUB to the debug test seed (both phones same anchor).
        val pub = Ed25519.publicFromSeed(testIssuerSeed())
        assertArrayEquals(Issuer.TEST_PUB, pub)
    }

    // ---- Tap canon matches Python bytes exactly ----
    @Test fun tapMetaPythonJsonExact() {
        val meta = TapMeta(
            receiver = "officer-bravo", sender = "officer-alpha",
            sessionHex = "00112233445566778899aabbccddeeff", ts = 1700000000L, trustScore = 1.0
        )
        // Python json.dumps(meta, sort_keys=True): keys receiver, sender, session,
        // trust_score, ts ('trust_score' < 'ts'); separators (", ", ": ").
        assertEquals(
            """{"receiver": "officer-bravo", "sender": "officer-alpha", "session": "00112233445566778899aabbccddeeff", "trust_score": 1.0, "ts": 1700000000}""",
            TapMessage.pythonMetaJson(meta)
        )
    }

    @Test fun tapSignVerifyAndJsonRoundtrip() {
        val signer = fixedSigner(3)
        val ring = Ring.provision(signer, "code", testIssuerSeed())
        val meta = TapMeta("officer-bravo", "officer-alpha", "00112233445566778899aabbccddeeff", 1700000000L, 1.0)
        val msg = signTapMessage(
            "tap1", "officer-alpha", signer, ring,
            ByteArray(32) { 2 }, ByteArray(16) { 3 }, ByteArray(32) { 4 }, meta
        )
        assertTrue(msg.verify())
        val parsed = TapMessage.fromJson(msg.toJson())
        assertEquals(msg, parsed)
        assertTrue(parsed.verify())
        // Tampered challenge / meta reject.
        val badMeta = TapMessage(
            msg.tag, msg.senderId, msg.ring, msg.ephPub, msg.nonce, msg.challenge,
            meta.copy(ts = 1700000001L), msg.signature, msg.response
        )
        assertFalse(badMeta.verify())
        val badSig = TapMessage(
            msg.tag, msg.senderId, msg.ring, msg.ephPub, msg.nonce,
            ByteArray(32) { 9 }, msg.meta, msg.signature, msg.response
        )
        assertFalse(badSig.verify())
    }

    @Test fun tap2CanonIncludesResponse() {
        val signer = fixedSigner(4)
        val ring = Ring.provision(signer, "code", testIssuerSeed())
        val meta = TapMeta("officer-alpha", "officer-bravo", "00112233445566778899aabbccddeeff", 1700000000L, 1.0)
        val challenge = ByteArray(32) { 8 }
        val response = signer.sign(challenge)
        val msg = signTapMessage(
            "tap2", "officer-bravo", signer, ring,
            ByteArray(32) { 2 }, ByteArray(16) { 3 }, challenge, meta, response = response
        )
        assertTrue(msg.verify())
        assertTrue(Ed25519.verify(ring.devicePub, response, challenge))
        val parsed = TapMessage.fromJson(msg.toJson())
        assertEquals(msg, parsed)
        assertTrue(parsed.verify())
    }

    // ---- Transfer ----
    @Test fun transferRoundtripMultiChunkAndEmpty() {
        val key = ByteArray(32) { it.toByte() }
        val plain = ByteArray(150_000) { i -> (i % 251).toByte() }
        val ct = Transfer.sealAll(key, plain)
        assertArrayEquals(plain, Transfer.openAll(key, ct, Transfer.sha256Hex(ct)))
        val emptyCt = Transfer.sealAll(key, ByteArray(0))
        assertEquals(0, emptyCt.size)
        assertEquals(0, Transfer.openAll(key, emptyCt, Transfer.sha256Hex(emptyCt)).size)
    }

    @Test fun transferTamperedCiphertextRejectedWholeFile() {
        val key = ByteArray(32) { 7 }
        val plain = "attack at dawn".toByteArray()
        val ct = Transfer.sealAll(key, plain)
        val manifest = Transfer.sha256Hex(ct)
        // Manifest catches tampering before decrypt.
        val tampered = ct.copyOf(); tampered[tampered.size - 1] = (tampered[tampered.size - 1].toInt() xor 1).toByte()
        try {
            Transfer.openAll(key, tampered, manifest); fail("tampered ct must reject (manifest)")
        } catch (e: TransferError) { assertTrue(e.message!!.contains("manifest")) }
        // Even with the (wrong) manifest bypassed, the GCM tag rejects.
        try {
            Transfer.openAll(key, tampered, null); fail("tampered ct must reject (tag)")
        } catch (e: TransferError) { assertTrue(e.message!!.contains("tag")) }
        // Wrong manifest string rejects.
        try {
            Transfer.openAll(key, ct, "00".repeat(32)); fail("wrong manifest must reject")
        } catch (e: TransferError) { }
    }

    // ---- Policy ----
    @Test fun policySealVerifyAndJsonRoundtrip() {
        val signer = fixedSigner(5)
        val ct = "cipher-bytes".toByteArray()
        val env = sealPackage(
            "brief.txt", Policy(1, null, "officer-bravo", "cryptographic_erasure", "one view, then ash"),
            ct, signer
        )
        // Repo canon: sorted keys, separators (",", ":").
        assertTrue(env.canon().toString(Charsets.UTF_8).startsWith("{\"filename\":\"brief.txt\",\"integrity_hash\":\"sha256:"))
        assertTrue(env.verifySignature())
        assertTrue(env.checkIntegrity(ct))
        val parsed = SignedEnvelope.fromJson(env.toJson())
        assertEquals(env, parsed)
        enforcePolicy(parsed, "officer-bravo", 1700000000L) // must not throw
    }

    @Test fun policyTamperedAndWrongRecipientAndExpiredRejected() {
        val signer = fixedSigner(6)
        val ct = "cipher".toByteArray()
        val env = sealPackage(
            "brief.txt", Policy(1, 1700000100L, "officer-bravo", "cryptographic_erasure", "n"), ct, signer
        )
        // Tampered recipient in a copy breaks the signature.
        val tampered = SignedEnvelope(
            env.filename, env.policy.copy(recipient = "mallory"), env.senderPub,
            env.integrityHash, env.signature
        )
        assertFalse(tampered.verifySignature())
        try { enforcePolicy(tampered, "mallory", 1700000000L); fail("tampered policy") }
        catch (e: PolicyError) { assertTrue(e.message!!.contains("signature")) }
        // Wrong recipient (valid signature, wrong viewer).
        try { enforcePolicy(env, "mallory", 1700000000L); fail("wrong recipient") }
        catch (e: PolicyError) { assertTrue(e.message!!.contains("not authorised")) }
        // Expired (now > expires_at).
        try { enforcePolicy(env, "officer-bravo", 1700000101L); fail("expired") }
        catch (e: PolicyError) { assertTrue(e.message!!.contains("expired")) }
        // Integrity mismatch.
        assertFalse(env.checkIntegrity("other".toByteArray()))
    }

    // ---- KeySlot one-view erasure ----
    @Test fun keySlotSecondViewDestroyedExactMessage() {
        val dir = Files.createTempDirectory("lethe-keyslot-test").toFile()
        val path = File(dir, "keyslot.bin")
        val key = ByteArray(32) { (it + 1).toByte() }
        val slot = KeySlot(path, key, maxViews = 1)
        assertTrue(path.exists())
        val first = slot.tryView(nowSec = 1700000000L)
        assertArrayEquals(key, first)
        assertEquals(1L, slot.views)
        // Second view: exact message, key zeroized, persisted slot deleted.
        try {
            slot.tryView(nowSec = 1700000000L)
            fail("second view must be denied")
        } catch (e: AccessError) {
            assertEquals("Access denied. Cryptographic key has been destroyed.", e.message)
        }
        assertTrue(slot.isDestroyed)
        assertFalse(path.exists())
        // And it stays denied.
        try { slot.tryView(nowSec = 1700000000L); fail("third view") }
        catch (e: AccessError) { assertEquals(KeySlot.ACCESS_DENIED, e.message) }
        dir.deleteRecursively()
    }

    @Test fun keySlotExpiredViewDestroyed() {
        val dir = Files.createTempDirectory("lethe-keyslot-exp").toFile()
        val slot = KeySlot(File(dir, "k.bin"), ByteArray(32) { 3 }, 1, expiresAt = 100L)
        try {
            slot.tryView(nowSec = 101L); fail("expired must deny")
        } catch (e: AccessError) {
            assertTrue(e.message!!.contains(KeySlot.ACCESS_DENIED))
        }
        assertTrue(slot.isDestroyed)
        dir.deleteRecursively()
    }

    @Test fun keySlotPersistLoadRoundtrip() {
        val dir = Files.createTempDirectory("lethe-keyslot-io").toFile()
        val path = File(dir, "k.bin")
        val key = ByteArray(32) { (it * 5).toByte() }
        KeySlot(path, key, 1)
        val loaded = KeySlot.load(path)
        assertTrue(loaded.live)
        assertArrayEquals(key, loaded.tryView(nowSec = 1700000000L))
        dir.deleteRecursively()
    }
}

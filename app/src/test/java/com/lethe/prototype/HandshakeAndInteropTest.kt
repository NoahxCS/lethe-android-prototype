package com.lethe.prototype

import com.lethe.prototype.core.*
import com.lethe.prototype.crypto.*
import org.junit.Assert.*
import org.junit.Test

private fun signer(n: Int): SoftwareSigner =
    SoftwareSigner(ByteArray(32) { i -> (n * 17 + i * 11 + 2).toByte() })

private fun issuerSeed(): ByteArray = TestIssuerPriv.privHex!!.hexToBytes()

private fun makeTap2(
    receiver: SoftwareSigner, receiverRing: Ring, tap1: TapMessage,
    ephPriv: ByteArray, ts: Long, session: String = tap1.meta.sessionHex,
    challenge: ByteArray = tap1.challenge,
): TapMessage {
    val answer = receiver.sign(tap1.challenge)
    val meta = TapMeta(
        receiver = tap1.meta.sender, sender = "officer-bravo",
        sessionHex = session, ts = ts, trustScore = 1.0
    )
    return signTapMessage(
        "tap2", "officer-bravo", receiver, receiverRing,
        X25519.publicFromPrivate(ephPriv), ByteArray(16) { 42 }, challenge, meta, response = answer
    )
}

class HandshakeAndInteropTest {

    private data class Ceremony(
        val alpha: SoftwareSigner, val bravo: SoftwareSigner,
        val tap1: TapMessage, val tap2: TapMessage,
        val alphaEph: ByteArray, val bravoEph: ByteArray,
        val sessionHex: String, val now: Long,
    )

    private fun ceremony(now: Long = 1_700_000_000L): Ceremony {
        val alpha = signer(10)
        val bravo = signer(11)
        val alphaRing = Ring.provision(alpha, "alpha-code", issuerSeed(), RingKind.PHYSICAL)
        val bravoRing = Ring.provision(bravo, "bravo-code", issuerSeed(), RingKind.VIRTUAL)
        val alphaEph = ByteArray(32) { (it + 100).toByte() }
        val bravoEph = ByteArray(32) { (it + 150).toByte() }
        val sessionHex = "00112233445566778899aabbccddeeff"
        val tap1 = signTapMessage(
            "tap1", "officer-alpha", alpha, alphaRing,
            X25519.publicFromPrivate(alphaEph),
            ByteArray(16) { 1 }, ByteArray(32) { 2 },
            TapMeta("officer-bravo", "officer-alpha", sessionHex, now, 1.0)
        )
        val tap2 = makeTap2(bravo, bravoRing, tap1, bravoEph, now)
        return Ceremony(alpha, bravo, tap1, tap2, alphaEph, bravoEph, sessionHex, now)
    }

    @Test fun handshakeEndToEndKeysMatch() {
        val c = ceremony()
        // Receiver audits tap1.
        Handshake.audit(c.tap1, Handshake.NonceMemory(), c.now)
        // Sender verifies tap2 (incl. challenge-response proof).
        Handshake.verifyTap2(c.tap2, c.tap1, "officer-alpha", Handshake.NonceMemory(), c.now)
        val kA = Handshake.deriveSessionKey(c.alphaEph, c.tap2.ephPub, c.sessionHex)
        val kB = Handshake.deriveSessionKey(c.bravoEph, c.tap1.ephPub, c.sessionHex)
        assertArrayEquals(kA, kB)
        assertEquals(kA.keyFingerprint(), kB.keyFingerprint())
        assertEquals(12, kA.keyFingerprint().length)
    }

    @Test fun handshakeReplayNonceRejected() {
        val c = ceremony()
        val mem = Handshake.NonceMemory()
        Handshake.audit(c.tap1, mem, c.now)
        try {
            Handshake.audit(c.tap1, mem, c.now)
            fail("replayed nonce must reject")
        } catch (e: HandshakeError) { assertTrue(e.message!!.contains("replay")) }
    }

    @Test fun handshakeStaleTapRejectedWithClockSkewHint() {
        val c = ceremony(now = 1_700_000_000L)
        try {
            Handshake.audit(c.tap1, Handshake.NonceMemory(), c.now + 61)
            fail("stale tap must reject")
        } catch (e: HandshakeError) {
            assertTrue(e.message!!.contains("stale"))
            assertTrue(e.message!!.contains("clock skew"))
        }
    }

    @Test fun handshakeWrongSessionAndChallengeRejected() {
        val c = ceremony()
        val wrongSession = makeTap2(c.bravo, c.tap2.ring, c.tap1, c.bravoEph, c.now, session = "ffffffffffffffffffffffffffffffff")
        try {
            Handshake.verifyTap2(wrongSession, c.tap1, "officer-alpha", Handshake.NonceMemory(), c.now)
            fail("wrong session must reject")
        } catch (e: HandshakeError) { assertTrue(e.message!!.contains("session")) }

        val wrongChallenge = makeTap2(
            c.bravo, c.tap2.ring, c.tap1, c.bravoEph, c.now,
            challenge = ByteArray(32) { 99 }
        )
        try {
            Handshake.verifyTap2(wrongChallenge, c.tap1, "officer-alpha", Handshake.NonceMemory(), c.now)
            fail("wrong challenge must reject")
        } catch (e: HandshakeError) { assertTrue(e.message!!.contains("challenge")) }
    }

    @Test fun handshakeTamperedTap1RejectedAtReceiver() {
        val c = ceremony()
        val bad = TapMessage(
            c.tap1.tag, c.tap1.senderId, c.tap1.ring, c.tap1.ephPub, c.tap1.nonce,
            ByteArray(32) { 77 }, c.tap1.meta, c.tap1.signature, null
        )
        try {
            Handshake.audit(bad, Handshake.NonceMemory(), c.now)
            fail("tampered tap1 must reject")
        } catch (e: HandshakeError) { assertTrue(e.message!!.contains("signature")) }
    }

    @Test fun handshakeForgedRingRejected() {
        val c = ceremony()
        // Ring signed by a non-issuer key (different issuer) must fail audit.
        val rogueSeed = ByteArray(32) { 13 }
        val rogueRing = Ring.provision(c.alpha, "alpha-code", rogueSeed, RingKind.PHYSICAL)
        val forged = signTapMessage(
            "tap1", "officer-alpha", c.alpha, rogueRing, c.tap1.ephPub,
            ByteArray(16) { 5 }, c.tap1.challenge, c.tap1.meta
        )
        try {
            Handshake.audit(forged, Handshake.NonceMemory(), c.now)
            fail("rogue-issuer ring must reject")
        } catch (e: HandshakeError) { assertTrue(e.message!!.contains("issuer") || e.message!!.contains("ring")) }
    }

    @Test fun handshakeAllZeroPeerKeyRejected() {
        try {
            Handshake.deriveSessionKey(ByteArray(32) { 1 }, ByteArray(32), "00112233445566778899aabbccddeeff")
            fail("all-zero peer must reject")
        } catch (e: IllegalArgumentException) { assertTrue(e.message!!.contains("all zero")) }
    }

    @Test fun handshakeTamperedAnswerRejected() {
        val c = ceremony()
        // Replace response with a signature over a different challenge.
        val badAnswer = c.bravo.sign(ByteArray(32) { 123 })
        val meta = TapMeta("officer-alpha", "officer-bravo", c.sessionHex, c.now, 1.0)
        val tampered = signTapMessage(
            "tap2", "officer-bravo", c.bravo, c.tap2.ring, c.tap2.ephPub,
            c.tap2.nonce, c.tap1.challenge, meta, response = badAnswer
        )
        try {
            Handshake.verifyTap2(tampered, c.tap1, "officer-alpha", Handshake.NonceMemory(), c.now)
            fail("tampered answer must reject")
        } catch (e: HandshakeError) { assertTrue(e.message!!.contains("challenge-response") || e.message!!.contains("signature")) }
    }

    // ---- Python repo fixtures: tap/policy canons signed by reference repo ----
    @Test fun pythonVectorTapAndPolicyVerifyInKotlin() {
        val text = javaClass.getResourceAsStream("/python_vectors.json")!!
            .bufferedReader().readText()
        val v = MiniJson.parseObject(text)

        val tapObj = v["tap"] as Map<*, *>
        @Suppress("UNCHECKED_CAST")
        val tap = TapMessage.fromDict(tapObj["to_dict"] as Map<String, Any?>)
        assertEquals(tapObj["canon_hex"], tap.canon().toHex())
        assertTrue("python tap signature must verify in Kotlin", tap.verify())
        assertTrue("python-signed ring must verify vs pinned test issuer", tap.ring.verify())

        val polObj = v["policy"] as Map<*, *>
        @Suppress("UNCHECKED_CAST")
        val env = SignedEnvelope.fromDict(polObj["envelope"] as Map<String, Any?>)
        assertEquals(polObj["canon_hex"], env.canon().toHex())
        assertTrue("python policy signature must verify in Kotlin", env.verifySignature())
        val ct = (polObj["ciphertext_hex"] as String).hexToBytes()
        assertTrue(env.checkIntegrity(ct))
        enforcePolicy(env, "officer-bravo", 1700000000L)
        assertArrayEquals(tap.ring.devicePub, env.senderPub)
    }

    // ---- Python interop: fixture generated by tools/make_interop_vector.py
    //      using the reference repo (lethe.keys.derive_aes_keys + Transfer). ----
    @Test fun pythonInteropVectorDerivesSameKeyAndDecrypts() {
        val text = javaClass.getResourceAsStream("/interop_vector.json")!!
            .bufferedReader().readText()
        val v = MiniJson.parseObject(text)
        fun hex(key: String) = (v[key] as String).hexToBytes()

        val senderPriv = hex("sender_eph_priv_hex")
        val receiverPriv = hex("receiver_eph_priv_hex")
        val senderPub = hex("sender_eph_pub_hex")
        val receiverPub = hex("receiver_eph_pub_hex")
        assertArrayEquals(senderPub, X25519.publicFromPrivate(senderPriv))
        assertArrayEquals(receiverPub, X25519.publicFromPrivate(receiverPriv))

        val shared = X25519.sharedSecret(senderPriv, receiverPub)
        assertArrayEquals(hex("shared_secret_hex"), shared)

        val sessionId = hex("session_id_hex")
        val aesKey = Hkdf.deriveAesKey(shared, sessionId)
        assertArrayEquals(hex("aes_key_hex"), aesKey)

        // Also from the receiver side (independent derivation).
        val shared2 = X25519.sharedSecret(receiverPriv, senderPub)
        assertArrayEquals(aesKey, Hkdf.deriveAesKey(shared2, sessionId))

        val frame = hex("frame_hex")
        assertEquals(v["manifest_sha256_hex"], Transfer.sha256Hex(frame))
        val plaintext = Transfer.openFrame(aesKey, frame)
        assertArrayEquals(hex("plaintext_hex"), plaintext)
        assertEquals(
            "LETHE interop plaintext: derived independently, never transmitted.\n",
            plaintext.toString(Charsets.UTF_8)
        )
    }
}

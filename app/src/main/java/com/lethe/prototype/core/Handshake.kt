package com.lethe.prototype.core

import com.lethe.prototype.crypto.Ed25519
import com.lethe.prototype.crypto.Hkdf
import com.lethe.prototype.crypto.Issuer
import com.lethe.prototype.crypto.X25519
import com.lethe.prototype.crypto.hexToBytes
import com.lethe.prototype.crypto.toHex

class HandshakeError(message: String) : Exception(message)

/**
 * Mutual-authentication + session-key agreement (lethe/handshake.py).
 *
 * Pure JVM/Android-shared logic: no sockets, no NFC. The Android activity
 * feeds TapMessages parsed from the hotspot socket and logs each PASS/FAIL.
 * Constants mirror the repo: 60 s freshness window, trust gate AOTBC_MIN 0.7
 * (admission only, never enters key derivation), 128 remembered nonces.
 */
object Handshake {
    const val WINDOW_SEC = 60L
    const val AOTBC_MIN = 0.7
    const val REPLAY_MEMORY = 128

    /** FIFO nonce memory, per peer/device (repo LetheDevice._seen_nonces). */
    class NonceMemory {
        private val seen = LinkedHashMap<String, Unit>()
        fun contains(nonce: ByteArray) = seen.containsKey(nonce.toHex())
        fun remember(nonce: ByteArray) {
            seen[nonce.toHex()] = Unit
            while (seen.size > REPLAY_MEMORY) {
                val oldest = seen.keys.iterator().next()
                seen.remove(oldest)
            }
        }
    }

    data class LogLine(val pass: Boolean, val label: String, val detail: String = "")

    /**
     * The repo `_audit()`: ring issuer seal, tap signature, freshness,
     * replay, trust gate. Throws [HandshakeError] on the first failure.
     * [log] receives one line per check (PASS=true, FAIL=false) so the UI
     * can render the step log; on failure a FAIL line is logged before throw.
     */
    fun audit(
        msg: TapMessage,
        nonces: NonceMemory,
        nowSec: Long,
        log: (LogLine) -> Unit = {},
    ) {
        if (!msg.ring.verify(Issuer.TEST_PUB)) {
            log(LogLine(false, "ring issuer signature", "invalid (possibly signed by a different issuer)"))
            throw HandshakeError(
                "ring signature invalid -- not made by LETHE issuer " +
                    "(possibly signed by a different issuer)"
            )
        }
        log(LogLine(true, "ring issuer signature", "VALID"))

        if (!msg.verify()) {
            log(LogLine(false, "tap signature", "invalid -- not signed by the ring holder"))
            throw HandshakeError("tap signature invalid -- not signed by the ring holder")
        }
        log(LogLine(true, "tap signature", "VALID"))

        val skew = kotlin.math.abs(nowSec - msg.meta.ts)
        if (skew > WINDOW_SEC) {
            log(LogLine(false, "freshness", "stale by ${skew}s (window ${WINDOW_SEC}s) -- CLOCK SKEW?"))
            throw HandshakeError(
                "tap is stale -- timestamp outside window (${skew}s). " +
                    "Possible clock skew: check both phones' date/time settings."
            )
        }
        log(LogLine(true, "freshness", "within ${WINDOW_SEC}s (skew ${skew}s)"))

        if (nonces.contains(msg.nonce)) {
            log(LogLine(false, "replay check", "nonce already seen this session"))
            throw HandshakeError("replay detected -- nonce already seen")
        }
        log(LogLine(true, "replay check", "fresh nonce"))

        if (msg.meta.trustScore < AOTBC_MIN) {
            log(LogLine(false, "trust gate", "${msg.meta.trustScore} < $AOTBC_MIN -- rejected fail-closed"))
            throw HandshakeError(
                "AOTBC: trust score ${msg.meta.trustScore} < $AOTBC_MIN -- tap rejected fail-closed"
            )
        }
        log(LogLine(true, "trust gate", "trust_score=${msg.meta.trustScore} >= $AOTBC_MIN"))

        nonces.remember(msg.nonce)
    }

    /**
     * Receiver side of tap1 (repo receive_tap audit part). Returns the
     * signed answer bytes (Ed25519 sign(challenge)) for tap2's response.
     */
    fun receiverAnswerChallenge(tap1: TapMessage, signer: com.lethe.prototype.crypto.Signer): ByteArray =
        signer.sign(tap1.challenge)

    /**
     * Sender-side tap2 checks (repo complete_handshake, minus key derivation):
     * session, addressee, challenge, signature, freshness/replay/trust via
     * [audit], issuer seal (via [audit]), and the challenge-response proof.
     * All checks must pass before any session key is derived.
     */
    fun verifyTap2(
        tap2: TapMessage,
        originalTap1: TapMessage,
        expectedLocalName: String,
        nonces: NonceMemory,
        nowSec: Long,
        log: (LogLine) -> Unit = {},
    ) {
        if (tap2.tag != "tap2") {
            log(LogLine(false, "tap2 tag", "expected tap2, got ${tap2.tag}"))
            throw HandshakeError("expected a tap2 answer")
        }
        log(LogLine(true, "tap2 tag", "tap2"))

        if (tap2.meta.receiver != expectedLocalName) {
            log(LogLine(false, "tap2 addressee", "addressed to ${tap2.meta.receiver}, not $expectedLocalName"))
            throw HandshakeError("answer addressed to someone else")
        }
        log(LogLine(true, "tap2 addressee", tap2.meta.receiver))

        if (tap2.meta.sessionHex != originalTap1.meta.sessionHex) {
            log(LogLine(false, "session match", "session mismatch -- cross-wired transfer"))
            throw HandshakeError("session mismatch -- cross-wired transfer")
        }
        log(LogLine(true, "session match", tap2.meta.sessionHex))

        val resp = tap2.response
        if (resp == null || resp.isEmpty()) {
            log(LogLine(false, "challenge response", "peer never answered the challenge"))
            throw HandshakeError("peer never answered the challenge")
        }
        if (!tap2.challenge.contentEquals(originalTap1.challenge)) {
            log(LogLine(false, "challenge match", "peer signed a different challenge"))
            throw HandshakeError("challenge mismatch -- peer signed a different nonce")
        }
        log(LogLine(true, "challenge match", "tap2 carries tap1 challenge"))

        audit(tap2, nonces, nowSec, log)

        val answerOk = Ed25519.verify(tap2.ring.devicePub, resp, originalTap1.challenge)
        if (!answerOk) {
            log(LogLine(false, "challenge-response proof", "Ed25519(answer) does not verify"))
            throw HandshakeError("challenge-response failed -- authentication rejected")
        }
        log(LogLine(true, "challenge-response proof", "signed challenge verified"))
    }

    /** X25519 ECDH -> HKDF-SHA256 session key. Repo keys.derive_aes_keys. */
    fun deriveSessionKey(myEphPriv: ByteArray, peerEphPub: ByteArray, sessionHex: String): ByteArray {
        val sessionId = try {
            sessionHex.hexToBytes()
        } catch (e: Exception) {
            throw HandshakeError("session id is not valid hex: $e")
        }
        require(sessionId.size == 16) { "session id must be 16 bytes" }
        val shared = X25519.sharedSecret(myEphPriv, peerEphPub) // rejects zero peer/shared
        try {
            return Hkdf.deriveAesKey(shared, sessionId)
        } finally {
            shared.fill(0)
        }
    }
}

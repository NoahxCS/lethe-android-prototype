package com.lethe.prototype

import com.lethe.prototype.android.Ntag213
import com.lethe.prototype.android.Transport
import com.lethe.prototype.core.Ring
import com.lethe.prototype.crypto.SoftwareSigner
import com.lethe.prototype.crypto.TestIssuerPriv
import com.lethe.prototype.crypto.hexToBytes
import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream

class TagAndTransportTest {

    @Test fun ntag213LayoutRingPages4To35() {
        val signer = SoftwareSigner(ByteArray(32) { it.toByte() })
        val ring = Ring.provision(
            signer, "code", TestIssuerPriv.privHex!!.hexToBytes(),
            com.lethe.prototype.core.RingKind.PHYSICAL
        )
        val pages = Ntag213.ringToPages(ring.pack())
        assertEquals(32, pages.size) // pages 4..35
        assertEquals(4, Ntag213.RING_FIRST_PAGE)
        assertEquals(35, Ntag213.RING_LAST_PAGE)
        assertEquals(36, Ntag213.ZERO_FIRST_PAGE)
        assertEquals(39, Ntag213.ZERO_LAST_PAGE)
        val joined = pages.fold(ByteArray(0)) { a, b -> a + b }
        assertArrayEquals(ring.pack(), joined)
        // unpack() defaults kind=VIRTUAL (kind is record metadata, not in the pack).
        assertEquals(ring.pack().toList(), Ntag213.ringFromUserBytes(ByteArray(144).also {
            System.arraycopy(ring.pack(), 0, it, 0, 128)
        }).pack().toList())
    }

    @Test fun transportTapFrameRoundtrip() {
        val out = ByteArrayOutputStream()
        Transport.writeFrame(out, Transport.frameTap(Transport.TYPE_TAP1, """{"tag":"tap1"}"""))
        val frame = Transport.readFrame(ByteArrayInputStream(out.toByteArray()))
        assertEquals(Transport.TYPE_TAP1, frame.type)
        assertEquals("""{"tag":"tap1"}""", Transport.tapJson(frame))
    }

    @Test fun transportFileFrameRoundtrip() {
        val out = ByteArrayOutputStream()
        Transport.writeFrame(
            out,
            Transport.frameFile("""{"filename":"a.txt"}""", "ab12", byteArrayOf(1, 2, 3, 4))
        )
        val frame = Transport.readFrame(ByteArrayInputStream(out.toByteArray()))
        assertEquals(Transport.TYPE_FILE, frame.type)
        val parsed = Transport.parseFileFrame(frame)
        assertEquals("""{"filename":"a.txt"}""", parsed.envelopeJson)
        assertEquals("ab12", parsed.manifestHex)
        assertArrayEquals(byteArrayOf(1, 2, 3, 4), parsed.ciphertext)
    }

    @Test fun transportIpFieldCleaningAcceptsPastedIpPort() {
        // Regression: pasting "IP:port" into the IP field produced "IP:port:port" connects.
        assertEquals("192.168.186.5", Transport.cleanIpv4Field("192.168.186.5:45678"))
        assertEquals("192.168.186.5", Transport.cleanIpv4Field(" 192.168.186.5 "))
        assertEquals("192.168.186.5", Transport.cleanIpv4Field("192.168.186.5"))
        assertEquals("192.168.186.5", Transport.cleanIpv4Field("[192.168.186.5]:45678"))
    }

    @Test fun transportBadLengthRejected() {
        val inp = ByteArrayInputStream(byteArrayOf(0xff.toByte(), 0xff.toByte(), 0xff.toByte(), 0xff.toByte(), 1))
        try {
            Transport.readFrame(inp)
            fail("oversized frame must reject")
        } catch (e: Exception) {
            assertTrue(e.message!!.contains("frame length") || e.message!!.contains("invalid"))
        }
    }
}

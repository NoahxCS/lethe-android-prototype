package com.lethe.prototype.android

import java.io.EOFException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException

class TransportError(message: String) : Exception(message)

/**
 * Local-hotspot socket transport (prototype only).
 *
 * Framing: every message is  [u32 BE payloadLength][payload]
 *   payload TAP1/TAP2: [u8 type=1|2][TapMessage JSON utf8]
 *   payload FILE:      [u8 type=3][u32 envJsonLen][env JSON]
 *                      [u32 manifestHexLen][manifest hex utf8][ciphertext bytes]
 * Order TAP1 -> TAP2 -> FILE is enforced by the ceremony code in
 * MainActivity (state machine), which also enforces the session id.
 * No NFC data mode, no Wi-Fi Direct, no internet: plain TCP to the
 * receiver hotspot address typed in by the user.
 */
object Transport {
    const val TYPE_TAP1 = 1
    const val TYPE_TAP2 = 2
    const val TYPE_FILE = 3
    const val MAX_FRAME_BYTES = 16 * 1024 * 1024

    data class Frame(val type: Int, val body: ByteArray)

    fun frameTap(type: Int, json: String): ByteArray {
        val j = json.toByteArray(Charsets.UTF_8)
        return byteArrayOf(type.toByte()) + u32(j.size) + j
    }

    fun frameFile(envelopeJson: String, manifestHex: String, ciphertext: ByteArray): ByteArray {
        val e = envelopeJson.toByteArray(Charsets.UTF_8)
        val m = manifestHex.toByteArray(Charsets.UTF_8)
        return byteArrayOf(TYPE_FILE.toByte()) + u32(e.size) + e + u32(m.size) + m + ciphertext
    }

    data class FileFrame(val envelopeJson: String, val manifestHex: String, val ciphertext: ByteArray)

    fun parseFileFrame(frame: Frame): FileFrame {
        require(frame.type == TYPE_FILE) { "not a FILE frame" }
        // frame.body has the leading type byte stripped by readFrame:
        val b = frame.body
        require(b.size >= 4) { "truncated FILE frame" }
        val envLen = readU32(b, 0)
        require(envLen in 0..b.size - 4) { "bad envelope length in FILE frame" }
        val envJson = String(b, 4, envLen, Charsets.UTF_8)
        var pos = 4 + envLen
        require(b.size - pos >= 4) { "truncated FILE manifest length" }
        val manLen = readU32(b, pos); pos += 4
        require(manLen in 0..b.size - pos) { "bad manifest length in FILE frame" }
        val manifest = String(b, pos, manLen, Charsets.UTF_8); pos += manLen
        return FileFrame(envJson, manifest, b.copyOfRange(pos, b.size))
    }

    /** body here is payload after the leading type byte's frame content. */
    fun tapJson(frame: Frame): String {
        require(frame.type == TYPE_TAP1 || frame.type == TYPE_TAP2) { "not a TAP frame" }
        require(frame.body.size >= 4) { "truncated TAP frame" }
        val len = readU32(frame.body, 0)
        require(len == frame.body.size - 4) { "TAP JSON length mismatch" }
        return String(frame.body, 4, len, Charsets.UTF_8)
    }

    fun u32(v: Int): ByteArray =
        byteArrayOf((v ushr 24).toByte(), (v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte())

    fun readU32(b: ByteArray, off: Int): Int =
        ((b[off].toInt() and 0xff) shl 24) or ((b[off + 1].toInt() and 0xff) shl 16) or
            ((b[off + 2].toInt() and 0xff) shl 8) or (b[off + 3].toInt() and 0xff)

    // ------------------------------------------------------------ socket IO
    fun writeFrame(out: OutputStream, payload: ByteArray) {
        require(payload.size <= MAX_FRAME_BYTES) { "frame too large (${payload.size} bytes)" }
        synchronized(out) {
            out.write(u32(payload.size))
            out.write(payload)
            out.flush()
        }
    }

    fun readFrame(inp: InputStream): Frame {
        val header = readExactly(inp, 4, "frame header")
        val len = readU32(header, 0)
        if (len < 1 || len > MAX_FRAME_BYTES) {
            throw TransportError("invalid frame length $len -- aborting")
        }
        val payload = readExactly(inp, len, "frame body")
        val type = payload[0].toInt() and 0xff
        return Frame(type, payload.copyOfRange(1, payload.size))
    }

    private fun readExactly(inp: InputStream, n: Int, what: String): ByteArray {
        val buf = ByteArray(n)
        var read = 0
        try {
            while (read < n) {
                val r = inp.read(buf, read, n - read)
                if (r < 0) throw EOFException()
                read += r
            }
        } catch (e: EOFException) {
            throw TransportError("connection closed while reading $what -- aborting")
        } catch (e: SocketTimeoutException) {
            throw TransportError("timed out reading $what -- aborting (check both phones are on the same hotspot, clocks within 60s)")
        }
        return buf
    }

    fun connect(host: String, port: Int, timeoutMs: Int = 15000): Socket {
        val s = Socket()
        try {
            s.connect(InetSocketAddress(host, port), timeoutMs)
            s.soTimeout = 120_000
            s.tcpNoDelay = true
            return s
        } catch (e: Exception) {
            try { s.close() } catch (_: Exception) {}
            throw TransportError("could not connect to $host:$port -- is the receiver listening on its hotspot? (${e.message})")
        }
    }

    /**
     * Clean the sender "IP" field: users naturally paste the receiver's
     * displayed `IP:port` address into it. Accept that form (and stray
     * spaces) and keep only the IPv4 host part; the port always comes
     * from the separate port field. (IPv4-only prototype transport.)
     */
    fun cleanIpv4Field(raw: String): String {
        val t = raw.trim()
        val noBrackets = if (t.startsWith("[") && t.contains("]")) t.substring(1, t.indexOf(']')) else t
        return noBrackets.substringBefore(':').trim()
    }

    fun listen(port: Int): ServerSocket {
        val ss = ServerSocket()
        ss.reuseAddress = true
        try {
            ss.bind(InetSocketAddress(port))
            return ss
        } catch (e: Exception) {
            throw TransportError("could not listen on port $port: ${e.message}")
        }
    }
}

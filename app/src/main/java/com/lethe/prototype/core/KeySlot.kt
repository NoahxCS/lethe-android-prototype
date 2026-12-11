package com.lethe.prototype.core

import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder

class AccessError(message: String) : Exception(message)

/** Regular-expression-free helpers for the on-disk slot header (repo HEAD). */
object KeySlotFormat {
    const val MAGIC = 0x4C45544845L // "LETHE"
    const val HEADER_SIZE = 8 + 8 + 8 + 8 + 8 + 4 // magic,Q created views maxViews expires keyLen,I

    fun pack(created: Long, views: Long, maxViews: Long, expiresAt: Long?, key: ByteArray): ByteArray {
        val buf = ByteBuffer.allocate(HEADER_SIZE + key.size).order(ByteOrder.BIG_ENDIAN)
        buf.putLong(MAGIC)
        buf.putLong(created)
        buf.putLong(views)
        buf.putLong(maxViews)
        buf.putLong(expiresAt ?: 0L)
        buf.putInt(key.size)
        buf.put(key)
        return buf.array()
    }

    data class Parsed(val created: Long, val views: Long, val maxViews: Long, val expiresAt: Long?, val key: ByteArray)

    fun parse(blob: ByteArray): Parsed {
        require(blob.size >= HEADER_SIZE) { "key slot corrupted -- refusing to open" }
        val buf = ByteBuffer.wrap(blob).order(ByteOrder.BIG_ENDIAN)
        val magic = buf.long
        if (magic != MAGIC) throw AccessError("key slot corrupted -- refusing to open")
        val created = buf.long
        val views = buf.long
        val maxViews = buf.long
        val expires = buf.long
        val klen = buf.int
        require(klen in 0..blob.size - HEADER_SIZE) { "key slot corrupted -- refusing to open" }
        val key = ByteArray(klen)
        buf.get(key)
        return Parsed(created, views, maxViews, if (expires == 0L) null else expires, key)
    }
}

/**
 * One-view key slot (lethe/erasure.py KeySlot, repo-compatible semantics):
 *  - First try_view() returns a copy of the key and consumes the view.
 *  - Any later try_view() (or an expired one) zeroizes the key bytes,
 *    overwrites and deletes any persisted slot file, and throws
 *    [ACCESS_DENIED] exactly: "Access denied. Cryptographic key has been destroyed."
 * Ciphertext may remain on disk as noise; destroying the key makes it
 * mathematically unrecoverable.
 */
class KeySlot(
    private val path: File?,
    aesKey: ByteArray,
    val maxViews: Int,
    var expiresAt: Long? = null,
    created: Long = System.currentTimeMillis() / 1000,
) {
    init {
        require(aesKey.size == 32) { "AES key must be 32 bytes" }
    }

    private var internalKey: ByteArray = aesKey.copyOf()
    val createdAt: Long = created
    var views: Long = 0
        private set

    init {
        persist()
    }

    /** Secondary constructor used by [load]. */
    private constructor(path: File?, parsed: KeySlotFormat.Parsed) : this(
        path, parsed.key, parsed.maxViews.toInt(), parsed.expiresAt, parsed.created
    ) {
        views = parsed.views
        // this() already persisted once with views=0; rewrite with true views.
        persist()
    }

    val live: Boolean
        get() = internalKey.size == 32 && internalKey.any { it != 0.toByte() }

    val isDestroyed: Boolean get() = !live

    @Synchronized
    fun tryView(nowSec: Long = System.currentTimeMillis() / 1000): ByteArray {
        if (!live) throw AccessError(ACCESS_DENIED)
        val exp = expiresAt
        if (exp != null && nowSec > exp) {
            destroy()
            throw AccessError("policy expired -- $ACCESS_DENIED")
        }
        if (views >= maxViews) {
            destroy()
            throw AccessError(ACCESS_DENIED)
        }
        views++
        persist()
        return internalKey.copyOf()
    }

    @Synchronized
    fun destroy() {
        if (internalKey.isNotEmpty()) internalKey.fill(0)
        val p = path
        if (p != null) {
            try {
                if (p.exists()) {
                    p.writeBytes(ByteArray(64)) // zero-overwrite like the repo, then unlink
                }
            } catch (_: Exception) {
            }
            try {
                if (p.exists()) p.delete()
            } catch (_: Exception) {
            }
        }
        internalKey = ByteArray(0)
    }

    /** For tests/diagnostics: true after [destroy] has zeroized the buffer. */
    internal fun debugKeyIsZeroized(): Boolean =
        internalKey.isEmpty() || internalKey.all { it == 0.toByte() }

    private fun persist() {
        val p = path ?: return
        if (internalKey.isEmpty()) return
        try {
            val blob = KeySlotFormat.pack(createdAt, views, maxViews.toLong(), expiresAt, internalKey)
            val tmp = File(p.parentFile, p.name + ".tmp")
            tmp.writeBytes(blob)
            if (!tmp.renameTo(p)) {
                p.writeBytes(blob)
                tmp.delete()
            }
        } catch (_: Exception) {
            // Persistence is best-effort in the prototype; the in-memory
            // slot above remains authoritative for this session.
        }
    }

    companion object {
        const val ACCESS_DENIED = "Access denied. Cryptographic key has been destroyed."

        fun load(path: File): KeySlot {
            val blob = path.readBytes()
            val parsed = KeySlotFormat.parse(blob)
            return KeySlot(path, parsed)
        }
    }
}

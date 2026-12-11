package com.lethe.prototype.android

import android.nfc.Tag
import android.nfc.tech.MifareUltralight
import com.lethe.prototype.core.Ring
import java.io.IOException

class NtagException(message: String) : Exception(message)

/**
 * NTAG213 raw-page access — the ONLY tag this prototype supports.
 *
 * Hard limits honoured here:
 *  - 144 bytes user memory, pages 4..39 (decimal), 4 bytes per page.
 *  - Ring occupies pages 4..35 (32 pages = 128 bytes). Pages 36..39 are
 *    zeroed on provisioning. Nothing else is ever written.
 *  - Never writes pages 0..3 or 40+, never locks, never formats, no NDEF.
 *    Existing NDEF content in the user area is simply overwritten raw.
 *  - Tap messages (~430-494 bytes) and file data NEVER touch the tag:
 *    they do not fit an NTAG213 and travel over the hotspot socket instead.
 */
object Ntag213 {
    const val FIRST_USER_PAGE = 4
    const val LAST_USER_PAGE = 39
    const val RING_FIRST_PAGE = 4
    const val RING_LAST_PAGE = 35
    const val ZERO_FIRST_PAGE = 36
    const val ZERO_LAST_PAGE = 39

    /** Pure layout: 128-byte ring pack -> 32 four-byte pages (4..35). */
    fun ringToPages(pack: ByteArray): List<ByteArray> {
        require(pack.size == Ring.PACK_SIZE) { "ring pack must be 128 bytes" }
        return (0 until 32).map { pack.copyOfRange(it * 4, it * 4 + 4) }
    }

    /** Pure layout: user-area bytes from page 4 -> ring (first 128 bytes). */
    fun ringFromUserBytes(userBytesFromPage4: ByteArray): Ring {
        require(userBytesFromPage4.size >= Ring.PACK_SIZE) { "truncated tag read" }
        return Ring.unpack(userBytesFromPage4.copyOfRange(0, Ring.PACK_SIZE))
    }

    fun connect(tag: Tag): MifareUltralight {
        val ul = MifareUltralight.get(tag)
            ?: throw NtagException(
                "Tag is not NTAG213 / not MIFARE ULTRALIGHT: this prototype only supports NTAG213 raw pages 4-39."
            )
        try {
            ul.connect()
        } catch (e: IOException) {
            throw NtagException("Could not connect to tag: ${e.message}")
        }
        return ul
    }

    /** Read pages [firstPage..lastPage] inclusive (multiples of 4-page reads). */
    fun readPages(ul: MifareUltralight, firstPage: Int, lastPage: Int): ByteArray {
        require(firstPage in 4..39 && lastPage in 4..39 && firstPage <= lastPage) {
            "page range outside NTAG213 user area (4-39)"
        }
        val out = ArrayList<Byte>()
        var page = firstPage
        while (page <= lastPage) {
            val block: ByteArray = try {
                ul.readPages(page) // returns 4 pages (16 bytes)
            } catch (e: IOException) {
                throw NtagException("Tag read failed at page $page (tag locked, removed, or not NTAG213): ${e.message}")
            }
            val want = minOf(4, lastPage - page + 1)
            for (i in 0 until want * 4) out.add(block[i])
            page += 4
        }
        return out.toByteArray()
    }

    fun readRing(ul: MifareUltralight): Ring {
        val bytes = readPages(ul, RING_FIRST_PAGE, RING_LAST_PAGE)
        return ringFromUserBytes(bytes)
    }

    /**
     * Write the 128-byte ring raw to pages 4..35 and zero pages 36..39.
     * Never locks or formats. Read-back verification is the caller's job
     * (provision flow does it and reports the breakdown).
     */
    fun writeRing(ul: MifareUltralight, pack: ByteArray) {
        val pages = ringToPages(pack)
        pages.forEachIndexed { idx, pageBytes ->
            val pageNo = RING_FIRST_PAGE + idx
            try {
                ul.writePage(pageNo, pageBytes)
            } catch (e: IOException) {
                throw NtagException(
                    "Tag write failed at page $pageNo -- tag may be locked or not writable. " +
                        "Pages 0-3 and 40+ were not touched, and the tag was not locked or formatted."
                )
            }
        }
        for (pageNo in ZERO_FIRST_PAGE..ZERO_LAST_PAGE) {
            try {
                ul.writePage(pageNo, ByteArray(4))
            } catch (e: IOException) {
                throw NtagException("Tag write failed zeroing page $pageNo: ${e.message}")
            }
        }
    }
}

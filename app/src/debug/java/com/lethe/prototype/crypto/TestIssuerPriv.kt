package com.lethe.prototype.crypto

/**
 * DEBUG/TEST BUILD ONLY — throwaway test issuer private seed.
 *
 * TEST KEYS — PROTOTYPE ONLY. This private key exists solely so the two demo
 * phones can provision rings in the ceremony. It is in the debug source set
 * only (release builds compile the null stub in src/release). Never use
 * this key, or rings signed with it, for anything beyond the demo.
 */
object TestIssuerPriv {
    val privHex: String? =
        "0c81c6a32b02b0b0d83d4df454fe2cfd26ff60a2c365c6eb851d7a27e1a6ab86"
}

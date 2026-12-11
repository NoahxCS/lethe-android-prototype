package com.lethe.prototype.crypto

/**
 * Pinned TEST issuer public key (trust anchor for ring verification).
 *
 * This is a throwaway keypair generated for this prototype only:
 *   seed = SHA256("LETHE test issuer prototype only - do not use in production")
 * The matching 32-byte private seed is embedded ONLY in the debug source
 * set (src/debug/.../TestIssuerPriv.kt) so the demo can provision rings.
 * It is NOT production-safe and must never be presented as such.
 * Both prototype phones use this same published value as issuer.pub.
 * Regenerating it would invalidate every ring provisioned with it.
 */
object Issuer {
    val TEST_PUB: ByteArray =
        "6651e8ab41efabd436693457c08334e4cb0caa4b216ba5dc36c7bd6336c899a5".hexToBytes()
}

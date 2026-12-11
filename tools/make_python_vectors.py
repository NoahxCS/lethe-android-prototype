"""Generate Python TapMessage + PCCP policy fixtures from the REFERENCE repo.

Uses lethe/tap.py TapMessage/sign_message and lethe/policy.py seal_package
(canon + signatures) with fixed test identities, so the Kotlin tests prove
byte-level repo compatibility of both canons — not just key derivation.

The ring in the Tap fixture is signed with the same throwaway test issuer
seed pinned in the Kotlin app (Issuer.TEST_PUB), constructed manually via
lethe.ring.Ring so the reference repo's own issuer files are untouched
(no provision_ring() call, no issuer.pub/issuer.key writes).

Command used (Windows, from lethe-android-prototype/):
    python tools/make_python_vectors.py --repo ../reference-T0
"""
import argparse
import hashlib
import json
import os
import sys

ALPHA_SEED = bytes.fromhex(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")  # RFC8032 test seed, fixture only
TEST_ISSUER_SEED = hashlib.sha256(
    b"LETHE test issuer prototype only - do not use in production").digest()
CIPHERTEXT = bytes(range(1, 65))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=os.path.join("..", "reference-T0"))
    ap.add_argument("--out", default=os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..",
        "app", "src", "test", "resources", "python_vectors.json"))
    args = ap.parse_args()
    sys.path.insert(0, os.path.abspath(args.repo))

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from lethe.identity import DeviceIdentity
    from lethe.ring import Ring
    from lethe.tap import sign_message
    from lethe.policy import Policy, seal_package

    alpha = DeviceIdentity("officer-alpha")
    alpha._priv = Ed25519PrivateKey.from_private_bytes(ALPHA_SEED)

    owner_id = bytes.fromhex("101112131415161718191a1b1c1d1e1f")
    recovery_hash = hashlib.sha256(b"alpha-code").digest()[:16]
    issuer = Ed25519PrivateKey.from_private_bytes(TEST_ISSUER_SEED)
    signature = issuer.sign(owner_id + alpha.public + recovery_hash)
    ring = Ring(owner_id, alpha.public, recovery_hash, signature)

    meta = {
        "receiver": "officer-bravo",
        "sender": "officer-alpha",
        "session": "00112233445566778899aabbccddeeff",
        "ts": 1700000000,
        "trust_score": 1.0,
    }
    msg = sign_message(
        "tap1", "officer-alpha", alpha, ring,
        bytes([2] * 32), bytes([3] * 16), bytes([4] * 32), meta,
    )

    env = seal_package(
        "brief.txt",
        Policy(max_views=1, expires_at=None, recipient="officer-bravo",
               destruction="cryptographic_erasure", note="one view, then ash"),
        CIPHERTEXT, alpha.raw_priv(),
    )

    vector = {
        "description": "Python repo fixtures (tap.canon + policy.canon signatures). Test-only keys.",
        "tap": {"to_dict": msg.to_dict(), "canon_hex": msg.canon().hex()},
        "policy": {
            "envelope": env.to_dict(),
            "canon_hex": env.canon().hex(),
            "ciphertext_hex": CIPHERTEXT.hex(),
        },
    }
    out = os.path.abspath(args.out)
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w") as f:
        json.dump(vector, f, indent=2)
        f.write("\n")
    print(f"wrote {out}")
    print("tap canon sha256:", hashlib.sha256(msg.canon()).hexdigest())
    print("policy canon sha256:", hashlib.sha256(env.canon()).hexdigest())


if __name__ == "__main__":
    main()

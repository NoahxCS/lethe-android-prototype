"""Generate the fixed Python interop test vector for the Kotlin unit tests.

Uses the REFERENCE repo modules (lethe/keys.py derive_aes_keys +
shared_x25519, lethe/transfer.py Transfer) so the Kotlin side must derive
the identical session key and decrypt a Python-produced AES-GCM frame.

Fixed secrets below are TEST FIXTURE material only (they are committed in
interop_vector.json). Never reuse them outside tests.

Exact command used to generate the committed fixture (Windows, from the
lethe-android-prototype directory, with the reference repo cloned beside it
as ../reference-T0):

    python tools/make_interop_vector.py --repo ../reference-T0

On POSIX the same command works with forward slashes.
"""
import argparse
import hashlib
import json
import os
import sys

# Fixed test-fixture secrets (deterministic derivations, labelled as such).
SENDER_EPH_PRIV = hashlib.sha256(b"LETHE interop fixture sender ephemeral").digest()
RECEIVER_EPH_PRIV = hashlib.sha256(b"LETHE interop fixture receiver ephemeral").digest()
SESSION_ID = bytes.fromhex("00112233445566778899aabbccddeeff")
PLAINTEXT = b"LETHE interop plaintext: derived independently, never transmitted.\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=os.path.join("..", "reference-T0"),
                    help="path to a Project_LETHE(_T0) clone providing lethe/keys.py + lethe/transfer.py")
    ap.add_argument("--out", default=os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..",
        "app", "src", "test", "resources", "interop_vector.json"))
    args = ap.parse_args()

    sys.path.insert(0, os.path.abspath(args.repo))
    from lethe.keys import derive_aes_keys, shared_x25519  # noqa: E402
    from lethe.transfer import Transfer  # noqa: E402
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey  # noqa: E402

    sender = X25519PrivateKey.from_private_bytes(SENDER_EPH_PRIV)
    receiver = X25519PrivateKey.from_private_bytes(RECEIVER_EPH_PRIV)
    sender_pub = sender.public_key().public_bytes_raw()
    receiver_pub = receiver.public_key().public_bytes_raw()

    shared_sender = shared_x25519(sender, receiver_pub)
    shared_receiver = shared_x25519(receiver, sender_pub)
    assert shared_sender == shared_receiver, "ECDH mismatch in generator"

    aes_key = derive_aes_keys(shared_sender, SESSION_ID)
    frame = Transfer(aes_key).seal(PLAINTEXT)  # nonce(12)||len(4 BE)||ct+tag

    vector = {
        "description": "Fixed Python interop fixture: repo lethe.keys.derive_aes_keys + lethe.transfer.Transfer.seal. Test-only secrets.",
        "sender_eph_priv_hex": SENDER_EPH_PRIV.hex(),
        "receiver_eph_priv_hex": RECEIVER_EPH_PRIV.hex(),
        "sender_eph_pub_hex": sender_pub.hex(),
        "receiver_eph_pub_hex": receiver_pub.hex(),
        "shared_secret_hex": shared_sender.hex(),
        "session_id_hex": SESSION_ID.hex(),
        "aes_key_hex": aes_key.hex(),
        "plaintext_hex": PLAINTEXT.hex(),
        "frame_hex": frame.hex(),
        "manifest_sha256_hex": hashlib.sha256(frame).hexdigest(),
    }
    out = os.path.abspath(args.out)
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w") as f:
        json.dump(vector, f, indent=2)
        f.write("\n")
    print(f"wrote {out}")
    print(f"aes_key={aes_key.hex()}")
    print(f"frame_sha256={hashlib.sha256(frame).hexdigest()}")


if __name__ == "__main__":
    main()

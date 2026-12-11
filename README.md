# LETHE Android Prototype — two-phone demo (single-tag & symmetric two-tag modes)

> **Prototype demo only. No security claims beyond the demo.**
> Package: `com.lethe.prototype` · Kotlin + AndroidX · minSdk 31 (Android 12) · target/compile SDK 34
> Same debug APK runs on both phones. Reference repo (read as spec, **not modified**):
> `The-Peacemaker/Project_LETHE` / fork `NoahxCS/Project_LETHE_T0`.

## What this is, honestly

Two Android phones, **one NTAG213 per physical ring** (one tag total in the single-tag demo;
two tags in symmetric mode), no internet/cloud/server.

- **Phone A (“Sender”)** owns a physical ring: its 128-byte ring lives on its NTAG213
  (the only tag in the single-tag demo).
  At ceremony start Phone A taps that tag, reads raw pages 4–35, verifies the issuer
  signature, and only then may act as sender. Absent/invalid tag ⇒ fail closed, no virtual fallback for A.
- **Phone B (“Receiver”)** defaults to a **VIRTUAL RING (no physical tag)** in the single-tag
  demo — the same 128-byte pack, generated and stored in software, labelled virtual in the UI.
  With a second tag, Phone B instead uses **PHYSICAL mode**: provision via Section 1A on B,
  select PHYSICAL in Section 4, and tap B's tag at ceremony start — fail-closed, symmetric
  with the sender (the freshly tapped ring is authoritative for Tap2).
- **Each tag carries ONLY its owner's 128-byte ring** (one tag = Phone A's in the single-tag
  demo). It never carries Tap1, Tap2, or file data: Tap messages are ~430–494 bytes and do
  not fit a 144-byte NTAG213. Phone NFC has no Beam/phone-to-phone data mode and this app
  does not attempt it or HCE.
  The honest demo line, also shown in-app: *a tap anchors that phone's identity; the hotspot
  socket carries signed trust messages (Tap1/Tap2) and ciphertext; the session key is never sent.*
- Physical/virtual is a property of a ring record (`RingKind` + receiver mode selector),
  not hard-coded per role: either phone can provision a physical ring (Section 1A) and the
  receiver chooses PHYSICAL (tapped tag required) or VIRTUAL (software) in Section 4.

## Crypto (repo-compatible, mapped to reference modules)

| Reference | Android implementation |
|---|---|
| `lethe/identity.py` Ed25519 | `crypto/Identity.kt` (`Signer`): tries AndroidKeyStore Ed25519 (API 33+, self-validated by sign+verify round-trip) and falls back to a pure-Kotlin Ed25519 seed in app-private storage with a visible **“software key, demo only”** warning. Only the 32-byte public key leaves the device. |
| `lethe/ring.py` 128 B `>16s32s16s64s` | `core/Ring.kt`: `owner_id(16 random) ‖ device_pub(32) ‖ recovery_hash(16) ‖ issuer_signature(64)`; `recovery_hash = SHA256(recovery_code_utf8)[:16]`; issuer signs `owner‖pub‖recovery_hash`. |
| `lethe/tap.py` `TapMessage.canon()` | `core/TapMessage.kt`: `tag ‖ sender_id ‖ ring.pack ‖ eph_pub ‖ nonce ‖ challenge ‖ json.dumps(meta, sort_keys=True)` (Python default separators `", "`, `": "`, keys `receiver, sender, session, trust_score, ts`, `trust_score` rendered `1.0`) `[‖ response]`. |
| `lethe/handshake.py` | `core/Handshake.kt`: issuer seal + tap signature + 60 s freshness (stale ⇒ clock-skew warning) + replay nonce memory (128) + trust gate 0.7 (admission only); Tap2 checks session/addressee/challenge, answer verifies against receiver ring `device_pub`. |
| `lethe/keys.py` | `crypto/X25519.kt` (RFC 7748; rejects non-32-byte/all-zero peers and all-zero shared secrets, incl. low-order points) → `crypto/Hkdf.kt` HKDF-SHA256 by hand (RFC 5869), salt = session-id bytes, info = ASCII `LETHE:AES256-GCM:v1`, 32-byte AES key. |
| `lethe/transfer.py` | `core/Transfer.kt`: AES-256-GCM, one session key, 64 KiB chunks, frame `nonce(12 random) ‖ length(4 BE) ‖ ciphertext+tag(16)`; SHA-256 manifest over ciphertext checked **before** decrypt; any chunk tag failure rejects the whole file. |
| `lethe/policy.py` PCCP | `core/Policy.kt`: repo JSON `{filename, policy{max_views=1, expires_at=null, recipient, destruction="cryptographic_erasure", note}, sender_pub, integrity_hash="sha256:<hex ct>", signature="ed25519:<hex>"}` signed over repo canon (sorted keys, separators `(",", ":")`). Receiver re-verifies signature, `recipient == receiver device name`, expiry, integrity, and that `sender_pub` equals the Tap1 ring pubkey. |
| `lethe/erasure.py` | `core/KeySlot.kt`: first view returns the key and consumes it; any later view attempt zeroizes the key bytes, overwrites+deletes the persisted slot, and shows exactly `Access denied. Cryptographic key has been destroyed.` Ciphertext may remain in private storage as noise; plaintext is shown only in-app from memory, never written to shared storage. |

Both sides show the session-key fingerprint (first 6 key bytes, hex) so the demo can
visually confirm the independently derived keys match. The key itself is never transmitted.

### Test issuer — TEST KEYS — PROTOTYPE ONLY

- Pinned issuer **public** key (both phones, embedded): `6651e8ab41efabd436693457c08334e4cb0caa4b216ba5dc36c7bd6336c899a5`
  (hex). It is the public half of a throwaway keypair whose seed is
  `SHA256("LETHE test issuer prototype only - do not use in production")`.
- The matching private seed is embedded **only in the debug source set**
  (`app/src/debug/java/com/lethe/prototype/crypto/TestIssuerPriv.kt`); release builds compile a
  null stub (`src/release/...`) and cannot provision. A permanent red
  **“TEST KEYS — PROTOTYPE ONLY”** banner is shown in-app in this build.
  This key is **not production-safe**. Both phones must run the same build/issuer.pub;
  a ring that fails verification is reported as possibly signed by a different issuer.
- Note on the reference repo’s fresh-clone self-test (committed `issuer.pub` without
  `issuer.key`): that workaround (delete `lethe/issuer.pub` before first run / run twice)
  belongs to the Python reference and was **not** “fixed” — the reference repo is untouched.
  The Python fixture generators here avoid the reference issuer files entirely
  (see Interop below).

## Transport

Receiver opens a TCP listener on its hotspot (default port **45678**); sender joins the
hotspot and connects to the manually entered address — **IP only** in the IP field (no
`:port` suffix; a pasted `IP:port` is cleaned automatically) with the port in its own
field (shown on the receiver screen; no QR).
Length-prefixed frames `[u32 BE len][payload]` in enforced order:

1. `TAP1` — `u8 type=1 ‖ u32 jsonLen ‖ TapMessage JSON` (base64 fields mirroring repo `to_dict`)
2. `TAP2` — same shape, `type=2`
3. `FILE` — `type=3 ‖ u32 envLen ‖ envelope JSON ‖ u32 manifestHexLen ‖ manifest hex ‖ ciphertext`

Out-of-order or cross-session frames abort the ceremony. Max frame 16 MiB (prototype).

## Build

Requirements: JDK 17+, Android SDK platform 34 + build-tools 34 (minSdk 31 phones need Android 12+).
Point the SDK at the build with `ANDROID_HOME`/`ANDROID_SDK_ROOT` or a `local.properties`
containing `sdk.dir=<path>` (not committed).

```powershell
cd lethe-android-prototype
.\gradlew.bat assembleDebug
.\gradlew.bat testDebugUnitTest
# APK: app\build\outputs\apk\debug\app-debug.apk
```

On POSIX use `./gradlew assembleDebug`. `gradle/wrapper/gradle-wrapper.properties` pins
Gradle 8.9 with a 120 s network timeout and `validateDistributionUrl=false` (this dev
machine's Java HTTPS HEAD request to services.gradle.org timed out; downloads themselves
work normally — the generated wrapper scripts/jar are committed and standard).

## Install (sideload, same APK on both phones)

Easiest: download `app-debug.apk` from the GitHub release (current symmetric build:
[v0.2-symmetric](https://github.com/NoahxCS/lethe-android-prototype/releases/tag/v0.2-symmetric),
SHA-256 `41e4cdcb1edef3674de0d1ff5d84ace0aad65a7d83d14406de3ba7cfa677e942`) — no build needed.
To build it yourself, follow the Build section above.

1. Copy `app-debug.apk` to each phone; allow “install via unknown apps” for the file
   browser/installer used. Or `adb install -r app-debug.apk`. Installing a newer build
   from this same debug signer over an existing install preserves each phone’s
   identity/rings.
2. Both phones must be Android 12 / API 31+ for this build. If a phone already has a
   differently-signed `com.lethe.prototype` build, uninstall it first (debug signing keys
   differ per machine) — do not silently swap APKs mid-demo; identities/rings are per-install.
3. Phone A needs NFC (tag tap). Phone B needs NFC only in PHYSICAL receiver mode (second tag); its default virtual ring needs no tag.
   Keep both phones’ clocks accurate (Tap freshness window is 60 s).

## Two-phone demo script

0. **Both phones:** install APK, open app. Confirm the red TEST KEYS banner. Section 0 shows
   this phone’s Ed25519 public key and key storage (Keystore or “software key, demo only” warning).
1. **Phone A — provision physical ring:** set device name `officer-alpha` → *Save device name*.
   Set/confirm a recovery code (section 1A; demo default `lethe-demo-recovery-change-me` is
   prefilled — type your own demo code), tap *Provision physical ring → then tap tag*, then tap
   the NTAG213 to the phone NFC area and hold still. The app writes **raw pages 4–35**, zeroes
   **pages 36–39**, reads back and verifies, and shows owner_id / device_pub (short) /
   recovery_hash / issuer VALID. The tag was never locked/formatted; any pre-existing NDEF test
   data in the user area is overwritten raw — this is expected. Errors like “not NTAG213 /
   not writable / locked” are shown in plain text (see Limitations).
2. **Either phone — verify:** *Tap tag to verify ring*, tap the tag, expect `VALID` + breakdown.
3. **Phone B — receiver ring.** Set device name `officer-bravo` → *Save device name*, then pick ONE mode:
   - **Single-tag demo (VIRTUAL, default):** *Generate VIRTUAL ring (receiver)* in Section 2
     (this selects VIRTUAL mode in Section 4). Confirm the “VIRTUAL RING (no physical tag)”
     label, breakdown, and recipient name `officer-bravo`. Phone B needs no tag.
   - **Two-tag symmetric demo (PHYSICAL):** on Phone B use **Section 1A** (not Section 2) to
     provision B's own NTAG213 with B's recovery code and identity — success auto-selects
     PHYSICAL mode in Section 4. Then in Section 4 keep **PHYSICAL ring (tap required)**
     selected and press *Tap tag to anchor receiver identity*; tap Tag 2 and wait for
     “PHYSICAL ring tapped + VALID” + identity match. Starting the listening ceremony is
     fail-closed until that tap succeeds — there is no fallback to the stored copy in
     PHYSICAL mode. (Switch the Section 4 selector to VIRTUAL only if you intend to use the
     software ring instead.)
4. **Hotspot:** turn on Phone B’s hotspot. On Phone B, section 4 shows hotspot IP candidates;
   pick the hotspot address (commonly `192.168.x.x`) — on Phone A enter the **IP only** (no
   `:port` suffix; pasted `IP:port` is also cleaned) with port `45678` in its own field.
   On Phone A, join B’s hotspot Wi-Fi (accept “no internet” if prompted). Phone B: *Start listening*.
5. **Phone A — ceremony:** *Tap tag to anchor sender identity* (must show VALID + identity match;
   otherwise the ceremony stays blocked). *Pick text file* (SAF) a small `.txt`.
   Receiver name `officer-bravo`, receiver IP = B’s hotspot IP **only** (no `:port`), port `45678` in the port field. *Start sender ceremony*.
   Log shows Tap1 sent (over socket — explicitly **not** NFC), Tap2 verification PASS lines,
   derived-key fingerprint, policy signed, FILE sent.
6. **Compare fingerprints:** sender and receiver fingerprint fields/logs must match
   (first 6 bytes of the key, 12 hex chars). They derived the same key independently; it was never sent.
7. **Phone B — one view:** after “File received & verified”, press *View file once (View 1)*.
   The text is displayed in-app once. Then press *Try view again*: the key slot destroys the
   key and the screen shows exactly:
   `Access denied. Cryptographic key has been destroyed.`
   (Ciphertext remains in private storage as noise.)
8. **Logs/screenshots:** both phones have a timestamped PASS/FAIL step log; *Export log as text*
   (SAF) or *Copy log to clipboard*. No logcat needed for screenshots.

## Troubleshooting

- **`could not connect to 192.168.x.x:45678:45678`** — the sender IP field contained
  `IP:port` and the app appended the port again. Enter the **IP only** in the IP field and
  the port, alone, in the port field. (Current builds also clean a pasted `IP:port` suffix
  automatically and log that they did.)
- **Still cannot connect (single port in the error)** — confirm Phone B is actively
  *Listening*, Phone A is joined to B's hotspot (accept “no internet”), and the IP is B's
  hotspot/gateway address (Phone A's Wi-Fi details for B's network show B as Gateway);
  ignore B candidates from cellular/VPN interfaces in other subnets.
- **“Tap is stale” / clock-skew warning** — enable automatic date/time on both phones and
  restart the ceremony; Tap freshness window is 60 s.
- **Wrong recipient / policy refused** — names must match exactly: B's saved device name,
  A's receiver-name field, and the policy recipient are all the receiver's name
  (demo: `officer-bravo`).
- **Sender or PHYSICAL-mode receiver ceremony blocked at tap step** — Section 1B verification
  does not satisfy the ceremony tap. Use Section 3 (sender) / Section 4 PHYSICAL
  (receiver) tap buttons, hold the correct phone's own tag still, and wait for VALID +
  identity match. In VIRTUAL receiver mode no tap is needed.
- **“Not NTAG213 / not writable / locked”** — use a genuine NTAG213 (MIFARE ULTRALIGHT
  tech), NFC on, thin/no case, tag flat on the NFC area. Never lock or format the tag.
- **Install fails with a signature error** — the APK on that phone was signed by a
  different debug key (e.g. built on another machine). Uninstall the old build first
  (identities/rings are per-install and will be re-provisioned), then install one
  consistent APK on both phones.

## Interop test (Python repo → Kotlin)

Fixture `app/src/test/resources/interop_vector.json` was generated with the **reference repo**
(`lethe/keys.py` `shared_x25519`/`derive_aes_keys` + `lethe/transfer.py` `Transfer.seal`),
fixed test-only ephemeral secrets, session id `00112233445566778899aabbccddeeff`:

- shared secret: `921b7b0b4871d18d00ec6efd45835d3a5cfd1860891f3e74a5ecffc87ec78152`
- AES-256 key (repo HKDF): `75b17f910d0022b2e1d018b35b215666cbf11bd031f7aac1fb461ecd76a897f6`
- frame SHA-256: `91182d7058354b3a6dcac11adf847b7f56e139723e9a7867dcabd8c26dddea0d`

Exact command used (Windows, from `lethe-android-prototype/`, reference cloned beside it):

```powershell
python tools/make_interop_vector.py --repo ..\reference-T0
```

`HandshakeAndInteropTest.pythonInteropVectorDerivesSameKeyAndDecrypts` proves Kotlin derives
the identical key from both sides and decrypts the Python AES-GCM frame.
A second fixture, `python_vectors.json` (`python tools/make_python_vectors.py --repo ..\reference-T0`),
contains repo-signed TapMessage + PCCP envelope canons; Kotlin verifies both signatures and
reproduces both canon byte strings exactly.

## Tests

```powershell
.\gradlew.bat testDebugUnitTest
```

40 JVM unit tests: HKDF RFC 5869 cases 1-3; Ed25519 RFC 8032 vectors + tamper rejection;
X25519 RFC 7748 DH + single vector + all-zero/low-order peer rejection; ring pack/unpack
round-trip + tampered owner/pub/recovery/signature rejection; Tap canon (exact Python JSON)
sign/verify/JSON round-trip incl. Tap2 response; transfer multi-chunk/empty round-trip +
manifest-before-decrypt + tag failure rejects whole file; policy seal/verify/round-trip +
tampered/wrong-recipient/expired/integrity rejection; KeySlot first-view/second-view-destroyed
(exact denied line, persisted slot deleted)/expiry/persist-load; handshake end-to-end key match,
replay/stale/clock-skew, wrong session/challenge, tampered Tap1/answer, rogue-issuer ring;
NTAG213 page layout (pages 4-35, zero 36-39 constants); receiver ring chooser (PHYSICAL requires tapped ring, VIRTUAL uses stored — symmetric fail-closed); transport frame round-trips + bad length + IP-field cleaning (pasted `IP:port` accepted);
Python interop key+chunk and Python Tap/Policy vectors.

## Tag-size limitation (why taps anchor identity only)

NTAG213 user memory is 144 bytes (pages 4–39). The ring pack needs 128 bytes (pages 4–35),
leaving 16 bytes. A Tap message alone is ~430–494 bytes and a file is larger — neither can
ever live on this tag, and phone-to-phone NFC data mode does not exist on Android phones
(no Android Beam). Hence: a tag = its owner's identity anchor only; signed trust messages and
ciphertext ride the hotspot socket; the session key is derived on both phones and never sent.
`Ntag213.kt` hard-codes the guard rails: reads/writes only inside pages 4–39, writes only
4–39 (ring 4–35, zeroed 36–39), never pages 0–3/40+, never locks, never formats, raw pages
only (no NDEF). The receiving phone's virtual ring is the deliberate prototype substitute
in the single-tag demo; with a second tag the receiver uses symmetric PHYSICAL mode
(Section 1A provisioning on B + Section 4 tap gate). Note the symmetric PHYSICAL receiver
tap is implemented and unit-tested at the chooser level, but was not hardware-tested with
a second tag in the session that built this version.

## What was NOT implemented

- NDEF ring (raw pages only, by design), Android Beam / phone-to-phone NFC data, HCE.
- Wi-Fi Direct (hotspot TCP only), QR pairing for IP:port (manual entry only).
- Hardware-tested second-tag run (symmetric PHYSICAL receiver mode is implemented; only one tag was available during development).
- Production key protection: no StrongBox/biometric gating, no production issuer/HSM.
  Identity uses AndroidKeyStore **where supported and self-validated**, else a clearly
  labelled software seed (demo only). The test issuer private key exists only in this
  debug build’s debug source set.
- Streaming/large files (files are held in memory; 16 MiB frame cap; text-file demo),
  background/foreground-service listening, multi-file sessions, per-chunk ratchet (repo also
  designs but does not enable it), account/cloud sync of any kind.
- Pure-Kotlin BigInteger Ed25519/X25519 are used for cross-version determinism
  (platform Ed25519/X25519 availability varies across API 31+ devices); they are slower
  than native code — expect brief pauses during verification on slower phones.

## File map

```
app/src/main/java/com/lethe/prototype/
  MainActivity.kt            single-activity UI: provision/verify/virtual/sender/receiver(PHYSICAL tap gate)/log/help
  crypto/Ed25519.kt          pure-Kotlin RFC 8032        crypto/X25519.kt  RFC 7748 ladder
  crypto/Hkdf.kt             RFC 5869 by hand            crypto/MiniJson.kt Python-exact JSON
  crypto/Identity.kt         Signer (software)           crypto/Issuer.kt   pinned test issuer pub
  android/IdentityStore.kt   Keystore-try + software fallback, fail-closed reload
  android/Ntag213.kt         raw pages 4-35 (+ zero 36-39), never lock/format/other pages
  android/Transport.kt       hotspot TCP length-prefixed TAP1/TAP2/FILE frames
  core/Ring.kt               128-byte pack + provision + verify + ReceiverRingChooser (symmetric gate)
  core/TapMessage.kt         repo canon + JSON/base64 wire shape
  core/Handshake.kt          audit (issuer/sig/freshness/replay/trust) + Tap2 checks + derive
  core/Transfer.kt           AES-256-GCM 64 KiB frames + manifest-first open
  core/Policy.kt             PCCP seal/verify/enforce
  core/KeySlot.kt            one-view slot + cryptographic erasure (exact denied line)
app/src/debug/.../TestIssuerPriv.kt    TEST issuer seed (debug only)   src/release/... = null stub
app/src/test/...                       40 JVM tests + interop fixtures (src/test/resources)
tools/make_interop_vector.py           Python repo key/frame fixture generator
tools/make_python_vectors.py           Python repo Tap/Policy canon fixture generator
```

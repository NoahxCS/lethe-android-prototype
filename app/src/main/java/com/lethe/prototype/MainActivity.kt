package com.lethe.prototype

import android.app.PendingIntent
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.nfc.NfcAdapter
import android.nfc.Tag
import android.nfc.tech.MifareUltralight
import android.os.Build
import android.os.Bundle
import android.provider.OpenableColumns
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.RadioButton
import android.widget.RadioGroup
import android.widget.ScrollView
import android.widget.TextView
import androidx.activity.ComponentActivity
import androidx.activity.result.contract.ActivityResultContracts
import com.lethe.prototype.android.IdentityStore
import com.lethe.prototype.android.Ntag213
import com.lethe.prototype.android.NtagException
import com.lethe.prototype.android.Transport
import com.lethe.prototype.core.*
import com.lethe.prototype.crypto.*
import java.io.File
import java.net.Inet4Address
import java.net.NetworkInterface
import java.net.ServerSocket
import java.net.Socket
import java.security.SecureRandom
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * LETHE Android prototype — single activity, sections for every demo step.
 *
 * Honest demo line (also in the in-app help below): a physical tap only
 * anchors that phone's identity by reading its 128-byte ring from its
 * NTAG213 at ceremony start — symmetrically for sender (always physical)
 * and for a receiver in PHYSICAL mode. Tap1/Tap2/file NEVER cross NFC —
 * they are ~430-494 byte signed messages and ciphertext over the local
 * hotspot socket. A tag carries ONLY its owner's ring, never Tap1, Tap2
 * or file data. The session key is derived independently on both phones
 * and never sent.
 */
class MainActivity : ComponentActivity() {

    private enum class NfcAction { PROVISION_WRITE, VERIFY_READ, SENDER_TAP, RECEIVER_TAP }

    // ------------------------------------------------------------- UI fields
    private lateinit var logView: TextView
    private lateinit var identityStatus: TextView
    private lateinit var deviceNameInput: EditText
    private lateinit var recipientStatus: TextView
    private lateinit var recoveryInput: EditText
    private lateinit var provisionStatus: TextView
    private lateinit var verifyStatus: TextView
    private lateinit var virtualStatus: TextView
    private lateinit var senderRingStatus: TextView
    private lateinit var senderFileStatus: TextView
    private lateinit var senderReceiverNameInput: EditText
    private lateinit var senderIpInput: EditText
    private lateinit var senderPortInput: EditText
    private lateinit var senderStatus: TextView
    private lateinit var senderFingerprint: TextView
    private lateinit var receiverPortInput: EditText
    private lateinit var receiverTapStatus: TextView
    private lateinit var physicalModeRadio: RadioButton
    private lateinit var virtualModeRadio: RadioButton
    private lateinit var receiverIpStatus: TextView
    private lateinit var receiverStatus: TextView
    private lateinit var receiverFingerprint: TextView
    private lateinit var fileContentView: TextView
    private lateinit var deniedView: TextView
    private lateinit var senderStartBtn: Button
    private lateinit var receiverStartBtn: Button
    private lateinit var viewOnceBtn: Button
    private lateinit var viewAgainBtn: Button

    // ------------------------------------------------------------- state
    private var identity: IdentityStore.Loaded? = null
    private var identityError: String? = null
    private var tappedSenderRing: Ring? = null
    private var tappedReceiverRing: Ring? = null
    private var pendingProvisionRing: Ring? = null
    @Volatile private var pendingAction: NfcAction? = null

    private var senderFileBytes: ByteArray? = null
    private var senderFileName: String = "file.txt"

    private val senderNonces = Handshake.NonceMemory()
    private val receiverNonces = Handshake.NonceMemory()

    @Volatile private var receiverServer: ServerSocket? = null
    @Volatile private var receiverSocket: Socket? = null
    @Volatile private var receiverStopRequested = false

    private var receivedCiphertext: ByteArray? = null
    private var receivedEnvelope: SignedEnvelope? = null
    private var receivedManifest: String? = null
    private var receiverSlot: KeySlot? = null
    private var plaintextShown = false

    private val logLines = ArrayList<String>()
    private val timeFmt = SimpleDateFormat("HH:mm:ss.SSS", Locale.US)

    private val prefs by lazy { getSharedPreferences("lethe_prototype", Context.MODE_PRIVATE) }

    private val pickFileLauncher =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            if (uri == null) return@registerForActivityResult
            try {
                var name = "file.txt"
                contentResolver.query(uri, null, null, null, null)?.use { c ->
                    val idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (idx >= 0 && c.moveToFirst()) c.getString(idx)?.let { name = it }
                }
                val bytes = contentResolver.openInputStream(uri)?.readBytes()
                    ?: throw IllegalStateException("could not read picked file")
                if (bytes.size > Transport.MAX_FRAME_BYTES) {
                    throw IllegalStateException("file too large for prototype (${bytes.size} bytes, max ${Transport.MAX_FRAME_BYTES})")
                }
                senderFileBytes = bytes
                senderFileName = name
                senderFileStatus.text = "Picked: $name (${bytes.size} bytes)"
                log("Picked text file $name (${bytes.size} bytes) via SAF")
            } catch (e: Exception) {
                senderFileStatus.text = "File pick failed: ${e.message}"
                logFail("file pick", e.message ?: "failed")
            }
        }

    private val exportLogLauncher =
        registerForActivityResult(ActivityResultContracts.CreateDocument("text/plain")) { uri ->
            if (uri == null) return@registerForActivityResult
            try {
                contentResolver.openOutputStream(uri)?.use { it.write(logText().toByteArray(Charsets.UTF_8)) }
                log("Log exported")
            } catch (e: Exception) {
                logFail("log export", e.message ?: "failed")
            }
        }

    private var nfcAdapter: NfcAdapter? = null
    private var nfcPendingIntent: PendingIntent? = null

    // ------------------------------------------------------------- lifecycle
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(buildUi())
        nfcAdapter = NfcAdapter.getDefaultAdapter(this)
        loadIdentity()
        refreshStoredRingLabels()
        restoreReceivedIfPresent()
        updateReceiverIpLabel()
        log("LETHE prototype started (package com.lethe.prototype)")
        if (BuildConfig.DEBUG || TestIssuerPriv.privHex != null) {
            log("TEST KEYS — PROTOTYPE ONLY: throwaway test issuer in this debug build")
        }
        identity?.warning?.let { log("WARNING: $it") }
    }

    override fun onResume() {
        super.onResume()
        val adapter = nfcAdapter
        if (adapter != null && adapter.isEnabled) {
            val intent = Intent(this, javaClass).apply { addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP) }
            val pi = PendingIntent.getActivity(
                this, 0, intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE
            )
            nfcPendingIntent = pi
            val techLists = arrayOf(arrayOf(MifareUltralight::class.java.name))
            try {
                adapter.enableForegroundDispatch(this, pi, null, techLists)
            } catch (e: Exception) {
                logFail("NFC foreground dispatch", e.message ?: "failed")
            }
        }
    }

    override fun onPause() {
        try { nfcAdapter?.disableForegroundDispatch(this) } catch (_: Exception) {}
        super.onPause()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        val tag: Tag? = if (Build.VERSION.SDK_INT >= 33) {
            intent.getParcelableExtra(NfcAdapter.EXTRA_TAG, Tag::class.java)
        } else {
            @Suppress("DEPRECATION") intent.getParcelableExtra(NfcAdapter.EXTRA_TAG)
        }
        val action = pendingAction
        if (tag == null || action == null) {
            log("NFC tag event ignored (no pending tap action)")
            return
        }
        pendingAction = null
        Thread { handleNfcTag(tag, action) }.start()
    }

    // ------------------------------------------------------------- helpers
    private fun dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()

    private fun label(text: String, size: Float = 14f, bold: Boolean = false, color: Int = Color.BLACK): TextView {
        val t = TextView(this)
        t.text = text
        t.textSize = size
        t.setTextColor(color)
        if (bold) t.setTypeface(t.typeface, Typeface.BOLD)
        t.setPadding(0, dp(2), 0, dp(2))
        return t
    }

    private fun button(text: String, click: () -> Unit): Button {
        val b = Button(this)
        b.text = text
        b.isAllCaps = false
        b.setOnClickListener { click() }
        b.setPadding(dp(8), dp(6), dp(8), dp(6))
        val lp = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT)
        lp.setMargins(0, dp(4), 0, dp(4))
        b.layoutParams = lp
        return b
    }

    private fun input(hint: String, initial: String): EditText {
        val e = EditText(this)
        e.hint = hint
        e.setText(initial)
        e.setSingleLine(true)
        e.textSize = 15f
        e.setPadding(dp(6), dp(4), dp(6), dp(4))
        return e
    }

    private fun sectionTitle(text: String): TextView {
        val t = label(text, 18f, bold = true, color = Color.parseColor("#123A6D"))
        t.setPadding(0, dp(16), 0, dp(4))
        return t
    }

    private fun logText(): String = synchronized(logLines) { logLines.joinToString("\n") }

    private fun appendLogLine(line: String) {
        val stamped = "[${timeFmt.format(Date())}] $line"
        synchronized(logLines) { logLines.add(stamped) }
        runOnUiThread {
            if (::logView.isInitialized) {
                logView.text = logText()
                val scroll = logView.parent as? ScrollView
                scroll?.post { scroll.fullScroll(View.FOCUS_DOWN) }
            }
        }
    }

    private fun log(msg: String) = appendLogLine(msg)
    private fun logPass(labelText: String, detail: String = "") =
        appendLogLine("PASS  $labelText" + if (detail.isEmpty()) "" else " — $detail")
    private fun logFail(labelText: String, detail: String = "") =
        appendLogLine("FAIL  $labelText" + if (detail.isEmpty()) "" else " — $detail")

    private fun logHandshake(line: Handshake.LogLine) {
        if (line.pass) logPass(line.label, line.detail) else logFail(line.label, line.detail)
    }

    private fun ui(block: () -> Unit) { runOnUiThread(block) }

    // ------------------------------------------------------------- UI build
    private fun buildUi(): View {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(12), dp(16), dp(24))
        }

        // Permanent test-key banner (debug build ships the test issuer priv).
        val banner = label(
            "TEST KEYS — PROTOTYPE ONLY\nThrowaway test issuer. Debug/test build only. Never production-safe.",
            14f, bold = true, color = Color.WHITE
        )
        banner.setBackgroundColor(Color.parseColor("#B00020"))
        banner.setPadding(dp(10), dp(8), dp(10), dp(8))
        root.addView(banner)

        root.addView(label("LETHE Android Prototype", 24f, bold = true))
        root.addView(label("com.lethe.prototype  •  NTAG213 per physical ring (one tag in the single-tag demo; two tags symmetric)", 12f))
        root.addView(
            label(
                "Honest demo line: a tap anchors that phone's identity (reads its 128-byte ring from its tag; sender always, receiver in PHYSICAL mode). " +
                    "Tap1/Tap2/file never cross NFC — a tag carries ONLY its owner's ring (Tap messages ~430–494 bytes do not fit an NTAG213). " +
                    "Signed trust messages + ciphertext travel over the local hotspot socket. The session key is never sent.",
                13f
            )
        )

        // ------------------------------------------------ identity / setup
        root.addView(sectionTitle("0. Identity & device name"))
        identityStatus = label("Identity: loading…")
        root.addView(identityStatus)
        root.addView(label("This phone's device name (policy recipient for Phone B; sender name for Phone A):", 13f))
        deviceNameInput = input(
            "Device name",
            prefs.getString("device_name", "officer-alpha") ?: "officer-alpha"
        )
        root.addView(deviceNameInput)
        recipientStatus = label("Recipient name: ${deviceNameInput.text}")
        root.addView(recipientStatus)
        root.addView(button("Save device name") {
            val n = deviceNameInput.text.toString().trim()
            if (n.isEmpty()) { logFail("device name", "empty"); return@button }
            prefs.edit().putString("device_name", n).apply()
            recipientStatus.text = "Recipient name: $n"
            log("Device name saved: $n (Phone B must use exactly this as policy recipient)")
        })
        root.addView(button("Reset identity (forget stored key — re-provision required)") {
            IdentityStore.forget(this)
            prefs.edit().clear().apply()
            recreate()
        })

        // ------------------------------------------------ provisioning (either phone)
        root.addView(sectionTitle("1A. Provision — physical ring, either phone (NTAG213)"))
        root.addView(
            label(
                "Use on Phone A for the sender ring and on Phone B for the receiver ring when a second tag is used. " +
                    "Sets/confirms the recovery code, generates the 128-byte ring for THIS phone's identity, " +
                    "then tap this phone's NTAG213 to write RAW pages 4–35 (pages 36–39 zeroed). Never locks/formats; pages 0–3 and 40+ untouched; raw only, no NDEF.",
                13f
            )
        )
        recoveryInput = input(
            "Recovery code",
            prefs.getString("recovery_code", "lethe-demo-recovery-change-me") ?: "lethe-demo-recovery-change-me"
        )
        root.addView(recoveryInput)
        root.addView(button("Provision physical ring → then tap tag") { startProvisionPhysical() })
        provisionStatus = label("Not provisioned yet.")
        root.addView(provisionStatus)

        // ------------------------------------------------ verify ring
        root.addView(sectionTitle("1B. Verify ring (either phone)"))
        root.addView(label("Tap a tag to read raw pages 4–35 and verify the issuer signature. Works on either phone.", 13f))
        root.addView(button("Tap tag to verify ring") { startNfcTap(NfcAction.VERIFY_READ, "Verify ring: tap the tag now (raw pages 4–35)") })
        verifyStatus = label("No verification yet.")
        root.addView(verifyStatus)

        // ------------------------------------------------ receiver setup virtual option
        root.addView(sectionTitle("2. Receiver setup — VIRTUAL ring option"))
        root.addView(
            label(
                "VIRTUAL RING (no physical tag): the receiver's 128-byte ring is generated and stored in software. " +
                    "Generating it selects VIRTUAL mode in Section 4. For a second physical tag instead, use Section 1A " +
                    "on this phone and select PHYSICAL mode in Section 4 — symmetric with the sender.",
                13f, bold = true
            )
        )
        root.addView(button("Generate VIRTUAL ring (receiver)") { startProvisionVirtual() })
        virtualStatus = label("No virtual ring yet.")
        root.addView(virtualStatus)

        // ------------------------------------------------ ceremony sender
        root.addView(sectionTitle("3. Ceremony — Sender (Phone A, physical ring required)"))
        root.addView(label("Step 1: tap the physical tag FIRST. Fail-closed: no valid tapped ring, no ceremony.", 13f))
        root.addView(button("Tap tag to anchor sender identity") { startNfcTap(NfcAction.SENDER_TAP, "Sender: tap Phone A's tag now") })
        senderRingStatus = label("Physical ring: NOT TAPPED (ceremony blocked)")
        root.addView(senderRingStatus)
        root.addView(label("Step 2: pick a text file (SAF) — it stays on this phone until encrypted:", 13f))
        root.addView(button("Pick text file") {
            pickFileLauncher.launch(arrayOf("text/plain", "text/*", "*/*"))
        })
        senderFileStatus = label("No file picked.")
        root.addView(senderFileStatus)
        root.addView(label("Receiver device name (policy recipient — Phone B's saved name):", 13f))
        senderReceiverNameInput = input(
            "Receiver name",
            prefs.getString("receiver_name", "officer-bravo") ?: "officer-bravo"
        )
        root.addView(senderReceiverNameInput)
        root.addView(label("Receiver hotspot IP — IP ONLY, do not add :port — and port in the next field:", 13f))
        senderIpInput = input("IP ONLY e.g. 192.168.43.1", prefs.getString("receiver_ip", "") ?: "")
        root.addView(senderIpInput)
        senderPortInput = input("Port", prefs.getString("receiver_port", "45678") ?: "45678")
        root.addView(senderPortInput)
        senderStartBtn = button("Start sender ceremony (Tap1 → wait Tap2 → send FILE)") { startSenderCeremony() }
        root.addView(senderStartBtn)
        senderStatus = label("Sender idle.")
        root.addView(senderStatus)
        senderFingerprint = label("Session-key fingerprint (sender): —", 13f, bold = true)
        root.addView(senderFingerprint)

        // ------------------------------------------------ ceremony receiver
        root.addView(sectionTitle("4. Ceremony — Receiver (Phone B)"))
        root.addView(
            label(
                "Receiver starts a TCP listener. Join Phone B's hotspot from Phone A, then enter B's IP only + port on A. " +
                    "B receives Tap1, returns Tap2, derives the same key (compare fingerprints), then receives FILE. " +
                    "PHYSICAL mode is symmetric with the sender: tap this phone's tag first, fail-closed without a valid tap. " +
                    "VIRTUAL mode needs no tag.",
                13f
            )
        )
        root.addView(label("Receiver ring mode:", 13f, bold = true))
        physicalModeRadio = RadioButton(this).apply { text = "PHYSICAL ring (tap required)"; textSize = 14f }
        virtualModeRadio = RadioButton(this).apply { text = "VIRTUAL ring (no physical tag)"; textSize = 14f }
        physicalModeRadio.id = View.generateViewId()
        virtualModeRadio.id = View.generateViewId()
        val receiverModeGroup = RadioGroup(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(physicalModeRadio)
            addView(virtualModeRadio)
        }
        val initialMode = initialReceiverMode()
        receiverModeGroup.check(
            if (initialMode == ReceiverRingMode.PHYSICAL) physicalModeRadio.id else virtualModeRadio.id
        )
        receiverModeGroup.setOnCheckedChangeListener { _, checkedId ->
            val m = if (checkedId == physicalModeRadio.id) ReceiverRingMode.PHYSICAL else ReceiverRingMode.VIRTUAL
            prefs.edit().putString("receiver_ring_mode", m.name).apply()
            if (::receiverTapStatus.isInitialized) {
                receiverTapStatus.text = receiverTapHint(m)
            }
            log("Receiver ring mode: $m")
        }
        root.addView(receiverModeGroup)
        root.addView(button("Tap tag to anchor receiver identity (PHYSICAL mode)") {
            startNfcTap(NfcAction.RECEIVER_TAP, "Receiver: tap this phone's tag now")
        })
        receiverTapStatus = label(receiverTapHint(initialMode))
        root.addView(receiverTapStatus)
        receiverIpStatus = label("Hotspot IP candidates: …")
        root.addView(receiverIpStatus)
        root.addView(label("Listen port:", 13f))
        receiverPortInput = input("Port", prefs.getString("listen_port", "45678") ?: "45678")
        root.addView(receiverPortInput)
        receiverStartBtn = button("Start listening (receiver ceremony)") { startReceiverCeremony() }
        root.addView(receiverStartBtn)
        root.addView(button("Stop listening") { stopReceiver() })
        receiverStatus = label("Receiver idle.")
        root.addView(receiverStatus)
        receiverFingerprint = label("Session-key fingerprint (receiver): —", 13f, bold = true)
        root.addView(receiverFingerprint)
        viewOnceBtn = button("View file once (View 1)") { viewOnce() }
        viewOnceBtn.isEnabled = false
        root.addView(viewOnceBtn)
        fileContentView = label("", 15f)
        fileContentView.setTypeface(Typeface.MONOSPACE, Typeface.NORMAL)
        root.addView(fileContentView)
        viewAgainBtn = button("Try view again") { viewAgain() }
        viewAgainBtn.isEnabled = false
        root.addView(viewAgainBtn)
        deniedView = label("", 16f, bold = true, color = Color.parseColor("#B00020"))
        root.addView(deniedView)

        // ------------------------------------------------ log + help
        root.addView(sectionTitle("5. Log"))
        logView = TextView(this).apply {
            textSize = 11f
            typeface = Typeface.MONOSPACE
            setTextColor(Color.DKGRAY)
            setPadding(dp(6), dp(6), dp(6), dp(6))
            setBackgroundColor(Color.parseColor("#F2F2F2"))
        }
        root.addView(logView)
        root.addView(button("Export log as text") { exportLogLauncher.launch("lethe-log.txt") })
        root.addView(button("Copy log to clipboard") {
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            cm.setPrimaryClip(ClipData.newPlainText("lethe-log", logText()))
            log("Log copied to clipboard")
        })

        root.addView(sectionTitle("Help — limitations (honest)"))
        root.addView(
            label(
                "• Each physical NTAG213 (144 B user memory, pages 4–39) carries ONLY its owner's 128-byte ring, raw pages 4–35 (one tag = Phone A in the single-tag demo). It never carries Tap1, Tap2, or file data (those need the hotspot socket; a Tap alone is ~430–494 B).\n" +
                    "• Phone NFC has no Beam/phone-to-phone data mode; HCE is not attempted. A tap is a phone reading its OWN ring at ceremony start (sender always; receiver in PHYSICAL mode).\n" +
                    "• Receiver ring mode is selectable in Section 4: VIRTUAL (software, labelled, no tag — the single-tag demo) or PHYSICAL (symmetric fail-closed tap with a second tag provisioned via Section 1A on Phone B).\n" +
                    "• No internet/cloud/server. Local hotspot TCP only; manual IP:port entry.\n" +
                    "• TEST KEYS — PROTOTYPE ONLY debug build: the throwaway test issuer signs rings. Not production-safe.\n" +
                    "• Shown plaintext lives only in-app memory, never written to shared storage. Ciphertext may remain in private storage as noise after the key is destroyed.\n" +
                    "Demo (single tag): provision A tag → verify → B virtual ring + VIRTUAL mode → B hotspot on → B listen → A tap tag, pick file, connect → fingerprints match → B view once → B try view again = denied. Two-tag variant: also provision B tag via 1A, select PHYSICAL on B, B taps its tag before listening.",
                13f
            )
        )

        val scroll = ScrollView(this)
        scroll.addView(root)
        return scroll
    }

    // ------------------------------------------------------------- identity
    private fun loadIdentity() {
        try {
            identity = IdentityStore.loadOrCreate(this)
            identityError = null
            val s = identity!!
            val modeText = if (s.signer.isKeystoreBacked) "Android Keystore" else "software key, demo only"
            identityStatus.text =
                "Identity Ed25519 pub: ${s.signer.publicKey.toHex().take(16)}…\nKey storage: $modeText" +
                    (if (s.warning != null) "\nWARNING: ${s.warning}" else "")
            if (s.warning != null) {
                identityStatus.setTextColor(Color.parseColor("#B00020"))
            }
        } catch (e: Exception) {
            identityError = e.message ?: "identity load failed"
            identityStatus.text = "Identity error (fail-closed): $identityError"
            identityStatus.setTextColor(Color.parseColor("#B00020"))
            logFail("identity load", identityError ?: "")
        }
    }

    private fun signerOrNull(action: String): Signer? {
        val s = identity?.signer
        if (s == null) {
            logFail(action, "no identity (identity error: $identityError)")
            return null
        }
        return s
    }

    private fun deviceName(): String {
        val n = deviceNameInput.text.toString().trim()
        return if (n.isEmpty()) "officer-alpha" else n
    }

    private fun saveRingPref(key: String, ring: Ring) {
        prefs.edit().putString(key, ring.pack().toHex())
            .putString(key + "_kind", ring.kind.name).apply()
    }

    private fun loadRingPref(key: String): Ring? {
        val hex = prefs.getString(key, null) ?: return null
        return try {
            val kindName = prefs.getString(key + "_kind", RingKind.VIRTUAL.name)
            val kind = try { RingKind.valueOf(kindName!!) } catch (_: Exception) { RingKind.VIRTUAL }
            Ring.unpack(hex.hexToBytes()).withKind(kind)
        } catch (_: Exception) { null }
    }

    private fun initialReceiverMode(): ReceiverRingMode {
        val saved = prefs.getString("receiver_ring_mode", null)
        if (saved != null) {
            return try { ReceiverRingMode.valueOf(saved) } catch (_: Exception) { ReceiverRingMode.VIRTUAL }
        }
        // No explicit choice yet: physical if this phone already provisioned
        // a tag ring (second-tag case), otherwise the single-tag virtual default.
        return if (loadRingPref("physical_ring") != null) ReceiverRingMode.PHYSICAL else ReceiverRingMode.VIRTUAL
    }

    private fun currentReceiverMode(): ReceiverRingMode {
        if (::physicalModeRadio.isInitialized && ::virtualModeRadio.isInitialized) {
            return if (physicalModeRadio.isChecked) ReceiverRingMode.PHYSICAL else ReceiverRingMode.VIRTUAL
        }
        return initialReceiverMode()
    }

    private fun receiverTapHint(mode: ReceiverRingMode): String = when (mode) {
        ReceiverRingMode.PHYSICAL ->
            if (tappedReceiverRing != null) "PHYSICAL ring tapped + VALID (receiver tap satisfied)"
            else "Physical ring: NOT TAPPED (PHYSICAL-mode ceremony blocked until you tap this phone's tag above)"
        ReceiverRingMode.VIRTUAL -> "VIRTUAL mode: no tag tap needed (stored software ring will be used)"
    }

    private fun persistReceiverMode(mode: ReceiverRingMode) {
        prefs.edit().putString("receiver_ring_mode", mode.name).apply()
        if (::physicalModeRadio.isInitialized && ::virtualModeRadio.isInitialized) {
            if (mode == ReceiverRingMode.PHYSICAL) physicalModeRadio.isChecked = true
            else virtualModeRadio.isChecked = true
        }
        if (::receiverTapStatus.isInitialized) {
            receiverTapStatus.text = receiverTapHint(mode)
        }
    }

    private fun refreshStoredRingLabels() {
        val phys = loadRingPref("physical_ring")
        val virt = loadRingPref("virtual_ring")
        provisionStatus.text = if (phys != null) {
            "Stored PHYSICAL ring on file:\n" + ringBreakdown(phys)
        } else "Not provisioned yet."
        virtualStatus.text = when {
            virt != null -> "VIRTUAL RING (no physical tag)\n" + ringBreakdown(virt) +
                "\nDevice name (policy recipient): ${deviceName()}"
            phys != null -> "No virtual ring. Stored PHYSICAL ring exists (this phone could act as a physical-ring receiver with a second tag)."
            else -> "No virtual ring yet."
        }
    }

    private fun ringBreakdown(ring: Ring): String {
        val valid = ring.verify()
        return "owner_id: ${ring.ownerId.toHex()}\n" +
            "device_pub: ${ring.devicePub.toHex().take(16)}…\n" +
            "recovery_hash: ${ring.recoveryHash.toHex()}\n" +
            "issuer_signature: ${ring.signature.toHex().take(16)}…\n" +
            "kind: ${ring.kind}\n" +
            "issuer: " + if (valid) "VALID" else "INVALID (signature does not verify against the pinned test issuer — possibly signed by a different issuer, tampered, or not a LETHE ring at all)"
    }

    // ------------------------------------------------------------- NFC flows
    private fun checkNfcAvailable(action: String): Boolean {
        val a = nfcAdapter
        if (a == null) {
            logFail(action, "no NFC adapter on this phone")
            return false
        }
        if (!a.isEnabled) {
            logFail(action, "NFC is disabled — turn NFC on in system settings, then tap again")
            return false
        }
        return true
    }

    private fun startNfcTap(action: NfcAction, prompt: String) {
        if (!checkNfcAvailable(prompt)) {
            if (action == NfcAction.VERIFY_READ) verifyStatus.text = "FAIL: NFC not available/enabled (see log)."
            if (action == NfcAction.SENDER_TAP) senderRingStatus.text = "FAIL: NFC not available/enabled (see log). Ceremony blocked."
            if (action == NfcAction.RECEIVER_TAP) receiverTapStatus.text = "FAIL: NFC not available/enabled (see log). PHYSICAL-mode ceremony blocked."
            return
        }
        pendingAction = action
        val where = when (action) {
            NfcAction.PROVISION_WRITE -> provisionStatus
            NfcAction.VERIFY_READ -> verifyStatus
            NfcAction.SENDER_TAP -> senderRingStatus
            NfcAction.RECEIVER_TAP -> receiverTapStatus
        }
        where.text = prompt
        log(prompt)
    }

    private fun handleNfcTag(tag: Tag, action: NfcAction) {
        try {
            when (action) {
                NfcAction.PROVISION_WRITE -> {
                    val ring = pendingProvisionRing
                        ?: throw NtagException("no provisioned ring waiting to write")
                    val ul = Ntag213.connect(tag)
                    try {
                        Ntag213.writeRing(ul, ring.pack())
                        val back = Ntag213.readRing(ul)
                        if (!back.pack().contentEquals(ring.pack())) {
                            throw NtagException("read-back mismatch: tag contents do not match the ring just written")
                        }
                        val stored = back.withKind(RingKind.PHYSICAL)
                        saveRingPref("physical_ring", stored)
                        ui {
                            persistReceiverMode(ReceiverRingMode.PHYSICAL)
                            provisionStatus.text = "Provisioned + read-back verified:\n" + ringBreakdown(stored)
                            refreshStoredRingLabels()
                            // refresh overwrites provisionStatus via stored label; set again:
                            provisionStatus.text = "Provisioned + read-back verified:\n" + ringBreakdown(stored)
                        }
                        logPass("physical tag write", "pages 4-35 written raw, 36-39 zeroed")
                        logPass("tag read-back", "matches provisioned ring")
                        logPass("issuer verification", if (stored.verify()) "VALID" else "INVALID")
                    } finally { try { ul.close() } catch (_: Exception) {} }
                }
                NfcAction.VERIFY_READ -> {
                    val ul = Ntag213.connect(tag)
                    val ring: Ring
                    try { ring = Ntag213.readRing(ul) } finally { try { ul.close() } catch (_: Exception) {} }
                    val valid = ring.verify()
                    ui { verifyStatus.text = (if (valid) "VALID\n" else "INVALID\n") + ringBreakdown(ring) }
                    if (valid) logPass("verify ring (tag)", "issuer VALID") else logFail("verify ring (tag)", "issuer INVALID — see breakdown")
                }
                NfcAction.SENDER_TAP -> {
                    val ul = Ntag213.connect(tag)
                    val ring: Ring
                    try { ring = Ntag213.readRing(ul) } finally { try { ul.close() } catch (_: Exception) {} }
                    val valid = ring.verify()
                    val signer = identity?.signer
                    val match = signer != null && ring.devicePub.contentEquals(signer.publicKey)
                    if (valid && match) {
                        tappedSenderRing = ring.withKind(RingKind.PHYSICAL)
                        ui { senderRingStatus.text = "PHYSICAL ring tapped + VALID:\n" + ringBreakdown(ring) }
                        logPass("sender physical tap", "ring read raw from tag, issuer VALID")
                        logPass("sender ring matches identity", "device_pub == this phone's Ed25519 public key")
                    } else {
                        tappedSenderRing = null
                        val why = when {
                            !valid -> "issuer signature INVALID (tag absent/invalid/different issuer — fail closed, no virtual fallback for sender)"
                            signer == null -> "no identity loaded"
                            else -> "ring device_pub does not match this phone identity (fail closed)"
                        }
                        ui { senderRingStatus.text = "FAIL (fail-closed): $why\n" + ringBreakdown(ring) }
                        logFail("sender physical tap", why)
                    }
                }
                NfcAction.RECEIVER_TAP -> {
                    // Symmetric with SENDER_TAP: the ring tapped at receiver
                    // ceremony start is authoritative for Tap2 in PHYSICAL mode.
                    val ul = Ntag213.connect(tag)
                    val ring: Ring
                    try { ring = Ntag213.readRing(ul) } finally { try { ul.close() } catch (_: Exception) {} }
                    val valid = ring.verify()
                    val signer = identity?.signer
                    val match = signer != null && ring.devicePub.contentEquals(signer.publicKey)
                    if (valid && match) {
                        tappedReceiverRing = ring.withKind(RingKind.PHYSICAL)
                        ui { receiverTapStatus.text = "PHYSICAL ring tapped + VALID:\n" + ringBreakdown(ring) }
                        logPass("receiver physical tap", "ring read raw from tag, issuer VALID")
                        logPass("receiver ring matches identity", "device_pub == this phone's Ed25519 public key")
                    } else {
                        tappedReceiverRing = null
                        val why = when {
                            !valid -> "issuer signature INVALID (tag absent/invalid/different issuer — fail closed in PHYSICAL mode)"
                            signer == null -> "no identity loaded"
                            else -> "ring device_pub does not match this phone identity (fail closed)"
                        }
                        ui { receiverTapStatus.text = "FAIL (fail-closed): $why\n" + ringBreakdown(ring) }
                        logFail("receiver physical tap", why)
                    }
                }
            }
        } catch (e: Exception) {
            val msg = e.message ?: e.toString()
            logFail("NFC ${action.name}", msg)
            ui {
                when (action) {
                    NfcAction.PROVISION_WRITE -> provisionStatus.text = "FAIL: $msg"
                    NfcAction.VERIFY_READ -> verifyStatus.text = "FAIL: $msg"
                    NfcAction.SENDER_TAP -> {
                        tappedSenderRing = null
                        senderRingStatus.text = "FAIL (fail-closed): $msg"
                    }
                    NfcAction.RECEIVER_TAP -> {
                        tappedReceiverRing = null
                        receiverTapStatus.text = "FAIL (fail-closed): $msg"
                    }
                }
            }
        }
    }

    // ------------------------------------------------------------- provisioning
    private fun testIssuerSeedOrNull(): ByteArray? {
        val hex = TestIssuerPriv.privHex ?: return null
        if (!BuildConfig.DEBUG) return null
        return try { hex.hexToBytes() } catch (_: Exception) { null }
    }

    private fun startProvisionPhysical() {
        val signer = signerOrNull("provision physical") ?: return
        val seed = testIssuerSeedOrNull()
        if (seed == null) {
            provisionStatus.text = "FAIL: provisioning requires the debug/test build (TEST KEYS — PROTOTYPE ONLY). Release builds verify only."
            logFail("provision physical", "no test issuer private key in this build")
            return
        }
        val recovery = recoveryInput.text.toString()
        if (recovery.isEmpty()) {
            provisionStatus.text = "FAIL: recovery code is empty."
            logFail("provision physical", "empty recovery code")
            return
        }
        if (!checkNfcAvailable("provision physical")) {
            provisionStatus.text = "FAIL: NFC not available/enabled (see log)."
            return
        }
        prefs.edit().putString("recovery_code", recovery).apply()
        val ring = Ring.provision(signer, recovery, seed, RingKind.PHYSICAL)
        pendingProvisionRing = ring
        logPass("ring generated", "128-byte pack, issuer-signed (test issuer)")
        log("ring owner_id=${ring.ownerId.toHex()} device_pub=${Ring.short(ring.devicePub)}")
        pendingAction = NfcAction.PROVISION_WRITE
        provisionStatus.text = "Ring generated. Tap the NTAG213 NOW to write raw pages 4–35 (pages 36–39 zeroed). Never locks/formats."
        log("Tap NTAG213 now to write physical ring (raw pages 4-35)")
    }

    private fun startProvisionVirtual() {
        val signer = signerOrNull("provision virtual") ?: return
        val seed = testIssuerSeedOrNull()
        if (seed == null) {
            virtualStatus.text = "FAIL: provisioning requires the debug/test build (TEST KEYS — PROTOTYPE ONLY)."
            logFail("provision virtual", "no test issuer private key in this build")
            return
        }
        val recovery = recoveryInput.text.toString()
        if (recovery.isEmpty()) {
            virtualStatus.text = "FAIL: recovery code is empty (field in section 1A)."
            logFail("provision virtual", "empty recovery code")
            return
        }
        val ring = Ring.provision(signer, recovery, seed, RingKind.VIRTUAL)
        saveRingPref("virtual_ring", ring)
        persistReceiverMode(ReceiverRingMode.VIRTUAL)
        prefs.edit().putString("device_name", deviceName()).apply()
        virtualStatus.text = "VIRTUAL RING (no physical tag)\n" + ringBreakdown(ring) +
            "\nDevice name (policy recipient): ${deviceName()}"
        logPass("virtual ring provisioned", "stored in software on this phone (labelled VIRTUAL)")
        log("Receiver device name: ${deviceName()}")
    }

    /**
     * Resolve the receiver ring for this ceremony (symmetric fail-closed):
     * PHYSICAL mode requires the ring freshly tapped in Section 4 above;
     * VIRTUAL mode uses the stored software ring. See ReceiverRingChooser.
     */
    private fun ownRingForReceiver(mode: ReceiverRingMode): Ring {
        val storedVirtual = loadRingPref("virtual_ring")?.withKind(RingKind.VIRTUAL)
        return ReceiverRingChooser.choose(mode, tappedReceiverRing, storedVirtual)
    }

    // ------------------------------------------------------------- sender ceremony
    private fun startSenderCeremony() {
        val signer = signerOrNull("sender ceremony") ?: run {
            ui { senderStatus.text = "FAIL: no identity — see log." }
            return
        }
        val tapped = tappedSenderRing
        if (tapped == null) {
            senderStatus.text = "FAIL (fail-closed): tap Phone A's physical tag first (section 3, step 1)."
            logFail("sender ceremony start", "no valid tapped physical ring")
            return
        }
        if (!tapped.verify()) {
            senderStatus.text = "FAIL (fail-closed): tapped ring issuer INVALID."
            logFail("sender ceremony start", "tapped ring invalid")
            tappedSenderRing = null
            return
        }
        if (!tapped.devicePub.contentEquals(signer.publicKey)) {
            senderStatus.text = "FAIL (fail-closed): tapped ring does not match this identity."
            logFail("sender ceremony start", "ring/identity mismatch")
            return
        }
        val fileBytes = senderFileBytes
        if (fileBytes == null) {
            senderStatus.text = "FAIL: pick a text file first."
            logFail("sender ceremony start", "no file picked")
            return
        }
        val myName = deviceName()
        val receiverName = senderReceiverNameInput.text.toString().trim()
        if (receiverName.isEmpty()) {
            senderStatus.text = "FAIL: receiver name empty."
            logFail("sender ceremony start", "empty receiver name")
            return
        }
        val hostRaw = senderIpInput.text.toString().trim()
        val host = Transport.cleanIpv4Field(hostRaw)
        if (host != hostRaw) {
            log("Sender IP field contained a :port suffix — using IP only ($host); port comes from the port field")
        }
        val port = senderPortInput.text.toString().trim().toIntOrNull()
        if (host.isEmpty() || port == null || port !in 1..65535) {
            senderStatus.text = "FAIL: enter receiver IP:port."
            logFail("sender ceremony start", "bad IP:port")
            return
        }
        prefs.edit().putString("device_name", myName)
            .putString("receiver_name", receiverName)
            .putString("receiver_ip", host)
            .putString("receiver_port", port.toString()).apply()

        senderStartBtn.isEnabled = false
        senderStatus.text = "Connecting to $host:$port …"
        Thread {
            var socket: Socket? = null
            var ephPriv: ByteArray? = null
            var sessionKey: ByteArray? = null
            try {
                logPass("sender start", "identity=${signer.publicKey.toHex().take(12)}… physical ring tapped VALID")
                socket = Transport.connect(host, port)
                logPass("hotspot connect", "$host:$port")
                val out = socket!!.getOutputStream()
                val inp = socket!!.getInputStream()

                ephPriv = X25519.generatePrivate()
                val ephPub = X25519.publicFromPrivate(ephPriv)
                val sessionBytes = ByteArray(16).also { SecureRandom().nextBytes(it) }
                val sessionHex = sessionBytes.toHex()
                val nonce = ByteArray(16).also { SecureRandom().nextBytes(it) }
                val challenge = ByteArray(32).also { SecureRandom().nextBytes(it) }
                val meta = TapMeta(
                    receiver = receiverName, sender = myName, sessionHex = sessionHex,
                    ts = System.currentTimeMillis() / 1000, trustScore = 1.0
                )
                val tap1 = signTapMessage(
                    "tap1", myName, signer, tapped, ephPub, nonce, challenge, meta
                )
                val tap1Json = tap1.toJson()
                Transport.writeFrame(out, Transport.frameTap(Transport.TYPE_TAP1, tap1Json))
                logPass("TAP1 sent over socket", "${tap1Json.length} json bytes, session=$sessionHex (tap anchored identity; Tap1 did NOT cross NFC)")

                ui { senderStatus.text = "TAP1 sent. Waiting for TAP2 …" }
                val tap2Frame = Transport.readFrame(inp)
                if (tap2Frame.type != Transport.TYPE_TAP2) {
                    logFail("frame order", "expected TAP2, got type ${tap2Frame.type}")
                    throw HandshakeError("out-of-order frame: expected TAP2")
                }
                val tap2 = TapMessage.fromJson(Transport.tapJson(tap2Frame))
                Handshake.verifyTap2(tap2, tap1, myName, senderNonces, System.currentTimeMillis() / 1000) { logHandshake(it) }
                logPass("mutual authentication", "TAP2 verified (session/challenge/signature/answer)")

                sessionKey = Handshake.deriveSessionKey(ephPriv, tap2.ephPub, sessionHex)
                val fp = sessionKey.keyFingerprint()
                ui { senderFingerprint.text = "Session-key fingerprint (sender): $fp" }
                logPass("session key derived (never sent)", "fingerprint=$fp")

                val ciphertext = Transfer.sealAll(sessionKey, fileBytes)
                val manifest = Transfer.sha256Hex(ciphertext)
                val policy = Policy(
                    maxViews = 1, expiresAt = null, recipient = receiverName,
                    destruction = "cryptographic_erasure", note = "one view, then ash"
                )
                val envelope = sealPackage(senderFileName, policy, ciphertext, signer)
                logPass("policy signed", "recipient=$receiverName manifest=${manifest.take(16)}…")
                Transport.writeFrame(
                    out,
                    Transport.frameFile(envelope.toJson(), manifest, ciphertext)
                )
                logPass("FILE sent", "${ciphertext.size} ciphertext bytes (key never sent)")
                ui { senderStatus.text = "Sent. Session-key fingerprint: $fp — compare with receiver." }
            } catch (e: Exception) {
                val msg = e.message ?: e.toString()
                logFail("sender ceremony aborted", msg)
                ui { senderStatus.text = "ABORTED (no file sent if failure before FILE): $msg" }
            } finally {
                sessionKey?.fill(0)
                ephPriv?.fill(0)
                try { socket?.close() } catch (_: Exception) {}
                ui { senderStartBtn.isEnabled = true }
            }
        }.start()
    }

    // ------------------------------------------------------------- receiver ceremony
    private fun localIpv4Candidates(): List<String> {
        val out = ArrayList<String>()
        try {
            val ifaces = NetworkInterface.getNetworkInterfaces()
            while (ifaces.hasMoreElements()) {
                val ni = ifaces.nextElement()
                if (!ni.isUp || ni.isLoopback || ni.isVirtual) continue
                val addrs = ni.inetAddresses
                while (addrs.hasMoreElements()) {
                    val a = addrs.nextElement()
                    if (a is Inet4Address && !a.isLoopbackAddress) out.add(a.hostAddress ?: continue)
                }
            }
        } catch (_: Exception) {
        }
        return out
    }

    private fun updateReceiverIpLabel() {
        if (!::receiverIpStatus.isInitialized) return
        val ips = localIpv4Candidates()
        val port = receiverPortInput.text.toString().trim()
        receiverIpStatus.text = "Hotspot IP candidates — on Phone A type ONE of these IPs " +
            "into the IP field ONLY (no :port), and $port into the separate port field:\n" +
            (if (ips.isEmpty()) "(none yet — turn on this phone's hotspot, then press Start listening)"
            else ips.joinToString("\n") { "• $it" })
    }

    private fun stopReceiver() {
        receiverStopRequested = true
        try { receiverSocket?.close() } catch (_: Exception) {}
        try { receiverServer?.close() } catch (_: Exception) {}
        log("Receiver stop requested")
        ui {
            receiverStatus.text = "Receiver stopped."
            receiverStartBtn.isEnabled = true
        }
    }

    private fun startReceiverCeremony() {
        val signer = signerOrNull("receiver ceremony") ?: run {
            ui { receiverStatus.text = "FAIL: no identity — see log." }
            return
        }
        val mode = currentReceiverMode()
        prefs.edit().putString("receiver_ring_mode", mode.name).apply()
        val ownRing: Ring = try {
            ownRingForReceiver(mode)
        } catch (e: IllegalStateException) {
            val hint = if (mode == ReceiverRingMode.PHYSICAL)
                "FAIL (fail-closed): tap this phone's physical tag first (Section 4 button above), or switch to VIRTUAL mode."
            else
                "FAIL: no virtual ring on this phone — generate one in Section 2 first."
            receiverStatus.text = hint
            logFail("receiver ceremony start", e.message ?: "no ring")
            return
        }
        if (!ownRing.verify()) {
            receiverStatus.text = "FAIL: receiver ring issuer INVALID — re-provision it."
            logFail("receiver ceremony start", "ring invalid")
            if (mode == ReceiverRingMode.PHYSICAL) tappedReceiverRing = null
            return
        }
        if (mode == ReceiverRingMode.PHYSICAL && !ownRing.devicePub.contentEquals(signer.publicKey)) {
            receiverStatus.text = "FAIL (fail-closed): tapped ring does not match this identity."
            logFail("receiver ceremony start", "ring/identity mismatch")
            tappedReceiverRing = null
            return
        }
        if (mode == ReceiverRingMode.PHYSICAL) {
            logPass("receiver physical tap satisfied", "tapped tag ring is authoritative for Tap2 (symmetric with sender)")
        }
        val port = receiverPortInput.text.toString().trim().toIntOrNull()
        if (port == null || port !in 1..65535) {
            receiverStatus.text = "FAIL: bad listen port."
            logFail("receiver ceremony start", "bad port")
            return
        }
        prefs.edit().putString("listen_port", port.toString()).apply()
        val myName = deviceName()
        prefs.edit().putString("device_name", myName).apply()
        receiverStopRequested = false
        receiverStartBtn.isEnabled = false
        updateReceiverIpLabel()
        val ringLabel = if (mode == ReceiverRingMode.PHYSICAL) "PHYSICAL (tapped tag ring)" else "VIRTUAL RING (no physical tag)"
        receiverStatus.text = "Listening on port $port ($ringLabel). Turn on this hotspot, join from Phone A…"
        logPass("receiver listening", "port=$port ring=$ringLabel device=$myName")

        Thread {
            var server: ServerSocket? = null
            var socket: Socket? = null
            var ephPriv: ByteArray? = null
            var sessionKey: ByteArray? = null
            try {
                server = Transport.listen(port)
                receiverServer = server
                server.soTimeout = 0
                socket = server.accept()
                receiverSocket = socket
                socket.soTimeout = 120_000
                val inp = socket.getInputStream()
                val out = socket.getOutputStream()
                logPass("sender connected", "${socket.remoteSocketAddress}")

                // ---- TAP1
                val f1 = Transport.readFrame(inp)
                if (f1.type != Transport.TYPE_TAP1) {
                    logFail("frame order", "expected TAP1, got type ${f1.type}")
                    throw HandshakeError("out-of-order frame: expected TAP1 -- no reply sent")
                }
                val tap1 = TapMessage.fromJson(Transport.tapJson(f1))
                Handshake.audit(tap1, receiverNonces, System.currentTimeMillis() / 1000) { logHandshake(it) }
                logPass("TAP1 verified", "sender=${tap1.senderId} session=${tap1.meta.sessionHex} (Tap1 arrived via socket; sender identity anchored by its tap)")

                // ---- TAP2
                ephPriv = X25519.generatePrivate()
                val ephPub = X25519.publicFromPrivate(ephPriv)
                val answer = Handshake.receiverAnswerChallenge(tap1, signer)
                val nonce2 = ByteArray(16).also { SecureRandom().nextBytes(it) }
                val tap2Meta = TapMeta(
                    receiver = tap1.meta.sender, sender = myName,
                    sessionHex = tap1.meta.sessionHex,
                    ts = System.currentTimeMillis() / 1000, trustScore = 1.0
                )
                val tap2 = signTapMessage(
                    "tap2", myName, signer, ownRing, ephPub, nonce2,
                    tap1.challenge.copyOf(), tap2Meta, response = answer
                )
                Transport.writeFrame(out, Transport.frameTap(Transport.TYPE_TAP2, tap2.toJson()))
                logPass("TAP2 sent", "signed challenge answer + ephemeral pub (over socket)")

                sessionKey = Handshake.deriveSessionKey(ephPriv, tap1.ephPub, tap1.meta.sessionHex)
                val fp = sessionKey.keyFingerprint()
                ui {
                    receiverFingerprint.text = "Session-key fingerprint (receiver): $fp"
                    receiverStatus.text = "Keys derived. Fingerprint: $fp — compare with sender, then wait FILE…"
                }
                logPass("session key derived (never sent)", "fingerprint=$fp")

                // ---- FILE
                val f3 = Transport.readFrame(inp)
                if (f3.type != Transport.TYPE_FILE) {
                    logFail("frame order", "expected FILE, got type ${f3.type}")
                    throw HandshakeError("out-of-order frame: expected FILE")
                }
                val fileFrame = Transport.parseFileFrame(f3)
                val envelope = SignedEnvelope.fromJson(fileFrame.envelopeJson)
                if (!envelope.senderPub.contentEquals(tap1.ring.devicePub)) {
                    logFail("policy sender binding", "envelope sender_pub != TAP1 ring device_pub")
                    throw PolicyError("envelope sender_pub does not match TAP1 sender ring")
                }
                logPass("policy sender binding", "envelope sender == TAP1 ring")
                val integrityHex = envelope.integrityHash?.removePrefix(SignedEnvelope.INTEGRITY_PREFIX)
                if (fileFrame.manifestHex != integrityHex) {
                    logFail("manifest binding", "FILE manifest != policy integrity_hash")
                    throw PolicyError("manifest does not match policy integrity_hash")
                }
                if (Transfer.sha256Hex(fileFrame.ciphertext) != fileFrame.manifestHex) {
                    logFail("ciphertext manifest", "SHA-256(ciphertext) mismatch -- rejected before decrypt")
                    throw PolicyError("ciphertext manifest mismatch -- file rejected")
                }
                logPass("ciphertext manifest", "SHA-256 verified BEFORE decrypt")
                try {
                    enforcePolicy(envelope, myName, System.currentTimeMillis() / 1000)
                } catch (e: PolicyError) {
                    logFail("policy enforcement", e.message ?: "")
                    throw e
                }
                logPass("policy verified", "signature/recipient/expiry/views OK (recipient=${envelope.policy.recipient})")
                if (!envelope.checkIntegrity(fileFrame.ciphertext)) {
                    logFail("policy integrity", "integrity_hash mismatch")
                    throw PolicyError("integrity check failed")
                }

                // Persist ciphertext + envelope privately (ciphertext is noise;
                // plaintext is NEVER written to shared storage).
                try {
                    File(filesDir, "received.ciphertext").writeBytes(fileFrame.ciphertext)
                    File(filesDir, "received_envelope.json").writeText(fileFrame.envelopeJson)
                } catch (_: Exception) {
                }
                receivedCiphertext = fileFrame.ciphertext
                receivedEnvelope = envelope
                receivedManifest = fileFrame.manifestHex
                val slot = KeySlot(
                    File(filesDir, "keyslot.bin"), sessionKey,
                    envelope.policy.maxViews, envelope.policy.expiresAt
                )
                receiverSlot = slot
                plaintextShown = false
                deniedView.text = ""
                fileContentView.text = ""
                ui {
                    viewOnceBtn.isEnabled = true
                    viewAgainBtn.isEnabled = false
                    receiverStatus.text = "File received & verified: ${envelope.filename}. Press \"View file once\" (View 1)."
                }
                logPass("file received into one-view key slot", "ciphertext kept privately; press View once")
            } catch (e: Exception) {
                if (receiverStopRequested) {
                    log("Receiver stopped by user")
                    ui { receiverStatus.text = "Receiver stopped." }
                } else {
                    val msg = e.message ?: e.toString()
                    logFail("receiver ceremony aborted", msg)
                    ui { receiverStatus.text = "ABORTED: $msg" }
                }
            } finally {
                sessionKey?.fill(0)
                ephPriv?.fill(0)
                try { socket?.close() } catch (_: Exception) {}
                try { server?.close() } catch (_: Exception) {}
                receiverSocket = null
                receiverServer = null
                ui { receiverStartBtn.isEnabled = true }
            }
        }.start()
    }

    // ------------------------------------------------------------- one-view display
    private fun restoreReceivedIfPresent() {
        try {
            val slotFile = File(filesDir, "keyslot.bin")
            val ctFile = File(filesDir, "received.ciphertext")
            val envFile = File(filesDir, "received_envelope.json")
            if (!slotFile.exists() || !ctFile.exists() || !envFile.exists()) return
            val env = SignedEnvelope.fromJson(envFile.readText())
            receiverSlot = KeySlot.load(slotFile)
            receivedCiphertext = ctFile.readBytes()
            receivedEnvelope = env
            receivedManifest = Transfer.sha256Hex(receivedCiphertext!!)
            plaintextShown = receiverSlot!!.views > 0
            viewOnceBtn.isEnabled = !plaintextShown
            viewAgainBtn.isEnabled = plaintextShown && receiverSlot!!.live
            receiverStatus.text = "Recovered received file (ciphertext only) from private storage: ${env.filename}. " +
                if (plaintextShown) "View already consumed — \"Try view again\" will destroy the key." else "Press \"View file once\"."
            log("Recovered received ciphertext + key slot from private storage")
        } catch (_: Exception) {
            // Corrupt/absent persisted state: ignore quietly (fresh ceremony available).
        }
    }

    private fun viewOnce() {
        val slot = receiverSlot
        val ct = receivedCiphertext
        val env = receivedEnvelope
        if (slot == null || ct == null || env == null) {
            receiverStatus.text = "No received file/key slot in memory."
            logFail("view once", "no slot/ciphertext")
            return
        }
        val keyCopy: ByteArray
        try {
            keyCopy = slot.tryView()
        } catch (e: AccessError) {
            showDenied(e.message ?: KeySlot.ACCESS_DENIED)
            return
        }
        try {
            val plaintext = Transfer.openAll(keyCopy, ct, receivedManifest)
            val text = String(plaintext, Charsets.UTF_8)
            plaintext.fill(0)
            fileContentView.text = text
            plaintextShown = true
            receiverStatus.text = "View 1 granted — ${env.filename} shown once from memory (never written to shared storage)."
            deniedView.text = ""
            viewOnceBtn.isEnabled = false
            viewAgainBtn.isEnabled = true
            logPass("View 1 granted", "${env.filename} decrypted in-app from memory")
        } catch (e: Exception) {
            logFail("view once decrypt", e.message ?: "failed -- whole file rejected")
            receiverStatus.text = "Decrypt failed (whole file rejected): ${e.message}"
        } finally {
            keyCopy.fill(0)
        }
    }

    private fun viewAgain() {
        val slot = receiverSlot
        if (slot == null) {
            deniedView.text = KeySlot.ACCESS_DENIED
            logFail("second view", KeySlot.ACCESS_DENIED)
            return
        }
        try {
            val k = slot.tryView()
            k.fill(0)
            // Only reachable if max_views > 1 or view-once was never consumed.
            if (plaintextShown) {
                logFail("second view", "unexpectedly granted by slot")
                receiverStatus.text = "Slot granted another view (policy max_views=${slot.maxViews})."
            } else {
                // Treat as the first view path without showing content here:
                log("View granted via Try-view-again (first consumption); use View once state carefully")
                receiverStatus.text = "A view was consumed by this action; slot policy is now exhausted for max_views=1."
                plaintextShown = true
                viewOnceBtn.isEnabled = false
                viewAgainBtn.isEnabled = true
            }
        } catch (e: AccessError) {
            showDenied(e.message ?: KeySlot.ACCESS_DENIED)
        }
    }

    private fun showDenied(message: String) {
        // For a genuine second-view attempt the slot throws exactly
        // ACCESS_DENIED; display that exact line.
        val text = if (message == KeySlot.ACCESS_DENIED) KeySlot.ACCESS_DENIED else message
        deniedView.text = text
        receiverStatus.text = "Key destroyed. Ciphertext remains as noise."
        viewOnceBtn.isEnabled = false
        viewAgainBtn.isEnabled = false
        logFail("second view", text)
    }
}

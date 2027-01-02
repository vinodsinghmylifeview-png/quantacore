package live.quantacore.miner

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.View
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.SeekBar
import android.widget.Spinner
import android.widget.ArrayAdapter
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import com.google.zxing.BarcodeFormat
import com.journeyapps.barcodescanner.BarcodeEncoder
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.URL

class MainActivity : AppCompatActivity() {
    companion object {
        private const val PREFS = "qcr_app_prefs"
        private const val KEY_WALLET_ENC = "encrypted_wallet_json"
        private const val KEY_WALLET_ADDR = "wallet_address"
        private const val EXPLORER_BASE = "https://quantacore.live"
    }

    private val uiHandler = Handler(Looper.getMainLooper())

    // Unlocked wallet state (in memory only!)
    private var unlockedAddress: String = ""
    private var unlockedAlgoName: String = ""
    private var unlockedWalletJson: String = ""
    private var pendingMnemonic: String = ""
    private var cachedUtxosJson: String = "[]"

    // Root views
    private lateinit var viewSetup: View
    private lateinit var viewSeed: View
    private lateinit var viewUnlock: View
    private lateinit var viewMain: View
    private lateinit var bottomNav: View

    // Tabs
    private lateinit var tabMine: View
    private lateinit var tabWallet: View
    private lateinit var tabSend: View
    private lateinit var tabReceive: View
    private lateinit var navMine: Button
    private lateinit var navWallet: Button
    private lateinit var navSend: Button
    private lateinit var navReceive: Button

    // Setup / Seed / Unlock views
    private lateinit var setupAlgo: Spinner
    private lateinit var setupPass: EditText
    private lateinit var restorePhrase: EditText
    private lateinit var restorePass: EditText
    private lateinit var setupMsg: TextView
    private lateinit var seedWords: TextView
    private lateinit var unlockAddr: TextView
    private lateinit var unlockPass: EditText
    private lateinit var unlockMsg: TextView

    // Mining tab views
    private lateinit var poolInput: EditText
    private lateinit var threadsBar: SeekBar
    private lateinit var threadsLabel: TextView
    private lateinit var chargingCheck: CheckBox
    private lateinit var tempCheck: CheckBox
    private lateinit var toggleMineBtn: Button
    private lateinit var mineStatsView: TextView
    private lateinit var mineLogView: TextView

    // Wallet tab views
    private lateinit var walletBalView: TextView
    private lateinit var walletImmView: TextView
    private lateinit var walletHeightView: TextView
    private lateinit var walletAlgoView: TextView
    private lateinit var walletHistView: TextView
    private lateinit var walletUtxoSummary: TextView
    private lateinit var btnConsolidateUtxos: Button
    private lateinit var walletConsolidateMsg: TextView

    // Send tab views
    private lateinit var sendTo: EditText
    private lateinit var sendAmt: EditText
    private lateinit var sendFee: EditText
    private lateinit var sendBtn: Button
    private lateinit var sendMsg: TextView

    // Receive tab views
    private lateinit var recvQr: ImageView
    private lateinit var recvAddr: TextView

    // ZXing QR Scanner
    private val qrLauncher = registerForActivityResult(ScanContract()) { result ->
        val raw = result.contents ?: return@registerForActivityResult
        val cleaned = raw.trim().replace(Regex("^(quantacore|qcr):", RegexOption.IGNORE_CASE), "")
        sendTo.setText(cleaned)
        sendMsg.text = "Scanned: $cleaned"
        sendMsg.setTextColor(0xFF56D364.toInt())
    }

    // File Picker for importing desktop wallet.json
    private val importLauncher = registerForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        if (uri == null) return@registerForActivityResult
        try {
            val text = contentResolver.openInputStream(uri)?.bufferedReader()?.use(BufferedReader::readText) ?: return@registerForActivityResult
            val parsed = JSONObject(text)
            val addr = parsed.getString("address")
            parsed.getString("ciphertext_hex")
            getSharedPreferences(PREFS, MODE_PRIVATE).edit()
                .putString(KEY_WALLET_ENC, text)
                .putString(KEY_WALLET_ADDR, addr)
                .apply()
            showUnlock(addr, "Imported wallet.json! Enter your password to unlock.")
        } catch (e: Exception) {
            setupMsg.text = "Import failed: ${e.message}"
        }
    }

    private val mineUpdater = object : Runnable {
        override fun run() {
            val running = MiningService.isRunning
            toggleMineBtn.text = if (running) "⏹ Stop Mining" else "▶ Start Pool Mining"
            toggleMineBtn.setBackgroundColor(if (running) 0xFF9E2A2B.toInt() else 0xFF1F6FEB.toInt())
            mineStatsView.text = buildString {
                appendLine("Status   : ${MiningService.statusText}")
                appendLine("Hashrate : %.1f H/s".format(MiningService.hashrate))
                appendLine("Shares   : ${MiningService.acceptedShares}")
                appendLine("Owed     : ${MiningService.owedQcr} QCR")
                appendLine("Height   : #${MiningService.poolHeight}")
                append("Temp     : %.1f °C".format(MiningService.batteryTempC))
            }
            mineLogView.text = MiningService.lastLog
            uiHandler.postDelayed(this, 1000)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        bindViews()
        setupListeners()

        val prefs = getSharedPreferences(PREFS, MODE_PRIVATE)
        val savedEnc = prefs.getString(KEY_WALLET_ENC, null)
        val savedAddr = prefs.getString(KEY_WALLET_ADDR, null)
        if (!savedEnc.isNullOrEmpty() && !savedAddr.isNullOrEmpty()) {
            showUnlock(savedAddr, "")
        } else {
            showSetup()
        }
    }

    private fun bindViews() {
        viewSetup = findViewById(R.id.viewSetup)
        viewSeed = findViewById(R.id.viewSeed)
        viewUnlock = findViewById(R.id.viewUnlock)
        viewMain = findViewById(R.id.viewMain)
        bottomNav = findViewById(R.id.bottomNav)

        tabMine = findViewById(R.id.tabMine)
        tabWallet = findViewById(R.id.tabWallet)
        tabSend = findViewById(R.id.tabSend)
        tabReceive = findViewById(R.id.tabReceive)
        navMine = findViewById(R.id.navMine)
        navWallet = findViewById(R.id.navWallet)
        navSend = findViewById(R.id.navSend)
        navReceive = findViewById(R.id.navReceive)

        setupAlgo = findViewById(R.id.setupAlgo)
        setupPass = findViewById(R.id.setupPass)
        restorePhrase = findViewById(R.id.restorePhrase)
        restorePass = findViewById(R.id.restorePass)
        setupMsg = findViewById(R.id.setupMsg)
        seedWords = findViewById(R.id.seedWords)
        unlockAddr = findViewById(R.id.unlockAddr)
        unlockPass = findViewById(R.id.unlockPass)
        unlockMsg = findViewById(R.id.unlockMsg)

        setupAlgo.adapter = ArrayAdapter(
            this,
            android.R.layout.simple_spinner_dropdown_item,
            listOf("ML-DSA-65 (FIPS 204)", "SLH-DSA (FIPS 205)")
        )

        poolInput = findViewById(R.id.poolInput)
        threadsBar = findViewById(R.id.threadsBar)
        threadsLabel = findViewById(R.id.threadsLabel)
        chargingCheck = findViewById(R.id.chargingCheck)
        tempCheck = findViewById(R.id.tempCheck)
        toggleMineBtn = findViewById(R.id.toggleMineBtn)
        mineStatsView = findViewById(R.id.mineStatsView)
        mineLogView = findViewById(R.id.mineLogView)

        walletBalView = findViewById(R.id.walletBalView)
        walletImmView = findViewById(R.id.walletImmView)
        walletHeightView = findViewById(R.id.walletHeightView)
        walletAlgoView = findViewById(R.id.walletAlgoView)
        walletHistView = findViewById(R.id.walletHistView)
        walletUtxoSummary = findViewById(R.id.walletUtxoSummary)
        btnConsolidateUtxos = findViewById(R.id.btnConsolidateUtxos)
        walletConsolidateMsg = findViewById(R.id.walletConsolidateMsg)

        sendTo = findViewById(R.id.sendTo)
        sendAmt = findViewById(R.id.sendAmt)
        sendFee = findViewById(R.id.sendFee)
        sendBtn = findViewById(R.id.sendBtn)
        sendMsg = findViewById(R.id.sendMsg)

        recvQr = findViewById(R.id.recvQr)
        recvAddr = findViewById(R.id.recvAddr)

        val prefs = getSharedPreferences(PREFS, MODE_PRIVATE)
        poolInput.setText(prefs.getString("pool_url", "https://pool.quantacore.live"))
        val savedThreads = prefs.getInt("threads", 2).coerceIn(1, 4)
        threadsBar.progress = savedThreads - 1
        threadsLabel.text = "CPU Threads: $savedThreads"
        chargingCheck.isChecked = prefs.getBoolean("charging_only", true)
        tempCheck.isChecked = prefs.getBoolean("temp_guard", true)
    }

    private fun setupListeners() {
        findViewById<Button>(R.id.btnCreateWallet).setOnClickListener { doCreateWallet() }
        findViewById<Button>(R.id.btnRestoreWallet).setOnClickListener { doRestoreWallet() }
        findViewById<Button>(R.id.btnImportWallet).setOnClickListener { importLauncher.launch("*/*") }

        findViewById<Button>(R.id.btnCopySeed).setOnClickListener {
            copyToClipboard("QCR Seed", pendingMnemonic)
            toast("24-word seed copied!")
        }
        findViewById<Button>(R.id.btnSeedSaved).setOnClickListener {
            pendingMnemonic = ""
            enterMain()
        }

        findViewById<Button>(R.id.btnUnlock).setOnClickListener { doUnlock() }
        findViewById<Button>(R.id.btnSwitchWallet).setOnClickListener { showSetup() }

        navMine.setOnClickListener { switchTab(0) }
        navWallet.setOnClickListener { switchTab(1) }
        navSend.setOnClickListener { switchTab(2) }
        navReceive.setOnClickListener { switchTab(3) }

        threadsBar.setOnSeekBarChangeListener(object : SeekBar.OnSeekBarChangeListener {
            override fun onProgressChanged(sb: SeekBar?, p: Int, fromUser: Boolean) {
                threadsLabel.text = "CPU Threads: ${p + 1}"
            }
            override fun onStartTrackingTouch(sb: SeekBar?) {}
            override fun onStopTrackingTouch(sb: SeekBar?) {}
        })

        toggleMineBtn.setOnClickListener { doToggleMining() }

        findViewById<Button>(R.id.btnRefreshWallet).setOnClickListener { refreshWallet() }
        btnConsolidateUtxos.setOnClickListener { doConsolidateUtxos() }
        findViewById<Button>(R.id.btnLockWallet).setOnClickListener { doLockWallet() }
        findViewById<Button>(R.id.btnRemoveWallet).setOnClickListener { confirmRemoveWallet() }

        findViewById<Button>(R.id.btnScanQr).setOnClickListener {
            val opts = ScanOptions().apply {
                setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                setPrompt("Scan QuantaCore (qcr1...) QR Code")
                setBeepEnabled(false)
                setOrientationLocked(false)
            }
            qrLauncher.launch(opts)
        }
        sendBtn.setOnClickListener { doSendTx() }

        findViewById<Button>(R.id.btnCopyAddr).setOnClickListener {
            copyToClipboard("QCR Address", unlockedAddress)
            toast("Address copied!")
        }
        findViewById<Button>(R.id.btnShareAddr).setOnClickListener {
            val share = Intent(Intent.ACTION_SEND).apply {
                type = "text/plain"
                putExtra(Intent.EXTRA_TEXT, unlockedAddress)
            }
            startActivity(Intent.createChooser(share, "Share QCR Address"))
        }
    }

    private fun hideAll() {
        viewSetup.visibility = View.GONE
        viewSeed.visibility = View.GONE
        viewUnlock.visibility = View.GONE
        viewMain.visibility = View.GONE
        bottomNav.visibility = View.GONE
    }

    private fun showSetup() {
        hideAll()
        setupMsg.text = ""
        viewSetup.visibility = View.VISIBLE
    }

    private fun showUnlock(addr: String, msg: String) {
        hideAll()
        unlockAddr.text = addr
        unlockPass.setText("")
        unlockMsg.text = msg
        viewUnlock.visibility = View.VISIBLE
    }

    private fun enterMain() {
        hideAll()
        viewMain.visibility = View.VISIBLE
        bottomNav.visibility = View.VISIBLE
        walletAlgoView.text = "Algo: $unlockedAlgoName"
        recvAddr.text = unlockedAddress
        renderQr(unlockedAddress)
        switchTab(0)
        refreshWallet()
    }

    private fun switchTab(idx: Int) {
        val tabs = listOf(tabMine, tabWallet, tabSend, tabReceive)
        val navs = listOf(navMine, navWallet, navSend, navReceive)
        tabs.forEachIndexed { i, v -> v.visibility = if (i == idx) View.VISIBLE else View.GONE }
        navs.forEachIndexed { i, b ->
            b.setBackgroundColor(if (i == idx) 0xFF1C283E.toInt() else 0x00000000)
            b.setTextColor(if (i == idx) 0xFF5AD2FF.toInt() else 0xFF8B949E.toInt())
        }
        if (idx == 1) refreshWallet()
    }

    private fun doCreateWallet() {
        val pw = setupPass.text.toString()
        if (pw.isEmpty()) {
            setupMsg.text = "Please choose a password first."
            return
        }
        val algoId = if (setupAlgo.selectedItemPosition == 1) 2 else 1
        setupMsg.text = "Generating post-quantum wallet..."
        Thread {
            val res = JSONObject(NativeMiner.createWallet(algoId))
            if (!res.optBoolean("ok", false)) {
                runOnUiThread { setupMsg.text = res.optString("error", "Create failed") }
                return@Thread
            }
            val wjson = res.getString("wallet_json")
            val encRes = JSONObject(NativeMiner.encryptWalletJson(wjson, pw))
            if (!encRes.optBoolean("ok", false)) {
                runOnUiThread { setupMsg.text = encRes.optString("error", "Encrypt failed") }
                return@Thread
            }
            val addr = res.getString("address")
            getSharedPreferences(PREFS, MODE_PRIVATE).edit()
                .putString(KEY_WALLET_ENC, encRes.getString("encrypted_json"))
                .putString(KEY_WALLET_ADDR, addr)
                .apply()
            unlockedAddress = addr
            unlockedAlgoName = res.getString("algo_name")
            unlockedWalletJson = wjson
            pendingMnemonic = res.getString("mnemonic")
            runOnUiThread {
                setupPass.setText("")
                hideAll()
                seedWords.text = pendingMnemonic
                viewSeed.visibility = View.VISIBLE
            }
        }.start()
    }

    private fun doRestoreWallet() {
        val phrase = restorePhrase.text.toString().trim()
        val pw = restorePass.text.toString()
        if (phrase.isEmpty() || pw.isEmpty()) {
            setupMsg.text = "Enter both 24-word seed phrase and password."
            return
        }
        val algoId = if (setupAlgo.selectedItemPosition == 1) 2 else 1
        setupMsg.text = "Restoring wallet..."
        Thread {
            val res = JSONObject(NativeMiner.restoreWallet(algoId, phrase))
            if (!res.optBoolean("ok", false)) {
                runOnUiThread { setupMsg.text = res.optString("error", "Restore failed") }
                return@Thread
            }
            val wjson = res.getString("wallet_json")
            val encRes = JSONObject(NativeMiner.encryptWalletJson(wjson, pw))
            if (!encRes.optBoolean("ok", false)) {
                runOnUiThread { setupMsg.text = encRes.optString("error", "Encrypt failed") }
                return@Thread
            }
            val addr = res.getString("address")
            getSharedPreferences(PREFS, MODE_PRIVATE).edit()
                .putString(KEY_WALLET_ENC, encRes.getString("encrypted_json"))
                .putString(KEY_WALLET_ADDR, addr)
                .apply()
            unlockedAddress = addr
            unlockedAlgoName = res.getString("algo_name")
            unlockedWalletJson = wjson
            runOnUiThread {
                restorePhrase.setText("")
                restorePass.setText("")
                enterMain()
            }
        }.start()
    }

    private fun doUnlock() {
        val enc = getSharedPreferences(PREFS, MODE_PRIVATE).getString(KEY_WALLET_ENC, null) ?: return
        val pw = unlockPass.text.toString()
        if (pw.isEmpty()) {
            unlockMsg.text = "Enter your password."
            return
        }
        unlockMsg.text = "Decrypting wallet (Argon2id)..."
        Thread {
            val res = JSONObject(NativeMiner.decryptWalletJson(enc, pw))
            if (!res.optBoolean("ok", false)) {
                runOnUiThread { unlockMsg.text = res.optString("error", "Unlock failed") }
                return@Thread
            }
            unlockedAddress = res.getString("address")
            unlockedAlgoName = res.getString("algo_name")
            unlockedWalletJson = res.getString("wallet_json")
            runOnUiThread {
                unlockPass.setText("")
                enterMain()
            }
        }.start()
    }

    private fun doToggleMining() {
        if (MiningService.isRunning) {
            try {
                startService(Intent(this, MiningService::class.java).apply {
                    action = MiningService.ACTION_STOP
                })
            } catch (e: Exception) {
                MiningService.lastLog = "Stop error: ${e.message}"
            }
        } else {
            val poolUrl = poolInput.text.toString().trim()
            val threads = threadsBar.progress + 1
            getSharedPreferences(PREFS, MODE_PRIVATE).edit()
                .putString("pool_url", poolUrl)
                .putInt("threads", threads)
                .putBoolean("charging_only", chargingCheck.isChecked)
                .putBoolean("temp_guard", tempCheck.isChecked)
                .apply()
            val startIntent = Intent(this, MiningService::class.java).apply {
                action = MiningService.ACTION_START
                putExtra(MiningService.EXTRA_POOL_URL, poolUrl)
                putExtra(MiningService.EXTRA_ADDRESS, unlockedAddress)
                putExtra(MiningService.EXTRA_THREADS, threads)
                putExtra(MiningService.EXTRA_CHARGING_ONLY, chargingCheck.isChecked)
                putExtra(MiningService.EXTRA_MAX_TEMP_C, if (tempCheck.isChecked) 38.0 else 99.0)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                ContextCompat.startForegroundService(this, startIntent)
            } else {
                startService(startIntent)
            }
        }
    }

    private fun refreshWallet() {
        if (unlockedAddress.isEmpty()) return
        val addr = unlockedAddress
        Thread {
            try {
                val uJson = httpGet("$EXPLORER_BASE/api/utxos/$addr")
                val u = JSONObject(uJson)
                val utxosArr = u.getJSONArray("utxos")
                cachedUtxosJson = utxosArr.toString()
                var spendCount = 0
                var c100 = 0
                var c2500 = 0
                var c50k = 0
                var cGt = 0
                for (i in 0 until utxosArr.length()) {
                    val obj = utxosArr.getJSONObject(i)
                    if (!obj.optBoolean("spendable", false)) continue
                    spendCount++
                    val q = obj.optString("amount_qcr", "0").toDoubleOrNull() ?: 0.0
                    when {
                        q <= 100.0 -> c100++
                        q <= 2500.0 -> c2500++
                        q <= 50000.0 -> c50k++
                        else -> cGt++
                    }
                }
                val summaryText = "Spendable: $spendCount note(s)\n≤100: $c100 | 100–2.5k: $c2500 | 2.5k–50k: $c50k | >50k: $cGt"
                val spend = u.getString("spendable_qcr")
                val imm = u.getString("immature_qcr")
                val h = u.getLong("height")

                val aJson = httpGet("$EXPLORER_BASE/api/address/$addr")
                val a = JSONObject(aJson)
                val hist: JSONArray = a.optJSONArray("history") ?: JSONArray()
                val sb = StringBuilder()
                val show = hist.length().coerceAtMost(12)
                if (show == 0) {
                    sb.append("No incoming transactions yet.")
                } else {
                    for (i in 0 until show) {
                        val it = hist.getJSONObject(i)
                        val label = if (it.optBoolean("is_coinbase", false)) "Mined" else "Received"
                        sb.appendLine("#${it.optLong("height")} • $label +${it.optString("received_qcr")} QCR (${it.optLong("confirmations")} conf)")
                    }
                }
                runOnUiThread {
                    walletBalView.text = "$spend QCR"
                    walletImmView.text = "Immature: $imm QCR"
                    walletHeightView.text = "Height: #$h"
                    walletHistView.text = sb.toString().trim()
                    walletUtxoSummary.text = summaryText
                    btnConsolidateUtxos.visibility = if (spendCount >= 2) View.VISIBLE else View.GONE
                }
            } catch (e: Exception) {
                runOnUiThread { walletHistView.text = "Sync error: ${e.message}" }
            }
        }.start()
    }

    private fun doConsolidateUtxos() {
        if (unlockedAddress.isEmpty() || unlockedWalletJson.isEmpty()) return
        btnConsolidateUtxos.isEnabled = false
        walletConsolidateMsg.visibility = View.VISIBLE
        walletConsolidateMsg.text = "Consolidating up to 200 small UTXOs..."
        walletConsolidateMsg.setTextColor(0xFFE3B341.toInt())
        Thread {
            try {
                val uJson = httpGet("$EXPLORER_BASE/api/utxos/$unlockedAddress")
                val utxosArr = JSONObject(uJson).getJSONArray("utxos")
                val spendable = mutableListOf<JSONObject>()
                for (i in 0 until utxosArr.length()) {
                    val obj = utxosArr.getJSONObject(i)
                    if (obj.optBoolean("spendable", false)) spendable.add(obj)
                }
                if (spendable.size < 2) {
                    runOnUiThread {
                        walletConsolidateMsg.text = "Need at least 2 spendable UTXOs."
                        walletConsolidateMsg.setTextColor(0xFFE3B341.toInt())
                        btnConsolidateUtxos.isEnabled = true
                    }
                    return@Thread
                }
                spendable.sortBy { it.optLong("amount", 0L) }
                val batch = spendable.take(200)
                val feeQuanta = 1_000_000L // 0.01 QCR
                var sumQuanta = 0L
                val batchJson = JSONArray()
                for (obj in batch) {
                    sumQuanta += obj.optLong("amount", 0L)
                    batchJson.put(obj)
                }
                if (sumQuanta <= feeQuanta) {
                    runOnUiThread {
                        walletConsolidateMsg.text = "Balance too low for 0.01 QCR consolidation fee."
                        walletConsolidateMsg.setTextColor(0xFFF85149.toInt())
                        btnConsolidateUtxos.isEnabled = true
                    }
                    return@Thread
                }
                val outQcr = String.format(java.util.Locale.US, "%.8f", (sumQuanta - feeQuanta) / 1e8)
                val signed = JSONObject(
                    NativeMiner.signTransaction(
                        unlockedWalletJson,
                        batchJson.toString(),
                        unlockedAddress,
                        outQcr,
                        "0.01"
                    )
                )
                if (!signed.optBoolean("ok", false)) {
                    runOnUiThread {
                        walletConsolidateMsg.text = signed.optString("error", "Consolidation sign failed")
                        walletConsolidateMsg.setTextColor(0xFFF85149.toInt())
                        btnConsolidateUtxos.isEnabled = true
                    }
                    return@Thread
                }
                val body = JSONObject().put("tx_hex", signed.getString("tx_hex")).toString()
                val out = JSONObject(httpPost("$EXPLORER_BASE/api/tx/submit", body))
                runOnUiThread {
                    if (out.optBoolean("ok", false)) {
                        walletConsolidateMsg.text = "Merged ${batch.size} UTXOs → $outQcr QCR!\nTxID: ${out.getString("txid")}"
                        walletConsolidateMsg.setTextColor(0xFF56D364.toInt())
                        refreshWallet()
                    } else {
                        walletConsolidateMsg.text = out.optString("error", "Broadcast failed")
                        walletConsolidateMsg.setTextColor(0xFFF85149.toInt())
                    }
                    btnConsolidateUtxos.isEnabled = true
                }
            } catch (e: Exception) {
                runOnUiThread {
                    walletConsolidateMsg.text = "Consolidate failed: ${e.message}"
                    walletConsolidateMsg.setTextColor(0xFFF85149.toInt())
                    btnConsolidateUtxos.isEnabled = true
                }
            }
        }.start()
    }

    private fun doSendTx() {
        val to = sendTo.text.toString().trim()
        val amt = sendAmt.text.toString().trim()
        val fee = sendFee.text.toString().trim()
        if (to.isEmpty() || amt.isEmpty() || fee.isEmpty()) {
            sendMsg.text = "Fill recipient, amount, and fee."
            sendMsg.setTextColor(0xFFF85149.toInt())
            return
        }
        sendBtn.isEnabled = false
        sendMsg.text = "Fetching UTXOs & signing locally..."
        sendMsg.setTextColor(0xFFE3B341.toInt())
        Thread {
            try {
                val uJson = httpGet("$EXPLORER_BASE/api/utxos/$unlockedAddress")
                val utxosArr = JSONObject(uJson).getJSONArray("utxos").toString()
                val signed = JSONObject(
                    NativeMiner.signTransaction(unlockedWalletJson, utxosArr, to, amt, fee)
                )
                if (!signed.optBoolean("ok", false)) {
                    runOnUiThread {
                        sendMsg.text = signed.optString("error", "Sign failed")
                        sendMsg.setTextColor(0xFFF85149.toInt())
                        sendBtn.isEnabled = true
                    }
                    return@Thread
                }
                val body = JSONObject().put("tx_hex", signed.getString("tx_hex")).toString()
                val out = JSONObject(httpPost("$EXPLORER_BASE/api/tx/submit", body))
                runOnUiThread {
                    if (out.optBoolean("ok", false)) {
                        sendMsg.text = "Sent ${signed.getString("amount_qcr")} QCR!\nTxID: ${out.getString("txid")}"
                        sendMsg.setTextColor(0xFF56D364.toInt())
                        sendAmt.setText("")
                        refreshWallet()
                    } else {
                        sendMsg.text = out.optString("error", "Broadcast failed")
                        sendMsg.setTextColor(0xFFF85149.toInt())
                    }
                    sendBtn.isEnabled = true
                }
            } catch (e: Exception) {
                runOnUiThread {
                    sendMsg.text = "Send failed: ${e.message}"
                    sendMsg.setTextColor(0xFFF85149.toInt())
                    sendBtn.isEnabled = true
                }
            }
        }.start()
    }

    private fun doLockWallet() {
        val addr = unlockedAddress
        unlockedWalletJson = ""
        showUnlock(addr, "Wallet locked.")
    }

    private fun confirmRemoveWallet() {
        AlertDialog.Builder(this)
            .setTitle("Remove Wallet?")
            .setMessage("Make sure you saved your 24-word seed phrase offline before removing this wallet.")
            .setPositiveButton("Remove") { _, _ ->
                getSharedPreferences(PREFS, MODE_PRIVATE).edit()
                    .remove(KEY_WALLET_ENC)
                    .remove(KEY_WALLET_ADDR)
                    .apply()
                unlockedAddress = ""
                unlockedWalletJson = ""
                showSetup()
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun renderQr(text: String) {
        try {
            val encoder = BarcodeEncoder()
            val bmp = encoder.encodeBitmap(text, BarcodeFormat.QR_CODE, 520, 520)
            recvQr.setImageBitmap(bmp)
        } catch (_: Exception) {}
    }

    private fun copyToClipboard(label: String, text: String) {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText(label, text))
    }

    private fun toast(msg: String) = Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()

    private fun httpGet(urlStr: String): String {
        val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
            connectTimeout = 8000
            readTimeout = 8000
            requestMethod = "GET"
        }
        return conn.inputStream.bufferedReader().use(BufferedReader::readText).also { conn.disconnect() }
    }

    private fun httpPost(urlStr: String, body: String): String {
        val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
            connectTimeout = 10000
            readTimeout = 10000
            requestMethod = "POST"
            doOutput = true
            setRequestProperty("Content-Type", "application/json")
        }
        OutputStreamWriter(conn.outputStream).use { it.write(body) }
        val stream = if (conn.responseCode in 200..299) conn.inputStream else conn.errorStream
        return stream.bufferedReader().use(BufferedReader::readText).also { conn.disconnect() }
    }

    override fun onResume() {
        super.onResume()
        uiHandler.post(mineUpdater)
    }

    override fun onPause() {
        uiHandler.removeCallbacks(mineUpdater)
        super.onPause()
    }
}

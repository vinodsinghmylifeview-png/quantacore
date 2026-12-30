package live.quantacore.miner

import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.SeekBar
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat

class MainActivity : AppCompatActivity() {
    private val uiHandler = Handler(Looper.getMainLooper())
    private lateinit var poolInput: EditText
    private lateinit var addrInput: EditText
    private lateinit var threadsBar: SeekBar
    private lateinit var threadsLabel: TextView
    private lateinit var chargingCheck: CheckBox
    private lateinit var tempCheck: CheckBox
    private lateinit var toggleBtn: Button
    private lateinit var statsView: TextView
    private lateinit var logView: TextView

    private val updater = object : Runnable {
        override fun run() {
            val running = MiningService.isRunning
            toggleBtn.text = if (running) "⏹ Stop Mining" else "▶ Start Pool Mining"
            toggleBtn.setBackgroundColor(if (running) 0xFF9E2A2B.toInt() else 0xFF1F6FEB.toInt())
            statsView.text = buildString {
                appendLine("Status   : ${MiningService.statusText}")
                appendLine("Hashrate : %.1f H/s".format(MiningService.hashrate))
                appendLine("Shares   : ${MiningService.acceptedShares}")
                appendLine("Owed     : ${MiningService.owedQcr} QCR")
                appendLine("Height   : #${MiningService.poolHeight}")
                append("Temp     : %.1f °C".format(MiningService.batteryTempC))
            }
            logView.text = MiningService.lastLog
            uiHandler.postDelayed(this, 1000)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        poolInput = findViewById(R.id.poolInput)
        addrInput = findViewById(R.id.addrInput)
        threadsBar = findViewById(R.id.threadsBar)
        threadsLabel = findViewById(R.id.threadsLabel)
        chargingCheck = findViewById(R.id.chargingCheck)
        tempCheck = findViewById(R.id.tempCheck)
        toggleBtn = findViewById(R.id.toggleBtn)
        statsView = findViewById(R.id.statsView)
        logView = findViewById(R.id.logView)

        val prefs = getSharedPreferences("qcr_miner", MODE_PRIVATE)
        poolInput.setText(prefs.getString("pool_url", "https://pool.quantacore.live"))
        addrInput.setText(prefs.getString("address", ""))
        val savedThreads = prefs.getInt("threads", 2).coerceIn(1, 4)
        threadsBar.progress = savedThreads - 1
        threadsLabel.text = "CPU Threads: $savedThreads"
        chargingCheck.isChecked = prefs.getBoolean("charging_only", true)
        tempCheck.isChecked = prefs.getBoolean("temp_guard", true)

        threadsBar.setOnSeekBarChangeListener(object : SeekBar.OnSeekBarChangeListener {
            override fun onProgressChanged(sb: SeekBar?, p: Int, fromUser: Boolean) {
                threadsLabel.text = "CPU Threads: ${p + 1}"
            }
            override fun onStartTrackingTouch(sb: SeekBar?) {}
            override fun onStopTrackingTouch(sb: SeekBar?) {}
        })

        toggleBtn.setOnClickListener {
            if (MiningService.isRunning) {
                try {
                    val stopIntent = Intent(this, MiningService::class.java).apply {
                        action = MiningService.ACTION_STOP
                    }
                    startService(stopIntent)
                } catch (e: Exception) {
                    MiningService.lastLog = "Stop error: ${e.message}"
                }
            } else {
                val poolUrl = poolInput.text.toString().trim()
                val addr = addrInput.text.toString().trim()
                if (!addr.startsWith("qcr1")) {
                    MiningService.lastLog = "Enter a valid qcr1... wallet address first!"
                    return@setOnClickListener
                }
                val threads = threadsBar.progress + 1
                prefs.edit()
                    .putString("pool_url", poolUrl)
                    .putString("address", addr)
                    .putInt("threads", threads)
                    .putBoolean("charging_only", chargingCheck.isChecked)
                    .putBoolean("temp_guard", tempCheck.isChecked)
                    .apply()

                val startIntent = Intent(this, MiningService::class.java).apply {
                    action = MiningService.ACTION_START
                    putExtra(MiningService.EXTRA_POOL_URL, poolUrl)
                    putExtra(MiningService.EXTRA_ADDRESS, addr)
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
    }

    override fun onResume() {
        super.onResume()
        uiHandler.post(updater)
    }

    override fun onPause() {
        uiHandler.removeCallbacks(updater)
        super.onPause()
    }
}

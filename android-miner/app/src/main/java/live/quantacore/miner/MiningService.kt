package live.quantacore.miner

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.BatteryManager
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import androidx.core.app.NotificationCompat
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import kotlin.random.Random

class MiningService : Service() {
    companion object {
        const val ACTION_START = "live.quantacore.miner.START"
        const val ACTION_STOP = "live.quantacore.miner.STOP"
        const val EXTRA_POOL_URL = "pool_url"
        const val EXTRA_ADDRESS = "address"
        const val EXTRA_THREADS = "threads"
        const val EXTRA_CHARGING_ONLY = "charging_only"
        const val EXTRA_MAX_TEMP_C = "max_temp_c"

        private const val CHANNEL_ID = "qcr_miner_channel"
        private const val NOTIF_ID = 1001

        @Volatile var isRunning = false
        @Volatile var statusText = "IDLE"
        @Volatile var hashrate = 0.0
        @Volatile var acceptedShares = 0L
        @Volatile var owedQcr = "0.00000000"
        @Volatile var poolHeight = 0L
        @Volatile var batteryTempC = 0.0
        @Volatile var lastLog = "Ready."
    }

    private val stopFlag = AtomicBoolean(false)
    private val totalHashes = AtomicLong(0L)
    private var wakeLock: PowerManager.WakeLock? = null
    private val workers = CopyOnWriteArrayList<Thread>()

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopMining()
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                    stopForeground(STOP_FOREGROUND_REMOVE)
                } else {
                    @Suppress("DEPRECATION")
                    stopForeground(true)
                }
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_START -> {
                if (isRunning) return START_STICKY
                val poolUrl = (intent.getStringExtra(EXTRA_POOL_URL) ?: "https://pool.quantacore.live").trimEnd('/')
                val address = (intent.getStringExtra(EXTRA_ADDRESS) ?: "").trim()
                val threads = intent.getIntExtra(EXTRA_THREADS, 2).coerceIn(1, 4)
                val chargingOnly = intent.getBooleanExtra(EXTRA_CHARGING_ONLY, true)
                val maxTempC = intent.getDoubleExtra(EXTRA_MAX_TEMP_C, 38.0)

                startForeground(NOTIF_ID, buildNotification("Starting QuantaCore Miner..."))
                startMining(poolUrl, address, threads, chargingOnly, maxTempC)
            }
        }
        return START_STICKY
    }

    private fun startMining(
        poolUrl: String,
        address: String,
        threads: Int,
        chargingOnly: Boolean,
        maxTempC: Double
    ) {
        isRunning = true
        stopFlag.set(false)
        totalHashes.set(0L)
        statusText = "CONNECTING"
        lastLog = "Connecting to $poolUrl ($threads thread(s))..."

        val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
        wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "QuantaCoreMiner::WakeLock").apply {
            acquire(12 * 60 * 60 * 1000L)
        }

        // Monitor thread: updates hashrate & foreground notification every 2s
        val monitor = Thread {
            var prevHashes = 0L
            var prevTime = System.currentTimeMillis()
            try {
                while (!stopFlag.get() && !Thread.currentThread().isInterrupted) {
                    Thread.sleep(2000)
                    if (stopFlag.get()) break
                    val now = System.currentTimeMillis()
                    val h = totalHashes.get()
                    val dt = ((now - prevTime).coerceAtLeast(100)) / 1000.0
                    hashrate = (h - prevHashes) / dt
                    prevHashes = h
                    prevTime = now
                    updateBatteryInfo()
                    updateNotification(
                        "$statusText • %.1f H/s • Shares: $acceptedShares • %.1f°C".format(hashrate, batteryTempC)
                    )
                }
            } catch (_: InterruptedException) {
                // Clean exit when user taps Stop Mining
            } catch (_: Exception) {
            }
        }
        monitor.start()
        workers.add(monitor)

        // Worker threads: fetch pool job & run native ARM64 Rust Argon2id PoW
        for (tid in 0 until threads) {
            val worker = Thread {
                android.os.Process.setThreadPriority(android.os.Process.THREAD_PRIORITY_BACKGROUND)
                var nonceCursor = Random.nextLong(1, 1_000_000_000L) + (tid * 100_000_000L)
                while (!stopFlag.get() && !Thread.currentThread().isInterrupted) {
                    try {
                        val (charging, tempC) = updateBatteryInfo()
                        if (chargingOnly && !charging) {
                            statusText = "PAUSED (NOT CHARGING)"
                            lastLog = "Paused: plug in charger (or disable Charging-Only)."
                            Thread.sleep(3000)
                            continue
                        }
                        if (tempC > maxTempC) {
                            statusText = "PAUSED (TEMP %.1f°C)".format(tempC)
                            lastLog = "Thermal guard paused mining at %.1f°C (max %.1f°C).".format(tempC, maxTempC)
                            Thread.sleep(5000)
                            continue
                        }

                        val jobJson = httpGet("$poolUrl/api/pool/work")
                        if (stopFlag.get()) break
                        val job = JSONObject(jobJson)
                        val jobId = job.getLong("job_id")
                        poolHeight = job.getLong("height")
                        val headerHex = job.getString("header_hex")
                        val netId = job.getInt("network_id")
                        val shareBits = job.getLong("share_bits")
                        val memKib = job.getInt("argon2_mem_kib")
                        val timeCost = job.getInt("argon2_time_cost")

                        statusText = "MINING"
                        val raw = NativeMiner.mineBatch(
                            headerHex,
                            netId,
                            shareBits,
                            memKib,
                            timeCost,
                            nonceCursor,
                            4
                        )
                        if (stopFlag.get()) break
                        val res = JSONObject(raw)
                        val didHashes = res.optLong("hashes", 0L)
                        totalHashes.addAndGet(didHashes)
                        nonceCursor += didHashes.coerceAtLeast(1L)

                        if (res.optBoolean("found", false)) {
                            val nonce = res.getLong("nonce")
                            val payload = JSONObject()
                                .put("job_id", jobId)
                                .put("nonce", nonce)
                                .put("address", address)
                            val resp = httpPost("$poolUrl/api/pool/submit", payload.toString())
                            val out = JSONObject(resp)
                            if (out.optBoolean("accepted", false)) {
                                acceptedShares += 1
                                owedQcr = out.optString("my_owed_qcr", owedQcr)
                                lastLog = if (out.optBoolean("is_block", false)) {
                                    "BLOCK #${out.optLong("block_height")} FOUND! Owed: $owedQcr QCR"
                                } else {
                                    "Share #$acceptedShares accepted! Owed: $owedQcr QCR"
                                }
                            } else {
                                lastLog = "Share rejected: ${out.optString("error", "stale")}"
                            }
                        } else {
                            lastLog = "Mining job #$jobId (height #$poolHeight)..."
                        }
                    } catch (_: InterruptedException) {
                        break
                    } catch (e: Exception) {
                        if (stopFlag.get()) break
                        statusText = "RETRYING"
                        lastLog = "Pool error: ${e.message}"
                        try {
                            Thread.sleep(3000)
                        } catch (_: InterruptedException) {
                            break
                        }
                    }
                }
            }
            worker.start()
            workers.add(worker)
        }
    }

    private fun stopMining() {
        stopFlag.set(true)
        isRunning = false
        statusText = "IDLE"
        hashrate = 0.0
        lastLog = "Stopped."
        workers.forEach { it.interrupt() }
        workers.clear()
        try {
            wakeLock?.let { if (it.isHeld) it.release() }
        } catch (_: Exception) {}
        wakeLock = null
    }

    override fun onDestroy() {
        stopMining()
        super.onDestroy()
    }

    private fun updateBatteryInfo(): Pair<Boolean, Double> {
        val intent = registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        val plugged = intent?.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0) ?: 0
        val tempTenths = intent?.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, 0) ?: 0
        val tempC = tempTenths / 10.0
        batteryTempC = tempC
        return Pair(plugged != 0, tempC)
    }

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
            connectTimeout = 8000
            readTimeout = 8000
            requestMethod = "POST"
            doOutput = true
            setRequestProperty("Content-Type", "application/json")
        }
        OutputStreamWriter(conn.outputStream).use { it.write(body) }
        val stream = if (conn.responseCode in 200..299) conn.inputStream else conn.errorStream
        return stream.bufferedReader().use(BufferedReader::readText).also { conn.disconnect() }
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val ch = NotificationChannel(
                CHANNEL_ID,
                "QuantaCore Miner",
                NotificationManager.IMPORTANCE_LOW
            )
            getSystemService(NotificationManager::class.java).createNotificationChannel(ch)
        }
    }

    private fun buildNotification(text: String): Notification {
        val pi = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("QuantaCore (QCR) Pool Miner")
            .setContentText(text)
            .setSmallIcon(R.drawable.ic_qcr_stat)
            .setContentIntent(pi)
            .setOngoing(true)
            .build()
    }

    private fun updateNotification(text: String) {
        getSystemService(NotificationManager::class.java).notify(NOTIF_ID, buildNotification(text))
    }
}

package io.github.artur0vi4.telegate

import android.Manifest
import android.content.ActivityNotFoundException
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.Spinner
import android.widget.TextView
import android.widget.Toast
import android.widget.ToggleButton
import androidx.appcompat.app.AppCompatActivity
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat

/**
 * Тёмный минималистичный UI TELEGATE для Android: статус, запуск/остановка,
 * «Применить в Telegram» (tg://socks), стратегия, автозапуск, счётчики
 * трафика и журнал движка.
 */
class MainActivity : AppCompatActivity() {

    private lateinit var statusView: TextView
    private lateinit var toggle: ToggleButton
    private lateinit var strategy: Spinner
    private lateinit var autostart: androidx.appcompat.widget.SwitchCompat
    private lateinit var trafficView: TextView
    private lateinit var logView: TextView

    private val uiTick = object : Runnable {
        override fun run() {
            refresh()
            statusView.postDelayed(this, 1000)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        statusView = findViewById(R.id.status)
        toggle = findViewById(R.id.toggle)
        strategy = findViewById(R.id.strategy)
        autostart = findViewById(R.id.autostart)
        trafficView = findViewById(R.id.traffic)
        logView = findViewById(R.id.log)

        strategy.adapter = ArrayAdapter(
            this,
            android.R.layout.simple_spinner_dropdown_item,
            arrayOf(
                getString(R.string.strategy_auto),
                getString(R.string.strategy_wss_only),
            ),
        )
        val prefs = getSharedPreferences(TelegateA.PREFS, MODE_PRIVATE)
        strategy.setSelection(if (prefs.getString(TelegateA.PREF_STRATEGY, "AUTO") == "WSS_ONLY") 1 else 0)
        strategy.onItemSelectedListener = object : android.widget.AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: android.widget.AdapterView<*>?, view: android.view.View?, position: Int, id: Long) {
                val value = if (position == 1) "WSS_ONLY" else "AUTO"
                prefs.edit().putString(TelegateA.PREF_STRATEGY, value).apply()
            }

            override fun onNothingSelected(parent: android.widget.AdapterView<*>?) {}
        }

        autostart.isChecked = prefs.getBoolean(TelegateA.PREF_AUTOSTART, true)
        autostart.setOnCheckedChangeListener { _, checked ->
            prefs.edit().putBoolean(TelegateA.PREF_AUTOSTART, checked).apply()
            BootReceiver.setEnabled(this, checked)
        }

        toggle.setOnCheckedChangeListener { _, checked ->
            if (checked) launchService() else stopEngine()
        }

        findViewById<Button>(R.id.applyTelegram).setOnClickListener { applyToTelegram() }
        findViewById<Button>(R.id.miuiHint).setOnClickListener { showAutostartHint() }

        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            ActivityCompat.requestPermissions(this, arrayOf(Manifest.permission.POST_NOTIFICATIONS), 1)
        }
    }

    override fun onStart() {
        super.onStart()
        statusView.post(uiTick)
    }

    override fun onStop() {
        super.onStop()
        statusView.removeCallbacks(uiTick)
    }

    private fun refresh() {
        val running = getSharedPreferences(TelegateA.PREFS, MODE_PRIVATE)
            .getBoolean("running", false)
        statusView.setText(if (running) R.string.status_running else R.string.status_stopped)
        toggle.isChecked = running
        val prefs = getSharedPreferences(TelegateA.PREFS, MODE_PRIVATE)
        val tx = prefs.getLong("tx_bytes", 0)
        val rx = prefs.getLong("rx_bytes", 0)
        trafficView.text = getString(R.string.traffic_fmt, formatBytes(tx), formatBytes(rx))
        logView.text = readLogTail()
    }

    private fun readLogTail(): String = try {
        val file = java.io.File(filesDir, "engine.log")
        if (file.exists()) {
            val bytes = file.takeIf { it.length() > 32 * 1024 }?.let {
                java.io.RandomAccessFile(it, "r").use { raf ->
                    raf.seek(it.length() - 32 * 1024)
                    val buf = ByteArray(32 * 1024)
                    raf.readFully(buf)
                    buf
                }
            } ?: file.readBytes()
            String(bytes, Charsets.UTF_8).takeLast(8000)
        } else getString(R.string.log_empty)
    } catch (_: Exception) {
        getString(R.string.log_empty)
    }

    private fun formatBytes(b: Long): String = when {
        b >= 1 shl 30 -> "%.1f ГБ".format(b / 1073741824.0)
        b >= 1 shl 20 -> "%.1f МБ".format(b / 1048576.0)
        b >= 1 shl 10 -> "%.1f КБ".format(b / 1024.0)
        else -> "$b Б"
    }

    private fun launchService() {
        val intent = Intent(this, TelegateA::class.java)
            .setAction(TelegateA.ACTION_START)
        ContextCompat.startForegroundService(this, intent)
        Toast.makeText(this, R.string.starting, Toast.LENGTH_SHORT).show()
    }

    private fun stopEngine() {
        val intent = Intent(this, TelegateA::class.java)
            .setAction(TelegateA.ACTION_STOP)
        startService(intent)
    }

    /** Открыть Telegram с готовой SOCKS5-конфигурацией локального прокси. */
    private fun applyToTelegram() {
        val tg = Uri.parse("tg://socks?server=127.0.0.1&port=${TelegateA.ENGINE_PORT}")
        try {
            startActivity(Intent(Intent.ACTION_VIEW, tg).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            return
        } catch (_: ActivityNotFoundException) {
        }
        val web = Uri.parse("https://t.me/socks?server=127.0.0.1&port=${TelegateA.ENGINE_PORT}")
        try {
            startActivity(Intent(Intent.ACTION_VIEW, web))
        } catch (_: Exception) {
            Toast.makeText(this, R.string.apply_no_tg, Toast.LENGTH_LONG).show()
        }
    }

    private fun showAutostartHint() {
        androidx.appcompat.app.AlertDialog.Builder(this)
            .setTitle(R.string.miui_title)
            .setMessage(R.string.miui_text)
            .setPositiveButton(android.R.string.ok, null)
            .show()
    }
}

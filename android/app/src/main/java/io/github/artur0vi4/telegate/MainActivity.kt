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
 * Терминальный UI TELEGATE для Android (фосфор на чёрном): статус с мигающим
 * курсором, крупный пуск/остановка, «Применить в Telegram» (tg://socks),
 * стратегия, автозапуск, счётчики трафика и компактное терминальное окошко
 * журнала движка (хвост лога, полный лог — через «Собрать отчёт»).
 */
class MainActivity : AppCompatActivity() {

    private lateinit var statusView: TextView
    private lateinit var toggle: ToggleButton
    private lateinit var strategy: Spinner
    private lateinit var autostart: androidx.appcompat.widget.SwitchCompat
    private lateinit var trafficView: TextView
    private lateinit var logView: TextView
    private lateinit var logScroll: android.widget.ScrollView
    private var blinkOn = true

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
        logScroll = findViewById(R.id.logScroll)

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
            runCatching { if (checked) launchService() else stopEngine() }.onFailure {
                CrashLog.write(this, "toggle", it)
                Toast.makeText(this, "Сбой: ${it::class.java.simpleName}: ${it.message}", Toast.LENGTH_LONG).show()
            }
        }

        findViewById<Button>(R.id.applyTelegram).setOnClickListener { applyToTelegram() }
        findViewById<Button>(R.id.copyReport).setOnClickListener { copyReport() }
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
        // Цвет статуса и мигающий курсор терминала: раз в секунду тикаем.
        statusView.setTextColor(
            ContextCompat.getColor(this, if (running) R.color.accent else R.color.stopped)
        )
        blinkOn = !blinkOn
        statusView.text = "${statusView.text} ${if (blinkOn) "█" else " "}"
        toggle.isChecked = running
        val prefs = getSharedPreferences(TelegateA.PREFS, MODE_PRIVATE)
        val tx = prefs.getLong("tx_bytes", 0)
        val rx = prefs.getLong("rx_bytes", 0)
        trafficView.text = getString(R.string.traffic_fmt, formatBytes(tx), formatBytes(rx))
        logView.text = listOfNotNull(crashTail(), engineTail().takeIf { it.isNotEmpty() })
            .joinToString("\n\n")
            .ifEmpty { getString(R.string.log_empty) }
        // Хвост журнала всегда «прибит» к низу окошка, как в терминале.
        logScroll.post { logScroll.fullScroll(android.view.View.FOCUS_DOWN) }
    }

    /** Хвост crash.log — сюда попадают сбои сервиса, движка и необработанные исключения. */
    private fun crashTail(): String? = try {
        val f = CrashLog.file(this)
        if (f.exists()) "[СБОЙ]\n" + f.readText().takeLast(1200) else null
    } catch (_: Exception) {
        null
    }

    /** Хвост engine.log — рабочий журнал движка. */
    private fun engineTail(): String = try {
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
            String(bytes, Charsets.UTF_8).takeLast(3000)
        } else ""
    } catch (_: Exception) {
        ""
    }

    /** Отчёт для разбора сбоев: версия, Android, crash.log и журнал движка — в буфер обмена. */
    private fun copyReport() {
        val crash = CrashLog.file(this)
        val engine = java.io.File(filesDir, "engine.log")
        if (!crash.exists() && !engine.exists()) {
            Toast.makeText(this, R.string.report_empty, Toast.LENGTH_SHORT).show()
            return
        }
        val version = try {
            packageManager.getPackageInfo(packageName, 0).versionName ?: "?"
        } catch (_: Exception) {
            "?"
        }
        val text = buildString {
            append("TelegateA ").append(version)
            append(" · Android ").append(android.os.Build.VERSION.RELEASE)
            append(" (SDK ").append(android.os.Build.VERSION.SDK_INT).append(")")
            if (crash.exists()) {
                append("\n\n--- crash.log ---\n")
                append(crash.readText().takeLast(8000))
            }
            if (engine.exists()) {
                append("\n\n--- engine.log ---\n")
                append(engine.readText().takeLast(8000))
            }
        }
        val cm = getSystemService(android.content.ClipboardManager::class.java)
        cm.setPrimaryClip(android.content.ClipData.newPlainText("TelegateA report", text))
        Toast.makeText(this, R.string.report_copied, Toast.LENGTH_SHORT).show()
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

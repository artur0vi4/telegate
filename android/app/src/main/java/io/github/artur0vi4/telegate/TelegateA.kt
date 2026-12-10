package io.github.artur0vi4.telegate

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import kotlinx.coroutines.GlobalScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import io.github.artur0vi4.telegate.engine.Logger
import io.github.artur0vi4.telegate.engine.Routes
import io.github.artur0vi4.telegate.engine.TelegramProxy
import java.io.File

/**
 * Сервис TelegateA: локальный SOCKS5-прокси Telegram (127.0.0.1:1353) —
 * без VpnService. Telegram сам подключается к прокси через свою настройку
 * SOCKS5 (кнопка «Применить в Telegram» открывает tg://socks-ссылку),
 * движок маршрутизирует его через WSS-релеи/фронты Cloudflare/прямой TCP.
 * Схема как в Tunneljet: только трафик Telegram, без TUN-интерфейса,
 * без системного диалога разрешения и без нативного tun2socks.
 */
class TelegateA : Service() {

    companion object {
        const val ACTION_START = "io.github.artur0vi4.telegate.START"
        const val ACTION_STOP = "io.github.artur0vi4.telegate.STOP"
        const val CHANNEL_ID = "telegate-a"
        const val NOTIFICATION_ID = 1
        const val ENGINE_PORT = 1353

        const val PREFS = "telegate"
        const val PREF_STRATEGY = "strategy"
        const val PREF_AUTOSTART = "autostart"

        @Volatile
        var isRunning: Boolean = false
            private set
    }

    private var proxy: TelegramProxy? = null
    private val logger = Logger()
    private var statsJob: kotlinx.coroutines.Job? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopEngine()
                stopSelf()
                return START_NOT_STICKY
            }
            else -> {
                startForeground(NOTIFICATION_ID, buildNotification())
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    startForeground(
                        NOTIFICATION_ID,
                        buildNotification(),
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
                    )
                }
                if (!isRunning) {
                    startEngine()
                }
                return START_STICKY
            }
        }
    }

    override fun onDestroy() {
        stopEngine()
        super.onDestroy()
    }

    // ---- движок ----

    private fun startEngine(): Boolean {
        if (isRunning) return true

        val config = TelegramProxy.EngineConfig(
            host = "127.0.0.1",
            port = ENGINE_PORT,
            strategy = strategyFromPrefs(),
            routeHealthPath = File(filesDir, "route_health.txt").absolutePath,
            logFile = File(filesDir, "engine.log").absolutePath,
            onLog = { logger.write(it) },
        )
        val engine = TelegramProxy(config)
        try {
            engine.start()
        } catch (e: Exception) {
            logger.write("движок не запустился: ${e.message}")
            updateState(false)
            return false
        }
        proxy = engine
        updateState(true)
        logger.write("TELEGATE запущен: локальный SOCKS5 127.0.0.1:$ENGINE_PORT (стратегия ${config.strategy})")
        // статистика для UI (UI-процесс читает SharedPreferences)
        statsJob = GlobalScope.launch {
            while (isRunning) {
                delay(3000)
                try {
                    val s = proxy?.stats ?: break
                    getSharedPreferences(PREFS, MODE_PRIVATE).edit()
                        .putLong("tx_bytes", s.bytesSent)
                        .putLong("rx_bytes", s.bytesReceived)
                        .apply()
                } catch (_: Exception) {
                    break
                }
            }
        }
        return true
    }

    private fun stopEngine() {
        if (!isRunning) return
        statsJob?.cancel()
        statsJob = null
        proxy?.stop()
        proxy = null
        updateState(false)
        logger.write("TELEGATE остановлен")
    }

    private fun strategyFromPrefs(): Routes.Strategy {
        val saved = getSharedPreferences(PREFS, MODE_PRIVATE).getString(PREF_STRATEGY, "AUTO")
        return if (saved == "WSS_ONLY") Routes.Strategy.WSS_ONLY else Routes.Strategy.AUTO
    }

    private fun updateState(running: Boolean) {
        isRunning = running
        getSharedPreferences(PREFS, MODE_PRIVATE).edit()
            .putBoolean("running", running)
            .apply()
    }

    // ---- уведомление ----

    private fun buildNotification(): Notification {
        val nm = getSystemService(NotificationManager::class.java)
        if (nm.getNotificationChannel(CHANNEL_ID) == null) {
            nm.createNotificationChannel(
                NotificationChannel(
                    CHANNEL_ID,
                    getString(R.string.channel_name),
                    NotificationManager.IMPORTANCE_LOW,
                )
            )
        }
        val openIntent = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE,
        )
        val stopIntent = PendingIntent.getService(
            this, 1,
            Intent(this, TelegateA::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_status)
            .setContentTitle(getString(R.string.notif_title))
            .setContentText(getString(R.string.notif_text))
            .setOngoing(true)
            .setContentIntent(openIntent)
            .addAction(R.drawable.ic_status, getString(R.string.notif_stop), stopIntent)
            .build()
    }
}

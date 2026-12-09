package io.github.artur0vi4.telegate

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import hev.htproxy.TProxyService
import kotlinx.coroutines.launch
import io.github.artur0vi4.telegate.engine.Logger
import io.github.artur0vi4.telegate.engine.Routes
import io.github.artur0vi4.telegate.engine.TelegramProxy
import io.github.artur0vi4.telegate.engine.Ws
import java.io.File
import java.net.DatagramSocket
import java.net.Socket

/**
 * VPN-сервис TELEGATE: перехватывает только трафик подсетей Telegram
 * (split-tunneling по официальным CIDR), отправляет его в локальный движок
 * через tun2socks (hev-socks5-tunnel). Аналог WinDivert-перехвата
 * Windows-версии, но средствами VpnService — без root.
 *
 * Важно: собственные соединения движка (к релеям kwsN, фронтам Cloudflare и
 * прямые к DC) попадают в захваченные подсети — каждый его сокет защищается
 * VpnService.protect(), иначе получается петля туннелирования.
 */
class TelegateVpnService : VpnService() {

    companion object {
        const val ACTION_START = "io.github.artur0vi4.telegate.START"
        const val ACTION_STOP = "io.github.artur0vi4.telegate.STOP"
        const val CHANNEL_ID = "telegate-vpn"
        const val NOTIFICATION_ID = 1
        const val TUN_MTU = 8500
        const val TUN_ADDRESS = "26.26.26.1"
        const val ENGINE_PORT = 1353

        const val PREFS = "telegate"
        const val PREF_STRATEGY = "strategy"
        const val PREF_AUTOSTART = "autostart"

        @Volatile
        var isRunning: Boolean = false
            private set
    }

    private var vpnInterface: ParcelFileDescriptor? = null
    private var proxy: TelegramProxy? = null
    private val logger = Logger()
    private var statsJob: kotlinx.coroutines.Job? = null

    private val protector = Ws.SocketProtector { socket ->
        try {
            when (socket) {
                is Socket -> protect(socket)
                is DatagramSocket -> protect(socket)
                else -> false
            }
        } catch (_: Exception) {
            false
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopTunnel()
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
                    startTunnel()
                }
                return START_STICKY
            }
        }
    }

    override fun onDestroy() {
        stopTunnel()
        super.onDestroy()
    }

    // ---- туннель ----

    private fun startTunnel(): Boolean {
        if (isRunning) return true

        // 1. Движок (SOCKS5-вход для tun2socks, маршруты tgws на выходе).
        val config = TelegramProxy.EngineConfig(
            host = "127.0.0.1",
            port = ENGINE_PORT,
            protector = protector,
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
            updateState(false, null)
            return false
        }
        proxy = engine

        // 2. VPN-интерфейс: маршруты только на официальные подсети Telegram.
        val builder = Builder()
            .setSession("TELEGATE")
            .setMtu(TUN_MTU)
            .addAddress(TUN_ADDRESS, 32)
        for (cidr in io.github.artur0vi4.telegate.engine.DcMap.vpnRouteCidrs()) {
            runCatching {
                val (addr, plen) = cidr.split("/")
                builder.addRoute(addr, plen.toInt())
            }
        }
        val tun = try {
            builder.establish() ?: run {
                logger.write("VPN не установлен: пользователь отозвал согласие")
                stopTunnel()
                return false
            }
        } catch (e: Exception) {
            logger.write("VPN не установлен: ${e.message}")
            stopTunnel()
            return false
        }
        vpnInterface = tun

        // 3. tun2socks: перехваченный трафик → локальный SOCKS5 движка.
        val configFile = File(filesDir, "tun2socks.yml")
        configFile.writeText(buildTun2SocksConfig())
        val ok = TProxyService.TProxyStartService(configFile.absolutePath, tun.fd)
        if (!ok) {
            logger.write("tun2socks не запустился")
            stopTunnel()
            return false
        }
        updateState(true, tun)
        logger.write("TELEGATE запущен: Telegram-подсети → движок (стратегия ${config.strategy})")
        // статистика для UI (UI-процесс читает SharedPreferences)
        statsJob = kotlinx.coroutines.GlobalScope.launch {
            while (isRunning) {
                kotlinx.coroutines.delay(3000)
                try {
                    val s = TProxyService.TProxyGetStats()
                    getSharedPreferences(PREFS, MODE_PRIVATE).edit()
                        .putLong("tx_bytes", if (s.size > 1) s[1] else 0)
                        .putLong("rx_bytes", if (s.size > 3) s[3] else 0)
                        .apply()
                } catch (_: Exception) {
                    break
                }
            }
        }
        return true
    }

    private fun stopTunnel() {
        if (!isRunning) return
        statsJob?.cancel()
        statsJob = null
        runCatching { TProxyService.TProxyStopService() }
        proxy?.stop()
        proxy = null
        updateState(false, null)
        logger.write("TELEGATE остановлен")
    }

    private fun buildTun2SocksConfig(): String = """
        tunnel:
          name: tun0
          mtu: $TUN_MTU
          ipv4: $TUN_ADDRESS
          icmp: 'off'

        socks5:
          address: 127.0.0.1
          port: $ENGINE_PORT
          udp: 'udp'

        misc:
          connect-timeout: 10000
          tcp-read-write-timeout: 300000
          log-level: warn
    """.trimIndent()

    private fun strategyFromPrefs(): Routes.Strategy {
        val saved = getSharedPreferences(PREFS, MODE_PRIVATE).getString(PREF_STRATEGY, "AUTO")
        return if (saved == "WSS_ONLY") Routes.Strategy.WSS_ONLY else Routes.Strategy.AUTO
    }

    private fun updateState(running: Boolean, tun: ParcelFileDescriptor?) {
        isRunning = running
        getSharedPreferences(PREFS, MODE_PRIVATE).edit()
            .putBoolean("running", running)
            .apply()
        if (!running) {
            runCatching { vpnInterface?.close() }
            vpnInterface = null
        }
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
            Intent(this, TelegateVpnService::class.java).setAction(ACTION_STOP),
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

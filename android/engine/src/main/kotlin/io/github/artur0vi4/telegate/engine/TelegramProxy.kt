package io.github.artur0vi4.telegate.engine

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.ConcurrentHashMap
import javax.net.ssl.SSLContext

/**
 * Локальный прокси Telegram: SOCKS5 на входе (от VpnService/tun2socks или
 * прямых клиентов), WSS/фронты/прямой TCP на выходе. Порт tgws/wss_proxy.py
 * (TelegramWSProxy, режим socks5; MTProxy-вход не переносится).
 *
 * Цепочка: SOCKS5 → 64 байта init → obfs.parsePlainClient → план маршрутов
 * (Routes/RouteHealth) → TelegramSession. Не-Telegram трафик и HTTP-транспорт
 * (порт 80) идут обычным TCP: WSS для них не подходит.
 */
class TelegramProxy(
    val config: EngineConfig,
) : TelegramSession.Host {
    /** Конфигурация движка; protector защищает сокеты движка при TUN-схеме, без VPN — no-op. */
    class EngineConfig(
        val host: String = "127.0.0.1",
        val port: Int = 1353,
        val bufferSize: Int = 256 * 1024,
        val poolSize: Int = 4,
        val cloudflare: Routes.CloudflareConfig = Routes.CloudflareConfig(),
        val strategy: Routes.Strategy = Routes.Strategy.AUTO,
        val catalog: Routes.RouteSource = Routes.RouteSource(),
        val routeHealthPath: String? = null,
        val logFile: String? = null,
        val protector: Ws.SocketProtector = Ws.SocketProtector { true },
        val sslContext: SSLContext? = null,
        val udpRelayEnabled: Boolean = true,
        /** Прямой адрес DC: dc -> (ip, порт); порт 443 по умолчанию. */
        val dcEndpointOverrides: Map<Int, Pair<String, Int>> = emptyMap(),
        val onLog: ((String) -> Unit)? = null,
    )

    companion object {
        const val CONNECT_TIMEOUT_MS = 10_000
        const val HTTP_DIRECT_CONNECT_TIMEOUT_MS = 3000
        const val INIT_READ_TIMEOUT_MS = 15_000
        const val RAW_READ_CHUNK = 128 * 1024
    }

    override val stats = ProxyStats()
    val logger: Logger = Logger().also { it.setPath(config.logFile) }
    override val routeHealth: RouteHealth =
        RouteHealth(path = config.routeHealthPath, frontCount = config.catalog.cdnFronts.size)
    override val keyClusters = KeyClusters()
    override val wsPool: WsSparePool? get() = _wsPool
    override val bufferSize: Int get() = config.bufferSize
    override val cloudflare: Routes.CloudflareConfig get() = config.cloudflare
    override val strategy: Routes.Strategy get() = config.strategy
    override val catalog: Routes.RouteSource get() = config.catalog
    override val protector: Ws.SocketProtector get() = config.protector
    override val sslContext: SSLContext? get() = config.sslContext

    private val _dns: DnsResolver = DnsResolver(config.protector, log = { log(it) })
    override val dns: DnsResolver get() = _dns

    private var _wsPool: WsSparePool? = null
    private var socksServer: Socks5Server? = null
    @Volatile private var engineScope: CoroutineScope = newScope()
    @Volatile private var running = false

    override val scope: CoroutineScope get() = engineScope

    private fun newScope(): CoroutineScope = CoroutineScope(
        SupervisorJob() + Dispatchers.Default +
            // Без обработчика любое необработанное исключение корутины (сеть на
            // реальном устройстве, TCP-сброс) убивало процесс сразу после запуска
            // — до первой записи в engine.log. Теперь пишем в журнал и живём.
            CoroutineExceptionHandler { _, e ->
                log("Ошибка корутины перехвачена (процесс не падает): ${e::class.java.simpleName}: ${e.message}")
            }
    )

    val isRunning: Boolean get() = running

    // ---- TelegramSession.Host ----

    override fun log(msg: String) {
        logger.write(msg)
        config.onLog?.invoke(msg)
    }

    override fun recordRoute(dc: Int, isMedia: Boolean, route: String, status: String, reason: String) {
        stats.recordRouteEvent(dc, isMedia, route, status, reason)
    }

    override fun logRouteDetail(
        label: String,
        route: String,
        dc: Int,
        isMedia: Boolean,
        target: String,
        result: String,
        reason: String,
        nextStep: String,
        elapsed: Double?,
    ) {
        val parts = ArrayList<String>()
        parts.add("[$label] route=$route")
        parts.add("dc=$dc")
        parts.add("media=${if (isMedia) "yes" else "no"}")
        if (target.isNotEmpty()) parts.add("target=$target")
        parts.add("result=$result")
        if (reason.isNotEmpty()) parts.add("reason=$reason")
        if (nextStep.isNotEmpty()) parts.add("next=$nextStep")
        if (elapsed != null) parts.add("elapsed=%.1fs".format(elapsed))
        log(parts.joinToString(" "))
    }

    // ---- жизненный цикл ----

    fun start() {
        if (running) return
        stats.reset()
        engineScope = newScope()
        _wsPool = WsSparePool(
            stats,
            config.protector,
            { config.sslContext ?: Ws.defaultSslContext() },
            config.bufferSize,
            engineScope,
            enabled = config.poolSize > 0,
        )
        val server = Socks5Server(config.host, config.port, engineScope, ::handleClient, ::log)
        socksServer = server
        server.start()
        running = true
    }

    fun stop() {
        if (!running) return
        running = false
        socksServer?.stop()
        socksServer = null
        _wsPool?.let { pool ->
            kotlinx.coroutines.runBlocking { pool.closeAll() }
        }
        _wsPool = null
        engineScope.cancel()
        engineScope = newScope()
        log("Proxy stopped")
    }

    // ---- входы ----

    private suspend fun handleClient(conn: Socks5Server.ClientConnection, target: Socks5.Target) {
        val peer = runCatching { conn.socket.inetAddress?.hostAddress ?: "?" }.getOrDefault("?")
        val label = "$peer:${target.port}"
        stats.totalConnections++
        stats.activeConnections++
        try {
            when (target.command) {
                Socks5.CMD_UDP_ASSOCIATE -> {
                    handleUdpAssociate(conn, label)
                    return
                }
                Socks5.CMD_CONNECT -> {
                    // Ответ успехом — СРАЗУ: клиент шлёт init только после него,
                    // иначе взаимная блокировка (как в tgws/socks5.handshake).
                    Socks5.sendReply(conn.output, Socks5.REP_SUCCESS)
                    if (isDomain(target.host) || !DcMap.isTelegramIp(target.host)) {
                        passthrough(conn, target.host, target.port, label)
                        return
                    }
                    log("[$label] -> ${target.host}:${target.port}")
                    val init = readInit(conn, label) ?: return
                    if (Obfs.isHttpTransport(init)) {
                        log("[$label] HTTP transport -> plain TCP")
                        rawTcpSession(conn, init, target.host, target.port, label)
                        return
                    }
                    val client = Obfs.parsePlainClient(init)
                    if (client == null) {
                        log("[$label] not obfuscated2 -> plain TCP")
                        rawTcpSession(conn, init, target.host, target.port, label)
                        return
                    }
                    var dc = client.dc
                    var isMedia = client.isMedia
                    if (dc !in DcMap.KNOWN_DCS) {
                        val entry = DcMap.IP_TO_DC[target.host]
                        val pair = entry ?: (DcMap.ipToDc(target.host) to false)
                        dc = pair.first
                        isMedia = pair.second
                        log("[$label] DC from IP table: DC$dc")
                    }
                    var targetHost = target.host
                    if (targetHost.contains(":")) {
                        // IPv6 Telegram часто недоступен; маршрутам нужен IPv4 того же DC.
                        val endpoint = DcMap.dcToTcpEndpoint(dc, isMedia)
                        targetHost = endpoint.first
                    }
                    // Оверрайд прямого адреса DC (как dc_endpoint_overrides в tgws).
                    var targetPortOverride = 443
                    config.dcEndpointOverrides[dc]?.let { (ip, port) ->
                        targetHost = ip
                        targetPortOverride = port
                    }
                    log("[$label] DC$dc${if (isMedia) " media" else ""} ($targetHost:$targetPortOverride)")
                    TelegramSession(
                        host = this,
                        conn = conn,
                        client = client,
                        dc = dc,
                        isMedia = isMedia,
                        targetHost = targetHost,
                        targetPort = targetPortOverride,
                        label = label,
                    ).run()
                }
            }
        } catch (_: IOException) {
        } finally {
            stats.activeConnections--
            conn.close()
        }
    }

    private fun isDomain(host: String): Boolean =
        !host.contains(":") && host.any { !it.isDigit() && it != '.' }

    private suspend fun readInit(conn: Socks5Server.ClientConnection, label: String): ByteArray? {
        return io {
            try {
                conn.socket.soTimeout = INIT_READ_TIMEOUT_MS
                val buf = ByteArray(Obfs.HEADER_LEN)
                var off = 0
                while (off < buf.size) {
                    val n = conn.input.read(buf, off, buf.size - off)
                    if (n < 0) return@io null
                    off += n
                }
                buf
            } catch (_: SocketTimeoutException) {
                log("[$label] no init packet: таймаут")
                null
            } catch (_: IOException) {
                null
            } finally {
                runCatching { conn.socket.soTimeout = 0 }
            }
        }
    }

    // ---- обычный TCP: не-Telegram, HTTP-транспорт, непонятный поток ----

    private suspend fun passthrough(conn: Socks5Server.ClientConnection, host0: String, port: Int, label: String) {
        stats.passthroughConnections++
        val remote = try {
            io {
                Socket().also {
                    it.tcpNoDelay = true
                    protector.protect(it)
                    it.connect(InetSocketAddress(host0, port), CONNECT_TIMEOUT_MS)
                }
            }
        } catch (e: Exception) {
            log("[$label] passthrough connect failed: ${e.message}")
            return
        }
        relayRaw(conn, remote, label, logDone = false)
    }

    private suspend fun rawTcpSession(
        conn: Socks5Server.ClientConnection,
        first: ByteArray,
        targetHost: String,
        targetPort: Int,
        label: String,
    ) {
        stats.passthroughConnections++
        val remote = try {
            io {
                Socket().also {
                    it.tcpNoDelay = true
                    protector.protect(it)
                    it.connect(InetSocketAddress(targetHost, targetPort), HTTP_DIRECT_CONNECT_TIMEOUT_MS)
                }
            }
        } catch (e: Exception) {
            log(
                "[$label] HTTP direct TCP error: ${e.message}; " +
                    "next=none; HTTP transport cannot use WSS"
            )
            return
        }
        io {
            try {
                remote.getOutputStream().write(first)
                remote.getOutputStream().flush()
            } catch (_: IOException) {
            }
        }
        log("[$label] route=HTTP direct TCP target=$targetHost:$targetPort result=connected")
        relayRaw(conn, remote, label, logDone = true)
    }

    /** Пересылка в обе стороны; конец любого направления закрывает всё. */
    private suspend fun relayRaw(client: Socks5Server.ClientConnection, remote: Socket, label: String, logDone: Boolean) {
        var sent = 0L
        var recv = 0L
        val started = System.nanoTime()
        val done = CompletableDeferred<Unit>()
        val cToR = engineScope.launch(Dispatchers.IO) {
            try {
                val input = client.input
                val output = remote.getOutputStream()
                val buf = ByteArray(RAW_READ_CHUNK)
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    output.write(buf, 0, n)
                    output.flush()
                    sent += n
                    stats.bytesSent += n
                }
            } catch (_: Exception) {
            } finally {
                done.complete(Unit)
            }
        }
        val rToC = engineScope.launch(Dispatchers.IO) {
            try {
                val input = remote.getInputStream()
                val output = client.output
                val buf = ByteArray(RAW_READ_CHUNK)
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    output.write(buf, 0, n)
                    output.flush()
                    recv += n
                    stats.bytesReceived += n
                }
            } catch (_: Exception) {
            } finally {
                done.complete(Unit)
            }
        }
        done.await()
        cToR.cancel()
        rToC.cancel()
        runCatching { remote.close() }
        client.close()
        if (logDone && label.isNotEmpty()) {
            log(
                "[$label] tcp relay done: sent=$sent recv=$recv " +
                    "(%.1fs)".format((System.nanoTime() - started) / 1e9)
            )
        }
    }

    // ---- UDP ASSOCIATE: звонки Telegram (датаграммы напрямую, мимо туннеля) ----

    private suspend fun handleUdpAssociate(conn: Socks5Server.ClientConnection, label: String) {
        if (!config.udpRelayEnabled) {
            Socks5.sendReply(conn.output, Socks5.REP_CMD_NOT_SUPPORTED)
            return
        }
        // Локальный приёмник датаграмм клиента (tun2socks пришлёт сюда UDP).
        val local = DatagramSocket().also { it.reuseAddress = true }
        val bindPort = local.localPort
        stats.udpRelayConnections++
        log("[$label] UDP ASSOCIATE accepted; relay 127.0.0.1:$bindPort")
        Socks5.sendReply(conn.output, Socks5.REP_SUCCESS, "127.0.0.1", bindPort)

        val targets = ConcurrentHashMap<String, DatagramSocket>()
        val stop = CompletableDeferred<Unit>()
        val clientJob = engineScope.launch(Dispatchers.IO) {
            val buf = ByteArray(65535)
            while (!stop.isCompleted) {
                try {
                    local.soTimeout = 500
                    val packet = DatagramPacket(buf, buf.size)
                    local.receive(packet)
                    val parsed = Socks5.parseUdpPacket(buf.copyOfRange(0, packet.length))
                    val key = "${parsed.targetHost}:${parsed.targetPort}"
                    val sock = targets.computeIfAbsent(key) {
                        DatagramSocket().also {
                            runCatching { protector.protect(it) }
                            try {
                                it.connect(InetAddress.getByName(parsed.targetHost), parsed.targetPort)
                            } catch (_: Exception) {
                            }
                        }
                    }
                    sock.send(DatagramPacket(parsed.payload, parsed.payload.size))
                } catch (_: SocketTimeoutException) {
                    continue
                } catch (_: Exception) {
                    break
                }
            }
        }
        // обратный путь: ответ сервера → датаграмма клиенту в SOCKS5-обёртке
        val replyJob = engineScope.launch(Dispatchers.IO) {
            val buf = ByteArray(65535)
            for (sock in targets.values.toList()) {
                // читаем ответы с каждого целевого сокета
                engineScope.launch(Dispatchers.IO) {
                    val s = sock
                    while (!stop.isCompleted) {
                        try {
                            s.soTimeout = 1000
                            val packet = DatagramPacket(buf, buf.size)
                            s.receive(packet)
                            val addr = packet.address.hostAddress ?: continue
                            val wrapped = Socks5.buildUdpPacket(addr, packet.port, buf.copyOf(packet.length))
                            local.send(DatagramPacket(wrapped, wrapped.size))
                        } catch (_: SocketTimeoutException) {
                            continue
                        } catch (_: Exception) {
                            break
                        }
                    }
                }
            }
        }
        // пока живо управляющее TCP-соединение — релей жив
        io {
            try {
                conn.socket.soTimeout = 0
                val buf = ByteArray(64)
                while (true) {
                    val n = conn.input.read(buf)
                    if (n < 0) break
                }
            } catch (_: Exception) {
            }
        }
        stop.complete(Unit)
        clientJob.cancel()
        replyJob.cancel()
        for (s in targets.values) runCatching { s.close() }
        runCatching { local.close() }
        log("[$label] UDP relay closed")
    }
}

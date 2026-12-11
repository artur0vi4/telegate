package io.github.artur0vi4.telegate.engine

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.IOException
import java.net.Socket
import java.net.SocketTimeoutException

/**
 * Одно соединение Telegram через прокси. Порт tgws/session.py (zapretgui).
 *
 * 1. Вход (SOCKS5) уже разобрал заголовок клиента (obfs.ClientSide).
 * 2. Насос клиента непрерывно читает поток, расшифровывает и режет на
 *    MTProto-пакеты.
 * 3. План маршрутов (Routes.buildPlan) перебирается по очереди; для каждого
 *    маршрута собирается новый заголовок obfuscated2 и все накопленные пакеты
 *    уходят заново: один пакет — один WS-кадр, заголовок — в кадре с первым.
 * 4. Маршрут считается рабочим только после первого ответа сервера; до этого
 *    клиенту не уходит ни байта, поэтому молчащий маршрут можно незаметно
 *    сменить: Desktop не видит сбоев и не выключает прокси.
 * 5. Пока релей не доказал себя, через FRONT_RACE_DELAY рядом с ним открывается
 *    фронт Cloudflare — побеждает тот, кто ответит первым (Happy Eyeballs).
 * 6. Медиа: ответ -404 («ключ не найден») не отдаётся клиенту, а переводит
 *    соединение на путь другого кластера (KeyClusters).
 * 7. После первого ответа — пересылка в обе стороны с перекодировкой пакетов
 *    сервера в формат клиента.
 */
class TelegramSession(
    private val host: Host,
    private val conn: Socks5Server.ClientConnection,
    private val client: Obfs.ClientSide,
    private val dc: Int,
    private val isMedia: Boolean,
    private val targetHost: String,
    private val targetPort: Int,
    private val label: String,
) {
    /** Всё, что сессии нужно от движка. */
    interface Host {
        val stats: ProxyStats
        val routeHealth: RouteHealth
        val keyClusters: KeyClusters
        val wsPool: WsSparePool?
        val bufferSize: Int
        val cloudflare: Routes.CloudflareConfig
        val strategy: Routes.Strategy
        val catalog: Routes.RouteSource
        val dns: DnsResolver
        val scope: CoroutineScope
        val protector: Ws.SocketProtector
        val sslContext: javax.net.ssl.SSLContext?
        fun log(msg: String)
        fun recordRoute(dc: Int, isMedia: Boolean, route: String, status: String, reason: String = "")
        fun logRouteDetail(
            label: String, route: String, dc: Int, isMedia: Boolean,
            target: String = "", result: String, reason: String = "",
            nextStep: String = "", elapsed: Double? = null,
        )
    }

    companion object {
        const val WATCHDOG_SECONDS = 5.5
        const val MEDIA_WATCHDOG_SECONDS = 20.0
        const val FIRST_PACKET_TIMEOUT = 15.0
        const val DIRECT_CONNECT_TIMEOUT_MS = 3000
        const val FRONT_RACE_DELAY_MS = 500L
        const val RACE_LOSS_MIN_WAIT = 1.0
        const val READ_CHUNK = 128 * 1024
        const val MAX_REPLAY_BYTES = 4 * 1024 * 1024

        /** Шаг «тихого» ожидания данных сервера, мс (эквивалент asyncio-гонок). */
        const val RECV_SLICE_MS = 200

        const val SWITCH = "switch"
        const val DELIVER = "deliver"
        const val QUIET = "quiet"
        const val END = "end"

        private fun now(): Double = System.nanoTime() / 1e9
    }

    private class RouteFailed(
        val reason: String,
        val tcpReached: Boolean = true,
        val counted: Boolean = true,
        val silent: Boolean = false,
        val quotaExhausted: Boolean = false,
    ) : Exception(reason)

    private class ClientGone(val deadline: Double?) : Exception("client closed before answer")

    /** Открытое соединение к Telegram по одному маршруту. */
    internal class ServerConn private constructor(
        val ws: Ws.WebSocket?,
        private val rawSocket: Socket?,
    ) {
        var pooled: Boolean = false
        private val rawOutput = rawSocket?.getOutputStream()
        private val rawInput = rawSocket?.getInputStream()

        suspend fun send(chunks: List<ByteArray>) {
            val ws0 = ws
            if (ws0 != null) {
                io { ws0.sendMany(chunks) }
            } else {
                io { rawOutput!!.write(join(chunks)); rawOutput!!.flush() }
            }
        }

        /** Тихий срез чтения: данные, null (тишина) или пусто (закрыто). */
        suspend fun recvSlice(): ByteArray? {
            val ws0 = ws
            if (ws0 != null) {
                return io {
                    try {
                        ws0.recvSlice(RECV_SLICE_MS)
                    } catch (e: Ws.WsProtocolError) {
                        throw RouteFailed("WebSocket: ${e.message}")
                    } catch (_: IOException) {
                        ByteArray(0) // закрыто
                    }
                }
            }
            return io {
                try {
                    rawSocket!!.soTimeout = RECV_SLICE_MS
                    val buf = ByteArray(READ_CHUNK)
                    val n = rawInput!!.read(buf)
                    if (n < 0) ByteArray(0) else buf.copyOf(n)
                } catch (_: SocketTimeoutException) {
                    null
                } catch (_: IOException) {
                    ByteArray(0)
                }
            }
        }

        fun close() {
            runCatching { ws?.close() }
            runCatching { rawSocket?.close() }
        }

        companion object {
            private fun join(chunks: List<ByteArray>): ByteArray {
                var total = 0
                for (c in chunks) total += c.size
                val out = ByteArray(total)
                var off = 0
                for (c in chunks) {
                    System.arraycopy(c, 0, out, off, c.size)
                    off += c.size
                }
                return out
            }

            fun ofWs(ws: Ws.WebSocket) = ServerConn(ws, null)
            fun ofSocket(socket: Socket) = ServerConn(null, socket)
        }
    }

    private class Probe {
        var tcpReached: Boolean = false
        var conn: ServerConn? = null
        var deadline: Double? = null
        var lostTo: String = ""
        var started: Double = now()
    }

    internal class Committed(
        val route: Routes.Route,
        val conn: ServerConn,
        val cipher: Obfs.StreamCipher,
        val packets: List<ByteArray>,
        val reader: Obfs.PacketReader,
        val rawLen: Int,
        val sentIndex: Int,
        val elapsed: Double,
        val keyUnknown: Boolean = false,
    )

    private val packets = ArrayList<ByteArray>()
    private var buffered = 0
    private val packetsMutex = Mutex()
    private var packetWakeup = CompletableDeferred<Unit>()
    @Volatile private var clientEof = false
    @Volatile private var committedFlag = false
    private val clientReader = Obfs.PacketReader(client.framing)
    private var keyId: ByteArray = ByteArray(0)
    private var keyHome: String = ""
    private val rejectedClusters = HashSet<String>()
    @Volatile private var sentTotal = 0L
    @Volatile private var recvTotal = 0L

    private val watchdog: Double get() = if (isMedia) MEDIA_WATCHDOG_SECONDS else WATCHDOG_SECONDS
    private val mediaTag: String get() = if (isMedia) " media" else ""

    // ---- насос клиента ----

    private suspend fun pumpClient() {
        try {
            while (true) {
                while (!committedFlag && buffered > MAX_REPLAY_BYTES) {
                    kotlinx.coroutines.delay(50)
                }
                val data = try {
                    io {
                        conn.socket.soTimeout = 1000
                        val buf = ByteArray(READ_CHUNK)
                        val n = conn.input.read(buf)
                        if (n < 0) null else buf.copyOf(n)
                    }
                } catch (_: SocketTimeoutException) {
                    // тишина от клиента — норма: MTProto шлёт рывками, секундная
                    // пауза не значит «соединение закрыто». Раньше исключение
                    // проваливалось в catch(Exception) ниже и рвало релей —
                    // Telegram бесконечно переподключался (~1 с на соединение).
                    continue
                }
                if (data == null) break
                if (data.isEmpty()) continue
                sentTotal += data.size
                host.stats.bytesSent += data.size
                val plain = io { client.cipher.decryptor.update(data) }
                val newPackets = clientReader.feed(plain)
                if (newPackets.isNotEmpty()) {
                    packetsMutex.withLock {
                        packets.addAll(newPackets)
                        buffered += newPackets.sumOf { it.size }
                    }
                    notifyPackets()
                }
            }
        } catch (e: Obfs.ObfsProtocolError) {
            host.log("[$label] client stream error: ${e.message}")
        } catch (_: Exception) {
            // клиент закрыл соединение или насос отменён
        } finally {
            clientEof = true
            notifyPackets()
        }
    }

    private fun notifyPackets() {
        packetWakeup.complete(Unit)
    }

    private fun freshWakeup(): CompletableDeferred<Unit> {
        packetWakeup = CompletableDeferred()
        return packetWakeup
    }

    private suspend fun packetsSnapshot(): List<ByteArray> = packetsMutex.withLock { packets.toList() }

    private suspend fun dropFirstN(n: Int) {
        packetsMutex.withLock {
            repeat(minOf(n, packets.size)) { packets.removeAt(0) }
            buffered = packets.sumOf { it.size }
        }
    }

    private suspend fun waitFirstPacket(): Boolean {
        val deadline = now() + FIRST_PACKET_TIMEOUT
        while (true) {
            // Wakeup назначается ДО проверки состояния: если addAll+notify из
            // pumpClient попадут в окно между snapshot() и freshWakeup(),
            // complete уйдёт в СТАРЫЙ deferred и await нового провиснет до
            // таймаута (потеря уведомления = +15 с до первого маршрута).
            val wake = freshWakeup()
            if (packetsSnapshot().isNotEmpty()) return true
            if (clientEof) return false
            val remaining = deadline - now()
            if (remaining <= 0) {
                host.log("[$label] no MTProto packet from client")
                return false
            }
            withTimeoutOrNull((remaining * 1000).toLong()) { wake.await() }
        }
    }

    // ---- основной ход ----

    suspend fun run() {
        val pump = host.scope.launch(Dispatchers.IO) { pumpClient() }
        try {
            if (!waitFirstPacket()) return
            // Временный ключ PFS есть у любого соединения, не только у медиа:
            // обычный трафик тоже получает -404, если ключ биндился на другом
            // кластере. Читаем ключ и его дом для всех сессий.
            val first = packetsSnapshot().firstOrNull()
            if (first != null) {
                keyId = KeyClusters.keyIdOf(first)
                keyHome = host.keyClusters.home(keyId)
            }
            val plan = Routes.buildPlan(
                Routes.PlanInput(
                    dc = dc,
                    isMedia = isMedia,
                    targetHost = targetHost,
                    targetPort = targetPort,
                    cloudflare = host.cloudflare,
                    keyCluster = keyHome,
                    strategy = host.strategy,
                    catalog = host.catalog,
                ),
                host.routeHealth,
            )
            var index = 0
            var lastMiss: Routes.Route? = null
            // Свежий temp-ключ, отвергнутый обоими релеями, может быть ещё
            // НЕ доехавшим до них, а не несуществующим: регистрация DH-ключа
            // видна входам с задержкой. Немедленный -404 заставляет клиента
            // уничтожить ключ и создать новый — так рождается вечный цикл
            // ре-авторизации (новый ключ каждые ~4с в логах 1.1.8/1.1.9).
            // Официальная семантика -404 — «ключ не найден» или кривой пакет;
            // флуд это -429, так что короткая пауза безопасна: выдерживаем
            // её и проходим план ещё раз, прежде чем отдать -404 клиенту.
            var holdPass = 0
            val maxHolds = if (keyHome.isEmpty()) 1 else 2
            walk@ while (index < plan.size || lastMiss != null) {
                if (index >= plan.size && lastMiss != null) {
                    // План исчерпан: решить судьбу сессии по последнему -404.
                    val action = endAfterMisses(lastMiss)
                    if (action == DELIVER && keyId.isNotEmpty() && holdPass < maxHolds) {
                        holdPass++
                        host.log(
                            "[$label] DC$dc key=${keyHex()}: -404 на обоих релеях; удерживаю сессию и пробую снова " +
                                "(регистрация ключа могла не доехать до входов), попытка $holdPass/$maxHolds"
                        )
                        kotlinx.coroutines.delay(3000)
                        index = 0
                        rejectedClusters.clear()
                        lastMiss = null
                        continue@walk
                    }
                    finishKeyMiss(lastMiss, action, "no route of the other cluster answered")
                    return
                }
                val route = plan[index]
                // Релеи отвергнутого (-404) кластера больше не пробуем. Фронты
                // того же кластера остаются в игре, если ключ РАНЬШЕ работал
                // (дом известен до сессии), — или если оба релея уже отказали
                // и ключ ещё без дома: у свежего ключа дом не накоплен, и
                // фронты — последний шанс, что привязка попала на другой вход.
                // Для медиа не применяется: медиа-ключ на фронтах (обычный
                // вход) не живёт.
                val nonRelayOk = !isMedia &&
                    (keyHome.isNotEmpty() || (rejectedClusters.size >= 2 && route.kind == Routes.KIND_FRONT))
                if (route.cluster in rejectedClusters &&
                    (route.kind == Routes.KIND_RELAY || !nonRelayOk)
                ) {
                    index++
                    continue
                }
                val nextRoute = plan.getOrNull(index + 1)
                val misses = ArrayList<Committed>()
                var committedResult: Committed?
                try {
                    if (shouldRace(route, nextRoute)) {
                        val after = plan.getOrNull(index + 2)
                        val (winner, raced, raceMisses) = race(route, nextRoute!!, after)
                        misses.addAll(raceMisses)
                        index = if (raced) index + 2 else index + 1
                        committedResult = winner
                    } else {
                        committedResult = attempt(route, nextRoute)
                        index++
                    }
                } catch (_: ClientGone) {
                    // Раньше это было молча: непонятно, почему медиа-коннект
                    // «исчез» после -404. Теперь видно, на каком маршруте
                    // клиент не дождался ответа.
                    host.log("[$label] DC$dc$mediaTag: клиент ушёл до ответа; маршрут ${route.describe()}")
                    return
                }
                if (committedResult != null && committedResult.keyUnknown) {
                    // Сокет, ответивший -404, больше ни на что не годится: не
                    // закрыть его — утечка на каждый танец ключа (фонит FD и
                    // память, при скролле медиа приводит к зависанию и вылету).
                    committedResult.conn.close()
                    misses.add(committedResult)
                    committedResult = null
                }
                if (committedResult != null) {
                    if (keyId.isEmpty()) {
                        // Диагностика привязок: поток авторизации (открытые
                        // пакеты, req_pq → bindTempAuthKey) не оставляет
                        // следов в логе. Для цикла ре-авторизации важно знать,
                        // на каком входе клиент регистрирует свежие temp-ключи:
                        // последующий -404 на релеях означает, что вход не тот.
                        host.log(
                            "[$label] DC$dc$mediaTag: auth-flow (plain) via " +
                                "${committedResult.route.label} (${committedResult.route.describe()})"
                        )
                    }
                    for (miss in misses) {
                        rejectedClusters.add(miss.route.cluster)
                        logKeySwitch(miss.route, "answered by ${committedResult.route.label}")
                    }
                    rememberKeyHome(committedResult)
                    relay(committedResult)
                    return
                }
                for (miss in misses) {
                    lastMiss = miss.route
                    val action = keyMissAction(miss.route, plan.drop(index))
                    if (action == DELIVER) {
                        finishKeyMiss(miss.route, DELIVER, "only fallback routes lead to the other cluster")
                        return
                    }
                }
            }
            host.stats.failedConnections++
            host.log("[$label] DC$dc$mediaTag: all routes failed")
        } finally {
            pump.cancelAndJoin()
        }
    }

    private fun rememberKeyHome(committedResult: Committed) {
        // Дом записываем для любого ключа, не только медиа: обычный трафик
        // с ключом с чужого кластера страдает тем же -404.
        if (keyId.isNotEmpty()) {
            val first = committedResult.packets.firstOrNull()
            if (first != null && first.size > 4) {
                host.keyClusters.noteOk(keyId, committedResult.route.cluster)
            }
        }
    }

    private fun keyHex(): String =
        keyId.take(4).joinToString("") { "%02x".format(it) }

    private fun logKeySwitch(route: Routes.Route, outcome: String) {
        host.stats.keyClusterSwitches++
        host.log(
            "[$label] DC$dc key=${keyHex()}: " +
                "not found on ${KeyClusters.clusterTitle(route.cluster)} via ${route.label} " +
                "(${route.describe()}); -404 hidden, $outcome"
        )
    }

    private fun keyMissAction(route: Routes.Route, remaining: List<Routes.Route>): String {
        rejectedClusters.add(route.cluster)
        // Спасательный обход (см. правило пропуска в run()): при известном
        // доме ключа фронты и direct отвергнутого кластера остаются
        // кандидатами; для ключа без дома — только фронты и только после
        // отказа обоих релеев. Иначе «другие» пусты и -404 уходит клиенту.
        val others = remaining.filter {
            it.cluster !in rejectedClusters ||
                (!isMedia && it.kind != Routes.KIND_RELAY &&
                    (keyHome.isNotEmpty() || (rejectedClusters.size >= 2 && it.kind == Routes.KIND_FRONT)))
        }
        if (others.isEmpty()) return END
        if (route.isPrimary && !others[0].isPrimary) {
            return DELIVER
        }
        if (keyId.isNotEmpty()) {
            // -404 с кластера означает, что ключ живёт на другом. Запоминаем
            // это сразу, а не после успешного ответа: клиент Android не ждёт
            // так долго, как Desktop, и соединение может не дожить до commit —
            // тогда память о кластере не наполняется и каждый коннект заново
            // танцует -404, а с ним и потерянные загрузки.
            host.keyClusters.noteOk(keyId, KeyClusters.oppositeOf(route.cluster))
        }
        logKeySwitch(route, "trying ${KeyClusters.clusterTitle(others[0].cluster)}")
        return SWITCH
    }

    private fun endAfterMisses(route: Routes.Route): String {
        if (rejectedClusters.size < 2 && host.keyClusters.mayCloseQuietly(keyId, route.cluster)) {
            return QUIET
        }
        return DELIVER
    }

    private suspend fun finishKeyMiss(route: Routes.Route, action: String, why: String) {
        if (action == QUIET) {
            host.stats.keyQuietCloses++
            host.log(
                "[$label] DC$dc key=${keyHex()}: not found on ${KeyClusters.clusterTitle(route.cluster)} " +
                    "via ${route.label}; дом ключа недоступен — закрыто без -404"
            )
            return
        }
        host.stats.keyNotFoundPassed++
        val reason = if (rejectedClusters.size >= 2) "unknown on both clusters" else why
        host.log("[$label] DC$dc key=${keyHex()}: -404 passed to Telegram ($reason); будет создан новый ключ")
        host.keyClusters.forget(keyId)
        try {
            val out = Obfs.encodePacket(client.framing, KeyClusters.buildKeyNotFoundPacket())
            val enc = io { client.cipher.encryptor.update(out) }
            io { conn.output.write(enc); conn.output.flush() }
        } catch (_: Exception) {
        }
    }

    // ---- попытка маршрута ----

    private fun shouldRace(route: Routes.Route, nextRoute: Routes.Route?): Boolean =
        route.kind == Routes.KIND_RELAY &&
            nextRoute != null &&
            nextRoute.kind == Routes.KIND_FRONT &&
            (keyHome.isEmpty() || keyHome == nextRoute.cluster) &&
            host.routeHealth.isUnproven(route.healthKey, route.addressHealthKey)

    /**
     * Релей и через FRONT_RACE_DELAY фронт: кто первым ответит, тот и везёт.
     * Ответ -404 — не победа: другой участник продолжает.
     */
    private suspend fun race(
        relay: Routes.Route,
        front: Routes.Route,
        afterFront: Routes.Route?,
    ): Triple<Committed?, Boolean, List<Committed>> {
        val relayProbe = Probe()
        val relayJob = host.scope.async(Dispatchers.IO) { attempt(relay, front, relayProbe) }
        val misses = ArrayList<Committed>()
        var raced = false
        var winner: Committed? = null
        try {
            withTimeoutOrNull(FRONT_RACE_DELAY_MS) { relayJob.join() }
            if (relayJob.isCompleted) {
                return Triple(relayJob.await(), false, misses)
            }
            raced = true
            val frontJob = host.scope.async(Dispatchers.IO) { attempt(front, afterFront) }
            while (winner == null) {
                if (relayJob.isCompleted && frontJob.isCompleted) break
                val pending: List<Deferred<Committed?>> = listOf(relayJob, frontJob).filter { !it.isCompleted }
                if (pending.isEmpty()) break
                val first = withTimeoutOrNull(
                    ((watchdog + 10.0) * 1000).toLong(),
                ) {
                    select<Deferred<Committed?>> {
                        for (job in pending) job.onAwait { job }
                    }
                } ?: break
                val result = runCatching { first.await() }.getOrNull()
                if (result != null) {
                    if (result.keyUnknown) {
                        misses.add(result)
                    } else {
                        winner = result
                    }
                }
            }
            if (winner != null && winner.route.kind == Routes.KIND_FRONT) {
                // Релей проиграл гонку: без TCP — отказ (как истёкший срок).
                relayProbe.lostTo = front.label
                if (!relayJob.isCompleted) {
                    val waited = now() - relayProbe.started
                    val conn = relayProbe.conn
                    if (!relayProbe.tcpReached && waited >= RACE_LOSS_MIN_WAIT && conn == null) {
                        noteFailure(
                            relay,
                            RouteFailed("no TCP in %.1fs; %s answered first".format(waited, front.label), tcpReached = false),
                            relayProbe.started,
                            null,
                        )
                    }
                }
            }
            relayJob.cancel()
            frontJob.cancel()
        } catch (e: ClientGone) {
            relayJob.cancel()
            throw e
        }
        return Triple(winner, raced, misses)
    }

    private suspend fun attempt(route: Routes.Route, nextRoute: Routes.Route?): Committed? =
        attempt(route, nextRoute, Probe())

    private suspend fun attempt(
        route: Routes.Route,
        nextRoute: Routes.Route?,
        probe: Probe,
    ): Committed? {
        val started = probe.started
        var conn: ServerConn? = null
        try {
            var c = open(route, probe)
            conn = c
            if (c.pooled) {
                try {
                    return awaitAnswer(route, c, started, probe)
                } catch (e: RouteFailed) {
                    if (e.silent) throw e
                    // Запасной сокет мог устареть: один раз открыть свежее соединение.
                    host.log("[$label] pooled ${route.describe()} failed: ${e.reason}; retry fresh")
                    c.close()
                    c = open(route, probe)
                    conn = c
                    return awaitAnswer(route, c, started, probe)
                }
            }
            return awaitAnswer(route, c, started, probe)
        } catch (e: ClientGone) {
            conn?.let {
                if (e.deadline != null) {
                    judgeAbandoned(route, it, e.deadline, started, "client left early")
                } else {
                    it.close()
                }
            }
            throw e
        } catch (e: kotlinx.coroutines.CancellationException) {
            conn?.close()
            throw e
        } catch (e: RouteFailed) {
            conn?.close()
            noteFailure(route, e, started, nextRoute)
            return null
        } catch (e: Exception) {
            conn?.close()
            noteFailure(route, RouteFailed("${e.javaClass.simpleName}: ${e.message ?: ""}"), started, nextRoute)
            return null
        }
    }

    private suspend fun open(route: Routes.Route, probe: Probe): ServerConn {
        if (route.isWs) {
            val pool = host.wsPool
            if (route.poolKey.isNotEmpty() && pool != null) {
                val pooled = pool.take(route)
                if (pooled != null) {
                    probe.tcpReached = true
                    val c = ServerConn.ofWs(pooled)
                    c.pooled = true
                    return c
                }
            }
            val target = Ws.WsTarget(
                connectHost = route.connectHost,
                sni = route.sni,
                path = route.path,
                port = route.port,
                secure = route.secure,
            )
            val ws = try {
                io {
                    Ws.connect(
                        target,
                        protector = host.protector,
                        sslContext = host.sslContext,
                        bufferSize = host.bufferSize,
                        onTcpConnected = { probe.tcpReached = true },
                    )
                }
            } catch (e: Ws.WsConnectError) {
                throw RouteFailed(
                    "${e.stage}: ${e.message}",
                    tcpReached = e.tcpReached,
                    quotaExhausted = e.statusCode == 429 &&
                        route.kind in setOf(Routes.KIND_TUNNEL, Routes.KIND_USER_WORKER),
                )
            }
            host.wsPool?.remember(route)
            return ServerConn.ofWs(ws)
        }
        // прямой TCP: защитить сокет ДО подключения
        val socket = try {
            io {
                Socket().also {
                    it.tcpNoDelay = true
                    host.protector.protect(it)
                    it.connect(
                        java.net.InetSocketAddress(route.targetHost, route.targetPort),
                        DIRECT_CONNECT_TIMEOUT_MS,
                    )
                }
            }
        } catch (_: Exception) {
            throw RouteFailed("TCP connect failed", tcpReached = false)
        }
        probe.tcpReached = true
        return ServerConn.ofSocket(socket)
    }

    private suspend fun awaitAnswer(
        route: Routes.Route,
        conn: ServerConn,
        started: Double,
        probe: Probe,
    ): Committed {
        val (header, cipher) = Obfs.buildServerHeader(
            Obfs.dcFieldValue(route.dcField, dc, isMedia)
        )
        var sent = 0
        var first = true
        var deadline = now() + watchdog
        val reader = Obfs.PacketReader(Obfs.ABRIDGED)
        var rawLen = 0
        while (true) {
            val snapshot = packetsSnapshot()
            if (sent < snapshot.size) {
                val upto = snapshot.size
                val chunkList = io {
                    ArrayList(snapshot.drop(sent).map {
                        cipher.encryptor.update(Obfs.encodePacket(Obfs.ABRIDGED, it))
                    })
                }
                if (first) {
                    chunkList[0] = header + chunkList[0]
                    first = false
                }
                conn.send(chunkList)
                sent = upto
                deadline = now() + watchdog
                probe.deadline = deadline
            }
            val remaining = deadline - now()
            if (remaining <= 0) {
                throw RouteFailed("no answer in %.1fs (recv=0)".format(watchdog), silent = true)
            }
            val data = conn.recvSlice()
            if (data == null) {
                // тихий срез: клиент мог уйти — Desktop ждёт ответ всего 1–2 с
                if (clientEof) throw ClientGone(if (sent > 0) deadline else null)
                continue
            }
            if (data.isEmpty()) {
                throw RouteFailed("closed before answer (recv=0)")
            }
            rawLen += data.size
            val newPackets = try {
                io { reader.feed(cipher.decryptor.update(data)) }
            } catch (e: Obfs.ObfsProtocolError) {
                throw RouteFailed("bad server stream: ${e.message}")
            }
            if (newPackets.isEmpty()) continue // кусок пакета: ждать остаток
            val keyUnknown = isMedia && keyId.isNotEmpty() && KeyClusters.isKeyNotFound(newPackets[0])
            return Committed(
                route = route,
                conn = conn,
                cipher = cipher,
                packets = newPackets,
                reader = reader,
                rawLen = rawLen,
                sentIndex = sent,
                elapsed = now() - started,
                keyUnknown = keyUnknown,
            )
        }
    }

    /** Досмотреть маршрут, брошенный раньше срока сторожа. */
    private fun judgeAbandoned(
        route: Routes.Route,
        conn: ServerConn,
        deadline: Double,
        started: Double,
        why: String,
    ) {
        host.scope.launch(Dispatchers.IO) {
            var answeredFlag = false
            var reason = "no answer in %.1fs (recv=0)".format(watchdog)
            try {
                while (now() < deadline) {
                    val data = try {
                        conn.recvSlice()
                    } catch (_: Exception) {
                        break
                    }
                    if (data == null) continue // тишина в пределах срока сторожа
                    if (data.isEmpty()) {
                        reason = "closed before answer (recv=0)"
                        break
                    }
                    answeredFlag = true
                    break
                }
            } finally {
                if (answeredFlag) {
                    noteRouteOk(route, conn)
                    host.log("[$label] $why; ${route.describe()} answered later")
                } else {
                    noteFailure(route, RouteFailed("$reason; $why", silent = true), started, null)
                }
                conn.close()
            }
        }
    }

    private fun noteFailure(
        route: Routes.Route,
        exc: RouteFailed,
        started: Double,
        nextRoute: Routes.Route?,
    ) {
        val health = host.routeHealth
        val reason = exc.reason
        if (exc.counted) {
            val lostSyn = !exc.tcpReached && health.tcpRecentlyConnected(route.connectHost)
            if (route.kind == Routes.KIND_RELAY && route.addressHealthKey.isNotEmpty() && !lostSyn) {
                health.noteRelayAddressFailed(RouteCatalog.relayAddresses(dc), route.connectHost)
            }
            if (exc.tcpReached && route.connectHost.isNotEmpty()) {
                health.noteTcpConnected(route.connectHost)
            }
            if (route.healthKey.isNotEmpty()) {
                val suppressed = health.noteFailure(
                    route.healthKey,
                    threshold = if (exc.quotaExhausted) 1 else route.healthThreshold,
                    tcpReached = exc.tcpReached,
                    address = route.connectHost,
                )
                if (suppressed) {
                    host.log(
                        "[$label] route ${route.healthKey} suppressed for " +
                            "%.0fs".format(health.suppressedFor(route.healthKey))
                    )
                }
            }
            if (route.addressHealthKey.isNotEmpty() && !exc.tcpReached) {
                health.noteFailure(route.addressHealthKey, tcpReached = false, address = route.connectHost)
            }
            if (route.kind == Routes.KIND_FRONT) {
                health.noteFrontResult(route.frontIndex, route.frontFamily, tcpOk = exc.tcpReached, answered = false)
            }
            if (exc.reason.contains("recv=0")) {
                host.stats.recvZeroCount++
            }
            if (route.kind in setOf(Routes.KIND_FRONT, Routes.KIND_USER_DOMAIN)) {
                host.stats.cloudflareFailures++
            }
        }
        val nextStep = nextRoute?.label ?: "none"
        host.logRouteDetail(
            label,
            route = route.label,
            dc = dc,
            isMedia = isMedia,
            target = route.describe(),
            result = "error",
            reason = reason,
            nextStep = nextStep,
            elapsed = now() - started,
        )
        host.recordRoute(dc, isMedia, route.label, "ошибка", reason)
    }

    private fun noteRouteOk(route: Routes.Route, conn: ServerConn) {
        val health = host.routeHealth
        if (route.connectHost.isNotEmpty()) health.noteTcpConnected(route.connectHost)
        if (route.healthKey.isNotEmpty()) health.noteAnswer(route.healthKey)
        if (route.kind == Routes.KIND_RELAY && route.addressHealthKey.isNotEmpty()) {
            health.noteRelayAddressAnswered(RouteCatalog.relayAddresses(dc), route.connectHost)
        }
        if (route.kind == Routes.KIND_FRONT) {
            health.noteFrontResult(route.frontIndex, route.frontFamily, tcpOk = true, answered = true)
        }
        runCatching { conn }
    }

    private fun noteAnswer(committed: Committed) {
        val route = committed.route
        noteRouteOk(route, committed.conn)
        when (route.kind) {
            Routes.KIND_RELAY -> host.stats.wssConnections++
            Routes.KIND_FRONT, Routes.KIND_USER_DOMAIN -> host.stats.cloudflareConnections++
            Routes.KIND_TUNNEL, Routes.KIND_USER_WORKER -> host.stats.cloudflareWorkerConnections++
            Routes.KIND_DIRECT -> host.stats.tcpFallbackConnections++
        }
        host.logRouteDetail(
            label,
            route = route.label,
            dc = dc,
            isMedia = isMedia,
            target = route.describe(),
            result = "connected",
            elapsed = committed.elapsed,
        )
        host.recordRoute(dc, isMedia, route.label, "OK")
    }

    // ---- пересылка ----

    private suspend fun deliverToClient(reader: Obfs.PacketReader, cipher: Obfs.StreamCipher, data: ByteArray) {
        val newPackets = io { reader.feed(cipher.decryptor.update(data)) }
        recvTotal += data.size
        host.stats.bytesReceived += data.size
        if (newPackets.isEmpty()) return
        val enc = io {
            client.cipher.encryptor.update(joinBytes(newPackets.map { Obfs.encodePacket(client.framing, it) }))
        }
        io { conn.output.write(enc); conn.output.flush() }
    }

    private suspend fun relay(committed: Committed) {
        committedFlag = true
        val conn = committed.conn
        val cipher = committed.cipher
        val route = committed.route
        val reader = committed.reader
        noteAnswer(committed)
        dropFirstN(committed.sentIndex)
        val started = now()

        // Первые целые пакеты сервера — клиенту сразу.
        deliverCommittedPackets(committed)

        val done = CompletableDeferred<Unit>()
        val clientToServer = host.scope.launch(Dispatchers.IO) {
            try {
                while (true) {
                    // Wakeup до проверки батча — та же защита от потерянного
                    // уведомления, что и в waitFirstPacket: иначе пакет,
                    // добавленный между проверкой и freshWakeup, не будил
                    // насос до конца slice-таймаута (до 1 с задержки).
                    val wake = freshWakeup()
                    val batch = packetsMutex.withLock {
                        if (packets.isEmpty()) null else {
                            val list = packets.toList()
                            packets.clear()
                            buffered = 0
                            list
                        }
                    }
                    if (batch != null) {
                        val chunks = io {
                            batch.map { cipher.encryptor.update(Obfs.encodePacket(Obfs.ABRIDGED, it)) }
                        }
                        conn.send(chunks)
                        continue
                    }
                    if (clientEof) return@launch
                    withTimeoutOrNull(RECV_SLICE_MS * 5L) { wake.await() }
                }
            } catch (_: Exception) {
            } finally {
                done.complete(Unit)
            }
        }
        val serverToClient = host.scope.launch(Dispatchers.IO) {
            try {
                while (true) {
                    val data = try {
                        conn.recvSlice()
                    } catch (_: Exception) {
                        return@launch
                    }
                    if (data == null) continue
                    if (data.isEmpty()) return@launch
                    deliverToClient(reader, cipher, data)
                }
            } catch (_: Exception) {
            } finally {
                done.complete(Unit)
            }
        }
        done.await()
        clientToServer.cancel()
        serverToClient.cancel()
        conn.close()
        try {
            clientToServer.join()
            serverToClient.join()
        } catch (_: Exception) {
        }
        if (route.healthKey.isNotEmpty() && recvTotal >= route.proofBytes) {
            host.routeHealth.noteProven(route.healthKey)
            if (route.addressHealthKey.isNotEmpty()) host.routeHealth.noteProven(route.addressHealthKey)
        } else if (route.kind == Routes.KIND_DIRECT && route.healthKey.isNotEmpty()) {
            // Прямой путь закрылся раньше доказательства: так ТСПУ душит прямые
            // соединения к Telegram — пауза, иначе каждое соединение снова сядет на него.
            val health = host.routeHealth
            if (health.noteFailure(route.healthKey, threshold = route.healthThreshold)) {
                host.log(
                    "[$label] route ${route.healthKey} suppressed for " +
                        "%.0fs (recv=$recvTotal)".format(health.suppressedFor(route.healthKey))
                )
            }
        }
        host.log(
            "[$label] relay done: route=${route.label} sent=$sentTotal recv=$recvTotal (%.1fs)".format(now() - started)
        )
    }

    private suspend fun deliverCommittedPackets(committed: Committed) {
        if (committed.packets.isEmpty()) return
        recvTotal += committed.rawLen
        host.stats.bytesReceived += committed.rawLen
        val enc = io {
            client.cipher.encryptor.update(
                joinBytes(committed.packets.map { Obfs.encodePacket(client.framing, it) })
            )
        }
        io { conn.output.write(enc); conn.output.flush() }
    }

    private fun joinBytes(chunks: List<ByteArray>): ByteArray {
        var total = 0
        for (c in chunks) total += c.size
        val out = ByteArray(total)
        var off = 0
        for (c in chunks) {
            System.arraycopy(c, 0, out, off, c.size)
            off += c.size
        }
        return out
    }
}

/** Блокирующий вызов из корутины на Dispatchers.IO. */
internal suspend fun <T> io(block: () -> T): T = withContext(Dispatchers.IO) { block() }

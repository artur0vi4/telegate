package io.github.artur0vi4.telegate.engine

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.util.concurrent.ConcurrentHashMap

/**
 * Пул запасных WebSocket: сокеты, уже прошедшие TCP, TLS и upgrade.
 * Порт tgws/pool.py (правила ZaStoGram WssPool.cpp):
 *  - прогреваются только маршруты, реально запрошенные, и 2 минуты после;
 *  - по одному запасному на маршрут; в «очереди» (второй запрос за 3 с)
 *    30 с держатся два;
 *  - первый запасной — через 3 с после первого запроса;
 *  - запасной живёт не дольше 70 с (релеи закрывают молчащий сокет ~100 с);
 *  - пауза после неудачи удваивается от 2 до 60 с;
 *  - отказы запасных не влияют на health маршрутов.
 */
class WsSparePool(
    private val stats: ProxyStats,
    private val protector: Ws.SocketProtector,
    private val sslContext: (() -> javax.net.ssl.SSLContext)? = null,
    private val bufferSize: Int = 256 * 1024,
    private val scope: CoroutineScope,
    private val enabled: Boolean = true,
    private val clock: () -> Double = { System.nanoTime() / 1e9 },
) {
    companion object {
        const val DEMAND_TTL = 120.0
        const val FIRST_OPEN_DELAY = 3.0
        const val MAX_IDLE = 70.0
        const val BURST_WINDOW = 3.0
        const val BURST_HOLD = 30.0
        const val RETRY_MIN = 2.0
        const val RETRY_MAX = 60.0
    }

    private val spares = ConcurrentHashMap<String, MutableList<Ws.WebSocket>>()
    private val targets = ConcurrentHashMap<String, Ws.WsTarget>()
    private val demandAt = ConcurrentHashMap<String, Double>()
    private val takenAt = ConcurrentHashMap<String, Double>()
    private val burstUntil = ConcurrentHashMap<String, Double>()
    private val wake = ConcurrentHashMap<String, CompletableDeferred<Unit>>()
    private val tasks = ConcurrentHashMap<String, Job>()
    private val mutex = Mutex()
    @Volatile private var closed = false

    private fun targetOf(route: Routes.Route): Ws.WsTarget =
        Ws.WsTarget(connectHost = route.connectHost, sni = route.sni, path = route.path)

    private fun usable(ws: Ws.WebSocket): Boolean =
        !ws.isClosing && clock() - ws.openedAt < MAX_IDLE

    private suspend fun closeQuietly(ws: Ws.WebSocket) {
        runCatching { io { ws.close() } }
    }

    /** Взять готовый запасной сокет маршрута или null (промах). */
    suspend fun take(route: Routes.Route): Ws.WebSocket? {
        val key = route.poolKey
        if (!enabled || closed || key.isEmpty()) return null
        val now = clock()
        demandAt[key] = now
        val sparesFor = spares[key] ?: run {
            stats.poolMisses++
            return null
        }
        var taken: Ws.WebSocket? = null
        while (true) {
            val candidate = mutex.withLock {
                if (sparesFor.isEmpty()) null else sparesFor.removeAt(0)
            } ?: break
            if (usable(candidate)) {
                taken = candidate
                break
            }
            closeQuietly(candidate)
        }
        if (taken == null) {
            stats.poolMisses++
            return null
        }
        stats.poolHits++
        val last = takenAt[key]
        if (last != null && now - last < BURST_WINDOW) {
            burstUntil[key] = now + BURST_HOLD
        }
        takenAt[key] = now
        ensureRefill(key, first = false)
        return taken
    }

    /** Маршрут открылся вживую: держать для него запасной. */
    fun remember(route: Routes.Route) {
        val key = route.poolKey
        if (!enabled || closed || key.isEmpty()) return
        targets[key] = targetOf(route)
        val first = !demandAt.containsKey(key)
        demandAt[key] = clock()
        ensureRefill(key, first = first)
    }

    private fun ensureRefill(key: String, first: Boolean) {
        val event = wake.computeIfAbsent(key) { CompletableDeferred() }
        event.complete(Unit)
        synchronized(tasks) {
            val existing = tasks[key]
            if (existing != null && existing.isActive) return
            if (!targets.containsKey(key)) return
            tasks[key] = scope.launch { refill(key, first) }
        }
    }

    private suspend fun refill(key: String, first: Boolean) {
        var backoff = 0.0
        try {
            if (first) delay((FIRST_OPEN_DELAY * 1000).toLong())
            while (!closed) {
                val now = clock()
                if ((demandAt[key] ?: -1e9) < now - DEMAND_TTL) break
                val sparesFor = spares.computeIfAbsent(key) { mutableListOf() }
                // чистим протухшие
                val stale = sparesFor.filter { !usable(it) }
                for (s in stale) {
                    mutex.withLock { sparesFor.remove(s) }
                    closeQuietly(s)
                }
                val want = if (now < (burstUntil[key] ?: 0.0)) 2 else 1
                if (sparesFor.size >= want) {
                    val oldest = sparesFor.minOf { it.openedAt }
                    sleepOrWake(key, ((MAX_IDLE - (now - oldest) + 0.1).coerceAtLeast(0.05) * 1000).toLong())
                    continue
                }
                val target = targets[key] ?: break
                val ws = try {
                    io {
                        Ws.connect(
                            target, protector,
                            sslContext?.invoke(),
                            bufferSize,
                        )
                    }
                } catch (e: kotlinx.coroutines.CancellationException) {
                    throw e
                } catch (_: Exception) {
                    backoff = minOf(RETRY_MAX, maxOf(RETRY_MIN, backoff * 2))
                    sleepOrWake(key, (backoff * 1000).toLong())
                    continue
                }
                backoff = 0.0
                if (closed) {
                    closeQuietly(ws)
                    break
                }
                mutex.withLock { sparesFor.add(ws) }
            }
        } catch (_: kotlinx.coroutines.CancellationException) {
        } finally {
            synchronized(tasks) { if (tasks[key]?.isCancelled != false) tasks.remove(key) }
        }
    }

    private suspend fun sleepOrWake(key: String, millis: Long) {
        val event = wake.computeIfAbsent(key) { CompletableDeferred() }
        val fresh = CompletableDeferred<Unit>()
        wake[key] = fresh
        try {
            kotlinx.coroutines.withTimeoutOrNull(millis.coerceAtLeast(50)) { fresh.await() }
        } catch (_: Exception) {
        }
        wake[key] = event
    }

    suspend fun closeAll() {
        closed = true
        val jobs = synchronized(tasks) {
            val list = tasks.values.toList()
            tasks.clear()
            list
        }
        jobs.forEach { it.cancel() }
        for (list in spares.values) {
            for (ws in list) closeQuietly(ws)
        }
        spares.clear()
    }
}

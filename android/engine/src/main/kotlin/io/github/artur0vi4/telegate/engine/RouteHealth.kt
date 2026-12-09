package io.github.artur0vi4.telegate.engine

import java.io.File
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import kotlin.concurrent.withLock
import java.util.concurrent.locks.ReentrantLock

/**
 * Здоровье маршрутов WSS: какие отказывают, на сколько их отключить, какой
 * фронт рабочий. Порт tgws/health.py (правила ZaStoGram):
 *  - маршрут подавляется после нескольких отказов подряд (релей/адрес/туннель
 *    — 3, фронты — 6);
 *  - отказы в пределах 2 с — один отказ (пачка стартовых соединений);
 *  - потерянный SYN не считается, если к адресу кто-то подключился за 30 с;
 *  - срок подавления удваивается: 2 → 4 → 8 → 16 → 30 минут; сбрасывают
 *    счётчик только настоящие данные от сервера (noteProven);
 *  - подавления сохраняются между запусками, но держатся не дольше 10 минут;
 *  - у DC с двумя адресами входа релея первым идёт ответивший последним.
 */
class RouteHealth(
    private val path: String? = null,
    private val clock: () -> Double = { System.nanoTime() / 1e9 },
    private val wallClock: () -> Double = { System.currentTimeMillis() / 1000.0 },
    private val log: (String) -> Unit = {},
    frontCount: Int = RouteCatalog.CDN_FRONTS.size,
    tunnelStart: Int? = null,
) {
    companion object {
        const val FAILURES_BEFORE_SUPPRESS = 3
        const val CDN_FAILURES_BEFORE_SUPPRESS = 6
        const val FAILURE_COALESCE_SECONDS = 2.0
        const val RECENT_TCP_SECONDS = 30.0
        const val SUPPRESS_BASE_SECONDS = 120.0
        const val SUPPRESS_MAX_SECONDS = 30 * 60.0
        const val RESTORED_SUPPRESS_MAX_SECONDS = 10 * 60.0
        const val FRONT_FAMILY_FORGET_FAILURES = 2
        const val RELAY_ADDRESS_RETRY_SECONDS = SUPPRESS_BASE_SECONDS

        fun addressKey(ip: String) = "addr-$ip"
        fun cdnKey(dc: Int) = "cdn-kws$dc"
        fun directKey(dc: Int) = "direct-dc${kotlin.math.abs(dc)}"
    }

    private class Entry {
        var failures: Int = 0
        var suppressions: Int = 0
        var suppressedUntil: Double = 0.0
        var lastFailureAt: Double = -1e9
    }

    private val lock = ReentrantLock()
    private val entries = ConcurrentHashMap<String, Entry>()
    private val tcpOkAt = ConcurrentHashMap<String, Double>()

    /** Маршруты, ответившие с запуска прокси (только в памяти). */
    private val answered = HashSet<String>()

    private val frontSlots = frontCount * 2
    private val rng = SecureRandom()
    private var frontCursor: Int =
        if (frontSlots > 0) (rng.nextInt() and 0xFFFF) % frontSlots else 0
    private var frontFamily: Int? = null
    private var frontFamilyFailures = 0

    private val relayPreferred = HashMap<String, String>()
    private val relayFailedAt = HashMap<String, Double>()

    /** С какого воркера-туннеля эта установка начинает перебор. */
    val tunnelStart: Int = tunnelStart ?: (rng.nextInt() and 0xFFFF)

    init {
        load()
    }

    fun isSuppressed(key: String): Boolean {
        val e = entries[key] ?: return false
        return e.suppressedUntil > clock()
    }

    fun suppressedFor(key: String): Double {
        val e = entries[key] ?: return 0.0
        return (e.suppressedUntil - clock()).coerceAtLeast(0.0)
    }

    /** Учесть отказ. Возвращает True, если маршрут только что подавлен. */
    fun noteFailure(
        key: String,
        threshold: Int = FAILURES_BEFORE_SUPPRESS,
        tcpReached: Boolean = true,
        address: String = "",
    ): Boolean {
        val now = clock()
        if (!tcpReached && address.isNotEmpty() && tcpRecentlyConnected(address)) return false
        lock.withLock {
            val e = entries.computeIfAbsent(key) { Entry() }
            if (now - e.lastFailureAt < FAILURE_COALESCE_SECONDS) return false
            e.lastFailureAt = now
            e.failures += 1
            if (e.failures < maxOf(1, threshold)) return false
            val duration = (SUPPRESS_BASE_SECONDS * (1L shl minOf(e.suppressions, 4)))
                .coerceAtMost(SUPPRESS_MAX_SECONDS)
            e.suppressedUntil = now + duration
            e.suppressions += 1
            e.failures = 0
            save()
            return true
        }
    }

    /** Сервер ответил: серия отказов прервана, но подавления ещё помнятся. */
    fun noteAnswer(key: String) {
        lock.withLock {
            answered.add(key)
            entries[key]?.failures = 0
        }
    }

    /** Маршрут передал настоящий объём данных: забыть все подавления. */
    fun noteProven(key: String) {
        lock.withLock {
            val e = entries.remove(key)
            if (e != null && e.suppressions > 0) save()
        }
    }

    /** Маршрут ещё не отвечал с запуска или в его серии есть отказ. */
    fun isUnproven(key: String, address: String = ""): Boolean {
        fun failing(name: String): Boolean =
            name.isNotEmpty() && (entries[name]?.failures ?: 0) > 0
        return key !in answered || failing(key) || failing(address)
    }

    fun noteTcpConnected(address: String) {
        if (address.isNotEmpty()) tcpOkAt[address] = clock()
    }

    fun tcpRecentlyConnected(address: String): Boolean {
        val at = tcpOkAt[address] ?: return false
        return clock() - at < RECENT_TCP_SECONDS
    }

    /** Адреса входа DC: ответивший последним — первым, отказавшие — в конце. */
    fun relayAddressOrder(addresses: List<String>): List<String> {
        if (addresses.isEmpty()) return emptyList()
        lock.withLock {
            val preferred = relayPreferred[addresses[0]] ?: ""
            val order = (listOf(preferred).filter { it in addresses } +
                    addresses.filter { it != preferred })
            val now = clock()
            return order.sortedBy { now - (relayFailedAt[it] ?: -1e9) < RELAY_ADDRESS_RETRY_SECONDS }
        }
    }

    /** Адрес входа отказал: следующие соединения DC берут другой адрес. */
    fun noteRelayAddressFailed(addresses: List<String>, address: String) {
        if (address.isEmpty() || address !in addresses) return
        lock.withLock {
            relayFailedAt[address] = clock()
            if (addresses.size > 1 && relayPreferred[addresses[0]] == address) {
                relayPreferred.remove(addresses[0])
            }
        }
    }

    fun noteRelayAddressAnswered(addresses: List<String>, address: String) {
        if (address.isEmpty() || address !in addresses) return
        lock.withLock {
            if (addresses.size > 1 && relayPreferred[addresses[0]] != address) {
                log("relay address %s answered: it goes first for its DCs".format(address))
            }
            relayPreferred[addresses[0]] = address
            relayFailedAt.remove(address)
        }
    }

    /** Следующие (номер фронта, адрес 0/1) начиная с курсора. */
    fun nextFrontSlots(count: Int): List<Pair<Int, Int>> {
        if (frontSlots == 0) return emptyList()
        lock.withLock {
            val fronts = frontSlots / 2
            val result = ArrayList<Pair<Int, Int>>(count)
            for (step in 0 until count) {
                val slot = (frontCursor + step) % frontSlots
                result.add(
                    if (frontFamily != null) {
                        (((frontCursor / 2 + step) % fronts) to frontFamily!!)
                    } else {
                        (slot / 2) to (slot % 2)
                    }
                )
            }
            return result
        }
    }

    fun noteFrontResult(frontIndex: Int, family: Int, tcpOk: Boolean, answered: Boolean) {
        lock.withLock {
            if (tcpOk) {
                frontFamily = family
                frontFamilyFailures = 0
            } else if (frontFamily == family) {
                frontFamilyFailures += 1
                if (frontFamilyFailures >= FRONT_FAMILY_FORGET_FAILURES) {
                    frontFamily = null
                    frontFamilyFailures = 0
                }
            }
            if (frontSlots == 0) return
            val slot = frontIndex * 2 + family
            if (answered) {
                frontCursor = slot % frontSlots
            } else if (frontFamily != null) {
                val fronts = frontSlots / 2
                frontCursor = ((frontIndex + 1) % fronts) * 2 + frontFamily!!
            } else {
                frontCursor = (slot + 1) % frontSlots
            }
            save()
        }
    }

    // ---- сохранение: подавления переживают перезапуск (не дольше 10 минут) ----

    private fun load() {
        val p = path ?: return
        try {
            val f = File(p)
            if (!f.exists()) return
            // формат: строки "key\tsuppressions\tuntil_wall" (свой JSON не нужен)
            for (line in f.readLines()) {
                val parts = line.split("\t")
                if (parts.size < 3) continue
                val suppressions = parts[1].toIntOrNull() ?: continue
                val untilWall = parts[2].toDoubleOrNull() ?: continue
                if (suppressions <= 0) continue
                val e = Entry()
                e.suppressions = suppressions
                val remaining = untilWall - wallClock()
                if (remaining > 0) {
                    e.suppressedUntil =
                        clock() + minOf(remaining, RESTORED_SUPPRESS_MAX_SECONDS)
                }
                entries[parts[0]] = e
            }
        } catch (_: Exception) {
        }
    }

    private fun save() {
        val p = path ?: return
        try {
            val f = File(p)
            f.parentFile?.mkdirs()
            val now = clock()
            val wall = wallClock()
            val text = buildString {
                for ((key, e) in entries) {
                    if (e.suppressions > 0) {
                        append(key).append('\t').append(e.suppressions).append('\t')
                        append("%.1f".format(wall + (e.suppressedUntil - now).coerceAtLeast(0.0)))
                        append('\n')
                    }
                }
            }
            val tmp = File("$p.tmp")
            tmp.writeText(text)
            tmp.renameTo(f)
        } catch (_: Exception) {
        }
    }
}

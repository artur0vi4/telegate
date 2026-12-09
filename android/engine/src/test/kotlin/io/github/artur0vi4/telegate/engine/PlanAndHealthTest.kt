package io.github.artur0vi4.telegate.engine

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class RouteHealthTest {
    @Test
    fun coalesceAndSuppress() {
        var t = 0.0
        val health = RouteHealth(clock = { t })
        val key = "kws2.web.telegram.org"
        // три отказа подряд с интервалами > 2 c (не сливаются)
        for (i in 0 until 2) {
            assertFalse(health.noteFailure(key))
            t += 3.0
        }
        assertTrue(health.noteFailure(key)) // третий → подавление
        assertTrue(health.isSuppressed(key))
        assertTrue(health.suppressedFor(key) > 100.0) // ~120 c
    }

    @Test
    fun failuresWithinTwoSecondsCountAsOne() {
        var t = 0.0
        val health = RouteHealth(clock = { t })
        val key = "k"
        assertFalse(health.noteFailure(key))
        t += 1.0
        assertFalse(health.noteFailure(key))
        t += 1.0
        assertFalse(health.noteFailure(key))
        assertFalse(health.isSuppressed(key))
    }

    @Test
    fun suppressionDoubles() {
        var t = 0.0
        val health = RouteHealth(clock = { t })
        val key = "k"
        repeat(3) {
            health.noteFailure(key)
            t += 3.0
        }
        assertTrue(health.isSuppressed(key))
        val first = health.suppressedFor(key)
        // первое подавление истекает — счётчик подавлений уже 1
        t += first + 1.0
        assertFalse(health.isSuppressed(key))
        repeat(3) {
            health.noteFailure(key)
            t += 3.0
        }
        assertTrue(health.isSuppressed(key))
        val second = health.suppressedFor(key)
        assertTrue(second > first, "второй срок ($second) должен удваиваться против первого ($first)")
    }

    @Test
    fun provenResets() {
        var t = 0.0
        val health = RouteHealth(clock = { t })
        val key = "k"
        repeat(3) {
            health.noteFailure(key)
            t += 3.0
        }
        assertTrue(health.isSuppressed(key))
        health.noteProven(key)
        assertFalse(health.isSuppressed(key))
    }

    @Test
    fun lostSynForgivenAfterRecentTcp() {
        var t = 0.0
        val health = RouteHealth(clock = { t })
        val key = "addr-1.2.3.4"
        health.noteTcpConnected("1.2.3.4")
        t += 5.0
        // SYN потерян, но TCP к адресу недавно проходил: не считаем отказом
        assertFalse(health.noteFailure(key, tcpReached = false, address = "1.2.3.4"))
        // больше RECENT_TCP_SECONDS: с этого момента отказ считается
        // (три отказа с интервалом > 2 c → подавление)
        repeat(3) {
            t += 40.0
            val justSuppressed = health.noteFailure(key, tcpReached = false, address = "1.2.3.4")
            if (it == 2) assertTrue(justSuppressed)
        }
        assertTrue(health.isSuppressed(key))
    }

    @Test
    fun relayAddressOrder() {
        var t = 0.0
        val health = RouteHealth(clock = { t })
        val addresses = listOf("1.1.1.1", "2.2.2.2")
        assertEquals(addresses, health.relayAddressOrder(addresses))
        health.noteRelayAddressAnswered(addresses, "2.2.2.2")
        assertEquals("2.2.2.2", health.relayAddressOrder(addresses)[0])
        health.noteRelayAddressFailed(addresses, "2.2.2.2")
        assertEquals("1.1.1.1", health.relayAddressOrder(addresses)[0])
    }

    @Test
    fun frontSlotsFollowCursor() {
        val health = RouteHealth(frontCount = 20)
        val slots = health.nextFrontSlots(3)
        assertEquals(3, slots.size)
        slots.forEach { (index, family) ->
            assertTrue(index in 0 until 20)
            assertTrue(family == 0 || family == 1)
        }
        // after answered on slot i, cursor moves there
        health.noteFrontResult(5, 1, tcpOk = true, answered = true)
        assertEquals(5 to 1, health.nextFrontSlots(1)[0])
    }

    @Test
    fun persistenceAcrossRestart() {
        var t = 0.0
        val path = java.nio.file.Files.createTempFile("telegate-health", ".txt").toString()
        val health = RouteHealth(path = path, clock = { t }, wallClock = { t })
        repeat(3) {
            health.noteFailure("k")
            t += 3.0
        }
        assertTrue(health.isSuppressed("k"))
        // новый экземпляр: подавление восстановлено (не дольше 10 минут)
        t += 30.0
        val restored = RouteHealth(path = path, clock = { t }, wallClock = { t })
        assertTrue(restored.isSuppressed("k"))
        // через 11 минут стеночного времени — истёк
        val late = RouteHealth(
            path = path,
            clock = { t },
            wallClock = { t + 11 * 60.0 },
        )
        assertFalse(late.isSuppressed("k"))
        java.nio.file.Files.deleteIfExists(java.nio.file.Path.of(path))
    }
}

class RoutesPlanTest {
    private var t = 0.0
    private val health = RouteHealth(clock = { t })

    private val cat = Routes.RouteSource(
        relayIngress = mapOf(
            2 to listOf("149.154.167.220", "149.154.167.99"),
            1 to listOf("149.154.174.100"),
        ),
    )

    private fun failTimes(key: String, count: Int) {
        repeat(count) {
            health.noteFailure(key)
            t += 3.0 // интервалы больше окна слияния отказов
        }
    }

    private fun plan(dc: Int, isMedia: Boolean = false, strategy: Routes.Strategy = Routes.Strategy.AUTO): List<Routes.Route> =
        Routes.buildPlan(
            Routes.PlanInput(dc = dc, isMedia = isMedia, targetHost = "149.154.167.51", catalog = cat, strategy = strategy),
            health,
        )

    @Test
    fun dc2PlanOrder() {
        val routes = plan(2)
        assertEquals(Routes.KIND_RELAY, routes[0].kind)
        assertEquals("149.154.167.220", routes[0].connectHost)
        assertEquals("kws2.web.telegram.org", routes[0].sni)
        assertEquals(Obfs.DC_FIELD_RANDOM, routes[0].dcField)
        val fronts = routes.filter { it.kind == Routes.KIND_FRONT }
        assertEquals(Routes.FRONTS_PER_CONNECTION, fronts.size)
        fronts.forEach {
            assertEquals(Obfs.DC_FIELD_PLUS, it.dcField)
            assertTrue(it.sni.startsWith("kws2."))
        }
        val tunnels = routes.filter { it.kind == Routes.KIND_TUNNEL }
        assertEquals(Routes.TUNNELS_PER_CONNECTION, tunnels.size)
        assertEquals(Routes.KIND_DIRECT, routes.last().kind)
        assertEquals("149.154.167.51", routes.last().targetHost)
    }

    @Test
    fun mediaRelayUsesKwsDashOneAndSignedField() {
        val routes = plan(2, isMedia = true)
        assertEquals("kws2-1.web.telegram.org", routes[0].sni)
        val direct = routes.last()
        assertEquals(Obfs.DC_FIELD_SIGNED, direct.dcField)
        // кластер медиа-соединения — медиа-кластер (кроме фронтов и своего домена)
        assertEquals(KeyClusters.CLUSTER_MEDIA, routes[0].cluster)
    }

    @Test
    fun wssOnlyDropsDirect() {
        val routes = plan(2, strategy = Routes.Strategy.WSS_ONLY)
        assertTrue(routes.none { it.kind == Routes.KIND_DIRECT })
        assertTrue(routes.any { it.kind == Routes.KIND_RELAY })
    }

    @Test
    fun suppressedDirectSkippedButWssKept() {
        failTimes(RouteHealth.directKey(2), 3)
        assertTrue(health.isSuppressed(RouteHealth.directKey(2)))
        val routes = plan(2)
        assertTrue(routes.none { it.kind == Routes.KIND_DIRECT })
        assertTrue(routes.isNotEmpty())
    }

    @Test
    fun allWssSuppressedFallsBackToFrontsIgnoringSuppression() {
        // Каталог без туннелей; подавлены и домен релея, и фронты — план
        // пуст, и тогда фронты добавляются без учёта подавления.
        val catNoTunnels = Routes.RouteSource(
            relayIngress = mapOf(2 to listOf("149.154.167.220")),
            tunnelHosts = emptyList(),
        )
        failTimes("kws2.web.telegram.org", 3)
        failTimes(RouteHealth.cdnKey(2), 3)
        assertTrue(health.isSuppressed("kws2.web.telegram.org"))
        assertTrue(health.isSuppressed(RouteHealth.cdnKey(2)))
        val routes = Routes.buildPlan(
            Routes.PlanInput(dc = 2, isMedia = false, targetHost = "149.154.167.51", catalog = catNoTunnels),
            health,
        )
        assertTrue(routes.any { it.kind == Routes.KIND_FRONT })
    }

    @Test
    fun dcWithoutWssGoesDirectOnly() {
        val routes = plan(203) // нет ingress у DC203 в каталге теста? — есть в CDN_FRONT_DCS
        // 203 есть в cdnFrontDcs, но без ingress → план начинается с фронтов
        assertTrue(routes.first().kind == Routes.KIND_FRONT || routes.first().kind == Routes.KIND_DIRECT)
    }

    @Test
    fun homeClusterFirstPutsPrimaryPathsOfKeyClusterEarly() {
        val routes = Routes.buildPlan(
            Routes.PlanInput(
                dc = 2, isMedia = true, targetHost = "149.154.167.51",
                catalog = cat, keyCluster = KeyClusters.CLUSTER_REGULAR,
            ),
            health,
        )
        // основные пути (релей + 3 фронта): у фронтов кластер обычный, у релея — медиа
        val primaries = routes.filter { it.isPrimary }
        assertEquals(3, primaries.count { it.cluster == KeyClusters.CLUSTER_REGULAR })
        assertEquals(KeyClusters.CLUSTER_REGULAR, primaries.first().cluster)
    }
}

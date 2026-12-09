package io.github.artur0vi4.telegate.engine

/** Живая статистика прокси. Порт tgws/stats.py (подмножество). */
class ProxyStats {
    @Volatile var totalConnections: Int = 0
    @Volatile var activeConnections: Int = 0
    @Volatile var bytesSent: Long = 0
    @Volatile var bytesReceived: Long = 0
    @Volatile var wssConnections: Int = 0
    @Volatile var tcpFallbackConnections: Int = 0
    @Volatile var cloudflareConnections: Int = 0
    @Volatile var cloudflareWorkerConnections: Int = 0
    @Volatile var cloudflareFailures: Int = 0
    @Volatile var failedConnections: Int = 0
    @Volatile var passthroughConnections: Int = 0
    @Volatile var udpRelayConnections: Int = 0
    @Volatile var poolHits: Int = 0
    @Volatile var poolMisses: Int = 0
    @Volatile var recvZeroCount: Int = 0
    @Volatile var keyClusterSwitches: Int = 0
    @Volatile var keyNotFoundPassed: Int = 0
    @Volatile var keyQuietCloses: Int = 0
    val startTimeMs: Long = System.nanoTime() / 1_000_000

    class RouteEvent(
        val dc: Int,
        val isMedia: Boolean,
        val route: String,
        val status: String,
        val reason: String = "",
    )

    private val routeEvents = ArrayDeque<RouteEvent>()

    @Synchronized
    fun recordRouteEvent(dc: Int, isMedia: Boolean, route: String, status: String, reason: String = "") {
        routeEvents.addLast(RouteEvent(dc, isMedia, route, status, reason))
        while (routeEvents.size > 12) routeEvents.removeFirst()
    }

    @Synchronized
    fun recentRouteEvents(): List<RouteEvent> = routeEvents.toList()

    val uptimeSeconds: Double
        get() = (System.nanoTime() / 1_000_000 - startTimeMs) / 1000.0

    fun reset() {
        totalConnections = 0
        activeConnections = 0
        bytesSent = 0
        bytesReceived = 0
        wssConnections = 0
        tcpFallbackConnections = 0
        cloudflareConnections = 0
        cloudflareWorkerConnections = 0
        cloudflareFailures = 0
        failedConnections = 0
        passthroughConnections = 0
        udpRelayConnections = 0
        poolHits = 0
        poolMisses = 0
        recvZeroCount = 0
        keyClusterSwitches = 0
        keyNotFoundPassed = 0
        keyQuietCloses = 0
    }
}

package io.github.artur0vi4.telegate.engine

/**
 * Порядок маршрутов для одного соединения Telegram. Порт tgws/routes.py
 * (без внешнего SOCKS5 — на Android его нет; MTProxy-режим не переносится
 * по решению пользователя).
 *
 * Главный путь — WSS, как в ZaStoGram:
 *  1. релей Telegram kwsN/kwsN-1 по адресу входа из RELAY_INGRESS (у DC2/DC4
 *     их два: первым тот, что последним ответил); если подавлены все адреса —
 *     тот же домен через DNS;
 *  2. свой домен Cloudflare и свой Worker из настроек, если заданы;
 *  3. фронты Cloudflare из CDN_FRONTS с курсором и запомненным адресом;
 *  4. туннель через воркеры TUNNEL_HOSTS по кругу;
 *  5. прямой TCP — последняя ступень с охраной: в сетях с блокировкой его
 *     закрывают первым (SYN-ACK проходит, дальше душат), поэтому одна
 *     неудача — пауза (2→4→8→16→30 мин), снимает её только настоящий объём.
 *
 * Если все WSS-ступени подавлены, в конце ещё раз пробуются фронты без
 * учёта подавления: DC не должен остаться совсем без маршрута.
 */
object Routes {
    const val KIND_RELAY = "relay"
    const val KIND_USER_DOMAIN = "user_domain"
    const val KIND_USER_WORKER = "user_worker"
    const val KIND_FRONT = "front"
    const val KIND_TUNNEL = "tunnel"
    const val KIND_DIRECT = "direct"

    val WS_KINDS: Set<String> = setOf(KIND_RELAY, KIND_USER_DOMAIN, KIND_USER_WORKER, KIND_FRONT, KIND_TUNNEL)
    val PRIMARY_KINDS: Set<String> = setOf(KIND_RELAY, KIND_USER_DOMAIN, KIND_FRONT)
    private val REGULAR_CLUSTER_KINDS: Set<String> = setOf(KIND_USER_DOMAIN, KIND_FRONT)

    /** Сколько фронтов/воркеров пробовать внутри одного соединения. */
    const val FRONTS_PER_CONNECTION = 3
    const val TUNNELS_PER_CONNECTION = 3

    /** Сколько байт от сервера доказывает, что маршрут возит трафик. */
    const val RELAY_PROOF_BYTES = 1
    const val FRONT_PROOF_BYTES = 32 * 1024
    const val TUNNEL_PROOF_BYTES = 6 * 1024
    const val DIRECT_PROOF_BYTES = FRONT_PROOF_BYTES
    const val DIRECT_FAILURES_BEFORE_SUPPRESS = 1

    val ROUTE_LABELS: Map<String, String> = mapOf(
        KIND_RELAY to "WSS",
        KIND_USER_DOMAIN to "Cloudflare",
        KIND_USER_WORKER to "Cloudflare Worker",
        KIND_FRONT to "Cloudflare",
        KIND_TUNNEL to "Cloudflare Worker",
        KIND_DIRECT to "TCP",
    )

    /** Стратегия соединений (выбор в UI). */
    enum class Strategy {
        /** Полный план: WSS-релеи и фронты, запасные пути, прямой TCP. */
        AUTO,
        /** Только WSS (релеи и фронты): прямой TCP не используется вовсе. */
        WSS_ONLY,
    }

    class CloudflareConfig(
        val enabled: Boolean = false,
        val domains: List<String> = emptyList(),
        val workerEnabled: Boolean = false,
        val workerDomains: List<String> = emptyList(),
    )

    /**
     * Источник маршрутов: боевой каталог (RouteCatalog) или подмена для
     * тестов/настроек. Адрес — «ip:port» упрощён до пары host+порт.
     */
    class RouteSource(
        /** Адрес входа релея: host к портам [relayPort] (тесты ставят свой порт). */
        val relayIngress: Map<Int, List<String>> = RouteCatalog.RELAY_INGRESS,
        val relayPort: Int = 443,
        /** Отключение TLS для релея — только для тестов (ws://-мок). */
        val relaySecure: Boolean = true,
        val cdnFronts: List<RouteCatalog.CdnFront> = RouteCatalog.CDN_FRONTS,
        val cdnFrontDcs: Set<Int> = RouteCatalog.CDN_FRONT_DCS,
        val tunnelHosts: List<String> = RouteCatalog.TUNNEL_HOSTS,
        val wssPath: String = RouteCatalog.WSS_PATH,
    ) {
        val frontDomains: Set<String> get() = cdnFronts.map { it.domain }.toSet()
    }

    class Route(
        val kind: String,
        val connectHost: String = "",
        val sni: String = "",
        val path: String = RouteCatalog.WSS_PATH,
        val port: Int = 443,
        val secure: Boolean = true,
        val dcField: String = Obfs.DC_FIELD_SIGNED,
        val healthKey: String = "",
        val healthThreshold: Int = RouteHealth.FAILURES_BEFORE_SUPPRESS,
        val addressHealthKey: String = "",
        val proofBytes: Int = RELAY_PROOF_BYTES,
        val poolKey: String = "",
        val frontIndex: Int = -1,
        val frontFamily: Int = -1,
        val targetHost: String = "",
        val targetPort: Int = 443,
        val cluster: String = KeyClusters.CLUSTER_REGULAR,
    ) {
        val isWs: Boolean get() = kind in WS_KINDS
        val isPrimary: Boolean get() = kind in PRIMARY_KINDS
        val label: String get() = ROUTE_LABELS[kind] ?: kind

        fun describe(): String = when {
            kind == KIND_DIRECT -> "$targetHost:$targetPort"
            connectHost.isNotEmpty() && connectHost != sni -> "wss://$sni$path via $connectHost"
            else -> "wss://$sni$path"
        }

        fun copy(
            cluster: String = this.cluster,
        ): Route = Route(
            kind = kind, connectHost = connectHost, sni = sni, path = path,
            port = port, secure = secure, dcField = dcField, healthKey = healthKey,
            healthThreshold = healthThreshold, addressHealthKey = addressHealthKey,
            proofBytes = proofBytes, poolKey = poolKey, frontIndex = frontIndex,
            frontFamily = frontFamily, targetHost = targetHost,
            targetPort = targetPort, cluster = cluster,
        )
    }

    class PlanInput(
        val dc: Int,
        val isMedia: Boolean,
        val targetHost: String,
        val targetPort: Int = 443,
        val cloudflare: CloudflareConfig = CloudflareConfig(),
        val keyCluster: String = "",
        val strategy: Strategy = Strategy.AUTO,
        val catalog: RouteSource = RouteSource(),
    )

    private fun isIpv4(value: String): Boolean = DcMap.isV4(value)

    private fun relayRoute(dc: Int, isMedia: Boolean, health: RouteHealth, cat: RouteSource): Route? {
        val addresses = cat.relayIngress[dc] ?: emptyList()
        if (addresses.isEmpty()) return null
        val domain = RouteCatalog.relayDomain(dc, isMedia = isMedia)
        if (health.isSuppressed(domain)) return null
        for (address in health.relayAddressOrder(addresses)) {
            val addrKey = RouteHealth.addressKey(address)
            if (health.isSuppressed(addrKey)) continue
            return Route(
                kind = KIND_RELAY,
                connectHost = address,
                sni = domain,
                port = cat.relayPort,
                secure = cat.relaySecure,
                dcField = Obfs.DC_FIELD_RANDOM,
                healthKey = domain,
                addressHealthKey = addrKey,
                proofBytes = RELAY_PROOF_BYTES,
                poolKey = "relay:$domain@$address",
            )
        }
        // Все адреса подавлены: тот же домен через DNS.
        return Route(
            kind = KIND_RELAY,
            connectHost = domain,
            sni = domain,
            port = cat.relayPort,
            secure = cat.relaySecure,
            dcField = Obfs.DC_FIELD_RANDOM,
            healthKey = domain,
            proofBytes = RELAY_PROOF_BYTES,
            poolKey = "relay:$domain@dns",
        )
    }

    private fun userDomainRoutes(dc: Int, config: CloudflareConfig, health: RouteHealth, cat: RouteSource): List<Route> {
        if (!config.enabled) return emptyList()
        val routes = ArrayList<Route>()
        for (domain in config.domains) {
            if (domain in cat.frontDomains) continue
            val host = "kws%d.%s".format(dc, domain)
            val key = "user-cf-$domain"
            if (health.isSuppressed(key)) continue
            routes.add(
                Route(
                    kind = KIND_USER_DOMAIN,
                    connectHost = host,
                    sni = host,
                    dcField = Obfs.DC_FIELD_PLUS,
                    healthKey = key,
                    proofBytes = FRONT_PROOF_BYTES,
                )
            )
        }
        return routes
    }

    private fun workerPath(targetIp: String, dc: Int, cat: RouteSource): String =
        cat.wssPath + "?dst=" + targetIp + "&dc=" + dc

    private fun userWorkerRoutes(
        dc: Int,
        targetIp: String,
        config: CloudflareConfig,
        health: RouteHealth,
        cat: RouteSource,
    ): List<Route> {
        if (!(config.workerEnabled && targetIp.isNotEmpty())) return emptyList()
        val routes = ArrayList<Route>()
        for (domain in config.workerDomains) {
            val key = "user-worker-$domain"
            if (health.isSuppressed(key)) continue
            routes.add(
                Route(
                    kind = KIND_USER_WORKER,
                    connectHost = domain,
                    sni = domain,
                    path = workerPath(targetIp, dc, cat),
                    dcField = Obfs.DC_FIELD_SIGNED,
                    healthKey = key,
                    proofBytes = TUNNEL_PROOF_BYTES,
                )
            )
        }
        return routes
    }

    private fun frontRoutes(dc: Int, health: RouteHealth, cat: RouteSource, ignoreSuppression: Boolean = false): List<Route> {
        if (dc !in cat.cdnFrontDcs || cat.cdnFronts.isEmpty()) return emptyList()
        val key = RouteHealth.cdnKey(dc)
        if (!ignoreSuppression && health.isSuppressed(key)) return emptyList()
        val routes = ArrayList<Route>()
        for ((index, family) in health.nextFrontSlots(FRONTS_PER_CONNECTION)) {
            val front = cat.cdnFronts[index]
            val host = front.hostFor(dc)
            routes.add(
                Route(
                    kind = KIND_FRONT,
                    connectHost = front.addresses[family],
                    sni = host,
                    dcField = Obfs.DC_FIELD_PLUS,
                    healthKey = key,
                    healthThreshold = RouteHealth.CDN_FAILURES_BEFORE_SUPPRESS,
                    proofBytes = FRONT_PROOF_BYTES,
                    poolKey = "front:kws$dc",
                    frontIndex = index,
                    frontFamily = family,
                )
            )
        }
        return routes
    }

    private fun tunnelRoutes(dc: Int, targetIp: String, health: RouteHealth, cat: RouteSource): List<Route> {
        if (targetIp.isEmpty() || cat.tunnelHosts.isEmpty()) return emptyList()
        val routes = ArrayList<Route>()
        for (step in cat.tunnelHosts.indices) {
            val host = cat.tunnelHosts[(health.tunnelStart + step) % cat.tunnelHosts.size]
            if (health.isSuppressed(host)) continue
            routes.add(
                Route(
                    kind = KIND_TUNNEL,
                    connectHost = host,
                    sni = host,
                    path = workerPath(targetIp, dc, cat),
                    dcField = Obfs.DC_FIELD_SIGNED,
                    healthKey = host,
                    proofBytes = TUNNEL_PROOF_BYTES,
                )
            )
            if (routes.size >= TUNNELS_PER_CONNECTION) break
        }
        return routes
    }

    private fun directRoute(dc: Int, targetHost: String, targetPort: Int): Route =
        Route(
            kind = KIND_DIRECT,
            dcField = Obfs.DC_FIELD_SIGNED,
            targetHost = targetHost,
            targetPort = if (targetPort > 0) targetPort else 443,
            healthKey = RouteHealth.directKey(dc),
            healthThreshold = DIRECT_FAILURES_BEFORE_SUPPRESS,
            proofBytes = DIRECT_PROOF_BYTES,
        )

    private fun clusterOf(kind: String, isMedia: Boolean): String =
        if (isMedia && kind !in REGULAR_CLUSTER_KINDS) KeyClusters.CLUSTER_MEDIA else KeyClusters.CLUSTER_REGULAR

    /** Основные пути кластера ключа — раньше основных путей другого; запасные на месте. */
    private fun homeClusterFirst(plan: List<Route>, cluster: String): List<Route> {
        var primaryIdx = 0
        val primaries = plan.filter { it.isPrimary }
            .sortedBy { if (it.cluster != cluster) 1 else 0 }
        return plan.map { route ->
            if (route.isPrimary) primaries[primaryIdx++] else route
        }
    }

    fun buildPlan(request: PlanInput, health: RouteHealth): List<Route> {
        var plan = buildPlanInner(request, health)
        plan = plan.map { route ->
            val c = clusterOf(route.kind, request.isMedia)
            if (c != route.cluster) route.copy(cluster = c) else route
        }
        if (request.isMedia && request.keyCluster.isNotEmpty()) {
            plan = homeClusterFirst(plan, request.keyCluster)
        }
        return plan
    }

    private fun buildPlanInner(request: PlanInput, health: RouteHealth): List<Route> {
        val dc = request.dc
        val isMedia = request.isMedia
        val cat = request.catalog
        val targetIp = if (isIpv4(request.targetHost)) request.targetHost else ""
        val directAllowed = request.strategy != Routes.Strategy.WSS_ONLY

        val plan = ArrayList<Route>()
        if (dc in cat.cdnFrontDcs) {
            relayRoute(dc, isMedia, health, cat)?.let { plan.add(it) }
            plan.addAll(userDomainRoutes(dc, request.cloudflare, health, cat))
            plan.addAll(userWorkerRoutes(dc, targetIp, request.cloudflare, health, cat))
            plan.addAll(frontRoutes(dc, health, cat))
            plan.addAll(tunnelRoutes(dc, targetIp, health, cat))
        }

        val allWssSuppressed = plan.isEmpty() && dc in cat.cdnFrontDcs
        if (directAllowed) {
            if (dc !in cat.cdnFrontDcs || !health.isSuppressed(RouteHealth.directKey(dc))) {
                // DC без WSS-путей идёт напрямую всегда: другого маршрута у него нет.
                plan.add(directRoute(dc, request.targetHost, request.targetPort))
            }
        }
        if (allWssSuppressed) {
            plan.addAll(frontRoutes(dc, health, cat, ignoreSuppression = true))
        }
        return plan
    }
}

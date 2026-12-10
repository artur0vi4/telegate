package io.github.artur0vi4.telegate.engine

/**
 * Адреса входа веб-релеев Telegram и фронты Cloudflare.
 * Порт tgws/route_catalog.py (zapretgui, MIT; источники адресов —
 * ZaStoGram jni/tgnet/wss/WssSocket.cpp, officialRelayIpsForDc).
 *
 * Каждый адрес обслуживает только свои DC: на чужое имя адрес DC2/DC4
 * отвечает 302, адрес DC1/DC3 молчит. У DC2/DC4 адресов два.
 */
object RouteCatalog {
    const val WSS_PATH = "/apiws"

    val RELAY_INGRESS: Map<Int, List<String>> = mapOf(
        1 to listOf("149.154.174.100"),
        2 to listOf("149.154.167.220", "149.154.167.99"),
        3 to listOf("149.154.174.100"),
        4 to listOf("149.154.167.220", "149.154.167.99"),
        5 to listOf("149.154.170.100"),
    )

    fun relayAddresses(dc: Int): List<String> = RELAY_INGRESS[dc] ?: emptyList()

    /** Имя релея: kwsN для обычных соединений, kwsN-1 для медиа. */
    fun relayDomain(dc: Int, isMedia: Boolean): String =
        "kws%d%s.web.telegram.org".format(dc, if (isMedia) "-1" else "")

    /** Фронт Cloudflare: домен зоны и два её адреса (104.21.x и 172.67.x). */
    data class CdnFront(val domain: String, val addresses: List<String>) {
        fun hostFor(dc: Int): String = "kws%d.%s".format(dc, domain)
    }

    /** Фронты tg-ws-proxy в порядке ZaStoGram (kCdnFronts). */
    val CDN_FRONTS: List<CdnFront> = listOf(
        CdnFront("pclead.co.uk", listOf("104.21.80.254", "172.67.155.165")),
        CdnFront("offshor.co.uk", listOf("104.21.43.90", "172.67.177.105")),
        CdnFront("cakeisalie.co.uk", listOf("104.21.41.25", "172.67.159.17")),
        CdnFront("noskomnadzor.co.uk", listOf("104.21.70.196", "172.67.138.236")),
        CdnFront("lovetrue.co.uk", listOf("104.21.21.168", "172.67.199.162")),
        CdnFront("sorokdva.co.uk", listOf("104.21.69.145", "172.67.209.89")),
        CdnFront("pyatdesyatdva.co.uk", listOf("104.21.73.83", "172.67.189.26")),
        CdnFront("kartoshka.co.uk", listOf("104.21.39.36", "172.67.142.232")),
        CdnFront("sorokodin.co.uk", listOf("104.21.84.223", "172.67.197.117")),
        CdnFront("pyatdesyatodin.co.uk", listOf("104.21.48.178", "172.67.155.85")),
        CdnFront("notelega.co.uk", listOf("104.21.33.146", "172.67.146.105")),
        CdnFront("ebally.co.uk", listOf("104.21.78.6", "172.67.214.68")),
        CdnFront("nebally.co.uk", listOf("104.21.7.253", "172.67.156.145")),
        CdnFront("havegreatday.co.uk", listOf("104.21.25.159", "172.67.134.93")),
        CdnFront("pomogite.co.uk", listOf("104.21.44.55", "172.67.195.218")),
        CdnFront("fixtelega.co.uk", listOf("104.21.64.155", "172.67.152.37")),
        CdnFront("sadnews.co.uk", listOf("104.21.51.133", "172.67.180.160")),
        CdnFront("onedaychamp.co.uk", listOf("104.21.37.105", "172.67.207.129")),
        CdnFront("stopblocking.co.uk", listOf("104.21.35.206", "172.67.179.145")),
        CdnFront("nothingthere.co.uk", listOf("104.21.78.5", "172.67.214.67")),
    )

    /** Фронты несут DC1–DC5 и DC203 (у DC203 нет веб-релея, но фронты отвечают). */
    val CDN_FRONT_DCS: Set<Int> = setOf(1, 2, 3, 4, 5, 203)

    /**
     * Туннель через воркеры Cloudflare: wss://<host>/apiws?dst=<IPv4 DC>.
     * У бесплатной записи 100 000 запросов в сутки; установки начинают
     * перебор со случайного воркера, чтобы делить нагрузку.
     */
    val TUNNEL_HOSTS: List<String> = listOf(
        "edge.amberwick.workers.dev",
        "fuckyourkn.copperbrook.workers.dev",
        "nodeone.brackencombe.workers.dev",
    )
}

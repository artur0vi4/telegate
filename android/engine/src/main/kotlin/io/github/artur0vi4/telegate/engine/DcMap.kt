package io.github.artur0vi4.telegate.engine

import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

/**
 * Адреса датацентров Telegram: IP -> DC, прямые TCP-адреса, диапазоны.
 * Порт tgws/dc_map.py; CIDR-диапазоны — официальные
 * https://core.telegram.org/resources/cidr.txt (на 2026-12-09).
 */
object DcMap {
    /** IP -> (dc, isMedia) — когда разбор init не удался (случайные dc-байты). */
    val IP_TO_DC: Map<String, Pair<Int, Boolean>> = mapOf(
        "149.154.175.50" to (1 to false), "149.154.175.51" to (1 to false),
        "149.154.175.53" to (1 to false), "149.154.175.54" to (1 to false),
        "149.154.175.52" to (1 to true),
        "149.154.167.41" to (2 to false), "149.154.167.50" to (2 to false),
        "149.154.167.51" to (2 to false), "149.154.167.220" to (2 to false),
        "95.161.76.100" to (2 to false),
        "149.154.167.151" to (2 to true), "149.154.167.222" to (2 to true),
        "149.154.167.223" to (2 to true), "149.154.162.123" to (2 to true),
        "149.154.175.100" to (3 to false), "149.154.175.101" to (3 to false),
        "149.154.175.102" to (3 to true),
        "149.154.167.91" to (4 to false), "149.154.167.92" to (4 to false),
        "149.154.164.250" to (4 to true), "149.154.166.120" to (4 to true),
        "149.154.166.121" to (4 to true), "149.154.167.118" to (4 to true),
        "149.154.165.111" to (4 to true),
        "91.108.56.100" to (5 to false), "91.108.56.101" to (5 to false),
        "91.108.56.116" to (5 to false), "91.108.56.126" to (5 to false),
        "149.154.171.5" to (5 to false),
        "91.108.56.102" to (5 to true), "91.108.56.128" to (5 to true),
        "91.108.56.151" to (5 to true),
        "91.105.192.100" to (203 to false),
    )

    /** Прямой TCP-фолбэк (те же DC, raw TCP). */
    val TCP_ENDPOINTS: Map<Int, Pair<String, Int>> = mapOf(
        1 to ("149.154.175.50" to 443),
        2 to ("149.154.167.51" to 443),
        3 to ("149.154.175.100" to 443),
        4 to ("149.154.167.91" to 443),
        5 to ("91.108.56.100" to 443),
        203 to ("91.105.192.100" to 443),
    )

    val TCP_MEDIA_ENDPOINTS: Map<Int, Pair<String, Int>> = mapOf(
        1 to ("149.154.175.52" to 443),
        2 to ("149.154.167.151" to 443),
        3 to ("149.154.175.102" to 443),
        4 to ("149.154.164.250" to 443),
        5 to ("91.108.56.102" to 443),
        203 to ("91.105.192.100" to 443),
    )

    val KNOWN_DCS: Set<Int> = setOf(1, 2, 3, 4, 5, 203)

    // ---------- CIDR-математика (IPv4 + IPv6) ----------

    private val v4Nets: List<Pair<Long, Int>> = listOf(
        "91.108.56.0/22", "91.108.4.0/22", "91.108.8.0/22", "91.108.16.0/22",
        "91.108.12.0/22", "149.154.160.0/20", "91.105.192.0/23",
        "91.108.20.0/22", "185.76.151.0/24",
    ).map { parseV4Cidr(it) }

    val TELEGRAM_V4_CIDRS: List<String> = listOf(
        "91.108.56.0/22", "91.108.4.0/22", "91.108.8.0/22", "91.108.16.0/22",
        "91.108.12.0/22", "149.154.160.0/20", "91.105.192.0/23",
        "91.108.20.0/22", "185.76.151.0/24",
    )

    /** Официальные IPv6-префиксы Telegram (core.telegram.org/resources/cidr.txt). */
    val TELEGRAM_V6_CIDRS: List<String> = listOf(
        "2001:b28:f23d::/48", "2001:b28:f23f::/48", "2001:67c:4e8::/48",
        "2001:b28:f23c::/48", "2a0a:f280::/32",
    )

    // --- IP -> DC (подсети, самые специфичные первыми; порт _SUBNET_TO_DC) ---
    private val v4SubnetToDc: List<Triple<Long, Int, Int>> = listOf(
        "91.108.4.0/22" to 2, "91.105.192.0/23" to 2, "185.76.151.0/24" to 2,
        "91.108.20.0/22" to 1, "91.108.8.0/22" to 4, "91.108.12.0/22" to 4,
        "91.108.16.0/22" to 5, "91.108.56.0/22" to 5,
        "149.154.175.0/24" to 1, "149.154.167.0/24" to 2,
        "149.154.160.0/22" to 1, "149.154.164.0/22" to 4,
        "149.154.168.0/22" to 2, "149.154.172.0/22" to 1,
        "149.154.160.0/20" to 2,
    ).map { (cidr, dc) ->
        val (net, plen) = parseV4Cidr(cidr)
        Triple(net, plen, dc)
    }.sortedByDescending { it.second } // самые специфичные (/24) первыми

    private val v6PrefixToDc: List<Triple<ByteArray, Int, Int>> = listOf(
        Triple(parseV6("2001:67c:4e8:f002::"), 64, 2),
        Triple(parseV6("2001:67c:4e8:f003::"), 64, 3),
        Triple(parseV6("2001:67c:4e8:f004::"), 64, 4),
        Triple(parseV6("2001:67c:4e8:f001::"), 64, 1),
        Triple(parseV6("2001:67c:4e8:f005::"), 64, 5),
        Triple(parseV6("2001:b28:f23d:f003::"), 64, 3),
        Triple(parseV6("2001:b28:f23f:f005::"), 64, 5),
        Triple(parseV6("2a0a:f280:203::"), 48, 203),
        Triple(parseV6("2001:67c:4e8::"), 48, 2),
        Triple(parseV6("2001:b28:f23c::"), 48, 2),
        Triple(parseV6("2a0a:f280::"), 32, 2),
    )

    fun parseV4(ip: String): Long? {
        val parts = ip.split(".")
        if (parts.size != 4) return null
        var v = 0L
        for (p in parts) {
            val n = p.toIntOrNull() ?: return null
            if (n !in 0..255) return null
            v = (v shl 8) or n.toLong()
        }
        return v
    }

    fun isV4(ip: String): Boolean = parseV4(ip) != null

    private fun parseV4Cidr(cidr: String): Pair<Long, Int> {
        val (addr, plen) = cidr.split("/")
        val ip = parseV4(addr) ?: error("bad IPv4 in CIDR: $cidr")
        return ip to plen.toInt()
    }

    fun parseV6(ip: String): ByteArray {
        val addr = InetAddress.getByName(ip)
        require(addr is Inet6Address) { "not IPv6: $ip" }
        return addr.address
    }

    /** Адрес из официальных диапазонов Telegram (IPv4 и IPv6). */
    fun isTelegramIp(ip: String): Boolean {
        if (ip.contains(":")) {
            val bytes = try {
                parseV6(ip)
            } catch (_: Exception) {
                return false
            }
            return TELEGRAM_V6_CIDRS.any { v6InPrefix(bytes, it) }
        }
        val v = parseV4(ip) ?: return false
        return v4Nets.any { (net, plen) ->
            if (plen == 0) return@any true
            val mask = -1L shl (32 - plen)
            (v and mask) == (net and mask)
        }
    }

    private fun v6InPrefix(addr: ByteArray, cidr: String): Boolean {
        val (prefixStr, plenStr) = cidr.split("/")
        val prefix = try {
            parseV6(prefixStr)
        } catch (_: Exception) {
            return false
        }
        val plen = plenStr.toInt()
        var full = plen / 8
        var rem = plen % 8
        for (i in 0 until full) {
            if (addr[i] != prefix[i]) return false
        }
        if (rem > 0 && full < 16) {
            val mask = (0xFF shl (8 - rem)) and 0xFF
            if ((addr[full].toInt() and mask) != (prefix[full].toInt() and mask)) return false
            full++
            rem = 0
        }
        return true
    }

    /** IP -> DC (1..5, 203); по умолчанию DC2 — самый частый. */
    fun ipToDc(ip: String): Int {
        if (ip.contains(":")) {
            val bytes = try {
                parseV6(ip)
            } catch (_: Exception) {
                return 2
            }
            for ((prefix, plen, dc) in v6PrefixToDc) {
                if (prefixMatch(bytes, prefix, plen)) return dc
            }
            return 2
        }
        val v = parseV4(ip) ?: return 2
        for ((net, mask, dc) in v4SubnetToDc) {
            val m = -1L shl (32 - mask)
            if ((v and m) == (net and m)) return dc
        }
        return 2
    }

    private fun prefixMatch(addr: ByteArray, prefix: ByteArray, plen: Int): Boolean {
        val full = plen / 8
        val rem = plen % 8
        for (i in 0 until full) {
            if (addr[i] != prefix[i]) return false
        }
        if (rem > 0 && full < 16) {
            val mask = (0xFF shl (8 - rem)) and 0xFF
            if ((addr[full].toInt() and mask) != (prefix[full].toInt() and mask)) return false
        }
        return true
    }

    fun dcToTcpEndpoint(dc: Int, isMedia: Boolean = false): Pair<String, Int> {
        val table = if (isMedia) TCP_MEDIA_ENDPOINTS else TCP_ENDPOINTS
        return table[dc] ?: table[2]!!
    }

    /**
     * Широковещательные диапазоны VPN (для split-tunneling VpnService):
     * официальные IPv4 + IPv6 Telegram. Строки вида "a.b.c.d/plen".
     */
    fun vpnRouteCidrs(): List<String> = TELEGRAM_V4_CIDRS + TELEGRAM_V6_CIDRS
}

package io.github.artur0vi4.telegate.engine

import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.URL
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.locks.ReentrantLock
import java.util.regex.Pattern
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocketFactory
import kotlin.concurrent.withLock

/**
 * DNS-резолвер: домены апстримов/релеев НИКОГДА не резолвятся системно —
 * сначала DoH по IP (Cloudflare/Google/Quad9/Яндекс — сам DoH-запрос DNS не
 * требует), затем UDP-DNS, и только в конце системный резолвер.
 * Порт DnsResolver/_UdpDns из tgproxy_core.
 */
class DnsResolver(
    private val protector: Ws.SocketProtector,
    private val log: (String) -> Unit = {},
    /** Тестовая подмена SSL-фабрики (null — системная, с защитой сокета). */
    private val sslFactory: (() -> SSLSocketFactory)? = null,
    private val clock: () -> Double = { System.nanoTime() / 1e9 },
) {
    companion object {
        private val DOH: List<Triple<String, String, String>> = listOf(
            Triple("Cloudflare", "https://1.1.1.1/dns-query?name=%s&type=A", "application/dns-json"),
            Triple("Google", "https://8.8.8.8/resolve?name=%s&type=A", "application/dns-json"),
            Triple("Quad9", "https://9.9.9.9:5053/dns-query?name=%s&type=A", "application/dns-json"),
            Triple("Яндекс", "https://77.88.8.8/resolve?name=%s&type=A", "application/dns-json"),
        )
        private val UDP_SERVERS = listOf("8.8.8.8", "4.2.2.4", "1.1.1.1")
        private const val CACHE_TTL_SECONDS = 600.0
        private val IPV4_RE = Pattern.compile("^(\\d{1,3}\\.){3}\\d{1,3}$")
        // Литеральные скобки — только через классы [{]/[}]: escape-форма
        // \{...} не компилируется в ICU-regex Android 16+ и падала
        // PatternSyntaxException при инициализации DnsResolver
        // (ExceptionInInitializerError при запуске сервиса, crash.log 1.1.1).
        internal val ANSWER_OBJECT_RE = Pattern.compile("[{][^{}]*[}]")
        private val DATA_RE = Pattern.compile("\"data\"\\s*:\\s*\"((\\d{1,3}\\.){3}\\d{1,3})\"")
        private val TYPE_RE = Pattern.compile("\"type\"\\s*:\\s*1(?![0-9])")
        private val rng = SecureRandom()
    }

    @Volatile
    var dohOk: String? = null
        private set

    @Volatile
    var udpOk: Boolean = false
        private set

    private val cache = ConcurrentHashMap<String, Pair<Double, List<String>>>()
    private val lock = ReentrantLock()
    private var logTime = 0.0
    private var burst = 0
    private var hidden = 0

    /** Не заливать журнал при массовых резолвах. */
    private fun llog(text: String) {
        val now = clock()
        lock.withLock {
            if (now - logTime < 4.0) {
                burst += 1
                if (burst > 4) {
                    hidden += 1
                    return
                }
            } else {
                if (hidden > 0) {
                    log("DNS: … ещё $hidden разрешений скрыто (прореживание)")
                    hidden = 0
                }
                burst = 0
            }
            logTime = now
        }
        log(text)
    }

    fun resolve(name0: String): List<String> {
        val name = name0.trim().trimEnd('.')
        if (name.isEmpty()) return emptyList()
        if (DcMap.isV4(name)) return listOf(name)
        cache[name]?.let { (expires, ips) ->
            if (expires > clock()) return ips
        }

        var ips: List<String> = emptyList()
        var how: String? = null
        for ((pname, url, accept) in DOH) {
            ips = doh(name, url.format(name), accept)
            if (ips.isNotEmpty()) {
                how = "DoH $pname"
                dohOk = pname
                break
            }
        }
        if (ips.isEmpty()) {
            ips = udpDnsResolve(name)
            if (ips.isNotEmpty()) {
                how = "UDP 8.8.8.8/4.2.2.4"
                udpOk = true
            }
        }
        if (ips.isEmpty()) {
            ips = try {
                InetAddress.getAllByName(name).map { it.hostAddress ?: "" }
                    .filter { IPV4_RE.matcher(it).matches() }
                    .distinct()
            } catch (_: Exception) {
                emptyList()
            }.also { if (it.isNotEmpty()) how = "системный DNS" }
        }
        llog(
            if (how != null) "DNS: $name -> $how (${ips.size} адресов)"
            else "DNS: $name -> не разрешился ни одним способом"
        )
        if (ips.isNotEmpty()) cache[name] = clock() + CACHE_TTL_SECONDS to ips
        return ips
    }

    private fun doh(name: String, url: String, accept: String): List<String> {
        return try {
            val conn = URL(url).openConnection(Proxy.NO_PROXY) as HttpsURLConnection
            sslFactory?.invoke()?.let { factory ->
                conn.sslSocketFactory = ProtectedSslSocketFactory(factory, protector)
            }
            conn.connectTimeout = 5000
            conn.readTimeout = 5000
            conn.setRequestProperty("accept", accept)
            conn.setRequestProperty("user-agent", "Telegate/1.1")
            val body = conn.inputStream.use { it.readBytes().decodeToString() }
            conn.disconnect()
            val out = ArrayList<String>()
            val m = ANSWER_OBJECT_RE.matcher(body)
            while (m.find()) {
                val obj = m.group()
                if (TYPE_RE.matcher(obj).find()) {
                    val d = DATA_RE.matcher(obj)
                    if (d.find()) out.add(d.group(1))
                }
            }
            out
        } catch (_: Exception) {
            emptyList()
        }
    }

    // ---- UDP-DNS (A-запись) — фолбэк, если все DoH закрыты ----

    private fun udpDnsResolve(name: String): List<String> {
        val txid = ByteArray(2).also { rng.nextBytes(it) }
        val q = buildQuery(txid, name)
        for (srv in UDP_SERVERS) {
            var sock: DatagramSocket? = null
            try {
                sock = DatagramSocket()
                sock.soTimeout = 3000
                protector.protect(sock) // DatagramSocket: VpnService.protect поддерживает
                sock.send(DatagramPacket(q, q.size, InetSocketAddress(srv, 53)))
                val buf = ByteArray(4096)
                val packet = DatagramPacket(buf, buf.size)
                sock.receive(packet)
                val ips = parseA(buf.copyOf(packet.length), txid)
                if (ips.isNotEmpty()) return ips
            } catch (_: Exception) {
                continue
            } finally {
                sock?.close()
            }
        }
        return emptyList()
    }

    private fun buildQuery(txid: ByteArray, name: String): ByteArray {
        val out = ArrayList<Byte>()
        out.addAll(txid.toList())
        out.add(0x01); out.add(0x00) // рекурсия
        out.add(0x00); out.add(0x01) // вопросов: 1
        out.add(0x00); out.add(0x00); out.add(0x00); out.add(0x00) // ответов нет
        out.add(0x00); out.add(0x00); out.add(0x00); out.add(0x00)
        for (part in name.split('.')) {
            out.add(part.length.toByte())
            out.addAll(part.toByteArray(Charsets.US_ASCII).toList())
        }
        out.add(0x00)
        out.add(0x00); out.add(0x01) // type A
        out.add(0x00); out.add(0x01) // class IN
        return out.toByteArray()
    }

    private fun parseA(data: ByteArray, txid: ByteArray): List<String> {
        try {
            if (data.size < 12 || data[0] != txid[0] || data[1] != txid[1]) return emptyList()
            val an = ((data[6].toInt() and 0xFF) shl 8) or (data[7].toInt() and 0xFF)
            var pos = skipName(data, 12) + 4 // вопрос: имя + qtype + qclass
            val ips = ArrayList<String>()
            var ancount = 0
            while (ancount < an && pos + 10 <= data.size) {
                pos = skipName(data, pos)
                if (pos + 10 > data.size) break
                val typ = ((data[pos].toInt() and 0xFF) shl 8) or (data[pos + 1].toInt() and 0xFF)
                val rdlen = ((data[pos + 8].toInt() and 0xFF) shl 8) or (data[pos + 9].toInt() and 0xFF)
                if (typ == 1 && rdlen == 4 && pos + 10 + 4 <= data.size) {
                    ips.add(
                        "${data[pos + 10].toInt() and 0xFF}.${data[pos + 11].toInt() and 0xFF}." +
                            "${data[pos + 12].toInt() and 0xFF}.${data[pos + 13].toInt() and 0xFF}"
                    )
                }
                pos += 10 + rdlen
                ancount++
            }
            return ips
        } catch (_: Exception) {
            return emptyList()
        }
    }

    private fun skipName(data: ByteArray, pos0: Int): Int {
        var pos = pos0
        while (pos < data.size) {
            val len = data[pos].toInt() and 0xFF
            if (len and 0xC0 == 0xC0) return pos + 2 // указатель на имя
            if (len == 0) return pos + 1
            pos += 1 + len
        }
        return pos
    }
}

/**
 * SSLSocketFactory с защитой сокета до соединения: HttpsURLConnection
 * подключает созданный сокет сам, поэтому защитить можно только здесь.
 */
internal class ProtectedSslSocketFactory(
    private val delegate: SSLSocketFactory,
    private val protector: Ws.SocketProtector,
) : SSLSocketFactory() {
    private fun protectWrap(base: Socket, host: String, port: Int): Socket {
        protector.protect(base)
        return delegate.createSocket(base, host, port, true)
    }

    override fun getDefaultCipherSuites(): Array<String> = delegate.defaultCipherSuites
    override fun getSupportedCipherSuites(): Array<String> = delegate.supportedCipherSuites

    override fun createSocket(s: Socket?, host: String?, port: Int, autoClose: Boolean): Socket =
        delegate.createSocket(s, host, port, autoClose)

    override fun createSocket(host: String?, port: Int): Socket =
        protectWrap(Socket(), host!!, port)

    override fun createSocket(
        host: String?,
        port: Int,
        localHost: InetAddress?,
        localPort: Int,
    ): Socket = protectWrap(Socket().also { it.bind(InetSocketAddress(localHost, localPort)) }, host!!, port)

    override fun createSocket(host: InetAddress?, port: Int): Socket =
        protectWrap(Socket(), host!!.hostAddress, port)

    override fun createSocket(
        address: InetAddress?,
        port: Int,
        localAddress: InetAddress?,
        localPort: Int,
    ): Socket = protectWrap(
        Socket().also { it.bind(InetSocketAddress(localAddress, localPort)) },
        address!!.hostAddress, port,
    )
}

package io.github.artur0vi4.telegate.engine

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean

/**
 * SOCKS5 (RFC 1928) ровно в том объёме, что нужен Telegram: без пароля,
 * CONNECT и UDP ASSOCIATE, адреса IPv4/IPv6/домен. Порт tgws/socks5.py.
 */
object Socks5 {
    const val SOCKS_VER = 0x05
    const val AUTH_NONE = 0x00
    const val CMD_CONNECT = 0x01
    const val CMD_UDP_ASSOCIATE = 0x03
    const val ATYP_IPV4 = 0x01
    const val ATYP_DOMAIN = 0x03
    const val ATYP_IPV6 = 0x04
    const val REP_SUCCESS = 0x00
    const val REP_GENERAL_FAILURE = 0x01
    const val REP_CMD_NOT_SUPPORTED = 0x07
    const val REP_ATYP_NOT_SUPPORTED = 0x08

    class Target(val host: String, val port: Int, val command: Int)

    class Socks5Error(message: String) : IOException(message)

    fun readExact(input: InputStream, n: Int): ByteArray {
        val buf = ByteArray(n)
        var off = 0
        while (off < n) {
            val read = input.read(buf, off, n - off)
            if (read < 0) throw EOFException()
            off += read
        }
        return buf
    }

    private fun readAddress(input: InputStream, atyp: Int): Pair<String, Int> {
        when (atyp) {
            ATYP_IPV4 -> {
                val raw = readExact(input, 4)
                return raw.joinToString(".") { (it.toInt() and 0xFF).toString() } to 0
            }
            ATYP_DOMAIN -> {
                val len = readExact(input, 1)[0].toInt() and 0xFF
                val domain = String(readExact(input, len), Charsets.US_ASCII)
                return domain to 0
            }
            ATYP_IPV6 -> {
                val raw = readExact(input, 16)
                val addr = InetAddress.getByAddress(raw)
                return (addr.hostAddress ?: throw Socks5Error("bad IPv6")) to 0
            }
            else -> throw Socks5Error("Unknown ATYP: $atyp")
        }
    }

    /** Разобрать адрес+порт после поля ATYP. */
    fun readAddressPort(input: InputStream, atyp: Int): Pair<String, Int> {
        val (host, _) = readAddress(input, atyp)
        val rawPort = readExact(input, 2)
        val port = ((rawPort[0].toInt() and 0xFF) shl 8) or (rawPort[1].toInt() and 0xFF)
        return host to port
    }

    fun encodeAddress(host: String): Pair<Int, ByteArray> {
        val v4 = DcMap.parseV4(host)
        if (host.contains(":")) {
            return ATYP_IPV6 to InetAddress.getByName(host).address
        }
        if (v4 != null) {
            val bytes = ByteArray(4)
            var v: Long = v4
            for (i in 3 downTo 0) {
                bytes[i] = (v and 0xFFL).toByte()
                v = v shr 8
            }
            return ATYP_IPV4 to bytes
        }
        val domainBytes = host.toByteArray(Charsets.US_ASCII)
        if (domainBytes.size > 255) throw Socks5Error("Domain name is too long for SOCKS5")
        return ATYP_DOMAIN to (byteArrayOf(domainBytes.size.toByte()) + domainBytes)
    }

    fun sendReply(output: OutputStream, rep: Int, bindHost: String = "0.0.0.0", bindPort: Int = 0) {
        val (atyp, encodedHost) = encodeAddress(bindHost)
        output.write(
            byteArrayOf(SOCKS_VER.toByte(), rep.toByte(), 0x00, atyp.toByte()) +
                encodedHost +
                byteArrayOf(((bindPort shr 8) and 0xFF).toByte(), (bindPort and 0xFF).toByte())
        )
        output.flush()
    }

    /**
     * Рукопожатие (серверная сторона): выбор метода (без авторизации) и
     * разбор запроса. Ответ на CONNECT/UDP ASSOCIATE отправляет вызывающий
     * код (как в tgws: успех уходит до чтения init — иначе взаимная
     * блокировка).
     * @throws Socks5Error / IOException при нарушении протокола.
     */
    fun handshake(input: InputStream, output: OutputStream): Target {
        val header = readExact(input, 2)
        val ver = header[0].toInt() and 0xFF
        if (ver != SOCKS_VER) throw Socks5Error("Bad SOCKS version: $ver")
        val nmethods = header[1].toInt() and 0xFF
        val methods = if (nmethods > 0) readExact(input, nmethods) else ByteArray(0)
        if (!methods.any { (it.toInt() and 0xFF) == AUTH_NONE }) {
            output.write(byteArrayOf(SOCKS_VER.toByte(), 0xFF.toByte()))
            output.flush()
            throw Socks5Error("Client doesn't support no-auth")
        }
        // выбор метода без авторизации — до чтения запроса
        output.write(byteArrayOf(SOCKS_VER.toByte(), AUTH_NONE.toByte()))
        output.flush()
        val req = readExact(input, 4)
        if ((req[0].toInt() and 0xFF) != SOCKS_VER) throw Socks5Error("Bad version in request")
        val cmd = req[1].toInt() and 0xFF
        val atyp = req[3].toInt() and 0xFF
        val (host, port) = readAddressPort(input, atyp)
        return Target(host, port, cmd)
    }

    class UdpPacket(val targetHost: String, val targetPort: Int, val payload: ByteArray)

    /** Разобрать датаграмму UDP-релея SOCKS5 (RSV FRAG ATYP DST PORT DATA). */
    fun parseUdpPacket(data: ByteArray): UdpPacket {
        if (data.size < 4) throw Socks5Error("UDP packet is too short")
        val frag = data[2].toInt() and 0xFF
        if (frag != 0) throw Socks5Error("Fragmented SOCKS5 UDP packets are not supported")
        val atyp = data[3].toInt() and 0xFF
        var offset = 4
        val host: String
        when (atyp) {
            ATYP_IPV4 -> {
                if (data.size < offset + 6) throw Socks5Error("UDP IPv4 packet is too short")
                host = "${data[offset].toInt() and 0xFF}.${data[offset + 1].toInt() and 0xFF}." +
                    "${data[offset + 2].toInt() and 0xFF}.${data[offset + 3].toInt() and 0xFF}"
                offset += 4
            }
            ATYP_IPV6 -> {
                if (data.size < offset + 18) throw Socks5Error("UDP IPv6 packet is too short")
                host = InetAddress.getByAddress(data.copyOfRange(offset, offset + 16)).hostAddress ?: ""
                offset += 16
            }
            ATYP_DOMAIN -> {
                if (data.size < offset + 1) throw Socks5Error("UDP domain packet is too short")
                val len = data[offset].toInt() and 0xFF
                offset += 1
                if (data.size < offset + len + 2) throw Socks5Error("UDP domain packet is too short")
                host = String(data, offset, len, Charsets.US_ASCII)
                offset += len
            }
            else -> throw Socks5Error("Unknown UDP ATYP: $atyp")
        }
        val port = ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)
        offset += 2
        return UdpPacket(host, port, data.copyOfRange(offset, data.size))
    }

    fun buildUdpPacket(targetHost: String, targetPort: Int, payload: ByteArray): ByteArray {
        val (atyp, encodedHost) = encodeAddress(targetHost)
        return byteArrayOf(0x00, 0x00, 0x00, atyp.toByte()) + encodedHost +
            byteArrayOf(((targetPort shr 8) and 0xFF).toByte(), (targetPort and 0xFF).toByte()) +
            payload
    }
}

/**
 * TCP-сервер SOCKS5: accept-цикл в корутинах, соединение за соединением.
 * Обработчик соединения задаёт TelegramProxy (маршрутизация tgws).
 */
class Socks5Server(
    private val host: String,
    private val port: Int,
    private val scope: CoroutineScope,
    private val onTarget: suspend (conn: ClientConnection, target: Socks5.Target) -> Unit,
    private val log: (String) -> Unit,
) {
    /** Клиентское соединение: пара потоков и сокет. */
    class ClientConnection(val socket: Socket) {
        val input: InputStream = socket.getInputStream()
        val output: OutputStream = socket.getOutputStream()
        @Volatile var dead = false

        fun close() {
            dead = true
            runCatching { socket.close() }
        }
    }

    private val running = AtomicBoolean(false)
    private var serverSocket: ServerSocket? = null
    private val connections = ConcurrentHashMap<ClientConnection, Job>()

    fun start() {
        check(running.compareAndSet(false, true)) { "already running" }
        val ss = ServerSocket()
        ss.reuseAddress = true
        ss.bind(InetSocketAddress(host, port), 64)
        serverSocket = ss
        scope.launch(Dispatchers.IO) { acceptLoop(ss) }
        log("SOCKS5 proxy started on $host:$port")
    }

    fun stop() {
        if (!running.compareAndSet(true, false)) return
        runCatching { serverSocket?.close() }
        serverSocket = null
        for ((conn, job) in connections) {
            conn.close()
            job.cancel()
        }
        connections.clear()
        log("SOCKS5 proxy stopped")
    }

    private suspend fun acceptLoop(ss: ServerSocket) {
        while (running.get()) {
            val conn: ClientConnection = try {
                ss.soTimeout = 500
                ClientConnection(ss.accept())
            } catch (_: java.net.SocketTimeoutException) {
                continue
            } catch (_: Exception) {
                break
            }
            val job = scope.launch(Dispatchers.IO) { handle(conn) }
            connections[conn] = job
        }
    }

    private suspend fun handle(conn: ClientConnection) {
        try {
            conn.socket.soTimeout = 10_000 // таймаут только на рукопожатие
            val target = Socks5.handshake(conn.input, conn.output)
            conn.socket.soTimeout = 0 // дальше поток живёт без таймаута
            when (target.command) {
                Socks5.CMD_CONNECT -> onTarget(conn, target)
                Socks5.CMD_UDP_ASSOCIATE -> onTarget(conn, target)
                else -> {
                    Socks5.sendReply(conn.output, Socks5.REP_CMD_NOT_SUPPORTED)
                }
            }
        } catch (_: Exception) {
            // протокол SOCKS5 нарушен или клиент ушёл — соединение закрыто
        } finally {
            connections.remove(conn)
            conn.close()
        }
    }
}

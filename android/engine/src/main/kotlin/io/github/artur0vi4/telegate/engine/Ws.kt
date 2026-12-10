package io.github.artur0vi4.telegate.engine

import java.io.EOFException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.net.SocketFactory
import javax.net.ssl.SNIHostName
import javax.net.ssl.SNIServerName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket

/**
 * WebSocket-клиент для маршрутов Telegram: релей kwsN, фронты Cloudflare,
 * туннель через воркеры. Порт tgws/ws.py.
 *
 * Upgrade написан вручную, потому что фронтам Cloudflare нужен повтор запроса
 * на том же TLS-соединении: около 40% фронтов сначала отвечают 503/429 без
 * тела, а повтор через ~25 мс проходит. Подключение разбито на этапы
 * (TCP, TLS, upgrade), чтобы health отличал «адрес недоступен» от «сервер
 * ответил не так».
 */
object Ws {
    const val WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
    const val TCP_CONNECT_TIMEOUT_MS = 2500
    const val UPGRADE_TIMEOUT_MS = 8000
    const val BUSY_RETRIES = 8
    const val BUSY_RETRY_DELAY_MS = 25L
    const val MAX_FRAME = 2 * 1024 * 1024
    const val MAX_HEADER = 32 * 1024

    const val USER_AGENT = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
            "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
    const val ORIGIN = "https://web.telegram.org"

    const val STAGE_TCP = "tcp"
    const val STAGE_TLS = "tls"
    const val STAGE_UPGRADE = "upgrade"

    const val OP_CONT = 0x0
    const val OP_TEXT = 0x1
    const val OP_BINARY = 0x2
    const val OP_CLOSE = 0x8
    const val OP_PING = 0x9
    const val OP_PONG = 0xA

    private val rng = SecureRandom()

    /** Куда подключаться: адрес для TCP, имя для TLS/Host и путь. */
    data class WsTarget(
        val connectHost: String,
        val sni: String,
        val path: String = "/apiws",
        val port: Int = 443,
        val secure: Boolean = port == 443,
    )

    class WsConnectError(val stage: String, message: String, val statusCode: Int = 0) :
        Exception(message) {
        val tcpReached: Boolean get() = stage != STAGE_TCP
    }

    class WsProtocolError(message: String) : Exception(message)

    /** Защита сокета от собственного туннеля (Android: VpnService.protect).
     *  Аргумент — java.net.Socket или java.net.DatagramSocket. */
    fun interface SocketProtector {
        /** @return true, если сокет защищён (вне туннеля); false — попытка не удалась. */
        fun protect(socket: Any): Boolean
    }

    fun defaultSslContext(): SSLContext {
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(null, null, null) // системное хранилище сертификатов
        return ctx
    }

    private fun mask(data: ByteArray, key: ByteArray): ByteArray {
        if (data.isEmpty()) return data
        val out = ByteArray(data.size)
        for (i in out.indices) out[i] = (data[i].toInt() xor key[i % 4].toInt()).toByte()
        return out
    }

    /** Кадр от клиента: FIN, маска обязательна. */
    fun encodeFrame(opcode: Int, payload: ByteArray): ByteArray {
        val size = payload.size
        val head = ArrayList<Byte>(10)
        head.add((0x80 or (opcode and 0x0F)).toByte())
        when {
            size < 126 -> head.add((0x80 or size).toByte())
            size < 65536 -> {
                head.add((0x80 or 126).toByte())
                head.add(((size shr 8) and 0xFF).toByte())
                head.add((size and 0xFF).toByte())
            }
            else -> {
                head.add((0x80 or 127).toByte())
                for (shift in 56 downTo 0 step 8) {
                    head.add(((size shr shift) and 0xFF).toByte())
                }
            }
        }
        val key = ByteArray(4).also { rng.nextBytes(it) }
        val out = ByteArray(head.size + 4 + size)
        for (i in head.indices) out[i] = head[i]
        System.arraycopy(key, 0, out, head.size, 4)
        val masked = mask(payload, key)
        System.arraycopy(masked, 0, out, head.size + 4, masked.size)
        return out
    }

    private fun acceptValue(key: String): String {
        val digest = MessageDigest.getInstance("SHA-1")
            .digest((key + WS_GUID).toByteArray(Charsets.US_ASCII))
        return Base64.getEncoder().encodeToString(digest)
    }

    private fun buildRequest(target: WsTarget, key: String): ByteArray {
        val host = if (target.port == 443 || !target.secure) target.sni else "${target.sni}:${target.port}"
        return ("GET ${target.path} HTTP/1.1\r\n" +
                "Host: $host\r\n" +
                "Upgrade: websocket\r\n" +
                "Connection: Upgrade\r\n" +
                "Sec-WebSocket-Key: $key\r\n" +
                "Sec-WebSocket-Version: 13\r\n" +
                "Sec-WebSocket-Protocol: binary\r\n" +
                "Origin: $ORIGIN\r\n" +
                "User-Agent: $USER_AGENT\r\n" +
                "\r\n").toByteArray(Charsets.US_ASCII)
    }

    private class ResponseHead(val status: Int, val statusLine: String, val headers: Map<String, String>)

    private fun readResponseHead(input: InputStream): ResponseHead {
        val raw = readUntilDoubleCrlf(input)
        if (raw.size > MAX_HEADER) {
            throw WsConnectError(STAGE_UPGRADE, "слишком длинный ответ upgrade")
        }
        val text = String(raw, Charsets.ISO_8859_1)
        val lines = text.split("\r\n")
        val statusLine = lines[0]
        val parts = statusLine.split(" ", limit = 3)
        if (parts.size < 2 || !parts[0].startsWith("HTTP/1.")) {
            throw WsConnectError(STAGE_UPGRADE, "не HTTP-ответ: ${statusLine.take(80)}")
        }
        val status = parts[1].toIntOrNull()
            ?: throw WsConnectError(STAGE_UPGRADE, "не HTTP-ответ: ${statusLine.take(80)}")
        val headers = HashMap<String, String>()
        for (line in lines.drop(1)) {
            val idx = line.indexOf(':')
            if (idx > 0) {
                headers[line.substring(0, idx).trim().lowercase()] = line.substring(idx + 1).trim()
            }
        }
        return ResponseHead(status, statusLine, headers)
    }

    private fun readUntilDoubleCrlf(input: InputStream): ByteArray {
        val buf = ArrayList<Byte>(512)
        while (true) {
            val b = input.read()
            if (b < 0) throw EOFException("EOF при чтении ответа upgrade")
            buf.add(b.toByte())
            val n = buf.size
            if (n >= 4 &&
                buf[n - 4] == 0x0D.toByte() && buf[n - 3] == 0x0A.toByte() &&
                buf[n - 2] == 0x0D.toByte() && buf[n - 1] == 0x0A.toByte()
            ) break
            if (n > MAX_HEADER + 4) {
                throw WsConnectError(STAGE_UPGRADE, "слишком длинный ответ upgrade")
            }
        }
        return buf.toByteArray()
    }

    private fun isBusyRetryable(status: Int, headers: Map<String, String>): Boolean {
        // Фронт «занят»: 503/429 без тела и без закрытия соединения.
        if (status != 429 && status != 503) return false
        if (headers["connection"]?.lowercase() == "close") return false
        return headers["content-length"] == "0"
    }

    private fun applySocketOptions(socket: Socket, bufferSize: Int) {
        try {
            socket.tcpNoDelay = true
        } catch (_: Exception) {
        }
        try {
            val size = maxOf(4 * 1024, bufferSize)
            socket.receiveBufferSize = size
            socket.sendBufferSize = size
        } catch (_: Exception) {
        }
    }

    /**
     * TCP → TLS (SNI = target.sni, имя сервера проверяется) → upgrade.
     * Ошибки — WsConnectError с этапом. onTcpConnected зовётся сразу после TCP.
     */
    fun connect(
        target: WsTarget,
        protector: SocketProtector,
        sslContext: SSLContext? = null,
        bufferSize: Int = 256 * 1024,
        onTcpConnected: (() -> Unit)? = null,
        busyRetries: Int = BUSY_RETRIES,
    ): WebSocket {
        var socket: Socket? = null
        try {
            socket = Socket().also { s ->
                s.tcpNoDelay = true
                // защита от собственного туннеля — строго ДО подключения
                if (!protector.protect(s) && target.connectHost.let { DcMap.isTelegramIp(it) }) {
                    throw java.io.IOException("не удалось защитить сокет")
                }
                s.connect(InetSocketAddress(target.connectHost, target.port), TCP_CONNECT_TIMEOUT_MS)
            }
            applySocketOptions(socket, bufferSize)
            onTcpConnected?.invoke()
        } catch (e: Exception) {
            runCatching { socket?.close() }
            throw WsConnectError(STAGE_TCP, "${e.javaClass.simpleName}: ${e.message ?: ""}".trimEnd(':', ' '))
        }

        var stage = STAGE_TLS
        try {
            var sock = socket
            if (target.secure) {
                sock = try {
                    val ctx = sslContext ?: defaultSslContext()
                    val factory = ctx.socketFactory
                    val ssl = factory.createSocket(socket, target.sni, target.port, true) as SSLSocket
                    val params: SSLParameters = ssl.sslParameters
                    params.endpointIdentificationAlgorithm = "HTTPS"
                    params.serverNames = listOf<SNIServerName>(SNIHostName(target.sni))
                    ssl.sslParameters = params
                    ssl.startHandshake()
                    ssl
                } catch (e: Exception) {
                    throw WsConnectError(STAGE_TLS, "${e.javaClass.simpleName}: ${e.message ?: ""}".trimEnd(':', ' '))
                }
            }
            sock.soTimeout = UPGRADE_TIMEOUT_MS
            stage = STAGE_UPGRADE
            for (attempt in 0 until maxOf(1, busyRetries)) {
                val key = Base64.getEncoder().encodeToString(ByteArray(16).also { rng.nextBytes(it) })
                sock.getOutputStream().write(buildRequest(target, key))
                sock.getOutputStream().flush()
                val head = readResponseHead(sock.getInputStream())
                if (head.status == 101) {
                    if (head.headers["sec-websocket-accept"] != acceptValue(key)) {
                        throw WsConnectError(STAGE_UPGRADE, "неверный Sec-WebSocket-Accept", 101)
                    }
                    sock.soTimeout = 0
                    return WebSocket(sock, target)
                }
                if (isBusyRetryable(head.status, head.headers) && attempt + 1 < busyRetries) {
                    Thread.sleep(BUSY_RETRY_DELAY_MS)
                    continue
                }
                throw WsConnectError(STAGE_UPGRADE, "HTTP ${head.statusLine}", head.status)
            }
            throw WsConnectError(STAGE_UPGRADE, "upgrade не удался")
        } catch (e: WsConnectError) {
            runCatching { socket.close() }
            throw e
        } catch (e: Exception) {
            runCatching { socket.close() }
            throw WsConnectError(stage, "${e.javaClass.simpleName}: ${e.message ?: ""}".trimEnd(':', ' '))
        }
    }

    /** Открытый WebSocket поверх блокирующего сокета. */
    class WebSocket internal constructor(private val socket: Socket, val target: WsTarget) {
        private val input = socket.getInputStream()
        private val output = socket.getOutputStream()
        private val openedAtMs = System.nanoTime()
        @Volatile private var closed = false
        private val fragments = ArrayList<Byte>(64 * 1024)
        /** Накопитель частичных кадров между тихими срезами чтения. */
        private val rx = ArrayList<Byte>(64 * 1024)

        val openedAt: Double get() = openedAtMs / 1e9

        val isClosing: Boolean
            get() = closed || socket.isClosed || socket.isInputShutdown

        fun send(payload: ByteArray) {
            if (closed) throw java.io.IOException("WebSocket закрыт")
            output.write(encodeFrame(OP_BINARY, payload))
            output.flush()
        }

        /** Несколько кадров одной записью: каждый пакет — отдельный кадр. */
        fun sendMany(payloads: List<ByteArray>) {
            if (closed) throw java.io.IOException("WebSocket закрыт")
            if (payloads.isEmpty()) return
            for (p in payloads) output.write(encodeFrame(OP_BINARY, p))
            output.flush()
        }

        /**
         * Срез чтения: следующее двоичное сообщение, null — тишина в течение
         * timeoutMs (частичные кадры сохраняются), пустой массив — закрыто.
         * timeoutMs <= 0 — ждать без ограничения.
         */
        fun recvSlice(timeoutMs: Int): ByteArray? {
            if (timeoutMs > 0) {
                try {
                    socket.soTimeout = timeoutMs
                } catch (_: Exception) {
                }
            }
            try {
                while (!closed) {
                    // добираем накопитель, пока не соберётся кадр
                    while (true) {
                        val frame = tryParseFrame() ?: break
                        when (val opcode = frame.opcode) {
                            OP_CLOSE -> {
                                closed = true
                                return ByteArray(0)
                            }
                            OP_PING -> {
                                output.write(encodeFrame(OP_PONG, frame.payload))
                                output.flush()
                                continue
                            }
                            OP_PONG -> continue
                            OP_TEXT -> throw WsProtocolError("сервер прислал текстовый кадр")
                            OP_BINARY, OP_CONT -> {
                                if (!frame.fin) {
                                    fragments.addAll(frame.payload.toList())
                                    continue
                                }
                                if (fragments.isNotEmpty()) {
                                    fragments.addAll(frame.payload.toList())
                                    val result = fragments.toByteArray()
                                    fragments.clear()
                                    return result
                                }
                                return frame.payload
                            }
                            else -> throw WsProtocolError("неизвестный opcode $opcode")
                        }
                    }
                    // не хватает байт: читаем из сети
                    val buf = ByteArray(4096)
                    val n = try {
                        input.read(buf)
                    } catch (_: SocketTimeoutException) {
                        return null
                    } catch (_: java.io.EOFException) {
                        closed = true
                        return ByteArray(0)
                    }
                    if (n < 0) {
                        closed = true
                        return ByteArray(0)
                    }
                    for (i in 0 until n) rx.add(buf[i])
                }
                return ByteArray(0)
            } finally {
                if (timeoutMs > 0) {
                    runCatching { socket.soTimeout = 0 }
                }
            }
        }

        private class Frame(val fin: Boolean, val opcode: Int, val payload: ByteArray)

        private var rxHead = 0 // rx[rxHead..) — необработанные байты

        private fun rxAvailable(): Int = rx.size - rxHead

        private fun rxCompact() {
            if (rxHead > 0) {
                if (rxHead >= rx.size) {
                    rx.clear()
                    rxHead = 0
                } else {
                    for (i in rxHead until rx.size) rx[i - rxHead] = rx[i]
                    repeat(rxHead) { if (rx.isNotEmpty()) rx.removeAt(rx.size - 1) }
                    rxHead = 0
                }
            }
        }

        private fun tryParseFrame(): Frame? {
            if (rxAvailable() < 2) return null
            val b0 = rx[rxHead].toInt() and 0xFF
            val b1 = rx[rxHead + 1].toInt() and 0xFF
            val fin = (b0 and 0x80) != 0
            val opcode = b0 and 0x0F
            if ((b1 and 0x80) != 0) {
                throw WsProtocolError("сервер прислал замаскированный кадр")
            }
            var size = b1 and 0x7F
            var pos = 2
            if (size == 126) {
                if (rxAvailable() < 4) return null
                size = ((rx[rxHead + 2].toInt() and 0xFF) shl 8) or (rx[rxHead + 3].toInt() and 0xFF)
                pos = 4
            } else if (size == 127) {
                if (rxAvailable() < 10) return null
                var v = 0L
                for (i in 2 until 10) v = (v shl 8) or (rx[rxHead + i].toInt() and 0xFF).toLong()
                size = v.toInt()
                pos = 10
            }
            if (size > MAX_FRAME) throw WsProtocolError("слишком большой кадр: $size")
            if (rxAvailable() < pos + size) return null
            val payload = ByteArray(size)
            for (i in 0 until size) payload[i] = rx[rxHead + pos + i]
            rxHead += pos + size
            rxCompact()
            return Frame(fin, opcode, payload)
        }

        /** Как ZaStoGram: без кадра close, просто закрываем TCP. */
        fun close() {
            closed = true
            runCatching { socket.close() }
        }
    }

    internal fun readExact(input: InputStream, n: Int): ByteArray {
        val buf = ByteArray(n)
        var off = 0
        while (off < n) {
            val read = input.read(buf, off, n - off)
            if (read < 0) throw EOFException()
            off += read
        }
        return buf
    }
}

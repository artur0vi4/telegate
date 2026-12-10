package io.github.artur0vi4.telegate.engine

import kotlinx.coroutines.runBlocking
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * E2E на моках: локальный «релей kwsN» (WS + obfuscated2) и локальный «DC»
 * (прямой TCP), синтетический клиент Telegram. Без интернета и без телефона.
 */
class SessionE2eTest {
    private lateinit var proxy: TelegramProxy
    private var proxyPort: Int = 0
    private val resources = ArrayList<AutoCloseable>()

    private fun freePort(): Int {
        ServerSocket(0).use { s -> return s.localPort }
    }

    @BeforeTest
    fun setUp() {
        resources.clear()
    }

    @AfterTest
    fun tearDown() {
        if (this::proxy.isInitialized) proxy.stop()
        for (r in resources.asReversed()) runCatching { r.close() }
    }

    private fun <T> register(closeable: T): T where T : AutoCloseable {
        resources.add(closeable)
        return closeable
    }

    private fun startEngine(config: TelegramProxy.EngineConfig) {
        proxy = TelegramProxy(config)
        proxy.start()
        proxyPort = config.port
    }

    private fun relayCatalog(relayPort: Int, fronts: Boolean = false) = Routes.RouteSource(
        relayIngress = mapOf(2 to listOf("127.0.0.1")),
        relayPort = relayPort,
        relaySecure = false, // ws://-мок, как WSS_SECURE=False в оригинале
        cdnFronts = if (fronts) RouteCatalog.CDN_FRONTS else emptyList(),
        tunnelHosts = emptyList(),
    )

    // ---- тест: релей отвечает, пакеты доезжают в обе стороны ----

    @Test
    fun relayRouteCarriesTrafficBothWays() {
        val relay = register(MockWsRelay())
        relay.start()
        val dcMockPort = freePort()
        startEngine(
            TelegramProxy.EngineConfig(
                host = "127.0.0.1",
                port = freePort(),
                poolSize = 0,
                catalog = relayCatalog(relay.port),
                dcEndpointOverrides = mapOf(2 to ("127.0.0.1" to dcMockPort)),
                onLog = { println("ENG: $it") },
            )
        )
        val client = TestClient(proxyPort)
        client.connect("149.154.167.51", 443)
        client.sendInitAndPacket(dc = 2, payload = ByteArray(28) { (it * 3).toByte() })

        val reply = client.readPacket(timeoutMs = 8000)
        assertTrue(reply.size >= 28, "клиент не получил ответ релея: ${reply.size} байт")
        assertEquals(1, proxy.stats.wssConnections)
        assertEquals(0, proxy.stats.failedConnections)
        client.close()
        relay.waitForIdle()
        // мок-релей видел и исходный пакет (32 байта полезной нагрузки)
        assertTrue(relay.receivedPackets.any { it.size >= 28 })
    }

    // ---- тест: тишина клиента > 1 c НЕ рвёт релей (регресс 1.1.3) ----

    @Test
    fun clientSilenceDoesNotKillRelay() {
        val relay = register(MockWsRelay())
        relay.start()
        val dcMockPort = freePort()
        startEngine(
            TelegramProxy.EngineConfig(
                host = "127.0.0.1",
                port = freePort(),
                poolSize = 0,
                catalog = relayCatalog(relay.port),
                dcEndpointOverrides = mapOf(2 to ("127.0.0.1" to dcMockPort)),
                onLog = { println("ENG: $it") },
            )
        )
        val client = TestClient(proxyPort)
        client.connect("149.154.167.51", 443)
        client.sendInitAndPacket(dc = 2, payload = ByteArray(28) { (it * 3).toByte() })
        val first = client.readPacket(timeoutMs = 8000)
        assertTrue(first.size >= 28, "первый ответ релея не дошёл")
        // Пауза дольше soTimeout=1000 клиентского насоса: раньше SocketTimeoutException
        // проваливался в catch(Exception), pumpClient умирал → релей закрывался →
        // Telegram бесконечно переподключался (~1 с на соединение).
        Thread.sleep(1500)
        client.sendPacket(ByteArray(24) { (it * 7).toByte() })
        val second = client.readPacket(timeoutMs = 8000)
        assertTrue(
            second.size >= 24,
            "релей умер во время тишины клиента: пакет после паузы не дошёл",
        )
        client.close()
        relay.waitForIdle()
    }

    // ---- тест: релей и фронт недоступны — прямой TCP вывозит ----

    @Test
    fun directRouteFallbackWorks() {
        // релей на «мёртвом» порту; DC — локальный мок
        val deadRelayPort = freePort()
        val dcMock = register(MockRawDc())
        dcMock.start()
        startEngine(
            TelegramProxy.EngineConfig(
                host = "127.0.0.1",
                port = freePort(),
                poolSize = 0,
                catalog = relayCatalog(deadRelayPort),
                dcEndpointOverrides = mapOf(2 to ("127.0.0.1" to dcMock.port)),
                onLog = { println("ENG: $it") },
            )
        )
        val client = TestClient(proxyPort)
        client.connect("149.154.167.51", 443)
        client.sendInitAndPacket(dc = 2, payload = ByteArray(28) { (it + 9).toByte() })
        val reply = client.readPacket(timeoutMs = 15000)
        assertTrue(reply.size >= 28, "прямой маршрут не ответил")
        assertEquals(1, proxy.stats.tcpFallbackConnections)
        client.close()
    }

    // ---- тест: всё недоступно — соединение честно закрыто, счётчик отказов ----

    @Test
    fun allRoutesFailedMarksFailure() {
        val deadRelayPort = freePort()
        val deadDcPort = freePort()
        startEngine(
            TelegramProxy.EngineConfig(
                host = "127.0.0.1",
                port = freePort(),
                poolSize = 0,
                strategy = Routes.Strategy.WSS_ONLY, // без прямого TCP — быстрее
                catalog = relayCatalog(deadRelayPort),
                dcEndpointOverrides = mapOf(2 to ("127.0.0.1" to deadDcPort)),
                onLog = { println("ENG: $it") },
            )
        )
        val client = TestClient(proxyPort)
        client.connect("149.154.167.51", 443)
        client.sendInitAndPacket(dc = 2, payload = ByteArray(8))
        val got = client.readPacket(timeoutMs = 15000)
        assertEquals(0, got.size, "при отказе всех маршрутов клиент не должен получить данных")
        assertEquals(1, proxy.stats.failedConnections)
        client.close()
    }

    // ---- тест: не-Telegram адрес уходит в passthrough ----

    @Test
    fun passthroughToNonTelegram() {
        val http = register(MockHttpServer())
        http.start()
        startEngine(
            TelegramProxy.EngineConfig(
                host = "127.0.0.1",
                port = freePort(),
                poolSize = 0,
                catalog = relayCatalog(freePort()),
                onLog = { println("ENG: $it") },
            )
        )
        val client = TestClient(proxyPort)
        client.connect("127.0.0.1", http.port)
        client.socket.getOutputStream().write("GET / HTTP/1.0\r\nHost: x\r\n\r\n".toByteArray())
        client.socket.getOutputStream().flush()
        val answer = readSome(client.socket.getInputStream(), 8000)
        assertTrue(String(answer).contains("HTTP/1.0 200"), "passthrough не ответил: ${String(answer)}")
        assertEquals(1, proxy.stats.passthroughConnections)
        client.close()
    }

    // ---- вспомогательные моки ----

    private fun readExact(input: InputStream, n: Int): ByteArray {
        val buf = ByteArray(n)
        var off = 0
        while (off < n) {
            val read = input.read(buf, off, n - off)
            if (read < 0) throw java.io.EOFException()
            off += read
        }
        return buf
    }

    /** Мок-релей: HTTP/1.1 upgrade → WebSocket → обфусцированный MTProto. */
    private inner class MockWsRelay : AutoCloseable {
        private val server = ServerSocket(0)
        val port: Int get() = server.localPort
        private val stopFlag = AtomicBoolean(false)
        val receivedPackets = ArrayList<ByteArray>()
        private val idle = java.util.concurrent.CountDownLatch(0)
        private var connThread: Thread? = null

        fun start() {
            connThread = Thread {
                while (!stopFlag.get()) {
                    val socket = try {
                        server.accept()
                    } catch (_: Exception) {
                        break
                    }
                    socket.soTimeout = 10000
                    handle(socket)
                }
            }.also { it.isDaemon = true; it.start() }
        }

        private fun handle(socket: Socket) {
            try {
                val input = socket.getInputStream()
                val output = socket.getOutputStream()
                // читаем HTTP-запрос upgrade
                val head = ArrayList<Byte>()
                while (true) {
                    val b = input.read()
                    if (b < 0) return
                    head.add(b.toByte())
                    val n = head.size
                    if (n >= 4 && head[n - 4] == 0x0D.toByte() && head[n - 3] == 0x0A.toByte() &&
                        head[n - 2] == 0x0D.toByte() && head[n - 1] == 0x0A.toByte()
                    ) break
                }
                val request = String(head.toByteArray(), Charsets.ISO_8859_1)
                val keyLine = request.lineSequence().firstOrNull { it.startsWith("Sec-WebSocket-Key:") }
                    ?: throw IllegalStateException("нет Sec-WebSocket-Key")
                val key = keyLine.substringAfter(":").trim()
                val accept = Base64.getEncoder().encodeToString(
                    MessageDigest.getInstance("SHA-1")
                        .digest((key + Ws.WS_GUID).toByteArray(Charsets.US_ASCII))
                )
                output.write(
                    ("HTTP/1.1 101 Switching Protocols\r\n" +
                        "Upgrade: websocket\r\n" +
                        "Connection: Upgrade\r\n" +
                        "Sec-WebSocket-Accept: $accept\r\n\r\n").toByteArray(Charsets.US_ASCII)
                )
                output.flush()

                // первый кадр: 64-байтный заголовок + первый MTProto-пакет
                val firstPayload = readFrame(input) ?: return
                val header = firstPayload.copyOfRange(0, 64)
                val clientSide = Obfs.parsePlainClient(header)
                    ?: throw IllegalStateException("init не obfuscated2")
                val reader = Obfs.PacketReader(clientSide.framing)
                var pending = firstPayload.copyOfRange(64, firstPayload.size)
                val deadline = System.currentTimeMillis() + 8000
                var firstPacket: ByteArray? = null
                while (System.currentTimeMillis() < deadline) {
                    val packets = reader.feed(clientSide.cipher.decryptor.update(pending))
                    pending = ByteArray(0)
                    if (packets.isNotEmpty()) {
                        firstPacket = packets[0]
                        break
                    }
                    val chunk = readFrame(input) ?: break
                    pending = chunk
                }
                val packet = firstPacket ?: return
                synchronized(receivedPackets) { receivedPackets.add(packet) }
                // отвечаем на КАЖДЫЙ пакет, как настоящий релей
                fun echoReply() {
                    val reply = ByteArray(60) { (it * 11).toByte() }
                    val wire = clientSide.cipher.encryptor.update(Obfs.encodePacket(clientSide.framing, reply))
                    writeFrame(output, 0x82, wire)
                }
                echoReply()
                // держим соединение открытым: пакет — отвечаем, тишина — ждём
                // (именно «релей жив при молчании» проверяет регресс-тест 1.1.3)
                socket.soTimeout = 500
                while (true) {
                    val frame = try {
                        readFrame(input)
                    } catch (_: java.net.SocketTimeoutException) {
                        continue
                    } catch (_: Exception) {
                        break
                    }
                    if (frame == null || frame.isEmpty()) break
                    val packets = reader.feed(clientSide.cipher.decryptor.update(frame))
                    for (p in packets) {
                        synchronized(receivedPackets) { receivedPackets.add(p) }
                        echoReply()
                    }
                }
            } catch (_: Exception) {
            } finally {
                runCatching { socket.close() }
            }
        }

        fun waitForIdle() {
            Thread.sleep(100)
        }

        override fun close() {
            stopFlag.set(true)
            runCatching { server.close() }
            connThread?.join(1000)
        }
    }

    /** Мок «прямого DC»: raw TCP, obfuscated2 без WS. */
    private inner class MockRawDc : AutoCloseable {
        private val server = ServerSocket(0)
        val port: Int get() = server.localPort
        private val stopFlag = AtomicBoolean(false)

        fun start() {
            Thread {
                while (!stopFlag.get()) {
                    val socket = try {
                        server.accept()
                    } catch (_: Exception) {
                        break
                    }
                    socket.soTimeout = 10000
                    Thread {
                        try {
                            handle(socket)
                        } finally {
                            runCatching { socket.close() }
                        }
                    }.also { it.isDaemon = true }.start()
                }
            }.also { it.isDaemon = true }.start()
        }

        private fun handle(socket: Socket) {
            try {
                val input = socket.getInputStream()
                val output = socket.getOutputStream()
                val header = readExact(input, 64)
                val clientSide = Obfs.parsePlainClient(header) ?: return
                val reader = Obfs.PacketReader(clientSide.framing)
                var pending = ByteArray(0)
                var packet: ByteArray? = null
                val deadline = System.currentTimeMillis() + 8000
                val buf = ByteArray(65536)
                while (System.currentTimeMillis() < deadline) {
                    val packets = reader.feed(clientSide.cipher.decryptor.update(pending))
                    pending = ByteArray(0)
                    if (packets.isNotEmpty()) {
                        packet = packets[0]
                        break
                    }
                    try {
                        socket.soTimeout = 300
                        val n = input.read(buf)
                        if (n < 0) break
                        pending = buf.copyOf(n)
                    } catch (_: java.net.SocketTimeoutException) {
                        continue
                    }
                }
                packet ?: return
                val reply = ByteArray(60) { (it * 13).toByte() }
                val wire = clientSide.cipher.encryptor.update(Obfs.encodePacket(clientSide.framing, reply))
                output.write(wire)
                output.flush()
                socket.soTimeout = 500
                try {
                    while (true) {
                        val b = input.read()
                        if (b < 0) break
                    }
                } catch (_: java.net.SocketTimeoutException) {
                }
            } catch (_: Exception) {
            }
        }

        override fun close() {
            stopFlag.set(true)
            runCatching { server.close() }
        }
    }

    /** Простейший HTTP-сервер для passthrough. */
    private inner class MockHttpServer : AutoCloseable {
        private val server = ServerSocket(0)
        val port: Int get() = server.localPort
        private val stopFlag = AtomicBoolean(false)

        fun start() {
            Thread {
                while (!stopFlag.get()) {
                    val socket = try {
                        server.accept()
                    } catch (_: Exception) {
                        break
                    }
                    socket.soTimeout = 5000
                    Thread {
                        try {
                            val buf = ByteArray(4096)
                            socket.getInputStream().read(buf)
                            socket.getOutputStream().write(
                                "HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok".toByteArray()
                            )
                            socket.getOutputStream().flush()
                        } catch (_: Exception) {
                        } finally {
                            runCatching { socket.close() }
                        }
                    }.also { it.isDaemon = true }.start()
                }
            }.also { it.isDaemon = true }.start()
        }

        override fun close() {
            stopFlag.set(true)
            runCatching { server.close() }
        }
    }

    private fun readFrame(input: InputStream): ByteArray? {
        val head = readExact(input, 2)
        val fin = (head[0].toInt() and 0x80) != 0
        val opcode = head[0].toInt() and 0x0F
        if ((head[1].toInt() and 0x80) == 0) throw IllegalStateException("клиент обязан маскировать")
        var size = head[1].toInt() and 0x7F
        var maskKey: ByteArray? = null
        if (size == 126) {
            val ext = readExact(input, 2)
            size = ((ext[0].toInt() and 0xFF) shl 8) or (ext[1].toInt() and 0xFF)
        } else if (size == 127) {
            val ext = readExact(input, 8)
            var v = 0L
            for (b in ext) v = (v shl 8) or (b.toLong() and 0xFF)
            size = v.toInt()
        }
        if ((head[1].toInt() and 0x80) != 0) maskKey = readExact(input, 4)
        val payload = if (size > 0) readExact(input, size) else ByteArray(0)
        val key = maskKey ?: return null
        val unmasked = ByteArray(payload.size)
        for (i in unmasked.indices) unmasked[i] = (payload[i].toInt() xor key[i % 4].toInt()).toByte()
        if (opcode == 0x8) return null
        if (opcode == 0x9) return ByteArray(0)
        return unmasked
    }

    private fun writeFrame(output: OutputStream, opcode: Int, payload: ByteArray) {
        val head = ArrayList<Byte>()
        head.add(opcode.toByte())
        when {
            payload.size < 126 -> head.add(payload.size.toByte())
            payload.size < 65536 -> {
                head.add(126.toByte())
                head.add(((payload.size shr 8) and 0xFF).toByte())
                head.add((payload.size and 0xFF).toByte())
            }
            else -> {
                head.add(127.toByte())
                for (shift in 56 downTo 0 step 8) head.add(((payload.size shr shift) and 0xFF).toByte())
            }
        }
        for (b in head) output.write(b.toInt())
        output.write(payload)
        output.flush()
    }

    private fun readSome(inputStream: InputStream, timeoutMs: Int): ByteArray {
        val collected = ArrayList<Byte>()
        val deadline = System.currentTimeMillis() + timeoutMs
        val buf = ByteArray(65536)
        while (System.currentTimeMillis() < deadline) {
            val n = try {
                inputStream.read(buf)
            } catch (_: java.net.SocketTimeoutException) {
                continue
            }
            if (n < 0) break
            collected.addAll(buf.copyOf(n).toList())
            break
        }
        return collected.toByteArray()
    }

    /** Синтетический Telegram Desktop: SOCKS5-клиент + obfuscated2-поток. */
    private inner class TestClient(port: Int) {
        val socket: Socket = Socket()
        private var forward: AesCtr? = null
        private var backward: AesCtr? = null
        private var framing: String = Obfs.ABRIDGED

        init {
            socket.tcpNoDelay = true
            socket.connect(InetSocketAddress("127.0.0.1", port), 5000)
            socket.soTimeout = 20000
        }

        fun connect(host: String, port: Int) {
            val out = socket.getOutputStream()
            val input = socket.getInputStream()
            out.write(byteArrayOf(0x05, 0x01, 0x00))
            out.flush()
            val greeting = readExact(input, 2)
            assertEquals(Socks5.SOCKS_VER, greeting[0].toInt() and 0xFF)
            assertEquals(Socks5.AUTH_NONE, greeting[1].toInt() and 0xFF)
            // CONNECT
            val addr = host.split(".").map { it.toInt() }
            out.write(
                byteArrayOf(0x05, 0x01, 0x00, 0x01, addr[0].toByte(), addr[1].toByte(), addr[2].toByte(), addr[3].toByte()) +
                    byteArrayOf(((port shr 8) and 0xFF).toByte(), (port and 0xFF).toByte())
            )
            out.flush()
            // ответ: VER REP RSV ATYP ADDR(4) PORT(2) — минимум 10 байт для IPv4
            val replyHead = readExact(input, 4)
            assertEquals(Socks5.REP_SUCCESS, replyHead[1].toInt() and 0xFF)
            val atyp = replyHead[3].toInt() and 0xFF
            when (atyp) {
                Socks5.ATYP_IPV4 -> readExact(input, 6)
                Socks5.ATYP_DOMAIN -> {
                    val len = readExact(input, 1)[0].toInt() and 0xFF
                    readExact(input, len + 2)
                }
                Socks5.ATYP_IPV6 -> readExact(input, 18)
            }
        }

        fun sendInitAndPacket(dc: Int, payload: ByteArray) {
            val rng = SecureRandom()
            val buf = ByteArray(64).also { rng.nextBytes(it) }
            val prekey = buf.copyOfRange(8, 56)
            val fwd = AesCtr(prekey.copyOfRange(0, 32), prekey.copyOfRange(32, 48))
            val keystream = fwd.update(ByteArray(64))
            val tail = Obfs.TAG_ABRIDGED +
                byteArrayOf((dc and 0xFF).toByte(), ((dc shr 8) and 0xFF).toByte()) +
                ByteArray(2).also { rng.nextBytes(it) }
            for (i in tail.indices) buf[56 + i] = (tail[i].toInt() xor keystream[56 + i].toInt()).toByte()
            forward = fwd // счётчик уже на позиции 64
            val reverse = prekey.reversedArray()
            backward = AesCtr(reverse.copyOfRange(0, 32), reverse.copyOfRange(32, 48))
            framing = Obfs.ABRIDGED
            val out = socket.getOutputStream()
            out.write(buf)
            out.write(fwd.update(Obfs.encodePacket(framing, payload)))
            out.flush()
        }

        /** Второй и дальнейшие пакеты после init (шифр продолжает счётчик). */
        fun sendPacket(payload: ByteArray) {
            val out = socket.getOutputStream()
            out.write(forward!!.update(Obfs.encodePacket(framing, payload)))
            out.flush()
        }

        /** Читает ответ сервера; 0 байт — данных не пришло (закрыто/тишина). */
        fun readPacket(timeoutMs: Int): ByteArray {
            val reader = Obfs.PacketReader(framing)
            val deadline = System.currentTimeMillis() + timeoutMs
            val buf = ByteArray(65536)
            while (System.currentTimeMillis() < deadline) {
                try {
                    socket.soTimeout = 300
                    val n = socket.getInputStream().read(buf)
                    if (n < 0) break
                    val packets = reader.feed(backward!!.update(buf.copyOf(n)))
                    if (packets.isNotEmpty()) return packets[0]
                } catch (_: java.net.SocketTimeoutException) {
                    continue
                }
            }
            return ByteArray(0)
        }

        fun close() {
            runCatching { socket.close() }
        }
    }
}

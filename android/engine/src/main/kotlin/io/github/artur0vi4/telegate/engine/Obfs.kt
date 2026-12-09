package io.github.artur0vi4.telegate.engine

import java.security.MessageDigest
import java.security.SecureRandom

/**
 * Obfuscated2 для прокси: разбор потока клиента и сборка нового потока к Telegram.
 * Порт tgws/obfs.py (zapretgui, MIT, правила сверены с ZaStoGram/tdesktop).
 *
 * Telegram шлёт прокси свой поток: abridged (0xef) без секрета. Прокси
 * расшифровывает его, режет на MTProto-пакеты и собирает для каждого маршрута
 * новый заголовок obfuscated2 без секрета и всегда в abridged:
 *  - релей kwsN пропускает в кадре только первый пакет, поэтому один пакет —
 *    один WS-кадр, а заголовок едет в кадре с первым;
 *  - DC в байтах 60..61 зависит от маршрута: релею не нужен (DC в имени
 *    хоста), фронту Cloudflare — +dc, туннелю/прямому TCP — ±dc.
 */
object Obfs {
    const val HEADER_LEN = 64

    val TAG_ABRIDGED = byteArrayOf(0xEF.toByte(), 0xEF.toByte(), 0xEF.toByte(), 0xEF.toByte())
    val TAG_INTERMEDIATE = byteArrayOf(0xEE.toByte(), 0xEE.toByte(), 0xEE.toByte(), 0xEE.toByte())
    val TAG_PADDED = byteArrayOf(0xDD.toByte(), 0xDD.toByte(), 0xDD.toByte(), 0xDD.toByte())

    const val ABRIDGED = "abridged"
    const val INTERMEDIATE = "intermediate"
    const val PADDED = "padded"

    private val FRAMING_BY_TAG: Map<String, String> = mapOf(
        TAG_ABRIDGED.toHexString() to ABRIDGED,
        TAG_INTERMEDIATE.toHexString() to INTERMEDIATE,
        TAG_PADDED.toHexString() to PADDED,
    )

    /** Больше MTProto-пакет быть не может (tdesktop: kPacketSizeMax). */
    const val MAX_PACKET_LEN = 64 * 1024 * 1024

    /** Начала заголовка, которые сервер принял бы за другой протокол. */
    private val FORBIDDEN_STARTS: List<ByteArray> = listOf(
        "HEAD".toByteArray(), "POST".toByteArray(), "GET ".toByteArray(),
        "OPTI".toByteArray(), TAG_INTERMEDIATE, TAG_PADDED,
        byteArrayOf(0x16, 0x03, 0x01, 0x02),
    )

    /** Как заполнять байты 60..61 заголовка. */
    const val DC_FIELD_RANDOM = "random"
    const val DC_FIELD_PLUS = "plus"
    const val DC_FIELD_SIGNED = "signed"

    private val rng = SecureRandom()

    class ObfsProtocolError(message: String) : Exception(message)

    /** Пара шифров одной стороны: расшифровка входящего и шифровка исходящего. */
    class StreamCipher(val decryptor: AesCtr, val encryptor: AesCtr)

    /** Разобранный заголовок клиента: формат пакетов, DC и шифры. */
    class ClientSide(
        val framing: String,
        val dc: Int,
        val isMedia: Boolean,
        val cipher: StreamCipher,
    )

    fun ByteArray.toHexString(): String = joinToString("") { "%02x".format(it) }

    /** Шифр «от инициатора» и «к инициатору» по 48 байтам заголовка. */
    private fun pairFromPrekey(prekeyIv: ByteArray, secret: ByteArray = ByteArray(0)): Pair<AesCtr, AesCtr> {
        val forwardKey: ByteArray
        val backwardKey: ByteArray
        if (secret.isEmpty()) {
            forwardKey = prekeyIv.copyOfRange(0, 32)
            val reverse = prekeyIv.reversedArray()
            backwardKey = reverse.copyOfRange(0, 32)
        } else {
            forwardKey = sha256(prekeyIv.copyOfRange(0, 32) + secret)
            val reverse = prekeyIv.reversedArray()
            backwardKey = sha256(reverse.copyOfRange(0, 32) + secret)
        }
        val reverse = prekeyIv.reversedArray()
        val forward = AesCtr(forwardKey, prekeyIv.copyOfRange(32, 48))
        val backward = AesCtr(backwardKey, reverse.copyOfRange(32, 48))
        return forward to backward
    }

    fun sha256(data: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(data)

    private fun parseClient(init: ByteArray, secret: ByteArray): ClientSide? {
        if (init.size < HEADER_LEN) return null
        val prekeyIv = init.copyOfRange(8, 56)
        val (fromClient, toClient) = pairFromPrekey(prekeyIv, secret)
        val plain = fromClient.update(init.copyOfRange(0, HEADER_LEN))
        val framing = FRAMING_BY_TAG[plain.copyOfRange(56, 60).toHexString()] ?: return null
        val dcRaw = (((plain[60].toInt() and 0xFF) or ((plain[61].toInt() and 0xFF) shl 8)).toShort()).toInt()
        return ClientSide(
            framing = framing,
            dc = kotlin.math.abs(dcRaw),
            isMedia = dcRaw < 0,
            cipher = StreamCipher(decryptor = fromClient, encryptor = toClient),
        )
    }

    /** Заголовок клиента SOCKS5: ключи лежат прямо в заголовке. */
    fun parsePlainClient(init: ByteArray): ClientSide? = parseClient(init, ByteArray(0))

    fun dcFieldValue(policy: String, dc: Int, isMedia: Boolean): Int? = when (policy) {
        DC_FIELD_RANDOM -> null
        DC_FIELD_PLUS -> dc
        else -> if (isMedia) -dc else dc
    }

    /**
     * Новый заголовок к Telegram (abridged, без секрета) и шифры этой связи.
     * Первые 56 байт уходят как есть, хвост 56..64 — зашифрованным; счётчик
     * toServer продолжается с позиции 64 (как в obfs.build_server_header).
     */
    fun buildServerHeader(dcValue: Int?): Pair<ByteArray, StreamCipher> {
        val header: ByteArray
        while (true) {
            val candidate = ByteArray(HEADER_LEN).also { rng.nextBytes(it) }
            if (candidate[0] == 0xEF.toByte()) continue
            if (FORBIDDEN_STARTS.any { startsWith(candidate, it) }) continue
            if (candidate[4].toInt() == 0 && candidate[5].toInt() == 0 &&
                candidate[6].toInt() == 0 && candidate[7].toInt() == 0
            ) continue
            header = candidate
            break
        }
        val prekeyIv = header.copyOfRange(8, 56)
        val dcBytes = ByteArray(2).also { rng.nextBytes(it) }
        if (dcValue != null) {
            dcBytes[0] = (dcValue and 0xFF).toByte()
            dcBytes[1] = ((dcValue shr 8) and 0xFF).toByte()
        }
        val padBytes = ByteArray(2).also { rng.nextBytes(it) }
        val tailPlain = TAG_ABRIDGED + dcBytes + padBytes
        val keystream = AesCtr(prekeyIv.copyOfRange(0, 32), prekeyIv.copyOfRange(32, 48))
            .update(ByteArray(HEADER_LEN))
        for (i in tailPlain.indices) {
            header[56 + i] = (tailPlain[i].toInt() xor keystream[56 + i].toInt()).toByte()
        }
        val (toServer, fromServer) = pairFromPrekey(prekeyIv)
        toServer.update(ByteArray(HEADER_LEN)) // счётчик пропускает 64 байта заголовка
        return header to StreamCipher(decryptor = fromServer, encryptor = toServer)
    }

    private fun startsWith(data: ByteArray, prefix: ByteArray): Boolean {
        if (data.size < prefix.size) return false
        for (i in prefix.indices) if (data[i] != prefix[i]) return false
        return true
    }

    /** Убирает случайную добивку padded intermediate по устройству MTProto. */
    private fun stripPadding(data: ByteArray): ByteArray {
        val size = data.size
        if (size >= 20 && data.copyOfRange(0, 8).all { it == 0.toByte() }) {
            val exact = 20 + ((data[16].toInt() and 0xFF) or
                    ((data[17].toInt() and 0xFF) shl 8) or
                    ((data[18].toInt() and 0xFF) shl 16) or
                    ((data[19].toInt() and 0xFF) shl 24))
            if (exact <= size) return data.copyOfRange(0, exact)
            throw ObfsProtocolError("padded: длина тела больше пакета")
        }
        val exact = size - ((size - 8) % 16)
        if (exact < 24) {
            // Короткий служебный пакет (например, код ошибки транспорта).
            return data.copyOfRange(0, size - (size % 4))
        }
        return data.copyOfRange(0, exact)
    }

    /** Режет расшифрованный поток на MTProto-пакеты (без длины и добивки). */
    class PacketReader(private val framing: String) {
        private var buffer = ByteArray(0)

        init {
            require(framing in setOf(ABRIDGED, INTERMEDIATE, PADDED)) { "unknown framing: $framing" }
        }

        val pendingBytes: Int get() = buffer.size

        fun feed(plain: ByteArray): List<ByteArray> {
            if (plain.isNotEmpty()) buffer += plain
            val packets = ArrayList<ByteArray>()
            while (true) {
                val packet = next() ?: break
                packets.add(packet)
            }
            return packets
        }

        private fun next(): ByteArray? {
            if (buffer.isEmpty()) return null
            val size: Int
            val head: Int
            if (framing == ABRIDGED) {
                val first = buffer[0].toInt() and 0x7F
                if (first == 0x7F) {
                    if (buffer.size < 4) return null
                    size = (((buffer[1].toInt() and 0xFF) or
                            ((buffer[2].toInt() and 0xFF) shl 8) or
                            ((buffer[3].toInt() and 0xFF) shl 16)) * 4)
                    head = 4
                } else {
                    size = first * 4
                    head = 1
                }
            } else {
                if (buffer.size < 4) return null
                size = ((buffer[0].toInt() and 0xFF) or
                        ((buffer[1].toInt() and 0xFF) shl 8) or
                        ((buffer[2].toInt() and 0xFF) shl 16) or
                        ((buffer[3].toInt() and 0xFF) shl 24)) and 0x7FFFFFFF
                head = 4
            }
            if (size <= 0 || size > MAX_PACKET_LEN) {
                throw ObfsProtocolError("$framing: неверная длина пакета $size")
            }
            if (buffer.size < head + size) return null
            val payload = buffer.copyOfRange(head, head + size)
            buffer = buffer.copyOfRange(head + size, buffer.size)
            return if (framing == PADDED) stripPadding(payload) else payload
        }
    }

    /** Длина + пакет в нужном формате. Бит quick ack никогда не ставится. */
    fun encodePacket(framing: String, payload: ByteArray): ByteArray {
        val size = payload.size
        when (framing) {
            ABRIDGED -> {
                if (size % 4 != 0) throw ObfsProtocolError("abridged: длина пакета не кратна 4")
                val words = size / 4
                return if (words < 0x7F) {
                    byteArrayOf(words.toByte()) + payload
                } else {
                    byteArrayOf(0x7F, words.toByte(), (words shr 8).toByte(), (words shr 16).toByte()) + payload
                }
            }
            INTERMEDIATE -> {
                val len = ByteArray(4)
                len[0] = (size and 0xFF).toByte()
                len[1] = ((size shr 8) and 0xFF).toByte()
                len[2] = ((size shr 16) and 0xFF).toByte()
                len[3] = ((size shr 24) and 0xFF).toByte()
                return len + payload
            }
            PADDED -> {
                // Ошибку транспорта (-404 и др., ровно 4 байта) клиент узнаёт
                // только по длине пакета в одно слово: с хвостом он её не видит.
                val padLen = if (size == 4) 0 else ByteArray(1).also { rng.nextBytes(it) }[0].toInt() and 0x0F
                val padding = ByteArray(padLen).also { rng.nextBytes(it) }
                val total = size + padLen
                val len = ByteArray(4)
                len[0] = (total and 0xFF).toByte()
                len[1] = ((total shr 8) and 0xFF).toByte()
                len[2] = ((total shr 16) and 0xFF).toByte()
                len[3] = ((total shr 24) and 0xFF).toByte()
                return len + payload + padding
            }
            else -> throw IllegalArgumentException("unknown framing: $framing")
        }
    }

    /** Первые байты похожи на HTTP-транспорт Telegram (порт 80), а не на MTProto. */
    fun isHttpTransport(data: ByteArray): Boolean {
        fun eq(prefix: String): Boolean =
            data.size >= prefix.length && String(data, 0, prefix.length, Charsets.US_ASCII) == prefix
        return eq("POST ") || eq("GET ") || eq("HEAD ") || eq("OPTIONS ")
    }
}

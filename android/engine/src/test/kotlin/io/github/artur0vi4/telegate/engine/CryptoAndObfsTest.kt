package io.github.artur0vi4.telegate.engine

import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

@OptIn(ExperimentalEncodingApi::class)
class AesCtrTest {
    @Test
    fun nistSp800_38aF55Vector() {
        // NIST SP 800-38A, F.5.5: AES-256-CTR
        val key = hex("603deb1015ca71be2b73aef0857d7781") +
            hex("1f352c073b6108d72d9810a30914dff4")
        val iv = hex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
        val pt = hex("6bc1bee22e409f96e93d7e117393172a") +
            hex("ae2d8a571e03ac9c9eb76fac45af8e51")
        val expected = hex("601ec313775789a5b7a7f504bbf3d228") +
            hex("f443e3ca4d62b59aca84e990cacaf5c5")
        assertEquals(32, key.size)
        val out = AesCtr(key, iv).update(pt)
        assertContentEquals(expected, out)
    }

    @Test
    fun continuousStreamAcrossChunks() {
        val key = ByteArray(32) { it.toByte() }
        val iv = ByteArray(16) { (it * 17).toByte() }
        val data = ByteArray(1000) { (it * 7 + 3).toByte() }
        val oneShot = AesCtr(key, iv).update(data)
        val chunked = AesCtr(key, iv)
        var off = 0
        val out = ArrayList<Byte>()
        val sizes = listOf(1, 15, 1, 16, 17, 500, 450) // границы блоков + неровные куски
        for (size in sizes) {
            out.addAll(chunked.update(data.copyOfRange(off, off + size)).toList())
            off += size
        }
        assertContentEquals(oneShot, out.toByteArray())
    }

    @Test
    fun decryptEqualsEncrypt() {
        val key = ByteArray(32) { (it + 1).toByte() }
        val iv = ByteArray(16) { (it + 2).toByte() }
        val data = ByteArray(48) { (it * 31).toByte() }
        val enc = AesCtr(key, iv)
        val cipher = enc.update(data)
        val dec = AesCtr(key, iv)
        assertContentEquals(data, dec.update(cipher))
    }

    private fun hex(s: String): ByteArray {
        val out = ByteArray(s.length / 2)
        for (i in out.indices) out[i] = s.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        return out
    }
}

class ObfsTest {
    /** Строит init, как это делает клиент Telegram (Desktop), — с ключом в заголовке. */
    private fun makeClientInit(dc: Int, framingTag: ByteArray): Pair<ByteArray, Obfs.StreamCipher> {
        val rng = java.security.SecureRandom()
        while (true) {
            val buf = ByteArray(64).also { rng.nextBytes(it) }
            if (buf[0] == 0xEF.toByte()) continue
            if (buf[4].toInt() == 0 && buf[5].toInt() == 0 && buf[6].toInt() == 0 && buf[7].toInt() == 0) continue
            val prekey = buf.copyOfRange(8, 56)
            val forward = AesCtr(prekey.copyOfRange(0, 32), prekey.copyOfRange(32, 48))
            val tail = framingTag +
                byteArrayOf((dc and 0xFF).toByte(), ((dc shr 8) and 0xFF).toByte()) +
                ByteArray(2).also { rng.nextBytes(it) }
            val keystream = forward.update(ByteArray(64))
            for (i in tail.indices) buf[56 + i] = (tail[i].toInt() xor keystream[56 + i].toInt()).toByte()
            return buf to Obfs.StreamCipher(forward, forward)
        }
    }

    @Test
    fun parsePlainClientRoundTrip() {
        val (init, cipher) = makeClientInit(dc = 2, framingTag = Obfs.TAG_ABRIDGED)
        val client = Obfs.parsePlainClient(init)
        assertTrue(client != null)
        assertEquals(2, client.dc)
        assertFalse(client.isMedia)
        assertEquals(Obfs.ABRIDGED, client.framing)
        // поток клиента расшифровывается тем же forward-шифром (счётчик уже на 64);
        // длина MTProto-пакета кратна 4
        val packet = ByteArray(12) { it.toByte() }
        val wire = cipher.decryptor.update(Obfs.encodePacket(Obfs.ABRIDGED, packet))
        val parsed = client.cipher.decryptor.update(wire)
        val packets = Obfs.PacketReader(Obfs.ABRIDGED).feed(parsed)
        assertEquals(1, packets.size)
        assertContentEquals(packet, packets[0])
    }

    @Test
    fun parsePlainClientRejectsGarbage() {
        assertNull(Obfs.parsePlainClient(ByteArray(63)))
        assertNull(Obfs.parsePlainClient(ByteArray(64)))
    }

    @Test
    fun buildServerHeaderRoundTrip() {
        val (header, cipher) = Obfs.buildServerHeader(dcValue = 2)
        // сервер разбирает заголовок тем же кодом (роль Telegram/релея)
        val server = Obfs.parsePlainClient(header)
        assertTrue(server != null)
        assertEquals(2, server.dc)
        assertEquals(Obfs.ABRIDGED, server.framing)
        // сервер шифрует ответ backward-шифром с нулевой позиции; клиент расшифровывает
        // (28 + 4 байта длины = 32 — граница блока CTR, весь ответ в одном выводе)
        val reply = ByteArray(28) { (it * 5).toByte() }
        val wire = server.cipher.encryptor.update(Obfs.encodePacket(Obfs.ABRIDGED, reply))
        val packets = Obfs.PacketReader(Obfs.ABRIDGED)
            .feed(cipher.decryptor.update(wire))
        assertEquals(1, packets.size)
        assertContentEquals(reply, packets[0])
    }

    @Test
    fun dcFieldPolicies() {
        assertNull(Obfs.dcFieldValue(Obfs.DC_FIELD_RANDOM, 2, true))
        assertEquals(4, Obfs.dcFieldValue(Obfs.DC_FIELD_PLUS, 4, true))
        assertEquals(-4, Obfs.dcFieldValue(Obfs.DC_FIELD_SIGNED, 4, true))
        assertEquals(4, Obfs.dcFieldValue(Obfs.DC_FIELD_SIGNED, 4, false))
    }

    @Test
    fun packetReaderPaddedStripsPadding() {
        // MTProto-пакет: auth_key_id(8 нулей) + msg_id(8) + длина тела(4) + тело
        val body = ByteArray(8) { (it + 100).toByte() }
        val payload = ByteArray(20 + body.size)
        payload[16] = body.size.toByte() // LE-длина тела = 8
        body.copyInto(payload, 20)
        val padded = Obfs.encodePacket(Obfs.PADDED, payload)
        assertTrue(padded.size > 4 + payload.size)
        val out = Obfs.PacketReader(Obfs.PADDED).feed(padded)
        assertEquals(1, out.size)
        assertContentEquals(payload, out[0])
        // короткая транспортная ошибка (4 байта) не искажается добивкой
        val err = Obfs.encodePacket(Obfs.PADDED, KeyClusters.buildKeyNotFoundPacket())
        val outErr = Obfs.PacketReader(Obfs.PADDED).feed(err)
        assertEquals(1, outErr.size)
        assertContentEquals(KeyClusters.buildKeyNotFoundPacket(), outErr[0])
    }

    @Test
    fun packetReaderAbridgedLongForm() {
        // пакет в 128*4 = 512 байт → длинная форма 0x7F + 3 байта LE
        val payload = ByteArray(512)
        val wire = Obfs.encodePacket(Obfs.ABRIDGED, payload)
        assertEquals(1 + 3 + 512, wire.size)
        assertEquals(0x7F, wire[0].toInt() and 0x7F)
        val out = Obfs.PacketReader(Obfs.ABRIDGED).feed(wire)
        assertEquals(1, out.size)
    }

    @Test
    fun packetReaderSplitsAcrossFeeds() {
        val p1 = ByteArray(8) { 1 }
        val p2 = ByteArray(8) { 2 }
        val reader = Obfs.PacketReader(Obfs.ABRIDGED)
        val wire = Obfs.encodePacket(Obfs.ABRIDGED, p1) + Obfs.encodePacket(Obfs.ABRIDGED, p2)
        assertTrue(reader.feed(wire.copyOfRange(0, 5)).isEmpty())
        val out = reader.feed(wire.copyOfRange(5, wire.size))
        assertEquals(2, out.size)
        assertContentEquals(p1, out[0])
        assertContentEquals(p2, out[1])
    }

    @Test
    fun httpTransportDetection() {
        assertTrue(Obfs.isHttpTransport("POST /api HTTP/1.1".toByteArray()))
        assertTrue(Obfs.isHttpTransport("GET / HTTP/1.1".toByteArray()))
        assertTrue(Obfs.isHttpTransport("HEAD / HTTP/1.1".toByteArray()))
        assertTrue(Obfs.isHttpTransport("OPTIONS * HTTP/1.1".toByteArray()))
        assertFalse(Obfs.isHttpTransport("POSTbox".toByteArray()))
        assertFalse(Obfs.isHttpTransport(ByteArray(16)))
    }

    @Test
    fun base64WorksOnJdk() {
        assertEquals("", java.util.Base64.getEncoder().encodeToString(ByteArray(0)))
    }
}

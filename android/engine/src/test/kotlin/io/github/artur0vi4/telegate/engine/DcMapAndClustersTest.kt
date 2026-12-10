package io.github.artur0vi4.telegate.engine

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class DcMapTest {
    @Test
    fun telegramIpsOfficial() {
        assertTrue(DcMap.isTelegramIp("149.154.167.51"))   // DC2
        assertTrue(DcMap.isTelegramIp("149.154.175.50"))   // DC1
        assertTrue(DcMap.isTelegramIp("91.108.56.100"))    // DC5
        assertTrue(DcMap.isTelegramIp("91.105.192.100"))   // CDN DC203
        assertTrue(DcMap.isTelegramIp("185.76.151.1"))     // official /24
        assertTrue(DcMap.isTelegramIp("149.154.160.0"))    // граница /20
        assertTrue(DcMap.isTelegramIp("149.154.175.255"))  // верх /20
        assertFalse(DcMap.isTelegramIp("95.161.76.100"))   // нет в официальном списке
        assertFalse(DcMap.isTelegramIp("1.2.3.4"))
        assertFalse(DcMap.isTelegramIp("не-адрес"))
        // IPv6 из официального cidr.txt
        assertTrue(DcMap.isTelegramIp("2001:67c:4e8::1"))
        assertTrue(DcMap.isTelegramIp("2001:b28:f23d::5"))
        assertTrue(DcMap.isTelegramIp("2001:b28:f23f::5"))
        assertTrue(DcMap.isTelegramIp("2a0a:f280::1"))
        assertFalse(DcMap.isTelegramIp("2001:db8::1"))
    }

    @Test
    fun ipToDcKnownAssignments() {
        assertEquals(1, DcMap.ipToDc("149.154.175.50"))
        assertEquals(2, DcMap.ipToDc("149.154.167.51"))
        // 167.0/24 целиком → DC2 (fallback-таблица, как _SUBNET_TO_DC в dc_map)
        assertEquals(2, DcMap.ipToDc("149.154.167.91"))
        assertEquals(5, DcMap.ipToDc("91.108.56.100"))
        assertEquals(2, DcMap.ipToDc("91.105.192.100")) // подсеть /23 → DC2
        assertEquals(2, DcMap.ipToDc("8.8.8.8"))        // фолбэк DC2
    }

    @Test
    fun endpoints() {
        assertEquals("149.154.167.51" to 443, DcMap.dcToTcpEndpoint(2))
        assertEquals("149.154.164.250" to 443, DcMap.dcToTcpEndpoint(4, isMedia = true))
        assertEquals("149.154.167.51" to 443, DcMap.dcToTcpEndpoint(999))
    }

    @Test
    fun tunnelRoutesAreOfficialCidrs() {
        val routes = DcMap.tunnelRouteCidrs()
        assertEquals(9 + 5, routes.size)
        assertTrue("149.154.160.0/20" in routes)
        assertTrue("2a0a:f280::/32" in routes)
    }
}

class KeyClustersTest {
    @Test
    fun homeAndForget() {
        val clusters = KeyClusters()
        val key = ByteArray(8) { it.toByte() }
        assertEquals("", clusters.home(key))
        clusters.noteOk(key, KeyClusters.CLUSTER_REGULAR)
        assertEquals(KeyClusters.CLUSTER_REGULAR, clusters.home(key))
        clusters.forget(key)
        assertEquals("", clusters.home(key))
    }

    @Test
    fun keyIdOfSkipsZeros() {
        assertContentEquals(ByteArray(0), KeyClusters.keyIdOf(ByteArray(8)))
        assertContentEquals(
            ByteArray(8) { (it + 1).toByte() },
            KeyClusters.keyIdOf(ByteArray(16) { (it + 1).toByte() }),
        )
    }

    @Test
    fun keyNotFoundPacketMatchesPython() {
        // KEY_NOT_FOUND.to_bytes(4, "little", signed=True) → 6c fe ff ff
        val expected = byteArrayOf(0x6C.toByte(), 0xFE.toByte(), 0xFF.toByte(), 0xFF.toByte())
        assertTrue(KeyClusters.isKeyNotFound(expected))
        assertTrue(KeyClusters.isKeyNotFound(KeyClusters.buildKeyNotFoundPacket()))
        assertFalse(KeyClusters.isKeyNotFound(ByteArray(4)))
    }

    @Test
    fun mayCloseQuietlyThrottled() {
        var t = 0.0
        val clusters = KeyClusters(clock = { t })
        val key = ByteArray(8) { 7 }
        clusters.noteOk(key, KeyClusters.CLUSTER_REGULAR)
        t = 1.0
        assertTrue(clusters.mayCloseQuietly(key, KeyClusters.CLUSTER_MEDIA))
        t = 2.0 // второй раз в пределах QUIET_MISS_SECONDS — уже нет
        assertFalse(clusters.mayCloseQuietly(key, KeyClusters.CLUSTER_MEDIA))
        t = 61.0
        assertTrue(clusters.mayCloseQuietly(key, KeyClusters.CLUSTER_MEDIA))
    }
}

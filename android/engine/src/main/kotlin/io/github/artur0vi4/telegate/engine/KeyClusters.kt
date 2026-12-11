package io.github.artur0vi4.telegate.engine

import java.security.SecureRandom

/**
 * На каком кластере дата-центра живёт ключ медиа-сессии Telegram.
 * Порт tgws/key_clusters.py: у каждого DC два кластера — обычный и медиа;
 * ключ, созданный на одном, другой не знает и отвечает -404. Прокси помнит
 * (по открытым первым 8 байтам пакета), какой кластер принял ключ, ставит его
 * пути первыми и молча переводит соединение, если сервер ответил -404.
 */
class KeyClusters(
    private val clock: () -> Double = { System.nanoTime() / 1e9 },
    private val capacity: Int = CAPACITY,
) {
    companion object {
        const val CLUSTER_REGULAR = "regular"
        const val CLUSTER_MEDIA = "media"
        const val KEY_NOT_FOUND = -404
        val KEY_NOT_FOUND_PACKET: ByteArray =
            byteArrayOf(0x6C.toByte(), 0xFE.toByte(), 0xFF.toByte(), 0xFF.toByte())
        const val CAPACITY = 512
        const val HOME_FRESH_SECONDS = 120.0
        const val QUIET_MISS_SECONDS = 60.0

        private val rng = SecureRandom()

        fun buildKeyNotFoundPacket(): ByteArray {
            // KEY_NOT_FOUND.to_bytes(4, "little", signed=True)
            val v = KEY_NOT_FOUND
            return byteArrayOf(
                (v and 0xFF).toByte(),
                ((v shr 8) and 0xFF).toByte(),
                ((v shr 16) and 0xFF).toByte(),
                ((v shr 24) and 0xFF).toByte(),
            )
        }

        /** Номер ключа из пакета клиента; пустой — пакет без ключа. */
        fun keyIdOf(packet: ByteArray): ByteArray {
            if (packet.size < 8) return ByteArray(0)
            val keyId = packet.copyOfRange(0, 8)
            if (keyId.all { it == 0.toByte() }) return ByteArray(0)
            return keyId
        }

        fun isKeyNotFound(packet: ByteArray): Boolean =
            packet.contentEquals(buildKeyNotFoundPacket())

        fun clusterTitle(cluster: String): String =
            if (cluster == CLUSTER_MEDIA) "медиа-кластер" else "обычный кластер"

        /** Второй кластер того же DC: обычный ↔ медиа. */
        fun oppositeOf(cluster: String): String =
            if (cluster == CLUSTER_MEDIA) CLUSTER_REGULAR else CLUSTER_MEDIA
    }

    private class Home(val cluster: String, var okAt: Double, var quietAt: Double = -1e9)

    private val homes = LinkedHashMap<ByteArray, Home>()

    @Synchronized
    fun home(keyId: ByteArray): String {
        if (keyId.isEmpty()) return ""
        return homes[keyId]?.cluster ?: ""
    }

    @Synchronized
    fun noteOk(keyId: ByteArray, cluster: String) {
        if (keyId.isEmpty() || cluster.isEmpty()) return
        val now = clock()
        val existing = homes[keyId]
        val entry = if (existing == null || existing.cluster != cluster) {
            Home(cluster, now)
        } else {
            existing.okAt = now
            existing
        }
        homes.remove(keyId)
        homes[keyId] = entry
        while (homes.size > capacity) {
            homes.remove(homes.keys.first())
        }
    }

    @Synchronized
    fun forget(keyId: ByteArray) {
        homes.remove(keyId)
    }

    /**
     * Ключ недавно работал на другом кластере, а сейчас тот недоступен:
     * соединение лучше закрыть без -404 (Desktop переподключится со своим
     * ключом). Не чаще раза в QUIET_MISS_SECONDS.
     */
    @Synchronized
    fun mayCloseQuietly(keyId: ByteArray, rejectedCluster: String): Boolean {
        if (keyId.isEmpty()) return false
        val entry = homes[keyId] ?: return false
        if (entry.cluster == rejectedCluster) return false
        val now = clock()
        if (now - entry.okAt > HOME_FRESH_SECONDS || now - entry.quietAt < QUIET_MISS_SECONDS) {
            return false
        }
        entry.quietAt = now
        return true
    }

    init {
        require(KEY_NOT_FOUND_PACKET.contentEquals(buildKeyNotFoundPacket())) {
            "KEY_NOT_FOUND_PACKET constant mismatch"
        }
    }
}

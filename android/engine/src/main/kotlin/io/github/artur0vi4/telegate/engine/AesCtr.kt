package io.github.artur0vi4.telegate.engine

import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec

/**
 * Потоковый AES-CTR: счётчик — IV как 128-битное big-endian число; каждый
 * вызов update() возвращает ровно len(data) байт, а недоиспользованный хвост
 * keystream переносится в следующий вызов (семантика pycryptodome/tgcrypto,
 * как в tgws.AesCtrStream и tgproxy_core.Ctr). Один объект шифрует ОДНО
 * направление потока. AES-CTR симметричен: расшифрование = та же операция.
 *
 * Реализация поверх AES/ECB (keystream = ECB(счётчик)) — независима от
 * наличия AES-CTR в конкретном JCE-провайдере платформы.
 */
class AesCtr(key: ByteArray, iv: ByteArray) {
    private val ecb: Cipher
    private val counter: ByteArray
    private val keystream = ByteArray(16)
    private var ksPos = 16 // keystream исчерпан — при первом вызове сгенерируем блок

    init {
        require(iv.size == 16) { "AES-CTR IV must be exactly 16 bytes" }
        require(key.size == 16 || key.size == 32) { "AES-CTR key must be 16 or 32 bytes" }
        ecb = Cipher.getInstance("AES/ECB/NoPadding")
        ecb.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"))
        counter = iv.copyOf()
    }

    fun update(data: ByteArray): ByteArray {
        if (data.isEmpty()) return data
        val out = ByteArray(data.size)
        var inPos = 0
        var outPos = 0
        while (inPos < data.size) {
            if (ksPos == keystream.size) {
                ecb.doFinal(counter, 0, 16, keystream, 0)
                ksPos = 0
                incrementCounter()
            }
            val n = minOf(keystream.size - ksPos, data.size - inPos)
            for (i in 0 until n) {
                out[outPos + i] = (data[inPos + i].toInt() xor keystream[ksPos + i].toInt()).toByte()
            }
            inPos += n
            outPos += n
            ksPos += n
        }
        return out
    }

    private fun incrementCounter() {
        var carry = 1
        for (i in 15 downTo 0) {
            if (carry == 0) break
            val sum = (counter[i].toInt() and 0xFF) + carry
            counter[i] = (sum and 0xFF).toByte()
            carry = sum shr 8
        }
    }
}

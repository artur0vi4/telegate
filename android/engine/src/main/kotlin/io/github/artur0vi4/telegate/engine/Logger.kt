package io.github.artur0vi4.telegate.engine

import java.io.File
import java.util.ArrayDeque
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * Потокобезопасный лог: кольцевой буфер последних строк (для UI «Логи») +
 * файл на диске. Порт tgproxy_core.Logger: файл не растёт бесконечно
 * (пересоздаётся при >512 КБ), каждая строка с меткой времени.
 */
class Logger(capacity: Int = 900) {
    private val lock = ReentrantLock()
    private val lines = ArrayDeque<String>(capacity)
    private var capacity = capacity
    private var file: File? = null

    fun setPath(path: String?) {
        lock.withLock {
            try {
                if (path == null) {
                    file = null
                    return
                }
                val f = File(path)
                f.parentFile?.mkdirs()
                if (f.exists() && f.length() > 512 * 1024) f.delete()
                this.file = f
            } catch (_: Exception) {
                this.file = null
            }
        }
    }

    fun write(text: String) {
        val line = "[%s] %s".format(java.time.LocalTime.now().withNano(0), text)
        lock.withLock {
            while (lines.size >= capacity) lines.pollFirst()
            lines.addLast(line)
            file?.let {
                try {
                    it.appendText(line + "\n")
                } catch (_: Exception) {
                }
            }
        }
    }

    fun text(): String = lock.withLock { lines.joinToString("\n") }

    fun clear() {
        lock.withLock { lines.clear() }
    }
}

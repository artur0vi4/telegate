package io.github.artur0vi4.telegate

import android.content.Context
import java.io.File
import java.io.PrintWriter
import java.io.StringWriter
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Файл crash.log в filesDir: необработанные исключения (Application-handler)
 * и перехваченные ошибки сервиса. Показывается в UI и копируется кнопкой
 * «Собрать отчёт» — по нему разбираются сбои без logcat.
 */
object CrashLog {
    private const val MAX_BYTES = 256 * 1024

    fun file(context: Context): File = File(context.filesDir, "crash.log")

    fun write(context: Context, where: String, e: Throwable) {
        try {
            val f = file(context)
            val sw = StringWriter()
            e.printStackTrace(PrintWriter(sw))
            val ts = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date())
            f.appendText("\n===== $ts [$where] =====\n$sw\n")
            if (f.length() > MAX_BYTES) {
                f.writeText(f.readText().takeLast(MAX_BYTES / 2))
            }
        } catch (_: Exception) {
        }
    }
}

package io.github.artur0vi4.telegate

import android.app.Application

/**
 * Обработчик необработанных исключений на весь процесс: любое падение
 * (активити, сервис, корутина без своего обработчика) сначала пишется
 * в crash.log, затем передаётся системному обработчику — диалог «сбой»
 * остаётся, но причина сохраняется в файле.
 */
class TelegateApp : Application() {
    override fun onCreate() {
        super.onCreate()
        val def = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { t, e ->
            CrashLog.write(this, "uncaught thread=${t.name}", e)
            def?.uncaughtException(t, e)
        }
    }
}

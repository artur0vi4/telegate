package io.github.artur0vi4.telegate

import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build

/**
 * Автозапуск при загрузке (и после обновления пакета). На MIUI/Huawei
 * дополнительно нужно включить «автозапуск» в настройках системы —
 * UI показывает подсказку.
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED &&
            action != Intent.ACTION_MY_PACKAGE_REPLACED &&
            action != "android.intent.action.QUICKBOOT_POWERON"
        ) return
        val prefs = context.getSharedPreferences(TelegateVpnService.PREFS, Context.MODE_PRIVATE)
        if (!prefs.getBoolean(TelegateVpnService.PREF_AUTOSTART, true)) return
        if (prefs.getBoolean("running", false) || prefs.getBoolean("start_on_boot", true)) {
            val service = Intent(context, TelegateVpnService::class.java)
                .setAction(TelegateVpnService.ACTION_START)
            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    context.startForegroundService(service)
                } else {
                    context.startService(service)
                }
            } catch (_: Exception) {
                // согласие на VPN ещё не выдано — пользователь запустит вручную
            }
        }
    }

    companion object {
        fun setEnabled(context: Context, enabled: Boolean) {
            context.packageManager.setComponentEnabledSetting(
                ComponentName(context, BootReceiver::class.java),
                if (enabled) PackageManager.COMPONENT_ENABLED_STATE_ENABLED
                else PackageManager.COMPONENT_ENABLED_STATE_DISABLED,
                PackageManager.DONT_KILL_APP,
            )
        }
    }
}

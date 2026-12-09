package hev.htproxy

/**
 * JNI-привязки tun2socks (hev-socks5-tunnel). Имя класса и методов должно
 * совпадать с PKGNAME/CLSNAME и таблицей native_methods в hev-jni.c
 * (по умолчанию: hev/htproxy/TProxyService).
 *
 * Конфиг передаётся путём к YAML-файлу, tun-fd — дескриптор интерфейса
 * от VpnService. Запуск в отдельном native-потоке.
 */
object TProxyService {
    init {
        System.loadLibrary("hev-socks5-tunnel")
    }

    /** @return true, если туннель запущен. */
    external fun TProxyStartService(configPath: String, fd: Int): Boolean

    /** @return true, если туннель остановлен. */
    external fun TProxyStopService(): Boolean

    external fun TProxyIsRunning(): Boolean

    /** (tx_packets, tx_bytes, rx_packets, rx_bytes). */
    external fun TProxyGetStats(): LongArray
}

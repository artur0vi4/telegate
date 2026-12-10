# TelegateA

TelegateA — Android-версия TELEGATE, минималистичный клиент-обходчик Telegram: порт движка Windows-версии
(`tgws` из zapretgui) на Kotlin. Без root: трафик Telegram перехватывается
`VpnService` (аналог WinDivert на Windows) и уходит в те же маршруты, что и на
десктопе: **WSS-релеи kwsN → фронты Cloudflare → туннели-воркеры → прямой TCP**.

MTProxy-режим на Android не переносится (по решению владельца проекта).

## Как это работает

```
Telegram (приложение)
   │  IP-пакеты в подсети Telegram (официальные CIDR)
   ▼
VpnService  ← только подсети Telegram, остальной трафик идёт напрямую
   ▼
tun2socks (hev-socks5-tunnel 2.21.0, ndk-build, JNI встроен в библиотеку)
   ▼
Движок Kotlin (:engine, чистый JVM-модуль)
   ├ SOCKS5 (RFC 1928) ← tun2socks
   ├ obfuscated2-разбор (AES-256-CTR, dc/медиа/фрейминг)
   ├ план маршрутов: релей kwsN → фронты Cloudflare → воркеры → прямой TCP
   ├ health маршрутов (подавления 2→4→…→30 мин), кластеры медиа-ключей (-404)
   └ DoH-резолвер (Cloudflare/Google/Quad9/Яндекс по IP + UDP-фолбэк)
```

Ключевые детали порта сохранены из оригинала:
- молчаливое переключение маршрутов до первого ответа сервера (Telegram не видит сбоев);
- гонка «релей ↔ фронт» через 0,5 с (Happy Eyeballs);
- retry 503/429 фронтов на том же TLS-соединении (8 раз, 25 мс);
- скрытие −404 для медиа-ключей (кластеры regular/media);
- health: слияние отказов в окне 2 с, потерянный SYN не считается при недавнем TCP,
  удвоение срока подавления, персистентность между запусками (≤10 минут).

## Ограничения v1

- **Звонки**: UDP в туннель не попадает (tun2socks — TCP). Движок поддерживает
  SOCKS5 UDP ASSOCIATE и отправляет датаграммы напрямую через `protect()`, поэтому
  звонки работают там, где UDP к DC не блокируется; при блокировке UDP звонков нет.
- **MIUI/Huawei**: автозапуск нужно включать вручную в настройках оболочки
  (кнопка-подсказка в приложении).
- В Google Play не публикуем — сборка GitHub Actions по тегу `android-v*`.

## Структура

```
android/
  settings.gradle.kts      # :app подключается только при наличии Android SDK
  engine/                  # чистый JVM-модуль: весь движок + JVM-тесты
  app/                     # сервис TelegateA (системный туннель), UI, BootReceiver, подпись
    src/main/java/hev/htproxy/TProxyService.kt   # JNI-привязки tun2socks
  tun2socks/               # git-подмодуль heiher/hev-socks5-tunnel (2.21.0)
  keystore/release.jks     # публичный ключ сборки (см. ниже)
```

## Сборка

```bash
git clone --recurse-submodules https://github.com/artur0vi4/telegate
cd telegate/android

# только JVM-тесты движка (без Android SDK)
./gradlew :engine:test

# полный APK (нужен Android SDK + NDK; CI имеет их из коробки)
./gradlew :app:assembleRelease
# → app/build/outputs/apk/release/app-release.apk
```

Требования: JDK 17, Android SDK 35, NDK (сборка tun2socks через ndk-build).

## Подпись

`android/keystore/release.jks` — публичный (пароль: `telegate-public-build`,
alias: `telegate`). Репозиторий публичный, скрывать ключ бессмысленно; для
собственной приватной подписи замените keystore и пароли через
`TELEGATE_KEYSTORE_PASSWORD` / `TELEGATE_KEY_PASSWORD` (gradle.properties или секреты CI).

## Тесты

39 JVM-тестов гоняются без телефона и без Android SDK: NIST-вектор AES-256-CTR,
непрерывность потока, round-trip obfuscated2/фреймингов, официальный CIDR Telegram,
health-подавления (коалиция, удвоение), кластеры ключей (-404 → `6cfeffff`),
порядок плана маршрутов и 4 сквозных сценария на мок-релеях (WS, прямой TCP,
passthrough, полный отказ всех маршрутов).

## Выпуск

1. `git tag android-v1.0.0 && git push origin android-v1.0.0`
2. Actions → Build Android APK → APK появится в Releases как
   `TeleGate-android-android-v1.0.0.apk`.

Ручной запуск: вкладка Actions → Build Android APK → Run workflow.

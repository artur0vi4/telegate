# TelegateA

TelegateA — Android-версия TELEGATE, минималистичный клиент-обходчик Telegram: порт движка Windows-версии
(`tgws` из zapretgui) на Kotlin. **Без root и без VPN**: приложение поднимает
локальный SOCKS5-прокси на телефоне, Telegram подключается к нему сам (через
кнопку «Применить в Telegram» или вручную в настройках), и трафик идёт в те же
маршруты, что и на десктопе: **WSS-релеи kwsN → фронты Cloudflare → туннели-воркеры → прямой TCP**.

Схема как в Tunneljet: перехватывается только трафик Telegram, остальные
приложения не затронуты; нет TUN-интерфейса, системного диалога «Запрос
подключения VPN» и нативного tun2socks — меньше точек отказа и расход батареи.

MTProxy-режим на Android не переносится (по решению владельца проекта).

## Как это работает

```
Telegram (приложение)
   │  SOCKS5 127.0.0.1:1353 (настройка прокси внутри Telegram)
   ▼
Foreground-сервис TelegateA → Движок Kotlin (:engine, чистый JVM-модуль)
   ├ SOCKS5 (RFC 1928, без пароля) ← Telegram
   ├ obfuscated2-разбор (AES-256-CTR, dc/медиа/фрейминг)
   ├ план маршрутов: релей kwsN → фронты Cloudflare → воркеры → прямой TCP
   ├ health маршрутов (подавления 2→4→…→30 мин), кластеры медиа-ключей (-404)
   └ DoH-резолвер (Cloudflare/Google/Quad9/Яндекс по IP + UDP-фолбэк)
```

Кнопка «Применить в Telegram» открывает `tg://socks?server=127.0.0.1&port=1353`
— Telegram показывает готовую конфигурацию, остаётся нажать «Подключить».
Вручную: Настройки Telegram → Данные и память → Прокси → SOCKS5 → 127.0.0.1:1353.

Ключевые детали порта сохранены из оригинала:
- молчаливое переключение маршрутов до первого ответа сервера (Telegram не видит сбоев);
- гонка «релей ↔ фронт» через 0,5 с (Happy Eyeballs);
- retry 503/429 фронтов на том же TLS-соединении (8 раз, 25 мс);
- скрытие −404 для медиа-ключей (кластеры regular/media);
- health: слияние отказов в окне 2 с, потерянный SYN не считается при недавнем TCP,
  удвоение срока подавления, персистентность между запусками (≤10 минут).

## Ограничения v1

- **Звонки**: звонковый UDP идёт через SOCKS5 UDP ASSOCIATE напрямую (мимо
  маршрутов), поэтому звонки работают там, где UDP к DC не блокируется;
  при блокировке UDP звонков нет.
- **MIUI/Huawei**: автозапуск нужно включать вручную в настройках оболочки
  (кнопка-подсказка в приложении).
- **Подключение Telegram**: после запуска прокси нужно один раз подтвердить
  прокси в самом Telegram (кнопка «Применить в Telegram»).
- В Google Play не публикуем — сборка GitHub Actions по тегу `android-v*`.

## Структура

```
android/
  settings.gradle.kts      # :app подключается только при наличии Android SDK
  engine/                  # чистый JVM-модуль: весь движок + JVM-тесты
  app/                     # сервис TelegateA (локальный SOCKS5-прокси), UI, BootReceiver, подпись
  keystore/release.jks     # публичный ключ сборки (см. ниже)
```

## Сборка

```bash
git clone https://github.com/artur0vi4/telegate
cd telegate/android

# только JVM-тесты движка (без Android SDK)
./gradlew :engine:test

# полный APK (нужен Android SDK; NDK больше не требуется)
./gradlew :app:assembleRelease
# → app/build/outputs/apk/release/app-release.apk
```

Требования: JDK 17, Android SDK 35.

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

1. `git tag android-v1.1.2 && git push origin android-v1.1.2`
2. Actions → Build Android APK → APK появится в Releases как
   `TelegateA-v1.1.2.apk`.

Ручной запуск: вкладка Actions → Build Android APK → Run workflow.

## Диагностика сбоев

Сбои (активити, сервис, необработанные исключения корутин движка) пишутся в
`crash.log` внутри приложения, рабочий журнал — в `engine.log`. Оба видны в
UI под «Журнал движка»; кнопка «Собрать отчёт» копирует в буфер обмена
версию, модель Android и оба лога — текст вставляется в issue/переписку.

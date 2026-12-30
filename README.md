# TeleGate 2.2.2 — Neon Cyberpunk

**Локальный прокси для Telegram для Windows — один экран, две кнопки: запустить прокси и открыть Telegram.**

[![Последний релиз](https://img.shields.io/github/v/release/artur0vi4/telegate?label=release&color=00F0FF)](https://github.com/artur0vi4/telegate/releases/latest)
[![Windows](https://img.shields.io/badge/Windows-10%2F11%20x64-7B5CFF)](https://github.com/artur0vi4/telegate/releases/latest)
[![Лицензия MIT](https://img.shields.io/badge/license-MIT-FF2BD6)](LICENSE)

**Скачать для Windows:** [TeleGate.exe — последний релиз](https://github.com/artur0vi4/telegate/releases/latest)

TeleGate — самостоятельная Windows-выжимка из **Zapret GUI**: оставлен только кусок про Telegram-прокси
(`telegram_proxy`) и ничего больше. Внутри тот же движок, который в Zapret GUI работает в режиме SOCKS5:
WSS-релеи Telegram (`kwsN.web.telegram.org`), фронты Cloudflare, воркеры-туннели и запасной прямой TCP.
Режим по умолчанию — **SOCKS5**, порт **1353**, адрес **127.0.0.1**.

Интерфейс сделан в духе Tunneljet и переведён на дизайн **Neon Cyberpunk v1.0** из `NeonLab`:

- статичный неоновый фон (градиент, три засветки, перспективная сетка-пол, CRT-строчки);
- терминальная панель со срезанными углами (top-end + bottom-start), градиентной рамкой и шапкой
  `root@telegate:~#` → `127.0.0.1:1353`;
- крупный статус `ОНЛАЙН` / `ОФФЛАЙН` / `ЗАПУСК` с RGB-глитчем, строка `> детали` с мигающим курсором;
- primary CTA «ЗАПУСТИТЬ ПРОКСИ» / «ОСТАНОВИТЬ ПРОКСИ» (градиент CTA, срез 15 px, спиннер при запуске)
  и secondary CTA «ОТКРЫТЬ В TELEGRAM» (циановая рамка, срез 13 px);
- иконка приложения — **выбранный вариант G3**: наше клеймо-гептагон F1, внутри оригинальный силуэт
  бумажного самолётика Telegram, чёрточка и подпись `MZ 0x7BE` векторными путями (наклон −6°).
  Полная версия — `assets/icon-telegate.svg`, для маленьких размеров 16/24/32 px — отдельный
  упрощённый `assets/icon-telegate-small.svg`; `tools/make_icon.py` собирает `.ico` из разных
  источников по размерам (16/24/32 — упрощённые, 48/64/128/256 — полные), поэтому маленькие иконки
  не «мылятся». Исходные варианты дизайна лежат в `icon_variants/`;
- личное клеймо автора **F1 · MZ-7** (NeonLab `mark-emblem-neon.svg` → `assets/mark-mz7.svg`: гептагон,
  `MZ`, чёрточка, `0x7BE` векторными путями, наклон −6°, прозрачный фон) — в футере рядом с подписью
  `ARTUR0VI4 // JAMURAI` и в окне «О программе».

Токены и правила: `NeonLab/kit/tokens.json`, `NeonLab/kit/web/neon-tokens.css`,
`Tunneljet/docs/DESIGN_SYSTEM.md`. Всё остальное (режим, порт, MTProxy, продвинутые параметры) —
в необязательном окне «Настройки» и в меню значка в трее.

## Как пользоваться

1. Запустите `TeleGate.exe` (готовый файл — в `dist\TeleGate.exe`, копия в корне рядом с исходниками).
2. Прокси стартует сам при открытии программы. Дождитесь зелёного статуса **«Прокси работает»**.
3. Нажмите большую кнопку **«Открыть в Telegram»** — Telegram сам предложит добавить прокси, подтвердите.
   Если Telegram не открылся, нажмите **«Копировать ссылку»** и отправьте её себе в «Избранное», затем нажмите на неё в Telegram.

На главном экране:

- **Запустить / Остановить прокси** — единственная основная кнопка управления;
- **Открыть в Telegram** — подключает локальный прокси в Telegram (ссылка `tg://socks?...`);
- **Копировать ссылку** — на случай ручного подключения или если Telegram не открылся;
- **Настройки** — необязательное окно (режим SOCKS5/MTProxy, адрес и порт, поведение, продвинутые параметры);
- **Журнал** — окно с логом прокси;
- **О программе** — краткая справка.

Окно закрывается в трей: прокси продолжает работать. Выход — через меню значка в трее → **«Выход»**.
Повторный запуск `TeleGate.exe` не создаёт вторую копию, а показывает окно уже запущенной.

### Что можно не трогать

Стандартные настройки подходят большинству сетей:

| Параметр | Значение по умолчанию |
|---|---|
| Режим | SOCKS5 |
| Адрес и порт | `127.0.0.1:1353` |
| Запуск прокси при открытии | включён |
| Сворачивать в трей | включено |
| Пул WSS | 4 |
| Буфер | 256 КБ |

### Настройки (по кнопке «Настройки» или в трее)

**Основные:**

- режим: `SOCKS5 (рекомендуется)` или `MTProxy (с секретом)` (секрет генерируется автоматически);
- адрес: `127.0.0.1` (только этот компьютер) или `0.0.0.0` (вся домашняя сеть — появится кнопка
  «Ссылка для телефона», если у компьютера есть адрес в локальной сети);
- порт (`1024–65535`);
- для MTProxy: секрет, домен Fake TLS, Proxy protocol для Nginx;
- поведение: автозапуск прокси, автооткрытие Telegram при первом запуске, сворачивание в трей,
  запуск свёрнутым, автозапуск при входе в Windows.

**Продвинутые** (всё необязательно, пустые значения выключены):

- внешний SOCKS5-прокси: адрес, порт, логин, пароль, режим «запасной после WSS» или «весь TCP только через него»,
  звонки через SOCKS5 UDP;
- свои домены Cloudflare и свой Cloudflare Worker;
- `DC → IP` (например `4:149.154.167.220`), размер пула WSS, размер буфера.

Список готовых внешних SOCKS5-серверов из Zapret GUI в TeleGate не переносился: в апстриме он собирается
из закрытых build-секретов. Ручной внешний SOCKS5 работает полностью.

### Где лежат данные

`%APPDATA%\TeleGate\`:

- `settings.json` — настройки;
- `telegate.log` — журнал (ротация при размере больше 5 МБ в `telegate.old.log`);
- `route_health.json` — служебная память движка о подавленных маршрутах между запусками.

Чтобы сбросить всё к значениям по умолчанию, закройте TeleGate (через «Выход» в трее) и удалите папку `%APPDATA%\TeleGate`.

## Сборка из исходников

Нужен Python 3.11+ (проверено на 3.15) и Windows 10/11 x64.

```bat
python -m pip install -r requirements-build.txt
python tools\make_icon.py
python -m PyInstaller --noconfirm --clean telegate.spec
```

Результат: `dist\TeleGate.exe` (onefile, без консоли, ~38 МБ). Или просто запустите `build_exe.bat`.

Запуск из исходников:

```bat
python -m pip install -r requirements.txt
python run.py
```

Для AES-256-CTR движок использует первый доступный бэкенд: `tgcrypto` → `cryptography` → `pycryptodome`.
В сборку входит `pycryptodome`, поэтому компилятор для сборки не нужен.

## Тесты и проверка

```bat
python -m unittest discover -s tests
```

84 теста движка (obfuscated2, маршруты, сессии, SOCKS5, WebSocket), настроек и запуска runtime.
`test_telegram_proxy_ws` требует `openssl` в PATH, иначе 4 теста пропускаются.

Живая проверка через настоящий Telegram (отправляет `req_pq_multi` на DC2 и печатает выбранный маршрут и ответ):

```bat
python tools\live_check.py
```

Проверка уже запущенного TeleGate на стандартном порту:

```bat
python tools\live_check.py --proxy-port 1353
```

Пример успешного вывода:

```
LOG: route=WSS mode=SOCKS5 dc=2 media=no target=wss://kws2.web.telegram.org/apiws via 149.154.167.220 result=connected elapsed=0.3s
GOT 101 bytes
abridged length: 100
auth_key_id zeros: True first u32: 63241605
```

## Структура проекта

```
telegate/
  engine/            # движок telegram_proxy из Zapret GUI (MIT), импорты переименованы
    proxy/           # obfs, socks5, fake_tls, routes, session, ws, health, pool, upstream...
    __init__.py      # TelegramProxyRuntime (поток + asyncio loop), без зависимости от Zapret GUI
    wss_proxy.py     # TelegramWSProxy: вход SOCKS5/MTProxy, маршруты, UDP relay
  config.py          # Settings, пути %APPDATA%, ссылки tg://, конфиг движка, автозапуск Windows
  controller.py      # жизненный цикл runtime в фоне, журнал, статистика (Qt-сигналы)
  app.py             # QApplication, single instance, старт свёрнутым, трей-цикл
  ui/
    main_window.py   # минимальный неоновый экран + трей
    settings_dialog.py # необязательные «Настройки» и «Журнал»
    neon_widgets.py  # NeonBackdrop, CutPanel, GlitchText, CutButton, TerminalDetailLine, SvgMark
    styles.py        # Neon QSS для диалогов, полей и трея
    widgets.py       # общие конструкторы виджетов
assets/
  icon-telegate.svg        # иконка TeleGate G3: гептагон F1 + самолётик Telegram + MZ 0x7BE (48–256 px)
  icon-telegate-small.svg  # упрощённая иконка для 16/24/32 px (гептагон + самолётик, без подписи)
  mark-mz7.svg             # финальное клеймо автора F1 · MZ-7 (NeonLab mark-emblem-neon.svg) для футера и «О программе»
icon_variants/             # варианты дизайна иконки (A–F, G1–G3) + превью-листы
  icon.ico / icon.png / icon-512.png  # генерируются tools/make_icon.py
run.py               # точка входа
tools/make_icon.py   # рендер иконки из SVG и мелкие ассеты для QSS
tools/live_check.py  # живая проверка MTProto через локальный прокси
tests/               # тесты движка и TeleGate
```

## Чем отличается от старого форка и от Zapret GUI

- Только Windows и только Telegram-прокси: нет DPI-обхода, WinDivert, hosts, DNS и прочего.
- Главный экран минимальный (в духе Tunneljet): запуск/остановка и «Открыть в Telegram»;
  настройки и журнал вынесены в отдельные окна и трей.
- Движок взят из актуального Zapret GUI (20 фронтов Cloudflare, туннели, MEDIA-кластеры, гонка релея с фронтом),
  а не из старой версии tg-ws-proxy.
- `tgcrypto` не обязателен: добавлен рабочий fallback на `pycryptodome`/`cryptography`.
- Runtime не зависит от `config.runtime_layout` Zapret GUI: путь `route_health.json` передаётся приложением.
- Оформление — Neon Cyberpunk v1.0 из `NeonLab` (как в Tunneljet). Иконка приложения — вариант G3:
  оригинальный самолётик Telegram внутри нашего гептагона F1 с подписью `MZ 0x7BE`; для 16/24/32 px
  собственный упрощённый SVG.
- В 2.1.1 учтено обновление правил NeonLab: иконка приложения отделена от личного логотипа,
  в UI используется полное векторное клеймо `mark-mz7.svg` (без шрифтов, корректно в Qt/QSvgRenderer).
- В 2.2.0 выбран и внедрён вариант G3 (самолётик Telegram в клейме F1 + подпись MZ 0x7BE),
  маленькие кадры `.ico` (16/24/32 px) собираются из отдельного упрощённого SVG.
- В 2.2.1 в подписи иконки `MZ` и `0x7BE` приведены к одному визуальному размеру шрифта.
- В 2.2.2 фон иконки убран — знак на прозрачном фоне (без тёмной плитки, засветок, сетки и уголков),
  чуть крупнее в кадре; PNG/ICO сохраняют альфа-канал.
- В 2.0.1 исправлено открытие Telegram из Microsoft Store (протокол `tg` без `shell\open\command`)
  и строка маршрута в главном окне теперь показывает последний успешный маршрут.

## Лицензия и благодарности

Код TeleGate распространяется по лицензии **MIT** (см. `LICENSE`).

Движок `telegate/engine` — из проекта **Zapret GUI** (c) 2025–2026 censorliber, MIT.
Идея и часть маршрутов восходят к **Flowseal/tg-ws-proxy** (c) 2026 Flowseal, MIT.
Подробности — в `THIRD_PARTY_NOTICES.md`.

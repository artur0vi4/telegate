# ⚡ TELEGATE — минималистичный прокси-клиент для Telegram

![Python](https://img.shields.io/badge/python-3.9%2B-2aabee?logo=python&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-22d3ee)
![Platform](https://img.shields.io/badge/platform-Windows%2010%2B-0b0f14?logo=windows&logoColor=white)
![Version](https://img.shields.io/badge/version-1.2.0-3fb950)

**TELEGATE 1.2 «анти-DPI»** — локальный прокси-клиент для Telegram в духе
оригинала: **выбрал режим → «Запустить» → «Открыть»**. Никаких ручных
настроек: автоподбор лучшего публичного MTProxy-сервера (настоящий
MTProto-handshake вместо «пинга порта»), CDN-фронтинг FakeTLS через
Cloudflare, фрагментация первого пакета (как byedpi/zapret), устойчивый
DNS (DoH с фолбэками), журнал с диагностикой, свёртывание в трей и
автозапуск с Windows. Тёмная тема и тёмная шапка окна (DWM).

## 🖼 Скриншоты

| Остановлен · SOCKS5 | Работает · MTProxy |
| --- | --- |
| ![Остановлен](screenshots/01-dashboard.png) | ![Работает](screenshots/04-running-mtproxy.png) |

| Автоподбор серверов | Режим MTProxy |
| --- | --- |
| ![Автоподбор](screenshots/03-starting.png) | ![MTProxy](screenshots/02-mode-mtproxy.png) |

| Журнал с диагностикой | Подбор серверов в процессе |
| --- | --- |
| ![Журнал](screenshots/07-log-window.png) | ![Подбор](screenshots/08-mtproxy-result.png) |

## ✨ Возможности

- **🔌 Два режима** —
  **SOCKS5 (рекомендуется)**: локальный прокси на `127.0.0.1:1353`, Telegram
  идёт через него напрямую, домены разрешаются через DoH (Cloudflare/Google
  по IP) — защита от подмены DNS;
  **MTProxy (продвинутый)**: локальный мост — Telegram подключается к нему
  с dd-секретом, мост транслирует поток на выбранный публичный MTProto-сервер
  (обфускация 2, AES-256-CTR, secure-фрейминг, поддержка FakeTLS-апстримов).
- **🎯 Автоподбор** — каждый кандидат проверяется настоящим req_pq → ResPQ
  обменом: живые серверы сортируются по задержке, подключение к самому
  быстрому; списки подтягиваются с запуском (GitHub + зеркала jsDelivr +
  mtpro.xyz), встроенный резерв проверяется всегда.
- **🩺 Журнал и диагностика** — кнопка «журнал» внизу окна: что происходило,
  почему каждый сервер отвергнут (TCP / TLS / нет ответа), какой DNS-провайдер
  сработал, блокирует ли сеть прямой MTProto-доступ к Telegram. Одна кнопка
  «Скопировать всё» — чтобы отправить лог разработчику. Файл:
  `%APPDATA%\Telegate\telegate.log`.
- **🛡 Устойчивый DNS** — DoH по IP (Cloudflare → Google → Quad9 → Яндекс),
  затем обычный UDP-DNS (8.8.8.8 / 4.2.2.4), затем системный резолвер;
  системный прокси Windows игнорируется (мёртвый прокси в реестре больше не
  ломает DoH и списки).
- **🌐 CDN-фронтинг FakeTLS** — к FakeTLS-прокси за Cloudflare приложение
  подключается через edge-IP домена из секрета: для DPI это обычный HTTPS к
  Cloudflare. Домены прокси резолвятся только через DoH — отравленный
  системный DNS в подборе не участвует.
- **✂️ Фрагментация первого пакета** — ClientHello и obfuscated2-заголовок
  уходят кусочками (1 + остальное / 16 + остальное), приём byedpi/zapret:
  DPI, инспектирующий только первый сегмент, не видит сигнатуру; содержимое
  байт-в-байт не меняется.
- **🟢 Одно окно** — статус («Остановлен» / «Работает на 127.0.0.1:1353»),
  кнопки «Запустить/Остановить» и «Открыть/Копировать», переключатель режима,
  три галочки. Никаких логов и таблиц.
- **🔝 Трей** — закрытие окна оставляет прокси работать; меню значка:
  Показать / Открыть в Telegram / Запустить-Остановить / Выход.
- **⚙️ Автозапуск** — галочка «Запуск при входе в Windows» (HKCU\…\Run);
  настройки — в `%APPDATA%\Telegate\config.json`.
- **🌙 Тёмная шапка** — заголовок окна оформляется в тёмном стиле через
  DWM (`DWMWA_USE_IMMERSIVE_DARK_MODE`), DPI-aware.

## 🚀 Быстрый старт

**Вариант 1 — готовый exe** (GitHub Actions собирает его по тегу `v*`):

1. Откройте **Releases** → скачайте `TeleGate.exe`.
2. Запустите, выберите режим, «Запустить», «Открыть» — готово.

**Вариант 2 — из исходников:**

```
git clone <этот репозиторий> telegate
cd telegate
python -m pip install -r requirements.txt   # pycryptodome, pystray, Pillow
python app.py                                # Python 3.9+ с tkinter
```

Windows: двойной клик по `run_telegate.bat` (зависимости поставятся при
первой сборке; без них работают режим SOCKS5 и интерфейс, MTProxy-режим
потребует `pycryptodome`).

## 🩺 Если ничего не работает

1. Откройте **«журнал»** (внизу окна) → **«Скопировать всё»** — в буфере весь
   лог: режимы, DNS, причины отказа каждого сервера, диагностика прямого
   доступа к Telegram.
2. В логе видно: если «прямой MTProto к Telegram-DC — НЕ РАБОТАЕТ» **и** все
   серверы «отказ: TCP: timed out» — сеть молча блокирует IP Telegram и
   публичных прокси. Что помогает:
   - **CDN-прокси** — v1.2 подключается к FakeTLS-серверам за Cloudflare
     через edge-IP (в логе: «живой: … CDN …»); для DPI это обычный HTTPS;
   - **связка с обходчиком DPI** — если у вас работает zapret2/byedpi и т.п.,
     запустите его одновременно с TELEGATE: он обманет DPI для наших прямых
     соединений, TELEGATE даст Telegramу настроенный прокси;
   - SOCKS5-режим без обходчика бесполезен, когда «прямой MTProto — НЕ
     РАБОТАЕТ»: он соединяется с Telegram напрямую, и сеть рвёт эти
     соединения.

## 🔨 Сборка exe вручную

```
build_exe.bat
```

(одна команда PyInstaller; результат — `dist\TeleGate.exe`)

## 📁 Структура

```
telegate/
├── app.py                  # интерфейс (tkinter, тёмный минимализм, трей)
├── tgproxy_core.py         # ядро: SOCKS5+DoH, MTProto-чейн, автоподбор
├── app_icon.ico            # иконка (окно + трей)
├── run_telegate.bat        # запуск без сборки
├── build_exe.bat           # сборка exe
├── requirements.txt        # pycryptodome, pystray, Pillow
├── screenshots/            # скриншоты
├── docs/index.html         # лендинг (GitHub Pages)
└── .github/workflows/      # CI: сборка exe по тегу v*
```

## 🧪 Как проверено ядро

- Сквозной тест в «лаборатории»: настоящий клиент **Telethon** → локальный
  мост → эталонный **mtprotoproxy** (режимы classic / fast / FakeTLS) → мок
  датацентра: обмен req_pq → ResPQ доходит и расшифровывается во всех трёх
  режимах, auth-нелинейные проверки клиента проходят.
- SOCKS5-режим: HTTP 200 от web.telegram.org через локальный прокси с DoH.
- Протокольная математика (инициализация obfuscated 2, обе стороны,
  FakeTLS ClientHello) сверена с `alexbers/mtprotoproxy` и `Telethon` (MIT).

## 🙏 Источники и благодарности

- [alexbers/mtprotoproxy](https://github.com/alexbers/mtprotoproxy) и
  [LonamiWebs/Telethon](https://github.com/LonamiWebs/Telethon) (MIT) —
  эталонные реализации протокола, по которым сверена математика.
- [Wiki zapret.moe — раздел MTProto](https://rzezohmtuo.zapret.moe/Zapret/mtproto/00-overview) —
  фактура и подсказки по цензуре; для своего сервера см. [9seconds/mtg](https://github.com/9seconds/mtg).
- Открытые списки публичных прокси: [SoliSpirit/mtproto](https://github.com/SoliSpirit/mtproto),
  [ALIILAPRO/MTProtoProxy](https://github.com/ALIILAPRO/MTProtoProxy),
  [Grim1313/mtproto-for-telegram](https://github.com/Grim1313/mtproto-for-telegram), mtpro.xyz.

## ⚠️ Дисклеймер

Инструмент предназначен для доступа к Telegram в сетях с его ограничениями.
Используйте ответственно и в рамках закона вашей страны.

## 📄 Лицензия

MIT — см. [LICENSE](LICENSE).

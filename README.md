# ⚡ TELEGATE — минималистичный прокси-клиент для Telegram

![Python](https://img.shields.io/badge/python-3.9%2B-2aabee?logo=python&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-22d3ee)
![Platform](https://img.shields.io/badge/platform-Windows%2010%2B-0b0f14?logo=windows&logoColor=white)
![Version](https://img.shields.io/badge/version-1.3.0-3fb950)

**TELEGATE 1.3 «подмена DC»** — локальный прокси-клиент для Telegram в духе
оригинала: **выбрал режим → «Запустить» → «Открыть»**. Главное в 1.3 —
**подмена соединений к дата-центрам** на веб-релеи Telegram
(`wss://kws{dc}.web.telegram.org/apiws`), как в оригинальном мосте: для сети
это обычный HTTPS к веб-версии Telegram — работает даже при полной блокировке
Telegram по IP. Дальше по цепочке — публичные MTProxy с настоящей проверкой
(req_pq → ResPQ), CDN-фронтинг FakeTLS через Cloudflare, фрагментация первого
пакета, устойчивый DNS (DoH с фолбэками), журнал с диагностикой, трей и
автозапуск. Тёмная тема и тёмная шапка окна (DWM).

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
  **SOCKS5 (рекомендуется)**: локальный прокси на `127.0.0.1:1353`; соединения
  Telegram к дата-центрам **подменяются на веб-релеи Telegram**
  (`wss://kws{dc}[-1].web.telegram.org/apiws`) — DC распознаётся по цели и
  init-пакету обфускации, медиа-DC идут через `-1`-эндпоинт; домены
  разрешаются через DoH; если релей недоступен — прямой канал с отыгрышем
  прочитанных байт;
  **MTProxy (продвинутый)**: локальный мост с dd-секретом — сначала тот же
  веб-релей (мост с перешифрованием), затем публичные MTProto-серверы
  (обфускация 2, AES-256-CTR, secure-фрейминг, FakeTLS-апстримы).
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
- **🌐 WSS-релеи и CDN-фронтинг** — подмена DC идёт на релеи
  `kws1…kws5.web.telegram.org` (входные IP: общий фронтенд `149.154.167.220`
  + DNS + запасные, живые запоминаются, мёртвые не долбятся 90 c). К
  FakeTLS-прокси за Cloudflare приложение подключается через edge-IP домена
  из секрета на порты Cloudflare (443/2053/2083/2087/2096/8443); камуфляж-записи
  с сырцовым IP идут напрямую на свой порт. Домены резолвятся только через
  DoH — отравленный системный DNS в подборе не участвует.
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
2. В логе видно: если «прямой MTProto к Telegram-DC — НЕ РАБОТАЕТ» — прямой
   путь закрыт, но в v1.3 это больше не приговор:
   - **подмена DC → WSS-релей** — основной путь: в логе строки
     «SOCKS5: … -> wss://kws….web.telegram.org/apiws через …». После запуска
     приложение проверяет релеи всех DC и пишет итог («подмена работает для
     DC2, DC4…» / «релеи DC1 недоступны»);
   - **CDN-прокси** — FakeTLS-серверы за Cloudflare проверяются через
     edge-IP на портах Cloudflare (в логе: «живой: … CDN …»);
   - **связка с обходчиком DPI** — если у вас работает zapret2/winws, он
     прикроет те DC, чьи релеи недоступны (у релеев DC1/DC3/DC5 другие
     входные IP — они могут быть заблокированы отдельно);
   - если релей отвечает «-404» (Telegram режет MTProto с вашего IP — бывает
     на VPN/датацентровых адресах) — это видно в журнале, дальше работают
     CDN-прокси и связка с обходчиком.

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

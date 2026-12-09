# ⚡ TELEGATE — минималистичный прокси-клиент для Telegram

![Python](https://img.shields.io/badge/python-3.9%2B-2aabee?logo=python&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-22d3ee)
![Platform](https://img.shields.io/badge/platform-Windows%2010%2B-0b0f14?logo=windows&logoColor=white)
![Version](https://img.shields.io/badge/version-1.3.1-3fb950)

**TELEGATE 1.3.1 «подмена DC»** — локальный прокси-клиент для Telegram в духе
оригинала: **выбрал режим → «Запустить» → «Открыть»**. Движок — перенос
встроенного Telegram Proxy [zapretgui](https://git.zapret.moe/zapretdiscordyoutube/zapretgui)
(MIT License © 2025-2026 censorliber): поток Telegram Desktop разбирается на
MTProto-пакеты и уходит маршрутами по очереди — **релей Telegram
`wss://kws{dc}[-1].web.telegram.org/apiws`**, **фронты Cloudflare**
(`kws{dc}.<front>`, 20 доменов), **воркеры-туннели**, и лишь затем прямой TCP.
Клиенту не уходит ни байта, пока маршрут не ответит — Telegram не видит сбоев
и не «отключает прокси». Медиа-ключи, не найденные на одном кластере DC
(-404), скрываются и переносятся на другой. Трей, автозапуск, журнал,
тёмная тема и тёмная шапка окна (DWM).

## 🖼 Скриншоты

| Остановлен | Работает · SOCKS5 |
| --- | --- |
| ![Остановлен](screenshots/01-dashboard.png?v=2) | ![Работает](screenshots/05-running-socks5.png?v=2) |

| Запуск | Режим MTProxy |
| --- | --- |
| ![Запуск](screenshots/03-starting.png?v=2) | ![MTProxy](screenshots/02-mode-mtproxy.png?v=2) |

| Журнал | MTProxy: движок запущен |
| --- | --- |
| ![Журнал](screenshots/07-log-window.png?v=2) | ![MTProxy запущен](screenshots/08-mtproxy-result.png?v=2) |

## ✨ Возможности

- **🔌 Два режима, один движок** —
  **SOCKS5 (рекомендуется)**: Telegram подключается deep-линком `tg://socks`,
  поток разбирается на MTProto-пакеты и ведётся маршрутами оригинала;
  **MTProxy (продвинутый)**: тот же движок, но Telegram подключается как к
  MTProto-прокси (`tg://proxy`, dd-секрет) — пригодится, если SOCKS5-режим
  не подхватился.
- **🌐 Маршруты как в оригинале** — релеи всех пяти DC (входные IP зашиты,
  у DC2/DC4 их два; живые запоминаются, мёртвые подавляются), 20 фронтов
  Cloudflare (подключение по IP, без DNS; несут DC1–DC5 и CDN-DC203),
  3 воркера-туннеля (вступают, если фронты исчерпали лимит), внешний SOCKS5
  и прямой TCP с паузами после отказов (2→4→8→16→30 мин). Гонка «релей против
  фронта» (Happy Eyeballs, 500 мс) — рабочий релей не даёт фронту даже
  открываться.
- **🩺 Журнал и диагностика** — кнопка «журнал» внизу окна: каждая попытка
  маршрута с причиной отказа (`route=WSS …`, `route=Cloudflare …`,
  `route=TCP …`), проверка релеев всех DC после запуска («подмена работает
  для DC2, DC4…»). Одна кнопка «Скопировать всё» — чтобы отправить лог
  разработчику. Файл: `%APPDATA%\Telegate\telegate.log`.
- **🟢 Одно окно** — статус («Остановлен» / «Работает на 127.0.0.1:1353»),
  кнопки «Запустить/Остановить» и «Открыть/Копировать», переключатель режима,
  три галочки.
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

Windows: двойной клик по `run_telegate.bat`.

## 🩺 Если ничего не работает

1. Откройте **«журнал»** (внизу окна) → **«Скопировать всё»** — в буфере весь
   лог: какой маршрут брал каждое соединение и почему отказал.
2. В логе видно, какая дорога жива в вашей сети:
   - `route=WSS` — релей Telegram (`kws*.web.telegram.org`): основной путь,
     после запуска приложение проверяет релеи всех DC и пишет итог
     («подмена работает для DC2, DC4…»);
   - `route=Cloudflare` — фронты: несут DC, чьи релеи закрыты у провайдера
     (у релеев DC1/DC3/DC5 входные IP другие — они блокируются отдельно);
   - `route=Cloudflare Worker` — туннели через воркеры (суточный лимит);
   - `route=TCP` — прямой канал, сетям с блокировкой обычно недоступен.
3. «релеи DC2 отвечают -404» — Telegram режет MTProto с вашего IP (бывает на
   VPN/датацентровых адресах): движок скрывает -404 медиа-ключей и переводит
   соединения на другой кластер DC, но часть медиа может не грузиться.
4. Если у вас работает обходчик DPI (zapret2/winws) — он прикроет то, что не
   дотянули маршруты WSS: их можно включать одновременно.

## 🔨 Сборка exe вручную

```
build_exe.bat
```

(одна команда PyInstaller; результат — `dist\TeleGate.exe`)

## 📁 Структура

```
telegate/
├── app.py                  # интерфейс (tkinter, тёмный минимализм, трей)
├── tgproxy_core.py         # драйвер: SOCKS5/MTProxy-вход, диагностика, ссылки tg://
├── tgws/                   # движок — перенос telegram_proxy из zapretgui (MIT)
├── app_icon.ico            # иконка (окно + трей)
├── run_telegate.bat        # запуск без сборки
├── build_exe.bat           # сборка exe
├── requirements.txt        # pycryptodome, pystray, Pillow
├── screenshots/            # скриншоты
├── docs/index.html         # лендинг (GitHub Pages)
└── .github/workflows/      # CI: сборка exe по тегу v*
```

## 🧪 Как проверено ядро

- Сквозной E2E на мок-релеях: движок разбирает инициализацию клиента,
  пересобирает заголовок abridged («заголовок + первый пакет одним кадром»),
  мок-датацентр отвечает req_pq → ResPQ — обмен доходит и расшифровывается
  в обоих режимах (SOCKS5-вход, MTProxy-вход с dd-секретом).
- SOCKS5-режим: HTTP 200 от web.telegram.org через локальный прокси.
- Поведение маршрутов, заголовков и фрейминга сверено с zapretgui
  (`jni/tgnet/wss/WssSocket.cpp` из ZaStoGram и `connection_tcp.cpp` из
  tdesktop — как в комментариях оригинала).

## 🙏 Источники и благодарности

- [zapretgui](https://git.zapret.moe/zapretdiscordyoutube/zapretgui)
  (MIT © 2025-2026 censorliber) — движок `tgws/` перенесён из него почти
  без изменений; ссылки на оригинал (`ZaStoGram`, `tdesktop`) сохранены
  в комментариях модулей.
- [Wiki zapret.moe — раздел MTProto](https://rzezohmtuo.zapret.moe/Zapret/mtproto/00-overview) —
  фактура и подсказки по цензуре.
- [9seconds/mtg](https://github.com/9seconds/mtg) — если нужен свой MTProxy.

## ⚠️ Дисклеймер

Инструмент предназначен для доступа к Telegram в сетях с его ограничениями.
Используйте ответственно и в рамках закона вашей страны.

## 📄 Лицензия

MIT — см. [LICENSE](LICENSE).

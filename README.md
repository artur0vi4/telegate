# ⚡ TELEGATE — MTProxy control для Telegram

![Python](https://img.shields.io/badge/python-3.8%2B-2aabee?logo=python&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-22d3ee)
![Platform](https://img.shields.io/badge/platform-Windows%2010%2B-0b0f14?logo=windows&logoColor=white)
![Deps](https://img.shields.io/badge/dependencies-none-3fb950)

**TELEGATE** — форк-выжимка из экосистемы
[Zapret / zapretgui](https://rzezohmtuo.zapret.moe/Zapret/home): оставлен
**только кусок про телеграм-прокси** — свой MTProxy-сервер, — а интерфейс,
генераторы и гайд написаны с нуля в тёмном техно-стиле. Никакого обхода DPI
для YouTube/Discord — чистый MTProto.

## 🖼 Скриншоты

| Дашборд | Мой сервер |
| --- | --- |
| ![Дашборд](screenshots/01-dashboard.png) | ![Мой сервер](screenshots/02-server.png) |

| Секреты | Ссылки |
| --- | --- |
| ![Секреты](screenshots/03-secrets.png) | ![Ссылки](screenshots/04-links.png) |

## ✨ Возможности

- **🖥 «Мой сервер»** — генераторы установки под 5 реализаций:
  `mtg v2` (Docker — дословно по гайду wiki: `generate-secret --hex`,
  `config.toml` с anti-replay и blocklist, `docker run -p 443:3128`,
  `mtg access`), mtg через systemd, `mtprotoproxy` (Python),
  `mtproto_proxy` (Erlang), `telemt` (Rust, per-user ключи и REST API).
- **🔐 «Секреты»** — генератор 16-байтного секрета и готовая строка
  `secret = "ee…"` для config.toml (префикс `ee` = FakeTLS, домен вшит в
  секрет).
- **🔗 «Ссылки»** — `tg://proxy?…` и `https://t.me/proxy?…` обновляются на
  лету, кнопка «Открыть в Telegram», инструкции подключения для
  Desktop / Android / iOS. Переменные общие между вкладками.
- **📖 «Гайд 00–12»** — конспект wiki zapret.moe: протокол и FakeTLS,
  5 реализаций, цензура и ТСПУ, практики эксплуатации, боты, server setup,
  клиенты. Кнопка «Полная версия в вики» на каждом разделе.
- **📡 «Дашборд»** — зачем MTProxy, как работает (релей зашифрованного
  MTProto, маскировка под TLS), честные ограничения (только Telegram,
  звонки — не через MTProxy).

## 🚀 Быстрый старт

**Вариант 1 — готовый exe** (GitHub Actions собирает его автоматически):

1. Откройте **Actions → Build Windows exe → Run workflow** (или запушьте
   тег `v1.0.0` — артефакт прилетит в Releases).
2. Скачайте `TeleGate.exe` и запустите — установка не требуется.

**Вариант 2 — из исходников:**

```
git clone <этот репозиторий> telegate
cd telegate
python app.py        # Python 3.8+, зависимостей нет
```

Windows: можно просто двойной клик по `run_telegate.bat`.

## 🔨 Сборка exe вручную

```
build_exe.bat
```

(одна команда PyInstaller; результат — `dist\TeleGate.exe`)

## 📁 Структура

```
telegate/
├── app.py                  # всё приложение (один файл, stdlib only)
├── app_icon.ico            # иконка
├── run_telegate.bat        # запуск без сборки
├── build_exe.bat           # сборка exe
├── requirements.txt        # пусто — зависимостей нет
├── screenshots/            # скриншоты вкладок
├── docs/index.html         # лендинг (GitHub Pages)
└── .github/workflows/      # CI: сборка exe по тегу v*
```

## 🧭 Идея «путь за 4 шага»

1. Домен FakeTLS (лучше из того же ASN, что и VPS).
2. Сервер: mtg v2 в Docker (вкладка «Мой сервер» собирает скрипт).
3. Ссылка `tg://proxy?…` (вкладка «Ссылки»).
4. Тап в Telegram у клиента.

> Готовая ссылка также печатается на сервере:
> `docker exec mtg-proxy /mtg access /config.toml`

## 🙏 Источники и благодарности

- [Wiki zapret.moe — раздел MTProto 00–11](https://rzezohmtuo.zapret.moe/Zapret/mtproto/00-overview) — фактура гайда (конспект, полные версии по ссылкам внутри приложения).
- [zapretgui](https://eiigrmmmtv.zapret.moe/zapretdiscordyoutube/zapretgui) — исходный GUI-проект экосистемы.
- [9seconds/mtg](https://github.com/9seconds/mtg), [telemt/telemt](https://github.com/telemt/telemt), [alexbers/mtprotoproxy](https://github.com/alexbers/mtprotoproxy), [seriyps/mtproto_proxy](https://github.com/seriyps/mtproto_proxy) — сами MTProxy-реализации.

## ⚠️ Дисклеймер

Инструмент предназначен для администрирования **собственного**
MTProxy-сервера и доступа к Telegram. Используйте ответственно и в рамках
закона вашей страны. Авторы форка не отвечают за misuse.

## 📄 Лицензия

MIT — см. [LICENSE](LICENSE).

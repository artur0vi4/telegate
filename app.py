#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
TELEGATE 1.3 — минимальный локальный прокси-клиент для Telegram.

Как в «оригинале» (TgWsProxy): выбрал режим (SOCKS5 / MTProxy) →
«Запустить» → «Открыть в Telegram». Главное в 1.3 — подмена соединений
к дата-центрам на веб-релеи Telegram (wss://kws{dc}.web.telegram.org):
для сети это обычный HTTPS, работает даже при блокировке Telegram по IP.
Дальше по цепочке — публичные MTProxy (FakeTLS/CDN первыми) и прямой
канал. DNS через DoH, трей, автозапуск. Ядро — tgproxy_core.py.
"""

import json
import os
import queue
import sys
import threading
import time
import webbrowser

import tkinter as tk
import tkinter.font as tkfont

import tgproxy_core as core

APP_NAME = "TELEGATE"
APP_VERSION = "1.3.0"
DEFAULT_PORT = 1353
IS_WINDOWS = (sys.platform == "win32")

CONFIG_DIR = (os.path.join(os.environ.get("APPDATA"), APP_NAME)
              if os.environ.get("APPDATA")
              else os.path.join(os.path.expanduser("~"), "." + APP_NAME.lower()))
CONFIG_PATH = os.path.join(CONFIG_DIR, "config.json")
LOG_PATH = os.path.join(CONFIG_DIR, "telegate.log")

# ---------------------------------------------------------------------------
# Тема (в духе оригинального клиента: тёмно-серые карточки, циан, зелёный LED)
# ---------------------------------------------------------------------------
C_BG = "#17181c"        # фон окна
C_CARD = "#1e2126"      # карточки
C_FIELD = "#262a31"     # нажимаемые элементы
C_FIELD2 = "#2e333b"    # hover
C_BORDER = "#2b2f36"
C_TEXT = "#e9ebee"
C_DIM = "#9aa1a9"
C_FAINT = "#6b7078"
C_CYAN = "#25c1ea"      # акцент «Открыть»
C_CYAN_BG = "#1b93b4"
C_GREEN = "#3fb950"
C_YELLOW = "#d29922"
C_GREY = "#565d66"

FONT_STACK = ["Segoe UI", "SF Pro Text", "Noto Sans", "DejaVu Sans"]


def _has_cyrillic(fam):
    """Фактическая проверка: рисует ли шрифт кириллицу (у шрифтов без
    нужных глифов все «недостающие» символы имеют одинаковую ширину)."""
    try:
        f = tkfont.Font(family=fam, size=12)
        return (f.measure("Ш") != f.measure("Ж")
                or f.measure("ы") != f.measure("и"))
    except Exception:
        return False


def pick_font():
    try:
        have = {f.lower(): f for f in tkfont.families()}
        for name in FONT_STACK:
            if name.lower() in have and _has_cyrillic(have[name.lower()]):
                return have[name.lower()]
        # X core fonts: семейства могут не попадать в families(),
        # но отрисовываться по имени — проверяем фактический рендер
        for name in FONT_STACK:
            if _has_cyrillic(name):
                return name
        for fam in sorted(have.values()):
            if _has_cyrillic(fam):
                return fam
    except Exception:
        pass
    return "TkDefaultFont"


# ---------------------------------------------------------------------------
# Конфиг
# ---------------------------------------------------------------------------

class Config:
    def __init__(self):
        self.mode = "socks5"          # socks5 | mtproxy
        self.autoconnect = True       # открыть ссылку в Telegram после запуска
        self.autostart = False        # запуск при входе в Windows
        self.mintray = True           # сворачивать в трей вместо выхода
        self.secret = "dd" + os.urandom(16).hex()
        self.load()

    def load(self):
        try:
            with open(CONFIG_PATH, "r", encoding="utf-8") as f:
                data = json.load(f)
            self.mode = data.get("mode", self.mode)
            if self.mode not in ("socks5", "mtproxy"):
                self.mode = "socks5"
            self.autoconnect = bool(data.get("autoconnect", self.autoconnect))
            self.autostart = bool(data.get("autostart", self.autostart))
            self.mintray = bool(data.get("mintray", self.mintray))
            s = data.get("secret", self.secret)
            if isinstance(s, str) and len(s) == 34 and s[:2].lower() == "dd":
                self.secret = s
        except Exception:
            pass

    def save(self):
        try:
            os.makedirs(CONFIG_DIR, exist_ok=True)
            with open(CONFIG_PATH, "w", encoding="utf-8") as f:
                json.dump({
                    "mode": self.mode,
                    "autoconnect": self.autoconnect,
                    "autostart": self.autostart,
                    "mintray": self.mintray,
                    "secret": self.secret,
                }, f, ensure_ascii=False, indent=1)
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Автозапуск с Windows (HKCU\...\Run)
# ---------------------------------------------------------------------------

def set_autostart(enable):
    if not IS_WINDOWS:
        return False
    try:
        import winreg
        key = winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            0, winreg.KEY_SET_VALUE)
        if enable:
            exe = sys.executable
            args = ('"%s"' % exe if exe.lower().endswith(".exe") else
                    '"%s" "%s"' % (exe, os.path.abspath(__file__)))
            winreg.SetValueEx(key, APP_NAME, 0, winreg.REG_SZ, args)
        else:
            try:
                winreg.DeleteValue(key, APP_NAME)
            except FileNotFoundError:
                pass
        winreg.CloseKey(key)
        return True
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Виджеты
# ---------------------------------------------------------------------------

class Toggle(tk.Canvas):
    """Пилюля-переключатель (44×22)."""

    def __init__(self, master, command=None, initial=False):
        super().__init__(master, width=44, height=22, bg=master["bg"],
                         highlightthickness=0, cursor="hand2")
        self.on = initial
        self.command = command
        self.bind("<Button-1>", self._click)
        self._draw()

    def _click(self, _e=None):
        self.on = not self.on
        self._draw()
        if self.command:
            self.command(self.on)

    def set(self, value):
        self.on = bool(value)
        self._draw()

    def _draw(self):
        self.delete("all")
        body = C_CYAN if self.on else C_GREY
        self.create_oval(2, 2, 24, 22, fill=body, outline="")
        self.create_oval(20, 2, 42, 22, fill=body, outline="")
        self.create_rectangle(13, 2, 31, 22, fill=body, outline="")
        cx = 31 if self.on else 13
        self.create_oval(cx - 8, 4, cx + 8, 20, fill="#ffffff", outline="")


class SegButton(tk.Label):
    """Сегмент режимного переключателя."""

    def __init__(self, master, group, title, sub, key):
        super().__init__(master, text=title, bg=C_FIELD, fg=C_DIM,
                         font=(group.font, 10), padx=14, pady=9,
                         cursor="hand2")
        self.group = group
        self.key = key
        self.bind("<Button-1>", lambda _e: group.select(key))

    def set_state(self, selected):
        self.configure(bg=(C_CYAN_BG if selected else C_FIELD),
                       fg=("#06222c" if selected else C_DIM),
                       font=(self.group.font, 10, "bold" if selected else "normal"))


class SegGroup(tk.Frame):
    def __init__(self, master, font, on_change):
        super().__init__(master, bg=C_CARD)
        self.font = font
        self.on_change = on_change
        self.value = None
        self.buttons = {}
        for i, (key, title) in enumerate(
                [("socks5", "SOCKS5  (рекомендуется)"),
                 ("mtproxy", "MTProxy  (продвинутый)")]):
            btn = tk.Label(self, text=title, bg=C_FIELD, fg=C_DIM,
                           font=(font, 10), padx=16, pady=9, cursor="hand2")
            btn.grid(row=0, column=i, padx=(0 if i == 0 else 8, 0),
                     sticky="nsew")
            btn.bind("<Button-1>", lambda _e, k=key: self.select(k))
            self.buttons[key] = btn
        self.columnconfigure(0, weight=1)
        self.columnconfigure(1, weight=1)

    def select(self, key, silent=False):
        self.value = key
        for k, b in self.buttons.items():
            sel = (k == key)
            b.configure(bg=(C_CYAN_BG if sel else C_FIELD),
                        fg=("#06222c" if sel else C_DIM))
            b.configure(font=(self.font, 10, "bold" if sel else "normal"))
        if not silent and self.on_change:
            self.on_change(key)


class BigButton(tk.Label):
    def __init__(self, master, text, bg, fg, font, command, pad=(18, 10)):
        super().__init__(master, text=text, bg=bg, fg=fg, font=(font, 10, "bold"),
                         padx=pad[0], pady=pad[1], cursor="hand2")
        self._bg = bg
        self._bg_hover = C_FIELD2
        self.command = command
        self.bind("<Enter>", lambda _e: self.configure(bg=self._bg_hover))
        self.bind("<Leave>", lambda _e: self.configure(bg=self._bg))
        self.bind("<Button-1>", lambda _e: command())


def led(canvas, color):
    canvas.delete("all")
    canvas.create_oval(4, 4, 16, 16, fill=color, outline="")
    canvas.create_oval(6, 6, 14, 14, fill=color, outline="")
    canvas.create_oval(9, 9, 11, 11, fill="#ffffff", outline="", stipple="gray50")


# ---------------------------------------------------------------------------
# Движок: локальный прокси + автоподбор
# ---------------------------------------------------------------------------

class Engine:
    """Управляет tgproxy_core и пишет события в очередь для GUI."""

    def __init__(self, ui_queue):
        self.ui_queue = ui_queue
        self.state = "stopped"          # stopped | starting | running
        self.mode = "socks5"
        self.port = None
        self.server = None
        self.link = ""
        self.secret = None
        self.server_name = ""
        self.server_ping = None
        self.dc_ok = None               # прямой доступ к Telegram (диагностика)
        self.wss_info = None            # итог probe_wss_relays
        self._gen = 0                   # номер сессии запуска
        self._scan_cancel = threading.Event()

    def _post(self, **kw):
        self.ui_queue.put(kw)

    def _log(self, text):
        """Только в журнал (не мелькает в статусе)."""
        core.LOG.write(text)

    def _notify(self, text):
        """В журнал и в статус-строку."""
        core.LOG.write(text)
        self._post(ev="note", text=text)

    def status(self):
        return self.state, self.mode, self.port, self.link

    def _diag_dc(self):
        """Пишет в журнал, отвечает ли Telegram напрямую (без прокси),
        и запоминает результат для итоговых подсказок."""
        try:
            ping, why = core.probe_dc_direct(timeout=6)
            self.dc_ok = (ping is not None)
            if self.dc_ok:
                self._log("Диагностика: прямой MTProto к Telegram-DC — "
                          "работает (%d мс)" % ping)
            else:
                self._log("Диагностика: прямой MTProto к Telegram-DC — "
                          "НЕ РАБОТАЕТ (%s). Прямой путь закрыт сетью — "
                          "будет работать подмена DC -> WSS-релей "
                          "(SOCKS5-режим) или публичные MTProxy." % why)
        except Exception as e:  # noqa: BLE001
            self.dc_ok = None
            self._log("Диагностика DC не удалась: %r" % e)

    def start(self, mode, secret):
        self.stop()
        self.mode = mode
        self.secret = secret
        self._gen += 1
        self._scan_cancel = threading.Event()
        gen = self._gen
        self.state = "starting"
        self.port = core.free_port("127.0.0.1", DEFAULT_PORT)
        self._log("=== запуск: режим %s, порт %s ===" % (mode, self.port))
        self._post(ev="status", state="starting", mode=mode)
        if mode == "socks5":
            threading.Thread(target=self._run_socks5, args=(gen,),
                             daemon=True, name="telegate-start").start()
        else:
            threading.Thread(target=self._run_mtproxy, args=(gen,),
                             daemon=True, name="telegate-start").start()
        threading.Thread(target=self._diag_dc, daemon=True,
                         name="telegate-diag").start()

    def stop(self):
        self._gen += 1
        self._scan_cancel.set()         # устаревшие сканы прекращаются
        if self.server:
            try:
                self.server.stop()
            except Exception:  # noqa: BLE001
                pass
            self.server = None
        if self.state != "stopped":
            self.state = "stopped"
            self._post(ev="status", state="stopped")

    # ---- SOCKS5 -----------------------------------------------------------

    def _run_socks5(self, gen):
        try:
            dns = core.DnsResolver(log=self._log)
            srv = core.Socks5Server("127.0.0.1", self.port,
                                    log=self._log, dns=dns)
            srv.start()
        except OSError as e:
            if gen == self._gen:
                self._post(ev="error", text="Не удалось занять порт %s: %s"
                           % (self.port, e))
            return
        if gen != self._gen:
            srv.stop()
            return
        self.server = srv
        self.link = core.tg_socks_link("127.0.0.1", self.port)
        self.server_name = "подмена DC -> WSS-релей + DoH"
        self.server_ping = None
        self.state = "running"
        self._post(ev="running", port=self.port, link=self.link,
                   name=self.server_name, ping=None)
        threading.Thread(target=self._probe_wss, args=(gen,),
                         daemon=True, name="telegate-wssprobe").start()

    def _probe_wss(self, gen):
        """Проверка веб-релеев: доступна ли подмена DC в этой сети."""
        res = core.probe_wss_relays(dcs=(1, 2, 3, 4, 5), log=self._log)
        if gen != self._gen:
            return
        self.wss_info = res
        good, blocked, dead = [], [], []
        for dc, (st, _ip, _ms) in res.items():
            if st == "ok":
                good.append(dc)
            elif st == "mtproto-blocked":
                blocked.append(dc)
            elif st == "fail":
                dead.append(dc)
        parts = []
        if good:
            parts.append("подмена работает для DC%s"
                         % ", ".join(str(d) for d in good))
        if blocked:
            parts.append("релеи DC%s отвечают -404 (Telegram режет MTProto "
                         "с этого IP)" % ", ".join(str(d) for d in blocked))
        if dead:
            parts.append("релеи DC%s недоступны" % ", ".join(str(d) for d in dead))
        if parts:
            self._notify("WSS: " + "; ".join(parts))

    # ---- MTProxy ----------------------------------------------------------

    def _run_mtproxy(self, gen):
        log = self._log
        notify = self._notify
        cancel = self._scan_cancel

        def progress(d, t):
            if d == 1 or d == t or d % 25 == 0:
                self._log("Проверяю серверы: %d из %d…" % (d, t))

        notify("Проверяю серверы из встроенного набора…")
        alive = core.pick_best_proxies(
            [core.Upstream(p.host, p.port, p.secret)
             for p in core.BUNDLED_FALLBACK],
            top=6, workers=12, timeout=8, log=log, progress=progress,
            retries=2, cancel=cancel)
        if gen != self._gen or cancel.is_set():
            return
        if not alive:
            notify("Ищу серверы в открытых списках…")
            cands = core.fetch_public_proxies(timeout=8, log=log)
            if gen != self._gen or cancel.is_set():
                return
            if cands:
                notify("Проверяю найденные серверы: %d шт…" % len(cands))
                alive = core.pick_best_proxies(
                    cands, top=6, workers=48, timeout=8, log=log,
                    progress=progress, retries=2, cancel=cancel)
            else:
                log("Ни один источник списков не ответил "
                    "(GitHub может быть заблокирован в вашей сети).")
        if gen != self._gen or cancel.is_set():
            return

        # Сервер поднимаем всегда: главный путь теперь — веб-релей
        # (подмена DC), публичные MTProxy — запасные апстримы.
        try:
            srv = core.MTProtoChainServer("127.0.0.1", self.port,
                                          self.secret, alive, log=log)
            srv.start()
        except OSError as e:
            self._post(ev="error", text="Не удалось занять порт %s: %s"
                       % (self.port, e))
            return
        self.server = srv
        self.link = core.tg_proxy_link("127.0.0.1", self.port, self.secret)
        if alive:
            self.server_name = "%s:%d" % (alive[0].host, alive[0].port)
            self.server_ping = alive[0].ping
        else:
            self.server_name = "веб-релей (подмена DC), MTProxy не найдены"
            self.server_ping = None
        self.state = "running"
        self._post(ev="running", port=self.port, link=self.link,
                   name=self.server_name, ping=self.server_ping)
        if not alive:
            self._notify("Живых MTProxy не нашлось — работает путь "
                         "подмены DC через веб-релей")
        threading.Thread(target=self._probe_wss, args=(gen,),
                         daemon=True, name="telegate-wssprobe").start()

        # фоновое обновление списка: если найдём быстрее — подменим апстримы
        try:
            cands = core.fetch_public_proxies(timeout=8, log=log)
            if gen != self._gen or cancel.is_set():
                return
            if cands:
                better = core.pick_best_proxies(
                    cands, top=6, workers=24, timeout=8, log=log,
                    progress=lambda d, t: log(
                        "Обновляю список серверов: %d из %d…" % (d, t))
                    if (d == 1 or d == t or d % 25 == 0) else None,
                    retries=1, cancel=cancel)
            else:
                better = []
            if gen == self._gen and self.server and better:
                cur = self.server.upstreams[0].ping if self.server.upstreams else None
                if cur is None or better[0].ping < cur:
                    self.server.upstreams = better
                    self.server_name = "%s:%d" % (better[0].host, better[0].port)
                    self.server_ping = better[0].ping
                    self._post(ev="running", port=self.port, link=self.link,
                               name=self.server_name, ping=self.server_ping,
                               note="Найден более быстрый сервер")
        except Exception as e:  # noqa: BLE001
            log("Обновление списка не удалось: %r" % e)


# ---------------------------------------------------------------------------
# Windows: DPI + тёмная шапка окна (DWM)
# ---------------------------------------------------------------------------

def setup_windows_visuals(root):
    if not IS_WINDOWS:
        return
    try:
        import ctypes
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass

        def apply_dark():
            try:
                hwnd = ctypes.windll.user32.GetParent(root.winfo_id())
                for attr in (20, 19):   # DWMWA_USE_IMMERSIVE_DARK_MODE
                    val = ctypes.c_int(1)
                    if ctypes.windll.dwmapi.DwmSetWindowAttribute(
                            hwnd, attr, ctypes.byref(val), 4) == 0:
                        break
            except Exception:
                pass
        root.after(200, apply_dark)
        root.after(900, apply_dark)
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Иконка для трея (Pillow; если файла нет — рисуем сами)
# ---------------------------------------------------------------------------

def tray_image():
    try:
        from PIL import Image, ImageDraw
    except ImportError:
        return None
    candidates = []
    if getattr(sys, "frozen", False):
        candidates.append(os.path.join(os.path.dirname(sys.executable),
                                       "app_icon.ico"))
        candidates.append(os.path.join(getattr(sys, "_MEIPASS", ""), "app_icon.ico"))
    candidates.append(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                   "app_icon.ico"))
    for path in candidates:
        try:
            img = Image.open(path).convert("RGBA")
            return img.resize((64, 64), Image.LANCZOS)
        except Exception:
            continue
    # рисуем: тёмная плашка + циановый «самолётик»
    img = Image.new("RGBA", (64, 64), (23, 24, 28, 255))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle([2, 2, 62, 62], radius=14, fill=(37, 193, 234, 255))
    d.polygon([(16, 34), (50, 20), (38, 48), (31, 40), (26, 45), (26, 36)],
              fill=(6, 34, 44, 255))
    return img


# ---------------------------------------------------------------------------
# Приложение
# ---------------------------------------------------------------------------

class App:
    def __init__(self, root):
        self.root = root
        self.font = pick_font()
        self.cfg = Config()
        self.ui_queue = queue.Queue()
        self.engine = Engine(self.ui_queue)
        self.tray = None
        self.tray_notified = False
        self.log_win = None

        self._init_logging()

        root.title("%s %s" % (APP_NAME, APP_VERSION))
        root.configure(bg=C_BG)
        root.geometry("640x600")
        root.minsize(560, 560)
        root.protocol("WM_DELETE_WINDOW", self.on_close)

        self._build_ui()
        setup_windows_visuals(root)
        root.after(400, self._init_tray)
        root.after(80, self._poll)
        # применяем сохранённый режим/переключатели
        self.seg.select(self.cfg.mode, silent=True)
        self._apply_mode_desc()
        self.tg_auto.set(self.cfg.autoconnect)
        self.tg_autostart.set(self.cfg.autostart and IS_WINDOWS)
        self.tg_mintray.set(self.cfg.mintray)

    def _init_logging(self):
        """Журнал: файл рядом с настройками + буфер для окна «Лог»."""
        core.init_log(LOG_PATH)
        core.LOG.write("=== TELEGATE %s: запуск ===" % APP_VERSION)
        core.LOG.write("python %s, платформа %s, exe: %s"
                       % (sys.version.split()[0], sys.platform, sys.executable))
        core.LOG.write("настройки: %s" % CONFIG_PATH)
        core.LOG.write("шифрование MTProto: %s"
                       % ("pycryptodome — ОК" if core.HAVE_CRYPTO
                          else "pycryptodome НЕ НАЙДЕН — режим MTProxy не заработает!"))
        warn = core.system_proxy_warning()
        if warn:
            core.LOG.write("ВНИМАНИЕ: в системе %s. TELEGATE его игнорирует, "
                           "но Telegram может использовать свой." % warn)

    # ---- построение интерфейса -------------------------------------------

    def _card(self, parent, pad=(14, 12)):
        f = tk.Frame(parent, bg=C_CARD, highlightbackground=C_BORDER,
                     highlightthickness=1)
        return f

    def _build_ui(self):
        f = self.font
        root = self.root

        header = tk.Frame(root, bg=C_BG)
        header.pack(fill="x", padx=18, pady=(14, 8))
        tk.Label(header, text=APP_NAME, bg=C_BG, fg=C_TEXT,
                 font=(f, 13, "bold")).pack(side="left")
        tk.Label(header, text="локальный прокси для Telegram", bg=C_BG,
                 fg=C_FAINT, font=(f, 9)).pack(side="left", padx=10, pady=2)
        tk.Label(header, text="v%s" % APP_VERSION, bg=C_BG, fg=C_FAINT,
                 font=(f, 9)).pack(side="right")

        # --- карточка статуса + подключение
        card = self._card(root)
        card.pack(fill="x", padx=18, pady=(0, 10))

        row1 = tk.Frame(card, bg=C_CARD)
        row1.pack(fill="x", padx=14, pady=(12, 4))
        self.led = tk.Canvas(row1, width=20, height=20, bg=C_CARD,
                             highlightthickness=0)
        self.led.pack(side="left")
        led(self.led, C_GREY)
        self.status_title = tk.Label(row1, text="Остановлен", bg=C_CARD,
                                     fg=C_TEXT, font=(f, 13, "bold"))
        self.status_title.pack(side="left", padx=10)
        self.btn_main = BigButton(row1, "Запустить", "#238636", "#0b1c10", f,
                                  self.toggle_engine, pad=(20, 9))
        self.btn_main.pack(side="right")

        self.status_sub = tk.Label(card, text="Выберите режим и нажмите "
                                   "«Запустить» — остальное сделается само",
                                   bg=C_CARD, fg=C_DIM, font=(f, 9),
                                   anchor="w")
        self.status_sub.pack(fill="x", padx=14, pady=(0, 8))

        sep = tk.Frame(card, bg=C_BORDER, height=1)
        sep.pack(fill="x", padx=14, pady=(0, 10))

        row2 = tk.Frame(card, bg=C_CARD)
        row2.pack(fill="x", padx=14, pady=(0, 12))
        left = tk.Frame(row2, bg=C_CARD)
        left.pack(side="left")
        tk.Label(left, text="Подключить Telegram", bg=C_CARD, fg=C_TEXT,
                 font=(f, 10, "bold")).pack(anchor="w")
        tk.Label(left, text="откроет Telegram и подставит этот прокси",
                 bg=C_CARD, fg=C_DIM, font=(f, 9)).pack(anchor="w")
        right = tk.Frame(row2, bg=C_CARD)
        right.pack(side="right")
        self.btn_open = BigButton(right, "✈  Открыть", C_CYAN,
                                  "#06222c", f, self.open_tg, pad=(14, 8))
        self.btn_open.pack(side="left")
        self.btn_copy = BigButton(right, "⧉  Копировать", C_FIELD,
                                  C_TEXT, f, self.copy_link, pad=(14, 8))
        self.btn_copy.pack(side="left", padx=(8, 0))
        self._set_connected(False)

        # --- режим прокси
        card2 = self._card(root)
        card2.pack(fill="x", padx=18, pady=(0, 10))
        tk.Label(card2, text="Режим прокси", bg=C_CARD, fg=C_TEXT,
                 font=(f, 10, "bold")).pack(anchor="w", padx=14, pady=(12, 6))
        self.seg = SegGroup(card2, f, self.on_mode_change)
        self.seg.pack(fill="x", padx=14)
        self.mode_desc = tk.Label(card2, text="", bg=C_CARD, fg=C_DIM,
                                  font=(f, 9), anchor="w", justify="left",
                                  wraplength=560)
        self.mode_desc.pack(fill="x", padx=14, pady=(8, 12))

        # --- переключатели
        card3 = self._card(root)
        card3.pack(fill="x", padx=18, pady=(0, 10))
        self._toggle_row(card3, "Авто-подключение Telegram",
                         "открыть ссылку в Telegram при запуске прокси",
                         "tg_auto", self.cfg.autoconnect, self.on_autoconnect)
        self._toggle_row(card3, "Запуск при входе в Windows",
                         "добавит TELEGATE в автозагрузку (текущий пользователь)",
                         "tg_autostart", self.cfg.autostart, self.on_autostart)
        self._toggle_row(card3, "Сворачивать в трей",
                         "закрытие окна оставляет прокси работать в трее",
                         "tg_mintray", self.cfg.mintray, self.on_mintray)

        # --- строка событий + кнопка журнала
        foot = tk.Frame(root, bg=C_BG)
        foot.pack(fill="x", side="bottom", padx=20, pady=(0, 10))
        self.note = tk.Label(foot, text="готово", bg=C_BG, fg=C_FAINT,
                             font=(f, 8), anchor="w")
        self.note.pack(side="left", fill="x", expand=True)
        btn_log = tk.Label(foot, text="журнал", bg=C_BG, fg=C_CYAN,
                           font=(f, 8, "underline"), cursor="hand2")
        btn_log.pack(side="right")
        btn_log.bind("<Button-1>", lambda _e: self.show_log())

    def _toggle_row(self, parent, title, sub, attr, initial, cb):
        f = self.font
        row = tk.Frame(parent, bg=C_CARD)
        row.pack(fill="x", padx=14, pady=6)
        left = tk.Frame(row, bg=C_CARD)
        left.pack(side="left", fill="x", expand=True)
        tk.Label(left, text=title, bg=C_CARD, fg=C_TEXT,
                 font=(f, 10)).pack(anchor="w")
        tk.Label(left, text=sub, bg=C_CARD, fg=C_DIM,
                 font=(f, 8)).pack(anchor="w")
        tgl = Toggle(row, command=cb, initial=bool(initial))
        tgl.pack(side="right")
        setattr(self, attr, tgl)

    # ---- события интерфейса ----------------------------------------------

    def _set_connected(self, running):
        if running:
            self.btn_open.configure(bg=C_CYAN, fg="#06222c",
                                    cursor="hand2")
            self.btn_copy.configure(bg=C_FIELD, fg=C_TEXT, cursor="hand2")
        else:
            self.btn_open.configure(bg=C_FIELD, fg=C_FAINT, cursor="")
            self.btn_copy.configure(bg=C_FIELD, fg=C_FAINT, cursor="")

    def _apply_mode_desc(self):
        desc = {
            "socks5": "Рекомендуется. Соединения Telegram к дата-центрам подменяются "
                      "на веб-релеи Telegram (wss://kws*.web.telegram.org) — для "
                      "сети это обычный HTTPS к веб-версии, работает даже при "
                      "блокировке Telegram по IP. DNS через DoH. Если релей "
                      "недоступен — прямой канал.",
            "mtproxy": "Мост MTProto: сначала тот же веб-релей (подмена DC), затем "
                       "публичные MTProxy с настоящей проверкой MTProto-handshake. "
                       "FakeTLS/CDN-серверы (через Cloudflare) идут первыми — "
                       "выглядят для DPI как обычный HTTPS.",
        }
        self.mode_desc.configure(text=desc.get(self.seg.value, ""))

    def on_mode_change(self, key):
        self.cfg.mode = key
        self.cfg.save()
        self._apply_mode_desc()
        state, _mode, _p, _l = self.engine.status()
        if state != "stopped":
            self.engine.start(key, self.cfg.secret)

    def toggle_engine(self):
        state, _mode, _p, _l = self.engine.status()
        if state == "stopped":
            self.engine.start(self.cfg.mode, self.cfg.secret)
        else:
            self.engine.stop()

    def open_tg(self):
        _s, _m, _p, link = self.engine.status()
        if not link:
            return
        try:
            if IS_WINDOWS:
                os.startfile(link)  # noqa: S606
            else:
                webbrowser.open(link)
            self._note("Ссылка отправлена в Telegram")
        except Exception as e:
            self._note("Не удалось открыть ссылку: %s" % e)

    def copy_link(self):
        _s, _m, _p, link = self.engine.status()
        if not link:
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(link)
        self._note("Ссылка скопирована в буфер обмена")

    def on_autoconnect(self, value):
        self.cfg.autoconnect = value
        self.cfg.save()

    def on_autostart(self, value):
        if set_autostart(value):
            self.cfg.autostart = value
            self.cfg.save()
            self._note("Автозапуск %s" % ("включён" if value else "выключен"))
        else:
            self.tg_autostart.set(False)
            self._note("Автозапуск доступен только в Windows")

    def on_mintray(self, value):
        self.cfg.mintray = value
        self.cfg.save()

    def _note(self, text):
        self.note.configure(text=text[:110])

    # ---- журнал -------------------------------------------------------------

    def show_log(self):
        """Окно журнала: что происходило, кнопка «Скопировать» для отправки."""
        if self.log_win is not None and self.log_win.winfo_exists():
            self.log_win.lift()
            self._refresh_log()
            return
        win = tk.Toplevel(self.root)
        self.log_win = win
        win.title("TELEGATE — журнал")
        win.configure(bg=C_BG)
        win.geometry("780x540")
        win.transient(self.root)

        bar = tk.Frame(win, bg=C_BG)
        bar.pack(fill="x", padx=12, pady=(10, 6))
        tk.Label(bar, text="Файл журнала: %s" % core.LOG.path, bg=C_BG,
                 fg=C_FAINT, font=(self.font, 8), anchor="w").pack(
            side="left", fill="x", expand=True)
        BigButton(bar, "Скопировать всё", C_FIELD, C_TEXT, self.font,
                  self._copy_log, pad=(12, 6)).pack(side="right")
        BigButton(bar, "Обновить", C_FIELD, C_TEXT, self.font,
                  self._refresh_log, pad=(12, 6)).pack(side="right", padx=(0, 8))

        frame = tk.Frame(win, bg=C_BG)
        frame.pack(fill="both", expand=True, padx=12, pady=(0, 12))
        scroll = tk.Scrollbar(frame)
        scroll.pack(side="right", fill="y")
        self.log_text = tk.Text(frame, bg="#101216", fg=C_TEXT,
                                insertbackground=C_TEXT,
                                font=("Courier New", 9) if IS_WINDOWS
                                else ("DejaVu Sans Mono", 9),
                                wrap="word", state="disabled",
                                relief="flat", padx=10, pady=8,
                                yscrollcommand=scroll.set)
        self.log_text.pack(side="left", fill="both", expand=True)
        scroll.configure(command=self.log_text.yview)
        self._refresh_log()

    def _refresh_log(self):
        if not hasattr(self, "log_text"):
            return
        self.log_text.configure(state="normal")
        self.log_text.delete("1.0", "end")
        self.log_text.insert("1.0", core.LOG.text() or "(журнал пуст)")
        self.log_text.configure(state="disabled")
        self.log_text.see("end")

    def _copy_log(self):
        self.root.clipboard_clear()
        self.root.clipboard_append(core.LOG.text())
        self._note("Журнал скопирован — вставьте его в сообщение разработчику")

    # ---- события движка ----------------------------------------------------

    def _poll(self):
        try:
            while True:
                ev = self.ui_queue.get_nowait()
                kind = ev.get("ev")
                if kind == "running":
                    self._on_running(ev)
                elif kind == "status":
                    self._on_state(ev.get("state"))
                elif kind == "error":
                    self._on_error(ev.get("text", ""))
                elif kind == "note":
                    self._note(ev.get("text", ""))
        except queue.Empty:
            pass
        self.root.after(90, self._poll)

    def _on_state(self, state):
        if state == "starting":
            led(self.led, C_YELLOW)
            self.status_title.configure(text="Подготовка…")
            self.status_sub.configure(
                text="проверяю серверы и поднимаю локальный прокси")
            self.btn_main.configure(text="Остановить", bg=C_FIELD,
                                    fg=C_TEXT)
            self._set_connected(False)
        elif state == "stopped":
            led(self.led, C_GREY)
            self.status_title.configure(text="Остановлен")
            self.status_sub.configure(text="Выберите режим и нажмите "
                                           "«Запустить» — остальное сделается само")
            self.btn_main.configure(text="Запустить", bg="#238636", fg="#0b1c10")
            self._set_connected(False)

    def _on_running(self, ev):
        led(self.led, C_GREEN)
        self.status_title.configure(text="Работает на 127.0.0.1:%s" % ev["port"])
        ping = ev.get("ping")
        where = ev.get("name", "")
        if self.engine.mode == "mtproxy":
            sub = "MTProxy · сервер %s" % where
            if ping:
                sub += " (%d мс)" % ping
        else:
            sub = "SOCKS5 · %s" % where
        extra = ev.get("note")
        if extra:
            sub = "%s · %s" % (sub, extra)
        self.status_sub.configure(text=sub)
        self.btn_main.configure(text="Остановить", bg=C_FIELD, fg=C_TEXT)
        self._set_connected(True)
        self._note("Готово: подключите Telegram кнопкой выше")
        if self.cfg.autoconnect and ev.get("link"):
            self.open_tg()

    def _on_error(self, text):
        led(self.led, C_GREY)
        self.status_title.configure(text="Остановлен")
        self.status_sub.configure(text=text)
        self.btn_main.configure(text="Запустить", bg="#238636", fg="#0b1c10")
        self._set_connected(False)
        self._note(text)
        core.LOG.write("ОШИБКА: %s" % text)

    # ---- трей ---------------------------------------------------------------

    def _init_tray(self):
        try:
            import pystray
        except ImportError:
            self.tray = None
            return
        img = tray_image()
        if img is None:
            self.tray = None
            return

        menu = pystray.Menu(
            pystray.MenuItem("Показать окно", self._tray_show, default=True),
            pystray.MenuItem("Открыть в Telegram", self._tray_open),
            pystray.MenuItem("Запустить / Остановить", self._tray_toggle),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Выход", self._tray_quit),
        )
        self.tray = pystray.Icon(APP_NAME, img, APP_NAME, menu)
        threading.Thread(target=self.tray.run_detached, daemon=True).start()

    def _tray_show(self, _icon=None, _item=None):
        self.root.after(0, self._show_window)

    def _show_window(self):
        self.root.deiconify()
        self.root.lift()
        self.root.focus_force()

    def _tray_open(self, _icon=None, _item=None):
        self.root.after(0, self.open_tg)

    def _tray_toggle(self, _icon=None, _item=None):
        self.root.after(0, self.toggle_engine)

    def _tray_quit(self, _icon=None, _item=None):
        self.root.after(0, self.quit_app)

    def on_close(self):
        if self.tray and self.cfg.mintray:
            self.root.withdraw()
            if not self.tray_notified:
                try:
                    if self.tray.HAS_NOTIFICATION:
                        self.tray.notify(
                            "TELEGATE работает в трее",
                            "Прокси продолжает работать. Правый клик по значку — меню.")
                except Exception:
                    pass
                self.tray_notified = True
        else:
            self.quit_app()

    def quit_app(self):
        try:
            self.engine.stop()
        except Exception:
            pass
        if self.tray:
            try:
                self.tray.stop()
            except Exception:
                pass
        try:
            self.root.destroy()
        finally:
            os._exit(0)


def main():
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()

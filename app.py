#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
TELEGATE — MTProxy control для Telegram.

Свой MTProxy-шлюз: генераторы установки сервера (mtg v2 и не только),
генератор секретов FakeTLS, конструктор клиентских ссылок tg://proxy
и встроенный гайд по мотивам wiki zapret.moe (раздел MTProto 00–11).

Форк-выжимка из экосистемы Zapret (zapret.moe / zapretgui):
оставлен только блок «телеграм-прокси», интерфейс написан с нуля.
Только стандартная библиотека Python — никаких зависимостей.
"""

import os
import secrets
import subprocess
import sys
import webbrowser
from urllib.parse import quote

import tkinter as tk
import tkinter.font as tkfont
from tkinter import filedialog, messagebox, ttk

APP_NAME = "TELEGATE"
APP_VERSION = "1.0.0"
APP_TAGLINE = "свой MTProxy-шлюз для Telegram"

WIKI_BASE = "https://rzezohmtuo.zapret.moe/Zapret/mtproto"

# ---------------------------------------------------------------------------
# Тема: тёмный техно
# ---------------------------------------------------------------------------
C_BG = "#0b0f14"        # фон окна
C_PANEL = "#10151d"     # карточки
C_PANEL2 = "#141b25"    # поля ввода, код
C_BORDER = "#1f2733"
C_TEXT = "#dce3ec"
C_MUTED = "#8a94a6"
C_ACCENT = "#2aabee"    # telegram blue
C_CYAN = "#22d3ee"
C_OK = "#3fb950"
C_WARN = "#d29922"
C_ERR = "#f85149"
C_SEL = "#173247"
C_CODEBG = "#0d1420"


def pick_font(candidates, fallback):
    """Первый установленный шрифт из списка (Windows / Linux).

    Проверяем и список семейств (case-insensitive), и фактический
    рендер кириллицы: на некоторых системах families() не видит
    core/XLFD-шрифты, а шрифт при этом работает.
    """
    try:
        families = {f.lower(): f for f in tkfont.families()}
    except Exception:
        families = {}
    for name in candidates:
        if name.lower() in families:
            return families[name.lower()]
    for name in candidates:
        try:
            f = tkfont.Font(family=name, size=10)
            if f.measure("Привет") > 30:
                return name
        except Exception:
            continue
    return fallback


class TeleGateApp:
    """Главное окно TELEGATE."""

    def __init__(self, root: tk.Tk):
        self.root = root
        root.title(f"{APP_NAME} {APP_VERSION} — MTProxy для Telegram")
        root.geometry("1160x720")
        root.minsize(960, 640)
        root.configure(bg=C_BG)

        # --- шрифты ---
        self.f_ui = pick_font(["Segoe UI", "SF Pro Text", "DejaVu Sans",
                               "Liberation Sans", "Arial"], "TkDefaultFont")
        self.f_mono = pick_font(["Cascadia Mono", "Consolas", "JetBrains Mono",
                                 "DejaVu Sans Mono", "Liberation Mono"],
                                "TkFixedFont")
        base = tkfont.nametofont("TkDefaultFont")
        base.configure(family=self.f_ui, size=10)
        text_f = tkfont.nametofont("TkTextFont")
        text_f.configure(family=self.f_ui, size=10)
        fixed = tkfont.nametofont("TkFixedFont")
        fixed.configure(family=self.f_mono, size=9)

        # --- общее состояние (переменные синхронизированы между вкладками) ---
        self.var_host = tk.StringVar(value="")
        self.var_port = tk.StringVar(value="443")
        self.var_secret = tk.StringVar(value="")
        self.var_impl = tk.StringVar(
            value="mtg v2 — Docker (рекомендуется)")
        self.var_tls_domain = tk.StringVar(value="storage.googleapis.com")
        self.var_port_in = tk.StringVar(value="3128")

        self._build_styles()
        self._build_header()
        self._build_statusbar()

        self.nb = ttk.Notebook(root, style="TG.TNotebook")
        self.nb.pack(fill="both", expand=True, padx=14, pady=(10, 4))

        self._tab_dashboard()
        self._tab_server()
        self._tab_secrets()
        self._tab_links()
        self._tab_guide()
        self._tab_about()

        self._bind_link_updates()
        self.set_status("Готово — начните с вкладки «Мой сервер»")

    # ------------------------------------------------------------------
    # Стили ttk
    # ------------------------------------------------------------------
    def _build_styles(self):
        st = ttk.Style(self.root)
        try:
            st.theme_use("clam")
        except tk.TclError:
            pass

        st.configure("TG.TNotebook", background=C_BG, borderwidth=0,
                     tabmargins=(0, 0, 0, 6))
        st.configure("TG.TNotebook.Tab", background=C_PANEL,
                     foreground=C_MUTED, padding=(16, 8), borderwidth=0,
                     font=(self.f_ui, 10))
        st.map("TG.TNotebook.Tab",
               background=[("selected", C_SEL)],
               foreground=[("selected", C_ACCENT)])

        st.configure("TG.TButton", background=C_PANEL2, foreground=C_TEXT,
                     borderwidth=0, focusthickness=0, padding=(14, 8),
                     font=(self.f_ui, 10))
        st.map("TG.TButton",
               background=[("active", C_BORDER), ("pressed", C_BORDER)],
               foreground=[("disabled", C_MUTED)])

        st.configure("Accent.TButton", background=C_ACCENT,
                     foreground="#04121c", font=(self.f_ui, 10, "bold"),
                     padding=(16, 8), borderwidth=0, focusthickness=0)
        st.map("Accent.TButton",
               background=[("active", "#3fbdf1"), ("pressed", "#1f96d4")],
               foreground=[("disabled", "#04121c")])

        st.configure("TG.TCombobox", fieldbackground=C_PANEL2,
                     background=C_PANEL2, foreground=C_TEXT,
                     arrowcolor=C_ACCENT, borderwidth=0,
                     insertcolor=C_TEXT, selectbackground=C_SEL,
                     selectforeground=C_TEXT, padding=6)
        st.map("TG.TCombobox",
               fieldbackground=[("readonly", C_PANEL2)],
               foreground=[("readonly", C_TEXT)])

        st.configure("Vertical.TScrollbar", background=C_PANEL2,
                     troughcolor=C_BG, bordercolor=C_BG, arrowcolor=C_MUTED)
        st.configure("Horizontal.TScrollbar", background=C_PANEL2,
                     troughcolor=C_BG, bordercolor=C_BG, arrowcolor=C_MUTED)

        st.configure("TG.TSpinbox", fieldbackground=C_PANEL2,
                     background=C_PANEL2, foreground=C_TEXT,
                     arrowcolor=C_ACCENT, borderwidth=0, insertcolor=C_TEXT)

    # ------------------------------------------------------------------
    # Шапка и статус-бар
    # ------------------------------------------------------------------
    def _build_header(self):
        head = tk.Frame(self.root, bg=C_BG)
        head.pack(fill="x", padx=14, pady=(14, 0))

        left = tk.Frame(head, bg=C_BG)
        left.pack(side="left")

        logo = tk.Frame(left, bg=C_BG)
        logo.pack(anchor="w")
        tk.Label(logo, text="TELE", font=(self.f_ui, 21, "bold"),
                 fg=C_TEXT, bg=C_BG).pack(side="left")
        tk.Label(logo, text="GATE", font=(self.f_ui, 21, "bold"),
                 fg=C_ACCENT, bg=C_BG).pack(side="left")
        chip = tk.Label(logo, text="  MTProxy control  ",
                        font=(self.f_ui, 9, "bold"), fg=C_CYAN,
                        bg="#0c2a33", padx=8, pady=2)
        chip.pack(side="left", padx=(10, 0), pady=(6, 0))

        tk.Label(left, text=f"{APP_TAGLINE}  •  форк-выжимка zapret.moe: "
                            "оставлен только блок про телеграм-прокси",
                 font=(self.f_ui, 9), fg=C_MUTED, bg=C_BG).pack(anchor="w",
                                                                pady=(2, 0))

        right = tk.Frame(head, bg=C_BG)
        right.pack(side="right")
        tk.Label(right, text=f"v{APP_VERSION}", font=(self.f_mono, 10, "bold"),
                 fg=C_MUTED, bg=C_PANEL, padx=10, pady=4).pack()
        tk.Label(right, text="stdlib only", font=(self.f_mono, 8),
                 fg=C_MUTED, bg=C_BG).pack(pady=(4, 0))

        tk.Frame(self.root, bg=C_ACCENT, height=2).pack(fill="x", padx=14,
                                                        pady=(8, 0))

    def _build_statusbar(self):
        bar = tk.Frame(self.root, bg=C_BG)
        bar.pack(fill="x", side="bottom", padx=14, pady=(2, 8))
        self.status_var = tk.StringVar(value="Готово")
        tk.Label(bar, textvariable=self.status_var, font=(self.f_ui, 9),
                 fg=C_MUTED, bg=C_BG).pack(side="left")
        tk.Label(bar, text="MIT  •  Python 3.8+  •  идеи и фактура: "
                           "wiki zapret.moe",
                 font=(self.f_ui, 9), fg=C_MUTED, bg=C_BG).pack(side="right")

    def set_status(self, text: str):
        self.status_var.set(text)

    def _flash(self, text: str):
        self.set_status(text)
        self.root.after(4000, lambda: self.status_var.get() == text
                        and self.set_status("Готово"))

    # ------------------------------------------------------------------
    # Утилиты-виджеты
    # ------------------------------------------------------------------
    def _card(self, parent, title=None):
        card = tk.Frame(parent, bg=C_PANEL, highlightthickness=1,
                        highlightbackground=C_BORDER)
        if title:
            tk.Label(card, text=title, font=(self.f_ui, 11, "bold"),
                     fg=C_ACCENT, bg=C_PANEL, anchor="w").pack(
                fill="x", padx=14, pady=(12, 4))
        return card

    def _entry(self, parent, textvariable, width=None):
        e = tk.Entry(parent, textvariable=textvariable,
                     bg=C_PANEL2, fg=C_TEXT, insertbackground=C_ACCENT,
                     relief="flat", highlightthickness=1,
                     highlightbackground=C_BORDER, highlightcolor=C_ACCENT,
                     font=(self.f_mono, 10),
                     width=width or 34)
        return e

    def _btn(self, parent, text, cmd, accent=False):
        style = "Accent.TButton" if accent else "TG.TButton"
        return ttk.Button(parent, text=text, command=cmd, style=style,
                          cursor="hand2")

    def _copy(self, text, what="Скопировано"):
        if not text:
            messagebox.showinfo(APP_NAME, "Пока нечего копировать.")
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self._flash(f"{what}: {len(text)} символов → буфер обмена")

    def _save_as(self, text, default_name):
        if not text:
            messagebox.showinfo(APP_NAME, "Пока нечего сохранять.")
            return
        path = filedialog.asksaveasfilename(
            initialfile=default_name, defaultextension=".txt",
            filetypes=[("Text", "*.txt *.sh *.toml"), ("Все файлы", "*.*")])
        if path:
            with open(path, "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
            self._flash(f"Сохранено: {os.path.basename(path)}")

    def _open_url(self, url):
        self._flash(f"Открываю: {url}")
        webbrowser.open(url)

    # ------------------------------------------------------------------
    # Вкладка 1: Дашборд
    # ------------------------------------------------------------------
    def _tab_dashboard(self):
        tab = tk.Frame(self.nb, bg=C_BG)
        self.nb.add(tab, text=" 📡 Дашборд ")
        self.tab_dashboard = tab

        head = tk.Frame(tab, bg=C_BG)
        head.pack(fill="x", padx=4, pady=(2, 10))
        tk.Label(head, text="MTProxy — родной прокси Telegram",
                 font=(self.f_ui, 16, "bold"), fg=C_TEXT,
                 bg=C_BG).pack(anchor="w")
        tk.Label(head, text="Поддержка прокси встроена в сам Telegram: "
                            "никаких VPN-клиентов — один тап по ссылке "
                            "tg://proxy?…",
                 font=(self.f_ui, 10), fg=C_MUTED, bg=C_BG).pack(anchor="w")

        grid = tk.Frame(tab, bg=C_BG)
        grid.pack(fill="both", expand=True)
        grid.columnconfigure((0, 1, 2), weight=1, uniform="cards")
        grid.rowconfigure(0, weight=1)
        grid.rowconfigure(1, weight=1)

        cards = [
            ("Зачем свой сервер",
             "Публичные прокси РКН блокирует за часы/дни — нужен приватный. "
             "С января 2026 медиа в Telegram замедляются до 128 КБ/с, "
             "а 17 февраля 2026 массово «заболел» VLESS: MTProxy с FakeTLS "
             "на приватных серверах продолжал работать на полной скорости."),
            ("Как это работает",
             "MTProto-прокси релеит зашифрованный MTProto-трафик в дата-"
             "центры Telegram. Контент зашифрован на клиенте — прокси не "
             "читает сообщения. С FakeTLS трафик маскируется под настоящий "
             "TLS-хендшейк к выбранному домену."),
            ("Ограничения — честно",
             "Только Telegram, другой трафик не маршрутизируется. Звонки "
             "через MTProxy не работают (архитектура Telegram) — для них "
             "нужен SOCKS5. На мобильных сетях могут быть белые списки IP."),
            ("Путь за 4 шага",
             "① домен FakeTLS → ② сервер (mtg v2 в Docker — вкладка "
             "«Мой сервер») → ③ ссылка tg://proxy (вкладка «Ссылки») → "
             "④ тап в Telegram у клиента. Готовая ссылка также печатается "
             "командой docker exec mtg-proxy /mtg access /config.toml"),
        ]
        anchors = []
        for i, (t, body) in enumerate(cards):
            card = self._card(grid, t)
            tk.Label(card, text=body, font=(self.f_ui, 10), fg=C_MUTED,
                     bg=C_PANEL, wraplength=330, justify="left").pack(
                fill="both", expand=True, padx=14, pady=(0, 12))
            card.grid(row=i // 3, column=i % 3, sticky="nsew", padx=5,
                      pady=5)
            anchors.append(card)

        actions = tk.Frame(grid, bg=C_PANEL, highlightthickness=1,
                           highlightbackground=C_BORDER)
        actions.grid(row=1, column=0, columnspan=3, sticky="nsew", padx=5,
                     pady=5)
        tk.Label(actions, text="Быстрый старт", font=(self.f_ui, 11, "bold"),
                 fg=C_ACCENT, bg=C_PANEL).pack(anchor="w", padx=14,
                                               pady=(12, 6))
        row = tk.Frame(actions, bg=C_PANEL)
        row.pack(anchor="w", padx=14, pady=(0, 14))
        self._btn(row, "🛠  Собрать сервер", lambda: self._goto(1),
                  accent=True).pack(side="left", padx=(0, 8))
        self._btn(row, "🔐  Секрет", lambda: self._goto(2)).pack(
            side="left", padx=(0, 8))
        self._btn(row, "🔗  Ссылки", lambda: self._goto(3)).pack(
            side="left", padx=(0, 8))
        self._btn(row, "📖  Гайд 00–12", lambda: self._goto(4)).pack(
            side="left")

    def _goto(self, index):
        self.nb.select(index)
        titles = ["Дашборд", "Мой сервер", "Секреты", "Ссылки",
                  "Гайд 00–12", "О форке"]
        self.set_status(f"Вкладка: {titles[index]}")

    # ------------------------------------------------------------------
    # Вкладка 2: Мой сервер
    # ------------------------------------------------------------------
    IMPL_OPTIONS = [
        "mtg v2 — Docker (рекомендуется)",
        "mtg v2 — systemd",
        "mtprotoproxy — Python, один файл",
        "mtproto_proxy — Erlang, высокие нагрузки",
        "telemt — Rust, per-user ключи и REST API",
    ]

    def _tab_server(self):
        tab = tk.Frame(self.nb, bg=C_BG)
        self.nb.add(tab, text=" 🖥  Мой сервер ")
        self.tab_server = tab

        head = tk.Frame(tab, bg=C_BG)
        head.pack(fill="x", padx=4, pady=(2, 8))
        tk.Label(head, text="Свой MTProxy-сервер: сборка установки",
                 font=(self.f_ui, 14, "bold"), fg=C_TEXT,
                 bg=C_BG).pack(anchor="w")

        body = tk.Frame(tab, bg=C_BG)
        body.pack(fill="both", expand=True)
        body.columnconfigure(0, weight=0, minsize=390)
        body.columnconfigure(1, weight=1)
        body.rowconfigure(0, weight=1)

        # --- форма слева ---
        form = self._card(body)
        form.grid(row=0, column=0, sticky="nsew", padx=(4, 8), pady=4)

        def field(label, widget):
            tk.Label(form, text=label, font=(self.f_ui, 9, "bold"),
                     fg=C_MUTED, bg=C_PANEL, anchor="w").pack(
                fill="x", padx=14, pady=(10, 2))
            widget.pack_if = None
            if isinstance(widget, tuple):
                for w in widget:
                    w.pack(fill="x", padx=14)
            else:
                widget.pack(fill="x", padx=14)

        impl_cb = ttk.Combobox(
            form, textvariable=self.var_impl, values=self.IMPL_OPTIONS,
            state="readonly", font=(self.f_ui, 10))
        impl_cb.bind("<<ComboboxSelected>>", lambda e: self._impl_changed())
        field("Реализация", impl_cb)

        tls_cb = ttk.Combobox(
            form, textvariable=self.var_tls_domain,
            values=["storage.googleapis.com", "www.cloudflare.com",
                    "www.microsoft.com", "www.gnu.org", "www.wikipedia.org"],
            font=(self.f_mono, 10))
        field("Домен FakeTLS (лучше из того же ASN, что и VPS)", tls_cb)

        host_row = tk.Frame(form, bg=C_PANEL)
        host_row.pack(fill="x", padx=14)
        tk.Label(form, text="Адрес сервера (IP или домен) — для ссылок",
                 font=(self.f_ui, 9, "bold"), fg=C_MUTED, bg=C_PANEL,
                 anchor="w").pack(fill="x", pady=(10, 2), padx=14)
        self._entry(host_row, self.var_host).pack(
            fill="x", side="top")

        ports = tk.Frame(form, bg=C_PANEL)
        tk.Label(ports, text="Порт наружу", font=(self.f_ui, 9, "bold"),
                 fg=C_MUTED, bg=C_PANEL).pack(side="left", pady=(10, 2))
        ttk.Spinbox(ports, from_=1, to=65535, textvariable=self.var_port,
                    width=8, style="TG.TSpinbox",
                    font=(self.f_mono, 10)).pack(side="left", padx=(6, 18),
                                                 pady=(10, 2))
        tk.Label(ports, text="внутренний", font=(self.f_ui, 9, "bold"),
                 fg=C_MUTED, bg=C_PANEL).pack(side="left", pady=(10, 2))
        ttk.Spinbox(ports, from_=1, to=65535, textvariable=self.var_port_in,
                    width=8, style="TG.TSpinbox",
                    font=(self.f_mono, 10)).pack(side="left", padx=(6, 0),
                                                 pady=(10, 2))
        ports.pack(fill="x", padx=14)

        self.server_hint = tk.Label(
            form, text="", font=(self.f_ui, 9), fg=C_WARN, bg=C_PANEL,
            wraplength=340, justify="left", anchor="w")
        self.server_hint.pack(fill="x", padx=14, pady=(12, 4))

        btns = tk.Frame(form, bg=C_PANEL)
        btns.pack(fill="x", padx=14, pady=(4, 14))
        self._btn(btns, "⚡  Собрать установку", self._build_install,
                  accent=True).pack(fill="x")
        self._btn(btns, "📋  Скопировать скрипт",
                  lambda: self._copy(self.txt_out.get("1.0", "end").strip(),
                                     "Скрипт")).pack(fill="x", pady=(8, 0))
        self._btn(btns, "💾  Сохранить в файл…", self._save_install).pack(
            fill="x", pady=(8, 0))
        self._impl_changed(initial=True)

        # --- вывод справа ---
        out_card = self._card(body, "Скрипт установки")
        out_card.grid(row=0, column=1, sticky="nsew", padx=(0, 4), pady=4)
        self.txt_out = self._code_text(out_card)
        self.txt_out.pack(fill="both", expand=True, padx=8, pady=(0, 10))

    def _code_text(self, parent):
        txt = tk.Text(parent, bg=C_CODEBG, fg=C_TEXT, relief="flat",
                      borderwidth=0, highlightthickness=1,
                      highlightbackground=C_BORDER, insertbackground=C_ACCENT,
                      wrap="word", font=(self.f_mono, 10), padx=12, pady=10,
                      spacing1=2, spacing3=2)
        txt.tag_configure("cmd", foreground="#9feaf9",
                          font=(self.f_mono, 10))
        txt.tag_configure("cmt", foreground=C_MUTED,
                          font=(self.f_mono, 10))
        txt.tag_configure("h", foreground=C_ACCENT,
                          font=(self.f_ui, 11, "bold"), spacing1=6,
                          spacing3=2)
        txt.tag_configure("p", foreground=C_TEXT, font=(self.f_ui, 10),
                          spacing3=6)
        txt.tag_configure("warn", foreground=C_WARN, font=(self.f_ui, 10))
        txt.tag_configure("url", foreground=C_CYAN,
                          font=(self.f_ui, 10, "underline"))
        sb = ttk.Scrollbar(parent, orient="vertical", command=txt.yview)
        txt.configure(yscrollcommand=sb.set)
        return txt

    def _impl_changed(self, initial=False):
        impl = self.var_impl.get()
        hints = {
            self.IMPL_OPTIONS[0]: "mtg v2 (Go, 9seconds/mtg): FakeTLS с "
                                  "domain fronting «байт-в-байт», "
                                  "anti-replay и blocklist из коробки. "
                                  "Порт наружу 443 → внутренний 3128.",
            self.IMPL_OPTIONS[1]: "То же, но без Docker: go install и "
                                  "systemd-юнит с Restart=always и "
                                  "DynamicUser.",
            self.IMPL_OPTIONS[2]: "alexbers/mtprotoproxy — один файл на "
                                  "Python ~2400 строк, без pip-"
                                  "зависимостей. Простой старт, до ~4k "
                                  "юзеров на CPU.",
            self.IMPL_OPTIONS[3]: "seriyps/mtproto_proxy (Erlang/OTP): "
                                  "90k соединений / 1 Gbps на 4 ядрах.",
            self.IMPL_OPTIONS[4]: "telemt/telemt (Rust + Tokio): REST API "
                                  "/v1/users, per-user лимиты, hot-reload. "
                                  "Единственный вариант для ботов.",
        }
        self.server_hint.config(text=hints.get(impl, ""))
        if self.var_impl.get() == self.IMPL_OPTIONS[0]:
            self.var_port_in.set("3128")
        elif initial:
            self.var_port_in.set("443")

    def _build_install(self):
        impl = self.var_impl.get()
        domain = self.var_tls_domain.get().strip() or "storage.googleapis.com"
        port_out = self.var_port.get().strip() or "443"
        port_in = self.var_port_in.get().strip() or "3128"
        host = self.var_host.get().strip() or "ВАШ_IP_ИЛИ_ДОМЕН"

        if impl == self.IMPL_OPTIONS[0]:
            text = self._gen_mtg_docker(domain, port_out, port_in, host)
        elif impl == self.IMPL_OPTIONS[1]:
            text = self._gen_mtg_systemd(domain, port_out, port_in, host)
        elif impl == self.IMPL_OPTIONS[2]:
            text = self._gen_mtprotoproxy(port_out, host)
        elif impl == self.IMPL_OPTIONS[3]:
            text = self._gen_erlang(port_out, host)
        else:
            text = self._gen_telemt(host)

        self.txt_out.config(state="normal")
        self.txt_out.delete("1.0", "end")
        for kind, chunk in text:
            tag = {"cmd": "cmd", "cmt": "cmt", "h": "h", "p": "p",
                   "warn": "warn"}.get(kind, "p")
            self.txt_out.insert("end", chunk, tag)
        self.txt_out.config(state="normal")  # оставляем редактируемым
        self._last_install = "".join(c for _, c in text)
        self.set_status(f"Скрипт собран: {impl} • порт {port_out} → "
                        f"{port_in} • FakeTLS {domain}")

    def _save_install(self):
        self._save_as(getattr(self, "_last_install", ""), "telegate-install")

    # ---- генераторы установок ---------------------------------------
    def _gen_mtg_docker(self, domain, port_out, port_in, host):
        return [
            ("h", "mtg v2 — Docker (по мотивам wiki zapret.moe, 04-mtg)\n\n"),
            ("cmt", "# 1) Секрет FakeTLS. Домен лучше выбрать из того же "
                    "ASN, что и ваш VPS!\n"),
            ("cmd", f"docker run --rm nineseconds/mtg:2 generate-secret "
                    f"--hex {domain}\n\n"),
            ("cmt", "# 2) config.toml — вставьте секрет из шага 1 "
                    "(префикс ee = FakeTLS):\n"),
            ("cmd",
             "cat > config.toml <<'EOF'\n"
             'bind-to = "0.0.0.0:' + port_in + '"\n'
             'secret = "ee<ваш_секрет_из_шага_1>"\n'
             "\n"
             "[defense.anti-replay]\n"
             "enabled = true\n"
             'max-size = "1mib"\n'
             "\n"
             "[defense.blocklist]\n"
             "enabled = true\n"
             'urls = ["https://iplists.firehol.org/files/'
             'firehol_level1.netset"]\n'
             'update-each = "24h"\n'
             "EOF\n\n"),
            ("cmt", "# 3) Запуск (порт наружу " + port_out +
                    ", внутренний " + port_in + "):\n"),
            ("cmd",
             f"docker run -d \\\n"
             f"  -v $(pwd)/config.toml:/config.toml \\\n"
             f"  -p {port_out}:{port_in} \\\n"
             f"  --name mtg-proxy \\\n"
             f"  --restart=unless-stopped \\\n"
             f"  nineseconds/mtg:2\n\n"),
            ("cmt", "# 4) Готовая ссылка для клиентов (печатает tg://):\n"),
            ("cmd", "docker exec mtg-proxy /mtg access /config.toml\n\n"),
            ("p", f"Затем на вкладке «Ссылки»: адрес {host}, порт "
                  f"{port_out}, секрет — из шага 1 (для ссылок берите "
                  "строку, которую печатает mtg access).\n"),
            ("warn", "Помните: у mtg один секрет = один инстанс "
                     "(осознанное решение автора). Для per-user ключей "
                     "взгляните на telemt.\n"),
        ]

    def _gen_mtg_systemd(self, domain, port_out, port_in, host):
        return [
            ("h", "mtg v2 — systemd (без Docker)\n\n"),
            ("cmt", "# 1) Установка (Go 1.21+):\n"),
            ("cmd", "go install github.com/9seconds/mtg/v2@latest\n\n"),
            ("cmt", "# 2) Секрет:\n"),
            ("cmd", f"mtg generate-secret --hex {domain}\n\n"),
            ("cmt", "# 3) /etc/mtg.toml:\n"),
            ("cmd",
             'bind-to = "0.0.0.0:' + port_in + '"\n'
             'secret = "ee<ваш_секрет_из_шага_2>"\n'
             "\n"
             "[defense.anti-replay]\n"
             "enabled = true\n"
             'max-size = "1mib"\n\n'),
            ("cmt", "# 4) Юнит /etc/systemd/system/mtg.service:\n"),
            ("cmd",
             "[Unit]\n"
             "Description=mtg MTProto proxy\n"
             "After=network.target\n"
             "\n"
             "[Service]\n"
             "ExecStart=/usr/local/bin/mtg run /etc/mtg.toml\n"
             "Restart=always\n"
             "RestartSec=3\n"
             "DynamicUser=true\n"
             "AmbientCapabilities=CAP_NET_BIND_SERVICE\n"
             "\n"
             "[Install]\n"
             "WantedBy=multi-user.target\n\n"),
            ("cmt", "# 5) Старт:\n"),
            ("cmd",
             "sudo systemctl daemon-reload\n"
             "sudo systemctl enable --now mtg\n\n"),
            ("p", f"Клиенты: {host}, порт {port_out}. Если порт наружу 443 "
                  "при внутреннем не-443 — пробросьте порт или дайте юниту "
                  "CAP_NET_BIND_SERVICE.\n"),
        ]

    def _gen_mtprotoproxy(self, port_out, host):
        return [
            ("h", "mtprotoproxy — Python, один файл\n\n"),
            ("cmt", "# alexbers/mtprotoproxy: ~2400 строк, без pip-"
                    "зависимостей. Конфиг — config.py (PORT, USERS, "
                    "TLS_DOMAIN для FakeTLS). Детали — в README репозитория.\n\n"),
            ("cmd",
             "git clone https://github.com/alexbers/mtprotoproxy && "
             "cd mtprotoproxy\n"
             "python3 config.py   # отредактируйте PORT, USERS, TLS_DOMAIN\n"
             "python3 mtprotoproxy.py\n\n"),
            ("cmt", "# Docker-вариант по README репозитория "
                    "(docker-compose с примонтированным config.py).\n\n"),
            ("p", f"Клиенты: {host}, порт {port_out}. Плюсы: простота; "
                  "минусы: нет Proxy Protocol, ~4k юзеров на CPU.\n"),
        ]

    def _gen_erlang(self, port_out, host):
        return [
            ("h", "mtproto_proxy — Erlang/OTP\n\n"),
            ("cmt", "# seriyps/mtproto_proxy: 90k соединений / 1 Gbps "
                    "на 4 ядрах, OTP-супервизоры. Установка и конфиг — "
                    "по README репозитория.\n\n"),
            ("cmd",
             "git clone https://github.com/seriyps/mtproto_proxy && "
             "cd mtproto_proxy\n"
             "# конфигурация (секрет, порт) — в README репозитория\n\n"),
            ("p", f"Клиенты: {host}, порт {port_out}. Минусы: нет SOCKS5 "
                  "upstream, известен баг 100% CPU (#104).\n"),
        ]

    def _gen_telemt(self, host):
        return [
            ("h", "telemt — Rust, per-user ключи и REST API\n\n"),
            ("cmt", "# telemt/telemt (Rust + Tokio): REST API /v1/users, "
                    "per-user лимиты, hot-reload без рестарта. Единственный "
                    "вариант для ботов с per-user ключами.\n"
                    "# wiki советует ставить напрямую — обёртка "
                    "An0nX/telemt-docker своего кода не содержит.\n\n"),
            ("cmd", "git clone https://github.com/telemt/telemt\n\n"),
            ("warn", "Продакшн-runbook wiki: 3 инстанса + systemd + "
                     "client_mss=\"tspu\" + UFW rate-limit + iOS keepalive. "
                     "Полная настройка — страница 11 гайда (кнопка ниже).\n\n"),
            ("p", "Известная проблема: незакрытая утечка памяти (#390) — "
                  "ставьте мониторинг и рестарт сервиса.\n"),
            ("url", f"{WIKI_BASE}/11-telemt-server-setup\n"),
        ]

    # ------------------------------------------------------------------
    # Вкладка 3: Секреты
    # ------------------------------------------------------------------
    def _tab_secrets(self):
        tab = tk.Frame(self.nb, bg=C_BG)
        self.nb.add(tab, text=" 🔐 Секреты ")
        self.tab_secrets = tab

        head = tk.Frame(tab, bg=C_BG)
        head.pack(fill="x", padx=4, pady=(2, 8))
        tk.Label(head, text="Секрет MTProto: формат и генератор",
                 font=(self.f_ui, 14, "bold"), fg=C_TEXT,
                 bg=C_BG).pack(anchor="w")

        body = tk.Frame(tab, bg=C_BG)
        body.pack(fill="both", expand=True)
        body.columnconfigure(0, weight=1)
        body.columnconfigure(1, weight=1)
        body.rowconfigure(0, weight=1)

        info = self._card(body, "Формат секрета")
        info.grid(row=0, column=0, sticky="nsew", padx=(4, 8), pady=4)
        lines = [
            "Секрет — 16 случайных байт, в тексте 32 hex-символа.",
            "",
            "Префикс «ee» в ссылке/конфиге помечает FakeTLS-секрет: "
            "внутрь вшит домен, под который маскируется трафик. "
            "Классический и secure режимы в mtg v2 убраны — остался "
            "только FakeTLS.",
            "",
            "Домен FakeTLS лучше выбирать из того же ASN, что и ваш VPS: "
            "ТСПУ сверяет маршрут до домена с маршрутом до прокси.",
            "",
            "⚠  Для боевого сервера секрет генерируется НА СЕРВЕРЕ "
            "(docker run --rm nineseconds/mtg:2 generate-secret --hex "
            "ДОМЕН). Генератор ниже — для черновиков и ручной сборки "
            "ссылок.",
        ]
        for t in lines:
            if t.startswith("⚠"):
                tk.Label(info, text=t, font=(self.f_ui, 10), fg=C_WARN,
                         bg=C_PANEL, wraplength=360,
                         justify="left").pack(fill="x", padx=14,
                                              pady=(4, 2))
            elif t:
                tk.Label(info, text=t, font=(self.f_ui, 10), fg=C_MUTED,
                         bg=C_PANEL, wraplength=360,
                         justify="left").pack(fill="x", padx=14, pady=2)

        gen = self._card(body, "Генератор (черновой)")
        gen.grid(row=0, column=1, sticky="nsew", padx=(0, 4), pady=4)

        row1 = tk.Frame(gen, bg=C_PANEL)
        row1.pack(fill="x", padx=14, pady=(6, 2))
        self._btn(row1, "🎲  Сгенерировать 16 байт",
                  self._gen_secret, accent=True).pack(side="left")

        tk.Label(gen, text="Секрет (hex):", font=(self.f_ui, 9, "bold"),
                 fg=C_MUTED, bg=C_PANEL, anchor="w").pack(
            fill="x", padx=14, pady=(12, 2))
        self.var_secret_entry = self._entry(gen, self.var_secret)
        self.var_secret_entry.pack(fill="x", padx=14)

        tk.Label(gen, text="Строка для config.toml (mtg v2):",
                 font=(self.f_ui, 9, "bold"), fg=C_MUTED, bg=C_PANEL,
                 anchor="w").pack(fill="x", padx=14, pady=(14, 2))
        self.cfg_line = tk.Text(gen, height=1, bg=C_CODEBG, fg="#9feaf9",
                                relief="flat", borderwidth=0,
                                highlightthickness=1,
                                highlightbackground=C_BORDER,
                                font=(self.f_mono, 10), padx=10, pady=8)
        self.cfg_line.pack(fill="x", padx=14)
        self.cfg_line.insert("1.0", "secret = \"ee…\"  ← сгенерируйте секрет")
        self.cfg_line.config(state="disabled")

        btns = tk.Frame(gen, bg=C_PANEL)
        btns.pack(fill="x", padx=14, pady=(14, 14))
        self._btn(btns, "📋  Скопировать секрет",
                  lambda: self._copy(self.var_secret.get(),
                                     "Секрет")).pack(side="left",
                                                     padx=(0, 8))
        self._btn(btns, "📋  Строку для конфига",
                  self._copy_cfg_line).pack(side="left")

    def _gen_secret(self):
        sec = secrets.token_hex(16)
        self.var_secret.set(sec)
        self.cfg_line.config(state="normal")
        self.cfg_line.delete("1.0", "end")
        self.cfg_line.insert("1.0", f'secret = "ee{sec}"')
        self.cfg_line.config(state="disabled")
        self._flash(f"Новый секрет: {sec[:12]}…")

    def _copy_cfg_line(self):
        self._copy(self.cfg_line.get("1.0", "end").strip(),
                   "Строка для config.toml")

    # ------------------------------------------------------------------
    # Вкладка 4: Ссылки
    # ------------------------------------------------------------------
    def _tab_links(self):
        tab = tk.Frame(self.nb, bg=C_BG)
        self.nb.add(tab, text=" 🔗 Ссылки ")
        self.tab_links = tab

        head = tk.Frame(tab, bg=C_BG)
        head.pack(fill="x", padx=4, pady=(2, 8))
        tk.Label(head, text="Конструктор ссылок для клиентов",
                 font=(self.f_ui, 14, "bold"), fg=C_TEXT,
                 bg=C_BG).pack(anchor="w")

        body = tk.Frame(tab, bg=C_BG)
        body.pack(fill="both", expand=True)
        body.columnconfigure(0, weight=1)
        body.columnconfigure(1, weight=1)
        body.rowconfigure(0, weight=1)

        # --- форма ---
        form = self._card(body, "Параметры прокси")
        form.grid(row=0, column=0, sticky="nsew", padx=(4, 8), pady=4)

        for label, var in (("Адрес сервера (IP или домен)", self.var_host),
                           ("Порт", self.var_port),
                           ("Секрет (как напечатал mtg access / telemt)",
                            self.var_secret)):
            tk.Label(form, text=label, font=(self.f_ui, 9, "bold"),
                     fg=C_MUTED, bg=C_PANEL, anchor="w").pack(
                fill="x", padx=14, pady=(10, 2))
            self._entry(form, var).pack(fill="x", padx=14)

        tk.Label(form, text="Ссылка обновляется на лету. Переменные общие "
                            "с вкладками «Мой сервер» и «Секреты» — "
                            "заполняйте где удобно.",
                 font=(self.f_ui, 9), fg=C_MUTED, bg=C_PANEL,
                 wraplength=340, justify="left").pack(
            fill="x", padx=14, pady=(14, 6))

        btns = tk.Frame(form, bg=C_PANEL)
        btns.pack(fill="x", padx=14, pady=(4, 14))
        self._btn(btns, "📤  Открыть в Telegram", self._open_in_tg,
                  accent=True).pack(fill="x")

        # --- результат ---
        out = self._card(body, "Готовые ссылки")
        out.grid(row=0, column=1, sticky="nsew", padx=(0, 4), pady=4)

        self.lbl_tg = tk.Label(out, text="tg://", font=(self.f_ui, 9,
                                                     "bold"),
                               fg=C_ACCENT, bg=C_PANEL, anchor="w")
        self.lbl_tg.pack(fill="x", padx=14, pady=(8, 2))
        self.txt_tg = self._link_text(out)
        self.txt_tg.pack(fill="x", padx=14)
        self.lbl_tme = tk.Label(out, text="https://t.me/ (для шаринга)",
                                font=(self.f_ui, 9, "bold"), fg=C_ACCENT,
                                bg=C_PANEL, anchor="w")
        self.lbl_tme.pack(fill="x", padx=14, pady=(12, 2))
        self.txt_tme = self._link_text(out)
        self.txt_tme.pack(fill="x", padx=14)

        rowc = tk.Frame(out, bg=C_PANEL)
        rowc.pack(fill="x", padx=14, pady=(12, 14))
        self._btn(rowc, "📋  tg://", lambda: self._copy(
            self.txt_tg.get("1.0", "end").strip(), "tg://-ссылка")).pack(
            side="left", padx=(0, 8))
        self._btn(rowc, "📋  https://t.me/", lambda: self._copy(
            self.txt_tme.get("1.0", "end").strip(),
            "t.me-ссылка")).pack(side="left")

        clients = self._card(body, None)
        clients.grid(row=1, column=0, columnspan=2, sticky="nsew", padx=4,
                     pady=(0, 4))
        tk.Label(clients, text="Как подключить", font=(self.f_ui, 11,
                                                        "bold"),
                 fg=C_ACCENT, bg=C_PANEL, anchor="w").pack(
            fill="x", padx=14, pady=(10, 2))
        for t in (
            "Desktop: Настройки → Продвинутые настройки → Тип подключения "
            "→ Use custom proxy → добавить сервер, порт, секрет.",
            "Android: Настройки → Данные и память → Прокси → добавить "
            "прокси (или просто открыть ссылку).",
            "iOS: Настройки → Данные и память → Прокси.",
            "Самый простой путь — открыть ссылку tg://proxy?… в Telegram: "
            "клиент предложит подключение одним тапом.",
        ):
            tk.Label(clients, text="•  " + t, font=(self.f_ui, 10),
                     fg=C_MUTED, bg=C_PANEL, wraplength=940,
                     justify="left", anchor="w").pack(fill="x", padx=14,
                                                      pady=2)

        self._refresh_links()

    def _link_text(self, parent):
        txt = tk.Text(parent, height=2, bg=C_CODEBG, fg="#9feaf9",
                      relief="flat", borderwidth=0, highlightthickness=1,
                      highlightbackground=C_BORDER, insertbackground=C_ACCENT,
                      wrap="char", font=(self.f_mono, 9), padx=10, pady=8)
        return txt

    def _bind_link_updates(self):
        for var in (self.var_host, self.var_port, self.var_secret):
            var.trace_add("write", lambda *_: self._refresh_links())

    def _refresh_links(self):
        host = (self.var_host.get().strip() or "ВАШ_IP_ИЛИ_ДОМЕН")
        port = self.var_port.get().strip() or "443"
        sec = self.var_secret.get().strip() or "ВАШ_СЕКРЕТ"
        q = quote(sec, safe="")
        tg = f"tg://proxy?server={host}&port={port}&secret={q}"
        tme = f"https://t.me/proxy?server={host}&port={port}&secret={q}"
        for widget, text in ((self.txt_tg, tg), (self.txt_tme, tme)):
            widget.config(state="normal")
            widget.delete("1.0", "end")
            widget.insert("1.0", text)
            widget.config(state="disabled")
        self._tg_link, self._tme_link = tg, tme

    def _open_in_tg(self):
        link = getattr(self, "_tg_link", "")
        if "ВАШ_" in link:
            messagebox.showinfo(APP_NAME, "Сначала заполните адрес, порт и "
                                          "секрет на этой же вкладке.")
            return
        try:
            if hasattr(os, "startfile"):
                os.startfile(link)
            else:
                subprocess.call(["xdg-open", link])
            self._flash("Открываю Telegram…")
        except Exception as exc:  # noqa: BLE001
            messagebox.showwarning(APP_NAME, f"Не удалось открыть ссылку: "
                                             f"{exc}\nСкопируйте её вручную.")

    # ------------------------------------------------------------------
    # Вкладка 5: Гайд
    # ------------------------------------------------------------------
    GUIDE_SECTIONS = [
        ("00", "Обзор: что такое MTProxy", f"{WIKI_BASE}/00-overview"),
        ("01", "Протокол и FakeTLS", f"{WIKI_BASE}/01-protocol"),
        ("02", "Реализации: 5 вариантов", f"{WIKI_BASE}/02-implementations"),
        ("03", "telemt (Rust, API)", f"{WIKI_BASE}/03-telemt"),
        ("04", "mtg (Go) — подробно", f"{WIKI_BASE}/04-mtg"),
        ("05", "Цензура и ТСПУ", f"{WIKI_BASE}/05-censorship"),
        ("08", "Практики эксплуатации", f"{WIKI_BASE}/08-best-practices"),
        ("09", "Боты и per-user ключи", f"{WIKI_BASE}/09-bot-integration"),
        ("11", "Server setup: telemt", f"{WIKI_BASE}/11-telemt-server-setup"),
        ("12", "Клиенты: подключение",
         "https://rzezohmtuo.zapret.moe/mtproxy/mtproxy"),
    ]

    def _tab_guide(self):
        tab = tk.Frame(self.nb, bg=C_BG)
        self.nb.add(tab, text=" 📖 Гайд 00–12 ")
        self.tab_guide = tab

        head = tk.Frame(tab, bg=C_BG)
        head.pack(fill="x", padx=4, pady=(2, 8))
        tk.Label(head, text="Гайд по MTProto — выжимка wiki zapret.moe",
                 font=(self.f_ui, 14, "bold"), fg=C_TEXT,
                 bg=C_BG).pack(anchor="w")

        body = tk.Frame(tab, bg=C_BG)
        body.pack(fill="both", expand=True)
        body.columnconfigure(0, weight=0, minsize=250)
        body.columnconfigure(1, weight=1)
        body.rowconfigure(0, weight=1)
        body.rowconfigure(1, weight=0)

        lst = tk.Frame(body, bg=C_BG)
        lst.grid(row=0, column=0, sticky="nsew", padx=(4, 8), pady=4)
        self.guide_list = tk.Listbox(
            lst, bg=C_PANEL, fg=C_TEXT, selectbackground=C_SEL,
            selectforeground=C_ACCENT, activestyle="none", borderwidth=0,
            highlightthickness=1, highlightbackground=C_BORDER,
            font=(self.f_ui, 10))
        for code, title, _ in self.GUIDE_SECTIONS:
            self.guide_list.insert("end", f"{code}  ·  {title}")
        self.guide_list.pack(fill="both", expand=True)
        self.guide_list.bind("<<ListboxSelect>>",
                             lambda e: self._render_guide())

        self._btn(lst, "🌐  Полная версия в вики", self._open_guide_url,
                  accent=True).pack(fill="x", pady=(8, 0))

        card = self._card(body, None)
        card.grid(row=0, column=1, sticky="nsew", padx=(0, 4), pady=4)
        self.txt_guide = self._code_text(card)
        self.txt_guide.pack(fill="both", expand=True, padx=8, pady=(6, 10))

        tk.Label(body, text="Контент вкладки — конспект по мотивам wiki "
                            "zapret.moe (MIT). Полные страницы открываются "
                            "кнопкой слева.",
                 font=(self.f_ui, 9), fg=C_MUTED, bg=C_BG).grid(
            row=1, column=0, columnspan=2, sticky="w", padx=4, pady=(2, 0))

        self.guide_list.selection_set(0)
        self._render_guide()

    def _render_guide(self):
        sel = self.guide_list.curselection()
        if not sel:
            return
        idx = sel[0]
        blocks = self._guide_body(idx)
        self.txt_guide.config(state="normal")
        self.txt_guide.delete("1.0", "end")
        for kind, chunk in blocks:
            tag = {"cmd": "cmd", "cmt": "cmt", "h": "h", "p": "p",
                   "warn": "warn", "url": "url"}.get(kind, "p")
            self.txt_guide.insert("end", chunk, tag)
        self.txt_guide.config(state="normal")

    def _open_guide_url(self):
        sel = self.guide_list.curselection()
        if not sel:
            return
        self._open_url(self.GUIDE_SECTIONS[sel[0]][2])

    # ---- содержимое гайда (по мотивам wiki zapret.moe) ---------------
    def _guide_body(self, idx):
        code = self.GUIDE_SECTIONS[idx][0]
        url = self.GUIDE_SECTIONS[idx][2]
        tail = [("cmt", "\n\n── Полная версия: нажмите «🌐 Полная версия в "
                        "вики» слева.\n"), ("url", url + "\n")]
        B = []
        if code == "00":
            B = [
                ("h", "Что такое MTProto proxy\n\n"),
                ("p", "Специализированный прокси-сервер, построенный "
                      "только для Telegram: поддержка встроена в сам "
                      "клиент, никакого VPN-софта не нужно. Пользователь "
                      "получает ссылку tg://proxy?server=…&port=…&secret=… "
                      "и нажимает на неё — одно касание, и Telegram "
                      "маршрутизирует трафик через прокси.\n\n"),
                ("p", "Зачем свой сервер: публичные прокси РКН блокирует "
                      "за часы/дни — нужен приватный. С января 2026 медиа "
                      "в Telegram замедляются до 128 КБ/с; 17 февраля 2026 "
                      "массово «заболел» VLESS (порог 16 КБ, блокировка IP "
                      "на 10 минут), при этом MTProxy с FakeTLS продолжал "
                      "работать на полной скорости.\n\n"),
                ("p", "Рабочая связка экосистемы: MTProxy для Telegram + "
                      "VLESS для остального трафика.\n\n"),
                ("warn", "Ограничения: работает только с Telegram (другой "
                         "трафик не маршрутизируется); звонки через MTProxy "
                         "не работают — архитектурное ограничение Telegram "
                         "(нужен SOCKS5); на мобильных сетях возможны белые "
                         "списки IP.\n"),
            ]
        elif code == "01":
            B = [
                ("h", "Протокол и FakeTLS\n\n"),
                ("p", "Секрет — 16 случайных байт (32 hex-символа). "
                      "Префикс «ee» помечает FakeTLS-секрет, внутрь "
                      "которого вшит домен для маскировки. Классический и "
                      "secure режимы в mtg v2 убраны — остался только "
                      "FakeTLS.\n\n"),
                ("p", "FakeTLS маскирует соединение под настоящий "
                      "TLS-хендшейк к выбранному домену. Ключевая фишка "
                      "mtg: при невалидном MTProxy-запросе (active probing "
                      "со стороны DPI) прокси не рвёт соединение, а "
                      "подключается к реальному сайту — домену из секрета, "
                      "проксирует туда всё от клиента и возвращает байт-в-"
                      "байт идентичный ответ. DPI видит настоящий ответ "
                      "легитимного сайта.\n\n"),
                ("warn", "Выбирайте домен на том же ASN, что и ваш VPS — "
                         "ТСПУ сверяет маршрут до домена с маршрутом до "
                         "прокси.\n"),
            ]
        elif code == "02":
            B = [
                ("h", "5 реализаций MTProto proxy\n\n"),
                ("p", "telemt (Rust + Tokio, telemt/telemt) — полный REST "
                      "API (/v1/users), per-user лимиты, hot-reload без "
                      "рестарта; минус — незакрытая утечка памяти (#390). "
                      "Боты с per-user ключами — единственный с API.\n\n"),
                ("p", "mtg (Go, 9seconds/mtg) — Domain Fronting «байт-"
                      "идентичный», Prometheus из коробки, SOCKS5; минус — "
                      "1 секрет = 1 инстанс, без hot-reload. Максимальный "
                      "обход DPI (Doppelganger — только в master).\n\n"),
                ("p", "mtprotoproxy (Python, alexbers/mtprotoproxy) — один "
                      "файл ~2400 строк, без pip-зависимостей; минус — нет "
                      "Proxy Protocol, ~4k юзеров на CPU. Простота и "
                      "быстрый старт.\n\n"),
                ("p", "mtproto_proxy (Erlang, seriyps/mtproto_proxy) — "
                      "90k соединений / 1 Gbps на 4 ядрах, OTP-супервизоры; "
                      "минус — нет SOCKS5 upstream, баг 100% CPU (#104). "
                      "Высокие нагрузки.\n\n"),
                ("p", "mtproto.zig (Zig, sleep3r/mtproto.zig) — команда "
                      "mtbuddy install сама ставит TCPMSS-дробление, nfqws "
                      "desync, nginx decoy, IPv6-hopping; статический "
                      "бинарь без GC. Обход DPI «под ключ» против ТСПУ.\n\n"),
                ("warn", "Официальный TelegramMessenger/MTProxy (C) "
                         "заброшен: лимит 16 секретов (хардкод), нет "
                         "Docker и API — не рекомендуется.\n"),
            ]
        elif code == "03":
            B = [
                ("h", "telemt — Rust, per-user ключи\n\n"),
                ("p", "telemt/telemt (Rust + Tokio): полный REST API "
                      "(/v1/users), per-user лимиты и hot-reload конфига "
                      "без рестарта. Единственная реализация с API — "
                      "выбор для Telegram-ботов.\n\n"),
                ("p", "Известная проблема — незакрытая утечка памяти "
                      "(issue #390): ставьте мониторинг и рестарт "
                      "сервиса.\n\n"),
                ("p", "wiki советует ставить telemt напрямую: обёртка "
                      "An0nX/telemt-docker своего кода не содержит.\n"),
            ]
        elif code == "04":
            B = [
                ("h", "mtg — подробно (Go, v2.1.13, MIT)\n\n"),
                ("p", "После перерыва в 3.5 года (авг 2022 → фев 2026) "
                      "проект очень активен. Только FakeTLS; классика и "
                      "secure убраны в v2.\n\n"),
                ("cmt", "# генерация секрета:\n"),
                ("cmd", "docker run --rm nineseconds/mtg:2 generate-secret "
                        "--hex storage.googleapis.com\n\n"),
                ("p", "В config.toml секрет вставляется с префиксом "
                      "«ee» (FakeTLS-домен вшит в секрет):\n\n"),
                ("cmd", 'bind-to = "0.0.0.0:3128"\n'
                        'secret = "ee<ваш_секрет_из_шага_1>"\n\n'),
                ("cmt", "# запуск (наружу 443, внутренний 3128):\n"),
                ("cmd", "docker run -d \\\n"
                        "  -v $(pwd)/config.toml:/config.toml \\\n"
                        "  -p 443:3128 \\\n"
                        "  --name mtg-proxy \\\n"
                        "  --restart=unless-stopped \\\n"
                        "  nineseconds/mtg:2\n\n"),
                ("cmt", "# готовая ссылка для клиентов:\n"),
                ("cmd", "docker exec mtg-proxy /mtg access /config.toml\n\n"),
                ("p", "Мониторинг из коробки: Prometheus "
                      "([stats.prometheus] bind-to = \"127.0.0.1:3129\") и "
                      "StatsD. Метрики: соединения, трафик, replay-атаки, "
                      "blocklist hits, fronting events.\n\n"),
                ("p", "Doppelganger — эмуляция размеров TLS-записей, "
                      "задержек и паттернов чанкинга реального сайта — "
                      "замержен в master 12–14 марта 2026, планируется в "
                      "v2.2; в v2.1.13 отсутствует.\n\n"),
                ("warn", "~5x медленнее официального MTProxy (1 MB/s vs "
                         "5 MB/s, issue #220); один секрет = один инстанс; "
                         "нет Ad Tag и REST API — для per-user ключей не "
                         "подходит.\n"),
            ]
        elif code == "05":
            B = [
                ("h", "Цензура и ТСПУ\n\n"),
                ("p", "Хронология 2025–2026: авг 2025 — блокировка звонков "
                      "в Telegram/WhatsApp; сен 2025 — VMess заблокирован; "
                      "дек 2025 — закон об обязательной установке ТСПУ на "
                      "все трансграничные каналы; янв 2026 — троттлинг "
                      "медиа Telegram до 128 КБ/с; 17 фев 2026 — массовые "
                      "сбои VLESS+Reality; 1 мар 2026 — РКН получил "
                      "контроль над магистральным трафиком.\n\n"),
                ("p", "Страница гайда разбирает 6 слоёв детекции ТСПУ и "
                      "как их обходить. Практика: приватный сервер, "
                      "FakeTLS-домен из ASN вашего VPS, ссылку не "
                      "публиковать.\n"),
            ]
        elif code == "08":
            B = [
                ("h", "Практики эксплуатации\n\n"),
                ("p", "Порт наружу 443 — трафик выглядит как HTTPS. "
                      "Контейнер/юнит с Restart=always / "
                      "unless-stopped.\n\n"),
                ("p", "В mtg держите включёнными anti-replay (max-size "
                      "1mib) и blocklist "
                      "iplists.firehol.org/firehol_level1 с обновлением "
                      "каждые 24h.\n\n"),
                ("p", "Мониторинг: Prometheus-метрики mtg (соединения, "
                      "трафик, replay, fronting events).\n\n"),
                ("p", "Из продакшн-runbook telemt: 3 инстанса, systemd, "
                      "client_mss=\"tspu\", UFW rate-limit, iOS "
                      "keepalive.\n\n"),
                ("p", "Секрет ротировать при любой утечке; ссылку не "
                      "публиковать публично — приватность и есть "
                      "защита.\n"),
            ]
        elif code == "09":
            B = [
                ("h", "Боты и per-user ключи\n\n"),
                ("p", "telemt — единственная реализация с REST API: юзеров "
                      "можно создавать через /v1/users без SSH. Для ботов "
                      "с per-user ключами выбор очевиден.\n\n"),
                ("p", "Варианты для mtg (1 секрет = 1 инстанс): общий "
                      "секрет на всех, суточная ротация секрета, либо mtg "
                      "как fallback-прокси при основном telemt.\n"),
            ]
        elif code == "11":
            B = [
                ("h", "Server setup: telemt (runbook)\n\n"),
                ("p", "Продакшн-схема wiki: 3 инстанса + systemd + "
                      "client_mss=\"tspu\" + UFW rate-limit + iOS "
                      "keepalive.\n\n"),
                ("p", "Ставить напрямую: обёртка An0nX/telemt-docker "
                      "своего кода не содержит.\n\n"),
                ("p", "Диагностика логов — отдельная страница (10): "
                      "JA4-фингерпринты, expected_64_got_0, детект "
                      "ТСПУ.\n"),
            ]
        else:  # 12
            B = [
                ("h", "Клиенты: как подключить\n\n"),
                ("p", "Самый простой путь — открыть ссылку "
                      "tg://proxy?server=…&port=…&secret=… в Telegram: "
                      "клиент предложит подключение одним тапом.\n\n"),
                ("p", "Desktop: Настройки → Продвинутые настройки → Тип "
                      "подключения → Use custom proxy.\n\n"),
                ("p", "Android: Настройки → Данные и память → Прокси.\n\n"),
                ("p", "iOS: Настройки → Данные и память → Прокси.\n\n"),
                ("p", "Родственные страницы wiki: /Zapret/telegram-calls, "
                      "/mtproxy/mtproxy, /mtproxy/faketls-relay-diagnosis.\n"),
            ]
        return B + tail

    # ------------------------------------------------------------------
    # Вкладка 6: О форке
    # ------------------------------------------------------------------
    def _tab_about(self):
        tab = tk.Frame(self.nb, bg=C_BG)
        self.nb.add(tab, text=" ℹ О форке ")
        self.tab_about = tab

        body = tk.Frame(tab, bg=C_BG)
        body.pack(fill="both", expand=True, padx=4, pady=4)

        card = self._card(body, "TELEGATE — что это")
        card.pack(fill="both", expand=True)
        paras = [
            "TELEGATE — форк-выжимка из экосистемы Zapret "
            "(zapret.moe, GUI-проект zapretgui): из неё оставлен только "
            "кусок про телеграм-прокси — MTProxy/MTProto, — а интерфейс, "
            "генераторы установок, конструктор ссылок и встроенный гайд "
            "написаны с нуля в собственном тёмном техно-стиле.",
            "Фактура гайда (разделы 00–11) — по мотивам wiki zapret.moe, "
            "каждая вкладка гайда даёт ссылку на полную версию страницы. "
            "Реализации: mtg v2 (дословные команды), mtprotoproxy, "
            "mtproto_proxy (Erlang), telemt; весь софт — их собственные "
            "репозитории, ссылки внутри.",
            "Лицензия: MIT. Только стандартная библиотека Python — "
            "зависимостей нет, exe собирается одним PyInstaller в "
            "GitHub Actions (workflow в репозитории).",
        ]
        for t in paras:
            tk.Label(card, text=t, font=(self.f_ui, 10), fg=C_MUTED,
                     bg=C_PANEL, wraplength=980, justify="left",
                     anchor="w").pack(fill="x", padx=14, pady=4)

        row = tk.Frame(card, bg=C_PANEL)
        row.pack(fill="x", padx=14, pady=(8, 4))
        self._btn(row, "🌐  Wiki zapret.moe (MTProto 00–11)",
                  lambda: self._open_url(WIKI_BASE + "/00-overview")).pack(
            side="left", padx=(0, 8))
        self._btn(row, "🌐  zapretgui (исходный GUI)",
                  lambda: self._open_url(
                      "https://eiigrmmmtv.zapret.moe/"
                      "zapretdiscordyoutube/zapretgui")).pack(
            side="left", padx=(0, 8))
        self._btn(row, "🌐  Канал проекта zapret",
                  lambda: self._open_url("https://telegram.me/bypassblock")
                  ).pack(side="left")

        warn = tk.Frame(card, bg="#1c1508", highlightthickness=1,
                        highlightbackground="#3a2d10")
        warn.pack(fill="x", padx=14, pady=(10, 14))
        tk.Label(warn, text="Дисклеймер", font=(self.f_ui, 10, "bold"),
                 fg=C_WARN, bg="#1c1508", anchor="w").pack(
            fill="x", padx=12, pady=(8, 2))
        tk.Label(warn, text="Инструмент предназначен для администрирования "
                            "собственного MTProxy-сервера и доступа к "
                            "Telegram. Используйте ответственно и в рамках "
                            "закона вашей страны; авторы форка не отвечают "
                            "за misuse.",
                 font=(self.f_ui, 10), fg=C_MUTED, bg="#1c1508",
                 wraplength=960, justify="left", anchor="w").pack(
            fill="x", padx=12, pady=(0, 10))


def main():
    root = tk.Tk()
    TeleGateApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()

"""Главное окно TeleGate в стиле Neon Cyberpunk v1.0 (Tunneljet / NeonLab).

Один экран, две главные кнопки: запустить прокси и открыть Telegram.
Срезы углов только top-end + bottom-start, фон статичен, глитч — только на
логотипе и крупном статусе, в футере — личное клеймо автора.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

from PyQt6.QtCore import Qt, QTimer, QUrl
from PyQt6.QtGui import QCloseEvent, QDesktopServices, QIcon
from PyQt6.QtWidgets import (
    QApplication,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPushButton,
    QSizePolicy,
    QSystemTrayIcon,
    QVBoxLayout,
    QWidget,
)

from telegate.config import (
    APP_NAME,
    APP_VERSION,
    AppPaths,
    Settings,
    build_device_proxy_url,
    build_proxy_url,
    get_paths,
    is_windows_autostart_enabled,
    load_settings,
    resource_path,
    save_settings,
    set_windows_autostart,
    tg_handler_registered,
)
from telegate.controller import ProxyController
from telegate.ui.neon_widgets import (
    CutButton,
    CutPanel,
    DiamondMark,
    GlitchText,
    GradientDivider,
    NeonBackdrop,
    PanelHeader,
    SvgMark,
    TerminalDetailLine,
    mono_font,
    mono_label,
    svg_pixmap,
)
from telegate.ui.settings_dialog import LogDialog, SettingsDialog
from telegate.ui.styles import STYLESHEET


def format_bytes(value: int | float) -> str:
    number = float(max(0, value or 0))
    units = ("Б", "КБ", "МБ", "ГБ", "ТБ")
    index = 0
    while number >= 1024 and index < len(units) - 1:
        number /= 1024.0
        index += 1
    if index == 0:
        return f"{int(number)} Б"
    text = f"{number:.1f}".replace(".", ",")
    if text.endswith(",0"):
        text = text[:-2]
    return f"{text} {units[index]}"


def format_duration(seconds: float) -> str:
    total = int(max(0, seconds or 0))
    hours, rem = divmod(total, 3600)
    minutes, secs = divmod(rem, 60)
    if hours:
        return f"{hours}:{minutes:02d}:{secs:02d}"
    return f"{minutes:02d}:{secs:02d}"


class MainWindow(QMainWindow):
    def __init__(self, controller: ProxyController | None = None, paths: AppPaths | None = None) -> None:
        super().__init__()
        self.paths = (paths or get_paths()).ensure()
        self.controller = controller or ProxyController(self.paths, parent=self)

        loaded = load_settings(self.paths)
        with_secret = loaded.with_mtproxy_secret_if_needed()
        if with_secret != loaded:
            try:
                save_settings(with_secret, self.paths)
            except OSError:
                pass
        self.settings: Settings = with_secret.normalized()

        self._running = False
        self._busy = False
        self._pending_intent = ""
        self._really_quitting = False
        self._shutdown_done = False
        self._auto_connected = False
        self._tray_notice_shown = False
        self._initial_started = False
        self._log_dialog: LogDialog | None = None
        self._transient_active = False

        self.setWindowTitle(f"{APP_NAME} — прокси для Telegram")
        self.setWindowIcon(self._app_icon())
        self.resize(580, 690)
        self.setMinimumSize(520, 645)

        self._build_ui()
        self._build_tray()
        self._connect_signals()
        self._refresh_all_visuals()

        self._hint_timer = QTimer(self)
        self._hint_timer.setSingleShot(True)
        self._hint_timer.timeout.connect(self._clear_transient)

        self._stats_timer = QTimer(self)
        self._stats_timer.setInterval(1000)
        self._stats_timer.timeout.connect(self._on_stats_timer)
        self._stats_timer.start()

    # ------------------------------------------------------------------
    # Иконка и построение окна
    # ------------------------------------------------------------------

    def _app_icon(self) -> QIcon:
        for rel in ("assets/icon.ico", "assets/icon.png"):
            path = resource_path(rel)
            if path.exists():
                icon = QIcon(str(path))
                if not icon.isNull():
                    return icon
        return QIcon()

    def _flat_button(self, text: str) -> QPushButton:
        button = QPushButton(text)
        button.setObjectName("flatButton")
        button.setCursor(Qt.CursorShape.PointingHandCursor)
        button.setFlat(True)
        return button

    def _signature_widget(self) -> QWidget:
        """Личное клеймо автора: финальный знак MZ-7 (NeonLab F1: гептагон, MZ, 0x7BE) + ARTUR0VI4 // JAMURAI."""
        wrapper = QWidget()
        layout = QHBoxLayout(wrapper)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(9)
        mark = SvgMark(resource_path("assets/mark-mz7.svg"), 50)
        mark.setToolTip("Личное клеймо автора · F1 MZ-7 · гептагон, MZ, 0x7BE")
        layout.addWidget(mark, 0, Qt.AlignmentFlag.AlignVCenter)
        label = QLabel('ARTUR0VI4 <span style="color:#FF2BD6">//</span> JAMURAI')
        label.setTextFormat(Qt.TextFormat.RichText)
        label.setFont(mono_font(12, bold=False, spacing=1.3))
        label.setStyleSheet("color: #8CA0E8; background: transparent; border: none;")
        layout.addWidget(label, 0, Qt.AlignmentFlag.AlignVCenter)
        wrapper.setToolTip("Neon Cyberpunk v1.0 · личное клеймо MZ-7 · ARTUR0VI4 // JAMURAI")
        return wrapper

    def _build_ui(self) -> None:
        self.backdrop = NeonBackdrop()
        self.setCentralWidget(self.backdrop)
        outer = QVBoxLayout(self.backdrop)
        outer.setContentsMargins(20, 16, 20, 12)
        outer.setSpacing(10)

        # --- Верхняя строка: глитч-логотип + ромб/версия ---
        header = QHBoxLayout()
        header.setSpacing(8)
        self.logo = GlitchText("TELEGATE", "cyan", pixel_size=26, spacing=4.0, glitch=True)
        header.addWidget(self.logo, 0, Qt.AlignmentFlag.AlignVCenter)
        header.addStretch(1)
        header.addWidget(DiamondMark(12, "cyan"), 0, Qt.AlignmentFlag.AlignVCenter)
        header.addWidget(mono_label(f"v{APP_VERSION}", 11, "textDim", spacing=0.8), 0, Qt.AlignmentFlag.AlignVCenter)
        outer.addLayout(header)

        # --- Терминальная панель ---
        self.panel = CutPanel(cut=22)
        panel_layout = QVBoxLayout(self.panel)
        panel_layout.setContentsMargins(1, 1, 1, 1)
        panel_layout.setSpacing(0)

        self.panel_header = PanelHeader("root@telegate:~#", f"{self.settings.host}:{self.settings.port}")
        panel_layout.addWidget(self.panel_header)

        body = QWidget()
        body_layout = QVBoxLayout(body)
        body_layout.setContentsMargins(18, 14, 18, 18)
        body_layout.setSpacing(9)
        body_layout.addWidget(mono_label("$ ./telegate --status", 13, "textDim2", spacing=0.5))

        self.status_text = GlitchText("ОФФЛАЙН", "text", pixel_size=36, spacing=2.6, glitch=True)
        body_layout.addWidget(self.status_text)

        self.detail_line = TerminalDetailLine("прокси не активен")
        body_layout.addWidget(self.detail_line)

        self.stats_label = mono_label("", 10, "textDim", spacing=0.0)
        body_layout.addWidget(self.stats_label)

        self.route_label = mono_label("", 10, "textDim2", spacing=0.0)
        self.route_label.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.route_label.setMinimumWidth(10)
        body_layout.addWidget(self.route_label)

        body_layout.addWidget(GradientDivider())

        self.hint_label = mono_label("", 11, "textDim", spacing=0.2, wrap=True)
        body_layout.addWidget(self.hint_label)
        body_layout.addStretch(1)
        panel_layout.addWidget(body, 1)
        outer.addWidget(self.panel, 1)

        # --- Primary CTA и Secondary CTA ---
        self.primary_btn = CutButton("ЗАПУСТИТЬ ПРОКСИ", mode="primary")
        self.primary_btn.clicked.connect(self._on_toggle_clicked)
        outer.addWidget(self.primary_btn)

        self.secondary_btn = CutButton("ОТКРЫТЬ В TELEGRAM", mode="secondary")
        self.secondary_btn.clicked.connect(self._open_in_telegram)
        outer.addWidget(self.secondary_btn)

        # --- Текстовые кнопки ---
        links = QHBoxLayout()
        links.setSpacing(4)
        self.copy_link_btn = self._flat_button("КОПИРОВАТЬ ССЫЛКУ")
        self.copy_link_btn.clicked.connect(self._copy_link)
        links.addWidget(self.copy_link_btn)
        self.settings_btn = self._flat_button("НАСТРОЙКИ")
        self.settings_btn.clicked.connect(self._open_settings)
        links.addWidget(self.settings_btn)
        self.log_link_btn = self._flat_button("ЖУРНАЛ")
        self.log_link_btn.clicked.connect(self._open_log)
        links.addWidget(self.log_link_btn)
        self.device_copy_btn = self._flat_button("ССЫЛКА ДЛЯ ТЕЛЕФОНА")
        self.device_copy_btn.clicked.connect(self._copy_device_link)
        self.device_copy_btn.hide()
        links.addWidget(self.device_copy_btn)
        links.addStretch(1)
        outer.addLayout(links)

        # --- Футер: «О программе» + личное клеймо ---
        footer = QHBoxLayout()
        footer.setSpacing(8)
        self.about_link_btn = self._flat_button("О ПРОГРАММЕ")
        self.about_link_btn.clicked.connect(self._show_about)
        footer.addWidget(self.about_link_btn)
        footer.addStretch(1)
        footer.addWidget(self._signature_widget(), 0, Qt.AlignmentFlag.AlignVCenter)
        outer.addLayout(footer)

    # ------------------------------------------------------------------
    # Трей
    # ------------------------------------------------------------------

    def _build_tray(self) -> None:
        self.tray: QSystemTrayIcon | None = None
        self._tray_menu: QMenu | None = None
        self.tray_available = QSystemTrayIcon.isSystemTrayAvailable()
        if not self.tray_available:
            return
        self.tray = QSystemTrayIcon(self._app_icon(), self)
        menu = QMenu(self)

        self.tray_show_action = menu.addAction("Открыть TeleGate")
        self.tray_show_action.triggered.connect(lambda: self.show_window())
        menu.addSeparator()
        self.tray_toggle_action = menu.addAction("Запустить прокси")
        self.tray_toggle_action.triggered.connect(lambda: self._on_toggle_clicked())
        self.tray_open_tg_action = menu.addAction("Открыть в Telegram")
        self.tray_open_tg_action.triggered.connect(lambda: self._open_in_telegram())
        self.tray_copy_action = menu.addAction("Копировать ссылку")
        self.tray_copy_action.triggered.connect(lambda: self._copy_link())
        menu.addSeparator()
        self.tray_settings_action = menu.addAction("Настройки…")
        self.tray_settings_action.triggered.connect(lambda: self._open_settings())
        self.tray_log_action = menu.addAction("Журнал…")
        self.tray_log_action.triggered.connect(lambda: self._open_log())
        self.tray_restart_action = menu.addAction("Перезапустить прокси")
        self.tray_restart_action.triggered.connect(lambda: self._restart_proxy())
        menu.addSeparator()
        self.tray_exit_action = menu.addAction("Выход")
        self.tray_exit_action.triggered.connect(lambda: self.quit_app())

        self._tray_menu = menu
        menu.setToolTipsVisible(True)
        self.tray.setContextMenu(menu)
        self.tray.setToolTip(f"{APP_NAME} — прокси остановлен")
        self.tray.activated.connect(self._on_tray_activated)
        self.tray.show()

    def _on_tray_activated(self, reason: QSystemTrayIcon.ActivationReason) -> None:
        if reason in (
            QSystemTrayIcon.ActivationReason.DoubleClick,
            QSystemTrayIcon.ActivationReason.Trigger,
        ):
            self.show_window()

    def _notify(self, title: str, message: str, *, warning: bool = False) -> None:
        if self.tray is None:
            return
        try:
            icon = (
                QSystemTrayIcon.MessageIcon.Warning
                if warning
                else QSystemTrayIcon.MessageIcon.Information
            )
            self.tray.showMessage(title, message, icon, 4500)
        except Exception:
            pass

    # ------------------------------------------------------------------
    # Сигналы контроллера
    # ------------------------------------------------------------------

    def _connect_signals(self) -> None:
        self.controller.running_changed.connect(self._on_running_changed)
        self.controller.busy_changed.connect(self._on_busy_changed)
        self.controller.error.connect(self._on_error)

    # ------------------------------------------------------------------
    # Действия
    # ------------------------------------------------------------------

    def start_initial(self) -> None:
        """Вызывается приложением после показа/скрытия окна."""
        if self._initial_started:
            return
        self._initial_started = True
        if self.settings.auto_start_proxy:
            QTimer.singleShot(250, self._auto_start_now)

    def _auto_start_now(self) -> None:
        if self._running or self._busy or not self.settings.auto_start_proxy:
            return
        self._pending_intent = "start"
        self.controller.start(self.settings)

    def _persist_settings(self, settings: Settings) -> None:
        if os.name == "nt" and settings.autostart_windows != is_windows_autostart_enabled():
            set_windows_autostart(settings.autostart_windows)
        try:
            save_settings(settings, self.paths)
        except OSError as exc:
            self._show_transient(f"не удалось сохранить настройки: {exc}", 5000)
        self.settings = settings

    def _on_toggle_clicked(self) -> None:
        if self._busy:
            return
        if self.controller.is_running:
            self._pending_intent = "stop"
            if not self.controller.stop():
                self._show_transient("подождите, предыдущее действие ещё выполняется…", 3000)
            return
        self._pending_intent = "start"
        if not self.controller.start(self.settings):
            self._show_transient("подождите, предыдущее действие ещё выполняется…", 3000)

    def _restart_proxy(self) -> None:
        if self._busy:
            return
        if not self.controller.is_running:
            self._show_transient("прокси не запущен", 3000)
            return
        self._pending_intent = "restart"
        self.controller.log("Перезапуск прокси по запросу пользователя.")
        if not self.controller.restart(self.settings):
            self._show_transient("подождите, предыдущее действие ещё выполняется…", 3000)

    def _open_settings(self) -> None:
        if self._busy:
            self._show_transient("подождите, прокси сейчас перезапускается…", 3000)
            return
        dialog = SettingsDialog(self.settings, self)
        if dialog.exec() != SettingsDialog.DialogCode.Accepted:
            return
        new_settings = dialog.settings
        was_running = self.controller.is_running
        self._persist_settings(new_settings)
        self._refresh_link_preview()
        if was_running:
            self._pending_intent = "restart"
            if not self.controller.restart(new_settings):
                self._show_transient("подождите, предыдущее действие ещё выполняется…", 3000)
                return
            self._show_transient("настройки сохранены · перезапуск прокси…", 4000)
        else:
            self._show_transient("настройки сохранены", 4000)
            self._refresh_all_visuals()

    def _open_log(self) -> None:
        if self._log_dialog is None:
            self._log_dialog = LogDialog(self.controller, self.paths, self)
        if self._log_dialog.isMinimized():
            self._log_dialog.showNormal()
        else:
            self._log_dialog.show()
        self._log_dialog.raise_()
        self._log_dialog.activateWindow()

    def _show_about(self) -> None:
        box = QMessageBox(self)
        box.setWindowTitle(f"О {APP_NAME}")
        box.setIconPixmap(svg_pixmap(resource_path("assets/mark-mz7.svg"), 120))
        box.setTextFormat(Qt.TextFormat.RichText)
        box.setText(
            f"<b><span style='color:#00F0FF'>TELEGATE {APP_VERSION}</span></b><br><br>"
            "Минимальный локальный прокси для Telegram для Windows: одна кнопка «Запустить» "
            "и одна кнопка «Открыть в Telegram».<br><br>"
            "Движок Telegram-прокси взят из <b>Zapret GUI</b> (MIT, censorliber): "
            "WSS-релеи Telegram, фронты Cloudflare, воркеры-туннели, режимы SOCKS5 и MTProxy.<br><br>"
            "Дизайн: <b><span style='color:#7FF6FF'>Neon Cyberpunk v1.0</span></b> "
            "(Tunneljet / NeonLab).<br>"
            "Иконка приложения: оригинальный самолётик Telegram в нашем клейме-гептагоне F1 "
            "с подписью MZ 0x7BE.<br><br>"
            "<span style='color:#8CA0E8'>личное клеймо F1 · MZ-7 · 0x7BE:</span><br>"
            "<b><span style='color:#C9FBFF'>ARTUR0VI4</span> "
            "<span style='color:#FF2BD6'>//</span> "
            "<span style='color:#7B5CFF'>JAMURAI</span></b>"
        )
        box.setStandardButtons(QMessageBox.StandardButton.Ok)
        box.exec()

    # ------------------------------------------------------------------
    # Сигналы контроллера
    # ------------------------------------------------------------------

    def _on_running_changed(self, running: bool) -> None:
        self._running = bool(running)
        if self._running and self.settings.auto_connect_telegram and not self._auto_connected:
            self._auto_connected = True
            QTimer.singleShot(400, self._open_in_telegram)
        self._refresh_all_visuals()

    def _on_busy_changed(self, busy: bool) -> None:
        self._busy = bool(busy)
        if not self._busy:
            intent = self._pending_intent
            self._pending_intent = ""
            if self.tray is not None and not self.isVisible():
                if self._running and intent in ("start", "restart"):
                    self._notify(
                        APP_NAME,
                        f"Прокси запущен: {self.settings.host}:{self.settings.port} · "
                        f"{'MTProxy' if self.settings.mode == 'mtproxy' else 'SOCKS5'}",
                    )
                elif not self._running and intent == "stop":
                    self._notify(APP_NAME, "Прокси остановлен.")
        self._refresh_all_visuals()

    def _on_error(self, message: str) -> None:
        self.controller.log(f"Ошибка: {message}")
        if self.isVisible():
            QMessageBox.warning(self, APP_NAME, message)
        else:
            self._notify(APP_NAME, message, warning=True)
        self._refresh_all_visuals()

    # ------------------------------------------------------------------
    # Отрисовка состояния
    # ------------------------------------------------------------------

    def _mode_label(self) -> str:
        return "MTProxy" if self.settings.mode == "mtproxy" else "SOCKS5"

    def _refresh_all_visuals(self) -> None:
        self._refresh_status_visuals()
        self._refresh_link_preview()
        self._refresh_controls_enabled()
        self._update_stats_visuals(self.controller.stats_snapshot())
        self._refresh_tray()
        self._refresh_hint()

    def _refresh_status_visuals(self) -> None:
        address = f"{self.settings.host}:{self.settings.port}"
        self.panel_header.set_right_text(address)

        if self._busy:
            if self._pending_intent == "stop":
                self.status_text.setText("ОФФЛАЙН")
                self.status_text.setColor("text")
                detail = "останавливаем прокси…"
            elif self._pending_intent == "restart":
                self.status_text.setText("ЗАПУСК")
                self.status_text.setColor("amber")
                detail = "перезапускаем прокси…"
            else:
                self.status_text.setText("ЗАПУСК")
                self.status_text.setColor("amber")
                detail = "устанавливаем маршрут…"
        elif self._running:
            self.status_text.setText("ОНЛАЙН")
            self.status_text.setColor("cyan")
            detail = f"прокси активен · {address}"
        else:
            self.status_text.setText("ОФФЛАЙН")
            self.status_text.setColor("text")
            detail = "прокси не активен"
        self.detail_line.setText(detail)

    def _refresh_controls_enabled(self) -> None:
        busy = self._busy
        running = self._running

        self.primary_btn.setEnabled(not busy)
        self.primary_btn.set_busy(busy and self._pending_intent in ("start", "restart"))
        if self._pending_intent == "stop" and busy:
            self.primary_btn.setText("ОСТАНОВИТЬ ПРОКСИ")
        else:
            self.primary_btn.setText("ОСТАНОВИТЬ ПРОКСИ" if running else "ЗАПУСТИТЬ ПРОКСИ")

        self.secondary_btn.setEnabled(running and not busy)
        self.secondary_btn.setToolTip(
            "Открыть ссылку в Telegram и подключить прокси." if running and not busy
            else "Сначала запустите прокси."
        )
        self.copy_link_btn.setEnabled(True)
        self.settings_btn.setEnabled(not busy)
        self.log_link_btn.setEnabled(True)
        self.about_link_btn.setEnabled(True)
        self.device_copy_btn.setEnabled(bool(self._device_link()))

        if self.tray is not None:
            self.tray_toggle_action.setEnabled(not busy)
            self.tray_toggle_action.setText("Остановить прокси" if running else "Запустить прокси")
            self.tray_open_tg_action.setEnabled(running and not busy)
            self.tray_open_tg_action.setToolTip(
                "Откроет ссылку tg:// в Telegram и добавит локальный прокси."
                if running else "Сначала запустите прокси."
            )
            self.tray_restart_action.setEnabled(running and not busy)
            self.tray_settings_action.setEnabled(not busy)
            self.tray_log_action.setEnabled(True)
            self.tray_show_action.setEnabled(True)
            self.tray_copy_action.setEnabled(True)

    def _refresh_tray(self) -> None:
        if self.tray is None:
            return
        state = "прокси работает" if self._running else "прокси остановлен"
        self.tray.setToolTip(f"{APP_NAME} — {state}")
        self.tray_copy_action.setToolTip(build_proxy_url(self.settings))

    def _device_link(self) -> str:
        return build_device_proxy_url(self.settings)

    def _refresh_link_preview(self) -> None:
        link = build_proxy_url(self.settings)
        self.copy_link_btn.setToolTip(link)
        device_link = self._device_link()
        if device_link:
            self.device_copy_btn.show()
            self.device_copy_btn.setToolTip(device_link)
        else:
            self.device_copy_btn.hide()
            self.device_copy_btn.setToolTip("")

    def _update_stats_visuals(self, snapshot: dict) -> None:
        if not snapshot.get("running"):
            self.stats_label.setText(
                "подключения: 0/0   принято: 0 Б   отправлено: 0 Б   время: 00:00"
            )
            self.route_label.setText("маршрут: WSS-релеи Telegram · Cloudflare · туннели")
            self.route_label.setToolTip("")
            return
        active = int(snapshot.get("active_connections", 0))
        total = int(snapshot.get("total_connections", 0))
        recv = format_bytes(snapshot.get("bytes_received", 0))
        sent = format_bytes(snapshot.get("bytes_sent", 0))
        uptime = format_duration(snapshot.get("uptime_seconds", 0))
        self.stats_label.setText(
            f"подключения: {active}/{total}   принято: {recv}   отправлено: {sent}   время: {uptime}"
        )
        route = snapshot.get("last_route")
        if isinstance(route, dict):
            media = " · медиа" if route.get("is_media") else ""
            status = str(route.get("status") or "").strip()
            reason = str(route.get("reason") or "").strip()
            text = f"маршрут: {route.get('route') or '—'} · DC{route.get('dc')}{media}"
            if status:
                text += f" · {status}"
            if reason:
                text += f" ({reason})"
            self.route_label.setText(text)
            self.route_label.setToolTip(text)
        else:
            self.route_label.setText("маршрут: ожидаем подключения Telegram…")
            self.route_label.setToolTip("")

    def _on_stats_timer(self) -> None:
        self._update_stats_visuals(self.controller.stats_snapshot())

    # ------------------------------------------------------------------
    # Строка-подсказка и временные сообщения
    # ------------------------------------------------------------------

    def _compute_hint(self) -> str:
        if self._busy:
            if self._pending_intent == "stop":
                return "останавливаем прокси…"
            if self._pending_intent == "restart":
                return "перезапускаем прокси…"
            return "устанавливаем маршрут…"
        if self._running:
            return "нажмите «ОТКРЫТЬ В TELEGRAM» — Telegram добавит прокси"
        return "нажмите «ЗАПУСТИТЬ ПРОКСИ» — прокси запустится автоматически"

    def _refresh_hint(self) -> None:
        if self._transient_active:
            return
        self.hint_label.setText(self._compute_hint())

    def _show_transient(self, text: str, ms: int = 4000) -> None:
        self._transient_active = True
        self.hint_label.setText(text)
        self._hint_timer.start(int(ms))

    def _clear_transient(self) -> None:
        self._transient_active = False
        self._refresh_hint()

    # ------------------------------------------------------------------
    # Ссылки и буфер обмена
    # ------------------------------------------------------------------

    def _copy_text(self, text: str, message: str) -> None:
        clipboard = QApplication.clipboard()
        if clipboard is not None:
            clipboard.setText(text)
        self._show_transient(message)

    def _copy_link(self) -> None:
        self._copy_text(build_proxy_url(self.settings), "ссылка скопирована в буфер обмена")

    def _copy_device_link(self) -> None:
        link = self._device_link()
        if not link:
            self._show_transient("адрес компьютера в локальной сети не найден", 4000)
            return
        self._copy_text(link, "ссылка для телефона скопирована в буфер обмена")

    def _open_in_telegram(self) -> None:
        if not self._running:
            self._show_transient("сначала запустите прокси", 3000)
            return
        link = build_proxy_url(self.settings)
        if not tg_handler_registered():
            self._copy_text(link, "telegram не найден — ссылка скопирована в буфер обмена")
            QMessageBox.information(
                self,
                "Telegram не найден",
                "В Windows не зарегистрирован обработчик ссылок tg:// (обычно его создаёт Telegram Desktop).\n\n"
                "Ссылка уже скопирована в буфер обмена — отправьте её себе в «Избранное» и нажмите на неё в Telegram.",
            )
            return
        launched = False
        error_text = ""
        if os.name == "nt":
            try:
                os.startfile(link)  # type: ignore[attr-defined]
                launched = True
            except Exception as exc:
                error_text = str(exc)
                # Для MSIX/Store-версии Telegram иногда помогает запуск через оболочку.
                try:
                    subprocess.Popen(["explorer.exe", link])
                    launched = True
                except Exception as exc2:
                    error_text = f"{error_text}; {exc2}"
        else:
            launched = bool(QDesktopServices.openUrl(QUrl(link)))
        if launched:
            self._show_transient("ссылка отправлена в Telegram")
            return
        self._copy_text(link, "не удалось открыть Telegram — ссылка скопирована")
        QMessageBox.warning(
            self,
            APP_NAME,
            "Не удалось открыть Telegram автоматически.\n"
            f"Ссылка скопирована в буфер обмена — отправьте её себе в «Избранное».\n\n{error_text}",
        )

    # ------------------------------------------------------------------
    # Окно и выход
    # ------------------------------------------------------------------

    def show_window(self) -> None:
        if self.isMinimized():
            self.showNormal()
        else:
            self.show()
        self.raise_()
        self.activateWindow()

    def shutdown_controller(self) -> None:
        if self._shutdown_done:
            return
        self._shutdown_done = True
        try:
            self.controller.shutdown()
        except Exception:
            pass

    def quit_app(self) -> None:
        if self._really_quitting:
            return
        self._really_quitting = True
        self.shutdown_controller()
        if self.tray is not None:
            self.tray.hide()
        if self._log_dialog is not None:
            self._log_dialog.close()
        QApplication.quit()

    def closeEvent(self, event: QCloseEvent) -> None:
        if self._really_quitting:
            self.shutdown_controller()
            event.accept()
            return
        if self.settings.minimize_to_tray and self.tray is not None and self.tray.isVisible():
            event.ignore()
            self.hide()
            if not self._tray_notice_shown:
                self._tray_notice_shown = True
                self._notify(
                    APP_NAME,
                    "Приложение свёрнуто в трей и продолжает работать. Выход — через меню значка в трее.",
                )
            return
        self._really_quitting = True
        self.shutdown_controller()
        if self.tray is not None:
            self.tray.hide()
        if self._log_dialog is not None:
            self._log_dialog.close()
        event.accept()
        QApplication.quit()


def apply_app_style(app: QApplication) -> None:
    assets = str(resource_path("assets")).replace("\\", "/")
    app.setStyleSheet(STYLESHEET.replace("__ASSET_DIR__", assets))


__all__ = ["MainWindow", "apply_app_style", "format_bytes", "format_duration"]

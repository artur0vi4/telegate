"""Диалоги TeleGate: настройки (основные + продвинутые) и журнал."""

from __future__ import annotations

import os
from pathlib import Path

from PyQt6.QtCore import Qt, QUrl
from PyQt6.QtGui import QDesktopServices, QTextCursor
from PyQt6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from telegate.config import (
    APP_NAME,
    Settings,
    normalize_dc_ip,
    normalize_domains,
    validation_errors,
)
from telegate.controller import ProxyController, read_log_tail
from telegate.engine.proxy.dc_map import parse_dc_endpoint_overrides
from telegate.engine.proxy.mtproxy import generate_secret, normalize_secret
from telegate.ui.neon_widgets import CutButton, CutPanel, mono_label
from telegate.ui.widgets import (
    add_grid_row,
    make_grid,
    make_group,
    make_hint,
    make_label,
    make_spin,
    wrap_scroll,
)


def _tokens_count(raw: str) -> int:
    return len([part for part in raw.replace(",", " ").replace(";", " ").split() if part.strip()])


class SettingsDialog(QDialog):
    """Настройки прокси. Основное — на первой вкладке, всё остальное — на второй."""

    def __init__(self, settings: Settings, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Настройки TeleGate")
        self.setModal(True)
        self.resize(780, 670)
        self.setMinimumSize(700, 580)

        self._original = settings
        self.settings: Settings = settings
        self._loading = False

        root = QVBoxLayout(self)
        root.setContentsMargins(12, 12, 12, 12)
        root.setSpacing(0)
        self.panel = CutPanel(cut=20)
        root.addWidget(self.panel)

        outer = QVBoxLayout(self.panel)
        outer.setContentsMargins(16, 14, 16, 14)
        outer.setSpacing(12)
        outer.addWidget(mono_label("root@telegate:~# настройки", 15, "cyanSoft", bold=True, spacing=1.4))

        tabs = QTabWidget()
        tabs.addTab(wrap_scroll(self._build_basic_page()), "ОСНОВНЫЕ")
        tabs.addTab(wrap_scroll(self._build_advanced_page()), "ПРОДВИНУТЫЕ")
        outer.addWidget(tabs, 1)

        buttons = QHBoxLayout()
        buttons.setSpacing(10)
        buttons.addWidget(make_hint("стандартные значения подходят большинству сетей"), 1)
        cancel_btn = QPushButton("ОТМЕНА")
        cancel_btn.clicked.connect(self.reject)
        buttons.addWidget(cancel_btn)
        save_btn = CutButton(
            "СОХРАНИТЬ",
            mode="primary",
            cut=12,
            button_height=40,
            font_px=13,
            spacing=1.4,
            min_width=160,
        )
        save_btn.setDefault(True)
        save_btn.clicked.connect(self._on_accept)
        buttons.addWidget(save_btn)
        outer.addLayout(buttons)

        self._load_form(settings)
        self._update_mode_fields()
        self._update_advanced_fields()

    # ------------------------------------------------------------------
    # Страница «Основные»
    # ------------------------------------------------------------------

    def _build_basic_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(14, 12, 14, 14)
        layout.setSpacing(12)

        main_group, main_layout = make_group("// ОСНОВНЫЕ НАСТРОЙКИ")
        grid = make_grid()
        row = 0

        self.mode_combo = QComboBox()
        self.mode_combo.addItem("SOCKS5 (рекомендуется)", "socks5")
        self.mode_combo.addItem("MTProxy (с секретом)", "mtproxy")
        self.mode_combo.currentIndexChanged.connect(self._on_mode_changed)

        self.port_spin = make_spin(
            1024,
            65535,
            1353,
            tooltip="Локальный порт прокси. По умолчанию 1353, как в Zapret GUI.",
            minimum_width=110,
        )
        mode_port_row = QWidget()
        mode_port_layout = QHBoxLayout(mode_port_row)
        mode_port_layout.setContentsMargins(0, 0, 0, 0)
        mode_port_layout.setSpacing(10)
        mode_port_layout.addWidget(self.mode_combo, 3)
        mode_port_layout.addWidget(make_label("Порт", "fieldLabel"))
        mode_port_layout.addWidget(self.port_spin, 1)
        add_grid_row(grid, row, "Режим и порт", mode_port_row)
        row += 1

        self.host_combo = QComboBox()
        self.host_combo.addItem("127.0.0.1 — только этот компьютер", "127.0.0.1")
        self.host_combo.addItem("0.0.0.0 — вся домашняя сеть (для телефона)", "0.0.0.0")
        self.host_combo.setToolTip("Адрес, на котором слушает локальный прокси.")
        add_grid_row(grid, row, "Адрес", self.host_combo)
        row += 1

        self.mode_hint = make_hint("")
        grid.addWidget(self.mode_hint, row, 1)
        row += 1
        main_layout.addLayout(grid)

        # Поля MTProxy: показываются только в режиме MTProxy.
        self.mtproxy_fields = QWidget()
        mt_grid = make_grid()
        mt_row = 0

        secret_row = QWidget()
        secret_layout = QHBoxLayout(secret_row)
        secret_layout.setContentsMargins(0, 0, 0, 0)
        secret_layout.setSpacing(8)
        self.secret_edit = QLineEdit()
        self.secret_edit.setMaxLength(32)
        self.secret_edit.setPlaceholderText("32 шестнадцатеричных символа")
        self.secret_edit.setToolTip("Секрет MTProxy (32 hex-символа). Telegram использует его как ключ подключения.")
        secret_layout.addWidget(self.secret_edit, 1)
        self.secret_new_btn = QPushButton("Новый")
        self.secret_new_btn.setObjectName("smallButton")
        self.secret_new_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.secret_new_btn.clicked.connect(self._generate_secret_clicked)
        secret_layout.addWidget(self.secret_new_btn)
        add_grid_row(mt_grid, mt_row, "Секрет MTProxy", secret_row)
        mt_row += 1

        self.fake_tls_edit = QLineEdit()
        self.fake_tls_edit.setPlaceholderText("например, www.cloudflare.com")
        self.fake_tls_edit.setToolTip("Домен для маскировки Fake TLS. Только для MTProxy и своего домена с Nginx.")
        add_grid_row(mt_grid, mt_row, "Домен Fake TLS", self.fake_tls_edit)
        mt_row += 1

        self.proxy_protocol_check = QCheckBox("Proxy protocol для Nginx (только для своего сервера)")
        self.proxy_protocol_check.setToolTip("Включайте только если Nginx передаёт MTProxy через proxy_protocol.")
        mt_grid.addWidget(self.proxy_protocol_check, mt_row, 1)
        mt_row += 1
        self.mtproxy_fields.setLayout(mt_grid)
        self.mtproxy_fields.layout().setContentsMargins(0, 4, 0, 0)
        main_layout.addWidget(self.mtproxy_fields)
        layout.addWidget(main_group)

        behavior_group, behavior_layout = make_group("// ПОВЕДЕНИЕ")
        behavior_grid = QGridLayout()
        behavior_grid.setContentsMargins(0, 0, 0, 0)
        behavior_grid.setHorizontalSpacing(22)
        behavior_grid.setVerticalSpacing(8)
        self.auto_start_check = QCheckBox("Запускать прокси при открытии TeleGate")
        self.auto_connect_check = QCheckBox("Открывать Telegram при первом запуске прокси")
        self.auto_connect_check.setToolTip("При первом запуске прокси TeleGate откроет ссылку tg:// в Telegram.")
        self.minimize_tray_check = QCheckBox("Сворачивать окно в трей")
        self.minimize_tray_check.setToolTip("При закрытии окна прокси продолжает работать в трее.")
        self.start_minimized_check = QCheckBox("Запускать свёрнутым в трей")
        self.start_minimized_check.setToolTip("Удобно вместе с автозапуском Windows: окно не будет мешать при старте.")
        self.autostart_windows_check = QCheckBox("Автозапуск при входе в Windows")
        behavior_grid.addWidget(self.auto_start_check, 0, 0)
        behavior_grid.addWidget(self.auto_connect_check, 1, 0)
        behavior_grid.addWidget(self.minimize_tray_check, 2, 0)
        behavior_grid.addWidget(self.start_minimized_check, 3, 0)
        behavior_grid.addWidget(self.autostart_windows_check, 4, 0)
        behavior_grid.setColumnStretch(0, 1)
        behavior_layout.addLayout(behavior_grid)
        layout.addWidget(behavior_group)
        layout.addStretch(1)
        return page

    # ------------------------------------------------------------------
    # Страница «Продвинутые»
    # ------------------------------------------------------------------

    def _build_advanced_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(14, 12, 14, 14)
        layout.setSpacing(12)

        # Внешний SOCKS5
        upstream_group, upstream_layout = make_group("// ВНЕШНИЙ SOCKS5-ПРОКСИ (НЕОБЯЗАТЕЛЬНО)")
        self.upstream_enable_check = QCheckBox("Использовать внешний прокси")
        self.upstream_enable_check.setToolTip("Резервный SOCKS5, если часть серверов Telegram не отвечает.")
        self.upstream_enable_check.toggled.connect(self._update_advanced_fields)
        upstream_layout.addWidget(self.upstream_enable_check)
        grid = make_grid()
        row = 0

        self.upstream_mode_combo = QComboBox()
        self.upstream_mode_combo.addItem("Сначала WSS, внешний прокси как запасной", "fallback")
        self.upstream_mode_combo.addItem("Весь TCP только через внешний прокси", "always")
        self.upstream_mode_combo.setToolTip(
            "Если выключено — сначала WSS, а SOCKS5 подключается, только когда WSS не ответил."
        )
        add_grid_row(grid, row, "Режим", self.upstream_mode_combo)
        row += 1

        self.upstream_host_edit = QLineEdit()
        self.upstream_host_edit.setPlaceholderText("IP-адрес или домен SOCKS5-сервера")
        add_grid_row(grid, row, "Адрес", self.upstream_host_edit)
        row += 1

        self.upstream_port_spin = make_spin(1, 65535, 1080)
        add_grid_row(grid, row, "Порт", self.upstream_port_spin)
        row += 1

        self.upstream_user_edit = QLineEdit()
        self.upstream_user_edit.setPlaceholderText("Если сервер просит вход")
        add_grid_row(grid, row, "Логин", self.upstream_user_edit)
        row += 1

        self.upstream_password_edit = QLineEdit()
        self.upstream_password_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.upstream_password_edit.setPlaceholderText("Если сервер просит вход")
        add_grid_row(grid, row, "Пароль", self.upstream_password_edit)
        row += 1

        self.upstream_udp_check = QCheckBox("Звонки через SOCKS5 UDP (экспериментально, сервер должен поддерживать UDP)")
        grid.addWidget(self.upstream_udp_check, row, 1)
        row += 1
        upstream_layout.addLayout(grid)
        layout.addWidget(upstream_group)

        # Cloudflare
        cf_group, cf_layout = make_group("// СВОИ ДОМЕНЫ CLOUDFLARE (НЕОБЯЗАТЕЛЬНО)")
        self.cloudflare_enable_check = QCheckBox("Пробовать свои Cloudflare-домены раньше встроенных фронтов")
        self.cloudflare_enable_check.setToolTip(
            "Встроенные фронты Cloudflare работают всегда. Свои домены пробуются раньше них."
        )
        self.cloudflare_enable_check.toggled.connect(self._update_advanced_fields)
        cf_layout.addWidget(self.cloudflare_enable_check)
        cf_grid = make_grid()
        self.cloudflare_domains_edit = QLineEdit()
        self.cloudflare_domains_edit.setPlaceholderText("example.com, example2.com")
        add_grid_row(cf_grid, 0, "Домены", self.cloudflare_domains_edit)
        cf_grid.addWidget(
            make_hint("Домены в зоне Cloudflare с записями kws1…kws5 и kws203 (через запятую или пробел)."),
            1,
            1,
        )
        self.cloudflare_worker_enable_check = QCheckBox("Пробовать свой Cloudflare Worker")
        self.cloudflare_worker_enable_check.setToolTip(
            "Свой Worker пробуется раньше встроенных фронтов и туннеля."
        )
        self.cloudflare_worker_enable_check.toggled.connect(self._update_advanced_fields)
        cf_grid.addWidget(self.cloudflare_worker_enable_check, 2, 0, 1, 2)
        self.cloudflare_worker_domains_edit = QLineEdit()
        self.cloudflare_worker_domains_edit.setPlaceholderText("name.workers.dev")
        add_grid_row(cf_grid, 3, "Домены Worker", self.cloudflare_worker_domains_edit)
        cf_layout.addLayout(cf_grid)
        layout.addWidget(cf_group)

        # Сеть
        net_group, net_layout = make_group("// СЕТЬ")
        net_grid = make_grid()
        row = 0
        self.dc_ip_edit = QLineEdit()
        self.dc_ip_edit.setPlaceholderText("4:149.154.167.220, 2:149.154.167.220")
        self.dc_ip_edit.setToolTip("Необязательно. Свои IP дата-центров Telegram в формате DC:IP.")
        add_grid_row(net_grid, row, "DC → IP", self.dc_ip_edit)
        row += 1
        net_grid.addWidget(
            make_hint("Необязательно. Пример: 4:149.154.167.220 (через запятую или пробел)."),
            row,
            1,
        )
        row += 1

        self.pool_spin = make_spin(
            0,
            32,
            4,
            tooltip="Сколько запасных WSS-соединений держать наготове. Обычно 4.",
        )
        add_grid_row(net_grid, row, "Пул WSS", self.pool_spin)
        row += 1

        self.buffer_spin = make_spin(
            4,
            4096,
            256,
            suffix=" КБ",
            tooltip="Размер сетевого буфера на сокет. Обычно хватает 256 КБ.",
        )
        add_grid_row(net_grid, row, "Буфер", self.buffer_spin)
        row += 1
        net_layout.addLayout(net_grid)
        layout.addWidget(net_group)
        layout.addStretch(1)
        return page

    # ------------------------------------------------------------------
    # Загрузка / сбор формы
    # ------------------------------------------------------------------

    def _load_form(self, settings: Settings) -> None:
        self._loading = True
        try:
            index = self.mode_combo.findData(settings.mode)
            self.mode_combo.setCurrentIndex(index if index >= 0 else 0)

            host_index = self.host_combo.findData(settings.host)
            if host_index < 0:
                self.host_combo.addItem(f"{settings.host} — свой адрес", settings.host)
                host_index = self.host_combo.findData(settings.host)
            self.host_combo.setCurrentIndex(host_index if host_index >= 0 else 0)

            self.port_spin.setValue(settings.port)
            self.secret_edit.setText(settings.mtproxy_secret)
            self.fake_tls_edit.setText(settings.fake_tls_domain)
            self.proxy_protocol_check.setChecked(settings.proxy_protocol)

            self.auto_start_check.setChecked(settings.auto_start_proxy)
            self.auto_connect_check.setChecked(settings.auto_connect_telegram)
            self.minimize_tray_check.setChecked(settings.minimize_to_tray)
            self.start_minimized_check.setChecked(settings.start_minimized)
            self.autostart_windows_check.setChecked(settings.autostart_windows)

            self.upstream_enable_check.setChecked(settings.upstream_enabled)
            up_index = self.upstream_mode_combo.findData(settings.upstream_mode)
            self.upstream_mode_combo.setCurrentIndex(up_index if up_index >= 0 else 0)
            self.upstream_host_edit.setText(settings.upstream_host)
            self.upstream_port_spin.setValue(settings.upstream_port)
            self.upstream_user_edit.setText(settings.upstream_user)
            self.upstream_password_edit.setText(settings.upstream_password)
            self.upstream_udp_check.setChecked(settings.upstream_udp_enabled)

            self.cloudflare_enable_check.setChecked(settings.cloudflare_enabled)
            self.cloudflare_domains_edit.setText(", ".join(settings.cloudflare_domains))
            self.cloudflare_worker_enable_check.setChecked(settings.cloudflare_worker_enabled)
            self.cloudflare_worker_domains_edit.setText(", ".join(settings.cloudflare_worker_domains))

            self.dc_ip_edit.setText(", ".join(settings.dc_ip))
            self.pool_spin.setValue(settings.pool_size)
            self.buffer_spin.setValue(settings.buffer_kb)
        finally:
            self._loading = False

    def _collect_form(self) -> tuple[Settings | None, list[str]]:
        mode = self.mode_combo.currentData() or "socks5"
        if mode == "mtproxy" and not normalize_secret(self.secret_edit.text()):
            self.secret_edit.setText(generate_secret())
        host = self.host_combo.currentData() or self.host_combo.currentText().strip()

        raw_cf = self.cloudflare_domains_edit.text()
        raw_worker = self.cloudflare_worker_domains_edit.text()
        raw_dc = self.dc_ip_edit.text()

        settings = Settings(
            mode=mode,
            host=host,
            port=int(self.port_spin.value()),
            mtproxy_secret=self.secret_edit.text().strip().lower(),
            fake_tls_domain=self.fake_tls_edit.text().strip(),
            proxy_protocol=self.proxy_protocol_check.isChecked(),
            auto_start_proxy=self.auto_start_check.isChecked(),
            auto_connect_telegram=self.auto_connect_check.isChecked(),
            minimize_to_tray=self.minimize_tray_check.isChecked(),
            start_minimized=self.start_minimized_check.isChecked(),
            autostart_windows=self.autostart_windows_check.isChecked(),
            upstream_enabled=self.upstream_enable_check.isChecked(),
            upstream_host=self.upstream_host_edit.text().strip(),
            upstream_port=int(self.upstream_port_spin.value()),
            upstream_user=self.upstream_user_edit.text().strip(),
            upstream_password=self.upstream_password_edit.text(),
            upstream_mode=self.upstream_mode_combo.currentData() or "fallback",
            upstream_udp_enabled=self.upstream_udp_check.isChecked(),
            cloudflare_enabled=self.cloudflare_enable_check.isChecked(),
            cloudflare_domains=normalize_domains(raw_cf),
            cloudflare_worker_enabled=self.cloudflare_worker_enable_check.isChecked(),
            cloudflare_worker_domains=normalize_domains(raw_worker),
            dc_ip=normalize_dc_ip(raw_dc),
            pool_size=int(self.pool_spin.value()),
            buffer_kb=int(self.buffer_spin.value()),
        )

        errors = validation_errors(settings)
        cf_tokens = _tokens_count(raw_cf)
        if cf_tokens and len(settings.cloudflare_domains) != cf_tokens:
            errors.append("Некоторые домены Cloudflare указаны неверно. Пример: example.com")
        worker_tokens = _tokens_count(raw_worker)
        if worker_tokens and len(settings.cloudflare_worker_domains) != worker_tokens:
            errors.append("Некоторые домены Worker указаны неверно. Пример: name.workers.dev")
        dc_tokens = _tokens_count(raw_dc)
        if dc_tokens and len(parse_dc_endpoint_overrides(list(settings.dc_ip))) != dc_tokens:
            errors.append("Запись DC → IP указана неверно. Пример: 4:149.154.167.220")

        if errors:
            return None, errors
        return settings.normalized(), []

    # ------------------------------------------------------------------
    # Реакции на изменения формы
    # ------------------------------------------------------------------

    def _on_mode_changed(self, *_args) -> None:
        self._update_mode_fields()
        if self._loading:
            return

    def _update_mode_fields(self) -> None:
        mode = self.mode_combo.currentData() or "socks5"
        is_mtproxy = mode == "mtproxy"
        self.mtproxy_fields.setVisible(is_mtproxy)
        if is_mtproxy:
            self.mode_hint.setText(
                "Telegram подключается по tg://proxy. Fake TLS и Proxy protocol — только для своего домена с Nginx."
            )
            if not normalize_secret(self.secret_edit.text()):
                self.secret_edit.setText(generate_secret())
        else:
            self.mode_hint.setText(
                "Трафик идёт через WSS-релеи, фронты Cloudflare и туннели — движок Zapret GUI."
            )

    def _update_advanced_fields(self, *_args) -> None:
        upstream_on = self.upstream_enable_check.isChecked()
        for widget in (
            self.upstream_mode_combo,
            self.upstream_host_edit,
            self.upstream_port_spin,
            self.upstream_user_edit,
            self.upstream_password_edit,
            self.upstream_udp_check,
        ):
            widget.setEnabled(upstream_on)
        self.cloudflare_domains_edit.setEnabled(self.cloudflare_enable_check.isChecked())
        self.cloudflare_worker_domains_edit.setEnabled(self.cloudflare_worker_enable_check.isChecked())

    def _generate_secret_clicked(self) -> None:
        self.secret_edit.setText(generate_secret())

    def _on_accept(self) -> None:
        settings, errors = self._collect_form()
        if settings is None:
            box = QMessageBox(self)
            box.setIcon(QMessageBox.Icon.Warning)
            box.setWindowTitle("Проверьте настройки")
            box.setText("Не удалось сохранить настройки:")
            box.setInformativeText("\n".join(f"• {item}" for item in errors))
            box.exec()
            return
        self.settings = settings
        self.accept()


class LogDialog(QDialog):
    """Окно журнала: последние строки из файла + новые события в реальном времени."""

    def __init__(
        self,
        controller: ProxyController,
        paths,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.controller = controller
        self.paths = paths
        self._shown = False
        self.setWindowTitle("Журнал TeleGate")
        self.resize(880, 580)
        self.setMinimumSize(660, 440)

        root = QVBoxLayout(self)
        root.setContentsMargins(12, 12, 12, 12)
        root.setSpacing(0)
        self.panel = CutPanel(cut=20)
        root.addWidget(self.panel)

        layout = QVBoxLayout(self.panel)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(9)
        layout.addWidget(mono_label("root@telegate:~# журнал", 15, "cyanSoft", bold=True, spacing=1.4))

        top = QHBoxLayout()
        top.setSpacing(8)
        self.clear_btn = QPushButton("ОЧИСТИТЬ")
        self.clear_btn.setObjectName("smallButton")
        self.clear_btn.clicked.connect(self._clear_view)
        top.addWidget(self.clear_btn)
        open_file_btn = QPushButton("ОТКРЫТЬ ФАЙЛ ЖУРНАЛА")
        open_file_btn.setObjectName("smallButton")
        open_file_btn.clicked.connect(self._open_log_file)
        top.addWidget(open_file_btn)
        open_folder_btn = QPushButton("ПАПКА ДАННЫХ")
        open_folder_btn.setObjectName("smallButton")
        open_folder_btn.clicked.connect(self._open_data_folder)
        top.addWidget(open_folder_btn)
        top.addStretch(1)
        layout.addLayout(top)
        path_label = mono_label(str(self.paths.log_file), 9, "textDim", spacing=0.2)
        path_label.setObjectName("pathLabel")
        path_label.setToolTip(str(self.paths.log_file))
        layout.addWidget(path_label)

        self.view = QPlainTextEdit()
        self.view.setReadOnly(True)
        self.view.setMaximumBlockCount(2000)
        self.view.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
        self.view.setPlaceholderText("здесь появится журнал работы прокси…")
        layout.addWidget(self.view, 1)

        bottom = QHBoxLayout()
        bottom.addStretch(1)
        close_btn = CutButton(
            "ЗАКРЫТЬ",
            mode="secondary",
            cut=10,
            button_height=38,
            font_px=12,
            spacing=1.2,
            min_width=150,
        )
        close_btn.clicked.connect(self.close)
        bottom.addWidget(close_btn)
        layout.addLayout(bottom)

        self.controller.log_line.connect(self._append_line)

    def showEvent(self, event) -> None:
        if not self._shown:
            self._shown = True
            tail = read_log_tail(self.paths.log_file, 300)
            if tail:
                self.view.setPlainText("\n".join(tail))
                self._scroll_end()
        super().showEvent(event)

    def _append_line(self, line: str) -> None:
        self.view.appendPlainText(line)
        self._scroll_end()

    def _scroll_end(self) -> None:
        cursor = self.view.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.End)
        self.view.setTextCursor(cursor)

    def _clear_view(self) -> None:
        self.view.clear()

    def _open_path(self, path: Path) -> None:
        try:
            if os.name == "nt":
                os.startfile(str(path))  # type: ignore[attr-defined]
            else:
                QDesktopServices.openUrl(QUrl.fromLocalFile(str(path)))
        except Exception:
            pass

    def _open_log_file(self) -> None:
        try:
            self.paths.log_file.touch(exist_ok=True)
        except OSError:
            return
        self._open_path(self.paths.log_file)

    def _open_data_folder(self) -> None:
        self._open_path(self.paths.data_dir)


__all__ = ["SettingsDialog", "LogDialog"]

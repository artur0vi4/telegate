"""Точка входа GUI TeleGate."""

from __future__ import annotations

import sys

from PyQt6.QtCore import QObject, pyqtSignal
from PyQt6.QtGui import QIcon
from PyQt6.QtNetwork import QLocalServer, QLocalSocket
from PyQt6.QtWidgets import QApplication

from telegate.config import APP_NAME, get_paths, load_settings, resource_path
from telegate.ui.main_window import MainWindow, apply_app_style


SINGLE_INSTANCE_KEY = "TeleGate-single-instance-v1"


class SingleInstance(QObject):
    """Не даёт запустить две копии: вторую копию показывает первой окно."""

    activated = pyqtSignal()

    def __init__(self, key: str, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._key = key
        self.is_primary = False
        self._server = QLocalServer(self)

        probe = QLocalSocket()
        probe.connectToServer(key)
        if probe.waitForConnected(250):
            probe.write(b"show")
            probe.flush()
            probe.waitForBytesWritten(250)
            probe.disconnectFromServer()
            return

        QLocalServer.removeServer(key)
        if self._server.listen(key):
            self.is_primary = True
            self._server.newConnection.connect(self._on_new_connection)

    def _on_new_connection(self) -> None:
        while self._server.hasPendingConnections():
            socket = self._server.nextPendingConnection()
            if socket is None:
                continue
            try:
                if socket.waitForReadyRead(200):
                    data = bytes(socket.readAll())
                    if b"show" in data:
                        self.activated.emit()
                else:
                    self.activated.emit()
            finally:
                socket.disconnectFromServer()
                socket.deleteLater()


def _app_icon() -> QIcon:
    for rel in ("assets/icon.ico", "assets/icon.png"):
        path = resource_path(rel)
        if path.exists():
            icon = QIcon(str(path))
            if not icon.isNull():
                return icon
    return QIcon()


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv if argv is None else argv)
    start_minimized_flag = "--minimized" in raw_argv[1:]

    app = QApplication([raw_argv[0]])
    app.setApplicationName(APP_NAME)
    app.setOrganizationName(APP_NAME)
    app.setQuitOnLastWindowClosed(False)
    icon = _app_icon()
    if not icon.isNull():
        app.setWindowIcon(icon)
    apply_app_style(app)

    instance = SingleInstance(SINGLE_INSTANCE_KEY)
    if not instance.is_primary:
        return 0

    paths = get_paths().ensure()
    window = MainWindow(paths=paths)
    instance.activated.connect(window.show_window)
    app.aboutToQuit.connect(window.shutdown_controller)

    settings = load_settings(paths)
    hide_on_start = bool(
        window.tray_available and (start_minimized_flag or settings.start_minimized)
    )
    if hide_on_start:
        window._notify(
            APP_NAME,
            "TeleGate запущен в фоне. Открыть окно или выйти можно через значок в трее.",
        )
    else:
        window.show()
    window.start_initial()

    exit_code = app.exec()
    window.shutdown_controller()
    return int(exit_code)


if __name__ == "__main__":
    raise SystemExit(main())

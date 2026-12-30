"""Управление жизненным циклом движка прокси из GUI-потока."""

from __future__ import annotations

import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from PyQt6.QtCore import QObject, pyqtSignal

from telegate.config import (
    AppPaths,
    Settings,
    build_cloudflare_config,
    build_dc_overrides,
    build_upstream_config,
    get_paths,
)
from telegate.engine import TelegramProxyRuntime


MAX_LOG_FILE_BYTES = 5 * 1024 * 1024


class ProxyController(QObject):
    """Запускает/останавливает TelegramProxyRuntime в отдельном потоке.

    Сигналы безопасно принимать из любого потока: Qt сам поставит их в
    очередь GUI-потока.
    """

    log_line = pyqtSignal(str)
    running_changed = pyqtSignal(bool)
    busy_changed = pyqtSignal(bool)
    error = pyqtSignal(str)

    def __init__(self, paths: AppPaths | None = None, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._paths = (paths or get_paths()).ensure()
        self._runtime: TelegramProxyRuntime | None = None
        self._task_lock = threading.Lock()
        self._busy = False
        self._shutting_down = False
        self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="telegate-lifecycle")
        self._log_lock = threading.Lock()
        self._rotate_log_if_needed()

    # ---- свойства ----

    @property
    def paths(self) -> AppPaths:
        return self._paths

    @property
    def is_running(self) -> bool:
        with self._task_lock:
            runtime = self._runtime
        return bool(runtime is not None and runtime.is_running)

    @property
    def is_busy(self) -> bool:
        with self._task_lock:
            return self._busy

    # ---- журнал ----

    def _rotate_log_if_needed(self) -> None:
        try:
            path = self._paths.log_file
            if path.exists() and path.stat().st_size > MAX_LOG_FILE_BYTES:
                old = path.with_suffix(".old.log")
                try:
                    if old.exists():
                        old.unlink()
                except OSError:
                    pass
                try:
                    path.replace(old)
                except OSError:
                    pass
        except OSError:
            pass

    def _append_log_file(self, text: str) -> None:
        try:
            with self._log_lock:
                with self._paths.log_file.open("a", encoding="utf-8", errors="replace") as fh:
                    fh.write(text.rstrip("\n") + "\n")
        except OSError:
            pass

    def _emit_log(self, text: str, *, already_stamped: bool = False) -> None:
        if already_stamped:
            line = text
        else:
            stamp = time.strftime("%H:%M:%S")
            lines = str(text).rstrip("\n").splitlines() or [""]
            line = f"{stamp}  {lines[0]}"
            if len(lines) > 1:
                line += "\n" + "\n".join(f"          {part}" for part in lines[1:])
        self._append_log_file(line)
        self.log_line.emit(line)

    def log(self, message: str) -> None:
        """Запись в журнал приложения (файл + окно)."""
        self._emit_log(message)

    def _on_engine_log(self, message: str) -> None:
        self._emit_log(message)

    # ---- жизненный цикл ----

    def start(self, settings: Settings) -> bool:
        return self._submit(settings, True)

    def stop(self) -> bool:
        return self._submit(None, False)

    def restart(self, settings: Settings) -> bool:
        return self._submit(settings, True)

    def _submit(self, settings: Settings | None, run: bool) -> bool:
        with self._task_lock:
            if self._shutting_down or self._busy:
                return False
            self._busy = True
        self.busy_changed.emit(True)
        try:
            self._executor.submit(self._apply_task, settings, run)
        except RuntimeError:
            with self._task_lock:
                self._busy = False
            self.busy_changed.emit(False)
            return False
        return True

    def _stop_runtime_locked(self) -> bool:
        with self._task_lock:
            runtime = self._runtime
            self._runtime = None
        if runtime is None:
            return False
        was_running = runtime.is_running
        try:
            runtime.stop()
        except Exception:
            self.log("Ошибка остановки прокси:\n" + traceback.format_exc())
        return was_running

    def _apply_task(self, settings: Settings | None, run: bool) -> None:
        was_running = False
        try:
            was_running = self._stop_runtime_locked()
            if was_running:
                self.running_changed.emit(False)

            if run and settings is not None and not self._shutting_down:
                self.log(
                    f"Запуск прокси: режим {settings.mode.upper()}, "
                    f"{settings.host}:{settings.port}"
                )
                runtime = TelegramProxyRuntime(
                    port=settings.port,
                    mode=settings.mode,
                    on_log=self._on_engine_log,
                    host=settings.host,
                    upstream_config=build_upstream_config(settings),
                    cloudflare_config=build_cloudflare_config(settings),
                    mtproxy_secret=settings.mtproxy_secret if settings.mode == "mtproxy" else "",
                    dc_endpoint_overrides=build_dc_overrides(settings),
                    pool_size=settings.pool_size,
                    buffer_kb=settings.buffer_kb,
                    fake_tls_domain=settings.fake_tls_domain,
                    proxy_protocol=bool(settings.proxy_protocol),
                    route_health_path=self._paths.route_health_file,
                )
                ok = False
                try:
                    ok = runtime.start()
                except Exception:
                    self.log("Ошибка запуска прокси:\n" + traceback.format_exc())
                    ok = False
                if ok:
                    with self._task_lock:
                        self._runtime = runtime
                    self.running_changed.emit(True)
                else:
                    try:
                        runtime.stop()
                    except Exception:
                        pass
                    self.running_changed.emit(False)
                    self.error.emit(
                        "Не удалось запустить прокси. Проверьте, что порт "
                        f"{settings.port} свободен, и откройте вкладку «Журнал»."
                    )
            elif not run and was_running:
                self.log("Прокси остановлен.")
        except Exception:
            self.log("Неожиданная ошибка управления прокси:\n" + traceback.format_exc())
            self.running_changed.emit(False)
        finally:
            with self._task_lock:
                self._busy = False
            self.busy_changed.emit(False)

    def shutdown(self) -> None:
        """Синхронно остановить прокси и дождаться фоновых задач (выход из приложения)."""
        with self._task_lock:
            self._shutting_down = True
            busy = self._busy
        if not busy:
            try:
                future = self._executor.submit(self._apply_task, None, False)
                future.result(timeout=8.0)
            except Exception:
                self._stop_runtime_locked()
        else:
            # Дать текущей задаче завершиться, затем гарантированно погасить runtime.
            try:
                future = self._executor.submit(self._apply_task, None, False)
                future.result(timeout=10.0)
            except Exception:
                self._stop_runtime_locked()
        try:
            self._executor.shutdown(wait=True, cancel_futures=False)
        except Exception:
            pass

    # ---- статистика ----

    def stats_snapshot(self) -> dict:
        with self._task_lock:
            runtime = self._runtime
        if runtime is None or not runtime.is_running:
            return {"running": False}
        stats = runtime.stats
        if stats is None:
            return {"running": True}
        last_route = None
        try:
            events = list(stats.route_events)
            if events:
                # В фоне Telegram может параллельно пробовать недоступные DC, и
                # последним событием оказывается их ошибка. Для главного окна
                # важнее последний успешный маршрут, если он уже был.
                ok_events = [item for item in events if str(item.status).strip().upper() == "OK"]
                event = ok_events[-1] if ok_events else events[-1]
                last_route = {
                    "dc": event.dc,
                    "is_media": event.is_media,
                    "route": event.route,
                    "status": event.status,
                    "reason": event.reason,
                }
        except Exception:
            last_route = None
        return {
            "running": True,
            "total_connections": int(stats.total_connections),
            "active_connections": int(stats.active_connections),
            "bytes_sent": int(stats.bytes_sent),
            "bytes_received": int(stats.bytes_received),
            "wss_connections": int(stats.wss_connections),
            "cloudflare_connections": int(stats.cloudflare_connections),
            "cloudflare_worker_connections": int(stats.cloudflare_worker_connections),
            "upstream_connections": int(stats.upstream_connections),
            "tcp_fallback_connections": int(stats.tcp_fallback_connections),
            "failed_connections": int(stats.failed_connections),
            "passthrough_connections": int(stats.passthrough_connections),
            "uptime_seconds": float(stats.uptime_seconds),
            "last_route": last_route,
        }


def read_log_tail(path: Path, max_lines: int = 200) -> list[str]:
    """Последние строки журнала для показа в окне при запуске."""
    try:
        if not path.exists():
            return []
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            return [line.rstrip("\n") for line in fh.readlines()[-max_lines:]]
    except OSError:
        return []


__all__ = ["ProxyController", "read_log_tail"]

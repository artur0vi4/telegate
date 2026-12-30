"""Настройки TeleGate, пути к данным и вспомогательные функции Windows.

Модуль не зависит от Qt — его можно тестировать и использовать отдельно.
"""

from __future__ import annotations

import ipaddress
import json
import os
import socket
import sys
import threading
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Any

from telegate.engine.proxy.cloudflare import (
    CloudflareFallbackConfig,
    normalize_domain_list,
)
from telegate.engine.proxy.dc_map import parse_dc_endpoint_overrides
from telegate.engine.proxy.fake_tls import normalize_fake_tls_domain
from telegate.engine.proxy.mtproxy import build_mtproxy_link, generate_secret, normalize_secret
from telegate.engine.proxy.routing import UpstreamProxyConfig

APP_NAME = "TeleGate"
APP_VERSION = "2.2.2"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 1353
DEFAULT_UPSTREAM_PORT = 1080
DEFAULT_POOL_SIZE = 4
DEFAULT_BUFFER_KB = 256

AUTOSTART_REG_VALUE = "TeleGate"


# ---------------------------------------------------------------------------
# Пути
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class AppPaths:
    data_dir: Path
    settings_file: Path
    log_file: Path
    route_health_file: Path

    def ensure(self) -> "AppPaths":
        self.data_dir.mkdir(parents=True, exist_ok=True)
        return self


def get_paths() -> AppPaths:
    """Папка данных: %APPDATA%\\TeleGate (переопределяется TELEGATE_DATA_DIR)."""
    override = os.environ.get("TELEGATE_DATA_DIR", "").strip()
    if override:
        base = Path(override)
    else:
        appdata = os.environ.get("APPDATA", "").strip()
        if appdata:
            base = Path(appdata) / APP_NAME
        else:
            base = Path.home() / "AppData" / "Roaming" / APP_NAME
    return AppPaths(
        data_dir=base,
        settings_file=base / "settings.json",
        log_file=base / "telegate.log",
        route_health_file=base / "route_health.json",
    )


def resource_path(relative: str) -> Path:
    """Путь к ресурсу внутри onefile-сборки PyInstaller или рядом с исходниками."""
    base = getattr(sys, "_MEIPASS", None)
    if base:
        candidate = Path(base) / relative
        if candidate.exists():
            return candidate
    return Path(__file__).resolve().parent.parent / relative


# ---------------------------------------------------------------------------
# Настройки
# ---------------------------------------------------------------------------


def _as_bool(value: Any, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    text = str(value or "").strip().lower()
    if text in {"1", "true", "yes", "on", "да", "вкл"}:
        return True
    if text in {"0", "false", "no", "off", "нет", "выкл", ""}:
        return False
    return default


def _as_int(value: Any, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def valid_ipv4(value: object) -> bool:
    try:
        ipaddress.IPv4Address(str(value or "").strip())
    except ValueError:
        return False
    return True


def normalize_host(value: object) -> str:
    text = str(value or "").strip()
    return text if valid_ipv4(text) else DEFAULT_HOST


def normalize_mode(value: object) -> str:
    return "mtproxy" if str(value or "").strip().lower() == "mtproxy" else "socks5"


def normalize_port(value: object) -> int:
    port = _as_int(value, DEFAULT_PORT)
    return port if 1024 <= port <= 65535 else DEFAULT_PORT


def normalize_upstream_port(value: object) -> int:
    port = _as_int(value, DEFAULT_UPSTREAM_PORT)
    return port if 1 <= port <= 65535 else DEFAULT_UPSTREAM_PORT


def normalize_pool_size(value: object) -> int:
    return max(0, min(32, _as_int(value, DEFAULT_POOL_SIZE)))


def normalize_buffer_kb(value: object) -> int:
    return max(4, min(4096, _as_int(value, DEFAULT_BUFFER_KB)))


def normalize_upstream_mode(value: object) -> str:
    return "always" if str(value or "").strip().lower() == "always" else "fallback"


def normalize_domains(value: object) -> tuple[str, ...]:
    return normalize_domain_list(value)


def normalize_dc_ip(value: object) -> tuple[str, ...]:
    overrides = parse_dc_endpoint_overrides(value)
    return tuple(f"{dc}:{ip}" for dc, ip in sorted(overrides.items()))


@dataclass(slots=True)
class Settings:
    # Локальный прокси
    mode: str = "socks5"
    host: str = DEFAULT_HOST
    port: int = DEFAULT_PORT
    mtproxy_secret: str = ""
    fake_tls_domain: str = ""
    proxy_protocol: bool = False

    # Поведение приложения
    auto_start_proxy: bool = True
    auto_connect_telegram: bool = False
    minimize_to_tray: bool = True
    start_minimized: bool = False
    autostart_windows: bool = False

    # Внешний SOCKS5 (резервный или основной)
    upstream_enabled: bool = False
    upstream_host: str = ""
    upstream_port: int = DEFAULT_UPSTREAM_PORT
    upstream_user: str = ""
    upstream_password: str = ""
    upstream_mode: str = "fallback"
    upstream_udp_enabled: bool = False

    # Свои домены Cloudflare и Worker
    cloudflare_enabled: bool = False
    cloudflare_domains: tuple[str, ...] = field(default_factory=tuple)
    cloudflare_worker_enabled: bool = False
    cloudflare_worker_domains: tuple[str, ...] = field(default_factory=tuple)

    # Сеть
    dc_ip: tuple[str, ...] = field(default_factory=tuple)
    pool_size: int = DEFAULT_POOL_SIZE
    buffer_kb: int = DEFAULT_BUFFER_KB

    def normalized(self) -> "Settings":
        return Settings(
            mode=normalize_mode(self.mode),
            host=normalize_host(self.host),
            port=normalize_port(self.port),
            mtproxy_secret=normalize_secret(self.mtproxy_secret),
            fake_tls_domain=normalize_fake_tls_domain(self.fake_tls_domain),
            proxy_protocol=bool(self.proxy_protocol),
            auto_start_proxy=bool(self.auto_start_proxy),
            auto_connect_telegram=bool(self.auto_connect_telegram),
            minimize_to_tray=bool(self.minimize_to_tray),
            start_minimized=bool(self.start_minimized),
            autostart_windows=bool(self.autostart_windows),
            upstream_enabled=bool(self.upstream_enabled),
            upstream_host=str(self.upstream_host or "").strip(),
            upstream_port=normalize_upstream_port(self.upstream_port),
            upstream_user=str(self.upstream_user or "").strip(),
            upstream_password=str(self.upstream_password or ""),
            upstream_mode=normalize_upstream_mode(self.upstream_mode),
            upstream_udp_enabled=bool(self.upstream_udp_enabled),
            cloudflare_enabled=bool(self.cloudflare_enabled),
            cloudflare_domains=normalize_domains(self.cloudflare_domains),
            cloudflare_worker_enabled=bool(self.cloudflare_worker_enabled),
            cloudflare_worker_domains=normalize_domains(self.cloudflare_worker_domains),
            dc_ip=normalize_dc_ip(self.dc_ip),
            pool_size=normalize_pool_size(self.pool_size),
            buffer_kb=normalize_buffer_kb(self.buffer_kb),
        )

    def with_mtproxy_secret_if_needed(self) -> "Settings":
        """В режиме MTProxy гарантирует наличие 32-символьного hex-секрета."""
        if normalize_mode(self.mode) != "mtproxy":
            return self
        if normalize_secret(self.mtproxy_secret):
            return self
        return replace(self, mtproxy_secret=generate_secret())

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["cloudflare_domains"] = list(self.cloudflare_domains)
        data["cloudflare_worker_domains"] = list(self.cloudflare_worker_domains)
        data["dc_ip"] = list(self.dc_ip)
        return data

    @classmethod
    def from_dict(cls, data: object) -> "Settings":
        raw = data if isinstance(data, dict) else {}
        defaults = cls()

        def pick(name: str, default: Any) -> Any:
            return raw.get(name, default)

        return cls(
            mode=normalize_mode(pick("mode", defaults.mode)),
            host=normalize_host(pick("host", defaults.host)),
            port=normalize_port(pick("port", defaults.port)),
            mtproxy_secret=normalize_secret(pick("mtproxy_secret", defaults.mtproxy_secret)),
            fake_tls_domain=normalize_fake_tls_domain(pick("fake_tls_domain", defaults.fake_tls_domain)),
            proxy_protocol=_as_bool(pick("proxy_protocol", defaults.proxy_protocol)),
            auto_start_proxy=_as_bool(pick("auto_start_proxy", defaults.auto_start_proxy), True),
            auto_connect_telegram=_as_bool(pick("auto_connect_telegram", defaults.auto_connect_telegram)),
            minimize_to_tray=_as_bool(pick("minimize_to_tray", defaults.minimize_to_tray), True),
            start_minimized=_as_bool(pick("start_minimized", defaults.start_minimized)),
            autostart_windows=_as_bool(pick("autostart_windows", defaults.autostart_windows)),
            upstream_enabled=_as_bool(pick("upstream_enabled", defaults.upstream_enabled)),
            upstream_host=str(pick("upstream_host", defaults.upstream_host) or "").strip(),
            upstream_port=normalize_upstream_port(pick("upstream_port", defaults.upstream_port)),
            upstream_user=str(pick("upstream_user", defaults.upstream_user) or "").strip(),
            upstream_password=str(pick("upstream_password", defaults.upstream_password) or ""),
            upstream_mode=normalize_upstream_mode(pick("upstream_mode", defaults.upstream_mode)),
            upstream_udp_enabled=_as_bool(pick("upstream_udp_enabled", defaults.upstream_udp_enabled)),
            cloudflare_enabled=_as_bool(pick("cloudflare_enabled", defaults.cloudflare_enabled)),
            cloudflare_domains=normalize_domains(pick("cloudflare_domains", ())),
            cloudflare_worker_enabled=_as_bool(
                pick("cloudflare_worker_enabled", defaults.cloudflare_worker_enabled)
            ),
            cloudflare_worker_domains=normalize_domains(pick("cloudflare_worker_domains", ())),
            dc_ip=normalize_dc_ip(pick("dc_ip", ())),
            pool_size=normalize_pool_size(pick("pool_size", defaults.pool_size)),
            buffer_kb=normalize_buffer_kb(pick("buffer_kb", defaults.buffer_kb)),
        )


def validation_errors(settings: Settings) -> list[str]:
    """Список понятных пользователю ошибок (пустой — всё в порядке)."""
    errors: list[str] = []
    if not valid_ipv4(settings.host):
        errors.append("Адрес прокси должен быть IPv4, например 127.0.0.1 или 0.0.0.0.")
    if not (1024 <= _as_int(settings.port, 0) <= 65535):
        errors.append("Порт прокси должен быть в диапазоне 1024–65535.")
    raw_mode = str(settings.mode or "").strip().lower()
    if raw_mode == "mtproxy" and not normalize_secret(settings.mtproxy_secret):
        errors.append("Для режима MTProxy нужен секрет из 32 шестнадцатеричных символов.")
    raw_fake_tls = str(settings.fake_tls_domain or "").strip()
    if raw_fake_tls and not normalize_fake_tls_domain(raw_fake_tls):
        errors.append("Домен Fake TLS указан неверно (пример: www.cloudflare.com).")
    if settings.upstream_enabled:
        if not str(settings.upstream_host or "").strip():
            errors.append("Включён внешний прокси, но не указан его адрес.")
        if not (1 <= _as_int(settings.upstream_port, 0) <= 65535):
            errors.append("Порт внешнего прокси должен быть в диапазоне 1–65535.")
    return errors


def load_settings(paths: AppPaths | None = None) -> Settings:
    paths = paths or get_paths()
    try:
        raw = json.loads(paths.settings_file.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeError):
        return Settings()
    return Settings.from_dict(raw)


_settings_write_lock = threading.Lock()


def save_settings(settings: Settings, paths: AppPaths | None = None) -> None:
    paths = paths or get_paths()
    paths.ensure()
    payload = {"version": 1, **settings.normalized().to_dict()}
    text = json.dumps(payload, ensure_ascii=False, indent=2)
    with _settings_write_lock:
        tmp = paths.settings_file.with_suffix(".json.tmp")
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, paths.settings_file)


# ---------------------------------------------------------------------------
# Ссылки Telegram и адрес для телефона
# ---------------------------------------------------------------------------


def local_link_host(host: object) -> str:
    normalized = normalize_host(host)
    return "127.0.0.1" if normalized == "0.0.0.0" else normalized


def build_proxy_url(settings: Settings, *, host: str | None = None) -> str:
    link_host = local_link_host(settings.host if host is None else host)
    port = normalize_port(settings.port)
    if normalize_mode(settings.mode) == "mtproxy":
        secret = normalize_secret(settings.mtproxy_secret)
        return build_mtproxy_link(
            link_host,
            port,
            secret,
            fake_tls_domain=normalize_fake_tls_domain(settings.fake_tls_domain),
        )
    return f"tg://socks?server={link_host}&port={port}"


def detect_lan_address() -> str:
    """IPv4 этого компьютера в домашней сети (192.168.x.x); пусто, если сети нет."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect(("192.0.2.1", 9))
            address = str(probe.getsockname()[0])
    except OSError:
        return ""
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return ""
    if parsed.is_loopback or parsed.is_unspecified or parsed.is_link_local:
        return ""
    return address


def device_link_host(host: object, *, lan_address: str | None = None) -> str:
    """Адрес для телефона/другого устройства; пусто, если прокси только для этого ПК."""
    normalized = normalize_host(host)
    if normalized == "127.0.0.1":
        return ""
    if normalized != "0.0.0.0":
        return normalized
    return str(detect_lan_address() if lan_address is None else lan_address)


def build_device_proxy_url(settings: Settings, *, lan_address: str | None = None) -> str:
    address = device_link_host(settings.host, lan_address=lan_address)
    if not address:
        return ""
    return build_proxy_url(settings, host=address)


# ---------------------------------------------------------------------------
# Конфигурация движка
# ---------------------------------------------------------------------------


def build_upstream_config(settings: Settings) -> UpstreamProxyConfig | None:
    if not settings.upstream_enabled:
        return None
    host = str(settings.upstream_host or "").strip()
    port = _as_int(settings.upstream_port, 0)
    if not host or not (1 <= port <= 65535):
        return None
    return UpstreamProxyConfig(
        enabled=True,
        host=host,
        port=port,
        mode=normalize_upstream_mode(settings.upstream_mode),
        udp_enabled=bool(settings.upstream_udp_enabled),
        username=str(settings.upstream_user or "").strip(),
        password=str(settings.upstream_password or ""),
    )


def build_cloudflare_config(settings: Settings) -> CloudflareFallbackConfig:
    domains = normalize_domains(settings.cloudflare_domains)
    worker_domains = normalize_domains(settings.cloudflare_worker_domains)
    return CloudflareFallbackConfig(
        enabled=bool(settings.cloudflare_enabled and domains),
        domains=domains,
        worker_enabled=bool(settings.cloudflare_worker_enabled and worker_domains),
        worker_domains=worker_domains,
    )


def build_dc_overrides(settings: Settings) -> dict[int, str]:
    return parse_dc_endpoint_overrides(list(settings.dc_ip))


# ---------------------------------------------------------------------------
# Автозапуск Windows
# ---------------------------------------------------------------------------


def autostart_command() -> str:
    if getattr(sys, "frozen", False):
        return f'"{sys.executable}" --minimized'
    python = Path(sys.executable)
    pythonw = python.with_name("pythonw.exe")
    interpreter = pythonw if pythonw.exists() else python
    run_py = Path(__file__).resolve().parent.parent / "run.py"
    return f'"{interpreter}" "{run_py}" --minimized'


def set_windows_autostart(enabled: bool, *, command: str | None = None) -> bool:
    if os.name != "nt":
        return False
    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            0,
            winreg.KEY_SET_VALUE,
        ) as key:
            if enabled:
                winreg.SetValueEx(key, AUTOSTART_REG_VALUE, 0, winreg.REG_SZ, command or autostart_command())
            else:
                try:
                    winreg.DeleteValue(key, AUTOSTART_REG_VALUE)
                except FileNotFoundError:
                    pass
        return True
    except OSError:
        return False


def is_windows_autostart_enabled() -> bool:
    if os.name != "nt":
        return False
    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            0,
            winreg.KEY_READ,
        ) as key:
            try:
                winreg.QueryValueEx(key, AUTOSTART_REG_VALUE)
                return True
            except FileNotFoundError:
                return False
    except OSError:
        return False


def tg_handler_registered() -> bool:
    """Есть ли в Windows обработчик ссылок tg:// (Telegram Desktop или версия из Microsoft Store).

    У классического Telegram есть ключ ``tg\\shell\\open\\command``, а у MSIX-версии
    из Microsoft Store — только корневой ключ протокола ``tg`` с ``URL Protocol``
    (активацию делает сама упаковка). Поэтому проверяем оба варианта.
    """
    if os.name != "nt":
        return True
    try:
        import winreg
    except ImportError:
        return False
    candidates = (
        (winreg.HKEY_CLASSES_ROOT, r"tg"),
        (winreg.HKEY_CLASSES_ROOT, r"tg\shell\open\command"),
        (winreg.HKEY_CURRENT_USER, r"Software\Classes\tg"),
        (winreg.HKEY_CURRENT_USER, r"Software\Classes\tg\shell\open\command"),
    )
    for root, subkey in candidates:
        try:
            with winreg.OpenKey(root, subkey):
                return True
        except OSError:
            continue
    return False


__all__ = [
    "APP_NAME",
    "APP_VERSION",
    "AppPaths",
    "Settings",
    "autostart_command",
    "build_cloudflare_config",
    "build_dc_overrides",
    "build_device_proxy_url",
    "build_proxy_url",
    "build_upstream_config",
    "detect_lan_address",
    "device_link_host",
    "get_paths",
    "is_windows_autostart_enabled",
    "load_settings",
    "local_link_host",
    "normalize_buffer_kb",
    "normalize_dc_ip",
    "normalize_domains",
    "normalize_host",
    "normalize_mode",
    "normalize_pool_size",
    "normalize_port",
    "normalize_upstream_mode",
    "normalize_upstream_port",
    "resource_path",
    "save_settings",
    "set_windows_autostart",
    "tg_handler_registered",
    "valid_ipv4",
    "validation_errors",
]

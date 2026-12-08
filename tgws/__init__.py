"""tgws — движок встроенного Telegram Proxy (WSS-релеи Telegram).

Перенесено из zapretgui (MIT License (c) 2025-2026 censorliber):
оригинал — src/telegram_proxy/proxy/*.py. Правки: относительные импорты.
Цепочка: Telegram Desktop -> SOCKS5/MTProxy (вход) -> obfuscated2-разбор ->
маршруты (релей kwsN / фронт Cloudflare / воркер-туннель / прямой TCP) ->
пересылка после первого ответа сервера (Desktop не видит сбоев).
"""

from .wss_proxy import CloudflareFallbackConfig, ProxyStats, TelegramWSProxy, UpstreamProxyConfig, check_relay_reachable  # noqa: F401

__all__ = ["TelegramWSProxy", "ProxyStats", "UpstreamProxyConfig",
           "CloudflareFallbackConfig", "check_relay_reachable"]

# Модуль перенесён из zapretgui (github.com/zapret-moe/zapretgui,
# mmfhvlpgsz.zapret.moe, MIT License (c) 2025-2026 censorliber) — движок
# встроенного Telegram Proxy: WSS-релеи kwsN, фронты Cloudflare, туннели
# через воркеры, прямой TCP. Изменения: импорты пакета сделаны относительными.

from __future__ import annotations

from typing import Any


class AesCtrStream:
    """Потоковый AES-CTR: tgcrypto, а без него — pycryptodome.

    tgcrypto меняет IV и однобайтовое состояние прямо внутри переданных буферов,
    поэтому держим их в bytearray и не даём этому поведению расползтись по коду.
    В TELEGATE tgcrypto может не ставиться — фолбэк на pycryptodome (счётчик —
    те же 16 байт IV как 128-битное big-endian число, поток непрерывный).
    """

    __slots__ = ("_key", "_iv", "_state", "_pc")

    def __init__(self, key: bytes, iv: bytes):
        key_bytes = bytes(key)
        iv_bytes = bytes(iv)
        if len(key_bytes) != 32:
            raise ValueError("AES-CTR key must be exactly 32 bytes")
        if len(iv_bytes) != 16:
            raise ValueError("AES-CTR IV must be exactly 16 bytes")
        self._key = key_bytes
        self._iv = bytearray(iv_bytes)
        self._state = bytearray(b"\x00")
        self._pc = None
        try:
            _tgcrypto()
        except ImportError:
            from Crypto.Cipher import AES
            self._pc = AES.new(key_bytes, AES.MODE_CTR, nonce=b"",
                               initial_value=int.from_bytes(iv_bytes, "big"))

    def update(self, data: bytes) -> bytes:
        chunk = bytes(data or b"")
        if not chunk:
            return b""
        if self._pc is not None:
            return self._pc.encrypt(chunk)
        return _tgcrypto().ctr256_encrypt(chunk, self._key, self._iv, self._state)


def aes_ctr_crypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    return AesCtrStream(key, iv).update(data)


def aes_ctr_keystream(key: bytes, iv: bytes, size: int) -> bytes:
    if size <= 0:
        return b""
    return aes_ctr_crypt(key, iv, b"\x00" * int(size))


_TGCRYPTO: Any | None = None


def _tgcrypto() -> Any:
    global _TGCRYPTO
    if _TGCRYPTO is None:
        try:
            import tgcrypto
        except ImportError as exc:
            raise ImportError(
                "Ни tgcrypto, ни pycryptodome не найдены") from exc
        _TGCRYPTO = tgcrypto
    return _TGCRYPTO


__all__ = ["AesCtrStream", "aes_ctr_crypt", "aes_ctr_keystream"]

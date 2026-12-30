"""Потоковый AES-256-CTR для obfuscated2.

В апстриме Zapret GUI используется только ``tgcrypto``. В TeleGate бэкенды
выбираются по доступности, чтобы сборка работала без компилятора:

1. ``tgcrypto`` (если установлен) — самый быстрый, API совпадает с апстримом;
2. ``cryptography`` (OpenSSL) — быстрый и распространённый;
3. ``pycryptodome`` (``Crypto.Cipher.AES``) — входит в сборку TeleGate для Windows.

Все три бэкенда считают 16-байтный IV старшим байтом вперёд как обычный
128-битный счётчик, что соответствует спецификации Telegram obfuscated2.
"""

from __future__ import annotations

from typing import Any


class _TgCryptoBackend:
    """Обёртка над tgcrypto: он меняет IV и state прямо в буферах."""

    __slots__ = ("_module", "_key", "_iv", "_state")

    def __init__(self, module: Any, key: bytes, iv: bytes):
        self._module = module
        self._key = key
        self._iv = bytearray(iv)
        self._state = bytearray(b"\x00")

    def update(self, chunk: bytes) -> bytes:
        return self._module.ctr256_encrypt(chunk, self._key, self._iv, self._state)


class _CryptographyBackend:
    __slots__ = ("_encryptor",)

    def __init__(self, key: bytes, iv: bytes):
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        self._encryptor = Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor()

    def update(self, chunk: bytes) -> bytes:
        return self._encryptor.update(chunk)


class _PyCryptodomeBackend:
    __slots__ = ("_cipher",)

    def __init__(self, key: bytes, iv: bytes):
        from Crypto.Cipher import AES

        # nonce=b"" + 16-байтный initial_value = ровно один 128-битный счётчик
        # с инкрементом от младшего байта к старшему.
        self._cipher = AES.new(key, AES.MODE_CTR, nonce=b"", initial_value=int.from_bytes(iv, "big"))

    def update(self, chunk: bytes) -> bytes:
        return self._cipher.encrypt(chunk)


_BACKEND: str | None = None
_TGCRYPTO: Any | None = None
_TGCRYPTO_TRIED = False


def _load_tgcrypto() -> Any | None:
    global _TGCRYPTO, _TGCRYPTO_TRIED
    if not _TGCRYPTO_TRIED:
        _TGCRYPTO_TRIED = True
        try:
            import tgcrypto  # type: ignore[import-not-found]

            _TGCRYPTO = tgcrypto
        except Exception:
            _TGCRYPTO = None
    return _TGCRYPTO


def _make_backend(key: bytes, iv: bytes) -> Any:
    global _BACKEND
    if _BACKEND in (None, "tgcrypto"):
        module = _load_tgcrypto()
        if module is not None:
            _BACKEND = "tgcrypto"
            return _TgCryptoBackend(module, key, iv)
    if _BACKEND in (None, "cryptography"):
        try:
            backend = _CryptographyBackend(key, iv)
        except Exception:
            pass
        else:
            _BACKEND = "cryptography"
            return backend
    try:
        backend = _PyCryptodomeBackend(key, iv)
    except Exception as exc:  # pragma: no cover - зависит от окружения сборки
        raise ImportError(
            "Для Telegram Proxy нужен один из пакетов: tgcrypto, cryptography или pycryptodome"
        ) from exc
    _BACKEND = "pycryptodome"
    return backend


def backend_name() -> str:
    """Имя активного AES-бэкенда (для журнала и диагностики)."""
    return _BACKEND or "не выбран"


class AesCtrStream:
    """Потоковый AES-256-CTR с сохранением состояния между вызовами."""

    __slots__ = ("_key", "_iv", "_backend")

    def __init__(self, key: bytes, iv: bytes):
        key_bytes = bytes(key)
        iv_bytes = bytes(iv)
        if len(key_bytes) != 32:
            raise ValueError("AES-CTR key must be exactly 32 bytes")
        if len(iv_bytes) != 16:
            raise ValueError("AES-CTR IV must be exactly 16 bytes")
        self._key = key_bytes
        self._iv = iv_bytes
        self._backend: Any | None = None

    def _ensure(self) -> Any:
        if self._backend is None:
            self._backend = _make_backend(self._key, self._iv)
        return self._backend

    def update(self, data: bytes) -> bytes:
        chunk = bytes(data or b"")
        if not chunk:
            return b""
        return self._ensure().update(chunk)


def aes_ctr_crypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    return AesCtrStream(key, iv).update(data)


def aes_ctr_keystream(key: bytes, iv: bytes, size: int) -> bytes:
    if size <= 0:
        return b""
    return aes_ctr_crypt(key, iv, b"\x00" * int(size))


__all__ = ["AesCtrStream", "aes_ctr_crypt", "aes_ctr_keystream", "backend_name"]

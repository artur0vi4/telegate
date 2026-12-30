"""Живая проверка: локальный SOCKS5 TeleGate → WSS-маршруты → Telegram DC.

Запуск: python tools/live_check.py [--proxy-port PORT] [dc_ip] [port]
Без --proxy-port поднимает временный прокси сам; с ним проверяет уже
запущенный TeleGate. Отправляет настоящий MTProto-пакет req_pq_multi
и печатает выбранный маршрут и ответ Telegram.
"""

from __future__ import annotations

import os
import select
import socket
import struct
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from telegate.engine import TelegramProxyRuntime
from telegate.engine.proxy.aes_ctr import AesCtrStream, aes_ctr_keystream


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def build_client_init(dc: int):
    while True:
        header = bytearray(os.urandom(64))
        if header[0] != 0xEF and bytes(header[4:8]) != b"\0\0\0\0" and bytes(header[:4]) not in (
            b"HEAD", b"POST", b"GET ", b"OPTI", b"\xdd" * 4, b"\xee" * 4
        ):
            break
    prekey_iv = bytes(header[8:56])
    key, iv = prekey_iv[:32], prekey_iv[32:48]
    reverse = prekey_iv[::-1]
    back_key, back_iv = reverse[:32], reverse[32:48]
    tail = b"\xef\xef\xef\xef" + struct.pack("<h", dc) + b"\0\0"
    keystream = aes_ctr_keystream(key, iv, 64)
    header[56:64] = bytes(a ^ b for a, b in zip(tail, keystream[56:64]))
    to_server = AesCtrStream(key, iv)
    to_server.update(b"\0" * 64)
    from_server = AesCtrStream(back_key, back_iv)
    return bytes(header), to_server, from_server


def req_pq_packet() -> bytes:
    body = struct.pack("<I", 0xBE7E8EF1) + os.urandom(16)
    msg_id = int(time.time() * (1 << 32)) & ~3
    return b"\0" * 8 + struct.pack("<Q", msg_id) + struct.pack("<I", len(body)) + body


def socks_connect(proxy_port: int, target_ip: str, target_port: int) -> socket.socket:
    sock = socket.create_connection(("127.0.0.1", proxy_port), timeout=5.0)
    sock.sendall(b"\x05\x01\x00")
    if sock.recv(2) != b"\x05\x00":
        raise RuntimeError("SOCKS5 handshake failed")
    sock.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(target_ip) + struct.pack(">H", target_port))
    reply = sock.recv(10)
    if len(reply) < 2 or reply[1] != 0:
        raise RuntimeError(f"SOCKS5 connect failed: {reply!r}")
    return sock


def main() -> int:
    args = list(sys.argv[1:])
    existing_proxy_port: int | None = None
    if "--proxy-port" in args:
        index = args.index("--proxy-port")
        try:
            existing_proxy_port = int(args[index + 1])
        except (IndexError, ValueError):
            print("--proxy-port требует номер порта")
            return 1
        del args[index:index + 2]
    dc_ip = args[0] if len(args) > 0 else "149.154.167.51"  # DC2
    target_port = int(args[1]) if len(args) > 1 else 443
    dc = 2
    runtime: TelegramProxyRuntime | None = None
    if existing_proxy_port is not None:
        proxy_port = existing_proxy_port
    else:
        proxy_port = free_port()
        health = Path(tempfile.mkdtemp(prefix="telegate_live_")) / "route_health.json"
        runtime = TelegramProxyRuntime(
            port=proxy_port,
            host="127.0.0.1",
            mode="socks5",
            on_log=lambda line: print("LOG:", line, flush=True),
            route_health_path=health,
        )
        if not runtime.start():
            print("Failed to start local proxy")
            return 1
    try:
        header, to_server, from_server = build_client_init(dc)
        packet = req_pq_packet()
        words = len(packet) // 4
        if words < 0x7F:
            frame = bytes((words,)) + packet
        else:
            frame = b"\x7f" + words.to_bytes(3, "little") + packet
        encrypted = to_server.update(frame)
        sock = socks_connect(proxy_port, dc_ip, target_port)
        sock.setblocking(False)
        sock.sendall(header + encrypted)
        deadline = time.time() + 35.0
        received = b""
        while time.time() < deadline and len(received) < 128:
            ready, _, _ = select.select([sock], [], [], 0.5)
            if ready:
                try:
                    chunk = sock.recv(65536)
                except BlockingIOError:
                    continue
                if not chunk:
                    print("connection closed by proxy")
                    break
                received += chunk
                print("GOT", len(chunk), "bytes", flush=True)
                if len(received) >= 5:
                    break
        sock.close()
        if received:
            plain = from_server.update(received)
            print("PLAIN HEX:", plain[:64].hex())
            # abridged: первый байт — длина/4 (или 0x7f + 3 байта)
            length = plain[0] * 4 if plain[0] < 0x7f and plain[0] != 0x7f else None
            if plain[0] == 0x7F and len(plain) >= 4:
                length = int.from_bytes(plain[1:4], "little") * 4
            print("abridged length:", length)
            body = plain[1:1 + (length or 0)]
            print("auth_key_id zeros:", body[:8] == b"\0" * 8, "first u32:", body[20:24].hex() if len(body) >= 24 else "")
            return 0
        print("NO DATA received within timeout")
        return 2
    finally:
        if runtime is not None:
            runtime.stop()


if __name__ == "__main__":
    raise SystemExit(main())

from __future__ import annotations

import socket
import tempfile
import unittest
from pathlib import Path

from telegate.engine import TelegramProxyRuntime
from telegate.engine.proxy.aes_ctr import AesCtrStream


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class AesCtrTests(unittest.TestCase):
    def test_nist_vector_and_streaming(self) -> None:
        key = bytes.fromhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
        iv = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
        plaintext = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a" "ae2d8a571e03ac9c9eb76fac45af8e51")
        expected = bytes.fromhex("601ec313775789a5b7a7f504bbf3d228" "f443e3ca4d62b59aca84e990cacaf5c5")
        self.assertEqual(AesCtrStream(key, iv).update(plaintext), expected)
        stream = AesCtrStream(key, iv)
        self.assertEqual(stream.update(plaintext[:7]) + stream.update(plaintext[7:20]) + stream.update(plaintext[20:]), expected)
        self.assertEqual(stream.update(b""), b"")


class RuntimeSmokeTests(unittest.TestCase):
    def test_runtime_starts_and_stops_socks5(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            logs: list[str] = []
            port = free_port()
            runtime = TelegramProxyRuntime(
                port=port,
                mode="socks5",
                host="127.0.0.1",
                on_log=logs.append,
                route_health_path=Path(tmp) / "route_health.json",
            )
            try:
                self.assertTrue(runtime.start())
                self.assertTrue(runtime.is_running)
                self.assertIsNotNone(runtime.stats)
                with socket.create_connection(("127.0.0.1", port), timeout=2.0) as sock:
                    sock.sendall(b"\x05\x01\x00")
                    self.assertEqual(sock.recv(2), b"\x05\x00")
            finally:
                runtime.stop()
            self.assertFalse(runtime.is_running)
            self.assertTrue(any("SOCKS5 proxy started" in line for line in logs))


if __name__ == "__main__":
    unittest.main()

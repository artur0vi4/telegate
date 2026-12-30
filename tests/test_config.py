from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from telegate.config import (
    AppPaths,
    Settings,
    build_cloudflare_config,
    build_dc_overrides,
    build_device_proxy_url,
    build_proxy_url,
    build_upstream_config,
    device_link_host,
    load_settings,
    normalize_dc_ip,
    normalize_domains,
    save_settings,
    validation_errors,
)
from telegate.engine.proxy.mtproxy import normalize_secret


def make_paths(directory: str) -> AppPaths:
    base = Path(directory)
    return AppPaths(
        data_dir=base,
        settings_file=base / "settings.json",
        log_file=base / "telegate.log",
        route_health_file=base / "route_health.json",
    )


class SettingsTests(unittest.TestCase):
    def test_defaults_are_ready_to_use(self) -> None:
        s = Settings()
        self.assertEqual((s.mode, s.host, s.port), ("socks5", "127.0.0.1", 1353))
        self.assertTrue(s.auto_start_proxy)
        self.assertTrue(s.minimize_to_tray)
        self.assertEqual(s.pool_size, 4)
        self.assertEqual(s.buffer_kb, 256)
        self.assertEqual(validation_errors(s), [])

    def test_roundtrip_save_load(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            paths = make_paths(tmp)
            original = Settings(
                mode="mtproxy",
                host="0.0.0.0",
                port=1443,
                mtproxy_secret="a" * 32,
                fake_tls_domain="www.cloudflare.com",
                proxy_protocol=True,
                auto_start_proxy=False,
                auto_connect_telegram=True,
                upstream_enabled=True,
                upstream_host="10.0.0.2",
                upstream_port=1080,
                upstream_user="u",
                upstream_password="p",
                upstream_mode="always",
                upstream_udp_enabled=True,
                cloudflare_enabled=True,
                cloudflare_domains=("example.com", "EXAMPLE.com", "bad domain"),
                cloudflare_worker_enabled=True,
                cloudflare_worker_domains=("name.workers.dev",),
                dc_ip=("4:149.154.167.220", "2:149.154.167.220"),
                pool_size=8,
                buffer_kb=512,
            ).normalized()
            save_settings(original, paths)
            loaded = load_settings(paths)
            self.assertEqual(loaded, original)
            self.assertEqual(loaded.cloudflare_domains, ("example.com",))
            self.assertEqual(loaded.dc_ip, ("2:149.154.167.220", "4:149.154.167.220"))

    def test_corrupt_file_falls_back_to_defaults(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            paths = make_paths(tmp)
            paths.data_dir.mkdir(parents=True, exist_ok=True)
            paths.settings_file.write_text("{not json", encoding="utf-8")
            self.assertEqual(load_settings(paths), Settings())

    def test_from_dict_ignores_bad_values(self) -> None:
        s = Settings.from_dict(
            {
                "mode": "weird",
                "host": "not-an-ip",
                "port": 99999,
                "pool_size": 999,
                "buffer_kb": -5,
                "mtproxy_secret": "zzz",
                "dc_ip": ["4:149.154.167.220", "bad"],
                "cloudflare_domains": "a.com, b.com; c.com",
            }
        )
        self.assertEqual(s.mode, "socks5")
        self.assertEqual(s.host, "127.0.0.1")
        self.assertEqual(s.port, 1353)
        self.assertEqual(s.pool_size, 32)
        self.assertEqual(s.buffer_kb, 4)
        self.assertEqual(s.mtproxy_secret, "")
        self.assertEqual(s.dc_ip, ("4:149.154.167.220",))
        self.assertEqual(s.cloudflare_domains, ("a.com", "b.com", "c.com"))

    def test_mtproxy_secret_is_generated_only_for_mtproxy(self) -> None:
        socks = Settings(mode="socks5")
        self.assertEqual(socks.with_mtproxy_secret_if_needed().mtproxy_secret, "")
        mt = Settings(mode="mtproxy").with_mtproxy_secret_if_needed()
        self.assertTrue(normalize_secret(mt.mtproxy_secret))
        self.assertEqual(len(mt.mtproxy_secret), 32)

    def test_validation_errors(self) -> None:
        self.assertTrue(validation_errors(Settings(port=80)))
        self.assertTrue(validation_errors(Settings(upstream_enabled=True, upstream_host="")))
        bad_secret = Settings(mode="mtproxy", mtproxy_secret="123")
        self.assertTrue(validation_errors(bad_secret))
        self.assertTrue(validation_errors(Settings(fake_tls_domain="bad domain!")))


class LinksAndEngineConfigTests(unittest.TestCase):
    def test_socks_link_uses_loopback_for_wildcard(self) -> None:
        s = Settings(host="0.0.0.0", port=1443)
        self.assertEqual(build_proxy_url(s), "tg://socks?server=127.0.0.1&port=1443")

    def test_mtproxy_link_has_dd_secret_and_fake_tls_ee(self) -> None:
        secret = "00112233445566778899aabbccddeeff"
        plain = build_proxy_url(Settings(mode="mtproxy", mtproxy_secret=secret))
        self.assertIn("secret=dd" + secret, plain)
        tls = build_proxy_url(
            Settings(mode="mtproxy", mtproxy_secret=secret, fake_tls_domain="www.cloudflare.com")
        )
        self.assertIn("secret=ee", tls)

    def test_device_link_only_when_listening_on_lan(self) -> None:
        local = Settings(host="127.0.0.1")
        self.assertEqual(build_device_proxy_url(local, lan_address="192.168.1.5"), "")
        lan = Settings(host="0.0.0.0", port=1353)
        self.assertEqual(device_link_host(lan.host, lan_address="192.168.1.5"), "192.168.1.5")
        link = build_device_proxy_url(lan, lan_address="192.168.1.5")
        self.assertEqual(link, "tg://socks?server=192.168.1.5&port=1353")

    def test_engine_configs(self) -> None:
        self.assertIsNone(build_upstream_config(Settings(upstream_enabled=False)))
        up = build_upstream_config(
            Settings(
                upstream_enabled=True,
                upstream_host="proxy.local",
                upstream_port=1080,
                upstream_mode="always",
                upstream_udp_enabled=True,
            )
        )
        self.assertIsNotNone(up)
        self.assertEqual((up.host, up.port, up.mode, up.udp_enabled), ("proxy.local", 1080, "always", True))

        self.assertFalse(build_cloudflare_config(Settings(cloudflare_enabled=True)).enabled)
        cf = build_cloudflare_config(
            Settings(
                cloudflare_enabled=True,
                cloudflare_domains=("example.com",),
                cloudflare_worker_enabled=True,
                cloudflare_worker_domains=("name.workers.dev",),
            )
        )
        self.assertTrue(cf.enabled)
        self.assertEqual(cf.domains, ("example.com",))
        self.assertTrue(cf.worker_enabled)
        self.assertEqual(cf.worker_domains, ("name.workers.dev",))

        self.assertEqual(build_dc_overrides(Settings(dc_ip=("4:149.154.167.220",))), {4: "149.154.167.220"})
        self.assertEqual(normalize_domains("a.com b.com"), ("a.com", "b.com"))
        self.assertEqual(normalize_dc_ip("4:149.154.167.220, 4:149.154.167.221"), ("4:149.154.167.221",))


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
TELEGATE — ядро локального прокси для Telegram (без GUI).

Режимы:
  1. SOCKS5  — локальный прокси RFC 1928 (без авторизации, только CONNECT).
               Прямые соединения, DNS через DoH (Cloudflare/Google по IP),
               чтобы обойти подмену DNS в «заблокированных» сетях.
  2. MTProto — локальный «чейнер»: Telegram Desktop подключается к нам как к
               MTProto-прокси (secure-фрейминг, dd-секрет), а мы транслируем
               поток на выбранный публичный MTProto-прокси (автоподбор по
               задержке; поддержка классических и FakeTLS-апстримов).

Математика протокола адаптирована из боевых реализаций:
  - Telethon (MIT), MTProxyIO.init_header — клиентская инициализация obfuscated2;
  - mtprotoproxy, Alexander Bersenev (MIT) — серверный handshake, слои FakeTLS,
    фрейминг intermediate/secure.
"""

import asyncio
import base64
import collections
import hashlib
import hmac
import ipaddress
import json
import os
import re
import socket
import ssl
import struct
import threading
import time
import urllib.request

try:
    from Crypto.Cipher import AES
    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False


# ----------------------------------------------------------------------------
# Лог: файл + кольцевой буфер последних строк (для окна «Лог» в GUI)
# ----------------------------------------------------------------------------

class Logger:
    """Потокобезопасный лог. Всё сетевое ядро пишет сюда; GUI показывает
    буфер в окне «Лог», файл лежит рядом с настройками."""

    def __init__(self, path=None, capacity=900):
        self._lock = threading.Lock()
        self._lines = collections.deque(maxlen=capacity)
        self._file = None
        self._path = None
        if path:
            self.set_path(path)

    def set_path(self, path):
        with self._lock:
            self._path = path
            try:
                os.makedirs(os.path.dirname(path), exist_ok=True)
                if os.path.exists(path) and os.path.getsize(path) > 512 * 1024:
                    os.remove(path)          # не даём логу расти бесконечно
                self._file = open(path, "a", encoding="utf-8", buffering=1)
            except OSError:
                self._file = None

    @property
    def path(self):
        with self._lock:
            return self._path

    def write(self, text):
        line = "[%s] %s" % (time.strftime("%H:%M:%S"), str(text))
        with self._lock:
            self._lines.append(line)
            if self._file:
                try:
                    self._file.write(line + "\n")
                except OSError:
                    pass

    def text(self):
        with self._lock:
            return "\n".join(self._lines)


LOG = Logger()


def init_log(path):
    LOG.set_path(path)
    return LOG


# ----------------------------------------------------------------------------
# AES-CTR (один объект шифрует ОДНО направление потока, счётчик непрерывный)
# ----------------------------------------------------------------------------

class Ctr:
    __slots__ = ("_cipher",)

    def __init__(self, key, iv16):
        self._cipher = AES.new(key, AES.MODE_CTR, nonce=b"",
                               initial_value=int.from_bytes(iv16, "big"))

    def encrypt(self, data):
        return self._cipher.encrypt(data)

    # AES-CTR симметричен: «дешифрование» = тот же XOR-поток
    decrypt = encrypt


# ----------------------------------------------------------------------------
# Обфускация 2 (obfuscated2): заголовки обеих сторон
# ----------------------------------------------------------------------------

TAG_ABRIDGED = b"\xef\xef\xef\xef"
TAG_INTERMEDIATE = b"\xee\xee\xee\xee"
TAG_SECURE = b"\xdd\xdd\xdd\xdd"

_HANDSHAKE_LEN = 64
_BAD_MAGIC = (b"PVrG", b"GET ", b"POST", b"\xee\xee\xee\xee")


def client_init(secret16, dc_id, tag=TAG_SECURE):
    """Мы — клиент MTProto-прокси (как Telegram Desktop). Возврат:
    (wire64, enc_ctr — что шлём, dec_ctr — что читаем)."""
    while True:
        buf = bytearray(os.urandom(64))
        if buf[0] == 0xef or bytes(buf[:4]) in _BAD_MAGIC:
            continue
        if bytes(buf[4:8]) == b"\x00\x00\x00\x00":
            continue
        break
    rev = buf[55:7:-1]  # reverse(buf[8:56]), 48 байт
    enc = Ctr(hashlib.sha256(bytes(buf[8:40]) + secret16).digest(), buf[40:56])
    dec = Ctr(hashlib.sha256(bytes(rev[:32]) + secret16).digest(), rev[32:48])
    buf[56:60] = tag
    buf[60:62] = dc_id.to_bytes(2, "little", signed=True)
    buf[56:64] = enc.encrypt(bytes(buf))[56:64]
    return bytes(buf), enc, dec


def server_parse(wire, secret16):
    """К нам подключился Telegram (заголовок 64 байт). Возврат:
    (dec_ctr — поток клиента, enc_ctr — наш ответ, tag, dc_id) или None."""
    if len(wire) != _HANDSHAKE_LEN:
        return None
    dec = Ctr(hashlib.sha256(wire[8:40] + secret16).digest(), wire[40:56])
    enc_key_and_iv = wire[8:56][::-1]
    enc = Ctr(hashlib.sha256(enc_key_and_iv[:32] + secret16).digest(),
              enc_key_and_iv[32:48])
    decrypted = dec.decrypt(wire)
    tag = bytes(decrypted[56:60])
    if tag not in (TAG_SECURE, TAG_INTERMEDIATE, TAG_ABRIDGED):
        return None
    dc_id = int.from_bytes(decrypted[60:62], "little", signed=True)
    if not -300 < dc_id <= 10003:
        return None
    return dec, enc, tag, dc_id


# ----------------------------------------------------------------------------
# Классификация секретов: ee.. = FakeTLS(+домен), dd.. = secure, 32hex = classic
# ----------------------------------------------------------------------------

class Upstream:
    __slots__ = ("host", "port", "secret", "ping", "via", "via_port")

    def __init__(self, host, port, secret):
        self.host = host
        self.port = int(port)
        self.secret = secret.strip()
        self.ping = None
        self.via = None               # IP, через который реально подключились
        self.via_port = None

    @property
    def mode(self):
        s = self.secret.lower()
        if s.startswith("ee") and len(s) >= 34 and self.domain_valid:
            return "tls"
        return "classic"

    @property
    def domain_valid(self):
        s = self.secret.lower()
        if s.startswith("ee"):
            if len(s) <= 34:      # ee + 16 байт без домена — не faketls-ссылка
                return False
            try:
                dom = bytes.fromhex(s[34:]).decode("utf-8", "replace")
            except ValueError:
                return False
            return bool(re.match(r"^[a-z0-9][a-z0-9.\-]{3,60}$", dom))
        return True

    @property
    def aes_secret(self):
        s = self.secret.lower()
        if s[:2] in ("ee", "dd"):
            s = s[2:]
        raw = bytes.fromhex(s[:32])
        return raw[:16]

    @property
    def domain(self):
        s = self.secret.lower()
        if s.startswith("ee") and len(s) > 34:
            try:
                return bytes.fromhex(s[34:]).decode("utf-8", "replace") or "www.cloudflare.com"
            except ValueError:
                return "www.cloudflare.com"
        return "www.cloudflare.com"


# ----------------------------------------------------------------------------
# FakeTLS-слой (клиентская сторона: мы притворяемся TLS-клиентом)
# ----------------------------------------------------------------------------

_TLS_X25519_LEN = 32


def _tls_hello(aes_secret16, domain):
    """Собирает ClientHello с вшитым MTProto-аутентификатором (HMAC).
    Сервер проверяет: random XOR HMAC(secret, hello) = 28 нулей + time LE."""
    ts = int(time.time()) & 0xFFFFFFFF
    ext = (b"\x00\x33\x00\x24\x00\x1d\x00\x20" + os.urandom(_TLS_X25519_LEN)
           + b"\x00\x2b\x00\x02\x03\x04")
    sni = domain.encode("idna") if any(ord(ch) > 127 for ch in domain) else domain.encode()
    sni_ext = (b"\x00\x00" + struct.pack(">H", len(sni) + 5)
               + struct.pack(">H", len(sni) + 3) + b"\x00"
               + struct.pack(">H", len(sni)) + sni)
    pad_len = 420  # чтобы общий размер записи был >= 512 (требование сервера)
    ext += sni_ext
    ext += b"\x00\x23" + struct.pack(">H", pad_len) + os.urandom(pad_len)
    sess = os.urandom(32)
    body = (b"\x03\x03" + b"\x00" * 32 + b"\x20" + sess
            + b"\x00\x02\x13\x01" + b"\x01\x00"
            + struct.pack(">H", len(ext)) + ext)
    hs = b"\x01" + struct.pack(">I", len(body))[1:] + body
    rec_len = len(hs)
    msg = bytearray(b"\x16\x03\x01" + struct.pack(">H", rec_len) + hs)
    # random (поз. 11..43) пока нулевой — именно так считается HMAC на сервере
    digest = hmac.new(aes_secret16, bytes(msg), hashlib.sha256).digest()
    # сервер: xored = random ^ digest, ждёт 28 нулей и timestamp (LE)
    ts_le = struct.pack("<I", ts)
    random_field = digest[:28] + bytes(a ^ b for a, b in zip(digest[28:32], ts_le))
    msg[11:43] = random_field
    return bytes(msg)


class FakeTLSClient:
    """Обёртка сокета: TLS-подобные записи 17 03 03 .. вокруг CTR-потока."""

    def __init__(self, sock, aes_secret16, domain):
        self.sock = sock
        self._rx = bytearray()

    @staticmethod
    def handshake(sock, aes_secret16, domain):
        # ClientHello уходит фрагментом «1 байт + остальное»: для DPI,
        # инспектирующего первый сегмент, сигнатура MTProto не видна
        send_split(sock, _tls_hello(aes_secret16, domain), cuts=(1,))
        # читаем записи, пока не встретим первую app-data (это «сертификат»,
        # не MTProto) — как это делает Telegram Desktop
        first = None
        deadline = time.time() + 8
        sock.settimeout(8)
        while time.time() < deadline:
            hdr = _recv_exact(sock, 5)
            if not hdr:
                raise ConnectionError("FakeTLS: сервер закрыл соединение")
            typ = hdr[0]
            ln = int.from_bytes(hdr[3:5], "big")
            payload = _recv_exact(sock, ln)
            if typ == 0x17:
                first = payload
                break
            # 0x16 ServerHello / 0x14 ChangeCipher — пропускаем
        if first is None:
            raise ConnectionError("FakeTLS: нет app-data в ответе")
        return first  # декой (выбрасываем)

    def send(self, data):
        # RFC: максимум 16384+24 на одну запись
        CH = 16384 + 24
        out = []
        for i in range(0, len(data), CH):
            chunk = data[i:i + CH]
            out.append(b"\x17\x03\x03" + struct.pack(">H", len(chunk)))
            out.append(chunk)
        self.sock.sendall(b"".join(out))

    def recv(self, bufsize):
        # семантика socket.recv: отдаём накопленное либо читаем ОДНУ запись
        if self._rx:
            data = bytes(self._rx[:bufsize])
            del self._rx[:bufsize]
            return data
        while True:
            hdr = _recv_exact(self.sock, 5)
            if not hdr:
                return b""
            typ = hdr[0]
            ln = int.from_bytes(hdr[3:5], "big")
            payload = _recv_exact(self.sock, ln)
            if not payload:
                return b""
            if typ == 0x14:      # ChangeCipher
                continue
            if typ != 0x17:      # неожиданный тип
                return b""
            if len(payload) <= bufsize:
                return bytes(payload)
            self._rx += payload[bufsize:]
            return bytes(payload[:bufsize])

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


# ----------------------------------------------------------------------------
# Вспомогательное
# ----------------------------------------------------------------------------

def _recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return b"" if not buf else None  # EOF
        buf += chunk
    return bytes(buf)


def _pump(src_read, dst_send, transform, on_dead):
    """Перекачка потока в одном направлении с преобразованием байт."""
    try:
        while True:
            data = src_read()
            if not data:
                break
            dst_send(transform(data))
    except OSError:
        pass
    finally:
        on_dead()


# ----------------------------------------------------------------------------
# Анти-DPI: фрагментация первого пакета (как byedpi/zapret — DPI не видит
# целиком первый сегмент: ClientHello или obfuscated2-заголовок)
# ----------------------------------------------------------------------------

EVASION_DELAY = 0.02   # пауза между кусочками первого пакета, c


def send_split(sock, data, cuts=(1,)):
    """Отправка с разрезом первого пакета (по умолчанию 1 байт + остальное):
    содержимое байт-в-байт то же, но DPI, инспектирующий только первый
    сегмент, не видит whole-payload сигнатуру."""
    if cuts and len(data) > max(cuts) + 8:
        sent = 0
        for c in cuts:
            sock.sendall(data[sent:sent + c])
            sent += c
            time.sleep(EVASION_DELAY)
        sock.sendall(data[sent:])
    else:
        sock.sendall(data)


class _Splitter:
    """Разрезает ПЕРВЫЙ кусок потока «клиент -> цель»: TLS ClientHello —
    1 байт + остальное, прочие пакеты (например obfuscated2, 64 байта) —
    16 + остальное. Дальнейший поток идёт как есть."""

    def __init__(self):
        self.first = True

    def feed(self, data):
        if not self.first:
            return [data]
        self.first = False
        if len(data) < 24:
            return [data]
        if data[0] == 0x16:                 # TLS handshake record
            return [data[:1], data[1:]]
        return [data[:16], data[16:]]


def _pump_split(src_read, dst_send, on_dead):
    """Как _pump без transform, но первый пакет клиента уходит фрагментами."""
    splitter = _Splitter()
    try:
        while True:
            data = src_read()
            if not data:
                break
            parts = splitter.feed(data)
            for piece in parts:
                dst_send(piece)
                if len(parts) > 1:
                    time.sleep(EVASION_DELAY)
    except OSError:
        pass
    finally:
        on_dead()


# ----------------------------------------------------------------------------
# Движок встроенного Telegram Proxy (tgws — перенесён из zapretgui, MIT
# License (c) 2025-2026 censorliber): WSS-релеи kwsN, фронты Cloudflare,
# воркеры-туннели, прямой TCP. Asyncio-цикл в отдельном потоке.
# ----------------------------------------------------------------------------

import tgws  # noqa: E402


class WsProxyEngine:
    """TelegramWSProxy оригинала в отдельном потоке с собственным asyncio-циклом."""

    def __init__(self, mode, port, secret, on_log=lambda s: None):
        self.mode = mode
        self.port = int(port)
        text = str(secret or "").strip().lower()
        if len(text) == 34 and text[:2] in ("dd", "ee"):
            text = text[2:]               # движок ждёт 32 hex без префикса
        self.secret = text
        self._on_log = on_log
        self._loop = None
        self._proxy = None
        self._thread = None
        self.ready = threading.Event()
        self.error = None

    def start(self):
        self._thread = threading.Thread(target=self._run, daemon=True,
                                        name="telegate-wss")
        self._thread.start()

    def _emit(self, text):
        try:
            self._on_log(text)
        except Exception:
            pass

    def _run(self):
        import asyncio
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        self._loop = loop
        try:
            proxy = tgws.TelegramWSProxy(
                port=self.port, mode=self.mode, host="127.0.0.1",
                on_log=self._emit,
                mtproxy_secret=self.secret if self.mode == "mtproxy" else "",
                pool_size=4, buffer_kb=256,
            )
        except Exception as e:  # noqa: BLE001
            self.error = e
            self.ready.set()
            loop.close()
            return
        self._proxy = proxy

        async def main():
            await proxy.start()
            self.ready.set()
            while proxy.is_running:
                await asyncio.sleep(0.25)

        try:
            loop.run_until_complete(main())
        except Exception as e:  # noqa: BLE001
            if self._proxy is not None and self._proxy.is_running:
                self.error = e
        finally:
            self.ready.set()
            try:
                loop.close()
            except Exception:
                pass

    def stop(self):
        proxy, loop = self._proxy, self._loop
        if proxy is not None and loop is not None and proxy.is_running:
            fut = asyncio.run_coroutine_threadsafe(proxy.stop(), loop)
            try:
                fut.result(timeout=5)
            except Exception:  # noqa: BLE001
                pass
        if self._thread is not None:
            self._thread.join(timeout=6)
        self._proxy = None
        self._loop = None

    @property
    def running(self):
        return self._proxy is not None and self._proxy.is_running


# ----------------------------------------------------------------------------
# WSS-релеи Telegram: подмена соединений к DC (механизм оригинального моста).
# Telegram Desktop подключается к нам по SOCKS5 как к обычному DC, а мы
# заворачиваем его MTProto-поток в WebSocket (wss://kws{dc}.web.telegram.org/
# apiws) к веб-релеям Telegram — для DPI это обычный HTTPS к «веб-телеграму».
# Формат первого кадра выверен по боевым мостам (обфускация без секрета,
# raw-ключ из самого init; Sec-WebSocket-Protocol: binary).
# ----------------------------------------------------------------------------

DC_INFO_IPS = {
    1: ("149.154.175.50", "149.154.175.53", "149.154.175.55"),
    2: ("149.154.167.40", "149.154.167.41", "149.154.167.50", "149.154.167.51"),
    3: ("149.154.175.100", "149.154.175.102"),
    4: ("149.154.167.90", "149.154.167.91", "149.154.164.250"),
    5: ("91.108.56.102", "91.108.56.130", "91.108.56.134", "91.108.56.149"),
    203: ("91.105.192.100",),
}

_TG_NETS = [ipaddress.ip_network(n) for n in (
    "149.154.160.0/20",       # основные DC (включая 175.x и 167.x)
    "91.108.4.0/22", "91.108.8.0/22", "91.108.12.0/22",
    "91.108.16.0/22", "91.108.20.0/22", "91.108.56.0/22",
    "91.105.192.0/23",        # CDN-DC
    "95.161.64.0/20",
)]

WSS_PATH = "/apiws"
WSS_PATH_TEST = "/apiws_test"
# Общий фронтенд веб-релеев (у части провайдеров жив только он) + родные IP
WSS_COMMON_ENTRIES = ("149.154.167.220", "149.154.167.99",
                      "149.154.174.100", "149.154.170.100")
WSS_ENTRY_OVERRIDES = {2: "149.154.167.220", 4: "149.154.167.220"}
# В песочнице/тестах можно отключить TLS (локальный ws://-мок)
WSS_SECURE = True
WSS_PORT_TLS = 443
WSS_PORT_PLAIN = 80


def is_telegram_ip(ip):
    """Похоже ли это на продакшен-адрес Telegram (IPv4)."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if addr.version != 4:
        return False
    return any(addr in net for net in _TG_NETS)


def ws_domain_list(dc, media):
    """Кандидаты доменов релея для DC (медиа — через -1, с фолбэком)."""
    if dc >= 100:                      # CDN-DC (203 и др.) идёт через DC2
        dc = 2
    if media:
        return ["kws%d-1.web.telegram.org" % dc,
                "kws%d.web.telegram.org" % dc]
    return ["kws%d.web.telegram.org" % dc]


_WSS_LOCK = threading.Lock()
_WSS_ALIVE = {}        # dc -> (ip, domain, expires)
_WSS_DEAD_UNTIL = {}   # (domain, path) -> ts — не долбить мёртвый релей


def wss_alive_entry(dc):
    with _WSS_LOCK:
        hit = _WSS_ALIVE.get(dc)
    if hit and hit[2] > time.time():
        return hit[0], hit[1]
    return None


def wss_mark_alive(dc, ip, domain):
    with _WSS_LOCK:
        _WSS_ALIVE[dc] = (ip, domain, time.time() + 600)
        _WSS_DEAD_UNTIL.pop((domain, WSS_PATH), None)
        _WSS_DEAD_UNTIL.pop((domain, WSS_PATH_TEST), None)


def wss_mark_dead(domain, path):
    with _WSS_LOCK:
        _WSS_DEAD_UNTIL[(domain, path)] = time.time() + 90


def wss_is_dead(domain, path):
    with _WSS_LOCK:
        return _WSS_DEAD_UNTIL.get((domain, path), 0) > time.time()


def wss_entry_candidates(dc, domain):
    """Порядок попыток: живой кеш, оверрайд (как в оригинале), DNS, общие."""
    ips = []
    hit = wss_alive_entry(dc)
    if hit and hit[1] == domain:
        ips.append(hit[0])
    over = WSS_ENTRY_OVERRIDES.get(dc)
    if over:
        ips.append(over)
    resolver = upstream_resolver()
    for ip in resolver.resolve(domain)[:2]:
        if ip not in ips:
            ips.append(ip)
    for ip in WSS_COMMON_ENTRIES:
        if ip not in ips:
            ips.append(ip)
    return ips[:5]


def stream_init(tag, dc_idx):
    """64-байтный init безсекретной обфускации (мы — «клиент-релей»).
    Возврат (wire64, enc — шифруем дальше, dec — расшифровываем ответ)."""
    while True:
        rnd = bytearray(os.urandom(64))
        if rnd[0] == 0xef or bytes(rnd[:4]) in _BAD_MAGIC:
            continue
        if bytes(rnd[4:8]) == b"\x00\x00\x00\x00":
            continue
        break
    enc = Ctr(bytes(rnd[8:40]), bytes(rnd[40:56]))
    rnd[56:60] = tag
    rnd[60:62] = struct.pack("<h", dc_idx)
    wire = bytes(rnd[:56]) + enc.encrypt(bytes(rnd))[56:]
    rev = wire[8:56][::-1]
    dec = Ctr(bytes(rev[:32]), bytes(rev[32:48]))
    return wire, enc, dec


def parse_stream_init(head):
    """Разбор чужого init (Telegram Desktop шлёт его первым байтом в TCP).
    Возврат dict(tag, dc_idx, media, test, dc) или None, если это не MTProto."""
    if len(head) != 64:
        return None
    try:
        plain = Ctr(bytes(head[8:40]), bytes(head[40:56])).encrypt(head)
    except ValueError:
        return None
    tag = bytes(plain[56:60])
    if tag not in (TAG_SECURE, TAG_INTERMEDIATE, TAG_ABRIDGED):
        return None
    dc_idx = int.from_bytes(plain[60:62], "little", signed=True)
    dc = abs(dc_idx)
    ok = (1 <= dc <= 5 or 100 <= dc <= 299 or 10000 < dc <= 10003)
    if not ok:
        return None
    return {"tag": tag, "dc_idx": dc_idx, "dc": dc,
            "media": dc_idx < 0, "test": dc >= 10000}


class WssHandshakeError(Exception):
    """Апгрейд WS не состоялся (404/302/…)."""

    def __init__(self, status, line):
        super().__init__("HTTP %s: %s" % (status, line))
        self.status = status


def _ws_mask(data, mask):
    return bytes(b ^ mask[i % 4] for i, b in enumerate(data))


class WssRelay:
    """Один мост к веб-релею: TLS + WS-апгрейд + двоичные кадры."""

    __slots__ = ("sock", "_rx", "entry_ip", "domain")

    def __init__(self):
        self.sock = None
        self._rx = bytearray()
        self.entry_ip = None
        self.domain = None

    def open(self, entry_ip, domain, path=WSS_PATH, timeout=6, secure=None):
        """TCP -> TLS (SNI=домен релея) -> WS-апгрейд. Возврат: мс."""
        t0 = time.time()
        secure = WSS_SECURE if secure is None else secure
        raw = socket.create_connection(
            (entry_ip, WSS_PORT_TLS if secure else WSS_PORT_PLAIN),
            timeout=timeout)
        raw.settimeout(timeout)
        self.entry_ip = entry_ip
        self.domain = domain
        try:
            if secure:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                self.sock = ctx.wrap_socket(raw, server_hostname=domain)
            else:
                self.sock = raw
            key = base64.b64encode(os.urandom(16)).decode()
            req = ("GET %s HTTP/1.1\r\n"
                   "Host: %s\r\n"
                   "Upgrade: websocket\r\n"
                   "Connection: Upgrade\r\n"
                   "Sec-WebSocket-Key: %s\r\n"
                   "Sec-WebSocket-Version: 13\r\n"
                   "Sec-WebSocket-Protocol: binary\r\n\r\n"
                   % (path, domain, key))
            self.sock.sendall(req.encode())
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = self.sock.recv(4096)
                if not chunk:
                    raise ConnectionError("релей закрыл соединение при апгрейде")
                buf += chunk
                if len(buf) > 16384:
                    raise ConnectionError("нет ответа на WS-апгрейд")
            head, rest = buf.split(b"\r\n\r\n", 1)
            first = head.split(b"\r\n")[0].decode("utf-8", "replace")
            if "101" not in first.split(" ", 2)[1:2]:
                raise WssHandshakeError(first.split(" ", 1)[0], first)
            self._rx += rest
            self.sock.settimeout(None)
            return int((time.time() - t0) * 1000)
        except BaseException:
            self.close()
            raise

    def send(self, data):
        """Двоичный кадр (клиент обязан маскировать)."""
        mask = os.urandom(4)
        n = len(data)
        hdr = bytearray([0x82])
        if n < 126:
            hdr.append(0x80 | n)
        elif n < 65536:
            hdr.append(0x80 | 126)
            hdr += struct.pack(">H", n)
        else:
            hdr.append(0x80 | 127)
            hdr += struct.pack(">Q", n)
        self.sock.sendall(bytes(hdr) + mask + _ws_mask(data, mask))

    def recv(self, bufsize=65536):
        """Полезная нагрузка очередного data-кадра; ping отвечает pong.
        Чистое закрытие -> b\"\"."""
        while True:
            if len(self._rx) < 2:
                chunk = self.sock.recv(65536)
                if not chunk:
                    return b""
                self._rx += chunk
                continue
            b1, b2 = self._rx[0], self._rx[1]
            op = b1 & 0x0F
            ln = b2 & 0x7F
            pos = 2
            if ln == 126:
                if len(self._rx) < 4:
                    continue_chunk = self.sock.recv(65536)
                    if not continue_chunk:
                        return b""
                    self._rx += continue_chunk
                    continue
                ln = int.from_bytes(self._rx[2:4], "big")
                pos = 4
            elif ln == 127:
                if len(self._rx) < 10:
                    continue_chunk = self.sock.recv(65536)
                    if not continue_chunk:
                        return b""
                    self._rx += continue_chunk
                    continue
                ln = int.from_bytes(self._rx[2:10], "big")
                pos = 10
            if len(self._rx) < pos + ln:
                chunk = self.sock.recv(max(65536, pos + ln - len(self._rx)))
                if not chunk:
                    return b""
                self._rx += chunk
                continue
            payload = self._rx[pos:pos + ln]
            del self._rx[:pos + ln]
            if op in (1, 2):                       # text/binary
                return bytes(payload)
            if op == 9:                            # ping -> pong
                try:
                    m = os.urandom(4)
                    self.sock.sendall(bytes([0x8A, 0x80 | len(payload)]) + m
                                      + _ws_mask(payload, m))
                except OSError:
                    return b""
                continue
            if op == 8:                            # close
                try:
                    m = os.urandom(4)
                    self.sock.sendall(b"\x88\x80" + m)
                except OSError:
                    pass
                return b""
            # pong (10) и прочие — пропускаем

    def close(self):
        try:
            if self.sock:
                self.sock.close()
        except OSError:
            pass
        self.sock = None


def transport_frame(tag, payload):
    """MTProto-кадр под выбранный транспорт (для проб, не для моста)."""
    if tag == TAG_ABRIDGED:
        return bytes([len(payload) // 4]) + payload
    if tag == TAG_SECURE:
        pad = (16 - len(payload) % 16) % 16
        return struct.pack("<i", len(payload) + pad) + payload + os.urandom(pad)
    return struct.pack("<i", len(payload)) + payload


def probe_wss_relay(dc, timeout=6, log=lambda s: None, media=False,
                    roundtrip=True):
    """Проверка релея одного DC: WS-апгрейд (+ опционально настоящий
    MTProto-раундтрип req_pq -> res_pq через релей).
    Возврат (статус, ip, мс | None): статус 'ok' | 'mtproto-blocked'
    (релей отвечает -404: Telegram режет MTProto с этого IP — бывает
    у датацентров) | 'ws-only' | 'fail'."""
    path = WSS_PATH
    tag = TAG_SECURE
    tried = wss_entry_candidates(dc, ws_domain_list(dc, media)[0])
    last_err = ""
    for ip in tried:
        relay = WssRelay()
        try:
            ms = relay.open(ip, ws_domain_list(dc, media)[0], path, timeout)
        except (OSError, WssHandshakeError) as e:
            last_err = str(e)
            continue
        if not roundtrip:
            relay.close()
            return "ws-only", ip, ms
        try:
            wire, enc, dec = stream_init(tag, dc if not media else -dc)
            relay.send(wire)
            relay.send(enc.encrypt(transport_frame(tag, _req_pq_payload())))
            buf = bytearray()
            deadline = time.time() + timeout
            while time.time() < deadline:
                data = relay.recv()
                if not data:
                    blocked = (len(buf) >= 8 and int.from_bytes(
                        buf[4:8], "little", signed=True) == -404)
                    return ("mtproto-blocked" if blocked else "ws-only"), ip, ms
                buf += dec.decrypt(data)
                if len(buf) >= 4:
                    ln = int.from_bytes(buf[:4], "little") & 0x7FFFFFFF
                    if 0 < ln <= 0x100000 and len(buf) >= 4 + ln:
                        body = bytes(buf[4:4 + ln])
                        if len(body) >= 24 and body[20:24] == b"\x63\x24\x16\x05":
                            wss_mark_alive(dc, ip, ws_domain_list(dc, media)[0])
                            return "ok", ip, ms
                        return "mtproto-blocked", ip, ms
            return "ws-only", ip, ms
        except (OSError, ValueError) as e:
            last_err = str(e)
            continue
        finally:
            relay.close()
    log("WSS: релей DC%d недоступен (%s)" % (dc, last_err or "нет адресов"))
    return "fail", None, None


def probe_wss_relays(dcs=(1, 2, 3, 4, 5), timeout=5, log=lambda s: None):
    """Сводка по релеям всех основных DC (для диагностики в GUI)."""
    out = {}
    for dc in dcs:
        status, ip, ms = probe_wss_relay(dc, timeout=timeout, log=log,
                                         roundtrip=False)
        out[dc] = (status, ip, ms)
        if status in ("ok", "ws-only", "mtproto-blocked"):
            log("WSS: релей kws%d доступен через %s (%d мс)"
                % (dc, ip, ms or 0))
            # краткий раундтрип — чтобы честно пометить «полностью рабочий»
            st2, ip2, ms2 = probe_wss_relay(dc, timeout=timeout, log=lambda s: None,
                                            roundtrip=True)
            out[dc] = (st2, ip2, ms2)
            if st2 == "ok":
                log("WSS: kws%d — MTProto через релей работает (%s, %d мс)"
                    % (dc, ip2, ms2 or 0))
            elif st2 == "mtproto-blocked":
                log("WSS: kws%d — релей доступен, но MTProto с этого IP "
                    "Telegram отклоняет (-404)" % dc)
    return out


# ----------------------------------------------------------------------------
# Адреса апстримов: DoH-резолв доменов + CDN-фронтинг FakeTLS
# ----------------------------------------------------------------------------

_RESOLVER = None
_RESOLVER_LOCK = threading.Lock()


def upstream_resolver():
    """Общий DnsResolver (лог в журнал) для проверки и подключения к прокси:
    домены апстримов НИКОГДА не резолвятся системно — только DoH/UDP-DNS
    (системный DNS в цензурируемых сетях отравлен)."""
    global _RESOLVER
    with _RESOLVER_LOCK:
        if _RESOLVER is None:
            _RESOLVER = DnsResolver(LOG.write)
        return _RESOLVER


# Диапазоны edge-серверов Cloudflare (для CDN-фронтинга FakeTLS)
_CF_NETS = [ipaddress.ip_network(n) for n in (
    "104.16.0.0/13", "172.64.0.0/13", "131.0.72.0/22", "173.245.48.0/20",
    "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
    "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15",
)]
# Порты, которые Cloudflare действительно проксирует по HTTPS
CF_PORTS = (443, 2053, 2083, 2087, 2096, 8443)


def _is_cf_ip(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in _CF_NETS)


def upstream_targets(up, detail=None):
    """Список пар (ip, порт) для подключения к апстриму. Порядок: сам host
    (IP или DoH-резолв домена), затем — для FakeTLS — edge-IP домена из
    секрета, но ТОЛЬКО если host — домен (за CDN). Камуфляж-записи с
    сырцовым IP приходят напрямую на свой порт: edge Cloudflare чужие
    порты (2525 и т.п.) не слушает, а CDN-порты приводит к 443/2053/…."""
    resolver = upstream_resolver()
    pairs = []

    def add(ip, port):
        if (ip, port) not in pairs:
            pairs.append((ip, port))

    if _is_ip(up.host):
        add(up.host, up.port)
    else:
        for ip in resolver.resolve(up.host)[:2]:
            add(ip, up.port)
    if up.mode == "tls" and not _is_ip(up.host):
        for ip in resolver.resolve(up.domain)[:3]:
            if _is_cf_ip(ip) and up.port not in CF_PORTS:
                add(ip, 443)
            else:
                add(ip, up.port)
    if detail is not None:
        detail["targets"] = ["%s:%d" % p for p in pairs]
    return pairs or [(up.host, up.port)]


# ----------------------------------------------------------------------------
# HTTP без системного прокси (мёртвый прокси в реестре Windows не должен
# убивать DoH и списки) + DoH-резолвер с фолбэками
# ----------------------------------------------------------------------------

_OPENER = None
_OPENER_LOCK = threading.Lock()


def http_open(req, timeout):
    """urlopen БЕЗ системного прокси и с понятным таймаутом."""
    global _OPENER
    with _OPENER_LOCK:
        if _OPENER is None:
            _OPENER = urllib.request.build_opener(
                urllib.request.ProxyHandler({}))   # пусто = напрямую
        return _OPENER.open(req, timeout=timeout)


def system_proxy_warning():
    """Возвращает текст, если в системе прописан прокси (тогда другие
    программы могут ломаться — но мы сами уже его игнорируем)."""
    try:
        proxies = urllib.request.getproxies()
        if proxies:
            return "системный прокси: %s (игнорирую)" % ", ".join(proxies)
    except Exception:
        pass
    return None


class _UdpDns:
    """Минимальный UDP-DNS клиент (A-запись) — фолбэк, если все DoH закрыты."""

    SERVERS = ("8.8.8.8", "4.2.2.4", "1.1.1.1")

    @classmethod
    def resolve(cls, name, timeout=3):
        txid = os.urandom(2)
        q = (txid + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
             + b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
             + b"\x00\x00\x01\x00\x01")
        for srv in cls.SERVERS:
            s = None
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.settimeout(timeout)
                s.sendto(q, (srv, 53))
                data, _addr = s.recvfrom(4096)
                ips = cls._parse_a(data, txid)
                if ips:
                    return ips
            except OSError:
                continue
            finally:
                if s:
                    try:
                        s.close()
                    except OSError:
                        pass
        return []

    @staticmethod
    def _skip_name(data, pos):
        """Пропуск QNAME/NAME в DNS-сообщении; возврат позиции после имени."""
        while pos < len(data):
            ln = data[pos]
            if ln & 0xC0 == 0xC0:          # указатель на имя
                return pos + 2
            if ln == 0:
                return pos + 1
            pos += 1 + ln
        return pos

    @classmethod
    def _parse_a(cls, data, txid):
        try:
            if len(data) < 12 or data[:2] != txid:
                return []
            qd = int.from_bytes(data[4:6], "big")
            an = int.from_bytes(data[6:8], "big")
            pos = cls._skip_name(data, 12) + 4   # вопрос: имя + qtype + qclass
            ips = []
            for _ in range(an):
                pos = cls._skip_name(data, pos)
                if pos + 10 > len(data):
                    break
                typ = int.from_bytes(data[pos:pos + 2], "big")
                rdlen = int.from_bytes(data[pos + 8:pos + 10], "big")
                rdata = data[pos + 10:pos + 10 + rdlen]
                pos += 10 + rdlen
                if typ == 1 and rdlen == 4:
                    ips.append(socket.inet_ntoa(rdata))
            return ips
        except (IndexError, OSError, ValueError):
            return []


class DnsResolver:
    # DoH-провайдеры по IP (сам запрос DoH не требует DNS)
    DOH = [
        ("Cloudflare", "https://1.1.1.1/dns-query?name=%s&type=A",
         "application/dns-json"),
        ("Google", "https://8.8.8.8/resolve?name=%s&type=A",
         "application/dns-json"),
        ("Quad9", "https://9.9.9.9:5053/dns-query?name=%s&type=A",
         "application/dns-json"),
        ("Яндекс", "https://77.88.8.8/resolve?name=%s&type=A",
         "application/dns-json"),
    ]

    def __init__(self, log=lambda s: None):
        self.cache = {}
        self.lock = threading.Lock()
        self.log = log
        self.doh_ok = None            # имя провайдера, который ответил
        self.udp_ok = False
        self._ltime = 0.0             # прореживание DNS-лога при сканах
        self._burst = 0
        self._hidden = 0

    def _llog(self, text):
        """Не заливать журнал при массовых резолвах (скан списков)."""
        now = time.time()
        if now - self._ltime < 4:
            self._burst += 1
            if self._burst > 4:
                self._hidden += 1
                return
        else:
            if self._hidden:
                self.log("DNS: … ещё %d разрешений скрыто (прореживание)"
                         % self._hidden)
                self._hidden = 0
            self._burst = 0
        self._ltime = now
        self.log(text)

    def resolve(self, name):
        name = name.strip().rstrip(".")
        if not name:
            return []
        if _is_ip(name):
            return [name]
        with self.lock:
            hit = self.cache.get(name)
        if hit and hit[0] > time.time():
            return hit[1]

        ips, how = [], None
        for pname, url, accept in self.DOH:
            ips = self._doh(name, url % name, accept)
            if ips:
                how = "DoH " + pname
                self.doh_ok = pname
                break
        if not ips:
            ips = _UdpDns.resolve(name)
            if ips:
                how = "UDP 8.8.8.8/4.2.2.4"
                self.udp_ok = True
        if not ips:
            try:
                ips = sorted({ai[4][0] for ai in socket.getaddrinfo(name, 0, socket.AF_INET)})
                how = "системный DNS"
            except OSError:
                ips = []
        if how:
            self._llog("DNS: %s -> %s (%d адресов)" % (name, how, len(ips)))
        else:
            self._llog("DNS: %s -> не разрешился ни одним способом" % name)
        if ips:
            with self.lock:
                self.cache[name] = (time.time() + 600, ips)
        return ips

    @staticmethod
    def _doh(name, url, accept):
        try:
            req = urllib.request.Request(url, headers={
                "accept": accept, "user-agent": "Telegate/1.1"})
            with http_open(req, timeout=5) as r:
                data = json.loads(r.read().decode())
            return [a["data"] for a in data.get("Answer", [])
                    if a.get("type") == 1 and re.match(r"^\d+\.\d+\.\d+\.\d+$", a.get("data", ""))]
        except Exception:
            return []


def _is_ip(s):
    parts = s.split(".")
    if len(parts) == 4:
        try:
            return all(0 <= int(p) <= 255 for p in parts)
        except ValueError:
            pass
    return False


# ----------------------------------------------------------------------------
# Режим 1: локальный SOCKS5 (прямые соединения + DoH)
# ----------------------------------------------------------------------------

class Socks5Server:
    def __init__(self, host, port, log=lambda s: None, dns=None):
        self.host = host
        self.port = port
        self.log = log
        self.dns = dns or DnsResolver(log)
        self._sock = None
        self._stopping = threading.Event()
        self.traffic = [0, 0]
        self._lock = threading.Lock()
        self._logcache = {}          # анти-спам: повтор одинаковых событий

    def _rlog(self, key, text):
        """Лог с подавлением повторов: одинаковые события — не чаще 1 раза
        в 60 секунд (Telegram переподключается каждые 1-3 c)."""
        now = time.time()
        if now - self._logcache.get(key, 0) >= 60:
            self._logcache[key] = now
            self.log(text)

    def start(self):
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self.host, self.port))
        self._sock.listen(64)
        self._sock.settimeout(0.5)
        threading.Thread(target=self._accept_loop, daemon=True,
                         name="telegate-socks5").start()

    def stop(self):
        self._stopping.set()
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass

    def _accept_loop(self):
        while not self._stopping.is_set():
            try:
                conn, addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            conn.settimeout(None)
            threading.Thread(target=self._handle, args=(conn,),
                             daemon=True).start()

    def _handle(self, conn):
        try:
            if not self._handshake(conn):
                return
            while True:
                cmd = self._relay_one(conn)
                if cmd is None:
                    return
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _handshake(self, conn):
        head = _recv_exact(conn, 2)
        if not head or head[0] != 5:
            return False
        nmethods = head[1]
        methods = _recv_exact(conn, nmethods) if nmethods else b""
        if nmethods and methods is None:
            return False
        conn.sendall(b"\x05\x00")  # без авторизации
        return True

    def _peek_head(self, conn, want=64, timeout=3):
        """Первые байты клиента (init обфускации Desktop шлёт сразу)."""
        conn.settimeout(timeout)
        buf = bytearray()
        try:
            while len(buf) < want:
                chunk = conn.recv(want - len(buf))
                if not chunk:
                    break
                buf += chunk
        except OSError:
            pass
        finally:
            conn.settimeout(None)
        return bytes(buf)

    def _wss_route(self, conn, head, parsed, host, port):
        """Подмена: поток Desktop уходит в веб-релей Telegram (WSS).
        Возврат True, если мост состоялся."""
        dc_idx = parsed["dc_idx"]
        dc = abs(dc_idx)
        media = parsed["media"]
        if dc >= 10000:                       # тестовые DC
            dc -= 10000
        path = WSS_PATH_TEST if parsed["test"] else WSS_PATH
        for domain in ws_domain_list(dc, media):
            if wss_is_dead(domain, path):
                continue
            for ip in wss_entry_candidates(dc, domain):
                relay = WssRelay()
                try:
                    ms = relay.open(ip, domain, path, timeout=6)
                except (OSError, WssHandshakeError) as e:
                    self._rlog("wssfail:%s:%s" % (domain, ip),
                               "WSS: %s через %s не поднялся (%s)"
                               % (domain, ip, str(e)[:60]))
                    continue
                try:
                    relay.send(head)          # init Desktop — первым кадром
                except OSError:
                    relay.close()
                    continue
                wss_mark_alive(dc, ip, domain)
                self._rlog("wssok:%s" % domain,
                           "SOCKS5: %s:%s -> wss://%s%s через %s (подмена DC%d%s, %d мс)"
                           % (host, port, domain, path, ip, dc,
                              " media" if media else "", ms))
                dead = threading.Event()
                relay_ref = relay

                def up():
                    try:
                        while True:
                            d = conn.recv(65536)
                            if not d:
                                break
                            relay_ref.send(d)
                    except (OSError, ValueError):
                        pass
                    finally:
                        dead.set()

                def down():
                    try:
                        while True:
                            d = relay_ref.recv()
                            if not d:
                                break
                            conn.sendall(d)
                    except OSError:
                        pass
                    finally:
                        dead.set()

                t1 = threading.Thread(target=up, daemon=True)
                t2 = threading.Thread(target=down, daemon=True)
                t1.start()
                t2.start()
                t1.join()
                relay_ref.close()             # разблокирует down, если он ещё ждёт
                t2.join()
                return True
        wss_mark_dead(ws_domain_list(dc, media)[0], path)
        self._rlog("wssdead:dc%d" % dc,
                   "WSS: релеи DC%d недоступны — прямой канал "
                   "(Telegram повторит попытки)" % dc)
        return False

    def _relay_one(self, conn):
        """Один CONNECT-запрос (Telegram может переиспользовать соединение)."""
        head = _recv_exact(conn, 4)
        if not head or head[0] != 5:
            return None
        atyp, port = head[3], None
        if atyp == 1:
            raw = _recv_exact(conn, 4)
            if raw is None:
                return None
            host = socket.inet_ntoa(raw)
        elif atyp == 3:
            ln = _recv_exact(conn, 1)
            if not ln:
                return None
            raw = _recv_exact(conn, ln[0])
            if raw is None:
                return None
            host = raw.decode("utf-8", "replace")
        elif atyp == 4:
            raw = _recv_exact(conn, 16)
            if raw is None:
                return None
            host = socket.inet_ntop(socket.AF_INET6, raw)
        else:
            conn.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
            return True
        prt = _recv_exact(conn, 2)
        if not prt:
            return None
        port = int.from_bytes(prt, "big")

        # Подмена DC -> WSS-релей: цель — Telegram по 443. Отвечаем успехом
        # СРАЗУ (клиент шлёт init только после ответа — иначе взаимная
        # блокировка), читаем init обфускации; если это MTProto — мост в
        # веб-релей. Не MTProto или релей недоступен — прямой канал,
        # прочитанные байты отыгрываются первыми.
        replied = False
        buffered = b""
        if port == 443 and is_telegram_ip(host):
            conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            replied = True
            buffered = self._peek_head(conn, timeout=2)
            parsed = parse_stream_init(buffered) if len(buffered) == 64 else None
            if parsed and self._wss_route(conn, buffered, parsed, host, port):
                return True

        dest = None
        addrs = [host] if _is_ip(host) else self.dns.resolve(host)
        if not addrs and not _is_ip(host):
            self._rlog("dns:%s:%s" % (host, port),
                       "SOCKS5: DNS не дал адресов для %s:%s" % (host, port))
            if not replied:
                conn.sendall(b"\x05\x01\x00\x01\x00\x00\x00\x00\x00\x00")
            return True
        for ip in addrs[:4]:
            try:
                dest = socket.create_connection((ip, port), timeout=8)
                break
            except OSError as e:
                # Telegram повторяет попытки каждые 1-3 c — логируем без спама
                self._rlog("ref:%s:%s:%s" % (host, port, ip),
                           "SOCKS5: %s:%s -> %s отказ (%s)" % (host, port, ip, e))
                continue
        if dest is None:
            self._rlog("fail:%s:%s" % (host, port),
                       "SOCKS5: не удалось подключиться к %s:%s" % (host, port))
            if not replied:
                conn.sendall(b"\x05\x01\x00\x01\x00\x00\x00\x00\x00\x00")
            return True
        if not replied:
            conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        self._rlog("ok:%s:%s" % (host, port),
                   "SOCKS5: %s:%s — соединение установлено" % (host, port))

        dead = threading.Event()

        def up():
            if buffered:
                try:
                    dest.sendall(buffered)    # отыгрыш прочитанного init
                except OSError:
                    dead.set()
                    return
            # первый пакет клиента (ClientHello / obfuscated2) уходит
            # фрагментами — анти-DPI, содержимое не меняется
            _pump_split(lambda: conn.recv(65536),
                        lambda d: dest.sendall(d), dead.set)
            try:
                dest.shutdown(socket.SHUT_WR)
            except OSError:
                pass

        def down():
            _pump(lambda: dest.recv(65536),
                  lambda d: conn.sendall(d),
                  lambda d: d, dead.set)
            try:
                conn.shutdown(socket.SHUT_WR)
            except OSError:
                pass

        t1 = threading.Thread(target=up, daemon=True)
        t2 = threading.Thread(target=down, daemon=True)
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        try:
            dest.close()
        except OSError:
            pass
        return True


# ----------------------------------------------------------------------------
# Списки публичных MTProto-прокси
# ----------------------------------------------------------------------------

# GitHub + его CDN-зеркала (raw.githubusercontent.com часто заблокирован,
# а cdn.jsdelivr.net продолжает работать)
_LIST_URLS = [
    ("GitHub SoliSpirit (all)",
     "https://raw.githubusercontent.com/SoliSpirit/mtproto/master/all_proxies.txt"),
    ("jsDelivr SoliSpirit (all)",
     "https://cdn.jsdelivr.net/gh/SoliSpirit/mtproto@master/all_proxies.txt"),
    ("GitHub SoliSpirit (verified)",
     "https://raw.githubusercontent.com/SoliSpirit/mtproto/master/verified.txt"),
    ("jsDelivr SoliSpirit (verified)",
     "https://cdn.jsdelivr.net/gh/SoliSpirit/mtproto@master/verified.txt"),
    ("GitHub ALIILAPRO",
     "https://raw.githubusercontent.com/ALIILAPRO/MTProtoProxy/main/mtproto.txt"),
    ("jsDelivr ALIILAPRO",
     "https://cdn.jsdelivr.net/gh/ALIILAPRO/MTProtoProxy@main/mtproto.txt"),
    ("GitHub Grim1313",
     "https://raw.githubusercontent.com/Grim1313/mtproto-for-telegram/master/all_proxies.txt"),
]

# JSON-источники (mtpro.xyz: [{"host":..,"port":..,"secret":..}, ..])
_JSON_URLS = [
    "https://mtpro.xyz/api/?type=mtproto",
]

# Резервный набор (свежие записи открытых списков на момент сборки релиза;
# каждая позиция всё равно проходит живую проверку при запуске приложения)
# Свежий набор из открытых списков (2026-12-08): сначала FakeTLS-домены —
# их можно пустить через edge Cloudflare, потом FakeTLS-IP на CDN-портах,
# в конце классика. Живость проверяется уже на машине пользователя.
BUNDLED_FALLBACK = [
    Upstream("cdnbarrel.org", 443, "ee7e417407b715ff26d9fafff34e31a33b686f66662e7275"),
    Upstream("owner-explain.top", 853, "ee54ce330e4690cc297d2b031ff3f288b06d742e616b656e61692e636c69636b"),
    Upstream("tg.danvork.su", 443, "ee91c2a0aabb2de7154e28b743607b92b074672e64616e766f726b2e7375"),
    Upstream("star.telehelp.top", 443, "eef42ca8b3d178e709b76b2be95c542f6864726976652e676f6f676c652e636f6d"),
    Upstream("core.proxynet.one", 443, "ee4979a9ce2ee71a636dcf3b305825745a636f72652e70726f78796e65742e6f6e65"),
    Upstream("lily.heronglade.space", 443, "ee69ddd419c3b2269c2959013a2265f734786170692e6f7a6f6e2e7275"),
    Upstream("stargarden.ashwren.xyz", 443, "ee2b12b38a52dd2f28634ffe2c615f7165617669746f2e7275"),
    Upstream("linenharbor.heronglade.space", 8443, "ee251f38427f89013b28f9114a754ee704786170692e6f7a6f6e2e7275"),
    Upstream("pixelreed.heronglade.space", 8443, "ee6fadbef58a18996e50991bf44461d55f786170692e6f7a6f6e2e7275"),
    Upstream("slatebay.ashwren.xyz", 443, "ee4744890f29a9d82cf4673d7fed152ea06f7a6f6e2e7275"),
    Upstream("185.84.159.64", 443, "eeabb6f5983be9a75bf20027a8b61e3c76706c61792e676f6f676c652e636f6d"),
    Upstream("134.209.179.191", 443, "eed47c55c3c8a7d3e27f361602410b6a583133342d3230392d3137392d3139312e73736c"),
    Upstream("142.93.38.53", 443, "ee3713766cc275f0e2777575fbff5005953134322d39332d33382d35332e73736c69702e"),
    Upstream("159.195.209.67", 443, "ee4fb200efee69e1483217f47443884045706574726f766963682e7275"),
    Upstream("85.133.196.30", 8443, "104462821249bd7ac519130220c25d09"),
    Upstream("85.133.200.149", 2053, "79e344818749bd7ac519130220c25d09"),
    Upstream("melli.sincevidaokthen.co.uk", 8443, "838619267a919dacbdef5e65f34a1043"),
    Upstream("135.181.213.126", 8443, "104462821249bd7ac519130220c25d09"),
]

_TME_RE = re.compile(r"server=([^&\s]+)&port=(\d+)&secret=([0-9A-Za-z]+)")


def parse_proxy_lines(text):
    out = []
    for m in _TME_RE.finditer(text):
        out.append(Upstream(m.group(1), int(m.group(2)), m.group(3)))
    return out


def parse_proxy_json(text):
    try:
        data = json.loads(text)
    except ValueError:
        return []
    out = []
    for row in data if isinstance(data, list) else []:
        try:
            out.append(Upstream(str(row["host"]), int(row["port"]), str(row["secret"])))
        except (KeyError, ValueError, TypeError):
            continue
    return out


def fetch_public_proxies(timeout=8, log=lambda s: None):
    cands = {}

    def add(found, name):
        if found:
            log("Список %s: %d прокси" % (name, len(found)))
        for p in found:
            cands.setdefault((p.host, p.port, p.secret.lower()), p)

    for name, url in _LIST_URLS:
        try:
            req = urllib.request.Request(url, headers={
                "user-agent": "Telegate/1.1"})
            with http_open(req, timeout=timeout) as r:
                add(parse_proxy_lines(r.read().decode("utf-8", "replace")), name)
        except Exception as e:
            log("Список %s недоступен (%s)" % (name, e))
    for url in _JSON_URLS:
        try:
            req = urllib.request.Request(url, headers={
                "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
                "accept": "application/json"})
            with http_open(req, timeout=timeout) as r:
                add(parse_proxy_json(r.read().decode("utf-8", "replace")),
                    url.split("/")[2])
        except Exception as e:
            log("Список %s недоступен (%s)" % (url.split("/")[2], e))
    # встроенный набор проверяем всегда, даже если списки скачались
    for p in BUNDLED_FALLBACK:
        cands.setdefault((p.host, p.port, p.secret.lower()), p)
    return list(cands.values())


# ----------------------------------------------------------------------------
# Проверка прокси: настоящий MTProto-handshake (req_pq -> res_pq)
# ----------------------------------------------------------------------------

def _req_pq_payload():
    body = struct.pack("<i", 0x60469791) + os.urandom(16)
    ms = int(time.time() * 1000)
    msg_id = ((ms // 1000) << 32) | ((ms % 1000) << 2)  # msg_id % 4 == 0
    msg = b"\x00" * 8 + struct.pack("<q", msg_id) \
        + struct.pack("<i", len(body)) + body
    return msg


def probe_upstream(up, timeout=7, detail=None):
    """Полная проверка: TCP -> (FakeTLS) -> obfuscated2 -> req_pq -> res_pq.
    Адреса перебираются из upstream_targets (host + CDN-фронтинг для FakeTLS).
    Возвращает задержку в мс или None. Если передан detail (dict), в него
    записывается причина отказа — для лога."""

    def attempt(pair):
        """Одна попытка к конкретному (ip, порт). Возврат (мс|None, стадия, ошибка)."""
        t0 = time.time()
        sock = None
        try:
            sock = socket.create_connection(pair, timeout=timeout)
            sock.settimeout(timeout)
        except OSError as e:
            return None, "TCP", e
        try:
            if up.mode == "tls":
                try:
                    FakeTLSClient.handshake(sock, up.aes_secret, up.domain)
                except (OSError, ValueError) as e:
                    return None, "TLS-рукопожатие", e
                wire, enc, dec = client_init(up.aes_secret, 2, TAG_SECURE)
                FakeTLSClient(sock, up.aes_secret, up.domain).send(wire)
                rx = FakeTLSClient(sock, up.aes_secret, up.domain)
            else:
                wire, enc, dec = client_init(up.aes_secret, 2, TAG_SECURE)
                # obfuscated2-заголовок тоже режем: 16 байт + остальное
                send_split(sock, wire, cuts=(16,))
                rx = None

            payload = _req_pq_payload()
            # кадр intermediate: длина сообщения кратна 4 — паддинг не
            # используем (40 байт уже кратны 4), продакшен-DC молча
            # отбрасывает невыровненные сообщения
            frame = struct.pack("<i", len(payload)) + payload
            enc2 = enc.encrypt(frame)
            if rx is not None:
                rx.send(enc2)
            else:
                sock.sendall(enc2)

            need = 4
            buf = bytearray()
            deadline = time.time() + timeout
            while len(buf) < need and time.time() < deadline:
                data = rx.recv(65536) if rx is not None else sock.recv(65536)
                if not data:
                    return None, "соединение закрыто", "EOF после запроса"
                buf += dec.decrypt(data)
                if len(buf) >= 4:
                    ln = int.from_bytes(buf[:4], "little") & 0x7FFFFFFF
                    if ln <= 0 or ln > 0x100000:
                        return None, "мусорный ответ", "len=%#x" % ln
                    need = 4 + ln
            if len(buf) < need:
                return None, "нет ответа", "таймаут %.0f c" % timeout
            body = bytes(buf[4:need])
            # payload = auth_key_id(8) msg_id(8) len(4) ctor(4) ...
            # жив только настоящий ResPQ (ctor 0x05162463); transport-ошибки
            # (-404 и т.п.) считаем отказом сервера
            if len(body) >= 24 and body[:8] == b"\x00" * 8 \
                    and body[20:24] == b"\x63\x24\x16\x05":
                return int((time.time() - t0) * 1000), None, ""
            return None, "не ResPQ", body[20:24].hex()
        except (OSError, ValueError) as e:
            return None, "ошибка сети", e
        finally:
            try:
                sock.close()
            except OSError:
                pass

    targets = upstream_targets(up, detail)
    stage, err = "TCP", "нет адресов"
    for pair in targets:
        ms, stage, err = attempt(pair)
        if ms is not None:
            up.via = pair[0]
            up.via_port = pair[1]
            if detail is not None:
                detail["via"] = "%s:%d" % pair
            return ms
        # при не-TCP отказе (TLS/протокол) другие цели не помогут — стоп
        if stage != "TCP":
            break
    fail = {"stage": stage, "err": str(err), "ip": "%s:%d" % targets[0]}
    if detail is not None:
        detail.update(fail)
    return None


def pick_best_proxies(candidates, top=6, workers=24, timeout=7,
                      log=lambda s: None, progress=None, retries=1,
                      cancel=None):
    """Параллельная проверка кандидатов; возврат живых, отсортированных по ping.
    retries: повторные попытки для кандидатов (сети бывают «флапающие»).
    cancel: threading.Event — прервать скан (при остановке/перезапуске
    прокси), чтобы устаревший результат не перезаписал свежий статус.
    Каждая проверка и сводка отказов пишутся в лог — по ним видно, что именно
    блокирует сеть (TCP / TLS / нет ответа)."""
    alive = []
    details = []
    total = len(candidates)
    if not total:
        return alive
    from concurrent.futures import ThreadPoolExecutor, as_completed
    done = [0]

    def job(p):
        if cancel is not None and cancel.is_set():
            return
        p.ping = None
        d = {}
        for _ in range(max(1, retries)):
            if cancel is not None and cancel.is_set():
                return
            p.ping = probe_upstream(p, timeout, detail=d)
            if p.ping is not None:
                break
            time.sleep(0.4)
        with _counter_lock:
            done[0] += 1
            if p.ping is not None:
                log("живой: %s:%s (%s%s, %d мс)"
                    % (p.host, p.port, p.mode,
                       ", CDN %s" % p.via if p.via and p.via != p.host else "",
                       p.ping))
            else:
                details.append("%s:%s [%s] %s: %s"
                               % (p.host, p.port, p.mode,
                                  d.get("stage", "?"), d.get("err", "")))
            if progress:
                progress(done[0], total)
        if p.ping is not None:
            with _counter_lock:
                alive.append(p)

    _counter_lock = threading.Lock()
    log("Проверяю %d серверов (таймаут %.0f c, до %d попыток на каждый)…"
        % (total, timeout, max(1, retries)))
    stopped = False
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = [ex.submit(job, p) for p in candidates]
        for _fut in as_completed(futs):
            if cancel is not None and cancel.is_set():
                stopped = True
                break
        if stopped:
            for f in futs:
                f.cancel()
            log("Проверка остановлена (устаревший скан отменён)")
    # FakeTLS/CDN-серверы — первые: они выглядят для DPI как обычный HTTPS
    alive.sort(key=lambda p: (0 if p.mode == "tls" else 1, p.ping))
    if not alive and details:
        log("Все серверы недоступны. Причины (%d шт):" % len(details))
        for line in details[:12]:
            log("  отказ: %s" % line)
        if len(details) > 12:
            log("  … и ещё %d" % (len(details) - 12))
    log("Итог проверки: живых %d из %d%s"
        % (len(alive), total, " (скан прерван)" if stopped else ""))
    return alive[:top]


# ----------------------------------------------------------------------------
# Диагностика: прямой MTProto-доступ к Telegram (без прокси)
# ----------------------------------------------------------------------------

def probe_dc_direct(timeout=6, dc_host="149.154.167.51"):
    """Проверяет, отвечает ли продакшен-DC на настоящий MTProto-handshake
    (obfuscated2 + abridged, как это делает сам Telegram).
    Возврат: (задержка мс | None, человекочитаемая причина)."""
    t0 = time.time()
    try:
        sock = socket.create_connection((dc_host, 443), timeout=timeout)
        sock.settimeout(timeout)
    except OSError as e:
        return None, "TCP: %s" % e
    try:
        while True:
            rnd = bytearray(os.urandom(64))
            if rnd[0] == 0xef or bytes(rnd[:4]) in _BAD_MAGIC:
                continue
            if bytes(rnd[4:8]) == b"\x00\x00\x00\x00":
                continue
            break
        rnd[56:60] = TAG_ABRIDGED
        enc = Ctr(bytes(rnd[8:40]), bytes(rnd[40:56]))
        rev = rnd[55:7:-1]
        dec = Ctr(bytes(rev[:32]), bytes(rev[32:48]))
        sock.sendall(bytes(rnd[:56]) + enc.encrypt(bytes(rnd))[56:])

        payload = _req_pq_payload()
        frame = bytes([len(payload) // 4]) + payload      # abridged
        sock.sendall(enc.encrypt(frame))

        buf = bytearray()
        deadline = time.time() + timeout
        while len(buf) < 8 and time.time() < deadline:
            d = sock.recv(4096)
            if not d:
                return None, "соединение закрыто без ответа"
            buf += dec.decrypt(d)
        if len(buf) < 8:
            return None, "нет ответа (таймаут %.0f c)" % timeout
        # abridged: первый байт — длина/4
        n = buf[0]
        if n and 4 * n <= len(buf) - 1:
            body = bytes(buf[1:1 + 4 * n])
            if len(body) >= 24 and body[20:24] == b"\x63\x24\x16\x05":
                return int((time.time() - t0) * 1000), "ResPQ получен"
            return None, "ответ не ResPQ (%s)" % body[20:24].hex()
        return None, "короткий ответ %d байт" % len(buf)
    except OSError as e:
        return None, "ошибка: %s" % e
    finally:
        try:
            sock.close()
        except OSError:
            pass


# ----------------------------------------------------------------------------
# Режим 2: локальный MTProto-чейнер (Telegram -> мы -> публичный прокси)
# ----------------------------------------------------------------------------

class MTProtoChainServer:
    def __init__(self, host, port, local_secret_hex, upstreams, log=lambda s: None):
        """local_secret_hex: наш dd-секрет ("dd" + 32 hex). upstreams: список
        Upstream (живые, отсортированные)."""
        self.host = host
        self.port = port
        self.local_secret = bytes.fromhex(local_secret_hex[2:34]) \
            if local_secret_hex[:2].lower() == "dd" else \
            bytes.fromhex(local_secret_hex[:32])
        self.upstreams = list(upstreams)
        self.log = log
        self._sock = None
        self._stopping = threading.Event()
        self.current = upstreams[0] if upstreams else None

    def start(self):
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self.host, self.port))
        self._sock.listen(64)
        self._sock.settimeout(0.5)
        threading.Thread(target=self._accept_loop, daemon=True,
                         name="telegate-mtproto").start()

    def stop(self):
        self._stopping.set()
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass

    def _accept_loop(self):
        while not self._stopping.is_set():
            try:
                conn, addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,),
                             daemon=True).start()

    def _try_wss(self, conn, dec, enc, tag, dc_idx):
        """Мост через веб-релей с перешифрованием: клиент (dd-секрет) ->
        релей (обфускация без секрета). Возврат True, если мост состоялся."""
        dc = abs(dc_idx)
        media = dc_idx < 0
        if dc >= 10000:
            dc -= 10000
        path = WSS_PATH_TEST if dc_idx >= 10000 else WSS_PATH
        relay_dc = (-dc if media else dc)
        relay_wire, tg_enc, tg_dec = stream_init(tag, relay_dc)
        for domain in ws_domain_list(dc, media):
            if wss_is_dead(domain, path):
                continue
            for ip in wss_entry_candidates(dc, domain):
                relay = WssRelay()
                try:
                    ms = relay.open(ip, domain, path, timeout=6)
                except (OSError, WssHandshakeError) as e:
                    self.log("MTProto: WSS %s через %s не поднялся (%s)"
                             % (domain, ip, str(e)[:60]))
                    continue
                try:
                    relay.send(relay_wire)
                except OSError:
                    relay.close()
                    continue
                wss_mark_alive(dc, ip, domain)
                self.log("MTProto: канал -> wss://%s%s через %s (подмена DC%d%s, %d мс)"
                         % (domain, path, ip, dc, " media" if media else "", ms))
                dead = threading.Event()

                def up():
                    try:
                        while True:
                            d = conn.recv(65536)
                            if not d:
                                break
                            relay.send(tg_enc.encrypt(dec.decrypt(d)))
                    except (OSError, ValueError):
                        pass
                    finally:
                        dead.set()

                def down():
                    try:
                        while True:
                            d = relay.recv()
                            if not d:
                                break
                            conn.sendall(enc.encrypt(tg_dec.decrypt(d)))
                    except (OSError, ValueError):
                        pass
                    finally:
                        dead.set()

                t1 = threading.Thread(target=up, daemon=True)
                t2 = threading.Thread(target=down, daemon=True)
                t1.start()
                t2.start()
                t1.join()
                relay.close()
                t2.join()
                return True
        wss_mark_dead(ws_domain_list(dc, media)[0], path)
        return False

    def _handle(self, conn):
        try:
            wire = _recv_exact(conn, 64)
            if not wire:
                return
            parsed = server_parse(wire, self.local_secret)
            if parsed is None:
                self.log("MTProto: некорректный клиентский handshake")
                return
            dec, enc, tag, dc = parsed
            if tag != TAG_SECURE:
                self.log("MTProto: ожидался secure-фрейминг (dd-секрет)")
                return
            self.log("MTProto: клиент Telegram подключился (dc=%d)" % dc)

            # сначала пробуем веб-релей (работает даже когда все апстримы
            # заблокированы), затем — публичные MTProxy
            if self._try_wss(conn, dec, enc, tag, dc):
                return

            # пробуем до 3 апстримов подряд, пока один не поднимется
            up_conn = None
            for up in self.upstreams[:3]:
                self.current = up
                try:
                    # CDN-фронтинг: сначала IP, через который прошла проверка,
                    # затем host, затем edge-IP домена из секрета
                    targets = ([(up.via, up.via_port or up.port)]
                               if up.via else []) + upstream_targets(up)
                    seen = []
                    for pair in targets:
                        if pair in seen:
                            continue
                        seen.append(pair)
                        try:
                            up_conn = socket.create_connection(pair, timeout=8)
                            break
                        except OSError as e:
                            self.log("MTProto: %s:%d через %s:%d отказ (%s)"
                                     % (up.host, up.port, pair[0], pair[1], e))
                    if up_conn is None:
                        raise OSError("нет доступных адресов")
                    up_conn.settimeout(None)
                    rx = None
                    if up.mode == "tls":
                        first = FakeTLSClient.handshake(up_conn, up.aes_secret, up.domain)
                        del first  # декой-«сертификат»
                        rx = FakeTLSClient(up_conn, up.aes_secret, up.domain)
                        up_conn.settimeout(None)  # handshake выставил 8 c — снять
                    up_wire, up_enc, up_dec = client_init(up.aes_secret, dc, TAG_SECURE)
                    if rx is not None:
                        rx.send(up_wire)
                    else:
                        send_split(up_conn, up_wire, cuts=(16,))
                    self.log("MTProto: канал -> %s:%d%s (%s, %d мс)"
                             % (up.host, up.port,
                                " через " + up_conn.getpeername()[0]
                                if up_conn.getpeername()[0] != up.host else "",
                                "FakeTLS" if rx is not None else "classic",
                                up.ping or 0))
                    break
                except (OSError, ValueError) as e:
                    self.log("MTProto: апстрим %s:%d не отвечает (%s)"
                             % (up.host, up.port, e))
                    if up_conn:
                        try:
                            up_conn.close()
                        except OSError:
                            pass
                    up_conn = None
            if up_conn is None:
                return

            dead = threading.Event()

            def to_upstream():
                def rd():
                    return conn.recv(65536)
                def wr(d):
                    if rx is not None:
                        rx.send(d)
                    else:
                        up_conn.sendall(d)
                # клиентский шифротекст -> plaintext -> шифруем под апстрим
                _pump(rd, wr, lambda d: up_enc.encrypt(dec.decrypt(d)), dead.set)
                try:
                    up_conn.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

            def to_client():
                def rd():
                    if rx is not None:
                        return rx.recv(65536)
                    return up_conn.recv(65536)
                # шифротекст апстрима -> plaintext -> шифруем клиенту
                _pump(rd, lambda d: conn.sendall(d),
                      lambda d: enc.encrypt(up_dec.decrypt(d)), dead.set)
                try:
                    conn.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

            t1 = threading.Thread(target=to_upstream, daemon=True)
            t2 = threading.Thread(target=to_client, daemon=True)
            t1.start()
            t2.start()
            t1.join()
            t2.join()
        except (OSError, ValueError) as e:
            self.log("MTProto: ошибка соединения (%s)" % e)
        finally:
            try:
                conn.close()
            except OSError:
                pass


# ----------------------------------------------------------------------------
# Ссылки для Telegram
# ----------------------------------------------------------------------------

def tg_socks_link(host, port):
    return "tg://socks?server=%s&port=%d" % (host, port)


def tg_proxy_link(host, port, secret_hex):
    return "tg://proxy?server=%s&port=%d&secret=%s" % (host, port, secret_hex)


def free_port(host, start):
    for p in range(start, start + 50):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind((host, p))
                return p
            except OSError:
                continue
    return start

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

import collections
import hashlib
import hmac
import json
import os
import re
import socket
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
    if not -100 < dc_id <= 1000:
        return None
    return dec, enc, tag, dc_id


# ----------------------------------------------------------------------------
# Классификация секретов: ee.. = FakeTLS(+домен), dd.. = secure, 32hex = classic
# ----------------------------------------------------------------------------

class Upstream:
    __slots__ = ("host", "port", "secret", "ping", "via")

    def __init__(self, host, port, secret):
        self.host = host
        self.port = int(port)
        self.secret = secret.strip()
        self.ping = None
        self.via = None               # IP, через который реально подключились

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


def upstream_targets(up, detail=None):
    """Список IP для подключения к апстриму. Порядок: сам host (IP или
    DoH-резолв домена), затем — для FakeTLS — edge-IP домена из секрета
    (CDN-фронтинг: к прокси за Cloudflare можно прийти на ЛЮБОЙ edge-IP
    с правильным SNI, для DPI это обычный HTTPS к Cloudflare)."""
    resolver = upstream_resolver()
    targets = []
    if _is_ip(up.host):
        targets.append(up.host)
    else:
        targets.extend(resolver.resolve(up.host)[:2])
    if up.mode == "tls":
        for ip in resolver.resolve(up.domain)[:3]:
            if ip not in targets:
                targets.append(ip)
    if detail is not None:
        detail["targets"] = targets
    return targets or [up.host]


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
            self.log("DNS: %s -> %s (%d адресов)" % (name, how, len(ips)))
        else:
            self.log("DNS: %s -> не разрешился ни одним способом" % name)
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
        в 30 секунд (Telegram переподключается каждые 1-3 c)."""
        now = time.time()
        if now - self._logcache.get(key, 0) >= 30:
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

        dest = None
        addrs = [host] if _is_ip(host) else self.dns.resolve(host)
        if not addrs and not _is_ip(host):
            self._rlog("dns:%s:%s" % (host, port),
                       "SOCKS5: DNS не дал адресов для %s:%s" % (host, port))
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
            conn.sendall(b"\x05\x01\x00\x01\x00\x00\x00\x00\x00\x00")
            return True
        conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        self._rlog("ok:%s:%s" % (host, port),
                   "SOCKS5: %s:%s — соединение установлено" % (host, port))

        dead = threading.Event()

        def up():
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
BUNDLED_FALLBACK = [
    Upstream("87.248.149.222", 8880, "dd1603010200010001fc030386e24c3add"),
    Upstream("87.248.149.90", 2096, "79e344818749bd7ac519130220c25d09"),
    Upstream("87.248.144.253", 2096, "79e344818749bd7ac519130220c25d09"),
    Upstream("87.248.144.49", 2096, "79e344818749bd7ac519130220c25d09"),
    Upstream("85.133.200.238", 443, "dd104462821249bd7ac519130220c25d09"),
    Upstream("85.133.200.233", 443, "dd1603010200010001fc030386e24c3add"),
    Upstream("176.65.135.69", 443, "dd79e7010200010007f0030386e24c3add"),
    Upstream("109.70.74.231", 2525,
             "ee0191a47b0c528db21b0b2010c0447f87"
             "7777772e636c6f7564666c6172652e636f6d"),
    Upstream("172.65.102.86", 25565, "79e344818749bd7ac519130220c25d09"),
    Upstream("87.248.144.70", 2053, "79e344818749bd7ac519130220c25d09"),
    Upstream("87.248.144.81", 2083, "79e344818749bd7ac519130220c25d09"),
    Upstream("5.222.66.249", 443, "dd3718b864bc0ee3a16d91de0a56e8c9"),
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

    def attempt(ip):
        """Одна попытка к конкретному IP. Возврат (мс|None, стадия, ошибка)."""
        t0 = time.time()
        sock = None
        try:
            sock = socket.create_connection((ip, up.port), timeout=timeout)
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
    for ip in targets:
        ms, stage, err = attempt(ip)
        if ms is not None:
            up.via = ip
            if detail is not None:
                detail["via"] = ip
            return ms
        # при не-TCP отказе (TLS/протокол) другие цели не помогут — стоп
        if stage != "TCP":
            break
    fail = {"stage": stage, "err": str(err), "ip": targets[0]}
    if detail is not None:
        detail.update(fail)
    return None


def pick_best_proxies(candidates, top=6, workers=24, timeout=7,
                      log=lambda s: None, progress=None, retries=1):
    """Параллельная проверка кандидатов; возврат живых, отсортированных по ping.
    retries: повторные попытки для кандидатов (сети бывают «флапающие»).
    Каждая проверка и сводка отказов пишутся в лог — по ним видно, что именно
    блокирует сеть (TCP / TLS / нет ответа)."""
    alive = []
    details = []
    total = len(candidates)
    if not total:
        return alive
    from concurrent.futures import ThreadPoolExecutor
    done = [0]

    def job(p):
        p.ping = None
        d = {}
        for _ in range(max(1, retries)):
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
    with ThreadPoolExecutor(max_workers=workers) as ex:
        list(ex.map(job, candidates))
    # FakeTLS/CDN-серверы — первые: они выглядят для DPI как обычный HTTPS
    alive.sort(key=lambda p: (0 if p.mode == "tls" else 1, p.ping))
    if not alive and details:
        log("Все серверы недоступны. Причины (%d шт):" % len(details))
        for line in details[:25]:
            log("  отказ: %s" % line)
        if len(details) > 25:
            log("  … и ещё %d" % (len(details) - 25))
    log("Итог проверки: живых %d из %d" % (len(alive), total))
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

            # пробуем до 3 апстримов подряд, пока один не поднимется
            up_conn = None
            for up in self.upstreams[:3]:
                self.current = up
                try:
                    # CDN-фронтинг: сначала IP, через который прошла проверка,
                    # затем host, затем edge-IP домена из секрета
                    targets = ([up.via] if up.via else []) \
                        + upstream_targets(up)
                    seen = []
                    for ip in targets:
                        if ip in seen:
                            continue
                        seen.append(ip)
                        try:
                            up_conn = socket.create_connection(
                                (ip, up.port), timeout=8)
                            break
                        except OSError as e:
                            self.log("MTProto: %s:%d через %s отказ (%s)"
                                     % (up.host, up.port, ip, e))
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

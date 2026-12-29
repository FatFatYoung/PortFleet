# -*- coding: utf-8 -*-
"""PortFleet relay_common.py - shared tunnel protocol, TLS, PROXY Protocol, and IP-injection helpers.

Wire format (compatible with standard v1 port-mapping protocol):
  [stream_id: uint32 BE][data_len: uint32 BE][payload: bytes]
  - stream_id == 0: control frame (empty = heartbeat ping; JSON = control command)
  - stream_id >  0: multiplexed TCP stream (first frame = target address; empty payload = EOF)

Protocol v2 extension (negotiated via sync message `"proto_ver": 2`):
  - When negotiated, stream opening frame appends `\t<visitor_ip>\t<visitor_port>` so the
    client can inject the real visitor IP into the upstream connection.
  - Legacy v1 clients/servers ignore extra JSON keys and keep full compatibility.
"""
import ipaddress
import json
import logging
import os
import secrets
import socket
import ssl
import struct
import sys
import time

_SRC_DIR = os.path.dirname(os.path.abspath(__file__))
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)
import policy

HEADER_FORMAT = '!II'
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)
MAX_PACKET_SIZE = 1024 * 1024
STREAM_QUEUE_MAXSIZE = 64

PROXY_V1_PREFIX = b'PROXY '
PROXY_V2_SIG = b'\r\n\r\n\x00\r\nQUIT\n'
PROXY_V1_MAX_LEN = 107
PROXY_V2_MAX_ADDR_LEN = 4096

_HTTP_METHODS = (
    b'GET ', b'POST ', b'PUT ', b'DELETE ', b'HEAD ', b'OPTIONS ',
    b'PATCH ', b'CONNECT ', b'TRACE ', b'PROPFIND ', b'MKCOL ',
    b'PROPPATCH ', b'MOVE ', b'COPY ', b'LOCK ', b'UNLOCK ',
)
_STRIP_HTTP_IP_HEADERS = (
    b'x-real-ip:',
    b'cf-connecting-ip:',
    b'true-client-ip:',
    b'x-forwarded-for:',
    b'forwarded:',
)

if getattr(sys, 'frozen', False):
    APP_DIR = os.environ.get('PF_APP_DIR') or os.path.dirname(sys.executable)
    SRC_DIR = os.path.join(APP_DIR, 'src')
else:
    SRC_DIR = os.environ.get('PF_APP_DIR') or _SRC_DIR
    APP_DIR = os.path.dirname(SRC_DIR)
if os.environ.get('PF_APP_DIR'):
    SRC_DIR = os.path.join(os.environ['PF_APP_DIR'], 'src')
    APP_DIR = os.environ['PF_APP_DIR']

CONFIG_PATH = os.path.join(SRC_DIR, 'config.json')
DB_PATH = os.path.join(SRC_DIR, 'gateway.db')
CMD_PATH = os.path.join(SRC_DIR, 'relay_cmd.json')
RELAY_SERVER_STATUS_PATH = os.path.join(SRC_DIR, 'relay_server_status.json')
RELAY_CLIENT_STATUS_PATH = os.path.join(SRC_DIR, 'relay_client_status.json')
CERTS_DIR = os.path.join(SRC_DIR, 'certs')
LOG_DIR = os.path.join(APP_DIR, 'logs')


def ensure_sys_path():
    if SRC_DIR not in sys.path:
        sys.path.insert(0, SRC_DIR)
    if _SRC_DIR not in sys.path:
        sys.path.insert(0, _SRC_DIR)


def _relay_log_prefix(target):
    t = str(target or '').strip().lower()
    if t in ('relay_server', 'relay-server', 'server'):
        return 'relay-server', 'relay_server'
    if t in ('relay_client', 'relay-client', 'client'):
        return 'relay-client', 'relay_client'
    return t, t


def relay_log_path(target, date_str=''):
    """Return full path for daily relay log file: logs/<relay-server|relay-client>-YYYY-MM-DD.log."""
    prefix, _ = _relay_log_prefix(target)
    day = str(date_str or '').strip()
    if not day:
        day = time.strftime('%Y-%m-%d')
    return os.path.join(LOG_DIR, '%s-%s.log' % (prefix, day))


def log_line(tag, msg):
    """Append a timestamped line to daily log file logs/<relay-server|relay-client>-YYYY-MM-DD.log."""
    try:
        _, log_tag = _relay_log_prefix(tag)
        day = time.strftime('%Y-%m-%d')
        line = '%s [%s] %s\n' % (time.strftime('%Y-%m-%d %H:%M:%S'), log_tag, msg)
        os.makedirs(LOG_DIR, exist_ok=True)
        path = os.path.join(LOG_DIR, '%s-%s.log' % (prefix := _relay_log_prefix(tag)[0], day))
        with open(path, 'a', encoding='utf-8', errors='replace') as f:
            f.write(line)
    except Exception:
        pass


def list_relay_log_dates(target):
    """Return sorted (newest-first) list of available YYYY-MM-DD dates for server/client relay logs."""
    import re
    prefix, _ = _relay_log_prefix(target)
    today = time.strftime('%Y-%m-%d')
    found = set([today])
    try:
        if os.path.isdir(LOG_DIR):
            pat = re.compile(r'^' + re.escape(prefix) + r'-(\d{4}-\d{2}-\d{2})\.log$')
            for fn in os.listdir(LOG_DIR):
                m = pat.match(fn)
                if m:
                    found.add(m.group(1))
    except Exception:
        pass
    return sorted(found, reverse=True)


def relay_visitor_log_path(date_str=''):
    """Return full path for daily relay visitor log: logs/relay-visitors-YYYY-MM-DD.log."""
    day = str(date_str or '').strip() or time.strftime('%Y-%m-%d')
    return os.path.join(LOG_DIR, 'relay-visitors-%s.log' % day)


def relay_client_visitor_log_path(date_str=''):
    """Return full path for daily relay client visitor log: logs/relay-client-visitors-YYYY-MM-DD.log."""
    day = str(date_str or '').strip() or time.strftime('%Y-%m-%d')
    return os.path.join(LOG_DIR, 'relay-client-visitors-%s.log' % day)


def log_relay_client_visitor(record):
    """Append one JSONL relay client visitor entry to daily logs/relay-client-visitors-YYYY-MM-DD.log.

    Records only traffic on mapping rules with Visitor IP Injection enabled.
    Completely isolated from relay-client, relay-visitors, and access logs.
    """
    try:
        now_str = time.strftime('%Y-%m-%d %H:%M:%S')
        day = now_str[:10]
        entry = dict(record or {})
        entry.pop('ts', None)
        ordered = {'ts': now_str}
        ordered.update(entry)
        os.makedirs(LOG_DIR, exist_ok=True)
        path = relay_client_visitor_log_path(day)
        with open(path, 'a', encoding='utf-8', errors='replace') as f:
            f.write(json.dumps(ordered, ensure_ascii=False, separators=(',', ':')) + '\n')
    except Exception:
        pass


def log_relay_visitor(record):
    """Append one JSONL relay visitor entry to daily logs/relay-visitors-YYYY-MM-DD.log.

    Completely isolated from takeover-port access-YYYY-MM-DD.log.
    """
    try:
        now_str = time.strftime('%Y-%m-%d %H:%M:%S')
        day = now_str[:10]
        entry = dict(record or {})
        entry.pop('ts', None)
        ordered = {'ts': now_str}
        ordered.update(entry)
        os.makedirs(LOG_DIR, exist_ok=True)
        path = relay_visitor_log_path(day)
        with open(path, 'a', encoding='utf-8', errors='replace') as f:
            f.write(json.dumps(ordered, ensure_ascii=False, separators=(',', ':')) + '\n')
    except Exception:
        pass


def list_relay_visitor_dates():
    """Return sorted (newest-first) list of available YYYY-MM-DD dates for relay visitor logs."""
    import re
    today = time.strftime('%Y-%m-%d')
    found = set([today])
    try:
        if os.path.isdir(LOG_DIR):
            pat = re.compile(r'^relay-visitors-(\d{4}-\d{2}-\d{2})\.log$')
            for fn in os.listdir(LOG_DIR):
                m = pat.match(fn)
                if m:
                    found.add(m.group(1))
    except Exception:
        pass
    return sorted(found, reverse=True)


def list_relay_client_visitor_dates():
    """Return sorted (newest-first) list of available YYYY-MM-DD dates for relay client visitor logs."""
    import re
    today = time.strftime('%Y-%m-%d')
    found = set([today])
    try:
        if os.path.isdir(LOG_DIR):
            pat = re.compile(r'^relay-client-visitors-(\d{4}-\d{2}-\d{2})\.log$')
            for fn in os.listdir(LOG_DIR):
                m = pat.match(fn)
                if m:
                    found.add(m.group(1))
    except Exception:
        pass
    return sorted(found, reverse=True)


def read_relay_client_visitor_logs(date_str='', max_lines=500):
    """Read daily relay client visitor records (JSONL) for date_str (YYYY-MM-DD)."""
    import re
    day = str(date_str or '').strip() or time.strftime('%Y-%m-%d')
    if not re.match(r'^\d{4}-\d{2}-\d{2}$', day):
        return day, []
    path = relay_client_visitor_log_path(day)
    if not os.path.isfile(path):
        return day, []
    records = []
    try:
        with open(path, 'r', encoding='utf-8', errors='replace') as f:
            for raw in f:
                line = raw.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except Exception:
                    continue
                if isinstance(obj, dict):
                    records.append(obj)
        if max_lines and len(records) > max_lines:
            records = records[-max_lines:]
    except Exception:
        pass
    return day, records


def read_relay_visitor_logs(date_str='', max_lines=500):
    """Read daily relay visitor logs and split into allowed / blocked lists with counts."""
    import re
    day = str(date_str or '').strip() or time.strftime('%Y-%m-%d')
    if not re.match(r'^\d{4}-\d{2}-\d{2}$', day):
        return day, [], []
    path = relay_visitor_log_path(day)
    if not os.path.isfile(path):
        return day, [], []
    allowed = []
    blocked = []
    try:
        with open(path, 'r', encoding='utf-8', errors='replace') as f:
            for raw in f:
                line = raw.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except Exception:
                    continue
                if obj.get('action') == 'deny':
                    blocked.append(obj)
                else:
                    allowed.append(obj)
        if max_lines and len(allowed) > max_lines:
            allowed = allowed[-max_lines:]
        if max_lines and len(blocked) > max_lines:
            blocked = blocked[-max_lines:]
    except Exception:
        pass
    return day, allowed, blocked


def parse_http_request_info(first_data):
    """Extract (method, host, path) from the first bytes of an HTTP request (aligned with v1 server)."""
    if not first_data:
        return '', '', ''
    try:
        text = first_data.decode('utf-8', errors='ignore')
        lines = text.split('\r\n')
        parts = lines[0].split(' ')
        if len(parts) < 2 or not parts[0]:
            return '', '', ''
        method_b = (parts[0] + ' ').encode('ascii', errors='ignore')
        if method_b not in _HTTP_METHODS:
            return '', '', ''
        http_method, http_path = parts[0], parts[1]
        http_host = ''
        for line in lines[1:]:
            if not line:
                break
            if line.lower().startswith('host:'):
                http_host = line.split(':', 1)[1].strip()
                break
        return http_method, http_host, http_path
    except Exception:
        return '', '', ''


def _extract_http_proxy_ip_from_headers(headers_text, peer_ip, trusted, trusted_proxies):
    peer_norm = policy.normalize_ip(peer_ip) or 'unknown'
    if not trusted or not headers_text:
        return peer_norm
    if trusted_proxies and trusted_proxies not in ('127.0.0.1', '127.0.0.1,::1', '::1'):
        norm_p = policy.normalize_ip(peer_norm)
        if norm_p not in ('127.0.0.1', '::1') and not policy.ip_list_allowed(norm_p, whitelist=trusted_proxies):
            return peer_norm
    try:
        headers = {}
        for line in headers_text.split('\r\n')[1:]:
            if not line:
                break
            colon = line.find(':')
            if colon > 0:
                key = line[:colon].strip().lower() + ':'
                if key not in headers:
                    headers[key] = line[colon + 1:].strip()
        for hk in ('x-real-ip:', 'cf-connecting-ip:', 'true-client-ip:', 'x-forwarded-for:'):
            val = headers.get(hk, '')
            if not val:
                continue
            if hk == 'x-forwarded-for:':
                for hop in val.split(','):
                    cand = policy.normalize_ip(hop)
                    if cand:
                        __import__('ipaddress').ip_address(cand)
                        return cand
            else:
                cand = policy.normalize_ip(val)
                if cand:
                    __import__('ipaddress').ip_address(cand)
                    return cand
    except Exception:
        pass
    return peer_norm


class HttpRequestStreamParser:
    """Incremental, zero-intrusion HTTP/1.x request parser for keep-alive TCP streams.

    Parses every sequential HTTP request (including GET/POST/PUT/DELETE, Content-Length bodies,
    and chunked transfer encoding) carried over a single persistent TCP connection without
    altering a single byte of forwarded payload. Non-HTTP streams (SSH/RDP/MySQL/TLS) disable
    themselves immediately on the first non-HTTP bytes.
    """
    MAX_HEADER_BUF = 65536

    def __init__(self, peer_ip, trusted_proxies='', trusted=True):
        self.peer_ip = policy.normalize_ip(peer_ip) or 'unknown'
        self.trusted_proxies = trusted_proxies
        self.trusted = trusted
        self.enabled = True
        self.saw_http = False
        self._state = 'START'  # START | HEADERS | BODY | CHUNK_SIZE | CHUNK_DATA | CHUNK_CRLF
        self._buf = b''
        self._body_rem = 0
        self._chunk_rem = 0

    def _looks_like_http_prefix(self, data):
        # True if data is a prefix of any known HTTP method, or starts with a known HTTP method
        for m in _HTTP_METHODS:
            if data.startswith(m) or (len(data) < len(m) and m.startswith(data)):
                return True
        return False

    def _looks_like_http_start(self, data):
        for m in _HTTP_METHODS:
            if data.startswith(m):
                return True
        return False

    def feed(self, chunk):
        """Feed an inbound TCP chunk; returns list of dicts: {method, host, path, client_ip}."""
        if not chunk or not self.enabled:
            return []
        out = []
        self._buf += chunk
        while self._buf and self.enabled:
            if self._state == 'BODY':
                take = min(len(self._buf), self._body_rem)
                self._buf = self._buf[take:]
                self._body_rem -= take
                if self._body_rem <= 0:
                    self._body_rem = 0
                    self._state = 'START'
                continue

            if self._state == 'CHUNK_SIZE':
                idx = self._buf.find(b'\r\n')
                if idx < 0:
                    if len(self._buf) > 256:
                        self._buf = b''
                    break
                line = self._buf[:idx].split(b';', 1)[0].strip()
                self._buf = self._buf[idx + 2:]
                try:
                    sz = int(line, 16)
                except ValueError:
                    self._state = 'START'
                    continue
                if sz == 0:
                    self._state = 'START'
                else:
                    self._chunk_rem = sz
                    self._state = 'CHUNK_DATA'
                continue

            if self._state == 'CHUNK_DATA':
                take = min(len(self._buf), self._chunk_rem)
                self._buf = self._buf[take:]
                self._chunk_rem -= take
                if self._chunk_rem <= 0:
                    self._chunk_rem = 0
                    self._state = 'CHUNK_CRLF'
                continue

            if self._state == 'CHUNK_CRLF':
                if len(self._buf) < 2:
                    break
                if self._buf.startswith(b'\r\n'):
                    self._buf = self._buf[2:]
                else:
                    idx = self._buf.find(b'\n')
                    self._buf = self._buf[idx + 1:] if idx >= 0 else b''
                self._state = 'CHUNK_SIZE'
                continue

            if self._state == 'START':
                # Skip leading CRLF between pipelined/keep-alive requests
                if self.saw_http:
                    while self._buf.startswith((b'\r', b'\n')):
                        self._buf = self._buf[1:]
                    if not self._buf:
                        break
                if not self._looks_like_http_prefix(self._buf):
                    self.enabled = False
                    self._buf = b''
                    break
                if not self._looks_like_http_start(self._buf):
                    if len(self._buf) > 16:
                        self.enabled = False
                        self._buf = b''
                    break
                self._state = 'HEADERS'
                continue

            if self._state == 'HEADERS':
                sep = self._buf.find(b'\r\n\r\n')
                if sep < 0:
                    if len(self._buf) > self.MAX_HEADER_BUF:
                        # Oversized non-standard header; reset cleanly
                        self._buf = b''
                        self._state = 'START'
                    break
                raw_head = self._buf[:sep]
                self._buf = self._buf[sep + 4:]
                try:
                    text = raw_head.decode('utf-8', errors='ignore')
                except Exception:
                    text = ''
                lines = text.split('\r\n')
                parts = lines[0].split(' ') if lines else []
                if len(parts) < 2 or not parts[0]:
                    self._state = 'START'
                    continue
                http_method = parts[0]
                http_path = parts[1]
                http_host = ''
                content_len = 0
                is_chunked = False
                for ln in lines[1:]:
                    if not ln:
                        continue
                    colon = ln.find(':')
                    if colon <= 0:
                        continue
                    k = ln[:colon].strip().lower()
                    v = ln[colon + 1:].strip()
                    if k == 'host':
                        http_host = v
                    elif k == 'content-length':
                        try:
                            content_len = max(0, int(v.split(',')[0].strip()))
                        except ValueError:
                            content_len = 0
                    elif k == 'transfer-encoding' and 'chunked' in v.lower():
                        is_chunked = True
                # Verify HTTP/x.x on request line to avoid false positives on custom TCP protocols
                if len(parts) >= 3 and not parts[2].upper().startswith('HTTP/'):
                    if not self.saw_http:
                        self.enabled = False
                        self._buf = b''
                        break
                    self._state = 'START'
                    continue
                self.saw_http = True
                req_ip = _extract_http_proxy_ip_from_headers(text, self.peer_ip, self.trusted, self.trusted_proxies)
                out.append({
                    'method': http_method,
                    'host': http_host,
                    'path': http_path,
                    'client_ip': req_ip,
                })
                if is_chunked:
                    self._state = 'CHUNK_SIZE'
                elif content_len > 0:
                    self._body_rem = content_len
                    self._state = 'BODY'
                else:
                    self._state = 'START'
                continue
        return out


def read_relay_log_lines(target, date_str='', max_lines=400):
    """Read up to max_lines from the tail of a daily relay log file for date_str (YYYY-MM-DD)."""
    import re
    day = str(date_str or '').strip() or time.strftime('%Y-%m-%d')
    if not re.match(r'^\d{4}-\d{2}-\d{2}$', day):
        return day, []
    path = relay_log_path(target, day)
    if not os.path.isfile(path):
        return day, []
    try:
        with open(path, 'r', encoding='utf-8', errors='replace') as f:
            lines = [ln.rstrip('\r\n') for ln in f if ln.strip()]
        if max_lines and len(lines) > max_lines:
            lines = lines[-max_lines:]
        return day, lines
    except Exception:
        return day, []


def load_json(path, default=None):
    try:
        with open(path, 'r', encoding='utf-8') as f:
            return json.load(f)
    except Exception:
        return default


def save_json_atomic(path, obj):
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(obj, f, ensure_ascii=False)
        os.replace(tmp, path)
        return True
    except Exception:
        return False


def load_config():
    cfg = load_json(CONFIG_PATH, {})
    return cfg if isinstance(cfg, dict) else {}


def config_mtime():
    try:
        return os.stat(CONFIG_PATH).st_mtime
    except OSError:
        return 0.0


def consume_cmd(target, last_seq):
    """Read relay_cmd.json; return (cmd_dict_or_None, new_last_seq)."""
    data = load_json(CMD_PATH, None)
    if not isinstance(data, dict):
        return None, last_seq
    seq = data.get('seq', 0)
    try:
        seq = int(seq)
    except (TypeError, ValueError):
        return None, last_seq
    if seq <= last_seq:
        return None, last_seq
    tgt = str(data.get('target') or '').strip().lower()
    if tgt in ('', 'all', target):
        return data, seq
    return None, last_seq


# ---------------- PBKDF2 token hashing (compatible with standard v1) ----------------

def hash_token(secret, salt_b64=None):
    if salt_b64:
        salt = __import__('base64').b64decode(salt_b64)
    else:
        import base64
        salt = secrets.token_bytes(32)
    import base64
    dk = __import__('hashlib').pbkdf2_hmac('sha256', str(secret).encode('utf-8'), salt, 100000)
    return base64.b64encode(salt).decode('ascii'), base64.b64encode(dk).decode('ascii')


def verify_token(secret, salt_b64, hash_b64):
    import base64, hashlib
    try:
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(hash_b64)
        actual = hashlib.pbkdf2_hmac('sha256', str(secret).encode('utf-8'), salt, 100000)
        return secrets.compare_digest(actual, expected)
    except Exception:
        return False


# ---------------- Tunnel framing ----------------

def encode_packet(stream_id, data):
    return struct.pack(HEADER_FORMAT, int(stream_id), len(data)) + data


def decode_packet(buf, max_len=MAX_PACKET_SIZE):
    if len(buf) < HEADER_SIZE:
        return None, None, buf
    stream_id, data_len = struct.unpack(HEADER_FORMAT, buf[:HEADER_SIZE])
    if data_len > max_len:
        raise ValueError('packet too large: %d bytes (limit %d)' % (data_len, max_len))
    if len(buf) < HEADER_SIZE + data_len:
        return None, None, buf
    payload = buf[HEADER_SIZE:HEADER_SIZE + data_len]
    return stream_id, payload, buf[HEADER_SIZE + data_len:]


def get_max_packet_size(cfg):
    cfg = cfg or {}
    try:
        v = int(cfg.get('max_packet_size', MAX_PACKET_SIZE))
        if v < 1024 or v > 16 * 1024 * 1024:
            return MAX_PACKET_SIZE
        return v
    except (TypeError, ValueError):
        return MAX_PACKET_SIZE


# ---------------- TLS helpers ----------------

def ensure_self_signed_cert(cert_path, key_path, common_name='PortFleet Relay'):
    """Generate a self-signed PEM certificate + key if missing."""
    if os.path.exists(cert_path) and os.path.exists(key_path):
        return True
    try:
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        import datetime

        os.makedirs(os.path.dirname(cert_path), exist_ok=True)
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
        now = datetime.datetime.utcnow()
        san_list = [
            x509.DNSName('localhost'),
            x509.IPAddress(ipaddress.IPv4Address('127.0.0.1')),
            x509.IPAddress(ipaddress.IPv6Address('::1')),
        ]
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.SubjectAlternativeName(san_list), critical=False)
            .sign(key, hashes.SHA256())
        )
        with open(key_path, 'wb') as f:
            f.write(key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            ))
        with open(cert_path, 'wb') as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
        return True
    except Exception as e:
        log_line('relay_server', 'self-signed cert generation failed: %s' % e)
        return False


def build_server_ssl_context(relay_cfg):
    """Build server-side SSLContext for the relay control channel; raises ValueError on missing cert."""
    cert_mode = (relay_cfg.get('tls_cert_mode') or 'auto').strip().lower()
    if cert_mode == 'file':
        certfile = (relay_cfg.get('tls_certfile') or '').strip()
        keyfile = (relay_cfg.get('tls_keyfile') or '').strip()
    else:
        certfile = os.path.join(CERTS_DIR, 'relay_control.pem')
        keyfile = os.path.join(CERTS_DIR, 'relay_control.key')
        if not ensure_self_signed_cert(certfile, keyfile, 'PortFleet Relay Control'):
            raise ValueError('Failed to generate self-signed relay control certificate')
    if not certfile or not keyfile:
        raise ValueError('TLS is enabled but certificate/key files are not configured')
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile, keyfile)
    return ctx


def build_client_ssl_context(ca_file='', insecure_skip_verify=False):
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
    if ca_file:
        ctx.load_verify_locations(cafile=ca_file)
    if insecure_skip_verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


# ---------------- PROXY Protocol v1/v2 parse & v2 encode ----------------

def parse_proxy_protocol(data, peer_ip, trusted=True):
    """Parse optional PROXY Protocol v1/v2 header from the start of a TCP stream.

    Returns (status, visitor_ip, payload) where status in ('parsed', 'need_more', 'none').
    """
    fallback_ip = policy.normalize_ip(peer_ip) or 'unknown'
    if not trusted or not data:
        return 'none', fallback_ip, data

    # PROXY Protocol v2
    if len(data) < len(PROXY_V2_SIG):
        if len(data) >= 5 and PROXY_V2_SIG.startswith(data):
            return 'need_more', fallback_ip, data
    elif data[:len(PROXY_V2_SIG)] == PROXY_V2_SIG:
        if len(data) < 16:
            return 'need_more', fallback_ip, data
        ver_cmd = data[12]
        ver = (ver_cmd & 0xF0) >> 4
        cmd = ver_cmd & 0x0F
        if ver != 2:
            return 'none', fallback_ip, data
        addr_len = struct.unpack('!H', data[14:16])[0]
        if addr_len > PROXY_V2_MAX_ADDR_LEN:
            return 'none', fallback_ip, data
        total_len = 16 + addr_len
        if len(data) < total_len:
            return 'need_more', fallback_ip, data
        fam = data[13]
        payload = data[total_len:]
        if cmd == 0x0:
            return 'parsed', fallback_ip, payload
        if cmd != 0x1:
            return 'none', fallback_ip, data
        if fam in (0x11, 0x12):
            if addr_len < 12:
                return 'none', fallback_ip, data
            src_ip = socket.inet_ntop(socket.AF_INET, data[16:20])
            return 'parsed', src_ip, payload
        if fam in (0x21, 0x22):
            if addr_len < 36:
                return 'none', fallback_ip, data
            raw_ip = socket.inet_ntop(socket.AF_INET6, data[16:32])
            return 'parsed', policy.normalize_ip(raw_ip), payload
        if fam == 0x00:
            return 'parsed', fallback_ip, payload
        return 'none', fallback_ip, data

    # PROXY Protocol v1
    if data.startswith(PROXY_V1_PREFIX):
        crlf_idx = data.find(b'\r\n')
        if crlf_idx == -1:
            if len(data) <= PROXY_V1_MAX_LEN:
                return 'need_more', fallback_ip, data
            return 'none', fallback_ip, data
        if crlf_idx > PROXY_V1_MAX_LEN:
            return 'none', fallback_ip, data
        try:
            line = data[:crlf_idx].decode('ascii')
        except UnicodeDecodeError:
            return 'none', fallback_ip, data
        parts = line.split(' ')
        payload = data[crlf_idx + 2:]
        if parts == ['PROXY', 'UNKNOWN']:
            return 'parsed', fallback_ip, payload
        if len(parts) == 6 and parts[0] == 'PROXY' and parts[1] in ('TCP4', 'TCP6'):
            try:
                if parts[1] == 'TCP4':
                    src_obj = ipaddress.IPv4Address(parts[2])
                    ipaddress.IPv4Address(parts[3])
                else:
                    src_obj = ipaddress.IPv6Address(parts[2])
                    ipaddress.IPv6Address(parts[3])
                src_port = int(parts[4])
                dst_port = int(parts[5])
                if 0 <= src_port <= 65535 and 0 <= dst_port <= 65535:
                    return 'parsed', policy.normalize_ip(str(src_obj)), payload
            except ValueError:
                return 'none', fallback_ip, data
        return 'none', fallback_ip, data

    return 'none', fallback_ip, data


def build_proxy_v2_header(src_ip, src_port, dst_ip, dst_port):
    """Build a binary HAProxy PROXY Protocol v2 header for TCP over IPv4 or IPv6."""
    src_n = policy.normalize_ip(src_ip)
    dst_n = policy.normalize_ip(dst_ip)
    try:
        s_addr = ipaddress.ip_address(src_n)
        d_addr = ipaddress.ip_address(dst_n)
    except Exception:
        return b''
    src_port = int(src_port or 0) & 0xFFFF
    dst_port = int(dst_port or 0) & 0xFFFF
    if s_addr.version == 4 and d_addr.version == 4:
        fam = 0x11  # AF_INET + STREAM
        addr_bytes = s_addr.packed + d_addr.packed + struct.pack('!HH', src_port, dst_port)
    elif s_addr.version == 6 and d_addr.version == 6:
        fam = 0x21  # AF_INET6 + STREAM
        addr_bytes = s_addr.packed + d_addr.packed + struct.pack('!HH', src_port, dst_port)
    else:
        return b''
    return PROXY_V2_SIG + struct.pack('!BBH', 0x21, fam, len(addr_bytes)) + addr_bytes


def inject_http_visitor_ip(first_data, visitor_ip):
    """For plain HTTP requests, strip spoofed forwarding headers and inject authoritative
    X-Real-Ip and X-Forwarded-For without modifying the request body. Non-HTTP payloads pass through.
    """
    if not first_data or not visitor_ip:
        return first_data
    if not first_data.startswith(_HTTP_METHODS):
        return first_data
    sep = first_data.find(b'\r\n\r\n')
    if sep < 0:
        return first_data
    head = first_data[:sep]
    tail = first_data[sep:]
    lines = head.split(b'\r\n')
    if not lines:
        return first_data
    req_line = lines[0]
    kept = [req_line]
    for line in lines[1:]:
        low = line.lower()
        if any(low.startswith(h) for h in _STRIP_HTTP_IP_HEADERS):
            continue
        kept.append(line)
    try:
        ip_b = policy.normalize_ip(visitor_ip).encode('ascii')
    except Exception:
        return first_data
    kept.append(b'X-Real-Ip: ' + ip_b)
    kept.append(b'X-Forwarded-For: ' + ip_b)
    return b'\r\n'.join(kept) + tail

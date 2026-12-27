# -*- coding: utf-8 -*-
"""PortFleet relay_server.py - headless TCP port-mapping relay server.

Runs as a managed background component under launcher.py (watchdog + Job Object).
Compatible with standard v1 mapping clients (client_id + PBKDF2 token, multiplexed TCP framing,
15s heartbeat / 45s timeout, exclusive BUSY guard, optional TLS) and adds PortFleet-native
capabilities:
  - Unified policy engine: global firewall + per-control-port & per-mapped-port reach modes
    (intranet / lan / internet) + per-endpoint visitor/client IP allowlist & blocklist
  - Dual mapping modes per relayed port:
      * tcp      : direct user-space TCP relay (SSH, RDP, MySQL, HTTP, arbitrary TCP)
      * web_auth : binds a loopback bridge port and links it into gateway_ports so external
                   visitors pass through PortFleet's unified login gate, per-user ACL,
                   HTTPS certificates, HTML heartbeat, and JSONL access logging
  - Real visitor IP propagation to v2 clients (`proto_ver >= 2`)
  - Live hot-reload of config.json and admin commands without restarting the service
"""
import asyncio
import collections
import itertools
import json
import os
import socket
import sqlite3
import sys
import time

_SRC_DIR = os.path.dirname(os.path.abspath(__file__))
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)
import policy
import relay_common as rc
import relay_i18n as i18n
from accesslog import write_event, lan_public

CLIENT_HEARTBEAT_TIMEOUT = 45.0
DEFAULT_ALLOWED_PORTS = '1000-65535'
BRIDGE_PORT_MIN = 48000
BRIDGE_PORT_MAX = 49151
_CMD_SCAN_INTERVAL = 1.0
_STATUS_INTERVAL = 3.0
_FIRST_BYTE_PROBE_TIMEOUT = 0.05
_FIRST_BYTE_MAX = 8192

_conn_id_seq = itertools.count(1)
_config_lock = asyncio.Lock()


def _db_connect():
    conn = sqlite3.connect(rc.DB_PATH, timeout=5)
    conn.row_factory = sqlite3.Row
    conn.execute('PRAGMA journal_mode=WAL')
    return conn


def _lookup_relay_client(client_id):
    try:
        conn = _db_connect()
        try:
            row = conn.execute(
                'SELECT client_id, salt, token_hash, allowed_ports, enabled '
                'FROM relay_clients WHERE client_id=?',
                (client_id,),
            ).fetchone()
            return dict(row) if row else None
        finally:
            conn.close()
    except Exception as e:
        rc.log_line('relay_server', 'db lookup error: %s' % e)
        return None


def _ensure_relay_table():
    try:
        conn = _db_connect()
        try:
            conn.execute('''
                CREATE TABLE IF NOT EXISTS relay_clients (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    client_id TEXT UNIQUE NOT NULL,
                    salt TEXT NOT NULL,
                    token_hash TEXT NOT NULL,
                    allowed_ports TEXT DEFAULT '',
                    enabled INTEGER DEFAULT 1,
                    created_at INTEGER
                )
            ''')
            conn.commit()
        finally:
            conn.close()
    except Exception:
        pass


def _port_allowed(port, range_str):
    if not range_str or not str(range_str).strip():
        range_str = DEFAULT_ALLOWED_PORTS
    for part in str(range_str).replace(' ', '').split(','):
        if not part:
            continue
        try:
            if '-' in part:
                a, b = part.split('-', 1)
                if int(a) <= port <= int(b):
                    return True
            else:
                if int(part) == port:
                    return True
        except ValueError:
            continue
    return False


def _is_trusted_proxy_ip(ip, trusted_str):
    norm = policy.normalize_ip(ip)
    if norm in ('127.0.0.1', '::1'):
        return True
    entries = policy.parse_ip_list(trusted_str)
    return policy.ip_list_allowed(norm, whitelist=entries)


def _resolve_http_proxy_ip(peer_ip, first_data, trusted_proxies):
    peer_norm = policy.normalize_ip(peer_ip) or 'unknown'
    if not first_data or not _is_trusted_proxy_ip(peer_norm, trusted_proxies):
        return peer_norm
    try:
        text = first_data.decode('utf-8', errors='ignore')
        methods = ('GET ', 'POST ', 'PUT ', 'DELETE ', 'HEAD ', 'OPTIONS ',
                   'PATCH ', 'CONNECT ', 'TRACE ', 'PROPFIND ', 'MKCOL ')
        if not text.startswith(methods):
            return peer_norm
        headers = {}
        for line in text.split('\r\n')[1:]:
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


def _scope_dict_from_reach(reach_mode):
    m = (reach_mode or 'internet').strip().lower()
    if m in ('intranet', 'local'):
        return {'local': 'takeover', 'lan': 'deny', 'wan': 'deny'}
    if m == 'lan':
        return {'local': 'takeover', 'lan': 'takeover', 'wan': 'deny'}
    return {'local': 'takeover', 'lan': 'takeover', 'wan': 'takeover'}


class RelayServerEngine:
    def __init__(self):
        self.cfg = {}
        self.rs_cfg = {}
        self.fw_mode = 'off'
        self.fw_nets = []
        self.net_classes = policy.resolve_net_classes()
        self.public_egress_ip = ''
        self.admin_port = 28765
        self.max_packet_size = rc.MAX_PACKET_SIZE

        self.control_server = None
        self.control_sig = None
        self.control_error = ''
        self.clients = {}          # client_id -> ClientSession
        self.used_public_ports = {}  # public_port -> client_id
        self.used_bridge_ports = {}  # bridge_port -> (client_id, public_port)
        self.bridge_listeners = {}   # (client_id, public_port) -> (asyncio.Server, bridge_port)
        self.fail_log = {}           # ip -> [timestamps]
        self.last_cfg_mtime = 0.0
        self.last_cmd_seq = 0
        self.last_status_ts = 0.0
        self.total_streams = 0
        self.total_rx = 0
        self.total_tx = 0
        self.last_rebind_try = 0.0
        self.bound_relay_keys = set()  # relay keys currently linked into gateway_ports
        self._syncing_gateway_ports = False
        self.ring_logs = collections.deque(maxlen=60)

    def _t(self, key, **kwargs):
        return i18n.tr(key, self.cfg, **kwargs)

    def _add_log(self, msg, flush_status=True):
        ts = time.strftime('%H:%M:%S')
        self.ring_logs.append('[%s] %s' % (ts, msg))
        rc.log_line('relay_server', msg)
        if flush_status:
            try:
                self._write_status(force=True)
            except Exception:
                pass

    def _ip_fields(self, ip):
        return lan_public(ip, self.public_egress_ip)

    def _reload_policy(self, cfg):
        self.cfg = cfg or {}
        self.rs_cfg = cfg.get('relay_server') if isinstance(cfg.get('relay_server'), dict) else {}
        fw = cfg.get('firewall') if isinstance(cfg.get('firewall'), dict) else {}
        mode = fw.get('mode') or 'off'
        self.fw_mode = mode if mode in ('off', 'blacklist', 'whitelist') else 'off'
        if self.fw_mode in ('blacklist', 'whitelist'):
            raw = fw.get(self.fw_mode)
        else:
            raw = None
        if not isinstance(raw, list):
            raw = fw.get('ips') or []
        self.fw_nets = policy.parse_nets(raw)
        self.net_classes = policy.resolve_net_classes(cfg.get('net_classes'))
        self.public_egress_ip = str(cfg.get('public_egress_ip') or '').strip()
        try:
            self.admin_port = int(cfg.get('admin_port', 28765))
        except (TypeError, ValueError):
            self.admin_port = 28765
        self.max_packet_size = rc.get_max_packet_size(self.rs_cfg)

    def _fail_rate_limited(self, ip, limit=5, window=300):
        now = time.time()
        arr = self.fail_log.setdefault(ip, [])
        arr[:] = [t for t in arr if now - t < window]
        if len(self.fail_log) > 2048:
            for k in [k for k, v in self.fail_log.items() if not v or now - v[-1] > window]:
                self.fail_log.pop(k, None)
        return len(arr) >= limit

    def _record_fail(self, ip):
        self.fail_log.setdefault(ip, []).append(time.time())

    def _clear_fail(self, ip):
        self.fail_log.pop(ip, None)

    def _default_port_reach(self):
        m = (self.rs_cfg.get('default_port_reach_mode') or 'internet').strip().lower()
        return m if m in policy.REACH_MODES else 'internet'

    def _get_port_policy(self, client_id, public_port):
        key = '%s:%d' % (client_id, int(public_port))
        pp = self.rs_cfg.get('port_policies') if isinstance(self.rs_cfg.get('port_policies'), dict) else {}
        entry = pp.get(key) if isinstance(pp.get(key), dict) else {}
        reach = (entry.get('reach_mode') or self._default_port_reach()).strip().lower()
        if reach not in policy.REACH_MODES:
            reach = self._default_port_reach()
        proto = (entry.get('proto') or 'tcp').strip().lower()
        if proto not in ('tcp', 'web_auth'):
            proto = 'tcp'
        scheme = (entry.get('scheme') or 'http').strip().lower()
        if scheme not in ('http', 'https'):
            scheme = 'http'
        auth = (entry.get('auth') or 'required').strip().lower()
        if auth not in ('required', 'off'):
            auth = 'required'
        return {
            'name': str(entry.get('name') or '').strip(),
            'reach_mode': reach,
            'proto': proto,
            'scheme': scheme,
            'auth': auth,
            'visitor_whitelist': str(entry.get('visitor_whitelist') or '').strip(),
            'visitor_blacklist': str(entry.get('visitor_blacklist') or '').strip(),
            'enabled': entry.get('enabled', True) is not False,
        }

    def _global_visitor_lists(self):
        wl = str(self.rs_cfg.get('visitor_ip_whitelist') or '').strip()
        bl = str(self.rs_cfg.get('visitor_ip_blacklist') or '').strip()
        return wl, bl

    def _is_reserved_port(self, port):
        return (40000 <= port <= 49999) or port == self.admin_port

    def _conflicts_with_gateway_port(self, port, own_relay_key):
        for p in self.cfg.get('gateway_ports', []) or []:
            if int(p.get('listen') or 0) != int(port):
                continue
            if p.get('_relay_key') == own_relay_key:
                continue
            return True
        return False

    def _port_available_for_client(self, client_id, public_port):
        own_key = '%s:%d' % (client_id, int(public_port))
        if self._is_reserved_port(public_port):
            return False, 'reserved port'
        owner = self.used_public_ports.get(int(public_port))
        if owner and owner != client_id:
            return False, 'port in use by another relay client'
        if self._conflicts_with_gateway_port(public_port, own_key):
            return False, 'conflicts with an existing takeover port'
        return True, ''

    def _allocate_bridge_port(self, client_id, public_port):
        key = (client_id, int(public_port))
        existing = self.bridge_listeners.get(key)
        if existing:
            return existing[1]
        own_key = '%s:%d' % (client_id, int(public_port))
        # Preserve existing bridge port from gateway_ports if already allocated
        for gp in self.cfg.get('gateway_ports', []) or []:
            if gp.get('_relay_key') == own_key:
                tgt = str(gp.get('target') or '')
                if '127.0.0.1:' in tgt:
                    try:
                        bp = int(tgt.rsplit(':', 1)[1])
                        if BRIDGE_PORT_MIN <= bp <= BRIDGE_PORT_MAX and bp not in self.used_bridge_ports:
                            self.used_bridge_ports[bp] = key
                            return bp
                    except ValueError:
                        pass
        used = set(self.used_bridge_ports.values())
        for _ in range(200):
            bp = int.from_bytes(os.urandom(2), 'big')
            bp = BRIDGE_PORT_MIN + (bp % (BRIDGE_PORT_MAX - BRIDGE_PORT_MIN + 1))
            if bp in used or bp == public_port or bp == self.admin_port:
                continue
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                s.bind(('127.0.0.1', bp))
                s.close()
                self.used_bridge_ports[bp] = key
                return bp
            except OSError:
                try:
                    s.close()
                except Exception:
                    pass
        return 0

    # ---------------- gateway_ports synchronization for web_auth relays ----------------

    def _desired_gateway_relay_entries(self):
        desired = {}
        if not self.rs_cfg.get('enabled'):
            return desired
        for cid, sess in list(self.clients.items()):
            for rule in list(sess.rules):
                pport = int(rule['public_port'])
                pol = self._get_port_policy(cid, pport)
                if not pol['enabled'] or pol['proto'] != 'web_auth':
                    continue
                bl = self.bridge_listeners.get((cid, pport))
                if not bl:
                    continue
                bridge_port = bl[1]
                rkey = '%s:%d' % (cid, pport)
                desired[rkey] = {
                    'name': pol['name'] or ('[Relay] %s:%d' % (cid, pport)),
                    'listen': pport,
                    'target': 'http://127.0.0.1:%d' % bridge_port,
                    'scheme': pol['scheme'],
                    'auth': pol['auth'],
                    'scope': _scope_dict_from_reach(pol['reach_mode']),
                    'extra': {},
                    '_relay_key': rkey,
                }
        return desired

    async def _sync_gateway_ports(self):
        if self._syncing_gateway_ports:
            return
        desired = self._desired_gateway_relay_entries()
        self._syncing_gateway_ports = True
        try:
            async with _config_lock:
                cur = rc.load_config()
                ports = list(cur.get('gateway_ports') or [])
                existing_relay = {}
                manual = []
                for p in ports:
                    if isinstance(p, dict) and p.get('_relay_key'):
                        existing_relay[p['_relay_key']] = p
                    else:
                        manual.append(p)
                manual_listens = {int(p.get('listen') or 0) for p in manual if isinstance(p, dict)}
                # Skip any desired relay key that conflicts with a manually configured takeover port
                effective = {}
                for rkey, entry in desired.items():
                    if int(entry['listen']) in manual_listens:
                        self._add_log('skip gateway_ports sync for %s: conflicts with manual takeover port %s' % (rkey, entry['listen']))
                        continue
                    effective[rkey] = entry
                if existing_relay == effective:
                    self.bound_relay_keys = set(effective.keys())
                    return
                # Re-read immediately before writing to minimize window with admin.py
                cur2 = rc.load_config()
                all_ports = list(cur2.get('gateway_ports') or [])
                manual2 = [p for p in all_ports if not (isinstance(p, dict) and p.get('_relay_key'))]
                manual2_listens = {int(p.get('listen') or 0) for p in manual2 if isinstance(p, dict)}
                final_ports = list(manual2)
                for rkey in sorted(effective.keys()):
                    entry = effective[rkey]
                    if int(entry['listen']) not in manual2_listens:
                        final_ports.append(entry)
                cur2['gateway_ports'] = final_ports
                rc.save_json_atomic(rc.CONFIG_PATH, cur2)
                self.bound_relay_keys = set(effective.keys())
                self.last_cfg_mtime = rc.config_mtime()
                self._add_log('synced gateway_ports relay entries: %s' % (','.join(sorted(self.bound_relay_keys)) or '(none)'))
        except Exception as e:
            self._add_log('sync gateway_ports failed: %s' % e)
        finally:
            self._syncing_gateway_ports = False

    # ---------------- Control server lifecycle ----------------

    async def _start_control_server(self):
        enabled = bool(self.rs_cfg.get('enabled'))
        if not enabled:
            if self.control_server or self.clients:
                self._add_log(self._t('srv_stopped'))
                await self._stop_all()
            self.control_error = ''
            return

        try:
            port = int(self.rs_cfg.get('control_port', 8024))
        except (TypeError, ValueError):
            port = 8024
        if not (1 <= port <= 65535) or self._is_reserved_port(port):
            self.control_error = 'invalid or reserved control port %d' % port
            return

        tls_enabled = bool(self.rs_cfg.get('tls_enabled', False))
        tls_sig = (
            port,
            tls_enabled,
            (self.rs_cfg.get('tls_cert_mode') or 'auto').strip().lower(),
            (self.rs_cfg.get('tls_certfile') or '').strip(),
            (self.rs_cfg.get('tls_keyfile') or '').strip(),
        )
        if self.control_server is not None and self.control_sig == tls_sig:
            self.control_error = ''
            return

        if self.control_server is not None:
            await self._close_control_server()
            # Disconnect existing clients when control port or TLS config changes
            for cid in list(self.clients.keys()):
                await self._drop_client(cid, 'control server reconfigured')

        if self._conflicts_with_gateway_port(port, '__control__'):
            self.control_error = 'control port %d conflicts with a takeover port' % port
            return

        ssl_ctx = None
        if tls_enabled:
            try:
                ssl_ctx = rc.build_server_ssl_context(self.rs_cfg)
            except Exception as e:
                self.control_error = 'TLS error: %s' % e
                self._add_log(self.control_error)
                return

        try:
            srv = await asyncio.start_server(
                self._handle_client_conn,
                host='0.0.0.0',
                port=port,
                ssl=ssl_ctx,
                reuse_address=True,
                backlog=128,
            )
        except Exception as e:
            self.control_error = 'bind control port %d failed: %s' % (port, e)
            self._add_log(self.control_error)
            return

        self.control_server = srv
        self.control_sig = tls_sig
        self.control_error = ''
        ctrl_reach_now = (self.rs_cfg.get('reach_mode') or 'internet')
        self._add_log(self._t('srv_started', port=port))
        self._add_log(self._t('srv_control_open', port=port, reach=ctrl_reach_now))

    async def _close_control_server(self):
        if self.control_server:
            try:
                self.control_server.close()
                for s in (self.control_server.sockets or []):
                    try:
                        s.close()
                    except Exception:
                        pass
            except Exception:
                pass
            self.control_server = None
        self.control_sig = None

    async def _stop_all(self):
        await self._close_control_server()
        for cid in list(self.clients.keys()):
            await self._drop_client(cid, 'relay server disabled')
        await self._sync_gateway_ports()

    # ---------------- Incoming client connection ----------------

    async def _handle_client_conn(self, reader, writer):
        peer = writer.get_extra_info('peername')
        local = writer.get_extra_info('sockname')
        peer_ip = policy.normalize_ip(peer[0]) if peer else 'unknown'
        peer_port = int(peer[1]) if peer else 0
        local_ip = policy.normalize_ip(local[0]) if local else ''
        rs = self.rs_cfg
        cport = int(rs.get('control_port', 8024))
        egress = self._ip_fields(peer_ip)
        self._add_log(self._t('srv_conn_accepted', ip=peer_ip, port=peer_port))

        def _close():
            try:
                writer.close()
            except Exception:
                pass
            self._write_status(force=True)

        # 1. Global firewall
        fw_ok, fw_listed = policy.firewall_decision(self.fw_mode, self.fw_nets, peer_ip)
        if not fw_ok:
            write_event('firewall', action='deny', mode=self.fw_mode, listed=bool(fw_listed),
                        ip=peer_ip, port=cport, proto='tcp', scope='relay_control',
                        client_ip=peer_ip, xff='', real_ip='', **egress)
            self._add_log(self._t('srv_conn_denied_fw', ip=peer_ip))
            try:
                writer.write(b'FW_DENIED\n')
                await writer.drain()
                await writer.wait_closed()
            except Exception:
                _close()
            return

        # 2. Control port reach mode (local / lan / internet)
        ctrl_reach = rs.get('reach_mode') or 'internet'
        reach_ok, cls_name = policy.relay_source_allowed(peer_ip, local_ip, ctrl_reach, self.net_classes)
        if not reach_ok:
            write_event('relay', action='control_denied', reason='reach_mode:%s' % cls_name,
                        client_id='', port=cport, client_ip=peer_ip,
                        relay_port=peer_port, **egress)
            self._add_log(self._t('srv_conn_denied_reach', ip=peer_ip, reach=ctrl_reach))
            try:
                writer.write(b'REACH_DENIED\n')
                await writer.drain()
                await writer.wait_closed()
            except Exception:
                _close()
            return

        # 3. Client IP allowlist / blocklist
        if not policy.ip_list_allowed(peer_ip, rs.get('client_ip_whitelist', ''), rs.get('client_ip_blacklist', '')):
            write_event('relay', action='control_denied', reason='client_ip_policy',
                        client_id='', port=cport, client_ip=peer_ip,
                        relay_port=peer_port, **egress)
            self._add_log(self._t('srv_conn_denied_ip_pre', ip=peer_ip))
            try:
                writer.write(b'IP_DENIED\n')
                await writer.drain()
                await writer.wait_closed()
            except Exception:
                _close()
            return

        # 4. Brute-force rate limit
        if self._fail_rate_limited(peer_ip):
            write_event('relay', action='control_denied', reason='rate_limited',
                        client_id='', port=cport, client_ip=peer_ip,
                        relay_port=peer_port, **egress)
            self._add_log(self._t('srv_conn_rate_limited', ip=peer_ip))
            try:
                writer.write(b'DENIED\n')
                await writer.drain()
                await writer.wait_closed()
            except Exception:
                _close()
            return

        client_id = ''
        sess = None
        try:
            raw_id = await asyncio.wait_for(reader.readline(), timeout=15.0)
            if not raw_id:
                _close()
                return
            client_id = raw_id.decode('utf-8', errors='replace').strip()
            if not client_id or len(client_id) > 128:
                writer.write(b'DENIED\n')
                await writer.drain()
                _close()
                return
            raw_tok = await asyncio.wait_for(reader.readline(), timeout=15.0)
            token = raw_tok.decode('utf-8', errors='replace').strip() if raw_tok else ''

            crow = _lookup_relay_client(client_id)
            if not crow or not crow.get('enabled'):
                self._record_fail(peer_ip)
                write_event('relay', action='auth_failed', client_id=client_id, reason='unknown',
                            port=cport, client_ip=peer_ip, relay_port=peer_port, **egress)
                self._add_log(self._t('srv_unknown_client', client_id=client_id, ip=peer_ip))
                try:
                    writer.write(b'DENIED\n')
                    await writer.drain()
                except Exception:
                    pass
                _close()
                return
            if not rc.verify_token(token, crow['salt'], crow['token_hash']):
                self._record_fail(peer_ip)
                write_event('relay', action='auth_failed', client_id=client_id, reason='bad_token',
                            port=cport, client_ip=peer_ip, relay_port=peer_port, **egress)
                self._add_log(self._t('srv_token_error', client_id=client_id, ip=peer_ip))
                try:
                    writer.write(b'DENIED\n')
                    await writer.drain()
                except Exception:
                    pass
                _close()
                return
            self._clear_fail(peer_ip)

            if client_id in self.clients:
                old_s = self.clients[client_id]
                write_event('relay', action='busy_rejected', client_id=client_id, port=cport,
                            client_ip=peer_ip, relay_port=peer_port, **egress)
                self._add_log(self._t(
                    'srv_client_already_online',
                    client_id=client_id,
                    old_conn_id=old_s.conn_id,
                    old_last_seen=old_s.last_seen_str,
                    old_peer='%s:%d' % (old_s.client_ip, old_s.client_port),
                ))
                try:
                    writer.write(b'BUSY\n')
                    await writer.drain()
                except Exception:
                    pass
                _close()
                return

            writer.write(b'OK\n')
            await writer.drain()

            sock = writer.get_extra_info('socket')
            if sock:
                try:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
                    if hasattr(socket, 'TCP_KEEPIDLE'):
                        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 60)
                        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 15)
                        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 5)
                except Exception:
                    pass

            sess = ClientSession(
                engine=self,
                reader=reader,
                writer=writer,
                client_id=client_id,
                allowed_ports=(crow.get('allowed_ports') or '').strip(),
                client_ip=peer_ip,
                client_port=peer_port,
                egress=egress,
            )
            self.clients[client_id] = sess
            self._add_log(self._t('srv_client_connected', client_id=client_id, conn_id=sess.conn_id, ip=peer_ip, port=peer_port))
            write_event('relay', action='client_connect', client_id=client_id, port=cport,
                        conn_id=sess.conn_id, client_ip=peer_ip, relay_port=peer_port, **egress)

            # Wait for initial rule sync (client sends right after OK)
            initial_buf = b''
            try:
                chunk = await asyncio.wait_for(reader.read(65536), timeout=CLIENT_HEARTBEAT_TIMEOUT)
            except asyncio.TimeoutError:
                self._add_log(self._t(
                    'srv_client_timeout',
                    client_id=client_id, timeout=int(CLIENT_HEARTBEAT_TIMEOUT),
                    conn_id=sess.conn_id, connected_at=sess.connected_at_str,
                    last_seen=sess.last_seen_str, last_rx_type=sess.last_rx_type,
                    pkt_count=sess.pkt_count, hb_count=sess.hb_count,
                    peer='%s:%d' % (sess.client_ip, sess.client_port),
                ))
                return
            if not chunk:
                return
            sess.pkt_count += 1
            sess.last_seen = time.monotonic()
            sess.last_seen_str = time.strftime('%H:%M:%S')
            initial_buf = chunk
            while initial_buf:
                sid, pdata, rest = rc.decode_packet(initial_buf, self.max_packet_size)
                if sid is None:
                    break
                initial_buf = rest
                if sid == 0 and pdata:
                    await self._handle_control_packet(sess, pdata, is_sync_phase=True)

            # Send hello (announces proto_ver=2; legacy v1 clients ignore extra keys)
            await sess.send_control(json.dumps({
                'action': 'hello',
                'conn_id': sess.conn_id,
                'proto_ver': 2,
            }).encode('utf-8'))

            # Reconcile listeners & gateway_ports for synced rules
            await self._reconcile_client_listeners(sess)
            await self._sync_gateway_ports()
            self._write_status()

            # Main client read loop
            await self._client_read_loop(sess, initial_buf)
        except asyncio.CancelledError:
            pass
        except Exception as e:
            self._add_log(self._t('srv_client_error', client_id=client_id or peer_ip, error=str(e)))
        finally:
            if sess is not None:
                cur = self.clients.get(client_id)
                if cur is sess:
                    self.clients.pop(client_id, None)
                    await sess.stop()
                    await self._sync_gateway_ports()
                    write_event('relay', action='client_disconnect', client_id=client_id,
                                conn_id=sess.conn_id, client_ip=peer_ip, relay_port=peer_port, **egress)
                    self._add_log(self._t('srv_client_disconnected', client_id=client_id))
                    self._add_log(self._t('srv_client_cleanup', client_id=client_id))
                    self._write_status()
            else:
                _close()

    async def _handle_control_packet(self, sess, pdata, is_sync_phase=False):
        if not pdata:
            sess.hb_count += 1
            sess.last_rx_type = 'HEARTBEAT'
            # Reply pong so client heartbeat ring records rx:PONG (aligned with v1 server)
            try:
                await sess.send_control(json.dumps({'action': 'pong'}).encode('utf-8'))
            except Exception:
                pass
            return
        sess.last_rx_type = 'CONTROL'
        try:
            msg = json.loads(pdata.decode('utf-8'))
        except Exception:
            return
        action = msg.get('action')
        if action == 'pong':
            return
        if action == 'sync' and is_sync_phase:
            try:
                sess.proto_ver = int(msg.get('proto_ver', 1))
            except (TypeError, ValueError):
                sess.proto_ver = 1
            rules_in = msg.get('rules') or []
            clean = []
            for r in rules_in:
                if not isinstance(r, dict):
                    continue
                try:
                    pport = int(r.get('public_port', 0))
                    thost = str(r.get('target_host') or '127.0.0.1').strip()
                    tport = int(r.get('target_port', 0))
                except (TypeError, ValueError):
                    continue
                if not (1 <= pport <= 65535) or not (1 <= tport <= 65535) or not thost:
                    continue
                if not _port_allowed(pport, sess.allowed_ports):
                    self._add_log(self._t('srv_rule_port_denied', port=pport))
                    continue
                ok, reason = self._port_available_for_client(sess.client_id, pport)
                if not ok:
                    self._add_log(self._t('srv_listener_error', port=pport, error=reason))
                    continue
                clean.append({'public_port': pport, 'target_host': thost, 'target_port': tport})
            # Deduplicate by public_port
            seen = set()
            sess.rules = []
            for r in clean:
                if r['public_port'] not in seen:
                    seen.add(r['public_port'])
                    sess.rules.append(r)
        elif action == 'add':
            r = msg.get('rule')
            if not isinstance(r, dict):
                return
            try:
                pport = int(r.get('public_port', 0))
                thost = str(r.get('target_host') or '127.0.0.1').strip()
                tport = int(r.get('target_port', 0))
            except (TypeError, ValueError):
                return
            if not (1 <= pport <= 65535) or not (1 <= tport <= 65535) or not thost:
                return
            if not _port_allowed(pport, sess.allowed_ports):
                self._add_log(self._t('srv_rule_port_denied', port=pport))
                return
            ok, reason = self._port_available_for_client(sess.client_id, pport)
            if not ok:
                self._add_log(self._t('srv_listener_error', port=pport, error=reason))
                return
            sess.rules = [x for x in sess.rules if x['public_port'] != pport]
            new_rule = {'public_port': pport, 'target_host': thost, 'target_port': tport}
            sess.rules.append(new_rule)
            await self._start_rule_listener(sess, new_rule)
            self._add_log(self._t('srv_client_add_rule', client_id=sess.client_id, port=pport))
            await self._sync_gateway_ports()
            await sess.send_control(json.dumps({'action': 'rule_added', 'public_port': pport}).encode('utf-8'))
            self._write_status()
        elif action == 'remove':
            try:
                pport = int(msg.get('public_port', 0))
            except (TypeError, ValueError):
                return
            sess.rules = [x for x in sess.rules if x['public_port'] != pport]
            await self._stop_rule_listener(sess, pport)
            self._add_log(self._t('srv_client_delete_rule', client_id=sess.client_id, port=pport))
            await self._sync_gateway_ports()
            await sess.send_control(json.dumps({'action': 'rule_removed', 'public_port': pport}).encode('utf-8'))
            self._write_status()

    async def _client_read_loop(self, sess, initial_buf):
        buf = initial_buf or b''
        try:
            while sess.connected:
                try:
                    data = await asyncio.wait_for(sess.reader.read(65536), timeout=CLIENT_HEARTBEAT_TIMEOUT)
                except asyncio.TimeoutError:
                    self._add_log(self._t(
                        'srv_client_timeout',
                        client_id=sess.client_id, timeout=int(CLIENT_HEARTBEAT_TIMEOUT),
                        conn_id=sess.conn_id, connected_at=sess.connected_at_str,
                        last_seen=sess.last_seen_str, last_rx_type=sess.last_rx_type,
                        pkt_count=sess.pkt_count, hb_count=sess.hb_count,
                        peer='%s:%d' % (sess.client_ip, sess.client_port),
                    ))
                    break
                if not data:
                    break
                sess.last_seen = time.monotonic()
                sess.last_seen_str = time.strftime('%H:%M:%S')
                sess.pkt_count += 1
                self.total_rx += len(data)
                buf += data
                while True:
                    sid, pdata, rest = rc.decode_packet(buf, self.max_packet_size)
                    if sid is None:
                        break
                    buf = rest
                    if sid == 0:
                        await self._handle_control_packet(sess, pdata, is_sync_phase=False)
                        continue
                    sess.last_rx_type = 'STREAM'
                    q = sess.stream_queues.get(sid)
                    if q is not None:
                        if pdata:
                            await q.put(pdata)
                        else:
                            await q.put(None)
        except asyncio.CancelledError:
            pass
        except Exception as e:
            self._add_log(self._t('srv_client_error', client_id=sess.client_id, error=str(e)))
        finally:
            sess.connected = False

    # ---------------- Per-rule listeners & visitor handling ----------------

    async def _reconcile_client_listeners(self, sess):
        want_ports = {int(r['public_port']) for r in sess.rules}
        for pport in list(sess.rule_listeners.keys()):
            if pport not in want_ports:
                await self._stop_rule_listener(sess, pport)
        for rule in sess.rules:
            await self._start_rule_listener(sess, rule)

    async def _start_rule_listener(self, sess, rule):
        pport = int(rule['public_port'])
        pol = self._get_port_policy(sess.client_id, pport)
        # If listener already exists with same signature, skip
        sig = (pol['enabled'], pol['proto'], pol['scheme'], pol['auth'], pol['reach_mode'], rule['target_host'], rule['target_port'])
        cur = sess.rule_listeners.get(pport)
        if cur and cur['sig'] == sig:
            cur['policy'] = pol
            return
        if cur:
            await self._stop_rule_listener(sess, pport)
        if not pol['enabled']:
            sess.listener_errors[pport] = 'disabled by port policy'
            return
        ok, reason = self._port_available_for_client(sess.client_id, pport)
        if not ok:
            sess.listener_errors[pport] = reason
            self._add_log(self._t('srv_listener_error', port=pport, error=reason))
            return

        if pol['proto'] == 'web_auth':
            bport = self._allocate_bridge_port(sess.client_id, pport)
            if not bport:
                sess.listener_errors[pport] = 'no free internal bridge port'
                return
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind(('127.0.0.1', bport))
                sock.listen(100)
                srv = await asyncio.start_server(
                    lambda r, w, _s=sess, _rule=rule, _p=pol, _bp=bport: self._handle_bridge_visitor(r, w, _s, _rule, _p, _bp),
                    sock=sock,
                )
            except Exception as e:
                try:
                    sock.close()
                except Exception:
                    pass
                self.used_bridge_ports.pop(bport, None)
                sess.listener_errors[pport] = 'bridge bind failed: %s' % e
                self._add_log(self._t('srv_listener_error', port=pport, error=str(e)))
                return
            self.used_public_ports[pport] = sess.client_id
            self.used_bridge_ports[bport] = (sess.client_id, pport)
            self.bridge_listeners[(sess.client_id, pport)] = (srv, bport)
            sess.rule_listeners[pport] = {
                'server': srv, 'bind_port': bport, 'is_bridge': True,
                'sig': sig, 'policy': pol, 'rule': rule,
            }
            sess.listener_errors.pop(pport, None)
            self._add_log(self._t('srv_listener_started', port=pport, proto='web_auth', reach=pol['reach_mode']))
            return

        # Pure TCP relay mode
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(('0.0.0.0', pport))
            sock.listen(100)
            srv = await asyncio.start_server(
                lambda r, w, _s=sess, _rule=rule, _p=pol: self._handle_tcp_visitor(r, w, _s, _rule, _p),
                sock=sock,
            )
        except Exception as e:
            try:
                sock.close()
            except Exception:
                pass
            sess.listener_errors[pport] = 'bind failed: %s' % e
            self._add_log(self._t('srv_listener_error', port=pport, error=str(e)))
            return
        self.used_public_ports[pport] = sess.client_id
        sess.rule_listeners[pport] = {
            'server': srv, 'bind_port': pport, 'is_bridge': False,
            'sig': sig, 'policy': pol, 'rule': rule,
        }
        sess.listener_errors.pop(pport, None)
        self._add_log(self._t('srv_rule_added', port=pport, host=rule['target_host'], target_port=rule['target_port']))

    async def _stop_rule_listener(self, sess, pport):
        pport = int(pport)
        entry = sess.rule_listeners.pop(pport, None)
        sess.listener_errors.pop(pport, None)
        if self.used_public_ports.get(pport) == sess.client_id:
            self.used_public_ports.pop(pport, None)
        bl = self.bridge_listeners.pop((sess.client_id, pport), None)
        if bl:
            srv, bport = bl
            if self.used_bridge_ports.get(bport) == (sess.client_id, pport):
                self.used_bridge_ports.pop(bport, None)
            try:
                srv.close()
                for s in (srv.sockets or []):
                    try:
                        s.close()
                    except Exception:
                        pass
            except Exception:
                pass
        if entry and not entry['is_bridge']:
            srv = entry['server']
            try:
                srv.close()
                for s in (srv.sockets or []):
                    try:
                        s.close()
                    except Exception:
                        pass
            except Exception:
                pass

    async def _handle_bridge_visitor(self, reader, writer, sess, rule, pol, bridge_port):
        """Handle connection arriving from PortFleet gateway.js to the loopback bridge."""
        peer = writer.get_extra_info('peername')
        peer_ip = policy.normalize_ip(peer[0]) if peer else '127.0.0.1'
        peer_port = int(peer[1]) if peer else 0
        await self._open_relay_stream(reader, writer, sess, rule, pol, peer_ip, peer_port, resolved_ip=peer_ip, skip_policy=True)

    async def _handle_tcp_visitor(self, reader, writer, sess, rule, pol):
        """Handle direct external/local/LAN TCP connection to a pure-TCP relayed port."""
        # Refresh live policy on every connection (hot reload)
        cur_pol = self._get_port_policy(sess.client_id, rule['public_port'])
        if not cur_pol['enabled']:
            try:
                writer.close()
            except Exception:
                pass
            return
        peer = writer.get_extra_info('peername')
        local = writer.get_extra_info('sockname')
        peer_ip = policy.normalize_ip(peer[0]) if peer else 'unknown'
        peer_port = int(peer[1]) if peer else 0
        local_ip = policy.normalize_ip(local[0]) if local else ''
        pport = int(rule['public_port'])
        egress = self._ip_fields(peer_ip)

        # 1. Global firewall
        fw_ok, fw_listed = policy.firewall_decision(self.fw_mode, self.fw_nets, peer_ip)
        if not fw_ok:
            write_event('firewall', action='deny', mode=self.fw_mode, listed=bool(fw_listed),
                        ip=peer_ip, port=pport, proto='tcp', scope='relay',
                        client_id=sess.client_id, client_ip=peer_ip, xff='', real_ip='', **egress)
            self._add_log(self._t('srv_visitor_denied_fw', ip=peer_ip, port=pport))
            try:
                writer.close()
            except Exception:
                pass
            return

        # 2. Per-port reach mode (intranet / lan / internet)
        reach_ok, cls_name = policy.relay_source_allowed(peer_ip, local_ip, cur_pol['reach_mode'], self.net_classes)
        if not reach_ok:
            write_event('relay', action='denied', reason='reach_mode:%s' % cls_name,
                        client_id=sess.client_id, port=pport, client_ip=peer_ip,
                        relay_port=peer_port, **egress)
            self._add_log(self._t('srv_visitor_denied_reach', ip=peer_ip, port=pport, reach=cur_pol['reach_mode']))
            try:
                writer.close()
            except Exception:
                pass
            return

        # 3. Per-port / global visitor IP allowlist & blocklist
        g_wl, g_bl = self._global_visitor_lists()
        wl = cur_pol['visitor_whitelist'] or g_wl
        bl = cur_pol['visitor_blacklist'] or g_bl
        if not policy.ip_list_allowed(peer_ip, wl, bl):
            write_event('relay', action='denied', reason='visitor_ip_policy',
                        client_id=sess.client_id, port=pport, client_ip=peer_ip,
                        relay_port=peer_port, **egress)
            self._add_log(self._t('srv_visitor_denied_ip', ip=peer_ip, port=pport))
            try:
                writer.close()
            except Exception:
                pass
            return

        await self._open_relay_stream(reader, writer, sess, rule, cur_pol, peer_ip, peer_port, resolved_ip=None, skip_policy=False)

    async def _open_relay_stream(self, reader, writer, sess, rule, pol, peer_ip, peer_port, resolved_ip=None, skip_policy=False):
        if not sess.connected or not sess.writer or sess.writer.is_closing():
            try:
                writer.close()
            except Exception:
                pass
            return

        pport = int(rule['public_port'])
        thost = rule['target_host']
        tport = int(rule['target_port'])
        rs = self.rs_cfg
        trusted_proxies = str(rs.get('trusted_proxies') or '')

        # Brief non-blocking peek so SSH/MySQL server-first-banner protocols never stall,
        # while HTTP / PROXY Protocol client-first packets are captured immediately for real-IP parsing.
        first_data = b''
        if skip_policy:
            # Connection came from loopback gateway.js: briefly peek initial HTTP bytes so we
            # can propagate the real visitor IP (from X-Real-Ip / X-Forwarded-For) into the tunnel.
            try:
                first_data = await asyncio.wait_for(reader.read(_FIRST_BYTE_MAX), timeout=_FIRST_BYTE_PROBE_TIMEOUT)
            except asyncio.TimeoutError:
                first_data = b''
            except Exception:
                try:
                    writer.close()
                except Exception:
                    pass
                return
            if first_data:
                visitor_ip = _resolve_http_proxy_ip(visitor_ip, first_data, trusted_proxies or '127.0.0.1,::1')
        else:
            try:
                first_data = await asyncio.wait_for(reader.read(_FIRST_BYTE_MAX), timeout=_FIRST_BYTE_PROBE_TIMEOUT)
            except asyncio.TimeoutError:
                first_data = b''
            except Exception:
                try:
                    writer.close()
                except Exception:
                    pass
                return

        visitor_ip = resolved_ip or peer_ip
        if not skip_policy:
            if first_data:
                pstat, parsed_ip, first_data = rc.parse_proxy_protocol(
                    first_data, visitor_ip, _is_trusted_proxy_ip(visitor_ip, trusted_proxies)
                )
                while pstat == 'need_more' and len(first_data) < 4096:
                    try:
                        chunk = await asyncio.wait_for(reader.read(4096), timeout=0.5)
                    except Exception:
                        break
                    if not chunk:
                        break
                    first_data += chunk
                    pstat, parsed_ip, first_data = rc.parse_proxy_protocol(
                        first_data, visitor_ip, _is_trusted_proxy_ip(visitor_ip, trusted_proxies)
                    )
                if pstat == 'parsed':
                    visitor_ip = parsed_ip
                else:
                    visitor_ip = _resolve_http_proxy_ip(visitor_ip, first_data, trusted_proxies)
            # Re-check visitor IP policy against resolved real IP (in case peer was a trusted proxy)
            if visitor_ip != peer_ip:
                g_wl, g_bl = self._global_visitor_lists()
                wl = pol['visitor_whitelist'] or g_wl
                bl = pol['visitor_blacklist'] or g_bl
                if not policy.ip_list_allowed(visitor_ip, wl, bl):
                    write_event('relay', action='denied', reason='visitor_ip_policy',
                                client_id=sess.client_id, port=pport, client_ip=visitor_ip,
                                relay_port=peer_port, **self._ip_fields(visitor_ip))
                    try:
                        writer.close()
                    except Exception:
                        pass
                    return
            # If proxy protocol header consumed everything and visitor closed cleanly
            if not first_data and reader.at_eof():
                try:
                    writer.close()
                except Exception:
                    pass
                return

        sess.next_stream_id += 1
        sid = sess.next_stream_id
        q = asyncio.Queue(maxsize=rc.STREAM_QUEUE_MAXSIZE)
        sess.stream_queues[sid] = q
        sess.active_streams += 1
        sess.port_streams[pport] = sess.port_streams.get(pport, 0) + 1
        self.total_streams += 1

        try:
            if sess.proto_ver >= 2:
                addr_bytes = ('%s:%d\t%s\t%d\t%d' % (thost, tport, visitor_ip, peer_port, pport)).encode('utf-8')
            else:
                addr_bytes = ('%s:%d' % (thost, tport)).encode('utf-8')
            await sess.send_stream(sid, addr_bytes)
            if first_data:
                await sess.send_stream(sid, first_data)
        except Exception:
            sess.stream_queues.pop(sid, None)
            sess.active_streams = max(0, sess.active_streams - 1)
            sess.port_streams[pport] = max(0, sess.port_streams.get(pport, 1) - 1)
            try:
                writer.close()
            except Exception:
                pass
            return

        egress = self._ip_fields(visitor_ip)
        self._add_log(self._t('srv_visitor', ip=visitor_ip, port=peer_port, public_port=pport, target='%s:%d' % (thost, tport)))
        write_event('relay', action='stream_open', client_id=sess.client_id, port=pport,
                    proto=pol['proto'], client_ip=visitor_ip, relay_port=peer_port,
                    target='%s:%d' % (thost, tport), **egress)

        async def visitor_to_client():
            try:
                if first_data:
                    self.total_tx += len(first_data)
                while True:
                    chunk = await reader.read(8192)
                    if not chunk:
                        break
                    self.total_tx += len(chunk)
                    await sess.send_stream(sid, chunk)
            except Exception:
                pass
            finally:
                try:
                    await sess.send_stream(sid, b'')
                except Exception:
                    pass
                try:
                    await q.put(None)
                except Exception:
                    pass
                try:
                    writer.close()
                except Exception:
                    pass

        async def client_to_visitor():
            try:
                while True:
                    chunk = await q.get()
                    if chunk is None:
                        break
                    self.total_rx += len(chunk)
                    writer.write(chunk)
                    await writer.drain()
            except Exception:
                pass
            finally:
                try:
                    writer.close()
                except Exception:
                    pass

        try:
            await asyncio.gather(visitor_to_client(), client_to_visitor())
        finally:
            sess.stream_queues.pop(sid, None)
            sess.active_streams = max(0, sess.active_streams - 1)
            sess.port_streams[pport] = max(0, sess.port_streams.get(pport, 1) - 1)

    # ---------------- Admin command & client disconnect ----------------

    async def _drop_client(self, client_id, reason='kicked'):
        sess = self.clients.pop(client_id, None)
        if not sess:
            return
        self._add_log(self._t('srv_client_kicked', client_id=client_id, reason=reason))
        try:
            if sess.writer and not sess.writer.is_closing():
                sess.writer.close()
        except Exception:
            pass
        await sess.stop()
        await self._sync_gateway_ports()
        write_event('relay', action='client_kicked', client_id=client_id, reason=reason,
                    client_ip=sess.client_ip, relay_port=sess.client_port, **sess.egress)
        self._write_status()

    async def _apply_cmd(self, cmd):
        action = (cmd.get('action') or '').strip().lower()
        if action == 'kick_client':
            cid = str(cmd.get('client_id') or '').strip()
            if cid:
                await self._drop_client(cid, 'admin disconnect')
        elif action == 'kick_all':
            for cid in list(self.clients.keys()):
                await self._drop_client(cid, 'admin disconnect all')
        elif action == 'reload':
            cfg = rc.load_config()
            self._reload_policy(cfg)
            for sess in list(self.clients.values()):
                await self._reconcile_client_listeners(sess)
            await self._sync_gateway_ports()
        elif action == 'clear_logs':
            self.ring_logs.clear()
            self._write_status(force=True)

    def _write_status(self, force=False):
        now = time.time()
        if not force and now - self.last_status_ts < _STATUS_INTERVAL:
            return
        self.last_status_ts = now
        online_list = []
        listeners_list = []
        for cid, sess in list(self.clients.items()):
            rules_out = []
            for r in sess.rules:
                pport = int(r['public_port'])
                pol = self._get_port_policy(cid, pport)
                err = sess.listener_errors.get(pport, '')
                rules_out.append({
                    'public_port': pport,
                    'target_host': r['target_host'],
                    'target_port': int(r['target_port']),
                    'name': pol['name'],
                    'proto': pol['proto'],
                    'scheme': pol['scheme'],
                    'auth': pol['auth'],
                    'reach_mode': pol['reach_mode'],
                    'enabled': pol['enabled'],
                    'active_streams': int(sess.port_streams.get(pport, 0)),
                    'error': err,
                })
                listeners_list.append({
                    'client_id': cid,
                    'public_port': pport,
                    'mode': pol['proto'],
                    'reach_mode': pol['reach_mode'],
                    'bind_ok': (pport in sess.rule_listeners and not err),
                    'error': err,
                    'active_streams': int(sess.port_streams.get(pport, 0)),
                })
            online_list.append({
                'client_id': cid,
                'conn_id': sess.conn_id,
                'ip': sess.client_ip,
                'port': sess.client_port,
                'connected_at': sess.connected_at_str,
                'last_seen': sess.last_seen_str,
                'pkt_count': sess.pkt_count,
                'hb_count': sess.hb_count,
                'proto_ver': sess.proto_ver,
                'active_streams': sess.active_streams,
                'rules': rules_out,
            })
        enabled = bool(self.rs_cfg.get('enabled'))
        try:
            cport = int(self.rs_cfg.get('control_port', 8024))
        except (TypeError, ValueError):
            cport = 8024
        rc.save_json_atomic(rc.RELAY_SERVER_STATUS_PATH, {
            'ts': now,
            'running': bool(enabled and self.control_server is not None),
            'enabled': enabled,
            'control_port': cport,
            'reach_mode': (self.rs_cfg.get('reach_mode') or 'internet'),
            'tls': bool(self.rs_cfg.get('tls_enabled', False)),
            'error': self.control_error,
            'online_clients': online_list,
            'listeners': listeners_list,
            'total_streams': self.total_streams,
            'total_rx': self.total_rx,
            'total_tx': self.total_tx,
            'logs': list(self.ring_logs)[-40:],
        })

    async def run_forever(self):
        _ensure_relay_table()
        cfg = rc.load_config()
        self._reload_policy(cfg)
        self.last_cfg_mtime = rc.config_mtime()
        self._write_status(force=True)
        self._add_log(self._t('log_program_start'), flush_status=True)

        while True:
            try:
                mtime = rc.config_mtime()
                if mtime != self.last_cfg_mtime:
                    new_cfg = rc.load_config()
                    self._reload_policy(new_cfg)
                    self.last_cfg_mtime = mtime
                    if not self.rs_cfg.get('enabled'):
                        await self._stop_all()
                    else:
                        await self._start_control_server()
                        for sess in list(self.clients.values()):
                            await self._reconcile_client_listeners(sess)
                        await self._sync_gateway_ports()
                    self._write_status(force=True)

                cmd, new_seq = rc.consume_cmd('server', self.last_cmd_seq)
                if cmd:
                    self.last_cmd_seq = new_seq
                    await self._apply_cmd(cmd)

                if self.rs_cfg.get('enabled'):
                    if self.control_server is None and time.time() - self.last_rebind_try >= 3.0:
                        self.last_rebind_try = time.time()
                        await self._start_control_server()
                    self._write_status(force=False)
                else:
                    self._write_status(force=False)
            except Exception as e:
                rc.log_line('relay_server', 'loop error: %s' % e)
            await asyncio.sleep(_CMD_SCAN_INTERVAL)


class ClientSession:
    def __init__(self, engine, reader, writer, client_id, allowed_ports, client_ip, client_port, egress):
        self.engine = engine
        self.reader = reader
        self.writer = writer
        self.client_id = client_id
        self.allowed_ports = allowed_ports
        self.client_ip = client_ip
        self.client_port = client_port
        self.egress = egress
        self.conn_id = next(_conn_id_seq)
        self.connected = True
        self.next_stream_id = 1
        self.stream_queues = {}
        self.rules = []
        self.rule_listeners = {}   # public_port -> listener info dict
        self.listener_errors = {}  # public_port -> str
        self.port_streams = {}     # public_port -> active stream count
        self.active_streams = 0
        self.proto_ver = 1
        self.write_lock = asyncio.Lock()
        now_str = time.strftime('%H:%M:%S')
        self.connected_at_str = now_str
        self.last_seen = time.monotonic()
        self.last_seen_str = now_str
        self.last_rx_type = 'REGISTER'
        self.pkt_count = 0
        self.hb_count = 0

    async def send_control(self, payload_bytes):
        async with self.write_lock:
            if self.writer and not self.writer.is_closing():
                self.writer.write(rc.encode_packet(0, payload_bytes))
                await self.writer.drain()

    async def send_stream(self, stream_id, payload_bytes):
        async with self.write_lock:
            if not self.writer or self.writer.is_closing():
                raise ConnectionResetError('client writer closed')
            self.writer.write(rc.encode_packet(stream_id, payload_bytes))
            await self.writer.drain()

    async def stop(self):
        self.connected = False
        for pport in list(self.rule_listeners.keys()):
            await self.engine._stop_rule_listener(self, pport)
        for q in list(self.stream_queues.values()):
            try:
                q.put_nowait(None)
            except Exception:
                pass
        self.stream_queues.clear()
        try:
            if self.writer and not self.writer.is_closing():
                self.writer.close()
        except Exception:
            pass


def run_relay_server():
    try:
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
    except Exception:
        pass
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    engine = RelayServerEngine()
    try:
        loop.run_until_complete(engine.run_forever())
    except KeyboardInterrupt:
        pass
    except Exception as e:
        rc.log_line('relay_server', 'fatal error: %s' % e)
        sys.exit(1)
    finally:
        try:
            loop.close()
        except Exception:
            pass


if __name__ == '__main__':
    run_relay_server()

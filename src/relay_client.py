# -*- coding: utf-8 -*-
"""PortFleet relay_client.py - headless TCP port-mapping client.

Runs as a managed background component under launcher.py (watchdog + Job Object).
Connects out to any compatible v1/v2 relay server over plain TCP or TLS,
synchronizes local-to-remote port mapping rules, multiplexes incoming TCP streams,
and optionally injects the real visitor IP into upstream connections (HTTP headers
or HAProxy PROXY Protocol v2) when negotiated with a v2 server.
"""
import asyncio
import collections
import datetime
import json
import os
import socket
import sys
import time

_SRC_DIR = os.path.dirname(os.path.abspath(__file__))
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)
import policy
import relay_common as rc

HEARTBEAT_INTERVAL = 15
RECONNECT_INTERVAL = 15
BUSY_RETRY_INTERVAL = 35
CONNECT_TIMEOUT = 10
LOG_RING_MAX = 40


def _parse_host_port(addr_line):
    addr_line = (addr_line or '').strip()
    if not addr_line:
        return '', 0
    if addr_line.startswith('['):
        # IPv6 literal [::1]:8080
        idx = addr_line.rfind(']:')
        if idx > 0:
            host = addr_line[1:idx]
            port = int(addr_line[idx + 2:])
            return host, port
    idx = addr_line.rfind(':')
    if idx <= 0:
        return '', 0
    return addr_line[:idx].strip(), int(addr_line[idx + 1:].strip())


def _conn_signature(c_cfg):
    return (
        bool(c_cfg.get('enabled', False)),
        str(c_cfg.get('server_host') or '').strip(),
        int(c_cfg.get('server_port') or 8024) if str(c_cfg.get('server_port') or '').strip().isdigit() else 8024,
        str(c_cfg.get('client_id') or '').strip(),
        str(c_cfg.get('token') or '').strip(),
        bool(c_cfg.get('tls_enabled', False)),
        str(c_cfg.get('tls_ca_file') or '').strip(),
        bool(c_cfg.get('tls_insecure_skip_verify', False)),
        rc.get_max_packet_size(c_cfg),
    )


def _normalize_rules(rules_in):
    out = []
    seen = set()
    for r in rules_in or []:
        if not isinstance(r, dict):
            continue
        try:
            pub_port = int(r.get('public_port', 0))
            t_host = str(r.get('target_host') or '127.0.0.1').strip()
            t_port = int(r.get('target_port', 0))
        except (TypeError, ValueError):
            continue
        if not (1 <= pub_port <= 65535) or not (1 <= t_port <= 65535) or not t_host:
            continue
        if pub_port in seen:
            continue
        seen.add(pub_port)
        inj = str(r.get('inject_ip') or 'none').strip().lower()
        if inj not in ('none', 'http', 'proxy_v2'):
            inj = 'none'
        out.append({
            'public_port': pub_port,
            'target_host': t_host,
            'target_port': t_port,
            'inject_ip': inj,
        })
    return out


class RelayClientEngine:
    def __init__(self):
        self.cfg = {}
        self.c_cfg = {}
        self.rules = []
        self.max_packet_size = rc.MAX_PACKET_SIZE
        self.conn_sig = None

        self.loop_running = True
        self.connected = False
        self.enabled = False
        self.state = 'disabled'
        self.user_stopped = False
        self.stop_generation = 0
        self.reconnect_task = None
        self.heartbeat_task = None
        self.read_task = None
        self._connecting = False
        self.stream_tasks = {}
        self.stream_queues = {}
        self.active_streams = 0
        self._write_lock = asyncio.Lock()

        self._conn_seq = 0
        self.current_conn_id = 0
        self._conn_server_id = None
        self._conn_peer = ''
        self._conn_started_at = ''
        self._last_rx_at = ''
        self._last_tx_at = ''
        self._last_reconnect_status = ''
        self.last_error = ''
        self.ring_logs = collections.deque(maxlen=LOG_RING_MAX)
        self.last_cfg_mtime = 0.0
        self.last_cmd_seq = 0
        self.last_status_ts = 0.0

    def _add_log(self, msg):
        ts = datetime.datetime.now().strftime('%H:%M:%S')
        line = '[%s] %s' % (ts, msg)
        self.ring_logs.append(line)
        rc.log_line('relay_client', msg)

    def _next_conn_id(self, writer):
        self._conn_seq += 1
        cid = self._conn_seq
        self.current_conn_id = cid
        self._conn_server_id = None
        peername = writer.get_extra_info('peername') if writer else None
        self._conn_peer = '%s:%s' % (peername[0], peername[1]) if peername else ''
        self._conn_started_at = datetime.datetime.now().strftime('%H:%M:%S')
        self._last_rx_at = ''
        self._last_tx_at = ''
        return cid

    async def _cancel_conn_tasks(self):
        cur = asyncio.current_task()
        for attr in ('heartbeat_task', 'read_task', 'reconnect_task'):
            t = getattr(self, attr, None)
            if t and t is not cur:
                if not t.done():
                    t.cancel()
                setattr(self, attr, None)
        for t in list(self.stream_tasks.values()):
            if not t.done() and t is not cur:
                t.cancel()
        self.stream_tasks.clear()
        self.stream_queues.clear()
        self.active_streams = 0
        w = getattr(self, 'writer', None)
        r = getattr(self, 'reader', None)
        if w:
            try:
                w.close()
                await w.wait_closed()
            except Exception:
                pass
        self.writer = None
        self.reader = None

    def _rule_payload(self):
        return [{'public_port': r['public_port'], 'target_host': r['target_host'], 'target_port': r['target_port']}
                for r in self.rules]

    def _inject_mode_for_port(self, pub_port):
        for r in self.rules:
            if r['public_port'] == pub_port:
                return r.get('inject_ip', 'none')
        return 'none'

    async def _send_control(self, payload_bytes, conn_id=None, writer=None):
        if conn_id is not None and conn_id != self.current_conn_id:
            return False
        async with self._write_lock:
            if conn_id is not None and conn_id != self.current_conn_id:
                return False
            w = writer if writer is not None else getattr(self, 'writer', None)
            if not w or w is not getattr(self, 'writer', None) or w.is_closing():
                return False
            w.write(rc.encode_packet(0, payload_bytes))
            await w.drain()
            now_str = datetime.datetime.now().strftime('%H:%M:%S')
            self._last_tx_at = now_str
            return True

    async def _sync_rules(self, writer=None, conn_id=None):
        msg = {
            'action': 'sync',
            'proto_ver': 2,
            'rules': self._rule_payload(),
            'client_conn_id': conn_id,
        }
        await self._send_control(json.dumps(msg).encode('utf-8'), conn_id=conn_id, writer=writer)

    async def _apply_rules_diff(self, old_rules, new_rules):
        if not self.connected or not getattr(self, 'writer', None):
            return
        old_ports = {r['public_port']: r for r in old_rules}
        new_ports = {r['public_port']: r for r in new_rules}
        try:
            for p in sorted(set(old_ports) - set(new_ports)):
                await self._send_control(json.dumps({'action': 'remove', 'public_port': p}).encode('utf-8'))
                self._add_log('removed mapping rule remote port %d' % p)
            for p in sorted(set(new_ports) - set(old_ports)):
                r = new_ports[p]
                payload = {'public_port': r['public_port'], 'target_host': r['target_host'], 'target_port': r['target_port']}
                await self._send_control(json.dumps({'action': 'add', 'rule': payload}).encode('utf-8'))
                self._add_log('added mapping rule :%d -> %s:%d' % (r['public_port'], r['target_host'], r['target_port']))
        except Exception as e:
            self._add_log('rule live update error: %s' % e)

    async def connect_now(self):
        self.user_stopped = False
        self.stop_generation += 1
        self._last_reconnect_status = ''
        self.last_error = ''
        await self._cancel_conn_tasks()
        self.state = 'connecting'
        self._write_status(force=True)

    async def _try_connect_once(self):
        if self._connecting:
            return False
        self._connecting = True
        c = self.c_cfg
        host = str(c.get('server_host') or '').strip()
        try:
            port = int(c.get('server_port') or 8024)
        except (TypeError, ValueError):
            port = 8024
        client_id = str(c.get('client_id') or '').strip()
        token = str(c.get('token') or '').strip()
        if not host or not client_id or not token or not (1 <= port <= 65535):
            self.last_error = 'server_host, server_port, client_id and token are required'
            self.state = 'disconnected'
            self._connecting = False
            return False

        gen = self.stop_generation
        self.state = 'connecting' if self._last_reconnect_status != 'busy' else 'busy'
        self._add_log('connecting to %s:%d as %s' % (host, port, client_id))
        writer = None
        reader = None
        try:
            ssl_ctx = None
            if c.get('tls_enabled'):
                ssl_ctx = rc.build_client_ssl_context(
                    str(c.get('tls_ca_file') or '').strip(),
                    bool(c.get('tls_insecure_skip_verify', False)),
                )
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(host, port, ssl=ssl_ctx),
                    timeout=CONNECT_TIMEOUT,
                )
            except asyncio.TimeoutError:
                self._last_reconnect_status = 'error'
                self.last_error = 'TCP connect timeout to %s:%d (TCP handshake timed out - check server port listening, Windows Firewall, and cloud security group)' % (host, port)
                self.state = 'reconnecting'
                self._add_log('connect failed: ' + self.last_error)
                return False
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

            if self.user_stopped or gen != self.stop_generation or not self.enabled:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
                return False

            writer.write((client_id + '\n').encode('utf-8'))
            await writer.drain()
            writer.write((token + '\n').encode('utf-8'))
            await writer.drain()
            try:
                resp_raw = await asyncio.wait_for(reader.readline(), timeout=CONNECT_TIMEOUT)
            except asyncio.TimeoutError:
                self._last_reconnect_status = 'error'
                self.last_error = 'handshake timeout waiting for server reply from %s:%d (TCP connected, server did not respond within %ds)' % (host, port, CONNECT_TIMEOUT)
                self.state = 'reconnecting'
                self._add_log('connect failed: ' + self.last_error)
                if writer and not writer.is_closing():
                    writer.close()
                return False
            resp = resp_raw.decode('utf-8', errors='replace').strip() if resp_raw else ''

            if resp == 'BUSY':
                self._last_reconnect_status = 'busy'
                self.last_error = 'server reported BUSY (existing active session); backing off %ds' % BUSY_RETRY_INTERVAL
                self.state = 'busy'
                self._add_log(self.last_error)
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
                return False
            if resp == 'REACH_DENIED':
                self._last_reconnect_status = 'error'
                self.last_error = 'server rejected connection: control port reach_mode denied this IP (change server control reach_mode to LAN or Internet)'
                self.state = 'reconnecting'
                self._add_log(self.last_error)
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
                return False
            if resp == 'IP_DENIED':
                self._last_reconnect_status = 'error'
                self.last_error = 'server rejected connection: client IP blocked by server IP allowlist/blocklist'
                self.state = 'reconnecting'
                self._add_log(self.last_error)
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
                return False
            if resp == 'FW_DENIED':
                self._last_reconnect_status = 'error'
                self.last_error = 'server rejected connection: blocked by server global firewall'
                self.state = 'reconnecting'
                self._add_log(self.last_error)
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
                return False
            if resp == 'DENIED':
                self._last_reconnect_status = 'denied'
                self.last_error = 'authentication denied by server (check client_id / token or rate limit)'
                self.state = 'denied'
                self._add_log(self.last_error)
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
                return False
            if not resp:
                self._last_reconnect_status = 'error'
                self.last_error = 'server closed connection before replying (check server control reach_mode / IP policy / control port)'
                self.state = 'reconnecting'
                self._add_log(self.last_error)
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
                return False
            if resp != 'OK':
                self._last_reconnect_status = 'error'
                self.last_error = 'unexpected server response: %r' % (resp[:40],)
                self.state = 'reconnecting'
                self._add_log(self.last_error)
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
                return False

            cid = self._next_conn_id(writer)
            self.reader = reader
            self.writer = writer
            await self._sync_rules(writer=writer, conn_id=cid)
            self._last_reconnect_status = 'ok'
            self.last_error = ''
            self.connected = True
            self.state = 'connected'
            self._add_log('connected to %s:%d (conn_id=%d, rules=%d)' % (host, port, cid, len(self.rules)))
            self.heartbeat_task = asyncio.create_task(self._heartbeat(cid, writer))
            self.read_task = asyncio.create_task(self._read_loop(cid, reader))
            self._write_status(force=True)
            return True
        except asyncio.CancelledError:
            if writer and not writer.is_closing():
                writer.close()
            raise
        except Exception as e:
            self._last_reconnect_status = 'error'
            reason = str(e).strip() or type(e).__name__
            self.last_error = reason
            self.state = 'reconnecting'
            self._add_log('connect failed: %s' % reason)
            if writer and not writer.is_closing():
                try:
                    writer.close()
                except Exception:
                    pass
            return False
        finally:
            self._connecting = False

    def _schedule_reconnect(self):
        if self.reconnect_task and not self.reconnect_task.done():
            return
        if not self.enabled or self.user_stopped or self.state == 'denied':
            return
        self.reconnect_task = asyncio.create_task(self._reconnect_loop(self.stop_generation))

    async def _reconnect_loop(self, gen):
        try:
            while self.enabled and not self.user_stopped and not self.connected and gen == self.stop_generation:
                delay = BUSY_RETRY_INTERVAL if self._last_reconnect_status == 'busy' else RECONNECT_INTERVAL
                if self._last_reconnect_status != 'denied':
                    self.state = 'busy' if self._last_reconnect_status == 'busy' else 'reconnecting'
                for _ in range(delay):
                    if not self.enabled or self.user_stopped or gen != self.stop_generation:
                        return
                    await asyncio.sleep(1)
                if not self.enabled or self.user_stopped or gen != self.stop_generation:
                    return
                await self._cancel_conn_tasks()
                ok = await self._try_connect_once()
                if ok:
                    return
                if self._last_reconnect_status == 'denied':
                    return
        except asyncio.CancelledError:
            pass
        finally:
            if self.reconnect_task is asyncio.current_task():
                self.reconnect_task = None

    async def _heartbeat(self, conn_id, writer):
        try:
            while self.loop_running and self.connected and self.enabled and conn_id == self.current_conn_id:
                if getattr(self, 'writer', None) is not writer or writer.is_closing():
                    break
                await asyncio.sleep(HEARTBEAT_INTERVAL)
                if not self.connected or conn_id != self.current_conn_id or getattr(self, 'writer', None) is not writer:
                    break
                await self._send_control(b'', conn_id=conn_id, writer=writer)
        except asyncio.CancelledError:
            pass
        except Exception as e:
            if conn_id == self.current_conn_id:
                self._add_log('heartbeat error: %s' % e)
                self.connected = False
                self.last_error = 'heartbeat error: %s' % e
                await self._cancel_conn_tasks()
                self._schedule_reconnect()

    async def _read_loop(self, conn_id, reader):
        buf = b''
        try:
            while self.loop_running and conn_id == self.current_conn_id:
                data = await reader.read(65536)
                if conn_id != self.current_conn_id:
                    break
                if not data:
                    if self.connected:
                        self._add_log('server closed connection (EOF)')
                        self.connected = False
                        self.state = 'reconnecting'
                    break
                self._last_rx_at = datetime.datetime.now().strftime('%H:%M:%S')
                buf += data
                while True:
                    sid, pdata, rest = rc.decode_packet(buf, self.max_packet_size)
                    if sid is None:
                        break
                    buf = rest
                    if sid == 0:
                        if pdata:
                            try:
                                msg = json.loads(pdata.decode('utf-8'))
                                act = msg.get('action')
                                if act == 'hello':
                                    self._conn_server_id = msg.get('conn_id')
                                    self._add_log('server hello: conn_id=%s proto_ver=%s' % (
                                        self._conn_server_id, msg.get('proto_ver', 1)))
                                elif act == 'rule_added':
                                    self._add_log('server confirmed rule added: %s' % msg.get('public_port'))
                                elif act == 'rule_removed':
                                    self._add_log('server confirmed rule removed: %s' % msg.get('public_port'))
                            except Exception:
                                pass
                        continue
                    q = self.stream_queues.get(sid)
                    if q is None:
                        q = asyncio.Queue(maxsize=rc.STREAM_QUEUE_MAXSIZE)
                        self.stream_queues[sid] = q
                        t = asyncio.create_task(self._handle_stream(sid, q, conn_id))
                        self.stream_tasks[sid] = t
                    if pdata:
                        await q.put(pdata)
                    else:
                        await q.put(None)
        except asyncio.CancelledError:
            pass
        except Exception as e:
            if conn_id == self.current_conn_id:
                self._add_log('read error: %s' % e)
                self.last_error = str(e)
        finally:
            if conn_id == self.current_conn_id:
                was_conn = self.connected
                self.connected = False
                for t in list(self.stream_tasks.values()):
                    t.cancel()
                self.stream_tasks.clear()
                self.stream_queues.clear()
                self.active_streams = 0
                if getattr(self, 'writer', None):
                    try:
                        self.writer.close()
                        await self.writer.wait_closed()
                    except Exception:
                        pass
                self.writer = None
                self.reader = None
                if was_conn and self.enabled and not self.user_stopped and self.state != 'denied':
                    self.state = 'reconnecting'
                    self._schedule_reconnect()

    async def _handle_stream(self, sid, queue, conn_id):
        self.active_streams += 1
        try:
            addr_data = await queue.get()
            if not addr_data:
                return
            addr_line = addr_data.decode('utf-8', errors='replace').strip()
            parts = addr_line.split('\t')
            target_host, target_port = _parse_host_port(parts[0])
            if not target_host or not (1 <= target_port <= 65535):
                return
            visitor_ip = ''
            visitor_port = 0
            remote_pub_port = 0
            if len(parts) >= 2 and parts[1].strip():
                cand = policy.normalize_ip(parts[1])
                try:
                    __import__('ipaddress').ip_address(cand)
                    visitor_ip = cand
                    if len(parts) >= 3 and parts[2].strip().isdigit():
                        visitor_port = int(parts[2].strip())
                except Exception:
                    visitor_ip = ''
            if len(parts) >= 4 and parts[3].strip().isdigit():
                remote_pub_port = int(parts[3].strip())

            # Match inject_ip rule by exact remote public port when provided, else by target_host:target_port
            inject_mode = 'none'
            if remote_pub_port:
                inject_mode = self._inject_mode_for_port(remote_pub_port)
            else:
                for r in self.rules:
                    if r['target_host'] == target_host and r['target_port'] == target_port:
                        inject_mode = r.get('inject_ip', 'none')
                        break

            self._add_log('stream #%d -> %s:%d%s' % (
                sid, target_host, target_port, (' (visitor=%s)' % visitor_ip) if visitor_ip else ''))
            local_reader, local_writer = await asyncio.open_connection(target_host, target_port)
            try:
                if inject_mode == 'proxy_v2' and visitor_ip:
                    sock = local_writer.get_extra_info('sockname')
                    dst_ip = policy.normalize_ip(sock[0]) if sock else '127.0.0.1'
                    dst_port = int(sock[1]) if sock else target_port
                    hdr = rc.build_proxy_v2_header(visitor_ip, visitor_port, dst_ip, dst_port)
                    if hdr:
                        local_writer.write(hdr)
                        await local_writer.drain()

                http_first_pending = (inject_mode == 'http' and bool(visitor_ip))

                async def forward_to_local():
                    nonlocal http_first_pending
                    try:
                        while True:
                            chunk = await queue.get()
                            if chunk is None:
                                break
                            if http_first_pending:
                                http_first_pending = False
                                chunk = rc.inject_http_visitor_ip(chunk, visitor_ip)
                            local_writer.write(chunk)
                            await local_writer.drain()
                    except asyncio.CancelledError:
                        pass
                    except Exception:
                        pass
                    finally:
                        try:
                            local_writer.close()
                            await local_writer.wait_closed()
                        except Exception:
                            pass

                async def forward_to_server():
                    try:
                        while True:
                            chunk = await local_reader.read(65536)
                            if not chunk:
                                break
                            if conn_id != self.current_conn_id or not getattr(self, 'writer', None):
                                break
                            await self._send_stream(sid, chunk, conn_id)
                    except asyncio.CancelledError:
                        pass
                    except Exception:
                        pass
                    finally:
                        try:
                            if conn_id == self.current_conn_id and getattr(self, 'writer', None):
                                await self._send_stream(sid, b'', conn_id)
                        except Exception:
                            pass

                await asyncio.gather(forward_to_local(), forward_to_server())
            finally:
                try:
                    local_writer.close()
                except Exception:
                    pass
        except asyncio.CancelledError:
            pass
        except Exception as e:
            self._add_log('stream #%d error: %s' % (sid, e))
        finally:
            self.stream_queues.pop(sid, None)
            self.stream_tasks.pop(sid, None)
            self.active_streams = max(0, self.active_streams - 1)

    async def _send_stream(self, sid, payload, conn_id):
        if conn_id != self.current_conn_id:
            return
        async with self._write_lock:
            if conn_id != self.current_conn_id or not getattr(self, 'writer', None) or self.writer.is_closing():
                return
            self.writer.write(rc.encode_packet(sid, payload))
            await self.writer.drain()
            self._last_tx_at = datetime.datetime.now().strftime('%H:%M:%S')

    def _write_status(self, force=False):
        now = time.time()
        if not force and now - self.last_status_ts < 2.0:
            return
        self.last_status_ts = now
        peer = ''
        host = str(self.c_cfg.get('server_host') or '').strip()
        port = self.c_cfg.get('server_port') or 8024
        if host:
            peer = '%s:%s' % (host, port)
        rc.save_json_atomic(rc.RELAY_CLIENT_STATUS_PATH, {
            'ts': now,
            'running': bool(self.enabled),
            'enabled': bool(self.enabled),
            'state': self.state,
            'peer': peer,
            'client_id': str(self.c_cfg.get('client_id') or '').strip(),
            'conn_id': self.current_conn_id if self.connected else 0,
            'active_streams': self.active_streams,
            'last_rx': self._last_rx_at,
            'last_tx': self._last_tx_at,
            'last_error': self.last_error,
            'logs': list(self.ring_logs)[-25:],
        })

    async def _apply_config(self, cfg, force_reconnect=False):
        self.cfg = cfg or {}
        c_cfg = cfg.get('relay_client') if isinstance(cfg.get('relay_client'), dict) else {}
        self.c_cfg = c_cfg
        new_enabled = bool(c_cfg.get('enabled', False))
        new_rules = _normalize_rules(c_cfg.get('rules') or [])
        new_sig = _conn_signature(c_cfg)
        self.max_packet_size = rc.get_max_packet_size(c_cfg)

        old_rules = self.rules
        self.rules = new_rules

        if not new_enabled:
            if self.enabled or self.connected or self.state != 'disabled':
                self.enabled = False
                self.connected = False
                self.user_stopped = True
                self.stop_generation += 1
                await self._cancel_conn_tasks()
                self.state = 'disabled'
                self._add_log('relay client disabled')
                self._write_status(force=True)
            return

        sig_changed = (new_sig != self.conn_sig)
        was_enabled = self.enabled
        self.enabled = True

        if sig_changed or not was_enabled or force_reconnect:
            self.conn_sig = new_sig
            if sig_changed:
                self._last_reconnect_status = ''
            await self.connect_now()
        elif new_rules != old_rules:
            await self._apply_rules_diff(old_rules, new_rules)
            self._write_status(force=True)

    async def run_forever(self):
        cfg = rc.load_config()
        self.last_cfg_mtime = rc.config_mtime()
        self.last_cmd_seq = 0
        self.state = 'disabled'
        self._add_log('PortFleet relay_client started v2.0.0.0')
        await self._apply_config(cfg, force_reconnect=False)
        self._write_status(force=True)

        while self.loop_running:
            try:
                mtime = rc.config_mtime()
                cmd, new_seq = rc.consume_cmd('client', self.last_cmd_seq)
                if cmd:
                    self.last_cmd_seq = new_seq
                    act = (cmd.get('action') or '').strip().lower()
                    if act == 'reconnect':
                        await self._apply_config(rc.load_config(), force_reconnect=True)
                        self._write_status(force=True)
                    elif act == 'clear_logs':
                        self.ring_logs.clear()
                        self._write_status(force=True)
                elif mtime != self.last_cfg_mtime:
                    self.last_cfg_mtime = mtime
                    await self._apply_config(rc.load_config(), force_reconnect=False)
                    self._write_status(force=True)
                elif self.enabled and not self.connected and not self.user_stopped and not self._connecting and self.state != 'denied':
                    if not (self.reconnect_task and self.reconnect_task.done() is False):
                        ok = await self._try_connect_once()
                        if not ok and self.state != 'denied':
                            self._schedule_reconnect()
                        self._write_status(force=True)
                else:
                    self._write_status(force=False)
            except Exception as e:
                self._add_log('loop error: %s' % e)
            await asyncio.sleep(1.0)


def run_relay_client():
    try:
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
    except Exception:
        pass
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    engine = RelayClientEngine()
    try:
        loop.run_until_complete(engine.run_forever())
    except KeyboardInterrupt:
        pass
    except Exception as e:
        rc.log_line('relay_client', 'fatal error: %s' % e)
        sys.exit(1)
    finally:
        try:
            loop.close()
        except Exception:
            pass


if __name__ == '__main__':
    run_relay_client()

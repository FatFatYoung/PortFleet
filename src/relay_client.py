# -*- coding: utf-8 -*-
"""PortFleet relay_client.py - headless TCP port-mapping client.

Connection lifecycle, reconnect loop, heartbeat diagnostic ring, and bilingual
logging strictly aligned with the standard v1 mapping client design:
  - Initial connect timeout: 30s; reconnect timeout: 10s
  - Heartbeat: 15s empty ping + rx:PONG tracking in 16-entry diagnostic ring
  - Reconnect: 15s interval, 35s backoff on BUSY, stop on DENIED, single-flight loop
  - Real visitor IP injection (HTTP X-Real-Ip/XFF or HAProxy PROXY Protocol v2) when
    negotiated with a v2 relay server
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
import relay_i18n as i18n

HEARTBEAT_INTERVAL = 15
RECONNECT_INTERVAL = 15
BUSY_RETRY_INTERVAL = 35
CONNECT_TIMEOUT_INITIAL = 30
CONNECT_TIMEOUT_RECONNECT = 10
LOG_RING_MAX = 100


def _parse_host_port(addr_line):
    addr_line = (addr_line or '').strip()
    if not addr_line:
        return '', 0
    if addr_line.startswith('['):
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
    try:
        sport = int(c_cfg.get('server_port') or 8024)
    except (TypeError, ValueError):
        sport = 8024
    return (
        bool(c_cfg.get('enabled', False)),
        str(c_cfg.get('server_host') or '').strip(),
        sport,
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
        self.enabled = False
        self.running = False
        self.connected = False
        self.user_disconnected = False
        self.reconnecting = False
        self.state = 'disabled'
        self.stop_generation = 0

        self.reconnect_task = None
        self.heartbeat_task = None
        self.read_task = None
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
        self._hb_ring = collections.deque(maxlen=16)

        self.last_error = ''
        self.ring_logs = collections.deque(maxlen=LOG_RING_MAX)
        self.last_cfg_mtime = 0.0
        self.last_cmd_seq = 0
        self.last_status_ts = 0.0

    def _t(self, key, **kwargs):
        return i18n.tr(key, self.cfg, **kwargs)

    def _add_log(self, msg, flush_status=True):
        ts = datetime.datetime.now().strftime('%H:%M:%S')
        line = '[%s] %s' % (ts, msg)
        self.ring_logs.append(line)
        rc.log_line('relay_client', msg)
        if flush_status and (self.cfg or self.c_cfg):
            try:
                self._write_status(force=True)
            except Exception:
                pass

    def _record_client_visitor(self, ip, port=0, public_port=0, target='', inject_mode='', method='', host='', path=''):
        rc.log_relay_client_visitor({
            'action': 'allow',
            'ip': ip or 'unknown',
            'port': int(port or 0),
            'public_port': int(public_port or 0),
            'client_id': str(self.c_cfg.get('client_id') or '').strip(),
            'target': target or '',
            'inject_mode': inject_mode or '',
            'method': method or '',
            'host': host or '',
            'path': path or '',
        })

    def _next_conn_id(self, writer):
        self._conn_seq += 1
        conn_id = self._conn_seq
        self.current_conn_id = conn_id
        self._conn_server_id = None
        peername = writer.get_extra_info('peername') if writer else None
        self._conn_peer = '%s:%s' % (peername[0], peername[1]) if peername else ''
        now_str = datetime.datetime.now().strftime('%H:%M:%S')
        self._conn_started_at = now_str
        self._last_rx_at = now_str
        self._last_tx_at = now_str
        self._hb_ring.clear()
        return conn_id

    def _conn_tag(self, conn_id):
        if self._conn_server_id is not None:
            return '%s/srv:%s' % (conn_id, self._conn_server_id)
        return str(conn_id)

    def _record_hb(self, event, detail=''):
        ts = datetime.datetime.now().strftime('%H:%M:%S')
        item = '%s:%s' % (ts, event) if not detail else '%s:%s(%s)' % (ts, event, detail)
        self._hb_ring.append(item)

    def _hb_tail_str(self, n=6):
        if not self._hb_ring:
            return '-'
        return ','.join(list(self._hb_ring)[-n:])

    def _enable_keepalive(self, writer):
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

    async def _close_writer(self):
        w = getattr(self, 'writer', None)
        if w:
            try:
                w.close()
                await w.wait_closed()
            except Exception:
                pass
        self.writer = None
        self.reader = None

    async def _cancel_conn_tasks(self):
        """Cancel and await previous connection's read/heartbeat/stream tasks so old coroutines never touch a new connection."""
        cur = asyncio.current_task()
        tasks = []
        for attr in ('heartbeat_task', 'read_task'):
            t = getattr(self, attr, None)
            if t and not t.done() and t is not cur:
                t.cancel()
                tasks.append(t)
            if t is not cur:
                setattr(self, attr, None)
        for t in list(self.stream_tasks.values()):
            if t and not t.done() and t is not cur:
                t.cancel()
                tasks.append(t)
        self.stream_tasks.clear()
        self.stream_queues.clear()
        self.active_streams = 0
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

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
            if payload_bytes == b'':
                self._record_hb('tx:PING')
            return True

    async def _send_stream(self, sid, payload, conn_id):
        if conn_id != self.current_conn_id:
            return
        async with self._write_lock:
            if conn_id != self.current_conn_id or not getattr(self, 'writer', None) or self.writer.is_closing():
                return
            self.writer.write(rc.encode_packet(sid, payload))
            await self.writer.drain()
            self._last_tx_at = datetime.datetime.now().strftime('%H:%M:%S')

    async def _sync_rules(self, writer=None, conn_id=None):
        msg = {
            'action': 'sync',
            'proto_ver': 2,
            'rules': self._rule_payload(),
            'client_conn_id': conn_id,
        }
        await self._send_control(json.dumps(msg).encode('utf-8'), conn_id=conn_id, writer=writer)
        self._record_hb('tx:SYNC')
        for r in self.rules:
            self._add_log(self._t('log_sync_rule', port=r['public_port'], host=r['target_host'], target_port=r['target_port']))
        self._add_log(self._t('log_sync_done'))

    async def _apply_rules_diff(self, old_rules, new_rules):
        if not self.connected or not getattr(self, 'writer', None):
            return
        old_ports = {r['public_port']: r for r in old_rules}
        new_ports = {r['public_port']: r for r in new_rules}
        try:
            for p in sorted(set(old_ports) - set(new_ports)):
                await self._send_control(json.dumps({'action': 'remove', 'public_port': p}).encode('utf-8'))
                self._add_log(self._t('log_del_rule', port=p))
            for p in sorted(set(new_ports) - set(old_ports)):
                r = new_ports[p]
                payload = {'public_port': r['public_port'], 'target_host': r['target_host'], 'target_port': r['target_port']}
                await self._send_control(json.dumps({'action': 'add', 'rule': payload}).encode('utf-8'))
                self._add_log(self._t('log_add_rule', port=r['public_port'], host=r['target_host'], target_port=r['target_port']))
        except Exception as e:
            self._add_log(self._t('log_connect_error', error=str(e)))

    # ---------------- Connection & Reconnect lifecycle (aligned with v1 client) ----------------

    async def disconnect(self, log_user=True):
        self.user_disconnected = True
        self.running = False
        self.connected = False
        self.reconnecting = False
        self.stop_generation += 1
        cur = asyncio.current_task()
        if self.reconnect_task and not self.reconnect_task.done() and self.reconnect_task is not cur:
            self.reconnect_task.cancel()
            try:
                await self.reconnect_task
            except asyncio.CancelledError:
                pass
        self.reconnect_task = None
        await self._cancel_conn_tasks()
        await self._close_writer()
        if self.enabled:
            self.state = 'disconnected'
        else:
            self.state = 'disabled'
        if log_user:
            self._add_log(self._t('log_user_disconnect'))
        self._write_status(force=True)

    async def connect(self):
        host = str(self.c_cfg.get('server_host') or '').strip()
        try:
            port = int(self.c_cfg.get('server_port') or 8024)
        except (TypeError, ValueError):
            port = 8024
        client_id = str(self.c_cfg.get('client_id') or '').strip()
        token = str(self.c_cfg.get('token') or '').strip()
        if not host or not client_id or not token or not (1 <= port <= 65535):
            self.last_error = self._t('log_missing_cfg')
            self.state = 'disconnected'
            self._add_log(self.last_error)
            self._write_status(force=True)
            return False

        self.enabled = True
        self.running = True
        self.user_disconnected = False
        self.stop_generation += 1
        self.last_error = ''
        self._add_log(self._t('log_connect_server', host=host, port=port))
        await self._cancel_conn_tasks()
        await self._close_writer()
        self.state = 'connecting'
        self._write_status(force=True)

        writer = None
        reader = None
        try:
            ssl_ctx = None
            if self.c_cfg.get('tls_enabled'):
                ssl_ctx = rc.build_client_ssl_context(
                    str(self.c_cfg.get('tls_ca_file') or '').strip(),
                    bool(self.c_cfg.get('tls_insecure_skip_verify', False)),
                )
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port, ssl=ssl_ctx),
                timeout=CONNECT_TIMEOUT_INITIAL,
            )
            self._enable_keepalive(writer)

            if self.user_disconnected or not self.enabled:
                if writer and not writer.is_closing():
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

            resp_raw = await reader.readline()
            resp = resp_raw.decode('utf-8', errors='replace').strip() if resp_raw else ''

            if resp == 'DENIED':
                self._last_reconnect_status = 'denied'
                self.last_error = self._t('log_auth_denied')
                self.state = 'denied'
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
                self._add_log(self.last_error)
                self._write_status(force=True)
                return False
            if resp == 'REACH_DENIED':
                self._last_reconnect_status = 'error'
                self.last_error = self._t('log_auth_reach_denied')
                self.state = 'reconnecting'
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
                self._add_log(self.last_error)
                if not self.user_disconnected and self.enabled:
                    self._start_reconnect()
                self._write_status(force=True)
                return False
            if resp == 'IP_DENIED':
                self._last_reconnect_status = 'error'
                self.last_error = self._t('log_auth_ip_denied')
                self.state = 'reconnecting'
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
                self._add_log(self.last_error)
                if not self.user_disconnected and self.enabled:
                    self._start_reconnect()
                self._write_status(force=True)
                return False
            if resp == 'FW_DENIED':
                self._last_reconnect_status = 'error'
                self.last_error = self._t('log_auth_fw_denied')
                self.state = 'reconnecting'
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
                self._add_log(self.last_error)
                if not self.user_disconnected and self.enabled:
                    self._start_reconnect()
                self._write_status(force=True)
                return False
            if resp == 'BUSY':
                self._last_reconnect_status = 'busy'
                self.last_error = self._t('log_auth_busy')
                self.state = 'busy'
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
                self._add_log(self.last_error)
                if not self.user_disconnected and self.enabled:
                    self._start_reconnect()
                self._write_status(force=True)
                return False
            if resp != 'OK':
                self._last_reconnect_status = 'error'
                self.last_error = self._t('log_auth_unknown', resp=resp)
                self.state = 'reconnecting'
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
                self._add_log(self.last_error)
                if not self.user_disconnected and self.enabled:
                    self._start_reconnect()
                self._write_status(force=True)
                return False

            conn_id = self._next_conn_id(writer)
            self.reader = reader
            self.writer = writer
            self._last_reconnect_status = 'ok'
            self.last_error = ''
            self.connected = True
            self.reconnecting = False
            self.state = 'connected'
            self._add_log(self._t('log_auth_ok'))
            await self._sync_rules(writer=writer, conn_id=conn_id)
            self.heartbeat_task = asyncio.create_task(self._heartbeat(conn_id, writer))
            self.read_task = asyncio.create_task(self._read_loop(conn_id, reader))
            self._write_status(force=True)
            return True
        except asyncio.CancelledError:
            if writer and not writer.is_closing():
                writer.close()
            raise
        except Exception as e:
            self._last_reconnect_status = 'error'
            reason = str(e).strip() or ('TimeoutError (30s)' if isinstance(e, asyncio.TimeoutError) else type(e).__name__)
            self.last_error = self._t('log_connect_error', error=reason)
            self.state = 'reconnecting'
            self._add_log(self.last_error)
            if writer and not writer.is_closing():
                try:
                    writer.close()
                except Exception:
                    pass
            self.writer = None
            self.reader = None
            self.connected = False
            if not self.user_disconnected and self.enabled:
                self._start_reconnect()
            self._write_status(force=True)
            return False

    def _start_reconnect(self):
        """Start the single-flight reconnect loop if not already running."""
        if not self.reconnecting and self.running and not self.user_disconnected and self.enabled:
            self.reconnecting = True
            self.state = 'reconnecting' if self._last_reconnect_status != 'busy' else 'busy'
            if not (self.reconnect_task and not self.reconnect_task.done()):
                loop = asyncio.get_running_loop()
                self.reconnect_task = loop.create_task(self._reconnect_loop(self.stop_generation))

    async def _reconnect_loop(self, gen):
        try:
            while self.running and not self.user_disconnected and not self.connected and self.enabled and gen == self.stop_generation:
                delay = BUSY_RETRY_INTERVAL if self._last_reconnect_status == 'busy' else RECONNECT_INTERVAL
                self.state = 'busy' if self._last_reconnect_status == 'busy' else 'reconnecting'
                self._add_log(self._t('log_reconnect_wait', delay=delay))
                self._write_status(force=True)

                for _ in range(delay):
                    if not self.running or self.user_disconnected or not self.enabled or gen != self.stop_generation:
                        return
                    await asyncio.sleep(1)

                if not self.running or self.user_disconnected or not self.enabled or gen != self.stop_generation:
                    return

                self._add_log(self._t('log_reconnect_trying'))
                self._write_status(force=True)

                await self._cancel_conn_tasks()
                await self._close_writer()

                res = await self._try_reconnect(gen)
                if res:
                    conn_id, new_reader, new_writer = res
                    self._last_reconnect_status = 'ok'
                    self.last_error = ''
                    self._add_log(self._t('log_reconnect_ok'))
                    self.reconnecting = False
                    self.connected = True
                    self.state = 'connected'
                    self.heartbeat_task = asyncio.create_task(self._heartbeat(conn_id, new_writer))
                    self.read_task = asyncio.create_task(self._read_loop(conn_id, new_reader))
                    self._write_status(force=True)
                    return
                elif self._last_reconnect_status == 'denied':
                    break
                else:
                    self._add_log(self._t('log_reconnect_fail'))
                    self._write_status(force=True)
        except asyncio.CancelledError:
            self._add_log(self._t('log_reconnect_cancelled'))
        except Exception as e:
            self._add_log(self._t('log_reconnect_error', error=str(e)))
        finally:
            if self.reconnect_task is asyncio.current_task():
                self.reconnect_task = None
            self.reconnecting = False
            if self.user_disconnected or not self.enabled:
                self.state = 'disconnected' if self.enabled else 'disabled'
            elif self._last_reconnect_status == 'denied':
                self.state = 'denied'
            elif not self.connected:
                self.state = 'reconnecting'
            self._write_status(force=True)

    async def _try_reconnect(self, gen):
        writer = None
        reader = None
        host = str(self.c_cfg.get('server_host') or '').strip()
        try:
            port = int(self.c_cfg.get('server_port') or 8024)
        except (TypeError, ValueError):
            port = 8024
        client_id = str(self.c_cfg.get('client_id') or '').strip()
        token = str(self.c_cfg.get('token') or '').strip()
        try:
            ssl_ctx = None
            if self.c_cfg.get('tls_enabled'):
                ssl_ctx = rc.build_client_ssl_context(
                    str(self.c_cfg.get('tls_ca_file') or '').strip(),
                    bool(self.c_cfg.get('tls_insecure_skip_verify', False)),
                )
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port, ssl=ssl_ctx),
                timeout=CONNECT_TIMEOUT_RECONNECT,
            )
            self._enable_keepalive(writer)

            if self.user_disconnected or not self.enabled or gen != self.stop_generation:
                if writer and not writer.is_closing():
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except Exception:
                        pass
                return None

            writer.write((client_id + '\n').encode('utf-8'))
            await writer.drain()
            writer.write((token + '\n').encode('utf-8'))
            await writer.drain()

            resp_raw = await reader.readline()
            resp = resp_raw.decode('utf-8', errors='replace').strip() if resp_raw else ''

            if resp == 'BUSY':
                self._last_reconnect_status = 'busy'
                self.last_error = self._t('log_reconnect_busy', delay=BUSY_RETRY_INTERVAL)
                self._add_log(self.last_error)
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
                return None
            if resp == 'DENIED':
                self._last_reconnect_status = 'denied'
                self.last_error = self._t('log_reconnect_auth_denied')
                self.state = 'denied'
                self._add_log(self.last_error)
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
                return None
            if resp == 'REACH_DENIED':
                self._last_reconnect_status = 'error'
                self.last_error = self._t('log_reconnect_reach_denied')
                self._add_log(self.last_error)
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
                return None
            if resp == 'IP_DENIED':
                self._last_reconnect_status = 'error'
                self.last_error = self._t('log_reconnect_ip_denied')
                self._add_log(self.last_error)
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
                return None
            if resp == 'FW_DENIED':
                self._last_reconnect_status = 'error'
                self.last_error = self._t('log_reconnect_fw_denied')
                self._add_log(self.last_error)
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
                return None
            if resp != 'OK':
                self._last_reconnect_status = 'error'
                self.last_error = self._t('log_reconnect_auth_unknown', resp=resp)
                self._add_log(self.last_error)
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
                return None

            conn_id = self._next_conn_id(writer)
            self.reader = reader
            self.writer = writer
            self.last_error = ''
            await self._sync_rules(writer=writer, conn_id=conn_id)
            return (conn_id, reader, writer)
        except asyncio.TimeoutError:
            self._last_reconnect_status = 'error'
            self.last_error = self._t('log_reconnect_timeout')
            self._add_log(self.last_error)
            if writer and not writer.is_closing():
                writer.close()
            return None
        except asyncio.CancelledError:
            self._add_log(self._t('log_reconnect_cancel'))
            if writer and not writer.is_closing():
                writer.close()
            raise
        except Exception as e:
            self._last_reconnect_status = 'error'
            reason = str(e).strip() or type(e).__name__
            self.last_error = self._t('log_reconnect_failed2', error=reason)
            self._add_log(self.last_error)
            if writer and not writer.is_closing():
                try:
                    writer.close()
                except Exception:
                    pass
            self.writer = None
            self.reader = None
            self.connected = False
            return None

    # ---------------- Heartbeat & Read Loop (aligned with v1 client) ----------------

    async def _heartbeat(self, conn_id, writer):
        try:
            while (
                self.running
                and self.connected
                and self.enabled
                and conn_id == self.current_conn_id
                and getattr(self, 'writer', None) is writer
                and not writer.is_closing()
            ):
                await asyncio.sleep(HEARTBEAT_INTERVAL)
                if (
                    not self.running
                    or not self.connected
                    or conn_id != self.current_conn_id
                    or getattr(self, 'writer', None) is not writer
                ):
                    break
                await self._send_control(b'', conn_id=conn_id, writer=writer)
        except asyncio.CancelledError:
            pass
        except (ConnectionResetError, BrokenPipeError, OSError) as e:
            if conn_id != self.current_conn_id:
                return
            errno_val = getattr(e, 'errno', None)
            reason = 'HB_TX_FAIL(errno=%s)' % errno_val if errno_val else 'HB_TX_FAIL(%s)' % type(e).__name__
            self._record_hb('tx:ERR', str(errno_val or type(e).__name__))
            self._add_log(self._t(
                'log_heartbeat_fail_detail',
                reason=reason,
                conn_id=self._conn_tag(conn_id),
                last_rx=self._last_rx_at or '-',
                last_tx=self._last_tx_at or '-',
                peer=self._conn_peer or '-',
                hb_recent=self._hb_tail_str(),
            ))
            self.connected = False
            if not self.user_disconnected and self.enabled:
                self._add_log(self._t('log_auto_reconnect'))
                self._start_reconnect()
            self._write_status(force=True)
        except Exception as e:
            if conn_id != self.current_conn_id:
                return
            self._record_hb('ERR', type(e).__name__)
            self._add_log(self._t('log_heartbeat_error', error=str(e)))
            self.connected = False
            if not self.user_disconnected and self.enabled:
                self._add_log(self._t('log_auto_reconnect'))
                self._start_reconnect()
            self._write_status(force=True)

    async def _read_loop(self, conn_id, reader):
        buf = b''
        try:
            while self.running and conn_id == self.current_conn_id:
                data = await reader.read(65536)
                if conn_id != self.current_conn_id:
                    break
                if not data:
                    self._record_hb('rx:FIN')
                    if self.connected:
                        self._add_log(self._t(
                            'log_server_disconnected',
                            reason='FIN(EOF)',
                            conn_id=self._conn_tag(conn_id),
                            last_rx=self._last_rx_at or '-',
                            last_tx=self._last_tx_at or '-',
                            peer=self._conn_peer or '-',
                            hb_recent=self._hb_tail_str(),
                        ))
                        self.connected = False
                        if not self.user_disconnected and self.enabled:
                            self._add_log(self._t('log_auto_reconnect'))
                            self._start_reconnect()
                    break
                now_str = datetime.datetime.now().strftime('%H:%M:%S')
                self._last_rx_at = now_str
                buf += data
                while True:
                    sid, pdata, rest = rc.decode_packet(buf, self.max_packet_size)
                    if sid is None:
                        break
                    buf = rest
                    if sid == 0:
                        if not pdata:
                            self._record_hb('rx:PONG')
                            continue
                        try:
                            msg = json.loads(pdata.decode('utf-8'))
                            act = msg.get('action')
                            if act == 'hello':
                                self._conn_server_id = msg.get('conn_id')
                                self._record_hb('rx:HELLO', str(self._conn_server_id))
                                self._write_status(force=True)
                            elif act == 'pong':
                                self._record_hb('rx:PONG')
                                self._write_status(force=True)
                            elif act == 'rule_added':
                                self._add_log(self._t('log_rule_confirmed', msg='port %s' % msg.get('public_port')))
                            elif act == 'rule_removed':
                                self._add_log(self._t('log_rule_confirmed', msg='removed port %s' % msg.get('public_port')))
                            elif act == 'rule_denied':
                                self._add_log(self._t('log_rule_denied', msg=str(msg.get('msg') or '')))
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
        except (ConnectionResetError, BrokenPipeError, OSError) as e:
            if conn_id != self.current_conn_id:
                return
            errno_val = getattr(e, 'errno', None)
            reason = ('RST(errno=%s)' % errno_val) if (isinstance(e, ConnectionResetError) and errno_val) else ('%s(errno=%s)' % (type(e).__name__, errno_val) if errno_val else type(e).__name__)
            self._record_hb('rx:RST', str(errno_val or type(e).__name__))
            if self.connected:
                self._add_log(self._t(
                    'log_server_disconnected',
                    reason=reason,
                    conn_id=self._conn_tag(conn_id),
                    last_rx=self._last_rx_at or '-',
                    last_tx=self._last_tx_at or '-',
                    peer=self._conn_peer or '-',
                    hb_recent=self._hb_tail_str(),
                ))
                self.connected = False
                if not self.user_disconnected and self.enabled:
                    self._add_log(self._t('log_auto_reconnect'))
                    self._start_reconnect()
        except asyncio.CancelledError:
            pass
        except Exception as e:
            if conn_id != self.current_conn_id:
                return
            if self.connected:
                self._add_log(self._t('log_read_error', error=str(e)))
                self.connected = False
                if not self.user_disconnected and self.enabled:
                    self._add_log(self._t('log_auto_reconnect'))
                    self._start_reconnect()
        finally:
            if conn_id == self.current_conn_id:
                for t in list(self.stream_tasks.values()):
                    t.cancel()
                self.stream_tasks.clear()
                self.stream_queues.clear()
                self.active_streams = 0
                await self._close_writer()
                self._add_log(self._t('log_cleanup'))
                self.connected = False
                self._write_status(force=True)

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

            target_str = '%s:%d' % (target_host, target_port)
            visitor_str = ''
            if visitor_ip:
                visitor_str = '%s:%d' % (visitor_ip, visitor_port) if visitor_port else visitor_ip
                if remote_pub_port:
                    self._add_log(self._t(
                        'log_stream_open_visitor',
                        stream_id=sid, visitor=visitor_str, pub_port=remote_pub_port, addr=target_str,
                    ))
                else:
                    self._add_log(self._t(
                        'log_stream_open_visitor_noport',
                        stream_id=sid, visitor=visitor_str, addr=target_str,
                    ))
            else:
                self._add_log(self._t('log_stream_open', stream_id=sid, addr=target_str))

            inject_mode = 'none'
            if remote_pub_port:
                inject_mode = self._inject_mode_for_port(remote_pub_port)
            else:
                for r in self.rules:
                    if r['target_host'] == target_host and r['target_port'] == target_port:
                        inject_mode = r.get('inject_ip', 'none')
                        break

            def _log_http_entry(ent, ent_ip=''):
                v_disp = ent_ip or visitor_str or visitor_ip
                if not v_disp:
                    return
                req_s = '%s %s%s' % (ent.get('method', ''), ent.get('host', ''), ent.get('path', ''))
                if remote_pub_port:
                    self._add_log(self._t(
                        'log_stream_http_request',
                        stream_id=sid, visitor=v_disp, pub_port=remote_pub_port, req=req_s,
                    ))
                else:
                    self._add_log(self._t(
                        'log_stream_http_request_noport',
                        stream_id=sid, visitor=v_disp, req=req_s,
                    ))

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
                        self._record_client_visitor(
                            ip=visitor_ip, port=visitor_port, public_port=remote_pub_port,
                            target=target_str, inject_mode='proxy_v2',
                        )

                http_first_pending = (inject_mode == 'http' and bool(visitor_ip))
                http_inj_parser = (
                    rc.HttpRequestStreamParser(peer_ip=visitor_ip, trusted_proxies='', trusted=False)
                    if (inject_mode == 'http' and bool(visitor_ip)) else None
                )
                none_http_parser = (
                    rc.HttpRequestStreamParser(peer_ip=visitor_ip or 'unknown', trusted_proxies='', trusted=False)
                    if (inject_mode == 'none') else None
                )
                none_first_chunk = True

                async def forward_to_local():
                    nonlocal http_first_pending, none_first_chunk
                    try:
                        while True:
                            chunk = await queue.get()
                            if chunk is None:
                                break
                            if http_inj_parser is not None:
                                entries = http_inj_parser.feed(chunk)
                                if http_first_pending:
                                    http_first_pending = False
                                    chunk = rc.inject_http_visitor_ip(chunk, visitor_ip)
                                local_writer.write(chunk)
                                await local_writer.drain()
                                for ent in entries:
                                    _log_http_entry(ent, ent.get('client_ip') or visitor_str)
                                    self._record_client_visitor(
                                        ip=ent.get('client_ip') or visitor_ip,
                                        port=visitor_port,
                                        public_port=remote_pub_port,
                                        target=target_str,
                                        inject_mode='http',
                                        method=ent.get('method', ''),
                                        host=ent.get('host', ''),
                                        path=ent.get('path', ''),
                                    )
                            else:
                                if none_http_parser is not None:
                                    entries = none_http_parser.feed(chunk)
                                    local_writer.write(chunk)
                                    await local_writer.drain()
                                    if entries:
                                        for ent in entries:
                                            _log_http_entry(ent, ent.get('client_ip') or visitor_str)
                                            self._record_client_visitor(
                                                ip=visitor_ip or 'unknown',
                                                port=visitor_port,
                                                public_port=remote_pub_port,
                                                target=target_str,
                                                inject_mode='none',
                                                method=ent.get('method', ''),
                                                host=ent.get('host', ''),
                                                path=ent.get('path', ''),
                                            )
                                    elif none_first_chunk and not (none_http_parser.enabled and none_http_parser._buf):
                                        # Non-HTTP TCP connection (SSH/RDP/MySQL/etc.): count once on open
                                        self._record_client_visitor(
                                            ip=visitor_ip or 'unknown',
                                            port=visitor_port,
                                            public_port=remote_pub_port,
                                            target=target_str,
                                            inject_mode='none',
                                        )
                                    none_first_chunk = False
                                else:
                                    if none_first_chunk:
                                        none_first_chunk = False
                                        if visitor_ip:
                                            hm, hh, hp = rc.parse_http_request_info(chunk)
                                            if hm:
                                                _log_http_entry({'method': hm, 'host': hh, 'path': hp}, visitor_str)
                                    local_writer.write(chunk)
                                    await local_writer.drain()
                    except asyncio.CancelledError:
                        pass
                    except Exception as e:
                        self._add_log(self._t('log_stream_error', stream_id=sid, error=str(e)))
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
                    except (ConnectionResetError, BrokenPipeError):
                        self._add_log(self._t('log_stream_error', stream_id=sid, error='Connection reset'))
                    except Exception as e:
                        self._add_log(self._t('log_stream_error', stream_id=sid, error=str(e)))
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
            self._add_log(self._t('log_stream_error', stream_id=sid, error=str(e)))
        finally:
            self.stream_queues.pop(sid, None)
            self.stream_tasks.pop(sid, None)
            self.active_streams = max(0, self.active_streams - 1)
            self._add_log(self._t('log_stream_close', stream_id=sid))

    # ---------------- Status & Config Watch Loop ----------------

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
        state = self.state
        if not self.enabled:
            state = 'disabled'
        elif self.connected:
            state = 'connected'
        elif self.reconnecting:
            state = 'busy' if self._last_reconnect_status == 'busy' else 'reconnecting'
        rc.save_json_atomic(rc.RELAY_CLIENT_STATUS_PATH, {
            'ts': now,
            'running': bool(self.running),
            'enabled': bool(self.enabled),
            'state': state,
            'peer': peer,
            'client_id': str(self.c_cfg.get('client_id') or '').strip(),
            'conn_id': self.current_conn_id if self.connected else 0,
            'server_conn_id': self._conn_server_id if self.connected else None,
            'active_streams': self.active_streams,
            'last_rx': self._last_rx_at,
            'last_tx': self._last_tx_at,
            'hb_recent': self._hb_tail_str(),
            'last_error': self.last_error,
            'logs': list(self.ring_logs)[-40:],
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
            if self.enabled or self.connected or self.reconnecting or self.state != 'disabled':
                self.enabled = False
                await self.disconnect(log_user=False)
                self._add_log(self._t('log_client_disabled'))
                self.state = 'disabled'
                self._write_status(force=True)
            return

        sig_changed = (new_sig != self.conn_sig)
        was_enabled = self.enabled
        self.enabled = True
        self.running = True

        if sig_changed or not was_enabled or force_reconnect:
            self.conn_sig = new_sig
            if sig_changed or force_reconnect:
                self._last_reconnect_status = ''
            await self.disconnect(log_user=False)
            await self.connect()
        elif new_rules != old_rules:
            await self._apply_rules_diff(old_rules, new_rules)
            self._write_status(force=True)

    async def run_forever(self):
        cfg = rc.load_config()
        self.last_cfg_mtime = rc.config_mtime()
        self.last_cmd_seq = 0
        self.state = 'disabled'
        self._add_log(self._t('log_program_start'))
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
                        # Clear only in-memory display ring; never delete local archived log files on disk.
                        self.ring_logs.clear()
                        self._write_status(force=True)
                elif mtime != self.last_cfg_mtime:
                    self.last_cfg_mtime = mtime
                    await self._apply_config(rc.load_config(), force_reconnect=False)
                    self._write_status(force=True)
                else:
                    self._write_status(force=False)
            except Exception as e:
                self._add_log(self._t('log_read_error', error=str(e)))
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

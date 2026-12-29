# -*- coding: utf-8 -*-
"""End-to-end regression test:
1) relay_client logs real visitor IP & HTTP requests on connection log.
2) relay_client archives records to logs/relay-client-visitors-YYYY-MM-DD.log across all mapping rules
   (with inject_mode = 'none' | 'http' | 'proxy_v2').
3) /api/admin/relay-client-traffic:
   - Hits (访问量): counts ALL mapping rules (including 'none', HTTP per-request & non-HTTP TCP per-connection).
   - UV (在线访客): counts ONLY mapping rules with Visitor IP Injection enabled ('http' or 'proxy_v2').
4) admin.html places rm_uv & rm_hits charts inside subview-client below rm-logs with accurate bilingual hints.
"""
import asyncio
import datetime
import importlib
import json
import os
import shutil
import sys
import tempfile
import time

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(BASE, 'src')
if SRC not in sys.path:
    sys.path.insert(0, SRC)


async def _run_stream_checks(rc, relay_client, tmp):
    received = []

    async def target_handler(reader, writer):
        try:
            data = await asyncio.wait_for(reader.read(8192), timeout=2.0)
            received.append(data)
            writer.write(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK')
            await writer.drain()
        except Exception:
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    srv = await asyncio.start_server(target_handler, '127.0.0.1', 0)
    target_port = srv.sockets[0].getsockname()[1]

    engine = relay_client.RelayClientEngine()
    engine.cfg = {'ui_lang': 'zh'}
    engine.c_cfg = {'client_id': 'pc1'}
    engine.rules = [
        {'public_port': 20000, 'target_host': '127.0.0.1', 'target_port': target_port, 'inject_ip': 'http'},
        {'public_port': 20001, 'target_host': '127.0.0.1', 'target_port': target_port, 'inject_ip': 'none'},
        {'public_port': 20002, 'target_host': '127.0.0.1', 'target_port': target_port, 'inject_ip': 'proxy_v2'},
    ]

    async def feed_stream(sid, header_line, payload):
        q = asyncio.Queue()
        await q.put(header_line)
        if payload:
            await q.put(payload)
        await q.put(None)
        await asyncio.wait_for(engine._handle_stream(sid, q, conn_id=1), timeout=3.0)

    http_req = (
        b'GET /demo?a=1 HTTP/1.1\r\n'
        b'Host: app.local\r\n'
        b'X-Real-Ip: 6.6.6.6\r\n'
        b'X-Forwarded-For: 6.6.6.6\r\n\r\n'
    )
    # Stream A: inject_ip='http' (HTTP request -> counts in both Hits & UV)
    await feed_stream(1, ('127.0.0.1:%d\t223.73.24.90\t54321\t20000' % target_port).encode('utf-8'), http_req)
    # Stream B: inject_ip='none' (HTTP request -> counts in Hits, NOT in UV)
    await feed_stream(2, ('127.0.0.1:%d\t223.73.24.99\t54322\t20001' % target_port).encode('utf-8'), http_req)
    # Stream C: inject_ip='proxy_v2' (TCP payload -> counts in both Hits & UV)
    await feed_stream(3, ('127.0.0.1:%d\t223.73.24.91\t54323\t20002' % target_port).encode('utf-8'), b'PING')
    # Stream D: inject_ip='none' (non-HTTP TCP, e.g. SSH banner -> counts in Hits, NOT in UV)
    await feed_stream(4, ('127.0.0.1:%d\t223.73.24.98\t54324\t20001' % target_port).encode('utf-8'), b'SSH-2.0-OpenSSH_8.9\r\n')

    srv.close()
    await srv.wait_closed()
    return engine, received


def main():
    tmp = tempfile.mkdtemp(prefix='pf_rc_vis_')
    os.environ['PF_APP_DIR'] = tmp
    try:
        cfg = {
            'version': '2.0.0.1',
            'admin_mode': 'local',
            'admin_port': 28765,
            'session_hours': 4,
            'admin_session_hours': 12,
            'cookie_name': 'pf_test_tok',
            'auth_rotate_minutes': 30,
            'ui_lang': 'zh',
            'gateway_ports': [],
            'firewall': {'mode': 'off'},
            'relay_server': {'enabled': True, 'control_port': 8024, 'reach_mode': 'internet', 'default_port_reach_mode': 'internet', 'port_policies': {}},
            'relay_client': {'enabled': True, 'rules': []},
        }
        os.makedirs(os.path.join(tmp, 'src', 'pages'), exist_ok=True)
        with open(os.path.join(tmp, 'src', 'config.json'), 'w', encoding='utf-8') as f:
            json.dump(cfg, f)
        for fn in os.listdir(os.path.join(SRC, 'pages')):
            shutil.copy2(os.path.join(SRC, 'pages', fn), os.path.join(tmp, 'src', 'pages', fn))
        os.makedirs(os.path.join(tmp, 'logs'), exist_ok=True)

        import relay_common as rc
        importlib.reload(rc)
        import relay_client
        importlib.reload(relay_client)
        import admin
        importlib.reload(admin)
        admin.init_db()

        engine, received = asyncio.run(_run_stream_checks(rc, relay_client, tmp))

        assert len(received) == 4, len(received)
        assert b'X-Real-Ip: 223.73.24.90' in received[0] and b'X-Forwarded-For: 223.73.24.90' in received[0], received[0]
        assert b'6.6.6.6' not in received[0], received[0]
        assert b'6.6.6.6' in received[1], received[1]
        assert received[2].startswith(rc.PROXY_V2_SIG), received[2]
        assert received[3] == b'SSH-2.0-OpenSSH_8.9\r\n', received[3]
        print('PASS Injection & passthrough wire verification')

        joined_logs = '\n'.join(engine.ring_logs)
        assert '223.73.24.90:54321' in joined_logs and 'GET app.local/demo?a=1' in joined_logs, joined_logs
        assert '223.73.24.99:54322' in joined_logs and '223.73.24.98:54324' in joined_logs, joined_logs
        print('PASS Client connection log shows real visitor IP and HTTP requests')

        today = time.strftime('%Y-%m-%d')
        vis_log_path = rc.relay_client_visitor_log_path(today)
        vis_rows = [json.loads(ln) for ln in open(vis_log_path, 'r', encoding='utf-8') if ln.strip()]
        assert len(vis_rows) == 4, vis_rows
        modes = [r['inject_mode'] for r in vis_rows]
        assert modes == ['http', 'none', 'proxy_v2', 'none'], modes
        assert vis_rows[1]['method'] == 'GET' and vis_rows[3]['method'] == '', vis_rows
        print('PASS Client archive log records all rules (none/http/proxy_v2) with inject_mode tag')

        # Add decoy deny row + server relay-visitors log -> must NOT pollute relay-client-traffic
        with open(vis_log_path, 'a', encoding='utf-8') as f:
            f.write(json.dumps({'ts': today + ' 12:01:00', 'action': 'deny', 'ip': '8.8.8.8', 'inject_mode': 'http'}) + '\n')
        with open(rc.relay_visitor_log_path(today), 'w', encoding='utf-8') as f:
            f.write(json.dumps({'ts': today + ' 12:02:00', 'action': 'allow', 'ip': '7.7.7.7', 'public_port': 20000}) + '\n')

        conn = admin.sqlite3.connect(admin.DB_PATH)
        conn.execute('UPDATE users SET password_hash=?, must_change_password=0 WHERE username=?',
                     (admin.hash_password('TestPass123!'), 'admin'))
        conn.commit()
        conn.close()
        client = admin.app.test_client()

        assert client.get('/api/admin/relay-client-traffic?start=2026-12-28&end=2026-12-28').status_code == 401
        client.post('/api/admin/login', json={'username': 'admin', 'password': 'TestPass123!'})
        assert client.get('/api/admin/relay-client-traffic?start=bad&end=2026-12-28').status_code == 400

        # Hourly aggregation: Hits=4 (all 4 allow streams incl. none), UV=2 (only http & proxy_v2)
        r_hr = client.get('/api/admin/relay-client-traffic?start=%s&end=%s' % (today, today)).get_json()
        assert r_hr['ok'] is True and r_hr['granularity'] == 'hour', r_hr
        assert sum(r_hr['hits']) == 4 and sum(r_hr['uv']) == 2, (sum(r_hr['hits']), sum(r_hr['uv']), r_hr)
        print('PASS /api/admin/relay-client-traffic hourly (Hits=4 all rules, UV=2 injected-only)')

        # Daily aggregation
        yday = (datetime.date.fromisoformat(today) - datetime.timedelta(days=1)).isoformat()
        r_day = client.get('/api/admin/relay-client-traffic?start=%s&end=%s' % (yday, today)).get_json()
        assert r_day['ok'] is True and r_day['granularity'] == 'day', r_day
        assert r_day['days'] == [yday, today] and r_day['hits'] == [0, 4] and r_day['uv'] == [0, 2], r_day
        print('PASS /api/admin/relay-client-traffic daily (Hits=4, UV=2)')

        html = open(os.path.join(SRC, 'pages', 'admin.html'), 'r', encoding='utf-8').read()
        srv_html = html[html.index('id="subview-server"'):html.index('id="subview-client"')]
        cli_html = html[html.index('id="subview-client"'):html.index('id="rc-add-mask"')]
        assert 'id="rm_uv-chart"' not in srv_html and 'id="rm_hits-chart"' not in srv_html
        rm_log_idx = cli_html.index('id="rm-logs"')
        rm_uv_idx = cli_html.index('id="rm_uv-chart"')
        rm_hits_idx = cli_html.index('id="rm_hits-chart"')
        assert rm_log_idx < rm_uv_idx < rm_hits_idx
        assert 'hint_rm_chart_only_injected' in cli_html and 'hint_rm_chart_all_rules' in cli_html
        for p in ('rm_uv', 'rm_hits'):
            for suf in ('pr-today', 'pr-yesterday', 'pr-7', 'pr-30', 'pr-90', 'trig', 'range', 'pop', 'm1', 'm2', 'g1', 'g2', 's1', 's2', 'chart'):
                assert ('id="%s-%s"' % (p, suf)) in cli_html, 'missing DOM id: %s-%s' % (p, suf)
        assert "'/api/admin/relay-client-traffic'" in html
        print('PASS DOM & bilingual hints check')
        print('ALL PASS')
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == '__main__':
    main()

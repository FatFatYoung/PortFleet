# -*- coding: utf-8 -*-
"""End-to-end regression test:
1) relay_client separates runtime logs (logs/relay-client-YYYY-MM-DD.log) from visitor logs
   (logs/relay-client-visitors-YYYY-MM-DD.log).
2) /api/admin/relay-client-visitors & /clear serve isolated daily visitor records.
3) /api/admin/relay-client-traffic:
   - Hits (访问量): counts ALL mapping rules (including 'none', HTTP per-request & non-HTTP TCP per-connection).
   - UV (在线访客): counts ONLY mapping rules with Visitor IP Injection enabled ('http' or 'proxy_v2').
4) admin.html splits Mapping Client log panel into Runtime Log & Visitor Log subtabs below rm_uv & rm_hits charts.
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
    engine._add_log('runtime boot check')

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
    await feed_stream(1, ('127.0.0.1:%d\t198.51.100.10\t54321\t20000' % target_port).encode('utf-8'), http_req)
    await feed_stream(2, ('127.0.0.1:%d\t198.51.100.99\t54322\t20001' % target_port).encode('utf-8'), http_req)
    await feed_stream(3, ('127.0.0.1:%d\t198.51.100.11\t54323\t20002' % target_port).encode('utf-8'), b'PING')
    await feed_stream(4, ('127.0.0.1:%d\t198.51.100.98\t54324\t20001' % target_port).encode('utf-8'), b'SSH-2.0-OpenSSH_8.9\r\n')

    srv.close()
    await srv.wait_closed()
    return engine, received


def main():
    tmp = tempfile.mkdtemp(prefix='pf_rc_vis_')
    os.environ['PF_APP_DIR'] = tmp
    try:
        cfg = {
            'version': '2.0.0.2',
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
        assert b'X-Real-Ip: 198.51.100.10' in received[0] and b'X-Forwarded-For: 198.51.100.10' in received[0], received[0]
        assert b'6.6.6.6' not in received[0], received[0]
        assert b'6.6.6.6' in received[1], received[1]
        assert received[2].startswith(rc.PROXY_V2_SIG), received[2]
        assert received[3] == b'SSH-2.0-OpenSSH_8.9\r\n', received[3]
        print('PASS Injection & passthrough wire verification')

        # Verify runtime log does NOT contain per-visitor IP/request spam
        joined_runtime = '\n'.join(engine.ring_logs)
        assert 'runtime boot check' in joined_runtime, joined_runtime
        assert '198.51.100.10' not in joined_runtime and 'GET app.local' not in joined_runtime, joined_runtime
        print('PASS Runtime log cleanly separated from visitor traffic')

        today = time.strftime('%Y-%m-%d')
        vis_log_path = rc.relay_client_visitor_log_path(today)
        vis_rows = [json.loads(ln) for ln in open(vis_log_path, 'r', encoding='utf-8') if ln.strip()]
        assert len(vis_rows) == 4, vis_rows
        modes = [r['inject_mode'] for r in vis_rows]
        assert modes == ['http', 'none', 'proxy_v2', 'none'], modes
        assert vis_rows[0]['ip'] == '198.51.100.10' and vis_rows[0]['method'] == 'GET' and vis_rows[0]['path'] == '/demo?a=1', vis_rows[0]
        assert vis_rows[1]['ip'] == '198.51.100.99' and vis_rows[1]['method'] == 'GET', vis_rows[1]
        assert vis_rows[2]['ip'] == '198.51.100.11' and vis_rows[2]['inject_mode'] == 'proxy_v2', vis_rows[2]
        assert vis_rows[3]['ip'] == '198.51.100.98' and vis_rows[3]['method'] == '' and vis_rows[3]['inject_mode'] == 'none', vis_rows[3]
        print('PASS Visitor log contains full visitor details across all mapping rules')

        # Add decoy deny row + server relay-visitors log -> must NOT pollute client endpoints
        with open(vis_log_path, 'a', encoding='utf-8') as f:
            f.write(json.dumps({'ts': today + ' 12:01:00', 'action': 'deny', 'ip': '203.0.113.8', 'inject_mode': 'http'}) + '\n')
        with open(rc.relay_visitor_log_path(today), 'w', encoding='utf-8') as f:
            f.write(json.dumps({'ts': today + ' 12:02:00', 'action': 'allow', 'ip': '203.0.113.7', 'public_port': 20000}) + '\n')

        conn = admin.sqlite3.connect(admin.DB_PATH)
        conn.execute('UPDATE users SET password_hash=?, must_change_password=0 WHERE username=?',
                     (admin.hash_password('TestPass123!'), 'admin'))
        conn.commit()
        conn.close()
        client = admin.app.test_client()

        assert client.get('/api/admin/relay-client-visitors?start=bad&date=2026-12-28').status_code in (401, 400)
        assert client.get('/api/admin/relay-client-traffic?start=2026-12-28&end=2026-12-28').status_code == 401
        client.post('/api/admin/login', json={'username': 'admin', 'password': 'TestPass123!'})
        assert client.get('/api/admin/relay-client-visitors?date=bad').status_code == 400
        assert client.get('/api/admin/relay-client-traffic?start=bad&end=2026-12-28').status_code == 400

        # /api/admin/relay-client-visitors & /clear
        rv = client.get('/api/admin/relay-client-visitors?date=' + today).get_json()
        assert rv['ok'] is True and rv['date'] == today and rv['count'] == 5, rv
        rc_clr = client.post('/api/admin/relay-client-visitors-clear', json={'date': today}).get_json()
        assert rc_clr['ok'] is True and rc_clr['date'] == today, rc_clr
        # File on disk must remain intact after UI clear
        assert len([ln for ln in open(vis_log_path, 'r', encoding='utf-8') if ln.strip()]) == 5
        print('PASS /api/admin/relay-client-visitors & /clear (preserves local archive)')

        # /api/admin/relay-client-traffic: Hits=4 (all allow rules), UV=2 (injected-only)
        r_hr = client.get('/api/admin/relay-client-traffic?start=%s&end=%s' % (today, today)).get_json()
        assert r_hr['ok'] is True and r_hr['granularity'] == 'hour', r_hr
        assert sum(r_hr['hits']) == 4 and sum(r_hr['uv']) == 2, (sum(r_hr['hits']), sum(r_hr['uv']), r_hr)
        yday = (datetime.date.fromisoformat(today) - datetime.timedelta(days=1)).isoformat()
        r_day = client.get('/api/admin/relay-client-traffic?start=%s&end=%s' % (yday, today)).get_json()
        assert r_day['ok'] is True and r_day['days'] == [yday, today] and r_day['hits'] == [0, 4] and r_day['uv'] == [0, 2], r_day
        print('PASS /api/admin/relay-client-traffic hourly & daily')

        # DOM & layout verification: subview-client has Runtime/Visitor log subtabs + charts below
        html = open(os.path.join(SRC, 'pages', 'admin.html'), 'r', encoding='utf-8').read()
        cli_html = html[html.index('id="subview-client"'):html.index('id="rc-add-mask"')]
        assert 'id="clilog-tab-runtime"' in cli_html and 'id="clilog-tab-visitors"' in cli_html
        assert 'id="clilog-pane-runtime"' in cli_html and 'id="clilog-pane-visitors"' in cli_html
        assert 'id="rm-logs"' in cli_html and 'id="rm-vis-box"' in cli_html and 'id="rm-vis-date"' in cli_html
        assert 'id="rs_uv-chart"' not in cli_html and 'id="rs_hits-chart"' not in cli_html
        assert 'id="rm_uv-chart"' not in html[html.index('id="subview-server"'):html.index('id="subview-client"')]
        assert cli_html.index('id="rm-vis-box"') < cli_html.index('id="rm_uv-chart"') < cli_html.index('id="rm_hits-chart"')
        print('PASS DOM & layout check: client Runtime/Visitor log subtabs + charts below')
        print('ALL PASS')
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == '__main__':
    main()

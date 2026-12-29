# -*- coding: utf-8 -*-
"""Regression test: /api/admin/relay-traffic (hourly + daily aggregation, allow-only, isolated from access logs)
and admin.html DOM/layout wiring for Relay Server Online Visitors & Traffic charts."""
import importlib
import json
import os
import re
import shutil
import sys
import tempfile
import time

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(BASE, 'src')
if SRC not in sys.path:
    sys.path.insert(0, SRC)


def main():
    tmp = tempfile.mkdtemp(prefix='pf_relay_traffic_')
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
            'relay_server': {
                'enabled': True,
                'control_port': 8024,
                'reach_mode': 'internet',
                'default_port_reach_mode': 'internet',
                'port_policies': {},
            },
            'relay_client': {'enabled': False, 'rules': []},
        }
        os.makedirs(os.path.join(tmp, 'src', 'pages'), exist_ok=True)
        with open(os.path.join(tmp, 'src', 'config.json'), 'w', encoding='utf-8') as f:
            json.dump(cfg, f)
        for fn in os.listdir(os.path.join(SRC, 'pages')):
            shutil.copy2(os.path.join(SRC, 'pages', fn), os.path.join(tmp, 'src', 'pages', fn))

        import relay_common as rc
        importlib.reload(rc)
        import admin
        importlib.reload(admin)
        admin.init_db()

        conn = admin.sqlite3.connect(admin.DB_PATH)
        conn.execute(
            'UPDATE users SET password_hash=?, must_change_password=0 WHERE username=?',
            (admin.hash_password('TestPass123!'), 'admin'),
        )
        conn.commit()
        conn.close()

        client = admin.app.test_client()

        # Unauthenticated -> 401
        r_unauth = client.get('/api/admin/relay-traffic?start=2026-12-27&end=2026-12-27')
        assert r_unauth.status_code == 401, r_unauth.status_code
        print('PASS Auth guard: unauth -> 401')

        # Login
        r_login = client.post('/api/admin/login', json={'username': 'admin', 'password': 'TestPass123!'})
        assert r_login.status_code == 200 and r_login.get_json().get('ok'), r_login.get_json()

        # Bad date -> 400
        r_bad = client.get('/api/admin/relay-traffic?start=not-a-date&end=2026-12-27')
        assert r_bad.status_code == 400, r_bad.status_code
        print('PASS Date validation: invalid date -> 400')

        # Write sample relay visitor logs + unrelated access log (must NOT pollute relay traffic!)
        os.makedirs(rc.LOG_DIR, exist_ok=True)
        day1_lines = [
            json.dumps({'ts': '2026-12-26 08:10:00', 'action': 'allow', 'ip': '198.51.100.1', 'public_port': 50080}),
            json.dumps({'ts': '2026-12-26 08:25:00', 'action': 'allow', 'ip': '198.51.100.1', 'public_port': 50080}),
            json.dumps({'ts': '2026-12-26 08:40:00', 'action': 'allow', 'ip': '198.51.100.2', 'public_port': 50080}),
            json.dumps({'ts': '2026-12-26 08:45:00', 'action': 'deny', 'ip': '203.0.113.9', 'public_port': 50080, 'reason': 'firewall'}),
            'not-valid-json-line',
            json.dumps({'ts': '2026-12-26 21:05:00', 'action': 'allow', 'ip': '198.51.100.3', 'public_port': 50080}),
        ]
        with open(rc.relay_visitor_log_path('2026-12-26'), 'w', encoding='utf-8') as f:
            f.write('\n'.join(day1_lines) + '\n')

        day3_lines = [
            json.dumps({'ts': '2026-12-28 14:00:00', 'action': 'allow', 'ip': '198.51.100.1', 'public_port': 50080}),
            json.dumps({'ts': '2026-12-28 14:30:00', 'action': 'allow', 'ip': '198.51.100.4', 'public_port': 50080}),
            json.dumps({'ts': '2026-12-28 14:35:00', 'action': 'deny', 'ip': '203.0.113.8', 'public_port': 50080, 'reason': 'visitor_ip_policy'}),
        ]
        with open(rc.relay_visitor_log_path('2026-12-28'), 'w', encoding='utf-8') as f:
            f.write('\n'.join(day3_lines) + '\n')

        # Decoy access log on 2026-12-26 (must NOT be counted by relay-traffic!)
        os.makedirs(rc.LOG_DIR, exist_ok=True)
        with open(os.path.join(rc.LOG_DIR, 'access-2026-12-26.log'), 'w', encoding='utf-8') as f:
            f.write(json.dumps({'ts': '2026-12-26 08:00:00', 'event': 'access', 'client_ip': '203.0.113.7'}) + '\n' * 5)

        # Case 1: single-day hourly aggregation (2026-12-26)
        r_hr = client.get('/api/admin/relay-traffic?start=2026-12-26&end=2026-12-26').get_json()
        assert r_hr['ok'] is True and r_hr['granularity'] == 'hour', r_hr
        assert len(r_hr['days']) == 24 and r_hr['days'][8] == '08:00' and r_hr['days'][21] == '21:00', r_hr['days']
        assert r_hr['hits'][8] == 3 and r_hr['uv'][8] == 2, (r_hr['hits'][8], r_hr['uv'][8])
        assert r_hr['hits'][21] == 1 and r_hr['uv'][21] == 1, (r_hr['hits'][21], r_hr['uv'][21])
        assert sum(r_hr['hits']) == 4 and sum(r_hr['uv']) == 3, (sum(r_hr['hits']), sum(r_hr['uv']))
        print('PASS Single-day hourly aggregation (allow-only, UV deduped, isolated from access log)')

        # Case 2: multi-day aggregation (2026-12-26 .. 2026-12-28, missing 2026-12-27 -> 0)
        r_day = client.get('/api/admin/relay-traffic?start=2026-12-26&end=2026-12-28').get_json()
        assert r_day['ok'] is True and r_day['granularity'] == 'day', r_day
        assert r_day['days'] == ['2026-12-26', '2026-12-27', '2026-12-28'], r_day['days']
        assert r_day['hits'] == [4, 0, 2], r_day['hits']
        assert r_day['uv'] == [3, 0, 2], r_day['uv']
        print('PASS Multi-day aggregation (missing day -> 0, allow-only)')

        # Case 3: missing day -> 24 zero buckets
        r_empty = client.get('/api/admin/relay-traffic?start=2026-01-01&end=2026-01-01').get_json()
        assert r_empty['ok'] is True and sum(r_empty['hits']) == 0 and sum(r_empty['uv']) == 0, r_empty
        print('PASS Missing day -> clean zero buckets')

        # Case 4: DOM & layout check in admin.html (charts sit inside subview-server below log panel)
        html = open(os.path.join(SRC, 'pages', 'admin.html'), 'r', encoding='utf-8').read()
        srv_start = html.index('id="subview-server"')
        srv_end = html.index('id="subview-client"')
        srv_html = html[srv_start:srv_end]
        log_idx = srv_html.index('id="srvlog-pane-visitors"')
        uv_idx = srv_html.index('id="rs_uv-chart"')
        hits_idx = srv_html.index('id="rs_hits-chart"')
        assert log_idx < uv_idx < hits_idx, (log_idx, uv_idx, hits_idx)
        for p in ('rs_uv', 'rs_hits'):
            for suf in ('pr-today', 'pr-yesterday', 'pr-7', 'pr-30', 'pr-90', 'trig', 'range', 'pop', 'm1', 'm2', 'g1', 'g2', 's1', 's2', 'chart'):
                assert ('id="%s-%s"' % (p, suf)) in html, 'missing DOM id: %s-%s' % (p, suf)
        assert "'/api/admin/relay-traffic'" in html
        print('PASS DOM & layout check: rs_uv & rs_hits placed inside subview-server below log panel')
        print('ALL PASS')
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == '__main__':
    main()

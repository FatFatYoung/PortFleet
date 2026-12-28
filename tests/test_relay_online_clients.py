# -*- coding: utf-8 -*-
"""Regression test: /api/admin/state returns relay_server_status.online_clients."""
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


def main():
    tmp = tempfile.mkdtemp(prefix='pf_online_clients_')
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
        os.environ['PF_APP_DIR'] = tmp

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
        conn.execute(
            'INSERT INTO relay_clients(client_id, salt, token_hash, allowed_ports, enabled, created_at) '
            'VALUES (?,?,?,?,?,?)',
            ('pc01', 'c2FsdA==', 'aGFzaA==', '1000-20000', 1, int(time.time())),
        )
        conn.commit()
        conn.close()

        client = admin.app.test_client()
        r_login = client.post('/api/admin/login', json={'username': 'admin', 'password': 'TestPass123!'})
        assert r_login.status_code == 200 and r_login.get_json().get('ok'), r_login.get_json()

        # Case 1: live heartbeat with 1 connected relay client
        status_live = {
            'ts': time.time(),
            'running': True,
            'enabled': True,
            'control_port': 8024,
            'total_streams': 184,
            'total_rx': 1024,
            'total_tx': 2048,
            'logs': ['[12:00:00] client connected'],
            'online_clients': [{
                'client_id': 'pc01',
                'conn_id': 1,
                'ip': '127.0.0.1',
                'port': 54321,
                'connected_at': '23:30:00',
                'active_streams': 3,
                'rules': [{'public_port': 50080, 'target_host': '127.0.0.1', 'target_port': 80}],
            }],
        }
        with open(admin.RELAY_SERVER_STATUS_PATH, 'w', encoding='utf-8') as f:
            json.dump(status_live, f)

        r_state = client.get('/api/admin/state')
        assert r_state.status_code == 200
        data = r_state.get_json()
        assert data['version'] == '2.0.0.1', data['version']
        rs = data['relay_server_status']
        assert rs['alive'] is True and rs['running'] is True, rs
        assert rs['online_count'] == 1, rs
        assert isinstance(rs.get('online_clients'), list) and len(rs['online_clients']) == 1, rs
        oc = rs['online_clients'][0]
        assert (
            oc['client_id'] == 'pc01'
            and oc['ip'] == '127.0.0.1'
            and oc['port'] == 54321
            and oc['connected_at'] == '23:30:00'
            and oc['active_streams'] == 3
            and len(oc['rules']) == 1
        ), oc
        assert rs['total_streams'] == 184, rs
        print('PASS Case 1: live heartbeat -> online_count=1 & online_clients populated & version=2.0.0.1')

        # Case 2: stale heartbeat -> online_count=0 & online_clients=[]
        status_stale = dict(status_live, ts=time.time() - 60)
        with open(admin.RELAY_SERVER_STATUS_PATH, 'w', encoding='utf-8') as f:
            json.dump(status_stale, f)
        rs2 = client.get('/api/admin/state').get_json()['relay_server_status']
        assert rs2['alive'] is False and rs2['running'] is False, rs2
        assert rs2['online_count'] == 0 and rs2['online_clients'] == [], rs2
        assert rs2['total_streams'] == 0, rs2
        print('PASS Case 2: stale heartbeat -> online_count=0 & online_clients=[]')

        # Case 3: live heartbeat with 0 online clients -> online_count=0 & online_clients=[]
        status_empty = dict(status_live, ts=time.time(), total_streams=0, online_clients=[])
        with open(admin.RELAY_SERVER_STATUS_PATH, 'w', encoding='utf-8') as f:
            json.dump(status_empty, f)
        rs3 = client.get('/api/admin/state').get_json()['relay_server_status']
        assert rs3['alive'] is True and rs3['running'] is True and rs3['online_count'] == 0 and rs3['online_clients'] == [], rs3
        print('PASS Case 3: live empty -> online_count=0 & online_clients=[]')
        print('ALL PASS')
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == '__main__':
    main()

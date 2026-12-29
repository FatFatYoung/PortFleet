# -*- coding: utf-8 -*-
"""Regression test: obsolete 'available' state in update_state.json (latest <= VERSION) must be
healed to 'idle' and never shown as an available update."""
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
    tmp = tempfile.mkdtemp(prefix='pf_upd_obsolete_')
    os.environ['PF_APP_DIR'] = tmp
    try:
        cfg = {'version': '2.0.0.2', 'ui_lang': 'en', 'admin_port': 28765}
        os.makedirs(os.path.join(tmp, 'src'), exist_ok=True)
        with open(os.path.join(tmp, 'src', 'config.json'), 'w', encoding='utf-8') as f:
            json.dump(cfg, f)

        import relay_common as rc
        importlib.reload(rc)
        import admin
        importlib.reload(admin)
        import updater
        importlib.reload(updater)

        assert updater.VERSION == '2.0.0.2', updater.VERSION

        # Case 1: simulate leftover update_state.json from v2.0.0.0 showing available=2.0.0.1
        stale_state = {
            'result': '',
            'to': '',
            'error': '',
            'skipped': [],
            'upd': {
                'state': 'available',
                'latest': '2.0.0.1',
                'notes': 'old notes',
                'assetName': 'PortFleet.exe',
                'assetSize': 89666723,
                'checkedAt': time.time(),
            },
        }
        with open(updater.STATE_PATH, 'w', encoding='utf-8') as f:
            json.dump(stale_state, f)

        snap = updater.snapshot()
        assert snap['state'] == 'idle' and snap['latest'] == '' and snap['notes'] == '', snap
        assert snap['current'] == '2.0.0.2', snap
        persisted = json.load(open(updater.STATE_PATH, 'r', encoding='utf-8'))
        assert persisted['upd']['state'] == 'idle' and persisted['upd']['latest'] == '', persisted
        print('PASS Case 1: stale available=2.0.0.1 self-heals to idle on v2.0.0.2')

        # Case 2: exact same version available=2.0.0.2 also self-heals to idle
        stale_same = dict(stale_state, upd=dict(stale_state['upd'], latest='2.0.0.2'))
        with open(updater.STATE_PATH, 'w', encoding='utf-8') as f:
            json.dump(stale_same, f)
        snap2 = updater.snapshot()
        assert snap2['state'] == 'idle' and snap2['latest'] == '', snap2
        print('PASS Case 2: same version available=2.0.0.2 self-heals to idle')

        # Case 3: check_update() network error when stale available=2.0.0.1 exists -> must clear to idle, NOT keep available
        with open(updater.STATE_PATH, 'w', encoding='utf-8') as f:
            json.dump(stale_state, f)
        orig_get = updater._get
        try:
            def boom(_url):
                raise RuntimeError('simulated offline')
            updater._get = boom
            updater.CHECK_CACHE['result'] = None
            res_err = updater.check_update(manual=False, force=True)
            assert res_err['has_update'] is False, res_err
            assert updater.snapshot()['state'] == 'idle' and updater.snapshot()['latest'] == '', updater.snapshot()
            print('PASS Case 3: check_update() network error clears obsolete available state')
        finally:
            updater._get = orig_get

        # Case 4: genuine newer version 2.0.0.3 > 2.0.0.2 still reports available
        try:
            def fake_newer(_url):
                return {
                    'tag_name': 'v2.0.0.3',
                    'body': 'new release',
                    'assets': [{'name': 'PortFleet.exe', 'size': 100, 'digest': 'sha256:' + 'a'*64, 'browser_download_url': 'https://example.invalid/PortFleet.exe'}],
                }
            updater._get = fake_newer
            updater.CHECK_CACHE['result'] = None
            res_new = updater.check_update(manual=False, force=True)
            assert res_new['has_update'] is True and res_new['version'] == '2.0.0.3', res_new
            snap_new = updater.snapshot()
            assert snap_new['state'] == 'available' and snap_new['latest'] == '2.0.0.3', snap_new
            print('PASS Case 4: genuine newer version 2.0.0.3 still reports available')
        finally:
            updater._get = orig_get

        print('ALL PASS')
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == '__main__':
    main()

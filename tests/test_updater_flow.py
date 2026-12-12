# -*- coding: utf-8 -*-
"""updater 换手续/健康检查/回滚/跳过版本/进度单测 + 安装器抠包实证锚
（2026-12-12 自动更新机制补齐——家族基线⑤：验包/副本换手续/健康检查/失败回滚/保 config）
跑法：python tests/test_updater_flow.py
"""
import json
import os
import shutil
import sys
import tempfile
import unittest
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'src'))

import updater  # noqa: E402

ORIG_GET = updater._get
ORIG_LOAD = updater.load_config
ORIG_URLOPEN = updater._urlopen
ORIG_ADMIN = updater._is_admin
ORIG_RESOLVE = updater._resolve_tree_pkg


class _FakeResp:
    def __init__(self, data):
        self._data = data
        self.headers = {'Content-Length': str(len(data))}

    def read(self, n):
        if not self._data:
            return b''
        out, self._data = self._data[:n], self._data[n:]
        return out

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

REAL_INSTALLER = os.path.join(ROOT, 'docs', 'PortFleet.exe')
REAL_NEW_INSTALLER = os.path.join(ROOT, 'dist', 'PortFleet.exe')


def make_zip(path, entries):
    with zipfile.ZipFile(path, 'w') as z:
        for name, data in entries.items():
            z.writestr(name, data)
    return path


class _Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.mkdtemp(prefix='pf_flow_')
        self._orig_state = updater.STATE_PATH
        self._orig_work = updater.WORK_DIR
        updater.STATE_PATH = os.path.join(self._tmp, 'update_state.json')
        updater.WORK_DIR = os.path.join(self._tmp, 'work')
        os.makedirs(updater.WORK_DIR)
        self.app = os.path.join(self._tmp, 'app')
        os.makedirs(os.path.join(self.app, 'src'))

    def tearDown(self):
        updater.STATE_PATH = self._orig_state
        updater.WORK_DIR = self._orig_work
        updater._get = ORIG_GET
        updater.load_config = ORIG_LOAD
        updater.CHECK_CACHE['result'] = None
        shutil.rmtree(self._tmp, ignore_errors=True)


class TestSkipAndBusy(_Base):
    """家族状态机语义：snapshot 字段 / skipped 列表 / 两步下载安装 / 忙守卫"""

    def _fake_check(self):
        updater._get = lambda url: {'tag_name': 'v9.9.9.9', 'body': 'notes', 'assets': [
            {'name': 'PortFleet.exe', 'browser_download_url': 'https://x/PortFleet.exe',
             'digest': '', 'size': 7}]}
        updater.load_config = lambda: {'update_repo': 'x/y'}

    def tearDown(self):
        updater._urlopen = ORIG_URLOPEN
        updater._is_admin = ORIG_ADMIN
        updater._resolve_tree_pkg = ORIG_RESOLVE
        super(TestSkipAndBusy, self).tearDown()

    def test_skip_persist_and_flag(self):
        self._fake_check()
        r = updater.check_update(force=True)
        self.assertTrue(r['has_update'])
        self.assertEqual(updater.snapshot()['state'], 'available')
        updater.skip_version('v9.9.9.9')
        r = updater.check_update(force=True)
        self.assertFalse(r['has_update'])
        self.assertEqual(updater.snapshot()['state'], 'idle')
        self.assertIn('9.9.9.9', updater.snapshot()['skipped'])
        self.assertEqual(updater.load_state().get('skipped'), ['9.9.9.9'])

    def test_busy_guard(self):
        self._fake_check()
        updater.check_update(force=True)
        updater._upd_set(state='downloading')
        self.assertTrue(updater._busy())
        ok, msg = updater.update_download()
        self.assertFalse(ok)   # 忙时不重复下载
        updater._upd_set(state='idle', checkedAt=0)
        self.assertFalse(updater._busy())

    def test_two_phase_download_install(self):
        self._fake_check()
        updater._is_admin = lambda: True
        updater._resolve_tree_pkg = lambda pkg: pkg
        updater._urlopen = lambda req, timeout=None: _FakeResp(b'FAKEPKG')
        ok, msg = updater.update_download()
        self.assertTrue(ok, msg)
        snap = updater.snapshot()
        self.assertEqual(snap['state'], 'ready')
        self.assertEqual(snap['latest'], '9.9.9.9')
        self.assertEqual(snap['current'], updater.VERSION)
        ok, msg = updater.update_install(applier=lambda pkg, ver: (True, 'installed'))
        self.assertTrue(ok, msg)
        snap = updater.snapshot()
        self.assertEqual(snap['state'], 'installing')
        self.assertEqual(snap['lastResult'], 'installing')
        self.assertEqual(snap['lastTo'], '9.9.9.9')
        self.assertEqual(snap['lastError'], '')


class TestSpawnApplier(_Base):
    """换手续副本：onedir 运行时整体搬运（exe+_internal）+ PF_APP_DIR 认装机目录（2026-12-12 客户机 Python DLL 报错事故）"""

    def test_copy_internal_and_env(self):
        import sys as _sys
        fake_dir = os.path.join(self._tmp, 'fake_app')
        os.makedirs(os.path.join(fake_dir, '_internal'), exist_ok=True)
        fake_exe = os.path.join(fake_dir, 'PortFleet.exe')
        with open(fake_exe, 'wb') as f:
            f.write(b'MZ')
        with open(os.path.join(fake_dir, '_internal', 'marker.txt'), 'w') as f:
            f.write('x')
        os.makedirs(updater.WORK_DIR, exist_ok=True)
        captured = {}

        def fake_run(argv, **kw):
            captured.setdefault('runs', []).append(list(argv))
            class _R:
                returncode = 0
                stdout = b''
            return _R()

        old_exe = _sys.executable
        old_run = updater.subprocess.run
        try:
            _sys.executable = fake_exe
            updater.subprocess.run = fake_run
            ok, msg = updater._spawn_applier(os.path.join(self._tmp, 'tree.zip'), '9.9.9.9')
        finally:
            _sys.executable = old_exe
            updater.subprocess.run = old_run
        self.assertTrue(ok, msg)
        self.assertTrue(os.path.exists(os.path.join(updater.WORK_DIR, 'pf-apply.exe')))
        self.assertTrue(os.path.exists(os.path.join(updater.WORK_DIR, '_internal', 'marker.txt')))
        # 副本走一次性计划任务拉起（脱离父子链），bat 带 PF_APP_DIR + --apply-update 参数
        with open(os.path.join(updater.WORK_DIR, 'pf-apply.bat'), encoding='utf-8') as f:
            bat = f.read()
        self.assertIn('PF_APP_DIR', bat)
        self.assertIn('--apply-update', bat)
        self.assertIn('tree.zip', bat)
        cmds = [' '.join(a) for a in captured['runs']]
        self.assertTrue(any('schtasks' in c and '/create' in c and 'PF_APPLY' in c for c in cmds))
        self.assertTrue(any('schtasks' in c and '/run' in c and 'PF_APPLY' in c for c in cmds))


class TestStaleHeal(_Base):
    def test_stale_installing_self_heals(self):
        import json as _json
        # 旧版本残留的 installing（无 hb/installAt）：snapshot 一读就自愈成 failed，不卡死
        with open(updater.STATE_PATH, 'w', encoding='utf-8') as f:
            _json.dump({'result': 'installing', 'to': '9.9.9.9',
                        'upd': {'state': 'installing', 'latest': '9.9.9.9'}}, f)
        snap = updater.snapshot()
        self.assertEqual(snap['state'], 'failed')
        self.assertEqual(snap['lastResult'], 'failed')
        self.assertEqual(snap['lastTo'], '9.9.9.9')

    def test_fresh_installing_not_healed(self):
        import time as _time
        updater._upd_set(state='installing', hb=_time.time(), installAt=_time.time(),
                         latest='9.9.9.9')
        updater._meta(result='installing', to='9.9.9.9', error='')
        snap = updater.snapshot()
        self.assertEqual(snap['state'], 'installing')
        self.assertEqual(snap['lastResult'], 'installing')


class TestApplyZip(_Base):
    def _old_tree(self):
        with open(os.path.join(self.app, 'PortFleet.exe'), 'wb') as f:
            f.write(b'OLD-EXE')
        with open(os.path.join(self.app, 'src', 'config.json'), 'w', encoding='utf-8') as f:
            json.dump({'admin_port': 1111, 'keep': 'me'}, f)
        with open(os.path.join(self.app, 'src', 'gateway.db'), 'wb') as f:
            f.write(b'OLD-DB')
        with open(os.path.join(self.app, 'src', 'update_state.json'), 'w', encoding='utf-8') as f:
            json.dump({'skip': 'v1'}, f)

    def test_swap_keeps_machine_state(self):
        self._old_tree()
        pkg = make_zip(os.path.join(self._tmp, 'tree.zip'), {
            'PortFleet.exe': b'NEW-EXE',
            'src/config.json': b'{"admin_port": 9999}',
            'src/gateway.db': b'NEW-DB',
            'src/update_state.json': b'{"skip":"v2"}',
            'src/updater.py': b"VERSION = '9.9.9.9'\n",
        })
        ok, msg = updater.apply_update(pkg, 'v9.9.9.9', app_dir=self.app,
                                       manage_services=False, health_fn=lambda: (True, 'ok'))
        self.assertTrue(ok, msg)
        with open(os.path.join(self.app, 'PortFleet.exe'), 'rb') as f:
            self.assertEqual(f.read(), b'NEW-EXE')          # 覆盖生效
        with open(os.path.join(self.app, 'src', 'updater.py'), 'rb') as f:
            self.assertIn(b'9.9.9.9', f.read())
        with open(os.path.join(self.app, 'src', 'config.json'), encoding='utf-8') as f:
            cfg = json.load(f)
        self.assertEqual(cfg['admin_port'], 1111)            # 保旧 config
        self.assertEqual(cfg['keep'], 'me')
        with open(os.path.join(self.app, 'src', 'gateway.db'), 'rb') as f:
            self.assertEqual(f.read(), b'OLD-DB')            # 保旧 DB
        with open(os.path.join(self.app, 'src', 'update_state.json'), encoding='utf-8') as f:
            self.assertEqual(json.load(f)['skip'], 'v1')     # 保旧状态（跳过版本）

    def test_health_fail_rolls_back(self):
        self._old_tree()
        pkg = make_zip(os.path.join(self._tmp, 'tree.zip'), {
            'PortFleet.exe': b'NEW-EXE',
            'src/updater.py': b"VERSION = '9.9.9.9'\n",
        })
        ok, msg = updater.apply_update(pkg, 'v9.9.9.9', app_dir=self.app,
                                       manage_services=False, health_fn=lambda: (False, 'version=(0,0,0,0)'))
        self.assertFalse(ok)
        self.assertTrue('回滚' in msg or 'rolled back' in msg.lower(), msg)
        with open(os.path.join(self.app, 'PortFleet.exe'), 'rb') as f:
            self.assertEqual(f.read(), b'OLD-EXE')           # 回滚复原

    def test_corrupt_pkg_rolls_back(self):
        self._old_tree()
        pkg = os.path.join(self._tmp, 'bad.zip')
        with open(pkg, 'wb') as f:
            f.write(b'not a zip at all')
        ok, msg = updater.apply_update(pkg, 'v9.9.9.9', app_dir=self.app,
                                       manage_services=False, health_fn=lambda: (True, 'ok'))
        self.assertFalse(ok)
        with open(os.path.join(self.app, 'PortFleet.exe'), 'rb') as f:
            self.assertEqual(f.read(), b'OLD-EXE')


class TestInstallerPayload(unittest.TestCase):
    """实证锚：旧版安装器（无静默模式）的 payload.zip 能被抠出——客户 OTA 1.0.9.0→v1.1.0.0 走这条"""
    @unittest.skipUnless(os.path.exists(REAL_INSTALLER), 'no built installer (docs/PortFleet.exe)')
    def test_extract_payload_from_real_installer(self):
        tmp = tempfile.mkdtemp(prefix='pf_pyi_')
        try:
            out = os.path.join(tmp, 'tree.zip')
            updater._payload_from_installer(REAL_INSTALLER, out)
            self.assertTrue(zipfile.is_zipfile(out))
            with zipfile.ZipFile(out) as z:
                names = set(z.namelist())
            self.assertIn('PortFleet.exe', names)
            self.assertIn('src/config.json', names)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    @unittest.skipUnless(os.path.exists(REAL_INSTALLER), 'no built installer (docs/PortFleet.exe)')
    def test_resolve_tree_pkg_from_exe(self):
        tmp = tempfile.mkdtemp(prefix='pf_res_')
        orig_work = updater.WORK_DIR
        updater.WORK_DIR = tmp
        try:
            tree = updater._resolve_tree_pkg(REAL_INSTALLER)
            self.assertTrue(zipfile.is_zipfile(tree))
        finally:
            updater.WORK_DIR = orig_work
            shutil.rmtree(tmp, ignore_errors=True)


class TestInstalledVersion(unittest.TestCase):
    @unittest.skipUnless(os.path.exists(REAL_NEW_INSTALLER), 'no built installer (dist/PortFleet.exe)')
    def test_pe_version_reads(self):
        v = updater._pe_version(REAL_NEW_INSTALLER)
        self.assertEqual(v, (1, 1, 1, 0), 'PE VERSIONINFO read wrong: %s' % (v,))
        self.assertEqual(updater._installed_version(os.path.dirname(REAL_NEW_INSTALLER)),
                         (1, 1, 1, 0))


if __name__ == '__main__':
    unittest.main(verbosity=2)

# -*- coding: utf-8 -*-
"""updater 换手续/健康检查/回滚/跳过版本/进度单测 + 安装器抠包实证锚
（2026-12-12 自动更新机制补齐——既定基线⑤：验包/副本换手续/健康检查/失败回滚/保 config）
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
    def _fake_check(self):
        updater._get = lambda url: {'tag_name': 'v9.9.9.9', 'body': 'notes', 'assets': []}
        updater.load_config = lambda: {'update_repo': 'x/y'}

    def test_skip_persist_and_flag(self):
        self._fake_check()
        r = updater.check_update(force=True)
        self.assertFalse(r.get('skipped'))
        updater.skip_version('v9.9.9.9')
        r = updater.check_update(force=True)
        self.assertTrue(r.get('skipped'))
        self.assertEqual(updater.load_state().get('skip'), 'v9.9.9.9')

    def test_progress_and_busy(self):
        updater._set('download', 42, 'hello')
        p = updater.progress()
        self.assertEqual(p['stage'], 'download')
        self.assertEqual(p['pct'], 42)
        self.assertTrue(updater._busy())
        ok, msg = updater.start_update()
        self.assertFalse(ok)   # 忙时不重复发起
        updater._set('done', 100, 'ok', last=True)
        self.assertFalse(updater._busy())
        self.assertEqual(updater.load_state()['last']['stage'], 'done')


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

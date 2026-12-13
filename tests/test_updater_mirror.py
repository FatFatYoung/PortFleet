# -*- coding: utf-8 -*-
"""updater 双源下载单测（2026-12-13 重申：GitHub 优先、镜像兜底）。
mock 网络层（_urlopen / Releases API）断言：
  GitHub 好→只用 GitHub；GitHub 网络挂→兜底镜像；GitHub 坏包(hash)→兜底镜像；
  双坏包→拒装；双网络挂→下载失败；check_update 的 mirror_url 拼接。
跑法：python tests/test_updater_mirror.py
"""
import hashlib
import os
import shutil
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'src'))

import updater  # noqa: E402

ORIG_CHECK = updater.check_update
ORIG_GET = updater._get
ORIG_LOAD = updater.load_config
ORIG_URLOPEN = updater._urlopen
ORIG_ADMIN = updater._is_admin
ORIG_RESOLVE = updater._resolve_tree_pkg

GOOD = b'good-package-bytes'
GOOD_SHA = hashlib.sha256(GOOD).hexdigest()
BAD = b'bad-package-bytes'


def fake_info(**kw):
    info = {
        'has_update': True, 'version': 'v9.9.9.9', 'body': '',
        'asset_name': 'PortFleet.exe',
        'asset_url': 'https://github.com/x/y/releases/download/v9/PortFleet.exe',
        'mirror_url': updater.MIRROR_BASE + 'PortFleet.exe',
        'digest': GOOD_SHA,
    }
    info.update(kw)
    return info


class TestMirrorUrl(unittest.TestCase):
    def setUp(self):
        updater.check_update = ORIG_CHECK
        self._tmp = tempfile.mkdtemp(prefix='pf_upd_url_')
        self._orig_state = updater.STATE_PATH
        self._orig_work = updater.WORK_DIR
        updater.STATE_PATH = os.path.join(self._tmp, 'update_state.json')
        updater.WORK_DIR = os.path.join(self._tmp, 'work')

    def tearDown(self):
        updater.check_update = ORIG_CHECK
        updater._get = ORIG_GET
        updater.load_config = ORIG_LOAD
        updater.CHECK_CACHE['result'] = None
        updater.STATE_PATH = self._orig_state
        updater.WORK_DIR = self._orig_work
        shutil.rmtree(self._tmp, ignore_errors=True)

    def _check(self, asset):
        updater.CHECK_CACHE['result'] = None
        updater._get = lambda url: {
            'tag_name': 'v9.9.9.9', 'body': '',
            'assets': [asset] if asset else [],
        }
        updater.load_config = lambda: {'update_repo': 'FatFatYoung/PortFleet'}
        return updater.check_update(force=True)

    def test_mirror_url_joined(self):
        res = self._check({'name': 'PortFleet.exe', 'browser_download_url': 'https://gh/x', 'digest': 'sha256:aa'})
        self.assertEqual(res['mirror_url'], updater.MIRROR_BASE + 'PortFleet.exe')

    def test_mirror_url_empty_when_no_name(self):
        res = self._check({'name': '', 'browser_download_url': 'https://gh/x', 'digest': ''})
        self.assertEqual(res['mirror_url'], '')


class TestDualSourceDownload(unittest.TestCase):
    def setUp(self):
        updater._is_admin = lambda: True
        self.calls = []
        self._tmp = tempfile.mkdtemp(prefix='pf_upd_test_')
        self._orig_state = updater.STATE_PATH
        self._orig_work = updater.WORK_DIR
        updater.STATE_PATH = os.path.join(self._tmp, 'update_state.json')
        updater.WORK_DIR = os.path.join(self._tmp, 'work')

    def tearDown(self):
        updater.check_update = ORIG_CHECK
        updater._urlopen = ORIG_URLOPEN
        updater._is_admin = ORIG_ADMIN
        updater._resolve_tree_pkg = ORIG_RESOLVE
        updater.STATE_PATH = self._orig_state
        updater.WORK_DIR = self._orig_work
        shutil.rmtree(self._tmp, ignore_errors=True)

    def _run(self, behavior):
        """behavior(url) -> bytes 抛异常代替失败；返回 (ok, msg, 调用序)。
        applier 注入假件：本组只测双源下载+验包，换手续归 test_updater_flow"""
        def fake_urlopen(req, timeout=None):
            url = getattr(req, 'full_url', str(req))
            self.calls.append(url)
            data = behavior(url)
            return _FakeResp(data)
        updater._urlopen = fake_urlopen
        updater.check_update = lambda: fake_info()
        updater._resolve_tree_pkg = lambda pkg: pkg   # 假包过不了真抠包，本组只测下载验包
        ok, msg = updater.do_update(applier=lambda pkg, ver: (True, 'installed'))
        return ok, msg

    def test_github_wins(self):
        ok, msg = self._run(lambda u: GOOD)
        self.assertTrue(ok, msg)
        self.assertEqual(self.calls, ['https://github.com/x/y/releases/download/v9/PortFleet.exe'])

    def test_github_network_fail_falls_back_to_mirror(self):
        def behavior(u):
            if 'github.com' in u:
                raise IOError('github down')
            return GOOD
        ok, msg = self._run(behavior)
        self.assertTrue(ok, msg)
        self.assertEqual(len(self.calls), 2)
        self.assertIn('github.com', self.calls[0])
        self.assertIn('github.io', self.calls[1])

    def test_github_bad_hash_falls_back_to_mirror(self):
        def behavior(u):
            return BAD if 'github.com' in u else GOOD
        ok, msg = self._run(behavior)
        self.assertTrue(ok, msg)
        self.assertEqual(len(self.calls), 2)

    def test_both_bad_hash_rejected(self):
        ok, msg = self._run(lambda u: BAD)
        self.assertFalse(ok)
        self.assertTrue('校验失败' in msg or 'mismatch' in msg.lower(), msg)
        self.assertEqual(len(self.calls), 2)

    def test_both_network_fail(self):
        def behavior(u):
            raise IOError('net down')
        ok, msg = self._run(behavior)
        self.assertFalse(ok)
        self.assertEqual(len(self.calls), 2)


class _FakeResp:
    """假 HTTP 响应：支持 with + 分块 read（对齐 do_update 的 _urlopen 流式下载）"""

    def __init__(self, data):
        self._b = data

    def read(self, n=-1):
        if not self._b:
            return b''
        if n is None or n < 0:
            out, self._b = self._b, b''
            return out
        out, self._b = self._b[:n], self._b[n:]
        return out

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class TestTLSFallback(unittest.TestCase):
    """TLS 验证失败降级重试（2026-12-12 客户机企业 MITM/缺根证书场景修复的防回潮锚）"""

    def test_cert_error_retries_unverified(self):
        calls = []

        def fake_raw_urlopen(req, timeout=None, context=None):
            calls.append(context)
            if len(calls) == 1:
                raise Exception('[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed')
            return _FakeResp(b'{"ok":true}')

        orig_raw = updater.urllib.request.urlopen
        updater.urllib.request.urlopen = fake_raw_urlopen
        try:
            r = updater._urlopen(updater.urllib.request.Request('https://x/y'))
            self.assertEqual(r.read(), b'{"ok":true}')
        finally:
            updater.urllib.request.urlopen = orig_raw
        self.assertEqual(len(calls), 2)
        self.assertIsNone(calls[0])          # 第一次走正常验证
        self.assertIsNotNone(calls[1])       # 证书报错后降级重试（unverified context）

    def test_non_cert_error_raises(self):
        def fake_raw_urlopen(req, timeout=None, context=None):
            raise IOError('net down')
        orig_raw = updater.urllib.request.urlopen
        updater.urllib.request.urlopen = fake_raw_urlopen
        try:
            self.assertRaises(IOError, updater._urlopen,
                              updater.urllib.request.Request('https://x/y'))
        finally:
            updater.urllib.request.urlopen = orig_raw


if __name__ == '__main__':
    unittest.main(verbosity=2)

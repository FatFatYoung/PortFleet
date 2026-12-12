# -*- coding: utf-8 -*-
"""updater 双源下载单测（2026-12-12 镜像优先、Releases 兜底）。
mock 网络层（urlretrieve / Releases API）断言：
  镜像好→只用镜像；镜像网络挂→兜底 Releases；镜像坏包(hash)→兜底 Releases；
  双坏包→拒装；双网络挂→下载失败；check_update 的 mirror_url 拼接。
跑法：python tests/test_updater_mirror.py
"""
import hashlib
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'src'))

import updater  # noqa: E402

ORIG_CHECK = updater.check_update
ORIG_GET = updater._get
ORIG_LOAD = updater.load_config
ORIG_RETRIEVE = updater.urllib.request.urlretrieve
ORIG_ADMIN = updater._is_admin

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

    def tearDown(self):
        updater.check_update = ORIG_CHECK
        updater.urllib.request.urlretrieve = ORIG_RETRIEVE
        updater._is_admin = ORIG_ADMIN

    def _run(self, behavior):
        """behavior(url) -> bytes 抛异常代替失败；返回 (ok, msg, 调用序)"""
        def fake_retrieve(url, pkg):
            self.calls.append(url)
            data = behavior(url)
            with open(pkg, 'wb') as f:
                f.write(data)
        updater.urllib.request.urlretrieve = fake_retrieve
        updater.check_update = lambda: fake_info()
        ok, msg = updater.do_update()
        return ok, msg

    def test_mirror_wins(self):
        ok, msg = self._run(lambda u: GOOD)
        self.assertTrue(ok, msg)
        self.assertEqual(self.calls, [updater.MIRROR_BASE + 'PortFleet.exe'])

    def test_mirror_network_fail_falls_back(self):
        def behavior(u):
            if 'github.io' in u:
                raise IOError('mirror down')
            return GOOD
        ok, msg = self._run(behavior)
        self.assertTrue(ok, msg)
        self.assertEqual(len(self.calls), 2)
        self.assertIn('github.io', self.calls[0])
        self.assertIn('github.com', self.calls[1])

    def test_mirror_bad_hash_falls_back(self):
        def behavior(u):
            return BAD if 'github.io' in u else GOOD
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


if __name__ == '__main__':
    unittest.main(verbosity=2)

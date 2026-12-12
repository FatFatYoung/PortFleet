# -*- coding: utf-8 -*-
"""admin.html i18n 执行级断言（"肯定都要双语化"）：
  - I18N 的 en/zh 键集完全一致
  - 页面用到的 data-i18n / data-i18n-ph / data-i18n-tip 键两边字典都有
  - 自动更新机制新增键两边都有
跑法：python tests/test_admin_i18n.py
"""
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HTML = open(os.path.join(ROOT, 'src', 'pages', 'admin.html'), encoding='utf-8').read()


def _dict_keys(block):
    return set(re.findall(r"'([a-z0-9_]+)'\s*:", block))


EN_BLOCK = HTML[HTML.index('  en: {'):HTML.index('  zh: {')]
ZH_BLOCK = HTML[HTML.index('  zh: {'):HTML.index('\n};', HTML.index('  zh: {'))]

EN_KEYS = _dict_keys(EN_BLOCK)
ZH_KEYS = _dict_keys(ZH_BLOCK)


class TestI18N(unittest.TestCase):
    def test_en_zh_same_keys(self):
        self.assertEqual(EN_KEYS, ZH_KEYS,
                         'diff: en-only=%s zh-only=%s' % (sorted(EN_KEYS - ZH_KEYS), sorted(ZH_KEYS - EN_KEYS)))

    def test_used_keys_exist(self):
        used = set()
        for attr in ('data-i18n', 'data-i18n-ph', 'data-i18n-tip'):
            used |= set(re.findall(attr + r'="([a-z0-9_]+)"', HTML))
        missing_en = used - EN_KEYS
        missing_zh = used - ZH_KEYS
        self.assertFalse(missing_en, 'keys used in HTML missing in en: %s' % sorted(missing_en))
        self.assertFalse(missing_zh, 'keys used in HTML missing in zh: %s' % sorted(missing_zh))

    def test_update_keys_present(self):
        need = {'upd_found', 'upd_view', 'upd_skip', 'upd_later', 'upd_go', 'upd_title',
                'upd_note_auto', 'upd_downloading', 'upd_dl_done', 'upd_installing',
                'upd_done', 'upd_failed', 'checking', 'check_failed', 'up_to_date', 'tip_check'}
        self.assertFalse(need - EN_KEYS, 'update keys missing in en: %s' % sorted(need - EN_KEYS))
        self.assertFalse(need - ZH_KEYS, 'update keys missing in zh: %s' % sorted(need - ZH_KEYS))

    def test_family_update_module_parity(self):
        """家族更新模块文案逐字对齐 html-FileNest（占位符 {v}/{c}/{p}/{e} 同款 + 两步 API）"""
        self.assertIn("'upd_found': 'New version {v} available (current {c})'", HTML)
        self.assertIn("'upd_found': '发现新版本 {v}（当前 {c}）'", HTML)
        self.assertIn("'upd_note_auto': '更新将自动下载并安装，安装期间服务会短暂重启'", HTML)
        self.assertIn("'upd_go': '下载并安装'", HTML)
        self.assertIn("'upd_title': '更新说明'", HTML)
        self.assertIn("'upd_failed': '升级失败，已回滚：{e}'", HTML)
        self.assertIn("updLS('pf_upd_state')", HTML)
        self.assertIn("api('/api/admin/update-download', {})", HTML)
        self.assertIn("api('/api/admin/update-install', {})", HTML)


if __name__ == '__main__':
    unittest.main(verbosity=2)

# -*- coding: utf-8 -*-
# 2026-12-14 管理台监听模式回归测试（local/lan/internet + 来源闸 + admin-mode API）
import sys, os, json
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'src'))
sys.stdout.reconfigure(encoding='utf-8', errors='replace')
import admin

fail = []


def chk(name, cond):
    print(('PASS' if cond else 'FAIL'), name)
    if not cond:
        fail.append(name)


# ---- helper 逻辑 ----
chk('default = local', admin._admin_mode({}) == 'local')
chk('legacy admin_host 0.0.0.0 -> internet', admin._admin_mode({'admin_host': '0.0.0.0'}) == 'internet')
chk('legacy admin_host 127.0.0.1 -> local', admin._admin_mode({'admin_host': '127.0.0.1'}) == 'local')
chk('explicit lan wins', admin._admin_mode({'admin_mode': 'lan', 'admin_host': '0.0.0.0'}) == 'lan')
chk('bogus mode -> local', admin._admin_mode({'admin_mode': 'bogus'}) == 'local')
chk('bind local=127.0.0.1', admin._admin_bind_host('local') == '127.0.0.1')
chk('bind lan=0.0.0.0', admin._admin_bind_host('lan') == '0.0.0.0')
chk('bind internet=0.0.0.0', admin._admin_bind_host('internet') == '0.0.0.0')

# ---- 来源闸（Flask test_client 模拟来源 IP）----
c = admin.app.test_client()
with admin.app.test_request_context('/'):
    admin.request.remote_addr = '127.0.0.1'
    chk('local mode allows loopback', admin._admin_remote_allowed('local'))
    chk('lan mode allows loopback', admin._admin_remote_allowed('lan'))
with admin.app.test_request_context('/'):
    admin.request.remote_addr = '192.168.1.5'
    chk('lan mode allows private', admin._admin_remote_allowed('lan'))
    chk('internet mode allows private', admin._admin_remote_allowed('internet'))
with admin.app.test_request_context('/'):
    admin.request.remote_addr = '8.8.8.8'
    chk('lan mode blocks wan', not admin._admin_remote_allowed('lan'))
    chk('internet mode allows wan', admin._admin_remote_allowed('internet'))

# ---- admin-mode API 校验（未登录=401，登录后值校验）----
r = c.post('/api/admin/admin-mode', json={'mode': 'lan'})
chk('admin-mode unauth 401', r.status_code == 401)

# 伪造登录态：直接调 require_admin 覆盖
_orig = admin.require_admin
admin.require_admin = lambda: 'tester'
r = c.post('/api/admin/admin-mode', json={'mode': 'bogus'})
chk('admin-mode bogus 400', r.status_code == 400)
r = c.post('/api/admin/admin-mode', json={'mode': 'lan'})
chk('admin-mode set lan 200', r.status_code == 200 and r.get_json().get('mode') == 'lan')
cfg = admin.load_config()
chk('config admin_mode=lan written', cfg.get('admin_mode') == 'lan')
chk('admin_host legacy field cleared', 'admin_host' not in cfg)
r = c.post('/api/admin/admin-mode', json={'mode': 'local'})
chk('admin-mode set local 200', r.status_code == 200 and r.get_json().get('mode') == 'local')
admin.require_admin = _orig

print('---')
print('TOTAL FAIL:', len(fail), fail)
sys.exit(1 if fail else 0)

# -*- coding: utf-8 -*-
# 2026-12-14 before_request 全链补测：lan 模式公网来源 403、内网/本机放行
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'src'))
sys.stdout.reconfigure(encoding='utf-8', errors='replace')
import admin

fail = []
def chk(name, cond):
    print(('PASS' if cond else 'FAIL'), name)
    if not cond:
        fail.append(name)

c = admin.app.test_client()
admin._FORCE_MODE = None

# 强制 mode（不动真实 config）：monkeypatch _admin_mode
for mode, rip, expect in [
    ('lan', '127.0.0.1', 200), ('lan', '192.168.1.5', 200), ('lan', '8.8.8.8', 403),
    ('internet', '8.8.8.8', 200), ('local', '192.168.1.5', 403), ('local', '127.0.0.1', 200),
]:
    admin._admin_mode = lambda _cfg=None, _m=mode: _m
    r = c.get('/', environ_base={'REMOTE_ADDR': rip})
    chk('GET / mode=%s from %s -> %d (expect %d)' % (mode, rip, r.status_code, expect), r.status_code == expect or (expect == 200 and r.status_code in (200, 302)))
    r2 = c.get('/api/admin/state', environ_base={'REMOTE_ADDR': rip})
    if expect == 403:
        exp2 = 403
    else:
        exp2 = 401
    chk('GET state mode=%s from %s -> %d (expect %d)' % (mode, rip, r2.status_code, exp2), r2.status_code == exp2)

print('---')
print('TOTAL FAIL:', len(fail), fail)
sys.exit(1 if fail else 0)

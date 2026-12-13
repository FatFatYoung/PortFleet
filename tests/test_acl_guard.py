# -*- coding: utf-8 -*-
"""ACL 幽灵授权回归（2026-12-14 抓的"暂无普通用户也能保存成功"）：
1) 空名/占位文案/不存在用户/管理员账号 一律拒授（fail-closed）
2) 真实普通用户可正常授权
3) init_db 幂等清孤儿授权（历史幽灵行兜底）
隔离临时库，不碰工作配置。"""
import os, sys, json, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(os.path.dirname(HERE), 'src')
sys.path.insert(0, SRC)

import admin  # noqa: E402

tmp = tempfile.mkdtemp(prefix='pf_acl_')
admin.CONFIG_PATH = os.path.join(tmp, 'config.json')
admin.DB_PATH = os.path.join(tmp, 'gateway.db')
admin.ADMIN_STATE_PATH = os.path.join(tmp, 'admin_port_state.json')
admin.AUTH_STATE_PATH = os.path.join(tmp, 'auth_state.json')
with open(admin.CONFIG_PATH, 'w', encoding='utf-8') as f:
    json.dump({'admin_port': 28765}, f)

admin.init_db()
c = admin.app.test_client()
r = c.post('/api/admin/login', json={'username': 'admin', 'password': 'admin'})
assert r.get_json().get('ok'), 'admin login failed: %s' % r.get_data()

# 1) 幽灵授权三连拒
for ghost in ('', '暂无普通用户', 'No regular users yet', 'nonexistent'):
    r = c.post('/api/admin/user-ports', json={'username': ghost, 'ports': [80]})
    assert r.status_code == 400 and not r.get_json().get('ok'), \
        'ghost ACL accepted: %r -> %s' % (ghost, r.get_data())
print('ghost_rejected: ok (%d cases)' % 4)

# 2) 管理员账号拒授（admin 不作访问账号口径）
r = c.post('/api/admin/user-ports', json={'username': 'admin', 'ports': [80]})
assert r.status_code == 400, 'admin account ACL accepted: %s' % r.get_data()
print('admin_rejected: ok')

# 3) 真实普通用户正常授权 + 端口整数容错
r = c.post('/api/admin/users', json={'action': 'add', 'username': 'tester', 'password': 'pw1234'})
assert r.get_json().get('ok'), 'user add failed: %s' % r.get_data()
r = c.post('/api/admin/user-ports', json={'username': 'tester', 'ports': [80, '443', 'bad', None]})
assert r.get_json().get('ok'), 'real user ACL rejected: %s' % r.get_data()
db = __import__('sqlite3').connect(admin.DB_PATH)
rows = [x[0] for x in db.execute(
    'SELECT port FROM user_ports WHERE username=? ORDER BY port', ('tester',)).fetchall()]
db.close()
assert rows == [80, 443], 'unexpected ports: %r' % rows
print('real_user_saved: ok (ports=%r)' % rows)

# 4) init_db 孤儿清理（历史幽灵行兜底）
db = __import__('sqlite3').connect(admin.DB_PATH)
db.execute("INSERT OR IGNORE INTO user_ports (username,port) VALUES ('暂无普通用户', 1)")
db.commit()
db.close()
admin.init_db()
db = __import__('sqlite3').connect(admin.DB_PATH)
n = db.execute("SELECT COUNT(*) FROM user_ports WHERE username='暂无普通用户'").fetchone()[0]
kept = db.execute("SELECT COUNT(*) FROM user_ports WHERE username='tester'").fetchone()[0]
db.close()
assert n == 0, 'orphan ACL not cleaned'
assert kept == 2, 'real ACL lost by cleanup: %d' % kept
print('orphan_cleanup: ok (ghost=%d kept=%d)' % (n, kept))

print('ALL PASS')

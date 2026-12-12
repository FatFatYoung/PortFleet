# -*- coding: utf-8 -*-
"""登录会话"先入为主"规则单元测试（2026-12-11 杨总规则）：
同账号已有活跃会话时，同设备（IP 相同）可继续登录（重登/多端口），
异设备拒登；出路仅两条：先入者主动退出（logout 真删会话）、管理员强制下线（kick 全清）。
直接运行：python tests/test_login_policy.py
"""
import os, sys, sqlite3, time

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(os.path.dirname(HERE), 'src')
sys.path.insert(0, SRC)
sys.stdout.reconfigure(encoding='utf-8', errors='replace')

import admin as a

FAILED = []


def check(name, cond, detail=''):
    if cond:
        print('PASS %s' % name)
    else:
        print('FAIL %s %s' % (name, detail))
        FAILED.append(name)


# 测试替身：隔离真实 config / 审计落盘
a.load_config = lambda: {'session_hours': 4, 'admin_session_hours': 12}
a.admin_audit = lambda *args, **kwargs: None


def new_db():
    db = sqlite3.connect(':memory:')
    db.row_factory = sqlite3.Row
    db.execute('''CREATE TABLE sessions (
        token TEXT PRIMARY KEY, username TEXT NOT NULL, scope TEXT NOT NULL,
        expires_at INTEGER NOT NULL, created_at INTEGER NOT NULL,
        client_ip TEXT, user_agent TEXT)''')
    db.execute('CREATE TABLE hb_pages (username TEXT, page_id TEXT, ts INTEGER, PRIMARY KEY (username,page_id))')
    db.execute('CREATE TABLE hb_touch (username TEXT PRIMARY KEY, ts INTEGER)')
    return db


S = a.create_session

# ---- 1. 首登放行 + 时长口径（admin 12h）----
db = new_db()
t1, secs, err = S(db, 'u1', 'admin', client_ip='1.1.1.1', user_agent='UA-A')
check('C1 first login ok + admin ttl 12h', bool(t1) and err is None and secs == 12 * 3600, str((t1, secs, err)))

# ---- 2. 异设备拒登（先入为主）：文案=2026-12-12 杨总定稿，按 ui_lang 出语言 ----
t2, _, err2 = S(db, 'u1', 'admin', client_ip='2.2.2.2', user_agent='UA-B')
check('C2 cross-device rejected (先入为主)', t2 is None and (
       a.LOGIN_ELSEWHERE_MSG['zh'] == '该账号已在其他设备登录。如非本人操作，'
                                     '请联系管理员处理并及时修改密码。'
       and 'signed in on another device' in a.LOGIN_ELSEWHERE_MSG['en']
       and err2 in (a.LOGIN_ELSEWHERE_MSG['zh'], a.LOGIN_ELSEWHERE_MSG['en'])), str(err2))

# ---- 3. 同设备重登/多端口共存（两 token 都活着）----
t3, _, err3 = S(db, 'u1', 'admin', client_ip='1.1.1.1', user_agent='UA-A')
alive = db.execute('SELECT COUNT(*) c FROM sessions WHERE username=?', ('u1',)).fetchone()['c']
check('C3 same-device re-login ok + coexist', bool(t3) and err3 is None and alive == 2,
      'alive=%s err=%s' % (alive, err3))

# ---- 4. scope 隔离 + gateway 时长 4h ----
db2 = new_db()
tg, secsg, errg = S(db2, 'u1', 'gateway', client_ip='1.1.1.1')
t4, secs4, err4 = S(db2, 'u1', 'admin', client_ip='2.2.2.2')
check('C4 scope isolated + gateway ttl 4h', bool(t4) and err4 is None and errg is None
      and bool(tg) and secsg == 4 * 3600 and secs4 == 12 * 3600, str((errg, err4, secsg, secs4)))

# ---- 5. 旧版会话（无设备信息）被顶替而非误拒 ----
db3 = new_db()
db3.execute('INSERT INTO sessions (token,username,scope,expires_at,created_at) VALUES (?,?,?,?,?)',
            ('legacy', 'u1', 'admin', int(time.time()) + 600, int(time.time())))
db3.commit()
t5, _, err5 = S(db3, 'u1', 'admin', client_ip='3.3.3.3')
left = db3.execute('SELECT COUNT(*) c FROM sessions WHERE token=?', ('legacy',)).fetchone()['c']
check('C5 legacy session replaced, not blocking', bool(t5) and err5 is None and left == 0,
      'left=%s err=%s' % (left, err5))

# ---- 6. 过期会话不挡新设备 ----
db4 = new_db()
db4.execute('INSERT INTO sessions (token,username,scope,expires_at,created_at,client_ip) VALUES (?,?,?,?,?,?)',
            ('old', 'u1', 'admin', int(time.time()) - 10, int(time.time()) - 100, '9.9.9.9'))
db4.commit()
t6, _, err6 = S(db4, 'u1', 'admin', client_ip='4.4.4.4')
check('C6 expired session does not block', bool(t6) and err6 is None, str(err6))

# ---- 7. 异设备被拒后原会话不受影响 ----
check('C7 first token untouched by reject',
      db.execute('SELECT COUNT(*) c FROM sessions WHERE token=?', (t1,)).fetchone()['c'] == 1)

# ---- 8. logout 真释放（走真实路由）：先入者主动退出后异设备可登 ----
db5 = new_db()
tk, _, _ = S(db5, 'u1', 'admin', client_ip='1.1.1.1')
a.get_db = lambda: db5
client = a.app.test_client()
client.set_cookie('portfleet_token', tk)
r = client.post('/api/admin/logout')
ok8a = (r.get_json() or {}).get('ok') is True
gone = db5.execute('SELECT COUNT(*) c FROM sessions WHERE token=?', (tk,)).fetchone()['c']
t8, _, err8 = S(db5, 'u1', 'admin', client_ip='2.2.2.2')
check('C8 logout deletes session & frees account', ok8a and gone == 0 and bool(t8) and err8 is None,
      'gone=%s err=%s' % (gone, err8))

# ---- 9. 强制下线全清（走真实路由）：kick 后异设备可登 ----
db6 = new_db()
S(db6, 'u1', 'admin', client_ip='1.1.1.1')
S(db6, 'u1', 'gateway', client_ip='1.1.1.1')
a.get_db = lambda: db6
a.require_admin = lambda: 'admin'
a.require_admin_pw = lambda data: None
r = client.post('/api/admin/kick', json={'username': 'u1'})
ok9a = (r.get_json() or {}).get('ok') is True
left9 = db6.execute('SELECT COUNT(*) c FROM sessions WHERE username=?', ('u1',)).fetchone()['c']
t9, _, err9 = S(db6, 'u1', 'admin', client_ip='5.5.5.5')
check('C9 admin kick revokes all scopes & frees account', ok9a and left9 == 0 and bool(t9) and err9 is None,
      'left=%s err=%s' % (left9, err9))

# ---- 10. 不同账号互不干扰 ----
db7 = new_db()
S(db7, 'u1', 'admin', client_ip='1.1.1.1')
t10, _, err10 = S(db7, 'u2', 'admin', client_ip='1.1.1.1')
check('C10 different accounts unaffected', bool(t10) and err10 is None, str(err10))

print('=' * 50)
# ---- 11. 登录下发会话 cookie（无 Max-Age/Expires）：关浏览器即失效 ----
db8 = new_db()
db8.execute('''CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL,
             password_hash TEXT NOT NULL, is_admin INTEGER DEFAULT 0,
             must_change_password INTEGER DEFAULT 0, created_at INTEGER)''')
db8.execute('INSERT INTO users (username,password_hash,is_admin,must_change_password,created_at) VALUES (?,?,?,?,?)',
            ('u1', a.hash_password('pw123'), 1, 0, int(time.time())))
db8.commit()
a.get_db = lambda: db8
a.clear_fail = lambda k: None
a.record_fail = lambda k: None
r11 = client.post('/api/admin/login', json={'username': 'u1', 'password': 'pw123'})
sc = (r11.headers.get('Set-Cookie') or '')
check('C11 login Set-Cookie is session cookie (no Max-Age/Expires)',
      (r11.get_json() or {}).get('ok') is True and 'portfleet_token=' in sc
      and 'max-age' not in sc.lower() and 'expires' not in sc.lower(), sc[:140])

# ---- 12. 服务启动=清空全部会话（重启一律重新登录）----
db9 = new_db()
S(db9, 'u1', 'admin', client_ip='1.1.1.1')
S(db9, 'u2', 'gateway', client_ip='2.2.2.2')
n12 = a.clear_all_sessions(db9)
left12 = db9.execute('SELECT COUNT(*) c FROM sessions').fetchone()['c']
check('C12 boot clears all sessions (restart = re-login)', n12 == 2 and left12 == 0,
      'cleared=%s left=%s' % (n12, left12))

print('TOTAL 12, FAILED %d' % len(FAILED))
sys.exit(1 if FAILED else 0)

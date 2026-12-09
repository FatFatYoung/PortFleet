# -*- coding: utf-8 -*-
"""PortFleet admin.py - 管理后台(固定端口) + 认证API + SQLite"""
import os, sys, json, sqlite3, hashlib, secrets, time, threading, socket
from functools import wraps
from flask import Flask, request, render_template, redirect, make_response, jsonify, g

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if getattr(sys, 'frozen', False):
    BASE_DIR = os.path.join(os.path.dirname(sys.executable), 'src')
CONFIG_PATH = os.path.join(BASE_DIR, 'config.json')
DB_PATH = os.path.join(BASE_DIR, 'gateway.db')
PAGES_DIR = os.path.join(BASE_DIR, 'pages')
AUTH_STATE_PATH = os.path.join(BASE_DIR, 'auth_state.json')
ADMIN_STATE_PATH = os.path.join(BASE_DIR, 'admin_port_state.json')
VERSION = '1.0.0.0'

def write_admin_state(port):
    tmp = ADMIN_STATE_PATH + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump({'admin_port': port, 'version': VERSION}, f)
    os.replace(tmp, ADMIN_STATE_PATH)

app = Flask(__name__, template_folder=PAGES_DIR)

# ---------------- config ----------------
_config_lock = threading.RLock()

def load_config():
    with _config_lock:
        with open(CONFIG_PATH, 'r', encoding='utf-8') as f:
            return json.load(f)

def save_config(cfg):
    with _config_lock:
        tmp = CONFIG_PATH + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
        os.replace(tmp, CONFIG_PATH)

# ---------------- db ----------------
def get_db():
    if 'db' not in g:
        conn = sqlite3.connect(DB_PATH, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute('PRAGMA journal_mode=WAL')
        g.db = conn
    return g.db

@app.teardown_appcontext
def close_db(_):
    db = g.pop('db', None)
    if db:
        db.close()

def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.executescript('''
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        is_admin INTEGER DEFAULT 0,
        must_change_password INTEGER DEFAULT 0,
        created_at INTEGER
    );
    CREATE TABLE IF NOT EXISTS sessions (
        token TEXT PRIMARY KEY,
        username TEXT NOT NULL,
        scope TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        created_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS hb_pages (
        username TEXT NOT NULL,
        page_id TEXT NOT NULL,
        ts INTEGER NOT NULL,
        PRIMARY KEY (username, page_id)
    );
    CREATE TABLE IF NOT EXISTS hb_touch (
        username TEXT PRIMARY KEY,
        ts INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS user_ports (
        username TEXT NOT NULL,
        port INTEGER NOT NULL,
        PRIMARY KEY (username, port)
    );
    ''')
    cur = conn.execute('SELECT COUNT(*) FROM users WHERE is_admin=1')
    if cur.fetchone()[0] == 0:
        conn.execute('INSERT INTO users (username,password_hash,is_admin,must_change_password,created_at) VALUES (?,?,?,?,?)',
                     ('admin', hash_password('admin'), 1, 1, int(time.time())))
    conn.commit()
    conn.close()

def hash_password(password):
    salt = secrets.token_hex(16)
    it = 260000
    dk = hashlib.pbkdf2_hmac('sha256', password.encode(), bytes.fromhex(salt), it)
    return 'pbkdf2_sha256$%d$%s$%s' % (it, salt, dk.hex())

def verify_password(stored, password):
    try:
        algo, it, salt, h = stored.split('$')
        if algo != 'pbkdf2_sha256':
            return False
        dk = hashlib.pbkdf2_hmac('sha256', password.encode(), bytes.fromhex(salt), int(it))
        return secrets.compare_digest(dk.hex(), h)
    except Exception:
        return False

# ---------------- rate limit ----------------
_fail_lock = threading.Lock()
_fail_log = {}

def rate_limited(key, limit=5, window=300):
    now = time.time()
    with _fail_lock:
        arr = _fail_log.setdefault(key, [])
        arr[:] = [t for t in arr if now - t < window]
        return len(arr) >= limit

def record_fail(key):
    with _fail_lock:
        _fail_log.setdefault(key, []).append(time.time())

def clear_fail(key):
    with _fail_lock:
        _fail_log.pop(key, None)

# ---------------- session ----------------
def session_seconds(cfg, scope='gateway'):
    """认证有效时长（秒）：session_minutes 优先（管理页按分钟配置），旧 session_hours 兼容"""
    if scope == 'admin':
        return int(cfg.get('admin_session_hours', 12)) * 3600
    if cfg.get('session_minutes') is not None:
        return max(60, int(cfg['session_minutes']) * 60)
    return int(cfg.get('session_hours', 4)) * 3600


def create_session(db, username, scope):
    cfg = load_config()
    secs = session_seconds(cfg, scope)
    token = secrets.token_hex(32)
    now = int(time.time())
    db.execute('INSERT INTO sessions (token,username,scope,expires_at,created_at) VALUES (?,?,?,?,?)',
               (token, username, scope, now + secs, now))
    db.commit()
    return token, secs

def get_session(db, token, scope):
    if not token:
        return None
    row = db.execute('SELECT username,expires_at FROM sessions WHERE token=? AND scope=?', (token, scope)).fetchone()
    if not row or row['expires_at'] < time.time():
        return None
    return row['username']

# ---------------- local only ----------------
def local_only(fn):
    @wraps(fn)
    def wrapper(*a, **k):
        ip = request.remote_addr or ''
        if ip not in ('127.0.0.1', '::1'):
            return jsonify(ok=False, error='forbidden'), 403
        return fn(*a, **k)
    return wrapper

# ---------------- admin auth ----------------
def require_admin():
    token = request.cookies.get(load_config().get('cookie_name', 'portfleet_token'))
    db = get_db()
    user = get_session(db, token, 'admin')
    return user

# ---------------- routes: 管理页 ----------------
@app.route('/')
def index():
    user = require_admin()
    return render_template('admin.html', VERSION=VERSION, logged_in='1' if user else '0',
                           LANG=load_config().get('ui_lang', 'en'))

# ---------------- routes: gw 内部 API (Node 网关调用) ----------------
@app.route('/api/gw-auth', methods=['POST'])
@local_only
def gw_auth():
    data = request.get_json(force=True, silent=True) or {}
    db = get_db()
    user = get_session(db, data.get('token'), 'gateway')
    if not user:
        return jsonify(valid=False)
    # 滑动续期：剩余不足一半有效期才写库（节流）
    row = db.execute('SELECT expires_at FROM sessions WHERE token=?', (data.get('token'),)).fetchone()
    now = int(time.time())
    cfg = load_config()
    secs = session_seconds(cfg)
    if row and row['expires_at'] - now < secs // 2:
        db.execute('UPDATE sessions SET expires_at=? WHERE token=?', (now + secs, data.get('token')))
    # 在线痕迹：每次认证请求即刷新（页面请求/心跳都经过这里）
    db.execute('INSERT INTO hb_touch (username,ts) VALUES (?,?) ON CONFLICT(username) DO UPDATE SET ts=excluded.ts',
               (user, now))
    db.commit()
    sweep_presence(db)
    return jsonify(valid=True, username=user)

@app.route('/api/gw-login', methods=['POST'])
@local_only
def gw_login():
    data = request.get_json(force=True, silent=True) or {}
    username = (data.get('username') or '').strip()
    password = data.get('password') or ''
    key = 'login:' + (request.remote_addr or '') + ':' + username
    if rate_limited(key):
        return jsonify(valid=False, error='尝试过于频繁，请 5 分钟后再试')
    db = get_db()
    row = db.execute('SELECT * FROM users WHERE username=?', (username,)).fetchone()
    if not row or not verify_password(row['password_hash'], password):
        record_fail(key)
        return jsonify(valid=False)
    clear_fail(key)
    if row['username'] == 'admin':
        # 仅默认管理员账号 admin 不作为网站访问账号（2026-12-08 杨总确认语义：不是所有管理员）
        return jsonify(valid=False, error='默认管理员账号不能作为网站访问账号')
    token, _ = create_session(db, username, 'gateway')
    return jsonify(valid=True, token=token, must_change=bool(row['must_change_password']))

# ---------------- 在线状态（页面心跳） ----------------
def sweep_presence(db):
    """痕迹清扫：崩溃/断电/丢 beacon 的，痕迹过期即切断（关页 beacon 到达 = 立即切断）。
    90s 阈值：后台标签页定时器被 Chrome 节流到约 1 次/分钟，留 30s 余量不误伤后台页。"""
    now = int(time.time())
    db.execute('DELETE FROM hb_pages WHERE ts < ?', (now - 90,))
    for row in db.execute('SELECT username FROM hb_touch WHERE ts < ?', (now - 90,)).fetchall():
        u = row['username']
        if not db.execute('SELECT 1 FROM hb_pages WHERE username=? LIMIT 1', (u,)).fetchone():
            db.execute('DELETE FROM sessions WHERE username=? AND scope=?', (u, 'gateway'))
            db.execute('DELETE FROM hb_touch WHERE username=?', (u,))
    db.commit()


@app.route('/api/gw-heartbeat', methods=['POST'])
@local_only
def gw_heartbeat():
    data = request.get_json(force=True, silent=True) or {}
    user = (data.get('username') or '').strip()
    page = (data.get('page_id') or '').strip()[:64]
    if not user or not page:
        return jsonify(ok=False)
    db = get_db()
    db.execute('INSERT INTO hb_pages (username,page_id,ts) VALUES (?,?,?) '
               'ON CONFLICT(username,page_id) DO UPDATE SET ts=excluded.ts',
               (user, page, int(time.time())))
    db.commit()
    return jsonify(ok=True)


@app.route('/api/gw-page-close', methods=['POST'])
@local_only
def gw_page_close():
    data = request.get_json(force=True, silent=True) or {}
    user = (data.get('username') or '').strip()
    page = (data.get('page_id') or '').strip()[:64]
    if not user or not page:
        return jsonify(ok=False)
    db = get_db()
    db.execute('DELETE FROM hb_pages WHERE username=? AND page_id=?', (user, page))
    left = db.execute('SELECT COUNT(*) AS n FROM hb_pages WHERE username=?', (user,)).fetchone()['n']
    cut = not left
    if cut:
        # 全部标签页已关闭 → 立即切断该用户的连接状态，下次访问需重新验证
        db.execute('DELETE FROM sessions WHERE username=? AND scope=?', (user, 'gateway'))
        db.execute('DELETE FROM hb_touch WHERE username=?', (user,))
    db.commit()
    return jsonify(ok=True, disconnected=cut)


@app.route('/api/gw-check-port', methods=['POST'])
@local_only
def gw_check_port():
    data = request.get_json(force=True, silent=True) or {}
    db = get_db()
    username = get_session(db, data.get('token'), 'gateway')
    if not username:
        return jsonify(authorized=False)
    port = int(data.get('port', 0))
    row = db.execute('SELECT is_admin FROM users WHERE username=?', (username,)).fetchone()
    if row and row['is_admin']:
        return jsonify(authorized=True, username=username)
    ok = db.execute('SELECT 1 FROM user_ports WHERE username=? AND port=?', (username, port)).fetchone()
    return jsonify(authorized=bool(ok), username=username)

@app.route('/api/gw-change-password', methods=['POST'])
@local_only
def gw_change_password():
    data = request.get_json(force=True, silent=True) or {}
    username = (data.get('username') or '').strip()
    old_password = data.get('old_password') or ''
    new_password = data.get('new_password') or ''
    new_password2 = data.get('new_password2') or ''
    key = 'cp:' + (request.remote_addr or '') + ':' + username
    if rate_limited(key):
        return jsonify(ok=False, error='尝试过于频繁，请 5 分钟后再试')
    if len(new_password) < 4:
        return jsonify(ok=False, error='新密码至少 4 位')
    if new_password != new_password2:
        return jsonify(ok=False, error='两次输入的新密码不一致')
    if new_password == old_password:
        return jsonify(ok=False, error='新密码不能与原密码相同')
    db = get_db()
    row = db.execute('SELECT * FROM users WHERE username=?', (username,)).fetchone()
    if not row or not verify_password(row['password_hash'], old_password):
        record_fail(key)
        return jsonify(ok=False, error='用户名或原密码错误')
    db.execute('UPDATE users SET password_hash=?, must_change_password=0 WHERE username=?',
               (hash_password(new_password), username))
    db.execute('DELETE FROM sessions WHERE username=?', (username,))
    db.commit()
    clear_fail(key)
    return jsonify(ok=True)

@app.route('/api/gw-auth-state', methods=['GET'])
@local_only
def gw_auth_state():
    try:
        with open(AUTH_STATE_PATH, 'r', encoding='utf-8') as f:
            return jsonify(ok=True, **json.load(f))
    except Exception:
        return jsonify(ok=False)

# ---------------- routes: 管理 API ----------------
@app.route('/api/admin/login', methods=['POST'])
def admin_login():
    data = request.get_json(force=True, silent=True) or {}
    username = (data.get('username') or '').strip()
    password = data.get('password') or ''
    key = 'alogin:' + (request.remote_addr or '') + ':' + username
    if rate_limited(key):
        return jsonify(ok=False, error='尝试过于频繁，请 5 分钟后再试')
    db = get_db()
    row = db.execute('SELECT * FROM users WHERE username=? AND is_admin=1', (username,)).fetchone()
    if not row or not verify_password(row['password_hash'], password):
        record_fail(key)
        return jsonify(ok=False, error='账号或密码错误')
    clear_fail(key)
    token, max_age = create_session(db, username, 'admin')
    resp = jsonify(ok=True, must_change=bool(row['must_change_password']))
    resp.set_cookie(load_config().get('cookie_name', 'portfleet_token'), token,
                    max_age=max_age, httponly=True, samesite='Lax', path='/')
    return resp

@app.route('/api/admin/logout', methods=['POST'])
def admin_logout():
    resp = jsonify(ok=True)
    resp.set_cookie(load_config().get('cookie_name', 'portfleet_token'), '', max_age=0, path='/')
    return resp

@app.route('/api/admin/state', methods=['GET'])
def admin_state():
    user = require_admin()
    if not user:
        return jsonify(ok=False, error='unauthorized'), 401
    cfg = load_config()
    db = get_db()
    users = [dict(u) for u in db.execute('SELECT username,is_admin FROM users ORDER BY is_admin DESC, username')]
    acl = {}
    for u in users:
        if not u['is_admin']:
            acl[u['username']] = [r['port'] for r in db.execute('SELECT port FROM user_ports WHERE username=?', (u['username'],))]
    auth_port, auth_next, auth_next_ts = 0, '', 0
    try:
        with open(AUTH_STATE_PATH, 'r', encoding='utf-8') as f:
            st = json.load(f)
            auth_port = st.get('port', 0)
            auth_next_ts = int(st.get('next_rotate', 0))
            auth_next = time.strftime('%H:%M:%S', time.localtime(auth_next_ts))
    except Exception:
        pass
    rd_ok, rd_detail = False, ''
    try:
        with open(os.path.join(BASE_DIR, 'redirector_status.json'), 'r', encoding='utf-8') as f:
            st = json.load(f)
        if time.time() - float(st.get('ts', 0)) <= 15:
            rd_ok = bool(st.get('driver_ok'))
            rd_detail = st.get('detail', '')
        else:
            rd_detail = '心跳超时'
    except Exception:
        rd_detail = '无状态心跳'
    now_ts = int(time.time())
    db2 = get_db()
    online = set()
    for r2 in db2.execute('SELECT username FROM hb_pages WHERE ts > ?', (now_ts - 30,)):
        online.add(r2['username'])
    for r2 in db2.execute('SELECT username FROM hb_touch WHERE ts > ?', (now_ts - 60,)):
        online.add(r2['username'])
    session_min = session_seconds(cfg) // 60
    return jsonify(ok=True, username=user, version=VERSION,
                   admin_port=cfg.get('admin_port', 28765), auth_port=auth_port,
                   auth_next_rotate=auth_next, auth_next_rotate_ts=auth_next_ts,
                   auth_rotate_minutes=cfg.get('auth_rotate_minutes', 30),
                   session_minutes=session_min,
                   online_users=len(online),
                   ports=cfg.get('gateway_ports', []),
                   users=[{'username': u['username'], 'is_admin': bool(u['is_admin']),
                           'online': u['username'] in online} for u in users],
                   acl=acl, gateway_running=True, redirector_running=rd_ok,
                   redirector_detail=rd_detail)

@app.route('/api/admin/rotate', methods=['POST'])
def admin_rotate():
    """立即轮换：代打认证服务的 /api/rotate + /api/reschedule（跨进程走本机 HTTP）"""
    user = require_admin()
    if not user:
        return jsonify(ok=False, error='unauthorized'), 401
    try:
        with open(AUTH_STATE_PATH, 'r', encoding='utf-8') as f:
            ap = int(json.load(f).get('port', 0))
    except Exception:
        ap = 0
    if not ap:
        return jsonify(ok=False, error='认证服务未运行')
    import urllib.request
    cfg = load_config()
    try:
        for path, body in (('/api/rotate', {}),
                           ('/api/reschedule', {'username': user,
                                                'rotate_minutes': int(cfg.get('auth_rotate_minutes', 30))})):
            req = urllib.request.Request('http://127.0.0.1:%d%s' % (ap, path),
                                         data=json.dumps(body).encode('utf-8'),
                                         headers={'Content-Type': 'application/json'})
            with urllib.request.urlopen(req, timeout=5) as r2:
                r2.read()
        return jsonify(ok=True)
    except Exception as e:
        return jsonify(ok=False, error='轮换失败：%s' % e)


@app.route('/api/admin/ports', methods=['POST'])
def admin_ports():
    if not require_admin():
        return jsonify(ok=False, error='unauthorized'), 401
    data = request.get_json(force=True, silent=True) or {}
    cfg = load_config()
    ports = cfg.get('gateway_ports', [])
    if data.get('action') == 'del':
        err = require_admin_pw(data)
        if err:
            return err
    if data.get('action') == 'add':
        try:
            listen = int(data.get('listen'))
            target = (data.get('target') or '').strip()
        except Exception:
            return jsonify(ok=False, error='参数错误')
        if not (1 <= listen <= 65535):
            return jsonify(ok=False, error='端口范围 1-65535')
        if 47000 <= listen <= 47999:
            return jsonify(ok=False, error='端口 47000-47999 为网关保留段')
        if target and not target.startswith(('http://', 'https://')):
            return jsonify(ok=False, error='目标地址须以 http:// 或 https:// 开头（留空 = 自动 http://127.0.0.1:对外端口）')
        if any(p['listen'] == listen for p in ports):
            return jsonify(ok=False, error='端口已被接管')
        if listen == cfg.get('admin_port', 28765):
            return jsonify(ok=False, error='与管理端口冲突')
        ports.append({'name': data.get('name') or '', 'listen': listen, 'target': target,
                      'scheme': data.get('scheme') or 'http'})
    elif data.get('action') == 'del':
        idx = int(data.get('index', -1))
        if 0 <= idx < len(ports):
            ports.pop(idx)
        else:
            return jsonify(ok=False, error='索引错误')
    else:
        return jsonify(ok=False, error='未知操作')
    cfg['gateway_ports'] = ports
    save_config(cfg)
    return jsonify(ok=True)

@app.route('/api/admin/users', methods=['POST'])
def admin_users():
    if not require_admin():
        return jsonify(ok=False, error='unauthorized'), 401
    data = request.get_json(force=True, silent=True) or {}
    db = get_db()
    action = data.get('action')
    username = (data.get('username') or '').strip()
    if action == 'del':
        err = require_admin_pw(data)
        if err:
            return err
    if action == 'add':
        password = data.get('password') or ''
        if not username or len(password) < 4:
            return jsonify(ok=False, error='账号必填且密码至少 4 位')
        try:
            db.execute('INSERT INTO users (username,password_hash,is_admin,must_change_password,created_at) VALUES (?,?,?,?,?)',
                       (username, hash_password(password), 1 if data.get('is_admin') else 0, 0, int(time.time())))
            db.commit()
        except sqlite3.IntegrityError:
            return jsonify(ok=False, error='账号已存在')
    elif action == 'del':
        if username == require_admin():
            return jsonify(ok=False, error='不能删除自己')
        db.execute('DELETE FROM users WHERE username=?', (username,))
        db.execute('DELETE FROM user_ports WHERE username=?', (username,))
        db.execute('DELETE FROM sessions WHERE username=?', (username,))
        db.commit()
    elif action == 'reset':
        password = data.get('password') or ''
        if len(password) < 4:
            return jsonify(ok=False, error='密码至少 4 位')
        db.execute('UPDATE users SET password_hash=?, must_change_password=0 WHERE username=?',
                   (hash_password(password), username))
        db.execute('DELETE FROM sessions WHERE username=?', (username,))
        db.commit()
    else:
        return jsonify(ok=False, error='未知操作')
    return jsonify(ok=True)

@app.route('/api/admin/user-ports', methods=['POST'])
def admin_user_ports():
    if not require_admin():
        return jsonify(ok=False, error='unauthorized'), 401
    data = request.get_json(force=True, silent=True) or {}
    username = (data.get('username') or '').strip()
    ports = data.get('ports') or []
    db = get_db()
    db.execute('DELETE FROM user_ports WHERE username=?', (username,))
    for p in ports:
        db.execute('INSERT OR IGNORE INTO user_ports (username,port) VALUES (?,?)', (username, int(p)))
    db.commit()
    return jsonify(ok=True)

@app.route('/api/admin/password', methods=['POST'])
def admin_password():
    user = require_admin()
    if not user:
        return jsonify(ok=False, error='unauthorized'), 401
    data = request.get_json(force=True, silent=True) or {}
    old_password = data.get('old_password') or ''
    new_password = data.get('new_password') or ''
    new_password2 = data.get('new_password2') or ''
    if len(new_password) < 4:
        return jsonify(ok=False, error='新密码至少 4 位')
    if new_password != new_password2:
        return jsonify(ok=False, error='两次输入的新密码不一致')
    if new_password == old_password:
        return jsonify(ok=False, error='新密码不能与原密码相同')
    db = get_db()
    row = db.execute('SELECT * FROM users WHERE username=?', (user,)).fetchone()
    if not row or not verify_password(row['password_hash'], old_password):
        return jsonify(ok=False, error='原密码错误')
    db.execute('UPDATE users SET password_hash=?, must_change_password=0 WHERE username=?',
               (hash_password(new_password), user))
    db.execute('DELETE FROM sessions WHERE username=? AND scope=?', (user, 'admin'))
    db.commit()
    resp = jsonify(ok=True)
    resp.set_cookie(load_config().get('cookie_name', 'portfleet_token'), '', max_age=0, path='/')
    return resp

@app.route('/api/lang', methods=['GET', 'POST'])
def ui_lang_api():
    cfg = load_config()
    if request.method == 'POST':
        data = request.get_json(force=True, silent=True) or {}
        lang = data.get('lang', '')
        if lang not in ('en', 'zh'):
            return jsonify(ok=False, error='bad lang')
        cfg['ui_lang'] = lang
        try:
            save_config(cfg)
        except Exception as e:
            return jsonify(ok=False, error='save failed: %s' % e)
        return jsonify(ok=True, lang=lang)
    return jsonify(ok=True, lang=cfg.get('ui_lang', 'en'))


@app.route('/api/admin/update-check', methods=['POST'])
def admin_update_check():
    if not require_admin():
        return jsonify(ok=False, error='unauthorized'), 401
    sys.path.insert(0, BASE_DIR)
    import updater
    data = request.get_json(force=True, silent=True) or {}
    return jsonify(ok=True, **updater.check_update(force=bool(data.get('force'))))


@app.route('/api/admin/update-run', methods=['POST'])
def admin_update_run():
    if not require_admin():
        return jsonify(ok=False, error='unauthorized'), 401
    sys.path.insert(0, BASE_DIR)
    import updater
    ok, msg = updater.do_update()
    return jsonify(ok=ok, msg=msg)


@app.route('/api/admin/config', methods=['POST'])
def admin_config():
    if not require_admin():
        return jsonify(ok=False, error='unauthorized'), 401
    data = request.get_json(force=True, silent=True) or {}
    cfg = load_config()
    changed_auth = False
    if 'auth_rotate_minutes' in data:
        try:
            v = int(data['auth_rotate_minutes'])
        except (TypeError, ValueError):
            return jsonify(ok=False, error='轮换周期必须是整数分钟')
        if not (1 <= v <= 1440):
            return jsonify(ok=False, error='轮换周期范围 1-1440 分钟')
        cfg['auth_rotate_minutes'] = v
        changed_auth = True
    if 'session_minutes' in data:
        try:
            v2 = int(data['session_minutes'])
        except (TypeError, ValueError):
            return jsonify(ok=False, error='有效时长必须是整数分钟')
        if not (5 <= v2 <= 10080):
            return jsonify(ok=False, error='有效时长范围 5-10080 分钟')
        cfg['session_minutes'] = v2
    moved = False
    if 'admin_port' in data:
        new_port = int(data['admin_port'])
        if not (1024 <= new_port <= 65535):
            return jsonify(ok=False, error='端口范围 1024-65535')
        if 47000 <= new_port <= 47999:
            return jsonify(ok=False, error='端口 47000-47999 为网关保留段')
        if 47000 <= new_port <= 47999:
            return jsonify(ok=False, error='端口 47000-47999 为网关保留段')
        if any(p['listen'] == new_port for p in cfg.get('gateway_ports', [])):
            return jsonify(ok=False, error='与接管端口冲突')
        old = cfg.get('admin_port', 28765)
        cfg['admin_port'] = new_port
        moved = (new_port != old)
    try:
        save_config(cfg)
    except Exception as e:
        return jsonify(ok=False, error='保存失败: %s' % e)
    if changed_auth:
        # 轮换周期变更 → 通知认证服务按新周期重排（不立即换端口）
        authsvc_post('/api/reschedule', {})
    return jsonify(ok=True, moved=moved)


# ---------------- 调认证服务（同机） ----------------
def authsvc_post(pathname, body):
    import urllib.request
    try:
        with open(AUTH_STATE_PATH, 'r', encoding='utf-8') as f:
            st = json.load(f)
        port = st.get('port', 0)
        if not port:
            return None
        req = urllib.request.Request(
            'http://127.0.0.1:%d%s' % (port, pathname),
            data=json.dumps(body).encode('utf-8'),
            headers={'Content-Type': 'application/json'}, method='POST')
        with urllib.request.urlopen(req, timeout=3) as resp:
            return json.loads(resp.read().decode('utf-8'))
    except Exception:
        return None


@app.route('/api/admin/auth-rotate', methods=['POST'])
def admin_auth_rotate():
    if not require_admin():
        return jsonify(ok=False, error='unauthorized'), 401
    r = authsvc_post('/api/rotate', {})
    if r and r.get('ok'):
        return jsonify(ok=True, port=r.get('port'))
    return jsonify(ok=False, error='轮换失败：认证服务无响应')

def require_admin_pw(data):
    """删除/强制下线类危险操作二次确认：校验当前登录管理员的密码（2026-12-08 杨总要求）"""
    user = require_admin()
    if not user:
        return jsonify(ok=False, error='unauthorized'), 401
    pw = (data or {}).get('pw') or ''
    if not pw:
        return jsonify(ok=False, error='危险操作需要输入管理员密码确认'), 403
    db = get_db()
    row = db.execute('SELECT password_hash FROM users WHERE username=?', (user,)).fetchone()
    if not row or not verify_password(row['password_hash'], pw):
        return jsonify(ok=False, error='管理员密码错误，操作已取消'), 403
    return None


@app.route('/api/admin/kick', methods=['POST'])
def admin_kick():
    """强制下线：立即吊销该用户的认证（会话+在线痕迹）"""
    if not require_admin():
        return jsonify(ok=False, error='unauthorized'), 401
    data = request.get_json(force=True, silent=True) or {}
    username = (data.get('username') or '').strip()
    if not username:
        return jsonify(ok=False, error='缺用户名')
    err = require_admin_pw(data)
    if err:
        return err
    db = get_db()
    db.execute('DELETE FROM sessions WHERE username=? AND scope=?', (username, 'gateway'))
    db.execute('DELETE FROM hb_pages WHERE username=?', (username,))
    db.execute('DELETE FROM hb_touch WHERE username=?', (username,))
    db.commit()
    return jsonify(ok=True)


def run_admin():
    from waitress import create_server
    cfg = load_config()
    init_db()
    port = cfg.get('admin_port', 28765)
    write_admin_state(port)
    server = create_server(app, host=cfg.get('admin_host', '0.0.0.0'), port=port, threads=8, ident='PortFleet')
    state = {'server': server, 'port': port}
    app.config['PF_STATE'] = state
    threading.Thread(target=server.run, daemon=True).start()
    print('[admin] admin console up on port', port)
    # 管理端口热生效：监听 config 变更重绑定
    def watch_admin_port():
        last = port
        while True:
            time.sleep(3)
            try:
                cur = load_config().get('admin_port', 28765)
                if cur != last:
                    old = state['server']
                    try:
                        ns = create_server(app, host=cfg.get('admin_host', '0.0.0.0'), port=cur, threads=8, ident='PortFleet')
                    except Exception:
                        # 新端口绑定失败：回滚配置
                        c2 = load_config()
                        c2['admin_port'] = last
                        save_config(c2)
                        print('[admin] port %d bind failed, rolled back to %d' % (cur, last))
                        continue
                    threading.Thread(target=ns.run, daemon=True).start()
                    state['server'] = ns
                    write_admin_state(cur)
                    time.sleep(1)
                    try:
                        old.close()
                    except Exception:
                        pass
                    print('[admin] admin port hot-swapped ->', cur)
                    last = cur
            except Exception as e:
                print('[admin] hot-swap check error:', e)
    threading.Thread(target=watch_admin_port, daemon=True).start()
    # 兜底清扫线程：切断不能依赖"进来的请求"触发——用户关完所有标签页后
    # 不会再有任何请求进来，必须有定时器兜底，否则丢 beacon 时会话永远吊着（客户现场实况）。
    def presence_loop():
        while True:
            time.sleep(15)
            try:
                conn = sqlite3.connect(DB_PATH, timeout=10)
                conn.row_factory = sqlite3.Row
                conn.execute('PRAGMA journal_mode=WAL')
                sweep_presence(conn)
                conn.close()
            except Exception as e:
                print('[admin] fallback sweep error:', e)
    threading.Thread(target=presence_loop, daemon=True).start()
    while True:
        time.sleep(3600)

if __name__ == '__main__':
    run_admin()

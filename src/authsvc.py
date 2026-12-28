# -*- coding: utf-8 -*-
"""PortFleet authsvc.py - 统一网关认证页（随机端口，每30分钟/启动时自动轮换）"""
import os, sys, re, json, time, socket, threading, secrets, sqlite3, hashlib
from flask import Flask, request, render_template, redirect, make_response, jsonify
from waitress import create_server
# 共享会话闸门（launcher 同进程先 import admin，无环）：先入为主规则统一在 create_session
from admin import create_session, _real_client_ip, clear_all_sessions, T
import policy as _policy

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if getattr(sys, 'frozen', False):
    BASE_DIR = os.path.join(os.path.dirname(sys.executable), 'src')
CONFIG_PATH = os.path.join(BASE_DIR, 'config.json')
DB_PATH = os.path.join(BASE_DIR, 'gateway.db')
PAGES_DIR = os.path.join(BASE_DIR, 'pages')
AUTH_STATE_PATH = os.path.join(BASE_DIR, 'auth_state.json')
VERSION = '2.0.0.1'

_AUTH_PREFIX_RE = re.compile(r'^/[A-Za-z0-9_-]{16,128}/\d{1,5}$')

LOG_TAG = 'auth'
LOG_DIR = os.path.join(os.path.dirname(sys.executable) if getattr(sys, 'frozen', False)
                       else os.path.dirname(os.path.abspath(__file__)), 'logs')


def _log(msg):
    """日志直写 logs/auth.log（绕开 stdout 缓冲/重定向，崩溃不丢行）"""
    line = '%s [%s] %s' % (time.strftime('%Y-%m-%d %H:%M:%S'), LOG_TAG, msg)
    try:
        os.makedirs(LOG_DIR, exist_ok=True)
        with open(os.path.join(LOG_DIR, 'auth.log'), 'a', encoding='utf-8', errors='replace') as f:
            f.write(line + '\n')
    except Exception:
        pass

app = Flask(__name__, template_folder=PAGES_DIR)

_lock = threading.RLock()
_current_server = None
_old_servers = []          # 旧端口宽限 60s 消化在途表单
_rotate_timer = None


def load_config():
    with _lock:
        with open(CONFIG_PATH, 'r', encoding='utf-8') as f:
            return json.load(f)


def _db():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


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


def pick_random_port():
    """系统分配随机空闲端口（避开接管端口/管理端口/网关保留段 47000-47999，三方互斥）"""
    try:
        cfg = load_config()
        avoid = {int(e.get('listen', 0)) for e in cfg.get('gateway_ports', [])}
        avoid.add(int(cfg.get('admin_port', 28765)))
    except Exception:
        avoid = set()
    port = 0
    for _ in range(64):
        s = socket.socket()
        s.bind(('0.0.0.0', 0))
        port = s.getsockname()[1]
        s.close()
        if port not in avoid and not (47000 <= port <= 47999):
            return port
    return port


def render(name, **kw):
    html = open(os.path.join(PAGES_DIR, name), encoding='utf-8').read()
    for k, v in kw.items():
        html = html.replace('{{%s}}' % k, str(v))
    return html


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
            tmp = CONFIG_PATH + '.tmp'
            with open(tmp, 'w', encoding='utf-8') as f:
                json.dump(cfg, f, ensure_ascii=False, indent=2)
            os.replace(tmp, CONFIG_PATH)
        except Exception as e:
            return jsonify(ok=False, error='save failed: %s' % e)
        return jsonify(ok=True, lang=lang)
    return jsonify(ok=True, lang=cfg.get('ui_lang', 'en'))


def _is_loopback_peer():
    return (request.remote_addr or '') in ('127.0.0.1', '::1')


def _inline_prefix():
    """Return validated /<token>/<port> prefix injected by local gateway.js inline proxy, else ''."""
    if not _is_loopback_peer():
        return ''
    p = (request.headers.get('X-PF-Auth-Prefix') or '').strip()
    return p if _AUTH_PREFIX_RE.match(p) else ''


def _inline_client_ip():
    """Resolve real visitor IP: trust X-PF-Client-Ip only from loopback gateway inline proxy."""
    if _is_loopback_peer():
        hdr = (request.headers.get('X-PF-Client-Ip') or '').strip()
        if hdr:
            norm = _policy.normalize_ip(hdr)
            try:
                __import__('ipaddress').ip_address(norm)
                return norm
            except Exception:
                pass
    return _real_client_ip(request)


def _inline_host():
    if _is_loopback_peer():
        h = (request.headers.get('X-PF-Original-Host') or '').strip()
        if h:
            return h
    return request.host


def _safe_next(nxt):
    s = (nxt or '/').strip()
    if s.startswith('/') or s.startswith('http://') or s.startswith('https://'):
        return s
    return '/'


# ---------------- 页面路由 ----------------
@app.route('/')
def login_page():
    nxt = _safe_next(request.args.get('next', '/'))
    err = request.args.get('error', '')
    cerr = request.args.get('change_error', '')
    prefix = _inline_prefix()
    return render('login.html', AUTH_PREFIX=prefix, NEXT=nxt, LOGIN_ERROR=err, CHANGE_ERROR=cerr, VERSION=VERSION,
                  LANG=load_config().get('ui_lang', 'en'))


@app.route('/login', methods=['POST'])
def do_login():
    username = (request.form.get('username') or '').strip()
    password = request.form.get('password') or ''
    nxt = _safe_next(request.form.get('next') or '/')
    prefix = _inline_prefix()
    conn = _db()
    row = conn.execute('SELECT * FROM users WHERE username=?', (username,)).fetchone()
    if not row or not verify_password(row['password_hash'], password):
        conn.close()
        return redirect('%s/?next=%s&error=%s' % (prefix, nxt, T('账号或密码错误', 'Incorrect account or password.')))
    if row['username'] == 'admin':
        # 仅默认管理员账号 admin 不作为网站访问账号（2026-12-08 确认语义：不是所有管理员）
        conn.close()
        return redirect('%s/?next=%s&error=%s' % (prefix, nxt, T('默认管理员账号不能作为网站访问账号', 'The default admin account cannot be used as a website sign-in account.')))
    cfg2 = load_config()
    token, secs, err = create_session(conn, username, 'gateway',
                                      client_ip=_inline_client_ip(),
                                      user_agent=request.headers.get('User-Agent') or '')
    conn.close()
    if err:
        return redirect('%s/?next=%s&error=%s' % (prefix, nxt, err))
    resp = redirect(nxt)
    # 会话 cookie（不设 Max-Age/Expires）：关浏览器即失效（2026-12-11 规则）；登录成功即清除短时跳转态 cookie
    resp.set_cookie(cfg2.get('cookie_name', 'portfleet_token'), token,
                    httponly=True, samesite='Lax', path='/')
    resp.set_cookie('pf_jump', '', max_age=0, path='/')
    return resp


@app.route('/change', methods=['POST'])
def do_change():
    username = (request.form.get('username') or '').strip()
    old_password = request.form.get('old_password') or ''
    new_password = request.form.get('new_password') or ''
    new_password2 = request.form.get('new_password2') or ''
    prefix = _inline_prefix()
    msg = ''
    if len(new_password) < 4:
        msg = T('新密码至少 4 位', 'New password must be at least 4 characters.')
    elif new_password != new_password2:
        msg = T('两次输入的新密码不一致', 'The two new passwords do not match.')
    elif new_password == old_password:
        msg = T('新密码不能与原密码相同', 'New password must be different from the current one.')
    else:
        conn = _db()
        row = conn.execute('SELECT * FROM users WHERE username=?', (username,)).fetchone()
        if not row or not verify_password(row['password_hash'], old_password):
            msg = T('用户名或原密码错误', 'Incorrect account or current password.')
        else:
            conn.execute('UPDATE users SET password_hash=?, must_change_password=0 WHERE username=?',
                         (hash_password(new_password), username))
            conn.execute('DELETE FROM sessions WHERE username=?', (username,))
            conn.commit()
            conn.close()
            return render('login.html', AUTH_PREFIX=prefix, NEXT='/', LOGIN_ERROR='', LANG=load_config().get('ui_lang', 'en'),
                          CHANGE_ERROR=T('OK：密码修改成功，请重新登录', 'OK: password changed. Please sign in again.'), VERSION=VERSION)
        conn.close()
    return redirect('%s/?change_error=%s' % (prefix, msg))


@app.route('/denied')
def denied_page():
    prefix = _inline_prefix()
    return render('denied.html', LANG=load_config().get('ui_lang', 'en'),
                  USERNAME=request.args.get('username', '-'),
                  PORT=request.args.get('port', '-'),
                  NEXT=request.args.get('next', '/'),
                  AUTH_URL=prefix or _auth_url(),
                  VERSION=VERSION)


def _auth_url():
    try:
        with open(AUTH_STATE_PATH, encoding='utf-8') as f:
            st = json.load(f)
        host = _inline_host().split(':')[0] if _inline_host() else '127.0.0.1'
        return 'http://%s:%d' % (host, st.get('port', 0))
    except Exception:
        return ''


# ---------------- 轮换机制（独立随机端口 + 随机 token 同步轮换，仅绑 127.0.0.1 由网关内联代理接管） ----------------
def rotate():
    """换新随机端口与高熵随机 token；旧端口与旧 token 保留 60s 宽限；仅监听 127.0.0.1"""
    global _current_server, _old_servers, _rotate_timer
    with _lock:
        if _rotate_timer is not None:
            try:
                _rotate_timer.cancel()
            except Exception:
                pass
        prev_port, prev_token, prev_expires = 0, '', 0
        try:
            if os.path.exists(AUTH_STATE_PATH):
                with open(AUTH_STATE_PATH, 'r', encoding='utf-8') as f:
                    old_st = json.load(f)
                if isinstance(old_st, dict) and old_st.get('port') and old_st.get('token'):
                    prev_port = int(old_st.get('port') or 0)
                    prev_token = str(old_st.get('token') or '')
                    prev_expires = int(time.time()) + 60
        except Exception:
            pass
        port = pick_random_port()
        token = secrets.token_urlsafe(24)
        server = create_server(app, host='127.0.0.1', port=port, threads=6, ident='PortFleet-Auth')
        t = threading.Thread(target=server.run, daemon=True)
        t.start()
        old = _current_server
        _current_server = server
        if old:
            _old_servers.append(old)
            threading.Timer(60.0, lambda: _retire(old)).start()
        nxt = time.time() + load_config().get('auth_rotate_minutes', 30) * 60
        state_obj = {
            'port': port,
            'token': token,
            'prev_port': prev_port,
            'prev_token': prev_token,
            'prev_expires': prev_expires,
            'next_rotate': nxt,
            'version': VERSION,
        }
        tmp = AUTH_STATE_PATH + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(state_obj, f)
        os.replace(tmp, AUTH_STATE_PATH)
        _log('auth port switched -> 127.0.0.1:%d (inline token rotated)' % port)
        _rotate_timer = threading.Timer(load_config().get('auth_rotate_minutes', 30) * 60, rotate)
        _rotate_timer.daemon = True
        _rotate_timer.start()


@app.route('/api/rotate', methods=['POST'])
def api_rotate():
    """管理员手动立即轮换认证端口（仅本机）"""
    if (request.remote_addr or '') not in ('127.0.0.1', '::1'):
        return jsonify(ok=False, error='forbidden'), 403
    rotate()
    try:
        with open(AUTH_STATE_PATH, 'r', encoding='utf-8') as f:
            st = json.load(f)
        return jsonify(ok=True, port=st.get('port', 0))
    except Exception:
        return jsonify(ok=True, port=0)


@app.route('/api/reschedule', methods=['POST'])
def api_reschedule():
    """轮换周期变更后重排定时器（不立即换端口，仅本机）"""
    global _rotate_timer
    if (request.remote_addr or '') not in ('127.0.0.1', '::1'):
        return jsonify(ok=False, error='forbidden'), 403
    with _lock:
        if _rotate_timer is not None:
            try:
                _rotate_timer.cancel()
            except Exception:
                pass
        minutes = load_config().get('auth_rotate_minutes', 30)
        nxt = time.time() + minutes * 60
        try:
            st = {}
            if os.path.exists(AUTH_STATE_PATH):
                with open(AUTH_STATE_PATH, 'r', encoding='utf-8') as f:
                    st = json.load(f)
            st['next_rotate'] = nxt
            tmp = AUTH_STATE_PATH + '.tmp'
            with open(tmp, 'w', encoding='utf-8') as f:
                json.dump(st, f)
            os.replace(tmp, AUTH_STATE_PATH)
        except Exception:
            pass
        _rotate_timer = threading.Timer(minutes * 60, rotate)
        _rotate_timer.daemon = True
        _rotate_timer.start()
    return jsonify(ok=True)


def _retire(server):
    try:
        server.close()
    except Exception:
        pass
    if server in _old_servers:
        _old_servers.remove(server)


def run_auth():
    _log('auth service started v%s' % VERSION)
    try:
        db = _db()
        _n = clear_all_sessions(db)
        db.close()
        _log('service boot: %d active session(s) cleared (restart requires re-login)' % _n)
    except Exception:
        pass
    rotate()

if __name__ == '__main__':
    run_auth()
    while True:
        time.sleep(3600)

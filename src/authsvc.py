# -*- coding: utf-8 -*-
"""PortFleet authsvc.py - 统一网关认证页（随机端口，每30分钟/启动时自动轮换）"""
import os, sys, json, time, socket, threading, secrets, sqlite3, hashlib
from flask import Flask, request, render_template, redirect, make_response, jsonify
from waitress import create_server
# 共享会话闸门（launcher 同进程先 import admin，无环）：先入为主规则统一在 create_session
from admin import create_session, _real_client_ip, clear_all_sessions, T

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if getattr(sys, 'frozen', False):
    BASE_DIR = os.path.join(os.path.dirname(sys.executable), 'src')
CONFIG_PATH = os.path.join(BASE_DIR, 'config.json')
DB_PATH = os.path.join(BASE_DIR, 'gateway.db')
PAGES_DIR = os.path.join(BASE_DIR, 'pages')
AUTH_STATE_PATH = os.path.join(BASE_DIR, 'auth_state.json')
VERSION = '1.1.0.0'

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


# ---------------- 页面路由 ----------------
@app.route('/')
def login_page():
    nxt = request.args.get('next', '/')
    err = request.args.get('error', '')
    cerr = request.args.get('change_error', '')
    return render('login.html', NEXT=nxt, LOGIN_ERROR=err, CHANGE_ERROR=cerr, VERSION=VERSION,
                  LANG=load_config().get('ui_lang', 'en'))


@app.route('/login', methods=['POST'])
def do_login():
    username = (request.form.get('username') or '').strip()
    password = request.form.get('password') or ''
    nxt = request.form.get('next') or '/'
    conn = _db()
    row = conn.execute('SELECT * FROM users WHERE username=?', (username,)).fetchone()
    if not row or not verify_password(row['password_hash'], password):
        conn.close()
        return redirect('/?next=%s&error=%s' % (nxt, T('账号或密码错误', 'Incorrect account or password.')))
    if row['username'] == 'admin':
        # 仅默认管理员账号 admin 不作为网站访问账号（2026-12-08 杨总确认语义：不是所有管理员）
        conn.close()
        return redirect('/?next=%s&error=%s' % (nxt, T('默认管理员账号不能作为网站访问账号', 'The default admin account cannot be used as a website sign-in account.')))
    cfg2 = load_config()
    token, secs, err = create_session(conn, username, 'gateway',
                                      client_ip=_real_client_ip(request),
                                      user_agent=request.headers.get('User-Agent') or '')
    conn.close()
    if err:
        return redirect('/?next=%s&error=%s' % (nxt, err))
    resp = redirect(nxt)
    # 会话 cookie（不设 Max-Age/Expires）：关浏览器即失效（2026-12-11 杨总规则）
    resp.set_cookie(cfg2.get('cookie_name', 'portfleet_token'), token,
                    httponly=True, samesite='Lax', path='/')
    return resp


@app.route('/change', methods=['POST'])
def do_change():
    username = (request.form.get('username') or '').strip()
    old_password = request.form.get('old_password') or ''
    new_password = request.form.get('new_password') or ''
    new_password2 = request.form.get('new_password2') or ''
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
            return render('login.html', NEXT='/', LOGIN_ERROR='', LANG=load_config().get('ui_lang', 'en'),
                          CHANGE_ERROR=T('OK：密码修改成功，请重新登录', 'OK: password changed. Please sign in again.'), VERSION=VERSION)
        conn.close()
    return redirect('/?change_error=%s' % msg)


@app.route('/denied')
def denied_page():
    return render('denied.html', LANG=load_config().get('ui_lang', 'en'),
                  USERNAME=request.args.get('username', '-'),
                  PORT=request.args.get('port', '-'),
                  NEXT=request.args.get('next', '/'),
                  AUTH_URL=_auth_url(),
                  VERSION=VERSION)


def _auth_url():
    try:
        with open(AUTH_STATE_PATH, encoding='utf-8') as f:
            st = json.load(f)
        host = request.host.split(':')[0] if request.host else '127.0.0.1'
        return 'http://%s:%d' % (host, st.get('port', 0))
    except Exception:
        return ''


# ---------------- 轮换机制 ----------------
def rotate():
    """换新随机端口；旧端口留 60s 宽限"""
    global _current_server, _old_servers, _rotate_timer
    with _lock:
        if _rotate_timer is not None:
            try:
                _rotate_timer.cancel()
            except Exception:
                pass
        port = pick_random_port()
        server = create_server(app, host='0.0.0.0', port=port, threads=6, ident='PortFleet-Auth')
        t = threading.Thread(target=server.run, daemon=True)
        t.start()
        old = _current_server
        _current_server = server
        if old:
            _old_servers.append(old)
            threading.Timer(60.0, lambda: _retire(old)).start()
        nxt = time.time() + load_config().get('auth_rotate_minutes', 30) * 60
        tmp = AUTH_STATE_PATH + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump({'port': port, 'next_rotate': nxt, 'version': VERSION}, f)
        os.replace(tmp, AUTH_STATE_PATH)
        _log('auth port switched -> %d' % port)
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

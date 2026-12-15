# -*- coding: utf-8 -*-
"""PortFleet admin.py - 管理后台(固定端口) + 认证API + SQLite"""
import os, sys, json, sqlite3, hashlib, secrets, time, threading, socket
import datetime
import ipaddress
from functools import wraps
from flask import Flask, request, render_template, redirect, make_response, jsonify, g
from accesslog import write_event, lan_public, is_private_ip as _is_private_ip

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if getattr(sys, 'frozen', False):
    BASE_DIR = os.path.join(os.path.dirname(sys.executable), 'src')
if os.environ.get('PF_APP_DIR'):   # 换手续副本（pf-apply.exe 住在 pf_update）显式认装机目录，路径基不跟 exe 走
    BASE_DIR = os.path.join(os.environ['PF_APP_DIR'], 'src')
CONFIG_PATH = os.path.join(BASE_DIR, 'config.json')
DB_PATH = os.path.join(BASE_DIR, 'gateway.db')
PAGES_DIR = os.path.join(BASE_DIR, 'pages')
AUTH_STATE_PATH = os.path.join(BASE_DIR, 'auth_state.json')
ADMIN_STATE_PATH = os.path.join(BASE_DIR, 'admin_port_state.json')
VERSION = '1.1.2.0'

LOG_TAG = 'admin'
LOG_DIR = os.path.join(os.path.dirname(sys.executable) if getattr(sys, 'frozen', False)
                       else os.path.dirname(os.path.abspath(__file__)), 'logs')


def _log(msg):
    """日志直写 logs/admin.log（绕开 stdout 缓冲/重定向，崩溃不丢行）"""
    line = '%s [%s] %s' % (time.strftime('%Y-%m-%d %H:%M:%S'), LOG_TAG, msg)
    try:
        os.makedirs(LOG_DIR, exist_ok=True)
        with open(os.path.join(LOG_DIR, 'admin.log'), 'a', encoding='utf-8', errors='replace') as f:
            f.write(line + '\n')
    except Exception:
        pass


def _ip(a):
    return (a or '').replace('::ffff:', '')


def _real_client_ip(req):
    # 真实客户端 IP 口径（2026-12-11 ："访客日志要客户端 IP，不要服务器 IP"）：
    # 直连 = socket 对端原样；经本机前置代理转进来的（对端只剩回环）取 X-Forwarded-For 首跳
    # / X-Real-Ip。仅信任回环代理头，外部直连伪造 XFF 不予采纳（防冒充）。gateway.js 同口径。
    # 实测（2026-12-11）：waitress 会剥掉 X-Forwarded-For（不可信代理头清洗），X-Real-Ip 透传，
    # 所以经 waitress 的链路实际走 X-Real-Ip 分支；XFF 分支留给非 waitress 部署兜底。
    peer = _ip(req.remote_addr)
    if not peer or peer in ('127.0.0.1', '::1'):
        first = (req.headers.get('X-Forwarded-For') or '').split(',')[0].strip()
        if first:
            return _ip(first)
        ri = (req.headers.get('X-Real-Ip') or '').strip()
        if ri:
            return _ip(ri)
    return peer


# _is_private_ip：内网判定收进 accesslog.is_private_ip（上方导入别名，admin/redirector 单一实现）


def _lan_public(ip):
    # 访客内网/公网双 IP（2026-12-11 "记录访客的内网ip和公网ip，两个同时存在"）：
    # 内网来源 → lan_ip=来源、public_ip=出口公网 IP（config.public_egress_ip，同一 NAT 下
    # 内网访客共享一个出口，值为空如实留空）；公网来源 → public_ip=来源、lan_ip=''（访客
    # 自己的内网 IP 在他家路由器 NAT 后 + 浏览器打码，网络层不可见）。与 gateway.js 同口径，
    # 口径实现收进 accesslog.lan_public（admin/redirector 共用单一实现）。
    ip = _ip(ip)
    try:
        egress = str(load_config().get('public_egress_ip') or '')
    except Exception:
        egress = ''
    return lan_public(ip, egress)


# 出口公网 IP 自动发现（2026-12-11 "零手动"）：内网访客的公网列=同一 NAT 出口。
# 手填 public_egress_ip 永远优先不覆盖；其余启动时后台探测（出站 HTTP 回显），IPv4 优先、
# 拿不到 v4 才落 v6（v4 专用回显站打头、双栈站兜底），结果缓存进 config（gateway 3 秒热加载
# 即得）。失败=留空下次启动再试，绝不影响启动。来源标记 public_egress_ip_auto：自动值可
# 再探升级（旧自动 v6 值无标记的按旧自动值处理，探到 v4 才覆盖）；手填值永不触碰。
_ECHO_URLS = ('https://ipv4.icanhazip.com', 'http://ip.3322.net',
              'https://icanhazip.com', 'https://ipinfo.io/ip', 'https://api.ipify.org')


def _pick_egress(candidates):
    # 候选回显值挑出口公网 IP：IPv4 优先，拿不到 v4 才落 v6（2026-12-11 
    # "肯定是 ipv4 优先啊，拿不到 ipv4 再 ipv6"），都没有=空。
    v6 = ''
    for v in candidates:
        v = (v or '').strip()
        if not v or len(v) > 45:
            continue
        if not all(c in '0123456789abcdefABCDEF.:[]' for c in v):
            continue
        if ':' in v:
            if not v6:
                v6 = v
        else:
            return v
    return v6


def _discover_egress_ip():
    import urllib.request
    try:
        cfg = load_config()
    except Exception:
        return
    cur = str(cfg.get('public_egress_ip') or '').strip()
    auto_mark = str(cfg.get('public_egress_ip_auto') or '').strip()
    # 手填值（无 auto 标记且是 v4）永不触碰；旧版自动写入的 v6（无标记）按旧自动值处理。
    if cur and not auto_mark and ':' not in cur:
        return
    cands = []
    for url in _ECHO_URLS:
        try:
            with urllib.request.urlopen(url, timeout=4) as r:
                cands.append(r.read(64).decode('ascii', 'ignore').strip())
        except Exception:
            continue
    got = _pick_egress(cands)
    if not got:
        _log('public egress probe: no result (offline or blocked)')
        return
    # 只探到 v6 且当前值非自动（含手填 v6）→ 保持现状；新 v4 一律采用（v4 优先升级）。
    if ':' in got and cur and cur != auto_mark:
        return
    if got == cur:
        return
    try:
        cfg = load_config()
        cfg['public_egress_ip'] = got
        cfg['public_egress_ip_auto'] = got
        save_config(cfg)
        _log('public egress discovered: %s' % got)
    except Exception as e:
        _log('public egress save failed: %s' % e)


def access_log(event, **fields):
    """用户访问/登录日志（logs/access-YYYY-MM-DD.log，JSONL；与网关共写同文件同格式，UTC 时间戳）。
    IP 全字段：client_ip=直连源 IP、xff/real_ip=前置反代链路原始 IP、host=访问域名。
    写入口收进 accesslog.write_event（admin/redirector 共用：紧凑分隔符、ts 收尾，2026-12-11 统一格式）。"""
    write_event(event, log_dir=LOG_DIR, **fields)


def admin_audit(action, ok=True, target='', detail='', reason='', user=None):
    """管理操作审计（同一 access 日志流，event:"admin"）：谁、何时、做了什么、结果、IP 全字段。
    覆盖管理台全部写操作：端口增删、用户增删停启、改密码、ACL、配置、更新安装、管理台登录。"""
    try:
        who = user or require_admin() or 'anonymous'
        _cip = _real_client_ip(request)
        access_log('admin', user=who, action=action, ok=bool(ok), target=str(target),
                   detail=str(detail)[:200], reason=str(reason),
                   client_ip=_cip,
                   **_lan_public(_cip),
                   xff=request.headers.get('X-Forwarded-For') or '',
                   real_ip=request.headers.get('X-Real-Ip') or '')
    except Exception:
        pass

def write_admin_state(port):
    tmp = ADMIN_STATE_PATH + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump({'admin_port': port, 'version': VERSION}, f)
    os.replace(tmp, ADMIN_STATE_PATH)

app = Flask(__name__, template_folder=PAGES_DIR)

# ---------------- config ----------------
_config_lock = threading.RLock()
# config.json 读缓存（2026-12-14 性能修债③：load_config 原来每调用读盘一次，
# 认证热路径每次校验都撞；mtime 不变直接回缓存，save_config 换文件 mtime 自变即失效）
_config_cache = {'mtime': None, 'cfg': None}

def load_config():
    with _config_lock:
        st = os.stat(CONFIG_PATH)
        if _config_cache['cfg'] is None or _config_cache['mtime'] != st.st_mtime:
            with open(CONFIG_PATH, 'r', encoding='utf-8') as f:
                _config_cache['cfg'] = json.load(f)
            _config_cache['mtime'] = st.st_mtime
        return _config_cache['cfg']

def save_config(cfg):
    with _config_lock:
        tmp = CONFIG_PATH + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
        os.replace(tmp, CONFIG_PATH)
    _log('config saved (managed ports: %s)' % ','.join(sorted(str(p.get('listen', '?')) for p in cfg.get('gateway_ports', []))))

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
        created_at INTEGER NOT NULL,
        client_ip TEXT,
        user_agent TEXT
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
    # 孤儿授权清理（幂等）：历史幽灵授权（如"暂无普通用户"占位文案被当用户保存）挂的行，
    # 只允许真实普通用户持有授权，启动即清（2026-12-14 抓的"这也能保存成功"）。
    conn.execute('DELETE FROM user_ports WHERE username NOT IN '
                 '(SELECT username FROM users WHERE is_admin=0)')
    _cols = {r[1] for r in conn.execute('PRAGMA table_info(sessions)')}
    if 'client_ip' not in _cols:
        conn.execute('ALTER TABLE sessions ADD COLUMN client_ip TEXT')
    if 'user_agent' not in _cols:
        conn.execute('ALTER TABLE sessions ADD COLUMN user_agent TEXT')
    if 'has_beacon' not in _cols:
        conn.execute('ALTER TABLE sessions ADD COLUMN has_beacon INTEGER DEFAULT 0')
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


# 先入为主异设备拒登提示文案（2026-12-12 定稿），按 ui_lang 出语言
LOGIN_ELSEWHERE_MSG = {
    'zh': '该账号已在其他设备登录。如非本人操作，请联系管理员处理并及时修改密码。',
    'en': 'This account is already signed in on another device. If this was not you, '
          'please contact the administrator and change your password promptly.',
}


def T(zh, en):
    """用户可见文案双语化（2026-12-12 "肯定都要双语化"）：按 ui_lang 出语言。
    一切直出给用户的服务端文字（API error/登录页提示/弹窗）都走这里；日志仍中文。"""
    return zh if (load_config().get('ui_lang') or 'en') == 'zh' else en


def create_session(db, username, scope, client_ip='', user_agent=''):
    """建会话（先入为主，2026-12-11 规则）：同账号已有活跃会话时，
    同设备（IP 相同）可继续登录（重登/多端口不受影响）；异设备拒登。
    只有两条出路：先入者主动退出登录、管理员强制下线。
    返回 (token, secs, err)；err 非空 = 被拒。"""
    cfg = load_config()
    secs = session_seconds(cfg, scope)
    now = int(time.time())
    ip = (client_ip or '').strip()
    ua = (user_agent or '').strip()[:200]
    db.execute('DELETE FROM sessions WHERE username=? AND scope=? AND expires_at<?',
               (username, scope, now))
    other_ip = None
    for r in db.execute('SELECT token,client_ip FROM sessions WHERE username=? AND scope=? AND expires_at>=?',
                        (username, scope, now)).fetchall():
        rip = r['client_ip'] if 'client_ip' in r.keys() else None
        if not rip:
            # 旧版会话无设备信息，无法归属：新登录顶替
            db.execute('DELETE FROM sessions WHERE token=?', (r['token'],))
        elif rip != ip:
            other_ip = rip
    if other_ip:
        db.commit()
        # 拒登文案按 ui_lang 出语言（2026-12-12 定稿文案；英文模式不再露中文）
        return None, 0, LOGIN_ELSEWHERE_MSG.get(cfg.get('ui_lang') or 'en',
                                                LOGIN_ELSEWHERE_MSG['en'])
    token = secrets.token_hex(32)
    db.execute('INSERT INTO sessions (token,username,scope,expires_at,created_at,client_ip,user_agent) '
               'VALUES (?,?,?,?,?,?,?)', (token, username, scope, now + secs, now, ip, ua))
    db.commit()
    return token, secs, None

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

# ---------------- 管理台监听模式（2026-12-14 ：DeepSeek 评估抓的默认凭证窗口期） ----------------
ADMIN_MODES = ('local', 'lan', 'internet')


def _admin_mode(cfg=None):
    """管理台可达范围：local（仅本机，默认）/ lan（内网）/ internet（全网）。
    显式 admin_mode 优先；历史配置按 admin_host 推导（显式 0.0.0.0 → internet）；
    都没有 → 默认 local：首次安装即安全，默认凭证窗口期管理台不对外（admin_host 默认随之 127.0.0.1）。"""
    cfg = cfg if cfg is not None else load_config()
    m = (cfg.get('admin_mode') or '').strip().lower()
    if m in ADMIN_MODES:
        return m
    return 'internet' if cfg.get('admin_host') == '0.0.0.0' else 'local'


def _admin_bind_host(mode):
    return '127.0.0.1' if mode == 'local' else '0.0.0.0'


def _admin_remote_allowed(mode):
    """local 模式只放行本机回环（bind 127.0.0.1 之外的应用层双保险）；lan 放行内网
    （回环/私网/链路本地）；internet 全放。私网判定走 accesslog.is_private_ip（RFC1918 等）。"""
    ip = request.remote_addr or ''
    loopback = ip in ('', '127.0.0.1', '::1')
    if mode == 'local':
        return loopback
    if mode == 'lan':
        return loopback or _is_private_ip(ip)
    return True


@app.before_request
def _admin_reach_gate():
    """管理台监听模式闸：lan 模式拒绝公网来源——登录页/API/静态资源全部路由一体拦截。"""
    if not _admin_remote_allowed(_admin_mode()):
        return jsonify(ok=False, error=T('管理台当前为局域网模式，仅内网可访问',
                                         'Admin console is in LAN mode: local network sources only.')), 403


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
    # 在线痕迹：节流落库（2026-12-14 修债③，原来是每校验一写一 commit）
    hb_touch_throttled(db, user, now)
    db.commit()
    sweep_presence_throttled(db)
    return jsonify(valid=True, username=user)


@app.route('/api/gw-auth-check', methods=['POST'])
@local_only
def gw_auth_check():
    """合并校验（2026-12-14 修债②）：token + 端口授权一次往返出双结果。
    原 checkAuth 要 gw-auth + gw-check-port 两次串行 HTTP+两次 get_session；
    网关每请求 2 个新 TCP 连接 + 重复验证 + 每次读盘，这里是认证链 9.3ms 的主要来源。"""
    data = request.get_json(force=True, silent=True) or {}
    token = data.get('token')
    port = int(data.get('port') or 0)
    db = get_db()
    user = get_session(db, token, 'gateway')
    if not user:
        return jsonify(valid=False, authorized=False)
    # 滑动续期：剩余不足一半有效期才写库（节流）
    row = db.execute('SELECT expires_at FROM sessions WHERE token=?', (token,)).fetchone()
    now = int(time.time())
    cfg = load_config()
    secs = session_seconds(cfg)
    if row and row['expires_at'] - now < secs // 2:
        db.execute('UPDATE sessions SET expires_at=? WHERE token=?', (now + secs, token))
    hb_touch_throttled(db, user, now)
    db.commit()
    sweep_presence_throttled(db)
    urow = db.execute('SELECT is_admin FROM users WHERE username=?', (user,)).fetchone()
    if urow and urow['is_admin']:
        return jsonify(valid=True, authorized=True, username=user)
    ok = db.execute('SELECT 1 FROM user_ports WHERE username=? AND port=?', (user, port)).fetchone()
    return jsonify(valid=True, authorized=bool(ok), username=user)

@app.route('/api/gw-login', methods=['POST'])
@local_only
def gw_login():
    data = request.get_json(force=True, silent=True) or {}
    username = (data.get('username') or '').strip()
    password = data.get('password') or ''
    key = 'login:' + (request.remote_addr or '') + ':' + username
    cip = _real_client_ip(request)
    ipf = {'client_ip': cip,
           **_lan_public(cip),
           'xff': request.headers.get('X-Forwarded-For') or '',
           'real_ip': request.headers.get('X-Real-Ip') or '',
           'host': data.get('host') or ''}
    if rate_limited(key):
        access_log('login', user=username, ok=False, reason='rate_limited', **ipf)
        return jsonify(valid=False, error=T('尝试过于频繁，请 5 分钟后再试', 'Too many attempts. Try again in 5 minutes.'))
    db = get_db()
    row = db.execute('SELECT * FROM users WHERE username=?', (username,)).fetchone()
    if not row or not verify_password(row['password_hash'], password):
        record_fail(key)
        access_log('login', user=username, ok=False, reason='bad_credentials', **ipf)
        return jsonify(valid=False)
    clear_fail(key)
    if row['username'] == 'admin':
        # 仅默认管理员账号 admin 不作为网站访问账号（2026-12-08 确认语义：不是所有管理员）
        access_log('login', user=username, ok=False, reason='admin_not_allowed_for_gateway', **ipf)
        return jsonify(valid=False, error=T('默认管理员账号不能作为网站访问账号', 'The default admin account cannot be used as a website sign-in account.'))
    token, _, err = create_session(db, username, 'gateway', client_ip=cip,
                                   user_agent=request.headers.get('User-Agent') or '')
    if err:
        # 先入为主：异设备拒登（gw-login 仅本机网关可调，cip=网关上报的访客真实 IP）
        access_log('login', user=username, ok=False, reason='already_online_elsewhere', **ipf)
        return jsonify(valid=False, error=err)
    access_log('login', user=username, ok=True, **ipf)
    return jsonify(valid=True, token=token, must_change=bool(row['must_change_password']))

# ---------------- 在线状态（页面心跳） ----------------
def sweep_presence(db):
    """痕迹清扫 + 会话回收（2026-12-15 分场景语义，拍板保留关页即断兜底）。
    - 浏览器会话（has_beacon=1，gw-heartbeat 置位、不可逆）：90s 无痕迹且无活跃页面
      = 关页/崩溃/断网兜底切断，保留"关页即断"安全语义（共享设备保护）。
    - 纯 API 会话（has_beacon=0）：只判 expires_at 绝对过期，不再被 90s 空窗误杀
      （2026-12-14 高配机 302 根因，见 ISSUE_session_reclaim.md）。expires_at 语义
      = 从登录起最长 session_hours，最后 session_hours/2 内有操作则续到操作时刻 +
      session_hours（非严格滑动窗口）。
    90s 痕迹阈值：Chrome 后台标签页定时器节流到约 1 次/分钟，留 30s 余量。"""
    now = int(time.time())
    db.execute('DELETE FROM hb_pages WHERE ts < ?', (now - 90,))
    for row in db.execute('SELECT username FROM hb_touch WHERE ts < ?', (now - 90,)).fetchall():
        u = row['username']
        if (db.execute('SELECT 1 FROM sessions WHERE username=? AND scope=? '
                       'AND has_beacon=1 LIMIT 1', (u, 'gateway')).fetchone()
                and not db.execute('SELECT 1 FROM hb_pages WHERE username=? LIMIT 1',
                                   (u,)).fetchone()):
            db.execute('DELETE FROM sessions WHERE username=? AND scope=? '
                       'AND has_beacon=1', (u, 'gateway'))
    db.execute('DELETE FROM sessions WHERE expires_at < ?', (now,))
    db.execute('DELETE FROM hb_touch WHERE ts < ?', (now - 90,))
    db.commit()


# 认证热路径写节流（2026-12-14 性能修债③）：hb_touch 原来每次校验都 INSERT+commit（fsync），
# sweep_presence 每次校验都全表扫描——9.3ms 认证链里的大头之一。节流规则：
#   hb_touch 每用户 >=15s 才落一次（90s 判离阈值的 1/6，不误伤）；
#   sweep 全局 >=30s 才跑一次（判离最多晚 30s，低并发场景无感）。
# 语义不变：心跳 gw-heartbeat 每页每 10s 真实打点保"页面开=在线"，关页 beacon 仍立即切断。
_hb_write_last = {}
_hb_write_lock = threading.Lock()
_sweep_last = [0.0]
HB_TOUCH_MIN_GAP = 15
SWEEP_MIN_GAP = 30

def hb_touch_throttled(db, username, now):
    with _hb_write_lock:
        if now - _hb_write_last.get(username, 0) < HB_TOUCH_MIN_GAP:
            return False
        _hb_write_last[username] = now
    db.execute('INSERT INTO hb_touch (username,ts) VALUES (?,?) '
               'ON CONFLICT(username) DO UPDATE SET ts=excluded.ts', (username, now))
    return True

def sweep_presence_throttled(db):
    if time.time() - _sweep_last[0] < SWEEP_MIN_GAP:
        return
    _sweep_last[0] = time.time()
    sweep_presence(db)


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
    # 页面心跳 = 浏览器用户标记（不可逆；置 1 后该会话永久适用"关页/崩溃 90s 兜底"语义）
    db.execute("UPDATE sessions SET has_beacon=1 WHERE username=? AND scope='gateway'", (user,))
    # 心跳 = 最后"活"信号，写 touch 供 sweep 的离线判据用（gw-login 不写 touch，
    # 纯靠登录基线会让 beacon 分支入口恒空——2026-12-15 验证抓的）
    db.execute('INSERT INTO hb_touch (username,ts) VALUES (?,?) '
               'ON CONFLICT(username) DO UPDATE SET ts=excluded.ts',
               (user, int(time.time())))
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
        return jsonify(ok=False, error=T('尝试过于频繁，请 5 分钟后再试', 'Too many attempts. Try again in 5 minutes.'))
    if len(new_password) < 4:
        return jsonify(ok=False, error=T('新密码至少 4 位', 'New password must be at least 4 characters.'))
    if new_password != new_password2:
        return jsonify(ok=False, error=T('两次输入的新密码不一致', 'The two new passwords do not match.'))
    if new_password == old_password:
        return jsonify(ok=False, error=T('新密码不能与原密码相同', 'New password must be different from the current one.'))
    db = get_db()
    row = db.execute('SELECT * FROM users WHERE username=?', (username,)).fetchone()
    if not row or not verify_password(row['password_hash'], old_password):
        record_fail(key)
        return jsonify(ok=False, error=T('用户名或原密码错误', 'Incorrect account or current password.'))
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
        admin_audit('login', ok=False, reason='rate_limited', user=username)
        return jsonify(ok=False, error=T('尝试过于频繁，请 5 分钟后再试', 'Too many attempts. Try again in 5 minutes.'))
    db = get_db()
    row = db.execute('SELECT * FROM users WHERE username=? AND is_admin=1', (username,)).fetchone()
    if not row or not verify_password(row['password_hash'], password):
        record_fail(key)
        admin_audit('login', ok=False, reason='bad_credentials', user=username)
        return jsonify(ok=False, error=T('账号或密码错误', 'Incorrect account or password.'))
    clear_fail(key)
    token, max_age, err = create_session(db, username, 'admin',
                                         client_ip=request.remote_addr or '',
                                         user_agent=request.headers.get('User-Agent') or '')
    if err:
        admin_audit('login', ok=False, reason='already_online_elsewhere', user=username, detail=err)
        return jsonify(ok=False, error=err)
    admin_audit('login', ok=True, user=username)
    resp = jsonify(ok=True, must_change=bool(row['must_change_password']))
    # 会话 cookie（不设 Max-Age/Expires）：关浏览器即失效（2026-12-11 规则）
    resp.set_cookie(load_config().get('cookie_name', 'portfleet_token'), token,
                    httponly=True, samesite='Lax', path='/')
    return resp

@app.route('/api/admin/logout', methods=['POST'])
def admin_logout():
    # 主动退出=真释放会话（先入为主规则的出路之一），不能只清 cookie 留活口
    token = request.cookies.get(load_config().get('cookie_name', 'portfleet_token'), '')
    if token:
        db = get_db()
        db.execute('DELETE FROM sessions WHERE token=?', (token,))
        db.commit()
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
            rd_detail = T('心跳超时', 'Heartbeat timeout')
    except Exception:
        rd_detail = T('无状态心跳', 'No status heartbeat')
    now_ts = int(time.time())
    db2 = get_db()
    online = set()
    for r2 in db2.execute('SELECT username FROM hb_pages WHERE ts > ?', (now_ts - 30,)):
        online.add(r2['username'])
    for r2 in db2.execute('SELECT username FROM hb_touch WHERE ts > ?', (now_ts - 60,)):
        online.add(r2['username'])
    for r2 in db2.execute('SELECT username FROM sessions WHERE expires_at >= ?', (now_ts,)):
        online.add(r2['username'])
    session_min = session_seconds(cfg) // 60
    return jsonify(ok=True, username=user, version=VERSION,
                   admin_port=cfg.get('admin_port', 28765), admin_mode=_admin_mode(cfg), auth_port=auth_port,
                   auth_next_rotate=auth_next, auth_next_rotate_ts=auth_next_ts,
                   auth_rotate_minutes=cfg.get('auth_rotate_minutes', 30),
                   session_minutes=session_min,
                   online_users=len(online),
                   ports=cfg.get('gateway_ports', []),
                   users=[{'username': u['username'], 'is_admin': bool(u['is_admin']),
                           'online': u['username'] in online} for u in users],
                   acl=acl, gateway_running=True, redirector_running=rd_ok,
                   redirector_detail=rd_detail,
                   firewall=_fw_state(cfg.get('firewall')))


@app.route('/api/admin/traffic', methods=['GET'])
def admin_traffic():
    """曲线图数据（2026-12-12 管理页改版）：按天聚合访问量/独立访客，读 logs/access-*.log。
    口径（拍板）：在线访客=每日独立访客数（UV，client_ip 去重），访问量=每日访问次数（access 行数）。"""
    user = require_admin()
    if not user:
        return jsonify(ok=False, error='unauthorized'), 401
    try:
        start = datetime.date.fromisoformat(request.args.get('start', ''))
        end = datetime.date.fromisoformat(request.args.get('end', ''))
    except Exception:
        return jsonify(ok=False, error=T('日期格式错误', 'Invalid date range'))
    if start > end:
        start, end = end, start
    if (end - start).days > 180:
        start = end - datetime.timedelta(days=180)
    if start == end:
        # 单日查询：按小时聚合（2026-12-12 要求"查询单日数据要按小时统计和展示"），24 桶
        hits = [0] * 24
        uvs = [set() for _ in range(24)]
        try:
            with open(os.path.join(LOG_DIR, 'access-%s.log' % start.isoformat()),
                      'r', encoding='utf-8', errors='replace') as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        row = json.loads(line)
                    except Exception:
                        continue
                    if row.get('event') != 'access':
                        continue
                    ts = str(row.get('ts') or '')
                    try:
                        hh = int(ts[11:13])
                    except Exception:
                        continue
                    if not 0 <= hh < 24:
                        continue
                    hits[hh] += 1
                    uvs[hh].add(row.get('client_ip') or '')
        except OSError:
            pass
        return jsonify(ok=True, granularity='hour',
                       days=['%02d:00' % h for h in range(24)],
                       hits=hits, uv=[len(s) for s in uvs])
    days, hits, uv = [], [], []
    d = start
    while d <= end:
        day = d.isoformat()
        days.append(day)
        n, ips = 0, set()
        try:
            with open(os.path.join(LOG_DIR, 'access-%s.log' % day),
                      'r', encoding='utf-8', errors='replace') as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        row = json.loads(line)
                    except Exception:
                        continue
                    if row.get('event') != 'access':
                        continue
                    n += 1
                    ips.add(row.get('client_ip') or '')
        except OSError:
            pass
        hits.append(n)
        uv.append(len(ips))
        d += datetime.timedelta(days=1)
    return jsonify(ok=True, granularity='day', days=days, hits=hits, uv=uv)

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
        return jsonify(ok=False, error=T('认证服务未运行', 'The authentication service is not running.'))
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
        return jsonify(ok=False, error=T('轮换失败：%s', 'Rotation failed: %s') % e)


# ---------------- 来源策略（每端口：认证开关 + 来源接管模式）----------------
_POLICY_SCOPES = ('local', 'lan', 'wan')
_POLICY_MODES = ('takeover', 'bypass', 'deny')

def normalize_policy(data):
    """归一化/校验每端口访问策略，返回 (policy, err)。
    auth: required(默认)|off；scope{local,lan,wan}: takeover(默认)|bypass|deny；
    extra: 每档可选附加网段（CIDR）。拒绝“免认证+全部旁路”的裸端口误配。"""
    auth = (data.get('auth') or 'required')
    if auth not in ('required', 'off'):
        return None, T('认证开关取值错误', 'Invalid auth switch value.')
    scope_in = data.get('scope') or {}
    if not isinstance(scope_in, dict):
        return None, T('接管模式参数错误', 'Invalid scope-mode parameter.')
    scope = {}
    for cls in _POLICY_SCOPES:
        v = scope_in.get(cls) or 'takeover'
        if v not in _POLICY_MODES:
            return None, T('接管模式取值错误', 'Invalid scope mode.')
        scope[cls] = v
    extra_in = data.get('extra') or {}
    if not isinstance(extra_in, dict):
        return None, T('附加网段参数错误', 'Invalid extra-range parameter.')
    extra = {}
    for cls, lst in extra_in.items():
        if cls not in _POLICY_SCOPES or not isinstance(lst, list):
            return None, T('附加网段参数错误', 'Invalid extra-range parameter.')
        for s in lst:
            try:
                ipaddress.ip_network(str(s).strip(), strict=False)
            except Exception:
                return None, T('网段格式错误: %s', 'Invalid IP range: %s') % s
        if lst:
            extra[cls] = [str(s).strip() for s in lst]
    if auth == 'off' and all(v == 'bypass' for v in scope.values()):
        return None, T('免认证 + 全部不接管 = 无人管理的裸端口，请移除接管或调整策略', 'No auth + no takeover = an unmanaged bare port. Remove the takeover or adjust the policy.')
    return {'auth': auth, 'scope': scope, 'extra': extra}, None


# ---------------- 全局防火墙（黑名单/白名单，IP/网段）----------------
_FIREWALL_MODES = ('off', 'blacklist', 'whitelist')

def normalize_firewall(data):
    """归一化/校验全局防火墙，返回 (firewall, err)。
    mode: off(默认)|blacklist|whitelist；blacklist/whitelist: 单 IP 或 CIDR（IPv4/IPv6）列表。
    黑名单=命中拒其余放行；白名单=命中放行其余一律拒（含本机，本机测试记得把 127.0.0.1 加进名单）。
    两份名单分别保管（切换模式互不影响，2026-12-11 拍板）。
    兼容旧形 {mode,ips}（12-11 上午单列表形态）：按当时模式归入对应名单。"""
    mode = (data.get('mode') or 'off')
    if mode not in _FIREWALL_MODES:
        return None, T('防火墙模式取值错误', 'Invalid firewall mode.')
    lists = {'blacklist': [], 'whitelist': []}
    if 'ips' in data and 'blacklist' not in data and 'whitelist' not in data:
        lists['whitelist' if mode == 'whitelist' else 'blacklist'] = data.get('ips') or []
    else:
        lists['blacklist'] = data.get('blacklist') or []
        lists['whitelist'] = data.get('whitelist') or []
    out = {'mode': mode, 'blacklist': [], 'whitelist': []}
    for key in ('blacklist', 'whitelist'):
        v = lists[key]
        if not isinstance(v, list):
            return None, T('名单参数错误', 'Invalid list parameter.')
        for s in v:
            s = str(s).strip()
            if not s:
                continue
            try:
                ipaddress.ip_network(s, strict=False)
            except Exception:
                return None, T('IP/网段格式错误: %s', 'Invalid IP/range: %s') % s
            if s not in out[key]:
                out[key].append(s)
    return out, None


def _fw_state(fw):
    """state 出参永远是新形 {mode,blacklist,whitelist}（旧配置顺手迁形，坏数据回落关闭态）"""
    p, _ = normalize_firewall(fw if isinstance(fw, dict) else {})
    return p or {'mode': 'off', 'blacklist': [], 'whitelist': []}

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
            admin_audit('port_del', ok=False, reason='pw_confirm_failed')
            return err
    if data.get('action') == 'add':
        try:
            listen = int(data.get('listen'))
            target = (data.get('target') or '').strip()
        except Exception:
            return jsonify(ok=False, error=T('参数错误', 'Invalid parameters.'))
        if not (1 <= listen <= 65535):
            return jsonify(ok=False, error=T('端口范围 1-65535', 'Port must be between 1 and 65535.'))
        if 47000 <= listen <= 47999:
            return jsonify(ok=False, error=T('端口 47000-47999 为网关保留段', 'Ports 47000-47999 are reserved for the gateway.'))
        if target and not target.startswith(('http://', 'https://')):
            return jsonify(ok=False, error=T('目标地址须以 http:// 或 https:// 开头（留空 = 自动 http://127.0.0.1:对外端口）', 'Target must start with http:// or https:// (leave empty = auto http://127.0.0.1:<listen port>).'))
        if any(p['listen'] == listen for p in ports):
            return jsonify(ok=False, error=T('端口已被接管', 'This port is already taken over.'))
        if listen == cfg.get('admin_port', 28765):
            return jsonify(ok=False, error=T('与管理端口冲突', 'Conflicts with the admin port.'))
        policy, perr = normalize_policy(data)
        if perr:
            return jsonify(ok=False, error=perr)
        # https 端口必须当场生成证书（launcher 只在启动时 sync，运行中加端口没人管）：
        # 缺证书网关 3s 自愈也起不来 -> 影子口死口 -> "无法访问此网站"（2026-12-11 病灶）
        if (data.get('scheme') or 'http') == 'https':
            try:
                import certgen
                ok, how = certgen.ensure_port_cert({'listen': listen})
            except Exception as e:
                ok, how = False, T('证书组件异常: %s', 'Certificate component error: %s') % e
            if not ok:
                admin_audit('port_add', target=str(listen), ok=False, reason=str(how), detail=data.get('name') or '')
                return jsonify(ok=False, error=str(how))
        ports.append({'name': data.get('name') or '', 'listen': listen, 'target': target,
                      'scheme': data.get('scheme') or 'http', 'auth': policy['auth'],
                      'scope': policy['scope'], 'extra': policy['extra']})
        admin_audit('port_add', target=str(listen), detail=data.get('name') or '')
    elif data.get('action') == 'del':
        idx = int(data.get('index', -1))
        if 0 <= idx < len(ports):
            gone = ports.pop(idx)
            # 删端口必须收权：清该端口全部用户授权，防"删端口→重加同号端口=旧授权静默复活"。
            # 先清库再落配置；DB 异常时配置未保存=端口/权限均保持原状（fail-closed）。
            db = get_db()
            db.execute('DELETE FROM user_ports WHERE port=?', (int(gone.get('listen') or 0),))
            db.commit()
            admin_audit('port_del', target=str(gone.get('listen') or 0), detail='acl_revoked')
        else:
            return jsonify(ok=False, error=T('索引错误', 'Invalid index.'))
    else:
        return jsonify(ok=False, error=T('未知操作', 'Unknown action.'))
    cfg['gateway_ports'] = ports
    save_config(cfg)
    return jsonify(ok=True)

@app.route('/api/admin/firewall', methods=['POST'])
def admin_firewall():
    if not require_admin():
        return jsonify(ok=False, error='unauthorized'), 401
    data = request.get_json(force=True, silent=True) or {}
    fw, err = normalize_firewall(data)
    if err:
        admin_audit('firewall_set', ok=False, reason=err)
        return jsonify(ok=False, error=err)
    cfg = load_config()
    cfg['firewall'] = fw
    try:
        save_config(cfg)
    except Exception as e:
        return jsonify(ok=False, error=T('保存失败: %s', 'Save failed: %s') % e)
    admin_audit('firewall_set', target=fw['mode'],
                detail='black=%s;white=%s' % (','.join(fw['blacklist']), ','.join(fw['whitelist'])))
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
            admin_audit('user_del', ok=False, reason='pw_confirm_failed', target=username)
            return err
    if action == 'add':
        password = data.get('password') or ''
        if not username or len(password) < 4:
            return jsonify(ok=False, error=T('账号必填且密码至少 4 位', 'Account is required and password must be at least 4 characters.'))
        try:
            db.execute('INSERT INTO users (username,password_hash,is_admin,must_change_password,created_at) VALUES (?,?,?,?,?)',
                       (username, hash_password(password), 1 if data.get('is_admin') else 0, 0, int(time.time())))
            db.commit()
        except sqlite3.IntegrityError:
            return jsonify(ok=False, error=T('账号已存在', 'Account already exists.'))
        admin_audit('user_add', target=username, detail='is_admin=%d' % (1 if data.get('is_admin') else 0))
    elif action == 'del':
        if username == require_admin():
            return jsonify(ok=False, error=T('不能删除自己', 'You cannot delete yourself.'))
        db.execute('DELETE FROM users WHERE username=?', (username,))
        db.execute('DELETE FROM user_ports WHERE username=?', (username,))
        db.execute('DELETE FROM sessions WHERE username=?', (username,))
        db.commit()
        admin_audit('user_del', target=username, detail='acl+sessions_revoked')
    elif action == 'reset':
        password = data.get('password') or ''
        if len(password) < 4:
            return jsonify(ok=False, error=T('密码至少 4 位', 'Password must be at least 4 characters.'))
        db.execute('UPDATE users SET password_hash=?, must_change_password=0 WHERE username=?',
                   (hash_password(password), username))
        db.execute('DELETE FROM sessions WHERE username=?', (username,))
        db.commit()
        admin_audit('user_reset_pw', target=username)
    else:
        return jsonify(ok=False, error=T('未知操作', 'Unknown action.'))
    return jsonify(ok=True)

@app.route('/api/admin/user-ports', methods=['POST'])
def admin_user_ports():
    if not require_admin():
        return jsonify(ok=False, error='unauthorized'), 401
    data = request.get_json(force=True, silent=True) or {}
    username = (data.get('username') or '').strip()
    ports = data.get('ports') or []
    db = get_db()
    # 授权对象必须是真实存在的普通用户（fail-closed，2026-12-14 ：下拉"暂无普通用户"也能保存成功）：
    # 空名/占位文案/不存在的用户/管理员账号一律拒授，user_ports 只允许挂真实访问账号。
    row = db.execute('SELECT is_admin FROM users WHERE username=?', (username,)).fetchone()
    if not username or not row or row['is_admin']:
        admin_audit('acl_set', ok=False, target=username, reason='no_such_user')
        return jsonify(ok=False, error=T('用户不存在，请先添加普通用户', 'No such user. Add a regular user first.')), 400
    clean = []
    for p in ports:
        try:
            clean.append(int(p))
        except (TypeError, ValueError):
            pass
    db.execute('DELETE FROM user_ports WHERE username=?', (username,))
    for p in clean:
        db.execute('INSERT OR IGNORE INTO user_ports (username,port) VALUES (?,?)', (username, p))
    db.commit()
    admin_audit('acl_set', target=username, detail=json.dumps(clean))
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
        return jsonify(ok=False, error=T('新密码至少 4 位', 'New password must be at least 4 characters.'))
    if new_password != new_password2:
        return jsonify(ok=False, error=T('两次输入的新密码不一致', 'The two new passwords do not match.'))
    if new_password == old_password:
        return jsonify(ok=False, error=T('新密码不能与原密码相同', 'New password must be different from the current one.'))
    db = get_db()
    row = db.execute('SELECT * FROM users WHERE username=?', (user,)).fetchone()
    if not row or not verify_password(row['password_hash'], old_password):
        admin_audit('self_pw_change', ok=False, reason='bad_old_password')
        return jsonify(ok=False, error=T('原密码错误', 'Current password is incorrect.'))
    db.execute('UPDATE users SET password_hash=?, must_change_password=0 WHERE username=?',
               (hash_password(new_password), user))
    db.execute('DELETE FROM sessions WHERE username=? AND scope=?', (user, 'admin'))
    db.commit()
    admin_audit('self_pw_change')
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


@app.route('/api/admin/update-check', methods=['GET'])
def admin_update_check():
    """既定 updateCheckOp 同款：返回状态机 snapshot（前端更新模块只认这套）"""
    if not require_admin():
        return jsonify(ok=False, error='unauthorized'), 401
    sys.path.insert(0, BASE_DIR)
    import updater
    manual = request.args.get('manual') == '1'
    u = updater._upd()
    if manual:
        updater.check_update(manual=True, force=True)     # 手动检查 = 同步真查（绕过 5 分钟缓存）
    elif time.time() - (u.get('checkedAt') or 0) > updater.CHECK_INTERVAL:
        # 自动检查按 5 分钟节流重查（不能只查一次：skip/失败/重启后要能再查）
        threading.Thread(target=updater.check_update, daemon=True).start()
    return jsonify(ok=True, **updater.snapshot())


@app.route('/api/admin/update-download', methods=['POST'])
def admin_update_download():
    """既定 updateDownloadOp 同款：下载+四重验包（同步等完成，进度走 update-check 轮询）"""
    if not require_admin():
        return jsonify(ok=False, error='unauthorized'), 401
    sys.path.insert(0, BASE_DIR)
    import updater
    ok, msg = updater.update_download()
    admin_audit('update_download', ok=bool(ok), detail=str(msg)[:200])
    if ok:
        return jsonify(ok=True, **updater.snapshot())
    return jsonify(ok=False, error=msg), 400


@app.route('/api/admin/update-install', methods=['POST'])
def admin_update_install():
    """既定 updateInstallOp 同款：ready→installing，换手续交副本执行人"""
    if not require_admin():
        return jsonify(ok=False, error='unauthorized'), 401
    sys.path.insert(0, BASE_DIR)
    import updater
    ok, msg = updater.update_install()
    admin_audit('update_install', ok=bool(ok), detail=str(msg)[:200])
    if ok:
        return jsonify(ok=True, **updater.snapshot())
    return jsonify(ok=False, error=msg), 400


@app.route('/api/admin/update-skip', methods=['POST'])
def admin_update_skip():
    if not require_admin():
        return jsonify(ok=False, error='unauthorized'), 401
    sys.path.insert(0, BASE_DIR)
    import updater
    data = request.get_json(force=True, silent=True) or {}
    ver = str(data.get('version') or '')
    if not ver:
        return jsonify(ok=False, error='missing version')
    updater.skip_version(ver)
    admin_audit('update_skip', ok=True, detail=ver)
    return jsonify(ok=True)


@app.route('/api/admin/admin-mode', methods=['POST'])
def admin_admin_mode():
    """管理台监听模式设置（2026-12-14）：保存即热生效（watch 线程 3 秒内重绑监听）。"""
    user = require_admin()
    if not user:
        return jsonify(ok=False, error='unauthorized'), 401
    data = request.get_json(force=True, silent=True) or {}
    mode = (data.get('mode') or '').strip().lower()
    if mode not in ADMIN_MODES:
        return jsonify(ok=False, error=T('模式必须是 local / lan / internet',
                                         'Mode must be local, lan or internet.')), 400
    cfg = load_config()
    old = _admin_mode(cfg)
    cfg['admin_mode'] = mode
    cfg.pop('admin_host', None)  # admin_mode 是唯一真源，清历史字段防歧义
    save_config(cfg)
    admin_audit('admin_mode', target=mode, detail='from=%s' % old)
    _log('admin console reach mode: %s -> %s' % (old, mode))
    return jsonify(ok=True, mode=mode)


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
            return jsonify(ok=False, error=T('轮换周期必须是整数分钟', 'Rotation interval must be a whole number of minutes.'))
        if not (1 <= v <= 1440):
            return jsonify(ok=False, error=T('轮换周期范围 1-1440 分钟', 'Rotation interval must be 1-1440 minutes.'))
        cfg['auth_rotate_minutes'] = v
        changed_auth = True
    if 'session_minutes' in data:
        try:
            v2 = int(data['session_minutes'])
        except (TypeError, ValueError):
            return jsonify(ok=False, error=T('有效时长必须是整数分钟', 'Session duration must be a whole number of minutes.'))
        if not (5 <= v2 <= 10080):
            return jsonify(ok=False, error=T('有效时长范围 5-10080 分钟', 'Session duration must be 5-10080 minutes.'))
        cfg['session_minutes'] = v2
    moved = False
    if 'admin_port' in data:
        new_port = int(data['admin_port'])
        if not (1024 <= new_port <= 65535):
            return jsonify(ok=False, error=T('端口范围 1024-65535', 'Port must be between 1024 and 65535.'))
        if 47000 <= new_port <= 47999:
            return jsonify(ok=False, error=T('端口 47000-47999 为网关保留段', 'Ports 47000-47999 are reserved for the gateway.'))
        if 47000 <= new_port <= 47999:
            return jsonify(ok=False, error=T('端口 47000-47999 为网关保留段', 'Ports 47000-47999 are reserved for the gateway.'))
        if any(p['listen'] == new_port for p in cfg.get('gateway_ports', [])):
            return jsonify(ok=False, error=T('与接管端口冲突', 'Conflicts with a taken-over port.'))
        old = cfg.get('admin_port', 28765)
        cfg['admin_port'] = new_port
        moved = (new_port != old)
    admin_audit('config_update',
                detail=','.join(sorted(k for k in data.keys()
                                       if k not in ('pw', 'password', 'old_password', 'new_password', 'new_password2'))))
    try:
        save_config(cfg)
    except Exception as e:
        return jsonify(ok=False, error=T('保存失败: %s', 'Save failed: %s') % e)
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
        admin_audit('auth_rotate', target=str(r.get('port')))
        return jsonify(ok=True, port=r.get('port'))
    admin_audit('auth_rotate', ok=False)
    return jsonify(ok=False, error=T('轮换失败：认证服务无响应', 'Rotation failed: authentication service not responding.'))

def require_admin_pw(data):
    """删除/强制下线类危险操作二次确认：校验当前登录管理员的密码（2026-12-08 要求）"""
    user = require_admin()
    if not user:
        return jsonify(ok=False, error='unauthorized'), 401
    pw = (data or {}).get('pw') or ''
    if not pw:
        return jsonify(ok=False, error=T('危险操作需要输入管理员密码确认', 'This is a dangerous action. Enter the admin password to confirm.')), 403
    db = get_db()
    row = db.execute('SELECT password_hash FROM users WHERE username=?', (user,)).fetchone()
    if not row or not verify_password(row['password_hash'], pw):
        return jsonify(ok=False, error=T('管理员密码错误，操作已取消', 'Incorrect admin password. Action cancelled.')), 403
    return None


@app.route('/api/admin/kick', methods=['POST'])
def admin_kick():
    """强制下线：立即吊销该用户的认证（会话+在线痕迹）"""
    if not require_admin():
        return jsonify(ok=False, error='unauthorized'), 401
    data = request.get_json(force=True, silent=True) or {}
    username = (data.get('username') or '').strip()
    if not username:
        return jsonify(ok=False, error=T('缺用户名', 'Missing user name.'))
    err = require_admin_pw(data)
    if err:
        admin_audit('user_kick', ok=False, reason='pw_confirm_failed', target=username)
        return err
    db = get_db()
    db.execute('DELETE FROM sessions WHERE username=?', (username,))
    db.execute('DELETE FROM hb_pages WHERE username=?', (username,))
    db.execute('DELETE FROM hb_touch WHERE username=?', (username,))
    db.commit()
    admin_audit('user_kick', target=username, detail='all_sessions+presence_revoked')
    return jsonify(ok=True)


def clear_all_sessions(db):
    """服务启动=全部登录作废（2026-12-11 规则：关浏览器即失效 + 服务重启即失效）。返回清除条数。"""
    n = db.execute('DELETE FROM sessions').rowcount
    db.commit()
    return n


def run_admin():
    from waitress import create_server
    cfg = load_config()
    init_db()
    try:
        _n = clear_all_sessions(get_db())
        _log('service boot: %d active session(s) cleared (restart requires re-login)' % _n)
    except Exception:
        pass
    port = cfg.get('admin_port', 28765)
    write_admin_state(port)
    _log('admin service started v%s, listening on port %d' % (VERSION, port))
    _mode0 = _admin_mode(cfg)
    server = create_server(app, host=_admin_bind_host(_mode0), port=port, threads=8, ident='PortFleet')
    state = {'server': server, 'port': port}
    app.config['PF_STATE'] = state
    threading.Thread(target=server.run, daemon=True).start()
    print('[admin] admin console up on port %d, reach mode %s' % (port, _mode0))
    # 管理端口热生效：监听 config 变更重绑定（端口或监听模式，2026-12-14 扩监听模式）
    def watch_admin_port():
        last = port
        last_mode = _mode0
        while True:
            time.sleep(3)
            try:
                cur_cfg = load_config()
                cur = cur_cfg.get('admin_port', 28765)
                cur_mode = _admin_mode(cur_cfg)
                if cur != last or cur_mode != last_mode:
                    old = state['server']
                    same_port = (cur == last)
                    if same_port:
                        # 同端口换监听地址：Windows 不允许 0.0.0.0 与 127.0.0.1 同口共存，先关旧再起新
                        try:
                            old.close()
                        except Exception:
                            pass
                        time.sleep(0.3)
                    try:
                        ns = create_server(app, host=_admin_bind_host(cur_mode), port=cur, threads=8, ident='PortFleet')
                    except Exception:
                        # 新配置绑定失败：回滚配置
                        c2 = load_config()
                        c2['admin_port'] = last
                        c2['admin_mode'] = last_mode
                        save_config(c2)
                        if same_port:
                            try:
                                ns2 = create_server(app, host=_admin_bind_host(last_mode), port=last, threads=8, ident='PortFleet')
                                threading.Thread(target=ns2.run, daemon=True).start()
                                state['server'] = ns2
                            except Exception:
                                pass
                        print('[admin] port %d mode %s bind failed, rolled back to %d/%s' % (cur, cur_mode, last, last_mode))
                        continue
                    threading.Thread(target=ns.run, daemon=True).start()
                    state['server'] = ns
                    write_admin_state(cur)
                    if not same_port:
                        time.sleep(1)
                        try:
                            old.close()
                        except Exception:
                            pass
                    print('[admin] admin console hot-swapped -> port %d mode %s' % (cur, cur_mode))
                    last = cur
                    last_mode = cur_mode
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
    threading.Thread(target=_discover_egress_ip, daemon=True).start()
    threading.Thread(target=presence_loop, daemon=True).start()

    def auto_update_check():
        # 自动检测三件套之一：启动 30s 首查 + 之后每 4h 复查（force 绕缓存）
        time.sleep(30)
        while True:
            try:
                sys.path.insert(0, BASE_DIR)
                import updater
                updater.check_update(force=True)
            except Exception as e:
                print('[admin] auto update check error:', e)
            time.sleep(4 * 3600)
    threading.Thread(target=auto_update_check, daemon=True).start()
    while True:
        time.sleep(3600)

if __name__ == '__main__':
    run_admin()

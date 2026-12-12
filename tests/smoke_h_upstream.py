# -*- coding: utf-8 -*-
"""PortFleet 冒烟H: 回源考场（三态必考）——2026-12-10 沉淀（LocalReverse 对比复盘，https 回源被抓出来的考试）
考什么（全是真实踩过的坑，永久必考）：
  A0 未认证 302（认证未被代理改动破坏的回归哨兵）
  A1 HTTP 回源回归 + Host 原样透传（解 IIS 400 的设计行为，不许退化）
  A2 HTTPS 回源（自签）+ Host 原样透传 + SNI
       修前必红：gwAgentHttps.createConnection 曾覆盖成裸 net.createConnection，
       TLS 握手整个不发生 = 纯 HTTP 打对端 TLS 口 -> 502 Bad gateway / socket hang up
  B1 过滤器方向子句（外站回源盲区）：豁免只认"出站+源口 47000-47999"，入站一律进认证
       修前必红：旧字面是 (!loopback or 段外)，外站回源撞接管端口号会被误截
  A4 每端口认证开关 auth:off：免登录直通（不跳认证页、不注入身份头）
  A5 删端口必须收权：user_ports 孤儿行清理（防删端口重加同号端口旧授权静默复活）
  A6 用户访问日志：logs/access-YYYY-MM-DD.log JSONL，user/端口/方法/状态/IP 全字段+登录事件
  A7 管理操作审计：event:admin 行=谁（actor）+action+目标+IP，覆盖端口增删/用户增删/ACL/改密/登录
   A8 https 端口：管理台 add 当场生成证书（SAN 含本机 IP）+ 网关 TLS 终结闸门 302（2026-12-11
      "协议选 https 就无法访问此网站"病灶哨兵：此前 add 不生成证书 ->缺证书端口影子口死口）
隔离：src 整树拷 TMP/src（剔 config.json/gateway.db/logs/certs/__pycache__/auth_state.json），不碰真 src 状态。
栈：admin.py + authsvc.py + gateway.js(bun)；不起 redirector，客户端直打影子口 = 只考网关回源腿。
"""
import subprocess, sys, time, json, os, shutil, socket, threading, importlib.util
import urllib.request, urllib.error, http.client, ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE = os.path.dirname(os.path.abspath(__file__))
REAL_SRC = os.path.join(os.path.dirname(BASE), 'src')
TMP = os.path.join(BASE, '__smoke_h__')
TMP_SRC = os.path.join(TMP, 'src')
BUN = r'C:\Users\Administrator\.bun\bin\bun.exe'
CONFIG = os.path.join(TMP_SRC, 'config.json')
py = sys.executable
procs = []
ok_count = 0
fail_count = 0
REC = {}
SNI = []


def check(name, cond, extra=''):
    global ok_count, fail_count
    if cond:
        ok_count += 1
        print('PASS:', name, extra)
    else:
        fail_count += 1
        print('FAIL:', name, extra)


def port_free(p):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind(('0.0.0.0', p)); return True
    except Exception:
        return False
    finally:
        s.close()


class RecHandler(BaseHTTPRequestHandler):
    tag = '?'
    def do_GET(self):
        REC[self.tag] = {
            'host': self.headers.get('Host', ''),
            'user': self.headers.get('x-gateway-user', 'NONE'),
            'sni': (SNI[-1] if SNI else None),
        }
        body = ('TARGET_%s user=%s' % (self.tag, self.headers.get('x-gateway-user', 'NONE'))).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass


class H1(RecHandler):
    tag = 'A1'


class H2(RecHandler):
    tag = 'A2'


class H3(RecHandler):
    tag = 'A3'


class H4(RecHandler):
    tag = 'A4'


def post_json(url, data, extra=None):
    h = {'Content-Type': 'application/json'}
    if extra:
        h.update(extra)
    req = urllib.request.Request(url, data=json.dumps(data).encode(), headers=h)
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.loads(r.read().decode())


def gw_get(port, host_hdr, cookie=None, extra=None):
    c = http.client.HTTPConnection('127.0.0.1', port, timeout=15)
    h = {'Host': host_hdr}
    if cookie:
        h['Cookie'] = 'portfleet_token=' + cookie
    if extra:
        h.update(extra)
    try:
        c.request('GET', '/', headers=h)
        r = c.getresponse()
        body = r.read().decode('utf-8', 'replace')
        return r.status, body
    except Exception as e:
        return 0, str(e)
    finally:
        c.close()


def gw_get_no_redir(port, host_hdr):
    class NR(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None
    op = urllib.request.build_opener(NR)
    try:
        r = op.open(urllib.request.Request('http://127.0.0.1:%d/' % port,
                                           headers={'Host': host_hdr}), timeout=15)
        return r.status, r.headers.get('Location', '')
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get('Location', '')
    except Exception as e:
        return 0, str(e)


os.environ.pop('PF_TEST_NOLOOPBACK', None)

# ---- 0 前置：端口占用即退（不抢别人的场子）+ 隔离树 ----
if not port_free(28765):
    print('ABORT: 28765 busy (admin already running?)')
    sys.exit(2)
if os.path.exists(TMP):
    shutil.rmtree(TMP, ignore_errors=True)
shutil.copytree(REAL_SRC, TMP_SRC, ignore=shutil.ignore_patterns(
    'logs', '__pycache__', '*.pyc', 'gateway.db', 'certs', 'config.json', 'auth_state.json'))
os.makedirs(os.path.join(TMP_SRC, 'certs'), exist_ok=True)

# ---- 上游靶：A1 明文 127.0.0.2:3001 / A2 自签 TLS localhost:3003 ----
sys.path.insert(0, TMP_SRC)
import certgen
_pem = os.path.join(TMP_SRC, 'certs', 'localhost.pem')
_key = os.path.join(TMP_SRC, 'certs', 'localhost.key')
certgen.gen_self_signed('localhost', _pem, _key)

t1 = ThreadingHTTPServer(('127.0.0.2', 3001), H1)
threading.Thread(target=t1.serve_forever, daemon=True).start()

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(_pem, _key)
ctx.set_servername_callback(lambda s, name, o: SNI.append(name))
t2 = ThreadingHTTPServer(('127.0.0.1', 3003), H2)
t2.socket = ctx.wrap_socket(t2.socket, server_side=True)
threading.Thread(target=t2.serve_forever, daemon=True).start()

# A3 auto 接管靶：原站在接管同端口上（127.0.0.1:3004）
t3 = ThreadingHTTPServer(('127.0.0.1', 3004), H3)
threading.Thread(target=t3.serve_forever, daemon=True).start()

# A4 免登录靶（每端口认证开关 auth:off）
t4 = ThreadingHTTPServer(('127.0.0.1', 3005), H4)
threading.Thread(target=t4.serve_forever, daemon=True).start()

# ---- 配置：双规则（3000->http 靶 / 3002->https 靶），影子口手写 ----
cfg = {
    'version': '1.0.0.0', 'admin_host': '0.0.0.0', 'admin_port': 28765,
    'session_hours': 4, 'admin_session_hours': 12,
    'cookie_name': 'portfleet_token', 'auth_rotate_minutes': 30,
    'public_egress_ip': '198.51.100.250',
    'gateway_ports': [
        {'name': 'HTTP站', 'listen': 3000, 'target': 'http://127.0.0.2:3001', 'scheme': 'http'},
        {'name': 'HTTPS站', 'listen': 3002, 'target': 'https://localhost:3003', 'scheme': 'http'},
        {'name': '接管站', 'listen': 3004, 'target': '', 'scheme': 'http'},
        {'name': '免登录站', 'listen': 3006, 'target': 'http://127.0.0.1:3005', 'scheme': 'http', 'auth': 'off'},
    ],
}
with open(CONFIG, 'w', encoding='utf-8') as f:
    json.dump(cfg, f, ensure_ascii=False, indent=2)
with open(os.path.join(TMP_SRC, 'shadow_map.json'), 'w', encoding='utf-8') as f:
    json.dump({'3000': 40300, '3002': 40302, '3004': 40304, '3006': 40306}, f)

try:
    procs.append(subprocess.Popen([py, os.path.join(TMP_SRC, 'admin.py')], cwd=TMP_SRC))
    procs.append(subprocess.Popen([py, os.path.join(TMP_SRC, 'authsvc.py')], cwd=TMP_SRC))
    procs.append(subprocess.Popen([BUN, os.path.join(TMP_SRC, 'gateway.js')], cwd=TMP_SRC))
    time.sleep(10)

    # ---- A0 未认证 -> 302 认证页（回归哨兵） ----
    st, loc = gw_get_no_redir(40300, '127.0.0.1:3000')
    check('A0 unauth -> 302 auth', st == 302 and '/?next=' in loc, 'st=%s loc=%s' % (st, loc[:80]))

    # 登录链（现行策略 admin.py:237，2026-12-08 语义：默认 admin 不作网站访问账号）：
    # admin 管理台登录 -> 建 tester -> gw-login tester 拿访问 token
    def admin_post(path, payload, cookie=None):
        c = http.client.HTTPConnection('127.0.0.1', 28765, timeout=15)
        h = {'Content-Type': 'application/json'}
        if cookie:
            h['Cookie'] = cookie
        try:
            c.request('POST', path, body=json.dumps(payload), headers=h)
            r = c.getresponse()
            return r.status, r.getheader('Set-Cookie', ''), r.read().decode('utf-8', 'replace')
        finally:
            c.close()

    st, sc, _ = admin_post('/api/admin/login', {'username': 'admin', 'password': 'admin'})
    admin_ck = sc.split(';')[0]
    check('admin console login', st == 200 and 'portfleet_token=' in admin_ck, 'st=%s' % st)
    st, _, body = admin_post('/api/admin/users',
                             {'action': 'add', 'username': 'tester', 'password': 'tester-pass'}, admin_ck)
    check('seed tester user', st == 200 and '"ok":true' in body.replace(' ', ''), body[:60])
    st, _, body = admin_post('/api/admin/user-ports',
                             {'username': 'tester', 'ports': [3000, 3002, 3004]}, admin_ck)
    check('grant tester ports 3000/3002/3004 (ACL)', st == 200 and '"ok":true' in body.replace(' ', ''), body[:60])
    # A4 API 回环：auth/scope/extra 落 config + 裸端口误配（免认证+全旁路）拒绝
    st, _, body = admin_post('/api/admin/ports', {'action': 'add', 'name': '策略站', 'listen': 3007,
        'target': 'http://127.0.0.1:3005', 'scheme': 'http', 'auth': 'off',
        'scope': {'local': 'takeover', 'lan': 'deny', 'wan': 'bypass'},
        'extra': {'lan': ['203.0.113.0/24']}}, admin_ck)
    check('A4b ports API policy accepted', st == 200 and '"ok":true' in body.replace(' ', ''), body[:80])
    st, _, body = admin_post('/api/admin/ports', {'action': 'add', 'name': '裸端口', 'listen': 3008,
        'target': '', 'scheme': 'http', 'auth': 'off',
        'scope': {'local': 'bypass', 'lan': 'bypass', 'wan': 'bypass'}}, admin_ck)
    check('A4c bare config (off+all bypass) rejected', st == 200 and '"ok":false' in body.replace(' ', ''), body[:80])
    _cfg = json.load(open(CONFIG, encoding='utf-8'))
    _ent = [p for p in _cfg['gateway_ports'] if p['listen'] == 3007]
    check('A4d policy persisted to config', bool(_ent) and _ent[0].get('auth') == 'off'
          and _ent[0].get('scope', {}).get('lan') == 'deny' and _ent[0].get('extra', {}).get('lan'),
          str(_ent)[:100])

    # A5 删端口必须收权：user_ports 孤儿行清理（防"删端口→重加同号端口=旧授权静默复活"）
    st, _, body = admin_post('/api/admin/ports', {'action': 'add', 'name': '临时站', 'listen': 3009,
        'target': '', 'scheme': 'http'}, admin_ck)
    check('A5 add temp port 3009', st == 200 and '"ok":true' in body.replace(' ', ''), body[:80])
    st, _, body = admin_post('/api/admin/user-ports',
                             {'username': 'tester', 'ports': [3000, 3002, 3004, 3009]}, admin_ck)
    check('A5 grant 3009 to tester', st == 200 and '"ok":true' in body.replace(' ', ''), body[:80])
    _cfg = json.load(open(CONFIG, encoding='utf-8'))
    _idx = [i for i, p in enumerate(_cfg['gateway_ports']) if p['listen'] == 3009]
    st, _, body = admin_post('/api/admin/ports',
                             {'action': 'del', 'index': _idx[0] if _idx else -1, 'pw': 'admin'}, admin_ck)
    check('A5 del temp port (admin pw confirmed)', st == 200 and '"ok":true' in body.replace(' ', ''), body[:80])
    _c = http.client.HTTPConnection('127.0.0.1', 28765, timeout=15)
    try:
        _c.request('GET', '/api/admin/state', headers={'Cookie': admin_ck})
        _r = _c.getresponse()
        _state = json.loads(_r.read().decode('utf-8', 'replace'))
    finally:
        _c.close()
    _acl = (_state.get('acl') or {}).get('tester', [])
    check('A5 ACL revoked with port deletion', 3009 not in _acl and 3000 in _acl,
          'tester acl=%s' % _acl)

    token = post_json('http://127.0.0.1:28765/api/gw-login',
                      {'username': 'tester', 'password': 'tester-pass'}).get('token')
    check('login token (gw-login tester)', bool(token))

    # ---- P 先入为主（2026-12-11 杨总规则）：同设备可续登，异设备拒登 ----
    token2 = post_json('http://127.0.0.1:28765/api/gw-login',
                       {'username': 'tester', 'password': 'tester-pass'}).get('token')
    check('P1 same-device re-login allowed', bool(token2))
    # 注意：waitress 会剥掉 X-Forwarded-For（不可信代理头清洗，2026-12-11 实测），
    # X-Real-Ip 能透传——伪造异设备用 X-Real-Ip（也贴近宝塔 Nginx 前置代理的真实头）
    rj = post_json('http://127.0.0.1:28765/api/gw-login',
                   {'username': 'tester', 'password': 'tester-pass'},
                   extra={'X-Real-Ip': '198.51.100.23'})
    check('P2 cross-device login rejected (先入为主)',
          not rj.get('valid') and (rj.get('error') or '') in (
              '该账号已在其他设备登录。如非本人操作，请联系管理员处理并及时修改密码。',
              'This account is already signed in on another device. If this was not you, '
              'please contact the administrator and change your password promptly.'), str(rj)[:160])
    stp, bodyp = gw_get(40300, '127.0.0.1:3000', token2)
    check('P3 same-device session usable after reject', stp == 200, 'st=%s' % stp)

    # ---- A1 HTTP 回源 + Host 改写到目标域名（LocalReverse/nginx 标准规则） ----
    st, body = gw_get(40300, '127.0.0.1:3000', token)
    r1 = REC.get('A1', {})
    check('A1 http upstream 200 + user injected', st == 200 and 'TARGET_A1 user=tester' in body, 'st=%s %s' % (st, body[:50]))
    check('A1 Host rewritten to target host (LocalReverse rule)', r1.get('host') == '127.0.0.2:3001', 'upstream Host=%s' % r1.get('host'))

    # ---- A2 HTTPS 回源（自签）+ Host 改写 + SNI  <- TLS 修前必红 ----
    st, body = gw_get(40302, '127.0.0.1:3002', token)
    r2 = REC.get('A2', {})
    check('A2 https upstream 200 + user injected', st == 200 and 'TARGET_A2 user=tester' in body,
          'st=%s %s' % (st, body[:50]))
    check('A2 Host rewritten to target host', r2.get('host') == 'localhost:3003', 'upstream Host=%s' % r2.get('host'))
    check('A2 SNI sent as target hostname', r2.get('sni') == 'localhost', 'sni=%s' % r2.get('sni'))

    # ---- A3 auto 接管：浏览器 Host 原样透传（IIS 400 修复不回归） ----
    st, body = gw_get(40304, 'mysite.local:3004', token)
    r3 = REC.get('A3', {})
    check('A3 auto takeover 200 + user injected', st == 200 and 'TARGET_A3 user=tester' in body,
          'st=%s %s' % (st, body[:50]))
    check('A3 auto keeps browser Host (IIS 400 fix kept)', r3.get('host') == 'mysite.local:3004',
          'upstream Host=%s' % r3.get('host'))

    # ---- A4 每端口认证开关：auth:off 免登录直通（不跳认证页、不注入身份头）----
    st, body = gw_get(40306, '127.0.0.1:3006')   # 无 cookie
    r4 = REC.get('A4', {})
    check('A4 auth-off 200 without login', st == 200 and 'TARGET_A4 user=NONE' in body,
          'st=%s %s' % (st, body[:50]))
    check('A4 auth-off no identity header injected', r4.get('user') == 'NONE',
          'upstream user=%s' % r4.get('user'))

    # ---- A6 用户访问日志：JSONL 含 user/事件/真实客户端 IP，登录事件同文件 ----
    # 真实客户端 IP 口径哨兵（2026-12-11 杨总："访客日志要客户端 IP，不要服务器 IP"）：
    # 回环 + XFF（本机前置代理场景）→ client_ip 记 XFF 首跳访客 IP，不记 127.0.0.1
    gw_get(40300, 'localhost:3000', token, extra={'X-Forwarded-For': '203.0.113.77, 10.0.0.1'})
    _adir = os.path.join(TMP_SRC, 'logs')
    _af = None
    if os.path.isdir(_adir):
        for _n in sorted(os.listdir(_adir)):
            if _n.startswith('access-'):
                _af = os.path.join(_adir, _n)
    _rows = []
    if _af:
        with open(_af, encoding='utf-8') as _f:
            _rows = [json.loads(l) for l in _f if l.strip()]
    _acc = [r for r in _rows if r.get('event') == 'access' and r.get('port') == 3000 and r.get('user') == 'tester']
    check('A6 access row: user+port+method+status logged',
          bool(_acc) and _acc[0].get('method') == 'GET' and _acc[0].get('status') == 200,
          str(_acc[:1])[:120])
    _iprow = _acc[0] if _acc else {}
    check('A6 direct row: client_ip=127.0.0.1 + xff/real_ip fields + no server_ip',
          all(k in _iprow for k in ('client_ip', 'xff', 'real_ip'))
          and _iprow.get('client_ip') == '127.0.0.1' and 'server_ip' not in _iprow,
          str(sorted(_iprow.keys())))
    _xffrow = [r for r in _rows if r.get('event') == 'access'
               and str(r.get('xff') or '').startswith('203.0.113.77')]
    check('A6 front-proxy row: client_ip = XFF first hop (real visitor IP)',
          bool(_xffrow) and _xffrow[0].get('client_ip') == '203.0.113.77',
          str([(r.get('client_ip'), r.get('xff')) for r in _xffrow]))
    _anon = [r for r in _rows if r.get('event') == 'access' and r.get('port') == 3000
             and r.get('user') == 'anonymous' and r.get('status') == 302]
    check('A6 unauth gate row (anonymous 302) logged', bool(_anon), '')
    _login = [r for r in _rows if r.get('event') == 'login' and r.get('user') == 'tester' and r.get('ok') is True]
    check('A6 login event logged with IP', bool(_login) and bool(_login[0].get('client_ip')), str(_login[:1])[:120])
    check('A6 dual IP - private source: lan_ip=local + public_ip=egress',
          bool(_iprow) and _iprow.get('lan_ip') == '127.0.0.1' and _iprow.get('public_ip') == '198.51.100.250',
          str([(k, _iprow.get(k)) for k in ('lan_ip', 'public_ip')]))
    check('A6 dual IP - public source: public_ip=visitor + lan_ip empty',
          bool(_xffrow) and _xffrow[0].get('public_ip') == '203.0.113.77' and _xffrow[0].get('lan_ip') == '',
          str([(r.get('lan_ip'), r.get('public_ip')) for r in _xffrow]))

    # ---- A7 管理操作审计：谁、何时、做了什么（event:admin + action + actor + IP）----
    _adm = [r for r in _rows if r.get('event') == 'admin']
    _acts = {(r.get('action'), r.get('target')) for r in _adm}
    check('A7 admin ops audited (login/user_add/port_add/acl_set/port_del)',
          ('login', '') in _acts and ('user_add', 'tester') in _acts and ('port_add', '3009') in _acts
          and ('acl_set', 'tester') in _acts and ('port_del', '3009') in _acts,
          str(sorted(_acts))[:200])
    check('A7 admin rows carry actor + IP',
          all(r.get('user') == 'admin' and r.get('client_ip') for r in _adm),
          str([(r.get('user'), r.get('client_ip')) for r in _adm])[:160])

    # ---- A8 https 端口：管理台 add 当场生成证书 + TLS 闸门（缺证书死口病灶回归哨兵）----
    st, _, body = admin_post('/api/admin/ports',
                             {'action': 'add', 'name': 'h8站', 'listen': 3443, 'target': '', 'scheme': 'https'}, admin_ck)
    check('A8 https port add', st == 200 and '"ok":true' in body.replace(' ', ''), body[:80])
    _pem = os.path.join(TMP_SRC, 'certs', '3443.pem')
    _key = os.path.join(TMP_SRC, 'certs', '3443.key')
    check('A8 cert auto-created on add', os.path.exists(_pem) and os.path.exists(_key), _pem)
    try:
        from cryptography import x509
        _crt = x509.load_pem_x509_certificate(open(_pem, 'rb').read())
        _san = _crt.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        _ips = {str(ip) for ip in _san.get_values_for_type(x509.IPAddress)}
        _dns = set(_san.get_values_for_type(x509.DNSName))
        check('A8 SAN covers loopback + hostname + local IP',
              '127.0.0.1' in _ips and 'localhost' in _dns and len(_ips) >= 2,
              'ips=%s dns=%s' % (sorted(_ips), sorted(_dns)))
    except Exception as _e:
        check('A8 SAN covers loopback + hostname + local IP', False, str(_e))
    with open(os.path.join(TMP_SRC, 'shadow_map.json'), 'w', encoding='utf-8') as f:
        json.dump({'3000': 40300, '3002': 40302, '3004': 40304, '3006': 40306, '3443': 40443}, f)
    _st8, _loc8 = 0, ''
    for _i8 in range(6):
        time.sleep(3)
        try:
            _ctx8 = ssl.create_default_context()
            _ctx8.check_hostname = False
            _ctx8.verify_mode = ssl.CERT_NONE
            _c8 = http.client.HTTPSConnection('127.0.0.1', 40443, context=_ctx8, timeout=6)
            _c8.request('GET', '/', headers={'Host': '127.0.0.1:3443'})
            _r8 = _c8.getresponse()
            _st8 = _r8.status
            _loc8 = _r8.getheader('Location', '')
            _r8.read()
            _c8.close()
        except Exception:
            _st8, _loc8 = 0, ''
        if _st8 == 302:
            break
    check('A8 TLS gate 302 with https next-url', _st8 == 302 and 'next=https%3A%2F%2F' in _loc8,
          'st=%s loc=%s' % (_st8, _loc8[:100]))

    # ---- A9 全局防火墙：黑名单/白名单配置 API + 持久化 + 审计（拦截层见 smoke_f / test_firewall）----
    st, _, body = admin_post('/api/admin/firewall',
        {'mode': 'whitelist', 'whitelist': ['127.0.0.1', '203.0.113.0/24', '127.0.0.1'], 'blacklist': []}, admin_ck)
    check('A9 firewall whitelist set', st == 200 and '"ok":true' in body.replace(' ', ''), body[:80])
    st, _, body = admin_post('/api/admin/firewall',
        {'mode': 'blacklist', 'blacklist': ['198.51.100.1'], 'whitelist': ['127.0.0.1', '203.0.113.0/24']}, admin_ck)
    check('A9 firewall blacklist set keeps whitelist', st == 200 and '"ok":true' in body.replace(' ', ''), body[:80])
    _cfg = json.load(open(CONFIG, encoding='utf-8'))
    check('A9 lists kept separately + dedup', _cfg.get('firewall', {}).get('mode') == 'blacklist'
          and _cfg.get('firewall', {}).get('blacklist') == ['198.51.100.1']
          and _cfg.get('firewall', {}).get('whitelist') == ['127.0.0.1', '203.0.113.0/24'], str(_cfg.get('firewall')))
    st, _, body = admin_post('/api/admin/firewall', {'mode': 'hack', 'blacklist': []}, admin_ck)
    check('A9 bad mode rejected', st == 200 and '"ok":false' in body.replace(' ', ''), body[:80])
    st, _, body = admin_post('/api/admin/firewall', {'mode': 'blacklist', 'blacklist': ['bad-cidr']}, admin_ck)
    check('A9 bad ip rejected', st == 200 and '"ok":false' in body.replace(' ', ''), body[:80])
    st, _, body = admin_post('/api/admin/firewall', {'mode': 'blacklist', 'ips': 'x'}, admin_ck)
    check('A9 non-list ips rejected', st == 200 and '"ok":false' in body.replace(' ', ''), body[:80])
    _c = http.client.HTTPConnection('127.0.0.1', 28765, timeout=15)
    try:
        _c.request('GET', '/api/admin/state', headers={'Cookie': admin_ck})
        _st9 = json.loads(_c.getresponse().read().decode('utf-8', 'replace'))
    finally:
        _c.close()
    check('A9 state reflects firewall', (_st9.get('firewall') or {}).get('mode') == 'blacklist'
          and (_st9.get('firewall') or {}).get('blacklist') == ['198.51.100.1']
          and (_st9.get('firewall') or {}).get('whitelist') == ['127.0.0.1', '203.0.113.0/24'],
          str(_st9.get('firewall')))
    _rows9 = []
    if _af:
        with open(_af, encoding='utf-8') as _f:
            _rows9 = [json.loads(l) for l in _f if l.strip()]
    _fwadm = [o for o in _rows9 if o.get('event') == 'admin' and o.get('action') == 'firewall_set']
    check('A9 firewall_set audited (set ok + rejects ok=false)',
          any(o.get('target') == 'whitelist' and o.get('ok') is True for o in _fwadm)
          and any(o.get('ok') is False and o.get('reason') for o in _fwadm),
          str([(o.get('target'), o.get('ok')) for o in _fwadm]))
    st, _, body = admin_post('/api/admin/firewall', {'mode': 'off', 'blacklist': [], 'whitelist': []}, admin_ck)
    check('A9 firewall off restore', st == 200 and '"ok":true' in body.replace(' ', ''), body[:80])

finally:
    for p in procs:
        try:
            subprocess.run(['taskkill', '/PID', str(p.pid), '/T', '/F'], capture_output=True, timeout=15)
        except Exception:
            pass
    for s in (t1, t2, t3, t4):
        try:
            s.shutdown()
        except Exception:
            pass

# ---- B1 过滤器方向子句（外站回源盲区）——不动驱动也能看字面；驱动在则编译装载一遍 ----
try:
    spec = importlib.util.spec_from_file_location('pf_redirector_h', os.path.join(REAL_SRC, 'redirector.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod._shadow_map = {'3000': 40300, '3002': 40302}
    f_in, f_out = mod.build_filters({'gateway_ports': [{'listen': 3000}, {'listen': 3002}]})
    anchor = 'inbound or tcp.SrcPort < 47000'
    check('B1a direction clause (external-target blind spot fix)',
          anchor in f_in, f_in[:140])
    try:
        import pydivert
        w = pydivert.WinDivert(f_in)
        w.open()
        w.close()
        check('B1b WinDivert filter compile+open', True)
    except Exception as e:
        check('B1b WinDivert filter compile+open', False, str(e)[:80])
except Exception as e:
    check('B1 filter checks', False, str(e)[:120])

# ---- 冲水：TMP 目录 + 管理口释放 ----
time.sleep(1)
try:
    shutil.rmtree(TMP, ignore_errors=True)
    if os.path.exists(TMP):
        print('FLUSH_FAIL: TMP not removed')
except Exception as e:
    print('FLUSH_FAIL:', e)
check('28765 released after teardown', port_free(28765))

print('SMOKE_H: PASS=%d FAIL=%d' % (ok_count, fail_count))
sys.exit(0 if fail_count == 0 else 1)

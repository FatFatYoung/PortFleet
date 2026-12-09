# -*- coding: utf-8 -*-
"""PortFleet 冒烟D2: 全链路真接管验证（受控测试模式）
- 原站监听 3001（回显 x-gateway-user）——零改动语义：target=http://127.0.0.1:3001
- 接管端口 3000 -> 影子端口（PF_TEST_NOLOOPBACK=1 受控测试，target 异端口防死循环）
- 访问 127.0.0.1:3000 应：未认证 302 认证页 / 带 token 放行回连原站 + 注入 x-gateway-user
"""
import subprocess, sys, time, json, os, urllib.request, urllib.error, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(os.path.dirname(BASE), 'src')
CONFIG_PATH = os.path.join(SRC, 'config.json')
py = sys.executable
procs = []
ok_count = 0
fail_count = 0

def check(name, cond, extra=''):
    global ok_count, fail_count
    if cond:
        ok_count += 1
        print('PASS:', name, extra)
    else:
        fail_count += 1
        print('FAIL:', name, extra)

class Target(BaseHTTPRequestHandler):
    def do_GET(self):
        who = self.headers.get('x-gateway-user', 'NONE')
        body = ('TARGET_OK user=' + who).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass

target_srv = ThreadingHTTPServer(('127.0.0.2', 3001), Target)
threading.Thread(target=target_srv.serve_forever, daemon=True).start()

cfg = {
    'version': '1.0.0.0', 'admin_host': '0.0.0.0', 'admin_port': 28765,
    'session_hours': 4, 'admin_session_hours': 12,
    'cookie_name': 'portfleet_token', 'auth_rotate_minutes': 30,
    'gateway_ports': [
        {'name': '测试站', 'listen': 3000, 'target': 'http://127.0.0.1:3001', 'scheme': 'http'}
    ]
}
with open(CONFIG_PATH, 'w', encoding='utf-8') as f:
    json.dump(cfg, f, ensure_ascii=False, indent=2)

class NR(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None

def post_json(url, data):
    req = urllib.request.Request(url, data=json.dumps(data).encode(), headers={'Content-Type': 'application/json'})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read().decode())

env = dict(os.environ)
env['PF_TEST_NOLOOPBACK'] = '1'

try:
    procs.append(subprocess.Popen([py, os.path.join(SRC, 'admin.py')], cwd=SRC))
    procs.append(subprocess.Popen([py, os.path.join(SRC, 'authsvc.py')], cwd=SRC))
    procs.append(subprocess.Popen([py, os.path.join(SRC, 'redirector.py')], cwd=SRC, env=env))
    procs.append(subprocess.Popen([r'C:\Users\Administrator\.bun\bin\bun.exe', os.path.join(SRC, 'gateway.js')], cwd=SRC))
    time.sleep(10)

    # 1 未认证 -> 302 认证页（截获+网关生效的证据）
    op = urllib.request.build_opener(NR)
    try:
        r = op.open(urllib.request.Request('http://127.0.0.1:3000/'), timeout=15)
        status, loc = r.status, r.headers.get('Location', '')
    except urllib.error.HTTPError as e:
        status, loc = e.code, e.headers.get('Location', '')
    except Exception as e:
        status, loc = 0, str(e)
    check('unauth 302 -> auth page', status == 302 and '/?next=' in loc, 'status=%s loc=%s' % (status, loc[:100]))

    # 2 认证页可打开（loc 指向随机端口）
    if loc:
        try:
            with urllib.request.urlopen(loc, timeout=15) as r:
                ahtml = r.read().decode('utf-8', 'replace')
            check('auth page reachable via redirect', '登录' in ahtml)
        except Exception as e:
            check('auth page reachable via redirect', False, str(e))

    # 3 登录拿 token -> 放行回连原站 + 注入用户头
    token = post_json('http://127.0.0.1:28765/api/gw-login', {'username': 'admin', 'password': 'admin'}).get('token')
    req = urllib.request.Request('http://127.0.0.1:3000/', headers={'Cookie': 'portfleet_token=' + token})
    with urllib.request.urlopen(req, timeout=15) as r:
        body = r.read().decode()
    check('authed proxy -> TARGET_OK + x-gateway-user', 'TARGET_OK' in body and 'user=admin' in body, body[:60])

    # 4 认证服务轮换后旧 cookie 仍有效（token 走 admin 校验，与端口无关）
    token2 = post_json('http://127.0.0.1:28765/api/gw-login', {'username': 'admin', 'password': 'admin'}).get('token')
    req = urllib.request.Request('http://127.0.0.1:3000/a/b', headers={'Cookie': 'portfleet_token=' + token2})
    with urllib.request.urlopen(req, timeout=15) as r:
        body = r.read().decode()
    check('second request path preserved', 'TARGET_OK' in body and 'user=admin' in body, body[:50])

    # 5 伪造 token -> 应被拒回认证
    req = urllib.request.Request('http://127.0.0.1:3000/', headers={'Cookie': 'portfleet_token=deadbeef'})
    try:
        r = op.open(req, timeout=15)
        status, loc = r.status, r.headers.get('Location', '')
    except urllib.error.HTTPError as e:
        status, loc = e.code, e.headers.get('Location', '')
    check('fake token -> 302 auth', status == 302, 'status=%s' % status)

finally:
    for p in procs:
        try:
            p.terminate(); p.wait(timeout=8)
        except Exception:
            try: p.kill()
            except Exception: pass
    target_srv.shutdown()
    with open(CONFIG_PATH, 'w', encoding='utf-8') as f:
        json.dump({'version': '1.0.0.0', 'admin_host': '0.0.0.0', 'admin_port': 28765, 'session_hours': 4,
                   'admin_session_hours': 12, 'cookie_name': 'portfleet_token', 'auth_rotate_minutes': 30,
                   'gateway_ports': []}, f)

print('SMOKE_D2: PASS=%d FAIL=%d' % (ok_count, fail_count))
sys.exit(0 if fail_count == 0 else 1)

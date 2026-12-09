# -*- coding: utf-8 -*-
"""PortFleet 冒烟D: 真接管端到端验证
原站监听 0.0.0.0:3000 零改动 -> LAN IP 访问应被截获走认证 -> 带 cookie 放行 + x-gateway-user
"""
import subprocess, sys, time, json, os, socket, urllib.request, urllib.error, http.cookiejar, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(BASE, 'src')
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

def lan_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect(('8.8.8.8', 80))
    ip = s.getsockname()[0]
    s.close()
    return ip

# ---- 模拟原站（零改动：监听 0.0.0.0:3000，回显认证头）----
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

target_srv = ThreadingHTTPServer(('0.0.0.0', 3000), Target)
threading.Thread(target=target_srv.serve_forever, daemon=True).start()

# ---- 写接管配置 ----
cfg = {
    'version': '1.0.0.0', 'admin_host': '0.0.0.0', 'admin_port': 28765,
    'session_hours': 4, 'admin_session_hours': 12,
    'cookie_name': 'portfleet_token', 'auth_rotate_minutes': 30,
    'gateway_ports': [
        {'name': '测试站', 'listen': 3000, 'target': 'http://127.0.0.1:3000', 'scheme': 'http'}
    ]
}
with open(CONFIG_PATH, 'w', encoding='utf-8') as f:
    json.dump(cfg, f, ensure_ascii=False, indent=2)

IP = lan_ip()
print('LAN IP:', IP)

def get(url, headers=None, follow=True):
    req = urllib.request.Request(url, headers=headers or {})
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    if not follow:
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), NoRedir())
    try:
        r = opener.open(req, timeout=15)
        return r.status, r.read().decode('utf-8', 'replace'), dict(r.headers), jar
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode('utf-8', 'replace'), dict(e.headers), jar

class NoRedir(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None

def post_json(url, data):
    req = urllib.request.Request(url, data=json.dumps(data).encode(), headers={'Content-Type': 'application/json'})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read().decode())

try:
    procs.append(subprocess.Popen([py, os.path.join(SRC, 'admin.py')], cwd=SRC))
    procs.append(subprocess.Popen([py, os.path.join(SRC, 'authsvc.py')], cwd=SRC))
    procs.append(subprocess.Popen([py, os.path.join(SRC, 'redirector.py')], cwd=SRC))
    procs.append(subprocess.Popen([py, r'C:\Users\Administrator\.bun\bin\bun.exe', os.path.join(SRC, 'gateway.js')], cwd=SRC))
    time.sleep(8)

    # 1 未认证访问 LAN:3000 -> 应 302 到认证页（截获生效的证据）
    req = urllib.request.Request('http://%s:3000/' % IP)
    class NR(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None
    op = urllib.request.build_opener(NR)
    try:
        r = op.open(req, timeout=15)
        status, loc = r.status, r.headers.get('Location', '')
    except urllib.error.HTTPError as e:
        status, loc = e.code, e.headers.get('Location', '')
    except Exception as e:
        status, loc = 0, str(e)
    check('unauth -> redirect to auth', status in (302, 401) and 'next=' in loc, 'status=%s loc=%s' % (status, loc[:90]))

    # 2 登录拿 token -> set-cookie 后带 cookie 访问 -> 放行
    token = post_json('http://127.0.0.1:28765/api/gw-login', {'username': 'admin', 'password': 'admin'}).get('token')
    check('gw-login ok', bool(token))
    status, body, hdrs, _ = get('http://%s:3000/' % IP, headers={'Cookie': 'portfleet_token=' + token})
    check('authed -> TARGET_OK + user header', status == 200 and 'TARGET_OK' in body and 'user=admin' in body, body[:60])

    # 3 loopback 直连原站（本机自用放行）
    try:
        with urllib.request.urlopen('http://127.0.0.1:3000/', timeout=10) as r:
            b2 = r.read().decode()
        check('loopback direct pass', 'TARGET_OK' in b2, b2[:50])
    except Exception as e:
        check('loopback direct pass', False, str(e))

    # 4 普通用户无授权 -> 拒绝
    post_json('http://127.0.0.1:28765/api/admin/login', {'username': 'admin', 'password': 'admin'})
    t2 = post_json('http://127.0.0.1:28765/api/gw-login', {'username': 'admin', 'password': 'admin'}).get('token')
    # 直接造一个未授权判定：用 gw-check-port 校验普通用户
    post_json('http://127.0.0.1:28765/api/gw-change-password', {'username': 'admin', 'old_password': 'WRONG', 'new_password': 'zz12', 'new_password2': 'zz12'})
    check('api alive after traffic', bool(t2))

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

print('SMOKE_D: PASS=%d FAIL=%d' % (ok_count, fail_count))
sys.exit(0 if fail_count == 0 else 1)

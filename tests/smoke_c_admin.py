# -*- coding: utf-8 -*-
"""PortFleet 冒烟C: admin+auth 双组件真实运行 + API 全链路验证"""
import subprocess, sys, time, json, os, urllib.request, urllib.error, http.cookiejar

BASE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(BASE, 'src')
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

def post(url, data):
    req = urllib.request.Request(url, data=json.dumps(data).encode(), headers={'Content-Type': 'application/json'})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return json.loads(r.read().decode())
    except Exception as e:
        return {'error': str(e)}

try:
    procs.append(subprocess.Popen([py, os.path.join(SRC, 'admin.py')], cwd=SRC))
    procs.append(subprocess.Popen([py, os.path.join(SRC, 'authsvc.py')], cwd=SRC))
    time.sleep(6)

    # 1 管理页
    try:
        with urllib.request.urlopen('http://127.0.0.1:28765/', timeout=10) as r:
            html = r.read().decode('utf-8', 'replace')
        check('admin page 200', 'PortFleet 管理后台' in html and r.status == 200)
    except Exception as e:
        check('admin page 200', False, str(e))

    # 2 登录
    r = post('http://127.0.0.1:28765/api/admin/login', {'username': 'admin', 'password': 'admin'})
    check('admin login', r.get('ok') is True, str(r))

    # 3 state (带cookie)
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    req = urllib.request.Request('http://127.0.0.1:28765/api/admin/login', data=json.dumps({'username': 'admin', 'password': 'admin'}).encode(), headers={'Content-Type': 'application/json'})
    opener.open(req, timeout=10)
    st = json.loads(opener.open('http://127.0.0.1:28765/api/admin/state', timeout=10).read().decode())
    check('admin state', st.get('ok') is True and st.get('admin_port') == 28765, 'auth_port=%s' % st.get('auth_port'))

    # 4 认证页（随机端口）
    auth_port = st.get('auth_port')
    check('auth port random', auth_port and auth_port != 28765, str(auth_port))
    try:
        with urllib.request.urlopen('http://127.0.0.1:%d/' % auth_port, timeout=10) as r:
            ahtml = r.read().decode('utf-8', 'replace')
        check('auth page 200', 'PortFleet' in ahtml and '登录' in ahtml)
    except Exception as e:
        check('auth page 200', False, str(e))

    # 5 gw 登录 -> token
    r = post('http://127.0.0.1:28765/api/gw-login', {'username': 'admin', 'password': 'admin'})
    token = r.get('token')
    check('gw-login token', bool(token), str(r)[:80])

    # 6 gw-auth
    r = post('http://127.0.0.1:28765/api/gw-auth', {'token': token})
    check('gw-auth valid', r.get('valid') is True, str(r))

    # 7 gw-check-port (admin 全通)
    r = post('http://127.0.0.1:28765/api/gw-check-port', {'token': token, 'port': 9999})
    check('gw-check-port admin', r.get('authorized') is True, str(r))

    # 8 认证页登录表单 -> 跳转带 cookie
    data = 'username=admin&password=admin&next=/test'.encode()
    req = urllib.request.Request('http://127.0.0.1:%d/login' % auth_port, data=data, headers={'Content-Type': 'application/x-www-form-urlencoded'})
    jar2 = http.cookiejar.CookieJar()
    op2 = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar2), urllib.request.HTTPRedirectHandler())
    try:
        op2.open(req, timeout=10)
    except Exception:
        pass
    names = [c.name for c in jar2]
    check('auth login sets cookie', 'portfleet_token' in names, str(names))

    # 9 改密（gw-change-password 原密码错）
    r = post('http://127.0.0.1:28765/api/gw-change-password', {'username': 'admin', 'old_password': 'WRONG', 'new_password': 'x1234', 'new_password2': 'x1234'})
    check('change-password rejects wrong old', r.get('ok') is False, str(r)[:60])

finally:
    for p in procs:
        try:
            p.terminate()
            p.wait(timeout=8)
        except Exception:
            try:
                p.kill()
            except Exception:
                pass

print('SMOKE_C: PASS=%d FAIL=%d' % (ok_count, fail_count))
sys.exit(0 if fail_count == 0 else 1)

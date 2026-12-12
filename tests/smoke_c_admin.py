# -*- coding: utf-8 -*-
"""PortFleet 冒烟C: admin+auth 双组件真实运行 + API 全链路验证"""
import subprocess, sys, time, json, os, urllib.request, urllib.error, http.cookiejar

BASE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(os.path.dirname(BASE), 'src')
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

    # 3b traffic 曲线图数据源（2026-12-12 管理页改版；单日=小时粒度 2026-12-12 杨总要求）
    today = time.strftime('%Y-%m-%d')
    tr = json.loads(opener.open(
        'http://127.0.0.1:28765/api/admin/traffic?start=%s&end=%s' % (today, today),
        timeout=10).read().decode())
    check('admin traffic hour granularity', tr.get('ok') is True
          and tr.get('granularity') == 'hour'
          and len(tr.get('days', [])) == 24 and len(tr.get('hits', [])) == 24
          and len(tr.get('uv', [])) == 24
          and (tr.get('days') or [''])[0] == '00:00' and (tr.get('days') or [''])[-1] == '23:00',
          str(tr)[:120])
    # 3b2 多日=日粒度（口径回潮哨兵）
    yst = time.strftime('%Y-%m-%d', time.localtime(time.time() - 86400))
    tr2 = json.loads(opener.open(
        'http://127.0.0.1:28765/api/admin/traffic?start=%s&end=%s' % (yst, today),
        timeout=10).read().decode())
    check('admin traffic day granularity', tr2.get('ok') is True
          and tr2.get('granularity') == 'day' and len(tr2.get('days', [])) == 2, str(tr2)[:120])

    # 4 认证页（随机端口）
    auth_port = st.get('auth_port')
    check('auth port random', auth_port and auth_port != 28765, str(auth_port))
    try:
        with urllib.request.urlopen('http://127.0.0.1:%d/' % auth_port, timeout=10) as r:
            ahtml = r.read().decode('utf-8', 'replace')
        check('auth page 200', 'PortFleet' in ahtml and '登录' in ahtml)
    except Exception as e:
        check('auth page 200', False, str(e))

    # 5 策略正向断言：默认 admin 不作网站访问账号（admin.py:237 语义）
    r = post('http://127.0.0.1:28765/api/gw-login', {'username': 'admin', 'password': 'admin'})
    check('gw-login default-admin rejected (policy)', not r.get('token') and r.get('valid') is False, str(r)[:100])

    # 5b fixture 链（考场活知识：gw 拒默认 admin -> 管理台建 tester -> 授权端口 -> gw-login tester）
    tester, tpass = 'smokec_tester', 'T3stpass2026'
    r = json.loads(opener.open(urllib.request.Request(
        'http://127.0.0.1:28765/api/admin/users',
        data=json.dumps({'action': 'add', 'username': tester, 'password': tpass, 'is_admin': False}).encode(),
        headers={'Content-Type': 'application/json'}), timeout=10).read().decode())
    check('seed tester user', r.get('ok') is True, str(r))
    r = json.loads(opener.open(urllib.request.Request(
        'http://127.0.0.1:28765/api/admin/user-ports',
        data=json.dumps({'username': tester, 'ports': [3456, 3457]}).encode(),
        headers={'Content-Type': 'application/json'}), timeout=10).read().decode())
    check('grant tester ports', r.get('ok') is True, str(r))

    # 6 gw 登录 -> token（tester）
    r = post('http://127.0.0.1:28765/api/gw-login', {'username': tester, 'password': tpass})
    token = r.get('token')
    check('gw-login token', bool(token), str(r)[:80])

    # 7 gw-auth
    r = post('http://127.0.0.1:28765/api/gw-auth', {'token': token})
    check('gw-auth valid', r.get('valid') is True, str(r))

    # 8 gw-check-port：授权口过 + 未授权口 fail-closed 拒
    r = post('http://127.0.0.1:28765/api/gw-check-port', {'token': token, 'port': 3456})
    check('gw-check-port granted', r.get('authorized') is True, str(r))
    r = post('http://127.0.0.1:28765/api/gw-check-port', {'token': token, 'port': 3458})
    check('gw-check-port fail-closed', r.get('authorized') is False, str(r))

    # 9 认证页登录表单 -> 跳转带 cookie（tester，同设备重登允许）
    data = ('username=%s&password=%s&next=/test' % (tester, tpass)).encode()
    req = urllib.request.Request('http://127.0.0.1:%d/login' % auth_port, data=data, headers={'Content-Type': 'application/x-www-form-urlencoded'})
    jar2 = http.cookiejar.CookieJar()
    op2 = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar2), urllib.request.HTTPRedirectHandler())
    try:
        op2.open(req, timeout=10)
    except Exception:
        pass
    names = [c.name for c in jar2]
    check('auth login sets cookie', 'portfleet_token' in names, str(names))

    # 10 改密（gw-change-password 原密码错）
    r = post('http://127.0.0.1:28765/api/gw-change-password', {'username': 'admin', 'old_password': 'WRONG', 'new_password': 'x1234', 'new_password2': 'x1234'})
    check('change-password rejects wrong old', r.get('ok') is False, str(r)[:60])

    # 冲水：删掉考场用户（best-effort）
    try:
        opener.open(urllib.request.Request(
            'http://127.0.0.1:28765/api/admin/users',
            data=json.dumps({'action': 'del', 'username': tester, 'pw': 'admin'}).encode(),
            headers={'Content-Type': 'application/json'}), timeout=10)
    except Exception:
        pass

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

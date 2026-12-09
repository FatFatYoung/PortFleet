# -*- coding: utf-8 -*-
"""PortFleet 冒烟E: frozen 打包产物全组件验证（portfleet.exe + gateway.exe 形态）"""
import subprocess, sys, time, json, os, urllib.request, urllib.error, http.cookiejar

EXE = r'C:\Users\Administrator\.copaw\workspaces\default\project\PortFleet\dist\PortFleet-1.0.0.0\portfleet\portfleet.exe'
SRC = os.path.join(os.path.dirname(EXE), 'src')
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

# 清空接管配置（纯组件验证）
with open(os.path.join(SRC, 'config.json'), 'w', encoding='utf-8') as f:
    json.dump({'version': '1.0.0.0', 'admin_host': '0.0.0.0', 'admin_port': 28765, 'session_hours': 4,
               'admin_session_hours': 12, 'cookie_name': 'portfleet_token', 'auth_rotate_minutes': 30,
               'gateway_ports': []}, f)
for name in ('auth_state.json', 'admin_port_state.json', 'shadow_map.json'):
    try:
        os.remove(os.path.join(SRC, name))
    except Exception:
        pass

proc = subprocess.Popen([EXE], cwd=os.path.dirname(EXE))
try:
    time.sleep(12)
    # 1 管理页
    try:
        with urllib.request.urlopen('http://127.0.0.1:28765/', timeout=15) as r:
            html = r.read().decode('utf-8', 'replace')
        check('frozen admin page', 'PortFleet 管理后台' in html)
    except Exception as e:
        check('frozen admin page', False, str(e))
    # 2 认证页状态文件（auth 组件活着）
    try:
        with open(os.path.join(SRC, 'auth_state.json'), encoding='utf-8') as f:
            st = json.load(f)
        ap = st.get('port')
        check('frozen auth port', bool(ap), str(ap))
        with urllib.request.urlopen('http://127.0.0.1:%d/' % ap, timeout=15) as r:
            check('frozen auth page', '登录' in r.read().decode('utf-8', 'replace'))
    except Exception as e:
        check('frozen auth port', False, str(e))
    # 3 登录 API
    req = urllib.request.Request('http://127.0.0.1:28765/api/admin/login',
                                 data=json.dumps({'username': 'admin', 'password': 'admin'}).encode(),
                                 headers={'Content-Type': 'application/json'})
    with urllib.request.urlopen(req, timeout=15) as r:
        res = json.loads(r.read().decode())
    check('frozen login API', res.get('ok') is True, str(res)[:60])
    # 4 进程组检查（四组件）
    out = subprocess.run(['tasklist', '/fi', 'IMAGENAME eq portfleet.exe'], capture_output=True, text=True, timeout=30).stdout
    n = out.count('portfleet.exe')
    check('frozen components (1 launcher + 3 sub)', n >= 4, 'count=%d' % n)
    out2 = subprocess.run(['tasklist', '/fi', 'IMAGENAME eq gateway.exe'], capture_output=True, text=True, timeout=30).stdout
    check('frozen gateway.exe running', 'gateway.exe' in out2)
finally:
    # 冲水纪律：PID 树杀（/T）带走全部子组件，禁 taskkill /IM
    r = subprocess.run(['taskkill', '/PID', str(proc.pid), '/T'], capture_output=True, timeout=30)
    print('tree-kill:', r.returncode, r.stdout.decode('gbk', 'replace')[:120])
    proc.wait(timeout=15)

print('SMOKE_E: PASS=%d FAIL=%d' % (ok_count, fail_count))
sys.exit(0 if fail_count == 0 else 1)

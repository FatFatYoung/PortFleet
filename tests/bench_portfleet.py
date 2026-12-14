# -*- coding: utf-8 -*-
# PortFleet 性能/资源基准测试 v2 2026-12-14
# 修正：cookie host-scoped（A 用 LAN 登录 / B 用 127.0.0.1 登录）、err 分类、
#       连接层错误浏览器式重试一次（记 retry 数）、gateway 进程补全、主线程收尾
import os, sys, json, time, threading, subprocess, shutil, http.server
sys.stdout.reconfigure(encoding='utf-8', errors='replace')

# 移植性（2026-12-14）：exe/报告按脚本位置自动定位（扁平包=同目录，仓库=..\dist\），PF_BENCH_EXE/PF_BENCH_REPORT 可覆盖
HERE = os.path.dirname(os.path.abspath(__file__))
def _find_exe():
    for p in (os.path.join(HERE, 'PortFleet.exe'),
              os.path.join(HERE, 'dist', 'PortFleet.exe'),
              os.path.join(HERE, '..', 'dist', 'PortFleet.exe')):
        if os.path.exists(p):
            return os.path.abspath(p)
    return os.path.abspath(os.path.join(HERE, 'PortFleet.exe'))
DIST_EXE = os.environ.get('PF_BENCH_EXE') or _find_exe()
DST = r'C:\PortFleet'
SRC = os.path.join(DST, 'src')
CONFIG_PATH = os.path.join(SRC, 'config.json')
LISTEN = 3456
BASE_PORT = 3457
AUTHOFF = 3458   # 组件隔离档：auth:off 接管口（跳过认证链）
# 移植性（2026-12-14）：LAN IP 自动探测（UDP connect 不发包，取本机出口 IP），PF_BENCH_LAN 可覆盖
def _lan_ip():
    import socket
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(('8.8.8.8', 80))
        return s.getsockname()[0]
    except Exception:
        return '127.0.0.1'
    finally:
        s.close()
LAN = os.environ.get('PF_BENCH_LAN') or _lan_ip()
BODY = b'x' * 1024
REQS = 1000
CONCS = (1, 4, 8, 16)

REPORT = []
def rep(s):
    print(s, flush=True)
    REPORT.append(s)

# ---------- 进程资源 ----------
def procs_snapshot():
    ps = ("Get-Process | Where-Object { $_.Path -like 'C:\\PortFleet*' -or $_.Name -match 'gateway' } | "
          "Select-Object Name, Id, WorkingSet64, @{n='cpu';e={$_.TotalProcessorTime.TotalSeconds}} | ConvertTo-Json -Compress")
    r = subprocess.run(['powershell', '-NoProfile', '-Command', ps], capture_output=True, timeout=30)
    try:
        d = json.loads(r.stdout.decode('utf-8', 'replace') or '[]')
    except Exception:
        d = []
    if isinstance(d, dict):
        d = [d]
    ws = sum(x.get('WorkingSet64', 0) for x in d)
    cpu = sum(x.get('cpu', 0) for x in d)
    return ws, cpu, d

# ---------- 压测（浏览器式：连接层错误重连重发一次，记 retry） ----------
def bench(host, port, path, cookie, n, conc):
    lat, errs = [], [0]
    retries = [0]
    status_count = {}
    exc_count = {}
    lock = threading.Lock()
    def worker(k):
        import http.client
        conn = None
        for _ in range(k):
            done = False
            for attempt in (0, 1):
                try:
                    if conn is None:
                        conn = http.client.HTTPConnection(host, port, timeout=20)
                    hdrs = {'Connection': 'keep-alive'}
                    if cookie:
                        hdrs['Cookie'] = cookie
                    t0 = time.perf_counter()
                    conn.request('GET', path, headers=hdrs)
                    r = conn.getresponse()
                    r.read()
                    dt = (time.perf_counter() - t0) * 1000.0
                    with lock:
                        status_count[r.status] = status_count.get(r.status, 0) + 1
                    if r.status == 200:
                        with lock:
                            lat.append(dt)
                        done = True
                        break
                    else:
                        # 非 200（如 302 认证拒）：不重试，记 err
                        with lock:
                            errs[0] += 1
                        done = True
                        break
                except Exception as e:
                    en = type(e).__name__
                    with lock:
                        exc_count[en] = exc_count.get(en, 0) + 1
                        if attempt == 0:
                            retries[0] += 1
                    try:
                        if conn: conn.close()
                    except Exception:
                        pass
                    conn = None
            if not done:
                with lock:
                    errs[0] += 1
    per = n // conc
    extra = n - per * conc   # 余数分给前 extra 个 worker，排程总量严格 = n
    ths = [threading.Thread(target=worker, args=(per + (1 if k < extra else 0),)) for k in range(conc)]
    tw0 = time.perf_counter()
    for t in ths: t.start()
    for t in ths: t.join()
    wall = time.perf_counter() - tw0
    total = n
    lat.sort()
    def pct(p):
        return lat[min(len(lat) - 1, int(len(lat) * p))] if lat else 0.0
    return dict(total=total, ok=len(lat), errs=errs[0], retries=retries[0], wall=wall,
                rps=(len(lat) / wall if wall > 0 else 0),
                avg=(sum(lat) / len(lat) if lat else 0), p50=pct(.50), p95=pct(.95),
                p99=pct(.99), max=(lat[-1] if lat else 0),
                status=status_count, exc=exc_count)

# ---------- 收尾（主线程显式调用） ----------
def cleanup():
    try:
        ue = os.path.join(DST, 'uninstall.exe')
        if os.path.exists(ue):
            subprocess.run([ue, '--quiet'], capture_output=True, timeout=120)
            time.sleep(5)
    except Exception as e:
        rep('uninstall err: %s' % e)
    ps = ("Get-Process | Where-Object { $_.Path -like 'C:\\PortFleet*' } | Stop-Process -Force -ErrorAction SilentlyContinue")
    subprocess.run(['powershell', '-NoProfile', '-Command', ps], capture_output=True, timeout=60)
    time.sleep(2)
    subprocess.run(['sc', 'stop', 'WinDivert'], capture_output=True, timeout=30)
    time.sleep(2)
    subprocess.run(['powershell', '-NoProfile', '-Command',
                    "Remove-Item -Recurse -Force C:\\PortFleet -ErrorAction SilentlyContinue"], timeout=60)
    rep('[cleanup] C:\\PortFleet removed: %s' % (not os.path.exists(DST)))

# ---------- 0) 预检（--preflight，只查不跑；换机器先跑这个） ----------
if '--preflight' in sys.argv:
    import ctypes, platform
    ok = True
    def chk(cond, msg):
        global ok
        print(('[OK] ' if cond else '[X] ') + msg, flush=True)
        ok = ok and bool(cond)
    chk(sys.version_info >= (3, 7), 'python %s' % platform.python_version())
    chk(os.path.exists(DIST_EXE), 'installer exe: %s' % DIST_EXE)
    try:
        import pyautogui  # noqa
        chk(True, 'pyautogui importable')
    except Exception as e:
        chk(False, 'pyautogui missing (%s) -> run: python -m pip install pyautogui' % e)
    try:
        chk(bool(ctypes.windll.shell32.IsUserAnAdmin()), 'running as administrator')
    except Exception:
        chk(False, 'admin check failed')
    chk(LAN and LAN != '127.0.0.1', 'LAN IP: %s' % LAN)
    probe = os.path.join(HERE, '_preflight_write_probe.tmp')
    try:
        with open(probe, 'w') as _pf:
            _pf.write('ok')
        os.remove(probe)
        chk(True, 'report dir writable: %s' % HERE)
    except Exception as e:
        chk(False, 'report dir not writable: %s' % e)
    print('PREFLIGHT %s' % ('PASS' if ok else 'FAIL'), flush=True)
    sys.exit(0 if ok else 1)

# ---------- 1) 安装 ----------
rep('=== 1. install ===')
import pyautogui
pyautogui.FAILSAFE = False
subprocess.run(['powershell', '-NoProfile', '-Command',
                "Get-Process | Where-Object { $_.Path -like 'C:\\PortFleet*' } | Stop-Process -Force -ErrorAction SilentlyContinue"],
               capture_output=True, timeout=60)
time.sleep(2)
if os.path.exists(DST):
    shutil.rmtree(DST, ignore_errors=True)
subprocess.run(['sc', 'stop', 'WinDivert'], capture_output=True, timeout=30)
time.sleep(1)
subprocess.run(['powershell', '-NoProfile', '-Command',
                "Remove-Item -Recurse -Force C:\\PortFleet -ErrorAction SilentlyContinue"], timeout=60)

proc = subprocess.Popen([DIST_EXE])
w = None
def _wins():
    titles = ('PortFleet Installer', 'PortFleet Install', 'PortFleet Uninstall',
              'PortFleet 安装', 'PortFleet 卸载')
    return [x for x in pyautogui.getWindowsWithTitle('PortFleet') if x.title.strip() in titles]
for _ in range(90):
    ws_ = _wins()
    if ws_:
        w = ws_[0]; break
    time.sleep(1)
if w is not None:
    x0, y0, w0, h0 = w.left, w.top, w.width, w.height
else:
    x0, y0, w0, h0 = 104, 104, 376, 229
def click_until_gone(fx, fy, tries=8):
    for _ in range(tries):
        ws_ = _wins()
        if not ws_:
            return True
        ww = ws_[0]
        pyautogui.click(ww.left + int(ww.width * fx), ww.top + int(ww.height * fy))
        time.sleep(1.5)
    return not _wins()
t_inst = time.perf_counter()
click_until_gone(0.35, 0.81)
for _ in range(90):
    if os.path.exists(CONFIG_PATH):
        break
    time.sleep(1)
time.sleep(3)
click_until_gone(0.5, 0.89)
try:
    proc.wait(timeout=30)
except Exception:
    proc.kill()
inst_ok = os.path.exists(CONFIG_PATH)
rep('install ok: %s (took %.1fs)' % (inst_ok, time.perf_counter() - t_inst))
if not inst_ok:
    cleanup()
    sys.exit(1)

dsize = 0
for root, dirs, files in os.walk(DST):
    for f in files:
        try:
            dsize += os.path.getsize(os.path.join(root, f))
        except Exception:
            pass
rep('installed dir size: %d bytes = %.2f MB' % (dsize, dsize / 1048576))

# ---------- 2) 起回源 + 配置接管 ----------
rep('=== 2. origin + takeover config ===')
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        self.send_header('Content-Length', str(len(BODY)))
        self.end_headers()
        self.wfile.write(BODY)
    def log_message(self, *a):
        pass
origin = http.server.ThreadingHTTPServer(('0.0.0.0', LISTEN), H)
threading.Thread(target=origin.serve_forever, daemon=True).start()
origin2 = http.server.ThreadingHTTPServer(('0.0.0.0', BASE_PORT), H)
threading.Thread(target=origin2.serve_forever, daemon=True).start()
origin3 = http.server.ThreadingHTTPServer(('0.0.0.0', AUTHOFF), H)
threading.Thread(target=origin3.serve_forever, daemon=True).start()

cfg = {'version': '1.0.0.0', 'admin_mode': 'local', 'admin_port': 28765, 'session_hours': 4,
       'gateway_ports': [{'name': 'bench', 'listen': LISTEN, 'target': '', 'scheme': 'http'},
                         {'name': 'benchoff', 'listen': AUTHOFF, 'target': '', 'scheme': 'http', 'auth': 'off'}]}
with open(CONFIG_PATH, 'w', encoding='utf-8') as f:
    json.dump(cfg, f)
rep('config written, wait hot pickup')
time.sleep(6)

import hashlib, secrets as _sec, sqlite3
def seed_user(name, pwd, port):
    salt = _sec.token_bytes(16)
    dk = hashlib.pbkdf2_hmac('sha256', pwd.encode(), salt, 60000)
    pw_hash = 'pbkdf2_sha256$60000$%s$%s' % (salt.hex(), dk.hex())
    c = sqlite3.connect(os.path.join(SRC, 'gateway.db'))
    try:
        c.execute('DELETE FROM user_ports WHERE username=?', (name,))
        c.execute('DELETE FROM users WHERE username=?', (name,))
        c.execute('INSERT INTO users (username,password_hash,is_admin,must_change_password,created_at) VALUES (?,?,?,?,?)',
                  (name, pw_hash, 0, 0, int(time.time())))
        c.execute('INSERT INTO user_ports (username,port) VALUES (?,?)', (name, port))
        c.commit()
    finally:
        c.close()
seed_user('bench', 'bench-pass', LISTEN)

auth_port = 0
try:
    with open(os.path.join(SRC, 'auth_state.json')) as f:
        auth_port = json.load(f).get('port', 0)
except Exception as e:
    rep('auth_state: %s' % e)
rep('auth port: %d' % auth_port)

import urllib.request, urllib.parse, urllib.error
class NoRedirH(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None
def do_login(host, user, pwd):
    data = urllib.parse.urlencode({'username': user, 'password': pwd, 'next': '/'}).encode()
    req = urllib.request.Request('http://%s:%d/login' % (host, auth_port), data=data)
    op = urllib.request.build_opener(NoRedirH)
    try:
        op.open(req, timeout=8)
    except urllib.error.HTTPError as e:
        sc = e.headers.get('Set-Cookie', '')
        if sc:
            return sc.split(';')[0]
        rep('login HTTPError %s (%s)' % (e.code, host))
    except Exception as e:
        rep('login err (%s): %s' % (host, e))
    return ''
cookie_lan = do_login(LAN, 'bench', 'bench-pass')       # A 口径（host=LAN）
rep('cookie LAN: %s' % ((cookie_lan[:32] + '...') if cookie_lan else 'NONE'))
if not cookie_lan:
    cleanup()
    sys.exit(1)

# ---------- 3) 空闲资源 ----------
rep('=== 3. idle resources (20s window) ===')
ws0, cpu0, plist = procs_snapshot()
time.sleep(20)
ws1, cpu1, _ = procs_snapshot()
idle_cpu_pct = (cpu1 - cpu0) / 20.0 * 100.0
rep('idle working set: %.2f MB; idle CPU: %.2f%% of one core' % (ws1 / 1048576, idle_cpu_pct))
for p in plist:
    rep('  proc %-14s pid=%-7s ws=%.2fMB' % (p.get('Name'), p.get('Id'), p.get('WorkingSet64', 0) / 1048576))

# ---------- 4) 压测 ----------
rep('=== 4. benchmarks (1KB payload, keep-alive+1 retry, %d req/level) ===' % REQS)
# 组件隔离档：
#   C-baseline  = 原站直连（天花板参照）
#   D-gwdirect  = 直打影子口（跳过 WinDivert 截获层；网关+认证+代理+日志全在）
#   B-authoff   = auth:off 接管口（WinDivert+网关+代理+日志，认证链整条跳过）
#   A-fullchain = 全链（WinDivert+网关+认证+代理+日志）
shadow_port = 0
try:
    with open(os.path.join(SRC, 'shadow_map.json')) as f:
        shadow_port = int(json.load(f).get(str(LISTEN), 0))
except Exception as e:
    rep('shadow_map: %s' % e)
rep('shadow port of %d = %d' % (LISTEN, shadow_port))
cases = [
    ('C-baseline', '127.0.0.1', BASE_PORT, '/', ''),
    ('D-gwdirect', LAN, shadow_port, '/', cookie_lan),
    ('B-authoff', LAN, AUTHOFF, '/', ''),
    ('A-fullchain', LAN, LISTEN, '/', cookie_lan),
]
warm = bench(LAN, LISTEN, '/', cookie_lan, 200, 4)
rep('warmup A: ok=%d err=%d retry=%d rps=%.1f' % (warm['ok'], warm['errs'], warm['retries'], warm['rps']))
results = {}
ws2, cpu2, _ = procs_snapshot()
load_res = {}
for name, host, port, path, ck in cases:
    for conc in CONCS:
        wa, ca, _ = procs_snapshot()
        r = bench(host, port, path, ck, REQS, conc)
        wb, cb, _ = procs_snapshot()
        results['%s/c%d' % (name, conc)] = r
        load_res['%s/c%d' % (name, conc)] = (
            wb / 1048576, (cb - ca) / r['wall'] * 100.0)
        rep('%-12s c=%-3d rps=%7.1f  avg=%6.2f p50=%6.2f p95=%6.2f p99=%6.2f max=%8.2f  ok=%d err=%d retry=%d  ws=%.2fMB cpu=%.0f%%  status=%s exc=%s'
            % (name, conc, r['rps'], r['avg'], r['p50'], r['p95'], r['p99'], r['max'],
               r['ok'], r['errs'], r['retries'], wb / 1048576, (cb - ca) / r['wall'] * 100.0,
               r['status'], r['exc']))
ws3, cpu3, _ = procs_snapshot()
rep('load working set (peak seen): %.2f MB' % (ws3 / 1048576))

# ---------- 4b) 认证链微基准：checkAuth 每请求 2 次 Flask 往返的独立成本 ----------
rep('=== 4b. auth chain micro-bench (direct admin API, %d pairs) ===' % REQS)
def post_json(port, path, obj):
    data = json.dumps(obj).encode()
    req = urllib.request.Request('http://127.0.0.1:%d%s' % (port, path), data=data,
                                 headers={'Content-Type': 'application/json'})
    try:
        with urllib.request.urlopen(req, timeout=8) as r:
            r.read()
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
tok = cookie_lan.split('=', 1)[1] if '=' in cookie_lan else cookie_lan
pair_ts = []
for i in range(REQS):
    t0 = time.perf_counter()
    code1 = post_json(28765, '/api/gw-auth', {'token': tok})
    code2 = post_json(28765, '/api/gw-check-port', {'token': tok, 'port': LISTEN})
    pair_ts.append((time.perf_counter() - t0) * 1000.0)
pair_ts.sort()
n = len(pair_ts)
rep('auth pair(2 Flask calls): avg=%.3fms p50=%.3f p95=%.3f p99=%.3f max=%.3f  codes=%s'
    % (sum(pair_ts) / n, pair_ts[n // 2], pair_ts[int(n * 0.95)], pair_ts[int(n * 0.99)], pair_ts[-1],
       '%d/%d' % (code1, code2)))
# 2026-12-14 修债②：合并端点 /api/gw-auth-check 一次往返出双结果（旧 pair 保留作对照）
merged_ts = []
for i in range(REQS):
    t0 = time.perf_counter()
    code_m = post_json(28765, '/api/gw-auth-check', {'token': tok, 'port': LISTEN})
    merged_ts.append((time.perf_counter() - t0) * 1000.0)
merged_ts.sort()
nm = len(merged_ts)
rep('auth merged(1 Flask call): avg=%.3fms p50=%.3f p95=%.3f p99=%.3f max=%.3f  code=%s'
    % (sum(merged_ts) / nm, merged_ts[nm // 2], merged_ts[int(nm * 0.95)], merged_ts[int(nm * 0.99)],
       merged_ts[-1], code_m))

# ---------- 5) 汇总落盘 ----------
def machine_desc():
    ps = ("$c=Get-CimInstance Win32_Processor|Select-Object -First 1; "
          "$m=Get-CimInstance Win32_ComputerSystem; "
          "Write-Output ($c.Name.Trim() + ' ' + $c.NumberOfCores + 'C/' + $c.NumberOfLogicalProcessors + 'T'); "
          "Write-Output ([int]($m.TotalPhysicalMemory/1MB))")
    try:
        r = subprocess.run(['powershell', '-NoProfile', '-Command', ps], capture_output=True, timeout=30)
        lines = [x.strip() for x in r.stdout.decode('utf-8', 'replace').splitlines() if x.strip()]
        if len(lines) >= 2:
            return '%s / %s MB RAM' % (lines[0], lines[1])
    except Exception:
        pass
    return 'unknown'
MACHINE_DESC = machine_desc()
rep('=== SUMMARY ===')
exe_bytes = os.path.getsize(DIST_EXE)
rep('installer: %.2f MB (%d B); installed: %.2f MB' % (exe_bytes / 1048576, exe_bytes, dsize / 1048576))
rep('idle ws=%.2fMB cpu=%.2f%%' % (ws1 / 1048576, idle_cpu_pct))

REPORT_NAME = 'bench_report_%s_%s.md' % (time.strftime('%Y%m%d_%H%M'), os.environ.get('COMPUTERNAME', 'host'))
REPORT_PATH = os.environ.get('PF_BENCH_REPORT') or os.path.join(HERE, REPORT_NAME)
with open(REPORT_PATH, 'w', encoding='utf-8', newline='\n') as f:
    f.write('# PortFleet 基准测试 %s（%s）\n\n' % (time.strftime('%Y-%m-%d %H:%M'), os.environ.get('COMPUTERNAME', 'host')))
    f.write('机器：%s。同机自压自（客户端与服务端同机）。1KB payload，keep-alive 连接复用，连接层错误重试一次（浏览器式），每档 %d 请求。\n\n' % (MACHINE_DESC, REQS))
    f.write('## 资源\n\n- 安装包体积：**%.2f MB**（%d B，实测 dist\\PortFleet.exe）\n- 装机后目录：**%.2f MB**\n- 空闲常驻内存（全部进程 WorkingSet 合计）：**%.2f MB**；空闲 CPU：**%.2f%%**（单核口径）\n\n'
            % (exe_bytes / 1048576, exe_bytes, dsize / 1048576, ws1 / 1048576, idle_cpu_pct))
    f.write('进程明细（空闲）：\n')
    for p in plist:
        f.write('- %s pid=%s ws=%.2fMB\n' % (p.get('Name'), p.get('Id'), p.get('WorkingSet64', 0) / 1048576))
    f.write('\n## 吞吐与延迟\n\n| 口径 | 并发 | RPS | avg ms | p50 | p95 | p99 | max | ok | err | retry | ws MB | cpu %单核 |\n|---|---|---|---|---|---|---|---|---|---|---|---|---|\n')
    for name, host, port, path, ck in cases:
        for conc in CONCS:
            r2 = results['%s/c%d' % (name, conc)]
            lw, lc = load_res['%s/c%d' % (name, conc)]
            f.write('| %s | %d | %.1f | %.2f | %.2f | %.2f | %.2f | %.2f | %d | %d | %d | %.2f | %.0f |\n'
                    % (name, conc, r2['rps'], r2['avg'], r2['p50'], r2['p95'], r2['p99'], r2['max'],
                       r2['ok'], r2['errs'], r2['retries'], lw, lc))
    f.write('\n口径：**A-fullchain**=LAN IP 打被接管端口，走 WinDivert+网关+认证全链（真实使用形态）；**C-baseline**=未接管端口直连回源（纯 Python HTTP 服务天花板，参照系）。组件隔离档（profiling）：**D-gwdirect**=直打网关影子口（跳过 WinDivert 截获层）；**B-authoff**=auth:off 接管口（认证链整条跳过，其余全链同 A）。差值定位：A-D=WinDivert 截获成本，A-B=认证链成本，B-C=网关代理+日志成本。\n')
    f.write('\n## 错误分类明细\n\n')
    for name, host, port, path, ck in cases:
        for conc in CONCS:
            r2 = results['%s/c%d' % (name, conc)]
            f.write('- %s/c%d: status=%s exc=%s\n' % (name, conc, r2['status'], r2['exc']))
    f.write('\n注：WinDivert 驱动内核池内存不在进程 WorkingSet 口径内。err 计数=重试后仍失败或非 200 响应；retry=连接层重连重发次数（keep-alive 复用断连抖动指标）。\n')
    # 认证链微基准（2026-12-14 修债②对照）：旧 pair=2 次 Flask 往返，新 merged=1 次
    f.write('\n## 认证链微基准（直打 admin API，%d 次）\n\n' % REQS)
    f.write('- 旧 pair（gw-auth + gw-check-port，2 次 Flask 调用）：avg=%.3fms p50=%.3f p95=%.3f p99=%.3f max=%.3f codes=%s\n'
            % (sum(pair_ts) / n, pair_ts[n // 2], pair_ts[int(n * 0.95)], pair_ts[int(n * 0.99)], pair_ts[-1],
               '%d/%d' % (code1, code2)))
    f.write('- 新 merged（gw-auth-check，1 次 Flask 调用）：avg=%.3fms p50=%.3f p95=%.3f p99=%.3f max=%.3f code=%s\n'
            % (sum(merged_ts) / nm, merged_ts[nm // 2], merged_ts[int(nm * 0.95)], merged_ts[int(nm * 0.99)],
               merged_ts[-1], code_m))
rep('report written: %s' % REPORT_PATH)

# ---------- 6) 收尾 ----------
cleanup()
print('DONE')

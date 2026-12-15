# -*- coding: utf-8 -*-
"""PortFleet FULL-STACK v3: 生产安装布局 + 真服务 + 真 gateway.exe + 伪造外部流量全链路
含客户 400 Invalid Hostname 修复验证：认证后回源必须走客户端访问的同一 IP（不是 127.0.0.1）
"""
import socket, struct, threading, time, sys, os, json, subprocess, http.server
import urllib.request, urllib.parse, urllib.error

PROJ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DIST_EXE = os.path.join(PROJ, 'dist', 'PortFleet.exe')
DST = r'C:\PortFleet'
SRC = os.path.join(DST, 'src')
CONFIG_PATH = os.path.join(SRC, 'config.json')
LAN = os.environ.get('PF_TEST_LAN', '192.0.2.10')   # 跑测试传 PF_TEST_LAN=本机内网 IP
CLIENT = '192.0.2.55'
SPOOF_PORT = 55555
SPOOF_PORT2 = 55556
SPOOF_PORT3 = 55557   # 防冒充哨兵专用：不得复用 SPOOF_PORT 四元组+定死 ISN（对端栈当旧连接重传丢弃，RESP 空）
LISTEN = 3456

from pydivert import WinDivert, Packet, Direction
from pydivert.consts import Flag

# 冲水纪律（2026-12-11 "屡教不改"教训）：launcher._open_admin_when_ready 会在启动时
# 自动弹开管理台标签页（auto_open=True，一次可能弹 2 扇），测试弹开的标签必须全部随手关。
# 旧收帘只认活动窗、每轮最多关 1 个，两轮积 2 扇没冲被抓包——2026-12-11 夜返工：
# 按精确标题 'PortFleet Admin Console' 逐扇验题后 Ctrl+W 循环全关（标题精确匹配，
# 绝不碰用户自己的标签，如 GitHub 页）；Ctrl+W 关不动（焦点抢不到）降级 WM_CLOSE 整窗
# （题头 startswith 验题，2026-12-12）；atexit 崩溃兜底；冲不掉明报 FLUSH_FAIL 不装死。
def flush_admin_tabs():
    try:
        import pyautogui as _pag, pygetwindow as _gw
        _pag.FAILSAFE = False
        for _ in range(8):
            _ws = [w for w in _gw.getAllWindows() if 'PortFleet Admin Console' in (w.title or '')]
            if not _ws:
                break
            _w = _ws[0]
            try:
                _w.activate()
            except Exception:
                try:
                    _w.minimize(); _w.restore()
                except Exception:
                    pass
            time.sleep(0.8)
            _aw = _gw.getActiveWindow()
            if not _aw or 'PortFleet Admin Console' not in (_aw.title or ''):
                break   # 焦点不对绝不盲关（防止误关别的标签）
            _pag.hotkey('ctrl', 'w')
            time.sleep(0.8)
        _left = [w.title for w in _gw.getAllWindows() if 'PortFleet Admin Console' in (w.title or '')]
        if _left:
            # 降级收帘（2026-12-12 FLUSH_FAIL 返工）：Ctrl+W 关不动（Edge 抢不到焦点就 break）
            # 就 WM_CLOSE 整窗——只关题头 startswith 管理台的窗（launcher 弹的管理台标签窗），
            # 逐窗验题后关，仍不碰用户自己的窗口；关完复检，冲不掉照样明报 FLUSH_FAIL。
            import win32gui as _wg, win32con as _wc
            def _cb(_h, _acc):
                if (_wg.GetWindowText(_h) or '').startswith('PortFleet Admin Console'):
                    _acc.append(_h)
                return True
            _hs = []
            _wg.EnumWindows(_cb, _hs)
            for _h in _hs:
                _wg.PostMessage(_h, _wc.WM_CLOSE, 0, 0)
            time.sleep(1.5)
            _left = [w.title for w in _gw.getAllWindows() if 'PortFleet Admin Console' in (w.title or '')]
        if _left:
            print('FLUSH_FAIL: admin tabs remain: %r' % _left)
        else:
            print('admin-tab flushed clean')
    except Exception as _e:
        print('admin-tab flush error:', _e)


import atexit
atexit.register(flush_admin_tabs)

verdicts = {}

def checksum(data):
    if len(data) % 2:
        data += b'\x00'
    s = sum(struct.unpack('!%dH' % (len(data) // 2), data))
    s = (s >> 16) + (s & 0xffff)
    s += s >> 16
    return (~s) & 0xffff

def build_tcp(src_ip, dst_ip, sport, dport, seq, ack, flags, payload=b''):
    src = socket.inet_aton(src_ip); dst = socket.inet_aton(dst_ip)
    offset = 5 << 4
    tcp = struct.pack('!HHIIBBHHH', sport, dport, seq, ack, offset, flags, 64240, 0, 0)
    total = len(tcp) + len(payload)
    pseudo = src + dst + struct.pack('!BBH', 0, 6, total)
    ck = checksum(pseudo + tcp + payload)
    tcp = struct.pack('!HHIIBBHHH', sport, dport, seq, ack, offset, flags, 64240, ck, 0)
    return tcp + payload

def build_ip(src_ip, dst_ip, payload):
    src = socket.inet_aton(src_ip); dst = socket.inet_aton(dst_ip)
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(payload), 0x4321, 0x4000, 64, 6, 0, src, dst)
    ck = checksum(ip)
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(payload), 0x4321, 0x4000, 64, 6, ck, src, dst)
    return ip + payload

def inject(handle, pkt_bytes):
    p = Packet(raw=bytearray(pkt_bytes), direction=Direction.INBOUND, interface=(9, 0),
               loopback=False, impostor=False)
    p.recalculate_checksums()
    handle.send(p)

def spoof_get(sport, extra_header, sniff_seconds=8):
    """伪造外部客户端三步握手 + GET，返回响应字节"""
    out = {'seq': None, 'resp': b''}

    def sniff_loop():
        w = WinDivert('outbound and tcp.DstPort == %d' % sport, flags=Flag.SNIFF)
        w.open()
        try:
            for _ in range(30):
                pkt = w.recv()
                tcp = pkt.tcp
                if not tcp:
                    continue
                if (tcp.control_bits & 0x12) == 0x12:
                    out['seq'] = tcp.seq_num
                if tcp.payload:
                    out['resp'] += bytes(tcp.payload)
                    if b'HTTP/1.' in out['resp']:
                        break
        except Exception as e:
            print('sniff:', type(e).__name__, e)
        w.close()

    threading.Thread(target=sniff_loop, daemon=True).start()
    time.sleep(1)
    inj = WinDivert('false')
    inj.open()
    seq_c = 2000 + sport
    inject(inj, build_ip(CLIENT, LAN, build_tcp(CLIENT, LAN, sport, LISTEN, seq_c, 0, 0x02)))
    time.sleep(3)
    if out['seq'] is not None:
        inject(inj, build_ip(CLIENT, LAN, build_tcp(CLIENT, LAN, sport, LISTEN, seq_c + 1, out['seq'] + 1, 0x10)))
        time.sleep(1)
        get = ('GET / HTTP/1.1\r\nHost: %s\r\n%sConnection: close\r\n\r\n' % (LAN, extra_header)).encode()
        inject(inj, build_ip(CLIENT, LAN, build_tcp(CLIENT, LAN, sport, LISTEN, seq_c + 1, out['seq'] + 1, 0x18, get)))
        time.sleep(sniff_seconds)
    inj.close()
    return out['resp']

# ---------- 1) GUI 安装 ----------
import pyautogui
pyautogui.FAILSAFE = False

def gui_install():
    proc = subprocess.Popen([DIST_EXE])
    w = None
    # 窗口白名单：资源管理器恰好叫 'PortFleet'（项目目录名）会撞标题，Edge 标题也含 PortFleet——
    # 只认安装器真窗（2026-12-12 install 哨兵假阳性教训：点到资源管理器，旧 config 让哨兵恒 True）
    _WIN_TITLES = ('PortFleet Installer', 'PortFleet Install', 'PortFleet Uninstall',
                   'PortFleet 安装', 'PortFleet 卸载')
    def _wins():
        return [x for x in pyautogui.getWindowsWithTitle('PortFleet') if x.title.strip() in _WIN_TITLES]
    # onefile 解压+起窗在慢机上常超 8s（2026-12-10 实测窗口 5-10s 才冒头，sleep(8) 踩线竞态连输两把），
    # 改为轮询等窗出现（上限 90s），等到了才点，杜绝"点击落在窗口出生前"的空点
    for _ in range(90):
        wins = _wins()
        if wins:
            w = wins[0]
            break
        time.sleep(1)
    if w is not None:
        x0, y0, w0, h0 = w.left, w.top, w.width, w.height
        print('GUI win at', x0, y0, w0, h0)
    else:
        print('GUI win locate fail, use fixed')
        x0, y0, w0, h0 = 104, 104, 376, 229
    def click_until_gone(fx, fy, tries=8):
        for _ in range(tries):
            wins = _wins()
            if not wins:
                return True
            w = wins[0]
            pyautogui.click(w.left + int(w.width * fx), w.top + int(w.height * fy))
            time.sleep(1.5)
        return not _wins()
    # 语言窗 OK=左钮（2026-12-12 双钮布局：OK/Cancel 并排，点 50% 宽落两钮空隙必空点）
    click_until_gone(0.35, 0.81)
    for _ in range(60):
        if os.path.exists(CONFIG_PATH):
            break
        time.sleep(1)
    time.sleep(3)
    click_until_gone(0.5, 0.89)
    try:
        proc.wait(timeout=30)
    except Exception:
        proc.kill()
    return os.path.exists(CONFIG_PATH)

print('--- PHASE 1: install ---')
# 考场自洁（装机前）：清残留安装+杀残留进程，否则 gui_install 的 config.json 哨兵被旧安装喂假阳性
# （2026-12-12 教训：install 哨兵从未真验过新包，25/25 全绿里 install 一项全是旧 config 假象）
import shutil as _sh, subprocess as _sp
_sp.run(['taskkill', '/f', '/im', 'gateway.exe'], capture_output=True)
_sp.run(['taskkill', '/f', '/im', 'PortFleet.exe'], capture_output=True)
time.sleep(2)
if os.path.exists(DST):
    _sh.rmtree(DST, ignore_errors=True)
ok_install = gui_install()
verdicts['install'] = ok_install
print('install:', ok_install)
# 考场自洁：装机后先清旧 access 日志（重跑/上轮 FAIL 留场时，旧包写下的行会混进同一
# access 日志文件，严格 all() 断言被旧数据拖死——2026-12-11 dual_ip_fields 假失败教训）
import glob as _g0
for _f0 in _g0.glob(os.path.join(DST, '**', 'access-*.log'), recursive=True):
    try:
        os.remove(_f0)
    except Exception:
        pass

if os.path.exists(os.path.join(DST, 'PortFleet.exe')):
    subprocess.run([os.path.join(DST, 'PortFleet.exe'), '--stop'], capture_output=True, timeout=60)
time.sleep(2)
env = dict(os.environ)
env['PF_DEBUG'] = '1'
env['PYTHONUNBUFFERED'] = '1'
env['PYTHONIOENCODING'] = 'utf-8'
launcher = subprocess.Popen([os.path.join(DST, 'PortFleet.exe'), '--autostart'], env=env)
print('launcher started pid', launcher.pid)

# ---------- 2) 原站 dummy（绑 0.0.0.0，记录被访问的本地 IP 与 Host） ----------
ORIGIN_LOG = {}

class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        ORIGIN_LOG['local'] = self.request.getsockname()[0]
        ORIGIN_LOG['host'] = self.headers.get('Host')
        print('ORIGIN-HIT local=%s host=%s path=%s' % (ORIGIN_LOG['local'], ORIGIN_LOG['host'], self.path))
        self.send_response(200); self.end_headers(); self.wfile.write(b'ORIGIN-OK')
    def log_message(self, *a):
        pass

origin = http.server.ThreadingHTTPServer(('0.0.0.0', LISTEN), H)
threading.Thread(target=origin.serve_forever, daemon=True).start()
print('dummy origin on 0.0.0.0:%d' % LISTEN)

# ---------- 3) 加规则（热加载） ----------
cfg = {'version': '1.0.0.0', 'admin_mode': 'local', 'admin_port': 28765, 'session_hours': 4,
       'admin_session_hours': 12, 'cookie_name': 'portfleet_token', 'auth_rotate_minutes': 30,
       'public_egress_ip': '198.51.100.250',
       'gateway_ports': [{'name': 't', 'listen': LISTEN, 'target': '', 'scheme': 'http'}]}
with open(CONFIG_PATH, 'w', encoding='utf-8') as f:
    json.dump(cfg, f, ensure_ascii=False)
print('rule written, wait hot pickup...')
time.sleep(14)

# ---- 自诊断探针：直连原站 loopback vs 局域网 IP（判定自访己 IP 流量是否被截获层吃掉） ----
for probe_url in ('http://127.0.0.1:%d/' % LISTEN, 'http://%s:%d/' % (LAN, LISTEN)):
    try:
        r = urllib.request.urlopen(probe_url, timeout=5)
        print('PROBE %s -> %s %s' % (probe_url, r.status, r.read()[:20]))
    except Exception as e:
        print('PROBE %s -> %s %s' % (probe_url, type(e).__name__, e))
ns = subprocess.run('netstat -ano | findstr /c:":%d "' % LISTEN, shell=True, capture_output=True, timeout=30)
print('netstat :%d ->\n%s' % (LISTEN, (ns.stdout or b'').decode('gbk', 'replace') or '(nothing)'))
ORIGIN_LOG.clear()   # 探针自身会写 ORIGIN_LOG，清掉避免污染后续断言

shadow = None
try:
    with open(os.path.join(SRC, 'shadow_map.json')) as f:
        sm = json.load(f)
    shadow = sm.get(str(LISTEN))
except Exception as e:
    print('shadow_map:', e)
print('shadow_map:', sm if shadow else 'MISSING')
verdicts['shadow_map'] = bool(shadow)

gw_listen = False
if shadow:
    ns = subprocess.run('netstat -ano | findstr /c:":%d"' % shadow, shell=True, capture_output=True, timeout=30)
    ns_out = (ns.stdout or b'').decode('gbk', 'replace')
    print('--- netstat :%d ---' % shadow)
    print(ns_out or '(nothing)')
    gw_listen = 'LISTENING' in ns_out
verdicts['gateway_listening'] = gw_listen

# ---------- 4) 未认证：应得认证跳转 302 ----------
print('--- PHASE 4: unauthed GET (expect auth 302) ---')
resp1 = spoof_get(SPOOF_PORT, '')
print('RESP1:', resp1[:120])
verdicts['auth_gate_302'] = b'HTTP/1.1 302' in resp1

# ---------- 5) 回程改写铁证（rd-dbg） ----------
time.sleep(2)
out_rewritten = False
for lname in ('launcher.log', 'redirector.log'):
    lp = os.path.join(DST, 'logs', lname)
    try:
        with open(lp, encoding='utf-8', errors='replace') as f:
            log = f.read()
        for line in log.splitlines():
            if '[rd-dbg]' in line:
                print('RD[%s]: %s' % (lname, line[:200]))
                if ' OUT ' in line and 'handled=True' in line:
                    out_rewritten = True
    except Exception as e:
        print('log read %s: %s' % (lname, e))
verdicts['out_rewritten'] = out_rewritten

# ---------- 6) 真登录拿 Cookie，再复放：回源必须走客户端访问的同一 IP ----------
print('--- PHASE 6: real login then authed GET (proxy hop) ---')
auth_port = 0
try:
    with open(os.path.join(SRC, 'auth_state.json')) as f:
        auth_port = json.load(f).get('port', 0)
except Exception as e:
    print('auth_state:', e)
print('auth port:', auth_port)

class NoRedir(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None

def do_login(user, pwd):
    data = urllib.parse.urlencode({'username': user, 'password': pwd, 'next': '/'}).encode()
    req = urllib.request.Request('http://127.0.0.1:%d/login' % auth_port, data=data)
    op = urllib.request.build_opener(NoRedir)
    try:
        op.open(req, timeout=8)
    except urllib.error.HTTPError as e:
        sc = e.headers.get('Set-Cookie', '')
        if sc:
            return sc.split(';')[0]
    except Exception as e:
        print('login err:', e)
    return ''

def do_change(old_pwd, new_pwd):
    data = urllib.parse.urlencode({'username': 'admin', 'old_password': old_pwd,
                                   'new_password': new_pwd}).encode()
    req = urllib.request.Request('http://127.0.0.1:%d/change' % auth_port, data=data)
    op = urllib.request.build_opener(NoRedir)
    try:
        op.open(req, timeout=8)
    except Exception:
        pass

# 2026-12-08 产品规则（确认语义）：仅默认管理员账号 admin 不能作为网站访问账号，其他管理员不受限。
# e2e 登录直接种用户 + 授权接管端口（不依赖管理 API 会话）。
def seed_user(name, pwd, port, is_adm=0):
    import hashlib, secrets as _sec, sqlite3
    salt = _sec.token_bytes(16)
    dk = hashlib.pbkdf2_hmac('sha256', pwd.encode(), salt, 60000)
    pw_hash = 'pbkdf2_sha256$60000$%s$%s' % (salt.hex(), dk.hex())
    c = sqlite3.connect(os.path.join(SRC, 'gateway.db'))
    try:
        # 清旧残留（gateway.db 保配置跨安装保留，撞 UNIQUE 会跳过授权致 denied）
        c.execute('DELETE FROM user_ports WHERE username=?', (name,))
        c.execute('DELETE FROM users WHERE username=?', (name,))
        c.execute('INSERT INTO users (username,password_hash,is_admin,must_change_password,created_at) VALUES (?,?,?,?,?)',
                  (name, pw_hash, is_adm, 0, int(time.time())))
        c.execute('INSERT INTO user_ports (username,port) VALUES (?,?)', (name, port))
        c.commit()
    except Exception as e:
        print('seed_user:', e)
    c.close()

seed_user('tester', 'tester-pass', LISTEN)
seed_user('admin1', 'admin1-pass', LISTEN, is_adm=1)
cookie = do_login('tester', 'tester-pass')
print('login cookie:', (cookie[:40] + '...') if cookie else 'NONE')
verdicts['login_ok'] = bool(cookie)

# 2026-12-14 认证热路径修债哨兵（②合并校验端点 /api/gw-auth-check）：token+端口一次往返
# 出双结果；fail-closed 语义必须与旧双端点逐项一致（授权口过 / 未授权口拒 / 假 token 拒）。
# 谁把合并端点改坏或语义漂移（比如未授权口放行），这里就红。
try:
    _tok = cookie.split('=', 1)[1] if '=' in cookie else ''

    def _auth_check(payload):
        _rq = urllib.request.Request('http://127.0.0.1:28765/api/gw-auth-check',
                                     data=json.dumps(payload).encode(),
                                     headers={'Content-Type': 'application/json'})
        return json.load(urllib.request.urlopen(_rq, timeout=8))

    _ac_ok = _auth_check({'token': _tok, 'port': LISTEN})          # 授权口：过
    _ac_no = _auth_check({'token': _tok, 'port': LISTEN + 7})      # 未授权口：fail-closed 拒
    _ac_bad = _auth_check({'token': 'bogus-token', 'port': LISTEN})  # 假 token：拒
    print('gw-auth-check ok/no/bad:', _ac_ok, _ac_no, _ac_bad)
    verdicts['gw_auth_check_merged'] = (_ac_ok.get('valid') and _ac_ok.get('authorized')
                                        and _ac_no.get('valid') and not _ac_no.get('authorized')
                                        and not _ac_bad.get('valid'))
except Exception as e:
    print('gw_auth_check_merged:', e)
    verdicts['gw_auth_check_merged'] = False
# 2026-12-08 语义断言：默认 admin 被拒；其他管理员可作访问账号；Users 列表含管理员
admin_rejected = not do_login('admin', 'admin')
admin1_cookie = do_login('admin1', 'admin1-pass')
print('policy: default-admin-rejected=%s admin1-login=%s' % (admin_rejected, bool(admin1_cookie)))
verdicts['admin_policy'] = admin_rejected and bool(admin1_cookie)
try:
    _r = urllib.request.Request('http://127.0.0.1:28765/api/admin/login',
                                data=json.dumps({'username': 'admin', 'password': 'admin'}).encode(),
                                headers={'Content-Type': 'application/json'})
    _ck = ''
    try:
        _resp = urllib.request.urlopen(_r, timeout=8)
        _ck = _resp.headers.get('Set-Cookie', '').split(';')[0]
    except urllib.error.HTTPError as _e:
        _ck = _e.headers.get('Set-Cookie', '').split(';')[0]
    _req2 = urllib.request.Request('http://127.0.0.1:28765/api/admin/state', headers={'Cookie': _ck})
    _st = json.load(urllib.request.urlopen(_req2, timeout=8))
    names = [u['username'] for u in _st['users']]
    print('state users:', names)
    verdicts['users_list_full'] = ('admin' in names and 'admin1' in names)
    # 2026-12-14 管理台监听模式哨兵：装机后 state 必带 admin_mode，默认 local（DeepSeek 窗口期堵口），
    # 且本机 127.0.0.1 打点全通=local 模式不锁死本机管理（本文件全部 API 打点即证）。
    verdicts['admin_mode_default_local'] = (_st.get('admin_mode') == 'local')
    print('admin_mode:', _st.get('admin_mode'))
except Exception as e:
    print('users_list_full:', e)
    verdicts['users_list_full'] = False

# 2026-12-13 路由代差哨兵（事故：Release 烤进旧 admin.py，update-install 404，前端永卡 Installing）：
# 新版路由组 = update-check 收 GET(200)、update-install/update-download 存在(GET 405 Allow: POST)。
# 只探路由存在性（GET），不 POST 触发真下载/换装。
try:
    import urllib.error as _ue

    def _route_probe(path):
        _rq = urllib.request.Request('http://127.0.0.1:28765' + path, headers={'Cookie': _ck})
        try:
            return urllib.request.urlopen(_rq, timeout=8).status
        except _ue.HTTPError as e:
            return e.code

    _rc_check = _route_probe('/api/admin/update-check')
    _rc_install = _route_probe('/api/admin/update-install')
    _rc_download = _route_probe('/api/admin/update-download')
    print('update routes: check=%s install=%s download=%s (expect 200/405/405)' %
          (_rc_check, _rc_install, _rc_download))
    verdicts['update_api_routes'] = (_rc_check == 200 and _rc_install == 405 and _rc_download == 405)
except Exception as e:
    print('update_api_routes:', e)
    verdicts['update_api_routes'] = False

# ACL 幽灵授权哨兵（2026-12-14 抓"下拉暂无普通用户也能保存成功"）：
# 授权对象必须是真实存在的普通用户——空名/占位文案/不存在用户一律 400 拒授（fail-closed）。
try:
    _acl_rej = 0
    for _gu in ('', '暂无普通用户', 'ghost-user'):
        _rq = urllib.request.Request('http://127.0.0.1:28765/api/admin/user-ports',
                                     data=json.dumps({'username': _gu, 'ports': [3456]}).encode(),
                                     headers={'Content-Type': 'application/json', 'Cookie': _ck})
        try:
            urllib.request.urlopen(_rq, timeout=8)
        except _ue.HTTPError as _e:
            if _e.code == 400:
                _acl_rej += 1
    print('acl ghost guard: rejected %d/3 (expect 3/3)' % _acl_rej)
    verdicts['acl_ghost_guard'] = (_acl_rej == 3)
except Exception as e:
    print('acl_ghost_guard:', e)
    verdicts['acl_ghost_guard'] = False

resp2 = spoof_get(SPOOF_PORT2, ('Cookie: %s\r\n' % cookie) if cookie else '', sniff_seconds=6)
print('RESP2:', resp2[:120])
verdicts['origin_reached'] = bool(ORIGIN_LOG)
verdicts['proxy_via_client_ip'] = ORIGIN_LOG.get('local') == LAN
verdicts['host_preserved'] = ORIGIN_LOG.get('host') == LAN
print('ORIGIN_LOG:', ORIGIN_LOG)

# https 端口哨兵（2026-12-11 病灶："协议选 https 就无法访问此网站"=管理台 add 不生成证书 ->
# 缺证书端口影子口死口。冻结形态真实用户路径实测：add -> 自动出证 -> WinDivert 截获 ->
# TLS 终结 -> 闸门 302（next=https://），SAN 必须含本机 IP 否则局域网访问撞证书名不匹配）
import socket as _sock
try:
    _r = urllib.request.Request('http://127.0.0.1:28765/api/admin/ports',
                                data=json.dumps({'action': 'add', 'name': 'h8', 'listen': 3443,
                                                 'target': '', 'scheme': 'https'}).encode(),
                                headers={'Content-Type': 'application/json', 'Cookie': _ck})
    _ok8 = json.load(urllib.request.urlopen(_r, timeout=10)).get('ok') is True
    _pem8 = os.path.join(DST, 'src', 'certs', '3443.pem')
    _cert8 = os.path.exists(_pem8) and os.path.exists(os.path.join(DST, 'src', 'certs', '3443.key'))
    import ssl as _ssl
    _ctx8 = _ssl.create_default_context()
    _ctx8.check_hostname = False
    _ctx8.verify_mode = _ssl.CERT_NONE
    _st8, _loc8 = 0, ''
    for _i8 in range(8):
        time.sleep(3)
        try:
            _s8 = _sock.create_connection((LAN, 3443), 6)
            _t8 = _ctx8.wrap_socket(_s8, server_hostname=LAN)
            _t8.sendall(b'GET / HTTP/1.0\r\nHost: ' + LAN.encode() + b':3443\r\n\r\n')
            _head8 = _t8.recv(400).decode('latin1')
            _t8.close()
            _parts8 = _head8.split()
            _st8 = int(_parts8[1]) if len(_parts8) > 1 else 0
            for _ln8 in _head8.split('\r\n'):
                if _ln8.lower().startswith('location:'):
                    _loc8 = _ln8.split(':', 1)[1].strip()
        except Exception:
            _st8, _loc8 = 0, ''
        if _st8 == 302:
            break
    _san8 = False
    try:
        from cryptography import x509
        _crt8 = x509.load_pem_x509_certificate(open(_pem8, 'rb').read())
        _v8 = _crt8.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        _san8 = LAN in {str(ip) for ip in _v8.get_values_for_type(x509.IPAddress)}
    except Exception:
        pass
    verdicts['https_port'] = _ok8 and _cert8 and _st8 == 302 and 'next=https%3A%2F%2F' in _loc8 and _san8
    print('https_port: add=%s cert=%s gate=%s loc=%s san_lan=%s' % (_ok8, _cert8, _st8, _loc8[:80], _san8))
except Exception as e:
    print('https_port:', e)
    verdicts['https_port'] = False

# rd-dbg 增量 + 网关日志全量（自诊断）
for lname in ('launcher.log', 'gateway.log'):
    lp = os.path.join(DST, 'logs', lname)
    try:
        with open(lp, encoding='utf-8', errors='replace') as f:
            for line in f.read().splitlines():
                if lname == 'launcher.log' and '[rd-dbg]' not in line:
                    continue
                print('LOG[%s]: %s' % (lname, line[:200]))
    except Exception as e:
        print('log read %s: %s' % (lname, e))

# 真实客户端 IP 口径双哨兵（2026-12-11 ："访客日志要客户端 IP，不要服务器 IP"）：
# ① 回环 + XFF（本机前置代理场景）→ client_ip 记 XFF 首跳访客 IP；② 外部直连伪造 XFF 不采纳（防冒充）
try:
    import http.client as _hc
    _c = _hc.HTTPConnection('127.0.0.1', LISTEN, timeout=10)
    _c.request('GET', '/', headers={'Host': LAN, 'X-Forwarded-For': '203.0.113.9'})
    _c.getresponse().read()
    _c.close()
except Exception as _e:
    print('xff probe:', _e)
resp3 = spoof_get(SPOOF_PORT3, 'X-Forwarded-For: 8.8.8.8\r\n', sniff_seconds=8)
print('RESP3 (external spoofed xff):', resp3[:100])

# ---------- 10) 全局防火墙（黑名单/白名单，网络层真拦截）----------
# 伪造外部客户端哨兵专用新四元组（不复用旧 sport=ISN 陷阱：对端栈当旧连接重传丢弃，RESP 空）
SPOOF_PORT4, SPOOF_PORT5, SPOOF_PORT6 = 55558, 55559, 55560


def fw_write(mode, ips):
    # 每次重读 config 再写：管理台/自愈可能已热更过端口配置，不能拿旧快照整个盖掉
    c = json.load(open(CONFIG_PATH, encoding='utf-8'))
    fw = {'mode': mode, 'blacklist': [], 'whitelist': []}
    if mode in ('blacklist', 'whitelist'):
        fw[mode] = list(ips)   # 黑白两份名单各管各的（2026-12-11 迁形）
    c['firewall'] = fw
    with open(CONFIG_PATH, 'w', encoding='utf-8') as f:
        json.dump(c, f, ensure_ascii=False)


print('--- PHASE 10: firewall enforcement ---')
fw_write('blacklist', [CLIENT])
time.sleep(10)   # redirector 5s 配置轮询热更
resp4 = spoof_get(SPOOF_PORT4, '')
print('RESP4 (blacklisted external):', resp4[:80])
_fb_local = True
try:
    urllib.request.urlopen('http://127.0.0.1:%d/' % LISTEN, timeout=5).read(16)
except urllib.error.HTTPError:
    pass   # 认证跳转/4xx = 防火墙放行（网关层行为）
except Exception as _e:
    _fb_local = False
    print('blacklist local control:', _e)
verdicts['firewall_blacklist_deny'] = (resp4 == b'') and _fb_local

fw_write('whitelist', ['203.0.113.9'])
time.sleep(10)
resp5 = spoof_get(SPOOF_PORT5, '')
print('RESP5 (external not in whitelist):', resp5[:80])
verdicts['firewall_whitelist_deny'] = resp5 == b''

fw_write('whitelist', ['203.0.113.9', CLIENT])
time.sleep(10)
resp6 = spoof_get(SPOOF_PORT6, '')
print('RESP6 (external in whitelist):', resp6[:100])
verdicts['firewall_whitelist_allow'] = b'HTTP/1.1 302' in resp6

fw_write('off', [])

# 访问日志同址哨兵（2026-12-11 装机教训：access 日志曾劈成 logs/ 与 src/logs/ 两个文件，
# 用户访问行藏在 src 里，看日志的人一条访问都看不到 = "不能正常运作"）
import glob as _glob
_acc_files = set()
_acc_rows = _adm_rows = 0
_acc_ips = set()
_ip_pairs = []
_dual_rows = []
for _f in _glob.glob(os.path.join(DST, '**', 'access-*.log'), recursive=True):
    for _ln in open(_f, encoding='utf-8', errors='replace').read().splitlines():
        if not _ln.startswith('{'):
            continue
        try:
            _o = json.loads(_ln)
        except Exception:
            continue
        if _o.get('event') in ('access', 'ws', 'login', 'admin'):
            _acc_files.add(_f)
            if _o.get('event') == 'admin':
                _adm_rows += 1
            else:
                _acc_rows += 1
                _acc_ips.add(_o.get('client_ip') or '')
                _ip_pairs.append((_o.get('client_ip') or '', str(_o.get('xff') or '')))
        _dual_rows.append(_o)
verdicts['access_log_rows'] = _acc_rows >= 1 and _adm_rows >= 1
verdicts['access_log_one_file'] = len(_acc_files) == 1
# ts=时区符号+时间（2026-12-12 定格式：UTC+8 2026-12-12 00:15:42），Python/JS 双写入口同款；防回潮锚
_ts_ok = len(_dual_rows) >= 1
for _o in _dual_rows:
    _t = str(_o.get('ts') or '')
    _part = _t.split(' ', 1)
    if not (_t.startswith('UTC') and len(_t) > 4 and _t[3] in '+-'
            and len(_part) == 2 and len(_part[1]) == 19):
        _ts_ok = False
verdicts['access_ts_local_format'] = _ts_ok
# ts 必须是首键（2026-12-12 ：时间放日志记录最前面）；冻结态实测双写入口；防回潮锚
verdicts['access_ts_first'] = len(_dual_rows) >= 1 and all(list(_o.keys())[0] == 'ts' for _o in _dual_rows)
# 外部客户端 IP 必须如实落日志（2026-12-11 报"不能正确捕获用户 ip"：此前考场只数行数
# 没验过外部 IP 口径；spoof 的 192.0.2.55=伪造外部客户端，其行 client_ip 必须就是它）
verdicts['access_client_ip_external'] = '192.0.2.55' in _acc_ips
# 真实客户端 IP 口径（2026-12-11 ："访客日志要客户端 IP"）：① 回环+XFF→记 XFF 首跳访客 IP；
# ② 外部直连伪造 XFF 不采纳（防冒充），client_ip 仍是 socket 对端
verdicts['xff_promoted_local_proxy'] = any(c == '203.0.113.9' and x.startswith('203.0.113.9') for c, x in _ip_pairs)
verdicts['xff_spoof_rejected_external'] = (any(c == '192.0.2.55' and x.startswith('8.8.8.8') for c, x in _ip_pairs)
                                          and not any(c == '8.8.8.8' for c, x in _ip_pairs))
# 双 IP 列（2026-12-11 "记录访客的内网ip和公网ip，两个同时存在"）：公网来源=public_ip 来源+lan_ip 空；
# 内网来源=lan_ip 来源+public_ip 出口公网（config.public_egress_ip，同 NAT 共享）
_dual_pub = [o for o in _dual_rows if o.get('client_ip') == '192.0.2.55']
_dual_priv = [o for o in _dual_rows if o.get('client_ip') == '127.0.0.1']
verdicts['dual_ip_fields'] = (
    bool(_dual_pub) and all(o.get('public_ip') == '192.0.2.55' and o.get('lan_ip') == '' for o in _dual_pub)
    and bool(_dual_priv)
    and all(o.get('lan_ip') == '127.0.0.1' and o.get('public_ip') == '198.51.100.250' for o in _dual_priv))
print('dual-IP rows: pub=%d priv=%d' % (len(_dual_pub), len(_dual_priv)))
# 防火墙拦截行（event:firewall）：与访问行同文件同格式（冻结形态防劈文件 + 紧凑/ts 收尾回归哨兵；
# 紧凑格式的字面匹配故意带引号无空格——谁把格式改回带空格，这里就红）
_fw_rows = [o for o in _dual_rows if o.get('event') == 'firewall']
_fw_files = set()
for _f in _glob.glob(os.path.join(DST, '**', 'access-*.log'), recursive=True):
    if any('"event":"firewall"' in _ln for _ln in open(_f, encoding='utf-8', errors='replace').read().splitlines()):
        _fw_files.add(_f)
verdicts['firewall_log'] = (any(o.get('ip') == '192.0.2.55' and o.get('action') == 'deny'
                                and o.get('mode') in ('blacklist', 'whitelist') for o in _fw_rows)
                            and bool(_fw_rows) and all(list(o.keys())[0] == 'ts' for o in _fw_rows)
                            and bool(_fw_files) and _fw_files.issubset(_acc_files))
print('firewall rows: %d files: %s' % (len(_fw_rows), sorted(_fw_files)))
print('access-log rows(access/admin): %d/%d files: %s' % (_acc_rows, _adm_rows, sorted(_acc_files)))
print('access-log client_ips: %s (external 192.0.2.55 captured: %s)' % (sorted(_acc_ips), '192.0.2.55' in _acc_ips))
# UI 更名哨兵（2026-12-11 ：内网模式→本地模式）：装机页面必须带新名、绝无旧名
import io
_ui = ''
for _p in (os.path.join(DST, 'src', 'pages', 'admin.html'), os.path.join(DST, 'pages', 'admin.html')):
    if os.path.exists(_p):
        _ui = open(_p, encoding='utf-8', errors='replace').read()
        break
verdicts['ui_mode_rename'] = ('本地模式' in _ui) and ('内网模式' not in _ui) and ('Local mode' in _ui) and ('Intranet' not in _ui)
print('ui_mode_rename: %s (admin.html found: %s)' % (verdicts['ui_mode_rename'], bool(_ui)))

# 收帘：见文件头 flush_admin_tabs（精确标题循环全关 + atexit 崩溃兜底 + FLUSH_FAIL 明报）
flush_admin_tabs()

print('VERDICTS:', json.dumps(verdicts))

all_ok = all(verdicts.values())
print('FULL-STACK v3:', 'PASS' if all_ok else 'FAIL', verdicts)
if all_ok:
    # 冲水
    print('--- CLEANUP ---')
    try:
        subprocess.run([os.path.join(DST, 'PortFleet.exe'), '--uninstall', '--quiet'], timeout=120)
        print('uninstall done')
    except Exception as e:
        print('uninstall:', e)
    try:
        launcher.terminate()
    except Exception:
        pass
    subprocess.run('sc stop WinDivert', shell=True, capture_output=True, timeout=30)
    subprocess.run('sc delete WinDivert', shell=True, capture_output=True, timeout=30)
    ps = ('Add-Type -AssemblyName Microsoft.VisualBasic; '
          '[Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory("%s", "OnlyErrorDialogs", "SendToRecycleBin")' % DST)
    subprocess.run(['powershell', '-NoProfile', '-Command', ps], capture_output=True, timeout=120)
    print('DIR exists after cleanup:', os.path.exists(DST))
else:
    print('FAIL -> 现场保留 C:\\PortFleet 供诊断（不冲水）')
origin.shutdown()
sys.exit(0 if all_ok else 1)

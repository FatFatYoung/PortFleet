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
LAN = '172.16.107.93'
CLIENT = '192.0.2.55'
SPOOF_PORT = 55555
SPOOF_PORT2 = 55556
LISTEN = 3456

from pydivert import WinDivert, Packet, Direction
from pydivert.consts import Flag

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
    time.sleep(8)
    try:
        w = pyautogui.getWindowsWithTitle('PortFleet')[0]
        x0, y0, w0, h0 = w.left, w.top, w.width, w.height
        print('GUI win at', x0, y0, w0, h0)
    except Exception as e:
        print('GUI win locate fail, use fixed:', e)
        x0, y0, w0, h0 = 104, 104, 376, 229
    def click_until_gone(fy, tries=8):
        for _ in range(tries):
            wins = pyautogui.getWindowsWithTitle('PortFleet')
            if not wins:
                return True
            w = wins[0]
            pyautogui.click(w.left + int(w.width * 0.5), w.top + int(w.height * fy))
            time.sleep(1.5)
        return not pyautogui.getWindowsWithTitle('PortFleet')
    click_until_gone(0.80)
    for _ in range(60):
        if os.path.exists(CONFIG_PATH):
            break
        time.sleep(1)
    time.sleep(3)
    click_until_gone(0.89)
    try:
        proc.wait(timeout=30)
    except Exception:
        proc.kill()
    return os.path.exists(CONFIG_PATH)

print('--- PHASE 1: install ---')
ok_install = gui_install()
verdicts['install'] = ok_install
print('install:', ok_install)

subprocess.run([os.path.join(DST, 'PortFleet.exe'), '--stop'], capture_output=True, timeout=60)
time.sleep(2)
env = dict(os.environ)
env['PF_DEBUG'] = '1'
env['PYTHONUNBUFFERED'] = '1'
env['PYTHONIOENCODING'] = 'utf-8'
launcher = subprocess.Popen([os.path.join(DST, 'PortFleet.exe')], env=env)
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
cfg = {'version': '1.0.0.0', 'admin_host': '0.0.0.0', 'admin_port': 28765, 'session_hours': 4,
       'admin_session_hours': 12, 'cookie_name': 'portfleet_token', 'auth_rotate_minutes': 30,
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

# 2026-12-08 产品规则（杨总确认语义）：仅默认管理员账号 admin 不能作为网站访问账号，其他管理员不受限。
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
# 2026-12-08 杨总语义断言：默认 admin 被拒；其他管理员可作访问账号；Users 列表含管理员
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
    names = [u['username'] for u in json.load(urllib.request.urlopen(_req2, timeout=8))['users']]
    print('state users:', names)
    verdicts['users_list_full'] = ('admin' in names and 'admin1' in names)
except Exception as e:
    print('users_list_full:', e)
    verdicts['users_list_full'] = False

resp2 = spoof_get(SPOOF_PORT2, ('Cookie: %s\r\n' % cookie) if cookie else '', sniff_seconds=6)
print('RESP2:', resp2[:120])
verdicts['origin_reached'] = bool(ORIGIN_LOG)
verdicts['proxy_via_client_ip'] = ORIGIN_LOG.get('local') == LAN
verdicts['host_preserved'] = ORIGIN_LOG.get('host') == LAN
print('ORIGIN_LOG:', ORIGIN_LOG)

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

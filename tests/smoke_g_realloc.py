# -*- coding: utf-8 -*-
"""影子口死口自愈冒烟（2026-12-10 修复验证）

Phase 0 过期请求守卫：换口请求里的 shadow 不是当前映射 -> 不换口，文件仍被清。
Phase 1 死口自愈全链路：残留进程占住影子口 -> gateway EADDRINUSE 下放换口请求 ->
         截获层 process_realloc_requests 立即重摇（新口须落在 40000-46999）->
         gateway 经 fs.watch 换口重听 -> 新口可建 TCP。
Phase 2 瞬时占用自愈：占口在截获层重摇前释放 -> gateway 3s 节流重试绑回原口，
         换口请求自动撤销，映射不动（不无谓换口）。

无需 WinDivert/安装：直接跑 gateway.js（bun 源码模式）+ 直调截获层函数。
"""
import atexit, json, os, shutil, socket, subprocess, sys, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, 'src')
TMP = os.path.join(ROOT, 'tests', '_tmp_realloc')
BUN = r'C:\Users\Administrator\.bun\bin\bun.exe'
sys.path.insert(0, SRC)
import redirector

LISTEN_A, ZOMBIE_A = 45678, 45987
LISTEN_B, ZOMBIE_B = 45679, 45988
verdicts = {}
procs, socks = [], []


def trash(path):
    if not os.path.exists(path):
        return
    ps = ('Add-Type -AssemblyName Microsoft.VisualBasic; '
          'if (Test-Path -LiteralPath \'%s\') { '
          '[Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory('
          ' \'%s\',\'OnlyErrorDialogs\',\'SendToRecycleBin\') }' % (path, path))
    if os.path.isfile(path):
        ps = ps.replace('DeleteDirectory', 'DeleteFile')
    subprocess.run(['powershell', '-NoProfile', '-Command', ps], capture_output=True, timeout=300)


def cleanup():
    for p in procs:
        try:
            p.kill()
            p.wait(timeout=10)
        except Exception:
            pass
    for s in socks:
        try:
            s.close()
        except Exception:
            pass
    try:
        trash(TMP)
    except Exception as e:
        # atexit 阶段起不了线程（PowerShell 子进程）——必须明报不装死，手动补冲
        print('FLUSH_FAIL (run trash manually):', e)
atexit.register(cleanup)


def write(path, obj):
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(obj, f)


def read(path):
    with open(path, 'r', encoding='utf-8') as f:
        return json.load(f)


def zombie(port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(('0.0.0.0', port))
    s.listen(5)
    socks.append(s)
    return s


def start_gateway(tag):
    log = open(os.path.join(TMP, 'gw_%s.log' % tag), 'wb')
    p = subprocess.Popen([BUN, os.path.join(TMP, 'gateway.js')], cwd=TMP,
                         stdout=log, stderr=subprocess.STDOUT)
    procs.append(p)
    return p


def wait_for(fn, timeout, desc):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            if fn():
                return True
        except Exception:
            pass
        time.sleep(0.5)
    print('TIMEOUT waiting:', desc)
    return False


def tcp_ok(port):
    c = socket.create_connection(('127.0.0.1', port), timeout=2)
    c.close()
    return True


# ---------- 准备 ----------
if os.path.exists(TMP):
    trash(TMP)
os.makedirs(TMP)
shutil.copy2(os.path.join(SRC, 'gateway.js'), os.path.join(TMP, 'gateway.js'))

# 截获层函数都走模块级路径变量 -> 拨到 TMP，互不污染 src/
redirector.SHADOW_MAP_PATH = os.path.join(TMP, 'shadow_map.json')
redirector.REALLOC_PATH = os.path.join(TMP, 'shadow_realloc_request.json')
redirector.CONFIG_PATH = os.path.join(TMP, 'config.json')

SMP = os.path.join(TMP, 'shadow_map.json')
RQP = os.path.join(TMP, 'shadow_realloc_request.json')
CFGP = os.path.join(TMP, 'config.json')


# ---------- Phase 0：过期请求守卫 ----------
write(SMP, {str(LISTEN_A): ZOMBIE_A})
redirector._shadow_map = {str(LISTEN_A): ZOMBIE_A}
redirector._saved_shadow = {str(LISTEN_A): ZOMBIE_A}
write(RQP, {str(LISTEN_A): {'shadow': 99999, 'ts': int(time.time() * 1000)}})   # shadow 不是当前映射
redirector.process_realloc_requests()
verdicts['p0_stale_no_roll'] = (redirector._shadow_map[str(LISTEN_A)] == ZOMBIE_A)
verdicts['p0_request_cleared'] = (not os.path.exists(RQP))
print('phase0:', verdicts['p0_stale_no_roll'], verdicts['p0_request_cleared'])


# ---------- Phase 1：死口自愈全链路 ----------
zombie(ZOMBIE_A)   # 残留进程占住影子口
write(CFGP, {'version': '1.0.0.0', 'admin_host': '0.0.0.0', 'admin_port': 28765,
             'cookie_name': 'portfleet_token', 'gateway_ports':
             [{'name': '', 'listen': LISTEN_A, 'target': '', 'scheme': 'http'}]})
write(SMP, {str(LISTEN_A): ZOMBIE_A})
start_gateway('p1')

verdicts['p1_request_filed'] = wait_for(
    lambda: os.path.exists(RQP) and str(LISTEN_A) in read(RQP)
    and read(RQP)[str(LISTEN_A)].get('shadow') == ZOMBIE_A,
    20, 'gateway realloc request for %d' % LISTEN_A)
print('p1 request filed:', verdicts['p1_request_filed'])

# 截获层消费换口请求 -> 立即重摇
redirector._shadow_map = {str(LISTEN_A): ZOMBIE_A}
redirector._saved_shadow = {str(LISTEN_A): ZOMBIE_A}
redirector.process_realloc_requests()
new_shadow = redirector._shadow_map.get(str(LISTEN_A))
verdicts['p1_rolled'] = bool(new_shadow) and new_shadow != ZOMBIE_A
verdicts['p1_band'] = bool(new_shadow) and 40000 <= new_shadow <= 46999
print('p1 rolled ->', new_shadow, 'band ok:', verdicts['p1_band'])

# gateway 经 fs.watch 换口重听
verdicts['p1_rebound'] = wait_for(lambda: tcp_ok(new_shadow), 20, 'gateway bind new shadow %s' % new_shadow)
print('p1 rebound:', verdicts['p1_rebound'])

# 绑定成功后 gateway 应撤销换口请求
verdicts['p1_request_cleared'] = wait_for(
    lambda: (not os.path.exists(RQP)) or (str(LISTEN_A) not in read(RQP)),
    10, 'gateway clears realloc request')
print('p1 request cleared:', verdicts['p1_request_cleared'])


# ---------- Phase 2：瞬时占用自愈（不无谓换口） ----------
for p in list(procs):
    try:
        p.kill(); p.wait(timeout=10)
    except Exception:
        pass
procs.clear()
time.sleep(1)

zombie(ZOMBIE_B)   # 占住 -> gateway 下放请求
write(CFGP, {'version': '1.0.0.0', 'admin_host': '0.0.0.0', 'admin_port': 28765,
             'cookie_name': 'portfleet_token', 'gateway_ports':
             [{'name': '', 'listen': LISTEN_B, 'target': '', 'scheme': 'http'}]})
write(SMP, {str(LISTEN_B): ZOMBIE_B})
if os.path.exists(RQP):
    os.remove(RQP)
start_gateway('p2')

verdicts['p2_request_filed'] = wait_for(
    lambda: os.path.exists(RQP) and str(LISTEN_B) in read(RQP), 20, 'p2 request')
print('p2 request filed:', verdicts['p2_request_filed'])

socks.pop().close()   # 释放占口（瞬时占用消失）
verdicts['p2_self_heal'] = wait_for(lambda: tcp_ok(ZOMBIE_B), 20, 'gateway retry binds same shadow %d' % ZOMBIE_B)
print('p2 self-heal (same shadow):', verdicts['p2_self_heal'])

verdicts['p2_no_roll'] = (read(SMP).get(str(LISTEN_B)) == ZOMBIE_B)   # 映射不该动
verdicts['p2_request_cleared'] = wait_for(
    lambda: (not os.path.exists(RQP)) or (str(LISTEN_B) not in read(RQP)),
    10, 'p2 request cleared')
print('p2 no roll:', verdicts['p2_no_roll'], 'request cleared:', verdicts['p2_request_cleared'])


print('VERDICTS:', json.dumps(verdicts))
ok = all(verdicts.values())
print('SMOKE G REALLOC:', 'PASS' if ok else 'FAIL')
cleanup()   # 显式收尾（atexit 阶段起不了线程，trash 必须在主流程里跑）
sys.exit(0 if ok else 1)

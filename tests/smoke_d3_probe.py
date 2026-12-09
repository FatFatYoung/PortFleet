# -*- coding: utf-8 -*-
"""redirector 单体诊断：跑 redirector 捕获输出 + 发一个连接看是否改写"""
import subprocess, sys, time, os, socket, json, threading

BASE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(BASE, 'src')
CONFIG_PATH = os.path.join(SRC, 'config.json')

cfg = {'version': '1.0.0.0', 'admin_host': '0.0.0.0', 'admin_port': 28765, 'session_hours': 4,
       'admin_session_hours': 12, 'cookie_name': 'portfleet_token', 'auth_rotate_minutes': 30,
       'gateway_ports': [{'name': 't', 'listen': 3000, 'target': 'http://127.0.0.1:3001', 'scheme': 'http'}]}
with open(CONFIG_PATH, 'w', encoding='utf-8') as f:
    json.dump(cfg, f, ensure_ascii=False)

env = dict(os.environ)
env['PF_TEST_NOLOOPBACK'] = '1'
env['PF_DEBUG'] = '1'
env['PYTHONIOENCODING'] = 'utf-8'

# 影子端口 dummy listener（模拟 gateway 在接）
dummy = socket.socket()
dummy.bind(('127.0.0.1', 0))
DUMMY = dummy.getsockname()[1]
dummy.listen(5)
print('dummy listener on 127.0.0.1:%d' % DUMMY)

def accept_loop():
    dummy.settimeout(12)
    try:
        c, a = dummy.accept()
        print('DUMMY ACCEPTED conn from', a)
        c.close()
    except Exception as e:
        print('dummy accept:', type(e).__name__, e)
threading.Thread(target=accept_loop, daemon=True).start()

p = subprocess.Popen([sys.executable, '-u', os.path.join(SRC, 'redirector.py')], cwd=SRC, env=env,
                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
time.sleep(4)

# 手工把 shadow_map 换成 dummy 端口
smp = os.path.join(SRC, 'shadow_map.json')
with open(smp) as f:
    sm = json.load(f)
sm['3000'] = DUMMY
with open(smp, 'w') as f:
    json.dump(sm, f)
time.sleep(6)   # 等 redirector 5s 轮询重建规则

print('--- 发起连接 127.0.0.1:3000（应被截到 %d）---' % DUMMY)
s = socket.socket()
s.settimeout(8)
try:
    s.connect(('127.0.0.1', 3000))
    print('CONNECTED! local=%s' % str(s.getsockname()))
    s.close()
except Exception as e:
    print('connect fail:', type(e).__name__, e)

time.sleep(2)
p.terminate()
out = p.communicate(timeout=10)[0].decode('utf-8', 'replace')
print('--- redirector 输出 ---')
print(out)
dummy.close()

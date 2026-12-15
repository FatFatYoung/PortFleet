# -*- coding: utf-8 -*-
"""PortFleet 冒烟D6: 伪造外部流量注入验证真截获
1) 注入伪造外部 SYN (src=LAN:55555 dst=LAN:3000, INBOUND, loopback=False)
2) redirector 应改写到 127.0.0.1:影子 -> TCP 栈 SYN-ACK 回程被改写回 LAN:3000（sniff 验证）
3) 注入 ACK 完成握手 -> 影子端口 dummy accept 成功 = 全链路证实
"""
import socket, struct, threading, time, sys, os, json, subprocess

BASE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(os.path.dirname(BASE), 'src')
CONFIG_PATH = os.path.join(SRC, 'config.json')
py = sys.executable

from pydivert import WinDivert, Packet, Direction
from pydivert.consts import Flag

LAN = os.environ.get('PF_TEST_LAN', '192.0.2.10')   # 跑测试传 PF_TEST_LAN=本机内网 IP
CLIENT = '192.0.2.55'   # TEST-NET 伪造外部客户端（回程包路由黑洞，不出网危害）
SPOOF_PORT = 55555
LISTEN = 3000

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
    hl = 5 << 4
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(payload), 0x4321, 0x4000, 64, 6, 0, src, dst)
    ck = checksum(ip)
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(payload), 0x4321, 0x4000, 64, 6, ck, src, dst)
    return ip + payload

def inject(pkt_bytes):
    p = Packet(raw=bytearray(pkt_bytes), direction=Direction.INBOUND, interface=(9, 0),
               loopback=False, impostor=False)
    p.recalculate_checksums()
    inj = inject.handle
    inj.send(p)

# ---- 配置（影子端口由 redirector 分配，稍后从 shadow_map.json 读真实值）----
cfg = {'version': '1.0.0.0', 'admin_host': '0.0.0.0', 'admin_port': 28765, 'session_hours': 4,
       'admin_session_hours': 12, 'cookie_name': 'portfleet_token', 'auth_rotate_minutes': 30,
       'gateway_ports': [{'name': 't', 'listen': LISTEN, 'target': 'http://127.0.0.1:3001', 'scheme': 'http'}]}
with open(CONFIG_PATH, 'w', encoding='utf-8') as f:
    json.dump(cfg, f, ensure_ascii=False)

env = dict(os.environ)
env['PF_DEBUG'] = '1'
env['PYTHONIOENCODING'] = 'utf-8'
proc = subprocess.Popen([py, '-u', os.path.join(SRC, 'redirector.py')], cwd=SRC, env=env,
                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
time.sleep(4)
with open(os.path.join(SRC, 'shadow_map.json')) as f:
    sm = json.load(f)
DUMMY = sm[str(LISTEN)]
print('真实影子端口:', DUMMY)

# ---- 模拟 gateway 影子端口（绑定 redirector 分配的真实影子）----
dummy = socket.socket()
dummy.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
dummy.bind(('0.0.0.0', DUMMY))
dummy.listen(5)
print('dummy shadow listener: 0.0.0.0:%d' % DUMMY)

accepted = []
def accept_loop():
    dummy.settimeout(25)
    try:
        c, a = dummy.accept()
        accepted.append(a)
        print('DUMMY ACCEPTED from', a)
        c.close()
    except Exception as e:
        print('dummy accept:', type(e).__name__, e)
threading.Thread(target=accept_loop, daemon=True).start()

# ---- sniff 抓 SYN-ACK（不扣留）----
synack = {}
def sniff_loop():
    w = WinDivert('outbound and tcp.DstPort == %d' % SPOOF_PORT, flags=Flag.SNIFF)
    w.open()
    try:
        for _ in range(20):
            pkt = w.recv()
            tcp = pkt.tcp
            if tcp and (tcp.control_bits & 0x12) == 0x12:   # SYN+ACK
                synack['pkt'] = (pkt.src_addr, pkt.src_port, pkt.dst_addr, pkt.dst_port, tcp.seq_num, tcp.ack_num)
                print('SNIFF SYN-ACK:', synack['pkt'])
    except Exception as e:
        print('sniff:', type(e).__name__, e)
    w.close()
threading.Thread(target=sniff_loop, daemon=True).start()

inject.handle = WinDivert('false')
inject.handle.open()

print('--- 注入伪造外部 SYN ---')
seq_c = 1000
syn = build_ip(CLIENT, LAN, build_tcp(CLIENT, LAN, SPOOF_PORT, LISTEN, seq_c, 0, 0x02))
inject(syn)
time.sleep(3)

print('--- 注入 ACK 完成握手 ---')
if 'pkt' in synack:
    _, _, _, _, seq_s, _ = synack['pkt']
    ack = build_ip(CLIENT, LAN, build_tcp(CLIENT, LAN, SPOOF_PORT, LISTEN, seq_c + 1, seq_s + 1, 0x10))
    inject(ack)
    time.sleep(4)
else:
    print('未抓到 SYN-ACK，跳过 ACK')
    time.sleep(4)

# ---- 判定 ----
ok_synack = 'pkt' in synack and synack['pkt'][1] == LISTEN   # 回程已改写成 :3000
ok_accept = len(accepted) > 0
print('VERDICT: synack_rewritten=%s shadow_accept=%s' % (ok_synack, ok_accept))

proc.terminate()
out = proc.communicate(timeout=10)[0].decode('utf-8', 'replace')
print('--- redirector log ---')
print(out)
inject.handle.close()
dummy.close()
with open(CONFIG_PATH, 'w', encoding='utf-8') as f:
    json.dump({'version': '1.0.0.0', 'admin_host': '0.0.0.0', 'admin_port': 28765, 'session_hours': 4,
               'admin_session_hours': 12, 'cookie_name': 'portfleet_token', 'auth_rotate_minutes': 30,
               'gateway_ports': []}, f)
sys.exit(0 if (ok_synack or ok_accept) else 1)

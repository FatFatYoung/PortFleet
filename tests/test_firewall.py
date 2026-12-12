# -*- coding: utf-8 -*-
"""全局防火墙（黑名单/白名单）单元测试：
1. firewall_decision 三模式语义（off/黑名单命中拒/白名单未命中拒；单 IP/网段/IPv6/解析失败）
2. handle() 集成：防火墙先于来源策略（deny 压过 takeover/bypass），放行后照旧走策略
3. load_policy 防火墙解析 + 热更（两次 load_policy 立即切换，坏值兜底，缺键=off 零迁移）
4. admin.normalize_firewall 校验（默认 off/取值域/格式拒/裸 IP/去重/坏类型）
5. 拦截日志行：event:firewall 紧凑 JSONL、ts 收尾、60s 去重、双 IP 口径（lan/public 与网关同款）
直接运行：python tests/test_firewall.py
"""
import os, sys, json, time, shutil, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(os.path.dirname(HERE), 'src')
sys.path.insert(0, SRC)
sys.stdout.reconfigure(encoding='utf-8', errors='replace')

import redirector as r
import admin as a
import accesslog

FAILED = []


def check(name, cond, detail=''):
    if cond:
        print('PASS %s' % name)
    else:
        print('FAIL %s %s' % (name, detail))
        FAILED.append(name)


class FakePkt:
    def __init__(self, src_addr, dst_addr, src_port, dst_port, tcp=True):
        self.tcp = tcp
        self.src_addr = src_addr
        self.dst_addr = dst_addr
        self.src_port = src_port
        self.dst_port = dst_port

    def recalculate_checksums(self):
        pass


def reset(scope=None, firewall=None):
    """走真实 load_policy 归一化路径灌配置（顺带验证防火墙解析）；firewall=None = 不带该键（旧配置）"""
    sc = {'local': 'takeover', 'lan': 'takeover', 'wan': 'takeover'}
    sc.update(scope or {})
    cfg = {'gateway_ports': [{'listen': 8080, 'auth': 'required', 'scope': sc, 'extra': {}}]}
    if firewall is not None:
        cfg['firewall'] = firewall
    r.load_policy(cfg)
    r._shadow_map = {'8080': 45678}
    r._shadow_vals = {45678}
    r._conn_map.clear()
    r._class_cache.clear()
    r._fw_logged.clear()


# ---------- 1. firewall_decision 三模式语义 ----------
nets = r._parse_nets(['192.0.2.55', '203.0.113.0/24'], 'firewall')
check('fw off always allow', r.firewall_decision('off', [], '8.8.8.8') == (True, False))
check('fw blacklist hit -> deny', r.firewall_decision('blacklist', nets, '192.0.2.55') == (False, True))
check('fw blacklist cidr hit -> deny', r.firewall_decision('blacklist', nets, '203.0.113.9') == (False, True))
check('fw blacklist miss -> allow', r.firewall_decision('blacklist', nets, '8.8.8.8') == (True, False))
check('fw whitelist hit -> allow', r.firewall_decision('whitelist', nets, '192.0.2.55') == (True, True))
check('fw whitelist miss -> deny', r.firewall_decision('whitelist', nets, '8.8.8.8') == (False, False))
check('fw whitelist loopback not exempt', r.firewall_decision('whitelist', nets, '127.0.0.1') == (False, False))
vn = r._parse_nets(['2001:db8::/32'], 'firewall')
check('fw ipv6 cidr hit', r.firewall_decision('blacklist', vn, '2001:db8::1') == (False, True))
check('fw unparseable src: blacklist pass', r.firewall_decision('blacklist', nets, 'not-an-ip') == (True, False))
check('fw unparseable src: whitelist deny', r.firewall_decision('whitelist', nets, 'not-an-ip') == (False, False))

# ---------- 2. handle() 集成：防火墙先于来源策略 ----------
# 黑名单命中：压过 takeover（DROP，且不建连接映射）
reset(None, {'mode': 'blacklist', 'ips': ['192.0.2.55']})
p = FakePkt('192.0.2.55', '1.2.3.4', 55555, 8080)
check('fw blacklist overrides takeover', r.handle(p) == 'DROP' and p.dst_port == 8080)
check('fw deny records no conn', not r._conn_map)
# 黑名单命中：压过 bypass（显式旁路档也不放行被封 IP）
reset({'wan': 'bypass'}, {'mode': 'blacklist', 'ips': ['192.0.2.55']})
p = FakePkt('192.0.2.55', '1.2.3.4', 55555, 8080)
check('fw blacklist overrides bypass', r.handle(p) == 'DROP')
# 白名单未命中：压过 bypass
reset({'wan': 'bypass'}, {'mode': 'whitelist', 'ips': ['203.0.113.9']})
p = FakePkt('8.8.8.8', '1.2.3.4', 55555, 8080)
check('fw whitelist miss overrides bypass', r.handle(p) == 'DROP')
# 白名单命中：照旧走来源策略（takeover 改写）
reset(None, {'mode': 'whitelist', 'ips': ['203.0.113.9']})
p = FakePkt('203.0.113.9', '1.2.3.4', 55555, 8080)
check('fw whitelist hit follows takeover', r.handle(p) is True and p.dst_port == 45678)
# 白名单命中但来源策略 deny：仍拒（防火墙只加严不放松）
reset({'wan': 'deny'}, {'mode': 'whitelist', 'ips': ['203.0.113.9']})
p = FakePkt('203.0.113.9', '1.2.3.4', 55555, 8080)
check('fw allow then scope deny drops', r.handle(p) == 'DROP')
# off：名单在也不拦
reset(None, {'mode': 'off', 'ips': ['203.0.113.9']})
p = FakePkt('203.0.113.9', '1.2.3.4', 55555, 8080)
check('fw off lets listed ip through', r.handle(p) is True and p.dst_port == 45678)
# 回程不受防火墙影响（在途连接的响应照常回）
reset(None, {'mode': 'blacklist', 'ips': ['8.8.8.8']})
r._conn_map[('8.8.8.8', 55555, 45678)] = (8080, time.time())
back = FakePkt('1.2.3.4', '8.8.8.8', 45678, 55555)
check('fw return path unaffected', r.handle(back) is True and back.src_port == 8080)
# "一律"无例外：白名单不含 127.0.0.1 时本机自访同样拒
reset({'local': 'takeover'}, {'mode': 'whitelist', 'ips': ['203.0.113.9']})
p = FakePkt('127.0.0.1', '192.168.1.5', 55555, 8080)
check('fw whitelist drops loopback too', r.handle(p) == 'DROP')

# ---------- 3. load_policy 解析 + 热更 + 兜底 ----------
reset(None, {'mode': 'blacklist', 'ips': ['192.0.2.55']})
check('fw mode parsed', r._FW_MODE == 'blacklist' and len(r._FW_NETS) == 1)
# 手改 config 坏值兜底：非法模式=off、非法网段忽略（不崩、不失控）
reset(None, {'mode': 'hack', 'ips': ['bad-cidr', '192.0.2.55']})
check('fw bad mode falls to off', r._FW_MODE == 'off')
check('fw bad net ignored', [str(n) for n in r._FW_NETS] == ['192.0.2.55/32'])
# 热更：两次 load_policy 立即切换（与 5s 轮询同路径）
reset(None, {'mode': 'blacklist', 'ips': ['8.8.8.8']})   # 旧形单列表（12-11 上午形态）走兜底
p = FakePkt('8.8.8.8', '1.2.3.4', 55555, 8080)
check('fw hot reload applied (legacy shape)', r.handle(p) == 'DROP')
reset(None, {'mode': 'off', 'ips': []})
p = FakePkt('8.8.8.8', '1.2.3.4', 55555, 8080)
check('fw hot reload off', r.handle(p) is True and p.dst_port == 45678)
# 新形：黑白两份名单分别保管（切换模式互不影响，2026-12-11 杨总拍板）
reset(None, {'mode': 'blacklist', 'blacklist': ['8.8.8.8'], 'whitelist': ['9.9.9.9']})
p = FakePkt('8.8.8.8', '1.2.3.4', 55555, 8080)
check('fw new shape blacklist hit', r.handle(p) == 'DROP')
reset(None, {'mode': 'whitelist', 'blacklist': ['8.8.8.8'], 'whitelist': ['9.9.9.9']})
p = FakePkt('8.8.8.8', '1.2.3.4', 55555, 8080)
check('fw separate lists: switch mode ignores other list', r.handle(p) == 'DROP')
p = FakePkt('9.9.9.9', '1.2.3.4', 55555, 8080)
check('fw whitelist side passes its own', r.handle(p) is True and p.dst_port == 45678)
# 缺 firewall 键（旧配置）= off 零迁移
reset(None, None)
check('fw absent key = off', r._FW_MODE == 'off' and r._FW_NETS == [])
# 出口公网 IP 捕获（防火墙行双 IP 列口径）
r.load_policy({'gateway_ports': [], 'firewall': {'mode': 'off', 'ips': []},
               'public_egress_ip': '198.51.100.250'})
check('fw egress captured', r._EGRESS_IP == '198.51.100.250')

# ---------- 4. admin.normalize_firewall ----------
p, e = a.normalize_firewall({})
check('fwn default off', p == {'mode': 'off', 'blacklist': [], 'whitelist': []} and e is None)
p, e = a.normalize_firewall({'mode': 'hack'})
check('fwn bad mode rejected', p is None and e)
p, e = a.normalize_firewall({'mode': 'whitelist', 'whitelist': ['127.0.0.1', '203.0.113.0/24', '127.0.0.1'],
                             'blacklist': ['198.51.100.1']})
check('fwn lists separate + dedupe',
      p == {'mode': 'whitelist', 'blacklist': ['198.51.100.1'], 'whitelist': ['127.0.0.1', '203.0.113.0/24']}
      and e is None, str(p))
p, e = a.normalize_firewall({'mode': 'blacklist', 'blacklist': ['bad-cidr']})
check('fwn bad ip rejected', p is None and e)
p, e = a.normalize_firewall({'mode': 'blacklist', 'blacklist': 'not-a-list'})
check('fwn non-list rejected', p is None and e)
p, e = a.normalize_firewall({'mode': 'blacklist', 'blacklist': [' 10.0.0.0/8 ', '2001:db8::/32']})
check('fwn v6 + strip ok',
      p == {'mode': 'blacklist', 'blacklist': ['10.0.0.0/8', '2001:db8::/32'], 'whitelist': []} and e is None)
p, e = a.normalize_firewall({'mode': 'whitelist', 'whitelist': []})
check('fwn empty whitelist ok (deny-all per spec)',
      p == {'mode': 'whitelist', 'blacklist': [], 'whitelist': []} and e is None)
p, e = a.normalize_firewall({'mode': 'whitelist', 'ips': ['127.0.0.1', '127.0.0.1']})
check('fwn legacy ips migrated to active list',
      p == {'mode': 'whitelist', 'blacklist': [], 'whitelist': ['127.0.0.1']} and e is None, str(p))
p, e = a.normalize_firewall({'mode': 'blacklist', 'ips': ['10.0.0.0/8']})
check('fwn legacy ips migrated to blacklist',
      p == {'mode': 'blacklist', 'blacklist': ['10.0.0.0/8'], 'whitelist': []} and e is None, str(p))
p, e = a.normalize_firewall({'mode': 'off', 'ips': ['bad-cidr']})
check('fwn legacy bad ip rejected', p is None and e)

# ---------- 5. 拦截日志行（格式/去重/双 IP 口径）----------
td = tempfile.mkdtemp(prefix='pf_fw_log_')
_orig_dir = accesslog.LOG_DIR
accesslog.LOG_DIR = td
r._EGRESS_IP = '198.51.100.250'
r._fw_logged.clear()
r.log_firewall_deny('192.0.2.55', '8080', 'blacklist', True)
r.log_firewall_deny('192.0.2.55', '8080', 'blacklist', True)   # 60s 去重：不加行
r.log_firewall_deny('127.0.0.1', '8080', 'whitelist', False)   # 另一源：照记
fn = os.path.join(td, 'access-%s.log' % time.strftime('%Y-%m-%d', time.localtime()))
lines = open(fn, encoding='utf-8').read().splitlines()
check('fwlog dedupe 60s (2 calls -> 1 row)', len([l for l in lines if '"ip":"192.0.2.55"' in l]) == 1)
check('fwlog rows total 2', len(lines) == 2, str(lines))
o = json.loads(lines[0])
check('fwlog format compact + ts first', list(o.keys())[0] == 'ts' and ', ' not in lines[0]
      and o['event'] == 'firewall', lines[0])
check('fwlog fields', o['action'] == 'deny' and o['mode'] == 'blacklist' and o['listed'] is True
      and o['ip'] == '192.0.2.55' and o['client_ip'] == '192.0.2.55' and o['port'] == 8080
      and o['proto'] == 'tcp' and o['xff'] == '' and o['real_ip'] == '', lines[0])
# ts=时区符号+时间（2026-12-12 杨总定格式：UTC+8 2026-12-12 00:15:42）；符号用 datetime.utcoffset 独立机制对冲校验，防回潮锚
import datetime as _dt
_off = int(_dt.datetime.now().astimezone().utcoffset().total_seconds())
_mm = (abs(_off) % 3600) // 60
_zs = 'UTC%s%d' % ('+' if _off >= 0 else '-', abs(_off) // 3600) + (':%d' % _mm if _mm else '')
check('fwlog ts follows server local time',
      o['ts'].startswith(_zs + ' ')
      and abs(time.mktime(time.strptime(o['ts'].split(' ', 1)[1], '%Y-%m-%d %H:%M:%S')) - time.time()) < 120,
      o.get('ts', '') + ' expected-symbol ' + _zs)
check('fwlog dual-ip public source', o['public_ip'] == '192.0.2.55' and o['lan_ip'] == '', lines[0])
o2 = json.loads(lines[1])
check('fwlog dual-ip private source', o2['lan_ip'] == '127.0.0.1' and o2['public_ip'] == '198.51.100.250', lines[1])
# 过期去重：时间戳回拨后同键再记一行
r._fw_logged[('192.0.2.55', '8080')] = time.time() - 120
r.log_firewall_deny('192.0.2.55', '8080', 'blacklist', True)
check('fwlog ttl expiry re-logs', len(open(fn, encoding='utf-8').read().splitlines()) == 3)
accesslog.LOG_DIR = _orig_dir
shutil.rmtree(td, ignore_errors=True)

print('----')
if FAILED:
    print('FAILED: %d %s' % (len(FAILED), FAILED))
    sys.exit(1)
print('ALL PASS')

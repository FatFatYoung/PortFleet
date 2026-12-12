# -*- coding: utf-8 -*-
"""访问策略（每端口认证开关 + 来源接管模式）单元测试：
1. 来源分类 local/lan/wan（含自访、extra 并档、net_classes 覆盖、判不准归 wan）
2. handle() 三档语义：takeover 改写 / bypass 原样放行 / deny 静默丢弃
3. 回程优先识别（客户端源口=对外端口的响应不得被误当请求）
4. admin.normalize_policy 校验（默认值/取值域/裸端口误配拒绝/网段格式）
5. admin.html i18n 执行级断言（en/zh 键集一致、页面用到的键全在字典里）
8. 服务端直出文案双语化哨兵（error=/msg=/弹窗等直出位不得留裸中文，须走 T(zh,en)）
直接运行：python tests/test_access_policy.py
"""
import os, sys, re, time

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(os.path.dirname(HERE), 'src')
sys.path.insert(0, SRC)
sys.stdout.reconfigure(encoding='utf-8', errors='replace')

import redirector as r
import admin as a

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


def reset_policy(scope=None, extra=None, custom_nets=None):
    """走真实 load_policy 归一化路径灌配置（顺带验证 extra/scope 解析）"""
    sc = {'local': 'takeover', 'lan': 'takeover', 'wan': 'takeover'}
    sc.update(scope or {})
    cfg = {'gateway_ports': [{'listen': 8080, 'auth': 'required', 'scope': sc, 'extra': extra or {}}]}
    if custom_nets is not None:
        cfg['net_classes'] = custom_nets
    r.load_policy(cfg)
    r._shadow_map = {'8080': 45678}
    r._shadow_vals = {45678}
    r._conn_map.clear()
    r._class_cache.clear()


# ---------- 1. 来源分类 ----------
reset_policy()
check('cls self src==dst -> local', r.src_class('10.0.0.5', '10.0.0.5') == 'local')
check('cls loopback -> local', r.src_class('127.0.0.1', '192.168.1.5') == 'local')
check('cls ipv6 loopback -> local', r.src_class('::1', '10.0.0.1') == 'local')
check('cls rfc1918 -> lan', r.src_class('192.168.1.9', '10.0.0.5') == 'lan')
check('cls link-local -> lan', r.src_class('169.254.1.2', '10.0.0.5') == 'lan')
check('cls ula v6 -> lan', r.src_class('fd00::1', '10.0.0.5') == 'lan')
check('cls public -> wan', r.src_class('1.2.3.4', '10.0.0.5') == 'wan')
check('cls bad ip -> wan (conservative)', r.src_class('not-an-ip', '10.0.0.5') == 'wan')

# extra 并档（每端口附加网段并入 lan 档）
reset_policy(extra={'lan': ['203.0.113.0/24']})
ext = r._POLICY['8080']['extra']
check('cls extra lan merged', r.src_class('203.0.113.7', '10.0.0.5', ext) == 'lan')
check('cls extra not matching', r.src_class('203.0.114.7', '10.0.0.5', ext) == 'wan')
p = FakePkt('203.0.113.7', '10.0.0.5', 55555, 8080)
check('handle extra lan follows scope', r.handle(p) is True and p.dst_port == 45678)
reset_policy({'lan': 'deny'}, extra={'lan': ['203.0.113.0/24']})
p = FakePkt('203.0.113.7', '10.0.0.5', 55555, 8080)
check('handle extra lan deny drops', r.handle(p) == 'DROP')

# net_classes 覆盖（替换语义：lan 只剩 172.16/12 时 192.168 归 wan）
reset_policy(custom_nets={'lan': ['172.16.0.0/12']})
check('cls net_classes override', r.src_class('192.168.1.9', '10.0.0.5') == 'wan'
      and r.src_class('172.16.5.5', '10.0.0.5') == 'lan')
# 无效网段忽略并保守归 wan
reset_policy(custom_nets={'lan': ['bad-cidr']})
check('cls invalid net ignored -> wan', r.src_class('192.168.1.9', '10.0.0.5') == 'wan')

# ---------- 2. handle() 三档语义 ----------
reset_policy()
p = FakePkt('8.8.8.8', '1.2.3.4', 55555, 8080)
check('takeover rewrites dst->shadow', r.handle(p) is True and p.dst_port == 45678)
key = ('8.8.8.8', 55555, 45678)
check('takeover records conn', key in r._conn_map)

reset_policy({'wan': 'bypass'})
p = FakePkt('8.8.8.8', '1.2.3.4', 55555, 8080)
check('bypass passes unchanged', r.handle(p) is False and p.dst_port == 8080)
check('bypass no conn recorded', not r._conn_map)

reset_policy({'wan': 'deny'})
p = FakePkt('8.8.8.8', '1.2.3.4', 55555, 8080)
check('deny returns DROP unchanged', r.handle(p) == 'DROP' and p.dst_port == 8080)

reset_policy({'local': 'bypass'})
p = FakePkt('10.0.0.5', '10.0.0.5', 55555, 8080)   # 自访己 IP
check('self-access follows local scope', r.handle(p) is False and p.dst_port == 8080)

reset_policy({'local': 'deny'})
p = FakePkt('127.0.0.1', '192.168.1.5', 55555, 8080)
check('loopback follows local scope', r.handle(p) == 'DROP' and p.dst_port == 8080)

reset_policy({'lan': 'bypass'})
p = FakePkt('192.168.1.9', '10.0.0.5', 55555, 8080)
check('lan scope bypass', r.handle(p) is False and p.dst_port == 8080)

# 回程：正常改写源口回对外口
reset_policy()
rp = FakePkt('8.8.8.8', '1.2.3.4', 55555, 8080)
r.handle(rp)   # 建立映射
back = FakePkt('1.2.3.4', '8.8.8.8', 45678, 55555)
check('return rewrites src->listen', r.handle(back) is True and back.src_port == 8080)

# 回程不得受来源策略影响（源=影子口的回程包即使用 deny 档也不丢）
reset_policy({'wan': 'deny'})
r._conn_map[('8.8.8.8', 55555, 45678)] = (8080, time.time())
back = FakePkt('1.2.3.4', '8.8.8.8', 45678, 55555)
check('return not dropped by deny', r.handle(back) is True and back.src_port == 8080)

# ---------- 3. 回程优先识别（误派防御）----------
# 客户端源口恰好=对外端口（8080）：响应 dst=8080 也命中对外口，
# 旧派发顺序会把它误当请求把 dst 改写成影子口；必须走 handle_outbound。
reset_policy()
r._conn_map[('8.8.8.8', 8080, 45678)] = (8080, time.time())
resp = FakePkt('1.2.3.4', '8.8.8.8', 45678, 8080)
out = r.handle(resp)
check('dispatch: response with dst==listen goes outbound',
      out is True and resp.dst_port == 8080 and resp.src_port == 8080)

# 而“客户端源口=影子口”的真请求（无 conn_map）仍须按请求处理
reset_policy()
req = FakePkt('8.8.8.8', '1.2.3.4', 45678, 8080)
check('dispatch: request with src==shadow still inbound',
      r.handle(req) is True and req.dst_port == 45678)

# ---------- 4. admin.normalize_policy ----------
p, e = a.normalize_policy({})
check('policy default required+takeover', p == {'auth': 'required',
      'scope': {'local': 'takeover', 'lan': 'takeover', 'wan': 'takeover'}, 'extra': {}} and e is None)
p, e = a.normalize_policy({'auth': 'off', 'scope': {'local': 'takeover'}})
check('policy off + takeover ok', p and p['auth'] == 'off' and e is None)
p, e = a.normalize_policy({'auth': 'off', 'scope': {'local': 'bypass', 'lan': 'bypass', 'wan': 'bypass'}})
check('policy bare (off+all bypass) rejected', p is None and e)
p, e = a.normalize_policy({'auth': 'off', 'scope': {'local': 'deny', 'lan': 'bypass', 'wan': 'bypass'}})
check('policy off+deny/bypass ok', p and e is None)
p, e = a.normalize_policy({'auth': 'xxx'})
check('policy bad auth rejected', p is None and e)
p, e = a.normalize_policy({'scope': {'wan': 'hack'}})
check('policy bad mode rejected', p is None and e)
p, e = a.normalize_policy({'extra': {'lan': ['10.1.0.0/16', '2001:db8::/32']}})
check('policy extra valid', p and p['extra']['lan'] == ['10.1.0.0/16', '2001:db8::/32'] and e is None)
p, e = a.normalize_policy({'extra': {'wan': ['bad-cidr']}})
check('policy extra bad cidr rejected', p is None and e)
p, e = a.normalize_policy({'extra': {'hack': ['10.0.0.0/8']}})
check('policy extra bad class rejected', p is None and e)

# ---------- 5. admin.html i18n 执行级断言 ----------
html = open(os.path.join(SRC, 'pages', 'admin.html'), encoding='utf-8').read()
m_en = re.search(r"\n  en: \{(.*?)\n  \},\n  zh: \{", html, re.S)
m_zh = re.search(r"\n  zh: \{(.*?)\n  \}\n\};", html, re.S)
check('i18n dicts found', bool(m_en and m_zh))
if m_en and m_zh:
    en_keys = set(re.findall(r"'([a-z0-9_]+)':", m_en.group(1)))
    zh_keys = set(re.findall(r"'([a-z0-9_]+)':", m_zh.group(1)))
    check('i18n en/zh key sets equal', en_keys == zh_keys,
          'only-en=%s only-zh=%s' % (sorted(en_keys - zh_keys), sorted(zh_keys - en_keys)))
    used = set(re.findall(r'data-i18n(?:-ph|-tip)?="([a-z0-9_]+)"', html))
    used |= set(re.findall(r"\bt\('([a-z0-9_]+)'\)", html))
    missing = sorted(used - en_keys)
    check('i18n all used keys defined', not missing, 'missing=%s' % missing)

# ---- 6. build_filters 出站不误伤（2026-12-11 接管 443 断网事故回归）----
# 请求侧必须带 (inbound or loopback)：本机出站 -> 远端:接管口 的包绝不能被截获改写。
# loopback 语义=127.0.0.1 回环 + 自访己 IP 两类本机客户端（2026-12-11 驱动实测钉死）。
r._shadow_map = {'443': 41234, '5000': 41235}
f_str, _ = r.build_filters({'gateway_ports': [{'listen': 443}, {'listen': 5000}]})
check('filter request side gated by inbound/loopback',
      '(tcp.DstPort == 443 and (inbound or loopback))' in f_str and
      '(tcp.DstPort == 5000 and (inbound or loopback))' in f_str, f_str)
check('filter no bare listen match', f_str.count('tcp.DstPort ==') == 2 and
      f_str.count('(inbound or loopback)') >= 2, f_str)
check('filter return side kept', 'tcp.SrcPort == 41234' in f_str and 'tcp.SrcPort == 41235' in f_str, f_str)
check('filter gw exemption kept', 'inbound or tcp.SrcPort < 47000' in f_str, f_str)

# ---- 7. _pick_egress 出口公网 IP 选择（2026-12-11 杨总"肯定是 ipv4 优先"）----
check('egress v4 preferred over v6', a._pick_egress(['240e:3b1::1', '203.0.113.7']) == '203.0.113.7')
check('egress first v4 kept', a._pick_egress(['203.0.113.7', '198.51.100.9']) == '203.0.113.7')
check('egress v6 fallback when no v4', a._pick_egress(['240e:3b1::1', '2001:db8::2']) == '240e:3b1::1')
check('egress empty on none', a._pick_egress([]) == '' and a._pick_egress(['', 'not an ip']) == '')
check('egress junk filtered before v4', a._pick_egress(['evil.example.com', '203.0.113.7']) == '203.0.113.7')

# ---- 8. 服务端直出文案双语化哨兵（2026-12-12 杨总"肯定都要双语化"）----
# 服务端直出给用户的一切文字（API error / 登录页 ?error= / 改密提示 / 弹窗 / 状态详情）
# 都必须走 admin.T(zh, en) 按 ui_lang 出语言；这里锁死"裸中文直出"不许回潮。
SENT_PATS = [r"error='[^']*[一-龥]", r"msg = '[^']*[一-龥]", r"CHANGE_ERROR='[^']*[一-龥]",
             r"LOGIN_ERROR='[^']*[一-龥]", r"message='[^']*[一-龥]", r"_msgbox\('[^']*[一-龥]",
             r"return None, '[^']*[一-龥]", r"return False, '[^']*[一-龥]", r"return True, '[^']*[一-龥]",
             r"= False, '[^']*[一-龥]", r"rd_detail = '[^']*[一-龥]", r"'error': '[^']*[一-龥]",
             r"'msg': '[^']*[一-龥]", r"'detail': '[^']*[一-龥]"]
bare = []
for _fn in sorted(os.listdir(SRC)):
    if not _fn.endswith('.py'):
        continue
    for _ln, _line in enumerate(open(os.path.join(SRC, _fn), encoding='utf-8').read().splitlines(), 1):
        if _line.lstrip().startswith('#'):
            continue
        for _p in SENT_PATS:
            if re.search(_p, _line):
                bare.append('%s:%d %s' % (_fn, _ln, _line.strip()[:70]))
check('server messages all bilingual (no bare zh)', not bare, '; '.join(bare[:5]))

print('----')
if FAILED:
    print('FAILED: %d %s' % (len(FAILED), FAILED))
    sys.exit(1)
print('ALL PASS')

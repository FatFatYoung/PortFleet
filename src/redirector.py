# -*- coding: utf-8 -*-
"""PortFleet redirector.py - WinDivert 网络层截获层（真·接管）
外部→对外端口 的入站 TCP 一律截走改写到影子端口（Node 网关），
网关回程包改写回原地址端口，loopback 一律进截获（本机访问也进认证），仅放行网关自连段（源端口 47000-47999）。
原网站零改动零配置，直达路径在驱动层天然不存在。
每端口来源策略（可选，默认全 takeover = 本描述的现行为）：
  scope{local,lan,wan}=takeover 进网关（auth 开关决定要不要登录）/ bypass 显式旁路直连原站 / deny 网络层静默丢弃。
"""
import os, sys, json, time, socket, threading, random
import ipaddress

_SRC_DIR = os.path.dirname(os.path.abspath(__file__))
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)   # importlib 按文件加载本模块时同目录 accesslog 也要能导入
from accesslog import write_event, lan_public

_WINERR_EN = {2: 'The system cannot find the file specified',
              5: 'Access is denied',
              32: 'The process cannot access the file because it is being used by another process'}


def _err_text(e):
    code = getattr(e, 'winerror', None) or getattr(e, 'errno', None)
    desc = _WINERR_EN.get(code)
    return '[WinError %d] %s' % (code, desc) if desc else '%s (errno=%s)' % (type(e).__name__, code)


LOG_TAG = 'rd'
APP_DIR = os.path.dirname(sys.executable) if getattr(sys, 'frozen', False) else os.path.dirname(os.path.abspath(__file__))
LOG_DIR = os.path.join(APP_DIR, 'logs')


def _log(msg):
    """日志直写 logs/redirector.log（绕开 stdout 缓冲/重定向，崩溃不丢行）"""
    line = '%s [%s] %s' % (time.strftime('%Y-%m-%d %H:%M:%S'), LOG_TAG, msg)
    try:
        os.makedirs(LOG_DIR, exist_ok=True)
        with open(os.path.join(LOG_DIR, 'redirector.log'), 'a', encoding='utf-8', errors='replace') as f:
            f.write(line + '\n')
    except Exception:
        pass


try:
    from pydivert import WinDivert
except ImportError:
    _log('pydivert not installed'); sys.exit(1)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if getattr(sys, 'frozen', False):
    BASE_DIR = os.path.join(os.path.dirname(sys.executable), 'src')
CONFIG_PATH = os.path.join(BASE_DIR, 'config.json')
SHADOW_MAP_PATH = os.path.join(BASE_DIR, 'shadow_map.json')
# 网关绑定影子口失败（EADDRINUSE）时下放的换口请求（gateway.js 写、本层消费）
REALLOC_PATH = os.path.join(BASE_DIR, 'shadow_realloc_request.json')
STATUS_PATH = os.path.join(BASE_DIR, 'redirector_status.json')

_lock = threading.RLock()
_conn_map = {}          # (client_ip, client_port, shadow) -> (external_ip, listen_port, ts)
_shadow_map = {}        # listen -> shadow
_shadow_vals = set()    # 影子口集合（回程识别用，随 save_shadow_map 同步）
_stop = threading.Event()

# ---- 来源策略（每端口：认证开关 + 来源接管模式）----
# scope: {local,lan,wan} x takeover|bypass|deny
#   takeover = 进网关（auth 开关决定要不要登录）；bypass = 不进网关直连原站（显式旁路档）；
#   deny = 网络层静默丢弃（压倒认证开关/ACL，安全方向优先）。
# 分类在 Python 层做（ipaddress），WinDivert 过滤器保持按端口粗粒度匹配：
# 免去过滤器网段语法/括号组限制，策略热更无需重建过滤器，5s 配置轮询即生效。
# local 判定含“本机自访”：源 IP==目的 IP（自访己 IP 走内部回送，src=dst=真实网卡地址，
# 实测 loopback 只出现在 outbound 阶段），不依赖枚举网卡地址，VPN/多网卡天然正确。
# 判不准一律归 wan（保守方向）：默认 wan 档 = takeover + 要登录，判错只是多要一次登录，
# 不会裸奔也不会误封。
DEFAULT_NET_CLASSES = {
    'local': ['127.0.0.0/8', '::1/128'],
    'lan': ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16', 'fc00::/7', 'fe80::/10'],
    'wan': [],
}
_POLICY = {}            # listen(str) -> {'auth', 'scope', 'extra'}
_NETS = {'local': [], 'lan': [], 'wan': []}
_class_cache = {}       # (src, dst, listen) -> class，随配置轮询清空
_CLASS_CACHE_MAX = 4096

# ---- 全局防火墙（黑名单/白名单，IP/网段；网络层拦截，先于来源策略）----
# 黑名单=命中拒其余放行；白名单=命中放行其余一律拒（含本机，"一律"无例外）。
# off=不拦截（默认，旧配置零迁移）。与来源策略同轨热更（load_policy 随 5s 配置轮询调用），
# 判定在 Python 层做，无需重建过滤器。管理端口不在截获范围 = 误配也锁不死管理台。
_FW_MODE = 'off'
_FW_NETS = []
_EGRESS_IP = ''        # 出口公网 IP（config.public_egress_ip）：防火墙行双 IP 列与网关同口径
_fw_logged = {}        # (src, listen) -> 上次记日志时刻（60s 去重，SYN 重传/重连不刷屏）
_FW_LOG_TTL = 60
_FW_LOG_MAX = 4096


def _parse_nets(entries, what='net_classes'):
    nets = []
    for s in entries or []:
        try:
            nets.append(ipaddress.ip_network(str(s).strip(), strict=False))
        except Exception:
            _log('%s entry %r invalid - ignored' % (what, s))
    return nets


# 模块加载即灌标准预设：load_policy 前的判定也有保守正确的行为
_NETS = {cls: _parse_nets(v) for cls, v in DEFAULT_NET_CLASSES.items()}


def load_policy(cfg):
    """config 归一化成运行期策略（随 run_redirector 5s 轮询调用）；
    旧配置无新字段 = 现行为（全端口 required + takeover + 防火墙 off）"""
    global _POLICY, _NETS, _class_cache, _FW_MODE, _FW_NETS, _EGRESS_IP
    custom = cfg.get('net_classes') if isinstance(cfg.get('net_classes'), dict) else {}
    nets = {}
    for cls in ('local', 'lan', 'wan'):
        raw = custom[cls] if isinstance(custom.get(cls), list) else DEFAULT_NET_CLASSES[cls]
        nets[cls] = _parse_nets(raw)
    pol = {}
    for e in cfg.get('gateway_ports', []):
        scope_in = e.get('scope') if isinstance(e.get('scope'), dict) else {}
        scope = {}
        for cls in ('local', 'lan', 'wan'):
            v = scope_in.get(cls) or 'takeover'
            scope[cls] = v if v in ('takeover', 'bypass', 'deny') else 'takeover'
        extra_in = e.get('extra') if isinstance(e.get('extra'), dict) else {}
        extra = {}
        for cls in ('local', 'lan', 'wan'):
            if isinstance(extra_in.get(cls), list):
                parsed = _parse_nets(extra_in[cls])
                if parsed:
                    extra[cls] = parsed
        auth = e.get('auth') or 'required'
        pol[str(e['listen'])] = {'auth': auth if auth in ('required', 'off') else 'required',
                                 'scope': scope, 'extra': extra}
    _POLICY = pol
    _NETS = nets
    fw = cfg.get('firewall') if isinstance(cfg.get('firewall'), dict) else {}
    mode = fw.get('mode') or 'off'
    _FW_MODE = mode if mode in ('off', 'blacklist', 'whitelist') else 'off'
    # 名单按模式各取各的（黑白两份分别保管；旧形 {mode,ips} 单列表兜底，2026-12-11 迁形）
    if _FW_MODE in ('blacklist', 'whitelist'):
        _fw_ips = fw.get(_FW_MODE)
    else:
        _fw_ips = None
    _FW_NETS = _parse_nets(_fw_ips if isinstance(_fw_ips, list) else (fw.get('ips') or []), 'firewall')
    _EGRESS_IP = str(cfg.get('public_egress_ip') or '')
    if len(_class_cache) > _CLASS_CACHE_MAX:
        _class_cache.clear()


def src_class(src, dst, extra=None):
    """来源分类 local > lan > wan（每端口 extra 并入对应档；判不准归 wan）"""
    try:
        if src == dst:
            return 'local'
        ip = ipaddress.ip_address(src)
    except Exception:
        return 'wan'
    for name in ('local', 'lan'):
        if any(ip in n for n in _NETS[name]) or any(ip in n for n in (extra or {}).get(name, [])):
            return name
    return 'wan'


def _scope_mode(listen, src, dst):
    pol = _POLICY.get(listen)
    if not pol:
        return 'takeover'
    key = (src, dst, listen)
    cls = _class_cache.get(key)
    if cls is None:
        cls = src_class(src, dst, pol.get('extra'))
        if len(_class_cache) < _CLASS_CACHE_MAX:
            _class_cache[key] = cls
    return pol['scope'].get(cls, 'takeover')


def load_config():
    with open(CONFIG_PATH, 'r', encoding='utf-8') as f:
        return json.load(f)


_saved_shadow = None


def save_shadow_map(m):
    """只在内容变化时落盘：无脑每 5 秒 os.replace 会反复触发文件监视、白耗 I/O"""
    global _saved_shadow, _shadow_vals
    if m == _saved_shadow:
        return
    tmp = SHADOW_MAP_PATH + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(m, f)
    os.replace(tmp, SHADOW_MAP_PATH)
    _saved_shadow = dict(m)
    _shadow_vals = set(m.values())


def pick_free_port():
    """随机空闲端口（避开网关回连保留段 47000-47999）
    必须 bind 0.0.0.0 探测：与网关 listen(0.0.0.0) 同语义；绑 127.0.0.1 测不出
    其他 IP 占用（Windows 冲突集），分到死口 = 外部流量进无人监听端口。
    取口画在 40000-46999：刻意避开 Windows 出站动态端口段（默认 49152-65535）——
    影子口落在动态段会被本机出站连接的临时端口抢占（客户现场死口根因之一）。
    撞 Windows excludedportrange（bind 报错）换下一个再试；区间内探不到退回 OS 指派。"""
    for _ in range(300):
        p = random.randint(40000, 46999)
        try:
            s = socket.socket()
            s.bind(('0.0.0.0', p))
            s.close()
            return p
        except OSError:
            continue
    while True:
        s = socket.socket()
        s.bind(('0.0.0.0', 0))
        p = s.getsockname()[1]
        s.close()
        if not (47000 <= p <= 47999):
            return p


def rebuild_shadow_map(cfg):
    """每个接管端口分配影子端口（已有映射保留，保证在途连接不断）"""
    global _shadow_map, _saved_shadow
    with _lock:
        if not _shadow_map:
            # 重启后继承旧映射：若重启就换新影子端口而网关侧没跟上，外部流量会被
            # 改写进无人监听的端口（拒绝连接）
            try:
                with open(SHADOW_MAP_PATH, 'r', encoding='utf-8') as f:
                    _shadow_map.update({str(k): int(v) for k, v in json.load(f).items()})
                _saved_shadow = dict(_shadow_map)
            except Exception:
                pass
        want = {str(e['listen']) for e in cfg.get('gateway_ports', [])}
        for k in list(_shadow_map.keys()):
            if k not in want:
                del _shadow_map[k]
        used = set(_shadow_map.values())
        for e in cfg.get('gateway_ports', []):
            k = str(e['listen'])
            if k not in _shadow_map:
                p = pick_free_port()
                while p in used:
                    p = pick_free_port()
                _shadow_map[k] = p
                used.add(p)
        global _shadow_vals
        _shadow_vals = set(_shadow_map.values())
        save_shadow_map(_shadow_map)
        return dict(_shadow_map)


_dead_probe = {}   # listen -> 连续探测失败次数（防抖：gateway 重启窗口须短于判定窗）


def reap_dead_shadows():
    """运行期探测影子口健康：gateway 应在每个影子口上听；连不上即死口
    （固化旧映射被占/gateway listen EADDRINUSE 场景）。连续 3 次（约 15s）失败
    判定死口并重摇影子口落盘——gateway 侧 fs.watch/3s 轮询看到映射变化自动换口重听。
    探测包不进截获（loopback 且临时源口 >47999 被豁免），不会误改写。"""
    global _shadow_map
    changed = False
    with _lock:
        for k in list(_shadow_map.keys()):
            shadow = _shadow_map[k]
            alive = False
            try:
                c = socket.create_connection(('127.0.0.1', shadow), timeout=0.5)
                c.close()
                alive = True
            except Exception:
                pass
            if alive:
                _dead_probe.pop(k, None)
                continue
            n = _dead_probe.get(k, 0) + 1
            _dead_probe[k] = n
            if n >= 3:
                used = set(_shadow_map.values())
                p = pick_free_port()
                while p in used:
                    p = pick_free_port()
                _shadow_map[k] = p
                _dead_probe.pop(k, None)
                changed = True
                _log('shadow port %d (listen %s) is dead - 3 probes failed, re-allocated -> %d' % (shadow, k, p))
        if changed:
            save_shadow_map(_shadow_map)


def process_realloc_requests():
    """消费网关的换口请求：网关绑定影子口 EADDRINUSE（口被残留进程/出站临时端口占住）
    时下放 shadow_realloc_request.json，这里立即重摇影子口并落盘——不再等 3 次探活
    （探活 connect 会被占主应答骗成存活 = 死口固化根因）。请求带 shadow=网关绑不上的
    那个口，仅当它仍是当前映射才重摇（防过期/重复请求乱换口）；处理完清文件，网关绑定
    成功也会清自己那条，竞态丢请求由网关 3s 重试重放下一轮自愈。"""
    global _shadow_map
    try:
        with open(REALLOC_PATH, 'r', encoding='utf-8') as f:
            req = json.load(f)
    except Exception:
        return
    if not isinstance(req, dict) or not req:
        return
    changed = False
    with _lock:
        used = set(_shadow_map.values())
        for k, v in list(req.items()):
            if k not in _shadow_map:
                continue   # 端口已删，无需换口
            try:
                failed = int(v.get('shadow')) if isinstance(v, dict) else int(v)
            except Exception:
                continue
            if _shadow_map[k] != failed:
                continue   # 过期请求：映射已换过
            used.discard(failed)
            p = pick_free_port()
            while p in used:
                p = pick_free_port()
            _shadow_map[k] = p
            used.add(p)
            changed = True
            _log('shadow port %d (listen %s) busy on gateway bind - re-allocated -> %d' % (failed, k, p))
        if changed:
            save_shadow_map(_shadow_map)
    try:
        os.remove(REALLOC_PATH)
    except OSError:
        pass


def build_filters(cfg):
    listens = [e['listen'] for e in cfg.get('gateway_ports', [])]
    shadows = [v for v in _shadow_map.values()]
    if not listens:
        return None, None
    in_parts = ' or '.join('(tcp.DstPort == %d and (inbound or loopback))' % p for p in listens)
    out_parts = ' or '.join('tcp.SrcPort == %d' % p for p in shadows)
    # 2026-12-11 修接管 443 断网：请求侧裸 DstPort==接管口 会把本机自己的出站流量
    #（浏览器/系统 -> 远端:443）误当客户端请求截走改写影子口/被 deny 丢包 = 全机断网。
    # 443/80 恰是全机出站公共目的地，非常用口（3007/5000）撞不上所以一直没现形。
    # 修法=请求侧加 (inbound or loopback)：WinDivert 实测（2026-12-11 驱动探针）loopback
    # 含 127.0.0.1 回环和自访己 IP（src=dst=网卡地址）两类本机客户端，出站去远端 loopback=False
    # ——本机客户端照常过认证，发往外部网络的出站一律不截。回程侧（src=影子口）不动。
    # 实测（2026-12-08）：本机 loopback 流量只出现在 outbound 阶段（inbound 抓不到，g3=0 包），
    # 因此匹配不设方向；请求/回程合并一个句柄处理（双句柄会把同一包各放行一次=双份包）。
    # 豁免网关自连段：gateway 回连原站/探测固定用源端口 47000-47999（gateway.js GW_SRC 段），
    # 防 gateway->target 同端口回连死循环；回程源端口=影子端口（<47000）天然不撞豁免段。
    # 2026-12-10 修盲区：旧豁免式 (!loopback 或 段外) 只放行 loopback 自连，外站回源（出站
    # 非 loopback）撞接管端口号会被误当客户端流量截走改写到影子口 = 回源打远端随机口必死。
    # 改按"出站+段内=自己人"认：豁免 = 出站且段内；WinDivert 语法坑：! 不能作用于括号组
    #（OSError 87），De Morgan 平铺 = (inbound 或 段外)。入站一律进认证（外部客户端源口撞段
    # 也拦），本机客户端（loopback 出站段外）照常进认证。
    # PF_TEST_NOLOOPBACK=1 仅供受控测试（target 须用异端口）
    gw = '' if os.environ.get('PF_TEST_NOLOOPBACK') == '1' else \
        '(inbound or tcp.SrcPort < 47000 or tcp.SrcPort > 47999) and '
    f = 'tcp and %s(%s or %s)' % (gw, in_parts, out_parts)
    return f, ''


def firewall_decision(mode, nets, src):
    """全局防火墙判定，返回 (allow, listed)：listed=源 IP 命中名单（单 IP/网段，IPv4/IPv6）。
    off=(True,False)；blacklist=命中拒其余放行；whitelist=命中放行其余一律拒。
    解析不了的源 IP 视为未命中（whitelist 保守拒、blacklist 按"其余放行"放行）。"""
    if mode == 'off':
        return True, False
    try:
        ip = ipaddress.ip_address(src)
        listed = any(ip in n for n in nets)
    except Exception:
        listed = False
    if mode == 'blacklist':
        return (not listed), listed
    return listed, listed


def log_firewall_deny(src, listen, mode, listed):
    """防火墙拦截行（同一 access 日志流，event:"firewall"）：谁被拒、哪口、何模式、命中与否。
    双 IP 列与网关同口径（accesslog.lan_public）；xff/real_ip 网络层不可见如实留空。
    同 (源,端口) 60s 内只记一行：SYN 重传/重连风暴不刷日志。"""
    now = time.time()
    key = (src, str(listen))
    last = _fw_logged.get(key)
    if last is not None and now - last < _FW_LOG_TTL:
        return
    if len(_fw_logged) > _FW_LOG_MAX:
        for k in [k for k, v in _fw_logged.items() if now - v > _FW_LOG_TTL]:
            _fw_logged.pop(k, None)
    _fw_logged[key] = now
    try:
        port = int(listen)
    except Exception:
        port = listen
    write_event('firewall', action='deny', mode=mode, listed=bool(listed),
                ip=src, port=port, proto='tcp',
                client_ip=src, xff='', real_ip='',
                **lan_public(src, _EGRESS_IP))


def handle_inbound(pkt):
    """外部→对外端口：全局防火墙先拦（黑名单/白名单，网络层静默丢弃，压过来源策略），
    放行后按来源策略决定 丢弃/旁路/改写目的端口到影子端口（IP 不动，避免非法路由）"""
    key_listen = str(pkt.dst_port)
    shadow = _shadow_map.get(key_listen)
    if shadow is None:
        return False
    src = str(pkt.src_addr)
    allow, listed = firewall_decision(_FW_MODE, _FW_NETS, src)
    if not allow:
        log_firewall_deny(src, key_listen, _FW_MODE, listed)
        return 'DROP'
    mode = _scope_mode(key_listen, src, str(pkt.dst_addr))
    if mode == 'deny':
        return 'DROP'
    if mode == 'bypass':
        return False   # 显式旁路档：原样放行直连原站（网关不见此流量）
    conn_key = (str(pkt.src_addr), pkt.src_port, shadow)
    _conn_map[conn_key] = (pkt.dst_port, time.time())
    pkt.dst_port = shadow
    try:
        pkt.recalculate_checksums()
    except Exception:
        pass
    return True


def handle_outbound(pkt):
    """网关回程：只改写源端口回对外端口"""
    conn_key = (str(pkt.dst_addr), pkt.dst_port, pkt.src_port)
    rec = _conn_map.get(conn_key)
    if not rec:
        return False
    listen_port, _ = rec
    pkt.src_port = listen_port
    try:
        pkt.recalculate_checksums()
    except Exception:
        pass
    return True


def write_status(driver_ok, detail=''):
    """心跳状态文件：管理页「截获组件」据此显示真实状态（进程活着 ≠ 驱动在截获）"""
    try:
        with open(STATUS_PATH, 'w', encoding='utf-8') as f:
            json.dump({'ts': time.time(), 'driver_ok': bool(driver_ok), 'detail': detail or ''}, f)
    except Exception:
        pass


def cleaner():
    """定期清理过期连接映射"""
    while not _stop.is_set():
        _stop.wait(120)
        now = time.time()
        with _lock:
            dead = [k for k, v in _conn_map.items() if now - v[1] > 600]
            for k in dead:
                del _conn_map[k]


def run_redirector():
    _log('PortFleet interception layer started v1.1.0.0')
    threading.Thread(target=cleaner, daemon=True).start()
    current_sig = None
    win_in = win_out = None

    while not _stop.is_set():
        try:
            cfg = load_config()
            load_policy(cfg)          # 来源策略热更（认证开关/接管模式/net_classes），5s 轮询即生效
            rebuild_shadow_map(cfg)
            process_realloc_requests()
            reap_dead_shadows()
            f_in, f_out = build_filters(cfg)
            sig = (f_in, f_out)
            if sig != current_sig:
                for w in (win_in, win_out):
                    if w:
                        try:
                            w.close()
                        except Exception:
                            pass
                win_in = win_out = None
                if f_in:
                    try:
                        win_in = WinDivert(f_in)
                        win_in.open()
                    except OSError as e:
                        # WinError 2：驱动服务 ImagePath 失效（目录变动/旧路径残留）
                        # 或 WinDivert64.sys 被杀软清除——清服务自动重注册一次再试
                        if getattr(e, 'winerror', None) == 2:
                            _log('driver open failed WinError 2 (service path invalid or driver file missing); clearing service and re-registering')
                            try:
                                WinDivert.unregister()
                            except Exception:
                                pass
                            time.sleep(1.5)
                            win_in = WinDivert(f_in)
                            win_in.open()
                        else:
                            raise
                    threading.Thread(target=loop, args=(win_in,), daemon=True).start()
                    _log('interception filter active: %s' % f_in)
                else:
                    _log('no managed ports yet, waiting for configuration...')
                current_sig = sig
            write_status(bool(win_in) or not f_in,
                         '' if (win_in or not f_in) else 'interception handle not open')
        except Exception as e:
            _log('filter load error: %s' % _err_text(e))
            write_status(False, _err_text(e))
        _stop.wait(5)   # config 变更轮询兜底（gateway 侧另有 fs.watch + 3s 轮询）


def handle(pkt):
    """合并方向的单包处理：回程（源=影子口且在途映射命中）改源→对外；
    请求（目的=对外端口）按来源策略 丢弃/旁路/改目的→影子。
    回程必须先认：客户端源口恰好=对外端口的响应包 dst 也命中对外口，
    反序会把响应误当请求再改写（旧边角错派），来源策略会把它放大成丢响应。"""
    if not pkt.tcp:
        return False
    if pkt.src_port in _shadow_vals and handle_outbound(pkt):
        return True
    if str(pkt.dst_port) in _shadow_map:
        return handle_inbound(pkt)
    return False


def loop(win):
    while not _stop.is_set():
        try:
            pkt = win.recv()
        except Exception:
            break
        try:
            ok = handle(pkt)
            if os.environ.get('PF_DEBUG'):
                print('[rd-dbg]', 'IN ' if pkt.direction == 1 else 'OUT', pkt, 'handled=%s' % ok, file=sys.stderr)
            if ok == 'DROP':
                continue   # 来源策略 deny：网络层静默丢弃（不回 RST/ICMP，不给探测者信号）
            win.send(pkt)
        except Exception as e:
            if os.environ.get('PF_DEBUG'):
                print('[rd-dbg] EXC', type(e).__name__, e, file=sys.stderr)
            try:
                win.send(pkt)
            except Exception:
                pass


if __name__ == '__main__':
    run_redirector()
    while True:
        time.sleep(3600)

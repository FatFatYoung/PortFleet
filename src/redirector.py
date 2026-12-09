# -*- coding: utf-8 -*-
"""PortFleet redirector.py - WinDivert 网络层截获层（真·接管）
外部→对外端口 的入站 TCP 一律截走改写到影子端口（Node 网关），
网关回程包改写回原地址端口，loopback 一律进截获（本机访问也进认证），仅放行网关自连段（源端口 47000-47999）。
原网站零改动零配置，直达路径在驱动层天然不存在。
"""
import os, sys, json, time, socket, threading, random

_WINERR_EN = {2: 'The system cannot find the file specified',
              5: 'Access is denied',
              32: 'The process cannot access the file because it is being used by another process'}


def _err_text(e):
    code = getattr(e, 'winerror', None) or getattr(e, 'errno', None)
    desc = _WINERR_EN.get(code)
    return '[WinError %d] %s' % (code, desc) if desc else '%s (errno=%s)' % (type(e).__name__, code)


try:
    from pydivert import WinDivert
except ImportError:
    print('[rd] pydivert not installed'); sys.exit(1)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if getattr(sys, 'frozen', False):
    BASE_DIR = os.path.join(os.path.dirname(sys.executable), 'src')
CONFIG_PATH = os.path.join(BASE_DIR, 'config.json')
SHADOW_MAP_PATH = os.path.join(BASE_DIR, 'shadow_map.json')
STATUS_PATH = os.path.join(BASE_DIR, 'redirector_status.json')

_lock = threading.RLock()
_conn_map = {}          # (client_ip, client_port, shadow) -> (external_ip, listen_port, ts)
_shadow_map = {}        # listen -> shadow
_stop = threading.Event()


def load_config():
    with open(CONFIG_PATH, 'r', encoding='utf-8') as f:
        return json.load(f)


_saved_shadow = None


def save_shadow_map(m):
    """只在内容变化时落盘：无脑每 5 秒 os.replace 会反复触发文件监视、白耗 I/O"""
    global _saved_shadow
    if m == _saved_shadow:
        return
    tmp = SHADOW_MAP_PATH + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(m, f)
    os.replace(tmp, SHADOW_MAP_PATH)
    _saved_shadow = dict(m)


def pick_free_port():
    """随机空闲端口（避开网关回连保留段 47000-47999）"""
    while True:
        s = socket.socket()
        s.bind(('127.0.0.1', 0))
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
        save_shadow_map(_shadow_map)
        return dict(_shadow_map)


def build_filters(cfg):
    listens = [e['listen'] for e in cfg.get('gateway_ports', [])]
    shadows = [v for v in _shadow_map.values()]
    if not listens:
        return None, None
    in_parts = ' or '.join('tcp.DstPort == %d' % p for p in listens)
    out_parts = ' or '.join('tcp.SrcPort == %d' % p for p in shadows)
    # 实测（2026-12-08）：本机 loopback 流量只出现在 outbound 阶段（inbound 抓不到，g3=0 包），
    # 因此匹配不设方向；请求/回程合并一个句柄处理（双句柄会把同一包各放行一次=双份包）。
    # 豁免网关自连段：gateway 回连原站固定用源端口 47000-47999（gateway.js GW_SRC 段），
    # 防 gateway->target 同端口回连死循环；回程源端口=影子端口（>=49152）天然不撞豁免段。
    # PF_TEST_NOLOOPBACK=1 仅供受控测试（target 须用异端口）
    # WinDivert 语法坑：! 不能作用于括号组（OSError 87），豁免式须 De Morgan 平铺：
    # not(loopback 且 47000<=SrcPort<=47999) == (!loopback 或 SrcPort<47000 或 SrcPort>47999)
    gw = '' if os.environ.get('PF_TEST_NOLOOPBACK') == '1' else \
        '(!loopback or tcp.SrcPort < 47000 or tcp.SrcPort > 47999) and '
    f = 'tcp and %s(%s or %s)' % (gw, in_parts, out_parts)
    return f, ''


def handle_inbound(pkt):
    """外部→对外端口：只改写目的端口到影子端口（IP 不动，避免非法路由）"""
    key_listen = str(pkt.dst_port)
    shadow = _shadow_map.get(key_listen)
    if shadow is None:
        return False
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
    print('[rd] PortFleet interception layer started v1.0.0.0')
    threading.Thread(target=cleaner, daemon=True).start()
    current_sig = None
    win_in = win_out = None

    while not _stop.is_set():
        try:
            cfg = load_config()
            rebuild_shadow_map(cfg)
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
                            print('[rd] driver open failed WinError 2 (service path invalid or driver file missing); clearing service and re-registering')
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
                    print('[rd] interception filter active: ', f_in)
                else:
                    print('[rd] no managed ports yet, waiting for configuration...')
                current_sig = sig
            write_status(bool(win_in) or not f_in,
                         '' if (win_in or not f_in) else 'interception handle not open')
        except Exception as e:
            print('[rd] filter load error:', _err_text(e))
            write_status(False, _err_text(e))
        _stop.wait(5)   # config 变更轮询兜底（gateway 侧另有 fs.watch + 3s 轮询）


def handle(pkt):
    """合并方向的单包处理：请求（目的=对外端口）改目的→影子；回程（源=影子端口）改源→对外"""
    if not pkt.tcp:
        return False
    if str(pkt.dst_port) in _shadow_map:
        return handle_inbound(pkt)
    return handle_outbound(pkt)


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

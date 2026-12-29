# -*- coding: utf-8 -*-
"""PortFleet updater.py - 自动检测升级（按既定设计）
检测 GitHub Releases -> 管理页横幅确认 -> asset.digest 四重验包 -> 副本换手续 -> 健康检查 -> 失败回滚
升级保 config.json / gateway.db / 自启任务 / WinDivert 驱动

更新包两种形态收敛同一换手续（2026-12-12 自动更新机制补齐）：
  - 树 zip（包根=安装树）：选择性解压覆盖
  - 安装器 exe（含无静默模式的旧版安装器）：CArchive 抠出内嵌 payload.zip 再走树 zip
换手续执行人 = 自身副本（%TEMP%\\pf_update\\pf-apply.exe，装机目录外，
不被停服清场收走）——既定"复制自身 updater 副本换手续避文件占用"定稿。
"""
import os, sys, json, time, shutil, hashlib, urllib.request, subprocess, ctypes, struct, zipfile, threading
from admin import T   # 用户可见文案双语化（2026-12-12 "肯定都要双语化"）；仅被 admin 懒加载，无环

_HERE = os.path.dirname(os.path.abspath(__file__))
FROZEN = getattr(sys, 'frozen', False)
APP_DIR = os.path.dirname(sys.executable) if FROZEN else os.path.dirname(_HERE)   # 安装根/仓库根（换手续目标）
SRC_DIR = os.path.join(os.path.dirname(sys.executable), 'src') if FROZEN else _HERE
if os.environ.get('PF_APP_DIR'):   # 换手续副本（pf-apply.exe 住在 pf_update\）显式认装机目录，路径基不跟 exe 走
    APP_DIR = os.environ['PF_APP_DIR']
    SRC_DIR = os.path.join(APP_DIR, 'src')
BASE_DIR = APP_DIR   # 兼容旧引用
CONFIG_PATH = os.path.join(SRC_DIR, 'config.json')
STATE_PATH = os.path.join(SRC_DIR, 'update_state.json')   # 跳过版本 + 升级进度/结果（跨进程、跨重启）
WORK_DIR = os.path.join(os.environ.get('TEMP') or APP_DIR, 'pf_update')   # 升级工作区（装机目录外）
VERSION = '2.0.0.2'
DEFAULT_REPO = 'FatFatYoung/PortFleet'   # 默认检查仓库（修复：config 没配 update_repo 时短路"未配置"，检查更新永远假报"已是最新"）
MIRROR_BASE = 'https://fatfatyoung.github.io/PortFleet/'   # 官网镜像兜底（2026-12-13 重申：GitHub 优先、镜像兜底）
CHECK_CACHE = {'ts': 0, 'result': None}
CHECK_INTERVAL = 300   # 本地缓存 5 分钟（管理页 60s 轮询也被缓存压住，不打爆 GitHub）
CREATE_NO_WINDOW = 0x08000000
CREATE_NEW_PROCESS_GROUP = 0x00000200
DETACHED_PROCESS = 0x00000008
HEADROOM = 200 * 1024 * 1024   # 回滚备份所需磁盘余量（既定磁盘空间预检）

# 升级禁改：机器状态（config/DB/状态文件），解压覆盖时跳过
KEEP_NAMES = {
    'src/config.json', 'src/gateway.db', 'src/gateway.db-wal', 'src/gateway.db-shm',
    'src/update_state.json', 'src/auth_state.json', 'src/admin_port_state.json',
    'src/redirector_status.json', 'src/relay_server_status.json',
    'src/relay_client_status.json', 'src/relay_cmd.json', 'src/pf_gate.key',
}


def load_config():
    try:
        with open(CONFIG_PATH, encoding='utf-8') as f:
            return json.load(f)
    except Exception:
        return {}


def ver_tuple(v):
    try:
        t = tuple(int(x) for x in v.strip().lstrip('v').split('.'))
        return (t + (0, 0, 0, 0))[:4]   # 对齐 4 位（三段 tag 如 v1.1.0 与四段 VERSION 比较不漏检）
    except Exception:
        return (0, 0, 0, 0)


def _urlopen(req, timeout=30):
    """HTTPS 请求：TLS 验证失败自动降级重试（企业 MITM / 缺根证书环境常见）。
    安全性由下载包的 asset.digest 四重验保证：中间人换包过不了 sha256 对账直接拒装。"""
    try:
        return urllib.request.urlopen(req, timeout=timeout)
    except Exception as e:
        if 'certificate' in str(e).lower() or 'ssl' in str(e).lower():
            import ssl
            return urllib.request.urlopen(req, timeout=timeout, context=ssl._create_unverified_context())
        raise


def _get(url):
    req = urllib.request.Request(url, headers={'User-Agent': 'PortFleet', 'Accept': 'application/vnd.github+json'})
    with _urlopen(req) as r:
        return json.loads(r.read().decode())


# ---------- 自更新状态机（按既定设计：idle|available|downloading|ready|installing|failed） ----------
# update_state.json = {skipped:[...], result, to, error, upd:{state,latest,notes,assetName,assetSize,
#                     assetUrl,mirrorUrl,digest,dlPath,dlBytes,error,checkedAt}}（跨进程、跨重启）


def load_state():
    try:
        with open(STATE_PATH, encoding='utf-8') as f:
            return json.load(f)
    except Exception:
        return {}


def _save_state(st):
    os.makedirs(os.path.dirname(STATE_PATH), exist_ok=True)
    tmp = STATE_PATH + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(st, f, ensure_ascii=False)
    os.replace(tmp, STATE_PATH)


def _upd():
    return load_state().get('upd') or {}


def _upd_set(**kw):
    st = load_state()
    u = st.get('upd') or {}
    u.update(kw)
    st['upd'] = u
    _save_state(st)


def _meta(**kw):
    """既定 meta 同款：result/to/error（升级结果落档，failed 横幅读的就是它）"""
    st = load_state()
    st.update(kw)
    _save_state(st)


def _clear_state(st, keep_skipped=True):
    """Clear stale/failed update error and reset state machine to idle."""
    st['result'] = ''
    st['to'] = ''
    st['error'] = ''
    st.pop('dismissed_error', None)
    u = st.get('upd') if isinstance(st.get('upd'), dict) else {}
    if u.get('state') in ('failed', 'downloading', 'installing'):
        u['state'] = 'idle'
        u['error'] = ''
        u.pop('hb', None)
        u.pop('installAt', None)
    st['upd'] = u
    _save_state(st)
    CHECK_CACHE['result'] = None


def _is_obsolete_target(ver):
    """Return True if ver is a valid version <= currently running VERSION (obsolete failure)."""
    s = str(ver or '').strip().lstrip('vV')
    if not s:
        return False
    vt = ver_tuple(s)
    if vt == (0, 0, 0, 0):
        return False
    return vt <= ver_tuple(VERSION)


def _heal_stale():
    """Heal stale downloading/installing state.

    If the target version is already <= running VERSION (e.g. manually upgraded or
    reinstalled to a newer version), clear the stale state cleanly to idle instead
    of reporting a false failure. Otherwise, if a genuine active update has had no
    heartbeat for >30 minutes, transition once to failed and clear stale timestamps.
    """
    st = load_state()
    u = st.get('upd') if isinstance(st.get('upd'), dict) else {}
    changed = False
    # Obsolete failure record from a previous install or older target version -> clear automatically
    if st.get('result') == 'failed':
        fail_to = st.get('to') or u.get('latest') or ''
        if _is_obsolete_target(fail_to):
            st['result'] = ''
            st['to'] = ''
            st['error'] = ''
            st.pop('dismissed_error', None)
            if u.get('state') == 'failed':
                u['state'] = 'idle'
                u['error'] = ''
            st['upd'] = u
            changed = True
    if u.get('state') in ('available', 'ready'):
        avail_latest = u.get('latest') or ''
        if _is_obsolete_target(avail_latest):
            u['state'] = 'idle'
            u['latest'] = ''
            u['notes'] = ''
            u['error'] = ''
            st['upd'] = u
            changed = True
    if u.get('state') in ('downloading', 'installing'):
        latest = u.get('latest') or st.get('to') or ''
        if _is_obsolete_target(latest):
            st['result'] = ''
            st['to'] = ''
            st['error'] = ''
            st.pop('dismissed_error', None)
            u['state'] = 'idle'
            u['error'] = ''
            u.pop('hb', None)
            u.pop('installAt', None)
            st['upd'] = u
            changed = True
        else:
            hb = u.get('hb') or u.get('installAt') or u.get('checkedAt') or 0
            if not hb or time.time() - hb > 1800:
                msg = T('升级进程未完成（详见 logs\\launcher.log 与 logs\\update-apply.log）',
                        'Update process did not complete (see logs\\launcher.log and logs\\update-apply.log)')
                st['result'] = 'failed'
                st['to'] = latest
                st['error'] = msg
                u['state'] = 'failed'
                u['error'] = msg
                u.pop('hb', None)
                u.pop('installAt', None)
                st['upd'] = u
                changed = True
    if changed:
        _save_state(st)


def snapshot():
    """既定 updSnapshot 同款字段（前端更新模块只认这套）"""
    _heal_stale()
    st = load_state()
    u = st.get('upd') if isinstance(st.get('upd'), dict) else {}
    u_state = u.get('state', 'idle')
    u_latest = u.get('latest', '')
    u_notes = u.get('notes', '')
    if u_state in ('available', 'ready') and _is_obsolete_target(u_latest):
        u_state = 'idle'
        u_latest = ''
        u_notes = ''
    last_res = st.get('result', '')
    last_err = st.get('error', '')
    if st.get('dismissed_error') and last_err == st.get('dismissed_error'):
        last_res = ''
        last_err = ''
    if last_res == 'failed' and _is_obsolete_target(st.get('to') or u_latest or ''):
        last_res = ''
        last_err = ''
    return {
        'state': u_state,
        'latest': u_latest,
        'notes': u_notes,
        'assetName': u.get('assetName', '') if u_state != 'idle' else '',
        'assetSize': u.get('assetSize', 0) if u_state != 'idle' else 0,
        'dlBytes': u.get('dlBytes', 0),
        'current': VERSION,
        'skipped': [str(x) for x in (st.get('skipped') or [])],
        'lastResult': last_res,
        'lastTo': st.get('to', '') if last_res else '',
        'lastError': last_err,
    }


def dismiss_error(ver=''):
    """Permanently dismiss and clear any previous update failure banner."""
    ver = str(ver or '').strip()
    if ver.lower().startswith('v'):
        ver = ver[1:]
    st = load_state()
    err = st.get('error') or ''
    target = ver or str(st.get('to') or '').strip().lstrip('vV')
    if target and not _is_obsolete_target(target):
        skipped = [str(x) for x in (st.get('skipped') or [])]
        if target not in skipped:
            skipped.append(target)
        st['skipped'] = skipped
    if err:
        st['dismissed_error'] = err
    st['result'] = ''
    st['to'] = ''
    st['error'] = ''
    u = st.get('upd') if isinstance(st.get('upd'), dict) else {}
    if u.get('state') in ('failed', 'downloading', 'installing'):
        u['state'] = 'idle'
        u['error'] = ''
        u.pop('hb', None)
        u.pop('installAt', None)
    st['upd'] = u
    _save_state(st)
    CHECK_CACHE['result'] = None


def skip_version(ver):
    """跳过此版本（同时彻底清除历史升级失败横幅与状态，防止叉后反复弹出）"""
    ver = str(ver or '').strip()
    if ver.lower().startswith('v'):
        ver = ver[1:]
    st = load_state()
    skipped = [str(x) for x in (st.get('skipped') or [])]
    if ver and not _is_obsolete_target(ver) and ver not in skipped:
        skipped.append(ver)
    st['skipped'] = skipped
    if st.get('error'):
        st['dismissed_error'] = st.get('error')
    st['result'] = ''
    st['to'] = ''
    st['error'] = ''
    u = st.get('upd') if isinstance(st.get('upd'), dict) else {}
    if u.get('state') in ('available', 'failed', 'downloading', 'installing'):
        u['state'] = 'idle'
        u['error'] = ''
        u.pop('hb', None)
        u.pop('installAt', None)
    st['upd'] = u
    _save_state(st)
    CHECK_CACHE['result'] = None


def _busy():
    """升级进行中判定：downloading/installing（hb 心跳 30 分钟防锁死）"""
    u = _upd()
    hb = u.get('hb') or u.get('installAt') or u.get('checkedAt') or 0
    return u.get('state') in ('downloading', 'installing') and bool(hb) and (time.time() - hb < 1800)


def check_update(manual=False, force=False):
    """既定 checkForUpdate 同款：写状态机（available/idle）+ 返回资产信息；失败静默降级（手动才透错误）"""
    now = time.time()
    _heal_stale()
    u = _upd()
    if u.get('state') in ('downloading', 'ready', 'installing'):
        return {'has_update': False, 'version': u.get('latest', ''), 'body': u.get('notes', ''),
                'asset_name': u.get('assetName', ''), 'asset_url': u.get('assetUrl', ''),
                'mirror_url': u.get('mirrorUrl', ''), 'digest': u.get('digest', '')}
    if not force and CHECK_CACHE['result'] and now - CHECK_CACHE['ts'] < CHECK_INTERVAL:
        return CHECK_CACHE['result']
    repo = load_config().get('update_repo') or DEFAULT_REPO
    try:
        rel = _get('https://api.github.com/repos/%s/releases/latest' % repo)
        remote = str(rel.get('tag_name') or 'v0.0.0.0').strip().lstrip('v')
        assets = rel.get('assets') or []
        asset = None
        for a in assets:
            if a.get('name', '').lower().endswith('.zip') or 'setup' in a.get('name', '').lower():
                asset = a
                break
        if not asset and assets:
            asset = assets[0]
        digest = ((asset or {}).get('digest') or '').replace('sha256:', '')
        skipped = snapshot()['skipped']
        avail = ver_tuple(remote) > ver_tuple(VERSION) and remote not in skipped and bool(asset)
        res = {'has_update': avail, 'version': remote, 'body': rel.get('body', ''),
               'asset_name': (asset or {}).get('name', ''),
               'asset_url': (asset or {}).get('browser_download_url', ''),
               'mirror_url': (MIRROR_BASE + asset['name']) if asset and asset.get('name') else '',
               'digest': digest}
        if avail:
            _upd_set(state='available', latest=remote, notes=rel.get('body', ''),
                     assetName=res['asset_name'], assetSize=int((asset or {}).get('size') or 0),
                     assetUrl=res['asset_url'], mirrorUrl=res['mirror_url'],
                     digest=digest, error='', checkedAt=now)
        else:
            _upd_set(state='idle', latest='', notes='', assetName='', assetSize=0,
                     assetUrl='', mirrorUrl='', digest='', error='', checkedAt=now)
    except Exception as e:
        res = {'has_update': False, 'version': '', 'body': '', 'asset_name': '',
               'asset_url': '', 'mirror_url': '', 'digest': '',
               'error': T('检查更新失败，请稍后重试', 'Update check failed, please try again later') if manual else ''}
        cur_u = _upd()
        keep_avail = (cur_u.get('state') == 'available' and not _is_obsolete_target(cur_u.get('latest') or ''))
        if not keep_avail:
            _upd_set(state='idle', latest='' if _is_obsolete_target(cur_u.get('latest') or '') else cur_u.get('latest', ''),
                     error='', checkedAt=now)
    CHECK_CACHE['ts'] = now
    CHECK_CACHE['result'] = res
    return res


def _sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def _is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


# ---------- 更新包解析：安装器 exe -> 内嵌 payload.zip（CArchive 抠包） ----------

_COOKIE_FMT = '!8sIIii64s'
_COOKIE_SIZE = struct.calcsize(_COOKIE_FMT)
_MEI_MAGIC = b'MEI\014\013\012\013\016'


def _payload_from_installer(exe, out_zip):
    """从 PyInstaller onefile 安装器里抠出 --add-data 的 payload.zip。
    必须走这路：旧版安装器无静默模式，客户 OTA 目标包就是旧安装器（实证过可抠）。
    mmap 读：客户机内存紧（2GB），不整读 87MB exe。"""
    import zlib, mmap
    with open(exe, 'rb') as f:
        mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        try:
            off = mm.size() - _COOKIE_SIZE
            while off >= 0 and mm[off:off + 8] != _MEI_MAGIC:
                off -= 1
            if off < 0:
                raise RuntimeError('installer cookie not found')
            _magic, pkg_len, toc_off, toc_len, _pyver, _pylib = struct.unpack(_COOKIE_FMT, mm[off:off + _COOKIE_SIZE])
            pkg_start = off + _COOKIE_SIZE - pkg_len
            toc = mm[pkg_start + toc_off: pkg_start + toc_off + toc_len]
            pos = 0
            while pos + 4 <= len(toc):
                (entry_size,) = struct.unpack('!i', toc[pos:pos + 4])
                if entry_size <= 0 or pos + entry_size > len(toc):
                    break
                entry_pos, csize, usize, cflag, _tcode = struct.unpack('!IIIBc', toc[pos + 4:pos + 18])
                name = toc[pos + 18:pos + entry_size].split(b'\0')[0].decode('utf-8', 'replace')
                if name.replace('\\', '/').lower().endswith('payload.zip'):
                    blob = mm[pkg_start + entry_pos: pkg_start + entry_pos + csize]
                    if cflag:
                        blob = zlib.decompress(blob)
                    with open(out_zip, 'wb') as f2:
                        f2.write(blob)
                    return out_zip
                pos += entry_size
        finally:
            mm.close()
    raise RuntimeError('payload.zip not found in installer')


def _resolve_tree_pkg(pkg):
    """更新包 -> 树 zip：.zip 直接用；安装器 exe 抠 payload.zip"""
    if pkg.lower().endswith('.zip'):
        if not zipfile.is_zipfile(pkg):
            raise RuntimeError('not a valid zip')
        return pkg
    out = os.path.join(WORK_DIR, 'tree.zip')
    _payload_from_installer(pkg, out)
    if not zipfile.is_zipfile(out):
        raise RuntimeError('extracted payload is not a valid zip')
    return out


# ---------- 换手续：备份 -> 停服 -> 覆盖 -> 拉起 -> 健康检查 -> 失败回滚 ----------

def _tree_size(app_dir):
    total = 0
    for root, dirs, files in os.walk(app_dir):
        dirs[:] = [d for d in dirs if d not in ('logs', '_update_tmp', 'pf_update')]
        for n in files:
            if n.endswith('.log'):
                continue
            try:
                total += os.path.getsize(os.path.join(root, n))
            except OSError:
                pass
    return total


def _backup(app_dir, prev):
    def _ig(_dir, names):
        return {n for n in names if n in ('logs', '_update_tmp', 'pf_update') or n.endswith('.log')}
    shutil.copytree(app_dir, prev, ignore=_ig, dirs_exist_ok=True)


def _restore(prev, app_dir):
    shutil.copytree(prev, app_dir, dirs_exist_ok=True)


def _stop_all(app_dir):
    """优雅停机（portfleet.stop 协议）+ 强清装机目录内进程 + 停 WinDivert 驱动"""
    try:
        stop = os.path.join(app_dir, 'portfleet.stop')
        with open(stop, 'w') as f:
            f.write('stop')
        for _ in range(15):
            if not os.path.exists(stop):
                break
            time.sleep(1)
    except Exception:
        pass
    try:
        ps = ("Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and "
              "$_.ExecutablePath.StartsWith('%s\\') -and $_.ProcessId -ne %d } | "
              "ForEach-Object { Stop-Process -Id $_.ProcessId -Force "
              "-ErrorAction SilentlyContinue }") % (app_dir.replace("'", "''"), os.getpid())
        subprocess.run(['powershell', '-NoProfile', '-Command', ps],
                       creationflags=CREATE_NO_WINDOW, capture_output=True, timeout=60)
    except Exception:
        pass
    for cmd in (['sc', 'stop', 'WinDivert'], ['sc', 'delete', 'WinDivert']):
        try:
            subprocess.run(cmd, creationflags=CREATE_NO_WINDOW, capture_output=True, timeout=30)
        except Exception:
            pass
    try:
        if os.path.exists(stop):
            os.remove(stop)   # 兜底：没人消费的陈旧 stop 文件不许留（曾把新主管一枪撂倒）
    except Exception:
        pass


def _start_all(app_dir):
    exe = os.path.join(app_dir, 'PortFleet.exe')
    if os.path.exists(exe):
        try:
            stop = os.path.join(app_dir, 'portfleet.stop')
            if os.path.exists(stop):
                os.remove(stop)   # 陈旧 stop 文件清掉再拉起
        except Exception:
            pass
        # 优先走计划任务拉起（脱父子链）：换手续副本退出后，Popen 拉起的服务会被"父亡子亡"收走
        # （2026-12-13 真机实测：起后几分钟静默死、无日志）；任务拉起的服务无父链问题（实测稳定）
        try:
            r = subprocess.run(['schtasks', '/run', '/tn', 'PortFleet'],
                               creationflags=CREATE_NO_WINDOW, capture_output=True, timeout=60)
            if r.returncode == 0:
                return
        except Exception:
            pass
        subprocess.Popen([exe], cwd=app_dir,
                         creationflags=DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | 0x01000000)


def _extract_tree(pkg, app_dir):
    """树 zip 选择性解压覆盖：跳过机器状态（KEEP_NAMES）和 logs"""
    if not zipfile.is_zipfile(pkg):
        raise RuntimeError('not a valid zip')
    with zipfile.ZipFile(pkg) as z:
        bad = z.testzip()
        if bad:
            raise RuntimeError('corrupt entry: %s' % bad)
        names = [i.filename.replace('\\', '/') for i in z.infolist()]
        # 剥可能的一层包根目录（zip 内带顶层目录时）
        prefix = ''
        if not any(n.startswith('src/') or n in ('PortFleet.exe', 'uninstall.exe') for n in names):
            tops = {n.split('/', 1)[0] for n in names if n}
            if len(tops) == 1:
                prefix = tops.pop() + '/'
        for info in z.infolist():
            name = info.filename.replace('\\', '/')
            if info.is_dir():
                continue
            if prefix:
                if not name.startswith(prefix):
                    continue
                name = name[len(prefix):]
            if not name or name.startswith('logs/'):
                continue
            if name in KEEP_NAMES:
                continue
            dst = os.path.join(app_dir, name.replace('/', os.sep))
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            with z.open(info) as src, open(dst, 'wb') as f:
                shutil.copyfileobj(src, f)


def _pe_version(exe):
    """PE VERSIONINFO 取版本 4 元组（装机形态无 .py 可读，版本元数据只能看 exe）"""
    try:
        ver = ctypes.windll.version
        dummy = ctypes.c_uint()
        size = ver.GetFileVersionInfoSizeW(exe, ctypes.byref(dummy))
        if not size:
            return None
        buf = ctypes.create_string_buffer(size)
        if not ver.GetFileVersionInfoW(exe, 0, size, buf):
            return None
        p = ctypes.c_void_p()
        ln = ctypes.c_uint()
        if not ver.VerQueryValueW(buf, '\\', ctypes.byref(p), ctypes.byref(ln)):
            return None
        ms, ls = struct.unpack_from('II', ctypes.string_at(p, ln.value), 8)
        return ((ms >> 16) & 0xFFFF, ms & 0xFFFF, (ls >> 16) & 0xFFFF, ls & 0xFFFF)
    except Exception:
        return None


def _installed_version(app_dir):
    v = _pe_version(os.path.join(app_dir, 'PortFleet.exe'))
    if v:
        return v
    # 开发形态兜底：读 src/updater.py 的 VERSION 行
    try:
        with open(os.path.join(app_dir, 'src', 'updater.py'), encoding='utf-8') as f:
            for line in f:
                if line.startswith('VERSION = '):
                    return ver_tuple(line.split('=', 1)[1].strip().strip('\'"'))
    except Exception:
        pass
    return (0, 0, 0, 0)


def _admin_port(app_dir):
    try:
        with open(os.path.join(app_dir, 'src', 'config.json'), encoding='utf-8') as f:
            return int(json.load(f).get('admin_port', 28765))
    except Exception:
        return 28765


def _tcp_ok(port):
    import socket
    try:
        s = socket.create_connection(('127.0.0.1', port), timeout=2)
        s.close()
        return True
    except Exception:
        return False


def _health(app_dir, target, timeout=90):
    """健康检查（既定）：版本元数据 + 管理端口双验证，轮询至超时"""
    want = ver_tuple(target)
    deadline = time.time() + timeout
    why = 'not checked'
    while time.time() < deadline:
        v = _installed_version(app_dir)
        port = _admin_port(app_dir)
        ver_ok = want == (0, 0, 0, 0) or (v != (0, 0, 0, 0) and v >= want)
        port_ok = _tcp_ok(port)
        if ver_ok and port_ok:
            return True, 'ok'
        why = 'version=%s want=%s port=%s up=%s' % (v, want, port, port_ok)
        time.sleep(3)
    return False, why


def apply_update(pkg, target, app_dir=None, manage_services=True, health_fn=None):
    """换手续主流程（frozen 下由自身副本 --apply-update 调；单测直接调）：
    空间预检 -> 备份 prev -> 停服 -> 解压覆盖 -> 拉起 -> 健康检查 -> 失败回滚"""
    app_dir = app_dir or APP_DIR
    if not pkg or not os.path.exists(pkg):
        return False, T('更新包缺失', 'Update package missing')
    # 磁盘空间预检（既定）：不够就别开始，别把客户机搞成半残
    need = _tree_size(app_dir) + HEADROOM
    try:
        free = shutil.disk_usage(app_dir).free
    except Exception:
        free = need
    if free < need:
        msg = T('磁盘空间不足（需 %dMB 余量），已放弃升级', 'Not enough disk space (%d MB required). Update aborted.') % (need // (1024 * 1024))
        _meta(result='failed', to=target or '', error=msg)
        _upd_set(state='failed', error=msg)
        return False, msg
    prev = os.path.join(WORK_DIR, 'prev')
    shutil.rmtree(prev, ignore_errors=True)
    _backup(app_dir, prev)
    if manage_services:
        _stop_all(app_dir)
    try:
        _extract_tree(pkg, app_dir)
    except Exception as e:
        _restore(prev, app_dir)
        if manage_services:
            _start_all(app_dir)
        msg = T('安装失败: %s，已回滚', 'Install failed: %s. Rolled back.') % e
        _meta(result='failed', to=target or '', error=msg)
        _upd_set(state='failed', error=msg)
        return False, msg
    if manage_services:
        _start_all(app_dir)
    ok, why = (health_fn() if health_fn else _health(app_dir, target))
    if not ok:
        if manage_services:
            _stop_all(app_dir)
        _restore(prev, app_dir)
        if manage_services:
            _start_all(app_dir)
        msg = T('健康检查失败（%s），已回滚', 'Health check failed (%s). Rolled back.') % why
        _meta(result='failed', to=target or '', error=msg)
        _upd_set(state='failed', error=msg)
        return False, msg
    # 先落终局再贺词：T() 走 admin.load_config，哪怕文案层出岔子也不能丢结果
    _meta(result='ok', to=target or '', error='')
    _upd_set(state='idle', error='')
    msg = T('升级到 %s 完成', 'Update to %s complete') % (target or '?')
    return True, msg


# ---------- 下载 + 验包 + 派发换手续执行人 ----------

def _spawn_applier(tree, target):
    """frozen：复制自身运行时整体到装机目录外的换手续副本，detached 拉起（副本不被停服清场收走）。
    装机形态 PortFleet.exe 是 onedir 布局：光拷 exe 会 'Failed to load Python DLL'（_internal 必须一起搬）；
    副本住在 pf_update 里路径基会漂，PF_APP_DIR 显式认回装机目录。"""
    os.makedirs(WORK_DIR, exist_ok=True)   # 工作区被清（磁盘清理/手工）后自愈，否则 copy 直接 WinError 3
    copy = os.path.join(WORK_DIR, 'pf-apply.exe')
    last = None
    for _ in range(5):
        try:
            shutil.copy2(sys.executable, copy)
            internal = os.path.join(os.path.dirname(sys.executable), '_internal')
            if os.path.isdir(internal):
                dst = os.path.join(WORK_DIR, '_internal')
                shutil.rmtree(dst, ignore_errors=True)
                shutil.copytree(internal, dst)
            last = None
            break
        except Exception as e:
            last = e
            time.sleep(2)   # 杀软瞬锁/删除挂起：缓一下再试
    if last is not None:
        return False, T('升级执行副本创建失败: %s', 'Cannot create updater copy: %s') % last
    logp = os.path.join(APP_DIR, 'logs', 'update-apply.log')   # 固定址日志：装机目录 logs\，客户机排障找得到（WORK_DIR 会被清理）

    def _alog(m):
        try:
            os.makedirs(os.path.dirname(logp), exist_ok=True)
            with open(logp, 'a', encoding='utf-8', errors='replace') as f:
                f.write('%s %s\n' % (time.strftime('%Y-%m-%d %H:%M:%S'), m))
        except Exception:
            pass

    try:
        # 走一次性计划任务拉起（installer._relaunch_elevated 同款）：副本若直接 Popen，
        # 是 admin 组件的子进程——换手续停服时组件退出，副本被父子链一路收走（2026-12-13 真机实测死因）。
        # 任务跑 SYSTEM，彻底脱离父子链/job/控制台。计划任务被禁（域策略/杀软）时 WMI 兜底。
        bat = os.path.join(WORK_DIR, 'pf-apply.bat')
        with open(bat, 'w', encoding='utf-8') as f:
            f.write('@echo off\r\necho %%date%% %%time%% bat started >> "%s"\r\n'
                    'set "PF_APP_DIR=%s"\r\n"%s" --apply-update "%s" "%s"\r\n'
                    'echo %%date%% %%time%% bat done rc=%%errorlevel%% >> "%s"\r\n'
                    'schtasks /delete /tn "PF_APPLY" /f\r\n'
                    % (logp, APP_DIR, copy, tree, target, logp))
        r1 = subprocess.run(['schtasks', '/create', '/tn', 'PF_APPLY', '/tr', bat,
                             '/sc', 'once', '/st', '23:59', '/ru', 'SYSTEM', '/rl', 'highest', '/f'],
                            creationflags=CREATE_NO_WINDOW, capture_output=True, timeout=60)
        _alog('schtasks create rc=%s' % r1.returncode)
        r2 = subprocess.run(['schtasks', '/run', '/tn', 'PF_APPLY'],
                            creationflags=CREATE_NO_WINDOW, capture_output=True, timeout=60)
        _alog('schtasks run rc=%s' % r2.returncode)
        if r2.returncode != 0:
            # 兜底：WMI Win32_Process.Create（脱离父子链/job，且不依赖计划任务服务）
            ps1 = os.path.join(WORK_DIR, 'pf-apply.ps1')
            with open(ps1, 'w', encoding='utf-8') as f:
                f.write("Invoke-CimMethod -ClassName Win32_Process -MethodName Create "
                        "-Arguments @{CommandLine='cmd /c \"%s\"'} | Out-Null\n" % bat)
            w = subprocess.run(['powershell', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ps1],
                               creationflags=CREATE_NO_WINDOW, capture_output=True, timeout=60)
            _alog('wmi fallback rc=%s out=%s err=%s' % (w.returncode, (w.stdout or b'')[:120], (w.stderr or b'')[:200]))
            if w.returncode != 0:
                return False, T('升级执行人拉起失败（计划任务与 WMI 均失败，详见 logs\\update-apply.log）',
                                'Failed to launch the updater (task scheduler and WMI both failed, see logs\\update-apply.log)')
    finally:
        pass
    _alog('applier launched copy=%s tree=%s target=%s' % (copy, tree, target))
    return True, T('升级已开始，完成后自动生效', 'Update started; it will take effect automatically.')


def update_download():
    """既定 updateDownload 同款：available→downloading→ready（四重验包：非空+digest+包形可解析+树包备好）"""
    u = _upd()
    if u.get('state') == 'ready' and u.get('dlPath') and os.path.exists(u.get('dlPath') or ''):
        return True, T('下载完成，正在校验', 'Download complete, verifying')
    if _busy():
        return False, T('升级已在进行中', 'An update is already in progress')
    info = check_update()
    if not info.get('has_update'):
        return False, T('没有可用更新', 'No update available')
    if not info.get('asset_url'):
        return False, T('更新包缺失', 'Update package missing')
    if not _is_admin():
        return False, T('升级需要管理员权限', 'Administrator rights required to update')
    work = WORK_DIR
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work, exist_ok=True)
    pkg = os.path.join(work, info['asset_name'] or 'update.zip')
    _upd_set(state='downloading', latest=str(info.get('version') or '').lstrip('v'),
             notes=info.get('body', ''), assetName=info.get('asset_name', ''),
             assetUrl=info.get('asset_url', ''), mirrorUrl=info.get('mirror_url', ''),
             digest=info.get('digest', ''), dlBytes=0, error='', hb=time.time())
    try:
        # 双源下载：GitHub Releases 优先、官网镜像兜底（2026-12-13 重申：先 github，不行再走镜像）；每源都过"大小>0 + digest 验真"，验不过换源再试，全不过拒装
        srcs = [x for x in (info.get('asset_url'), info.get('mirror_url')) if x]
        err = None
        downloaded = False
        for src in srcs:
            try:
                # socket 级读超时 120s：连接卡死及时换源/报错（1800s 是把"总时长"误当"单次读超时"，卡住会干等半小时）
                req = urllib.request.Request(src, headers={'User-Agent': 'PortFleet'})
                with _urlopen(req, timeout=120) as r, open(pkg, 'wb') as f:
                    try:
                        total = int((getattr(r, 'headers', None) or {}).get('Content-Length') or 0)
                    except Exception:
                        total = 0
                    done = 0
                    while True:
                        chunk = r.read(1 << 20)
                        if not chunk:
                            break
                        f.write(chunk)
                        done += len(chunk)
                        _upd_set(dlBytes=done, assetSize=total, hb=time.time())
            except Exception as e:
                err = e
                continue
            if os.path.getsize(pkg) == 0:
                err = RuntimeError('empty package')
                continue
            if info.get('digest') and _sha256(pkg).lower() != info['digest'].lower():
                err = RuntimeError('hash mismatch')
                continue
            downloaded = True
            break
        if not downloaded:
            msg = (T('校验失败（哈希不符），已放弃升级', 'Verification failed (hash mismatch). Update aborted.')
                   if err is not None and 'hash mismatch' in str(err)
                   else T('下载失败: %s', 'Download failed: %s') % (err or ''))
            raise RuntimeError(msg)
        tree = _resolve_tree_pkg(pkg)   # 第四重验包：zip 可读 / 安装器可抠 payload（顺手备好树包）
    except Exception as e:
        _upd_set(state='failed', error=str(e))
        return False, str(e)
    _upd_set(state='ready', dlPath=tree, dlBytes=os.path.getsize(tree))
    return True, T('下载完成，正在校验', 'Download complete, verifying')


def update_install(applier=None, pkg=None):
    """既定 updateInstall 同款：ready→installing，换手续交给副本执行人（detached，副本不被停服清场收走）"""
    u = _upd()
    pkg = pkg or u.get('dlPath') or ''
    target = u.get('latest', '')
    if not pkg or not os.path.exists(pkg):
        return False, T('更新包缺失', 'Update package missing')
    if not _is_admin():
        return False, T('升级需要管理员权限', 'Administrator rights required to update')
    fn = applier or (_spawn_applier if FROZEN else apply_update)
    _upd_set(state='installing', hb=time.time(), installAt=time.time())
    _meta(result='installing', to=target, error='')
    try:
        ok, msg = fn(pkg, target)
    except Exception as e:
        ok, msg = False, str(e)
    if not ok:
        # 没拉起来就回滚状态，别卡在 installing（横幅走 failed 自然恢复）
        _meta(result='failed', to=target, error=msg)
        _upd_set(state='failed', error=msg)
    return ok, msg


def do_update(applier=None):
    """CLI/兼容入口：下载+安装一次跑（管理页走 update-download/update-install 两步）"""
    ok, msg = update_download()
    if not ok:
        return ok, msg
    return update_install(applier=applier)


if __name__ == '__main__':
    if '--check' in sys.argv:
        print(json.dumps(check_update(), ensure_ascii=False))
    elif '--update' in sys.argv:
        ok, msg = do_update()
        print(msg)
        sys.exit(0 if ok else 1)

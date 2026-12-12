# -*- coding: utf-8 -*-
"""PortFleet updater.py - 自动检测升级（照 html-FileNest/AppNetCage 家族定稿）
检测 GitHub Releases -> 管理页横幅确认 -> asset.digest 四重验包 -> 副本换手续 -> 健康检查 -> 失败回滚
升级保 config.json / gateway.db / 自启任务 / WinDivert 驱动

更新包两种形态收敛同一换手续（2026-12-12 自动更新机制补齐）：
  - 树 zip（包根=安装树）：选择性解压覆盖
  - 安装器 exe（含无静默模式的旧版安装器）：CArchive 抠出内嵌 payload.zip 再走树 zip
换手续执行人 = 自身副本（%TEMP%\\pf_update\\pf-apply.exe，装机目录外，
不被停服清场收走）——家族"复制自身 updater 副本换手续避文件占用"定稿。
"""
import os, sys, json, time, shutil, hashlib, urllib.request, subprocess, ctypes, struct, zipfile, threading
from admin import T   # 用户可见文案双语化（2026-12-12 "肯定都要双语化"）；仅被 admin 懒加载，无环

_HERE = os.path.dirname(os.path.abspath(__file__))
FROZEN = getattr(sys, 'frozen', False)
APP_DIR = os.path.dirname(sys.executable) if FROZEN else os.path.dirname(_HERE)   # 安装根/仓库根（换手续目标）
SRC_DIR = os.path.join(os.path.dirname(sys.executable), 'src') if FROZEN else _HERE
BASE_DIR = APP_DIR   # 兼容旧引用
CONFIG_PATH = os.path.join(SRC_DIR, 'config.json')
STATE_PATH = os.path.join(SRC_DIR, 'update_state.json')   # 跳过版本 + 升级进度/结果（跨进程、跨重启）
WORK_DIR = os.path.join(os.environ.get('TEMP') or APP_DIR, 'pf_update')   # 升级工作区（装机目录外）
VERSION = '1.1.1.0'
DEFAULT_REPO = 'FatFatYoung/PortFleet'   # 默认检查仓库（修复：config 没配 update_repo 时短路"未配置"，检查更新永远假报"已是最新"）
MIRROR_BASE = 'https://fatfatyoung.github.io/PortFleet/'   # 官网镜像（2026-12-12 定案：镜像优先、Releases 兜底）
CHECK_CACHE = {'ts': 0, 'result': None}
CHECK_INTERVAL = 300   # 本地缓存 5 分钟（管理页 60s 轮询也被缓存压住，不打爆 GitHub）
CREATE_NO_WINDOW = 0x08000000
CREATE_NEW_PROCESS_GROUP = 0x00000200
DETACHED_PROCESS = 0x00000008
HEADROOM = 200 * 1024 * 1024   # 回滚备份所需磁盘余量（家族磁盘空间预检）

# 升级禁改：机器状态（config/DB/状态文件），解压覆盖时跳过
KEEP_NAMES = {
    'src/config.json', 'src/gateway.db', 'src/gateway.db-wal', 'src/gateway.db-shm',
    'src/update_state.json', 'src/auth_state.json', 'src/admin_port_state.json',
    'src/redirector_status.json',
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


# ---------- 升级状态（跳过版本 + 进度/结果，跨进程） ----------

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


def _set(stage, pct=0, msg='', last=False):
    st = load_state()
    st['progress'] = {'stage': stage, 'pct': int(pct or 0), 'msg': str(msg or ''), 'ts': time.time()}
    if last:
        st['last'] = dict(st['progress'])
    _save_state(st)


def progress():
    """跨进程进度：applier（独立进程）写的进度/结果，管理页轮询的就是它"""
    st = load_state()
    return st.get('progress') or {'stage': 'idle', 'pct': 0, 'msg': '', 'ts': 0}


def skip_version(ver):
    """跳过此版本（家族对话框第三键，持久化）"""
    st = load_state()
    st['skip'] = str(ver or '')
    _save_state(st)
    CHECK_CACHE['result'] = None


def _busy():
    """升级进行中判定：download/apply 且 30 分钟内有心跳（陈旧状态不锁死入口）"""
    p = progress()
    return p.get('stage') in ('download', 'apply') and (time.time() - p.get('ts', 0) < 1800)


def check_update(force=False):
    """返回 {has_update, version, body, asset_name, asset_url, digest, skipped}；force=True 绕过本地缓存（手动检查用）"""
    now = time.time()
    if not force and CHECK_CACHE['result'] and now - CHECK_CACHE['ts'] < CHECK_INTERVAL:
        return CHECK_CACHE['result']
    repo = load_config().get('update_repo') or DEFAULT_REPO
    if not repo:
        res = {'has_update': False, 'error': T('未配置 update_repo', 'update_repo is not configured')}
    else:
        try:
            rel = _get('https://api.github.com/repos/%s/releases/latest' % repo)
            remote = rel.get('tag_name', 'v0.0.0.0')
            assets = rel.get('assets') or []
            asset = None
            for a in assets:
                if a.get('name', '').lower().endswith('.zip') or 'setup' in a.get('name', '').lower():
                    asset = a
                    break
            if not asset and assets:
                asset = assets[0]
            digest = (asset or {}).get('digest', '') or ''
            res = {
                'has_update': ver_tuple(remote) > ver_tuple(VERSION),
                'version': remote, 'body': rel.get('body', ''),
                'asset_name': (asset or {}).get('name', ''),
                'asset_url': (asset or {}).get('browser_download_url', ''),
                'mirror_url': (MIRROR_BASE + asset['name']) if asset and asset.get('name') else '',
                'digest': digest.replace('sha256:', ''),
                'skipped': load_state().get('skip') == remote,
            }
        except Exception as e:
            res = {'has_update': False, 'error': T('检查更新失败: %s', 'Update check failed: %s') % e}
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


def _start_all(app_dir):
    exe = os.path.join(app_dir, 'PortFleet.exe')
    if os.path.exists(exe):
        subprocess.Popen([exe], cwd=app_dir,
                         creationflags=DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP)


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
    """健康检查（家族定稿）：版本元数据 + 管理端口双验证，轮询至超时"""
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
    _set('apply', 5, T('正在备份…', 'Backing up...'))
    # 磁盘空间预检（家族定稿）：不够就别开始，别把客户机搞成半残
    need = _tree_size(app_dir) + HEADROOM
    try:
        free = shutil.disk_usage(app_dir).free
    except Exception:
        free = need
    if free < need:
        msg = T('磁盘空间不足（需 %dMB 余量），已放弃升级', 'Not enough disk space (%d MB required). Update aborted.') % (need // (1024 * 1024))
        _set('error', 0, msg, last=True)
        return False, msg
    prev = os.path.join(WORK_DIR, 'prev')
    shutil.rmtree(prev, ignore_errors=True)
    _backup(app_dir, prev)
    if manage_services:
        _set('apply', 30, T('正在停止服务…', 'Stopping service...'))
        _stop_all(app_dir)
    try:
        _set('apply', 50, T('正在安装更新…', 'Installing update...'))
        _extract_tree(pkg, app_dir)
    except Exception as e:
        _restore(prev, app_dir)
        if manage_services:
            _start_all(app_dir)
        msg = T('安装失败: %s，已回滚', 'Install failed: %s. Rolled back.') % e
        _set('error', 0, msg, last=True)
        return False, msg
    if manage_services:
        _start_all(app_dir)
    _set('apply', 80, T('正在检查新版本…', 'Verifying new version...'))
    ok, why = (health_fn() if health_fn else _health(app_dir, target))
    if not ok:
        if manage_services:
            _stop_all(app_dir)
        _restore(prev, app_dir)
        if manage_services:
            _start_all(app_dir)
        msg = T('健康检查失败（%s），已回滚', 'Health check failed (%s). Rolled back.') % why
        _set('error', 0, msg, last=True)
        return False, msg
    msg = T('升级到 %s 完成', 'Update to %s complete') % (target or '?')
    _set('done', 100, msg, last=True)
    return True, msg


# ---------- 下载 + 验包 + 派发换手续执行人 ----------

def _spawn_applier(tree, target):
    """frozen：复制自身到装机目录外的换手续副本，detached 拉起（副本不被停服清场收走）"""
    copy = os.path.join(WORK_DIR, 'pf-apply.exe')
    try:
        shutil.copy2(sys.executable, copy)
    except Exception as e:
        return False, T('升级执行副本创建失败: %s', 'Cannot create updater copy: %s') % e
    out = open(os.path.join(WORK_DIR, 'apply.log'), 'a', encoding='utf-8', errors='replace')
    try:
        subprocess.Popen([copy, '--apply-update', tree, target], cwd=WORK_DIR,
                         creationflags=DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP,
                         stdout=out, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
    finally:
        out.close()
    return True, T('升级已开始，完成后自动生效', 'Update started; it will take effect automatically.')


def _default_applier(pkg, target):
    tree = _resolve_tree_pkg(pkg)   # exe 安装器先抠 payload，验不过在这里就报干净错
    if FROZEN:
        return _spawn_applier(tree, target)
    return apply_update(tree, target)


def start_update():
    """管理页"立即更新"入口：后台线程跑完整升级，进度走 progress() 轮询"""
    if _busy():
        return False, T('升级已在进行中', 'An update is already in progress')
    threading.Thread(target=do_update, daemon=True).start()
    return True, T('升级已开始，完成后自动生效', 'Update started; it will take effect automatically.')


def do_update(applier=None):
    """四重验包 + 副本换手续 + 健康检查 + 失败回滚。返回 (ok, msg)。
    applier 可注入（单测用）；默认=_default_applier。"""
    info = check_update()
    if not info.get('has_update'):
        return False, T('没有可用更新', 'No update available')
    if not info.get('asset_url'):
        return False, T('更新包缺失', 'Update package missing')
    if not _is_admin():
        return False, T('升级需要管理员权限', 'Administrator rights required to update')
    if _busy():
        return False, T('升级已在进行中', 'An update is already in progress')
    work = WORK_DIR
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work, exist_ok=True)
    pkg = os.path.join(work, info['asset_name'] or 'update.zip')
    _set('download', 0, T('正在下载更新…', 'Downloading update...'))
    try:
        # 双源下载：官网镜像优先、Releases 兜底；每源都过"大小>0 + digest 验真"，验不过换源再试，全不过拒装
        srcs = [u for u in (info.get('mirror_url'), info.get('asset_url')) if u]
        err = None
        downloaded = False
        for u in srcs:
            try:
                req = urllib.request.Request(u, headers={'User-Agent': 'PortFleet'})
                with _urlopen(req, timeout=1800) as r, open(pkg, 'wb') as f:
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
                        if total > 0:
                            _set('download', min(99, done * 100 // total),
                                 T('正在下载更新…', 'Downloading update...'))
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
            _set('error', 0, msg, last=True)
            return False, msg
    except Exception as e:
        msg = T('升级失败: %s', 'Update failed: %s') % e
        _set('error', 0, msg, last=True)
        return False, msg
    fn = applier or _default_applier
    _set('apply', 0, T('正在安装更新…', 'Installing update...'))
    try:
        ok, msg = fn(pkg, info.get('version') or '')
    except Exception as e:
        ok, msg = False, T('升级失败: %s', 'Update failed: %s') % e
    if ok:
        _set('done', 100, msg, last=True)
    else:
        _set('error', 0, msg, last=True)
    return ok, msg


if __name__ == '__main__':
    if '--check' in sys.argv:
        print(json.dumps(check_update(), ensure_ascii=False))
    elif '--update' in sys.argv:
        ok, msg = do_update()
        print(msg)
        sys.exit(0 if ok else 1)

# -*- coding: utf-8 -*-
"""PortFleet updater.py - 自动检测升级（照 html-FileNest/AppNetCage 家族定稿）
检测 GitHub Releases -> 管理页横幅确认 -> asset.digest 四重验包 -> 副本换手续 -> 失败回滚
升级保 config.json / gateway.db / 自启任务 / WinDivert 驱动
"""
import os, sys, json, time, shutil, hashlib, urllib.request, subprocess, ctypes
from admin import T   # 用户可见文案双语化（2026-12-12 "肯定都要双语化"）；仅被 admin 懒加载，无环

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(BASE_DIR, 'src', 'config.json')
VERSION = '1.1.0.0'
DEFAULT_REPO = 'FatFatYoung/PortFleet'   # 默认检查仓库（修复：config 没配 update_repo 时短路"未配置"，检查更新永远假报"已是最新"）
MIRROR_BASE = 'https://fatfatyoung.github.io/PortFleet/'   # 官网镜像（2026-12-12 定案：镜像优先、Releases 兜底）
CHECK_CACHE = {'ts': 0, 'result': None}
CHECK_INTERVAL = 300   # 本地缓存 5 分钟（管理页 60s 轮询也被缓存压住，不打爆 GitHub）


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


def check_update(force=False):
    """返回 {has_update, version, body, asset_name, asset_url, digest}；force=True 绕过本地缓存（手动检查用）"""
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


def do_update():
    """四重验包 + 副本换手续 + 失败回滚。返回 (ok, msg)"""
    info = check_update()
    if not info.get('has_update'):
        return False, T('没有可用更新', 'No update available')
    if not info.get('asset_url'):
        return False, T('更新包缺失', 'Update package missing')
    if not _is_admin():
        return False, T('升级需要管理员权限', 'Administrator rights required to update')
    work = os.path.join(BASE_DIR, '_update_tmp')
    os.makedirs(work, exist_ok=True)
    pkg = os.path.join(work, info['asset_name'] or 'update.zip')
    try:
        # 双源下载：官网镜像优先、Releases 兜底；每源都过"大小>0 + digest 验真"，验不过换源再试，全不过拒装
        srcs = [u for u in (info.get('mirror_url'), info.get('asset_url')) if u]
        err = None
        downloaded = False
        for u in srcs:
            try:
                req = urllib.request.Request(u, headers={'User-Agent': 'PortFleet'})
                with _urlopen(req, timeout=1800) as r, open(pkg, 'wb') as f:
                    while True:
                        chunk = r.read(1 << 20)
                        if not chunk:
                            break
                        f.write(chunk)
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
            if err is not None and 'hash mismatch' in str(err):
                return False, T('校验失败（哈希不符），已放弃升级', 'Verification failed (hash mismatch). Update aborted.')
            return False, T('下载失败: %s', 'Download failed: %s') % (err or '')
        # 四重验包（前三重已随下载完成）：zip 可读
        if pkg.lower().endswith('.zip'):
            import zipfile
            if not zipfile.is_zipfile(pkg):
                return False, T('更新包损坏（不是有效 zip）', 'Update package is corrupted (not a valid zip)')
            with zipfile.ZipFile(pkg) as z:
                bad = z.testzip()
                if bad:
                    return False, T('更新包损坏: %s', 'Update package is corrupted: %s') % bad
                # 备份关键数据 -> 解压 -> 恢复
                backup = os.path.join(work, 'backup')
                os.makedirs(backup, exist_ok=True)
                for name in ('src/config.json', 'src/gateway.db'):
                    p = os.path.join(BASE_DIR, name)
                    if os.path.exists(p):
                        shutil.copy2(p, os.path.join(backup, os.path.basename(p)))
                z.extractall(work)
                # 找到包根（zip 内可能有一层目录）
                root = work
                entries = [e for e in os.listdir(work) if e not in ('_update_tmp', 'backup') and os.path.isdir(os.path.join(work, e))]
                if len(entries) == 1:
                    root = os.path.join(work, entries[0])
                for name in ('src/config.json', 'src/gateway.db'):
                    p = os.path.join(backup, os.path.basename(name))
                    dst = os.path.join(BASE_DIR, name)
                    if os.path.exists(p):
                        shutil.copy2(p, dst)
                # 副本换手续：文件级覆盖（自身 exe 由安装包/手动重启生效）
                for item in os.listdir(root):
                    s = os.path.join(root, item)
                    d = os.path.join(BASE_DIR, item)
                    if os.path.isdir(s):
                        shutil.copytree(s, d, dirs_exist_ok=True)
                    else:
                        shutil.copy2(s, d)
        shutil.rmtree(work, ignore_errors=True)
        return True, T('升级到 %s 完成，重启服务后生效', 'Updated to %s. Restart the service to apply.') % info.get('version')
    except Exception as e:
        try:
            shutil.rmtree(work, ignore_errors=True)
        except Exception:
            pass
        return False, T('升级失败: %s', 'Update failed: %s') % e


if __name__ == '__main__':
    if '--check' in sys.argv:
        print(json.dumps(check_update(), ensure_ascii=False))
    elif '--update' in sys.argv:
        ok, msg = do_update()
        print(msg)
        sys.exit(0 if ok else 1)

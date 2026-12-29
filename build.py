# -*- coding: utf-8 -*-
"""PortFleet build.py - 一键构建链（产物=dist/PortFleet.exe 一份即止）
1) bun build --compile src/gateway.js -> dist/gateway.exe
2) PyInstaller --onedir -> dist/PortFleet/（主程序多子命令）
3) 组装 payload（主程序 + src 资源 + gateway.exe）-> 7z 压缩
4) PyInstaller --onefile installer -> dist/PortFleet.exe（双击静默安装）
5) 中间物全部冲回收站
"""
import os, sys, subprocess, shutil, json, re, zipfile, tempfile, marshal

BASE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(BASE, 'src')
DIST = os.path.join(BASE, 'dist')
BUILD = os.path.join(BASE, 'build')
BUN = os.path.expanduser(r'~\.bun\bin\bun.exe')
SZ = r'C:\Program Files\7-Zip\7z.exe'
PY = sys.executable


def run(cmd, **kw):
    print('+', ' '.join(cmd)[:150])
    r = subprocess.run(cmd, cwd=BASE, timeout=1800, **kw)
    if r.returncode != 0:
        print('BUILD FAIL:', cmd[0])
        sys.exit(1)


def trash(path):
    import subprocess as sp
    if not os.path.exists(path):
        return
    ps = ('Add-Type -AssemblyName Microsoft.VisualBasic; '
          'if (Test-Path -LiteralPath \'%s\') { '
          '[Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory('
          ' \'%s\',\'OnlyErrorDialogs\',\'SendToRecycleBin\') }' % (path, path))
    if os.path.isfile(path):
        ps = ps.replace('DeleteDirectory', 'DeleteFile')
    sp.run(['powershell', '-NoProfile', '-Command', ps], capture_output=True, timeout=300)


def assert_bundle_fresh():
    """打包新鲜度哨兵：烤进 exe 的 updater.apply_update 行号必须与 src 一致。
    防 PyInstaller 复用 src\\__pycache__ 旧 pyc 把修复前的旧代码烤进包（2026-12-12 事故）。"""
    import ast, marshal, types
    from PyInstaller.archive.readers import CArchiveReader, ZlibArchiveReader
    exe = os.path.join(DIST, 'PortFleet', 'PortFleet.exe')
    ar = CArchiveReader(exe)
    pyz_name = [n for n in ar.toc if 'PYZ' in n][0]
    tmp = os.path.join(DIST, '_freshchk.pyz')
    with open(tmp, 'wb') as f:
        f.write(ar.extract(pyz_name))
    z = ZlibArchiveReader(tmp)
    code = marshal.loads(z.extract('updater', '.'))
    bundle_ln = None
    for c in code.co_consts:
        if isinstance(c, types.CodeType) and c.co_name == 'apply_update':
            bundle_ln = c.co_firstlineno
    src_ln = None

    def _def_ln(tree, name):
        # pyc co_firstlineno=装饰器首行（有装饰器时），ast FunctionDef.lineno=def 行——统一取装饰器首行
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name == name:
                return node.decorator_list[0].lineno if node.decorator_list else node.lineno
        return None

    src_ln = _def_ln(ast.parse(open(os.path.join(SRC, 'updater.py'), encoding='utf-8').read()), 'apply_update')
    # admin 同款哨兵（2026-12-13 事故：v1.1.0.0 Release 烤进旧 admin.py，update-install 路由
    # 在包里 404，前端点了按钮永卡 Installing）——admin_update_install 行号必须与源码一致
    acode = marshal.loads(z.extract('admin', '.'))
    abundle_ln = None
    for c in acode.co_consts:
        if isinstance(c, types.CodeType) and c.co_name == 'admin_update_install':
            abundle_ln = c.co_firstlineno
    asrc_ln = _def_ln(ast.parse(open(os.path.join(SRC, 'admin.py'), encoding='utf-8').read()), 'admin_update_install')
    rs_code = marshal.loads(z.extract('relay_server', '.'))
    rc_code = marshal.loads(z.extract('relay_client', '.'))
    rs_src_ln = _def_ln(ast.parse(open(os.path.join(SRC, 'relay_server.py'), encoding='utf-8').read()), 'run_relay_server')
    rc_src_ln = _def_ln(ast.parse(open(os.path.join(SRC, 'relay_client.py'), encoding='utf-8').read()), 'run_relay_client')
    rs_b_ln = next((c.co_firstlineno for c in rs_code.co_consts if isinstance(c, types.CodeType) and c.co_name == 'run_relay_server'), None)
    rc_b_ln = next((c.co_firstlineno for c in rc_code.co_consts if isinstance(c, types.CodeType) and c.co_name == 'run_relay_client'), None)
    os.remove(tmp)
    print('freshness: bundle apply_update@%s vs src@%s' % (bundle_ln, src_ln))
    print('freshness: bundle admin_update_install@%s vs src@%s' % (abundle_ln, asrc_ln))
    print('freshness: bundle relay_server@%s vs src@%s, relay_client@%s vs src@%s' % (rs_b_ln, rs_src_ln, rc_b_ln, rc_src_ln))
    if bundle_ln != src_ln or abundle_ln != asrc_ln or rs_b_ln != rs_src_ln or rc_b_ln != rc_src_ln:
        print('BUILD FAIL: bundle code is STALE (pyc cache) - clean and rebuild')
        sys.exit(1)


def scrub_gateway_build_path(gw_exe):
    """Neutralize Bun-compiled __dirname build-machine path in gateway.exe (exact same byte length)."""
    data = bytearray(open(gw_exe, 'rb').read())
    esc_src = os.path.abspath(SRC).replace('\\', '\\\\').encode('ascii')
    needle = b'var __dirname = "' + esc_src + b'"'
    idx = data.find(needle)
    if idx != -1:
        repl = b'var __dirname = "C:\\\\PortFleet\\\\src"'
        pad = len(needle) - len(repl)
        if pad < 0:
            print('BUILD FAIL: gateway path replacement length overflow')
            sys.exit(1)
        repl = repl[:-1] + (b' ' * pad) + b'"'
        assert len(repl) == len(needle)
        data[idx:idx + len(needle)] = repl
        os.chmod(gw_exe, 0o666)
        with open(gw_exe, 'wb') as f:
            f.write(data)
        print('gateway.exe build path scrubbed at offset %d -> neutral C:\\PortFleet\\src' % idx)
    raw_check = open(gw_exe, 'rb').read()
    if esc_src in raw_check or os.path.abspath(SRC).encode('ascii') in raw_check:
        print('BUILD FAIL: gateway.exe still contains build machine path')
        sys.exit(1)


def remove_pycache_dirs(root_dir):
    removed = 0
    for cur, dirs, _ in os.walk(root_dir, topdown=False):
        if '__pycache__' in dirs:
            shutil.rmtree(os.path.join(cur, '__pycache__'), ignore_errors=True)
            removed += 1
    return removed


def assert_release_sanitized(installer_exe):
    """Release sanitization gate: unpack final installer exe, scan outer binary, inner payload files,
    and every module in PYZ-00.pyz; abort build if any private path, egress IP, internal name, or secret leaks."""
    import marshal
    from PyInstaller.archive.readers import CArchiveReader, ZlibArchiveReader
    sys.path.insert(0, SRC)
    import updater

    import getpass
    cur_user = (os.environ.get('USERNAME') or getpass.getuser() or '').strip().lower()
    ascii_words = [
        ('本机用户-Administrator', b'administrator'),
        ('本机目录-copaw', b'.copaw'),
        ('私有Python路径', b'appdata\\local\\programs\\python'),
        ('内部产品-FileNest', b'filenest'),
        ('内部产品-AppNetCage', b'appnetcage'),
        ('内部产品-htmlFileAgent', b'htmlfileagent'),
        ('内部产品-LocalReverse', b'localreverse'),
    ]
    regex_bytes = [
        ('私有路径-Users', rb'c:\\+users\\+(?!runneradmin\b)[a-z0-9._-]+'),
        ('凭据-ghp', rb'ghp_[A-Za-z0-9]{20,}'),
        ('凭据-github_pat', rb'github_pat_[A-Za-z0-9_]{20,}'),
        ('私钥头', rb'-----BEGIN [A-Z ]*PRIVATE KEY-----'),
    ]
    if cur_user and cur_user not in ('administrator', 'runneradmin'):
        ascii_words.append(('本机用户名', cur_user.encode('utf-8')))
    zh_words = [
        ('称呼-杨总', '杨总'),
        ('称呼-老板', '老板'),
        ('称呼-甲方', '甲方'),
    ]

    def check_bytes(label, raw_bytes):
        raw_clean = raw_bytes.replace(b'requireAdministrator', b'requireAdminPriv')
        raw_low = raw_clean.lower()
        found = []
        for pname, needle in ascii_words:
            idx = raw_low.find(needle)
            if idx != -1:
                ctx = raw_clean[max(0, idx - 25):idx + len(needle) + 25]
                found.append((label, pname, needle.decode('ascii'), repr(ctx)))
        for pname, pat in regex_bytes:
            m = re.search(pat, raw_clean)
            if m:
                found.append((label, pname, m.group(0).decode('ascii', 'ignore'), repr(m.group(0))))
        for pname, word in zh_words:
            for enc in ('utf-8', 'utf-16-le', 'gbk'):
                nb = word.encode(enc)
                if nb in raw_clean:
                    found.append((label, pname, word, 'enc=' + enc))
                    break
        return found

    all_hits = []
    all_hits.extend(check_bytes('outer:' + os.path.basename(installer_exe), open(installer_exe, 'rb').read()))

    tmp = tempfile.mkdtemp(prefix='pf_san_gate_')
    try:
        pkg_zip = os.path.join(tmp, 'payload.zip')
        if not updater._payload_from_installer(installer_exe, pkg_zip):
            print('BUILD FAIL: sanitization gate could not extract payload.zip')
            sys.exit(1)
        with zipfile.ZipFile(pkg_zip, 'r') as zf:
            main_exe_path = None
            for info in zf.infolist():
                if info.is_dir():
                    continue
                name = info.filename
                if '__pycache__' in name.replace('\\', '/'):
                    all_hits.append(('zip:' + name, '多余__pycache__', '__pycache__', name))
                data = zf.read(name)
                all_hits.extend(check_bytes('zip:' + name, data))
                if name.replace('\\', '/') == 'src/config.json':
                    cobj = json.loads(data.decode('utf-8'))
                    if cobj.get('public_egress_ip') or cobj.get('public_egress_ip_auto'):
                        all_hits.append(('zip:src/config.json', '非空出口IP', str(cobj.get('public_egress_ip')), 'config.json'))
                if name.replace('\\', '/') == 'PortFleet.exe':
                    main_exe_path = os.path.join(tmp, 'main.exe')
                    with open(main_exe_path, 'wb') as f:
                        f.write(data)
            if main_exe_path and os.path.isfile(main_exe_path):
                ar = CArchiveReader(main_exe_path)
                pyz_name = [n for n in ar.toc if 'PYZ' in n][0]
                pyz_p = os.path.join(tmp, 'pyz.bin')
                with open(pyz_p, 'wb') as f:
                    f.write(ar.extract(pyz_name))
                zar = ZlibArchiveReader(pyz_p)
                def walk_consts(code):
                    for x in code.co_consts:
                        if isinstance(x, str):
                            yield x
                        elif hasattr(x, 'co_consts'):
                            yield from walk_consts(x)
                for entry in zar.toc:
                    mod, typ = entry[0], entry[1]
                    if typ != '.':
                        continue
                    try:
                        code = marshal.loads(zar.extract(mod, '.'))
                        for s in walk_consts(code):
                            all_hits.extend(check_bytes('pyz:' + mod, s.encode('utf-8')))
                    except Exception:
                        pass
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    if all_hits:
        print('BUILD FAIL: RELEASE SANITIZATION GATE FOUND %d LEAK(S)!' % len(all_hits))
        for h in all_hits[:20]:
            print('  LEAK:', h)
        sys.exit(1)
    print('sanitization gate: 0 leaks across outer exe + full payload.zip + PYZ-00.pyz OK')


def main():
    # 0) 清缓存：PyInstaller 会复用 src\__pycache__ 旧 pyc / build\ 旧分析缓存，
    #    把修复前的旧代码烤进包（2026-12-12 换手续修复漏打包事故）——打包前全部冲掉
    pycache = os.path.join(SRC, '__pycache__')
    if os.path.exists(pycache):
        shutil.rmtree(pycache, ignore_errors=True)
    if os.path.exists(BUILD):
        shutil.rmtree(BUILD, ignore_errors=True)
    if os.path.exists(DIST):
        shutil.rmtree(DIST, ignore_errors=True)
    os.makedirs(DIST, exist_ok=True)

    # 1) gateway.exe
    run([BUN, 'build', '--compile', os.path.join(SRC, 'gateway.js'),
         '--windows-icon', os.path.join(BASE, 'installer', 'icon.ico'),
         '--windows-title', 'PortFleet',
         '--windows-publisher', 'https://github.com/FatFatYoung',
         '--windows-version', '2.0.0.1',
         '--windows-description', 'PortFleet Gateway',
         '--windows-copyright', 'Copyright (c) 2026 FatFatYoung',
         '--outfile', os.path.join(DIST, 'gateway.exe')])
    scrub_gateway_build_path(os.path.join(DIST, 'gateway.exe'))

    # 2) 主程序 onedir（noconsole：全程无窗口，输出进 logs\）
    windivert_dll = os.path.expanduser(r'~\AppData\Local\Programs\Python\Python312\Lib\site-packages\pydivert\windivert_dll')
    run([PY, '-m', 'PyInstaller', '--onedir', '--noconsole', '--name', 'PortFleet', '--noconfirm',
         '--uac-admin',
         '--version-file', os.path.join(BASE, 'version_info.txt'), '--icon', os.path.join(BASE, 'installer', 'icon.ico'),
         '--paths', SRC,
         '--hidden-import', 'admin', '--hidden-import', 'authsvc', '--hidden-import', 'redirector',
         '--hidden-import', 'certgen', '--hidden-import', 'updater',
         '--hidden-import', 'policy', '--hidden-import', 'relay_common', '--hidden-import', 'relay_i18n',
         '--hidden-import', 'relay_server', '--hidden-import', 'relay_client',
         '--hidden-import', 'cryptography', '--hidden-import', 'waitress', '--hidden-import', 'flask',
         '--add-data', windivert_dll + ';pydivert/windivert_dll',
         os.path.join(SRC, 'launcher.py')])

    # 打包新鲜度哨兵：确认烤进去的不是旧 pyc（否则当场炸）
    assert_bundle_fresh()

    # 3) 组装 payload（清除 __pycache__ 并强制清洗默认 config.json 出口 IP）
    payload_dir = os.path.join(BUILD, 'payload')
    if os.path.exists(payload_dir):
        shutil.rmtree(payload_dir)
    shutil.copytree(os.path.join(DIST, 'PortFleet'), payload_dir)
    n_pyc = remove_pycache_dirs(payload_dir)
    if n_pyc:
        print('removed %d __pycache__ dir(s) from payload' % n_pyc)
    os.makedirs(os.path.join(payload_dir, 'src', 'pages'), exist_ok=True)
    cfg_dst = os.path.join(payload_dir, 'src', 'config.json')
    cfg_data = json.load(open(os.path.join(SRC, 'config.json'), 'r', encoding='utf-8'))
    cfg_data['public_egress_ip'] = ''
    cfg_data['public_egress_ip_auto'] = ''
    with open(cfg_dst, 'w', encoding='utf-8', newline='\n') as f:
        json.dump(cfg_data, f, ensure_ascii=False, indent=2)
    for f in os.listdir(os.path.join(SRC, 'pages')):
        shutil.copy2(os.path.join(SRC, 'pages', f), os.path.join(payload_dir, 'src', 'pages'))
    shutil.copy2(os.path.join(DIST, 'gateway.exe'), os.path.join(payload_dir, 'src'))
    # 自验：主 exe 必须已嵌 requireAdministrator manifest（双击提权靠它）
    _head = open(os.path.join(payload_dir, 'PortFleet.exe'), 'rb').read()
    assert b'requireAdministrator' in _head, 'requireAdministrator manifest not embedded!'
    print('manifest check: requireAdministrator embedded OK')
    shutil.copy2(os.path.join(payload_dir, 'PortFleet.exe'), os.path.join(payload_dir, 'uninstall.exe'))
    # 法务：LICENSE（双轨协议）+ THIRD_PARTY_NOTICES.txt 跟包进安装目录
    for f in ('LICENSE', 'THIRD_PARTY_NOTICES.txt'):
        shutil.copy2(os.path.join(BASE, f), os.path.join(payload_dir, f))
    payload_zip = os.path.join(BUILD, 'payload.zip')
    if os.path.exists(payload_zip):
        os.remove(payload_zip)
    run([SZ, 'a', '-tzip', payload_zip, payload_dir + '\\*'])

    # 4) 安装器 onefile（noconsole：双击无黑框，完成弹一次提示框）
    # splash.png 按 VERSION 动态生成（旧图把版本号烤死在图里，发版不跟随）
    sys.path.insert(0, os.path.join(BASE, 'installer'))
    from make_splash import gen_splash, read_installer_version
    _ver = read_installer_version(os.path.join(BASE, 'installer', 'installer.py'))
    gen_splash(_ver, os.path.join(BASE, 'installer', 'splash.png'))
    print('splash regenerated: PortFleet v%s' % _ver)
    run([PY, '-m', 'PyInstaller', '--onefile', '--noconsole', '--name', 'PortFleet', '--noconfirm',
         '--version-file', os.path.join(BASE, 'version_info.txt'), '--icon', os.path.join(BASE, 'installer', 'icon.ico'),
         '--add-data', payload_zip + ';.', '--add-data', os.path.join(BASE, 'installer', 'icon.ico') + ';.',
         '--splash', os.path.join(BASE, 'installer', 'splash.png'),
         os.path.join(BASE, 'installer', 'installer.py')])

    # 4.5) 最终交付物全链字节级脱敏哨兵（不通过直接中止构建）
    assert_release_sanitized(os.path.join(DIST, 'PortFleet.exe'))

    # 5) 中间物冲回收站（保留 dist/PortFleet.exe 一份即止）
    trash(os.path.join(BASE, 'build'))
    trash(os.path.join(DIST, 'PortFleet'))
    trash(os.path.join(BASE, 'dist', 'gateway.exe'))
    trash(os.path.join(BASE, 'PortFleet.spec'))          # onedir spec 落根目录
    trash(os.path.join(BASE, 'installer', 'installer.spec'))
    trash(os.path.join(BASE, '__pycache__'))
    print('\nBUILD OK ->', os.path.join(DIST, 'PortFleet.exe'))


if __name__ == '__main__':
    main()

# -*- coding: utf-8 -*-
"""PortFleet build.py - 一键构建链（产物=dist/PortFleet.exe 一份即止）
1) bun build --compile src/gateway.js -> dist/gateway.exe
2) PyInstaller --onedir -> dist/PortFleet/（主程序多子命令）
3) 组装 payload（主程序 + src 资源 + gateway.exe）-> 7z 压缩
4) PyInstaller --onefile installer -> dist/PortFleet.exe（双击静默安装）
5) 中间物全部冲回收站
"""
import os, sys, subprocess, shutil

BASE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(BASE, 'src')
DIST = os.path.join(BASE, 'dist')
BUILD = os.path.join(BASE, 'build')
BUN = r'C:\Users\Administrator\.bun\bin\bun.exe'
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


def main():
    os.makedirs(DIST, exist_ok=True)

    # 1) gateway.exe
    run([BUN, 'build', '--compile', os.path.join(SRC, 'gateway.js'),
         '--windows-icon', os.path.join(BASE, 'installer', 'icon.ico'),
         '--windows-title', 'PortFleet',
         '--windows-publisher', 'https://github.com/FatFatYoung',
         '--windows-version', '1.1.0.0',
         '--windows-description', 'PortFleet Gateway',
         '--windows-copyright', 'Copyright (c) 2026 FatFatYoung',
         '--outfile', os.path.join(DIST, 'gateway.exe')])

    # 2) 主程序 onedir（noconsole：全程无窗口，输出进 logs\）
    windivert_dll = r'C:\Users\Administrator\AppData\Local\Programs\Python\Python312\Lib\site-packages\pydivert\windivert_dll'
    run([PY, '-m', 'PyInstaller', '--onedir', '--noconsole', '--name', 'PortFleet', '--noconfirm',
         '--uac-admin',
         '--version-file', os.path.join(BASE, 'version_info.txt'), '--icon', os.path.join(BASE, 'installer', 'icon.ico'),
         '--paths', SRC,
         '--hidden-import', 'admin', '--hidden-import', 'authsvc', '--hidden-import', 'redirector',
         '--hidden-import', 'certgen', '--hidden-import', 'updater',
         '--hidden-import', 'cryptography', '--hidden-import', 'waitress', '--hidden-import', 'flask',
         '--add-data', windivert_dll + ';pydivert/windivert_dll',
         os.path.join(SRC, 'launcher.py')])

    # 3) 组装 payload
    payload_dir = os.path.join(BUILD, 'payload')
    if os.path.exists(payload_dir):
        shutil.rmtree(payload_dir)
    shutil.copytree(os.path.join(DIST, 'PortFleet'), payload_dir)
    os.makedirs(os.path.join(payload_dir, 'src', 'pages'), exist_ok=True)
    shutil.copy2(os.path.join(SRC, 'config.json'), os.path.join(payload_dir, 'src'))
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

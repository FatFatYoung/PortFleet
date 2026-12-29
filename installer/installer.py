# -*- coding: utf-8 -*-
"""PortFleet installer - 双击即安装（全程自动，进度与结果实时可见）
首屏选择语言：English（默认）/ 简体中文，此后界面按所选语言显示
安装位置固定：%SystemDrive%\\PortFleet（不随双击位置乱装）
--uninstall：停止服务 + 注销开机自启
"""
import os, sys, time, zipfile, subprocess, ctypes, json

VERSION = '2.0.0.2'
CREATE_NO_WINDOW = 0x08000000

STR = {
    'en': {
        'win_install': 'PortFleet Install',
        'win_uninstall': 'PortFleet Uninstall',
        'prep_install': 'Preparing to install...',
        'prep_uninstall': 'Preparing to uninstall...',
        'step_release': 'Extracting program files to %s ...',
        'step_autostart': 'Registering auto-start at logon (task "PortFleet")...',
        'step_start': 'Starting service...',
        'step_stop': 'Stopping service...',
        'step_unregister': 'Removing auto-start task...',
        'done_install': '✓ Install complete',
        'done_uninstall': '✓ Uninstall complete',
        'fail_install': '✗ Install failed',
        'fail_uninstall': '✗ Uninstall failed',
        'err_suffix': '\n\nIf this keeps failing, please take a screenshot and contact support.',
        'err_payload': 'Installer data missing: payload.zip not found (package may be corrupted, please re-download)',
        'err_mainexe': 'Main program not found after extraction: %s',
        'err_task': 'Failed to register auto-start task (code %d): %s',
        'body_install': ('Install location: %s\n'
                         'Auto-start: registered (runs when Windows logs on)\n'
                         'Service: started (runs in background, no window)\n'
                         'Shortcuts: created (Desktop, Start Menu; double-click opens the admin page)\n\n'
                         'Admin page: http://127.0.0.1:28765\n'
                         'Default account: admin / admin (password change required at first login)\n'
                         'Uninstall: double-click %s\\uninstall.exe'),
        'body_uninstall': 'Service stopped, auto-start task removed.\n\nYou may now delete the folder: %s',
        'close': 'Close',
    },
    'zh': {
        'win_install': 'PortFleet 安装',
        'win_uninstall': 'PortFleet 卸载',
        'prep_install': '准备安装...',
        'prep_uninstall': '准备卸载...',
        'step_release': '正在释放程序文件到 %s ...',
        'step_autostart': '正在注册开机自启（计划任务 PortFleet）...',
        'step_start': '正在启动服务...',
        'step_stop': '正在停止服务...',
        'step_unregister': '正在注销开机自启...',
        'done_install': '✓ 安装完成',
        'done_uninstall': '✓ 卸载完成',
        'fail_install': '✗ 安装失败',
        'fail_uninstall': '✗ 卸载失败',
        'err_suffix': '\n\n如反复失败，请截图联系技术支持。',
        'err_payload': '安装包数据缺失：未找到 payload.zip（安装包可能被破坏，请重新下载）',
        'err_mainexe': '释放文件后未找到主程序：%s',
        'err_task': '开机自启注册失败（代码 %d）：%s',
        'body_install': ('安装位置：%s\n'
                         '开机自启：已注册（登录 Windows 后自动运行）\n'
                         '服务状态：已启动（后台运行，无窗口）\n'
                         '快捷方式：已创建（桌面、开始菜单，双击打开管理页）\n\n'
                         '管理页：http://127.0.0.1:28765\n'
                         '默认账号：admin / admin（首次登录需修改密码）\n'
                         '卸载：双击 %s\\uninstall.exe'),
        'body_uninstall': '服务已停止，开机自启已注销。\n\n可删除安装目录：%s',
        'close': '关 闭',
    },
}


def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


def relaunch_as_admin():
    params = ' '.join('"%s"' % a for a in sys.argv[1:])
    ctypes.windll.shell32.ShellExecuteW(None, 'runas', sys.executable, params, None, 0)


def install_dir():
    home = os.environ.get('PORTFLEET_HOME')
    if home:
        return os.path.abspath(home.strip())
    # 必须拼出绝对路径：os.path.join('C:', 'PortFleet') 在 Windows 返回
    # 'C:PortFleet'（盘符相对路径，随启动位置乱装 + 计划任务路径残废），
    # SystemDrive 拼接后补 os.sep 保证根锚定（v1.0.0.0 安装失败事故根因之一）
    return os.path.join(os.environ.get('SystemDrive', 'C:') + os.sep, 'PortFleet')


def find_payload():
    base = sys._MEIPASS if getattr(sys, 'frozen', False) else os.path.dirname(os.path.abspath(__file__))
    return os.path.join(base, 'payload.zip')


def quiet(cmd):
    return subprocess.run(cmd, creationflags=CREATE_NO_WINDOW,
                          capture_output=True, timeout=120)


def unlock_dst(dst):
    """释放 dst 下被占用的文件，覆盖安装/卸载前调用（尽力而为，失败不阻塞）
    - 旧实例进程：按"可执行文件在安装目录内"精确杀（排除自身），不按进程名误伤
    - WinDivert 内核驱动：一加载就锁死自己的 WinDivert64.sys（进程退出也不解锁），
      必须 sc stop 才释放；停掉后服务条目自行消失
    """
    try:
        ps = ("Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and "
              "$_.ExecutablePath.StartsWith('%s\\') -and $_.ProcessId -ne %d } | "
              "ForEach-Object { Stop-Process -Id $_.ProcessId -Force "
              "-ErrorAction SilentlyContinue }") % (dst.replace("'", "''"), os.getpid())
        subprocess.run(['powershell', '-NoProfile', '-Command', ps],
                       creationflags=CREATE_NO_WINDOW,
                       capture_output=True, timeout=60)
    except Exception:
        pass
    for cmd in (['sc', 'stop', 'WinDivert'], ['sc', 'delete', 'WinDivert']):
        try:
            quiet(cmd)
        except Exception:
            pass


def single_instance():
    """重复双击时提示并退出，防止两个安装器抢跑（语言未选前，提示双语）"""
    kernel32 = ctypes.windll.kernel32
    mutex = kernel32.CreateMutexW(None, False, 'Global\\PortFleet_Installer_Mutex')
    if kernel32.GetLastError() == 183:  # ERROR_ALREADY_EXISTS
        ctypes.windll.user32.MessageBoxW(
            None,
            'The installer is already running, please wait for the progress window.\n'
            '安装程序已在运行，请稍候查看安装进度窗口。',
            'PortFleet', 0x40)
        sys.exit(0)
    return mutex


def close_splash():
    try:
        import pyi_splash
        pyi_splash.close()
    except Exception:
        pass


# ---------- 安装/卸载步骤 ----------

def _shortcuts(action):
    """桌面+开始菜单快捷方式：action='create'|'remove'"""
    exe = os.path.join(install_dir(), 'PortFleet.exe')
    if action == 'create':
        ps = ("$ws=New-Object -ComObject WScript.Shell; "
              "$dirs=@($ws.SpecialFolders('Desktop'),(Join-Path $env:APPDATA 'Microsoft\\Windows\\Start Menu\\Programs')); "
              "foreach($d in $dirs){ New-Item -ItemType Directory -Force -Path $d|Out-Null; "
              "$l=$ws.CreateShortcut((Join-Path $d 'PortFleet.lnk')); "
              "$l.TargetPath='%s'; $l.WorkingDirectory='%s'; $l.IconLocation='%s,0'; $l.Save() }"
              % (exe, install_dir(), exe))
    else:
        ps = ("$ws=New-Object -ComObject WScript.Shell; "
              "$dirs=@($ws.SpecialFolders('Desktop'),(Join-Path $env:APPDATA 'Microsoft\\Windows\\Start Menu\\Programs')); "
              "foreach($d in $dirs){ $p=Join-Path $d 'PortFleet.lnk'; if(Test-Path $p){ Remove-Item $p -Force } }")
    try:
        quiet(['powershell', '-NoProfile', '-Command', ps])
    except Exception:
        pass


def install_steps(step, T, lang='en'):
    dst = install_dir()
    payload = find_payload()
    step(T['step_release'] % dst)
    if not os.path.exists(payload):
        raise RuntimeError(T['err_payload'])
    os.makedirs(dst, exist_ok=True)
    unlock_dst(dst)          # 覆盖旧安装前先解锁：停旧实例进程 + 停 WinDivert 内核驱动
    # 覆盖安装必须保住既有配置（接管规则/用户习惯），解压前先读旧配置
    cfgp = os.path.join(dst, 'src', 'config.json')
    old_cfg = None
    try:
        if os.path.exists(cfgp):
            with open(cfgp, 'r', encoding='utf-8') as f:
                old_cfg = json.load(f)
    except Exception:
        old_cfg = None
    with zipfile.ZipFile(payload) as z:
        last_err = None
        for attempt in range(3):
            try:
                z.extractall(dst)
                last_err = None
                break
            except PermissionError as e:
                last_err = e   # 文件被占用/杀软瞬时锁：解锁后重试
                unlock_dst(dst)
                time.sleep(1.5)
        if last_err is not None:
            raise last_err
    # 配置落盘：升级合并保旧值（接管规则/语言习惯），全新安装写安装语言
    try:
        with open(cfgp, 'r', encoding='utf-8') as f:
            cfg = json.load(f)
        if old_cfg:
            cfg.update(old_cfg)
        else:
            cfg['ui_lang'] = 'zh' if lang == 'zh' else 'en'
        tmp = cfgp + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
        os.replace(tmp, cfgp)
    except Exception:
        pass
    # Clean stale update_state.json from previous installs so upgrading via the
    # installer does not immediately show an old failed/incomplete-update banner.
    try:
        usp = os.path.join(dst, 'src', 'update_state.json')
        if os.path.exists(usp):
            with open(usp, 'r', encoding='utf-8') as f:
                ust = json.load(f)
            if isinstance(ust, dict):
                ust['result'] = ''
                ust['to'] = ''
                ust['error'] = ''
                ust.pop('dismissed_error', None)
                uu = ust.get('upd')
                if isinstance(uu, dict):
                    if uu.get('state') in ('failed', 'downloading', 'installing'):
                        uu['state'] = 'idle'
                        uu['error'] = ''
                        uu.pop('hb', None)
                        uu.pop('installAt', None)
                utmp = usp + '.tmp'
                with open(utmp, 'w', encoding='utf-8') as f:
                    json.dump(ust, f, ensure_ascii=False, indent=2)
                os.replace(utmp, usp)
    except Exception:
        pass
    exe = os.path.join(dst, 'PortFleet.exe')
    if not os.path.exists(exe):
        raise RuntimeError(T['err_mainexe'] % exe)
    step(T['step_autostart'])
    r = quiet(['schtasks', '/create', '/f', '/tn', 'PortFleet', '/tr', '"%s" --autostart' % exe,
               '/sc', 'onlogon', '/rl', 'highest'])
    if r.returncode != 0:
        err = (r.stderr or b'').decode('gbk', 'replace')[:300]
        raise RuntimeError(T['err_task'] % (r.returncode, err or '-'))
    _shortcuts('create')
    step(T['step_start'])
    subprocess.Popen([exe], cwd=dst,
                     creationflags=0x00000008 | 0x00000200 | CREATE_NO_WINDOW)
    time.sleep(2)
    return dst


def uninstall_steps(step, T):
    dst = install_dir()
    step(T['step_stop'])
    _shortcuts('remove')
    stop = os.path.join(dst, 'portfleet.stop')
    try:
        with open(stop, 'w') as f:
            f.write('stop')
        for _ in range(12):
            time.sleep(1)
            if not os.path.exists(stop):
                break
    except OSError:
        pass
    step(T['step_unregister'])
    quiet(['schtasks', '/end', '/tn', 'PortFleet'])
    quiet(['schtasks', '/delete', '/f', '/tn', 'PortFleet'])
    # 收尾解锁：杀残留进程 + 停/删 WinDivert 驱动服务。
    # 不停驱动的话 WinDivert64.sys 被内核锁死，安装目录删不干净，
    # 下次覆盖安装会 Errno 13（v1.0.0.0 客户安装失败事故根源）
    unlock_dst(dst)
    return dst


# ---------- 界面 ----------

def set_window_icon(root):
    """窗口标题+任务栏图标 = 项目 logo（icon.ico）。
    不设则 Tk 自带默认羽毛图标写 WM_SETICON，标题栏/任务栏两处都会顶掉 exe 嵌入的 logo
    （2026-12-11 截图指出）。优先打包内的 icon.ico（_MEIPASS/源码目录），
    兜底从自身 exe 提取嵌入图标；图标只是门面，失败绝不影响安装主流程。"""
    try:
        base = sys._MEIPASS if getattr(sys, 'frozen', False) else os.path.dirname(os.path.abspath(__file__))
        ico = os.path.join(base, 'icon.ico')
        root.iconbitmap(default=ico if os.path.exists(ico) else sys.executable)
    except Exception:
        pass


def choose_lang():
    """首屏：语言选择（English 默认 / 简体中文）"""
    import tkinter as tk
    root = tk.Tk()
    root.title('PortFleet Installer')
    set_window_icon(root)
    root.geometry('360x190')
    root.resizable(False, False)
    root.attributes('-topmost', True)
    var = tk.StringVar(value='en')
    tk.Label(root, text='Please select language / 请选择语言',
             font=('Microsoft YaHei', 11, 'bold')).pack(pady=(24, 12))
    tk.Radiobutton(root, text='English', variable=var, value='en',
                   font=('Microsoft YaHei', 10)).pack(anchor='w', padx=100)
    tk.Radiobutton(root, text='简体中文', variable=var, value='zh',
                   font=('Microsoft YaHei', 10)).pack(anchor='w', padx=100)
    chosen = {'lang': 'en'}

    def ok():
        chosen['lang'] = var.get()
        root.destroy()

    def cancel():
        # 用户主动取消：静默退出安装（窗口 X 等效取消）
        chosen['cancelled'] = True
        root.destroy()

    btns = tk.Frame(root)
    btns.pack(pady=14)
    tk.Button(btns, text='OK / 确定', width=12, command=ok).pack(side='left', padx=6)
    tk.Button(btns, text='Cancel / 取消', width=12, command=cancel).pack(side='left', padx=6)
    root.protocol('WM_DELETE_WINDOW', cancel)
    close_splash()
    root.mainloop()
    if chosen.get('cancelled'):
        sys.exit(0)
    return chosen['lang']


def run_window(mode, lang):
    import tkinter as tk
    T = STR[lang]
    root = tk.Tk()
    root.title(T['win_install'] if mode == 'install' else T['win_uninstall'])
    set_window_icon(root)
    root.geometry('520x340')
    root.resizable(False, False)
    # 新窗口常被压在前台窗口后面（前台锁），先置顶保证可见，5 秒后恢复正常层级
    root.attributes('-topmost', True)
    root.after(5000, lambda: root.attributes('-topmost', False))

    head = tk.Label(root, text='PortFleet v%s' % VERSION, font=('Microsoft YaHei', 14, 'bold'))
    head.pack(pady=(16, 2))
    status = tk.StringVar(value=T['prep_install'] if mode == 'install' else T['prep_uninstall'])
    tk.Label(root, textvariable=status, font=('Microsoft YaHei', 10), wraplength=480,
             justify='left', anchor='w').pack(fill='x', padx=20, pady=6)
    body = tk.StringVar(value='')
    body_lbl = tk.Label(root, textvariable=body, font=('Microsoft YaHei', 9),
                        wraplength=480, justify='left', anchor='w', fg='#444444')
    body_lbl.pack(fill='both', expand=True, padx=20, pady=4)
    close_btn = tk.Button(root, text=T['close'], width=10, command=root.destroy)
    # 完成前不显示按钮（全程无需任何操作）

    def step(text):
        status.set(text)
        root.update()

    def finish():
        try:
            dst = install_steps(step, T, lang) if mode == 'install' else uninstall_steps(step, T)
        except Exception as e:
            status.set(T['fail_install'] if mode == 'install' else T['fail_uninstall'])
            body_lbl.config(fg='#c0392b')
            body.set('%s%s' % (e, T['err_suffix']))
            close_btn.pack(pady=(0, 16))
            return
        status.set(T['done_install'] if mode == 'install' else T['done_uninstall'])
        body.set(T['body_install'] % (dst, dst) if mode == 'install'
                 else T['body_uninstall'] % dst)
        close_btn.pack(pady=(0, 16))

    root.after(100, finish)
    root.mainloop()


if __name__ == '__main__':
    args = sys.argv[1:]
    mode = 'uninstall' if '--uninstall' in args else 'install'
    if not is_admin():
        relaunch_as_admin()
        sys.exit(0)
    single_instance()
    lang = next((a.split('=', 1)[1] for a in args if a.startswith('--lang=')), None)
    if lang not in ('zh', 'en'):
        lang = None
    if '--quiet' in args:
        # 全静默（脚本/自动化用）：不弹语言窗和进度窗，直接干
        try:
            if mode == 'install':
                install_steps(lambda s: None, STR[lang or 'en'], lang or 'en')
            else:
                uninstall_steps(lambda s: None, STR[lang or 'en'])
            sys.exit(0)
        except Exception as e:
            sys.stderr.write('%s failed: %s\n' % (mode, e))
            sys.exit(1)
    run_window(mode, lang or choose_lang())

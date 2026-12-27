# -*- coding: utf-8 -*-
"""PortFleet launcher.py - 总控：静默后台四组件+看门狗
无窗口后台运行；组件崩溃自动拉起但带节流（防弹窗循环）；Job Object 父亡子亡（杀总控即全停）
--install 静默安装+开机自启；--stop 停止服务；--uninstall 停止+注销自启
"""
import os, sys, time, subprocess, ctypes

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
FROZEN = getattr(sys, 'frozen', False)
SRC_DIR = os.path.join(BASE_DIR, 'src')
if FROZEN:
    SRC_DIR = os.path.join(os.path.dirname(sys.executable), 'src')
APP_DIR = os.path.dirname(sys.executable) if FROZEN else BASE_DIR
if os.environ.get('PF_APP_DIR'):   # 换手续副本（pf-apply.exe 住在 pf_update\）显式认装机目录，路径基不跟 exe 走
    APP_DIR = os.environ['PF_APP_DIR']
    SRC_DIR = os.path.join(APP_DIR, 'src')
LOG_DIR = os.path.join(APP_DIR, 'logs')
STOP_FILE = os.path.join(APP_DIR, 'portfleet.stop')
CONFIG_PATH = os.path.join(SRC_DIR, 'config.json')
PY = sys.executable
TASK_NAME = 'PortFleet'
VERSION = '2.0.0.0'
COMPONENTS = {
    'admin': 'admin',
    'auth': 'authsvc',
    'redirector': 'redirector',
    'relay_server': 'relay_server',
    'relay_client': 'relay_client',
}
CREATE_NO_WINDOW = 0x08000000
CREATE_SUSPENDED = 0x00000004
MB_ICONERROR = 0x10
MB_ICONINFORMATION = 0x40
QUICK_DEATH_SEC = 25   # 播种后这么快就死算"快速崩溃"（含看门狗 5s 轮询检测延迟）
MAX_STRIKES = 3        # 连续快速崩溃次数达到即放弃拉起


class _IO_COUNTERS(ctypes.Structure):
    _fields_ = [('ReadOperationCount', ctypes.c_uint64), ('WriteOperationCount', ctypes.c_uint64),
                ('OtherOperationCount', ctypes.c_uint64), ('ReadTransferCount', ctypes.c_uint64),
                ('WriteTransferCount', ctypes.c_uint64), ('OtherTransferCount', ctypes.c_uint64)]


class _BASIC_LIMIT(ctypes.Structure):
    _fields_ = [('PerProcessUserTimeLimit', ctypes.c_int64), ('PerJobUserTimeLimit', ctypes.c_int64),
                ('LimitFlags', ctypes.c_uint32), ('MinimumWorkingSetSize', ctypes.c_size_t),
                ('MaximumWorkingSetSize', ctypes.c_size_t), ('ActiveProcessLimit', ctypes.c_uint32),
                ('Affinity', ctypes.c_size_t), ('PriorityClass', ctypes.c_uint32),
                ('SchedulingClass', ctypes.c_uint32)]


class _EXT_LIMIT(ctypes.Structure):
    _fields_ = [('BasicLimitInformation', _BASIC_LIMIT), ('IoInfo', _IO_COUNTERS),
                ('ProcessMemoryLimit', ctypes.c_size_t), ('JobMemoryLimit', ctypes.c_size_t),
                ('PeakProcessMemoryUsed', ctypes.c_size_t), ('PeakJobMemoryUsed', ctypes.c_size_t)]


JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
_job = None


def _init_job():
    """Job Object（KILL_ON_JOB_CLOSE）：总控进程一死，全部组件随之退出，绝不留孤儿"""
    global _job
    try:
        k32 = ctypes.windll.kernel32
        _job = k32.CreateJobObjectW(None, None)
        info = _EXT_LIMIT()
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        k32.SetInformationJobObject(_job, 9, ctypes.byref(info), ctypes.sizeof(info))
    except Exception:
        _job = None


def _assign(p):
    if _job:
        try:
            ctypes.windll.kernel32.AssignProcessToJobObject(_job, int(p._handle))
        except Exception:
            pass


def log(msg):
    line = '%s [launcher] %s' % (time.strftime('%Y-%m-%d %H:%M:%S'), msg)
    try:
        os.makedirs(LOG_DIR, exist_ok=True)
        with open(os.path.join(LOG_DIR, 'launcher.log'), 'a', encoding='utf-8', errors='replace') as f:
            f.write(line + '\n')
    except Exception:
        print(line, flush=True)


def T(zh, en):
    """用户可见文案双语化（2026-12-12 "肯定都要双语化"）：按 ui_lang 出语言。"""
    try:
        lang = json.load(open(CONFIG_PATH, encoding='utf-8')).get('ui_lang') or 'en'
    except Exception:
        lang = 'en'
    return zh if lang == 'zh' else en


def _msgbox(text, flags):
    """命令行交互的用户可见反馈；--quiet 抑制（供自动化调用）"""
    if '--quiet' in sys.argv:
        return
    try:
        ctypes.windll.user32.MessageBoxW(0, text, 'PortFleet', flags)
    except Exception:
        pass


def relaunch_as_admin():
    """以管理员权限重启自身（UAC 提权）；用户取消或失败返回 False"""
    try:
        params = ' '.join('"%s"' % a for a in sys.argv[1:])
        rc = ctypes.windll.shell32.ShellExecuteW(None, 'runas', sys.executable, params, None, 1)
        return int(rc) > 32
    except Exception:
        return False


def _quiet_run(cmd):
    """cmd 执行一律无窗口（windowed 程序里 os.system 会闪黑框）"""
    return subprocess.run(cmd, creationflags=CREATE_NO_WINDOW,
                          capture_output=True, timeout=120)


def run_component(name):
    """frozen 单 exe 多子命令：PortFleet.exe admin|auth|redirector
    启动/运行任何异常（含内存不足）一律静默退出写日志，绝不弹 "Failed to execute script" 窗"""
    try:
        sys.path.insert(0, SRC_DIR)
        if name == 'admin':
            import admin
            admin.run_admin()
        elif name == 'auth':
            import authsvc
            authsvc.run_auth()
            while True:
                time.sleep(3600)
        elif name == 'redirector':
            import redirector
            redirector.run_redirector()
            while True:
                time.sleep(3600)
        elif name == 'relay_server':
            import relay_server
            relay_server.run_relay_server()
            while True:
                time.sleep(3600)
        elif name == 'relay_client':
            import relay_client
            relay_client.run_relay_client()
            while True:
                time.sleep(3600)
    except Exception as e:
        log('component %s exited abnormally (silent): %r' % (name, e))
        sys.exit(1)


def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


def find_gateway_exe():
    """gateway 优先用打包 exe，其次 bun/node 跑源码"""
    exe = os.path.join(SRC_DIR, 'gateway.exe')
    if os.path.exists(exe):
        return [exe]
    bun = os.path.expanduser(r'~\.bun\bin\bun.exe')
    src = os.path.join(SRC_DIR, 'gateway.js')
    if os.path.exists(bun):
        return [bun, src]
    return ['node', src]


def _component_cmd(name):
    if FROZEN:
        return [sys.executable, name]
    return [sys.executable, os.path.join(SRC_DIR, COMPONENTS[name] + '.py')]


def _spawn(cmd, name):
    """无窗口拉起组件，输出进 logs/<name>.log
    先挂起入 Job 再放行：即便此刻总控被强杀，组件已在 Job 里被一并收走，绝不留孤儿"""
    os.makedirs(LOG_DIR, exist_ok=True)
    out = open(os.path.join(LOG_DIR, name + '.log'), 'a', encoding='utf-8', errors='replace')
    try:
        p = subprocess.Popen(cmd, cwd=SRC_DIR,
                             creationflags=CREATE_NO_WINDOW | CREATE_SUSPENDED,
                             stdout=out, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
    finally:
        out.close()
    _assign(p)
    try:
        st = ctypes.windll.ntdll.NtResumeProcess(int(p._handle))
        if st != 0:
            raise OSError('NtResumeProcess status=%s' % st)
    except Exception as e:
        log('component %s resume thread failed, terminating suspended process: %r' % (name, e))
        try:
            ctypes.windll.kernel32.TerminateProcess(int(p._handle), 1)
        except Exception:
            pass
    return p


def start_components():
    procs = {}
    procs['admin'] = _spawn(_component_cmd('admin'), 'admin')
    procs['auth'] = _spawn(_component_cmd('auth'), 'auth')
    procs['redirector'] = _spawn(_component_cmd('redirector'), 'redirector')
    procs['gateway'] = _spawn(find_gateway_exe(), 'gateway')
    procs['relay_server'] = _spawn(_component_cmd('relay_server'), 'relay_server')
    procs['relay_client'] = _spawn(_component_cmd('relay_client'), 'relay_client')
    return procs


def watchdog_loop(auto_open=False):
    _init_job()
    os.makedirs(LOG_DIR, exist_ok=True)
    # 单实例互斥（2026-12-10）：双实例各持一套影子口 map 互相重摇（实测事故：reap/realloc
    # 追尾、伪 502/拒绝连接），第二个总控直接退出，绝不并跑
    global _singleton
    _singleton = _singleton_handle()
    if _singleton is None:
        log('another PortFleet service instance is already running (single-instance guard)')
        if auto_open:
            # 快捷方式双击语义=打开管理页（2026-12-11 报障#2）：服务已在跑就开页再退，
            # 不能干退——2026-12-10 单实例守卫把双击开页弄丢了
            try:
                _open_admin_when_ready(timeout=6)
            except Exception:
                pass
        log('second instance exited')
        return
    log('PortFleet v%s service started (6 components + watchdog, windowless)' % VERSION)
    try:
        with open(os.path.join(APP_DIR, 'portfleet.pid'), 'w', encoding='utf-8') as f:
            f.write(str(os.getpid()))
    except OSError:
        pass
    if auto_open:
        import threading
        threading.Thread(target=_open_admin_when_ready, daemon=True).start()
    try:
        import certgen
        certgen.sync_all_certs()
    except Exception as e:
        log('cert sync skipped: %s' % e)
    try:
        import updater
        updater._heal_stale()
        # Clear obsolete failure record left over from previous version installs
        st = updater.load_state()
        u = st.get('upd') if isinstance(st.get('upd'), dict) else {}
        if st.get('result') == 'failed' and (not (st.get('to') or u.get('latest')) or updater._is_obsolete_target(st.get('to') or u.get('latest'))):
            updater._clear_state(st)
            log('cleared obsolete failed update_state record')
    except Exception as e:
        log('update_state startup heal skipped: %s' % e)
    procs = start_components()
    strikes = dict.fromkeys(procs, 0)
    last_start = dict.fromkeys(procs, time.time())
    while True:
        time.sleep(5)
        if os.path.exists(STOP_FILE):
            try:
                os.remove(STOP_FILE)
            except OSError:
                pass
            log('stop signal received, all components exiting')
            for p in procs.values():
                try:
                    p.terminate()
                except Exception:
                    pass
            time.sleep(1)
            try:
                os.remove(os.path.join(APP_DIR, 'portfleet.pid'))
            except OSError:
                pass
            return
        for name, p in list(procs.items()):
            if p.poll() is not None:
                strikes[name] = strikes[name] + 1 if time.time() - last_start[name] < QUICK_DEATH_SEC else 0
                if strikes[name] >= MAX_STRIKES:
                    log('component %s died immediately %d times consecutively, giving up (anti-popup-loop); see logs\\%s.log'
                        % (name, strikes[name], name))
                    del procs[name]
                    continue
                log('component %s exited (code=%s), restarting' % (name, p.returncode))
                try:
                    procs[name] = _spawn(_component_cmd(name), name) if name != 'gateway' \
                        else _spawn(find_gateway_exe(), 'gateway')
                    last_start[name] = time.time()
                except Exception as e:
                    log('restart failed: %s' % e)


def _singleton_handle():
    """全局服务互斥体（照 installer 单实例惯例）：
    返回句柄=本进程持有；None=已有总控在跑（稍等重试 6s 让旧实例退出收尾）；False=创建失败（放行）"""
    k32 = ctypes.windll.kernel32
    for _ in range(6):
        try:
            mu = k32.CreateMutexW(None, False, 'Global\\PortFleet_Service_Mutex')
        except Exception:
            return False
        if not mu:
            return False
        if k32.GetLastError() == 183:   # ERROR_ALREADY_EXISTS
            k32.CloseHandle(mu)
            time.sleep(1)               # 对方正在退出收尾，稍等重试
            continue
        return mu
    return None


def _singleton_exists():
    try:
        k32 = ctypes.windll.kernel32
        h = k32.OpenMutexW(0x00100000, False, 'Global\\PortFleet_Service_Mutex')  # SYNCHRONIZE
        if h:
            k32.CloseHandle(h)
            return True
    except Exception:
        pass
    return False


def _product_procs():
    """安装目录内的本产品进程（总控/组件/网关），排除自己——认路径不认进程名（同 uninstall 判法）。
    PowerShell 挂了退回空表（判活另有互斥体兜着，不靠这一条腿）"""
    try:
        ps = ("Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and "
              "$_.ExecutablePath.StartsWith('%s\\') -and $_.ProcessId -ne %d } | "
              "Select-Object -ExpandProperty ProcessId") % (APP_DIR.replace("'", "''"), os.getpid())
        r = _quiet_run(['powershell', '-NoProfile', '-Command', ps])
        return [int(x) for x in (r.stdout or b'').decode('gbk', 'replace').split() if x.strip().isdigit()]
    except Exception:
        return []


def _force_stop_tree():
    """软停超时兜底：优先按 pid 文件点杀总控树（tasklist 验明正身，防 pid 被复用误杀无辜）；
    没有 pid 文件（旧版总控/孤儿组件）退化为按安装目录收全部本产品进程"""
    killed = False
    pid_path = os.path.join(APP_DIR, 'portfleet.pid')
    pid = None
    try:
        with open(pid_path, 'r', encoding='utf-8') as f:
            pid = int(f.read().strip())
    except Exception:
        pid = None
    if pid:
        try:
            r = _quiet_run(['tasklist', '/FI', 'PID eq %d' % pid, '/FO', 'CSV', '/NH'])
            if 'PortFleet.exe' in (r.stdout or b'').decode('gbk', 'replace'):
                _quiet_run(['taskkill', '/PID', str(pid), '/T', '/F'])
                killed = True
        except Exception:
            pass
    if not killed:
        for p in _product_procs():
            try:
                _quiet_run(['taskkill', '/PID', str(p), '/T', '/F'])
                killed = True
            except Exception:
                pass
    try:
        os.remove(pid_path)
    except OSError:
        pass
    return killed


def stop_service():
    """--stop：软停（停止旗，总控死则 Job Object 收走全部组件）+ 超时强收兜底。
    2026-12-10 修：软停 12s 期限撞上装机期系统卡顿会错过吃旗（实测事故：旧栈留着跑，
    新总控一上就是双实例对打影子口，reap/realloc 追尾，客户看到 502/拒绝连接）。
    现以"产品进程/互斥体还在不在"为判活，超时强收，绝不留旧栈。"""
    if not _product_procs() and not _singleton_exists():
        log('--stop: no running service found')
        return 0
    with open(STOP_FILE, 'w') as f:
        f.write('stop')
    for _ in range(12):
        time.sleep(1)
        if not _product_procs() and not _singleton_exists():
            try:
                os.remove(STOP_FILE)
            except OSError:
                pass
            log('--stop done, service exited')
            return 0
    killed = _force_stop_tree()
    try:
        os.remove(STOP_FILE)
    except OSError:
        pass
    if killed and not _product_procs() and not _singleton_exists():
        log('--stop done, service force-stopped (tree killed)')
    else:
        log('--stop: service may still be running after force-stop, check logs\\launcher.log')
    return 0


def _shortcut_target():
    if FROZEN:
        return os.path.abspath(sys.executable), ''
    return PY, ' "%s"' % os.path.abspath(__file__)


def _setup_shortcuts():
    """安装时创建桌面+开始菜单快捷方式（双击=手动启动，自动打开管理页）"""
    tgt, args = _shortcut_target()
    ps = (
        "$ws=New-Object -ComObject WScript.Shell; "
        "$dirs=@($ws.SpecialFolders('Desktop'),(Join-Path $env:APPDATA 'Microsoft\\Windows\\Start Menu\\Programs')); "
        "foreach($d in $dirs){ New-Item -ItemType Directory -Force -Path $d|Out-Null; "
        "$l=$ws.CreateShortcut((Join-Path $d 'PortFleet.lnk')); "
        "$l.TargetPath='%s'; $l.Arguments='%s'; $l.WorkingDirectory='%s'; $l.IconLocation='%s,0'; $l.Save() }"
    ) % (tgt, args.strip(), APP_DIR, tgt)
    r = _quiet_run(['powershell', '-NoProfile', '-Command', ps])
    log('shortcut create: %s' % ('OK' if r.returncode == 0 else 'FAIL(%d)' % r.returncode))


def _remove_shortcuts():
    ps = (
        "$ws=New-Object -ComObject WScript.Shell; "
        "$dirs=@($ws.SpecialFolders('Desktop'),(Join-Path $env:APPDATA 'Microsoft\\Windows\\Start Menu\\Programs')); "
        "foreach($d in $dirs){ $p=Join-Path $d 'PortFleet.lnk'; if(Test-Path $p){ Remove-Item $p -Force } }"
    )
    r = _quiet_run(['powershell', '-NoProfile', '-Command', ps])
    log('shortcut delete: %s' % ('OK' if r.returncode == 0 else 'FAIL(%d)' % r.returncode))


def _open_admin_when_ready(timeout=40):
    """手动启动时：管理后台就绪后自动打开管理页（仅一次）"""
    import socket
    port = 28765
    try:
        import json
        cfg = json.load(open(CONFIG_PATH, encoding='utf-8'))
        port = int(cfg.get('admin_port', 28765))
    except Exception:
        pass
    url = 'http://127.0.0.1:%d/' % port
    for _ in range(max(1, int(timeout / 2))):
        try:
            s = socket.create_connection(('127.0.0.1', port), 2)
            s.close()
            os.startfile(url)
            log('admin page opened %s' % url)
            return True
        except Exception:
            time.sleep(2)
    log('auto-open admin page timed out (admin console not ready)')
    return False


def install():
    if not is_admin():
        log('install requires administrator privileges')
        _msgbox(T('需要管理员权限\n\n请右键本程序，选择"以管理员身份运行"后重试。', 'Administrator rights required.\n\nRight-click this program and choose "Run as administrator", then try again.'), MB_ICONERROR)
        return 1
    if FROZEN:
        tr = '"%s" --autostart' % os.path.abspath(sys.executable)
    else:
        tr = '"%s" "%s" --autostart' % (PY, os.path.abspath(__file__))
    cmd = ['schtasks', '/create', '/f', '/tn', TASK_NAME, '/tr', tr, '/sc', 'onlogon', '/rl', 'highest']
    r = _quiet_run(cmd)
    log('scheduled task register: %s' % ('OK' if r.returncode == 0 else 'FAIL(%d)' % r.returncode))
    _setup_shortcuts()
    log('PortFleet v%s silent install complete' % VERSION)
    return 0


def uninstall():
    if not is_admin():
        if '--quiet' not in sys.argv and relaunch_as_admin():
            log('elevation requested, elevated instance continues uninstall')
            return 0
        log('uninstall requires administrator privileges')
        _msgbox(T('需要管理员权限\n\n请右键本程序，选择"以管理员身份运行"后重试。', 'Administrator rights required.\n\nRight-click this program and choose "Run as administrator", then try again.'), MB_ICONERROR)
        return 1
    stop_service()
    _quiet_run(['schtasks', '/end', '/tn', TASK_NAME])
    r = _quiet_run(['schtasks', '/delete', '/f', '/tn', TASK_NAME])
    log('scheduled task unregister: %s' % ('OK' if r.returncode == 0 else 'FAIL'))
    _remove_shortcuts()
    log('uninstall complete: service stopped, autostart unregistered')
    _msgbox(T('卸载完成\n\n服务已停止，开机自启已注销。\n可删除安装目录：%s', 'Uninstall complete.\n\nThe service has been stopped and the startup entry removed.\nYou may delete the install directory: %s') % APP_DIR, MB_ICONINFORMATION)
    return 0


if __name__ == '__main__':
    if FROZEN:
        os.makedirs(LOG_DIR, exist_ok=True)
        # buffering=1 行缓冲：组件被硬杀/崩溃时日志不丢（块缓冲会整段蒸发）
        sys.stdout = sys.stderr = open(os.path.join(LOG_DIR, 'launcher.log'), 'a',
                                       encoding='utf-8', errors='replace', buffering=1)
    args = sys.argv[1:]
    if os.path.basename(sys.executable).lower().startswith('uninstall'):
        sys.exit(uninstall())
    if args and args[0] in COMPONENTS:
        run_component(args[0])
    elif '--install' in args:
        sys.exit(install())
    elif '--stop' in args:
        sys.exit(stop_service())
    elif '--uninstall' in args:
        sys.exit(uninstall())
    elif '--apply-update' in args:
        # 自动更新换手续执行人（updater 自身副本从装机目录外拉起，detached 跑完即走）
        i = args.index('--apply-update')
        pkg = args[i + 1] if len(args) > i + 1 else ''
        target = args[i + 2] if len(args) > i + 2 else ''
        try:
            import os as _os, time as _time
            _lp = _os.path.join(_os.environ.get('PF_APP_DIR') or SRC_DIR, 'logs', 'update-apply.log')
            _os.makedirs(_os.path.dirname(_lp), exist_ok=True)
            with open(_lp, 'a', encoding='utf-8', errors='replace') as _f:
                _f.write('%s applier started pkg=%s target=%s\n'
                         % (_time.strftime('%Y-%m-%d %H:%M:%S'), pkg, target))
        except Exception:
            pass
        sys.path.insert(0, SRC_DIR)
        import updater
        try:
            ok, msg = updater.apply_update(pkg, target)
        except Exception:
            # 崩了也不许弹错误框挂死（僵尸会占着换手续副本的锁）：写日志直接退
            import traceback
            log('apply-update CRASH:\n' + traceback.format_exc())
            sys.exit(1)
        log('apply-update pkg=%s target=%s -> %s: %s' % (pkg, target, ok, msg))
        sys.exit(0 if ok else 1)
    else:
        auto_open = '--autostart' not in args
        if not is_admin():
            # 手动双击常以标准令牌运行，而 WinDivert 截获需要管理员：
            # 优先借已注册的计划任务（注册即 highest）静默拉起提权实例，失败再走 UAC
            r = _quiet_run(['schtasks', '/run', '/tn', TASK_NAME])
            if r.returncode == 0:
                log('non-admin launch, elevated instance pulled up via scheduled task')
                if auto_open:
                    # 提权实例带 --autostart 不开页，由本实例代开管理页
                    _open_admin_when_ready()
                sys.exit(0)
            if relaunch_as_admin():
                log('elevation requested, elevated instance continues running')
                sys.exit(0)
        watchdog_loop(auto_open=auto_open)

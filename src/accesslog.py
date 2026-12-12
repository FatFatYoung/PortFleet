# -*- coding: utf-8 -*-
"""PortFleet accesslog.py - 访问日志统一写入口（logs/access-YYYY-MM-DD.log，JSONL）
gateway.js（访问/WS 行）、admin.py（登录/管理审计行）、redirector.py（防火墙拦截行）共写同文件。
格式 2026-12-12 杨总拍板更新：紧凑分隔符、ts 最前（时区符号+时间，与 gateway.js 同款）。
目录规则与 admin.py LOG_DIR 一致：冻结（装机）=exe 根 logs\\，开发=src\\logs（劈文件事故后定死）。
访客内网/公网双 IP 口径（lan_public）也收在本模块：admin/redirector 单一实现，防再度口径分家。
"""
import os
import sys
import json
import time
import calendar

LOG_DIR = os.path.join(os.path.dirname(sys.executable) if getattr(sys, 'frozen', False)
                       else os.path.dirname(os.path.abspath(__file__)), 'logs')


def _zone_symbol(lt):
    """时区符号（UTC+8 / UTC-5 / UTC+5:30）——按写入时刻的系统时区现算，不写死。"""
    off = int(calendar.timegm(lt) - time.mktime(lt))   # 本地时区当时偏移（秒）：同一时刻本地读数当 UTC 解读的差
    sign = '+' if off >= 0 else '-'
    hh, rem = divmod(abs(off), 3600)
    mm = rem // 60
    return 'UTC%s%d' % (sign, hh) + (':%d' % mm if mm else '')


def write_event(event, log_dir=None, **fields):
    """JSONL 一行：ts 首键、event 次之、调用方字段在后；整行单次 write 追加写（多进程共写不撕行）。
    log_dir 缺省=本模块 LOG_DIR；纯写不抛错（日志失败绝不带崩业务）。"""
    try:
        lt = time.localtime()
        ts = '%s %s' % (_zone_symbol(lt), time.strftime('%Y-%m-%d %H:%M:%S', lt))   # 时区符号+时间（2026-12-12 杨总定格式：UTC+8 2026-12-12 00:15:42）
        rec = {'ts': ts, 'event': event}   # ts 首键（2026-12-12 杨总：时间放日志记录最前面）
        rec.update(fields)
        d = log_dir or LOG_DIR
        os.makedirs(d, exist_ok=True)
        day = time.strftime('%Y-%m-%d', time.localtime())   # 按服务器本地天切文件
        with open(os.path.join(d, 'access-%s.log' % day), 'a', encoding='utf-8', errors='replace') as f:
            f.write(json.dumps(rec, ensure_ascii=False, separators=(',', ':')) + '\n')
    except Exception:
        pass


def is_private_ip(ip):
    # RFC1918 / 回环 / 链路本地 = 内网地址
    ip = (ip or '').strip()
    if not ip:
        return False
    if ip == '::1' or ip.startswith('127.'):
        return True
    parts = ip.split('.')
    if len(parts) == 4:
        try:
            a, b = int(parts[0]), int(parts[1])
        except ValueError:
            return False
        return a == 10 or (a == 192 and b == 168) or (a == 172 and 16 <= b <= 31)
    low = ip.lower()
    return low.startswith('fe80:') or low.startswith('fc') or low.startswith('fd')


def lan_public(ip, egress=''):
    # 访客内网/公网双 IP（2026-12-11 杨总"记录访客的内网ip和公网ip，两个同时存在"）：
    # 内网来源 → lan_ip=来源、public_ip=出口公网 IP（config.public_egress_ip，同一 NAT 下
    # 内网访客共享一个出口，值为空如实留空）；公网来源 → public_ip=来源、lan_ip=''（访客
    # 自己的内网 IP 在他家路由器 NAT 后 + 浏览器打码，网络层不可见）。与 gateway.js 同口径。
    ip = (ip or '').strip()
    if is_private_ip(ip):
        return {'lan_ip': ip, 'public_ip': (egress or '').strip()}
    return {'lan_ip': '', 'public_ip': ip}

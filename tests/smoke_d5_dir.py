# -*- coding: utf-8 -*-
"""实证 WinDivert 2.2 loopback 流量的 direction：inbound vs outbound 哪边能看到"""
import socket, threading, time, sys

results = {}

def grab(name, flt):
    from pydivert import WinDivert
    w = WinDivert(flt)
    w.open()
    got = []
    try:
        for _ in range(3):
            pkt = w.recv()
            got.append('%s dir=%s loopback=%s' % (pkt, pkt.direction, pkt.loopback))
    except Exception as e:
        got.append('EXC %s' % e)
    w.close()
    results[name] = got

t1 = threading.Thread(target=grab, args=('in', 'inbound and tcp.DstPort == 3000'))
t2 = threading.Thread(target=grab, args=('out', 'outbound and tcp.DstPort == 3000'))
t1.start(); t2.start()
time.sleep(1.5)

def conn():
    for _ in range(3):
        s = socket.socket()
        s.settimeout(2)
        try:
            s.connect(('127.0.0.1', 3000))
        except Exception:
            pass
        s.close()
        time.sleep(0.5)
threading.Thread(target=conn, daemon=True).start()
t1.join(timeout=10); t2.join(timeout=10)
for k in ('in', 'out'):
    print('===', k, '===')
    for line in results.get(k, ['(none)']):
        print(line)

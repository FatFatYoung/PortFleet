# -*- coding: utf-8 -*-
"""pydivert 最小抓包实证：true filter 能否 recv 到本机 connect 的包"""
import subprocess, sys, time, socket, threading

out = []

def grab():
    from pydivert import WinDivert
    w = WinDivert('tcp.DstPort == 3000')
    w.open()
    print('handle opened')
    for i in range(4):
        try:
            pkt = w.recv()   # 阻塞
            print('RECV:', pkt)
        except Exception as e:
            print('EXC:', type(e).__name__, e)
            break
    w.close()

t = threading.Thread(target=grab)
t.start()
time.sleep(1.5)

def conn():
    s = socket.socket()
    s.settimeout(3)
    try:
        s.connect(('127.0.0.1', 3000))
    except Exception as e:
        print('connect:', type(e).__name__)
    finally:
        s.close()

threading.Thread(target=conn).start()
t.join(timeout=15)
print('RESULT: captured=%d' % len([x for x in out if x.startswith('RECV')]))

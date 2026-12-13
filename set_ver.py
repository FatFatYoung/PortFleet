# -*- coding: utf-8 -*-
"""set_ver.py - 版本切版（updater.py/admin.py/version_info.txt 4 处）。用法: python set_ver.py 1.0.9.0"""
import sys

OLD = '1.1.1.0'
OLD_T = '1, 1, 1, 0'  # version_info.txt 的 filevers/prodvers 数字元组
TARGET = sys.argv[1] if len(sys.argv) > 1 else '1.0.9.0'
TARGET_T = ', '.join(TARGET.split('.'))
FILES = ('src/updater.py', 'src/admin.py', 'src/launcher.py', 'version_info.txt', 'installer/installer.py')
for p in FILES:
    s = open(p, encoding='utf-8').read()
    if TARGET == OLD:
        n = s.count('1.0.9.0')
        s = s.replace('1.0.9.0', OLD).replace(', '.join('1.0.9.0'.split('.')), OLD_T)
    else:
        n = s.count(OLD)
        assert n >= 1, p
        s = s.replace(OLD, TARGET).replace(OLD_T, TARGET_T)
    open(p, 'w', encoding='utf-8').write(s)
    print('patched', p, n)

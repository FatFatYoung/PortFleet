# -*- coding: utf-8 -*-
"""PortFleet 冒烟A: Server 2022 WinDivert 驱动加载实测"""
import sys
import pydivert

print("pydivert module:", pydivert.__file__)
ver = getattr(pydivert, "__version__", "?")
print("pydivert version:", ver)

try:
    # 打开即加载 WinDivert 驱动；规则只匹配不可能流量，立即关闭零影响
    w = pydivert.WinDivert("false")
    w.open()
    print("SMOKE_A_OK: driver loaded and handle opened")
    w.close()
    print("handle closed")
except Exception as e:
    print("SMOKE_A_FAIL:", type(e).__name__, str(e))
    sys.exit(1)

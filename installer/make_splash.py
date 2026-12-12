# -*- coding: utf-8 -*-
"""按版本号动态生成安装器 splash.png（PyInstaller --splash 用）。

原 splash.png 把 "v1.0.0.0" 烤死在图里，发版改 VERSION 后启动画面不跟随
（2026-12-12 杨总指出）。改为 build 时由本模块按 installer.py 的 VERSION
动态重绘整图，布局/字号/颜色取自原图像素测量值（480x220）：

  标题行  "PortFleet v{VERSION}"  ink top y=48   x=43  Segoe UI 32  #c8ccd4-ish
  小字1   "Starting installer, please wait..."   ink top y=109 x=41  Segoe UI 15
  小字2   "安装程序启动中，请稍候..."            ink top y=144 x=40  MSYH 15
  背景    (27,40,56)  小字色 (180,200,220)  标题色 (224,225,228)
"""
import os
import re

from PIL import Image, ImageDraw, ImageFont

W, H = 480, 220
BG = (27, 40, 56)
TITLE_COL = (224, 225, 228)
SUB_COL = (180, 200, 220)


def _font(name, size):
    for cand in (name, 'msyh.ttc', 'segoeui.ttf', 'arial.ttf'):
        try:
            return ImageFont.truetype(cand, size)
        except OSError:
            continue
    return ImageFont.load_default()


def _draw_line(draw, text, font, x, ink_top, color):
    bbox = font.getbbox(text)
    draw.text((x - bbox[0], ink_top - bbox[1]), text, font=font, fill=color)


def gen_splash(version, out_path):
    im = Image.new('RGB', (W, H), BG)
    d = ImageDraw.Draw(im)
    _draw_line(d, 'PortFleet v%s' % version, _font('segoeuisemilight.ttf', 32), 43, 48, TITLE_COL)
    _draw_line(d, 'Starting installer, please wait...', _font('segoeui.ttf', 15), 41, 109, SUB_COL)
    _draw_line(d, '安装程序启动中，请稍候...', _font('msyh.ttc', 15), 40, 144, SUB_COL)
    im.save(out_path)
    return out_path


def read_installer_version(installer_py):
    with open(installer_py, 'r', encoding='utf-8') as f:
        m = re.search(r"^VERSION = '([^']+)'", f.read(), re.M)
    if not m:
        raise SystemExit('splash: VERSION not found in %s' % installer_py)
    return m.group(1)


if __name__ == '__main__':
    base = os.path.dirname(os.path.abspath(__file__))
    ver = read_installer_version(os.path.join(base, 'installer.py'))
    out = gen_splash(ver, os.path.join(base, 'splash.png'))
    print('splash generated: %s -> v%s' % (out, ver))

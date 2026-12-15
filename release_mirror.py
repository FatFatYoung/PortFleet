# -*- coding: utf-8 -*-
"""release_mirror.py - 官网安装包镜像发版（发版四步，2026-12-12 定案）

四步：① docs/ 删旧包放新包（含 latest.json 清单）② 摘掉上一版"installer package" commit
     ③ 新的 installer package commit ④ push -f（仅 --push 显式开启；未发话不推是铁律）

历史卫生：只有安装包（exe+latest.json）走"摘旧重放"，README/官网改动的历史原样保留。
镜像 URL 恒定 https://fatfatyoung.github.io/PortFleet/PortFleet.exe（交付名不带版本号），
latest.json 的 downloads[0].url 指镜像、mirrors 放 Releases 兜底，官网按钮自动跟随。

用法：
  python release_mirror.py                  # 落 dist\\PortFleet.exe 到 main:docs/（本地 commit，不推）
  python release_mirror.py --push           # 落完顺手 push -f origin main（发话才用）
  python release_mirror.py --pkg PATH --version X.Y.Z.W --tag vX.Y.Z --date YYYY-MM-DD
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys

BASE = os.path.dirname(os.path.abspath(__file__))
SITE_BRANCH = 'main'
WORKTREE = os.path.join(BASE, '_site_tmp')
EXE_NAME = 'PortFleet.exe'
MIRROR_URL = 'https://fatfatyoung.github.io/PortFleet/' + EXE_NAME
PKG_COMMIT_MARK = 'installer package:'


def run(cmd, cwd=None, check=True):
    r = subprocess.run(cmd, cwd=cwd or BASE, capture_output=True, text=True, encoding='utf-8', errors='replace')
    if check and r.returncode != 0:
        raise SystemExit('FAILED: %s\n%s\n%s' % (' '.join(cmd), r.stdout, r.stderr))
    return r.stdout.strip()


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def read_version():
    sys.path.insert(0, os.path.join(BASE, 'installer'))
    from make_splash import read_installer_version
    return read_installer_version(os.path.join(BASE, 'installer', 'installer.py'))


def rebuild_worktree():
    run(['git', 'worktree', 'remove', WORKTREE, '--force'], check=False)
    run(['git', 'worktree', 'add', WORKTREE, SITE_BRANCH])


def drop_old_pkg_commit():
    """摘掉上一版 installer package commit（rebase --onto，只动它，其他历史原样）"""
    log = run(['git', 'log', '--grep', PKG_COMMIT_MARK, '-1', '--format=%H'], cwd=WORKTREE)
    if not log:
        print('step2: no previous installer package commit, skip')
        return
    run(['git', 'rebase', '--onto', log + '^', log], cwd=WORKTREE)
    print('step2: dropped old package commit %s' % log[:9])


def write_latest_json(site_docs, ver, date, digest, size, tag=None):
    path = os.path.join(site_docs, 'latest.json')
    data = {}
    if os.path.exists(path):
        with open(path, encoding='utf-8') as f:
            data = json.load(f)
    notes = ''
    changelog_path = os.path.join(site_docs, 'changelog.json')
    if os.path.exists(changelog_path):
        try:
            entries = json.load(open(changelog_path, encoding='utf-8'))
            for e in entries:
                if e.get('version') == ver:
                    notes = e.get('notes', '')
                    break
        except Exception:
            notes = ''
    if not notes:
        notes = data.get('notes', '')
    # 2026-12-15 修：官网 Changelog 当前版卡渲染 latest.json 的 notes，须为本版更新说明；
    # 原逻辑保留旧 notes 导致卡片一直显示产品通用介绍。旧 SHA/Website 行剥掉统一重拼。
    notes = re.sub(r'\n*Verify the download - SHA-256: [0-9a-fA-F]{64}', '', notes)
    notes = re.sub(r'\n*Website: \S+', '', notes)
    notes = (notes.rstrip() + '\n\nVerify the download - SHA-256: ' + digest +
             '\n\nWebsite: https://fatfatyoung.github.io/PortFleet/')
    data.update({
        'schema': 1,
        'name': 'PortFleet',
        'version': ver,
        'pub_date': date,
        'notes': notes,
    })
    data['downloads'] = [{
        'os': 'windows',
        'arch': 'x64',
        'url': MIRROR_URL,
        'mirrors': ['https://github.com/FatFatYoung/PortFleet/releases/download/%s/%s'
                    % (tag or 'v' + ver, EXE_NAME)],
        'sha256': digest,
        'size': size,
    }]
    with open(path, 'w', encoding='utf-8', newline='\n') as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
        f.write('\n')
    return path


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--pkg', default=os.path.join(BASE, 'dist', EXE_NAME))
    ap.add_argument('--version', default=None)
    ap.add_argument('--tag', default=None, help='Releases 兜底 URL 的 tag，默认 v+前三段')
    ap.add_argument('--date', default=datetime.date.today().isoformat())
    ap.add_argument('--push', action='store_true', help='落完 push -f origin main（发话才用）')
    a = ap.parse_args()

    pkg = os.path.abspath(a.pkg)
    if not os.path.exists(pkg):
        raise SystemExit('package not found: %s' % pkg)
    ver = a.version or read_version()
    digest = sha256_of(pkg)
    size = os.path.getsize(pkg)
    print('package: %s (%d bytes) sha256=%s' % (pkg, size, digest))
    print('version: %s -> mirror %s' % (ver, MIRROR_URL))

    rebuild_worktree()
    print('step1+2: worktree ready')
    drop_old_pkg_commit()

    site_docs = os.path.join(WORKTREE, 'docs')
    dst = os.path.join(site_docs, EXE_NAME)
    if os.path.exists(dst):
        os.remove(dst)
    shutil.copy2(pkg, dst)
    assert sha256_of(dst) == digest, 'copied exe digest mismatch'
    lj = write_latest_json(site_docs, ver, a.date, digest, size, a.tag)
    print('step1: exe + latest.json staged')

    run(['git', 'add', '--', 'docs/' + EXE_NAME, 'docs/latest.json'], cwd=WORKTREE)
    run(['git', 'commit', '-m', '%s v%s' % (PKG_COMMIT_MARK, ver)], cwd=WORKTREE)
    print('step3: package commit created')

    if a.push:
        run(['git', 'push', '-f', 'origin', SITE_BRANCH], cwd=WORKTREE)
        print('step4: pushed to origin/%s (force)' % SITE_BRANCH)
    else:
        print('step4: NOT pushed (run with --push when told to)')

    run(['git', 'worktree', 'remove', WORKTREE, '--force'], check=False)
    print('done.')


if __name__ == '__main__':
    main()

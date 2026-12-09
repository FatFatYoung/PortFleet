# tools/sync_site.py - PortFleet 官网数据同步工具（本地/CI 唯一实现）
# 用法: python tools/sync_site.py [--push]
#   从 GitHub Releases（公开 API，无需 token）生成:
#     docs/latest.json    更新清单（镜像源）：版本/下载地址/SHA-256/大小
#     docs/changelog.json 更新日志数据（官网渲染用）
#   latest.json 里手填的 mirrors 数组会被保留（镜像位人工维护）。
#   校验值优先取 GitHub API 的 asset.digest（页面 sha256 标签同源），
#   .sha256 附件 > 正文哈希行仅作兜底。
#   --push 时 git add/commit/push 一条龙（默认只写文件不推；CI 由 workflow 提交）。
import json, os, re, sys, urllib.request

REPO = 'FatFatYoung/PortFleet'
API = 'https://api.github.com/repos/' + REPO
SITE = 'https://fatfatyoung.github.io/PortFleet'
REPO_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOCS = os.path.join(REPO_DIR, 'docs')

H = {'User-Agent': 'sync-site', 'Accept': 'application/vnd.github+json'}


def get(url):
    return json.load(urllib.request.urlopen(urllib.request.Request(url, headers=H), timeout=30))


def asset_sha(asset):
    """取 .sha256 附件内容（64 位 hex），失败返回 ''"""
    try:
        raw = urllib.request.urlopen(
            urllib.request.Request(asset['browser_download_url'], headers=H), timeout=30).read().decode('utf-8', 'replace')
        m = re.search(r'[a-fA-F0-9]{64}', raw)
        return m.group(0).lower() if m else ''
    except Exception:
        return ''


def main():
    releases = get(API + '/releases?per_page=12')

    # 保留旧 latest.json 的 mirrors（镜像位人工维护）
    old_mirrors = {}
    try:
        old = json.load(open(os.path.join(DOCS, 'latest.json'), encoding='utf-8'))
        for d in old.get('downloads', []):
            old_mirrors[d.get('url', '')] = d.get('mirrors', [])
    except Exception:
        pass

    items = [r for r in releases if not r.get('draft') and not r.get('prerelease')]
    if not items:
        print('ERR no stable release'); sys.exit(1)
    latest = items[0]
    ver = latest['tag_name'].lstrip('vV')
    date = (latest.get('published_at') or '')[:10]

    exe = None
    for a in latest.get('assets', []):
        if a['name'] == 'PortFleet.exe':
            exe = a
            break
    if not exe:
        for a in latest.get('assets', []):
            if a['name'].lower().endswith('.exe'):
                exe = a
                break
    if not exe:
        print('ERR no exe asset in ' + latest['tag_name']); sys.exit(1)

    sha = ''
    # 取值优先级：GitHub API 的 asset.digest（页面 sha256 标签同源）> .sha256 附件 > 正文哈希行
    dg = exe.get('digest') or ''
    m = re.match(r'^sha256:([a-fA-F0-9]{64})$', dg)
    if m:
        sha = m.group(1).lower()
    if not sha:
        for a in latest.get('assets', []):
            if a['name'].lower().endswith('.sha256'):
                sha = asset_sha(a)
                break
    if not sha:
        bm = re.search(r'sha256[:=]\s*([a-f0-9]{64})', latest.get('body') or '', re.I)
        sha = bm.group(1).lower() if bm else ''

    manifest = {
        'schema': 1,
        'name': 'PortFleet',
        'version': ver,
        'pub_date': date,
        'notes': (latest.get('body') or '').strip()[:2000],
        'downloads': [{
            'os': 'windows',
            'arch': 'x64',
            'url': exe['browser_download_url'],
            'mirrors': old_mirrors.get(exe['browser_download_url'], []),
            'sha256': sha,
            'size': exe['size']
        }]
    }
    with open(os.path.join(DOCS, 'latest.json'), 'w', encoding='utf-8') as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)

    history = [{
        'version': r['tag_name'].lstrip('vV'),
        'date': (r.get('published_at') or '')[:10],
        'notes': (r.get('body') or '').strip()[:1200]
    } for r in items]
    with open(os.path.join(DOCS, 'changelog.json'), 'w', encoding='utf-8') as f:
        json.dump(history, f, ensure_ascii=False, indent=2)

    print('SYNC_OK version=' + ver + ' sha16=' + (sha[:16] or 'NONE') + ' size=' + str(exe['size']) + ' history=' + str(len(history)))
    print('MANIFEST ' + SITE + '/latest.json')

    if '--push' in sys.argv:
        import subprocess
        subprocess.run(['git', 'add', 'docs/latest.json', 'docs/changelog.json'], cwd=REPO_DIR, check=True)
        st = subprocess.run(['git', 'diff', '--cached', '--quiet'], cwd=REPO_DIR)
        if st.returncode != 0:
            subprocess.run(['git', 'commit', '-m', 'docs: sync site data (' + ver + ')'], cwd=REPO_DIR, check=True)
            subprocess.run(['git', 'push', 'origin', 'main'], cwd=REPO_DIR, check=True)
            print('PUSHED')
        else:
            print('NO_CHANGE')


if __name__ == '__main__':
    main()

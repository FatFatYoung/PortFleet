# -*- coding: utf-8 -*-
"""Release -> docs/latest.json + docs/PortFleet.exe (mirror) sync.

Runs in GitHub Actions on release published/edited (or manual dispatch).
Only stages a plain commit - dropping old package commits stays a manual step.
Token comes from the Actions runtime (GH_TOKEN), never echoed.
"""
import datetime
import hashlib
import json
import os
import re
import sys
import time
import urllib.request

REPO = os.environ.get('GITHUB_REPOSITORY', 'FatFatYoung/PortFleet')
TOKEN = os.environ.get('GH_TOKEN', '')
TAG = os.environ.get('RELEASE_TAG', '').strip()
API = 'https://api.github.com/repos/' + REPO
H = {'Authorization': 'Bearer ' + TOKEN,
     'Accept': 'application/vnd.github+json',
     'User-Agent': 'release-sync'}
MIRROR_URL = 'https://fatfatyoung.github.io/PortFleet/PortFleet.exe'


def api(url, data=None, method='GET', retries=3):
    h = dict(H)
    if data is not None:
        h['Content-Type'] = 'application/json'
    last_err = None
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, data=json.dumps(data).encode() if data is not None else None,
                                         headers=h, method=method)
            return json.load(urllib.request.urlopen(req, timeout=60))
        except Exception as e:
            last_err = e
            if attempt + 1 < retries:
                time.sleep(3 * (attempt + 1))
    raise last_err


def fetch_release():
    if TAG:
        return api(API + '/releases/tags/' + TAG)
    return api(API + '/releases/latest')


wait_asset = '--wait-asset' in sys.argv
rel = fetch_release()
version = rel['tag_name'].lstrip('v')
assets = [a for a in rel.get('assets', []) if a['name'] == 'PortFleet.exe']
if not assets and wait_asset:
    for _ in range(12):
        print('waiting for PortFleet.exe asset on', rel['tag_name'], '...')
        time.sleep(15)
        rel = fetch_release()
        assets = [a for a in rel.get('assets', []) if a['name'] == 'PortFleet.exe']
        if assets:
            break
if not assets:
    if wait_asset:
        print('SKIP: no PortFleet.exe asset ready on', rel['tag_name'])
        sys.exit(0)
    raise SystemExit('no PortFleet.exe asset on ' + rel['tag_name'])
asset = assets[0]

print('release:', rel['tag_name'], 'asset:', asset['size'], 'bytes')
blob = None
for attempt in range(3):
    try:
        blob = urllib.request.urlopen(
            urllib.request.Request(asset['browser_download_url'], headers=H), timeout=900).read()
        break
    except Exception as e:
        if attempt == 2:
            raise
        print('download retry after error:', e)
        time.sleep(5 * (attempt + 1))
data = blob
sha = hashlib.sha256(data).hexdigest()
print('sha256:', sha)

# keep the Verify-the-download SHA line in the release body truthful
body = rel.get('body', '')
fixed = re.sub(r'(SHA-256:\s*)[0-9a-fA-F]{64}', lambda m: m.group(1) + sha, body)
if fixed != body:
    api(API + '/releases/%d' % rel['id'], {'body': fixed}, method='PATCH')
    print('release body SHA line refreshed')

pub_date = (rel.get('published_at') or '')[:10] or datetime.date.today().isoformat()
notes = fixed
# keep the download-verification line present in latest.json notes (mirrors release_mirror.py format)
if not re.search(r'SHA-256:\s*[0-9a-fA-F]{64}', notes):
    notes = notes.rstrip() + '\n\nVerify the download - SHA-256: ' + sha
latest = {
    'schema': 1,
    'name': 'PortFleet',
    'version': version,
    'pub_date': pub_date,
    'notes': notes,
    'downloads': [{
        'os': 'windows',
        'arch': 'x64',
        'url': MIRROR_URL,
        'mirrors': [asset['browser_download_url']],
        'sha256': sha,
        'size': len(data),
    }],
}
os.makedirs('docs', exist_ok=True)
with open('docs/latest.json', 'w', encoding='utf-8') as f:
    json.dump(latest, f, indent=2, ensure_ascii=False)
    f.write('\n')
with open('docs/PortFleet.exe', 'wb') as f:
    f.write(data)
print('synced', version, sha[:16], len(data), 'bytes')

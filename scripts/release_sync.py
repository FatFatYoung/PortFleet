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
import urllib.request

REPO = os.environ.get('GITHUB_REPOSITORY', 'FatFatYoung/PortFleet')
TOKEN = os.environ.get('GH_TOKEN', '')
TAG = os.environ.get('RELEASE_TAG', '')
API = 'https://api.github.com/repos/' + REPO
H = {'Authorization': 'Bearer ' + TOKEN,
     'Accept': 'application/vnd.github+json',
     'User-Agent': 'release-sync'}
MIRROR_URL = 'https://fatfatyoung.github.io/PortFleet/PortFleet.exe'


def api(url, data=None, method='GET'):
    h = dict(H)
    if data is not None:
        h['Content-Type'] = 'application/json'
    req = urllib.request.Request(url, data=json.dumps(data).encode() if data is not None else None,
                                 headers=h, method=method)
    return json.load(urllib.request.urlopen(req, timeout=60))


if TAG:
    rel = api(API + '/releases/tags/' + TAG)
else:
    # manual dispatch without a release event: take the latest release
    rel = api(API + '/releases/latest')

version = rel['tag_name'].lstrip('v')
assets = [a for a in rel.get('assets', []) if a['name'] == 'PortFleet.exe']
if not assets:
    raise SystemExit('no PortFleet.exe asset on ' + rel['tag_name'])
asset = assets[0]

print('release:', rel['tag_name'], 'asset:', asset['size'], 'bytes')
data = urllib.request.urlopen(
    urllib.request.Request(asset['browser_download_url'], headers=H), timeout=900).read()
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

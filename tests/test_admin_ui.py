# -*- coding: utf-8 -*-
"""管理页 UI 执行级测试（2026-12-11 整页失效事故后新增）。

用 bun + DOM 桩真跑 admin.html 里的 <script>：灌一份带数据的 /api/admin/state，
断言状态条/端口/用户/ACL/防火墙 chips 全部渲染出来。JS 运行时一崩，对应断言即 FAIL
——2026-12-11 的 fwRender 键位 bug（_fw[which] 读 undefined）就是这类"API 全绿、
页面全死"的漏网，以后归本考场抓。
直接运行：python tests/test_admin_ui.py
"""
import io
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PAGE = os.path.join(ROOT, 'src', 'pages', 'admin.html')
BUN = r'C:\Users\Administrator\.bun\bin\bun.exe'

src = io.open(PAGE, encoding='utf-8').read()
# 防回潮哨兵：HTML 区（script 外）不许出现 \\' 字面反斜杠单引号
# （2026-12-12 事故：onclick/onkeydown 落字成 \\' -> JS 语法错误 -> 按钮点击没反应）
_h = src.split('<script>')[0]
_a = src.split('</script>')[-1]
assert "\\'" not in _h, 'HTML head has literal backslash-quote (onclick escape regression)'
assert "\\'" not in _a, 'HTML tail has literal backslash-quote (onclick escape regression)'
script = '\n'.join(re.findall(r'<script>(.*?)</script>', src, re.S))
ids = sorted(set(re.findall(r'id="([^"]+)"', src)))
assert script and ids, 'admin.html script/ids extract failed'

HARNESS = r'''
const fs = require('fs');
const code = fs.readFileSync(process.argv[2], 'utf8');
const IDS = JSON.parse(process.argv[3]);
const els = {};
function mkEl(id) {
  return {id, innerHTML: '', textContent: '', value: '', placeholder: '', title: '', className: '',
          style: {}, dataset: {}, classList: {add() {}, remove() {}},
          setAttribute() {}, getAttribute() { return null; }, addEventListener() {}, focus() {}};
}
for (const id of IDS) els[id] = mkEl(id);
global.window = {__LANG__: 'zh'};
global.document = {
  title: '', documentElement: {lang: ''},
  getElementById: id => els[id] || null,
  querySelectorAll: () => []
};
const STATE = {
  ok: true, username: 'admin', admin_port: 28765, auth_rotate_minutes: 30,
  session_minutes: 240, auth_next_rotate_ts: 0,
  firewall: {mode: 'blacklist', blacklist: ['10.0.0.9'], whitelist: []},
  ports: [{name: 'TESTSITE', listen: 8081, target: '', scheme: 'http', auth: 'required',
           scope: {local: 'takeover', lan: 'takeover', wan: 'takeover'}}],
  users: [{username: 'tester', is_admin: false, online: true}],
  online_users: 1, gateway_running: true, redirector_running: true, redirector_detail: '',
  acl: {tester: [8081]}
};
global.fetch = async () => ({json: async () => STATE});
global.setInterval = () => 0;
global.location = {reload() {}, href: '', protocol: 'http:', hostname: '127.0.0.1'};
global.prompt = () => null;
process.on('unhandledRejection', e => {
  console.log('FAIL async-crash ' + e);
  process.exit(1);
});
let runErr = '';
try { (new Function(code))(); } catch (e) { runErr = String(e); }
setTimeout(() => {
  const A = [];
  const ck = (name, ok, detail) => A.push((ok ? 'PASS ' : 'FAIL ') + name + (ok ? '' : ' | ' + (detail || '')));
  const has = (id, needle) => (els[id] ? els[id].innerHTML : '').includes(needle);
  ck('script top-level ran', runErr === '', runErr);
  ck('whoami set', els['whoami'] && els['whoami'].textContent === 'admin', '');
  ck('stat chips rendered (admin_port)', has('stat', '28765'), els['stat'].innerHTML.slice(0, 100));
  ck('stat chips rendered (rotate min)', has('stat', '30'), '');
  ck('stat2 rendered', has('stat2', '1'), els['stat2'].innerHTML.slice(0, 100));
  ck('port row rendered', has('ports-list', 'TESTSITE'), els['ports-list'].innerHTML.slice(0, 100));
  ck('port row policy text', has('ports-list', '8081'), '');
  ck('user row rendered', has('users-list', 'tester'), els['users-list'].innerHTML.slice(0, 100));
  ck('acl options rendered', has('acl-ports', '8081'), els['acl-ports'].innerHTML.slice(0, 100));
  ck('fw black chips rendered', has('fw-chips-black', '10.0.0.9'), els['fw-chips-black'].innerHTML.slice(0, 100));
  ck('fw white chips element used', els['fw-chips-white'] !== undefined, '');
  console.log(A.join('\n'));
  process.exit(A.some(x => x.startsWith('FAIL')) ? 1 : 0);
}, 150);
'''

td = tempfile.mkdtemp(prefix='pf_ui_')
hp = os.path.join(td, 'harness.js')
sp = os.path.join(td, 'admin_script.js')
io.open(hp, 'w', encoding='utf-8').write(HARNESS)
io.open(sp, 'w', encoding='utf-8').write(script)

r = subprocess.run([BUN, hp, sp, __import__('json').dumps(ids)],
                   capture_output=True, timeout=120)
out = (r.stdout or b'').decode('utf-8', 'replace')
err = (r.stderr or b'').decode('utf-8', 'replace')
print(out)
if err.strip():
    print('[bun stderr]', err[:600])
fails = [l for l in out.splitlines() if l.startswith('FAIL')]
if r.returncode != 0 or fails:
    print('RESULT FAILED (%d fail, rc=%s)' % (len(fails), r.returncode))
    sys.exit(1)
print('RESULT PASS (%d checks)' % len([l for l in out.splitlines() if l.startswith('PASS')]))

// PortFleet gateway.js - 认证网关（监听影子端口，认证通过回连原站）
// 架构：WinDivert 把「外部→对外端口」流量截到影子端口，本组件认证后 proxy 回 对外端口（原站零改动）；
// 回连统一绑定源端口段 47000-47999（截获层凭此放行"自己人"，本机回环也进认证）
const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const net = require('net');
const httpProxy = require('http-proxy');

// 基准目录：bun 编译会把构建时源码目录烤进 __dirname（客户机上该路径不存在），
// v1.0.0.0 客户"一加规则就死"根因即此：编译网关读不到 exe 旁配置，一个接管口都没建。
// 候选顺序：exe 所在目录（生产布局 gateway.exe 与 config.json 同目录）优先，
// __dirname 兜底（bun run 源码模式）。仿 Python 侧 frozen 约定。
function pickBaseDir() {
  for (const d of [path.dirname(process.execPath), __dirname]) {
    try { if (fs.existsSync(path.join(d, 'config.json'))) return d; } catch (e) {}
  }
  return __dirname;
}
const BASE_DIR = pickBaseDir();
const CONFIG_PATH = path.join(BASE_DIR, 'config.json');
const SHADOW_MAP_PATH = path.join(BASE_DIR, 'shadow_map.json');
const AUTH_STATE_PATH = path.join(BASE_DIR, 'auth_state.json');
const ADMIN_STATE_PATH = path.join(BASE_DIR, 'admin_port_state.json');
const CERTS_DIR = path.join(BASE_DIR, 'certs');

let config = {};
let shadowMap = {};
let listeners = {};   // listen -> {server, ws}
const proxy = httpProxy.createProxyServer({ ws: true, xfwd: false, selfHandleResponse: true });

// ===== 网关回连原站专用源端口段（47000-47999，与 redirector.py 豁免段一致）=====
// 本机回环流量一律进截获（本机访问也进认证）；截获层只放行「loopback 且源端口在本段」的包
// （=本组件回连原站），按此识别"自己人"，防 gateway->target 同端口回连死循环。
const GW_SRC_LO = 47000, GW_SRC_HI = 47999;
// auto 回源回退标记：ECONNREFUSED 后该端口自动改回 127.0.0.1（原站只监听 127.0.0.1 的场景）
const autoFallback = {};
const gwSrcFree = [];
for (let p = GW_SRC_LO; p <= GW_SRC_HI; p++) gwSrcFree.push(p);
function allocGwSrcPort() {
    // 随机取段内端口：Windows excludedportrange 会动态保留个别端口（bind 报 EACCES），
    // 顺序分配必撞保留口，随机+重试可完全避开
    return GW_SRC_LO + Math.floor(Math.random() * (GW_SRC_HI - GW_SRC_LO + 1));
}
function releaseGwSrcPort(p) {
    if (p >= GW_SRC_LO && p <= GW_SRC_HI && gwSrcFree.indexOf(p) < 0) gwSrcFree.push(p);
}
// 回源前置探测：auto 目标先探 TCP 通不通，不通（原站只监听 127.0.0.1 的场景）直接换 127.0.0.1，
// 避开 http-proxy 报错后响应已被终结、重试晚一步的竞态
function probeOnce(host, port, cb) {
    const s = net.connect({ host: host, port: port, localPort: allocGwSrcPort() });
    let done = false;
    const finish = (ok) => { if (!done) { done = true; try { s.destroy(); } catch (e) {} cb(ok); } };
    s.setTimeout(1500);
    s.once('connect', () => finish(true));
    s.once('timeout', () => finish(false));
    s.once('error', () => finish(false));
}
function gwCreateConnection(options) {
    const opt = Object.assign({}, options, { localPort: allocGwSrcPort() });
    const sock = net.createConnection(opt);
    sock.once('close', () => releaseGwSrcPort(opt.localPort));
    sock.once('error', (e) => {
        if (e && (e.code === 'EADDRINUSE' || e.code === 'EADDRNOTAVAIL')) releaseGwSrcPort(opt.localPort);
    });
    return sock;
}
const gwAgentHttp = new http.Agent({ keepAlive: true });
gwAgentHttp.createConnection = gwCreateConnection;
const gwAgentHttps = new https.Agent({ keepAlive: true });
gwAgentHttps.createConnection = gwCreateConnection;
function gwAgentFor(protocol) { return protocol === 'https:' ? gwAgentHttps : gwAgentHttp; }

function readJson(p, dft) {
    try { return JSON.parse(fs.readFileSync(p, 'utf-8')); } catch (e) { return dft; }
}

function adminBase() {
    const st = readJson(ADMIN_STATE_PATH, {});
    return 'http://127.0.0.1:' + (st.admin_port || 28765);
}

function authPort() {
    const st = readJson(AUTH_STATE_PATH, {});
    return st.port || 0;
}

function cookieToken(req) {
    const name = config.cookie_name || 'portfleet_token';
    const raw = req.headers.cookie || '';
    for (const part of raw.split(';')) {
        const [k, v] = part.trim().split('=');
        if (k === name) return decodeURIComponent(v || '');
    }
    return '';
}

// 调 admin 本地 API
function adminPost(pathname, body) {
    return new Promise((resolve) => {
        const data = JSON.stringify(body);
        const u = new URL(adminBase() + pathname);
        const req = http.request({
            hostname: u.hostname, port: u.port, path: u.pathname, method: 'POST',
            headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(data) }
        }, (res) => {
            let buf = '';
            res.on('data', (c) => buf += c);
            res.on('end', () => { try { resolve(JSON.parse(buf)); } catch (e) { resolve({}); } });
        });
        req.on('error', () => resolve(null));   // admin 挂 = fail-closed
        req.setTimeout(3000, () => { req.destroy(); resolve(null); });
        req.end(data);
    });
}

async function checkAuth(req, port) {
    const token = cookieToken(req);
    if (!token) return null;
    const a = await adminPost('/api/gw-auth', { token });
    if (!a || !a.valid) return null;
    const p = await adminPost('/api/gw-check-port', { token, port });
    if (!p || !p.authorized) return { username: a.username, denied: true };
    return { username: a.username };
}

function redirectToAuth(res, reqHost, port, nextUrl) {
    const ap = authPort();
    if (!ap) { res.writeHead(503, { 'Content-Type': 'text/plain' }); res.end('Service unavailable'); return; }
    const host = (reqHost || '').split(':')[0] || '127.0.0.1';
    const authUrl = 'http://' + host + ':' + ap + '/?next=' + encodeURIComponent(nextUrl);
    res.writeHead(302, { 'Location': authUrl, 'Cache-Control': 'no-store' });
    res.end();
}

function targetOf(entry, localAddress) {
    // 回连原站（原站零改动）；目标留空 = 自动取 http://<客户端访问的本机 IP>:<对外端口>。
    // 必须走客户端访问的那个 IP 而不是 127.0.0.1：IIS 站点绑定指定 IP 时，
    // 回 127.0.0.1 会被 http.sys 按“目的 IP+Host”双配对拒绝 = 400 Invalid Hostname（客户实测）。
    // 截获层只改端口不动 IP，req.socket.localAddress 即原站绑定地址；
    // 自访己 IP 在 Windows 走内部回送（loopback 标记）；本机访问同样进认证，
    // 回连豁免靠源端口段 47000-47999（GW_SRC），不靠 !loopback。
    const autoHost = () => {
        if (autoFallback[entry.listen]) return '127.0.0.1';   // ECONNREFUSED 后回退（原站只听 127.0.0.1）
        const h = String(localAddress || '').replace(/^::ffff:/, '');
        return h || '127.0.0.1';
    };
    const raw = (entry.target || '').trim();
    if (!raw) return { protocol: 'http:', host: autoHost(), port: entry.listen };
    try {
        const u = new URL(raw);
        return { protocol: u.protocol, host: u.hostname, port: u.port || (u.protocol === 'https:' ? 443 : 80) };
    } catch (e) {
        console.error('[gw] port', entry.listen, 'invalid target, falling back to default');
        return { protocol: 'http:', host: autoHost(), port: entry.listen };
    }
}

function startListener(entry) {
    const listen = entry.listen;
    const shadow = shadowMap[String(listen)];
    if (!shadow) { console.error('[gw] port', listen, 'no shadow port mapping yet (waiting for interceptor allocation), retrying'); return; }
    const isTls = (entry.scheme === 'https');

    const handler = async (req, res) => {
        // 页面心跳端点（注入脚本调用）：不回源，管在线状态与“关页即断”
        const purl = (req.url || '').split('?')[0];
        // 心跳脚本文件（CSP script-src 'self' 放行的下发通道）
        if (req.method === 'GET' && purl === '/__portfleet_hb.js') {
            res.writeHead(200, { 'Content-Type': 'application/javascript; charset=utf-8', 'Cache-Control': 'no-store' });
            res.end(HB_JS);
            return;
        }
        // 页面心跳端点（注入脚本调用）：不回源，管在线状态与“关页即断”
        if (req.method === 'POST' && purl === '/__portfleet_hb') {
            let body = '';
            req.on('data', (c) => body += c);
            req.on('end', async () => {
                let d = {};
                try { d = JSON.parse(body); } catch (e) {}
                const a = await checkAuth(req, listen);
                if (!a) {
                    // 会话过期/无效：401 让页面脚本立刻跳认证页（否则浏览器缓存着旧页，要 Ctrl+F5 才发现过期）
                    const ap = authPort();
                    const h = ((req.headers.host || '').split(':')[0]) || '127.0.0.1';
                    res.writeHead(401, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
                    res.end(JSON.stringify({ auth: ap ? ('http://' + h + ':' + ap + '/') : '' }));
                    return;
                }
                if (a && !a.denied && d.page_id) {
                    const r = await adminPost(d.close ? '/api/gw-page-close' : '/api/gw-heartbeat',
                        { username: a.username, page_id: String(d.page_id).slice(0, 64) });
                    if (d.close && r && r.disconnected) console.log('[gw] user', a.username, 'all tabs closed, session terminated');
                }
                res.writeHead(204, { 'Cache-Control': 'no-store' });
                res.end();
            });
            return;
        }
        let target = targetOf(entry, req.socket.localAddress);
        // auto 目标（target 留空）且未回退：先探通不通，不通则换 127.0.0.1（原站只监听 127.0.0.1 的场景）
        if (!(entry.target || '').trim()) {
            if (autoFallback[entry.listen]) {
                target = { protocol: target.protocol, host: '127.0.0.1', port: target.port };
            } else {
                const ok = await new Promise((r) => probeOnce(target.host, target.port, r));
                if (!ok) {
                    console.error('[gw] upstream probe', target.host + ':' + target.port, 'unreachable - auto switching to 127.0.0.1 (port ', listen, '）');
                    autoFallback[entry.listen] = true;
                    target = { protocol: target.protocol, host: '127.0.0.1', port: target.port };
                }
            }
        }
        if (process.env.PF_DEBUG) {
            console.log('[gw-dbg] upstream port', listen, '->', target.protocol + '//' + target.host + ':' + target.port,
                        '| client Host:', req.headers.host, '| localAddress:', req.socket.localAddress);
        }
        const host = req.headers.host || ('127.0.0.1:' + listen);
        const nextUrl = (isTls ? 'https' : 'http') + '://' + host + req.url;
        const auth = await checkAuth(req, listen);
        if (!auth) { redirectToAuth(res, req.headers.host, listen, nextUrl); return; }
        if (auth.denied) {
            const ap = authPort();
            res.writeHead(302, { 'Location': 'http://' + (req.headers.host || '').split(':')[0] + ':' + ap + '/denied?username=' + encodeURIComponent(auth.username) + '&port=' + listen + '&next=' + encodeURIComponent(nextUrl) });
            res.end();
            return;
        }
        req.headers['x-gateway-user'] = auth.username;
        // zstd 我方不解码，摘掉它让原站用 gzip/deflate/br 应答，保证 HTML 可解码注入心跳
        if (req.headers['accept-encoding']) req.headers['accept-encoding'] = 'gzip, deflate, br';
        proxy.web(req, res, { target: target.protocol + '//' + target.host + ':' + target.port, agent: gwAgentFor(target.protocol) });
    };

    let server;
    if (isTls) {
        const keyPath = path.join(CERTS_DIR, listen + '.key');
        const certPath = path.join(CERTS_DIR, listen + '.pem');
        if (!fs.existsSync(keyPath) || !fs.existsSync(certPath)) {
            console.error('[gw] port ' + listen + ' missing certificate file certs/' + listen + '.pem/.key');
            return;
        }
        server = https.createServer({ key: fs.readFileSync(keyPath), cert: fs.readFileSync(certPath) }, handler);
    } else {
        server = http.createServer(handler);
    }

    server.on('upgrade', async (req, socket, head) => {
        let target = targetOf(entry, req.socket.localAddress);
        // auto 目标（target 留空）且未回退：先探通不通，不通则换 127.0.0.1（原站只监听 127.0.0.1 的场景）
        if (!(entry.target || '').trim()) {
            if (autoFallback[entry.listen]) {
                target = { protocol: target.protocol, host: '127.0.0.1', port: target.port };
            } else {
                const ok = await new Promise((r) => probeOnce(target.host, target.port, r));
                if (!ok) {
                    console.error('[gw] upstream probe', target.host + ':' + target.port, 'unreachable - auto switching to 127.0.0.1 (port ', listen, '）');
                    autoFallback[entry.listen] = true;
                    target = { protocol: target.protocol, host: '127.0.0.1', port: target.port };
                }
            }
        }
        const auth = await checkAuth(req, listen);
        if (!auth || auth.denied) { socket.destroy(); return; }
        req.headers['x-gateway-user'] = auth.username;
        proxy.ws(req, socket, head, { target: target.protocol + '//' + target.host + ':' + target.port, agent: gwAgentFor(target.protocol) });
    });

    server.on('error', (e) => console.error('[gw] listen error', listen, e.message));
    server.listen(shadow, '0.0.0.0', () => console.log('[gw] managed port', listen, '-> shadow port', shadow, isTls ? '(HTTPS)' : ''));
    listeners[String(listen)] = server;
}

// ---------------- 页面心跳注入（关标签页立即切断） ----------------
// 只做纯 ASCII 字节级操作：不解码字符集，GBK/UTF-8 页面都安全；脚本本身纯 ASCII。
// 脚本：每 10s 心跳 + pagehide/beforeunload 时 sendBeacon 报“页已关”；
// 全部页关 → 管理端立即切断该用户会话（/api/gw-page-close）。
// 脚本以独立文件端点 /__portfleet_hb.js 下发，注入的只是 <script src> 标签：
// 站点若有 CSP script-src 'self'，内联注入会被拦（客户现场“没实现”的原因），src 形式放行。
// 关页信号双通道：sendBeacon + keepalive fetch（尽力送达；丢了有后台清扫兜底）。
const HB_JS = 'var p="__portfleet_hb";var id=Math.random().toString(36).slice(2);' +
    'function ping(){fetch("/"+p,{method:"POST",keepalive:true,body:JSON.stringify({page_id:id,close:false}),headers:{"Content-Type":"application/json"}})' +
    '.then(function(r){if(r.status===401){r.json().then(function(j){location.href=(j&&j.auth)?(j.auth+"?next="+encodeURIComponent(location.href)):location.href;}).catch(function(){location.href=location.href;});}}).catch(function(){});}' +
    'function bye(){var j=JSON.stringify({page_id:id,close:true});' +
    'try{navigator.sendBeacon("/"+p,new Blob([j],{type:"application/json"}));}catch(e){}' +
    'try{fetch("/"+p,{method:"POST",keepalive:true,body:j,headers:{"Content-Type":"application/json"}});}catch(e){}}' +
    'setInterval(ping,10000);ping();' +
    'addEventListener("pagehide",bye);addEventListener("beforeunload",bye);';
const HB_TAG = '<script src="/__portfleet_hb.js"></script>';

function findBodyClose(buf) {
    const hay = buf.toString('latin1').toLowerCase();
    let i = hay.lastIndexOf('</body>');
    if (i < 0) i = hay.lastIndexOf('</html>');
    return i;
}

proxy.on('proxyRes', (pres, req, res) => {
    const ct = String(pres.headers['content-type'] || '');
    const enc = String(pres.headers['content-encoding'] || '').toLowerCase().trim();
    const okEnc = !enc || enc === 'identity' || enc === 'gzip' || enc === 'deflate' || enc === 'br';
    const inject = req.method === 'GET' && pres.statusCode === 200 && /^text\/html/i.test(ct) && okEnc;
    if (!inject) {
        try {
            res.writeHead(pres.statusCode, pres.headers);
            pres.pipe(res);
        } catch (e) { try { res.end(); } catch (e2) {} }
        return;
    }
    const chunks = [];
    pres.on('data', (c) => chunks.push(c));
    pres.on('end', () => {
        const raw = Buffer.concat(chunks);
        let buf = raw, decoded = false;
        try {
            if (enc === 'gzip') { buf = zlib.gunzipSync(raw); decoded = true; }
            else if (enc === 'deflate') {
                try { buf = zlib.inflateSync(raw); decoded = true; }
                catch (e) { buf = zlib.inflateRawSync(raw); decoded = true; }
            } else if (enc === 'br') { buf = zlib.brotliDecompressSync(raw); decoded = true; }
            else { buf = raw; decoded = true; }
            const i = findBodyClose(buf);
            const out = i >= 0
                ? Buffer.concat([buf.slice(0, i), Buffer.from(HB_TAG, 'latin1'), buf.slice(i)])
                : Buffer.concat([buf, Buffer.from(HB_TAG, 'latin1')]);
            const h = Object.assign({}, pres.headers);
            delete h['content-encoding'];
            delete h['transfer-encoding'];
            delete h['content-length'];
            delete h['etag'];
            delete h['content-md5'];
            h['content-length'] = String(out.length);
            res.writeHead(pres.statusCode, h);
            res.end(out);
        } catch (e) {
            console.error('[gw] heartbeat inject failed (passthrough fallback):', e.message);
            try {
                const h = Object.assign({}, pres.headers);
                if (decoded) {
                    delete h['content-encoding'];
                    delete h['transfer-encoding'];
                    delete h['content-length'];
                    h['content-length'] = String(raw.length);
                }
                res.writeHead(pres.statusCode, h);
                res.end(raw);
            } catch (e2) { try { res.end(); } catch (e3) {} }
        }
    });
    pres.on('error', () => { try { res.end(); } catch (e) {} });
});

// 回源失败必须留痕（502 不能无声），并给客户端明确 502
proxy.on('error', (err, req, res) => {
    console.error('[gw] upstream request failed:', err.code || err.message);
    try {
        if (res && !res.headersSent) {
            res.writeHead(502, { 'Content-Type': 'text/plain' });
            res.end('Bad gateway');
        }
    } catch (e) {}
});

function applyConfig() {
    const cfg = readJson(CONFIG_PATH, null);
    if (!cfg) return;
    config = cfg;
    shadowMap = readJson(SHADOW_MAP_PATH, {});
    const want = {};
    for (const entry of cfg.gateway_ports || []) want[String(entry.listen)] = entry;
    // 停掉不再需要的
    for (const k of Object.keys(listeners)) {
        if (!want[k]) { try { listeners[k].close(); } catch (e) {} delete listeners[k]; console.log('[gw] released port', k); }
    }
    // 启动/重建（配置变更热重建）
    for (const k of Object.keys(want)) {
        const entry = want[k];
        const old = listeners[k];
        const shadowChanged = old && old._shadow !== shadowMap[k];
        const sig = JSON.stringify(entry);
        if (old && old._sig === sig && !shadowChanged) continue;
        if (old) { try { old.close(); } catch (e) {} delete listeners[k]; }
        startListener(entry);
        if (listeners[k]) { listeners[k]._sig = sig; listeners[k]._shadow = shadowMap[k]; }
    }
}

proxy.on('error', (e, req, res) => {
    if (res && res.writeHead && !res.headersSent) { res.writeHead(502); res.end('Bad gateway'); }
});

// 配置热加载
let watchTimer = null;
function onChange() {
    clearTimeout(watchTimer);
    watchTimer = setTimeout(applyConfig, 300);
}
// fs.watch 只是快路径：shadow_map.json 由截获层 os.replace 原子替换，文件未就绪时
// fs.watch 会静默抛错、watcher 永不注册——只靠它会漏掉影子端口映射，外部流量被
// 改写进无人监听的影子端口 = 拒绝连接。3 秒轮询兜底，彻底消除这类脱节。
for (const p of [CONFIG_PATH, SHADOW_MAP_PATH]) {
    try { fs.watch(p, onChange); } catch (e) {}
}
setInterval(applyConfig, 3000);

applyConfig();
console.log('[gw] base dir', BASE_DIR, '| config', CONFIG_PATH, fs.existsSync(CONFIG_PATH) ? 'OK' : 'MISSING');
console.log('[gw] PortFleet auth gateway started v1.0.0.0');

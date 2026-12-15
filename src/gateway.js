// PortFleet gateway.js - 认证网关（监听影子端口，认证通过回连原站）
// 架构：WinDivert 把「外部→对外端口」流量截到影子端口，本组件认证后 proxy 回 对外端口（原站零改动）；
// 回连统一绑定源端口段 47000-47999（截获层凭此放行"自己人"，本机回环也进认证）
const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const net = require('net');
const tls = require('tls');
const httpProxy = require('http-proxy');

// 日志统一带时间戳（YYYY-MM-DD HH:MM:SS 本地时间，与 Python 侧格式一致）
{
  const pad = n => String(n).padStart(2, '0');
  const ts = () => {
    const d = new Date();
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  };
  const _clog = console.log.bind(console);
  console.log = (...a) => _clog(ts(), ...a);
}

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
// ===== 源口记账（2026-12-14 基准压测暴露的 502 根因）=====
// 旧病灶三连：① auto 目标每请求 probeOnce 烛一口（destroy=主动关 -> TIME_WAIT ~150s）；
// ② allocGwSrcPort 纯随机不记账，撞上在用口/冷却口 bind 报 EADDRINUSE；③ 回源收摊我方
// 抢在对端 FIN 之前先关（主动关）-> 源口进 TIME_WAIT，高速下 1000 口段耗尽即 502。
// 修法：busy/cool 记账 + bind 失败换口重试（agent 异步 createConnection）+ 探测缓存 30s
// + 被动关延迟收摊（等对端 FIN 再关，源口立即可复用——TIME_WAIT 只锁主动关一方）。
const gwSrcBusy = new Set();
const gwSrcCoolUntil = new Map();   // port -> 冷却到期 ms（TIME_WAIT/被占避让）
const GW_SRC_COOL_MS = 180000;      // TIME_WAIT 实测 ~150s 过期，避让 180s
function markCool(p, ms) {
    if (p >= GW_SRC_LO && p <= GW_SRC_HI) gwSrcCoolUntil.set(p, Date.now() + (ms || GW_SRC_COOL_MS));
}
function allocGwSrcPort() {
    // 随机取段内端口：Windows excludedportrange 会动态保留个别端口（bind 报 EACCES），
    // 顺序分配必撞保留口，随机+重试可完全避开
    const now = Date.now();
    for (let i = 0; i < 32; i++) {
        const p = GW_SRC_LO + Math.floor(Math.random() * (GW_SRC_HI - GW_SRC_LO + 1));
        if (gwSrcBusy.has(p)) continue;
        if ((gwSrcCoolUntil.get(p) || 0) > now && i < 24) continue;   // 冷却口前24 轮避让，之后兜底
        gwSrcBusy.add(p);
        return p;
    }
    for (let p = GW_SRC_LO; p <= GW_SRC_HI; p++) {
        if (!gwSrcBusy.has(p)) { gwSrcBusy.add(p); return p; }
    }
    return -1;   // 全段忙（极端），交调用方报错
}
function releaseGwSrcPort(p) {
    gwSrcBusy.delete(p);
}
// 回源前置探测：auto 目标先探 TCP 通不通，不通（原站只监听 127.0.0.1 的场景）直接换 127.0.0.1，
// 避开 http-proxy 报错后响应已被终结、重试晚一步的竞态。
// 2026-12-14：探测结果缓存 30s——旧版每请求探一次、每次烧一个源口（destroy=主动关进
// TIME_WAIT），是压测 502 端口耗尽的主烧口源；通了就免探，失败不缓存（回退语义不变）。
const probeOkAt = {};   // 'host:port' -> 最近一次探测成功时间
function probeOnce(host, port, cb) {
    const key = host + ':' + port;
    const now = Date.now();
    if ((probeOkAt[key] || 0) > now - 30000) { cb(true); return; }
    const lp = allocGwSrcPort();
    if (lp < 0) { cb(true); return; }   // 段全忙=极端状态：不探测不改回退态，交给真实请求自己定夺
    const s = bindGwSrc(net.connect({ host: host, port: port, localPort: lp }), lp);
    let done = false;
    const finish = (ok) => {
        if (!done) {
            done = true;
            if (ok) probeOkAt[key] = now;
            try { s.destroy(); } catch (e) {}
            cb(ok);
        }
    };
    s.setTimeout(1500);
    s.once('connect', () => finish(true));
    s.once('timeout', () => finish(false));
    s.once('error', () => finish(false));
}
// 回连源口绑定只做最外层注入；TLS 一律交 tls 层（握手/SNI）。
// 2026-12-10 修复病灶：原 gwAgentHttps.createConnection 也覆盖成裸 net.createConnection，
// TLS 握手整个不发生 = 纯 HTTP 打对端 TLS 口（ECONNRESET -> 502 Bad gateway / socket hang up）。
// 回源证书校验关掉 = 反代行业惯例（nginx proxy_ssl_verify 默认 off）：回源腿是网关->原站的
// 本机/内网腿，原站自签常见，"原站零改动零配置"优先；访问控制由认证层管。
function bindGwSrc(sock, port) {
    // 被动关延迟收摊（2026-12-14）：回源响应完我方往往抢在对端 FIN 之前 destroy/end =
    // 主动关 -> 源口进 TIME_WAIT ~150s（压测实证 100/100）。收摊前先等对端 FIN（≤300ms），
    // 变被动关口立即可复用（本机实验 REUSE-OK）；等不到才主动关并冷却避让。
    let finSeen = false, closeQueued = null;
    sock.on('end', () => {
        finSeen = true;
        if (closeQueued) { const job = closeQueued; closeQueued = null; job.fn.call(sock); }
    });
    const deferClose = (fn, isDestroy) => function (...args) {
        if (args.length > 0 || finSeen || sock.destroyed) return fn.apply(sock, args);
        if (closeQueued) {
            // 已有关闭在排队：不抢跑，只允许升级为更强的 destroy
            if (isDestroy && !closeQueued.isDestroy) closeQueued.fn = fn;
            return;
        }
        const job = { fn: fn, isDestroy: isDestroy };
        closeQueued = job;
        setTimeout(() => {
            if (closeQueued === job) {
                closeQueued = null;
                if (!finSeen) markCool(port);   // 超时仍没等到对端 FIN = 我方主动关，冷却避让
                job.fn.apply(sock, args);
            }
        }, 300);
    };
    sock.destroy = deferClose(sock.destroy, true);
    sock.end = deferClose(sock.end, false);
    sock.once('close', () => {
        releaseGwSrcPort(port);
        if (!finSeen) markCool(port);   // 结束时仍是我方先关 = TIME_WAIT 锁口，避让
    });
    sock.once('error', (e) => {
        if (e && (e.code === 'EADDRINUSE' || e.code === 'EADDRNOTAVAIL' || e.code === 'EACCES')) {
            markCool(port);   // 口被系统保留/TIME_WAIT 占用，避让不再选
        }
    });
    return sock;
}
// agent 异步 createConnection（cb 形态已实测 bun/Node 均支持）：bind 失败（撞冷却口/系统
// 保留口）换口重试，最多 8 次；全部失败才报错。
function gwCreateConnection(options, cb) {
    const attempt = (n) => {
        const port = allocGwSrcPort();
        if (port < 0) { const e = new Error('gw src ports exhausted'); e.code = 'EADDRNOTAVAIL'; cb(e); return; }
        const s = net.createConnection(Object.assign({}, options, { localPort: port }));
        bindGwSrc(s, port);
        let settled = false;
        s.once('error', (e) => {
            if (settled) return;
            settled = true;
            if (n < 8 && e && (e.code === 'EADDRINUSE' || e.code === 'EADDRNOTAVAIL' || e.code === 'EACCES')) attempt(n + 1);
            else cb(e);
        });
        s.once('connect', () => {
            if (settled) return;
            settled = true;
            cb(null, s);
        });
    };
    attempt(0);
}
function gwCreateTlsConnection(options, cb) {
    const attempt = (n) => {
        const port = allocGwSrcPort();
        if (port < 0) { const e = new Error('gw src ports exhausted'); e.code = 'EADDRNOTAVAIL'; cb(e); return; }
        // rejectUnauthorized:false 必须放最后强行覆盖（放前面会被 agent 传入的校验开关盖掉）
        const opt = Object.assign({}, options, { localPort: port, rejectUnauthorized: false });
        // SNI：bun 的 tls.connect 不像 Node 自动从 host 推 servername（考场实测 sni=None），
        // 真 https 客户端对域名目标必带 SNI（SNI 虚主机不带就握手失败/发错证），照 Node 语义显式补
        const host = opt.hostname || opt.host;
        if (!opt.servername && host && !net.isIP(String(host))) opt.servername = String(host);
        const s = tls.connect(opt);
        bindGwSrc(s, port);
        let settled = false;
        s.once('error', (e) => {
            if (settled) return;
            settled = true;
            if (n < 8 && e && (e.code === 'EADDRINUSE' || e.code === 'EADDRNOTAVAIL' || e.code === 'EACCES')) attempt(n + 1);
            else cb(e);
        });
        s.once('secureConnect', () => {
            if (settled) return;
            settled = true;
            cb(null, s);
        });
    };
    attempt(0);
}
const gwAgentHttp = new http.Agent({ keepAlive: true });
gwAgentHttp.createConnection = gwCreateConnection;
const gwAgentHttps = new https.Agent({ keepAlive: true });
gwAgentHttps.createConnection = gwCreateTlsConnection;
// 回源 Host 规则（2026-12-10 换回反代标准做法——nginx proxy_set_header Host 同款）：
// 显式 target -> Host=目标站域名[:非默认端口]（requests 标准件同款：默认端口不带端口）。此前
// 一律把浏览器 Host 原样透传（f97f4bc 修 IIS 400 的点修被泛化），撞按域名分站的大站=403/空白响应。
// auto 接管（target 留空）-> 返回 null 保持浏览器 Host 原样（IIS 主机名/IP 绑定认的就是浏览器
// Host，"原站零改动"承诺的一部分，f97f4bc 修复不回归）。
function upstreamHostHeader(rule, target) {
    if (!(rule.target || '').trim()) return null;
    const port = String(target.port || '');
    const defPort = (target.protocol === 'https:') ? '443' : '80';
    return (port && port !== defPort) ? (target.host + ':' + port) : String(target.host);
}
function gwAgentFor(protocol) { return protocol === 'https:' ? gwAgentHttps : gwAgentHttp; }

function readJson(p, dft) {
    try { return JSON.parse(fs.readFileSync(p, 'utf-8')); } catch (e) { return dft; }
}

// 状态文件读缓存（2026-12-14 修债④）：adminBase/authPort 原来每次调用都 readFileSync+JSON.parse，
// authPort 每个未认证请求（302）都读一次盘；改 mtime 对比（statSync 一个系统调用，端口变更 mtime 自变即失效）
let _adminBaseCache = { mtimeMs: 0, base: '' };
function adminBase() {
    try {
        const st = fs.statSync(ADMIN_STATE_PATH);
        if (st.mtimeMs !== _adminBaseCache.mtimeMs) {
            const s = readJson(ADMIN_STATE_PATH, {});
            _adminBaseCache = { mtimeMs: st.mtimeMs, base: 'http://127.0.0.1:' + (s.admin_port || 28765) };
        }
        return _adminBaseCache.base;
    } catch (e) {
        return 'http://127.0.0.1:28765';
    }
}

let _authPortCache = { mtimeMs: 0, port: 0 };
function authPort() {
    try {
        const st = fs.statSync(AUTH_STATE_PATH);
        if (st.mtimeMs !== _authPortCache.mtimeMs) {
            const s = readJson(AUTH_STATE_PATH, {});
            _authPortCache = { mtimeMs: st.mtimeMs, port: s.port || 0 };
        }
        return _authPortCache.port;
    } catch (e) {
        return 0;
    }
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

// 调 admin 本地 API（2026-12-14 修债④）：keep-alive 连接复用——原来每请求 2 个全新 TCP
// 连接（握手+慢启动），认证热路径大头之一；admin 侧 waitress 8 线程，复用连接完全兼容
const adminAgent = new http.Agent({ keepAlive: true, maxSockets: 8, maxFreeSockets: 8 });
// 认证失败诊断（2026-12-14 会话状态 bug 排查）：adminPost 失败原来静默 resolve(null)→302，
// 302 的原因（拒连/超时/坏响应）事后无痕可查；落盘 logs\gw-auth-fail.log（5s/端点节流防刷盘）
const _afLast = {};
// 按天切文件（2026-12-15 收编：复用 access 日志的目录与轮转规则，同址不劈、长期运行不无限增长）
function afLogPath() {
    const d0 = new Date();
    const p2 = n => String(n).padStart(2, '0');
    return path.join(ACCESS_LOG_DIR, 'gw-auth-fail-' + `${d0.getFullYear()}-${p2(d0.getMonth() + 1)}-${p2(d0.getDate())}` + '.log');
}
// 凭证脱敏（2026-12-15 收编硬伤修复：bad json 截 body 有凭证泄露风险）：先截 4KB 上限（JWT
// 最长约 1KB 全覆盖，几十 KB 错误页不全文过正则）→ 全文脱敏 → 再截 120，防截出半截 token；
// authorization/cookie/set-cookie 值整段掩掉，其余键值只掩值（键名前缀通吃，access_token 同效），
// 裸 JWT（eyJ 三段无键名）单独掩
function afSanitize(s) {
    return String(s == null ? '' : s).slice(0, 4096)
        .replace(/((?:authorization|set-cookie|cookie)[\"']?\s*[=:]\s*)[^\n]*/gi, '$1***')
        .replace(/((?:token|session|sid|passwd|password|secret|apikey|api_key|key|bearer)[\"']?\s*[=:]\s*)[\"']?[^\s&\"';,}]+[\"']?/gi, '$1***')
        .replace(/\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*/g, '***');
}
function afLog(msg) {
    const now = Date.now();
    if (_afLast[msg.key] && now - _afLast[msg.key] < 5000) return;
    _afLast[msg.key] = now;
    try {
        const p = afLogPath();
        if (!fs.existsSync(path.dirname(p))) fs.mkdirSync(path.dirname(p), { recursive: true });
        fs.appendFileSync(p, new Date().toISOString() + ' ' + msg.text + '\n');
    } catch (e) {}
}
function adminPost(pathname, body) {
    return new Promise((resolve) => {
        const data = JSON.stringify(body);
        const u = new URL(adminBase() + pathname);
        const req = http.request({
            hostname: u.hostname, port: u.port, path: u.pathname, method: 'POST',
            agent: adminAgent,
            headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(data) }
        }, (res) => {
            let buf = '';
            res.on('data', (c) => buf += c);
            res.on('end', () => {
                try {
                    const j = JSON.parse(buf);
                    if (j && j.valid === false) {
                        afLog({ key: pathname + '|invalid', text: pathname + ' valid=false (token invalid or session revoked) http=' + res.statusCode });
                    }
                    resolve(j);
                } catch (e) {
                    afLog({ key: pathname + '|badjson', text: pathname + ' bad json http=' + res.statusCode + ' body=' + afSanitize(buf).slice(0, 120) });
                    resolve({});
                }
            });
        });
        req.on('error', (e) => {
            afLog({ key: pathname + '|err', text: pathname + ' connect/req error: ' + (e.code || e.message) });
            resolve(null);   // admin 挂 = fail-closed
        });
        req.setTimeout(3000, () => {
            afLog({ key: pathname + '|timeout', text: pathname + ' timeout 3s' });
            req.destroy(); resolve(null);
        });
        req.end(data);
    });
}

// 认证结果短 TTL 缓存（2026-12-14 修债①）：页面一次加载几十个请求全带同一 cookie，
// 原来每个请求都打 admin 两次校验；缓存后同 token+端口 10s 内零 Flask 往返。
// 语义保全：① 心跳每 10s 强制新鲜校验（会话被踢/过期 ≤10s 必被发现并跳认证页）；
// ② 关页 beacon 返回 disconnected=true 立即清该用户全部缓存（关页即断不打折）；
// ③ admin 校验失败（含 admin 挂）立即清条目 fail-closed。踢下线/强制下线最坏 10s 窗口。
// 边界（2026-12-14 标注）：缓存是网关进程本地的——单机单实例设计下成立；
// 若未来多实例/HA，实例间缓存不一致会使会话撤销跨实例延迟，届时需共享撤销通道再回来改这里。
const AUTH_CACHE_TTL_MS = 10000;
const authCache = new Map();   // token|port -> { res, exp, user }

function authCacheDropUser(username) {
    for (const [k, v] of authCache) {
        if (v.user === username) authCache.delete(k);
    }
}

async function checkAuth(req, port, opts) {
    // 每端口认证开关：auth:off = 免登录直通（流量仍走网关，保 HTTPS/代理/日志）；三个调用点统一生效
    const pe = (config && config.gateway_ports || []).find((x) => String(x.listen) === String(port));
    if (pe && pe.auth === 'off') return { username: '' };
    const token = cookieToken(req);
    if (!token) return null;
    const key = token + '|' + port;
    const now = Date.now();
    if (!(opts && opts.fresh)) {
        const hit = authCache.get(key);
        if (hit && hit.exp > now) return hit.res;
    }
    // 合并校验（2026-12-14 修债②）：token + 端口授权一次往返出双结果
    // （原 gw-auth + gw-check-port 两次串行 HTTP + 重复 get_session）
    const a = await adminPost('/api/gw-auth-check', { token, port });
    if (!a || !a.valid) {
        authCache.delete(key);
        return null;
    }
    const res = a.authorized ? { username: a.username } : { username: a.username, denied: true };
    if (authCache.size > 2000) {
        for (const [k, v] of authCache) if (v.exp <= now) authCache.delete(k);
    }
    authCache.set(key, { res, exp: now + AUTH_CACHE_TTL_MS, user: a.username });
    return res;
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

// ---- 影子口自愈（2026-12-10 死口修复）----
// 旧病灶：影子口被残留进程/出站临时端口占住 → listen EADDRINUSE 只打日志空等，
// 而截获层探活 connect 恰被占主应答 = 误判存活永不重摇，死口固化，客户只能手动删加端口救济。
// 修法：绑定失败即向截获层下放换口请求（shadow_realloc_request.json），截获层立即重摇影子口；
// 本进程 3s 轮询节流重试原口（瞬时占用可自愈），换口后经 fs.watch 秒级重听。
const REALLOC_PATH = path.join(BASE_DIR, 'shadow_realloc_request.json');
const reallocRequested = {};   // listen -> 已下放换口请求的影子口（防重复下放）
const lastBindErrLog = {};     // listen -> 上次绑定错误日志时间（防刷屏）
function logBindErr(listen) {
    const now = Date.now();
    if (lastBindErrLog[listen] && now - lastBindErrLog[listen] < 30000) return false;
    lastBindErrLog[listen] = now;
    return true;
}
function requestShadowRealloc(listen, shadow) {
    const key = String(listen);
    if (reallocRequested[key] === shadow) return;   // 同口已下放过，不重复
    reallocRequested[key] = shadow;
    let req = {};
    try { req = JSON.parse(fs.readFileSync(REALLOC_PATH, 'utf-8')) || {}; } catch (e) {}
    req[key] = { shadow: shadow, ts: Date.now() };
    try {
        const tmp = REALLOC_PATH + '.tmp';
        fs.writeFileSync(tmp, JSON.stringify(req));
        fs.renameSync(tmp, REALLOC_PATH);   // 原子替换，截获层不会读到半截文件
        console.error('[gw] port', listen, 'shadow port', shadow, 'bind busy - requested re-allocation from interceptor');
    } catch (e) { console.error('[gw] realloc request write failed:', e.message); }
}
function clearShadowRealloc(listen) {
    delete reallocRequested[String(listen)];
    let req = null;
    try { req = JSON.parse(fs.readFileSync(REALLOC_PATH, 'utf-8')); } catch (e) { return; }
    if (!req || req[String(listen)] === undefined) return;
    delete req[String(listen)];
    try {
        const tmp = REALLOC_PATH + '.tmp';
        fs.writeFileSync(tmp, JSON.stringify(req));
        fs.renameSync(tmp, REALLOC_PATH);
    } catch (e) {}
}

// ---------------- 用户访问日志（logs/access-YYYY-MM-DD.log，JSONL 一行一事件） ----------------
// 记谁、何时、访问哪个接管端口、方法/路径/结果状态，以及真实客户端 IP（口径：访客日志
// 就记客户端 IP，服务器 IP 不记）：
//   client_ip = 真实访客 IP：直连=socket 对端原样；经本机前置代理（宝塔 Nginx 等）转进来的
//               取 X-Forwarded-For 首跳 / X-Real-Ip（见 realClientIp，仅信任回环代理头防冒充）
//   xff / real_ip = 前置反代时链路里的原始头值（备查原样保留）
// 心跳轮询不记（10s 一跳会刷屏）；登录事件由 admin.py 记 event:"login"，写同一文件同格式。
// 单行一次 writeSync（O_APPEND）：与 Python 侧交替写不撕行。时间戳 UTC ISO。
// 访问日志目录必须与 admin.py/launcher 同址，否则装机形态下日志劈成两个文件（2026-12-11 实测教训）：
//   装机（bun 编译，gateway.exe 在 <root>\src）→ <root>\logs（admin.log/launcher.log/auth.log 同址）
//   开发（bun run）→ src\logs（admin.py 开发态同址）
const ACCESS_LOG_DIR = BASE_DIR === path.dirname(process.execPath)
    ? path.join(path.dirname(process.execPath), '..', 'logs')
    : path.join(BASE_DIR, 'logs');
let accFd = null, accDay = '';
function ipOnly(a) { return String(a || '').replace(/^::ffff:/, ''); }
// 真实客户端 IP 口径（2026-12-11 ："访客日志要客户端 IP，不要服务器 IP"）：
// 直连 = socket 对端原样；经本机前置代理（宝塔 Nginx 等）转进来的，对端只剩 127.0.0.1，
// 取 X-Forwarded-For 首跳 / X-Real-Ip 顶上 client_ip。仅信任来自回环的代理头（外部直连
// 伪造 XFF 不予采纳，防冒充）；xff/real_ip 字段保留原始头值备查。server_ip 已按要求删除。
function realClientIp(peer, xff, realIp) {
    peer = ipOnly(peer);
    if (!peer || peer === '127.0.0.1' || peer === '::1') {
        const first = String(xff || '').split(',')[0].trim();
        if (first) return first.replace(/^::ffff:/, '');
        const ri = String(realIp || '').trim();
        if (ri) return ri.replace(/^::ffff:/, '');
    }
    return peer;
}

// 访客内网/公网双 IP（2026-12-11 ："记录访客的内网ip和公网ip，两个同时存在"）。
// 一条来访连接只带 NAT 后的那一个来源，另一个补齐：
//   内网来源（RFC1918/回环/链路本地）→ lan_ip=来源；public_ip=出口公网 IP（config.public_egress_ip，
//     同一 NAT 下内网访客共享一个出口，值为空时如实留空）
//   公网来源 → public_ip=来源；lan_ip=''（访客自己的内网 IP 在他家路由器 NAT 后 + 浏览器打码，网络层不可见）
function isPrivateIp(ip) {
    ip = String(ip || '');
    if (!ip) return false;
    if (ip === '::1' || ip.startsWith('127.')) return true;
    if (/^10\./.test(ip) || /^192\.168\./.test(ip)) return true;
    const m172 = /^172\.(\d+)\./.exec(ip);
    if (m172 && +m172[1] >= 16 && +m172[1] <= 31) return true;
    if (ip.startsWith('169.254.')) return true;
    const low = ip.toLowerCase();
    if (/^fe[89ab]/.test(low) || /^f[cd]/.test(low)) return true;
    return false;
}
function visitorLanPublic(clientIp) {
    if (isPrivateIp(clientIp)) return { lan_ip: clientIp, public_ip: String((config && config.public_egress_ip) || '') };
    return { lan_ip: '', public_ip: clientIp };
}
function accessLog(o) {
    try {
        const d0 = new Date();
        const p2 = n => String(n).padStart(2, '0');
        const day = `${d0.getFullYear()}-${p2(d0.getMonth() + 1)}-${p2(d0.getDate())}`;   // 按服务器本地天切文件（2026-12-11）
        if (!accFd || day !== accDay) {
            if (accFd) try { fs.closeSync(accFd); } catch (e) {}
            fs.mkdirSync(ACCESS_LOG_DIR, { recursive: true });
            accFd = fs.openSync(path.join(ACCESS_LOG_DIR, 'access-' + day + '.log'), 'a');
            accDay = day;
        }
        const off = -d0.getTimezoneOffset();
        const sign = off >= 0 ? '+' : '-';
        const oh = Math.floor(Math.abs(off) / 60), om = Math.abs(off) % 60;
        const ts = `UTC${sign}${oh}${om ? ':' + om : ''} ${day} ${p2(d0.getHours())}:${p2(d0.getMinutes())}:${p2(d0.getSeconds())}`;   // 时区符号+时间（2026-12-12 定格式）
        const { ts: _drop, ...rest } = o;
        fs.writeSync(accFd, JSON.stringify({ ts, ...rest }) + '\n');   // ts 首键（2026-12-12 ：时间放日志记录最前面）
    } catch (e) {}
}

function startListener(entry) {
    const listen = entry.listen;
    const shadow = shadowMap[String(listen)];
    if (!shadow) {
        if (logBindErr(String(listen))) console.error('[gw] port', listen, 'no shadow port mapping yet (waiting for interceptor allocation), retrying');
        return;
    }
    const isTls = (entry.scheme === 'https');

    const handler = async (req, res) => {
        // 页面心跳端点（注入脚本调用）：不回源，管在线状态与“关页即断”
        const purl = (req.url || '').split('?')[0];
        // 用户访问日志：finish/close 统一记一行（200/302/401/断连全覆盖）；心跳不记
        // IP 全字段入口就地捕获：socket 收摊后 remoteAddress 会丢（close 先于 finish 触发时记成空串，
        // 浏览器 keep-alive 才碰巧有值）——2026-12-11 "不能正确捕获用户 ip"病灶
        const logIp = { client_ip: ipOnly(req.socket.remoteAddress) };
        let logUser = '';
        if (purl !== '/__portfleet_hb' && purl !== '/__portfleet_hb.js') {
            let logDone = false;
            const doLog = () => {
                if (logDone) return;
                logDone = true;
                const xff = req.headers['x-forwarded-for'] || '';
                const realIp = req.headers['x-real-ip'] || '';
                const cip = realClientIp(logIp.client_ip, xff, realIp);
                accessLog({
                    event: 'access', user: logUser || 'anonymous', port: Number(listen),
                    method: req.method, path: req.url, status: res.statusCode, authed: !!logUser,
                    client_ip: cip,
                    ...visitorLanPublic(cip),
                    xff, real_ip: realIp,
                    host: req.headers.host || '', ua: String(req.headers['user-agent'] || '').slice(0, 160),
                });
            };
            res.on('finish', doLog);
            res.on('close', doLog);
        }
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
                // 心跳强制新鲜校验（2026-12-14 修债①语义保全）：会话被踢/过期/服务重启，
                // 必须 ≤10s 由这里发现并 401 跳认证页——不能吃 10s 缓存假装还活着
                const a = await checkAuth(req, listen, { fresh: true });
                if (!a) {
                    // 会话过期/无效：401 让页面脚本立刻跳认证页（否则浏览器缓存着旧页，要 Ctrl+F5 才发现过期）
                    const ap = authPort();
                    const h = ((req.headers.host || '').split(':')[0]) || '127.0.0.1';
                    res.writeHead(401, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
                    res.end(JSON.stringify({ auth: ap ? ('http://' + h + ':' + ap + '/') : '' }));
                    return;
                }
                if (a && !a.denied && a.username && d.page_id) {
                    const r = await adminPost(d.close ? '/api/gw-page-close' : '/api/gw-heartbeat',
                        { username: a.username, page_id: String(d.page_id).slice(0, 64) });
                    if (d.close && r && r.disconnected) {
                        // 关页即断不打折（修债①语义保全）：全部标签页关了就清该用户认证缓存
                        authCacheDropUser(a.username);
                        console.log('[gw] user', a.username, 'all tabs closed, session terminated');
                    }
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
        logUser = (auth && auth.username) || '';
        if (!auth) { redirectToAuth(res, req.headers.host, listen, nextUrl); return; }
        if (auth.denied) {
            const ap = authPort();
            res.writeHead(302, { 'Location': 'http://' + (req.headers.host || '').split(':')[0] + ':' + ap + '/denied?username=' + encodeURIComponent(auth.username) + '&port=' + listen + '&next=' + encodeURIComponent(nextUrl) });
            res.end();
            return;
        }
        if (auth.username) req.headers['x-gateway-user'] = auth.username;   // 免登录端口不注入身份头
        // zstd 我方不解码，摘掉它让原站用 gzip/deflate/br 应答，保证 HTML 可解码注入心跳
        if (req.headers['accept-encoding']) req.headers['accept-encoding'] = 'gzip, deflate, br';
        const hh = upstreamHostHeader(entry, target);
        proxy.web(req, res, { target: target.protocol + '//' + target.host + ':' + target.port,
            agent: gwAgentFor(target.protocol), ...(hh ? { headers: { host: hh } } : {}) });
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
        // IP 全字段入口就地捕获（await 期间 socket 收摊会丢 remoteAddress，同 http 病灶）
        const wsIp = { client_ip: ipOnly(req.socket.remoteAddress) };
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
        const wsOk = !!(auth && !auth.denied);
        // WS 升级同样记访问日志（101=已放行，403=未认证/越权被断）
        const wsXff = req.headers['x-forwarded-for'] || '';
        const wsReal = req.headers['x-real-ip'] || '';
        const wsCip = realClientIp(wsIp.client_ip, wsXff, wsReal);
        accessLog({
            event: 'ws', user: (auth && auth.username) || 'anonymous', port: Number(listen),
            method: req.method, path: req.url, status: wsOk ? 101 : 403, authed: wsOk,
            client_ip: wsCip,
            ...visitorLanPublic(wsCip),
            xff: wsXff, real_ip: wsReal,
            host: req.headers.host || '', ua: String(req.headers['user-agent'] || '').slice(0, 160),
        });
        if (!wsOk) { socket.destroy(); return; }
        if (auth.username) req.headers['x-gateway-user'] = auth.username;   // 免登录端口不注入身份头
        const hh = upstreamHostHeader(entry, target);
        proxy.ws(req, socket, head, { target: target.protocol + '//' + target.host + ':' + target.port,
            agent: gwAgentFor(target.protocol), ...(hh ? { headers: { host: hh } } : {}) });
    });

    server.on('error', (e) => {
        // 绑定失败必须从 listeners 摘除：否则 applyConfig 视作已建好永不重试（死口固化的另一半）
        if (listeners[String(listen)] === server) delete listeners[String(listen)];
        if (e.code === 'EADDRINUSE') {
            requestShadowRealloc(listen, shadow);   // 占主不放口 → 请截获层重摇
            if (logBindErr(String(listen))) console.error('[gw] listen error', listen, 'shadow port', shadow, 'busy - retrying');
        } else if (logBindErr(String(listen))) {
            console.error('[gw] listen error', listen, e.message);
        }
    });
    server.listen(shadow, '0.0.0.0', () => {
        clearShadowRealloc(listen);
        delete lastBindErrLog[String(listen)];
        console.log('[gw] managed port', listen, '-> shadow port', shadow, isTls ? '(HTTPS)' : '');
    });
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
    if (err && err.code === 'ECONNREFUSED') {
        // 目标死了：探测缓存作废，让下一请求重新探测（保住 auto 127.0.0.1 回退语义）
        for (const k of Object.keys(probeOkAt)) delete probeOkAt[k];
    }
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
console.log('[gw] PortFleet auth gateway started v1.1.1.0');

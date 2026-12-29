# PortFleet

**Zero-change gateway authentication and TCP port relay for Windows — gate any local service at the network layer, sign in securely through a single open port, and bridge remote TCP/Web services straight behind the same login gate.**

🌐 **Website**: [fatfatyoung.github.io/PortFleet](https://fatfatyoung.github.io/PortFleet/) — features, quick start, download and changelog.

> Downloads and release notes: [github.com/FatFatYoung/PortFleet/releases](https://github.com/FatFatYoung/PortFleet/releases). The auto-update feature reads this Releases feed; downloads try the website mirror first and fall back to this page.

PortFleet is a single-EXE Windows platform that combines **zero-change network-layer gateway authentication**, **single-port rotating inline auth**, and **built-in TCP port mapping (relay server & mapping client)** into one unified console.

It sits in front of any number of local web services — any ports, HTTP and HTTPS mixed — and requires a successful login before a single request reaches them. The original sites need **zero changes and zero configuration**: they keep listening on their original ports, unmodified. PortFleet intercepts traffic at the network layer (a WinDivert driver), not by asking you to move services behind a proxy port — there is no bypass path to close, because interception belongs to the gateway itself. At the same time, PortFleet includes a built-in TCP relay server and mapping client so remote or NAT-hidden machines can forward raw TCP services (SSH, RDP, databases) or bridge internal HTTP/HTTPS web apps **directly behind the same unified login gate, per-user ACLs, HTTPS certificates, real visitor IP propagation, and isolated visitor logs**.

## Core Strengths

- **Zero-change network-layer takeover** — put one unified login gate in front of existing local HTTP/HTTPS ports without changing application code, ports, or client URLs, with no direct-connect bypass path left open.
- **Single-port rotating inline auth** — works even when the external firewall or cloud security group only opens a single web port (such as port `80` or `443`). The internal login service binds exclusively to `127.0.0.1` and rotates both random port and high-entropy random token every 30 minutes; direct or invalid auth URLs return a plain, fingerprint-free `404`.
- **TCP relay + login gate in one EXE** — built-in relay server and mapping client support both raw TCP passthrough and Web sign-in gate bridging, per-port `Local` / `LAN` / `Internet` reach control, reconnect protection (`BUSY` / `DENIED`), heartbeat diagnostics, and optional real visitor IP injection (HTTP headers or HAProxy PROXY Protocol v2).
- **Per-port reach policy & isolated audit trail** — every takeover port, relay control port, and mapped port carries its own `Local` / `LAN` / `Internet` policy behind a global network-layer firewall. Takeover access logs (`logs\access-YYYY-MM-DD.log`), relay runtime logs (`logs\relay-server-YYYY-MM-DD.log`), and relay visitor logs (`logs\relay-visitors-YYYY-MM-DD.log`, with incremental HTTP/1.x Keep-Alive multi-request parsing) stay completely separate, and clearing the UI view never deletes local archived files.

One account database, one admin console, one login gate for everything you manage — running comfortably on low-spec Windows hosts with zero external runtime dependencies.

![PortFleet Architecture — Zero-Change Gateway Auth and TCP Relay](docs/images/architecture.svg)

![PortFleet Runtime Status Console — Unified Gateway and Relay Overview](docs/images/console-status.png)

## Features

### Network-layer takeover

- A **WinDivert driver** captures inbound TCP to every managed port and rewrites the destination to an internal shadow port — the packet never reaches the original listener while the port is managed
- **Zero changes to original sites**: no proxy flag, no port change, no configuration of any kind on the existing services
- **No bypass path**: interception happens below the application. Pointing a client at the managed port from outside always hits the gate — there is no "connect direct" route left open. The single exception is a legacy `bypass` value per source class in the config (hand-written, never the default, not exposed in the admin UI — the UI only offers the nested choice below)
- **Takeover mode per port** (optional): one nested choice per port — `intranet` (local sources only), `lan` (local + LAN) or `internet` (all sources; default) — sources outside the chosen mode are dropped at the network layer (silently)
- Works for **any number of ports**; HTTP and HTTPS can be mixed in one deployment
- **WebSocket, uploads, long connections and redirects** all pass through; WS upgrades are authenticated and proxied full-duplex
- Managed ports can be added or removed at runtime from the admin console — capture rules reload without restarting anything

### TCP port mapping — relay server & mapping client

- **Built-in relay server** (disabled by default): accepts remote mapping clients over plain TCP or TLS (control port default `8024`), manages client credentials (PBKDF2-SHA256 hashed in SQLite), enforces client/visitor IP allowlists and blocklists, and supports per-control-port and per-mapped-port **`intranet` / `lan` / `internet`** reach modes alongside the global firewall
- **Dual forwarding modes per relayed port**:
  - **Raw TCP relay**: transparent user-space TCP forwarding for SSH, RDP, databases, HTTP, and arbitrary TCP services without driver intervention (with per-port reach policy, global firewall, and visitor IP lists enforced before forwarding)
  - **Web sign-in gate**: bridges an HTTP/HTTPS relayed port directly through PortFleet's unified login gate, inline auth takeover, per-user port ACL, TLS certificates, and access log
- **Built-in mapping client** (disabled by default): connects out to a remote relay server over TCP/TLS with a single-flight reconnect state machine (30 s initial connect timeout, 10 s reconnect timeout, 15 s retry interval, 35 s `BUSY` backoff, stop on `DENIED`), bidirectional heartbeat (`PING`/`PONG`) diagnostic ring, live rule updates, and optional real visitor IP injection (`X-Real-Ip` / `X-Forwarded-For` for HTTP, or HAProxy PROXY Protocol v2) when negotiated with a v2 relay server
- **Isolated daily relay logs & visitor/traffic curves with history-safe UI clear**:
  - Relay server runtime logs (`logs\relay-server-YYYY-MM-DD.log`) and client runtime logs (`logs\relay-client-YYYY-MM-DD.log`) rotate by day with bilingual Chinese/English messages aligned with the v1 protocol, completely separated from per-visitor traffic
  - Relay server visitor logs (`logs\relay-visitors-YYYY-MM-DD.log`, completely isolated from takeover-port `access-YYYY-MM-DD.log`) split into Allowed and Blocked records and include a zero-intrusion incremental HTTP/1.x request parser (`HttpRequestStreamParser`) that captures every page view and API operation across persistent Keep-Alive connections (including `Content-Length` and chunked bodies)
  - Mapping client visitor logs (`logs\relay-client-visitors-YYYY-MM-DD.log`) rotate by day in their own isolated JSONL file across all mapping rules (tagged with injection mode `none` / `http` / `proxy_v2` and real visitor IP / HTTP request metadata)
  - Both **Relay Server** and **Mapping Client** include dark-themed **Online Visitors** and **Traffic** curves below their respective log panels with preset ranges (Today / Yesterday / 7d / 30d / 90d), dual-month date pickers, and single-day hourly drill-down (Relay Server counts allowed relay visitor records; Mapping Client counts visitor UV across rules with Visitor IP Injection enabled and traffic hits across all mapping rules)
  - Clicking **Clear** in the admin console clears only the current UI display view using a view cursor — local archived daily log files on disk are never deleted or truncated

### Firewall — blacklist / whitelist

- A global firewall in front of every managed port: **blacklist mode** drops visitors whose IP is listed and passes everyone else; **whitelist mode** passes listed visitors and drops everyone else
- Lists hold single IPs or CIDR ranges (IPv4 / IPv6) and live in the admin console; changes hot-reload in about 5 seconds
- Enforcement is at the network layer — a silent drop, applied before the per-port access policy. The admin console is never intercepted, so a misconfiguration can always be fixed. Dropped visitors are written to the access log as `firewall` rows

### Unified authentication

- One **SQLite account database** gates access to every managed port
- **PBKDF2-SHA256** password storage, login rate limiting, forced password change on first login
- **Per-user port ACLs** — decide precisely which user may reach which managed ports
- **Per-port sign-in switch** (optional): `auth: off` lets a managed port skip the login wall while still going through the gateway (HTTPS proxying and access logging intact); default is `required`, and a port can never be both sign-off and fully bypassed
- Session cookies are **host-scoped** with sliding renewal; a logged-in user stays logged in across auth-page port rotations and gateway restarts within the session window
- **One live session per account** — signing in on a new device takes over and signs the previous one out
- **Local access is gated too** — requests to localhost or the machine's own IP go through the gateway like any other client; only the gateway's own upstream connections are exempted via a reserved source-port range
- **Full access & audit logging** — one JSONL trail records every request and login with the complete IP chain (LAN and public), plus who did what in the admin console (see **Access & audit log**)
- Admin console has its own account, its own session lifetime and its own password

### Web admin console

- Fixed configurable port, default **`28765`** — `admin_port` changes take effect immediately (hot reload) and roll back automatically if the new port is busy
- Manage takeover ports (`{name, listen, target, scheme, cert_mode, cert, key}`), users and per-user port ACLs — `target` is optional: leave it empty and the gateway auto-targets `http://<the IP the client used>:<listen>` (it connects back through the same address the client reached, which is what IP-bound sites such as IIS bindings require; if the site only listens on `127.0.0.1`, the gateway detects that and connects there instead; fill it only for advanced setups, e.g. a backend on another host or port). With an explicit `target`, the request's Host header is rewritten to the target's own host name (standard reverse-proxy behavior); with an empty `target`, the Host the client used passes through unchanged
- **Five tabs** (Status / Ports / Port Mapping / Users / Firewall) — visitor & page-view traffic curves with a date-range picker (single-day queries drill down to hourly buckets) and a monthly calendar; the console speaks **English and Simplified Chinese**
- **Status tab** displays three aligned five-card rows covering admin/auth/rotation/session settings, managed ports/users/online counts/components, and relay server / online relay clients / active relay streams / mapping client / active mapped streams
- **Port Mapping tab** uses a two-level sub-navigation (**Relay Server** and **Mapping Client**):
  - **Relay Server**: top control bar (Start/Stop server), four management subtabs (Online Clients / Client Management / Mapped Ports / Server Settings), a full-width bottom log panel switching between **Runtime Log** and **Visitor Log** (Allowed / Blocked subtabs + date picker), and **Online Visitors** / **Traffic** curves below the log panel
  - **Mapping Client**: top control bar (Connect/Disconnect, Reconnect, Clear log), upper split layout (Connection Settings on the left, Mapping Rules on the right), a full-width bottom log panel switching between **Runtime Log** and **Visitor Log** with date pickers, and **Online Visitors** (rules with Visitor IP Injection enabled) / **Traffic** (all mapping rules) curves below the log panel
- Change the admin password; monitor gateway / redirector / auth-page / relay status
- **Per-user online status** (green/red dot) and a "Users online" stat; closing all of a user's tabs disconnects that session immediately (re-verification required)
- One-click updates with a confirm banner (see **Auto update**); dismissing a failure banner clears the persisted error state so it never reappears on subsequent polls
- Every page is an **independent `.html` file** — no HTML embedded in code

![PortFleet Ports Console — Takeover Ports, Auth Rotation, Per-User Port ACLs, and Console Reach](docs/images/console-ports.png)

![PortFleet Relay Server Console — Online Clients, Isolated Logs, and Visitor/Traffic Curves](docs/images/console-relay-server.png)

![PortFleet Mapping Client Console — Connection Settings, Rules, Split Logs, and Curves](docs/images/console-relay-client.png)

### Access & audit log

Everything a user or an admin does lands in one JSONL trail at `logs\access-YYYY-MM-DD.log` (server-local timestamps in the form `UTC+8 2026-12-12 00:15:42`, one JSON object per line):

- **`access`** rows — every HTTP request through the gateway: `user` (or `anonymous` before sign-in), managed `port`, `method`, `path`, `status`, plus the real client IP — `client_ip` is the visitor's actual IP (direct source as-is; when a local front proxy such as Nginx forwards in, the first `X-Forwarded-For` / `X-Real-Ip` hop is used) — with `xff` / `real_ip` kept verbatim for auditing, and `host` / `ua`; every row also carries `lan_ip` / `public_ip` side by side - a LAN visitor's public column shows the shared NAT egress (`public_egress_ip` in `config.json`, auto-discovered at startup when unset, IPv4 preferred with IPv6 fallback), and a public visitor's LAN column is empty (their private address stays behind their own router)
- **`ws`** rows — WebSocket upgrades (101 allowed / 403 rejected)
- **`login`** rows — website sign-in attempts (success / wrong credentials / rate-limited) with the same IP fields
- **`admin`** rows — who did what in the admin console: port add/del (incl. ACL revocation), user add/del, password resets and changes, ACL changes, forced sign-outs, config changes, auth-page rotations, update installs and console logins (`action`, `target`, `ok`, `reason`)
- **`firewall`** rows — visitors dropped by the global firewall: `mode`, `listed` (matched the list or not), `ip`, `port`, with the same `client_ip` / `lan_ip` / `public_ip` fields (`xff` / `real_ip` stay empty — the network layer sees no proxy headers); one row per source+port per minute, retransmits don't spam the log

Heartbeat polling is not logged. Takeover-port files rotate by day (`logs\access-YYYY-MM-DD.log`) and never mix in relay server records. Relay server runtime logs (`logs\relay-server-YYYY-MM-DD.log`), relay server visitor logs (`logs\relay-visitors-YYYY-MM-DD.log`), relay client runtime logs (`logs\relay-client-YYYY-MM-DD.log`), and relay client visitor logs (`logs\relay-client-visitors-YYYY-MM-DD.log`) each rotate by day in their own isolated files; nothing leaves the machine.

### Rotating inline-proxied auth page

- The internal login service runs on a **random port bound exclusively to `127.0.0.1`** and rotates at startup and every **30 minutes** (`auth_rotate_minutes`), simultaneously generating a high-entropy random `token` (`secrets.token_urlsafe(24)`) stored in `auth_state.json`
- Because the internal auth service listens only on `127.0.0.1` and external browsers never connect to the random port directly, **an internet-exposed managed port (such as port `80`) works seamlessly even when the external firewall or cloud security group only opens port `80`**
- **Inline proxy takeover + short-lived jump gate**: when an unauthenticated visitor hits a managed port, the gateway signs a 5-minute `HttpOnly; SameSite=Lax` jump cookie (`pf_jump`, HMAC-SHA256 signed with `pf_gate.key` and bound to the client IP + current `(token, port)`) and redirects to `<scheme>://<host>/<token>/<port>/?next=...` on the **same managed port**. The gateway validates `(token, port)`, enforces a strict route whitelist (`/` / `/login` / `/change` / `/denied` / `/api/lang` — blocking internal control APIs such as `/api/rotate`), re-checks the global firewall and per-port reach policy (`/api/gw-port-gate`), verifies `pf_jump`, and reverse-proxies inline to `127.0.0.1:<port>`
- **Direct access & invalid links return clean `404 Not Found`**: external visitors directly pasting a valid auth URL without arriving via a managed-port redirect (no valid `pf_jump`), or requesting an invalid/expired token or port, receive a plain `404 Not Found` with zero PortFleet fingerprint (already signed-in users visiting normal two-segment upstream paths still pass through untouched)
- The previous `(prev_port, prev_token)` pair stays valid for **60 seconds** after rotation so in-flight form submissions are never dropped
- Rotation period and session lifetime (minutes) are configurable in the admin console, with a **"Rotate now"** button for immediate rotation
- The denial page is a plain "Access not authorized"; the language switcher shows only the target language

### HTTPS — three certificate modes

| mode | certificate | when to use |
|---|---|---|
| `auto` | self-signed, generated per port at install | zero-setup HTTPS; browsers show a warning until the cert is trusted |
| `file` | bring your own cert/key files | you already have real certificates (public CA, enterprise PKI) |
| `ca` | a local CA signs per-port certs | fleet deployments: trust the CA once, every port gets a valid-looking cert |

### Silent installer & lifecycle

- **Double-click `PortFleet.exe`** — the exe IS the installer (double-click means "install", not "run in place"; wherever you double-click from, it always installs to the same fixed location). A splash appears instantly, then a first screen asks for language (English / 简体中文, default English), followed by a small window with live progress and the final result (install path, admin page, account). Installs to `%SystemDrive%\PortFleet` (fixed location, never beside the exe), registers an AtLogOn scheduled task (auto-start at logon), creates **Desktop and Start Menu shortcuts** and starts the service immediately. That language choice is the only thing to click — no wizard, no other prompts
- **Manual launch opens the admin page**: double-click the shortcut (or `PortFleet.exe` in the install directory) and the admin page opens in your default browser once the service is ready. Manual launch requests elevation (UAC) automatically — traffic capture needs administrator rights. Boot/logon auto-start stays silent: no browser window, no prompts
- **Zero runtime dependencies** on the target machine: the Python runtime, the compiled Node gateway, the WinDivert driver, pages and config are all bundled inside the exe
- Uninstall: double-click `uninstall.exe` in the install directory (stops the service, cancels auto-start, removes the shortcuts; delete the folder afterwards)
- Reinstalling over an existing setup **preserves the configuration** — takeover rules, users and settings are merged, never wiped
- Runs on **Windows 10 / 11 / Server** (x64)

### Auto update


- The admin console detects new releases (first check 30 s after start, then every 4 h; the page re-polls every 60 s) and shows a banner + dialog with the release notes
- The update installs **only after the administrator confirms** — nothing is ever swapped silently
- The downloaded package is verified against the release **`asset.digest`** (SHA-256) before install
- The package downloads from the website mirror first and falls back to GitHub Releases — both sources pass the same digest verification
- Config, database, scheduled task and the WinDivert driver are preserved across updates
- A verified swap with health checks (`/ping` + version metadata); a failed update **rolls back** to the previous version automatically

## How it works

![PortFleet Single-Port Rotating Inline Auth and Zero-Change Takeover Flow](docs/images/inline-auth-flow.svg)

```
external client
      │  TCP to managed port (e.g. 80 / 443 / 8080)
      ▼
WinDivert driver ──► redirector rewrites dst port to shadow port
      │                 (IP untouched; loopback delivery)
      ▼
auth gateway (Node.js, shadow port)
      │
      ├─ /<token>/<port>/... ─► validates (token, port) + pf_jump cookie
      │                              ├─ pass ─► inline proxy to 127.0.0.1:<auth_port>
      │                              └─ fail ─► plain 404 Not Found (no fingerprint)
      │
      ├─ cookie valid? ──no──► sets short-lived pf_jump cookie & 302 redirects
      │                           to <scheme>://<host>/<token>/<port>/?next=...
      │
      │ yes
      ▼
proxy to 127.0.0.1:8080 (the original site, untouched)
      │
      ▼
response relayed back to the client (headers, body, upgrade — all intact)
```

Walkthrough:

1. An external client connects to a managed port. The WinDivert driver matches the inbound flow and the redirector rewrites **only the destination port** to the gateway's shadow port. Rewriting the IP would get the packet dropped by the stack, so the IP is never touched.
2. The auth gateway answers on the shadow port (stripping any client-forged internal headers) and checks the session cookie for that host.
3. No cookie or an expired one: the gateway sets a 5-minute `HttpOnly` `pf_jump` cookie bound to the client IP and current rotating `(token, port)`, and redirects the client on the **same managed port** to `<scheme>://<host>/<token>/<port>/?next=...`. The gateway verifies `(token, port)`, the route whitelist, global firewall / port reach policy, and `pf_jump`, then reverse-proxies inline to `127.0.0.1:<auth_port>` where `authsvc` validates credentials and issues a host-scoped session cookie.
4. A valid cookie: the gateway proxies the request upstream — `127.0.0.1:<managed port>` by default (or the configured `target`), over plain HTTP or a real TLS handshake for `https` targets — the original site answers exactly as it always does.
5. The response (body, headers, redirects, WebSocket upgrade) is relayed back unchanged. To the client, the original site looks like it always did, only behind a login.

The original service still binds its original port; nothing about it is modified. Unmanage the port at any time and traffic flows as if PortFleet were never there.

## Performance

Interception happens in the WinDivert driver (kernel); per managed port the gateway adds one local hop for auth and logging, so the per-connection overhead is small and constant. The whole stack (gateway + admin console + redirector) is built for modest hardware and runs comfortably on a 1-core / 2 GB Windows VM — that is the design target and real field experience, not a tuned benchmark. Concurrent connection scaling has deliberately not been tuned yet; if you expect heavy concurrency, measure on your own target hardware first.

When reading benchmark shares against a direct baseline, beware the overload illusion: the gateway's share can appear to *rise* under load (≈51% of baseline throughput at 4-way concurrency vs ≈64% at 16-way) only because the baseline itself degrades faster on the same single-core scheduler — the relative ratio improves while absolute throughput falls and latency tails remain (~600 ms p99 at 16-way). The working range is defined by a latency threshold, not a fixed concurrency count: p50 < 10 ms is a quick screen for candidate levels (1–4-way on the reference VM, where the auth-chain fix cut per-request latency from ~10 ms to ~2 ms; the boundary moves with machine load, the definition does not), and a p99 in the hundreds of milliseconds vetoes a level outright regardless of its p50. These thresholds are a comfort bound from experience, not an SLA. Saturation-point ratios are not a basis for optimistic extrapolation.

Auth results are cached inside the gateway process (seconds-level TTL, with a fresh session check forced on every heartbeat). That is sound for the single-instance design PortFleet targets today. A future multi-instance or HA deployment would need a shared revocation channel — session revocation currently propagates per instance — so revisit this before scaling out.

## Requirements

- Windows 10, Windows 11 or Windows Server (x64)
- Administrator rights (driver install + traffic capture) — the installer requests elevation automatically
- That's it. No Python, no Node, no .NET on the target machine

## Getting started

### Install (typical)

1. Download `PortFleet.exe` from the [website](https://fatfatyoung.github.io/PortFleet/) (fast mirror) or the [Releases](https://github.com/FatFatYoung/PortFleet/releases) page.
2. Double-click it on the server and accept the UAC prompt.
3. Open `http://127.0.0.1:28765` (or double-click the desktop shortcut — the page opens automatically), sign in with `admin` / `admin` and set a new password (forced on first login).
4. Add the ports you want to manage, create users, assign per-user port ACLs.
5. Done — external clients hitting any managed port now get the login gate.

### Run from source

For environments that must audit or customize the code instead of shipping the installer. Unlike the packaged installer this needs both runtimes on the machine: **Python 3.12+** and **Node.js** (or [Bun](https://bun.sh)) for the gateway.

```bat
pip install -r requirements.txt
npm install
python src\launcher.py
```

`npm install` (or `bun install`) runs at the repository root and pulls the gateway's only dependency (`http-proxy`); the gateway then runs with plain `bun`/`node` on `src\gateway.js` (a bundled `src\gateway.exe` is preferred when present). `launcher.py` starts the whole stack — admin console, auth page, redirector and gateway. Run it elevated: the WinDivert driver installs on first start.

Two things the installer does for you that source runs do not: the AtLogOn auto-start task (register your own scheduled task if you need it) and the config-merging upgrade — when updating from source, keep `src\config.json` and `src\gateway.db` yourself.

### Build

```bat
:: gateway (Node side)
%USERPROFILE%\.bun\bin\bun.exe build --compile src\gateway.js --outfile dist\gateway.exe

:: full chain: gateway + main program + installer -> dist\PortFleet.exe
python build.py
```

`build.py` runs the whole chain and leaves exactly one artifact — `dist\PortFleet.exe` — while every intermediate (build tree, payload zip, spec files) is recycled automatically.

### Uninstall

Double-click `uninstall.exe` in the install directory (UAC elevation is requested automatically). The service stops, the auto-start task is removed and the Desktop / Start Menu shortcuts are deleted. Then delete the install directory if you want it gone completely.

## HTTP API reference

### Admin console — `http://127.0.0.1:<admin_port>` (default 28765)

Reach mode (default `local`, set at install): who can open the console at all — `local` (this machine only; the listener binds 127.0.0.1), `lan` (any private-network source; public sources are refused at the door) or `internet` (everyone). Switchable in the console under **Ports → Admin Console Reach**; the change applies immediately (the listener rebinds on save, no service restart). Upgrades keep their existing reach: a config with `admin_mode` honors it, and a legacy explicit `admin_host` of `0.0.0.0` maps to `internet` — open the console from the machine itself and switch mode there if you manage it remotely.

| Method | Path | Payload | Notes |
|---|---|---|---|
| GET | `/` | — | The admin console page |
| POST | `/api/admin/login` | `{"password": …}` | Admin login; returns the admin session cookie |
| POST | `/api/admin/logout` | — | Ends the admin session |
| GET | `/api/admin/state` | — | Gateway / redirector / auth-page status snapshot |
| POST | `/api/admin/ports` | `{"name", "listen", "target", "scheme", "cert_mode", …}` | Add or update a managed port (hot reload); empty/omitted `target` = `http://<the IP the client used>:<listen>` |
| POST | `/api/admin/users` | `{"username", "password", …}` | Create or update a user account |
| POST | `/api/admin/user-ports` | `{"username", "ports": [...]}` | Set a user's port ACL |
| POST | `/api/admin/password` | `{"old", "new"}` | Change the admin password (re-auth on other tabs) |
| POST | `/api/admin/config` | `{"admin_port", …}` | Edit settings; `admin_port` changes are hot-applied with conflict rollback |
| POST | `/api/admin/admin-mode` | `{"mode": "local"\|"lan"\|"internet"}` | Set who can reach the admin console; saved changes hot-apply (listener rebinds) |
| POST | `/api/admin/firewall` | `{"mode", "ips"}` | Global visitor firewall: `off` / `blacklist` / `whitelist` + IP/CIDR list (audited as `firewall_set`) |
| GET | `/api/admin/traffic` | `?start=YYYY-MM-DD&end=YYYY-MM-DD` | Aggregate takeover-port online visitors (UV) and traffic hits by hour (single day) or day (range) |
| POST | `/api/admin/relay-server` | `{"action": "save"\|"toggle"\|"kick"\|"clear_logs", …}` | Configure, toggle, kick relay clients, or clear relay server runtime log ring (hot-reloaded) |
| POST | `/api/admin/relay-clients` | `{"action": "add"\|"reset_token"\|"toggle"\|"del", "client_id", …}` | Manage relay client credentials (PBKDF2-SHA256 stored in SQLite; deletion requires admin password confirmation) |
| POST | `/api/admin/relay-port-policy` | `{"client_id", "public_port", "proto", "reach_mode", …}` | Set per-relayed-port forwarding mode (`tcp` or `web_auth`), reach mode (`intranet`/`lan`/`internet`), auth, and visitor IP lists |
| POST | `/api/admin/relay-client` | `{"action": "save"\|"toggle"\|"rule_add"\|"rule_del"\|"reconnect"\|"clear_logs", …}` | Configure mapping client connection, TLS, and local-to-remote port mapping rules |
| GET | `/api/admin/relay-logs` | `?target=server\|client&date=YYYY-MM-DD&lines=400` | Read daily archived relay server or relay client runtime logs |
| GET | `/api/admin/relay-visitors` | `?date=YYYY-MM-DD&lines=500` | Read isolated daily relay server visitor logs (split into allowed and blocked records) |
| POST | `/api/admin/relay-visitors-clear` | `{"date": "YYYY-MM-DD"}` | Record UI display clear event without deleting local archived relay server visitor logs |
| GET | `/api/admin/relay-traffic` | `?start=YYYY-MM-DD&end=YYYY-MM-DD` | Aggregate relay server allowed online visitors (UV) and traffic hits by hour or day |
| GET | `/api/admin/relay-client-visitors` | `?date=YYYY-MM-DD&lines=500` | Read isolated daily mapping client visitor logs (JSONL) |
| POST | `/api/admin/relay-client-visitors-clear` | `{"date": "YYYY-MM-DD"}` | Record UI display clear event without deleting local archived relay client visitor logs |
| GET | `/api/admin/relay-client-traffic` | `?start=YYYY-MM-DD&end=YYYY-MM-DD` | Aggregate mapping client online visitors (UV, injected rules only) and traffic hits (all mapping rules) by hour or day |
| POST | `/api/admin/update-check` | — | Check the GitHub Releases feed for a new version |
| POST | `/api/admin/update-run` | — | Download + verify (`asset.digest`) + install the update after confirmation |
| POST | `/api/admin/update-dismiss` | `{"version"}` | Dismiss and clear a persisted update failure banner state |

### Auth page — `http://127.0.0.1:<rotating auth port>`

| Method | Path | Payload | Notes |
|---|---|---|---|
| POST | `/api/gw-auth` | `{"host", …}` | Auth-page state for the requesting host |
| POST | `/api/gw-login` | `{"username", "password", "host"}` | Login; issues the host-scoped session cookie; rate-limited |
| POST | `/api/gw-check-port` | `{"host", "port"}` | Validates the (possibly rotated) auth port |
| POST | `/api/gw-change-password` | `{"old", "new"}` | User self-service password change |
| GET | `/api/gw-auth-state` | — | Current auth state (rotation info, login errors) |

### Gateway (per managed port)

| Path | Notes |
|---|---|
| `/_pf/auth` | Session check used by the gate before proxying |
| `/_pf/portal` | Per-host portal (logout / change password entry) |
| `/_pf/logout` | Ends the user session for that host |

## Configuration

`src/config.json` in the install directory (the admin console edits the same file; changes hot-reload):

| key | default | meaning |
|---|---|---|
| `admin_port` | `28765` | admin console port (hot-reloaded, conflict rolls back) |
| `admin_mode` | `local` | who can reach the admin console: `local` (this machine only) / `lan` (private network) / `internet` (everyone); saved changes hot-apply (listener rebinds) |
| `session_hours` | `4` | user session lifetime (sliding renewal) |
| `admin_session_hours` | `12` | admin console session lifetime |
| `auth_rotate_minutes` | `30` | internal auth page port & token rotation interval (60 s grace for the previous pair) |
| `cookie_name` | `portfleet_token` | user session cookie name (host-scoped) |
| `ui_lang` | `"en"` | web UI language at first visit (`en` / `zh`, picked in the installer); switchable in every UI and persisted server-side |
| `session_minutes` | *(none)* | gateway session lifetime in minutes (takes priority over legacy `session_hours`); configurable in the console |
| `update_repo` | — | `owner/repo` for update checks (same feed as the Releases page) |
| `gateway_ports` | `[]` | managed ports: `{name, listen, target, scheme, cert_mode?, cert?, key?}`; empty `target` = `http://<the IP the client used>:<listen>`; optional per-port `auth` (`required` default / `off` = no sign-in), `scope` (`{local, lan, wan: takeover\|bypass\|deny}`, default all `takeover`) and `extra` (per-class extra CIDR lists merged into that class) |
| `relay_server` | `{"enabled": false, "control_port": 8024, …}` | built-in TCP relay server settings: `enabled`, `control_port`, `reach_mode` (`intranet` / `lan` / `internet`), `default_port_reach_mode`, `client_ip_whitelist`, `client_ip_blacklist`, `visitor_ip_whitelist`, `visitor_ip_blacklist`, `trusted_proxies`, `tls_enabled`, `tls_cert_mode`, `tls_certfile`, `tls_keyfile`, `max_packet_size`, `port_policies` (internal bridge ports `48000–49151` are reserved) |
| `relay_client` | `{"enabled": false, "server_port": 8024, "rules": [], …}` | built-in mapping client settings: `enabled`, `server_host`, `server_port`, `client_id`, `token`, `tls_enabled`, `tls_ca_file`, `tls_insecure_skip_verify`, `max_packet_size`, `rules` (`[{public_port, target_host, target_port, inject_ip}]`) |
| `net_classes` | *(built-in)* | how source IPs are classified for `scope`: `{local, lan, wan: [CIDR, ...]}`; built-in defaults = loopback for `local`, RFC 1918 / link-local / ULA for `lan`; anything unclassified counts as `wan` (conservative), and self-access (source = destination) is always `local` |
| `firewall` | `{"mode": "off", "ips": []}` | global visitor firewall: `mode` = `off` (default) / `blacklist` (listed IPs dropped, others pass) / `whitelist` (listed IPs pass, others dropped); `ips` = single IPs or CIDRs (IPv4 / IPv6). Enforced at the network layer before `scope` and `auth`; the admin console is unaffected |

Port constraints the program enforces for you: the auth page never binds a managed port, relay port, or the admin port; shadow ports are drawn from `40000–46999`, gateway upstream source ports from `47000–47999`, and relay internal bridges from `48000–49151` (away from the Windows ephemeral range `49152–65535`), and shadow-port bind conflicts self-heal automatically if one is ever occupied.

## Project structure

```
PortFleet/
├── src/
│   ├── launcher.py      # service launcher: watchdog, silent install/uninstall, auto-start
│   ├── admin.py         # admin console server (Flask + waitress, hot reload)
│   ├── authsvc.py       # internal rotating auth service (127.0.0.1 only, token+port rotation)
│   ├── redirector.py    # WinDivert capture + port rewrite (shadow map, checksums)
│   ├── policy.py        # shared source classification, firewall, and IP list engine
│   ├── relay_common.py  # shared tunnel framing, TLS, PROXY Protocol, HTTP stream parser, visitor logs
│   ├── relay_i18n.py    # bilingual runtime log catalog for relay server & client
│   ├── relay_server.py  # headless TCP port-mapping relay server
│   ├── relay_client.py  # headless TCP port-mapping client
│   ├── certgen.py       # TLS three-cert-mode handling
│   ├── updater.py       # auto update (digest verify, swap, rollback)
│   ├── gateway.js       # Node.js auth gateway, inline auth proxy, and authenticated proxy
│   ├── config.json      # default configuration
│   └── pages/           # independent .html pages (admin / login / denied)
├── installer/
│   └── installer.py     # silent installer (embedded payload -> install dir)
├── build.py             # one-shot build chain -> dist/PortFleet.exe
├── package.json         # gateway dependencies (bun)
├── requirements.txt     # dev dependencies (source runs only)
├── README.md
├── LICENSE              # Dual license: free for personal non-commercial use; commercial use requires a license
└── .gitignore
```

## Troubleshooting

**The admin console port is already in use.** Setting `admin_port` to a busy port is detected and **rolled back** to the previous working port automatically — pick another port and save again.

**HTTPS shows a certificate warning.** Expected in `auto` mode (self-signed). Either accept it, install the generated cert into the trust store, or switch the port to `ca` / `file` mode for certificates your clients already trust.

**A managed port is not intercepted.** Check the service status on the admin console — the gateway and redirector must both be running. If a port was added while the redirector was down, re-save the port to reload the capture rules.

**A remote mapping client gets `REACH_DENIED` when connecting.** Check **Port Mapping → Relay Server → Server Settings → Control reach mode**: `intranet` (Local) accepts only `127.0.0.1` connections. Switch to `lan` or `internet` and save (the client reconnects automatically without restarting).

**Locked out / forgot the admin password.** Stop the service, delete `src\gateway.db` in the install directory and start again — the database is recreated with `admin` / `admin` (all accounts are reset).

**How do I get traffic back to the original site immediately?** Remove the port from the managed list in the admin console. Capture rules reload live; the original listener was never touched, so traffic flows normally the moment the port is unmanaged.

**Does this slow my services down?** The gate adds one cookie check plus a loopback proxy hop for authorized traffic. There is no deep packet inspection beyond the TCP destination-port rewrite.

## Security notes

- Default `admin` / `admin` is **forced to change** on first login
- User passwords & relay client tokens: PBKDF2-SHA256; login and relay control auth attempts are rate-limited
- Session cookies are host-scoped; admin and user sessions are separate and independently expiring
- The internal auth service binds exclusively to `127.0.0.1` and rotates both port and random token every 30 minutes; external login traffic is inline-proxied on the managed port only after validating `(token, port)`, route whitelist, firewall/port reach policy, and a 5-minute IP-bound `pf_jump` cookie — direct access to a valid auth URL without arriving from the managed site, or access to any invalid/expired link, returns a plain `404 Not Found`
- Updates are only ever installed after explicit administrator confirmation and `asset.digest` (SHA-256) verification

## Third-party software

Components bundled inside the shipped executables at runtime:

- **Python** and its standard library (PSF License)
- **Flask** (BSD-3-Clause) and its dependencies **Werkzeug**, **Jinja2**, **MarkupSafe**, **itsdangerous**, **click** (BSD-3-Clause) and **blinker** (MIT)
- **Waitress** (ZPL-2.1) — WSGI server for the admin console and the auth page
- **cryptography** (Apache-2.0) with **cffi** (MIT) and **pycparser** (BSD-3-Clause) — TLS certificate generation
- **pydivert** (MIT) — Python binding used for packet capture
- **WinDivert** (LGPL-3.0) — kernel driver (currently 2.2.2, via the pydivert 4.0.1 binding) doing the interception; used unmodified as a separately licensed, replaceable component (an equivalent interception backend can be substituted). Keep the driver current like any other kernel driver — follow upstream releases at https://github.com/basil00/WinDivert
- **Bun** runtime (MIT) — embedded into `gateway.exe` by `bun build --compile`
- **JavaScriptCore** (LGPL-2.1) — the JS engine embedded into `gateway.exe` via Bun; the corresponding source code is available at https://github.com/WebKit/WebKit
- **http-proxy** (MIT) — the gateway's only npm dependency, bundled into `gateway.exe`

Build-time tools only (no code shipped in the release): **PyInstaller** (GPL-2.0-or-later with the Bootloader Exception), **PyInstaller-hooks-contrib** (GPL-2.0-or-later with a special exception) and **7-Zip** (LGPL-3.0). **Node.js** is used for source runs only and is never bundled — the shipped gateway runs on the embedded Bun runtime.

Full license texts and copyright notices for all bundled components are distributed in the installation directory as `THIRD_PARTY_NOTICES.txt`, together with the `LICENSE` file.

The web UI is self-contained: no CDN, no external fonts, no analytics, no third-party JavaScript.

## Project scope

- **A feature is added only when it gets in the way during real use**, not because it was requested or suggested.
- **Bug fixes are not features** — bugs get fixed immediately.
- The product is **generic**: any port count, HTTP/HTTPS mixed, WebSocket / upload / long connection / redirects. No per-site special cases.

## Changelog

**2.0.0.2 (Latest)**

**Fixes**

- Auto-update no longer displays a false "New version available" banner when the running version is already up to date or newer than a stale `available` state left in `update_state.json` after a manual/reinstall upgrade (`_heal_stale`, `snapshot`, `check_update`, and admin UI version guard now clear and suppress obsolete `available` states).

**2.0.0.1**

**New features**

- Relay Server **Online Visitors** and **Traffic** curves placed below the Relay Server log panel, backed by `/api/admin/relay-traffic` reading isolated daily `logs\relay-visitors-YYYY-MM-DD.log` allowed records with preset date ranges, dual-month date pickers, and single-day 24-hour drill-down.
- Mapping Client **Visitor Log** (`logs\relay-client-visitors-YYYY-MM-DD.log`) and **Online Visitors** / **Traffic** curves placed below the Mapping Client log panel, backed by `/api/admin/relay-client-visitors`, `/api/admin/relay-client-visitors-clear`, and `/api/admin/relay-client-traffic` (visitor UV counts rules with Visitor IP Injection enabled — HTTP headers or PROXY Protocol v2; traffic hits count all mapping rules).

**Improvements**

- Mapping Client runtime logs (`logs\relay-client-YYYY-MM-DD.log`) and visitor logs (`logs\relay-client-visitors-YYYY-MM-DD.log`) are cleanly separated on disk and in the admin UI, splitting the Mapping Client bottom log panel into **Runtime Log** and **Visitor Log** subtabs with independent date pickers and history-safe UI clear cursors.
- Mapping Client runtime and visitor records now include real visitor IP, source port, relayed port, and HTTP request metadata when connected to a v2 relay server.

**Fixes**

- Relay Server **Online Clients** table now populates connected relay clients properly instead of always showing an empty list (`/api/admin/state` now returns `relay_server_status.online_clients` and aligns live counters with heartbeat status).
- Eliminated duplicate visitor log entries on `proxy_v2` injected streams and returned HTTP `400` on invalid date parameters to traffic endpoints.

**2.0.0.0**

**New features**

- Built-in TCP port-mapping relay server (`relay_server`, disabled by default): accepts remote mapping clients over TCP/TLS, stores client credentials as PBKDF2-SHA256 hashes in SQLite, enforces global firewall plus per-control-port and per-mapped-port `intranet` / `lan` / `internet` reach modes and IP allowlists/blocklists, and provides both raw TCP relay and Web sign-in gate forwarding (bridging HTTP/HTTPS relayed ports into PortFleet's unified login gate and per-user port ACL).
- Built-in TCP port-mapping client (`relay_client`, disabled by default): connects to a remote relay server over TCP/TLS with a v1-aligned single-flight reconnect state machine (30 s initial connect timeout, 10 s reconnect timeout, 15 s retry interval, 35 s `BUSY` backoff, stop on `DENIED`), bidirectional `PING`/`PONG` heartbeat diagnostic ring, live rule updates, and optional real visitor IP injection (HTTP `X-Real-Ip`/`X-Forwarded-For` or HAProxy PROXY Protocol v2).
- Rotating inline-proxied authentication takeover: the internal auth service binds exclusively to `127.0.0.1` and rotates both random port and high-entropy random token every 30 minutes (`auth_state.json`); unauthenticated visitors on any managed port are redirected on the **same managed port** to `/<token>/<port>/?next=...` with a 5-minute IP-bound `HttpOnly` `pf_jump` cookie, validated against route whitelist, firewall, and port reach policy before inline reverse proxying — enabling internet-facing sign-in even when only a single web port (e.g. `80`) is open on the firewall. Direct access to a valid auth URL without arriving from the managed site, or access to any invalid/expired link, returns a plain `404 Not Found`.
- Isolated daily relay logging: relay server runtime logs (`logs\relay-server-YYYY-MM-DD.log`), relay visitor logs (`logs\relay-visitors-YYYY-MM-DD.log`, split into Allowed/Blocked with incremental HTTP/1.x Keep-Alive multi-request parsing), and relay client connection logs (`logs\relay-client-YYYY-MM-DD.log`) each rotate by day and remain strictly isolated from takeover-port `logs\access-YYYY-MM-DD.log`.
- Revamped **Port Mapping** admin tab (bilingual English / Simplified Chinese) with two-level sub-navigation (**Relay Server** and **Mapping Client**), full-width bottom log panels (Runtime / Visitor tabs for server; Connection Log for client) with date pickers, and history-safe UI Clear buttons (clearing updates only the UI display cursor without deleting local archived log files).

**Improvements**

- Unified source classification (`local` / `lan` / `internet`), global firewall, and IP list matching into a shared `policy` module used consistently across takeover ports and relay ports, with reserved internal bridge ports (`48000–49151`).
- Added a fifth card ("Active mapped streams") to the third status row so all three status rows align evenly across five columns.

**Fixes**

- Persisted update-failure banner ("Update failed, rolled back: update process did not complete") no longer reappears after dismissal or manual upgrade to a newer version (`dismiss_error`, obsolete-target auto-clear, installer/startup stale-state cleanup).

**1.1.2.0**

**New features**

- Admin console reach mode: choose who can reach the login gate — local / LAN / internet (default local).
- Auth-fail diagnostic log (`logs\gw-auth-fail-YYYY-MM-DD.log`): fail-closed authentication failures now leave a throttled, credential-redacted trail (invalid token / bad response / connect error / timeout) — silent rejections become diagnosable.

**Improvements**

- Auth hot path: the gateway merges the auth check into a single admin round trip, briefly caches auth results, throttles presence writes and keeps admin connections alive — full-chain throughput rises from ~88 to ~500 requests/s at single concurrency, latency stays in the interactive-imperceptible range.

**Fixes**

- Session reclaim sweep no longer kills still-active sessions (expiry is now an absolute deadline instead of a sliding activity check).
- Sustained load no longer exhausts upstream source ports and produces 502s.
- ACL grants to non-existent users are now rejected instead of silently accepted.
- The gateway startup banner now shows the correct version.
- After an update the console no longer keeps showing the stale pre-update page — responses are `no-store` and signing in reloads the UI.

**1.1.1.0**

**New features**

- Auto-update: download and install updates from the console — GitHub Releases first with mirror fallback, four-stage integrity verification (size / name / SHA-256 / manifest), health check after the swap, and automatic rollback to the previous version on failure.
- Update UI: banner with release notes, a two-phase Download & install flow with Skip this version / Later, in-dialog progress, and a version chip for manual checks. Update state survives restarts.

**Fixes**

- Update checks survive a blocked TLS handshake (retry without verification; integrity is still enforced by digest verification).
- Update downloads now prefer GitHub and fall back to mirrors only when GitHub is unreachable.
- The update applier no longer depends on the Task Scheduler service (silent fallback), with a step-by-step trail in `logs\update-apply.log`.
- An update that installs over a stale bundle now heals itself instead of failing with "not found".
- The update dialog closes itself and reloads the page when the update completes — no manual refresh needed.
- Downloads that stall now time out and report instead of hanging forever.
- The installer window and taskbar now show the product icon.
- The splash screen shows the actual version number.

**1.1.0.0**

**New features**

- Per-port access policy: optional sign-in per port, takeover scope by source network (Local / LAN / Internet).
- Management console revamp: four tabs (Status / Ports / Users / Firewall), visitor & traffic curves with hourly drill-down for single-day queries, monthly calendar.
- Access & audit logging: per-user access log with full IP chain, plus admin operation audit trail.
- Global visitor firewall with blacklist / whitelist modes.
- Bilingual UI: English / Simplified Chinese.

**Improvements**

- Visitor log shows LAN IP and public IP side by side; NAT egress IP is auto-discovered at startup.
- Log timestamps use the server's local timezone in readable format.
- Session lifetimes: admin console 12h / guest 4h, persistent across restarts.
- Takeover mode is now a single nested selector (Local / LAN / Internet).

**Security**

- Visitor IPs are spoof-proof: X-Forwarded-For is only trusted from local proxies.
- Single live session per account (new login takes over).

**Fixes**

- Shadow-port bind conflicts now self-heal instead of dead-locking.
- Upstream Host handling fixed for third-party sites behind the gateway.
- HTTPS upstream now speaks real TLS with SNI.
- Deleting a managed port now revokes its user grants (fail-closed).
- Access rows land in one log file in the installed layout.
- The machine's own outbound traffic is no longer hijacked by the interception filter.
- Adding an HTTPS port generates its certificate immediately (was left dead).
- Admin console no longer crashes on the firewall panel.
- Login form buttons respond again (inline handler escape regression).

**1.0.0.0**

- Initial release.

## Author

**FatFatYoung** — [github.com/FatFatYoung](https://github.com/FatFatYoung)

Questions, bug reports and ideas are welcome in
[GitHub Issues](https://github.com/FatFatYoung/PortFleet/issues).

## Credits & Related Projects

- **[PortPier](https://github.com/FatFatYoung/PortPier)** (MIT License, Copyright (c) 2026 FatFatYoung) — lightweight standalone TCP port-mapping client and relay server. PortFleet's built-in TCP port-mapping relay server, mapping client protocol, reconnect lifecycle, and visitor logging build upon the PortPier design and wire protocol. Full MIT copyright and license notice are included in `THIRD_PARTY_NOTICES.txt`.
- **[LocalReverse](https://github.com/FatFatYoung/LocalReverse)** — companion tool for local reverse proxying and port sharing.

## License

**Free for personal, non-commercial use.** Commercial use — any use by a company or organization, on business infrastructure, or in revenue-generating products and services — requires a **Commercial License**; contact the author via [GitHub Issues](https://github.com/FatFatYoung/PortFleet/issues).

See [LICENSE](LICENSE) for the full terms. Bundled third-party components and derived open-source notices (including PortPier under the MIT License) remain under their own licenses; their full texts are in `THIRD_PARTY_NOTICES.txt` in the installation directory.

# PortFleet

**Universal gateway authentication and TCP relay system for Windows — take over any set of local ports, put one unified login gate in front of them, and bridge TCP ports between local/LAN hosts with built-in relay server and mapping client.**

🌐 **Website**: [fatfatyoung.github.io/PortFleet](https://fatfatyoung.github.io/PortFleet/) — features, quick start, download and changelog.

> Downloads and release notes: [github.com/FatFatYoung/PortFleet/releases](https://github.com/FatFatYoung/PortFleet/releases). The auto-update feature reads this Releases feed; downloads try the website mirror first and fall back to this page.

PortFleet sits in front of any number of local web services — any ports, HTTP and HTTPS mixed — and requires a successful login before a single request reaches them. The original sites need **zero changes and zero configuration**: they keep listening on their original ports, unmodified. PortFleet takes the traffic away at the network layer (a WinDivert driver), not by asking you to move your service behind a proxy port. There is no bypass path to close, because the program owns interception itself. Your users keep typing the same address as always — no proxy address, no client software, nothing to install on their side.

One account database, one admin console, one login gate for everything you manage. PortFleet is built for a specific combination: a Windows host, services that must not change, and users who must not change how they get there. Within the working range (low concurrency), latency is in the interactive-imperceptible range — the gateway covers latency-sensitive internal API calls, not just low-frequency admin dashboards.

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

- **Built-in relay server** (disabled by default): accepts remote mapping clients over plain TCP or TLS (control port default `8024`), manages client credentials (PBKDF2-SHA256 hashed in SQLite), enforces client/visitor IP allowlists and blocklists, and supports per-endpoint **`intranet` / `lan` / `internet`** reach modes alongside the global firewall
- **Dual forwarding modes per relayed port**:
  - **Raw TCP relay**: transparent user-space TCP forwarding for SSH, RDP, databases, HTTP, and arbitrary TCP services without driver intervention
  - **Web sign-in gate**: bridges an HTTP/HTTPS relayed port directly through PortFleet's unified login gate, per-user port ACL, TLS certificates, and access log
- **Built-in mapping client** (disabled by default): connects out to a remote relay server over TCP/TLS with automatic reconnect, `BUSY` backoff, session generation isolation, live rule updates, and optional real visitor IP injection (`X-Real-Ip` / `X-Forwarded-For` for HTTP, or HAProxy PROXY Protocol v2) when negotiated with a v2 relay server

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
- Change the admin password; monitor gateway / redirector / auth-page status
- **Per-user online status** (green/red dot) and a "Users online" stat; closing all of a user's tabs disconnects that session immediately (re-verification required)
- One-click updates with a confirm banner (see **Auto update**)
- Every page is an **independent `.html` file** — no HTML embedded in code

### Access & audit log

Everything a user or an admin does lands in one JSONL trail at `logs\access-YYYY-MM-DD.log` (server-local timestamps in the form `UTC+8 2026-12-12 00:15:42`, one JSON object per line):

- **`access`** rows — every HTTP request through the gateway: `user` (or `anonymous` before sign-in), managed `port`, `method`, `path`, `status`, plus the real client IP — `client_ip` is the visitor's actual IP (direct source as-is; when a local front proxy such as Nginx forwards in, the first `X-Forwarded-For` / `X-Real-Ip` hop is used) — with `xff` / `real_ip` kept verbatim for auditing, and `host` / `ua`; every row also carries `lan_ip` / `public_ip` side by side - a LAN visitor's public column shows the shared NAT egress (`public_egress_ip` in `config.json`, auto-discovered at startup when unset, IPv4 preferred with IPv6 fallback), and a public visitor's LAN column is empty (their private address stays behind their own router)
- **`ws`** rows — WebSocket upgrades (101 allowed / 403 rejected)
- **`login`** rows — website sign-in attempts (success / wrong credentials / rate-limited) with the same IP fields
- **`admin`** rows — who did what in the admin console: port add/del (incl. ACL revocation), user add/del, password resets and changes, ACL changes, forced sign-outs, config changes, auth-page rotations, update installs and console logins (`action`, `target`, `ok`, `reason`)
- **`firewall`** rows — visitors dropped by the global firewall: `mode`, `listed` (matched the list or not), `ip`, `port`, with the same `client_ip` / `lan_ip` / `public_ip` fields (`xff` / `real_ip` stay empty — the network layer sees no proxy headers); one row per source+port per minute, retransmits don't spam the log

Heartbeat polling is not logged. Files rotate by day; nothing leaves the machine.

### Rotating auth page

- The login page listens on a **random port** that rotates at startup and every **30 minutes** (`auth_rotate_minutes`)
- The old port stays alive **60 seconds** after rotation so in-flight logins are never dropped
- Rotation keeps the gate from being trivially fingerprinted by port scanning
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

```
external client
      │  TCP to managed port (e.g. 8080)
      ▼
WinDivert driver ──► redirector rewrites dst port to shadow port
      │                 (IP untouched; loopback delivery)
      ▼
auth gateway (Node.js, shadow port)
      │
      ├─ cookie valid? ──no──► auth page (rotating random port)
      │                           │  POST /api/gw-login
      │                           └─► session cookie issued (host-scoped)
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
2. The auth gateway answers on the shadow port and checks the session cookie for that host.
3. No cookie or an expired one: the client is redirected to the **auth page** (a random port that rotates), logs in, and receives a host-scoped session cookie.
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
| POST | `/api/admin/update-check` | — | Check the GitHub Releases feed for a new version |
| POST | `/api/admin/update-run` | — | Download + verify (`asset.digest`) + install the update after confirmation |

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
| `auth_rotate_minutes` | `30` | auth page port rotation interval (60 s grace for the old port) |
| `cookie_name` | `portfleet_token` | user session cookie name (host-scoped) |
| `ui_lang` | `"en"` | web UI language at first visit (`en` / `zh`, picked in the installer); switchable in every UI and persisted server-side |
| `session_minutes` | *(none)* | gateway session lifetime in minutes (takes priority over legacy `session_hours`); configurable in the console |
| `update_repo` | — | `owner/repo` for update checks (same feed as the Releases page) |
| `gateway_ports` | `[]` | managed ports: `{name, listen, target, scheme, cert_mode?, cert?, key?}`; empty `target` = `http://<the IP the client used>:<listen>`; optional per-port `auth` (`required` default / `off` = no sign-in), `scope` (`{local, lan, wan: takeover\|bypass\|deny}`, default all `takeover`) and `extra` (per-class extra CIDR lists merged into that class) |
| `net_classes` | *(built-in)* | how source IPs are classified for `scope`: `{local, lan, wan: [CIDR, ...]}`; built-in defaults = loopback for `local`, RFC 1918 / link-local / ULA for `lan`; anything unclassified counts as `wan` (conservative), and self-access (source = destination) is always `local` |
| `firewall` | `{"mode": "off", "ips": []}` | global visitor firewall: `mode` = `off` (default) / `blacklist` (listed IPs dropped, others pass) / `whitelist` (listed IPs pass, others dropped); `ips` = single IPs or CIDRs (IPv4 / IPv6). Enforced at the network layer before `scope` and `auth`; the admin console is unaffected |

Port constraints the program enforces for you: the auth page never binds a managed port or the admin port; shadow ports are drawn from a dedicated range (40000–46999, away from the Windows ephemeral range) and self-heal automatically if one is ever occupied.

## Project structure

```
PortFleet/
├── src/
│   ├── launcher.py      # service launcher: watchdog, silent install/uninstall, auto-start
│   ├── admin.py         # admin console server (Flask + waitress, hot reload)
│   ├── authsvc.py       # auth page service (rotating random port)
│   ├── redirector.py    # WinDivert capture + port rewrite (shadow map, checksums)
│   ├── policy.py        # shared source classification, firewall, and IP list engine
│   ├── relay_common.py  # shared tunnel framing, TLS, PROXY Protocol, IP injection
│   ├── relay_server.py  # headless TCP port-mapping relay server
│   ├── relay_client.py  # headless TCP port-mapping client
│   ├── certgen.py       # TLS three-cert-mode handling
│   ├── updater.py       # auto update (digest verify, swap, rollback)
│   ├── gateway.js       # Node.js auth gateway + authenticated proxy
│   ├── config.json      # default configuration
│   └── pages/           # independent .html pages (admin / login / denied)
├── tests/               # smoke suites (driver, admin API, e2e capture, frozen build)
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

**Locked out / forgot the admin password.** Stop the service, delete `src\gateway.db` in the install directory and start again — the database is recreated with `admin` / `admin` (all accounts are reset).

**How do I get traffic back to the original site immediately?** Remove the port from the managed list in the admin console. Capture rules reload live; the original listener was never touched, so traffic flows normally the moment the port is unmanaged.

**Does this slow my services down?** The gate adds one cookie check plus a loopback proxy hop for authorized traffic. There is no deep packet inspection beyond the TCP destination-port rewrite.

## Security notes

- Default `admin` / `admin` is **forced to change** on first login
- User passwords: PBKDF2-SHA256; login attempts are rate-limited
- Session cookies are host-scoped; admin and user sessions are separate and independently expiring
- The auth page's random rotating port is the only exposed login surface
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

**2.0.0.0 (Latest)**

**New features**

- Built-in TCP port-mapping relay server (`relay_server`, disabled by default): accepts remote mapping clients over TCP/TLS, stores client credentials as PBKDF2-SHA256 hashes in SQLite, supports per-control-port and per-mapped-port `intranet` / `lan` / `internet` reach modes and IP allowlists/blocklists, and provides both raw TCP relay and Web sign-in gate forwarding (bridging HTTP/HTTPS relayed ports into PortFleet's unified login gate and per-user port ACL).
- Built-in TCP port-mapping client (`relay_client`, disabled by default): connects to a remote relay server over TCP/TLS with auto-reconnect, `BUSY` backoff, live rule updates, and optional real visitor IP injection (HTTP `X-Real-Ip`/`X-Forwarded-For` or HAProxy PROXY Protocol v2).
- New **Port Mapping** tab in the web admin console (bilingual English / Simplified Chinese) for managing relay server settings, relay client credentials, per-port policies, mapping client connection settings, mapping rules, and runtime status/logs.

**Improvements**

- Unified source classification (`local` / `lan` / `internet`), global firewall, and IP list matching into a shared `policy` module used consistently across takeover ports and relay ports, with unified JSONL audit logging.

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

## License

**Free for personal, non-commercial use.** Commercial use — any use by a company or organization, on business infrastructure, or in revenue-generating products and services — requires a **Commercial License**; contact the author via [GitHub Issues](https://github.com/FatFatYoung/PortFleet/issues).

See [LICENSE](LICENSE) for the full terms. Bundled third-party components remain under their own licenses; their full texts are in `THIRD_PARTY_NOTICES.txt` in the installation directory.

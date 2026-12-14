# PortFleet 基准测试 2026-12-14（认证热路径修债后重测）

机器：Xeon Platinum 1 核 2 线程 / 2GB RAM。同机自压自（客户端与服务端同机）。1KB payload，keep-alive 连接复用，连接层错误重试一次（浏览器式），每档 1000 请求。

## 资源

- 安装包体积：**83.42 MB**（87474472 B，实测 dist\PortFleet.exe）
- 装机后目录：**150.56 MB**
- 空闲常驻内存（全部进程 WorkingSet 合计）：**202.05 MB**；空闲 CPU：**0.55%**（单核口径）

进程明细（空闲）：
- gateway pid=6416 ws=27.28MB
- PortFleet pid=1948 ws=46.10MB
- PortFleet pid=2868 ws=34.57MB
- PortFleet pid=4188 ws=42.07MB
- PortFleet pid=4792 ws=55.63MB

## 吞吐与延迟

| 口径 | 并发 | RPS | avg ms | p50 | p95 | p99 | max | ok | err | retry | ws MB | cpu %单核 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| C-baseline | 1 | 947.8 | 1.05 | 0.82 | 1.40 | 10.51 | 15.45 | 1000 | 0 | 0 | 221.51 | 0 |
| C-baseline | 4 | 1112.8 | 3.48 | 3.00 | 7.54 | 11.99 | 14.04 | 1000 | 0 | 0 | 221.51 | 2 |
| C-baseline | 16 | 775.6 | 12.73 | 4.04 | 11.63 | 505.45 | 1012.58 | 1000 | 0 | 0 | 221.51 | 0 |
| D-gwdirect | 1 | 496.1 | 2.01 | 1.55 | 4.11 | 10.30 | 17.02 | 1000 | 0 | 0 | 232.39 | 92 |
| D-gwdirect | 4 | 614.6 | 6.45 | 5.35 | 13.28 | 17.51 | 22.38 | 1000 | 0 | 0 | 234.83 | 79 |
| D-gwdirect | 16 | 590.4 | 19.56 | 7.35 | 17.71 | 542.78 | 1020.88 | 1000 | 0 | 0 | 235.81 | 94 |
| B-authoff | 1 | 513.5 | 1.94 | 1.53 | 3.34 | 8.96 | 15.65 | 1000 | 0 | 0 | 233.97 | 84 |
| B-authoff | 4 | 570.8 | 6.95 | 5.77 | 13.41 | 18.40 | 25.18 | 1000 | 0 | 0 | 236.65 | 96 |
| B-authoff | 16 | 405.2 | 26.95 | 8.36 | 21.12 | 606.95 | 1661.15 | 1000 | 0 | 0 | 235.46 | 81 |
| A-fullchain | 1 | 499.7 | 1.99 | 1.57 | 3.33 | 9.13 | 25.66 | 1000 | 0 | 0 | 234.89 | 96 |
| A-fullchain | 4 | 569.4 | 7.00 | 5.78 | 14.43 | 20.49 | 24.72 | 1000 | 0 | 0 | 235.36 | 92 |
| A-fullchain | 16 | 495.7 | 21.04 | 7.31 | 18.98 | 598.16 | 1686.42 | 1000 | 0 | 0 | 234.85 | 76 |

口径：**A-fullchain**=LAN IP 打被接管端口，走 WinDivert+网关+认证全链（真实使用形态）；**C-baseline**=未接管端口直连回源（纯 Python HTTP 服务天花板，参照系）。组件隔离档（profiling）：**D-gwdirect**=直打网关影子口（跳过 WinDivert 截获层）；**B-authoff**=auth:off 接管口（认证链整条跳过，其余全链同 A）。差值定位：A-D=WinDivert 截获成本，A-B=认证链成本，B-C=网关代理+日志成本。

## 错误分类明细

- C-baseline/c1: status={200: 1000} exc={}
- C-baseline/c4: status={200: 1000} exc={}
- C-baseline/c16: status={200: 1000} exc={}
- D-gwdirect/c1: status={200: 1000} exc={}
- D-gwdirect/c4: status={200: 1000} exc={}
- D-gwdirect/c16: status={200: 1000} exc={}
- B-authoff/c1: status={200: 1000} exc={}
- B-authoff/c4: status={200: 1000} exc={}
- B-authoff/c16: status={200: 1000} exc={}
- A-fullchain/c1: status={200: 1000} exc={}
- A-fullchain/c4: status={200: 1000} exc={}
- A-fullchain/c16: status={200: 1000} exc={}

注：WinDivert 驱动内核池内存不在进程 WorkingSet 口径内。err 计数=重试后仍失败或非 200 响应；retry=连接层重连重发次数（keep-alive 复用断连抖动指标）。

## 认证链微基准（直打 admin API，1000 次）

- 旧 pair（gw-auth + gw-check-port，2 次 Flask 调用）：avg=9.927ms p50=7.284 p95=20.572 p99=31.226 max=46.381 codes=200/200
- 新 merged（gw-auth-check，1 次 Flask 调用）：avg=4.900ms p50=3.452 p95=11.915 p99=24.239 max=68.453 code=200

注：修债②合并端点单次校验成本约为旧 pair 一半；叠加修债①网关侧 10s 认证缓存后，
真实浏览器形态（同 cookie 连发请求）绝大多数请求零 Flask 往返，认证链成本趋近 B-authoff 档。

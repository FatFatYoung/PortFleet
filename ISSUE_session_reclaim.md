# ISSUE：sweep 会话回收与 session_hours 配置契约矛盾（产品级 bug）——已修复

- **日期**：2026-12-15（发现 2026-12-14 高配机压测，二分定案 2026-12-15）
- **状态**：已修复（分场景 `sweep_presence`，admin.py，v1.1.2.0），smoke_f 28/28，
  修后关监控 bench 16 档全 200 + beacon 双用户对照 PASS（双侧场景验收过）
- **优先级**：产品侧最高（影响所有真实用户会话寿命）

## 现象

纯 API/无页面心跳的客户端，登录后**静默约 2 分钟即被切断会话**，后续请求 302 跳登录。
`session_hours=4`（用户可见配置契约，"最后操作起 4 小时"）形同虚设。

## 根因

`sweep_presence` 的会话回收判的是 **hb_touch 时效**（最后请求痕迹 >90s 且无页面 beacon
即删 sessions），而不是 `expires_at` 绝对过期。两个时间量级矛盾：

- 配置契约：`session_hours=4` → 4 小时（get_session 滑动续期 = 最后操作起 4h）
- 实际行为：无请求/无 beacon 静默 90s + sweep 节流轮转 ≈ 2 分钟内被回收（**1/120**）

90s 阈值本为浏览器页面 beacon 设计（Chrome 后台标签页定时器节流到 1 次/分钟，留 30s
余量）——浏览器场景有 beacon 保活不触发；**纯 API 客户端没有 beacon，hb_touch 是唯一
痕迹，静默必撞**。

## 触发面（精确）

| 场景 | 旧行为 | 撞否 |
|---|---|---|
| 浏览器页面前台/后台 | beacon 10s/60s 保活 | 不撞 |
| 纯 API/脚本/移动端 | 无 beacon，90s 踪迹判离 | **必撞** |
| 锁屏/睡眠 >90s 后回来 | 心跳停，被回收 | **撞** |
| 页面崩溃/断网（无 close） | beacon 过期 90s 兜底切断 | 撞（安全兜底，有意） |
| 页面开着但非活动标签（Chrome 节流心跳≈1/min） | 心跳接近 90s 阈值边缘 | 边缘（90s 阈值留 30s 余量即为此设，标注） |

## 修复（2026-12-15，v1.1.2.0，拍板分场景语义）

`sweep_presence` 会话回收**分场景**（保留"关页即断"安全兜底，不因修 API bug 整体放弃）：

- **浏览器会话**（`has_beacon=1`，gw-heartbeat 置位、**一旦置 1 不可逆**）：90s 无
  痕迹且无活跃页面 = 关页/崩溃/断网兜底切断（共享设备保护保留）。
- **纯 API 会话**（`has_beacon=0`）：只判 `expires_at` 绝对过期，不再被 90s 空窗误杀。
  `expires_at` 精确语义 = **从登录起最长 session_hours，且最后 session_hours/2 内有
  操作时续期到操作时刻 + session_hours**（非严格滑动窗口；例：登录 1.9h 操作一次
  不触发续期，仍第 4h 过期）。
- 边界（接受）：API 客户端若某时刻发过页面心跳会被归为浏览器会话（概率极低）；
  `has_beacon` 不可逆，故纯 API 客户端勿调 `/api/gw-heartbeat`。
- hb_touch 由 gw-heartbeat 写入（最后心跳=最后"活"信号）；gw-login 不写 hb_touch
  ——验证抓到的入口依赖坑（见验收 4）。

## 验收

1. smoke_f 28/28 全绿（2026-12-15，v1.1.2.0 双构建各一轮）
2. 修后**关监控** bench（无任何保活）16 档全 200、err=0、valid=1000/1000（B 构建终验）
   ——监控不需要了，产品默认状态正确（API 侧场景验收）
3. 复现对照（修前证据）：高配机 0054 脏轮 `gw-auth-fail.log`
   `valid=false (token invalid or session revoked) http=200` ×8，admin.log 单 boot
   （非重启清场），首条 valid=false 在 warmup touch 后 144s——跨 90s 判离线吻合
4. **beacon 双用户对照 PASS**（浏览器侧场景验收，2026-12-15）：u_web 心跳后静默
   200s 被兜底切断（t≈120s 会话消失）、u_api 纯 API 全程存活 valid=True——双侧不
   误杀/不漏杀。**验证教训**：首版 beacon 分支判据挂在 hb_touch 上，但 gw-login
   不写 hb_touch 入口恒空、分支永不触发（采样时间线抓的）；修法=gw-heartbeat 写
   hb_touch。**教训泛化：判据入口的存在性必须在真链路实证，不能只验条件逻辑。**
5. **高配机场景终验待补**（不阻塞发布）：bench_kit_v3 拷高配机跑关监控 bench 复验
   302 场景；功能验收（1/2/4）已过，此项为独立维度补强。

## 附：低配机零复现解释（实测封口）

低配机 C 档 12s，warmup→D 间隙实测 **35s** < 90s 回收线，碰不到；高配机脏轮间隙
**145s** 跨线。低配机全绿不是"低配机没这 bug"，是 bench 流程恰好躲过——**生产环境
静默间隔往往比 bench 更长，不能以低配机全绿推断生产不触发**。

## 诊断日志：logs/gw-auth-fail-YYYY-MM-DD.log（2026-12-15 收编为产品功能）

本 issue 排查中补上的诊断埋点，已收编为产品诊断功能（不是临时调试代码）：adminPost
失败原来静默 resolve(null)（fail-closed 拒绝但不解释），认证热路径失败无痕可查——本
issue 的根因定性正是靠它落的 8 条 valid=false 才定案。安全产品的 fail-closed 路径失败
要有审计，此日志即该审计线。

- 位置：与 access 日志同目录同轮转规则（logs/gw-auth-fail-YYYY-MM-DD.log 按天切，
  复用 ACCESS_LOG_DIR 同址规则，装机=<root>\logs、开发=src\logs，不劈址、不无限增长）
- 触发：网关→管理台核验请求（adminPost：token 校验、gw-login、心跳）失败时落一条；
  正常请求零影响（失败路径才写）
- 节流：每类 key 5 秒一条（防 admin 持续挂掉刷盘）；Node 单线程下写入原子串行，
  不阻塞失败路径
- 四类事件（时间戳 + 端点 + 成因）：
  - valid=false (token invalid or session revoked) http=... ——管理台应答但拒认
    （会话被回收/吊销/过期）
  - bad json http=... body=... ——响应非合法 JSON（body 截 120 字符）
  - connect/req error: <code> ——连接失败/请求错误（管理台挂了、端口冲突等）
  - timeout 3s ——核验超时强杀
- 脱敏（2026-12-15 硬伤修复+补强）：bad json 的 body 两段式处理——先截 4KB 上限（JWT
  最长约 1KB 全覆盖，几十 KB 错误页不全文过正则）→ 全文脱敏 → 再截 120，防截出半截
  token；authorization/cookie/set-cookie 值整段掩 ***，token/session/sid/password/
  secret/key/bearer 等键值掩值（键名前缀通吃，access_token 等 query 形态同效），裸 JWT
  （eyJ 三段无键名）单独掩；回归 20 用例全过（含 query 前缀、裸 JWT、50KB 大 body 截断
  不泄、合成取证形态模糊样本）；日志仅落本机不外传
- 写盘失败节流窗口（已知小缺口，排查时注意）：_afLast 时间戳先写再写盘，写盘失败
  （磁盘满/权限错）时同 key 5s 窗口内的后续失败被节流吞掉，5s 后恢复重试
- 保留策略（与 access 日志一致）：按天切文件、不自动清理，运维定期归档清理
- 运维：302/认证失败排查先看当天 gw-auth-fail-*.log，与 access-*.log、admin.log
  对时间线

# Fss4 受控内部传输与首个真实写范围：`dns.plan → ss_basic_dns_plan`（Wave 2A，#82 / #107）

## 1. 范围与边界

Wave 2A 交付 4.0 首条受控内部路由器 RPC 通道及首个真实业务写入范围 `dns.plan → ss_basic_dns_plan`：

- **后端桥与真实执行器**：`fancyss/scripts/ss_fss4_bridge.sh`（POSIX `sh` / `dash` / BusyBox `ash` 兼容），仅复用 `ss_fss4_common.sh`，**零依赖**模拟写执行器（`ss_fss4_change.sh`、`ss_fss4_txn.sh`、`ss_fss4_exec.sh` 等）。
- **局域网 WS stdin 通道**：`fancyss/ss/websocket` 新增严格白名单分支 `fss4_rpc change.preview` / `fss4_rpc change.confirm` / `fss4_rpc change.query`，通过 stdin 管道向 `ss_fss4_bridge.sh rpc <method>` 传递单行有界 JSON 帧（`<= 65536` 字节）。
- **前端传输客户端**：`fancyss/res/fss4-transport.js`（ES5 UMD，`window.Fss4Transport` / `module.exports`），与 `Fss4Txn.createTxnAdapter`、`Fss4Drafts.createDraftSession`、`Fss4Maintenance.createMaintenanceCenter` 兼容。
- **ASP 显式启用钩子**：`fancyss/webs/Module_shadowsocks.asp` 在 `/res/fss4-maintenance.js` 后引入 `/res/fss4-transport.js`，提供只读 `fss4_transport_probe(opts)` 与显式 opt-in 入口 `fss4_draft_enable_real_dns_bridge(opts)`。默认出厂加载保持 `fss4_draft_is_active() === false`，3.6.10 `save()` 路径完全不受阻断。

明确排除范围：除 `dns.plan → ss_basic_dns_plan` 外的全部业务范围（`roles.plan`、`shunt.apply`、`backup.restore`、`update.package`、`ss_basic_node_ipv4_only` 等）在客户端与服务端均严格拒绝（`SCOPE_DENIED` 或 `REPLAN`，`writes: 0`）。

## 2. 受控传输协议与五项安全证明

| 能力 | 机制与证明方式 |
| --- | --- |
| `authenticated` | `POST /_api/` 由路由器 `httpd`/`httpdb` 认证会话调用 `ss_fss4_bridge.sh <http_id> probe`，签发来自 `/dev/urandom` + SHA-256 的不透明会话令牌 `S<64hex>`；`fancyss/ss/websocket` 显式拒绝通过 WS 通用命令执行任何 `ss_fss4_*.sh`，仅允许经过令牌核验的 `fss4_rpc change.preview`/`change.confirm`/`change.query`；`ss_fss4_bridge.sh` 亦在检测到 WebSocket 环境变量时拒绝裸 `probe`/`query` 调用。 |
| `sameOrigin` | 前端仅请求同源路径 `/_api/` 并校验 `wsUrl` 主机与当前页面同源（固定明文 `ws://<host>:803/` 对齐 `websocketd --port=803`）；`fancyss/ss/websocket` 在 `REMOTE_ADDR` 为空或 `br0` 不可解析时默认 Fail-Closed，对 `fss4_rpc *` 校验 `HTTP_ORIGIN` 与 `HTTP_HOST`/`SERVER_NAME`/`br0` 同源，并对日志与错误回显中的 `fss4_rpc*`、`sessionToken`、`S<64hex>` 与 `\u00` 转义强制脱敏。 |
| `opaqueHandle` | `probe` 在 `websocketd` 可用且无外部旧写锁冲突（非破坏性共享探针 `flock -s -n` 检查 `fancyss.lock`/`koolss.lock`/`node_subscribe.lock`）时返回 `opaqueHandle: true`（`transport: "ws"`）；不可用或存在未纳管写锁时返回 `opaqueHandle: false`，使 `Fss4Txn.probeTransport` 对写操作 Fail-Closed，同时保留只读 HTTP `change.query`。 |
| `queryableResponse` | HTTP `/_api/` 的 `probe` 与 `query <requestId>` 导出 `ACTION` 与 `ID`，使用 URL-safe base64（`-`/`_`，无 `+`/`=`，避免 Koolshare `base.sh` 内 `curl -d` 表单解码将 `+` 破坏为空格）经 `http_response >/dev/null 2>&1` 返回单行 v1 信封（零 `/tmp/upload/` 文件）；WS RPC 返回 `__FSS4_RPC_BEGIN__<compact-json>__FSS4_RPC_END__` 帧。 |
| `prewriteIsolated` | 所有 HTTP `/_api/` 请求固定 `method: "ss_fss4_bridge.sh"` 与 `fields: ""`，禁止经 `dummy_script.sh`、`argv`、`params`、`jq --arg`、`/tmp/upload/` 或普通日志预写业务载荷或令牌；令牌仅驻留实例内存闭包（不留模块全局、不写入浏览器存储/DOM）且磁盘仅存 `sha256(token)`。 |

### WS 断线原号查单优先

`createRouterTransport.send` 在 `change.confirm` 阶段遭遇 WS 断线、错误或超时时，**绝不重发 `change.confirm`**，而是自动切换到 HTTP `/_api/` 执行 `ss_fss4_bridge.sh <id> query <originalRequestId>`（`fields: ""`），按服务端真实回执收敛状态。

## 3. 事务锁、真实 DNS 验证与逆序补偿

### 3.1 统一写锁、AX86U 符号链接兼容与锁内重验

- RT-AX86U 等 Asuswrt-Merlin 固件中 `/koolshare -> /jffs/.koolshare` 与 `/var -> /tmp/var` 为固件标准挂载符号链接。默认状态目录优先使用 `/jffs/.koolshare/configs/fancyss/txn-v1`（写锁优先 `/tmp/var/lock/fss4.writer`），并仅对顶层受信任固件前缀解析真实路径后，再严格校验受管子树及锁文件本身零符号链接且位于 `/tmp/upload` 与 `/www` 之外。
- 统一写锁使用 fd 9 保留锁文件、非阻塞 `flock -n 9`（被占用时返回 `BUSY` 并在 `observed` 暴露在途 `requestId`，`writes: 0`）。
- 锁内使用非破坏性共享探针（`flock -s -n 8` + `flock -u 8`）检测旧锁（`fancyss.lock`、`koolss.lock`、`node_subscribe.lock`），绝不因只读探测中断并发 `ss_config.sh`；若被占用返回 `BUSY`（`path: "legacy_lock"`，`writes: 0`）。
- 锁内顺序重验：`requestId` 幂等重放/复用（`ID_REUSED`）→ 旧写锁 → 计划摘要（`REPLAN`）→ `plans-used`（`PLAN_USED`）→ `guard.json` 及未完成阻塞任务（`CONFLICT` + `reconcile`）→ 300s TTL 与可信时钟（`EXPIRED`）→ 完整 7 字段 `epoch`（`bootId`/`savedRevision`/`wanEpoch`/`runEpoch`/`loadedRevision`/`resourceDigest`/`capabilityDigest`）、`loadedDnsBefore` 与实时 `dbus get ss_basic_dns_plan`（`CONFLICT`）。
- M1 预检与原号查询共同核对状态及 DNS 运行证据。启动、WAN、运行代次、方案和加载版必须匹配，UDP、TCP、实际解析三项缺一即返回未知。保存版与加载版相等时还校验任务号。仅保存后允许新保存任务保留旧加载证据，不重载。运行证据缺失时不从单份文件推断已加载，也不把未知当成回退目标。
- 未曾写入 `real-state.json` 或 `dns-runtime.json` 的全新路由器上，如实上报 `loadedRevision: null` 与 `loadedDns: null`（绝不伪造已加载基线）；当外部旧路径修改 `ss_basic_dns_plan` 造成漂移时标记 `externalDrift: true` 并阻止错误报告 `savedRevision == loadedRevision`。
- 业务写之前先原子写入并回读已验证恢复点 `recovery/<planId>.json` 与 `recovery/latest.json`（`0600`），再持久化 `accepted` 任务与索引；所有子进程调用（`ssconfig.sh` 与探测工具）均显式关闭 `9>&-`，防止后台守护进程继承写锁。
- 所有测试覆盖环境变量（`FSS4_NOW_EPOCH`、`FSS4_DNS_VERIFY_CMD`、`FSS4_WS_AVAILABLE`、`FSS4_UNMANAGED_WRITER`、`FSS4_BOOT_ID`、`FSS4_WAN_EPOCH`、`FSS4_RUN_EPOCH`、`FSS4_FREE_BYTES`、`FSS4_BRIDGE_SCRIPT`）严格受 `[ "${FSS4_TEST_MODE:-0}" = "1" ]` 门控。

### 3.2 `save` 与 `apply` 语义

- **`op: "save"`**：仅执行 `dbus set ss_basic_dns_plan=<1|2>` 并回读校验，仅递增 `real-state.json` 的 `savedRevision`，不修改 `loadedRevision`/`runEpoch`/`loadedDns`，**绝不调用** `ssconfig.sh` 或任何重载，返回 `saved_only`（`components: {dns: "pending", udp: "skipped", tcp: "skipped", query: "skipped"}`）。
- **`op: "apply"`**：
  - 允许 1 条 `ss_basic_dns_plan` 变更，或当 `loadedDns == null` 或实时 `savedDns != loadedDns` 时允许 `changes: []`（纯加载已保存配置，不重写 DBus、不递增 `savedRevision`）。
  - 同时校验 `dbus get ss_basic_enable == "1"` 且 `dbus get ss_basic_status == "1"`；任一不满足时返回 `saved_only` + `failure: {code: "SERVICE_STOPPED", path: "service"}`，绝不伪造 `loaded`。
  - 检查点置为 `loading` 后调用 `sh /koolshare/ss/ssconfig.sh reload_dns_process`（注：`reload_dns_process` 仅重载 DNS 守护进程并保留当前代理主程序与 dnsmasq 规则；若存在机场专属 SmartDNS 运行时覆盖，从 `reload.log`/运行时标志识别实际守护进程为 `smartdns`；若需连同 dnsmasq 重建或涉及不支持 UDP DNS 中继的协议切换，由后续完整重启/局部重载策略接管）。输出仅写入私有 `0600` 临时日志，并依次执行三阶段真实验证（端口：当 `ss_basic_dns_serverx == "1"` 为 `53`，否则 `7913`）：
    1. **阶段 1（进程 + UDP 监听）**：`pidof`（缺省回退 `ps w` / `ps`）+ `netstat -uln` / `ss -uln` / `/proc/net/udp*`；失败记 `DNS_UDP_FAILED`。
    2. **阶段 2（TCP 监听）**：`netstat -tln` / `ss -tln` / `/proc/net/tcp*`；失败记 `DNS_TCP_FAILED`。
    3. **阶段 3（受控实际查询）**：优先 `dnsclient -4 -q -p <port> -t 2 -i 1 @127.0.0.1 <domain>`，次选 `dig -p <port>`，最后回退 `nslookup`（端口 `53` 直接查询，非 `53` 端口仅在支持 `-port=` 时尝试），校验返回非 `127.0.0.0/8`、非 `0.0.0.0`、非 `::`/`::1` 的真实 IP；失败记 `DNS_QUERY_FAILED`。
  - 三阶段全部通过后，原子写入并回读 `dns-runtime.json`（`source: "real_dns_executor"`、`udpVerified`/`tcpVerified`/`queryVerified` 均为 `true`）与 `real-state.json`，推进 `loadedRevision = savedRevision` 与 `runEpoch + 1`，返回 `loaded`。

### 3.3 失败逆序补偿与 Fail-Closed 保护

- 重载或任一验证阶段失败时绝不推进 `loadedRevision`/`runEpoch`/`loadedDns`；对 `node.ipv4Only` / `ss_basic_node_ipv4_only` 端到端返回 `REPLAN`（`writes: 0`）。
- 若已知旧运行方案 `old_loaded_dns`（`"1"`/`"2"`）：恢复 `dbus set ss_basic_dns_plan=<old_loaded_dns>` 并回读（同步计入 `businessWrites`）、更新 `real-state.json`（失败即视为补偿失败并转入保护状态）、重跑 `ssconfig.sh reload_dns_process`，并对旧方案重新跑满全部三阶段验证。
  - 旧方案完整验证恢复且任务回执持久落盘 → 返回 `old_running`（`rollback: "restored"`、`guardState: "unchanged"`、`loadedRevision: old_loaded`、`nextAction: "preview"`）。
  - 补偿失败、回滚落盘失败或旧方案未能通过三阶段验证 → 写入并回读 `guard.json`（`0600`，`state: "active"`），将 `loadedRevision` 置为 `null`，返回 `protected`（或 `guard`/状态持久化失败时 `unknown`）+ `nextAction: "reconcile"`，阻断后续冲突写入直到人工对账。
- `change.query` 全程零写入；包括已压缩为 tombstone 的历史 `loaded` 任务在重放时亦执行 `dns-runtime.json`/`real-state.json`/`bootId`/实时 DBus 核验，若缺失、篡改、重启换代或发生外部 DBus 漂移，不修改磁盘，直接返回 `unknown` + `reconcile`（`loadedRevision: null`）。

## 4. 打包白名单与 CI

- `build.sh` 在四包（`hnd`/`hnd_v8` × `full`/`lite`）中保留 `ss_fss4_bridge.sh` 与 `fss4-transport.js`，继续排除全部 8 个模拟写脚本（`ss_fss4_change.sh`、`ss_fss4_txn.sh`、`ss_fss4_exec.sh`、`ss_fss4_shunt.sh`、`ss_fss4_dns.sh`、`ss_fss4_update.sh`、`ss_fss4_backup.sh`、`ss_fss4_health.sh`）。
- `.github/workflows/build-release.yml` 在 `Check shell entry points` 增加 `ss_fss4_bridge.sh` 与 `fancyss/ss/websocket` 的 `sh -n`/`dash -n`，在四包资产核对中加入 `ss_fss4_bridge.sh` 与 `fss4-transport.js`，并在既有 `change-txn-drafts` 分片运行 `node tests/fss4_transport.js` 及 default / BusyBox / BusyBox applets 三模式 `test_fss4_dns_real_transport.py`（总 PR 并发作业保持 `15 <= 20`）。

## 5. 实机验收清单（当前状态：未测）

| 序号 | 验收项 | 预期结果 | 状态 |
| --- | --- | --- | --- |
| H1 | HND / HND v8 Full & Lite 四包安装与默认页面加载 | `fss4_draft_is_active() === false`，旧 3.6.10 `save()` 不被阻断；`/koolshare/scripts/ss_fss4_bridge.sh` 与 `/koolshare/res/fss4-transport.js` 就位，无模拟写脚本 | 未测 |
| H2 | 路由器实时 `probe`（`POST /_api/` `fields: ""`） | 返回有效 base64 v1 `transport.probe`，5 项能力为 `true`，`/tmp/upload/` 零新增文件，`/koolshare/configs/fancyss/txn-v1/sessions/` 权限 `0700`/`0600` | 未测 |
| H3 | 显式启用 `fss4_draft_enable_real_dns_bridge()` 执行 `op: "save"` | DBus 仅写 `ss_basic_dns_plan`，不重启 `chinadns-ng`/`smartdns`，回执 `saved_only` | 未测 |
| H4 | 执行 `op: "apply"`（方案 `1 ↔ 2` 及端口 `7913`/`53`） | 实际切换进程并完成 UDP/TCP/真实查询三阶段验证，写入 `dns-runtime.json`，回执 `loaded` | 未测 |
| H5 | WS 断线后原号查单与重启后对账 | WS 断线自动走 HTTP `/_api/` `query <requestId>` 不重复执行；路由器重启后查旧任务返回 `unknown` + `reconcile` | 未测 |
| H6 | 故障注入与逆序补偿 / Fail-Closed 保护 | 新方案启动/验证失败时回滚旧方案并恢复三阶段验证返回 `old_running`；补偿失败写 `guard.json` 返回 `protected` 阻断后续冲突写入 | 未测 |

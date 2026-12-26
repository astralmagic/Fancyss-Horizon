# Fss4 延迟测试、计划隔离与样本有效性（Issue #97）

## 1. PR1 范围与演进边界

本交付（PR1）实现 Issue #97 的前端核心模型、Fail-Closed 启动归属校验契约、样本隔离与有效期判定、独立设置差异预览以及 `#speed`（`latency-test`）页面挂载：

- **PR1 包含**：
  - `fancyss/res/fss4-latency.js`：纯 ES5 UMD 模块（`window.Fss4Latency` / `module.exports`）。严格使用 `createElement`/`textContent`/`addEventListener`，零原始 HTML 注入、零内联事件、零 Web Storage、零旧版写入口调用。
  - `fancyss/webs/Module_shadowsocks.asp`：在 `/res/fss4-transport.js` 之后加载 `/res/fss4-latency.js`；添加轻量挂载容器 `#fss4-latency-root` 与 `#fss4-latency-speed`（`data-fss4-latency-route="speed"`，绝不使用 `data-fss4-hash`，且不新增任何静态 `<input>`/`<select>`/`<textarea>`，保持 `#93` `330/308` 静态控件审计完全一致）；在 `init()` 与 `get_dbus_data()` 中接入 `fss4_latency_sync_from_dbus()`，并通过非破坏性包装 `stop_node_latency_live_runtime` / `load_latency_cache` 与 `popstate`/`hashchange`/`visibilitychange`/`pagehide` 接入真实 `Fss4Nav`（`history.pushState`/`replaceState`）切页生命周期；完整保留全部 6 个 3.6.10 既有测速函数。
  - `build.sh` 与 `.github/workflows/build-release.yml`：将 `fss4-latency.js` 加入四包白名单与校验，在 `fss4-tests` 矩阵中新增 `phase2-batch1` 分片（总 PR 并发作业 **16 ≤ 20**）。
  - 浏览器未接入实机执行器时，点击开始测速严格 Fail-Closed 返回 `runner_unavailable` 并保留既有样本，绝不令节点滞留排队或误记为连通失败。
- **后端 PR2 跟踪范围（本 PR 不改 Shell 执行器）**：
  - `ss_webtest.sh`（`a4ac5ff` 真实 PID 代际/归属与监听端口证物发射）及通过受控传输通道执行的真实写/应用后端。
- **实机验收**：本轮保持 **未测**（见第 6 节）。

## 2. 7 维样本归属键、真实 Schema 2 解码与严格结果隔离（#109）

`buildSampleKey(dims)` 强制绑定全部 7 个维度，任意维度变化均落入独立样本桶：

1. `nodeUid`：稳定节点身份（Schema 2 由 Base64 UTF-8 JSON 解码 `_identity` 获得，非显示名、非数字定位符）
2. `configGeneration`：已保存配置版本与多协议连接摘要组合（区分已保存配置 `saved` 与运行中已加载配置 `loaded`，存在未保存编辑时明确提示按已保存版本测速）
3. `targetUrl`：测速目标网址（`ss_basic_furl`，展示与预览自动脱敏 URL 用户信息与敏感查询参数）
4. `method`：`webtest` / `http204` / `single` / `batch` / `service_probe`（单节点与批量默认采用 `webtest`，与 `ss_fss4_health.sh` 一致避免 `METHOD_MISMATCH`；触发范围由 `triggerScope` / `triggerMode` 单独记录）
5. `family`：`4` / `6`
6. `frontUid`：显式前置代理稳定身份（优先 `_dialer_proxy_identity` 或目标定位符对应的 `_identity`；空值/`0`/`none`/`direct`/`inherit` 统一归一为 `"none"`，不产生 `"loc:0"`）
7. `landingUid`：落地节点稳定身份

多协议校验与敏感凭据脱敏：

- `parseJsonOrBase64Json` 支持解码真实路由器 Schema 2 Base64 UTF-8 JSON 与明文 JSON，同时用于 `extractNodesFromLegacyDbus` 与 `collectSecretsFromKv`。
- `validateNodeConfigForTest` 识别协议专属字段：`server`/`port`、`hy2_server`/`hy2_port`（含端口跳跃范围如 `20000-50000`）、`naive_server`/`naive_port`、`anytls_server`/`anytls_port`、`tuic_json`、`v2ray_use_json`/`v2ray_json`、`xray_use_json`/`xray_json`，避免合法 HY2 / JSON / Full 协议节点被误判为 `config_invalid`。
- `SENSITIVE_KEY_RE` 与 `fss4-maintenance.js` 对齐，覆盖 `fss_node_\d+`、`ss_subprof_*`、`ss_online_links`、`ss_base64_links`、`ss_basic_*_json` 及密码/密钥/Token/UUID；`redactUrlForDisplay` 同步脱敏测速网址中的凭据与敏感查询参数。
- 隔离不变量：同落地+不同前置分桶；改名保留、替换/换定位符/换前置/换目标网址拒绝旧样本；单节点/批量 `webtest` 成功绝不标记 `service_probe`/`system` 健康；服务停用（`ss_basic_enable == "0"`）时仍可测试已保存节点，不启动代理服务也不提交 `#82` 草稿。

## 3. Fail-Closed 启动归属校验与故障分离（`a4ac5ff` / S109-01..03）

`verifyRunnerOwnership(proof, rawSource)` 采用 **Fail-Closed** 策略：

- 缺省/空 `proof` 或缺少任一必要证物（合法进程 PID `runnerPid`/`pid`、启动代次 `generation`/`launchGeneration`、已验证监听 `listenPort`/`listenTarget`/`portVerified`）一律返回 `RUNNER_OWNERSHIP_UNVERIFIED`（`runnerVerified: false`，`isNodeConnectivityFailure: false`）。
- 命中非权威来源（如 `source` 为 `webtest_bakcup.txt`、`log`、`history_log` 等，即使未设置 `fromBackupFile`）、`proof.canceled`、父壳退出、旧残留进程占端口、PID 归属不匹配、监听未就绪、配置/运行配置失败时，一律不记为节点连通失败。
- `0 ms` 为合法成功延迟（非负整数检查，绝不按 falsy 归为未测）；缺时间戳与未来时钟分别独立映射为 `no_timestamp` 与 `clock_skew`，不与 `expired` 混淆。
- 批内单个节点发生 `config_invalid` / `runtime_config_failed` / `process_not_ready` / `static_unsupported`（如 Lite 包 AnyTLS）时不中断批次，其余有效协议（SS / VMess / VLESS / Trojan / HY2）全部正常完成；重测成功仅清除对应精确 `(nodeUid, configGeneration)` 的运行异常。

## 4. 三点过期边界、真实时钟与 #83 准入闸门（S109-13..16）

- **时间戳格式化**：`isoFromMs(ms)` 对真实 Unix 纪元毫秒（`>= 1e12`）直接按 `new Date(ms)` 转换，仅对测试用小偏移时钟采用基准偏移。
- **有效期（TTL）**：
  - 手动单节点/批量测速固定 **900s**（即便已开启定时测速，交互式手动触发默认仍为 `triggerMode: "manual"`，定时任务需显式传入 `triggerMode: "scheduled"`）。
  - 定时测速开启（`ss_basic_lt_cru_opts == "1"`）时，定时样本 TTL 按生效周期（`15/20/30/60` 分钟 = `900/1200/1800/3600` 秒）；关闭定时（`"0"`）后立即回退为手动 TTL（`900s`），不再套用已隐藏的 cron 周期。
- **严格三点边界**：`age < ttl` 有效（`ttl - 1` 有效），`age >= ttl` 过期（`ttl`、`ttl + 1` 为 `STALE_SAMPLE`），缺失时间戳 `NO_TIME`，未来时钟 `FUTURE_SAMPLE`。
- **`getEligibleSamplesForFailover(nowSec)`**：仅按当前 7 维桶内的最新样本判定，绝不降级使用过期、未测、框架故障或已取消批次样本，并与真实 `fancyss/scripts/ss_fss4_health.sh`（`health.evaluate` 与 `hl_classify`）逐项对齐。

## 5. 批次生命周期、离页停轮询与 3.6.10 独立设置预览

- 单调代际 `batchGeneration`、`clearGeneration`、`targetGeneration`、`singleSeq` 丢弃停止、清缓存或换目标网址后的迟到响应；重复启动批量返回 `BATCH_ALREADY_RUNNING` 去重；停止/清缓存后单节点重测随时可用。
- `mountLatencyPage` 自动订阅控制器状态变更（轮询 tick 自动刷新 DOM，卸载自动退订）；`#fss4-latency-page-script` 对接真实 `Fss4Nav` 的离页/入页生命周期及 `visibilitychange`/`pagehide`，离页或隐藏立即将前台定时器清零，返回 `#speed` 无损恢复在途进度与单定时器轮询。
- 3.6.10 持久化设置包含 `ss_basic_latency_val` 与 5 项测速配置（`ss_basic_furl`、`ss_basic_curl`、`ss_basic_lt_cru_opts`、`ss_basic_lt_cru_time`、`ss_basic_lt_web_time`）：
  - `cru_opts` 在 `0`/`1` 间切换保留隐藏分支原值；
  - 点击保存或切换总开关先弹出差异预览面板（展示脱敏前后值、`latency.settings` 作用域、零服务重启与 `#82` 独立任务元数据），经显式确认后才提交保存，不改动 `#82` 业务草稿；
  - 国外/国内测速网址与 `#91` `#checks` 双向同步。

## 6. 验证状态

- **源码测试（Linux 容器 `localhost/fss4-test:ubuntu24`）**：覆盖 `tests/fss4_latency.js`（default / BusyBox / applets 三模式 + 真实 `ss_fss4_health.sh` 一致性 + 真实 `Fss4Drafts` 不变性 + ES5 静态语法检查）、`tests/fss4_page_latency.js`（真实 `Fss4Nav` 导航切换 + 真实 Schema 2 Base64 解码 + 差异预览确认/取消）、`tests/fss4_nav.js`、`tests/test_fss4_acceptance_baseline.py`、`tests/test_fss4_maintenance.py` 及前端与安全回归。
- **安装包打包核对（Linux 容器）**：通过 `build.sh gen_folder` 验证 HND / HND v8 的 Full / Lite 四包均含 `fss4-latency.js`、ASP 保持 UTF-8 BOM + LF 换行且静态控件数无漂移。
- **实机验收**：**未测**（本轮未在真实路由器硬件上安装运行，待后端 PR2 接入与实机阶段补齐完整机型固件、包摘要与恢复证据）。

# Fss4 维护任务中心、资源版本与恢复草稿（Issue #92 PR 1）

## 1. 范围与边界

本交付实现 Issue #92 PR 1 的维护任务中心、五类资源版本与摘要视图及恢复草稿组件，提供两个路由挂载点：

- 维护 → 记录与回退：`#main`（接入 #84 `Fss4Nav` 时挂载到 `#fss4-page-txn-records`）
- 维护 → 版本与规则：`#update`（接入 #84 `Fss4Nav` 时挂载到 `#fss4-page-versions-rules`）

本 PR 在当前 `next/4.0` 集成分支基线上与 #84 导航、#81 角色、#82 草稿与 #89 引用生命周期集成，不修改冻结的 `fss4-txn.js`、`fss4-change.js`、`fss4-nav.js`、`fss4-roles.js`、`fss4-drafts.js`、`fss4-reference.js` 及 `ss_fss4_txn.sh`、`ss_fss4_change.sh`、`ss_fss4_exec.sh`、`ss_fss4_backup.sh`、`ss_fss4_update.sh`，也不新增真实写 Shell 入口。

本 PR 只允许以下动作：

- 通过 `Fss4Txn.createTxnAdapter`（仅在显式提供已证明 `capabilities` 时放行，缺省 `{}` Fail-Closed 返回 `TRANSPORT_UNAVAILABLE`）执行 `change.query` 原号查单。
- 在本地内存生成只读任务意图预览、失败步骤重试预览和会话内恢复草稿（可选附带 #82 `createRecoveryComparisonDraft` / `buildComparisonDraft` 恢复比较草稿）。
- 产出交由 #104 的 `backup.restore` 交接描述（`scope: "backup.restore"`，`owner: "#104"`），不调用 `change.preview`/`change.confirm` 执行恢复，也不写业务存储。

明确不做：真实更新、保存计划落盘、定时任务 `cru/crontab` 修改、DBus/service/dummy_script 调用、下载、重启、`push_data`/`push_data_ws`、二进制回退、自动 `apply`、自动 `retry`。

## 2. 文件与运行时依赖

- `fancyss/res/fss4-maintenance.js`：UMD 模块（浏览器全局 `Fss4Maintenance`，Node `require('./fss4-maintenance.js')`）。浏览器端运行时依赖 `/res/fss4-txn.js`（全局 `Fss4Txn`），并可与全局 `Fss4Drafts`、`SHUNT_PRESET_MANIFEST` 协作。源码为 ES5 风格，兼容固件内置浏览器。
- `fancyss/webs/Module_shadowsocks.asp`：在 `/res/fss4-reference.js` 后引入 `/res/fss4-maintenance.js`（不重复引入 `/res/fss4-txn.js`），添加作用域化的 `.fss4-maint-mount` 响应式样式、非 `data-fss4-hash` 挂载点、`get_dbus_data()` 实时数据同步钩子 `fss4_maint_sync_from_dbus()` 与 `window.Fss4MaintenancePage` 引导接口。
- `build.sh`：保留 `next/4.0` 既有的 7 个只读 `ss_fss4_*.sh`、8 个 `fss4-*.js` 与 `fss4-nav.css` 白名单，仅追加 `fss4-maintenance.js`；所有模拟写执行器脚本仍排除在四包之外。
- `.github/workflows/build-release.yml`：在四包资产核对中加入 `shadowsocks/res/fss4-maintenance.js` 与 `/res/fss4-maintenance.js`，并在 `fss4-tests` 矩阵中新增单个 `maintenance` 分片（PR 并发作业 15 ≤ 20）。

## 3. 页面挂载、#84 导航集成与实时数据加载

内置挂载容器位于 `tablet_10` 之后、`fancyss_full` 裁剪区间之外，Lite 包裁剪后仍保留：

- `<div id="fss4-maintenance-root">`（初始 `display:none`）
- `<div id="fss4-maint-main" data-fss4-maint-route="main">`
- `<div id="fss4-maint-update" data-fss4-maint-route="update">`

容器绝不使用 `data-fss4-hash`（避免触发 `fss4-nav.js` 链接劫持）：

- 当 `is_fss4_nav_enabled()` 为真且 `#fss4-page-txn-records`/`#fss4-page-versions-rules` 存在时，`Fss4MaintenancePage` 将 `#fss4-maint-main` 挂载至 `#fss4-page-txn-records`、将 `#fss4-maint-update` 挂载至 `#fss4-page-versions-rules`，不注册竞争性 `hashchange` 隐藏 `tablet_0..10` 或 `#apply_button`。
- 当 `Fss4Nav` 不存在（独立回退模式）时，离开 `#main`/`#update` 自动隐藏 `#fss4-maintenance-root` 及其子挂载点，不向其他页面泄漏。
- 实机/真实 DBus 同步：`get_dbus_data()` 内在 `fss4_draft_sync_from_dbus()` 之后调用 `fss4_maint_sync_from_dbus()`。存在真实 `db_ss`/`db_fss` 时不以 `createSampleFixtures().kv` 覆盖实机数据（保留 Schema 1 与缺键默认状态），直接读取 `ss_basic_version_local`、`ss_basic_xray_version`、3.6.10 规则统计（`gfwlist_numbers`/`chnroute_numbers`/`chnroute_ips`/`chnlist_numbers`/`update_*`）与真实 `SHUNT_PRESET_MANIFEST`，并自动从 `db_ss` 和 `db_fss` 收集敏感凭据传入 `secrets`。
- 保留全部旧操作入口（`update_ss()`、`updatelist(1)`、`updatelist(2)`、`xray_binary_update`、`restore_ss_conf`）不受阻断。

## 4. 任务中心、Fail-Closed 传输与原号查单

`createMaintenanceCenter(opts)` 内部按以下边界调用 `Fss4Txn.createTxnAdapter`：

- **Fail-Closed 传输能力**：传入 `opts.send` 但未显式传入已证明 `opts.capabilities` 时，默认 `capabilities = {}`，所有请求严格 Fail-Closed 返回 `TRANSPORT_UNAVAILABLE`（与 #82 对齐）。
- **原号查单与关联性校验**：`queryTask(requestId)` / `queryOriginal(requestId)` 只调用 `adapter.query(requestId)`，并发同号查询合并为单次在途请求。响应 `method` 非 `change.query`、`kind` 非 `response`/`error` 或 `data.requestId !== rid` 时拒绝写入并返回 `INVALID_RESPONSE`，原回执、版本、原因与日志不受影响。
- **可信回执与查询故障分离**：已有可信回执时，查询超时/断线/错误只附加独立 `queryError` 提示与 `notice`，绝不覆盖回执状态或伪造 `stepLog`。
- **重启/切代与断线重连**：`reconnect()` 仅对已知任务号执行 `change.query`，绝不重新 `confirm` 或自动 `apply`/`retry`；`bootId`/`runEpoch` 变化后由事务桥返回 `unknown` + `reconcile`，任务中心展示人工对账入口且不重放执行。

### 脱敏与结构完整性

- `SENSITIVE_KEY_RE` 与 `fss4-drafts.js` 对齐并覆盖 Schema 2 节点与订阅键（`^fss_node_\d+$`、`^ss_subprof_`、`ss_online_links`、`ss_base64_links`、`ss_basic_.*_json`、`publickey`、`shortid`、`password`/`passwd`/`secret`/`token`/`cookie`/`auth`/`uuid`/`private`/`sub_url`/`subscribe`/`rss`/`link` 及凭据 `key`）。
- `collectSecretsFromKv` 同时解析 Schema 2 JSON / base64 JSON 节点与订阅配置中的内部敏感字段；恢复草稿 `changes` 对敏感字段整体输出 `[redacted]`。
- `sanitizeValue` **永不对对象属性键执行文本替换**，且对协议结构枚举值保护短 ASCII 凭据不破坏 ViewModel 结构；`redactText` 采用单遍最长优先正则并保护已有 `[redacted*]` 占位符，同时支持带空格的双引号/单引号密码值脱敏，源码不含任何测试专用标记正则。
- DOM 渲染全程 `textContent`（无 `.innerHTML`），动态挂载使用唯一前缀 ID 与 `data-fss4-maint-field` 属性避免多实例 ID 冲突。

### S107 与 S109-20 原号查单验证映射

任务中心覆盖 Issue #92 指定的 9 个 S107 索引（S107-01/05/06/07/08/13/14/15/16）、AC #10 重启后查单对账与 S109-20 故障切换（`health.handoff` → `shunt.apply`）切点回执，均通过真实 Shell 事务桥 `ss_fss4_txn.sh` 与真实 `Fss4Txn.createTxnAdapter` 查单验证，查单前后存储与事务目录字节零变化。

## 5. 五类资源版本/摘要、分流清单与批量结果语义

覆盖全部 5 类资源与摘要模型：插件（`plugin`）、Xray 核心（`xray`）、基础规则（`gfwlist`/`chnlist`/`chnroute`）、分流素材（`shunt` 与 `shunt:<id>`）以及恢复点（`buildRecoveryViewModel` 规范化 `digest`/`localDigest`/`loadedDigest`）。

- `refreshResources` 刷新本地内容摘要时完整保留既有元数据（`available`、`downloaded`、`source`、`changelog`、`compatibility`、`interruptRisk`、`fullOnly` 等），并为 `gfwlist`/`chnlist`（域名数）及 `chnroute`（网段数 + IP 数）计算 `countPrimary`/`countSecondary`。
- 支持加载真实 `SHUNT_PRESET_MANIFEST`（`loadShuntManifestResources`），全部随包素材标记 `bundled: true`、`updateChannel: 'bundled'`（随包更新，不提供独立更新按钮）。
- 资源摘要变化时触发可选 `#82` 草稿重校验回调（`onDraftRevalidate` / `draftManager`），同时保证无关路由草稿不被触碰；分流素材变化时触发可选 `#87` 重算通知（`onShuntAssetsChanged`），保留用户规则顺序。
- 批量结果区分两种契约（`applyBatchResourceUpdateOutcome` / `center.applyBatchResourceOutcome`）：
  - `batchMode: 'base_rules_atomic'`（基础规则整批提交失败）：任一项失败或提交失败时所有项目均保持原版本与原已加载版本（零推进）。
  - `batchMode: 'multi_task'`（独立多任务部分成功）：成功项按项推进，失败项保留原版本并生成仅针对失败项的重试预览（不重下已成功项）。

## 6. 互斥独立任务意图与 #126 冻结 Scope

任务意图映射到 #126 冻结 scope（保留 `kind`/`actionKind` 字段）：

- `save_plan` → `update.rulePlan`：校验原始 `params.selected` 每一项均在基础规则集合内（非法项返回 `INVALID_RESOURCE_SELECTION`）；Lite 隐藏 `fullOnlyFields` 未被显式编辑时保持原值，不生成 `{before:'1', after:'0'}` 覆写。
- `manual_rules` → `update.rules`：只处理所选基础规则，不补选未勾选项，不虚增分流素材或插件版本。
- `plugin_update` → `update.package` / `core_update` → `update.core`：使用数值 semver 比较（`compareSemver`，正确判定 `3.10.0 > 3.6.10`）与架构兼容性校验。
- `registration_repair` → `update.registrationRepair`：绑定原始 `originalRequestId`，不重新下载或覆盖文件。
- **执行前空间与存储回读守卫**：`buildTaskIntent` 与 `previewRecoveryDraft` 均在破坏性操作前检查 `storageReadable === false`（阻断并返回 `STORAGE_READ_ERROR`）与 `spaceOk === false` / `freeSpaceBytes < requiredSpaceBytes`（阻断并返回 `NO_SPACE`）。

## 7. 恢复草稿、规范化摘要与 #82/#104 交接

- `canonicalJson(obj)` 实现递归键排序紧凑 JSON（对齐 `doc/implementation/fss4-execution-adapters.md §3.3`），用于恢复点 `digest` 与 `configDigest` 计算，消除键顺序敏感。
- `previewRecoveryDraft` 展开真实对比：
  - Schema 方向展示为 `currentSchema → snapshotSchema`（与 `current → restore` 一致）；
  - 双栈对比覆盖 `ss_basic_proxy_ipv6`、`ss_basic_node_ipv4_only`、`ss_basic_ipv6_*`、`ss_basic_shunt_ipv6_*`、`ss_basic_chng_ipv6_*`；
  - 设备范围对比覆盖默认 ACL 模式/端口/匹配方式（`ss_acl_default_mode`/`ss_acl_default_port`/`ss_acl_match`）以及 `ss_acl_node_*`/`ss_acl_ip_*`/`ss_acl_mac_*` 实际值变化；
  - `extractPointRefs` 额外解析 `ss_basic_shunt_rules`（JSON/base64 JSON）中的 `target_node_id`/`ipv6_node_id`/`dialer_node_id`/`ipv6_dialer_node_id` 与 Schema 2 `fss_node_<id>` 中的 `_dialer_proxy`/`dialer_proxy` 引用；
  - 若存在 `draftManager` 或 `Fss4Drafts`，通过 `createRecoveryComparisonDraft` / `buildComparisonDraft` 附带脱敏的 `#82` 恢复比较草稿；
  - 确认后仍只写入会话内恢复草稿，交由 `#104` `backup.restore` 预览与独立确认，不覆写持久化配置。

## 8. 验证与环境边界

- 所有测试在 Linux 容器环境（`localhost/fss4-test:ubuntu24`，Node + Python + dash + BusyBox + jq + flock）执行，覆盖 default / BusyBox / BusyBox applets 三种模式与既有跨层回归（`fss4_nav.js`、`fss4_page_roles.js`、`fss4_page_drafts.js`、`fss4_page_reference.js`、`proxy_form_save.js`、`node_edit_save.js`、`test_ax86u_shell_compat.py`、`test_security_fixes.py`、`test_fss4_roles.py` 打包回归）。
- 在浅克隆或无历史 git blob 的 CI 环境中，AC #1 的 CHNRoute 5728 行同数异摘要校验自动从本地 `rules_ng/chnroute.txt` 构造确定性 5728 行对照样本；在完整 git 历史环境中直接核对 `v3.6.10` 与 `b37e84e` 原始 SHA-256。
- 实机验收（真实 HND/HND v8 路由器安装四包与操作恢复记录）在本轮未执行，保持标为未测。

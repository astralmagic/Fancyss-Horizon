# Fss4 双栈规则编辑器、前置链路预览与最后一条规则保护（Issue #88）

## 1. 范围与页面路由

本交付实现 Issue #88 的统一双栈规则编辑器、三态前置链路展开、`#108` 全局 IPv6 与规则路径统一判定、`#124` 最小运行变更清单以及四条路径共用的最后一条有效规则保护，承载两个页面挂载点：

- 分流与出口 → 规则与出口：`#rules`（接入 `#84` `Fss4Nav` 时将 `#fss4-ds-editor` 挂载至 `#fss4-page-shunt-rules`）
- 设备与网络 → IPv6：`#dual`（接入 `#84` `Fss4Nav` 时将 `#fss4-ds-ipv6` 挂载至 `#fss4-page-ipv6`）

同一双栈规则编辑器支持从方案总览（`overview`）、规则与出口列表（`rules`）、内置合集（`library`）、定制合集（`custom`）与节点用途（`nodes`）五个入口统一调起。本交付全部为内存草稿与只读预检（`writes: 0`），不调用旧版 `push_data`、`push_data_ws`、`dummy_script` 或立即持久化函数，不触碰已冻结的 Phase 0/1/Batch 2.1 脚本与旧版 3.6.10 函数。

## 2. 交付文件与架构

- `fancyss/res/fss4-dualstack.js`：纯 ES5 UMD 模块（严格 `var`/`function`，零 `let`/`const`/箭头函数/模板字符串/`Object.assign`；浏览器 `window.Fss4Dualstack`，Node `module.exports`）。全部 DOM 渲染使用 `createElement`/`textContent`/`setAttribute`/`addEventListener`，零 `.innerHTML`、零内联 `onclick`、零 `localStorage`/`sessionStorage`。对输入事件（备注、域名探测）采用局部定向更新，不重建活跃 `<input>`，保持焦点、光标与 IME 组合态；在 `<select>` 控件中对已失效/不兼容固定前置、失效节点、已删合集与内联 `custom_b64` 均保留显式标记 `<option>`（不静默折叠为 `inherit`），并渲染编辑器/全局 IPv6 预检阻断项。
- `fancyss/webs/Module_shadowsocks.asp`：保留 UTF-8 BOM 与 LF；在 `/res/fss4-shunt-rules.js` 之后、`/res/dns_servers.json.js` 之前加载 `/res/fss4-dualstack.js`；添加响应式 `.fss4-ds-*` CSS（`@media (max-width: 760px)`）；新增空挂载容器 `#fss4-dualstack-root`（含 `#fss4-ds-editor` `data-fss4-dual-route="editor"` 与 `#fss4-ds-ipv6` `data-fss4-dual-route="dual"`，零静态 `<input>`/`<select>`/`<textarea>`、零 `data-fss4-hash`，维持 `#93` 330/308 静态控件数基线）；在 `init()` 与 `get_dbus_data()` 中接入 `fss4_dualstack_sync_from_dbus()`；在 DBus 同步前绝不主动调用 `fss4_draft_get_session()`；支持真实 Schema 1（`fss_data_schema === '1'` 优先、`ssconf_basic__identity_*`、省略 `ssconf_basic_type_N` 的传统 SS 节点、`_dialer_proxy` 与 `ss_obfs`）与 Schema 2（Base64 UTF-8 JSON / 原始 JSON，省略 `type` 默认 `0`，空 Schema 2 绝不回读残留 Schema 1 节点）无副作用水合及全链路递归脱敏（含 `ss_basic_shunt_rules` / `ss_basic_shunt_custom_presets` Base64 解码脱敏回写）；包装 `history.pushState`/`replaceState` 并在 `unmount()` 中仅当仍指向自身包装函数时安全还原（避免破坏 `#87` 等外层叠栈包装）；所有跨页跳转均将参数序列化到 `targetHash` 后调用 `Fss4Nav.navigateHash(fullHash)`。
- **`#87` / `#88` 共宿主边界（`#rules`）**：当 `#87`（`#fss4-shunt-rules-main`）与 `#88`（`#fss4-ds-editor`）同宿主挂载在 `#fss4-page-shunt-rules` 下时，`#87` 负责分流规则主列表与合集浏览，`#88` 作为统一双栈规则编辑器与最后一条规则保护面板协同挂载（自动隐藏重复规则列表行，通过规则选择器及 `Fss4DualstackPage.openEditor(ruleOrPresetCtx, {sourceEntry})` 承接 `#home`/`#rules`/`#library`/`#custom`/`#nodes` 入口并在草稿干净时只读同步 `#87` 规则）；在独立视图或未挂载 `#87` 时保留内置规则摘要与删除/启停触发条。
- `build.sh`：将 `fss4-dualstack.js` 加入 `fss4-*.js` 打包白名单，随 HND / HND v8 Full/Lite 四包发布。
- `.github/workflows/build-release.yml`：四包验证追加 `shadowsocks/res/fss4-dualstack.js` 与 `/res/fss4-dualstack.js`；在 `fss4-tests` 矩阵新增单个分片 `phase2-batch2` 运行 `tests/fss4_dualstack.js`（default / BusyBox / BusyBox applets）与 `tests/fss4_page_dualstack.js`，PR 总并发作业数为 `1 (build) + 15 (fss4-tests) + 1 (ss-obfs-protocol) = 17 ≤ 20`。
- `tests/fss4_dualstack.js`、`tests/fss4_page_dualstack.js`、`tests/test_fss4_maintenance.py`：完整单测、真实 `ss_fss4_routes.sh` 对齐测试、ASP 真实脚本顺序与 `Fss4Nav` 集成测试及四包构建验证。

## 3. 核心设计契约

### 3.1 `#106` 决策 C：稳定身份、三态前置与跨列隔离

- **严格身份解析与兜底前置**：按 `uid` → 唯一 `identity` → 未失配的 `locator` 顺序解析，身份失配返回 `IDENTITY_MISMATCH`，多节点重复身份返回 `AMBIGUOUS`，绝不回退至 `nodes[0]` 或静默改绑同号节点（兜底与系统引用失配时向 `#108` 快照输出 `{uid: null, locator: null, mismatch: true}` 并由 `precheck()` 阻断）；同时完整支持 `follow` 兜底附加固定前置（`ss_basic_shunt_default_dialer_node`）并注册 `fronts['def|fallback|both']` 及运行对象，避免产生虚假 `FRONT_DANGLING`。
- **草稿会话协同（`Fss4Drafts`）**：当调用方显式传入 `draftSession` 时，`stageRuleToDraft()`、全局 IPv6 修改/撤销、兜底切换与全部放弃会精准同步或回退双栈相关延迟草稿字段，同时保证无关 `dns.plan` 草稿完全不受干扰。
- **三态前置独立建模**：
  - `inherit`（`""`）：继承落地节点自身 `_dialer_proxy` 及后续链式跳。
  - `none`（`"NONE"`）：显式禁用前置代理（直连出站），与空值继承严格分离。
  - `fixed`（指定兼容节点）：覆盖节点默认前置并继续展开该前置的后续跳。
- **两列完全隔离**：并列展示 IPv4（指定节点 / 直连 / 拒绝；仅指定节点显示三态前置）与 IPv6（继承 / 指定节点 / 拒绝；指定节点独立选三态前置；关闭 IPv6 时保留分支并提示未启用；拒绝时说明匹配域名过滤 AAAA 并保留 A 记录）。仅替换 Netflix IPv4 落地时，IPv4 前置、IPv6 分支、系统代理、未命中兜底与全局 IPv6 均保持原值；取消精确还原编辑前快照（`writes: 0`）。
- **落地变更即时复验**：更换落地节点立即重算身份、继承前置、协议分流/前置能力（复用 `Fss4Refs.capForType`，覆盖 Full 9 类 / Lite 6 类与 SS `tls` 混淆排除）、8 跳有效 vs 9 跳超限（`CHAIN_DEPTH`）、自环与间接环（`CHAIN_CYCLE`）及节点域名仅 IPv4 限制（`NO_NODE_A`），错误精确定位到对应地址族（`ipv4`/`ipv6`）与节点。

### 3.2 `#108` 决策 E：统一双栈路径判定与全局 IPv6

- 规则编辑器预览（`#rules`）与全局 IPv6 页面（`#dual`）强制消费同一 `#108` `Fss4Routes`（`routes.compile` / `routes.trace`）判定表；缺失 `Fss4Routes` 时安全失败（`DEPENDENCY_MISSING`、`evidence: 'unknown'`、`canApply: false`）。
- **ACL 感知的业务路径矩阵与预览/已加载对照**：`getServicePathMatrix()` 与 `previewEditor()` 自动挑选符合模式 7 的真实设备 ACL 例外探测（当 `ss_acl_default_mode=0` 且存在模式 7 例外时不会把所有服务误判为 `direct [acl]`；无模式 7 设备例外时明确标注 `aclDefaultBypassed` 提示）；仅当 `loadedEvidence` 通过与 `Fss4Routes.loadedOk` 一致的完整代次（`bootId`/`wanEpoch`/`runEpoch`/`loadedRevision`）及组件回读核验时，才并行编译 `view: 'loaded'` 基线并展示 `loaded` vs `draft` 对照，否则明确报告 `evidence: 'unknown'`，绝不伪造已加载证据。
- **全局 IPv6 条件显示**：`ss_basic_proxy_ipv6_node` 仅在 `outbound === 'node'` 显示；`ss_basic_proxy_ipv6_priority`（`override` 统一继承分支 / `fallback` 仅兜底）仅在模式 7 且 `outbound !== 'follow'` 显示。
- **经典优先级与 AB 同域向量**：
  - 系统与固定兜底 `HK 01`、Netflix IPv4 `SG 03 -> JP 02` / IPv6 `LA 04`、全局 IPv6 `TW 05`：`override` 下 AI、YouTube 与未命中改走 `TW 05`，Netflix 保持 `LA 04`，原直连/拒绝规则绝不静默转代理；切 `fallback` 后 AI、YouTube 延用各自路径，未命中走 `TW 05`。
  - AB 同域向量在 `china`/`smart` 两方案与真实 `ss_fss4_routes.sh` 下精确对齐：统一继承 `1/4`、仅兜底 `1/1`、BA 换序 `2/4`、后项拒绝 `1/reject`（A 保留、AAAA 过滤）；纯 IP 目标不反推域名（`dnsA/dnsAAAA = not_applicable`）。
  - `ss_basic_node_ipv4_only=1` 且目标节点域名仅存在 AAAA 时，预检直接阻断（`NO_NODE_A`），绝不将业务出口静默改为直连或一刀切丢弃其他业务 AAAA。
  - 关闭 `ss_basic_proxy_ipv6` 时保留全部规则 IPv6 分支与 `configuredTargets` 配额（单列 `runtimeTargets`），重新开启不丢分支。

### 3.3 `#124` 最小运行变更清单（热更新 vs 完整重启）

- 以运行基线与草稿目标的入站（`tproxy-in`、`tproxy-in-v6`）、出站（`proxy<loc>` / `proxy<loc>_d0` / `proxy<loc>_d<front>`）、共享前置跳（`front:<uid>`）、共享服务器旁路（`bypass:<uid>`）、显式兜底路由对象（`route:fss_default`）、带匹配摘要（`preset`/`custom_b64`/`domains`/`ips`/`keywords`/定制合集）的路由规则及 DNS AAAA 过滤规则为对象集合，严格划分 `added`、`updated`、`retained`、`removed` 四类：
  - 守恒校验：`runningCount === updated.length + retained.length + removed.length` 且 `targetCount === added.length + updated.length + retained.length`。
  - **共享前置与旁路防误删**：只要仍有其他分支消费该共享前置或服务器旁路，该对象保持在 `retained` 并更新消费者列表，绝不提前清理；移除对象标注 `cleanupAfterOldTagGone: true`。
  - **完整重启触发条件**（对齐 `ss_shunt_hot_reload.sh` L708-744 / L793-816）：`ss_basic_proxy_ipv6` 开关切换（即便 `global6=follow`）、`ss_basic_mode` 模式切换、`ss_basic_node_ipv4_only` 切换、独立 IPv6 入口 `tproxy-in-v6` 增删或处于活动态、单规则 IPv6 分支变化、前置/落地协议或混淆参数变化、热重载开关关闭、WAN6 恢复等待中，或 `loadedEvidence` 缺失/代次过期/缺少组件回读（`loadedVerified: false`、`evidence: 'unknown'`、`runtimeReuseProven: false`、`RUNTIME_REUSE_UNPROVEN`）时明确标为 `full_restart` 并列出原因。
  - **引用失效保护**：草稿引用悬空时在 `retained` 中保留已加载路径，但不伪造 `verified: true`（缺失或过期的 `loadedEvidence` 保持 `verified: false`、`evidence: 'unknown'`）。

### 3.4 四条路径统一的最后一条规则保护

删除最后一条规则、禁用最后一条启用规则（仅剩禁用行）、定制合集联删使有效数为 0、以及订阅/引用失效或编译有效数为 0 四条路径全部进入同一 `evaluateLastRuleProtection()` 保护逻辑：

- 兜底为 `DIRECT` 失去前提时，阻断为 `EMPTY_DIRECT_FALLBACK`，**原直连兜底保持不变（绝不静默转代理）**，未做决定前禁止确认或写入（`confirmDraft()` 阻断，`writes: 0`）。
- 强制要求用户三选一：
  1. 保留规则（恢复原规则与直连兜底）；
  2. 明确将未命中兜底切换为有效兼容代理节点（禁止自动选 `nodes[0]`）；
  3. 返回单节点模式（`1`/`2`/`3`/`5`，保留原兜底休眠值）。
- 非直连兜底移除最后一条有效规则同样触发 `LAST_ACTIVE_RULE_GUARD` 确认保护，未确认时不改默认出口。

### 3.5 3.6.10 13 项基线字段对照

| 区域 | 3.6.10 字段或操作 | 4.0 承载位置 |
| --- | --- | --- |
| 设备与网络 → IPv6 | `ss_basic_proxy_ipv6`、`ss_basic_proxy_ipv6_outbound`、`ss_basic_proxy_ipv6_node`、`ss_basic_proxy_ipv6_priority` | `#dual` (`#fss4-ds-ipv6`) |
| 分流与出口 → 规则与出口 | `shunt_rule_source`、`shunt_rule_action`、`shunt_rule_target`、`shunt_rule_dialer`、`shunt_rule_ipv6_mode`、`shunt_rule_ipv6_node`、`shunt_rule_ipv6_dialer`、`open_shunt_rule_editor`/`shunt_rule_save`、`delete_shunt_rule` | `#rules` (`#fss4-ds-editor`) |

## 4. 验证分层记录

- **源码单测与真实 Shell 对齐**：在 Linux 容器 `localhost/fss4-test:ubuntu24` 中运行 `tests/fss4_dualstack.js`（default / BusyBox / BusyBox applets 三种模式均对齐真实 `fancyss/scripts/ss_fss4_routes.sh`）与 `tests/fss4_page_dualstack.js`（按 ASP 精确 `<script>` 顺序加载全部 `/res/fss4-*.js` 并接入真实 `fss4-nav.js`），覆盖 ES5 静态校验、凭据递归脱敏、经典 Netflix/AI/YouTube 双栈优先级、AB 四组向量、8/9 跳与环路、`NO_NODE_A`、四条末条保护路径、`#124` 最小运行变更清单、Schema 1/2 水合与焦点/IME 连续性。
- **安装包与回归基线检查**：通过 `tests/fss4_nav.js`、`tests/test_fss4_roles.py`、`tests/test_fss4_acceptance_baseline.py`（核对 330/308 静态控件数）、`tests/test_fss4_maintenance.py` (`test_01`/`test_08` 四包打包与 17 ≤ 20 PR 作业数)、`tests/proxy_form_save.js`、`tests/node_edit_save.js` 及 `tests/test_security_fixes.py`。
- **实机验收**：`未测`（本轮未在真实 HND / HND v8 路由器执行实机装包、ChinaDNS-NG/SmartDNS 缓存 AAAA 实测与服务重启恢复验收）。

# Fancyss Horizon 4.0 分流热切、前置回收与防火墙保护联合提交（Issue #124）

适用阶段：Epic #80 阶段 3（P0）。前置依赖：#82、#88、#89、#100、#101、#106、#107、#108、#109。
消费方：#82（预览与原号查单）、#88（双栈分支编辑）、#83（故障切换自动交接）、#91（只读路径诊断）。

## 1. 交付文件与边界

| 文件 | 角色与边界 |
| --- | --- |
| `fancyss/res/fss4-shunt-exec.js` | 纯 ES5 UMD（`window.Fss4ShuntExec` / `module.exports`），随四包下发的只读执行计划、四清单差异、前置共享计数、两阶段回收核验、防火墙保护检查点、故障切换交接与回执展示引擎；零 DOM `innerHTML`、零浏览器存储、零 `dummy_script.sh`、零真实 DBus/xray/iptables/nft 调用（`writes: 0`）。 |
| `fancyss/res/fss4-dualstack.js` / `fancyss/res/fss4-drafts.js` | 严格增量只读懒联动（运行时解析 `root.Fss4ShuntExec`，缺失时安全无副作用返回 `null`，不改变既有 ASP 脚本加载顺序、零写入、零 `.innerHTML`），在 `#88` 与 `#82` 预览/回执视图模型中暴露四清单与结构化回执。 |
| `fancyss/scripts/ss_fss4_shunt.sh` | 既有 Phase 0 PR3 `shunt.apply` 模拟执行器（经 `ss_fss4_exec.sh` 统一注册与路由，仅操作 `FSS4_MOCK_STORE_FILE` / `FSS4_MOCK_SCOPE_STATE_FILE`），**不打包**进发布安装包，作为 Linux/BusyBox/BusyBox Applets 端到端一致性对照基线。 |
| `fancyss/webs/Module_shadowsocks.asp` | 严格增量加载 `<script language="JavaScript" type="text/javascript" src="/res/fss4-shunt-exec.js"></script>`（位于 `/res/fss4-imports.js` 之后、`/res/dns_servers.json.js` 之前），保持 UTF-8 BOM + LF，不改任何 3.6.10 既有脚本或函数。 |
| `build.sh` / `.github/workflows/build-release.yml` | 四包（`hnd`/`hnd_v8` × `full`/`lite`）白名单仅新增 `fss4-shunt-exec.js`，继续排除全部 8 个模拟写脚本；CI `fss4-tests` 新增 `phase3-batch1` 分片（总分片 15，PR 总并发作业 `17 <= 20`），覆盖默认 `sh`、BusyBox `ash` 与 BusyBox applets 三模式。 |
| `tests/fss4_shunt_exec.js` | 单元测试、#106/#108/#88/#82/#107/#109 联动测试、全部 11 条阶段 0 用例、脱敏边界与门禁回归、ASP 加载顺序及真实 `ss_fss4_shunt.sh` 三模式一致性校验。 |

## 2. 只读执行计划与四清单差异（`buildShuntExecPlan`）

输入为已加载版与候选版配置、系统与 IPv4/IPv6 双栈分支身份（#106 稳定 UID/身份，绝不以裸节点号代替身份）、`_dialer_proxy` 前置拓扑、#108 同版本有序决策表与入站能力，输出四张显式清单与 `reloadMode`（`no_op` | `hot_reload` | `protected_rebuild` | `full_restart`）及 `reloadScope`（`noop` | `hot` | `acl_reload` | `nat_reload` | `protected_rebuild` | `full_restart`）：

1. **`added`**：按前置先于落地的拓扑序排列的新出站、新/变更辅助进程、新节点服务器直连例外（IPv4 `e4_*` / IPv6 `e6_*`，仅存 SHA-256 哈希标识，不含明文地址或凭据）与变更路由槽位。
2. **`reused`**：保持复用的实时出站（附真实引用计数 `refs` 与 `shared` 标志）、未变更且运行中的辅助进程与直连例外。若辅助进程对应节点的混淆/连接参数发生变更，**绝不**继续留在 `reused`，而是重建并把旧辅助进程放入 `toReclaim`。
3. **`toReclaim`**：仅收录剩余引用为 0 的旧出站（落地先于父级前置逆序排列）、旧辅助进程、旧例外与旧路由，且每项显式标记 `requiresLiveAbsenceProof: true` 与 `diskCleanupBlockedUntilVerified: true`。
4. **`protectedRestartReasons`**：显式枚举降级/受保护重建原因，绝不静默降级：
   - `NO_LIVE_QUERY_CAPABILITY`（无实时出站列表查询能力）
   - `LISTENER_CHANGED` / `LISTENER_CAP_MISSING`（规则增删引起监听端口、协议或独立 `tproxy-in-v6` 变化）
   - `IPV6_SERVER_BYPASS_FAILED` / `NO_NODE_A`（仅 IPv6 服务器直连例外校验失败，或开启 `nodeV4Only` 且节点无 A 记录）
   - `OBFS_TRANSPORT_CHANGED` / `HELPER_HOT_UNSUPPORTED`（混淆/传输参数变更或外部辅助进程热启能力默认保守关闭，未显式声明热能力时强制受保护重建）
   - `NODE_IPV4_ONLY_CHANGE`（完整重启）
   - `FINGERPRINT_RUNTIME_DRIFT` / `PROCESS_PORT_DRIFT` / `WAN_EPOCH_CHANGED` / `BOOT_EPOCH_CHANGED` / `PROCESS_NOT_RUNNING`
   - `HOT_RELOAD_UNSUPPORTED` / `API_ADD_UNSUPPORTED` / `API_REMOVE_UNSUPPORTED` / `IPV6_CAPABILITY_MISSING` / `COLD_START_REQUESTED` / `FAILOVER_GUARDED_SWITCH`

### 核心不变式与作用域门禁

- **零无谓重建**：纯查看、改节点别名/备注、保留稳定 UID 的节点重排号、互不相交规则的无效顺序调整，均输出 `hasRuntimeChanges: false` 与 `reloadMode: "no_op"`。
- **双栈共享前置与 IPv6 优先级**：
  - 出站引用数按 `活跃路由引用 + 子出站 dialerTag 引用 + 外部 extraRefs` 精确计算。双栈共用前置 `u41` 且仅将 Netflix IPv4 落地由 `u2` 切到 `u3` 时：共享前置 `u41`（`refs >= 2`）及其辅助进程、IPv6 分支（`u41 -> u8`）、同号固定角色（`NONE -> u2`）、`direct`、`reject`、其他服务及仍被引用的 `u2` 直连例外全部留在 `reused`/`untouched`，仅回收旧 Netflix IPv4 落地出站（`u41 -> u2`）。
  - IPv6 分支严格优先解析 `ipv6_node_id`/`ipv6_node_identity`（仅 `ipv6_mode === "inherit"` 且非 `override` 时才继承 IPv4 `target_node_id`，不把隐藏列误带入 IPv6）；KV 回退路径下 `ss_basic_proxy_ipv6="0"` 或 `caps.entry6=false` 严格停用 IPv6 入口（`entry6Enabled: false`、`v6EntryState: "not_entered"`、`routes6: []`）。
- **故障切换 6 键隔离与授权门禁**：非 `failover` 作用域若尝试修改任一故障切换专有键（`fss_node_current`、`fss_node_failover_backup`、`fss_node_current_identity`、`fss_node_failover_identity`、`ssconf_basic_node`、`ss_failover_s4_3`）或 `ss_basic_dns_plan`，直接返回 `SCOPE_DENIED`。`runner === "failover"` 在计划与执行两个入口均强制校验合法 `grantId` 与完整候选链证明（`candidateChainVerified === true` + `verifiedPathDigest`），缺一即阻断，绝不返回 `loaded`。
- **ACL 严格校验**：尊重 `Fss4Acl` 的 `HOST_REQUIRED`（如 `ip_mac` 含 CIDR）与 `ACL_INVALID`（含 `missing_ip_mac`）；无 `Fss4Acl` 时的回退校验器同步拒绝非法行模式 `'6'` 与 `ip_mac` CIDR。

## 3. 执行顺序、两阶段回收门禁、防火墙保护与逆序回滚（`evaluateExecLifecycle`）

### 3.1 严格执行顺序与两阶段回收

1. 校验恢复点、故障切换授权与前置约束（`pre_write` 零写失败返回 `failed`，不消费计划、不激活保护）。
2. 先准备辅助进程与新前置/新出站（前置优先）。
3. 准备并核验每一跳绑定、端口及节点服务器 IPv4/IPv6 直连例外（仅 IPv6 服务器校验失败在切路由前中止并清空本次新增例外，`addedBypassRemaining === 0`）。
4. 受保护路径/批处理/完整重启/故障切换激活 Fail-Closed 防火墙保护链：IPv4 为 `FSS_FC_GUARD`，启用 IPv6 时同步记录 `FSS_FC_GUARD6`。
5. 按表提交防火墙表（`nat4`/`mangle4`/`acl4`/`nat6`/`mangle6`/`acl6`），逐表记录 `intent`、`done`、`readback` 与 `compensation`。
6. 切换路由并核验实时路由、辅助进程与监听端口。
7. **两阶段回收门禁**：
   - 阶段 8A：先对**全部**待回收旧出站、旧辅助进程与旧直连例外完成实时消失/无引用核验；只要任一对象（含非首个出站 `staleTag`、旧辅助进程 `stale_helper` 或旧例外 `stale_exception`）仍存在或无法查询（`no_query`），**零删除任何旧文件**（`cleanedDisk: []`、`oldFilesPreserved: true`），记录到 `unreclaimedObjects` 并触发逆序回滚，确保 `addedBypassRemaining === 0`。
   - 阶段 8B：仅当全部实时移除获证实后，才清理磁盘配置、辅助进程状态与旁路（填充 `cleanedDisk` / `cleanedHelpers` / `cleanedExceptions` 并准确清零 `oldFilesPreserved: false`）。
8. 仅当全部组件与回读验证通过后，释放 `FSS_FC_GUARD`/`FSS_FC_GUARD6` 并推进 `loadedRevision`。

### 3.2 故障注入与逆序补偿

- 注入点覆盖：`table2`、`family2`（IPv4 提交后 IPv6 失败）、`listen_verify_fail`、`stale_label`、`stale_helper`、`stale_exception`、`helper_exit`、`load_fail`、`verify_fail`。
- 任一阶段失败时**仅撤销本次新增资源**，按提交逆序恢复已提交表与组件并回读：
  - 全部逆序恢复并回读证实 → 返回 `old_running`（`loadedRevision` 保持旧运行版，`guardState: "restored"`，`releaseGuard: true`，`addedBypassRemaining === 0`）。
  - 回滚失败或无法证明恢复（`undo: false`、`readback: false`、`undoTable1: "unknown"`、`no_query`）→ 保持 `guardState: "protected"`（底层 #107 回执 `state: "protected"`、`guardState: "active"` 或写保护失败时 `"unknown"`，`loadedRevision: null`），`releaseGuard: false`，维持 `FSS_FC_GUARD`/`FSS_FC_GUARD6` 并输出显式 `manualRepair` 修复指引，**绝不将部分成功报告为整体通过**。

### 3.3 #67 优化默认关闭、脱敏与指纹失效

- `ss_basic_fw_batch_restore` 及四项 `ss_basic_fp_reuse_*`（`dnsmasq`/`chnroute`/`xray`/`airport_dns`）在 3.6.10 缺省时严格保持 `"0"`（关闭），绝不改写或翻转默认值（`defaultsPreserved: true`、`defaultsMutated: false`）。
- 指纹与 KV 摘要均先经结构化投影脱敏（敏感键逐项独立哈希），**绝不**将原始 KV/凭据直接序列化进 `canonicalJson`/SHA-256。指纹命中但进程存活、PID、监听端口、WAN epoch 或 `bootId` 任一漂移，或 `sameCount && digestChanged`（S108-20）时，立即判为失效（`hit: false`、`invalidated: true`）并强制重新验证/重建。
- 全量脱敏覆盖：`ss_subprof_ids` 保持可见而其余 `ss_subprof_*`、`psk`/`preSharedKey`/`naive_user`/`rss_protocol_param`/`url`/`rawUrl`/`subscription`、裸 UUID、任意原始 HTTP(S) URL、`naive+quic://` 等代理 URI、裸 `Basic`/`Bearer`/`Token` 凭据以及全部 URI userinfo（含用户名与单令牌）一律脱敏；`forWire: true` 同样对 `changes`/`epoch` 全量脱敏，仅允许保留经校验的非敏感 `grantId` 标识。
- 同输入下冷启（`cold`）、热切（`hot`）与故障切换（`failover`）经 `compareNormalizedOutputs` 验证规范化输出完全一致（`orderedDiff: 0`、`dnsDiff: 0`、`aclDiff: 0`）。

## 4. 页面联动与共享回执契约（#82 / #88 / #83 / #91）

- **#88 双栈工作台（`fss4-dualstack.js`）**：`buildRuntimeChangePlan`、`getViewModel` 与纯 DOM `renderRuntimePlanBox` 懒联动 `Fss4ShuntExec`，暴露 `shuntExecPlan` / `shuntExecPreview` 四清单与只读 `presentExecReceipt` 回执展示（`writes: 0`）。
- **#82 变更草稿与查单（`fss4-drafts.js`）**：`buildConfirmViewModel`、`enrichReceiptView` 及只读方法 `setShuntExecContext` / `getShuntExecPreview` / `presentShuntExecReceipt` 懒联动 `Fss4ShuntExec`，暴露四清单预览与含 `taskId`/`targetRevision`/`loadedRevision`/`tables`/`frontIdentities`/`unreclaimedObjects`/`guardState` 的结构化回执（`writes: 0`）。
- **加固的 `loadedVerified` 与 `releaseGuard` 门禁（`normalizeReceipt`）**：
  - 凡 `rollback === "failed"`、任一表 `done !== true` 或 `readback !== true`、`guardStateOverride === "protected"`、`unreclaimedObjects` 非空、或缺少已核验回读证明时，`loadedVerified` 一律为 `false`（绝不伪造已加载）。
  - 绝不无条件信任调用方 `ctx.releaseGuard`：凡保护链为 `active`/`protected`/`unknown`、回滚失败，或非 `old_running` 且 `loadedVerified === false`（以及 `old_running` 缺少回滚回读证明）时，`releaseGuard` 一律为 `false`。
- **#83 故障切换交接（`buildFailoverHandoff`）** 与 **#91 只读诊断（`buildDiagnosticProjection`）**：已就绪供阶段 3 后续批次接入。

## 5. 阶段 0 索引的 11 条用例覆盖

| 用例 | 覆盖内容 | 验证位置 |
| --- | --- | --- |
| `S106-07` | 系统从 2 切 8：follow 跟随至 8，fixed 2 与独立 IPv6 41 不变 | `tests/fss4_shunt_exec.js` §6 |
| `S106-08` | 前置三态 `""` / `"NONE"` / `8` 分别生成独立路径 `[41->2, 2, 8->2]`，不折叠 | `tests/fss4_shunt_exec.js` §6 |
| `S106-19` | 前置链 8 跳通过、9 跳 `CHAIN_DEPTH`、环 `[2,8,2]` 报 `CHAIN_CYCLE` | `tests/fss4_shunt_exec.js` §6 |
| `S107-05` | 表提交一半（`table2`）且表 1 恢复证实 → `old_running`、`loaded: 12`、`guard: restored` | `tests/fss4_shunt_exec.js` §6 & §7b（真实 shell） |
| `S107-06` | 表提交一半（`table2`）且 `undoTable1: "unknown"` → `protected`、`releaseGuard: false` | `tests/fss4_shunt_exec.js` §6 & §7b（真实 shell） |
| `S108-04` | 重叠 ACL（`TV:0` 先于 `subnet:7`）经 `buildShuntExecPlan` 验证 + `missing_ip_mac` / `HOST_REQUIRED` / 坏行与回退模式 `'6'` 阻断 | `tests/fss4_shunt_exec.js` §6 |
| `S108-11` | `A4` 为 `direct`/`reject`、`A6` 为 `inherit` 时即使 `policy: override` 仍保留原动作（`usedGlobal: false`） | `tests/fss4_shunt_exec.js` §6 |
| `S108-12` | `entry6: false` 不进入 IPv6（`not_entered`）；`entry6: true` 目标失效阻断，零 fallthrough | `tests/fss4_shunt_exec.js` §6 |
| `S108-20` | `sameCount && digestChanged` 使指纹失效；`china`/`smart` 下冷启与热切规范化输出零差异 | `tests/fss4_shunt_exec.js` §6 & §7d（真实 shell） |
| `S109-18` | 调用真实 `Fss4Health.selectCandidate` + `computePostSwitch` 覆盖备用/顺序/延迟三种切换，仅变更系统与显式 follow，fixed 2 不变 | `tests/fss4_shunt_exec.js` §6 |
| `S109-20` | 切换过程 `load`/`persist`/`undo` 故障注入与真实 `ss_fss4_shunt.sh` 回滚（零 `partialSwap`），及 `disconnect -> query` 原任务号重连不重放 | `tests/fss4_shunt_exec.js` §6 & §7e（真实 shell） |

## 6. 分层验证矩阵与实机边界（诚实记录）

本轮交付边界：**已验证**只读客户端计划/回执引擎（`writes: 0`）、`#82`/`#88` 只读页面联动及 Linux 容器内模拟执行器三模式一致性；**未执行**真实路由器 `xray`/`xapi-tool`/`iptables`/`ip6tables`/`nft` 执行与低配路由器中断时间实测（留待阶段 4 实机验收）。

| 层级 | 状态 | 证据 / 说明 |
| --- | --- | --- |
| 源码测试（Linux Podman `ubuntu24`：Node + Python + `sh`/`dash`/BusyBox `ash`/BusyBox applets） | 已测通过 | `node tests/fss4_shunt_exec.js`（默认 / BusyBox / BusyBox applets）、`tests/test_fss4_shunt.py`、`tests/test_protected_batch_firewall.py`、`tests/test_component_fingerprint_reuse.py`、`tests/fss4_dualstack.js`、`tests/fss4_page_dualstack.js`、`tests/fss4_drafts.js`、`tests/fss4_nav.js`、`tests/fss4_page_imports.js`、`tests/test_fss4_roles.py`、`tests/test_fss4_acceptance_baseline.py`、`tests/test_fss4_maintenance.py`、`tests/test_security_fixes.py` |
| 四包打包检查（HND / HND v8 × Full / Lite） | 已测通过 | `tests/test_fss4_maintenance.py test_01 test_08` 核验 `fss4-shunt-exec.js` 逐字节入包、ASP BOM/加载顺序、8 个模拟写脚本排除、CI `15` 分片 / `17 <= 20` 作业 |
| 路由器运行态已加载验证（真实 `xray`/`xapi-tool`/`iptables`/`ip6tables`/`nft` 执行） | **未测** | 本轮仅交付只读客户端引擎（`writes: 0`）与模拟存储/模拟执行器一致性验证，未触发真实路由器写入或服务重载；留待阶段 4 验收 |
| 实机验收（含低配路由器中断时间实测；`interruption.simulated: true, hardwareMeasured: false`） | **未测** | 需在目标 HND / HND v8 路由器固件上按四包、双存储格式与故障注入清单实测并记录提交、包摘要与恢复证据 |

# #89 节点删除、订阅变更与恢复引用预检（dry-run 与页面门禁）

本模块提供 `reference.precheck` 预检服务、`reference.viewsPack` 只读视图构建与 `reference.guard` 后台只读守卫，以及页面影响预览门禁。

## PR1 / PR2 阶段范围声明（严格 dry-run）

- **PR1（核心预检引擎、纯 JS 奇偶模型与后台只读守卫）**与 **PR2（页面门禁集成与增量写回退验证夹具）** 严格处于只读 dry-run 阶段：
  - 预检路径不调用 `dbus`（包括只读 `dbus list`）、`service`、cron、`dummy_script.sh`、`node-tool`、`sub-tool` 或外部探针。
  - 不写业务键、不发布运行缓存、不发布路由表（子进程内主动 `unset FSS4_ROUTES_TABLE_DIR` 等外部句柄，只写私有 `mktemp` 目录并在退出时清理；阶段文件输出经 `fss4_write_test_model` 执行 `TMPDIR` 限域与防符号链接/防覆写校验）。
  - 真实节点删除、档案解绑落盘、订阅同步落盘、清空配置与恢复写入均未开放（未注册 `ss_fss4_exec.sh` 写 scope）。`confirmPreview` 只生成 `pendingDiff`（待执行差异预览），返回 `persisted=false, executed=false, realWriteOpen=false, businessWrites=0`。
  - 所有输出和页面门禁均为 `mode="read_only_precheck"` / `readOnlyPrecheck=true`；缺生产通道时页面显示“只读预检（生产预检通道未连接）”，不伪装已执行。
- **真实 CGI 通道未接通前的页面门禁接入策略（Opt-in）**：
  - 在生产 CGI/WS 通道（`reference.precheck` / `reference.viewsPack` / `reference.guard`）尚未接入前，`Module_shadowsocks.asp` 的旧入口拦截门禁应采用**显式 opt-in 开关**（避免在缺少生产通道的实机固件上阻断未接入的旧按钮，同时允许测试环境与联调环境通过显式开启开关验证门禁流与 Fail-Closed 行为）。
  - 当门禁已开启且生产通道缺失时，严格 Fail-Closed 返回 `PRECHECK_TRANSPORT_UNAVAILABLE` 并仅作只读展示，不放行静默写入。
- **打包依赖清单（Full/Lite 包必需脚本与前端模块）**：
  - 后端脚本除本模块 `fancyss/scripts/ss_fss4_ref_lifecycle.sh` 与基础快照/引用脚本（`ss_fss4_common.sh`、`ss_fss4_snapshot.sh`、`ss_fss4_refs.sh`）外，还依赖 **`fancyss/scripts/ss_fss4_routes.sh`** 与 **`fancyss/scripts/ss_fss4_acl.sh`** 一起随包发布，否则 `routes.compile` 重编译门禁（`S108-19`）在实机不可用。
  - 前端资源除 `fancyss/res/fss4-reference.js` 外，浏览器本地纯模型模式需要 **`fancyss/res/fss4-refs.js`** 与 **`fancyss/res/fss4-routes.js`** 随包发布并按需加载（独立加载 `fss4-reference.js` 时不强依赖预载，未提供两者时回退到 `FSS4_REFERENCE_TRANSPORT` 或 Fail-Closed）。

## 1. 文件与复用关系

- `fancyss/scripts/ss_fss4_ref_lifecycle.sh`：预检/视图/守卫脚本（可 source，也可 CLI）；所有错误路径统一输出 `fss4_ref_lc_fault_envelope` JSON 信封，不静默空输出退出。
  - CLI `reference.precheck`（默认，别名 `refs.lifecycle`）：输入 `{v:1, method:"reference.precheck", kind:"request", data}`，`data` 为 20 个固定字段（同 `Fss4Reference.makePrecheckData`）。
  - CLI `reference.viewsPack`：输入与 `reference.precheck` 相同 20 键 `data`（envelope `method` 为 `reference.viewsPack`），返回 `{method:"reference.viewsPack", kind:"response", data: viewsPack}`，其中含纯快照视图（`savedView`/`loadedView`/`candViewBase`、脱敏 `metaUidMap` 等），供前端本地叠加 draft。
  - CLI `reference.guard`（别名 `reference.backgroundGuard`）：输入可以是 `reference.precheck` 请求 envelope、`reference.precheck` 响应 envelope 或预检 `data`，输出统一只读守卫结果。source 后也可直接调用 `fss4_ref_lc_background_guard`（stdin 同前），供后台定时/订阅/清空路径复用同一守卫。
- `fancyss/res/fss4-reference.js`：与 Shell jq 结果深度一致的纯 JS 模型与页面门禁会话 `createReferenceGate`，并导出 `evaluateBackgroundGuard`（与 Shell `reference.guard` 同构）。UMD 独立加载不要求浏览器预载 `Fss4Refs`，且不使用已废弃的 `escape()`，同时正确区分 SHA-256 `storageDigest` 与 32 位 `hash32` 避免误报 `liveMismatch`。
- 引用图与链路计算完全复用 `ss_fss4_refs.sh` / `fss4-refs.js` 的 `refs.plan`（`make_graph`、`expand_ref_chain`、`compute_refs_plan`、`list_repair_candidates`、`effective_rules`、`node_cap`、`walkNodeFronts`、`frontCapAt`、`parseDialer`、`refreshIdentMatch` 等），不另造引用模型。`fss4-refs.js` 仅做纯增量内部辅助导出，既有 `refs.plan` 语义未改。
- 快照视图由 `ss_fss4_snapshot.sh` 的纯 PR1 jq 阶段（`PHASE_A` / `CANON` / `META` / `PHASE_B`）与 `sha256sum` 从请求自带 `savedKv`/`loadedKv`/`draftKv` 计算。
- 末条有效规则与兜底重编译检查复用 `routes.compile` 纯模型 `compute_routes_compile`，只在内存运行（`tablePublished=false, applied=false, writes=0`）。

## 2. `metadata` 与 `loaded` 证据严格性（不合成、不补写、不回退）

- **严禁合成伪造 `metadata`（`#106 §2`）**：
  - 当 `metadataPresent === false` 或 `metadata === null` 时，不再从 `savedKv` 合成 `uidMap`，原样作为缺失 metadata 交由 `refs.plan` 产出 `METADATA_MISSING`。
  - 当 `metadata` 存在但缺少 `revision` 或 `storageDigest` 时，不再用 `epoch.savedRevision` 或规范摘要静默回填，原样保留以触发 `METADATA_REVISION_MISSING` / `METADATA_STORAGE_DIGEST_MISSING`。
  - 仅在 `saved` 视图的真实 `metadata` 通过完整性与 `revision`/`storageDigest` 校验时，才把真实 `uidMap` 投影到 `cand`/`loaded` 快照。
  - `METADATA_MISSING`、`METADATA_INVALID`、`METADATA_REVISION_MISSING`、`METADATA_STORAGE_DIGEST_MISSING` 全部归入硬阻断码，阻止 `canConfirm=true` 与 `backgroundAllowed=true`（对 `profile.remove`/`profile.purge`/后台清理同样生效）。
- **严禁合成 `loadedEvidence`**：
  - 预检服务从不合成 `loadedEvidence`，也不默认把 `savedKv` 当作 `loadedKv`。JS `makePrecheckData` 的 `loadedKv` 默认 `null`，`loadedEvidence` 默认 `null`、`metadataPresent` 默认 `metadata !== null`；Shell 原样透传调用方给出的 `loadedEvidence`。
  - 判定完全交给 `refs.plan` 的 `norm_loaded`：要求 `loadedKv` 提供独立 loaded 快照，且 `loadedEvidence` 为完整对象、`verified === true`、含 `loadedRevision/runEpoch/bootId/wanEpoch/kvDigest`，并与 `epoch` 及 loaded kv 规范摘要一致。任何缺失、`null`、字段不全、`verified=false`、版本/runEpoch/bootId/wanEpoch/kvDigest 不匹配，或只有 `loadedEvidence` 没有 `loadedKv`，均返回 `loadedKnown=false`、`loadedUnknown=true`（`gate.state="loaded_unknown"`）并阻断确认与后台清理。

## 3. `routes.compile` 双向集成（`S108-19`）

- 当 `routeSnapshot` 为 `null` 时，不再用极简 `{id, enabled}` 覆盖 `mergedKv.ss_basic_shunt_rules`，而是完整保留解析出的规则对象（含 `domains`、`preset`、`ips`、`custom_b64`、目标与前置字段）并与草稿开关/目标覆盖合并，确保 `routes.compile` 准确识别 `empty_set` 规则与真实匹配集。
- **双向门禁语义**：
  - 阻断方向：只要 `routes.compile` 返回 `tableId == null`（例如默认兜底为 `DIRECT` 且剩余仅 `empty_set` 规则触发 `EMPTY_DIRECT_FALLBACK`，或其他 `routes.compile` 阻断错码），无论 `recompilation.required` 标志是否为真，都强制阻断确认（`routesGateOk = false`）并透出对应错码。
  - 放行方向：当用户通过草稿把兜底从 `DIRECT` 修复为有效代理节点（`add_valid_or_change_default`）或补充有效规则，使 `routes.compile` 成功产出有效 `tableId != null` 时，不再因历史 `RECOMPILATION_REQUIRED` 标记永久锁死，对应明细与门禁自动转绿解除 `S108-19` 阻断。

## 4. 三视图、前置替换、四类修复动作与间接落地

- `refs.plan` 的 `saved` / `loaded` / `draft` 三视图同时保留；`subjects` 支持 `"loc:<编号>"`，编号只用于定位，进入 `refs.plan` 前即映射为稳定 `uid`。
- `summary` 给出 `added/updated/kept/removed/invalid/pendingRepair`（另附 `unboundLocal`、`quarantined`、`byView`、`bySource`），`causes`/`byCause` 给出五类原因：主动删除、停用、远端消失、解析失败、身份冲突。
  - `subscription.refresh` 中将 `sim.refreshResult.nodes` 新增节点并入候选与 `nodeChanges.added`，准确统计 `summary.added`；更新检测除 `type`/`ss_obfs` 外同步覆盖 `server`、`port`、`name`、`method`、`password`、协议字段与 `_dialer_proxy` 等连接参数（仅记脱敏差异，不泄露明文凭据），准确统计 `summary.updated`。
  - `byCause.resolveFailed`（解析失败）除统计坏引用/悬空/环路槽位外，还纳入 `SUBSCRIPTION_SYNC_FAILED`、`CORRUPT_BASE64`、`CORRUPT_JSON`、`CORRUPT_RULES`、`CORRUPT_RULE_ENTRY`。
- `details` 区分系统、兜底、双栈分支、节点级前置、分支级前置、间接依赖、**未绑定库节点的间接落地（`role="indirect_landing"` / `kind="indirectLanding"`）**、备用、全局 IPv6 与 WebRTC，逐项给出 `source`、`oldPath`、`proposedPath`、`risk`、四类动作、候选列表与 `repairLocation`，并列出受影响 `affectedUids`/`affectedIdentities`（`consumerSummary` 同步统计 `indirectLandings`）。
- **按跳替换前置、`follow`/`inherit` 保持与行级 `retain`**：
  - `lc_eval_slot_candidate` / `evalSlotCandidate` 明确区分被删除的是哪一跳：
    - 仅**分支级前置**（`front == "fixed"` 且 `frontUid` 在删除集）受影响而落地存活时，仅替换 `frontUid`/`frontLocator`，保留落地 `uid` 不动；
    - 仅**节点级前置**（`_dialer_proxy` 在链路 `.seq[1:]`）受影响时，产出 `nodeDialerChanges` 节点前置补丁（修改节点 `_dialer_proxy`），不覆盖落地节点的 `uid`；
    - 未绑定库节点的间接落地节点通过 `indirectLanding` 项给出替换前置候选并同样记录到 `pendingDiff.nodeDialerChanges`。
  - 批量 `candidateId` 只作用于未被行级 `repairs` 显式接管的槽位，且**绝不把 `binding == "follow"` 或 `"inherit"` 改写为 `"fixed"`**。
  - 行级显式 `repairs` 中的 `action == "retain"` 真正覆盖批量 `candidateId`（恢复该槽位批量前原值，且不再把批量 `candidateId` 透传给 `refs.plan` 造成二次覆盖）。
  - `candidatesBySlot` 基于修复前视图与原受影响槽位求值，已修复槽位继续保留合法替代候选（含已恢复/已转本地节点）供二次调整。
  - `candidateId` 非空或显式 `replace` 存在但最终 `refBindings` 与 `nodeDialerChanges` 均为空时返回 `CANDIDATE_NO_EFFECT` 并阻断确认。`loaded` 活动引用仍占用待删对象时始终阻断（`loaded` 影响不做替换豁免）。
- **四类动作语义**：
  - `retain`：保留旧引用（含显式覆盖批量替换），若仍指向被删对象则继续阻断（无安全替代不硬换）。
  - `replace`：按受影响跳（落地、分支级前置或节点级前置）替换为经校验的安全候选 uid/locator。
  - `local`（转本地）：**保留原 UID 与原 `identity`**，仅把受删除的真正目标节点（当清除包含共享前置的订阅档时，解绑并转本地该被删共享前置而非未受影响的落地节点）`source` 改为 `"local"` 并排除出本次删除 `removeLocs`，引用继续指向原 UID（变更体现在 `pendingDiff.sourceChanges` / `nodeChanges.unboundToLocal`，`localCopies` 为空，不新造 UID 或替换身份）。`profile.remove` 默认整档解绑转本地。
  - `pause`：置 `active=false`（保留目标 uid），若导致末条有效规则消失则经 `routes.compile` 重编译检查阻断。

## 5. 本地副本、恢复与来源语义

- **本地副本（`localCopyEdits`）**：在新 `locator` 创建 `source="local"` 的副本节点（新副本持久 uid，保留端点 `identity`），原节点不动，`originalRetained=true, resyncOverwrite=false`。`edits` 支持含 `ss_obfs`（如改为 `tls` 触发代理链前置能力校验）在内的字段编辑。默认不迁移任何引用（`migratedSlots=[]`、`refMigration="confirm_required"`）；只有 `confirmLocalMigration=true` 时才把原本固定指向原节点的落地槽位、`front == "fixed"` 分支级前置槽位与节点级 `_dialer_proxy` 引用一并列入预览迁移（`pendingDiff.refBindings` / `pendingDiff.nodeDialerChanges`），仍不写盘。重同步若碰撞副本 locator 且身份不同会报 `IDENTITY_MISMATCH` 阻断并保留副本。
- **恢复（`restore`）**：按 `source + identity` 过滤 `subjects`；恢复出的本地节点（`source="local"`）与订阅节点同样正确计入 `pendingDiff.nodeAdditions`（仅排除副本节点，不再误滤本地恢复节点）。`sim.restoreNodes` 缺失或非数组（`null`）返回 `RESTORE_INPUT_REQUIRED` 并阻断；存在 `excluded` 返回 `RESTORE_EXCLUDED_ITEMS`、`MERGE_CONFLICT`、`TOMBSTONE_REUSED` 均阻断。
- **同步与来源停用**：
  - `subscription.refresh` 缺少 `sim.refreshResult`、`refreshResult=null` 或非法状态/缺 `nodes` 时返回 `REFRESH_INPUT_REQUIRED` 并阻断（绝不误报 `no_change`）。只有调用方显式传入 `refreshResult.status="unchanged"` 才进入 `no_change`（`businessWrites=0`）。
  - `failed`/`empty`（含 `status=ok` 空数组）保留旧组：`removed=0`、`keepOldGroup=true`，并阻断自动确认。
  - `profile.disable` 保留所有节点（`removed=0`、`syncDisposition.mode="source_disabled"`），同时保留受停用来源影响的引用明细（`SOURCE_DISABLED_KEEP_NODES`）并在 `pendingDiff` 中记录 `disabledSources` 与 `disable_subscription_profile` 变更效果。

## 6. 门禁状态机与页面旧入口映射

`createReferenceGate` 状态：`idle → preview → (repairing) → ready_preview | no_change | loaded_unknown | blocked | conflict`；出口为 `cancelled` 与 `confirmed_preview`。`recompute({savedRevision})` 检测基线变化进入 `conflict` 并保留用户修复草稿；`cancel()` 恢复进入时捕获的 `entrySnapshot` 且零写盘零缓存刷新。`confirmPreview()` 在门禁未通过时强制拒绝，通过时仅返回 `pendingDiff`。

`gate.backgroundAllowed` 只由无草稿的 `bgModel` 求值（要求 `loadedKnown=true` 且无元数据缺失/损坏等硬错误），`gate.backgroundUsesDraft=false, draftAuthorized=false`；`evaluateBackgroundGuard` / `reference.guard` 返回 `mode="read_only_precheck"`、`precheckPassed`、`clearAllowed=false`、`writeAllowed=false`、`willClear=false`。

`buildLegacyPrecheckFields` 语义映射：

| 旧入口 | 门禁 kind | 预检 op 与语义范围 |
| --- | --- | --- |
| `remove_conf_table` | `remove` | `delete`（单节点定位转稳定 uid） |
| `get_online_nodes(0)` | `batchAll` | `batch.delete`（`scope="delete_all_nodes"`，全部节点含手工） |
| `get_online_nodes(1)` | `batchSub` | `batch.delete`（`scope="delete_sub_nodes"`，识别 `_profile_id`/`_sub_id`/`sub_id`/`profile_id` 与 3.6.9/3.6.10 遗留非空 `group`；0 个目标时 cleanly 返回只读 `no_change`，不报 `INVALID_REQUEST`） |
| `get_online_nodes(3)` / `sync_subscription_profiles` | `sync` | `subscription.refresh`（未指定 `profileId` 时从 `savedKv` 枚举实际档案列表而非硬编码 `['default']`；只传 `profileId` 缺结果输入时按 `REFRESH_INPUT_REQUIRED` 处理） |
| `restore_ss_conf` | `restore` | `restore` |
| `delete_subscription_profile` | `profileRemove` / `profilePurge` | `profile.remove` / `profile.purge` |
| `remove_SS_node` | `clearAll` | `batch.delete`（`scope="clear_config"`，区别于 `batchAll`：标注 `affectedScopes=["nodes","rules","acl","dns","profiles","settings"]` 与配置清空说明，并支持 0 节点配置干净预检） |

- 弹窗容器 `#fss4_ref_gate_modal` 带 `data-mode="read_only_precheck"`。
- **真实 `VIEWS_PACK` 来源**：`fss4_ref_gate_build_views_pack(input)` 使用当前 `db_ss`/`db_fss` 合并出的 `savedKv` 等参数构建 `input`（且须提供真实 `metadata` `{uidMap, revision, storageDigest}`，不再依赖引擎合成），通过 `FSS4_REFERENCE_VIEWS_PACK_BUILDER` 或 `FSS4_REFERENCE_TRANSPORT` 调用 `reference.viewsPack` 生成 `viewsPack`。
- 预检计算顺序：显式 `FSS4_REFERENCE_PRECHECK` 覆盖函数 → 本地纯模型（浏览器存在 `Fss4Refs`/`Fss4Routes` 且有真实 `viewsPack` 时）→ `FSS4_REFERENCE_TRANSPORT`（发送 `reference.precheck`）→ 全缺失时 `PRECHECK_TRANSPORT_UNAVAILABLE` Fail-Closed，页面显示只读预检（通道未连接），不执行任何写入。

## 7. 测试与当前限制

- `tests/test_fss4_ref_lifecycle.py`：25 组测试方法，覆盖两种存储 schema 与 `sh`/`dash`/BusyBox `ash`/applets 以及 JS 深度奇偶一致；除原有返修反例外，新增 `METADATA_MISSING`/不完整 metadata 阻断、真实 `S108-19`（`DIRECT` 兜底 + `empty_set` + 修复放行）、分支/节点前置替换、批量 `candidateId` 保持 `follow`/`inherit` 与行级 `retain`、修复后 `candidatesBySlot`、`subscription.refresh` 新增/更新/解析失败、未绑定间接落地、共享前置 `local` 解绑、`localCopyEdits` 前置迁移与 `ss_obfs:tls`、`profile.disable`、本地节点恢复 `nodeAdditions`、0 目标 `batchSub`/0 节点 `clearAll`、AC 5 修复后重同步零告警、AC 6 `home` 档 `subscription.refresh` 与 `S106-15` 隔离位冲突。
- `tests/fss4_reference.js`：Node 测试套件覆盖独立浏览器 VM 加载（无 `escape()`）、门禁状态机、SHA-256 `storageDigest` 不误报 `liveMismatch`、loadedKv 默认 null、metadata 缺失阻断、0 目标 `batchSub`、遗留 `group` 识别、`clearAll` 与 `batchAll` 语义区分、`sync` 全档枚举、`evaluateBackgroundGuard` 及 Node↔Shell 深度奇偶桥，支持 BusyBox/applets 环境变量。
- `tests/fss4_page_reference.js`：页面真实入口函数 + 真实 Shell 桥 + 写间谍测试（由主集成线维护，须同步传入真实 `metadata` 并按 opt-in 开关验证）。
- `tests/test_fss4_ref_incremental.py`：动态读取 `tool/node-tool/VERSION`（无 `git` 时安全回退不抛 `FileNotFoundError`），验证真实官方 ELF `node-tool`（校验 ELF magic、版本、官方 `SHA256SUMS`）、Schema 2 与 Schema 1（`ssconf_basic_*_N`）增量写与 Shell 回退落盘断言、断连/部分写入/持久双故障、引用发布失败与 `silent_set` 读回失败、同名同号不接管。

限制与未测项：

- 真实节点删除、档案解绑落盘、订阅同步、清空配置与恢复写入均未开放。生产 CGI/WS 到 `reference.precheck`/`reference.viewsPack`/`reference.guard` 的路由绑定由后端接入任务提供；生产通道未接通前页面采用 opt-in 门禁，开启后缺通道时 Fail-Closed 只读展示。
- `upload_ss_backup` 的 `/_upload` 上传动作本身未改，其后的实际恢复入口 `restore_ss_conf` 已门禁。
- 稀疏工作树未执行完整 `bash build.sh` 四包打包与实机测试；实机 HND/HND v8 与 ARM 原生二进制未测。

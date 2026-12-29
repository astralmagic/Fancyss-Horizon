# 4.0 统一执行器路由与 #104 备份/恢复/清空适配器接口契约（冻结版）

适用阶段：Issue #107 PR 3 联合执行层。消费方：#104（备份/恢复/清空）、#124（分流热切）、#125（DNS 执行）、#126（插件/核心更新）、#92（记录与回执展示）。

当前所有执行器只操作**受限模拟状态**（`FSS4_MOCK_STORE_FILE`、`FSS4_MOCK_SCOPE_STATE_FILE` 及私有上下文文件）。禁止调用真实 DBus、iptables/nft、DNS 重载、service、安装或上传脚本执行；缺固件与实机证据前不启用真实写入。

## 1. 文件与分层职责

| 文件 | 责任 |
| --- | --- |
| `fancyss/scripts/ss_fss4_txn.sh` | 统一写锁（flock fd 9，锁文件保留）、`requestId`/`planId` 去重（`ID_REUSED`/`PLAN_USED`）、TTL、操作者与权限、guard 阻断、锁内重读规范化 `storeDigest`/`baseRevision`/`epoch`、原子任务落盘、`executor.json` 计数、`change.query` 原号查单与只读崩溃对账。`dns.plan` 走 PR1/PR2 原路径原代码。 |
| `fancyss/scripts/ss_fss4_exec.sh` | 执行器注册表、scope 校验与 `SCOPE_DENIED`、插件预览/锁内预检/执行分发、scopeState 严格读取与规范化哈希、恢复点与 scope 前镜像持久化、`precheck fault_out` 严格校验、执行早退兜底终态与清 `inflight.json`、组件/store/scopeState 终态证据核验、存储与检查点辅助函数。 |
| `fancyss/scripts/ss_fss4_backup.sh` | #104 内建插件：`input.stage`、`input.preflight`（别名 `backup.preflight`）、`backup.restore`/`backup.clear` 的预览、锁内预检与模拟执行器（含逆序补偿、旧程序可用性检查、清空引用安全规则与故障注入）。 |
| `fancyss/res/fss4-backup.js` | 前端/Node 严格请求与响应校验（含 summary/nodes 白名单与脱敏）、纯本地选择草稿与取消、`input.stage`/preflight/`change.preview` 适配器与 confirm/query 复用。 |

以下三个插件文件**均已创建并由各自任务负责**（本任务只通过统一路由/契约对接，不修改它们的文件，也不修改 PR1 `ss_fss4_change.sh`）：
`fancyss/scripts/ss_fss4_shunt.sh`、`fancyss/scripts/ss_fss4_dns.sh`、`fancyss/scripts/ss_fss4_update.sh`。

### 1.1 Scope 清单

| Scope | 归属与状态 | 插件脚本 | 注册方式 | 函数（preview / precheck / exec） |
| --- | --- | --- | --- | --- |
| `dns.plan` | #107 PR 2 原生内建（不经插件分发，不可被插件覆盖注册） | `ss_fss4_txn.sh` / `ss_fss4_change.sh` | 内建 | 原生 `fss4_change_preview` + PR2 内联路径（#82 PR1 起附加 `dns-runtime.json` 模拟 DNS 运行证据） |
| `backup.restore` | #104 内建（已实现） | `ss_fss4_backup.sh` | 内建自动解析 | `fss4_backup_preview` / `fss4_backup_precheck` / `fss4_backup_execute` |
| `backup.clear` | #104 内建（已实现） | `ss_fss4_backup.sh` | 内建自动解析 | 同上（按 `plan.scope[0]` 区分） |
| `shunt.apply` | #124（插件已创建） | `ss_fss4_shunt.sh` | `fss4_shunt_register` 或 `fss4_exec_register` | `fss4_shunt_preview` / `fss4_shunt_precheck` / `fss4_shunt_exec` |
| `dns.apply` | #125（插件已创建） | `ss_fss4_dns.sh` | `fss4_dns_register` 或 `fss4_exec_register` | `fss4_dns_preview` / `fss4_dns_precheck` / `fss4_dns_exec` |
| `update.package` | #126（插件已创建） | `ss_fss4_update.sh` | `fss4_exec_register` | `fss4_update_preview` / `fss4_update_precheck` / `fss4_update_exec` |
| `update.core` | #126（插件已创建） | `ss_fss4_update.sh` | `fss4_exec_register` | 同 `update.package` |
| `update.registrationRepair` | #126（插件已创建，面向 `REGISTRATION_UNRECOVERED` 保护态定向元数据修复） | `ss_fss4_update.sh` | `fss4_exec_register` | `fss4_update_repair_preview` / `fss4_update_repair_precheck` / `fss4_update_repair_exec` |

补充约定：
- `dns.plan` 模拟运行证据与写-验-推进顺序（#82 PR1 / #107）：`change.preview` 与仅保存（`op=save`）均不创建、不播种任何 `dns-runtime.json` 运行证据。明确 apply 执行顺序为：**先写保存态（`savedRevision`、`kv.ss_basic_dns_plan`，保持原 `loadedRevision`/`loadedKv`/`runEpoch` 不变）→ 执行模拟 DNS 重载及 UDP/TCP/实际查询验证并落盘回读 `dns-runtime.json`（0600，`source:"mock_dns_executor"`）→ 全部验证与回读通过后，才推进 `store.json` 中的 `loadedRevision`、`loadedKv` 与 `runEpoch` 并再次核对全量 `storeDigest` 与 `dns-runtime.json` 后发 `loaded`**（`components` 为 `{dns:"verified", udp:"verified", tcp:"verified", query:"verified"}`）。若任一验证失败或运行证据丢失（`dns_udp_fail`/`dns_tcp_fail`/`dns_query_fail`/`verify_fail`/`dns_runtime_lost`/`readback_timeout`），`store.json` 绝不提前推进 `loadedRevision`/`loadedKv`/`runEpoch`，保持上一已验证值：
  - `dns_udp_fail` → `state:"protected"`, `loadedRevision:null`, `guardState:"active"`, `components:{dns:"failed", udp:"failed", tcp:"skipped", query:"skipped"}`；
  - `dns_tcp_fail` → `state:"protected"`, `loadedRevision:null`, `guardState:"active"`, `components:{dns:"failed", udp:"verified", tcp:"failed", query:"skipped"}`；
  - `dns_query_fail` → `state:"protected"`, `loadedRevision:null`, `guardState:"active"`, `components:{dns:"failed", udp:"verified", tcp:"verified", query:"failed"}`；
  - `verify_fail` → `state:"protected"`, `loadedRevision:null`, `guardState:"active"`, `components:{dns:"unknown", udp:"unknown", tcp:"unknown", query:"unknown"}`；
  - `hot_reload_fallback` → `state:"old_running"`, `loadedRevision` 保持旧运行版, `guardState:"unchanged"`, `rollback:"restored"`, `components:{dns:"restored", udp:"verified", tcp:"verified", query:"verified"}`, `failure:{code:"HOT_RELOAD_FALLBACK", path:"reload"}`；
  - `dns_runtime_lost` / `readback_timeout` → `state:"unknown"`, `loadedRevision:null`, `nextAction:"reconcile"`。
  所有原生 `dns.plan` 的 `loaded` 任务在 `change.query` 时均复用 `fss4_txn_verify_dns_runtime` 强制核验 `dns-runtime.json`（含 `lastRequestId == task.requestId`），缺失或不一致只读返回 `unknown + reconcile`、`loadedRevision:null`。上述测试故障仅在 `FSS4_TEST_MODE=1` 生效；若 `change.preview` 绑定了经 `input.stage` 暂存的 `F<64hex>` 句柄，锁内确认同样复核暂存文件摘要并在篡改时零写返回 `INPUT_CHANGED`。`dns-runtime.json` 不含 KV 副本或敏感值；`roles.plan` 仍未注册（`SCOPE_DENIED`）。
- `shunt.apply` 故障切换模式（供 #109 `health.handoff`）：当 `changes` 包含 `{field:"shunt.runner", after:"failover"}` 且提供合法非空 `grantId`（缺失返 `GRANT_REQUIRED`）时，模拟执行器允许按当前存储格式写入并原子回滚切换字段。schema 2 使用 `fss_node_current`、`fss_node_failover_backup`、`fss_node_current_identity`、`fss_node_failover_identity`。schema 1 使用 `ssconf_basic_node`、`ss_failover_s4_3`、`fss_failover_node_identity`，主备交换时编号和备用身份一起变更。非 `failover` 模式下出现上述键一律返回 `SCOPE_DENIED`。
- `update.package` / `update.core` / `update.registrationRepair` 严格遵循 #107 v1 7 键 `change.preview` 契约，扩展字段通过 `changes[]`（精确 `{field, before, after}`，如 `update.mode`、`update.taskId`、`update.repairForRequestId` / `update.originalRequestId`）传递，拒绝未知顶层键。文件已替换且服务已停后若触发 `REGISTRATION_UNRECOVERED`，落 `guard.json` 与 `state="protected"`（`loadedRevision:null`, `retainSnapshot:true`, `nextAction:"reconcile"`）阻断其他冲突写，仅放行针对该任务号的 `update.registrationRepair`（成功后置 `state="saved_only"`、`guardState="restored"` 并清除该保护阻断）。

`input.stage`、`input.preflight`、`backup.preflight` 是**方法名，不是业务 scope**。`input.stage` 与 scope 的关系：
- `input.stage` 将上传字节隔离到受限暂存区并返回 `inputHandle`，本身不读写业务 store、不检查 scope 注册、也不注册任何 scope。
- `scope: ["input.stage"]` 传入 `change.preview` 会得到 `SCOPE_DENIED`（未注册 scope）。
- 消费输入的业务 scope 在 `change.preview.data.inputHandle` 绑定该句柄并在预览/锁内预检校验其摘要（当前内建 `backup.restore` 要求非空 `inputHandle`；`backup.clear` 要求 `inputHandle: null`；其他插件 scope 由其 preview/precheck 决定是否需要 `inputHandle`）。无论是否传入 `inputHandle`，`scope` 都必须在 §2 注册表或内建表中，否则返回 `SCOPE_DENIED`。

## 2. Scope 注册契约

```sh
# 持久化注册（跨进程生效）
. /path/to/ss_fss4_exec.sh
fss4_exec_register <scope> <abs_module_script> <exec_func> [preview_func] [precheck_func]

# 等价 CLI
sh ss_fss4_exec.sh register <scope> <abs_module_script> <exec_func> [preview_func] [precheck_func]
```

- 成功 rc `0`（CLI 输出 `{"ok":true}`），失败非零（CLI 输出 `{"ok":false,"code":"SCOPE_DENIED"}`）。
- `scope`：1–128 位 `[A-Za-z0-9._:-]`，非 `.`/`..`；拒绝 `dns.plan`。`script`：绝对路径普通非符号链接文件，不含 `..`。函数名匹配 `^[A-Za-z_][A-Za-z0-9_]*$`。
- 存储：`${FSS4_EXEC_REGISTRY_DIR:-${FSS4_TXN_DIR}/executors}/<sha256(scope)>.json`（目录 0700，文件 0600，经 `fss4_txn_atomic_copy_json` 原子写）。文件内容：

```json
{"schema":1, "kind":"fss4-exec-registration", "scope":"shunt.apply",
 "script":"/koolshare/scripts/ss_fss4_shunt.sh", "func":"fss4_shunt_exec",
 "previewFunc":"fss4_shunt_preview", "precheckFunc":"fss4_shunt_precheck"}
```

- 未注册 scope 在预览和确认均返回 `SCOPE_DENIED`（`path` 为 `scope.0` 或越界下标，`writes:0`）。篡改已持久化 Plan 内的 `scope` 为未注册值，confirm 在任务持久化前同样拒绝 `SCOPE_DENIED`（`writes:0`）。

## 3. 插件函数签名与输入文件（冻结）

### 3.1 预览 `previewFunc`

```text
<preview_func> <raw_request_file>
  stdout: v1 change.preview 响应信封或错误信封（method 为 change.preview）
  env:    可选非秘密绑定元数据 JSON 写到 $FSS4_PREVIEW_META_OUT
```

要求：
- Plan（响应 `data`）恰好 12 键：`baseRevision, epoch, op, scope, changes, planId, inputDigest, effects, untouched, snapshotId, expiresAt, ttlSec`。`scope` 为单元素 `[$scope]`，`planId` 以 `P` 开头且长度 ≤128，`inputDigest` 为 64 位小写 hex。Plan 内不得包含 `inputHandle`、`grantId` 字段或凭据值。
- 预览对业务 store 与 scopeState 只读。路由器在调用插件 `previewFunc` **之前**先严格读取并校验原始 scopeState：重复键拒绝、必须恰好一个 JSON 值且为对象；不合法返回 `CONFLICT`（`path:"scopeState"`, `retry:"preview"`, `writes:0`），不持久化 Plan。
- 预览错误信封的 `retry` 使用 `preview` 或 `repair`（`requestId` 为 null 时绝不能搭配 `retry:"query"`）。
- `$FSS4_PREVIEW_META_OUT` 可提供的非秘密键仅限：`inputRecordKey`、`inputFileDigest`、`grantHash`、`clearMode`、`budgetBytes`（进 recovery）、`clearedInactiveRefs`（字符串数组，写入 `plan_rec` 与任务）。原始 `inputHandle`/`grantId` 不写入元数据（只写哈希）。

### 3.2 锁内预检 `precheckFunc`（可选）

在统一写锁内、accepted 任务持久化前调用：

```text
<precheck_func> <plan_file> <plan_rec_file> <recovery_file> <work_dir> <fault_out_file>
  返回 0：允许进入任务持久化与插件执行
  返回非 0：写 <fault_out_file> 并保证零业务写
```

- 路由器在调用预检前会 `rm -f` 旧的 `fault_out`，预检在 stdout 重定向到 `/dev/null` 的子 shell 中执行（`9>&-` 不继承锁 fd），插件 echo 不会污染协议 stdout。
- 所有插件 scope（内建与自定义）在进入各自预检前先经过路由器统一的 **scopeState 锁内核验**：当前 scopeState 规范化哈希等于 `plan_rec.scopeStateDigest`，且 recovery 中 scope 前镜像文件存在、文件名纯 basename、规范化哈希与 `scopePreimageDigest` 及 `plan_rec.scopeStateDigest` 一致；不符返回 `CONFLICT`（`path:"scopeState"` 或 `"recovery"`，`writes:0`）。
- 若自定义 scope 配了 `precheckFunc` 但其脚本文件在 confirm 时已缺失/为符号链接，预检跳过该脚本函数并直接进入执行阶段，由执行阶段的脚本缺失分支落终态 `failed`（见 §6），避免无任务的悬挂记录。
- **`fault_out` 严格格式校验**：普通非符号链接非空文件、无重复键、恰好一个 JSON 对象、恰好 7 键 `code, path, retry, writes, requestId, expected, observed`；`code` 匹配 `^[A-Z0-9_]{1,64}$`；`path` 长度 1–128 且无换行/控制字符；`retry` 只能为 `"preview"` 或 `"repair"`；`writes` 必须是数值 `0`（不能是 `"0"`/`7`/`null`）；`requestId` 为 `null` 或等于当前 `requestId` 的合法 ID；`expected`/`observed` 为 null/string/number/boolean。
- 文件不合法时，路由器发出保证合法的 `CONFLICT`（7 键、`writes:0`、`path:"plan"`、`retry:"preview"`、`requestId` 为当前 rid），绝不输出空响应或原样转发非法 `writes`。
- 预检拒绝发生在 accepted 任务之前，不产生 `tasks/`、`plans-used/` 记录、不写 `inflight.json`、零业务写；修复后同一 `planId`、同一 `requestId` 可重试成功。原 `requestId` 也不会重放新意图（PR2 去重规则保持）。

### 3.3 执行 `exec_func`

```text
<exec_func> <plan_file> <task_file> <scope_state_file> <recovery_file> <fault_file> <out_dir>
  子进程环境: FSS4_EXEC_CTX_DIR=<私有上下文目录>
              FSS4_EXEC_REAL_TASK_FILE=<真实任务文件路径，仅供辅助函数使用>
              FSS4_EXEC_CURRENT_RID=<当前 requestId>
```

- 由路由器在子子 shell 中运行，**不继承锁 fd 9**（`9>&-`），stdout/stderr 被捕获丢弃（stderr 只落在私有 ctx 内并随 ctx 删除），不进普通日志。所有前 5 个输入文件都是**只读快照**，插件不得改写它们。
- `<scope_state_file>` 内容是**原始 raw scopeState JSON 对象本身**（规范化紧凑排序 JSON，0600），**不是** `{store, scopeState}` wrapper，也不含额外 `store` 包装键。插件直接 `.field` 读取 scopeState（例如 `.liveTags`、`.runtime`）。外部 `FSS4_MOCK_SCOPE_STATE_FILE` 约定为 raw scopeState 对象；若读取到带 `store` 键或 `schema` 键或仅含单一 `scopeState` 键的已知 wrapper 形态，路由器只在读取时解包取内层对象做规范化哈希和快照，**写回 `<scope_state_file>` 与 scope 前镜像文件时一律写 raw scopeState 对象**（从不写 wrapper）。
- `<scope_state_file>` 中的 scopeState 哈希统一公式：
  `norm="$(jq -cS '.' raw_scopeState_file)"; hash="$(printf '%s' "$norm" | sha256sum 截取前64 hex)"`（`jq -cS` 紧凑键排序 JSON 字符串不带尾换行求 sha256）。
  插件应直接调用路由器提供的哈希/写证据辅助函数以保证与路由逐字节一致（见 §4.3）。
- `<plan_file>`：12 键 Plan；`<task_file>`：当前任务快照（含 `requestId, operatorId, planId, inputDigest, op, savedBefore, loadedBefore, runEpoch, bootId, wanEpoch, scope` 等）；`<recovery_file>`：已验证恢复点记录（§5）；`<fault_file>`：非测试模式恒 `{}`，`FSS4_TEST_MODE=1` 时 `{"fault":"<FSS4_FAULT>"}` 合并 `FSS4_FAULT_SPEC` 对象字段。
- `$FSS4_EXEC_CTX_DIR/context.json`：

```json
{"schema":1, "requestId":"U1", "scope":"backup.restore",
 "inputRecordKey":"<64hex或null>", "inputFileDigest":"<64hex或null>",
 "inputPayloadFile":"<暂存.data绝对路径或null>", "preimageFile":"<store前镜像绝对路径或null>",
 "scopeStateDigest":"<64hex>"}
```

## 4. 输出、状态写入与辅助函数（冻结）

### 4.1 插件必须写出的输出

1. `<out_dir>/receipt.json`：严格 12 键 Receipt，过 `FSS4_TXN_RECEIPT_VALID_JQ`（与 `Fss4Txn.validateReceipt` 一致），`requestId` 必须等于当前任务 rid。
   - `state` ∈ `accepted|saved|loading|loaded|saved_only|old_running|failed|protected|unknown`。
   - `components` 每个值 ∈ `pending|unchanged|verified|restored|failed|unknown|skipped`；**但若 `state == "loaded"`，每个组件值只能为 `verified|unchanged|skipped`**（路由器额外强校验）。
   - `guardState` ∈ `unchanged|active|restored|unknown`；`rollback` ∈ `not_required|verified|restored|unavailable|failed|not_attempted`；`nextAction` ∈ `none|apply|query|reconcile|preview|repair`；`failure` 为 `null` 或恰好 `{code, path}`（无原始错误文本/凭据）。
2. `<out_dir>/stages.json`：JSON 数组（≤200 项），每项恰好 `{stage, outcome}` 两键：`stage` 匹配 `^[A-Za-z0-9_.:-]{1,64}$`，`outcome` ∈ `intent|ok|readback|failed|compensated|unverified`。**必须是合法 JSON（键名带双引号）**；不合法会导致整次插件输出被拒并落合成终态。路由器将脱敏后的 `{stage, outcome}` 写入任务 `.stepLog`。
3. `<out_dir>/evidence.json`（**必需**）：普通非符号链接文件、无重复键、恰好一个 JSON 对象、至少包含 `.scopeStateDigest`（64 位小写 hex）。若同时包含字符串类型 `.storeDigest`，也必须与路由器从磁盘重算的 store 规范化哈希一致。其他字段允许存在，路由器忽略。`scopeStateDigest` 必须与路由器重算的**最终 raw scopeState 规范化哈希**相等（外部 `FSS4_MOCK_SCOPE_STATE_FILE` 存在时读外部文件；外部未设置时，路由器在上下文内依次检查 `<ctx>/mock_scope_state.runtime.json`、`<ctx>/scope_state.json`，插件直接调用 `fss4_exec_write_evidence` 或 `fss4_exec_current_scope_state_hash` 可保证同源一致）。

### 4.2 路由器终态核验（`dns.plan` 不走此分支，保持原逻辑）

- `state == "loaded"` 只有在以下全部满足时才被接受：插件 `child_rc == 0`、`receipt.json`/`stages.json`/`evidence.json` 全部通过校验、store 从磁盘重读成功、`receipt` 的 `bootId`/`wanEpoch` 与 store 一致、`receipt` 的 `savedRevision == store.savedRevision`、`loadedRevision == store.loadedRevision`（非 null）、`runEpoch == store.epoch.runEpoch` 且 `store.savedRevision == store.loadedRevision`、`receipt.savedRevision >= pre_saved`、`components` 值全为 `verified|unchanged|skipped`、`evidence.scopeStateDigest`（及可选 `storeDigest`）与磁盘读回一致。
- **active guard 或 `guard.json` 存在绝不替代加载证据**；guard 不能使无存储/scopeState 证据的假 `loaded` 通过。路由在每次插件执行后无条件读取磁盘 `guard.json` 的实际状态：磁盘 `active` 或 `unknown` 与 Receipt 声明不一致时强制改写为 `unknown + reconcile`，存在有效保护证据时绝不返回 `loaded`；Receipt 声称 `guardState:"active"` 但磁盘无证据时同样返回 `unknown` 且 `guardState:"unknown"`。
- 核验失败时：若伪造或冲突的是 `loaded`（`LOADED_*` 原因），或存储/scopeState 已有可观察变化/不可读，合成 `unknown + reconcile`（`loadedRevision:null`，写 guard `active` 或 `unknown`），绝不用 `failed` 掩盖状态不明；仅当是纯插件启动失败/崩溃/输出格式坏且无 `loaded` 主张、且 store 与 scopeState 都精确等于运行前快照时，才合成零写 `failed`（见 §6）。
- 终态 `loaded` 任务把当时 store 规范化哈希写入 `.expectedStoreHash`、post scopeState 规范化哈希写入 `.expectedScopeStateHash`；后续 `change.query` 除比较 store 版本/run/epoch/boot/wan 外，还复核 `.expectedStoreHash`、`.expectedScopeStateHash` 和 `.receipt.components` 全在 `verified/unchanged/skipped`，任一不符只读返回 `unknown + reconcile`（不改写任何文件）。

### 4.3 状态写入与哈希辅助函数（路由器定义，插件直接调用）

- `fss4_exec_store_write_doc <expected_pre_store_hash> <new_full_store_json_file>`
  普通函数调用（不要放 `$(...)` 里否则全局变量不回传）。步骤：当前磁盘 store 规范化哈希等于 pre-hash -> `FSS4_STORE_JQ` 合法性校验 -> 目标目录临时文件 0600 + `sync` + `mv` + 目录 `sync` -> 再读盘验证规范化哈希。成功设置 `FSS4_EXPECT_STORE_HASH` 与 `FSS4_STORE_HASH`。返回非 0 表示未成功（插件须走回退或失败路径）。
- `fss4_exec_current_store_hash`：stdout 打印当前 mock store 规范化哈希（公式同 `FSS4_STORE_HASH`）。
- `fss4_exec_scope_state_hash <json_file>`：严格单 JSON 对象、无重复键（wrapper 只读解包）后输出 raw scopeState 规范化 sha256。
- `fss4_exec_current_scope_state_hash`：输出当前生效 scopeState 的规范化 sha256（外部文件优先；外部未设置时支持 `FSS4_EXEC_CTX_DIR` 上下文回退，与路由器重算规则一致）。
- `fss4_exec_now_epoch`：PR3 有效时钟 epoch（stdout）。`FSS4_TEST_MODE=1` 时取夹具 `FSS4_PREVIEW_NOW_EPOCH`（需 `CLOCK_TRUSTED != 0`），否则取真实 `date +%s` 并完全忽略 `FSS4_PREVIEW_NOW_EPOCH`；`CLOCK_TRUSTED=0` 时输出空。
- `fss4_exec_write_evidence <out_dir>`：生成 `<out_dir>/evidence.json`，写 `{schema:1, scopeStateDigest, storeDigest}`（0600），供插件在所有出口或包装器末尾调用（#104 与 #126 采用包装器模式）。
- 所有 JSON 内容经文件传递用 `--slurpfile` 或 stdin，禁止把凭据经 `--arg`/`--argjson` 放到 `jq` argv（测试会审计 `jq.argv` 轨迹）。

### 4.4 检查点函数 `fss4_exec_checkpoint`（冻结）

```text
fss4_exec_checkpoint <stage_name> <receipt_json_file> <verified(0|1|true|false)> [expected_saved_hash] [expected_scope_state_hash]
```

- `stage` 匹配 `^[A-Za-z0-9_.:-]{1,64}$`；`ver` 接受 `1/true` 或 `0/false`；`esh`/`essh` 非空时必须是 64 位小写 hex。
- `expectedScopeStateHash` 解析顺序：第 5 参数 -> 环境变量 `FSS4_EXPECT_SCOPE_STATE_HASH` -> 若 `FSS4_MOCK_SCOPE_STATE_FILE` 非空则取当前 scopeState 哈希。`expectedSavedHash` 取第 4 参数（非空时持久化）。
- **真实任务文件严格限定**：`FSS4_EXEC_REAL_TASK_FILE` 必须是 `${FSS4_TXN_ROOT}/tasks/<64位小写hex>.json` 精确路径（目录部分严格等于 `${FSS4_TXN_ROOT}/tasks`，拒绝 `..`、`//`、多级子目录、非 64hex 文件名、任何符号链接及符号链接祖先）。任务文件内 `.requestId` 必须与上下文快照 `.requestId`（存在时）及 `FSS4_EXEC_CURRENT_RID`（设置时）一致，且文件名 hex 必须等于 `sha256(task.requestId)`；`receipt.json` 也是无重复键对象且 `.requestId` 等于该任务 `requestId`（因此跨任务/跨 requestId 写检查点一律返回非零拒绝）。
- **一次原子写入**：用单个 jq 变换同时更新 `.receipt`、`.stage`、`.terminal=false`、`.verified`、`.runStarted=true`、可选 `.expectedSavedHash` 与 `.expectedScopeStateHash` 并追加一项 `.stages`，经一次 `fss4_txn_atomic_copy_json`（一次 `mv`）落盘。中途失败不会产生“有 stage 无 expectedSavedHash”的半状态。**绝不写业务 store 或 `guard.json`**。

## 5. 恢复点与 scope 前镜像格式

PR3 预览持久化顺序：**store 前镜像文件与 scope 前镜像文件 -> recovery 元数据 -> `latest.json` -> 最后写 `plans/<planId>.json`**。因此可见 Plan 必有完整恢复点。

- store 前镜像：`${FSS4_TXN_DIR}/recovery/preimage-<storeDigest>.json`（0600），完整 mock store 紧凑 JSON；`preimageDigest` 为该文件**磁盘原始字节** sha256（与 PR2 定义一致）。
- scope 前镜像：`${FSS4_TXN_DIR}/recovery/scope-preimage-<scopeStateDigest>.json`（0600），内容为 **raw scopeState 对象**（非 wrapper）；`scopePreimageDigest` 为该 raw 对象的**规范化 JSON 哈希**（与 `scopeStateDigest` 公式一致）。
- `plans/<planId>.json`（`plan_rec`）外层键：`schema, kind:"fss4-plan", planId, inputDigest, storeDigest, scopeStateDigest, createdAtEpoch, wallCreatedAtEpoch, scope, plan`，以及非空 meta 键 `inputRecordKey, inputFileDigest, grantHash, clearMode, clearedInactiveRefs`。
- `recovery/<planId>.json` 在原有 `schema, kind:"fss4-preimage-recovery", verified:true, planId, snapshotId, storeDigest, savedRevision, loadedRevision, dnsBefore, loadedDnsBefore, bootId, wanEpoch, runEpoch, resourceDigest, capabilityDigest, createdAtEpoch` 之外，含 `preimageDataFile, preimageDigest, budgetBytes, scopeStateDigest, scopePreimageFile, scopePreimageDigest, scope`。
- 确认时在写锁内验证 store 的 `storeDigest`/`baseRevision`、前镜像记录元数据与 scope 前镜像文件/哈希；失败返回 `CONFLICT`（`path:"recovery"` 或 `"scopeState"`, `writes:0`）且零任务文件。
- 保留规则：恢复、清空、补偿失败、guard active/unknown 绝不删除前镜像文件；`protected`/`unknown` 终态设置任务 `.retainSnapshot = true`。`dns.plan` 原 recovery 文件格式与行为不变。

## 6. 执行早退、终态任务与查单对账（冻结）

任务 `accepted` 落盘并标记 `runStarted=true` 后进入 `fss4_exec_run_confirmed`。该函数在私有子 shell 内运行并挂唯一 EXIT trap，只有 `committed` 标志置位才认为已提交，因此任何提前 `exit`/`return`/未预期非零返回都会进入同一个兜底器 `emergency_fallback`：

- **零写失败（store 哈希与 `savedRevision` 未变且 scopeState 未变，且不是伪造 `loaded` 证据冲突）**：落**终态 `failed` Receipt**（`savedRevision=pre_saved`、`loadedRevision=old_loaded`、`guardState=unchanged`（不新建 guard）、`rollback=not_required`、`nextAction=preview`、`businessWrites=0`、`failure.code` 如 `EXECUTOR_UNAVAILABLE`/`EXECUTOR_ABORTED`/`CONTEXT_INVALID`）。Plan 不消费（沿用 `plan_consumed_by` 规则），`executor.runs` 不增，**不永久阻断后续任何写入**；修复后同 Plan 新 requestId 或原 Plan 其他重试可继续（原失败 requestId 永远重放原 `failed`）。
- **有副作用或状态不可读/伪造 `loaded` 冲突**：落**终态 `unknown`**（`loadedRevision:null`、`nextAction:"reconcile"`，`guardState` 为写 guard 回读证实的 `active` 否则 `unknown`），阻断后续冲突写直到人工对账。
- 两条路径都先原子写终态任务文件，再删除 `inflight.json` 并 `sync` txn 目录，绝不留下悬挂 `inflight.json` 或非终态 `accepted` 卡死后续。输出给调用方的是**单一合法 12 键 Receipt 响应信封**（stdout 唯一、非空；除非已证实的 `reply` 故障走 `exit 75` 且 stdout 为空）。连接受阻或上下文早期失败同样遵守此规则。
- 输入句柄消费：非零写终态或已产生业务写时，`input.consumedBy = requestId` 原子持久化并删除暂存 `.data`（消费落盘失败不得报 `loaded`）。零写 `failed` 保留未消费输入以便重试。
- `executor.json` 的 `runs`/`businessWrites` 在有业务写或 `loaded` 时原子递增；持久化失败则降级 `unknown` 并激活/标记 guard，绝不虚报 `loaded`。

`change.query` 对非终态插件任务的只读对账（不改任务/store/guard 文件）：
1. `accepted`/`prepared` 且 `runStarted=false`：返回 `failed`（`ABORTED_BEFORE_WRITE`）。
2. `stage` 为 `saved` 或 `loading`，存在 `expectedSavedHash` 且当前 store 规范化哈希精确等于它、`store.loadedRevision == task.loadedBefore`，并且若存在 `.expectedScopeStateHash` 则当前 scopeState 哈希等于它：若 `stage == "loading"` 且磁盘 `guard.json` 为 `active` 或 `unknown`，返回 `protected`（guard `active`）或 `unknown`（guard `unknown`）且 `loadedRevision:null`、`nextAction:"reconcile"`；否则返回 `old_running`（候选已完整保存、运行仍旧版）。
3. 其他非终态（例如 `load_written` 后未落终态回执）：返回 `unknown`（`loadedRevision:null`、`nextAction:"reconcile"`，`guardState` 取已证实 `active` 否则 `unknown`）。
4. 非终态或 `unknown`/`protected` 任务继续阻断新写（`CONFLICT` `retry:"reconcile"`，`observed` 为阻塞任务号）；guard 文件同时统一阻断 `dns.plan` 和所有插件 scope 的新写。

## 7. 测试模式与夹具门控（契约与实现一致）

`FSS4_TEST_MODE=1` 是唯一测试夹具总开关：

| 变量/夹具 | `FSS4_TEST_MODE=1` | `FSS4_TEST_MODE != 1` |
| --- | --- | --- |
| `FSS4_FAULT`、`FSS4_FAULT_SPEC` | 进入 `faults.json` 与低空间等故障分支生效 | 一律忽略，`faults.json` 为 `{}` |
| `FSS4_HOLD_TOKEN`、`FSS4_HOLD_STAGE` | 在 `accepted`（路由器）、`saved`/`loading`/`load_written`（插件通过 `fss4_exec_hold_hook`）等待/就绪 | 完全忽略，不产生 `.ready` 文件 |
| `FSS4_FREE_BYTES`、`FSS4_MOCK_FREE_BYTES` | #104 空间预算检查使用给定可用字节，不足报 `NO_SPACE` | 忽略，使用真实 `df -Pk <txnDir>` 可用空间 |
| `FSS4_PKG_TYPE`、`FSS4_MOCK_PKG_TYPE` | #104/#126 包能力取 `lite` 或 `full` | 忽略，固定按 `full`（不读测试值） |
| `FSS4_MAX_INPUT_BYTES`、`FSS4_MAX_NODES` | #104 使用自定义上限 | 忽略，固定默认 16777216 字节 / 512 节点 |
| `FSS4_OLD_PROGRAM_JSON`、`FSS4_OLD_PROGRAM_FILE`/`FSS4_MOCK_OLD_PROGRAM_FILE`、`FSS4_OLD_BINARY_RECOVERABLE`、`FSS4_OLD_DEPENDENCIES` | 覆盖 #104 旧程序可用性夹具 | 忽略这些进程环境夹具（scopeState 内的 `oldBinaryRecoverable`/`oldDependencies` 字段作为状态输入仍有效） |
| `FSS4_PREVIEW_NOW_EPOCH`（PR3 路径） | `FSS4_CLOCK_TRUSTED != "0"` 且为 uint 时作为 PR3 `createdAtEpoch`/`now_ep`/预览及 input.stage `expiresAt` 时钟 | 在 PR3 `input.stage`、PR3 预览、PR3 输入 TTL 与 PR3 confirm TTL 中一律忽略：`fss4_exec_now_epoch` 改用真实 `date +%s`（`CLOCK_TRUSTED=0` 时仍返回空并失败关闭），input.stage 与 Plan `expiresAt` 取真实时间 +300s，confirm 以 `plan_rec.wallCreatedAtEpoch` 为基准计算年龄 |

**兼容基线例外（明确记录）**：`dns.plan` 的 PR1 预览 `expiresAt`（在 `ss_fss4_change.sh` 中）与 PR2 `fss4_txn_now_epoch` TTL 时钟保持原行为（PR2 `test_37` 在 `FSS4_TEST_MODE` 关闭/未设置时验证 `FSS4_FAULT`/HOLD 不生效但仍沿用原 TTL 时钟，要求 `dns.plan` 回归 39 组不变）。PR1 `ss_fss4_change.sh` 不在本轮修改范围内。除该基线路径外，PR3 插件时钟统一走 `fss4_exec_now_epoch`（内部在 TEST_MODE=1 调用 `fss4_exec_fixture_now_epoch`）。`plan_rec` 同时记录预览时钟 `createdAtEpoch` 与预览时刻真实 epoch `wallCreatedAtEpoch`：confirm 在 TEST_MODE=1 以 `createdAtEpoch` 比对夹具 `now_ep`（支持夹具推进触发 `EXPIRED`），在 TEST_MODE≠1 以 `wallCreatedAtEpoch` 比对真实 `now_ep`，故跨模式确认按真实耗时计龄且不受 `PREVIEW_NOW` 影响。

时钟/输入 TTL 补充：`FSS4_CLOCK_TRUSTED=0` 时 `fss4_exec_now_epoch` 返回空，PR3 `expiresAt`/`expiresAtEpoch` 为 null，Plan 确认必返 `EXPIRED`。输入 TTL 检查在 `now_ep` 非空且 `CLOCK_TRUSTED != 0` 时要求 `createdAtEpoch <= now_ep < expiresAtEpoch`，否则报 `EXPIRED`（`path:"inputHandle"`, `retry:"preview"`, `writes:0`）；`now_ep` 为空时不做过期比较。

## 8. #104 接口、格式与安全规则

### 8.1 方法清单与字段

所有请求为严格 `{v:1, method, kind:"request", data}` 信封，拒绝重复键、未知键、错误类型。

1. `input.stage`
   - `data`：必需 `{uploadId, format, byteCount}`，可选 `filename`。
   - `uploadId`：匹配 `^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$` 且不含 `..`，定位 `<FSS4_UPLOAD_DIR>/<uploadId>`（或 `FSS4_UPLOAD_MAP_FILE` 映射的绝对路径，映射键值拒绝 `..` 和符号链接）。源文件本身和祖先不能是符号链接。`filename` 只做 basename 校验（禁 `/`、`\`、`..`），从不参与选文件。
   - `format`：`json|legacy|auto` 提示；**实际格式由内容决定**（首个非空白字符 `{`/`[` 按 JSON 严格校验，否则按旧文本严格校验），响应 `format` 为实际结果 `"json"|"legacy"`，文件名后缀无效。
   - `byteCount`：uint 且等于磁盘实际字节数（不符 `INVALID_INPUT` `path:"byteCount"`）。
   - 隔离复制：`${FSS4_TXN_DIR}/inputs/<handleHash>.data`（原始字节不变，0600）和 `<handleHash>.json`（0600）。`handleHash` 为 64hex，响应 `inputHandle` 为 `"F"+handleHash`。响应 `data` 恰好 5 键：`inputHandle, fileDigest, format, byteCount, expiresAt`。磁盘记录与 `jq` argv 不含原始 `inputHandle`。
   - 元数据字段：`schema:1, kind:"fss4-input-record", handleHash, operatorId, fileDigest, format, byteCount, createdAtEpoch, expiresAtEpoch, bootId, payloadFile, consumedBy`。句柄一次消费，绑定操作者、`bootId`、TTL 300s。stage 不写业务 store、不建任务。

2. `input.preflight`（只读；别名 `backup.preflight` 响应 `method` 与请求一致）
   - `data` 恰好 `{inputHandle}`。核验记录归属操作者、未消费、TTL、bootId、暂存文件 sha256（不符 `INPUT_CHANGED`）后解析。
   - **绝不写 `${txn}` 下任何文件，也不改 store/guard**（目录树与 store 字节前后完全一致）。
   - 响应 `data` 恰好 14 键：`inputHandle, fileDigest, format, byteCount, pkgType, state, allowed, summary, issues, losses, quarantinedNodeIds, filteredKeys, defaultsApplied, businessWrites(=0)`。
   - `state`/`allowed` 精确一致：`error` issue 数 > 0 ⇒ `allowed=false, state="invalid"`；`error=0` 且 `warning>0` ⇒ `allowed=true, state="needs_review"`；`error=0` 且 `warning=0` ⇒ `allowed=true, state="ready"`。
   - `issues` 元素恰好 `{code, path, severity}`，`code` 匹配 `^[A-Z0-9_]{1,64}$`，`path` 为安全静态字段路径，`severity` ∈ `error|warning`。
   - `summary` 恰好 17 键（与 `fss4-backup.js` 白名单一致）：`format, storageSchema, nodeCount, order, nodes, current, failover, mode, dns, fallback, front, ipv6Node, acl, references, preferences, capabilities, oldProgram`。
     - `nodes` 每项恰好 `{locator, id, type, hasIdentity, sourceKind}`（`locator` 正整数、`id` 为对应十进制字符串、`type` 两位内数字串、`hasIdentity` 布尔、`sourceKind` ∈ `local|subscribe|other`）。不含 `password`、`server`、`identity` 原串或订阅 URL。
     - `references` 仅含固定 `ref_obj {value, binding}` 与安全枚举值；`acl` 仅计数与端口/模式摘要；`preferences` 仅 `{present, effective}` 结构；`capabilities` 为 `{pkgType, supportedTypes, fullOnlyTypes}`。
     - `oldProgram` 恰好 `{oldBinaryRecoverable: bool, oldDependencies: bool}`。
     - 不允许任何字符串包含 `://` 或换行，不允许出现凭据样式字段名（前端 `hasForbiddenKeyDeep`/`hasUrlString` 强制拒收）。
   - `losses` 为安全标签字符串；`quarantinedNodeIds` 为规范节点号字符串；`filteredKeys`/`defaultsApplied` 仅为配置键名。

3. `change.preview`（`backup.restore` / `backup.clear`）
   - `data` 同 PR1 7 键，`scope` 单元素（两 scope 互斥不可混用），`op` 必须 `"apply"`，`grantId` 非空合法 ID（二次确认；缺失 `GRANT_REQUIRED`）。可选 `FSS4_GRANT_FILE` 绑定 scope 时预览与 confirm 都校验 scope 与 `sha256(grantId)`（0600/0400 文件）。
   - `backup.restore`：`inputHandle` 必填非空，`changes` 为 `[]`；服务端复算 `Plan.changes` 为恰好两条：`{field:"backup.fileDigest", before:<preKvHash>, after:<inputFileDigest>}` 和 `{field:"backup.candidateDigest", before:<preKvHash>, after:<candidateKvHash>}`（前后皆 64hex 摘要）。
   - `backup.clear`：`inputHandle` 必须为 `null`；客户端 `changes` 为 `[]`（默认 `all`）或单条 `{field:"backup.clearMode", before:"none", after:"all"|"nodes"|"subscriptions"}`。服务端 Plan `changes` 恰好两条（`backup.clearMode` 保留 `before:"none"` 与合法 `after`，加 `backup.candidateDigest`）。前端 `validatePlanDataOut` 严格校验 `clearMode.before/after` 与摘要哈希。

### 8.2 解析与兼容语义

- **旧版文本语法**（绝不执行或 source）：允许空行、`#` 注释、`#!/bin/sh`、精确 `source /koolshare/scripts/base.sh`、`dbus set KEY=VALUE`。`KEY` 匹配 `^(ss|ssconf|fss)_[A-Za-z0-9_]+$`（≤128），重复 KEY 直接拒绝。`VALUE` 限单引号（仅 `'\''` 转义，单引号内 `$()` 等只是纯字符串数据，从不执行）、双引号（仅 `\"`/`\\`，禁 `$`/反引号）或无引号安全字符集。拒绝控制字符、未闭合引号、管道/分号/命令替换语法、非白名单行、零赋值行。UTF-8 与非 ASCII 值原样保留。
- **原生 JSON**：`format=="fancyss-backup"`、`schema_version` 为 `2`（数值或字符串），顶层键限导出器集合，`global`/`acl` 键名安全、值为标量非 null，`nodes` 键名安全、字段值标量或 null，`_id` 为无前导零正整数且不重复，`node_order` 与 `_id` 集合完全一致且不重复（保留显式顺序），拒绝 NUL 与路径穿越键名。gzip/tar/插件包清单拒绝为 `INVALID_INPUT`。
- 目标 `kv` 节点表示：`schema=2` 用 `fss_node_<id>`（紧凑节点 JSON 字符串）+ `fss_node_order`/`fss_node_current`/`fss_node_failover_backup`/`fss_node_next_id`/`fss_data_schema="2"`；`schema=1` 用 `ssconf_basic_<field>_<id>` + `ssconf_basic_node`/`ss_failover_s4_3`。两种源格式可写入两种目标 store schema。mock store `loadedKv` 在成功 `loaded` 后等于候选 `kv`，`loadedRevision` 只在完整读回通过后推进，`runEpoch` 同步 +1；未证实加载绝不前移 `loadedRevision`/`runEpoch`。
- 旧偏好缺键：`ss_basic_node_ipv4_only` 和五个优化键（`ss_basic_fw_batch_restore`、`ss_basic_fp_reuse_dnsmasq`、`ss_basic_fp_reuse_chnroute`、`ss_basic_fp_reuse_xray`、`ss_basic_fp_reuse_airport_dns`）缺键解释 `effective="0"` 并写 `"0"`（记入 `defaultsApplied`），显式 `"1"` 保留，`"0"`/`"1"` 以外值报 `INVALID_PREFERENCE_VALUE`。`ss_acl_default_port` 旧别名映射到 `ss_acl_default_ports` 并删除旧键；ACL 空串 `""` 保留；空备用 `""` 不回填首节点；`ss_basic_enable` 恢复后固定 `"0"` 不启用服务，`ss_basic_anytls_udp` 能力开关不随备份回填。版本键与 `fss_node_next_id` 保留。
- Full/Lite：Lite 支持类型 `0,1,3,4,5,8`；6/7/9 无活动引用时隔离保留数据进 `kv`（warning `FULL_ONLY_QUARANTINED`，列入 `quarantinedNodeIds`）；被活动引用指向时报 error `FULL_ONLY_ACTIVE_REF`（预览/预检同码阻断，零业务写）。未知协议类型 `UNSUPPORTED_PROTOCOL_TYPE` 阻断。

### 8.3 旧程序与依赖可用性（恢复点预检）

`fss4_backup_old_program_state` 解析 `{oldBinaryRecoverable: bool, oldDependencies: bool, ok: bool}`（`ok` 为两者皆真；`oldDependencies` 输入为非空数组表示缺失依赖列表时判 false，空数组判 true）：

- 输入源优先级：scopeState 字段（`.oldBinaryRecoverable`、`.oldDependencies` 或嵌套 `.oldProgram.*`，属于 mock 状态输入）→ TEST_MODE=1 下的 `FSS4_OLD_PROGRAM_FILE`/`FSS4_MOCK_OLD_PROGRAM_FILE`、`FSS4_OLD_PROGRAM_JSON` → TEST_MODE=1 下的 `FSS4_OLD_BINARY_RECOVERABLE`/`FSS4_OLD_DEPENDENCIES` 显式布尔值。缺省默认均为 true。
- `input.preflight`：不可用时 `summary.oldProgram` 如实给出布尔标志，`issues` 追加 `{code:"OLD_PROGRAM_UNAVAILABLE", path:"recovery", severity:"error"}`，`allowed=false, state="invalid"`。
- `change.preview`（`backup.restore`）：返回 `OLD_PROGRAM_UNAVAILABLE` Fault（`path:"recovery"`, `retry:"repair"`, `writes:0`），不持久化 Plan。
- 锁内 `precheck`：若可用性在预览后翻转，返回 `OLD_PROGRAM_UNAVAILABLE`（`writes:0`），零任务文件、零 inflight、零 store 写；恢复可用后同 Plan 同 requestId 可重试成功。
- 执行器写前自检：不可用则返回 `failed` Receipt（`failure.code="OLD_PROGRAM_UNAVAILABLE"`，`businessWrites=0`），绝不以“仅 kv 恢复成功”宣称旧程序/旧依赖已可用。

### 8.4 `backup.clear` 范围语义、DANGLING 阻断与非活动清理

三种模式均有独立恢复点与 `grantId` 二次确认，预览草稿取消零业务写：

- `all`：按 manifest 清空 `ss_basic_*`/`ss_acl_*`/节点存储等，保留 `ss_basic_version*`、`fss_node_next_id`、`fss_data_schema`，并写入 4.0 清空默认表（`ss_basic_enable="0"`、合法 `ss_basic_dns_plan`、节点 IPv4 与五个优化键 `"0"`），重置相关指针（与既有测试清单一致）。
- `nodes`：删除全部节点存储与节点指针并写入显式安全非节点占位（`fss_node_order=""`、`fss_node_current=""`、`ss_basic_shunt_default_node="NONE"` 等，保留全局非节点设置与规则/ACL）。
- `subscriptions`（严格模式）：
  - **schema1 + schema2 全字段来源识别与删除**：先汇总 `fss_node_<id>` 解析对象与所有 `ssconf_basic_<field>_<id>` 字段构造每个节点的完整字段视图；满足以下任一条件判为订阅节点：`_source == "subscribe"`、`_profile_id != ""`、`_source` 非空且非 `local/restore`、`_source_scope` 非空且非 `local`（schema1 键 `ssconf_basic__source_<id>` / `ssconf_basic__profile_id_<id>` / `ssconf_basic__source_scope_<id>` 都会映射到对应字段）。仅删除这些订阅 ID 的**全部** `fss_node_<id>` 和 `ssconf_basic_*_<id>` 字段（一个字段都不残留），并同步从 `fss_node_order` 过滤移除；本地节点（无来源字段或 `local`）的所有字段和全局非节点配置原样保留。
  - **活动引用/前置指向被删节点：DANGLING_* 阻断，绝不 loaded，也不静默改绑/重置活动指针**（`candidate.kv` 保留这些引用以接受问题扫描，`allowed=false`）：
    - 当前节点（`fss_node_current`/`ssconf_basic_node`）指向被删节点 → `DANGLING_CURRENT_REF`（`path:"node_current"`）；
    - 备用（`fss_node_failover_backup`/`ss_failover_s4_3`）指向被删节点 → `DANGLING_FAILOVER_REF`（`path:"node_failover_backup"`）；
    - 兜底 `ss_basic_shunt_default_node`、前置 `ss_basic_shunt_default_dialer_node`、IPv6 `ss_basic_proxy_ipv6_node` 或活动 WebRTC（开关 `1` 且 action `proxy`）的 `ss_basic_block_webrtc_node` 指向被删节点 → `DANGLING_NODE_REF`（`path` 为对应字段名）；
    - 启用规则（`enabled` 非 `0`/`false`）的活动槽位（`target_node_id`、`dialer_node_id`、`ipv6_dialer_node_id` 或 `ipv6_mode=="node"` 时的 `ipv6_node_id`）指向被删节点 → `DANGLING_RULE_REF`（`path:"ss_basic_shunt_rules"`）；
    - **剩余本地/保留节点的 `_dialer_proxy`（前置代理链，含 schema1 `ssconf_basic__dialer_proxy_<id>` 和 schema2 节点 JSON `_dialer_proxy`）指向被删节点 → `DANGLING_DIALER_REF`**（`path:"_dialer_proxy"`），绝不产生带悬空 `_dialer_proxy` 的 `loaded`。
    - 这些阻断在 `change.preview` 返回 `DANGLING_*` Fault（`writes:0`，零业务写），在锁内 `precheck` 返回同码 `writes:0` Fault（零任务记录/零 store 写）。`ss_basic_shunt_rules` 无法解析时报 `INVALID_SHUNT_RULES` 阻断。
  - **非活动引用明确清理并记录**（只在确认上述活动槽位无阻断后才会落盘；清理规则如下）：
    - 非活动 WebRTC（开关非 `1` 或 action 非 `proxy`）的 `ss_basic_block_webrtc_node` 若指向被删节点 → 置为 `""`，标签 `"ss_basic_block_webrtc_node"` 记入 `clearedInactiveRefs`。
    - 禁用规则上的节点槽位，以及任意规则中**非活动槽位**（如 `ipv6_mode != "node"` 时的 `ipv6_node_id`）若指向被删节点 → `target_node_id` 置 `"NONE"`，`dialer_node_id`/`ipv6_node_id`/`ipv6_dialer_node_id` 置 `""`，对应 `*_identity` 伴随字段若存在一并置 `""`；记录 `"rule.<field>"` 标签。规则未改动时 `ss_basic_shunt_rules` 字符串原样保留；有改动时保持原编码（原值为裸 JSON 数组则仍写紧凑 JSON，原为 base64 则仍写 base64）。
    - `clearedInactiveRefs` 记录位置：`summary.clearedInactiveRefs`（clear 构造器输出）→ meta sidecar → `plan_rec.clearedInactiveRefs` 和持久任务 `.clearedInactiveRefs`（字符串数组，仅字段标签，无凭据）。

### 8.5 五种故障与补偿结果（#104）

补偿只处理本次相对前镜像变化的键集合（`changed_keys.json`），逆序恢复并回读核对 `kv` 与前镜像一致且 `loadedKv`（旧运行）未变，要求每次写前 store 哈希等于上次写入的预期哈希（有外部写入则不盲覆盖），持久值恢复产生新 `savedRevision`。

| `FSS4_FAULT`（TEST_MODE=1） | Receipt 结果 | 存储 / 保护 / 清理 |
| --- | --- | --- |
| `pre_write`（兼容 `prewrite/before_write/prepared`） | `failed`，12/12，`guardState=unchanged`，`rollback=not_required`，`nextAction=preview` | store 字节不变，`businessWrites=0`，`runs` 不增，输入未消费且 `.data` 保留，同 Plan 新 requestId 可重试，不阻断后续 |
| `mid_write` / `rollback_ok`（部分写后逆序回退成功） | `old_running`，saved=14/loaded=12，`guardState=restored`，`rollback=restored` | 磁盘 `kv` 精确等于前镜像，`loadedKv` 不变，`stepLog` 含 rollback 与 compensated 记录，guard 不残留阻断 |
| `rollback_fail`（或 `FSS4_FAULT_SPEC` `undo:false`/`readback:false`） | `protected`，loaded=null，saved 取当前 store，`guardState=active`（guard 写失败则 `unknown`），`rollback=failed` | 残留如实呈现，前镜像保留，`retainSnapshot=true`，任务与 guard 阻断新写 |
| `load_fail` | `protected`，saved=13、loaded=null、`runEpoch` 不前移，`guardState=active`（guard 写失败则 `unknown`） | store `loadedRevision`/`loadedKv` 不前移，guard 统一阻断包括 `dns.plan` 在内的新写；新写返回 `CONFLICT` `reconcile` |
| `reply` | 已在磁盘持久化并复读确认 `loaded` 后进程 `exit 75`、stdout 空、stderr 空 | 输入 `.data` 已清理，`executor.runs=1`，`change.query` 原号得 `loaded`，原 confirm 重放原回执不重跑 |

## 9. 前端/Node `fancyss/res/fss4-backup.js` 契约

- 导出常量含 `STAGE_METHOD, PREFLIGHT_METHOD('input.preflight'), PREFLIGHT_ALIAS_METHOD('backup.preflight'), PREVIEW_METHOD, RESTORE_SCOPE, CLEAR_SCOPE, SCOPE_NAMES, CLEAR_MODES, PLAN_KEYS, PREFLIGHT_KEYS`。
- 构造器：`makeStageRequest`、`makePreflightRequest`、`makePreviewRequest`、`makeRestorePreviewData`、`makeClearPreviewData`（保留传入字段，未知字段由 `check*` 校验拒绝而非静默裁剪）。`checkPreviewData` 限定 `op==='apply'`、单 scope、restore `changes=[]` 且 `inputHandle` 非空，clear `inputHandle=null` 且 `changes` 最多一条合法 `backup.clearMode`（`before:'none'`，`after` 属于 `all|nodes|subscriptions`），`grantId` 非空 ID。
- `validatePreflightDataOut` 执行 §8.1 的 14 键、`summary` 17 键、`nodes` 5 键严格白名单、安全字段类型/正则、禁止凭据键名与 URL/换行、`oldProgram` 布尔值、以及精确 `state`/`allowed` 公式。任一不符返回 false（适配器把它转换为本地 `INVALID_RESPONSE`，不透传坏字段）。
- `validatePlanDataOut` 校验 12 键 Plan、哈希格式、恰好两条备份摘要 changes、restore/clear 字段集合、以及 `clearMode` 的 `before==='none'`、`after` ∈ `CLEAR_MODES`，拒绝 `changes/effects` 中的 URL。
- `validateResponse` 对 `change.preview` 的 `kind:'error'` 额外要求 `data.retry` 只能是 `'preview'` 或 `'repair'`（上游返回 `retry:'query'` 等一律判无效响应）。
- `createBackupAdapter({transport, capabilities, send})`：
  - `stage`/`preview`/`confirm` 需要全部 5 项传输能力；`preflight`/`query` 需要 3 项只读查询能力（`authenticated, sameOrigin, queryableResponse`）。能力不足不发 `send`，返回 `TRANSPORT_UNAVAILABLE`。
  - 预览的本地/远端错误 retry 规则：本地 `INVALID_REQUEST` 用 `retry:'repair'`；`INVALID_RESPONSE` 用 `retry:'preview'`；preview 传输失败返回 `TRANSPORT_UNAVAILABLE` 且 `retry:'preview'`。这些 preview 错误在 `requestId` 为 null 时都绝不出现 `retry:'query'`。confirm 传输失败不自动重发，返回 `retry:'query'` 且携带原 `requestId`，由调用方 `queryOriginal` 查原号。
- `createDraftSession()`：纯本地草稿。`addStage` 只登记不自动选择；`selectInput` 显式选择并校验可选摘要（失败返回 `INPUT_CHANGED` 且不覆盖当前选择）；`buildPreviewRequest` 只使用当前选中 `inputHandle`；`cancel()` 只清本地意图，返回 `{cancelled:true, businessWrites:0, draftKept:false}`，从不调用 `send`/文件/DBus。

## 10. CI 与验证清单（冻结文档对齐实际）

`.github/workflows/build-release.yml` 已登记：
- `sh -n` 覆盖 `ss_fss4_snapshot.sh`、`ss_fss4_change.sh`、`ss_fss4_txn.sh`、`ss_fss4_exec.sh`、`ss_fss4_backup.sh`、`ss_fss4_shunt.sh`、`ss_fss4_dns.sh`、`ss_fss4_update.sh` 等。
- `tests/test_fss4_backup.py`（**39 组**）：普通、`FSS_TEST_BUSYBOX=/usr/bin/busybox`、`FSS4_BUSYBOX_APPLETS=1 FSS_TEST_BUSYBOX=/usr/bin/busybox` 三种模式。
- `tests/fss4_backup.js`：普通、`FSS_TEST_BUSYBOX=/usr/bin/busybox FSS4_BACKUP_JS_BUSYBOX=1`、`FSS4_BUSYBOX_APPLETS=1 FSS_TEST_BUSYBOX=/usr/bin/busybox FSS4_BACKUP_JS_BUSYBOX=1` 三种模式（CI 已登记对应行）。
- 同文件已保留 #124–#126 各自的 Python 三模式测试与 Node 测试行，以及基线回归：
  - `test_fss4_change_preview.py`（PR1，19 组）普通与 BusyBox 模式、`node tests/fss4_change.js`；
  - `test_fss4_txn.py`（PR2，39 组）普通、BusyBox、BusyBox applets 三模式、`node tests/fss4_txn.js`；
  - `test_fss4_snapshot.py`（#106，24 组）普通与 BusyBox 模式；
  - #124/#125/#126 对应测试脚本（由各自插件任务维护）。

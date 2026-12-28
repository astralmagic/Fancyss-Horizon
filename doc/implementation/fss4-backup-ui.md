# Fancyss Horizon 4.0 旧版与 JSON 备份、恢复预检与清空保护（Issue #104）

## 1. 架构概览

`fancyss/res/fss4-backup-ui.js`（纯 ES5 UMD：`window.Fss4BackupUi` / `module.exports`）为 `维护 → 备份与恢复`（`#backup` / `#fss4-page-backup-restore`）提供四分区只读预检与受保护工作台，复用：

- `#107 PR3` 客户端模型 `fancyss/res/fss4-backup.js`（`Fss4Backup.createDraftSession` / `createBackupAdapter` / `validatePreflightDataOut`），保持其既有公开接口与 `tests/fss4_backup.js` 零破坏。
- `#81` `Fss4Roles`（角色与迁移预检、`editionSummary`）、`#89` `Fss4Reference`（生命周期预检字段与订阅节点识别）、`#106` `Fss4Refs`（能力矩阵与引用计划）、`#82` `Fss4Drafts`（未应用草稿检测、独立导出任务封装与恢复对比草稿）、`#107` `Fss4Txn`（回执校验与四态视图）。
- `Module_shadowsocks.asp` 通过零控件挂载容器 `#fss4-backup-root` / `#fss4-backup-main`（无静态表单元素、无 `data-fss4-hash`）与 `#fss4-backup-page-script` 挂载至 `#fss4-page-backup-restore`，并在 `init()` 与 `get_dbus_data()` 中接入 `fss4_backup_ui_sync_from_dbus()`（用户存在未提交上传/恢复/清空状态时跳过重建以防丢失；`dbusSignature()` 仅保留 SHA-256 摘要，不在页面状态中留存明文键值）。
- `build.sh` 允许打入 `fss4-backup.js` 与 `fss4-backup-ui.js` 客户端只读模型与页面脚本；服务端模拟写执行器 `ss_fss4_backup.sh` 保持严格排除在发布包外。

## 2. 3.6.10 6 项控件与动作对照

| 3.6.10 项 | 原控件 / 动作锚点 | 4.0 `#backup` 归属与约束 |
| --- | --- | --- |
| 恢复配置文件 | `ss_file` | 恢复预检区专用文件选择与拖放入口；按内容只读解析，不依赖文件名后缀 |
| 导出旧版兼容配置 | `download_route_file(1)` | 导出与打包区（`legacy`）：仅导出已保存版本，列明 4.0 有损项并支持无快照拦截（S106-04） |
| 导出新版 JSON 配置 | `download_route_file(12)` | 导出与打包区（`json`）：仅导出已保存版本，无损保留 2/8/41 顺序、身份、ACL 与双栈语义 |
| 清空配置 | `remove_SS_node` | 危险操作区（`danger`）：区分仅删节点（`#nodes`）、仅删订阅节点（`#profiles`）与清空全部 |
| 打包插件 | `download_route_file(2)` | 导出与打包区（`package`）：明确标注 `restorableAsConfig=false`，严禁误标为可恢复配置 |
| 恢复配置 | `upload_ss_backup` / `restore_ss_conf` | 冲突与恢复点区（`conflicts`）：绑定 `(uploadId, inputHandle, sha256 fileDigest, baselineRevision)` |

## 3. 双格式无损 / 有损预检与 3.6.10 兼容规则

1. **纯内容识别与受限解析**：拒绝插件 `.tar.gz`（gzip 魔数 / NUL / `format: "fancyss-package"`）、截断 JSON、重复 JSON 键、非法 `dbus set` 行、命令注入与坏 Base64，写入恒为 `0`，错误信息绝不回显原始文件内容或敏感凭据。
2. **完整差异矩阵**：对照方案与主模式、节点数与 `2/8/41` 顺序、系统 / 备用 / 兜底 / 前置 / 规则顺序 / 双栈 / WebRTC、严格对齐 `fss4-acl.js` 的 3.6.10 ACL 分类（显式 `match='mac'` + 空 IP 为合法空 IP 仅 MAC；`match=''` + 空 IP 判为无效 `missing_ip`；`match='ip_mac'` + CIDR 判为 `HOST_REQUIRED`；同 MAC 双仅 IP；单 IP 组合）、`ss_basic_node_ipv4_only` 与纯 AAAA 节点、DNS 主方案、订阅与计划（脱敏）。旧版兼容 `.sh` 序列化与 `ss_node_common.sh` 保持一致（剥离 `_*` 内部键并对旧版密码/JSON 字段做 Base64 编码）。
3. **5 项内部优化开关**：`ss_basic_fw_batch_restore` 与 4 项 `ss_basic_fp_reuse_*` 缺键按 `0`（`00000`）解释，不展示为普通设置，绝不因回填自动启用。
4. **有损差异与默认 `NO_SNAPSHOT` 守卫**：旧版兼容导出自动检测 `explicitFollow`、`specialTargetBinding`（`direct`/`reject`/`NONE`）、`identityMetadata` 与 `customNodeOrder`，无已验证恢复点时默认返回 `NO_SNAPSHOT` 阻止导出；恢复侧有损差异必须显式确认（撤回确认将拦截提交）。

## 4. 双上传隔离、冲突保护与清空保护

- **双上传与摘要绑定（S107-19）**：每次上传分配独立 `uploadId` / `inputHandle` / SHA-256 `fileDigest` / `baselineRevision`。并行上传第二份文件不会隐式切换当前选中项（`chooseLatest=false`）；更换选中文件后旧计划立即失效；摘要不符直接返回 `DIGEST_MISMATCH` / `INPUT_CHANGED`（`writes=0`）。
- **未应用草稿与恢复点门禁**：与 `#82` 草稿冲突时渲染脱敏后的草稿 vs 导入逐项差异并以 `UNAPPLIED_DRAFT_CONFLICT` 阻止直接提交，要求用户明确选择“返回处理现有草稿 / 保留现有版本 / 确认以备份建立恢复草稿”（传入脱敏后的目标候选 `candidateKv` 至 `createRecoveryComparisonDraft`，不以 `savedKv` 自比且不产生未改动敏感键假差异）；执行前核验独立恢复点、磁盘空间预算与旧程序依赖，绝不先清空再校验；`#81`/`#89`/`#106` 检查诚实报告 `loadedKnown=false`（无实证绝不伪造已加载）并将阻塞项汇入预检结果；恢复成功后执行真实引用重检（存在未解决活动引用时升级为 Fail-Closed `protected` 并链接 `#main`）。
- **清空保护**：明确分流 `nodes`（`#89` → `#nodes`）、`subscriptions`（`#89` → `#profiles`，同步检查活动分流规则、活动 WebRTC 与本地节点 `_dialer_proxy` 引用）与 `all`（6 类影响清单 + 仅确认清空时套用 4.0 新装默认值 + 保留受限恢复点）；处于 `protected` / 需对账状态时禁止清空；经步骤 1 范围提示 → 步骤 2 二次确认 → 可取消待应用草稿（放弃时 `writes=0`，配置完整不变）→ 确认回读已保存/已加载版本、清空后节点清单（`savedNodeCount=0`）与停用状态（`ss_basic_enable=0`）。
- **全链路脱敏**：`redactText` + 递归 `redactTree` + `getSanitizedKv()`（递归解码脱敏 `j1:<b64>`、Base64 `ss_dnsmasq` / `ss_subprof_*` / Schema 1 密码与 JSON 键，保留 `ss_subprof_ids`）覆盖所有公开导出（含 `parseBackupContent` 脱敏包装）、ViewModel、差异、导出元数据、错误提示、`#82` 草稿写入与 DOM（零 `.innerHTML`，纯 `textContent`）。

## 5. 12 项阶段 0 用例索引覆盖

| 用例 ID | 覆盖场景 | 验证位置 |
| --- | --- | --- |
| `S106-02` | 3.6.9 缺键（`nodeV4Only`/ACL match/5 项优化）按 `false/auto/00000` 解释，写入 `0` | `tests/fss4_backup_ui.js` #5 |
| `S106-03` | 3.6.9/3.6.10 顺序 `[2,8,41]` 与旧模式 `3` 回读，不自动启用 | `tests/fss4_backup_ui.js` #5 |
| `S106-04` | 有损旧版兼容导出在无已验证快照时返回 `NO_SNAPSHOT`（`export=false`，含大小写令牌） | `tests/fss4_backup_ui.js` #3 |
| `S106-10` | 写入/发布前中断保持旧配置活跃、零半成品 | `tests/fss4_backup_ui.js` #9b |
| `S106-12` | 注入坏 Base64 / 重复顺序 / 缺失节点 → `invalid`、`autoRepair=false`、`writes=0` | `tests/fss4_backup_ui.js` #4 |
| `S106-14` | 降 Lite 时非活动 Full 专属节点（6/7/9）隔离保留且不启用 | `tests/fss4_backup_ui.js` #6 |
| `S106-15` | 回 Full 时同号本地占号触发 `MERGE_CONFLICT`（`overwrites=0`） | `tests/fss4_backup_ui.js` #6 |
| `S107-13` | 受理后写前断电（`pre_write`）→ `failed`、`writes=0`、无自动重放 | `tests/fss4_backup_ui.js` #9b |
| `S107-17` | 旧格式与原生 JSON 双向恢复 + `2/8/41` 顺序 + 3.6.10 ACL/AAAA + 恢复后引用重检 | `tests/fss4_backup_ui.js` #9a |
| `S107-18` | 恶意脚本 / 截断文件 / 插件包 / 空间不足（`NO_SPACE`），零清空 | `tests/fss4_backup_ui.js` #4, #9f |
| `S107-19` | 双上传并行隔离、切换失效旧计划与摘要绑定（`DIGEST_MISMATCH`/`INPUT_CHANGED`） | `tests/fss4_backup_ui.js` #7, #9e, `tests/fss4_page_backup_ui.js` |
| `S107-20` | 清空回退失败（`readback:false, undo:false`）→ `protected`、保留快照、保持停用、链接 `#main` | `tests/fss4_backup_ui.js` #9d |

## 6. 分层验证口径

| 验证层级 | 状态 | 范围与证据 |
| --- | --- | --- |
| 源码与单元测试（Linux Podman） | 已测（通过） | `node --check`、`tests/fss4_backup.js`、`tests/fss4_backup_ui.js`（default / BusyBox / BusyBox applets 实壳联动）、`tests/fss4_page_backup_ui.js`、`tests/fss4_nav.js`、`tests/fss4_page_maintenance.js`、`tests/proxy_form_save.js`、`tests/node_edit_save.js`、`tests/test_security_fixes.py` |
| 四包构建与打包回归（Linux Podman） | 已测（通过） | `sh -n build.sh && bash -n build.sh`、`tests/test_fss4_roles.py`、`tests/test_fss4_acceptance_baseline.py`、`tests/test_fss4_maintenance.py`（HND / HND v8 Full & Lite 四包 allowlist、`fss4-backup.js` + `fss4-backup-ui.js` 字节一致、`ss_fss4_backup.sh` 排除、15 shards / 17 ≤ 20 PR 并发任务） |
| 实机运行加载与硬件验收（Router Hardware） | **未测** | 需真机 HND / HND v8 固件环境单独记录提交、包摘要、机型固件、存储格式与恢复证据 |

## M2 文件切换与预检

选择或拖入新文件时，立即撤销旧恢复计划和有损确认。等待读取也视为未完成编辑。取消、保留当前配置或重新选取其他已暂存文件后，旧读取结果不再生效。暂存及预检须与所选文件的摘要、字节数和格式相符，预检句柄必须匹配。远端计划须匹配范围、版本、运行代际及文件摘要或清空方式。无有效回执时停止，保留原配置，重新预检。已发出任务仍走原号查询。

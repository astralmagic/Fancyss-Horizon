# Fancyss Horizon 4.0：定时重启、性能选项与启动检查作用域（Issue #105）

> 对应路由：`维护 → 定时重启（#cron / #fss4-page-cron-reboot）`、`维护 → 性能与启动（#core / #fss4-page-perf-startup）`。
> 核心实现：[fss4-cron-core.js](file:///fancyss/res/fss4-cron-core.js)（纯 ES5 UMD `window.Fss4CronCore` / `module.exports`），宿主挂载于 [Module_shadowsocks.asp](file:///fancyss/webs/Module_shadowsocks.asp)。

## 1. 架构与边界

- **双路由共享状态机**：`createCronCoreCenter(options)` 统一管理 `#cron` 与 `#core` 的表单草稿、已保存快照、定时任务读回与诊断模型，经 `mountCronCoreRoutes` 分别挂载到 `#fss4-cron-main`（托管至 `#fss4-page-cron-reboot`）与 `#fss4-core-main`（托管至 `#fss4-page-perf-startup`）。
- **严格无副作用 DOM 与脚本约定**：
  - 全量纯 ES5、零 `.innerHTML`、零内联事件、零 Web Storage、零静态 ASP `<input>`/`<select>`/`<textarea>`、零 `data-fss4-hash`、零遗留 `push_data`/`set_cron`/`dummy_script` 调用。
  - 空 DBus 启动不自动创建 `#82` `Fss4Drafts` 会话、不伪造虚构版本（默认 `savedRevision: 0`、`loadedRevision: null`）；仅在用户显式编辑并暂存 `#core` 偏好时写入已脱敏差异。
  - 页面启动脚本 `#fss4-cron-core-page-script` 采用每包裹令牌（`wrapToken`）闭包守卫的 `unwrapHistory()`，支持外层叠加包裹与乱序卸载后重初始化且不重复触发 `syncRoute()`。
  - 所有对外返回值、预览、差异、ViewModel、错误文本、脱敏 KV（`getSanitizedKv()`、`ss_basic_custom` 先脱敏再 Base64 编码）与 `#82` 草稿写入均经 `redactText` / `redactTree` 递归脱敏。

## 2. 3.6.10 全部 18 项对照清单

### 维护 → 定时重启（`#cron`，11 项）

| # | 原控件 / 动作锚点 | 控件类型 | 作用域与处理规则 |
| --- | --- | --- | --- |
| 1 | `ss_reboot_check` | 下拉（`0`–`5`） | `0` 关闭、`1` 每天、`2` 每周、`3` 每月、`4` 每隔、`5` 自定义；切换仅展示必要项，隐藏字段原样保留 |
| 2 | `ss_basic_week` | 下拉（`1`–`7`） | 一至日；保留历史 `0` 并按 cron 周日解释 |
| 3 | `ss_basic_day` | 下拉（`1`–`31`） | 1日–31日；短月（2/4/6/9/11 月）跳过不存在日期 |
| 4 | `ss_basic_inter_min` | 下拉（`1/5/10/15/20/25/30`） | 隐藏时分；保留后端 `1`–`59` 历史非档位值并说明 |
| 5 | `ss_basic_inter_hour` | 下拉（`1`–`12`） | 按整点 `0 */H * * *` 执行并隐藏时分；保留后端 `1`–`23` 历史值 |
| 6 | `ss_basic_inter_day` | 下拉（`1`–`30`） | 附带时分 `${min} ${hour} */D * *`；保留后端 `1`–`31` 历史值 |
| 7 | `ss_basic_inter_pre` | 下拉（`1`/`2`/`3`） | 分钟 / 小时 / 天 |
| 8 | `ss_basic_custom` | 文本（逗号分隔 `0`–`23`） | DBus 沿用 Base64 编码读写；拒绝空值、非数字/注入字符、越界及重复小时 |
| 9 | `ss_basic_time_hour` | 下拉（`0`–`23`） | 0时–23时 |
| 10 | `ss_basic_time_min` | 下拉（`0`–`59`） | 标准选项 `0`–`59`；保留旧版 ASP 历史 `60` 分并提示 `ss_reboot_job.sh` 仅接受 `0`–`59` |
| 11 | `set_cron(1)` | 操作（保存计划） | 仅保存重启计划字段，与「立即重启插件」完全分离 |

### 维护 → 性能与启动（`#core`，7 项）

| # | 原控件锚点 | 类别 | 作用域、条件限制与生效方式 |
| --- | --- | --- | --- |
| 12 | `ss_basic_mcore` | 性能选项 | 仅 ShadowsocksR (SSR) 且非 arm 2.6 内核；需下次启动/完整重启生效；切页不改写其他协议偏好 |
| 13 | `ss_basic_tfo` | 性能选项 | SS / V2Ray / Xray 全局 TFO（写入 `tcp_fastopen=3`），与 Hysteria2（`ss_basic_hy2_tfo_switch`）及单节点协议 TFO 完全分开；在 `arm` 或非适用协议（HY2/Trojan/SSR）下显式区分已保留用户偏好与当前运行不适用条件；需完整重启生效 |
| 14 | `ss_basic_shunt_hot_reload` | 性能选项 | 仅模式 7（Xray 分流）；严格对齐 `ss_node_shunt.sh::fss_shunt_needs_ipv6_inbound` 与 `ss_shunt_hot_reload.sh::hot_has_dedicated_ipv6`，明确展示适用协议、能力限制、预计动作与实际降级原因（非模式 7、独立 IPv6 入口 `tproxy-in-v6` / 全局 IPv6 出口 `node`/`reject`/`direct` / 规则级 IPv6 `node`/`reject`、IPv6 `WAIT_STATE=waiting`、helper 节点依赖、Xray API 未就绪、需完整重启键变更） |
| 15 | `ss_basic_nonetcheck` | 启动跳过 | 明确标注「跳过」网络可用性检测（`check_internet`）；展示失去的 WAN 连通性/认证门户证据 |
| 16 | `ss_basic_nochnipcheck` | 启动跳过 | 明确标注「跳过」国内出口 IP 检测（`check_chn_public_ip`）；展示失去的国内公网出口核对证据 |
| 17 | `ss_basic_nofrnipcheck` | 启动跳过 | 明确标注「跳过」代理出口 IP 检测（`check_frn_public_ip`）；展示失去的代理出口连通性与归属证据 |
| 18 | `ss_basic_noruncheck` | 启动跳过 | 明确标注「跳过」非强制程序启动检测（`detect_running_status`）；无法绕过带 `force` 标记的强制检测（如 Xray `23456` 端口） |

## 3. Cron 表达式一致性与路由器日历步进语义

- **表达式与校验一致性**：`buildCronExpression` 与 `validateCronSchedule` 严格对齐 [ss_reboot_job.sh](file:///fancyss/scripts/ss_reboot_job.sh#L51-L85) 与 [ssconfig.sh](file:///fancyss/ss/ssconfig.sh#L12478-L12512)，并补充自定义小时去重检查（`DUPLICATE_CUSTOM_HOUR`）。
- **BusyBox `crond` 日历与 DST 推算（`computeNextRun`）**：
  - 显式解析路由器时区（如 `CST-8 (UTC+08:00)`、固定偏移 `UTC±HH:MM`、标准 POSIX TZ DST 规则如 `EST5EDT,M3.2.0/2,M11.1.0/2` 及常见 IANA DST 时区 `America/New_York` / `Europe/London` 等），不依赖浏览器本地时区。
  - **夏令时春跳与未知时区诚实处理**：春跳不存在的本地时刻（如美东春跳日 `02:30`）自动跳过并记录于 `skippedDstGaps`，绝不承诺执行；未登记/无法解析的未知时区标记 `tzKnown: false`、`nextRunConfidence: 'unconfirmed'`、`nextRun: null`，拒绝静默按 `UTC+08:00` 编造结果。
  - **跨日 / 跨小时对齐**：`*/25` 分钟每小时 `:00` 对齐（`:50 → 下一小时 :00` 仅相隔 10 分钟）；`0 */5 * * *` 每日 `00:00` 对齐（`20:00 → 次日 00:00` 仅相隔 4 小时）。
  - **短月与月末跳过**：每月 31 日跳过 2/4/6/9/11 月；每月 29/30 日跳过无该日期的 2 月；按 BusyBox `crond` `ParseField(cl_Days, 32, 0)`，`*/D` 匹配当月 `day % D == 0` 的日历日并在跨月时重新计数，绝不承诺不存在的日期（如 2 月 30/31 日）。
- **单任务不变量与生命周期默认**：新装与清空后共用同一默认表（清空过时 cron 键为关闭），升级保留旧值；任意启用模式保存后 `ss_reboot` 任务最多 1 条，关闭后 0 条；绝不修改订阅计划（`ss_node_update`）、规则更新计划（`ss_rule_update`）、方案版本、活动出口或五项内部优化键。

## 4. 保存计划与立即重启分离

- **保存定时重启计划（`saveSchedule` / `queryScheduleSaveTask`）**：仅限定 `cron.reboot` 范围，支持 `requestId` / 在途 / 断线去重与失败回滚保护，不提交 `#82` 其他页草稿，不触发立即重启；校验或执行失败时精准定位字段且绝不覆盖已保存计划。
- **立即重启插件（`requestImmediateReboot` / `confirmImmediateReboot`）**：
  - 必须经过独立中断确认，仅按**已保存版本**（`savedRevision`）执行，绝不应用未提交草稿。
  - 服务已停用时直接拦截（`SERVICE_STOPPED_CANNOT_REBOOT`）。
  - 与进行中的订阅/更新任务冲突时，按策略明确拒绝（`TASK_COLLISION_REJECTED`）或排队等待（`TASK_COLLISION_QUEUED`），不并发执行。
  - 在 `requestImmediateReboot` 与 `confirmImmediateReboot` 两侧均按 `requestId`、已打开确认句柄及在途任务去重；WS 断线重连通过 `reconnectRebootTask(requestId)` 原号查单，最多执行 1 次，完成后展示进程、实际路径、失败原因与 `#main` 恢复入口。

## 5. 五项内部优化键（只读诊断面板）

键清单：`ss_basic_fw_batch_restore`、`ss_basic_fp_reuse_dnsmasq`、`ss_basic_fp_reuse_chnroute`、`ss_basic_fp_reuse_xray`、`ss_basic_fp_reuse_airport_dns`。

- **生命周期默认表**：新装（`buildFreshInstallDefaults`）与清空后（`buildPostClearDefaults`）共用同一默认表，五项均为 `0`；升级保留已明确的值，缺键按 `0`（关闭）解释且不回写。
- **只读诊断约束**：`#core` 仅展示每项的 `disabled`（未启用）/ `hit`（命中复用）/ `invalidated_rebuild`（失效重建）及重建原因（WAN 重拨、配置变化、进程失效、监听异常、集合漂移等），支持全关、单开与组合开状态诊断；**不提供普通一键开启**，调用 `setCoreField` 写入任一内部键返回 `INTERNAL_OPT_READ_ONLY`。任何默认推广须独立依据 `#93` 实测结果。

## 6. 启动跳过开关与强制检查边界

- 启用任一跳过开关后，对应启动检查状态标记为 `skipped_by_user`（`passed: false`、`sample: null`、`fabricatedSample: false`），**绝不伪造通过/成功样本**，并明确提示失去的证据。
- 四项强制保护不可被任何启动跳过开关绕过：`commit_readback`（`loadedRevision` 提交回读）、`fail_closed_guard`（Fail-Closed 保护与回滚）、`forced_process_ready`（脚本 `force` 进程/端口检查如 Xray `23456`）、`router_env_prereq`（路由模式 `sw_mode=1` 与 JFFS 前置）。
- 进程检测模式（`ss_basic_status_mode`）提供合法 `Fss4Nav` 参数链接直达 `#checks`（`#91`）。

## 7. 分层验证记录

| 验证层级 | 状态 | 覆盖范围与说明 |
| --- | --- | --- |
| 源码单元与契约测试（Linux Podman `localhost/fss4-test:ubuntu24`） | **通过** | `sh -n build.sh`、`bash -n build.sh`、`sh -n fancyss/scripts/ss_reboot_job.sh`、`node --check fancyss/res/fss4-cron-core.js`、`node tests/fss4_cron_core.js`（默认 shell 与 BusyBox `ash` 真实 `ss_reboot_job.sh` 表达式校验双通过）、`node tests/fss4_page_cron_core.js`、`python3 tests/test_ipv4_startup_probe.py -v`（7/7）、`python3 tests/test_partial_reload.py -v`（27/27）、`node tests/proxy_form_save.js`、`node tests/node_edit_save.js`、`python3 tests/test_security_fixes.py -v`（19/19） |
| 四包打包与裁剪一致性（Linux Podman `localhost/fss4-test:ubuntu24`） | **通过** | `tests/test_fss4_maintenance.py`（`test_01` + `test_08`：HND/HND v8 Full/Lite 四包 tarball、ASP UTF-8 BOM、脚本语法与 `phase3-batch1` CI 分片 15 shards / 17 ≤ 20 PR jobs）、`tests/test_fss4_acceptance_baseline.py`（7/7，含四包 330/308 控件审计）、`tests/test_fss4_roles.py`（23/23）、`tests/fss4_nav.js`（29/29）、`tests/fss4_page_maintenance.js` |
| 真实路由器硬件实机验收（低内存与常规机型冷启/热切/DNS/峰值/长时运行） | **未测** | 需在目标华硕梅林真机安装四包后独立记录提交哈希、包摘要、机型固件、存储格式、操作、预期、实际与恢复证据（依据 `#93`） |

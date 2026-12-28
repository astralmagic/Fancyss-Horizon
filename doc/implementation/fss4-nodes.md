# Fss4 节点库用途视图、显式角色操作、分享隔离与显示/排序偏好（Issue #86）

## 1. 范围与页面路由

本交付实现 Issue #86 的节点库用途明细、显式角色操作预览、分享链接/二维码安全隔离与显示/排序偏好页面，提供两个路由挂载点：

- 节点与订阅 → 节点库：`#nodes`（接入 `#84` `Fss4Nav` 时挂载到 `#fss4-page-node-library`）
- 节点与订阅 → 显示与排序：`#prefs`（接入 `#84` `Fss4Nav` 时挂载到 `#fss4-page-node-display`）

本模块为纯 ES5 UMD 浏览器/Node 通用模块（`fancyss/res/fss4-nodes.js`，导出 `window.Fss4Nodes` / `module.exports`，不使用 `Object.assign` / `Array.from` 等 ES2015+ 语法），全程使用 `createElement`/`textContent`/`addEventListener`，零原始 HTML 注入、零内联事件处理、零浏览器本地存储、零旧式写入口调用。

## 2. 只读选中、双视图一致性与用途分解契约

- **只读选中（Zero Silent Writes）**：点击节点卡片、表格行、键盘回车或从告警/深链直达定位（`#nodes?uid=...` → `jumpToNode`）只切换详情视图，不改写主表单、`ssconf_basic_node`/`fss_node_current`、未命中兜底、运行标记或服务开关；`DOMContentLoaded` 不在 DBus 加载前主动触发草稿会话初始化。
- **卡片/表格双视图一致**：`card` 与 `table` 视图共用同一 ViewModel、同一详情面板、同一筛选器（`all`/`referenced`/`unreferenced`/`single_node_only` × `source` × 搜索词）、同一折叠分组状态、同一 `ss_basic_row`（`10`–`27`）单页行数窗口及同一键盘交互（`ArrowUp`/`ArrowDown`/`Space` 阻止默认滚动、`Enter`/`Space` 打开详情、根节点捕获 `Escape` 逐层关闭并恢复焦点/筛选/DOM `scrollTop`）。
- **协议能力与身份状态**：复用 `#106`（`Fss4Refs`）与 `#81`（`Fss4Roles`）能力矩阵（Full 9 协议 `0,1,3,4,5,6,7,8,9`；Lite 6 协议 `0,1,3,4,5,8`），区分 `valid` / `unsupported` / `ambiguous` / `dangling` / `corrupt` 五类身份状态。
- **按真实稳定身份（UID）统计用途**：
  - 覆盖 9 类角色：`system`（含系统节点自身 `_dialer_proxy` 前置链）、`fallback`（含 3.6 兼容 `first_rule` 联动标注，绝不回退 `first_node`）、`follow_system`、`rule_ipv4`、`rule_ipv6`、`front`（含多分支共享前置与节点级 `_dialer_proxy` 多跳链）、`backup`、`global_ipv6`、`webrtc`。
  - 区分 `loaded`（已加载）、`pending`（待应用新增/变更）与 `pendingRemoved`（待应用移除）三块，并在页面与徽章上显式标注失效、悬空、身份不匹配与已暂停引用（含 `orphanedInvalidLoaded`/`Pending` 提醒卡）。
  - 同名不同来源节点与同定位号被替换节点严格按稳定 `uid`/`identity` 归属（`systemUid`/`backupUid` 绝不按定位号劫持），测速失败/超时永不隐藏用途徽章。

## 3. 显式角色操作与零静默副作用

- `setSystem`（设为系统代理）：仅变更 `sys|system|both`，显式覆写/清空跨 Schema `*_identity` 键并同步推送至 `#82` 草稿会话；在 `metaPresent: true` 下仅当目标节点在 `metaRaw.uidMap` 中存在匹配 UID 时写入非空 `roleBindings.uid`（未映射手动/Schema 1 节点写 `uid: null` 以清理旧绑定并避免误报 `IDENTITY_MISMATCH`）；Schema 1 显式 `fss_data_schema=1` 优先于残留 Schema 2 键。通过 `Fss4Roles.resolveAgainstSystem` 展示显式 `follow` 受影响项，绝不静默拖走同号固定 `fallback`。
- `setFallback`（设为未命中出口）：仅变更 `def|fallback|both` 与 `ss_basic_shunt_default_node_identity`，绝不改动系统代理。
- `assignToRule`（用于指定规则）：默认仅修改规则 **IPv4** 目标并同步清理/更新 `target_node_identity`，保持该规则 IPv6 与前置配置不变；完整遍历 IPv4/IPv6（含 `ipv6_mode=inherit` 时的 `ipv6_dialer_node_id` 继承环路）及多跳 `_dialer_proxy` 链（检测 2+ 跳环路、超过 8 跳、缺失/身份冲突/不兼容前置），冲突立即拦截并转交 `#88`。
- `createNewRule`：提供合集标识与名称编辑输入（临时隐藏名称时自动脱敏默认名），以该节点为 IPv4 目标生成新规则预览（交由 `#87`）。
- `singleNodeSwitch`：显式按单节点模式（`1`/`2`/`3`/`5`，禁止模式 `7`）切换，不改动分流规则与兜底。
- 详情入口：`edit`（`#96`）、`latencyTest`（`#97`，独立任务不携带业务草稿）、`qrCode`/`copyShareUri`（受分享隔离保护）、`removeOrReplace`（严格按 `Fss4Refs.computeRefsPlanModel` 契约传参 `req`/`saved`/`loaded`/`fronts`/`roleBindings` 与 `kvFlags.legacySysLoc`，保留 Lite Full-only 节点合法状态供 `capForType` 判定，绝不伪造已验证 `loadedEvidence`；未使用节点返回 `allowed: true`，活动引用与传统 `legacy` 兜底返回精确 `#89` 影响并拦截，缺失运行态证据如实返回 `loadedUnknown` 保护状态）。

## 4. 分享链接与二维码安全隔离

- 完整覆盖 `ss_basic_qrcode`（`0`/`1`）× `ss_basic_dragable`（`0`/`1`）四种组合。
- 资格校验与无损 `#106` 序列化共用单一逻辑，无损保留 Xray（`ws`/`grpc`/`kcp`/`xhttp`/TLS/REALITY/ALPN/`pcs`/`vcn`）、Trojan（`websocket`/`plugin`/`tfo`/`pcs`/`vcn`）、TUIC、Hysteria2（端口段写入 `mport` 且权威端口取合法单端口，保留 `obfs`/`obfs-password`/`hop-interval`/`pinSHA256`）与 AnyTLS 参数。
- 浏览器引导层接入真实 `QRCode`（含 `/res/qrcode.js` 延迟加载防竞态判断）与剪贴板写入（`isSecureContext !== false` 时调用 `navigator.clipboard.writeText`，非安全上下文或 Promise 拒绝时回退至阅后即焚临时 `textarea`）。
- 明文 URI 仅存于私有闭包，绝不进入 ViewModel、日志（`sanitizeForLog` 对齐 `fss4-maintenance.js` 脱敏规则，完整脱敏 `Authorization: Bearer/Basic <token>` 与内联凭证）、差异、草稿或非分享 DOM；关闭详情、`Escape`、切选节点、开启临时隐藏、关闭 `ss_basic_qrcode`、卸载视图以及通过 `hashchange` / `popstate` / `history.pushState` / `history.replaceState` / `Fss4Nav` 离开 `#nodes`（含 `#nodes → #prefs`）时立即清空并重绘 `#nodes` 销毁二维码 DOM，返回 `#nodes` 时同步重绘最新偏好。

## 5. 显示偏好、临时隐藏与持久化排序（`#prefs`）

- 保留全部 6 个 3.6.10 原键及边界：`ss_basic_row`（`10`–`27`，真实控制单页可视行数与分页）、`ss_basic_qrcode`（`0`/`1`）、`ss_basic_dragable`（`0`/`1`）、`ss_basic_node_cards`（`0`/`1`）、`ss_basic_tablet`（`0`/`1`，通知直达跳转始终优先于默认标签页）、`ss_basic_noserver`（`0`/`1`）；偏好预览修改仅写入会话待应用补丁，不篡改 `savedPrefs`，取消可完整还原。
- **临时隐藏 vs 持久化隐藏**：`temporaryHide`（`hideName`/`hideServer`）覆盖卡片、表格、搜索结果、详情、复制预览、新建规则默认名及故障转移候选差异文案，与持久化 `ss_basic_noserver` 完全分离。
- **视图排序 vs 持久化顺序**：`viewSort` 仅改变展示顺序，绝不影响 `#83` 故障转移下一候选节点；持久化排序（`fss_node_order`）在 `#nodes` 卡片/表格独立排序手柄与 `#prefs` 按来源分组排序面板均支持真实 HTML5 `dragstart`/`dragover`/`drop` 及上下移按钮，在 `ss_basic_dragable == "0"` 时严格只读，在 `"1"` 时随包引入纯只读模型 `/res/fss4-health.js`（保持 `ss_fss4_health.sh` 排除在四包外），统一经 `Fss4Health.selectCandidate`（含 `best_latency` TTL/代际/前置链校验与同等无依赖回退）实时计算 `nextFailoverCandidateDiff`，取消完整恢复原顺序且零路由/出口写入。

## 6. 打包与验收记录

- `Module_shadowsocks.asp` 仅增加空挂载容器 `#fss4-nodes-root` / `#fss4-nodes-main` / `#fss4-nodes-prefs`（无静态 `<input>`/`<select>`/`<textarea>`，保持 `#93` `330/308` 静态控件审计完全一致，不带 `data-fss4-hash`），并在 `build.sh` 与 `.github/workflows/build-release.yml` 中纳入 `/res/fss4-health.js` 与 `/res/fss4-nodes.js` 四包校验及 `phase2-batch1` CI 分片（PR 并发作业总数 `16 ≤ 20`）。
- **验证分层**：
  - 源码自动化测试（Linux Podman 容器 `localhost/fss4-test:ubuntu24`）：`tests/fss4_nodes.js`、`tests/fss4_page_nodes.js`、`tests/fss4_nav.js`、`tests/test_fss4_roles.py`、`tests/test_fss4_acceptance_baseline.py`、`tests/test_fss4_maintenance.py`、`tests/proxy_form_save.js`、`tests/node_edit_save.js`、`tests/test_security_fixes.py` 均通过。
  - 安装包检查：四包（`hnd`/`hnd_v8` × `full`/`lite`）打包与资产一致性由 `test_fss4_maintenance.py::test_08`、`test_fss4_roles.py` 与 `test_fss4_acceptance_baseline.py` 覆盖通过。
  - **实机验收**：**未测**（本轮未在真实 HND/HND v8 路由器上安装与运行）。

## 3.6.11–3.6.13 切换能力进入 4.0

对应 #81、#82、#86、#87、#88、#105、#124 与 #205。稳定版来源为 `612bf9d`。

- 浏览节点只查看用途。通过“设为系统代理”“设为未命中出口”或“单节点模式切换”打开预计操作，确认后才进入统一草稿。系统代理与固定兜底即使同号也不互相接管。取消保留其他页面的草稿。
- “性能与启动”把非分流 `ss_basic_xray_node_hot_switch` 和分流 `ss_basic_shunt_hot_reload` 分开。前者是相对 3.6.10 新增的持久偏好。已有值保留，新装及缺键默认关，改变本机 API 配置需完整重启。五个内部优化开关维持只读。
- 非分流预览按稳定身份、已加载版本、配置摘要和启动、WAN、运行代次核对当前方案。证据不足、另有草稿时要求复核。运行时仍需在锁内检查核心、前置链、DNS、监听及防火墙。独立 IPv6 出口热切失败不得轻量重载。
- 分流规则保存只更新草稿。应用时保留未改动规则与 SOCKS/API 的顺序，读回 Xray 路由后才替换已应用清单。兜底切换不得吞掉未应用的规则。恢复原始路由和磁盘配置后仍需回读。
- `switchPlan` 只表示预计路径，不能用来确认执行结果。兼容页的 ACK、运行日志和本地状态刷新不能推进 4.0 已加载版本。#82 真实写入仍限 `dns.plan`，#93 需按两种存储分别验证实机后另行开放。未执行安装、切流或实机恢复。

回归入口包括 `tests/fss4_nodes.js`、`tests/fss4_page_nodes.js`、`tests/fss4_cron_core.js`、`tests/fss4_page_cron_core.js`、`tests/fss4_shunt_rules.js` 与双栈页面测试。兼容执行层另验 `test_fast_node_switch.py`、`test_xray_node_hot_switch.py`、`test_hot_switch_ui_ux.py`、`test_shunt_probe.py`。

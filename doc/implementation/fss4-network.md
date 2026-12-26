# Fss4 设备、入口、DNS、IPv6 与 WebRTC 作用范围汇总（Issue #90）

## 1. 范围与页面定位

本交付实现 Issue #90 的两个只读/会话草稿预览挂载页，严格复用阶段 0 已冻结的 `#108`（`Fss4Acl` + `Fss4Routes`）与 `#106`/`#89`（`Fss4Refs`）纯模型与只读 Shell 契约：

- 设备与网络 → 入口概览：`#devices`（接入 `#84` `Fss4Nav` 时挂载至 `#fss4-page-net-ingress`）
- 设备与网络 → WebRTC：`#rtc`（接入 `#84` `Fss4Nav` 时挂载至 `#fss4-page-webrtc`）

本交付不修改 `ss_fss4_*.sh`、`fss4-nav.js`、`fss4-acl.js`、`fss4-routes.js`、`fss4-refs.js`、`fss4-reference.js`、`fss4-drafts.js`，不向 `Module_shadowsocks.asp` 静态 HTML 新增任何 `<input>`/`<select>`/`<textarea>`（保持 `#93` 静态控件审计 `330 / 308` 精确一致），不触碰任何 3.6.10 旧写路径或旧函数（`refresh_acl_table`、`sync_ipv6_proxy_ui`、`refresh_webrtc_node_options` 原样保留）。

## 2. 模块、依赖顺序与集成文件

- `fancyss/res/fss4-acl.js`：与已随包发布的 `ss_fss4_acl.sh` 对齐，打包进四包并在 `Module_shadowsocks.asp` 中于 `/res/fss4-routes.js` 之前加载，确保浏览器端 `Fss4Acl` 与 `Fss4Routes` 零报错启动；若局部单测环境缺失 `Fss4Acl`/`Fss4Routes`/`Fss4Refs`，`Fss4Network` 严格 Fail-Closed 返回 `unknown / DEPENDENCY_MISSING`（不伪造降级估算，不绕过 Decision F 确认门）。
- `fancyss/res/fss4-network.js`：ES5 UMD 模块（浏览器 `window.Fss4Network` / Node `module.exports`），零 `.innerHTML`、零内联 `onclick`，全部 DOM 节点通过 `createElement` + `textContent` 构建，使用递增挂载前缀 ID 与 `data-fss4-net-field` 避免重复 ID 冲突；协议能力直接复用 `Fss4Refs.capForType`，全部用户可见文本（设备名、节点标签、规则备注、诊断交接载荷等）均经 `redactText` 脱敏。
- `fancyss/webs/Module_shadowsocks.asp`：在 `/res/fss4-refs.js` 后加载 `/res/fss4-acl.js`（位于 `/res/fss4-routes.js` 之前），在 `/res/fss4-transport.js` 后加载 `/res/fss4-network.js`；新增响应式 `.fss4-net-mount` 样式、薄容器 `#fss4-network-root` / `#fss4-net-devices` (`data-fss4-net-route="devices"`) / `#fss4-net-rtc` (`data-fss4-net-route="rtc"`)（绝不使用 `data-fss4-hash`）；`buildCenterOptions` 只读合并 `db_ss`、`db_fss` 与 `db_acl`（新装/空存储默认以空态打开，绝不自动注入示例数据），同时监听 `hashchange`、`popstate` 与 `history.pushState`/`replaceState` 对接 `#84` `Fss4Nav` 路由切换。
- `build.sh`：在 `fss4-*.js` 打包白名单中追加 `fss4-acl.js` 与 `fss4-network.js`（四包均保留，mock 写执行器与 `fss4-backup.js`/`fss4-health.js` 仍排除）。
- `.github/workflows/build-release.yml`：在四包资产核对中加入 `shadowsocks/res/fss4-acl.js`、`shadowsocks/res/fss4-network.js` 及对应 ASP 标签，并在 `fss4-tests` 矩阵新增 `phase2-batch1` 分片（运行 `tests/fss4_network.js` 与 `tests/fss4_page_network.js`，总 PR 并发作业 `16 ≤ 20`）。

## 3. 入口、ACL、双栈、双 DNS 与证据分层模型（`#devices`）

1. **保存 / 草稿 / 已加载分离与快捷状态汇总**：
   - `saved`、`draft`、`loaded` 三层分别展示；当缺少已核验运行证据（`loadedEvidence.verified !== true` 或无 `loadedKv`）时显式标记 `prediction_only` / `pending_verification`，不以配置伪造运行态。
   - 快捷汇总覆盖分流入口、UDP、IPv6、全局出口/模式与 WebRTC 五项；处于单节点模式时提供单节点策略入口，同时原样保留暂停的分流配置。
2. **设备与默认范围汇总（消费 `#108` `acl.normalize` + `routes.compile` / `routes.trace`）**：
   - 统一展示显式设备行与其他/默认设备的优先级、绑定依据（`sourceRule`/IP/MAC）、IPv4 & IPv6 有效范围（模式/端口/UDP/QUIC）、跟随来源、例外计数、固件/协议能力（含 AnyTLS UDP 能力变化）、编译顺序 `order4`/`order6`、`statusProbe`/`statusProbe6` 隔离说明，并提供直达 `#acl` 对应行的定位参数与 `#91`（`#diag`）交接载荷（`device` / `family` / `target`）。
   - 完整支持三种显式匹配模式（`mac`、`ip`、`ip_mac`）及旧 `auto` 兼容（`#118`/`#68`）：
     - 同 MAC 双 IPv4 策略分别按 TCP/UDP 独立评估，移动端 IPv6 回落至有效默认或后续 MAC 行；
     - 纯 `mac` 设备更换 DHCP IP 后 IPv4 与 IPv6 均保持命中；
     - 有线电视 `ip_mac` 组合匹配仅在 IP+MAC 同时命中时生效（仅 IP / 仅 MAC 均不命中），**路由器本机流量（`entry: "router"`）严格走 `SHADOWSOCKS_EXT`，绝不误纳入 LAN `ip_mac` 规则**；
     - 显式 `ip` 与 `ip_mac` 明确标注不覆盖 IPv6（`IP_MODE_NO_IPV6` / `IP_MAC_MODE_NO_IPV6`），绝不因存在 MAC 而宣称 IPv6 已纳入。
3. **双 DNS 方案与冲突、A/AAAA 追踪及 `not_entered` 区分（`S108-16`）**：
   - 独立展示 ChinaDNS-NG vs SmartDNS 主方案、`dns4`/`dns6` 域名规则、`DNS_POLICY_CONFLICT` 与 `LIST_CONFLICT` 冲突提示以及单条探测的 `dnsA`/`dnsAAAA`/`nodeLookup` 和前置跳过规则（`aclDec.skipped`）。
   - `classifyTraceOutcome` 对同设备同目标（如 TV TCP 443）产出 4 类互异结果与下一步链接：`not_entered:device_bypass`（设备直连）、`not_entered:port_excluded`（端口排除）、`entered:service_rule_matched`（命中业务规则如 Netflix）、`entered:fallback`（已进入且未命中业务规则走兜底）。`not_entered` 永不归类为兜底/未命中。
4. **IPv6 / DNS 三行独立分离**：
   - 第 1 行：`ss_basic_node_ipv4_only`（节点域名仅解析 IPv4，不关闭业务 IPv6，结合 `Fss4Routes.nodeLookupDecision` 识别 `NO_NODE_A`）；
   - 第 2 行：WAN6 运行状态（`ready` / `waiting` / `unavailable`，保留业务 IPv6 配置且不影响 IPv4）；
   - 第 3 行：业务 IPv6 代理出口（`ss_basic_proxy_ipv6` / `ss_basic_proxy_ipv6_outbound` / `ss_basic_proxy_ipv6_priority`）。
5. **流量入口、模式往返与 Decision F 例外边界**：
   - 保留 `ss_basic_shunt_ingress_mode`（大陆白名单引流 `2` vs 全量引流 `5`），规则级 `REJECT` 与全局拦截/过滤分开展示；切换主模式或分流入口绝不自动扩大 ACL、UDP、IPv6 或 WebRTC。
   - 新增首条例外（`0 → 1`）与删除末条例外（`1 → 0`）经 `Fss4Acl` 预览其他设备范围变化，遵循 Decision F（`S108-13`，预览 `writes: 0`）。

## 4. WebRTC 控制与稳定身份绑定（`#rtc`）

1. **完整保留 5 项 3.6.10 原键**：
   - `ss_basic_block_webrtc`（`0`/`1`）
   - `ss_basic_block_webrtc_action`（`reject` 直接拦截 / `proxy` 节点转发，支持 `block`/`forward` 语义映射；启用直接拦截前明示语音/视频通话影响）
   - `ss_basic_block_webrtc_node`（空串 `""` = 显式 `follow` 跟随系统，同样核验当前系统主节点 `run`/`shunt`/`udp` 能力；非空 = 固定 `fixed`，按稳定 `uid` / 身份解析，切换至缺失编号时清空旧节点残留 UID 不误报健康）
   - `ss_basic_block_webrtc_ports`（常见端口 `3478–3481, 5349, 19302–19309` vs 所有端口明确保留 DNS 53 / DHCP 67–68 / DHCPv6 546–547 / NTP 123）
   - `ss_basic_block_webrtc_ipv6`（`0`/`1` 独立 IPv6 开关；仅在业务 IPv6 开启且出口为 `follow` 时激活 `rtc.6`）
2. **隐藏控件保值与诚实运行证据**：
   - 将处理行为由转发（`proxy`）切为拦截（`reject`）或关闭总开关时，隐藏转发节点选择器与子项，绝不清空已保存的 `ss_basic_block_webrtc_node` 及稳定身份。
   - `buildRefsPlanForWebrtc` 在缺少实机已核验 `loadedEvidence` 时绝不伪造 `verified: true` 或 `kvDigest`，而是如实传递未核验输入由 `Fss4Refs` 输出 `loaded` 未知（`unknown`）待对账。
3. **零静默固定转跟随（`S106-18`）与系统切换（`S109-18`）**：
   - 覆盖 4 类目标状态：(a) 固定节点 #4 健康有效、(b) 固定节点 #7 协议不受支持（如 Lite 包 TUIC）、(c) 固定节点 #8 缺失/删除/编号复用身份不匹配、(d) 空值 `""` 显式跟随系统（含能力受限主节点校验）。
   - 固定目标失效/不支持/身份冲突时标记 `dangling` / `invalid`，调用 `#89`/`#106` `refs.plan` 并保持旧路径或受保护分支，**自动回退系统节点计数恒为 0**。
   - 系统主节点切换 `A → B` 或 `#109` 故障切换（`S109-18` 三种候选策略）时，仅显式 `follow` 的 WebRTC 跟随 B，固定节点 A 保持固定在 A；缺省/跟随型 `ss_basic_shunt_default_node` 按 `#106` Decision C 映射为 `binding: "follow"`。

## 5. 阶段 0 案例对齐与验证边界

| 编号 | 对应契约与实壳验证 | 源码测试 | 实机验收 |
| --- | --- | --- | --- |
| `S106-16` | 协议能力矩阵（Full 9 / Lite 6、Naïve 无 UDP、AnyTLS UDP 开关）经 `Fss4Refs` 与 `ss_fss4_refs.sh` 核对 | `tests/fss4_network.js` | 未测 |
| `S106-18` | 失效 WebRTC 固定目标阻断、暂停引用报告、零静默转跟随，经 `ss_fss4_refs.sh` + `ss_fss4_routes.sh` 核对 | `tests/fss4_network.js` | 未测 |
| `S108-01` / `S108-02` | `auto` 兼容、纯 `mac` 换 IP、同 MAC 双 IPv4 与 `ip_mac` 路由器本机排除，经 `ss_fss4_acl.sh` + `ss_fss4_routes.sh` 核对 | `tests/fss4_network.js` | 未测 |
| `S108-13` / `S108-14` / `S108-15` | `0→1`/`1→0` 例外预览（Decision F）、格式 1/2 跟随默认、UDP/QUIC 协议能力锁定且不改原值，经 `ss_fss4_acl.sh` 核对 | `tests/fss4_network.js` | 未测 |
| `S108-16` | TV TCP 443 四类结果（设备直连/端口排除/命中规则/未命中兜底）及 `aclDec.skipped` 严格区分，经 `ss_fss4_acl.sh` + `ss_fss4_routes.sh` 核对 | `tests/fss4_network.js` | 未测 |
| `S109-18` | 三种候选故障切换与 A→B 切换仅显式 `follow` 跟随、`fixed` 保持不动 | `tests/fss4_network.js` | 未测 |

- 源码测试与四包构建打包校验在 Linux 容器（`localhost/fss4-test:ubuntu24`）执行。
- 实机验收（真实 HND / HND v8 路由器安装四包后的运行与恢复验证）：**未测**。

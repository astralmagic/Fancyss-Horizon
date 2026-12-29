# Xray 双原生 L3 隧道出站（WireGuard + MASQUE `type=10`）× 分流 × 链式代理：详细设计说明书（v2.0）

> **文档状态**：详细设计定稿 v2.0（已归档至 `doc/design/`，按 Phase 1A → 1B → 2 → 3 顺序落地）  
> **适用代码基线**：`lts`（3.6.10 稳定线，内置官方 `XTLS/Xray-core v26.11.9` / `676eaf6`）与 `next/4.0`（`fss4-*` 模块化前端架构）  
> **核心升级**：基于对当前打包 `Xray v26.11.9` 源码的逐行核实，将 L3 隧道出站升级为 **双原生零增量架构**——统一由一等协议 `type=10`（**L3 隧道**）承载两大官方内置协议：
> 1. **`WireGuard`（+ 可选 `FinalMask` 伪装）**：通用 L3 落地主力（自建 WG / Cloudflare WARP，支持 UDP 穿透链式代理与直连伪装）；
> 2. **`MASQUE`（RFC 9484 `CONNECT-IP`，HTTP/3 QUIC 或 HTTP/2 TCP+TLS）**：标准 HTTPS 外衣 L3 落地（自建 Xray MASQUE / Cloudflare WARP MASQUE；走 `H2` 时**不要求前置代理支持 UDP**，可穿透任意纯 TCP 链式代理）。

---

## 1. 已拍板设计决策与架构边界

### 1.1 四项已确认决策 + 双原生扩展契约

| 编号 | 决策项 | 最终结论 | 工程约束 |
| :---: | :--- | :--- | :--- |
| **D1** | 协议建模与兼容 | **新增统一一等协议 `type=10`（L3 隧道：`l3_proto = wireguard \| masque`）**，Full & Lite 全支持；**同时向后兼容 `type=4` 自定义 WG/MASQUE JSON** | 复用内置 `xray v26.11.9`，**零新增二进制体积**；后端 bypass / 校验按 `type=10` 与 `.protocol ∈ {"wireguard","masque"}` 双轨覆盖 |
| **D2** | L3 隧道作为链式前置跳 | **明确禁止（`front: false`）**，不提供放行开关 | 无论 WireGuard 还是 MASQUE，均只允许作为最终 L3 落地（`landing`），前后端链式选择器与校验器一律禁止选作前置跳 |
| **D3** | `Shadowsocks` 作需 UDP 穿透的 L3 前置跳 | **提示放行（Warning: `FRONT_SS_NATIVE_UDP`）** | 仅当载体需要 UDP（`WireGuard` 或 `MASQUE/H3`）且前置链含非 `tls` obfs 的 SS 时触发黄色提醒放行；**`MASQUE/H2` 走纯 TCP，无需此提醒** |
| **D4** | 纯 IPv4 隧道用于 IPv6 出口 | **硬阻断（Error: `L3_NO_V6_LOCAL_ADDR`）** | 当 L3 节点不具备 IPv6 隧道能力（WG/WARP `local_addr` 仅含 IPv4，或标准 MASQUE 声明 `v4only`）却承接有效 IPv6 出口路径时硬阻断，并引导补配 IPv6 或将该规则 IPv6 设为 `reject`（过滤 AAAA 回退 IPv4 L3） |
| **D5** | AmneziaWG 定位（新定稿） | **一期不引入第三方 Fork 或大体积独立二进制** | 官方 `Xray v26.11.9` 未合入 AWG；直连抗审查优先用内置 **MASQUE (H2/H3)** 或 **WG + FinalMask**；链式穿透场景外层由前置跳伪装，内层用标准 WG 即可；预留未来上游 Xray 若合入 AWG 参数的无痛扩展位 |

### 1.2 双原生数据面架构图

```mermaid
flowchart LR
    LAN["LAN 终端 (浏览器/App)"] -->|"nat REDIRECT :3333 / :3334"| DOKO["路由器 Xray dokodemo-door (Mode 7 开启 SNI sniffing)"]
    DOKO -->|"普通规则 / 大流量"| NORMAL["常规 L4/L7 出站 (VLESS / Trojan / Hy2 / SS)"]
    DOKO -->|"高风控敏感规则 (type=10)"| L3SEL{"L3 隧道载体 (路由器内置 gVisor 栈)"}

    L3SEL -->|"carrier: WireGuard (noKernelTun=true)"| WG["WireGuard 出站 (可选 FinalMask 直连伪装)"]
    L3SEL -->|"carrier: MASQUE · H3 (QUIC+TLS)"| MH3["MASQUE H3 出站 (标准 HTTPS/3 · 自建或 WARP)"]
    L3SEL -->|"carrier: MASQUE · H2 (TCP+TLS)"| MH2["MASQUE H2 出站 (标准 HTTPS/2 · 自建或 WARP)"]

    WG -->|"直连或 dialerProxy (需前置支持 UDP)"| FRONT_U["支持 UDP 的前置链 (VLESS/Trojan/VMess/Hy2/SS*)"]
    MH3 -->|"直连或 dialerProxy (需前置支持 UDP)"| FRONT_U
    MH2 -->|"直连或 dialerProxy (纯 TCP 前置亦可!)"| FRONT_T["任意链式前置 (含纯 TCP 代理 / 无 UDP 的 SS)"]

    FRONT_U --> EXIT["远端 WG / MASQUE 落地服务器 (解密 + NAT)"]
    FRONT_T --> EXIT
    EXIT -->|"原始 TCP SYN/ACK + 端到端 TLS 同走整链"| DST["目标 HTTPS 网站 (无 TCP/TLS RTT 剪刀差)"]
```

### 1.3 两种原生 L3 载体横向选型指南

| 维度 | `WireGuard`（+ 可选 `FinalMask`） | `MASQUE`（RFC 9484 `CONNECT-IP`） |
| :--- | :--- | :--- |
| **底层 L3 协议栈** | Xray 内置 `wireguard/tun`（gVisor，`noKernelTun: true`） | Xray 内置 `proxy/masque` 复用同一 `wireguard/tun`（gVisor） |
| **目标站 RTT 剪刀差** | **消除**（`ΔRTT < 1 ms`） | **消除**（`ΔRTT < 1 ms`） |
| **外层传输载体** | UDP（直连可叠 `FinalMask`：`salamander`/`noise` 等） | 强制 TLS：`H3`（QUIC/UDP）或 `H2`（HTTP/2 over TCP） |
| **链式前置要求** | 前置链全跳须支持 UDP（SS 触发 D3 提醒） | `H3` 同 WG；**`H2` 仅需 TCP，可穿透任意不支持 UDP 的前置链** |
| **典型服务端来源** | 自建标准 WG、自建 Xray WG、Cloudflare WARP | 自建 Xray MASQUE 服务端、Cloudflare WARP MASQUE（官方协议） |
| **直连抗封锁能力** | 裸 WG 易被 UDP QoS/DPI 识别；叠 `FinalMask` 需双端 Xray | 外层为正统 HTTPS（H2/H3 + uTLS），直连抗干扰能力强 |
| **成熟度与注意事项** | 长期稳定；建议配 `keepAlive: 25` 与 `mtu: 1280` | Xray `v26.11.9` 已完整内置，支持 `xmux` 复用；部分瞬时建连重试细节随后续 Xray 小版本持续完善 |

> **诚实边界（两载体共有）**：均只消除**目标网站/风控服务端视角**的 TCP/TLS RTT 剪刀差；**局域网终端本机视角**仍因 `nat REDIRECT` 存在 TCP `<1 ms`；目标站看到的 TCP 栈指纹均为 gVisor 用户态栈。

---

## 2. 数据模型、存储契约与节点身份（严格对齐 `Xray v26.11.9`）

### 2.1 统一 `type=10` 设计理由

- 复用与 `type=4`（`xray_prot = vless | vmess`）相同的成熟分层模式：`type="10"` 代表 **L3 隧道出站**，通过子协议字段 **`l3_proto = "wireguard" | "masque"`** 切换载体。
- **优势**：
  1. 3.6.x 经典弹窗与 4.0 `#config` 均为工整的 **2 行 × 5 列（共 10 协议）**，避免 11 个协议标签排版畸形；
  2. D2（禁止作前置）、D4（IPv6 硬阻断）、Full/Lite 零二进制增量、L3 路径诊断标签全部一次建模统一覆盖；
  3. 未来若上游 Xray 给 WireGuard 合入 AmneziaWG 参数，只需在 `l3_proto="wireguard"` 下平滑追加字段，无需再消耗新协议号。

### 2.2 规范字段表（Schema 2 主存 + Schema 1 兼容，共 28 项专属字段）

复用公共字段：`type="10"`、`name`、`group`、`mode`、`server`、`port`（单端口 `1–65535`）、`_dialer_proxy`（及 `_identity` / `_name` / `_unresolved`）。

#### A. L3 公共控制字段（4 项）

| # | 规范字段 (`storageKey`) | 必填 | 默认值 | `sensitive` | `b64InSchema1` | 校验与说明 |
| :-: | :--- | :-: | :--- | :-: | :-: | :--- |
| 1 | `l3_proto` | **是** | `"wireguard"` | 否 | 否 | 枚举：`"wireguard"` / `"masque"` |
| 2 | `l3_domain_strategy` | 否 | `"ForceIP"` | 否 | 否 | 映射到 **`streamSettings.sockopt.domainStrategy`**（已核实 `v26.11.9` 已移出 WG `settings`）：`AsIs` / `UseIP` / `UseIPv4` / `UseIPv6` / `UseIPv4v6` / `UseIPv6v4` / `ForceIP` / `ForceIPv4` / `ForceIPv6` / `ForceIPv4v6` / `ForceIPv6v4` |
| 3 | `l3_remote_dns` | 否 | `""` | 否 | 否 | 逗号分隔 IP 列表（映射至 `settings.remoteDNS[]`，如 `1.1.1.1,2606:4700:4700::1111`；逐项按 IPv4/IPv6 严格校验，与 `v26.11.9` `netip.ParseAddr` 一致；留空则使用 Xray 默认） |
| 4 | `l3_finalmask_json` | 否 | `""` | 否 | 是 | 高级选填：自定义 `streamSettings.finalmask` JSON 对象（供直连抗审查；若仅用简化模式见下方 `wg_fm_*`） |

#### B. WireGuard 专属字段（`l3_proto == "wireguard"`，10 项）

> 已按 `XTLS/Xray-core@v26.11.9` `infra/conf/wireguard.go` 逐行校准：**移除不存在的 `workers` 字段**，并将 `domainStrategy` 统一收口到上表 `l3_domain_strategy`（写入 `streamSettings.sockopt`）。

| # | 规范字段 (`storageKey`) | 必填 | 默认值 | `sensitive` | `b64InSchema1` | 校验与说明 |
| :-: | :--- | :-: | :--- | :-: | :-: | :--- |
| 5 | `wg_secret_key` | **是** | `""` | **是** | 是 | Base64（32B）或 64 位 Hex（与 `ParseWireGuardKey` 一致） |
| 6 | `wg_public_key` | **是** | `""` | 否 | 否 | Base64（32B）或 64 位 Hex |
| 7 | `wg_preshared_key` | 否 | `""` | **是** | 是 | 空，或 32B Base64/Hex |
| 8 | `wg_local_addr` | **是** | `""` | 否 | 否 | 逗号分隔 1–4 项合法 IPv4/IPv6 地址或 CIDR（缺掩码自动补 `/32` 或 `/128`）；派生 `hasV4` / `hasV6` |
| 9 | `wg_reserved` | 否 | `""` | 否 | 否 | 空，或严格 3 字节（`a,b,c` 或 3B Base64，统一存 `a,b,c`） |
| 10 | `wg_mtu` | 否 | `"1280"` | 否 | 否 | `1280–1500`；链式建议 `1280`，直连可设 `1420` |
| 11 | `wg_keepalive` | 否 | `"25"` | 否 | 否 | `0–65535` 秒；默认 `25` 防前置链 UDP NAT 超时 |
| 12 | `wg_no_kernel_tun` | 否 | `"1"` | 否 | 否 | 默认 `"1"`（`noKernelTun: true`）；有 `dialerProxy` 或 `webtest` 测速时运行时无条件强制 `true` |
| 13 | `wg_fm_mode` | 否 | `"0"` | 否 | 否 | 直连简化 `FinalMask` 预设：`"0"` 关闭 / `"salamander"` / `"noise"` / `"custom"`（读取 `l3_finalmask_json`） |
| 14 | `wg_fm_pass` | 条件 | `""` | **是** | 是 | `wg_fm_mode == "salamander"` 时的混淆密码（需双端 Xray） |

#### C. MASQUE 专属字段（`l3_proto == "masque"`，14 项）

> 已按 `XTLS/Xray-core@v26.11.9` `infra/conf/masque.go`、`masque_test.go` 与 `transport/internet/masque/warp.go` 逐行校准。

| # | 规范字段 (`storageKey`) | 必填 | 默认值 | `sensitive` | `b64InSchema1` | 校验与说明 |
| :-: | :--- | :-: | :--- | :-: | :-: | :--- |
| 15 | `masque_mode` | **是** | `"standard"` | 否 | 否 | 枚举：`"standard"`（自建 RFC 9484 / Xray MASQUE）或 `"warp"`（Cloudflare WARP MASQUE）；两者互斥 |
| 16 | `masque_alpn` | **是** | `"h3"` | 否 | 否 | 枚举：`"h3"`（QUIC/UDP，默认）或 `"h2"`（HTTP/2 over TCP+TLS，**不要求前置支持 UDP**） |
| 17 | `masque_sni` | 否 | `""` | 否 | 否 | `tlsSettings.serverName`；空且 `server` 为域名时自动回填 `server`；WARP 模式常填 `consumer-masque.cloudflareclient.com` 或留空由 SPKI 校验 |
| 18 | `masque_fingerprint` | 否 | `"chrome"` | 否 | 否 | `tlsSettings.fingerprint`（复用 `OPTIONS.xray_fingerprint`） |
| 19 | `masque_pcs` | 否 | `""` | 否 | 否 | `tlsSettings.pinnedPeerCertSha256`（对齐全库移除 `allowInsecure` 策略） |
| 20 | `masque_vcn` | 否 | `""` | 否 | 否 | `tlsSettings.verifyPeerCertByName` |
| 21 | `masque_host` | 否 | `""` | 否 | 否 | `masqueSettings.host`（标准模式可选覆盖 Authority；WARP 默认 `cloudflareaccess.com`） |
| 22 | `masque_path` | 否 | `""` | 否 | 否 | `masqueSettings.path`（必须以 `/` 开头；空时标准模式由 Xray 默认 `/.well-known/masque/ip/*/*/`，WARP 默认 `/`） |
| 23 | `masque_user` | 否 (`standard`) | `""` | 否 | 否 | 标准模式 Basic 鉴权用户名（**严禁含 `:`**，与 `masque_test.go` 对齐；与 `warp` 互斥） |
| 24 | `masque_pass` | 否 (`standard`) | `""` | **是** | 是 | 标准模式 Basic 鉴权密码（允许含 `:`；与 `warp` 互斥） |
| 25 | `masque_warp_privkey` | 是 (`warp`) | `""` | **是** | 是 | WARP 模式 ECDSA **P-256** 私钥（PKCS#8/SEC1 PEM 或 Base64；**拒绝 P-384 / Ed25519**） |
| 26 | `masque_warp_pubkey` | 是 (`warp`) | `""` | 否 | 否 | WARP 模式端点 SPKI 公钥（PEM 或 Base64） |
| 27 | `masque_local_addr` | 是 (`warp`) | `""` | 否 | 否 | `warp` 模式本端隧道地址（**至多 1 个 IPv4 + 1 个 IPv6**，对齐 `masque_test.go`），静态派生 `hasV4`/`hasV6` |
| 28 | `masque_ip_stack` | 选 (`standard`) | `"dual"` | 否 | 否 | `standard` 模式服务端动态分配 IP，声明地址族（`dual`/`v4only`/`v6only`）供 D4 校验 |

> **同义字段总量（Next 4.0 `#96` 契约）**：
> - 新增 `l3_*`(4) + `wg_*`(10) + `masque_*`(14) = **28 对**（均非 `fullOnly`，Full/Lite 全支持）；
> - Full：`90 + 28 = 118` 对；Lite：`79 + 28 = 107` 对。

### 2.3 脱敏正则与稳定身份同步

- **脱敏清单追加**：
  - `SENSITIVE_KEY_RE`（`fss4-imports.js` / `fss4-node-editor.js` / `fss4-nodes.js` / `fss4-maintenance.js`）：追加 `wg_secret_key|wg_preshared_key|wg_fm_pass|masque_pass|masque_warp_privkey`（及对应 `ss_basic_*` / `ssconf_basic_*_\d+`）。
  - `fss4-refs.js::sensKeyText`：追加 `'presharedkey'`、`'psk'`、`'privkey'`、`'fmpass'`。
- **稳定身份（`node_identity`）**：[`fancyss/scripts/ss_node_common.sh`](../../fancyss/scripts/ss_node_common.sh)（`fss_identity_secondary_payload_json`）自动囊括全部 `l3_*`/`wg_*`/`masque_*` 字段，确保同一 Cloudflare Anycast IP 上不同 WARP 凭证或 H2/H3 节点各自拥有独立 UID。

---

## 3. 统一能力矩阵与双载体链式 / 双栈校验引擎

### 3.1 动态能力派生规则（`type=10` 与 `type=4` 自定义 JSON 统一）

| 节点形态 | `save` | `run` | `shunt` (落地) | `front` (前置) | `udp` | `share` | `l3Tunnel` | `requiresUdpFront` | `hasV6` 来源 |
| :--- | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :--- |
| `type=10` · `WireGuard` | ✅ | ✅ | ✅ | **❌ (D2)** | ✅ | ✅ (`wg://`) | **✅** | **✅ (需 UDP)** | 静态解析 `wg_local_addr` |
| `type=10` · `MASQUE (H3)` | ✅ | ✅ | ✅ | **❌ (D2)** | ✅ | ✅ (`masque://`) | **✅** | **✅ (需 UDP)** | `warp`: 解析 `masque_local_addr`；`standard`: 看 `masque_ip_stack != v4only` |
| **`type=10` · `MASQUE (H2)`** | ✅ | ✅ | ✅ | **❌ (D2)** | ✅ | ✅ (`masque://`) | **✅** | **❌ (纯 TCP 即可!)** | 同上 |
| `type=4` 自定义 JSON (`wireguard` / `masque`) | ✅ | ✅ | ✅ | **❌ (D2)** | ✅ | ❌ (`UNSUPPORTED_SHARE`) | **✅** | `wireguard` 或 `masque(非h2)` 为 ✅；`masque(alpn=["h2"])` 为 ❌ | `wireguard`: `.settings.address[]`；`masque.warp`: `.masqueSettings.warp.address[]`；标准 `masque`: 默认 `true` |

### 3.2 链式能力函数拆分与全跳递归校验

在 [`fancyss/scripts/ss_node_common.sh`](../../fancyss/scripts/ss_node_common.sh) 将原 `fss_node_is_xray_chain_supported` 明确拆分为：
- **`fss_node_can_use_dialer_proxy <id>`**（可挂载前置的落地端）：`0(非tls obfs), 3, 4, 5, 8, 10`；
- **`fss_node_can_be_dialer_proxy <id>`**（可充当前置跳的承载端）：`0(非tls obfs), 3, 4(非 custom WG/MASQUE JSON), 5, 8`（**严格排除 `type=10` 与自定义 L3 JSON，落实 D2**）；
- **`fss_node_requires_udp_front <id>`**：`type=10` 且 `l3_proto=wireguard` 或 `(l3_proto=masque && masque_alpn!=h2)`，以及对应 `type=4` 自定义 JSON；
- **`fss_node_l3_has_v6 <id>`**：按上表派生，供 D4 阻断。

#### 统一错误 / 警示码注册表（Shell 与 JS 1:1 对齐）

| 码值 | 级别 | 触发条件 | 阻断？ | 引导修复 |
| :--- | :---: | :--- | :-: | :--- |
| `L3_FIELD_INVALID` | **Error** | WG 密钥非 32B / Reserved 非 3B / MASQUE `user` 含 `:` / WARP 非 P-256 密钥 / WARP 地址超 1 个 v4 或 1 个 v6 / `path` 非 `/` 开头 / `remoteDNS` 非纯 IP | **阻断** | 精确高亮字段并说明 `Xray v26.11.9` 语法要求 |
| `L3_FRONT_DISALLOWED` | **Error** | 将 `type=10`（WG/MASQUE）或自定义 WG/MASQUE JSON 选为任意前置跳（**D2**） | **阻断** | “L3 隧道仅支持作最终落地，不可作前置跳；请改选 VLESS / Trojan / VMess / Hy2” |
| `FRONT_UDP_UNSUPPORTED` | **Error** | `requiresUdpFront == true`（WG 或 MASQUE/H3）的前置链中存在不支持 UDP 的跳（如自定义 `http`） | **阻断** | “当前 L3 载体需前置链全跳支持 UDP；可更换支持 UDP 的前置，或改用 **MASQUE (H2/TCP)** 穿透纯 TCP 前置” |
| `L3_NO_V6_LOCAL_ADDR` | **Error** | `l3Tunnel == true && !hasV6` 的节点承接任意生效 IPv6 出口路径（Mode 7 显式 IPv6 节点 / 继承 IPv6 未被全局覆盖 / 全局 IPv6 节点 / 单节点 IPv6 follow）（**D4**） | **阻断** | 三选一：① 补配 IPv6 隧道地址（或标准 MASQUE 改双栈）；② 将该规则 IPv6 设为 `reject`（过滤 AAAA 自动走 IPv4 L3）；③ 换双栈节点 |
| `FRONT_SS_NATIVE_UDP` | **Warning** | `requiresUdpFront == true` 且前置链含 `type=0` SS（非 `tls` obfs）（**D3**） | 放行 | “前置跳「名称」为 Shadowsocks 原生 UDP（无 UoT），请确认服务端及链路放行 UDP；若 UDP 受限可改用 MASQUE (H2) 或 VLESS 前置” |
| `FRONT_MUX_CONFLICT` | **Warning** | L3 节点（无论 WG / H3 / H2）前置链含开启 `Mux` 的 VMess 节点 | 放行 | “前置跳「名称」开启了 Mux，叠加 L3 隧道易造成队头阻塞，建议关闭该前置节点 Mux” |
| `WG_CHAIN_MTU_HIGH` | **Warning** | `l3_proto == wireguard` 绑定前置代理且 `wg_mtu > 1280` | 放行 | “链式多层封装建议将 MTU 调为 1280（4.0 提供一键修正）” |
| `WG_FM_SKIPPED_IN_CHAIN` | **Info** | `l3_proto == wireguard` 同时配了 `FinalMask` 与前置代理 | 放行 | “已绑定前置代理，外层伪装由前置跳承载，直连 FinalMask 在链式模式下建议关闭以避免多余开销” |
| `MASQUE_H2_TCP_CHAIN_OK` | **Info** | `l3_proto == masque && masque_alpn == h2` 绑定了任意兼容前置 | 放行 | “MASQUE (H2) 走 TCP+TLS 穿透前置链，不依赖前置节点 UDP 能力” |

---

## 4. 后端运行时与控制面改造详细清单

### 4.1 严格对齐 `Xray v26.11.9` 的双载体 Outbound JSON 模板

统一由 [`fancyss/ss/ssconfig.sh`](../../fancyss/ss/ssconfig.sh)（`creat_l3_json`）、[`fancyss/scripts/ss_webtest_gen.sh`](../../fancyss/scripts/ss_webtest_gen.sh)（`wt_gen_l3_outbound`）与 `tool/node-tool`（`runtime-artifact`，未升级前通过 `fss_ids_have_l3_tunnel` 自动回落至 Shell 路径）产出逐字段等价 JSON：

#### 模板 A：`l3_proto == "wireguard"`

```json
{
  "tag": "proxy101",
  "protocol": "wireguard",
  "settings": {
    "secretKey": "<wg_secret_key>",
    "address": ["172.16.0.2/32", "2606:4700:110::2/128"],
    "peers": [
      {
        "publicKey": "<wg_public_key>",
        "preSharedKey": "<omit_if_empty>",
        "endpoint": "162.159.192.1:2408",
        "keepAlive": 25
      }
    ],
    "reserved": [12, 34, 56],
    "mtu": 1280,
    "noKernelTun": true,
    "remoteDNS": ["1.1.1.1", "2606:4700:4700::1111"]
  },
  "streamSettings": {
    "finalmask": {
      "udp": [
        { "type": "salamander", "settings": { "password": "<wg_fm_pass>" } }
      ]
    },
    "sockopt": {
      "domainStrategy": "ForceIP",
      "dialerProxy": "proxy42"
    }
  }
}
```

- **构造细则**：
  - `noKernelTun`：默认 `true`；有 `dialerProxy` 或 `webtest` 测速时无条件强制 `true`；
  - `finalmask`：仅当 `wg_fm_mode != "0"` 且（无前置或自定义显式保留）时生成；`udphop` 若在自定义 JSON 中出现，必须校验其位于 `finalmask.udp` 末尾（对齐 `ssconfig.sh` 的 `append_hy2_finalmask` 约束）；
  - 可选键 `preSharedKey`、`keepAlive(==0)`、`reserved`、`remoteDNS`、`finalmask` 为空时直接省略。

#### 模板 B1：`l3_proto == "masque"` · 自建标准模式（`masque_mode == "standard"`）

```json
{
  "tag": "proxy102",
  "protocol": "masque",
  "settings": {
    "address": "masque.example.com",
    "port": 443,
    "remoteDNS": ["1.1.1.1", "1.0.0.1"]
  },
  "streamSettings": {
    "network": "masque",
    "security": "tls",
    "tlsSettings": {
      "serverName": "masque.example.com",
      "alpn": ["h2"],
      "fingerprint": "chrome",
      "pinnedPeerCertSha256": "<omit_if_empty>",
      "verifyPeerCertByName": "<omit_if_empty>"
    },
    "masqueSettings": {
      "host": "masque.example.com",
      "path": "/.well-known/masque/ip/*/*/",
      "user": "alice",
      "pass": "<masque_pass>"
    },
    "sockopt": {
      "domainStrategy": "ForceIP",
      "dialerProxy": "proxy42"
    }
  }
}
```

#### 模板 B2：`l3_proto == "masque"` · Cloudflare WARP 模式（`masque_mode == "warp"`）

```json
{
  "tag": "proxy103",
  "protocol": "masque",
  "settings": {
    "address": "162.159.198.1",
    "port": 443
  },
  "streamSettings": {
    "network": "masque",
    "security": "tls",
    "tlsSettings": {
      "serverName": "consumer-masque.cloudflareclient.com",
      "alpn": ["h3"]
    },
    "masqueSettings": {
      "warp": {
        "privateKey": "<ecdsa_p256_pkcs8_or_sec1_b64>",
        "publicKey": "<spki_b64_or_pem>",
        "address": ["172.16.0.2/32", "2606:4700:110::2/128"]
      }
    },
    "sockopt": {
      "domainStrategy": "ForceIP",
      "dialerProxy": "proxy42"
    }
  }
}
```

- **构造细则**：
  - `tlsSettings.alpn`：显式输出 `["h2"]` 或 `["h3"]`（驱动 `transport/internet/masque/dialer.go::usesHTTP2` 精确选择 TCP/H2 或 QUIC/H3）；
  - `warp` 模式下**绝不输出 `user`/`pass`**（互斥校验）；`host`/`path` 留空由 Xray 自动取 `cloudflareaccess.com` 与 `/`；
  - `pinnedPeerCertSha256` 与 `verifyPeerCertByName` 为空时省略（WARP 模式默认由 `warp.publicKey` 完成 SPKI 验证，无需任何 `allowInsecure`）。

### 4.2 后端 11 处地址提取、旁路与运行时精确改造表

| 文件 | 函数 / 位置 | 改造说明 |
| :--- | :--- | :--- |
| [`fancyss/ss/ssconfig.sh`](../../fancyss/ss/ssconfig.sh) | `extract_xray_outbound_server_addr` | 追加 `.settings.peers[]?.endpoint` 剥离端口逻辑（`masque` 的 `.settings.address` 已覆盖） |
| [`fancyss/ss/ssconfig.sh`](../../fancyss/ss/ssconfig.sh) | `init_protocol_config_paths` | `ss_basic_type == "10"` 映射 `L3_CONFIG_TEMP` / `L3_CONFIG_FILE="/koolshare/ss/xray.json"` |
| [`fancyss/ss/ssconfig.sh`](../../fancyss/ss/ssconfig.sh) | `__get_type_abbr_name` | `10)` 按 `ss_basic_l3_proto` 输出 `"MASQUE"` 或 `"WG"` |
| [`fancyss/ss/ssconfig.sh`](../../fancyss/ss/ssconfig.sh) | `extract_xray_like_server_field_from_json_text` & `resolve_current_node_server_meta` | 补齐 `wireguard`（`peers[0].endpoint`）与 `masque`/`hysteria`（`settings.address`/`port`）；`case` 纳入 `10` |
| [`fancyss/ss/ssconfig.sh`](../../fancyss/ss/ssconfig.sh) | `rewrite_xray_like_outbound_server` | 补齐 `wireguard)`（只改 host 留 port/IPv6 方括号）与 `masque\|hysteria)`（改 `.settings.address`） |
| [`fancyss/ss/ssconfig.sh`](../../fancyss/ss/ssconfig.sh) | `record_chain_bypass_addrs_from_config` | 追加 `.settings.peers[]?.endpoint` 提取并入 `ignlist`/`ignlist6` |
| [`fancyss/ss/ssconfig.sh`](../../fancyss/ss/ssconfig.sh) | `prepare_single_node_ipv6_outbound_json` | 同上，提取独立 IPv6 出口端点 |
| [`fancyss/ss/ssconfig.sh`](../../fancyss/ss/ssconfig.sh) | `apply_ss` & `validate_chain_proxy_preflight` | 接入 `creat_l3_json`、`fp_reuse_xray`、`start_xray`；启动前 Fail-Closed 校验 D2/D3/D4 |
| [`fancyss/scripts/ss_node_common.sh`](../../fancyss/scripts/ss_node_common.sh) | `fss_extract_xray_like_*` / `fss_node_json_server_host_port` / `xray_outbound_hosts` / `patch_ob_addr` | 补齐 `masque` 与 `wireguard` 双分支；拆分 `fss_node_can_use_dialer_proxy` vs `fss_node_can_be_dialer_proxy` |
| [`fancyss/scripts/ss_shunt_hot_reload.sh`](../../fancyss/scripts/ss_shunt_hot_reload.sh) | `hot_bypass_new_outbound_server` | 追加 `.settings.peers[]?.endpoint` 提取；有状态 L3 出站变更参数时先新 tag 后 `rmo` 回收旧 netstack |
| [`fancyss/scripts/ss_xray_hot_switch.sh`](../../fancyss/scripts/ss_xray_hot_switch.sh) | `hot_switch_node_eligible` & `hot_switch_extract_outbound_addr` | 纳入 `type=10`，补齐 `peers[].endpoint` 提取（`hot_switch_pick_tag_and_action` 已有代次 tag 原子切换，天然安全释放旧 L3 netstack） |

> 同步更新：[`fancyss/scripts/ss_node_shunt.sh`](../../fancyss/scripts/ss_node_shunt.sh)（`fss_shunt_node_supported` 放行 `10` + `fss_ids_have_l3_tunnel` 回落 + D4 IPv6 预检）、[`fancyss/scripts/ss_webtest.sh`](../../fancyss/scripts/ss_webtest.sh)（`fss_ids_have_l3_tunnel` 回落）、[`fancyss/scripts/ss_webtest_gen.sh`](../../fancyss/scripts/ss_webtest_gen.sh)（`wt_gen_l3_outbound`）与 [`fancyss/scripts/ss_node_subscribe.sh`](../../fancyss/scripts/ss_node_subscribe.sh)。

---

## 5. 导入、导出与分享链接规范

### 5.1 URI 协议族（严格单次 RFC 3986 解码 `uriPercentDecodeOnce`）

1. **WireGuard**：`wg://` 与 `wireguard://`
   ```text
   wireguard://<secretKey>@<host_or_[ipv6]>:<port>?publickey=<pub>&address=<v4,v6>&mtu=1280&reserved=12,34,56&psk=<psk>&keepalive=25#<remark>
   ```
2. **MASQUE**：`masque://`（标准模式与 WARP 模式通过参数区分）
   ```text
   # 标准模式
   masque://<user>:<pass>@<host_or_[ipv6]>:<port>?alpn=h2&sni=<sni>&host=<host>&path=<encoded_path>&fp=chrome&pcs=<sha256>&vcn=<name>&stack=dual#<remark>
   # WARP 模式
   masque://warp@<host_or_[ipv6]>:<port>?alpn=h3&sni=<sni>&privkey=<b64>&pubkey=<b64>&address=<v4,v6>#<remark>
   ```
   - 导出/二维码生成时同样受私有闭包与临时隐藏开关隔离保护。

### 5.2 文件与订阅导入

- **Clash / Mihomo YAML**：
  - `type: wireguard` → `type="10", l3_proto="wireguard"`（`ip`+`ipv6` 合并为 `wg_local_addr`，`dialer-proxy` 自动衔接链式与 D2/D3 校验）；
  - `type: masque`（若订阅提供）→ `type="10", l3_proto="masque"`。
- **标准 `wg-quick .conf`**（支持 3.6.x/4.0 弹窗粘贴 + 4.0 `#imports` 文件拖放，白名单追加 `.conf`，4 MiB 守卫 + 零原文错误日志）。
- **WARP 快捷粘贴 JSON**（如 `wgcf` / `usque` 导出的标准 JSON 片段）：在 MASQUE WARP 模式下支持一键解析 `private_key`、`endpoint_v4`/`v6`、`endpoint_pub_key`、`ipv4`/`ipv6` 填充表单。

---

## 6. 当前 3.6.x UI 详细设计（[`Module_shadowsocks.asp`](../../fancyss/webs/Module_shadowsocks.asp)）

### 6.1 节点添加/编辑弹窗：工整 `2 × 5` 协议栏（`#add_fancyss_node`）

```text
+-------------------------------------------------------------------------+
| 添加节点                                                                |
+--------------+--------------+--------------+--------------+-------------+
|   SS 节点    |   SSR 节点   |  VMess 节点  |  VLESS 节点  | Trojan 节点 |
+--------------+--------------+--------------+--------------+-------------+
|  Hysteria2   | ★ L3隧道节点 |  Naïve(Full) |  TUIC(Full)  | AnyTLS(Full)|
+--------------+--------------+--------------+--------------+-------------+
```

- 点击 `L3隧道节点` 触发 `tabclickhandler(10)`，内部显隐标志：`l3_on`、`l3_wg_on = l3_on && l3_proto=="wireguard"`、`l3_mq_on = l3_on && l3_proto=="masque"`、`l3_mq_std_on`、`l3_mq_warp_on`、`l3_wg_fm_pass_on`。

### 6.2 表单字段布局（`#table_add_nodes` 与 `#table_basic` 对称）

| 分区 | 控件 | `data.show` | 说明 |
| :--- | :--- | :--- | :--- |
| **载体选择** | `L3 隧道载体`（`select`：`WireGuard (UDP)` / `MASQUE (HTTPS·H3/H2)`） | `l3_on` | 切换即时切换下方专属行，局部保留已填输入 |
| **快捷填充** | 按钮「粘贴 `.conf` / `wg://` 自动填充」或「粘贴 WARP JSON 填充」 | `l3_wg_on` / `l3_mq_warp_on` | 折叠粘贴框，解析后自动回填表单 |
| **公共连接** | `节点别名`、`对端地址 (Server)`、`对端端口 (Port)` | `l3_on` | 复用 `name` / `server` / `port` |
| **WireGuard 区** | `本端隧道地址`（行尾动态 `[IPv4]`/`[IPv4+IPv6]`）、`私钥`（密码框）、`公钥`、`PSK`（密码框）、`WARP Reserved`、`MTU(1280)`、`KeepAlive(25)`、`直连伪装(FinalMask)`（关闭/`salamander`/`noise`/`自定义`）+ `伪装密码` | `l3_wg_on` | 链式绑定时在 FinalMask 行旁注“已走前置链，建议保持关闭” |
| **MASQUE 区** | `MASQUE 模式`（`自建标准` / `Cloudflare WARP`）、`传输协议(ALPN)`（`HTTP/3 (QUIC/UDP)` / `HTTP/2 (TCP+TLS · 可穿纯TCP前置)`）、`SNI`、`uTLS 指纹`、`pinnedPeerCertSha256`、`verifyPeerCertByName` | `l3_mq_on` | — |
| ↳ *标准模式子行* | `Host`、`Path`、`用户名`（禁 `:`）、`密码`（密码框）、`隧道地址族声明`（`双栈` / `仅IPv4` / `仅IPv6`） | `l3_mq_std_on` | 地址族声明直接驱动 D4 校验 |
| ↳ *WARP 子行* | `WARP 私钥(P-256)`（密码框）、`WARP 公钥(SPKI)`、`本端隧道地址`（至多1个v4+1个v6，行尾动态显示地址族徽章） | `l3_mq_warp_on` | 自动通过 SPKI 校验对端，无 `allowInsecure` |
| **公共高级** | `域名解析策略 (sockopt.domainStrategy)`、`隧道内 DNS (remoteDNS，可选)`、`强制用户态栈 (noKernelTun)`（仅 WG 显示，默认勾选） | `l3_on` | — |
| **链式前置与状态** | 复用现有 `前置代理（链式代理）` 行（过滤全部 `type=10` 节点，执行 D2）+ 下方只读 **L3 链路状态行** | `chain_proxy_on` / `l3_on` | 动态展示：`✅ L3穿透前置「X」无目标站RTT剪刀差` / `ℹ️ MASQUE H2 走TCP穿透，不依赖前置UDP` / `⚠️ SS原生UDP提醒(D3)` / `⚠️ MTU建议1280` |

### 6.3 节点管理列表（Tab 1）与节点分流（Tab 5）

- **列表徽章**：类型列按载体精确区分——`WG·L3`（带 FinalMask 时 `WG·FM`）、`MQ·H3`、`MQ·H2`（WARP 追加小标 `WARP`）。
- **分流规则弹窗（Tab 5）**：
  - 下拉标签显示 `[WG·L3]` / `[MQ·H3]` / `[MQ·H2]`，纯 IPv4 节点在 IPv6 下拉后缀 `[仅IPv4]`；
  - 选中纯 IPv4 L3 节点作为生效 IPv6 出口时，`validate_shunt_branch_dialer` 及 IPv6 保存校验**硬阻断**（D4），弹窗提示改选 `拒绝(过滤AAAA回退IPv4)` 或补配 IPv6；
  - `#shunt_rule_preview` 实时渲染：`命中后 -> 前置「JP-Reality」 -> [L3隧道·MASQUE H2] 落地「US-MQ」出站（目标站无 TCP/TLS RTT 剪刀差）`。

---

## 7. Next 4.0 UI 详细设计（`next/4.0` `fss4-*` 模块化架构）

### 7.1 架构红线（全部保持）

- **零新增顶层菜单页**：沿用 `fss4-nav.js` 既有 6 组 33 页；
- **零新增 ASP 静态控件**：全部 `type=10` 双载体动态表单由 `fss4-node-editor.js` 纯 `createElement` 渲染进 `#fss4-node-editor-config`，**`#93` `330/308` 静态控件审计基线零漂移**；
- **纯 ES5 UMD + 凭据闭包脱敏 + 零静默写入 + JS/Shell 双侧同源**（`fss4-routes.js` ↔ `ss_fss4_routes.sh`）。

### 7.2 节点与订阅 → 节点配置（`#config`，`fss4-node-editor.js`）

```text
+----------------------------------------------------------------------------+
| 节点配置（#config）                                       [ 取消 ] [ 保存 ] |
+----------------------------------------------------------------------------+
| 协议：[SS] [SSR] [VMess] [VLESS] [Trojan]                                  |
|       [HY2] [● L3 隧道] [Naïve] [TUIC] [AnyTLS]                            |
| 载体：(●) WireGuard (UDP)    ( ) MASQUE (HTTPS · H3 / H2)                  |
| 能力：[Full & Lite] [Xray 内置] [L3 落地] [不可作前置] [需UDP前置 / 纯TCP可]|
+----------------------------------------------------------------------------+
| ▶ 快捷填充：粘贴 .conf / wg:// / WARP JSON 自动解析（私钥直入私有闭包）    |
+----------------------------------------------------------------------------+
| [卡片 A：连接与认证]                                                       |
|   (WireGuard 时) Endpoint / Port / Local Address [IPv4✔][IPv6✔] /          |
|                  PrivateKey [•••][👁] / PublicKey / PSK [•••][👁]          |
|   (MASQUE 时)    模式 [自建标准 | Cloudflare WARP] · ALPN [H3/UDP | H2/TCP]|
|                  Server / Port / SNI / Fingerprint / PCS / VCN             |
|                  ↳ 标准：Host / Path / User / Pass [•••] / 地址族 [双栈▾]  |
|                  ↳ WARP：P-256 PrivKey [•••] / SPKI PubKey / Address [v4+6]|
+----------------------------------------------------------------------------+
| [卡片 B：链式穿透（前置代理）]                                             |
|   前置代理       [ JP-SS-2022 (SS) ▾ ]  (已排除全部 L3 节点 · 执行 D2)     |
|   穿透拓扑预览   路由器(gVisor) ═L3═▶ JP-SS-2022 ──▶ 落地                  |
|                  跳数: 2/8 · 目标站 RTT 剪刀差: 已消除 (<1ms)              |
|   • 若 WG 或 MASQUE/H3 + SS前置：⚠ [FRONT_SS_NATIVE_UDP] 提示放行 (D3)     |
|     💡 提示：若此节点 UDP 受限，可切载体为 MASQUE (H2/TCP) 走纯 TCP 穿透   |
|   • 若 MASQUE/H2 + 任意前置：✅ 纯 TCP 穿透生效，无需前置支持 UDP          |
|   • 若 WG + 绑前置 + MTU>1280：💡 建议 MTU=1280      [ 一键改为 1280 ]     |
+----------------------------------------------------------------------------+
| [卡片 C：直连伪装与高级参数 (默认折叠) ▾]                                  |
|   • WG：MTU [1280] · KeepAlive [25] · Reserved · noKernelTun [☑]           |
|         直连 FinalMask [关闭 | Salamander | Noise | 自定义JSON]            |
|   • 公共：domainStrategy [ForceIP ▾] · remoteDNS (IP列表，可选)            |
+----------------------------------------------------------------------------+
```

### 7.3 其余 4 个 4.0 页面的协同布置

1. **导入与登录（`#imports`，`fss4-imports.js`）**：
   - URI 流水线扩展至 **12 类方案**（新增 `wg://`、`wireguard://`、`masque://`）；
   - 文件流水线支持 `.conf`（`wg-quick`）与 Clash YAML `type: wireguard` / `type: masque`，保持 4 MiB 双侧边界、输入代次/SHA-256 守卫与全链路脱敏。
2. **节点库（`#nodes`，`fss4-nodes.js`）**：
   - 卡片与表格统一显示载体徽章 **`WG·L3`** / **`MQ·H3`** / **`MQ·H2`** + 地址族徽章 `[v4]` / `[v4+v6]`；
   - 详情面板展示 9 角色占用、穿透链状态及隔离分享二维码；
   - **`#89` 引用生命周期预检**：若用户修改了某上游前置节点导致其丧失 UDP 能力，自动扫描全部下游依赖 `requiresUdpFront == true` 的 WG / MASQUE(H3) 节点与分流规则并阻断（`FRONT_UDP_UNSUPPORTED`），而下游是 `MASQUE(H2)` 的链路不受影响。
3. **规则与出口 / IPv6（`#rules` / `#dual`，`fss4-shunt-rules.js` & `fss4-dualstack.js`）**：
   - 双栈两列独立执行 D2/D3/D4；
   - IPv6 列命中 `L3_NO_V6_LOCAL_ADDR`（D4）时硬阻断并内联提供两颗快捷操作按钮：**`将本规则 IPv6 设为拒绝（过滤 AAAA 走 IPv4 L3）`** 与 **`前往 #config 补配 IPv6 地址`**；
   - `#124` 最小运行变更清单将新增/变更 `type=10` 规则纳入 `hot_reload`（并正确守恒 `bypass:<uid>` 旁路项）。
4. **路径诊断（`#diag`，Issue `#91`）**：
   - 出口层证据卡直接展示载体、传输协议、跳数与 RTT 特征：
     - `L4/L7 分段代理 · 目标站存在 TCP/TLS RTT 剪刀差`
     - `L3 隧道出站 (WireGuard · 穿透 2 跳 UDP 前置 · MTU 1280) · 目标站无 TCP/TLS RTT 剪刀差`
     - `L3 隧道出站 (MASQUE H2/TCP · 穿透 1 跳 TCP 前置) · 目标站无 TCP/TLS RTT 剪刀差`
   - 严格区分 `已加载核验` 与 `仅预测（待应用/缺少实机证据）`。

### 7.4 `next/4.0` 模块改动清单

| 模块 | 同步点 |
| :--- | :--- |
| `fss4-nav.js` | `PROTOCOLS["10"]`（`L3 隧道`）与 `protocolCapability` 输出 `l3Tunnel` / `requiresUdpFront` |
| `fss4-refs.js` | `FULL_TYPES` / `LITE_TYPES` 含 `10`；`capForType` / `nodeCap` 依据 `extras[loc].l3Proto` / `masqueAlpn` / `l3HasV6` 精确输出能力；`walkLoop` 与 `refs.plan` 执行 D2/D3/D4；`sensKeyText` 补脱敏 |
| `fss4-routes.js` & `ss_fss4_routes.sh` | 双侧同源实现全跳 UDP 校验（仅 `requiresUdpFront` 时校验）、`L3_NO_V6_LOCAL_ADDR` 阻断、`routes.trace` 输出 `egressProfile` |
| `fss4-node-editor.js` | 10 协议 118/107 同义字段编辑器（WG + MASQUE 双载体切换、`.conf`/WARP JSON 解析、实时拓扑与一键 MTU 修正） |
| `fss4-imports.js` | `wg://` / `wireguard://` / `masque://` / `.conf` / Clash `wireguard` & `masque` |
| `fss4-nodes.js` | `WG·L3` / `MQ·H3` / `MQ·H2` 徽章、地址族标与隔离分享 |
| `fss4-shunt-rules.js` & `fss4-dualstack.js` | 双栈 D2/D3/D4 校验、IPv6 阻断快捷修复、`#124` 变更清单 |
| `fss4-network.js` & `#diag` | 入口/出口 RTT 特征分层证据展示 |

---

## 8. 分期落地顺序与验证矩阵

### 8.1 实施顺序

1. **Phase 1A（后端核心 + WG 载体 + 11 处旁路/热切补齐）**：`type=10`（`l3_proto=wireguard` + `FinalMask`）、拆分链式落地/前置能力函数、D2/D3/D4 启动预检、8 处 `peers[].endpoint` 提取补全、单节点/分流/热切/测速全通。
2. **Phase 1B（后端 MASQUE 载体补齐）**：在 `creat_l3_json` / `wt_gen_l3_outbound` / 订阅解析中补齐 `l3_proto=masque`（自建标准 + Cloudflare WARP，H3/H2 双 ALPN）与 `requiresUdpFront=false`（H2）放行规则。
3. **Phase 2（3.6.x UI `Module_shadowsocks.asp`）**：`2×5` 协议栏、双载体表单、`.conf`/WARP 快捷填充、节点徽章与 Tab 5 分流校验/预览。
4. **Phase 3（Next 4.0 UI `next/4.0`）**：全量接入 8 个 `fss4-*` 模块与 `ss_fss4_routes.sh`，保持 `#93` `330/308` 基线与四包构建矩阵全绿。

### 8.2 分层验证验收矩阵

| 层级 | 验证重点 | 验收标准 |
| :--- | :--- | :--- |
| **Xray 配置真验（`xray run -test`）** | 针对 4 类真实产物：① WG 直连 + FinalMask(`salamander`/`noise`)；② WG + `dialerProxy`；③ MASQUE 标准 H2/H3 + `dialerProxy`；④ MASQUE WARP H3/H2 | 内置 `xray v26.11.9` `run -test` 全部返回 `Configuration OK`（验证零非法字段如旧 `workers`） |
| **Shell / BusyBox 单元测试** | 11 处端点提取、D2（`L3_FRONT_DISALLOWED`）、D3（WG/H3+SS 提醒放行 vs H2+SS 无提醒）、D4（4 条 IPv6 路径全部硬阻断）、单节点热切与分流热重载 | 默认 bash 与 BusyBox 模式下全通过 |
| **3.6.x & 4.0 前端单测与基线审计** | `node_edit_save.js`、`proxy_form_save.js`、4.0 全套 `fss4_*.js` + `ss_fss4_routes.sh` 对齐测试、`test_fss4_acceptance_baseline.py`、`test_fss4_maintenance.py` | 纯 ES5 零违规、私钥/PSK/密码全链路 `[REDACTED]`、**`330/308` 静态控件零漂移**、四包（Full/Lite × HND/HND v8）打包全过 |
| **实机抓包验收（HND / HND v8）** | 自建目标 HTTPS 站抓包对比：① 普通 VLESS 落地；② `WG ──▶ VLESS`；③ `MASQUE(H2) ──▶ 纯TCP前置`；④ IPv6 分支设 `reject` 回退 IPv4 L3 | 目标端实测 `RTT_TCP` 与 `RTT_TLS` 差值 `< 2 ms`；MASQUE H2 在前置关闭 UDP 时正常连通；WAN 重拨与热切零泄漏 |

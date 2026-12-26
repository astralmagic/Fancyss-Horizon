# Fss4 DNS 主方案、ChinaDNS-NG 六路上游与 SmartDNS 分组（Issue #102）

## 1. 范围与三页共用草稿架构

本交付实现 Issue #102，覆盖设备与网络分组下三个共用同一份 DNS 草稿的页面：

- **DNS 方案**（`#dns` → `#fss4-page-dns-plan` / `#fss4-dns-plan-main`，`data-fss4-dns-route="dns"`）
- **ChinaDNS**（`#china` → `#fss4-page-chinadns` / `#fss4-dns-china-main`，`data-fss4-dns-route="china"`）
- **SmartDNS**（`#smart` → `#fss4-page-smartdns` / `#fss4-dns-smart-main`，`data-fss4-dns-route="smart"`）

核心模块为 [fss4-dns-config.js](../../fancyss/res/fss4-dns-config.js)（纯 ES5 UMD，`window.Fss4DnsConfig` / `module.exports`），采用严格 `createElement`/`textContent`/`addEventListener` 渲染，零 `.innerHTML`、零内联事件、零 Web Storage、零 `dummy_script.sh` 或旧式 DBus 写入。

切换 `ss_basic_dns_plan`（`chinadns-ng` ↔ `smartdns`）仅改变生效主方案选择，未激活方案的参数完整保留；进入未启用方案页面展示「设置保留」横幅与「选用此方案」按钮，单纯查看绝不切换主方案。

## 2. 61 项 3.6.10 字段映射与行为契约

| 页面 | 字段数 | 字段清单与关键行为 |
| --- | --- | --- |
| `#dns` | 7 | `ss_basic_dns_plan`、`ss_basic_node_ipv4_only`（默认关；仅影响节点与前置域名，纯 AAAA 节点返回 `NO_NODE_A`；变更按**完整重启**预览；联动跳转 `#dual`）、`ss_basic_block_resov`、`ss_basic_dns_serverx`（开启时原 `ss_dnsmasq` 文本原样保留并标为不生效，关闭后无损恢复；变更按完整重启预览）、`ss_basic_dns_hijack`、`ss_basic_proxy_newb`、`ss_dnsmasq`（严格 Base64 UTF-8 校验，保留普通非敏感注释） |
| `#china` | 51 | 策略 `ss_basic_chng`（1/2/3）；中国直连 1–3 与可信代理 1–3 共 6 槽位（各含 `_chk`、`_typ` 与 `udp`/`tcp`/`dot` 的 `_opt`/`_usr`，共 48 项）；直连/代理独立 AAAA 过滤 `ss_basic_chng_ipv6_drop_direc` / `ss_basic_chng_ipv6_drop_proxy` |
| `#smart` | 3 | 策略 `ss_basic_smrt`（兼容旧值 4/5/6 → 1/2/3）；`ss_basic_smrt_chn_dns` 与 `ss_basic_smrt_gfw_dns`（`j1:<base64 JSON>`），与瞬态下拉选择器 `smartdns_chn_selector` / `smartdns_gfw_selector` 严格分离 |

- **Full / Lite 裁剪**：Lite 包隐藏配置为 Full 专属的字段（`fullOnlyFields`）并原样保留已有 DBus 键值；Lite 下休眠的 Full 专属协议节点（类型 6/7/9）隔离保留，不阻塞无关 DNS 校验。
- **Schema 1 / Schema 2**：Schema 2 为空时绝不复活残留 Schema 1 节点；Schema 1 缺省 `type` 默认为 `0`（SS）。

## 3. ChinaDNS-NG 六路上游、AAAA 锁与 SmartDNS 1–16 边界

- **协议与候选隔离**：切换 `UDP` / `TCP` / `DoT` 仅展示 [dns_servers.json.js](../../fancyss/res/dns_servers.json.js) 中对应协议的候选（中国直连 UDP 槽位附带运营商 DNS，底部附 `99` 自定义选项），绝不覆盖其余两种协议的预设或自定义值。
- **精确校验与安全过滤**：对齐 `ssconfig.sh::fss_dns_sanitize_token` 与 `ss_base_dns.sh`，拒绝空白、控制字符、shell/配置注入字符、非法 IPv4/IPv6/端口与非法 DoT（仅接受 `host@ip[:port]` 或 `tls://host[@ip][:port]`），错误精确返回 `{group, slot, protocol, field, code, message}`；禁用行保留配置但不参与生效校验。
- **末条有效上游保护**：直连组与可信组各自至少保留 1 条启用的有效上游，禁用末条有效上游返回 `LAST_UPSTREAM_PROTECTED`。
- **固件无 IPv6 服务**：`ipv6Available === false` 时隐藏不可用 IPv6 候选，保留既有 IPv6 配置并提示。
- **AAAA 过滤与 `#88` 锁定恢复**：直连与代理 AAAA 开关独立；开启 IPv6 代理后按实际运行模式（对齐 `ssconfig.sh::ipv6_proxy_runtime_mode` 与 `Module_shadowsocks.asp::ipv6_proxy_is_reject_fw_ui(false)`：仅 `reject_fw`——如非模式 7 的 `outbound=reject`、非 Xray 核心的 `outbound=node` 或缺失/无效 `ss_basic_proxy_ipv6_node`——锁开；模式 7 下 `override`/`fallback` 均运行 `tproxy_v6` 锁关）锁定 `ss_basic_chng_ipv6_drop_proxy` 并解释原因，只读打开与无关 DNS 修改不产生虚假脏标记也不覆盖用户既有偏好，关闭强制条件后自动恢复用户原选择；分流规则显式拒绝仅影响对应匹配域名的 AAAA 并保留 A。
- **SmartDNS 1–16 边界**：`chn` 与 `gfw` 各自独立展示提供商、协议、地址与 IPv6 状态；添加时先去重（重复项不增加计数）；去重后 0 台阻断、1–16 台合法、17 台拒绝（`SMARTDNS_GROUP_LIMIT_EXCEEDED`）并在界面保留展示用户输入且绝不截断既有组；最后一台可用上游不可删除或禁用；关闭 IPv6 时既有 IPv6 条目往返保留并提示。

## 4. 跨来源冲突、`#108` 双方案判定与 `#107`/`#125` 证据契约

- **跨来源冲突**：`analyzeDomainConflicts` 对齐 `ss_fss4_dns.sh`，同策略自动去重，不同策略列出受影响来源与现行选择（按 `choiceOrder` 或输入顺序），随来源变化实时出现/消除，严禁泄露订阅链接、凭据或查询令牌。
- **`#108` 实引擎对接**：`evaluateDnsRouting` 直接调用 `Fss4Routes.computeRoutesCompileDetailed` / `computeRoutesTraceDetailed`（依赖缺失时 fail-closed 返回 `DEPENDENCY_MISSING`），同时产出 ChinaDNS-NG 与 SmartDNS 两套判定，完整覆盖阶段 0 `S108-05`（纯 AAAA 节点/前置返回 `NO_NODE_A`、业务 AAAA 不变）、`S108-06`（多跳前置缓存 AAAA 丢弃）、`S108-07`（关闭仅 IPv4 时允许 AAAA 节点）、`S108-08`（WAN6 延迟与过期回调 `wanEpoch:5 / callbackEpoch:4 -> discard, runtime6: pending, change4: false`）、`S108-09`（`AB/BA × override/fallback/reject` 四组向量）、`S108-20`（冷/局部重载同数量不同摘要触发失效且 0 语义 diff），并与真实 `ss_fss4_routes.sh` / `ss_fss4_dns.sh` 校对一致。
- **`#107` 保存与应用分离**：`previewSave` 为 `save_only`（不 reload，不重启；取消草稿绝不触发重启，重置用户 `drop_proxy` 偏好并仅撤回 `#82` 会话中本页 DNS 意图，保留其他页草稿）；`previewApply` 列出生效方案、上游、AAAA 过滤、规则域名、冲突与重启影响（`ss_basic_node_ipv4_only` / `ss_basic_dns_serverx` / `ss_basic_proxy_newb` 变更预览为 `full_restart`，其余 DNS 变更预览为 `dns_reload`）；覆盖 `S107-07`（单协议失败且旧版未验证回退 fail-closed 进入 `protected`、`loadedRevision: null`、`releaseGuard: false`）、`S107-09`（仅改 DNS 不越界）与 `S107-11`（预览后追加 `ss_basic_node_ipv4_only` 触发 `REPLAN` 且 `reusePlan: false`）。DNS 测试与独立重启 dnsmasq 明确说明仅针对**已加载版本**。
- **`#125` 五层运行态回读**：严格区分生成、进程、UDP/TCP 双协议监听、实际 A/AAAA 查询与防火墙就绪；缺省组件回读保持 `unknown` 绝不伪造 `verified`；引导失败、单协议监听、版本未对齐或 `saved_only` 绝不误报 `loadedVerified: true`，仅改 DNS 绝不误报全局就绪或扩大代理范围。

## 5. 分层验证记录

| 验证层级 | 状态 | 覆盖范围与说明 |
| --- | --- | --- |
| 源码自动化测试（Linux Podman `localhost/fss4-test:ubuntu24`） | **已通过** | `sh -n build.sh` / `bash -n build.sh` / `node --check fancyss/res/fss4-dns-config.js`；`tests/fss4_dns_config.js`（默认 sh / BusyBox / BusyBox applets 真实壳层一致性全通过）；`tests/fss4_page_dns_config.js`（ASP 静态与 BOM/LF、完整脚本顺序 VM、真实 `Fss4Nav`、无 `.innerHTML` DOM、堆叠 `unwrapHistory()` 全通过）；`tests/fss4_nav.js`（29/29）；`tests/test_fss4_roles.py`（23/23）；`tests/test_fss4_acceptance_baseline.py`（7/7）；`tests/proxy_form_save.js`；`tests/node_edit_save.js`；`tests/test_security_fixes.py`（19/19）；`tests/test_node_ipv4_only.py`（6/6）；`tests/test_ipv6_outbound.py`（25/25）；`tests/fss4_page_node_editor.js`；`tests/fss4_page_shunt_rules.js`。注：`tests/test_google_play_rules_and_smartdns_inherit.py` 中 `SmartDNSAntiInheritanceTests`（3/3）及 `test_geodata_no_fetch_still_regenerates_pure_local_site_assets`（1/1）全部通过；其余 2 项读取 `rules_ng/` 因当前工作树启用 `core.sparseCheckout=true` 未检出 `rules_ng/` 失败（环境限制，非本次改动引入）。 |
| 四包打包与 CI 矩阵检查 | **已通过** | `build.sh` 白名单与 `.github/workflows/build-release.yml` 四包（`hnd`/`hnd_v8` × `full`/`lite`）校验及 `phase2-batch3` 分片（`16` 分片，总 PR 并发作业 `18 <= 20`），经 `tests/test_fss4_maintenance.py`（11/11，含 `test_01` 与 `test_08` 实包 tar）核验通过 |
| 路由器实机验收 | **未测** | 本轮未在真实 HND / HND v8 路由器设备上安装与实测 |

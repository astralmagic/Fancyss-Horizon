# Fss4 访问控制默认范围、设备例外与 UDP / QUIC 联动编辑器（Issue #100）

## 1. 范围与页面定位

本交付实现 Issue `#100` 的访问控制编辑器（设备与网络 → 访问控制 `#acl`），严格消费阶段 0 已冻结的 `#108`（`Fss4Acl` / `ss_fss4_acl.sh`、`Fss4Routes`）契约，并与 `#90`（入口概览 `#devices`）、`#91`（路径诊断 `#diag`）、`#84`（`Fss4Nav`）和 `#82`（`Fss4Drafts`）保持洁净边界：

- 挂载页：`#acl`（接入 `#84` `Fss4Nav` 时挂载至 `#fss4-page-acl`；独立挂载容器为 `#fss4-acl-editor-root` / `#fss4-acl-main`，带 `data-fss4-acl-route="acl"`，绝不携带 `data-fss4-hash`）。
- 零静态控件增量：`#fss4-acl-editor-root` 不含任何静态 `<input>` / `<select>` / `<textarea>`，严格保持 `#93` 静态控件审计 `330 / 308` 精确不变。
- 零旧路径破坏：完整保留 `Module_shadowsocks.asp` 中全部 3.6.10 原访问控制函数（`get_acl_source_meta`、`normalize_acl_default_raw_mode`、`sync_acl_checkbox_state_by_mode`、`handle_acl_quic_toggle`、`refresh_acl_html`、`pullLANIPList`、`addTr`、`delTr`），不触碰 `#92` / `#97` / `#90` 脚本，不调用 `dummy_script.sh` 或任何 DBus 写接口。

## 2. 模块架构与依赖顺序

- `fancyss/res/fss4-acl-editor.js`：纯 ES5 UMD 模块（浏览器 `window.Fss4AclEditor` / Node `module.exports`），与阶段 0 只读规范化器 `fancyss/res/fss4-acl.js` 职责分离；禁止 `.innerHTML`、`insertAdjacentHTML`、内联事件处理器及浏览器本地存储，全部 DOM 节点采用 `createElement` + `textContent` 构建，并对所有可见文本（设备别名、在线客户端名、节点名、预览、ViewModel 与 DOM）执行 `redactText` / 递归 `redactTree` 脱敏。
- **直接消费 `#108` `Fss4Acl`（缺失即 Fail-Closed）**：所有规则规范化、IPv4/IPv6/DNS 劫持/路由器 EXT 推导与 Decision F `0 → 1` / `1 → 0` 双设备影响预览全部委托给 `Fss4Acl.computeAclNormalizeEnvelope`（或外部 `aclAdapter`）；若缺少 `Fss4Acl`，立即 Fail-Closed 返回 `DEPENDENCY_MISSING` 与 `evidence: "unknown"`，阻止编辑与任何绕过确认门的行为。
- `fancyss/webs/Module_shadowsocks.asp`：在 `/res/fss4-network.js` 之后、`/res/dns_servers.json.js` 之前加载 `/res/fss4-acl-editor.js`；在 `init()` 与 `get_dbus_data()` 中接入 `fss4_acl_editor_sync_from_dbus()`；在空 DBus 下严格以空态打开，绝不自动注入演示夹具；监听 `hashchange`、`popstate` 与 `history.pushState`/`replaceState`（并在 `unmount()` 时还原原始 `history` 方法与监听器），支持 `#acl?field=...&focus=...` 深链定位与 `#90` `Fss4Network` 范围同步。
- `build.sh` 与 `.github/workflows/build-release.yml`：将 `fss4-acl-editor.js` 加入四包白名单与四包资产核对，并在 `fss4-tests` 矩阵新增 `phase2-batch2` 分片（总 PR 并发作业 `1 + 15 + 1 = 17 ≤ 20`）。

## 3. 核心契约与行为对齐

### 3.1 精确 3.6.10 DBus 键名与模式收窄

- **默认规则（置顶）**：`ss_acl_default_mode`（规范化为 `follow` 或 `0`）、`ss_acl_default_mode_format`（显式保存升级为 `2`，读旧格式 `!= 2` 时按 `S108-14` 解释 UDP=0、端口 `22,80,443,8080,8443`）、**复数键** `ss_acl_default_ports`（绝不提交单数 `ss_acl_default_port`）、`ss_acl_default_udp`、`ss_acl_default_quic`。
- **指定设备行**：**单数键** `ss_acl_port_N`、`ss_acl_match_N`、`ss_acl_ip_N`、`ss_acl_mac_N`、`ss_acl_name_N`、`ss_acl_mode_N`（仅允许 `0/1/2/3/5/7`，**绝不写入 `follow`**）、`ss_acl_udp_N`、`ss_acl_quic_N`。删除行清空该行全部 8 个键。

### 3.2 三种显式匹配方式、旧空值兼容（`#118`）与重叠分析

- `""`（旧空值自动兼容）：只读保留且绝不静默补写 `ss_acl_match_N`；缺少 MAC 时明示 `MAC_UNAVAILABLE` 及 IPv6 回落路径（不回写邻居表）。
- `mac`（仅 MAC）：允许空 IP（保存、重载、升级、恢复均不被删除），IPv4/IPv6 均按 MAC 匹配，支持 DHCP 换址（`S108-02`），不写入路由器 EXT（`EXT_NO_IP_MARK`）。
- `ip`（仅 IP/CIDR）：允许单 IPv4 或 CIDR，提交时清空 `ss_acl_mac_N` 且绝不自动补回 MAC，不生成 MAC 专属 IPv6 规则（`IP_MODE_NO_IPV6`）。
- `ip_mac`（单 IPv4 + MAC）：拒绝 CIDR（`HOST_REQUIRED`）并要求合法 MAC，不生成 MAC 专属 IPv6 规则（`IP_MAC_MODE_NO_IPV6`），不写入路由器 EXT（`EXT_NO_IP_MARK`）。
- 未知 `ss_acl_match_N` 值：保留为 `pending_repair`（`ACL_INVALID`），绝不编译为宽泛通配规则（`wildcards = 0`）。
- 切换匹配方式保留编辑快照：由 `ip_mac` 切换为 `ip` 时明确警示确认后将清空解绑 MAC，取消即恢复原字段（含原 MAC）。按保存顺序对比重叠范围（同 MAC 多 IP、DHCP 换址风险、CIDR 遮挡 vs 顺序优先、重复规则）。

### 3.3 Decision F（`0 → 1 → 0`）与双设备影响预览

- 零例外时有效默认强制跟随主模式，原默认绕过（`0`）作为休眠值保留；新增首条有效例外自动恢复休眠绕过。
- 增首条（`0 → 1`）与删末条（`1 → 0`，例如主模式 7、其余绕过 `0`、仅电视例外 → 删除电视预览手机由 `0 → 7`）均经 `Fss4Acl` 产出双设备前后对照，**默认取消**（`confirmRequired: true`，`defaultAction: "cancel"`），未确认前零写入。删除任意例外均预览回落后的规则/默认去向。

### 3.4 UDP / QUIC 能力矩阵与交互联动

- 严格区分 **原始存储值（`raw`）**、**能力推导有效值（`effective`）** 与 **提交值（`submitted`）**，覆盖普通模式（`1/2/5/7`）、游戏模式（`3`：强制 UDP 开与 `all` 端口，QUIC 仍可选）、不通过代理（`0`：UDP/QUIC 失效）、NaïveProxy（锁定 UDP 关、QUIC 屏蔽）、无 UDP 能力 AnyTLS（锁定 UDP 关、QUIC 屏蔽）与启用 UDP 能力 AnyTLS（解锁并恢复原始偏好）。
- 系统节点能力解析严格支持 Schema 2 Base64 JSON 与 Schema 1 规范键（`ssconf_basic__identity_*` 且 `fss_data_schema === '1'` 优先），**绝不回退 `nodes[0]`**。
- 关闭 QUIC 屏蔽前按有效 UDP 状态弹出两种独立提示（UDP 关 → HTTP/3 可能直连；UDP 开 → QUIC 经代理转发可能影响视频速率），取消恢复屏蔽；在未屏蔽 QUIC 时关闭 UDP，自动恢复 QUIC 屏蔽并给出解释。

### 3.5 在线客户端选择器、聚焦/IME 保护与跨页联动

- 在线客户端选择器支持读取 `window.clientList`、传入 `lanClients` 或邻居只读建议，一键带入 IP、MAC 与别名，也支持手动输入；输入过程采用 `compositionstart`/`compositionend` 与局部内联预览刷新，不销毁当前 `<input>`，完整保留焦点、光标位置与中文输入法组合态。
- 变更预览与回读后向 `#90` `Fss4Network` 同步有效设备数与范围摘要，并提供 `#91` 路径诊断（`#diag?device=...&family=...&source=acl`）与 `#devices` 跳转；增删改、取消及反复切页绝不丢失 `#82` `Fss4Drafts` 中无关未提交草稿。

## 4. 阶段 0 对照与分级验证口径

| 验证层级 | 范围与测试载体 | 状态 |
| --- | --- | --- |
| 源码单测与实壳对齐 | `tests/fss4_acl_editor.js`（ES5 静态检查、`S108-01/02/03/04/13/14/15`、`ss_fss4_acl.sh` default/BusyBox/applets 一致性、`Fss4Routes`、`Fss4Drafts`、Schema 1/2 能力矩阵） | 在 Linux 容器（`localhost/fss4-test:ubuntu24`）执行 |
| ASP 页面与真实 `Fss4Nav` | `tests/fss4_page_acl_editor.js`（精确 ASP 脚本顺序、严禁 `innerHTML`、真实 `fss4-nav.js`、深链聚焦、焦点/光标/IME、`#90` 同步、`history` 恢复、零写入、3.6.10 函数保留） | 在 Linux 容器（`localhost/fss4-test:ubuntu24`）执行 |
| 打包与基线回归 | `tests/test_fss4_maintenance.py`（`test_01`/`test_08` 四包）、`tests/test_fss4_acceptance_baseline.py`（`330/308` 控件）、`tests/fss4_nav.js`、`tests/test_fss4_roles.py`、`tests/proxy_form_save.js`、`tests/node_edit_save.js`、`tests/test_security_fixes.py` | 在 Linux 容器（`localhost/fss4-test:ubuntu24`）执行 |
| 实机验收（HND / HND v8 四包实机） | 真实路由器安装后冷启/热应用、TCP 443/端口外请求/UDP/QUIC 实测与回退 | **未测** |

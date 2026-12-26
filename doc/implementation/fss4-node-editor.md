# Fss4 统一九类节点编辑器与条件参数校验（Issue #96）

## 1. 范围与页面路由

本交付实现 Issue #96 的统一节点编辑器与条件参数校验，承载路径为：

- 节点与订阅 → 节点配置：`#config`（接入 `#84` `Fss4Nav` 时挂载到 `#fss4-page-node-editor`，支持 `#config?uid=...`、`#config?locator=...`、`#config?mode=add` 深链）

核心模块为 `fancyss/res/fss4-node-editor.js`（纯 ES5 UMD，导出 `window.Fss4NodeEditor` / `module.exports`，禁用 `let`/`const`/`=>`/模板字符串/`Object.assign`/`Array.from`），采用 `createElement`/`textContent`/`addEventListener` 严格 DOM 渲染，零 `.innerHTML`、零内联事件、零 Web Storage、零 `dummy_script.sh` 或旧式 DBus 写入。

## 2. 九类协议 6 维能力矩阵（Full 9 类 / Lite 6 类）

统一复用 `#106` `Fss4Refs.capForType`，按保存（`save`）、单节点运行（`run`）、分流落地（`landing`/`shunt`）、前置（`front`）、UDP（`udp`）与分享（`share`）六个维度判定：

| 协议类型 | 名称 | Full | Lite | 单节点运行 | 分流落地 / 前置 | UDP | 分享 | 关键约束 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `0` | Shadowsocks (SS) | 是 | 是 | 是 | 关闭/`http` 可；`tls` 不可 | 是 | 是 | 游戏模式 (`mode=3`) 隐藏混淆；`tls` 混淆禁止作为分流出口或前置 |
| `1` | ShadowsocksR (SSR) | 是 | 是 | 是 | 否 / 否 | 是 | 是 | 与 SS 共用密码与加密字段 |
| `3` | VMess (V2Ray) | 是 | 是 | 是 | 是 / 是 | 是 | 表单可 / JSON 不可 | 表单与自定义 JSON 二选一；自定义 JSON 返回 `UNSUPPORTED_SHARE` |
| `4` | VLESS (Xray) | 是 | 是 | 是 | 是 / 是 | 是 | 表单可 / JSON 不可 | 支持 TCP/KCP/WS/H2/QUIC/gRPC/HTTPUpgrade/XHTTP；TLS/Reality；XHTTP `h3` 与 `h2`/`http/1.1` 互斥；主通道与独立下行分开核对 TLS/SNI/校验 |
| `5` | Trojan | 是 | 是 | 是 | 是 / 是 | 是 | 是 | 密码、SNI、`ai`、`pcs`、`vcn`、`tfo` |
| `6` | NaïveProxy | 是 | 休眠只读 | Full | 否 / 否 | 否 | Full | Lite 保留原始资料且不阻止无关修改 |
| `7` | TUIC | 是 | 休眠只读 | Full | 否 / 否 | Full | Full | 校验 `relay.server` 结构；Lite 隔离保留 |
| `8` | Hysteria2 (HY2) | 是 | 是 | 是 | 是 / 是 | 是 | 是 | 端口规范化（`443/8443:8445` → `443,8443-8445`），阻断 `0`/`65536`/反向范围/空分组；启用 salamander 才展示 `hy2_obfs_pass` |
| `9` | AnyTLS | 是 | 休眠只读 | Full | 否 / 否 | 仅 `ss_basic_anytls_udp=1` | Full | 严禁按版本名称放开 UDP；单节点不含本地 UDP DNS 中继 |

## 3. 90 / 79 对同义字段统一映射与 98 项 3.6.10 清单对照

原「帐号设置」（`ss_basic_*`）与原「节点管理弹窗」（`ss_node_table_*`）的全部同义字段统一收口至单一规范字段模型（`SYNONYM_FIELDS`）：

- **Full**：90 对同义字段（公共 4 + SS 2 + SSR 4 + VMess 21 + VLESS 28 + Trojan 6 + Naïve 5 + TUIC 1 + AnyTLS 5 + Hy2 13 + 链式前置 1）
- **Lite**：79 对同义字段（剔除 11 项 Full 专属字段：Naïve 5 + TUIC 1 + AnyTLS 5，休眠原始数据完整保留）
- **3.6.10 全量 98 项清单**：90 对同义字段 + 2 项表专属字段（`ss_node_table_mode` 单节点模式、`ss_node_table_name` 节点别名；`ss_basic_mode` 为方案主模式不合并） + 2 项专用控件（`continue_add_box`、`tabclickhandler`） + 4 项动作入口（`add_ss_node_conf`、`edit_conf_table`、`edit_ss_node_conf`、`cancel_add_node`）

切换节点前清空瞬态草稿，杜绝跨节点交叉写入；所有新建节点默认关闭证书跳过校验（`*_ai` 为空），编辑已有节点完整保留显式选择。自定义 JSON 明文与 Schema 1 旧 Base64 按存储格式最多解码一次（`decodeStoredJsonOnce`），禁止二次解码。

## 4. 局部快照、连续添加、链式校验与 `#89` 引用预检

- **局部快照与取消**：切换协议、JSON 或安全选项时保留未提交输入；取消或按 `Escape` 恢复局部快照并将节点差异归零，同时保持 `#82` 跨页草稿（如 DNS 方案修改）完整不变。
- **连续添加**：`continue_add_box` 仅在新增模式出现；连续添加 A、B 后取消 C，草稿仅保留 A、B 且不激活节点。
- **订阅来源保护**：仅修改别名直接作为同 UID 本地别名覆盖，不触碰系统、兜底、备用、ACL、IPv6、WebRTC 与凭据；修改连接参数需显式选择“另存为本地副本”（`saveAsCopy`），默认不迁移已有用途（`migrateRoles: false`）。
- **链式前置校验**：下拉自动排除自身与不兼容协议；从落地计数同时核对继承前置与显式分支前置，8 跳合法，第 9 跳（`CHAIN_DEPTH`）与自环/两跳/间接环路（`CHAIN_CYCLE`）精确报告冲突节点与分支并阻断提交。
- **`#89` 影响预检**：协议或混淆变更直接调用 `Fss4Refs.computeRefsPlanModel`（严禁伪造已验证 `loaded` 证据），覆盖 S106-13（Lite 活动 Full 专属阻断且零首节点回退）、S106-14（无引用 Full 专属隔离保留）、S106-16 与 S106-20（活动角色能力丧失返回 `CAPABILITY_LOSS`）。
- **凭据隔离与脱敏**：真实凭据存于私有闭包，摘要、差异、预检、ViewModel、日志与 DOM 均以 `[REDACTED]` 脱敏；显示掩码（`***`/`[REDACTED]` 等）绝不回写覆盖真实凭据。

## 5. 打包与分层验证记录

- `Module_shadowsocks.asp` 保持 UTF-8 BOM 与 LF，在 `/res/fss4-nodes.js` 后、`/res/dns_servers.json.js` 前加载 `/res/fss4-node-editor.js`，仅增加空挂载容器 `#fss4-node-editor-root` / `#fss4-node-editor-config`（零静态 `<input>`/`<select>`/`<textarea>`，保持 `#93` `330/308` 控件审计，不带 `data-fss4-hash`）。
- `build.sh` 白名单与 `.github/workflows/build-release.yml` 四包检查纳入 `fss4-node-editor.js`，新增 `phase2-batch2` CI 分片（PR 并发作业总数 `17 <= 20`）。
- **验证分层**：
  - 源码自动化测试（Linux Podman 容器 `localhost/fss4-test:ubuntu24`）：`tests/fss4_node_editor.js`、`tests/fss4_page_node_editor.js`、`tests/fss4_nav.js`、`tests/test_fss4_roles.py`、`tests/test_fss4_acceptance_baseline.py`、`tests/test_fss4_maintenance.py`、`tests/proxy_form_save.js`、`tests/node_edit_save.js`、`tests/test_security_fixes.py`。
  - 安装包检查：四包（`hnd`/`hnd_v8` × `full`/`lite`）打包与资产一致性由 `test_fss4_maintenance.py::test_08`、`test_fss4_roles.py` 与 `test_fss4_acceptance_baseline.py` 校验。
  - **实机验收**：**未测**（本轮未在真实 HND/HND v8 路由器设备上安装与运行）。

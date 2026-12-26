# Fss4 分享链接、本地 YAML / TXT 导入与 ssLinks 登录（Issue #99）

## 1. 范围与架构概览

本交付实现 **Issue #99**（节点与订阅 → 导入与登录 `#imports`，接入 `#84` `Fss4Nav` 时挂载至 `#fss4-page-import-login`），由首次配置（`#85` / `#welcome`）与节点库（`#86` / `#nodes`）共用同一入口，提供纯 ES5 前端模型、解析预览、影响确认及严格脱敏的 DOM 挂载：

- **模块文件**：`fancyss/res/fss4-imports.js`（纯 ES5 UMD：`window.Fss4Imports` / `module.exports`）
- **页面挂载**：`fancyss/webs/Module_shadowsocks.asp` 加载 `/res/fss4-imports.js`（位于 `/res/fss4-subscribe.js` 之后、`/res/dns_servers.json.js` 之前），新增零静态表单控件的薄挂载容器 `#fss4-imports-root` / `#fss4-imp-main`（`data-fss4-imp-route="imports"`，不含 `data-fss4-hash`）、响应式 `.fss4-imp-*` 样式、`init()`/`get_dbus_data()` 同步钩子 `fss4_imports_sync_from_dbus()` 与 `#fss4-imports-page-script`。
- **真实跨模块复用**：
  - 复用 `#96` `Fss4NodeEditor` 的端口标准化（含 Hysteria2 端口区间 `normalizeHy2PortSpec`）、单端口校验、XHTTP 主/下行 `downloadSettings` 检查（`inspectXhttpChannels`）、自定义 JSON 校验与 Lite/Full 能力矩阵（`getProtocolCapability`）。
  - 复用 `#98` `Fss4Subscribe` 管理 ssLinks 登录后的独立订阅档案与同步执行。
  - 复用 `#106` `Fss4Refs`（`buildUsageGraph`）校验导入前后既有 `system` / `fallback` / `front` / 分流规则路径零隐式变化。
  - 被动只读读取 `#82` `Fss4Drafts`（不预建未请求会话、不携带或改写无关草稿）。

## 2. 三类来源流水线

### 2.1 来源一：分享链接（`uri`）

- 逐行解析全部 10 类协议方案（11 种前缀）：`ss://`、`ssr://`、`vmess://`（标准 Base64 JSON 与 AEAD URI）、`vless://`、`trojan://`、`hy2://` / `hysteria2://`、`tuic://`、`naive+https://`、`naive+quic://`、`anytls://`，并支持单块 Base64 链接包（显式标记 `sourceFormat: 'uri_base64_bundle'`）。
- **单次解码与零重复解码保证**：`uriPercentDecodeOnce` 严格对齐 `fancyss/scripts/ss_node_subscribe.sh::sub_uri_percent_decode` 与 `tests/test_uri_credentials_decode.py`：仅对合法 `%XX` 执行一次 RFC 3986 解码，原样保留 `+` 与畸形转义（如 `%zz`），Base64 解码后的密码绝不二次百分号解码；逐项输出 `fieldEncodings` 标注字段编码方式、来源与解码次数（`0` 或 `1`）。
- **Lite / Full 能力裁剪**：通过真实 `Fss4NodeEditor.getProtocolCapability` 将 Lite 不支持的 Full 专属协议（NaïveProxy、TUIC、AnyTLS）明确归为 `incompatible`（`FULL_ONLY_IN_LITE`）并给出逐行原因；Lite 可继续导入其余支持项（如 SS HTTP 混淆、Hysteria2 端口范围、VLESS XHTTP），无静默丢弃，且**一次性导入绝不生成订阅档案（`profilesCreated: 0`）**。

### 2.2 来源二：本地 YAML / TXT 文件（`file`）

- 文件选择（`via: 'picker'`）与拖放（`via: 'drop'`）共用唯一入口 `ingestFile(fileSpec, opts)`；文件选择器读取后重置 `value`，支持再次选择同一文件并推进 `selectionSeq` 与 `inputGeneration`。
- **前后端双侧 4 MiB 边界校验**：`validateFileMeta` 与 `validateBackendFilePayload` 均以 `MAX_FILE_BYTES = 4194304`（exact 4 MiB）为准，并按 `Math.max(reportedSize, utf8ByteLength(content))` 防元数据伪造；`<= 4 MiB` 放行，`> 4 MiB`、空文件、非法扩展名及格式错误一律拒绝（`writes: 0`），且**绝不将原始文件内容写入错误日志**。
- 支持 Clash / Mihomo YAML（块映射与流映射、单/双引号字面量零百分号解码、嵌套 `xhttp-opts.extra.downloadSettings`、Hysteria2 `ports` 范围、SS `plugin-opts`）及 TXT 链接列表（明文与 Base64 链接包）。
- **输入代次与 SHA-256 替换保护**：每次解析绑定 `(inputGeneration, inputDigest)`（纯 ES5 SHA-256）。若用户在确认前替换文件或编辑文本，针对旧代次/旧摘要的确认请求直接返回 `INPUT_CHANGED`（`writes: 0`、`affectedRequestOnly: true`），不影响新输入或其他页签。

### 2.3 来源三：ssLinks 登录（`sslinks`）

- **凭据隔离**：密码仅保存在闭包私有内存变量 `sslinksEphemeralPassword` 中，提交或切换账号/卸载时立即清空；绝不进入 `localStorage`/`sessionStorage`、DOM `value`/`textContent`、ViewModel、日志、`#82` 草稿或 `getSanitizedKv()`。
- **登录前范围确认**：登录前明确展示将通过 `#98` 创建/更新的独立 ssLinks 档案、默认计划及同步范围，需用户显式确认（`preLoginConfirmed === true`）后才允许提交。
- **登录态与同步态分离**：登录成功但同步失败时同时展示 `loginState: 'logged_in'` 与 `syncState: 'sync_failed'`，允许**仅重试同步**（无需重输密码、不重复建档）。
- **账户/来源/请求代次隔离与手工配置保护**：请求绑定 `(accountKey, sourceKey, requestGeneration)`；防重复点击（`LOGIN_IN_FLIGHT`）；切换账号立刻清理密码并递增代次，迟到的旧账号登录/同步响应统一丢弃（`STALE_REQUEST_DISCARDED`）；重登或订阅地址变更仅更新 `#98` 中该账号既有档案的 URL，**绝不重复建档，也绝不覆盖用户手工修改的定时计划或过滤条件**。

## 3. 结果分类、返回行为与安全约束

- **六类行级分类 + 四类汇总核对**：逐项标注 `added` / `duplicate` / `skipped` / `incompatible` / `needs_fix` / `failed`，同时输出四类数量（可接纳、重复、受版本限制、需手动修正），保证汇总与行级严格一致。同名但连接/凭据不同的节点按独立新节点导入，绝不按同名静默合并。空输入或 `added === 0` 禁止确认。
- **首次导入 vs 多节点返回行为**：
  - 首次单节点导入（导入前节点数为 `0`）：返回 `#85` 首次配置（`#welcome`）确认使用模式与作用范围，启用服务需另行确认；退出引导保持停用（`serviceRunning === false`）。
  - 已有多节点方案导入：返回原调用入口（如 `#nodes` / `#profiles`），保持服务启停状态不变，并通过真实 `#106` `Fss4Refs` 确认 `system` / `fallback` / `front` / 分流规则零隐式变化。
- **工程硬约束**：纯 ES5、零 `.innerHTML`/内联事件/Web Storage、每轮包裹独立失活令牌的闭包安全 `unwrapHistory()`（外层叠包乱序 `unmount()` 后即使不重置 `history.pushState` 再重新 `init()`，旧闭包不再重复触发且新闭包仅同步 1 次）、异步 `FileReader` 序列守卫防乱序覆盖、仅使用 `Fss4Nav` 合法查询键、全链路 `redactText`/`redactTree` 递归脱敏（含公开 `parseUriBlock`/`parseLocalFile` 直接返回值）。

## 4. 分层验证记录

| 验证层级 | 验证内容 | 状态 |
| --- | --- | --- |
| 源码测试（Linux 容器 `localhost/fss4-test:ubuntu24`） | `sh -n build.sh`、`bash -n build.sh`、`node --check fancyss/res/fss4-imports.js`、`node --check fancyss/res/fss4-subscribe.js`、`node tests/fss4_imports.js`（10/10）、`node tests/fss4_page_imports.js`、`node tests/fss4_node_editor.js`、`node tests/fss4_subscribe.js`、`node tests/fss4_page_subscribe.js`、`node tests/fss4_nav.js`（29/29）、`python3 tests/test_fss4_roles.py -v`（23/23）、`python3 tests/test_fss4_acceptance_baseline.py -v`（7/7）、`node tests/proxy_form_save.js`、`node tests/node_edit_save.js`、`python3 tests/test_security_fixes.py -v`（19/19）、`python3 tests/test_uri_credentials_decode.py -v`（5 passed, 1 skipped：容器无 x86_64 `sub-tool` 原生二进制） | 通过（详见本轮输出） |
| 安装包检查（四包构建模拟） | `python3 tests/test_fss4_maintenance.py -v Fss4MaintenanceTests.test_01_static_no_legacy_no_writes_and_workflow_matrix Fss4MaintenanceTests.test_08_build_allowlist_full_lite_four_packages_and_tarballs`（2/2：HND / HND v8 的 Full / Lite 四包白名单、脚本闭合与 16 分片 / 18 PR 作业校验） | 通过 |
| 实机验收（HND / HND v8 真实路由器） | 真实固件四包安装、真实上传/拖放与 ssLinks 接口端到端验收 | **未测** |

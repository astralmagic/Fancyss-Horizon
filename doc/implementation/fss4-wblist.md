# Fancyss Horizon 4.0 黑白名单（#wan）实现与验证文档（Issue #101）

## 1. 目标与范围

对应 Epic #80、#101（前置 #90、#108，关联决策 E、F）及 3.6.10 基线中的 `#94` 静态名单校验与 `#110–#112` 原子交换恢复修正：

- 在 `设备与网络 → 黑白名单 (#wan)` 统一维护四份清单：
  - **优先直连（旧：白名单）**：`ss_wan_white_ip`（IP/CIDR）、`ss_wan_white_domain`（域名）
  - **强制代理（旧：黑名单）**：`ss_wan_black_ip`（IP/CIDR）、`ss_wan_black_domain`（域名）
- 完整保留四份清单的原始文本、行号、`#` 注释、空行与空白分隔符，**绝不静默删除非法条目或跨名单冲突条目**。
- 单框清空只影响该清单；取消编辑还原精确原文且不丢其余 3 份清单、隐藏/Full 专属字段或跨页 `#82` 草稿（如 IPv6 草稿）。
- 本轮交付严格保持只读与内存草稿/模拟验证路径，不直接写 DBus、不调用 `push_data` / `dummy_script.sh` / `save()`。

## 2. 模块架构与文件清单

| 文件 | 角色 |
| --- | --- |
| `fancyss/res/fss4-wblist.js` | 纯 ES5 UMD 模块（`window.Fss4Wblist` / `module.exports`）：`#94` 等价 IP/CIDR 与域名解析校验器、跨名单精确冲突与宽网段/父域名覆盖分析、`#108` `routes.compile`/`routes.trace` 联调、三类集合所有者与摘要幂等/失败回滚/WAN6 并发恢复状态机、纯 DOM 挂载器（零 `innerHTML`、持久化 `<textarea>` 保持焦点/光标/IME）。 |
| `fancyss/webs/Module_shadowsocks.asp` | 在 `/res/fss4-shunt-rules.js` 之后、`/res/dns_servers.json.js` 之前加载 `/res/fss4-wblist.js`；新增作用域 `.fss4-wb-*` 样式、空挂载容器 `#fss4-wblist-root` / `#fss4-wb-wan`（无静态表单控件，保持 `#93` 330/308 控件基线；无 `data-fss4-hash`）、`fss4-wblist-page-script` 引导脚本，并在 `init()` 与 `get_dbus_data()` 挂接 `fss4_wblist_sync_from_dbus()`。保留全部 3.6.10 旧控件与函数。 |
| `build.sh` | 将 `fss4-wblist.js` 加入 `fss4-*.js` 打包白名单，覆盖 HND / HND v8 的 Full / Lite 四包。 |
| `.github/workflows/build-release.yml` | 将 `shadowsocks/res/fss4-wblist.js` 与 `/res/fss4-wblist.js` 加入四包完整性校验，并在 `fss4-tests` 矩阵新增 `phase2-batch3` 分片。 |
| `tests/fss4_wblist.js` | 单元测试、`#94` 前后端/提交端等价校验、跨名单精确冲突与宽覆盖、三类集合所有权与摘要幂等、双栈交换失败与 WAN6 并发恢复模拟、真实 `Fss4Routes`/`Fss4Drafts` 联调、S108-03/04/16/20 及 ES5 静态检查。 |
| `tests/fss4_page_wblist.js` | 精确 ASP `<script>` 加载顺序 VM、禁用 `innerHTML` 严格 DOM、真实 `Fss4Nav` 跳转（`#devices`/`#dig`/`#diag`）、第 2 行键盘返回、单框清空隔离、焦点/光标/IME 保持、零 DBus 写入与 3.6.10 保留检查。 |
| `tests/test_fss4_maintenance.py` | 同步 `phase2-batch3` 矩阵分片计数（15 分片 / 17 PR 作业 `<= 20`）与 `build.sh` 四包白名单测试。 |

## 3. `#94` 校验等价契约与域名语法分离

### 3.1 IPv4 / IPv6 / CIDR 校验等价

`parseIpCidrList` / `validateLists` / `validateSubmitPayload` 与 `Module_shadowsocks.asp`（`validate_static_ip_cidr_textarea`）及 `ssconfig.sh`（`fss_decode_static_ip_list`）完全对齐：

- 支持 IPv4、压缩/展开/IPv4 映射 IPv6（`::1`、`::ffff:192.0.2.1/128`）、CIDR、空白分隔（含 U+3000 全角空格与 U+00A0 NBSP，按 `^[ \t]*$` 判定纯空行，拒绝 U+2003 等非法空白）及 `#` 整行/行内注释。
- IPv4 掩码严格 `1–32`，IPv6 掩码严格 `1–128`；拒绝 `/0`、IPv4 `/33`、IPv6 `/129`、前导零掩码（`/08`）、前导零八位组（`010.1.2.3`）、区号后缀（`fe80::1%eth0`）及多余冒号（`2001:::1`、`2001:db8::1::2`）。主机地址与等价 `/32` 或 `/128` 按统一规范键去重计数。
- 严格 Base64 解码支持标准字符集（含 `/`）；生产 DBus 载荷默认 `rawKvBase64: true`，损坏或非 UTF-8 的 Base64 载荷按 Fail-Closed 返回阻断级 `INVALID_BASE64_PAYLOAD`（`ok: false, canApply: false`），绝不静默清空为空名单。
- 键入时（`live`）、预览前（`preview`）与提交端（`submit`，支持原文或 Base64 载荷）输出完全一致的定位对象：`{listKey, field, label, lineNumber, line, columnStart, columnEnd, rawLine, token, code, category: "format_error", blocking: true, message}`。

### 3.2 域名名单解析器 vs `#87` 定制规则语法

- `#wan` 域名名单沿用 `ssconfig.sh` `is_domain` 与 `/tmp/white_list.txt`、`/tmp/black_list.txt` 的纯域名名单语法（如 `example.invalid`，自动覆盖子域）。
- 若输入 `#87` 定制合集前缀（`domain:`、`full:`、`keyword:`、`regexp:`、`DOMAIN-SUFFIX,`、`ip-cidr:`、`geoip:`），明确以 `SHUNT_SYNTAX_NOT_ALLOWED_IN_WBLIST` 定位并指引前往 `#custom`；若输入 IP/CIDR 则以 `IP_IN_DOMAIN_LIST` 指引改填 IP/CIDR 框；若输入 `*.` 或前导点则以 `INVALID_DOMAIN_WILDCARD` 提示直接填根域名。
- 每份清单独立统计：总行数、有效唯一条目数（IP 框分列 IPv4/IPv6）、空行、注释行、重复项、非法项与跨名单冲突数。

## 4. 跨名单冲突、宽覆盖与 `#108` 优先级依据

- **精确冲突（`LIST_CONFLICT`）**：同一规范化 IP/CIDR（含 `192.0.2.10` 与 `192.0.2.10/32`、`2001:DB8::1/64` 与 `2001:db8::1/64`）或同一域名同时出现在直连与强制代理名单时，分别标注双方 `listKey`、`lineNumber`、`lineNumbers` 与 `rawToken`，并与格式错误严格分栏（不把合法输入误报成格式错误）。
- **宽覆盖提示（`BROAD_COVERAGE` / `potential_overlap`）**：跨名单更宽网段（如 `192.0.2.0/24` 覆盖 `192.0.2.10/32`、`2001:db8::/32` 覆盖 `2001:db8:1::/48`）或父域名覆盖子域名（`example.invalid` 覆盖 `sub.example.invalid`）以建议型提示展示，不阻塞编辑。
- **实际优先级与证据层级**：按当前主模式（`ss_basic_mode`）、分流入口（`ss_basic_shunt_ingress_mode`）、DNS 主方案（ChinaDNS-NG / SmartDNS）和真实 `Fss4Routes` `routes.compile` / `routes.trace` 输出（传递 `#108` 数组契约 `lists: [{side, line, id, domains, ips}]`，产出 `tableId`、`source`、`resourceDigest`、`LIST_CONFLICT`/`LIST_COVERAGE_HINT` 与精确匹配路径）解释实际胜出链；`verifyDnsResolutionPath` 支持精确根域与子域匹配；缺失实装运行回读或处于 `unknown` 状态时严格返回 `predicted` 或 `unknown`，绝不伪造 `loadedVerified: true` 或 `probe`。
- **跨页跳转**：通过合法 `Fss4Nav.navigateHash` 参数（`source=wan`、`field`、`focus`）直达入口概览（`#devices`）、DNS 测试（`#dig`）和路径诊断（`#diag`）。

## 5. 三类集合所有权、摘要幂等与 `#110–#112` 恢复契约

| 集合类别 | 集合名称 | 所有者 | 更新方式 | 与 `#101` 边界 |
| --- | --- | --- | --- | --- |
| 静态集合 | `white_static`、`black_static`、`white_static6`、`black_static6` | `wblist_static`（#101） | 两阶段临时集合 + `ipset swap` 原子交换 | 按集合内容 SHA-256 摘要增量判定；仅修改一条 IPv6 静态项只交换 `black_static6` |
| DNS 动态学习集合 | `white_list`、`black_list`、`white_list6`、`black_list6` | `dns_resolver_dynamic`（#102） | ChinaDNS-NG / SmartDNS 解析实时写入 | 静态 IP 编辑绝不清空；`black_list6` 已有动态成员 100% 保留 |
| 分流派生集合 | `fss_shunt_rule6`、`fss_shunt_dns6`、`fss_shunt_dns_net6` | `shunt_compiler`（#87/#88） | 分流编译器独立维护 | 黑白名单编辑完全不触碰 |

- **摘要幂等（同条数异摘要）**：变更判定基于各集合及域名文件的 SHA-256 摘要，而非仅比较条目数；重复应用相同摘要返回 `idempotent: true`、`noOp: true`、`writes: 0`、`swapsExecuted: 0`。
- **交换失败、回滚与未知态阻止**：
  - 准备阶段失败或第二地址族（如 `black_static6`）交换失败时逆序回滚已交换集合，保留原有 `loadedEvidence.verified` 状态（绝不把未核验旧态升格为 `verified: true`），进入 `old_running`（回滚成功）或 `protected`（回滚失败，Fail-Closed 保留旧备份），清理临时集合（`tempSetsRemaining === 0`），保持 DNS 动态成员与业务出口（`unauthorizedDirectExits === 0`）。
  - 运行结果未知（`unknown`）时阻止一切后续发布（`UNKNOWN_RECONCILE_REQUIRED`），必须先执行 `reconcileRuntime(observed)` 核对全部 4 个静态集合摘要；缺失观测集合时保持 `unknown`/Fail-Closed，检测到半新半旧裂脑（`RECONCILE_SPLIT_BRAIN`）时维持 `protected` 且保留备份，重试前重新核对版本与摘要（`REVISION_MISMATCH`）。
  - `dnsLearnedSetsUntouched` 依据白/黑域名名单摘要是否变更动态判定，仅当域名名单未改时为 `true`。
  - 并发 WAN6 恢复校验 `wanEpoch`：过期回调直接丢弃（`STALE_WAN_EPOCH`），不覆盖新静态集或 IPv4 集合，重试后双栈静态集合一致且残余临时集合为零。

## 6. 安全、脱敏与交互约束

- 纯 ES5 实现（无 `let`/`const`/`=>`/模板字符串/`Object.assign`）。
- 零 `.innerHTML` / `insertAdjacentHTML` / 内联 `onclick` / 浏览器存储 / `dummy_script.sh` / 空 DBus 自动示例夹具 / 预 DBus `fss4_draft_get_session()`。
- `redactText` 与递归 `redactTree` 精确脱敏代理协议 URI（`ss://`、`vless://`、`trojan://`、`hy2://`、`socks5://` 等）、含凭据或敏感查询参数的 HTTP(S) URL、`Authorization: Bearer/Basic/Token` 与独立 `Bearer`/`Token`、userinfo、嵌套 JSON 密码/令牌及 `kv` 中采集到的订阅链接与密码，同时完整保留非敏感普通注释参考链接（如 `# ref https://example.org/list`）；覆盖 `#82` `draftSession`、`getSanitizedKv()`（含 Base64 `ss_wan_*` 与 `ss_basic_shunt_rules`）、预览、差异、全部直接返回路径、ViewModel 与 DOM。
- 四个 `<textarea>` 节点持久化复用，配合 `compositionstart`/`compositionend` 保证输入与中文 IME 组合期间绝不丢失焦点与光标；校验错误与冲突项均支持键盘返回精确行号并框选该行；`history.pushState`/`replaceState` 封装支持安全叠层卸载，避免破坏外层包装器。

## 7. 分层验证结论

| 验证层级 | 状态 | 说明与证据 |
| --- | --- | --- |
| 源码级单测与页面集成测试 | **通过（Linux Podman `localhost/fss4-test:ubuntu24`）** | `sh -n build.sh`、`bash -n build.sh`、`node --check fancyss/res/fss4-wblist.js`、`node tests/fss4_wblist.js`、`node tests/fss4_page_wblist.js`、`node tests/fss4_nav.js`（29/29）、`python3 tests/test_fss4_roles.py -v`（23/23）、`python3 tests/test_fss4_acceptance_baseline.py -v`（7/7，保持 330/308 控件基线）、`node tests/proxy_form_save.js`、`node tests/node_edit_save.js`、`python3 tests/test_security_fixes.py -v`（19/19）、`python3 tests/test_static_ip_cidr.py -v`（5/5）、`python3 tests/test_partial_reload.py -v`（27/27）全部通过 |
| 四包打包与裁剪核对 | **通过（Linux Podman `localhost/fss4-test:ubuntu24`）** | `python3 tests/test_fss4_maintenance.py -v test_01 test_08`（2/2）实跑 `build.sh gen_folder` 验证 HND / HND v8 Full / Lite 四包 `shadowsocks/res/fss4-wblist.js`、ASP UTF-8 BOM + LF、`fss4-wblist-page-script` 语法、`phase2-batch3` 矩阵分片（15 分片 / 17 PR 作业 `<= 20`）与零静态控件回归 |
| 实机路由器硬件验收（双栈 ipset / ChinaDNS-NG & SmartDNS 真实解析 / WAN6 重拨） | **未测** | 本轮未连接实机路由器；实机验收须按 `#93` 独立记录提交哈希、包摘要、机型固件、存储格式、操作、预期、实际与恢复证据 |

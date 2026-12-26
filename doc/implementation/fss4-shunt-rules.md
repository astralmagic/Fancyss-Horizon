# Fss4 统一分流规则顺序、覆盖提示与定制合集草稿生命周期（Issue #87）

## 1. 范围与页面路由

本交付实现 Issue #87 的统一分流规则编排、双栈配额拆分、40 组实装内置合集清单核算、静态重叠/潜在遮蔽分析以及定制合集全草稿生命周期，承载三个分流子页面：

- 分流与出口 → 规则与出口：`#rules`（接入 #84 `Fss4Nav` 时挂载至 `#fss4-page-shunt-rules`）
- 分流与出口 → 内置合集：`#library`（挂载至 `#fss4-page-shunt-presets`）
- 分流与出口 → 定制规则：`#custom`（挂载至 `#fss4-page-shunt-custom`）

所有交互均为纯内存草稿与只读预检（`writes: 0`），不调用旧版 `push_data`、`push_data_ws`、`dummy_script`、`persist_shunt_custom_presets_state` 或 `delete_shunt_custom_preset_from_form`，不修改冻结的 `ss_fss4_*.sh`、`fss4-nav.js`、`fss4-routes.js`、`fss4-drafts.js` 与 `shunt_manifest.json.js`。

## 2. 架构与接入文件

- `fancyss/res/fss4-shunt-rules.js`：纯 ES5 UMD 模块（零 `Object.assign`、`const`/`let`、箭头函数或模板字符串；浏览器全局 `window.Fss4ShuntRules`，Node `module.exports`）。零 `.innerHTML`、零内联 `onclick`，全部 DOM 节点通过 `createElement`/`textContent`/`addEventListener` 构造，并动态生成唯一前缀 ID（不向静态 ASP 注入任何 `<input>`/`<select>`/`<textarea>`，维持 `#93` 330/308 静态控件审计不变）。输入事件仅做定向统计更新，不重建活跃 `<input>`/`<textarea>`（保持焦点与 IME 组合态）；拖拽支持 Firefox `dataTransfer.setData('text/plain', id)` 与 `dragend` 清理。
- `fancyss/webs/Module_shadowsocks.asp`：在 `/res/fss4-routes.js` 之前补齐加载纯只读模块 `/res/fss4-acl.js`（解决浏览器端 `Fss4Routes` 依赖缺失），在 `/res/fss4-transport.js` 之后加载 `/res/fss4-shunt-rules.js`；添加 `#fss4-shunt-rules-root` 及三个使用 `data-fss4-shunt-route`（禁止 `data-fss4-hash`）的挂载容器；在 `init()` 与 `get_dbus_data()` 中调用 `fss4_shunt_rules_sync_from_dbus()`，直接解码 Schema 2 Base64 JSON `db_fss["fss_node_N"]` 与原始 `db_ss.ss_basic_shunt_rules`、`global6` 及 `db_acl`（白名单过滤敏感凭据，零明文泄露）；接入真实 `Fss4Nav.navigateHash`、`popstate`、`hashchange` 与查询哈希；完整保留全部 3.6.10 旧分流函数。
- `build.sh`：在 `fss4-*.js` 打包白名单中加入 `fss4-acl.js` 与 `fss4-shunt-rules.js`，随 HND / HND v8 Full/Lite 四包发布。
- `.github/workflows/build-release.yml`：四包资产核对追加 `fss4-acl.js` 与 `fss4-shunt-rules.js`，在 `fss4-tests` 矩阵新增 `phase2-batch1` 分片（总 PR 并发作业数为 16 ≤ 20）。

## 3. 核心语义与不变量

### 3.1 统一追加顺序、稳定标识与 3.6.10 落盘契约

- 新增任意动作规则（`proxy`、`direct`、`reject`，含默认建议直连的 `google-cn`）默认一律**追加至末尾**（修复 3.6.10 将 `direct`/`reject` 静默前置 `unshift` 的行为），添加前预览并支持调整预计插入位置及显式选择代理目标节点（绝不静默回退 `nodes[0]`；中性合集 `connectivity-check` 必须由用户显式选择动作）。
- 严格遵循 `fancyss/scripts/ss_node_shunt.sh` 3.6.10 落盘契约：内置合集与定制合集（`custom_*`）规则序列化时均输出 `source: "builtin"`（内部以 `presetKind` 区分 `builtin`/`custom_preset`/`inline_custom`），仅遗留内联 `custom_b64` 规则使用 `source: "custom"`。
- 每条规则维护独立于表格行下标的稳定 `id`、`enabled`（布尔）、`target_node_identity`/`ipv6_node_identity` 与显式顺序 `order`；支持上移、下移、指定位置及 Firefox 兼容拖拽重排，重排后立即通过 `#108` `routes.compile` 重算 IPv4 / IPv6 有效匹配序列与 DNS 序列。

### 3.2 容量配额精确拆分（绝不静默截断）

- **已保存规则数 `storedRows`**：上限 **16**，同时计入已启用与已禁用行。16 条放行，17 条阻断（`ROW_LIMIT`），恢复/同步时保留全部条目并要求显式处理，绝不静默截断。
- **已启用去重目标数 `configuredTargets`**：上限 **8**，按稳定节点身份（`uid` / `identity` / 已解析定位号，节点重编号不重复计数且身份失配不静默错绑）对所有**已启用规则**的 IPv4 与 IPv6 代理目标联合去重。`DIRECT`、`REJECT`、`FOLLOW` 及已禁用规则不计入；IPv6 暂停（`entry6=false` 或 `wan6Pending`）**不释放**已保存配额，并与运行态生效目标数 `runtimeTargets` 分列报告。8 个放行，9 个阻断（`TARGET_LIMIT`），绝不静默截断。
- **定制规则合集配额**：最多 **24** 组（25 组阻断 `CUSTOM_PRESET_COUNT_LIMIT`），并对 `ss_basic_shunt_custom_presets` 序列化后的 UTF-8 Base64 字节长度做编辑期实时预估与确认前精确复验：
  - 预警阈值：`62,000` bytes（`61,996` 正常、`62,000` 预警 `CUSTOM_PRESET_PAYLOAD_WARN`）
  - 硬上限：`65,515` bytes（`65,512` / `65,515` 允许、`65,516` 阻断 `CUSTOM_PRESET_PAYLOAD_LIMIT`）

### 3.3 40 组内置合集清单与真实素材核算

- 直接读取实装 `SHUNT_PRESET_MANIFEST`（全部 40 组内置合集，支持按名称、ID、别名与描述搜索），过滤混入的定制项。
- 分离展示三类元数据：清单展示条数（`manifestCounts`，如当前 `google-cn` 104/0、`chnlist` 107927/7779、`gfw` 6635/0、`ai` 241/0、`claude` 42/0；同时兼容 3.6.10 基线清单 `chnlist` 107975/7772）、文件去重实数（`canonicalCounts`，如 `ai.txt` 243、`claude.txt` 44）以及素材版本/每文件 SHA-256 摘要/来源。清单展示数与文件去重行数差异归类为 `dedup_difference_normal`，绝不误判为安装包损坏；仅在缺失同合集兄弟文件（如 `chnlist` 缺 `ip:private`）或完整校验模式缺失时标记 `missing_asset`。
- 点击已被现有规则引用的内置合集时，直接高亮定位既有规则（`highlight_existing`），不静默创建重复规则。
- 资源刷新隔离：基础规则更新（`kind: 'base_rules'`）绝不虚增分流素材版本或摘要；分流素材更新（`kind: 'shunt_assets'`）中若合集被移除或改名，即使新清单存在同名显示标签，也只将引用规则标为 `pending_repair` 由用户显式修复（支持 `rebind`、**`disable` 解除预检阻断** 或 `delete`），**绝不按显示名自动改绑，也绝不自动重排用户规则**。

### 3.4 静态重叠、重复引用与预测受限提示

- 明确区分 `duplicate_preset`（同合集重复引用，浏览器无规则文件亦可检出）与 `potential_shadowing`（跨合集重叠，实装 `rules_ng2/site/ai.txt` 与 `claude.txt` 精确检出 **44/44**）；浏览器未加载完整规则文件或大合集（`gfw`/`chnlist`）在 `#108` 编译时使用有界样本/符号标记保持 `dns4`/`dns6` 准确并显式标注 `predictionLimited`（只展示配置顺序并注明预测限制）。
- 明确标注**非流量命中率**，展示前后规则动作、目标与地址族，并提供「将靠后规则移到前面」与「保持当前顺序」显式选项；资源刷新后严格保留用户顺序并通过 `#108` `routes.compile` / `routes.trace` 验证独立 IPv4/IPv6 路径与来源。

### 3.5 定制合集全草稿生命周期与直连兜底保护（#88 / S108-19）

- 编辑器支持新建/选择、名称、说明、推荐策略（`proxy`/`direct`/`reject`）、域名规则（裸域、`full:`、`domain:`、`keyword:` 分类型计数与语法校验）及 IP/CIDR 规则（校验 IPv4/IPv6 与掩码，拒绝不支持的 `geoip:`）。
- 重命名保持稳定定制合集 ID 及全部规则引用不变；取消编辑仅定点还原当前编辑的定制合集及其引用备注，不覆盖 `#rules` 页已做的无关规则修改，并保持真实 `#82` `Fss4Drafts` 无关草稿完好（零写入）。
- 删除全程停留在草稿（修复 3.6.10 即时提交 DBus 问题），展示受影响引用规则并提供 `replace_ref`（替换引用，维持 `source="builtin"`）、`cascade_delete`（级联删除）与 `cancel`（取消）三种路径。
- 当兜底出站为 `DIRECT` 且级联删除最后一条有效规则（或仅剩禁用行、空定制合集、悬空目标）时，预检立即阻断并返回 `EMPTY_DIRECT_FALLBACK`（`canApply: false`、`keepOld: true`、`repair: 'add_valid_or_change_default'`）。

## 4. 验证记录

- **源码与 Shell 对齐测试**：通过 `tests/fss4_shunt_rules.js` 覆盖纯 ES5 静态校验、3.6.10 `source="builtin"` 契约、凭据脱敏、零 `nodes[0]` 回退、重编号稳定身份、全部 40 组内置合集与每文件摘要、大合集 `#108` `dns4`/`dns6`、AI/Claude 44/44 重叠、多规则重命名取消与真实 `#82` `Fss4Drafts` 隔离及 Stage 0 `S108-09/10/11/16/17/18/19/20` 与真实 `ss_fss4_routes.sh` 编译/追踪一致；通过 `tests/fss4_page_shunt_rules.js` 按 ASP 真实 `<script>` 顺序加载（含 `fss4-acl.js` → `fss4-routes.js`）并接入真实 `fss4-nav.js` 覆盖 `#rules`/`#library`/`#custom` DOM 渲染、焦点/IME 连续性、Firefox 拖拽、零写入与旧函数保留。
- **安装包检查**：通过 `tests/test_fss4_roles.py`、`tests/test_fss4_maintenance.py` (`test_01`/`test_08`) 与 `tests/test_fss4_acceptance_baseline.py` 核对 HND / HND v8 Full/Lite 四包资产、ASP BOM、脚本列表及 330/308 静态控件数。
- **实机验收**：`未测`（本轮未在真实 HND / HND v8 路由器刷装验证）。

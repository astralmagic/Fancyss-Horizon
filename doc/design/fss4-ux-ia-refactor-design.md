# Fancyss Horizon 4.0 全站界面逻辑重构方案（退役经典兼容页）

状态：已进入代码落地（交互原型为本地验证文件（不入库），正式实现以本设计与 `fancyss/res/fss4-ux-*.js` 为准）

适用基线：worktree `feat/4.0-310-ux-flow`（基线 HEAD `11a737a`，PR #310 合入后）。本文路径与行号均相对该分支。

## 0. 当前代码落地状态与边界（2027-01 更新）

已在工作区代码中落地：
- **13 个规范页面 + 5 个固定一级组**（`home 网络概览`、`rules 分流规则`、`lists 黑白名单`、`nodes 节点库`、`subscriptions 订阅与导入`、`speed 延迟测试`、`devices 设备访问控制`、`network IPv6 与防泄漏`、`dns DNS 与解析`、`diag 路径诊断`、`logs 日志`、`protection 故障与监测`、`system 系统维护`），二级标签固定显示组内全部页（概览组只有 1 页时隐藏子导航条避免重复标题）。
- **33 个旧 hash、旧 pageId、`#tab=N` / `#/p/...` / `#view/...` / `#page=` 格式全部自动重定向**到 13 个规范路由并携带映射后的参数（`tab`/`engine`/`node`/`q`/`focus`/`kind`/`open` 等），`u.go` / `u.link` 兼容旧路由名。
- **经典兼容页入口退役**：`Fss4UX.enabled` 恒为真，ASP `init` 对包括 `?view=classic` 在内的任何 URL 都优先启动新工作台并移除 `#FormTitle`，不再进入 `get_dbus_data`/旧 ws/`Fss4Nav.start()`；`u.compat` 恒返回 `null`，产品 DOM 中 `view=classic` 链接恒为 0。
- **弹窗栈与页内表单草稿**：`u.pushModal` 压入子弹窗、`u.close()` 只弹栈顶返回父弹窗；`u.formState` + `u.saveBar` 实现按页隔离的局部草稿（只有脏时才显示保存条），路由离开脏页只弹一次「放弃未保存的更改？」；全局草稿互锁（`canEdit` 拒绝打开弹窗）已移除；干净态全局底栏隐藏。
- **统一提交流**：`nativeAction` 支持 `confirm:false` 后台预检后直接写入回读（用于 `reload=no` 保存），确认路径为「按钮触发 → 自动后台 preview → 一张确认卡（可返回修改）→ 单次 confirm → 自动 query 轮询 → HTTP 快照哈希核对」；新增 `onFailure` 回调保证多步串行保存失败时正确终止与解锁；`u.dnsApplyDraft(plan)` 复用现有 `change.*` DNS 窄通道切换主方案。
- **核心交互对齐原型**：概览页模式/未命中出口两卡 + 单行设备规则摘要（`当前模式：默认走代理/默认直连，例外设备：N` + `详情` 直达 `devices`）+ 单一 `路径图` 入口打开四层整体路径图（图上改出口叠弹窗并回显）；规则行无预估/测试按钮，`rules` 合并规则与合集库（无 `建议代理`）；节点库页头 3 个纯图标视图按钮 + 详情弹窗 + `openImportHub` 统一导入弹窗 + 订阅默认设置局部草稿弹窗；`diag` 合并路径检查与 DNS 测试两页签；`protection` 合并故障策略与检测设置；`system` 合并更新、备份、定时与性能；全局 `?` 打开精选声明式帮助搜索弹窗；顶栏状态胶囊打开运行状态弹窗；任务/保护统一走 `openTasksModal`。
- **文案清理**：产品区（页面/弹窗/抽屉/toast）经自动化扫描清除版本修订话术（`已取消`/`合并`/`集中在一页`/`原「...」`/`不再…` 解说）与内部工程词（`预检`/`reload`/`回读`/`草稿`/`ACL`/`RPC` 等）。

按现有后端精确白名单收敛、未在本轮放开（UI 已同步不提供假选项，避免提交后被后端拒绝）：
1. **规则编辑不放开合集换绑与 IPv6 直连**：`ss_fss4_rule_edit.sh` `op="edit"` 精确键集为 `["id","ipv4","ipv6","op"]`（不含 `preset`），`v6` 只接受 `inherit|node|reject`。因此编辑已有规则时不渲染 `选择合集` 下拉（当前合集显示在折叠「合集详情」内），`IPv6 路径` 只列 `跟随默认/指定 IPv6 出口节点/拒绝`；新建规则仍可选合集。下文 §5.1/§7.3 中“编辑允许换绑合集”保留为后续后端扩展建议。
2. **外部备份文件上传恢复与业务一键重置 UI 暂不渲染**：后端 `restore` 仅支持本机快照恢复，`reset` RPC 尚未实现。本轮正式界面不再显示只有「取消」的外部文件预检死路或假重置按钮，保留真实可用的本机恢复点创建/核验/还原与配置导出。开放前须先补 §6 的后端 `backupRestore.*` / `reset` action。
3. **插件 Beta 页内检查与说明已移除**（随 §6 表 3 决策交回软件中心）；自动故障切换保持只读「关闭 / 仅提醒」开放，不再展示 `自动处理 · 未授权` 占位文案。
4. **DNS 多部分修改采用串行现有 action**：主方案切换走 `change.*`（`allowedScopes` 仍为 `["dns.plan"]`，未扩大白名单）；引擎上游参数走 `upstreams`（`apply:true` 仅当前已选且运行中的引擎）；通用 DNS 开关/dnsmasq 走 `upstreams` `reload=no` 直存；多项同时变更时按 `dns → china → smart → 主方案` 顺序串行、失败即中止后续步骤且不丢未保存草稿。
5. **IPv6 与 WebRTC 同改的运行重启次数**：`ss_fss4_family.sh` `page` 只接受单个 `'dual'` 或 `'rtc'` 且运行中强制 `reload=yes`。本轮纯前端实现为**单次确认弹窗 + 严格串行执行**（第二步在第一步验证成功并释放全局锁后启动），但服务运行中两卡同时改动仍会发生两次后端重启；合并为一次重启需后端给 `family` 增加合并请求参数。
6. **旧 `createController` 与旧表单 DOM 仍保留在包内但不执行**：ASP `init` 永不进入旧生命周期；彻底从 `Module_shadowsocks.asp` 物理剔除旧表单 HTML、33 个旧 `fss4-*.js` 脚本标签与 classic `createController` 代码（抽离纯模型库后）作为后续清理 PR，以缩小包体并消除死代码。

## 1. 目标与前提

用户已确认两项前提：

1. 重构范围是**全部界面**，不局限于「家庭网络方案」首页。
2. **允许完全退役独立经典兼容页（`?view=classic`）**，不再保留双轨页面结构。

目标量化口径（替代以页面数、链接数为主的旧结构指标）：

- 普通修改（无重启、无删除覆盖）：确认弹窗 **0 次**，页面内保存成功并回读；手动查单 **0 次**。
- 需重启生效的修改：确认弹窗 **≤ 1 次**，同一条规则的 IPv4 + IPv6 变更**一次提交、一次重启**。
- 跨页草稿互锁 **0 处**；正常状态下全局底栏、全局横幅均为 **0 个**。
- 正常流程与弹窗中 `?view=classic` 入口 **0 个**；默认文档不启动旧表单生命周期。
- 一级导航落点全部是可完成任务的页面；二级标签**固定全集显示**，无隐藏上下文页、无临时插入标签、无孤儿页。
- 导航标签、页面 `h2`、页面标题三处同名。

## 2. 现状根因（代码证据）

1. **两套页面系统并存**：默认入口 `Fss4UX` 自绘 DOM（`fancyss/res/fss4-ux.js:1294`）；`?view=classic` 跑完整旧生命周期后由 `Fss4Nav.start()` 把旧 10 个标签页的 DOM 行拆搬到另一套 6+33 壳（`fancyss/res/fss4-nav.js:1204-1251`），同时保留 8 个旧浮层、layui `layer` 和 12 个 opener 钩子。ASP 同时加载 33 个旧 `fss4-*.js`（`Module_shadowsocks.asp:1023-1055`）。
2. **三套草稿/写入模型并存**：
   - 全局会话草稿 + 常驻底栏（`fss4-ux.js:16-38, 295-364`）只实现 `dns.plan`、单项 `paths` retarget、`failover.settings` 三种提交分支；而 `checks`（`fss4-ux-diagnostics.js:695`）和 `defaults`（`fss4-ux-fields.js:453` 未设 scope）也写入同一个 `session`，进入底栏后只能「查看变更」但**无法提交**。
   - `canEdit()` 在全局存在任意草稿时拒绝打开 ACL/IPv6/名单编辑器，造成跨页互锁（`fss4-ux-network.js:259-263`）。
   - 页面局部草稿（`upstreams`、`checks`）与弹窗局部变量直通 `nativeAction`（`fss4-ux-tasks.js:578-636`）各自为政：同一 `dns` 页同时存在两套草稿；上游面板 `dns` 只能仅保存不重载。
3. **通道切分导致荒谬交互**：`ruleEditor` 只走窄 `shunt.*`（仅单规则单地址族、后端实为完整 `ssconfig.sh restart`），而 `editRule` 走 `workspace rule`（支持双栈同改）。因此同改 IPv4/IPv6 出口被要求分两次确认、重启两次（`fss4-ux-paths.js:457`）。未统一出口时规则操作被前置弹窗拦截（`needsMigration`）。
4. **路由重叠与跳转断裂**（33 路由，`fss4-nav.js:10-52`）：
   - 约 137 处内部跨页跳转、约 97 处弹窗调用；单一弹窗容器原位换屏且无弹窗栈，返回靠手写重调渲染函数。
   - `flow` 无任何代码内按钮入站；`devices` 只是只读中转页（首页设备范围 → `devices` → `acl` → 弹窗共 3 跳）；`config` 只是只读字段表；`status`/`flow`/`diag`/`main` 重复渲染运行采样。
   - 参数白名单丢参数（`fss4-nav.js:260` 缺 `target`、`uid`、`locator`）；诊断跳 `library` 传 `preset` 但 `library` 不消费；`speed` 的「默认出口检测」跳到设置表单 `checks`（`fss4-ux-nodes.js:1739`）；`logs` 的「定位任务」不过滤日志行（`fss4-ux-diagnostics.js:918-928`）。
   - 导航名与 `h2` 大量不一致；一级「维护」默认落到会话任务记录页 `main`（`plan-overview` 而非业务功能同理：网络组落在只读概览 `devices`）。
5. **协议与安全概念外溢为文案与步骤**：正文出现 `预检`、`默认基线预测`、`证据层级`、`本地只读计算`、`已保存 vN · 已加载 vM`、`未统一出口`、`部分出口暂时不能应用` 等；外部备份恢复弹窗只有「取消」（`fss4-ux-maintenance.js:601-652`）；帮助页 379 条静态目录 + `locateField` 猜测定位落到「在当前设置下不可用」。

## 3. 目标信息架构：5 组、13 个真实页面

一级组固定 5 个，二级标签为组内**全部**页面（2–4 个），始终完整显示，不做 `primaryTabs` 白名单裁剪。

| 一级组（id） | 默认页 | 页面 hash | 页面名称（导航 = H2） | 合并的旧路由 | 核心职责 |
|---|---|---|---|---|---|
| 概览（`overview`） | `#home` | `home` | 网络概览 | `home`；`welcome` 改为零节点内嵌引导态；`status`/`flow` 运行态并入状态抽屉 | 看运行状态、切模式、换未命中出口；设备规则卡只写一句当前模式与例外数量并提供「详情」跳转；规则列表只保留精简出口信息与编辑入口；路径查看只设一个「路径图」入口，打开整体路径图弹窗（见 §3.1） |
| 分流（`shunt`） | `#rules` | `rules` | 分流规则 | `rules`、`library`、`custom`、`flow`（方案摘要） | 规则增删改、**换绑合集**、排序、启停；分段标签「分流规则 / 合集库」（40 内置只读目录 + 定制合集管理同处）。**合集库只标「内置合集 / 定制合集」，不出现「建议代理 / 建议直连」字样**，具体代理还是直连完全由用户在添加/编辑规则时选择 |
| 分流（`shunt`） | — | `lists` | 黑白名单 | `wan` | 四类优先直连/强制代理名单在页面直接编辑，实时格式与冲突提示，一个页内保存入口 |
| 节点与订阅（`nodes`） | `#nodes` | `nodes` | 节点库 | `nodes`、`config`（`prefs` 由页头图标按钮替代，不再设独立入口） | 点节点开详情抽屉（参数、引用、延迟、编辑、设为出口、测速），不再跳 `config`；**视图切换不放文字说明条**，只在页头右侧放一组紧凑图标按钮：列表视图、双列卡片视图、隐藏/显示服务器地址（悬停提示含义） |
| 节点与订阅（`nodes`） | — | `subscriptions` | 订阅与导入 | `profiles`、`imports`、`defaults`（页内「默认设置」弹窗）、`ssLinks` | 订阅档案管理；统一「添加订阅 / 导入节点」弹窗（订阅链接 / 分享链接或文件 / ssLinks）；订阅默认参数弹窗 |
| 节点与订阅（`nodes`） | — | `speed` | 延迟测试 | `speed` | 批量测速（最多 8 节点）、测速任务控制、定时测速计划；删除跳设置页的「默认出口检测」假按钮 |
| 设备与网络（`network`） | `#devices` | `devices` | 设备访问控制 | 原 `devices` 中转页取消，本 hash 承载 `acl` 全部能力 | 默认策略与设备例外的查看和直接编辑、顺序调整、IPv4/IPv6/DNS 生效推导、诊断该设备 |
| 设备与网络（`network`） | — | `network` | IPv6 与防泄漏 | `dual`、`rtc` | IPv6 开关/全局出口/继承优先级 + WebRTC 防护与转发，共用 `family` action 一次保存并处理互相冲突校验 |
| 设备与网络（`network`） | — | `dns` | DNS 与解析 | `dns`、`china`、`smart` | 选主方案（分段或下拉）+ 对应引擎上游编辑（可切看另一引擎参数）+ 公共 DNS/dnsmasq 折叠区，**同一套页内草稿、一个保存按钮** |
| 工具与维护（`system`） | `#diag` | `diag` | 路径诊断 | `diag`、`dig`（页内标签「路径检查 / DNS 测试」） | 面向排障的详细诊断（可指定来源设备/端口/协议/地址族）与 DNS 测试；它不在规则列表行内重复出现，日常想看整体走向用概览页「路径图」 |
| 工具与维护（`system`） | — | `logs` | 日志 | `logs` | 6 类日志页签、起止筛选、暂停/刷新、本地脱敏导出；任务号筛选真正过滤日志行 |
| 工具与维护（`system`） | — | `protection` | 故障与监测 | `fail`、`checks` | 监控开关、触发条件、备用节点、检测间隔与上下行检测目标、历史行数在同一页编辑保存；手动主备切换 |
| 工具与维护（`system`） | — | `system` | 系统维护 | `update`、`core`、`cron`、`backup` | 页内分段「版本与规则 / 备份与恢复 / 定时与性能」；外部备份恢复闭环（依赖 PR-1 补后端 action） |

#### 3.1 整体路径图弹窗与「设备范围」白话命名（评审反馈确认）

- **唯一入口「路径图」**：放在概览页「服务路径」标题栏右侧（不在每条规则行或规则编辑弹窗里放预估/测试入口）。点击后在当前路由原地弹出**网络路径图**（URL 不变、不跳 `#diag`）。
- **路径图内容**：一张自上而下、命中即停的层级流向图，支持 IPv4 / IPv6 分段切换：
  1. 第 1 层 设备入口（默认代理范围 + 已设例外的设备与各自策略）；
  2. 第 2 层 黑白名单优先（优先直连名单 → 直连；强制代理名单 → 代理出口）；
  3. 第 3 层 服务规则（按优先级 1→N 画成主干分支图，每条规则左侧规则/合集、右侧对应出口标签，停用规则置灰标注跳过）；
  4. 第 4 层 未命中出口兜底（同时注明也是插件内部代理请求的出口）。
- **图上直接改出口**：每个分支行右侧只有「修改出口」，点开走统一规则编辑弹窗（压入弹窗栈、底层路径图保留），保存并一次确认后**自动回到整体路径图并显示更新后的出口**。整页路径图底部仅保留「去管理规则」与「关闭」。
- **设备规则摘要极简化**：概览页不写设备/端口/UDP 拼接说明，也不弹默认策略小弹窗，只放一行摘要和一个跳转入口：当默认策略为代理时显示 `当前模式：默认走代理，例外设备：N`（为直连时显示 `当前模式：默认直连，例外设备：N`），右侧一个 `详情` 文字按钮直接跳转 `#devices`（设备访问控制）页。所有默认规则与单独设备规则统一在 `#devices` 页内直接编辑保存（不再使用 `aclDefaultModal`）。界面不出现 `设备范围`、`跟随主模式`、`绕过代理`、`ACL` 字样，对应白话选项为 `按当前模式代理`、`直连（不走代理）`。内部代码与数据结构仍沿用 ACL 命名。
- **概览页命名去场景假设**：一级页面 `home` 的名称固定为 `网络概览`（不用「家庭网络」，兼容公司/宿舍/办公等使用场景）；路径图弹窗叫 `网络路径图`。

另设三个**全局组件**（不占路由、不占二级 tab）：

- **顶栏服务状态胶囊**：显示 `● 运行正常` / `○ 已停用` / `! 保护中`。点击打开服务控制与运行详情弹窗（吸收 `openPower`、`status` 核心指标：连通性、内存/时长/流量、DNS 状态、路由一致性；含重启/启停按钮）。自动 30 秒只读轮询，提供手动刷新图标，不再摆「刷新状态 / 运行详情 / 路径诊断」三个并列链接。
- **全局「任务与恢复」抽屉**：仅在有执行中任务、未决任务或写入保护（`guard.json`）时，顶栏显示带状态点的任务按钮。弹窗（`任务与恢复`，由 `openTasksModal` 打开）集中处理查询上次结果、核对恢复与会话操作记录（吸收 `main` 页和现有三个全局保护/对账弹窗）。正常态完全不显示。
- **顶栏 `?` 帮助按钮**：打开「搜索与帮助」弹窗（页面功能 + 设置项 + 外部文档链接 + SSH 隧道安全连接引导）。搜索数据来自**各页面声明式注册的索引项**，不再使用 `fss4-ux-fields.js` 中 379 条静态旧目录。

## 4. 33 → 13 完整路由重定向与参数映射

原则：

- 33 个旧 hash 全部保留解析兼容，但在路由入口用 `history.replaceState` 重定向到上表 13 个新 hash，**不注册为可导航页面**。
- 转发参数白名单重构（弃用旧 15 键硬过滤）：仅保留路由层基础键（`from`, `fromLabel`），各目标页声明自己消费的参数 schema；传递前显式映射，未声明参数不静默传给后端，只影响页内定位。
- 跨页来源返回统一约定：`from`（来源新 hash）+ `focus`（定位锚点）。有历史记录时返回用 `history.back()`，直接打开深链时退回 `from` 并聚焦 `focus`。删除各模块硬编码的「返回 XX」猜测逻辑，仅保留诊断结果里一个上下文返回按钮。
- 字段定位协议：`focus=<控件id>`（真实 DOM `id`）或 `open=<编辑器标识>`（打开指定弹窗/抽屉）。不再由 `locateField` 根据历史 DBus 键名猜测。

| 旧 hash | 重定向目标 | 参数映射 | 落地动作（自动执行，不代替用户保存） |
|---|---|---|---|
| `#home` | `#home` | `field` 映射见 §5.1 | 默认态；带 `field` 时定位或打开对应弹窗 |
| `#status` | `#home` | — | 打开顶栏「运行状态与服务控制」弹窗 |
| `#welcome` | `#home` | — | 零节点自动显示引导态；有节点时仅落首页 |
| `#help` | `#home` | `q` → 搜索框初始词 | 打开「搜索与帮助」弹窗（`#help` 不再占二级 tab） |
| `#rules` | `#rules` | `preset` → `preset`；`focus` 保留；`source` 忽略 | 切到「分流规则」标签；聚焦并高亮匹配规则行（若旧 `focus=ux-path-*` 先提取规则 id） |
| `#library` | `#rules?tab=presets` | `preset`、`q` → `q` | 切到「合集库」标签，自动按 `preset` 名称或 `q` 过滤（修复旧版 `preset` 不消费问题） |
| `#custom` | `#rules?tab=presets&kind=custom` | `preset` | 切到「合集库 · 定制」，选中该定制合集并展开详情 |
| `#flow` | `#rules` | — | 落规则页顶部方案摘要区（规则/未命中/出口去重统计），原运行采样由顶栏状态弹窗承担 |
| `#nodes` | `#nodes` | `q`、`node`（定位器）、`field` | 过滤 `q`；若有 `node` 直接打开该节点详情抽屉 |
| `#config` | `#nodes` | `node` 优先，兼容映射 `uid`/`locator`/`nodeId` → `node`；无节点参数 | 有 `node`：打开该节点详情抽屉（详情抽屉内「编辑」开同一编辑弹窗）；无 `node`：打开新增/协议选择弹窗，不再渲染协议矩阵孤页 |
| `#profiles` | `#subscriptions` | `profile`/`preset` → `profile` | 聚焦对应订阅档案卡 |
| `#imports` | `#subscriptions` | `tab`/`kind`（`uri`/`file`/`sslinks`）→ `open=import` | 自动打开「添加订阅 / 导入节点」弹窗并切到对应方式标签 |
| `#defaults` | `#subscriptions` | — | 打开「订阅默认设置」弹窗（字段初始值取设备已保存值） |
| `#speed` | `#speed` | `node` → 预勾选该节点 | 落测速页，预勾选 `node` 对应节点 |
| `#prefs` | `#nodes` | — | 主页面只保留页头 3 个图标切换按钮；该旧链接仅打开本地视图偏好小弹窗作为兜底，不显示文字切换条 |
| `#devices` | `#devices` | — | 落设备访问控制页（默认策略与例外直接可见可改） |
| `#acl` | `#devices` | `device` → 高亮单独设备行；`focus` 保留 | 高亮对应设备；若旧字段为 `ss_acl_default_*` 或 `focus` 为默认策略字段，聚焦本页「默认规则」卡直接编辑 |
| `#wan` | `#lists` | `kind`（`white`/`black`）或 `field`（`ss_wan_white_*` → `white`） | 聚焦并高亮对应名单编辑框 |
| `#dns` | `#dns` | `field` 映射见 §5.3；`engine` 可选 | 聚焦主方案或对应公共 DNS 开关；展开高级设置折叠区（若字段在其中） |
| `#china` | `#dns?engine=china` | `field`（`ss_basic_chng_*`）→ 对应槽位锚点 | 主方案编辑器切到 ChinaDNS-NG 参数视图（不改已保存主方案，仅查看/编辑草稿） |
| `#smart` | `#dns?engine=smart` | `field`（`ss_basic_smrt`、`smartdns_*`）→ 分组锚点 | 切到 SmartDNS 参数视图 |
| `#dual` | `#network` | `field`（`ss_basic_proxy_ipv6*`）→ IPv6 区 | 聚焦 IPv6 卡；`open=family` 时直接开编辑态（本页直接可编辑则聚焦控件） |
| `#rtc` | `#network?focus=rtc` | `field`（`ss_basic_block_webrtc*`）→ WebRTC 区 | 滚动并聚焦 WebRTC 卡 |
| `#diag` | `#diag` | `q`/`target`（新增白名单映射）→ `q`；`device`、`family`、`role`/`preset` 保留；`source` 仅作来源标签 | 预填诊断条件并自动计算一次路径预估；若 `from`/`source=rules` 有效，结果卡提供「返回规则」 |
| `#fail` | `#protection` | `focus` | 聚焦故障策略对应卡 |
| `#checks` | `#protection` | `field`（`ss_basic_interval`、`ss_failover_s5`、`ss_basic_furl/curl` 等）→ 对应控件 id | 聚焦「检测参数」区对应控件（修复原从 `fail` 来回跳） |
| `#dig` | `#diag?tab=dns` | `q`（兼容旧调用方传的 `target`）→ 测试域名输入框 | 切到「DNS 实测」标签并填入域名；不自动执行，聚焦「开始查询」按钮（或 `auto=1` 时查询） |
| `#logs` | `#logs` | `tabName`（兼容 `preset` 中合法的日志来源值）→ 日志页签；`notice`（任务号）→ `task` | 选中对应日志页签，并按任务号过滤日志行（真正过滤，不只显示摘要） |
| `#main` | `#home` | `notice`/`task` → 任务 id | 打开全局「任务与恢复」抽屉并选中该任务（`main` 不再是一级导航默认页） |
| `#update` | `#system?tab=update` | — | 「版本与规则」分段 |
| `#backup` | `#system?tab=backup` | — | 「备份与恢复」分段；带 `open=restore` 时展开外部文件恢复卡 |
| `#cron` | `#system?tab=schedule` | — | 「定时与性能」分段并定位定时重启卡 |
| `#core` | `#system?tab=schedule` | — | 「定时与性能」分段并定位性能与启动卡 |

`pageId` 别名（`plan-overview`、`shunt-rules`、`node-library`、`acl`、`dns-plan` 等）在路由解析层先映射到旧 hash，再走上述同一张重定向表；旧 `#tab=N` 映射同步指向新落点（如旧 DNS 标签 → `#dns`）。

## 5. 字段与旧动作锚点归属（覆盖 469 项索引）

`tests/fixtures/fss4_ux_control_index.json` 中 469 行 = 233 form + 90 alias + 65 dynamic + 81 action。重构后处理口径：

- **90 个 alias**：不进路由与页面结构，只并入新搜索索引的「别名关键词」（如 `ss_basic_server` → 节点编辑弹窗 `server` 输入框），保证旧搜索词找得到新控件。
- **65 个 dynamic 对象**（节点、订阅档案、ACL 例外、规则、合集、上游列表等动态行）：由所属新页面的对象编辑器统一负责（弹窗或页内行编辑器），每个编辑器控件自带稳定 `id` 供搜索直达，不再维护静态假锚点。
- **233 个 form + 81 个 action**：按下面 §5.1–§5.8 逐域归属。通用 `u.form` 渲染器只保留为可选的布局小助手（或直接废弃），所有字段显式声明属于哪个新页面/弹窗与哪个提交通道。

### 5.1 概览、模式、出口与分流规则域（`home` / `rules` / `devices` 入口 / `flow`）

| 旧键 / 旧锚点 | 新位置与交互 | 提交通道与重载 |
|---|---|---|
| `ss_basic_enable` / `save()`（首页旧保存）/ `ss_state` | 顶栏状态胶囊弹窗的「启用/停用」与「重启」按钮 | `workspace` `power` / `restart`；启用/重启运行态一次确认；停用一次确认 |
| `ss_basic_mode` / `ss_basic_shunt_ingress_mode`（模式/入口） | `#home`「切换模式」弹窗 + `#rules` 摘要区同一入口（全站仅此一处弹窗实现） | `workspace` `mode`；一次确认，文案写明重启断网或规则暂停使用 |
| `ssconf_basic_node` / `shunt_default_target` / `shunt_default_dialer` | `#home`「未命中出口」弹窗（与节点详情抽屉「设为未命中出口」共用组件） | `workspace` `exit`；一次确认，强制统一出口在后端逻辑内自动完成，界面不再说「统一出口」 |
| `shunt_rule_source` / `action` / `target` / `dialer` / `ipv6_mode` / `ipv6_node` / `ipv6_dialer` | `#rules` 统一规则编辑弹窗（新建/编辑共用；**编辑时允许换绑合集**） | `workspace` `rule`（new/edit） |
| `open_new_shunt_rule_editor` / `open_shunt_rule_editor` / `delete_shunt_rule`（及剩余 2 个规则行锚点） | 规则页「新增规则」按钮、行内「编辑」、行内 `⋯` 菜单 | 打开对应弹窗或一次确认后走 `workspace` `rule`（delete）；删除必须一次确认 |
| 换出口弹窗的「加入草稿」「立即应用」双路径 | **废除**。规则行出口直接进统一规则弹窗，改 IPv4/IPv6 任一分支或同时改都走同一提交 | **统一走 `workspace` `rule` edit**（已支持一次写 `ss_basic_shunt_rules` 双栈目标并一次重启回读，见 §7.3）。工作台不再调用 `shunt.*` 窄通道 |
| `shunt_custom_name/desc/policy/domain/ip/pick` 与 `open_shunt_custom_presets_manager` / `shunt_custom_delete` / `get_shunt_custom_presets_payload_len` | `#rules`「合集库 · 定制」内的合集编辑弹窗与容量进度条 | `workspace` `preset`；无运行引用时直接保存（0 确认弹窗），被启用规则引用且运行中时一次确认重启 |

### 5.2 设备、ACL 与黑白名单域（`acl` / `wan` / `devices`）

| 旧键 / 锚点 | 新位置 | 提交通道 |
|---|---|---|
| `ss_acl_default_mode/port/udp/quic` | `#devices` 顶部「默认策略」卡（页内表单或紧凑编辑弹窗，全站只保留一种） | `workspace` `device`；运行中一次确认 |
| `ss_acl_match/ip/mac/name/mode/udp/quic/port` | `#devices` 例外列表行「编辑 / 添加设备例外」弹窗 | `workspace` `device`；运行中一次确认 |
| `pullLANIPList` / `addTr...`（添加例外锚点） | 例外编辑弹窗内「在线设备」下拉（自动填充 IP/MAC/名称）+ 页顶「添加设备例外」按钮 | 下拉只读局域网客户端；保存走 `device` |
| `ss_wan_white_ip/white_domain/black_ip/black_domain` | `#lists` 页面内四区直接编辑（或分段两区各含 IP+域名），下方即时显示格式/冲突检查 | `workspace` `list`；运行中一次确认 |

### 5.3 DNS 域（`dns` / `china` / `smart`，合计 61 个带 `k` 字段）

| 旧键 | 新位置（全部在 `#dns` 一页内） | 提交通道 |
|---|---|---|
| `ss_basic_dns_plan` | 页面顶部「主方案」分段选择（ChinaDNS-NG / SmartDNS）。切换只改**本页草稿**，并自动展示所选方案的上游参数区 | 统一保存时：若切换了主方案，走扩展后的 `workspace` `upstreams`（支持携带目标 `plan`，见 §6 表 5）一次写 `ss_basic_dns_plan` + 上游键并一次重启验证；不再走 `dns.plan` 全局底栏草稿 |
| `ss_basic_chng` + 中国直连 1–3 槽位（`china_dns_N_chk`、`china_net_N_typ`、`china_udp/tcp/dot_N_opt/_usr` 共 21 键）+ 代理 1–3 槽位（`trust_*` 21 键）+ `ss_basic_chng_ipv6_drop_direc/drop_proxy`（共 43 个槽位/策略键） | `#dns` 选中（或分段查看）ChinaDNS-NG 时渲染「直连组 / 代理组」各 3 个槽位卡与解析策略下拉；AAAA 过滤跟随 IPv6 策略时显示为联动说明 | 同一 `upstreams` 保存（`route` 参数按被编辑引擎或主方案传） |
| `ss_basic_smrt` + `smartdns_chn_selector` + `smartdns_gfw_selector` | `#dns` 查看 SmartDNS 时渲染 chn / gfw 两分组上游列表（增删行编辑器，替代下拉选择器旧交互） | 同上 `upstreams`（`apply` 与主方案一致，一次重启） |
| `ss_basic_node_ipv4_only`、`ss_basic_block_resov`、`ss_basic_dns_hijack`、`ss_basic_proxy_newb` | `#dns` 上半部「通用解析」卡（4 个开关平铺可见） | 并入同一次 `upstreams` 提交，`reload=yes`（服务运行时重启并三段验证；废弃只能 `reload=no` 的限制） |
| `ss_basic_dns_serverx`（替换 dnsmasq）、`ss_dnsmasq`（自定义配置） | `#dns` 底部「高级：dnsmasq」折叠区（默认收起） | 同一次 `upstreams`；含高级自定义指令时只读保留原文并提示，不静默覆盖 |

### 5.4 IPv6 与 WebRTC（`dual` 4 项 + `rtc` 5 项）

| 旧键 | 新位置（`#network` IPv6 与防泄漏） | 提交通道 |
|---|---|---|
| `ss_basic_proxy_ipv6`、`ss_basic_proxy_ipv6_outbound`、`ss_basic_proxy_ipv6_node`、`ss_basic_proxy_ipv6_priority` | 页面上半「IPv6 代理」卡（直接编辑，不再只读卡+弹窗两段） | `workspace` `family`（`page:'dual'`）；与 WebRTC 草稿同页一起提交或按后端 action 拆为顺序子项一次确认（见 §7.3 注） |
| `ss_basic_block_webrtc`、`..._action`、`..._node`、`..._ports`、`..._ipv6` | 页面下半「WebRTC 防泄漏」卡 | `workspace` `family`（`page:'rtc'`） |

注：`#network` 同时改了 IPv6 与 WebRTC 时，前端 `submitBatch` 在一个确认弹窗里列出全部变更，确认后顺序执行所需 `family` 子调用（后端各子调用安全独立），最后只回读一次并提示一次结果；或在后端 `family` 接受联合参数（推荐后端 PR 顺手合并为一次 `restart`，前端已兼容顺序调用）。**不要**再把「请先处理草稿」弹给用户。

### 5.5 节点、订阅与测速域（`nodes` / `config` / `profiles` / `imports` / `defaults` / `speed` / `prefs`）

| 旧键 / 锚点 | 新位置 | 提交通道 |
|---|---|---|
| `config` 下 98 条 `ss_node_table_*` 动态字段（含协议、`use_json`、名称、地址、端口、密码/UUID、method/obfs/插件、传输、TLS/REALITY、AnyTLS、HY2 等） | 统一「节点编辑弹窗」（由协议 schema 驱动显示字段）+ 节点详情抽屉只读参数表。订阅来源节点字段只读并提供「编辑本地副本」；不支持编辑的高级参数只读标注 | `workspace` `localNode`（新建/编辑）、`removeNode`（删除）；`reload=no` 直接保存（0 确认弹窗），回读 toast。凭据写入仍需安全连接（原地解锁弹窗） |
| `nodes` 10 个动态锚点：`select_node_card`、`apply_this_ss_node`、`select_default_node`、`remove_conf_table`、`makeQRcode`、`copy_qrcode_share_uri`、`toggle_node_card_section`、`hide_name`、`hide_server`、`init_node_card_drag_sort` | 节点详情抽屉/卡片菜单：设为当前节点或未命中出口、删除、二维码、复制分享链接、查看参数；`hide_name/hide_server` 归入节点库「视图设置」即时开关（不写业务草稿）；排序入口在工具栏 | 设出口走 `workspace` `exit`；删除 `removeNode`；分享纯本地生成（脱敏提示一次） |
| `profiles` 30 个 `submgr_profile_*` 动态字段 | `#subscriptions` 档案卡「编辑」弹窗（名称、URL、下载策略、UA、过滤关键词、HY2 参数、定时计划） | `workspace` `profile`（add/edit/remove/sync）；保存 `reload=no` 直接执行；立即同步显示进度与结果 |
| `defaults` 17 个带 `k` 字段中的 16 个（除 `ss_online_links`）：`ssr_subscribe_mode`、HY2 上下行/tfo/cg 5 项、`ss_basic_sub_ai`、`sub_node_log`、`sub_keep_info_node`、`online_links_proxy`、`online_ua`、`node_update(_day/_hr)`、`exclude`、`include`、`ss_adv_sub` | 「订阅默认设置」弹窗（从 `#subscriptions` 顶部按钮打开），条件字段按总开关联动显隐，不再靠 URL `field` 破例 | `workspace` `subDefaults`（`reload=no`，直接保存） |
| `defaults` 的 `ss_online_links` 与 `get_online_nodes(0..3)`（删全部节点、删订阅节点、仅保存、保存并订阅） | `ss_online_links` 由「添加订阅」弹窗的订阅地址输入承担（走 `profile` add，不再写裸多行文本键）；`get_online_nodes(1..3)`（旧版按链接直接批量拉取/删订阅节点）**正式退役**，由「订阅档案 → 立即同步」取代；`get_online_nodes(0)`（清空所有节点）映射到受限 `reset`（见 §6 表 2） | 退役旧动作锚点，不保留兼容死链 |
| `imports` 9 个锚点（URI 输入、YAML 文件、ssLinks 邮箱密码登录/同步等） | 「添加订阅 / 导入节点」统一弹窗三个标签：`订阅链接`（写档案并可选立即同步）、`分享链接或文件`（本地解析 → 勾选 → 一次导入）、`ssLinks`（登录 → 核对 → 存为档案） | 本地导入 `localNode` / `batchNodes`（需安全通道时按钮直接打开隧道解锁弹窗）；ssLinks 与档案走 `profile` |
| `prefs` 6 个 `k` 键（`row`、`qrcode`、`dragable`、`node_cards`、`tablet`、`noserver`） | 节点库「视图设置」弹窗。行数、卡片视图、隐藏地址、显示二维码**仅存浏览器 localStorage**；允许调序由节点库排序模式直接提供；`tablet`（默认进节点库）可保留为浏览器本地启动偏好或退役 | 纯本地偏好立即生效、0 后端请求；**废除「设为路由器默认值」双轨按钮**（`preferences` action 仅在后端仍被旧配置读取时由前端按本地值同步，或明确不再写路由器——推荐只存本地） |
| `speed` 的 `furl`、`curl` | 移至 `#protection`「检测目标」区（它们是状态探测 URL，不是独立延迟测试参数），`#speed` 不再重复 | 随 `#protection` 的 `workspace` `checks` 保存（`reload=no` 直接保存） |
| `ss_basic_lt_cru_opts`、`ss_basic_lt_cru_time` | `#speed`「定时测速计划」卡直接开关与下拉 | `workspace` `speedSchedule`（`reload=no` 直接保存） |
| `ss_basic_lt_web_time` | **废弃手动配置**：独立测速运行时前端固定每 2 秒轮询 `speed.query` 自动刷新，完成后停止 | 不再写入 DBus |
| `ss_basic_latency_val`、`test_latency_single`、`test_latency_now`、`stop_latency_batch`、`clear_latency_cache`、`save_latency_sett` | `#speed` 行内单节点测速按钮、顶部批量测速/停止/清空按钮与测速目标选择 | `speed.start/query/stop/clear` RPC；测速参数修改随计划保存。批量测速最多 8 节点限制在勾选时即提示，不点完才报错 |

### 5.6 故障与检测域（`fail` 15 项 + `checks` 1 项）

| 旧键 / 锚点 | 新位置（`#protection` 故障与监测） | 提交通道 |
|---|---|---|
| `ss_failover_enable`、`c1/s1`、`c2/s2_1/s2_2`、`c3/s3_1/s3_2`（阈值与开关 9 键） | 页面上半「监控模式与触发条件」卡（开关即切换 关闭 / 只提醒，见 §6 表 4） | 页内表单统一 dirty 保存 → `failover.save`（策略键）；`reload=no` 保存后若需重启生效在卡内明示并提供「立即重启应用」按钮 |
| `ss_failover_s4_3`（备用节点）及备用身份 | 同页「备用节点」下拉 | `failover.save` 白名单字段（沿用现有 Schema 1/2 隔离） |
| `ss_basic_interval`、`ss_failover_s5`（检测间隔、历史上限） | 同页下半「检测参数」卡（不再只读展示后跳 `checks`） | 与上行同一个保存按钮：前端一次确认/直接保存内顺序提交 `failover.save` 与 `checks`，或后端合并白名单到 `failover.save`（推荐后者，一次写库） |
| `ss_failover_s4_1`、`s4_2`（自动切换动作与对象） | **不渲染控件**；也不再显示「自动处理 · 未授权」占位文字 | 后端 `failover.save` 白名单保留原状，UI 不伪造入口 |
| `save_failover` 锚点 | 指向页面底部保存按钮（带 `id` 供搜索定位） | 同页保存 |

### 5.7 诊断、日志与维护域（`diag` / `dig` / `logs` / `update` / `backup` / `cron` / `core`）

| 旧键 / 锚点 | 新位置 | 提交/执行方式 |
|---|---|---|
| `ss_basic_dig_opt`、`dig_opt_usr` | `#diag?tab=dns` 的「测试域名」输入框（记住用户上次输入即可，无需写 DBus 配置） | `dns.sample` 只读查询 RPC |
| `dns_test(1..6)` 六个分组锚点 | `#diag`「DNS 实测」标签下的分组快捷按钮（CDN、Apple、Google、GFWList、CHNList、自定义） | 点击填入对应代表域名并立即调用 `dns.sample`（修复现版本分组按钮只填不查、且全走 custom 的问题）；若后端 `dns.sample` 支持分组参数则传分组 |
| `restart_dnsmaq` 锚点 | `#dns` 页面「高级：dnsmasq」卡内的「重启 DNS 服务」维护按钮（若保留）或正式退役 | 推荐退役网页按钮（重载已由 DNS 保存/应用覆盖），避免绕过事务的重启旁路 |
| `logs` 的 `ss_failover_c4/c5`（日志相关枚举）与 `switch_log_view`、`lookup_status_log(1/2)` | `#logs` 日志来源页签（国外/国内历史即对应原 `lookup_status_log`）与时间筛选 | 只读 HTTP GET 日志文件，纯本地状态 |
| `download_route_file(6/7/10/11)` | `#logs`「导出当前筛选日志」按钮（导出**真实原始日志内容并做密钥/订阅脱敏**，修正现版本只导出枚举时间戳丢信息的问题） | 浏览器本地生成下载，不发 RPC |
| `update` 5 个 `k` 键（`rule_update`、`rule_update_time`、`gfwlist_update`、`chnroute_update`、`chnlist_update`） | `#system`「版本与规则」分段的「规则自动更新」卡（直接编辑，非 `u.form` 隐藏式渲染） | `workspace` `ruleSchedule`（`reload=no` 直接保存） |
| `updatelist(1/2)`、`xray_binary_update` | 「立即更新规则」按钮与「更新/修复 Xray 核心」按钮（`update_ss()` 见 §6 表 3 下线） | `ruleUpdate.*`、`coreUpdate.*` RPC，各自一次确认，核心更新前置提示需停用插件（提供一键去停用入口） |
| `checkpoint` 与 `restore`（本机恢复点） | `#system`「备份与恢复」分段 | `checkpoint.*`、`restore.*` RPC，一次确认，恢复前明确「插件将保持停用，仅还原指定设置」 |
| `ss_file`、`upload_ss_backup`（外部文件恢复） | `#system`「备份与恢复」的「从备份文件恢复」卡 | 补后端 RPC（§6 表 1），不再是只有「取消」的预检弹窗 |
| `download_route_file(1)`（旧版 `.sh`）/ `download_route_file(12)`（JSON） | 「导出配置备份」两个选项（JSON 推荐，旧版 `.sh` 收在「更多格式」里并注明不含节点身份关联） | 本地序列化导出（含敏感提示一次） |
| `download_route_file(2)`（打包插件） | **下线**（固件软件中心已提供安装包管理） | 无 |
| `remove_SS_node`（清空配置） | `#system`「备份与恢复」底部「危险操作」折叠区的「重置插件业务配置」 | 新增受限 `reset` action（§6 表 2），强制先建恢复点，一次确认弹窗内明确后果 |
| `cron` 10 个 `k` 键（`ss_reboot_check`、`week/day`、`inter_*`、`custom`、`time_hour/min`）+ `set_cron(1)` | `#system`「定时与性能」分段的「定时重启」卡直接编辑（由 `C.CRON_FIELDS` 显隐驱动） | `workspace` `schedule`（`reload=no` 直接保存）；「立即重启」走 `restart` |
| `core` 7 个 `k` 键 + `ss_basic_xray_node_hot_switch`（共 8 个性能与启动跳过开关） | 同分段「性能与启动」卡直接显示（含平台/Lite 限制说明 tooltip，不做神秘纯文本行） | `workspace` `performance`：建议后端改为 `reload=no` 保存（原语义本就是下次启动生效），UI 保存后给「立即重启生效」按钮；若运行中确需立即生效则由用户主动点重启 |

## 6. classic-only 能力取舍清单（立项确认项）

退役 `?view=classic` 前必须对下表逐项签字。「推荐决策」即本方案默认落地方向；若评审不同意，按「备选」调整对应 PR 范围。

| # | 能力 | 现状证据 | 推荐决策 | 落地方案与后端改动 | 备选（若不补后端） |
|---|---|---|---|---|---|
| 1 | **从外部备份文件恢复配置** | `fss4-ux-maintenance.js:601-652` 只本地预检，弹窗仅「取消」；`ss_fss4_restore.sh` 只还原本机快照白名单 | **保留：补受限恢复 RPC** | 新增 `backupRestore.preview/confirm/query/recover`（复用 `ss_fss4_bridge.sh` 白名单与 `ss_fss4_workspace.sh` 事务锁/恢复点模式）：① 文件内容经 WS RPC 私有参数传入（禁经 `dummy_script.sh`/公开上传目录），限 ≤512 KiB；② preview 校验 JSON schema、密钥脱敏日志、架构兼容并生成差异摘要；③ confirm 前强制落一份 `checkpoint` 恢复点；④ 仅写白名单业务键集合（节点/规则/名单/ACL/DNS 计划，凭据键走 0600 受限存储），运行中执行重启与回读，失败逆序补偿；⑤ 支持原 `requestId` 查询。入口：`#system` 备份分段 | 正式声明 4.0 不支持外部文件恢复，只保留本机恢复点与 JSON 导出（用户跨机迁移需手动重建节点/规则） |
| 2 | **配置清空 / 删除全部节点** | `remove_SS_node`、`get_online_nodes(0)` 无 UX 控件 | **保留：补受限 `reset` action** | 在 `ss_fss4_workspace.sh` 新增 action `reset`（仅允许 `scope:'business'`）：先建恢复点，停用插件（若运行中），清节点库（含 schema 1/2）、分流规则/定制合集、订阅档案、ACL 例外与黑白名单，**保留**管理密码、网络/固件设置与界面偏好；完成后保持停用并提示用户重新添加节点。UI 放在 `#system`「危险操作」折叠区，一次确认弹窗列出将清除与保留的项目 | 不提供一键清空，由用户在节点库批量删除（节点删除接口需支持多选批量 `removeNode`） |
| 3 | **插件安装包自更新 / 独立 Beta 页内升级** | `update.package` 只在 mock `ss_fss4_exec.sh`；UX 只显示 GitHub 链接与 SSH 命令文本 | **正式下线（交回软件中心 / SSH）** | 移除「检查独立 Beta」按钮和 `update_ss()` 锚点。`#system`「版本与规则」只显示当前插件/Xray 版本、更新日志外链、「打开软件中心」（`/Module_Softcenter.asp` 普通链接）与「升级方式说明」折叠文档 | 若发行组未来做在线包升级，另立 Epic 任务补 `update.package` 真实执行器，不在本次顺手做 |
| 4 | **开启自动故障切换（自动换节点/重启）** | `fail` 页硬编码只让选「关闭/只提醒」，旁挂「自动处理 · 未授权，不自动切换或重启」静态文字 | **维持不开放自动切换，但清理界面** | 后端 `failover.save` 范围不变（AGENTS.md 与 Epic #109 未放行）。UI 只显示真实的「故障监测：关闭 / 只提醒」开关，**删除**「自动处理 · 未授权」静态文案与「本地阈值演练（可选）」折叠块（或改为折叠进技术调试，不在普通页面出现）。保留「手动切换备用」按钮（走 `manualFailover`，有严格样本与身份校验） | 若产品坚持开放自动切换，必须先由 Epic #109 修订授权模型与安全评审，单独立项，不并入本重构 |
| 5 | **切换 DNS 主方案并同时改上游参数一次生效** | 现 `dns` 下拉进 `dns.plan` 草稿；`china/smart` 的「切换主方案」也只写草稿；`upstreams apply=true` 要求 `ss_basic_dns_plan` 已等于该引擎 | **保留：扩展 `workspace` `upstreams` 支持目标主方案** | 给 `upstreams` action 增加可选参数 `plan`（`"1"` 或 `"2"`）：锁内重验后先写 `ss_basic_dns_plan=plan` 再写对应引擎上游键，一次 `ssconfig.sh restart` 并做 UDP/TCP/实际查询三段验证，失败连同旧 `ss_basic_dns_plan` 一起逆序补偿。不触碰 `change.*`（其范围仍严格为 `["dns.plan"]`） | 若不扩后端，前端在 `plan` 变更时先调 `change.apply` 再调 `upstreams(apply=true)`（两次重启，体验打折，不推荐） |
| 6 | **通用 DNS 开关 / dnsmasq 配置在线应用** | `ss_fss4_upstreams.sh:121-137` 对 `route==='dns'` 强制 `reload=no`，只给「仅保存」 | **保留：允许 `route:'dns'` 走 `apply:true`** | 后端放开 `dns` route 的 `apply` 条件：运行中保存时 `reload=yes` 重启并做 DNS 三段验证；停用中仍 `reload=no`（UI 主按钮自动显示「保存」，确认 0 次）。高级自定义 dnsmasq 指令沿用现有限制（含未识别高级指令时不提供编辑框） | 保留仅保存，但 UI 在保存结果里直接给「立即重启生效」按钮（仍比底栏 `saved_only` 清晰） |
| 7 | **复杂节点参数编辑**（自定义 JSON、`dialer_proxy` 外部脚本、Trojan 插件、HY2 多端口、FinalMask 等 `localNode` 白名单外字段） | `doc/implementation/fss4-native-acceptance.md:17-18,30` 明确未签收 | **正式限定图形编辑器范围** | 节点详情抽屉对这类字段提供完整只读查看；编辑弹窗顶部用一句人话说明：「此节点包含高级参数，修改常用项将保留其余参数；如需修改高级参数请更新订阅或重新导入完整链接。」后端 `localNode` 在编辑未触碰的高级字段时**原样保留原 blob 中的键**（不丢未知字段），而非拒绝整个保存。若现有后端会拒绝含未知字段的节点编辑，PR-1 顺手修后端为「合并未变更的原生字段后整体校验」 | 若后端不改，遇到白名单外字段时禁用「保存」并在弹窗内直接给出「另存为新节点」按钮（预填可编辑字段），不再给「在当前设置下不可用」死提示 |
| 8 | **`ss_basic_mode=6`** | `workspace` `mode` 只允许 `1,2,3,5,7` | **正式下线模式 6 入口** | 模式选择只列白名单五种模式；若用户旧配置已是 mode 6，模式弹窗显示「当前模式已停止支持，请选择新模式」，其余状态页正常只读显示 | 无 |
| 9 | **打包下载插件 / 旧版批量订阅文本操作** | `download_route_file(2)`、`get_online_nodes(1..3)` | **正式下线** | 由订阅档案同步与软件中心替代（见 §5.5、§5.7） | 无 |
| 10 | **非加密连接下修改凭据（节点密码/UUID、订阅 URL）** | `secureWrite()` 要求同主机 HTTPS+WSS 或核对过的 SSH 隧道，不满足只 toast 拒绝（`fss4-ux-tasks.js:581-583`） | **保留安全底线，改原地解锁交互** | 安全约束一行不减。UI 上密码/UUID/订阅 URL 输入框旁显示锁图标；未满足安全通道时输入框可用但保存按钮替换为「建立安全连接」按钮，点击**原地弹出 SSH 隧道引导弹窗**（复制命令 + 「我已建立隧道，立即核对」按钮调 `tunnel.check`），核对通过 10 分钟内原弹窗草稿保留并可继续保存，不跳转、不丢输入 | 无（后端硬约束不动） |

## 7. 统一操作与状态模型规范

### 7.1 页内表单状态（替代跨页 `session` 草稿）

- 表单页（`#dns`、`#lists`、`#network`、`#protection`、`#system` 内各表单卡）持有**页内局部 draft**，与 `session.items()` 完全解耦；`session` 全局草稿机制在 UX 工作台中删除。
- dirty 判定：`draft !== savedSnapshot`（逐字段浅比较，改回原值自动消失 dirty）。
- dirty 时仅在本页底部显示**页内保存条**：左侧「N 项未保存更改」，右侧「放弃」+ 主按钮（需重启叫 `保存并生效`，不重启叫 `保存`）。干净时保存条不渲染。
- **无跨页锁死**：其他页面、其他弹窗、顶栏启停均不受本页 dirty 影响。
- **离开本路由才拦截**：点其他路由时若有 dirty，弹一次页内确认「放弃本页未保存的修改？」（按钮：`继续编辑` / `放弃并离开`），不用浏览器原生 `beforeunload` 作为站内跳转手段（仅在浏览器刷新/关标签时保留 `beforeunload`）。
- 保存成功后：以 `workspace` 回读的新快照替换 `savedSnapshot` 并清空 draft；若期间外部配置变更导致 `base` 冲突（`STALE_RULES`），保留 draft 并在页内显示「设备配置刚有更新 [载入最新并保留我的修改]」。

### 7.2 统一提交流程 `submitAction`（替代三套确认实现）

纯前端状态机（可抽成 `fss4-submit.js` 独立测试）：

```text
editing
  └─ submit()
      ├─ 需二次确认?（运行中 reload=yes / 删除 / 覆盖 / 范围扩大）
      │    ├─ 是 → preflighting（按钮内联 loading，不开占位弹窗）
      │    │         ├─ preview 成功 → confirming（一张确认卡：变更前后对比 + 一句影响说明）
      │    │         │                  └─ confirm(一次) → executing(query 自动轮询) → verifying(快照回读) → done
      │    │         └─ preview 失败 → errorInline（在弹窗/页内红字显示原因，按钮可重试，不弹第二套错误窗）
      │    └─ 否 → executing（按钮 loading，内部自动 preview → confirm → query）→ verifying → done(toast)
```

铁律（全部继承现有后端安全模型，不做放宽）：

- 断线/超时绝不重发 `confirm`，只按原 `requestId` 调对应 `*.query`（`workspace.query` / `shunt.query` / `change.query`）。
- `confirm` 只派发一次（沿用 `Fss4Transport` 原任务号与 epoch 校验）。
- `loadedRevision` / `planId` / `requestId` / 原始错误码 / epoch 只在确认卡或结果卡的「技术详情」`<details>` 中出现。
- 终态文案统一四态人话：`已生效` / `已保存` / `未生效，已恢复原配置` / `需要人工核对`（最后一项才在顶栏出现任务抽屉入口）。
- 结果核对必须以 HTTP 快照投影哈希或组件回读为准，不能仅凭 RPC 返回文本。

### 7.3 规则双栈一次提交与批量顺序提交

- **规则换出口**：废弃窄 `shunt.*` 作为工作台 UI 主通道。规则编辑/换出口统一调 `workspace` `rule`（`op:'edit'`）：
  - 后端 `ss_fss4_rule_edit.sh` 已支持一次写入 IPv4 `target` 与 IPv6 `ipv6_node` 并更新 `rule_ts`；
  - 模式 7 运行中执行一次 `ssconfig.sh restart`，回读路由顺序与规则 tag（`ss_fss4_rule_edit.sh:216-269`）；
  - 非模式 7 仅保存 `reload=no`（按钮自动叫「保存」，直接保存免确认）。
  - 既有 `shunt.*` RPC 后端保留不删（兼容已发出的 API/任务），工作台前端不再调用。
  - **统一出口前置**：若 `ss_basic_shunt_unified != 1`，在保存规则时后端 `rule` 依然要求先统一出口——前端在进入规则页时若检测到未统一出口，在顶部给一条温和的页内提示条「当前默认出口尚未固定，规则修改前需先确认默认出口 [确认默认出口]」，点击直接打开出口弹窗；不阻塞查看，也不再在每次点规则时弹拦截窗。
- **多子项同页表单**（如 `#network` 同改 IPv6 + WebRTC、`#protection` 同改策略 + 间隔）：前端 `submitBatch` 只开 **1 个**确认卡（汇总所有变更与「将重启 1 次」），后端若 `family`/`failover` 需两次 RPC，PR-2 优先扩展后端对应 action 接收合并参数一次 `restart`；过渡期前端顺序执行，对用户的可见确认与进度仍为 1 次。

### 7.4 搜索与帮助索引（替代 379 条目录 + `locateField`）

每个页面模块导出 `searchItems()`：

```js
{ title: '节点域名仅解析 IPv4', keywords: ['ipv4', '节点域名', 'dns'], page: 'dns',
  when: () => ({ok: true}), // 或 {ok:false, reason:'需先开启分流模式', fixLabel:'去开启', fix:...}
  go: () => openControl('dns-node-ipv4-only') } // 展开父折叠区、聚焦控件或打开所属弹窗
```

- 点击结果必定到达真实可交互控件（先展开所在 `<details>`/分段标签，再聚焦输入框）。
- 条件不满足时，结果行内直接写明原因并提供 `fix` 一键动作，禁止跳过去再弹「在当前设置下不可用」。
- 旧 `raw` DBus 键名（如 `ss_basic_dns_plan`）与别名（90 个 alias）作为 `keywords` 自动附加，兼容老用户按旧字段名搜索。

## 8. 文案红线与命名规范

1. **三处同名**：`PAGE.title` 同时驱动二级导航文本、`<h2>` 与 `<title>` 后缀，禁止页面代码手写另一个标题。
2. **终稿文案第一原则（面向非技术最终用户）**：
   - 产品界面（页面、卡片、弹窗、抽屉、按钮、确认提示、toast）**禁止出现任何版本修订/重构说明**：如 `已取消`、`合并到一页`、`集中在一页`、`不再……`、`原「XX」页`、`旧版不再`、`本页不再提供`、`无需再维护两套`、`退役`、`兼容管理`、`0 次确认`、`原型`、`模拟`。开发说明只留在代码注释、PR 正文或本设计文档里。
   - **标题自明就不写副标题**：不为每页配一段解释“本页怎么改、改完去哪”的副标题（如「订阅档案、分享链接导入与默认设置集中在一页」「默认策略与设备例外直接在这里修改」一律留空 `sub=''`）。卡片/弹窗顶部的蓝色说明框默认不加，只有用户做决定必须的后果提示（网络短暂中断、数据会丢失）才写一句短人话。
   - **界面禁用内部工程词**：`预检`、`reload`、`回读`、`事务`、`RPC`、`后端`、`快照回读`、`哈希`、`ACL`、`互锁`、`锁死`、`统一出口`（名词标签）、`草稿`（对用户写「未保存的更改 / 待保存」）。提示条不播报技术流程（禁写「回读正常」「reload=no」「0 次确认弹窗」），只写结果：`规则已保存` / `DNS 设置已生效` / `节点已保存`。`planId` / `requestId` / 版本号只放在折叠标题就叫 `技术详情`（不带括号解说）的 `<details>` 里。
   - 确认卡正文只列「改了哪几项（旧值 → 新值）」+ 一句影响说明（重启断网/无影响），去掉「仅重启 1 次」之类对比修订话术。路径图顶部说明收敛为 `从上到下依次匹配，命中即走该层出口。`。
3. **正文禁用词**（只允许出现在「技术详情」折叠区或代码注释）：
   `预检`、`基线预测`、`草稿预测`、`证据层级`、`本地只读计算`、`只读快照`、`保存版`、`加载版`、`loadedRevision`、`savedRevision`、`planId`、`requestId`、`未统一出口`、`统一出口`（作为名词标题禁用；动作文案写「确认默认出口」）、`兼容管理`、`view=classic`、`在当前设置下不可用`、`Fail-Closed`（界面写「配置保护中 / 系统保护」）、`尚未应用到路由器`。
4. **按钮名 = 实际结果**：
   - 按配置静态推算 → 结果标签写 `配置推算`（路径诊断页标签叫 `路径检查`）；真实发包解析 → `DNS 测试` / `开始查询`；真实连通探测 → `测速`。
   - 跳参数表单的入口必须叫 `检测设置` / `修改参数`，禁止叫「默认出口检测」。
   - 弹窗底部统一 `取消` + 一个主按钮（`保存` 或 `保存并生效`），不并列多个主按钮，也不在规则弹窗内放路径预览（路径查看统一走概览页「路径图」弹窗，见 §3.1）。
   - 合集与推荐文案：不出现 `建议代理` / `建议直连` / `建议动作` 等替用户做决定的字样；用户自己在规则表单的 `IPv4 动作 / IPv6 路径` 里决定代理、直连还是拒绝。
5. **限制条件就近给解法**：例如「修改密码需要先建立安全连接」→ 旁边直接放 `立即建立` 按钮；「被引用中不可删」→ 直接写 `2 条规则正在使用，暂不可删除`。
6. **干净态无噪音**：无未保存更改、无在途异常任务时不渲染任何底栏或横幅；保存条只写 `N 项未保存更改` + `放弃` / `保存（并生效）`。状态未读取到时在状态胶囊里如实写「读取中…」，不推到每页副标题。

## 9. 完全退役经典兼容页与 ASP 瘦身

### 9.1 删除清单

- URL/入口：`Fss4UX.enabled` 中 `view=classic` 分支删除（默认可用即启动；若需临时应急回退，走软件中心旧版本包或维护脚本开关，不留产品内双界面）；`compatHref` / `u.compat` / `compatNeeded` / `打开兼容管理` 确认弹窗全部删除。
- `fss4-nav.js`：删除 `Fss4Nav.start()`、`buildShell`、`renderSubNav`、`relocateLegacyContent`、`openLegacyTab`、`LEGACY_OVERLAYS`、`installDialogHooks`（12 个 opener 与 layer 包装）、trail/`pageState` classic 实现、classic 版 `#help` 与「十个旧标签 → 新页面去向」「33 个二级页面直达目录」两张表、`fss4_draft_modal` / `fss4_ref_gate_modal` 在 UX 模式下的挂载。
  - 路由字典（重画后的 5 组 13 页）与 `resolveRoute` / `buildHashForPage` / 旧 hash 重定向表抽到新精简模块 `fancyss/res/fss4-routes-lite.js`（或并入 `fss4-ux.js`）。
- ASP 与旧生命周期：
  - `init()` 默认路径不再调用 `get_dbus_data`、旧 ws 初始化、`bind_shunt_hint_global_events`、旧编辑器/自动保存（现 `boot` 已跳过，退役时把旧分支代码与只被旧分支引用的 HTML 表单块一并从 ASP 移除；ASP 体积可从 ~1.23 MB 大幅下降）。
  - 移除 `fss4-drafts.js` 旧 DOM 弹窗与 `Module_shadowsocks.asp` 中 #310 新增的 classic `fss4_draft_view_*` 流程代码（统一走新 `submitAction` 弹窗组件）。
  - 确认 `fss4-refs.js` 的节点引用保护逻辑若仍被删除节点流程需要，抽成纯数据检查函数供 `removeNode` 前调用，不再弹旧 DOM gate modal。

### 9.2 纯模型库抽取（不删业务知识）

UX 仍引用的模型函数抽成**无 DOM、无全局 ws 连接、无 `dbus` 直写副作用**的纯模块，合并为 1–2 个文件（如 `fss4-model-core.js` + `fss4-model-net.js`），默认入口只加载这些 + `fss4-transport.js` + UX 页面文件：

| 现有全局对象（UX 引用次数） | 抽取内容 |
|---|---|
| `Fss4Transport`（22） | 保留现有 WS/HTTP 受控传输层不动（含 probe、sessionToken、重连查单） |
| `Fss4Dualstack`（18） | 双栈路径编译、能力判断、地址族校验纯函数（剥离其 UI 部分） |
| `Fss4Acl`（8） | ACL 匹配/推导/序列化校验纯函数 |
| `Fss4NodeEditor`（2）+ `Fss4Nodes` | 协议 schema、参数默认值、编解码、URI 生成纯函数 |
| `Fss4DnsConfig`（5） | `buildCatalog()` / 上游默认值与校验元数据（不含 DOM） |
| `Fss4CronCore`（1） | `CRON_FIELDS` / `getVisibleCronFields` / 下次执行时间计算 |
| `Fss4ShuntRules`、`Fss4Routes`、`Fss4Wblist`、`Fss4Subscribe`、`Fss4Imports`、`Fss4Failover`、`Fss4Health`、`Fss4Logs`、`Fss4BackupUi`、`Fss4Overview`、`Fss4Maintenance`、`Fss4Network`、`Fss4AclEditor`、`Fss4Reference`、`Fss4Diagnostics`、`Fss4Drafts`、`Fss4Txn`、`Fss4Roles` | 逐个审计 UX 调用点：纯校验/格式化/脱敏/日志解析函数抽走；只为 classic 服务的草稿弹窗、DOM 表格渲染、桥接脚本调用器随 classic 删除（`Fss4Drafts` 中 DNS `preview/confirm` 纯协议客户端可并入 `fss4-transport.js` 或精简的 `fss4-dns-client.js`） |

同时核对 `build.sh` 的 `gen_folder` 裁剪白名单：确保 Full/Lite 四包都打入新抽出的模型文件与新 UX 文件，剔除退役的 classic-only JS；Lite 裁剪测试同步更新。

## 10. 分阶段 PR 拆分与验收断言

遵守 AGENTS.md：一个 PR 只做一件可独立审查回退的事；写通道协议变更先冻结再派消费方；所有验证在 Linux CI 环境跑。

### PR-1 · 路由与纯模型地基 + classic-only 后端补洞（后端协议先行）

- 产出 `fss4-routes-lite.js`（5 组 13 页字典、§4 重定向表、新参数解析）与抽出的纯模型文件；**此 PR 暂不改默认页面渲染**（只接线和测试模型/重定向纯函数）。
- 按 §6 签字结果实现后端补充：
  - `upstreams` 支持 `plan` 参数与 `route:'dns'` 的 `apply:true`（`ss_fss4_upstreams.sh` + `ss_fss4_workspace.sh` 键白名单，**不改 `change.*` 的 `allowedScopes`**）；
  - `backupRestore.*` 与 `reset`（若批准）及 `sh -n` / 模拟存储测试；
  - `localNode` 保留未修改的高级参数字段合并逻辑（若 §6 表 7 采纳）。
- 验收：`sh -n` 通过；shell/Python 协议测试覆盖 preview 0 写、confirm 幂等与重放拒绝、断线 query 不重发、失败逆序补偿与 `guard.json`；`change.*` 越界字段仍返回 `SCOPE_DENIED`。

### PR-2 · 统一提交内核与页内表单组件

- 新增 `fss4-submit.js`（纯状态机 `submitAction`/`submitBatch` + 视图层确认卡/进度/技术详情折叠区）与页内 `formState`。
- 新页面组件直接消费它；本 PR 可先在 `#dns` 试点或作为后续页面 PR 的共享库合入（不接入旧全局 `session`）。
- 验收（Node 单测 + 浏览器模拟）：无重启保存 0 确认弹窗；重启保存 1 确认弹窗；同规则 IPv4+IPv6 一次 `rule` confirm、一次 restart；断线只查 `query` 不重发 `confirm`；A 页 dirty 不阻止 B 页弹窗打开与保存；跨路由离开 dirty 只弹一次「放弃并离开」。

### PR-3 · 页面合并（拆 3 个串行/无重叠文件的子 PR）

- **PR-3a（概览与分流，`fss4-ux-paths.js` + 新 `fss4-ux-presets` 段）**：重构 `#home`「网络概览」（精简规则行、唯一「路径图」网络路径图弹窗与弹窗栈返回、设备规则一行摘要 + 「详情」跳 `#devices`、模式/出口弹窗统一）；合并 `rules/library/custom/flow` 为 `#rules` 双标签（合集库去推荐标签）；`wan` → `#lists` 直接编辑；接入重定向表，旧路由渲染器退役。
- **PR-3b（设备网络与 DNS，`fss4-ux-network.js` + `fss4-ux-fields.js` 上游部分）**：`acl` 接管 `#devices`；`dual+rtc` 合并为 `#network`；`dns+china+smart` 合并为单页统一 draft 的 `#dns`（含一次切换主方案+保存上游）。删除 `upstreams` 内部闭包草稿与 `dns.plan` 会话草稿写入。
- **PR-3c（节点订阅与工具维护，`fss4-ux-nodes.js` / `ux-tools.js` / `ux-diagnostics.js` / `ux-maintenance.js`）**：`nodes+config` 详情抽屉化；`profiles+imports+defaults` 合并与统一导入弹窗；`prefs` 本地视图弹窗；`diag+dig` 双标签；`fail+checks` 合并；`main` 变全局任务抽屉；`update+core+cron+backup` 合成 `#system`（含外部恢复闭环与危险区 reset）；`help` 改为全局搜索弹窗（声明式索引）。
- 每个子 PR 验收：组内二级标签恒等于组内全部 13 页子集且固定数量；导航/H2/title 一致；无 `view=classic` 链接；旧 hash 重定向后落点与自动打开对象正确。

### PR-4 · 退役 `view=classic`、旧壳与 ASP 瘦身

- 执行 §9 删除清单与 script 引用清理；`build.sh` 裁剪规则同步。
- 验收：默认文档无 `#FormTitle`/`tablet_*` 残留、无旧 ws/`get_dbus_data` 调用；`fss4-nav.js` 不再随包（或仅保留无 DOM 重定向数据并已被 lite 取代而彻底移除）；全包体积与 Lite 裁剪检查通过；不存在对 `window.Fss4Nav` 的残留依赖。

### PR-5 · 文案审计与测试体系转向任务闭环

- 按 §8 红线做全量字符串检查（可加一条静态 lint 测试扫描 `fss4-ux-*.js` 渲染字符串禁用词）。
- 删除/重写锁定旧结构的测试断言：
  - 旧「33 个 `u.page` 全部注册且 key 不重复」→ 改为「13 个真实页面注册 + 20 个旧 hash 重定向表完整覆盖旧 `PAGE_ROWS` 33 项，无遗漏无死链」；
  - 旧「`visibleSubPages` 只渲染 `primaryTabs` + 当前页」→ 改为「每组二级标签等于该组全部页面，跨页往返标签数不变」；
  - 旧「`tests/fixtures/fss4_ux_control_index.json` 469 行归属断言」→ 改为「新声明式搜索索引 100% 指向存在的路由与可打开控件；90 个别名全部有搜索归属」；
  - 旧「classic 链接除 help 1 个外为 0」→ 改为「全 DOM 恒为 0，且不存在 `compatHref`」。
- 保留并扩展核心旅程浏览器测试（Chrome/puppeteer 隔离 HTTP + WS 模拟）：覆盖新 5 个场景（双栈一次确认、跨页不互锁、原地预估与换出口、任务抽屉查单/恢复闭环、外部备份恢复与 reset 安全确认）。
- 按 AGENTS.md 在 Linux CI 跑受影响回归（含 `proxy_form_save.js`、`node_edit_save.js` 若涉及共享旧保存路径；若 PR-4 已移除 classic 则同步评估这两个测试的保留形态）、`bash build.sh` 四包 × 双存储，以及真实路由器人工验收记录（提交 SHA、包 SHA256、机型固件、操作/预期/实际/恢复证据；未执行项明确标未测）。

## 11. 风险与对策

| 风险 | 对策 |
|---|---|
| 合并页变长、滚动过多（历史教训：#262 评审「13 页超过两个屏幕」） | 强制用页内分段标签与 `<details>` 折叠低频区（dnsmasq、HY2、高级检测目标），首屏只放当前主任务控件；原型验证 760px 宽与 380px 窄屏 |
| 后端 `rule` 编辑对既有规则换绑合集/双栈同改的校验边界与窄 `shunt` 不同 | PR-2 前先用后端脚本测试核对 `rule` edit 的全部身份/前置/容量校验；若缺校验补齐到 `rule_edit.sh`，不为绕校验复活窄通道 |
| 外部备份恢复涉及凭据与节点身份，写面扩大 | 严格走私有 WS 载荷、锁内 `base` 校验、强制前置 checkpoint、白名单键集与逆序补偿；未经 PR-1 安全测试通过不开放按钮（宁可按钮不上，也不做空预检死路） |
| 用户旧书签或外部文档里的 `#config?node=...` 等链接失效 | §4 重定向表覆盖全部 33 hash + `pageId` + `#tab=N`；重定向保留对象定位参数并自动打开对应抽屉/弹窗 |

# Fancyss Horizon 4.0 多节点工作台

本文原对应 [#262](https://github.com/astralmagic/Fancyss-Horizon/issues/262) 和 #263–#271（dev.37 / 33 页画布基线）。当前代码已完成新一轮界面逻辑重构，以本文「当前运行架构」一节与 `doc/design/fss4-ux-ia-refactor-design.md`（含 §0 落地状态与边界）为准；旧 3.6.10 画布与 33 页目录仅作历史追溯与旧链接映射基线。

## 当前运行架构（2027-01 更新）

- **默认入口与 classic 退役**：打开 `Module_shadowsocks.asp`（包括带 `?view=classic` 的旧地址）都会在 `init` 中由 `Fss4UX.boot` 启动同一个新工作台，移除 `#FormTitle`，只读获取 `/_api/ss`、`/_api/fss_data`、`/_api/fss_node`；不再启动 `get_dbus_data`、旧 ws、旧编辑器、自动保存或 classic `Fss4Nav` 壳。`u.compat` 恒返回 `null`，不再产生任何经典管理链接。若需回退整个界面，必须整批回退前端资产集合与 ASP 引用并核对四包。
- **13 个规范页与固定二级标签**：一级导航固定 5 组（概览、分流、节点与订阅、设备与网络、工具与维护），二级标签固定为组内全部页面（概览组只有 `home` 一页时隐藏子导航条）：

| 一级组 | 规范 hash | 页面 H2 / 导航名 | 实施文件 |
| --- | --- | --- | --- |
| 概览 | `home` | 网络概览 | `fss4-ux-paths.js`（含零节点内嵌引导态、运行状态弹窗与整体路径图弹窗） |
| 分流 | `rules`、`lists` | 分流规则、黑白名单 | `fss4-ux-paths.js`（`rules` 含规则 + 内置/定制合集库双页签）、`fss4-ux-network.js`（`lists`） |
| 节点与订阅 | `nodes`、`subscriptions`、`speed` | 节点库、订阅与导入、延迟测试 | `fss4-ux-nodes.js`（节点详情/编辑弹窗栈、统一导入弹窗、订阅默认设置弹窗） |
| 设备与网络 | `devices`、`network`、`dns` | 设备访问控制、IPv6 与防泄漏、DNS 与解析 | `fss4-ux-network.js` |
| 工具与维护 | `diag`、`logs`、`protection`、`system` | 路径诊断、日志、故障与监测、系统维护 | `fss4-ux-diagnostics.js`（前 3 页）、`fss4-ux-maintenance.js`（`system`） |

- **旧链接重定向**：33 个旧 hash、33 个旧 `pageId`、`#tab=N` / `#tab/N` / `#tablet_N` / `#show_btnN` 与 `#/p/...`、`#view/...`、`#page=...` 统一在 `Nav.resolveRoute` 映射到 13 个规范页并携带映射后的参数（`tab`、`engine`、`node`、`q`、`focus`、`kind`、`open` 等）。工作台使用 `replaceState` 把浏览器地址规范到目标 hash。全局一次性自动弹窗由核心 `handleAutoOpen` 消费 `params.open`（`runtime`、`help`、`tasks`、`import`、`defaults`、`viewPrefs`、`newNode`、`exit`、`mode`）。
- **弹窗栈**：`u.modal` 原位替换顶层弹窗内容（用于流程换屏）；`u.pushModal` 在其上方压入新弹窗；`u.close()` 只弹出最上层弹窗并返回下层弹窗 DOM（路径图 → 规则编辑 → 返回路径图、节点详情 → 编辑 → 返回详情均依赖此机制）。路由切换通过 `closeAllModals()` 关闭全部弹窗，不触发各编辑器的 `onCancel` 重开副作用。
- **页内局部表单草稿与离开守卫**：表单页使用 `u.formState(pageHash, defaultsFn)` + `u.saveBar(fs, opts)`，草稿只在所属页内存在，只有 dirty 时才显示保存条；全局 `drawFooter` 在干净态隐藏（也不再显示 `查看方案`）。离开有未保存更改的规范页时核心弹出一次「放弃未保存的更改？」（`继续编辑` / `放弃并离开`），并保留 `beforeunload` 守卫。旧跨页 `session` 互锁（`canEdit` 拒绝打开其他页弹窗）已移除；DNS 主方案专用流 `u.dnsApplyDraft` 默认走自动生效链（`auto:true`，后台 `change.preview` 后直接 `change.confirm`，不弹预览确认卡），目标值记录在 `flow.target` 上而不写入全局 `session`；需要显式查看预览方案的底层入口可传 `auto:false` 或调用默认非 auto 的 `u.dnsReview`。
- **提交与确认语义**：
  - `u.state.nativeAction` 默认后台静默连续执行（不弹预览确认卡）：`workspace.preview`（必须 `state:'ready'` 且 `writes:0`）→ 自动单次 `workspace.confirm`（同 `requestId` 同参数）+ 断线/非终态按原任务号 `query` 轮询 + HTTP 快照投影哈希核对，绝不自动重发 `confirm`。只有显式传 `confirm:true`（目前用于删除节点、删除订阅档案、删除自定义合集等难撤销动作）才先弹一张确认卡，用户点击确认后再进入写入。写前 preview 失败仍弹「操作未执行」错误卡（统一用 `pushModal` 叠放在当前弹窗之上保留编辑器、用户中途打开的其他弹窗与已选值，不发 `confirm`）。
  - **非阻塞通用进度卡 `u.progress`**：挂载在 `document.body` 直属的 `.ux-task-float[data-ux-task-float]` 浮层（非 `.ux4-mask` 弹窗、不抢焦点、切页 `render()` 不销毁），带进度条（真实阶段百分比或不确定动画条，不假造百分比）、步骤条、已耗时计时、可展开的阶段时间线详情、最小化胶囊按钮。成功态（`saved` 显示「已保存」、`applied` 显示「已生效」）进度条满格并在详情未展开时 4 秒自动收起；失败/保护/恢复/未核实态以 `data-task-state="error"` 驻留不自动消失并给出相应恢复/同步/查询入口。顶栏状态胶囊在应用期间显示「应用中…」，点击可重新展开被手动关闭的浮卡；`indeterminate` 期间纯不确定动画条不假造百分比。每次 `start` 返回绑定当前任务 token 的句柄，旧任务句柄的更新/关闭/终态调用对后续新任务无效。手动 `close` 只隐藏当前卡片视图并保持任务运行态（`active()` 仍为 true），后续失败仍强制重新挂载错误卡驻留；流程内部交棒给专门弹窗时用 `dismiss` 结束浮卡并释放运行态。同时只允许一条 `auto` DNS 流程或常规写入在进度卡上生效，其余并发入口按 `BUSY` 拒绝且不弹阻塞框。
  - **DNS 自动链实时阶段进度**：confirm 执行期间通过 HTTP `queryViaHttp(requestId)`（`change.query` 不加写锁、不经 WS 串行队列）每 1.2 秒轮询真实回执状态 `accepted`（22%）→ `saved`（50%）→ `loading`（75%）驱动进度条；终态 `loaded` 且运行核对通过后显示「设置已生效」。confirm 终态冲突、保护、未知结果收起自动浮卡并以 `pushModal` 叠放专门处理弹窗（不顶掉用户中途打开的其他弹窗；冲突卡点「重新预览」走显式重预览，新预览卡同样叠放在底层弹窗之上而不覆盖它）；preview 阶段冲突/保护也走弹窗交棒，其余 preview 失败（含连接拒绝/通道不可用/参数校验失败）与 `failed` 终态、配置变化/通道不可用早退均留在浮卡错误态并给出「同步最新配置」或「重新应用」动作，不残留运行中进度条。
  - **支持的操作与文案**：常规分流规则（含删除规则）、换出口/切模式、合集、黑白名单/设备/IPv6 与 WebRTC、DNS 上游与主方案、订阅同步/编辑、插件启停与重启、故障切换等默认直接生效（用户已明确点击动作按钮，不弹中间预览确认卡）；仅删除节点、删除订阅档案、删除自定义合集、备份还原等难撤销操作以及**「停用插件」**保留一次明确确认。停用插件确认窗标题「停用插件？」、正文「所有设备将不再使用代理，网络会短暂中断。」、按钮「取消」与危险样式「停用」，确认窗走既有 `workspace.preview`（`writes:0`）后才允许 `confirm`，取消或 Esc 均不提交；从运行状态弹窗进入时取消键为「取消」并回到原弹窗。重启、启用与手动主备切换不弹确认。
  - **断网与 DNS 重载提示（`impactOf` / `impactLine`）**：`fss4-ux-tasks.js` 的 `u.state.impactOf(action, params, ctx)` 全站唯一映射动作到 `'restart'|'dns'|'none'|'off'`，与 `ss_fss4_workspace.sh` 的 `$reload` 规则一致：服务开启时 `device`、`list`、`family`、`exit`、`mode`、`manualFailover` 重启；`rule` 额外要求 `ss_basic_mode=7`；`preset` 额外要求被已启用规则引用；`upstreams` 仅 `params.apply===true` 时重启（插件停用时后端拒绝 `apply:true` 预览）；`restart` 与 `power` 总是 `reload=yes`；`preferences`、`order`、`checks`、计划类与节点/订阅管理动作不重启。点击前通过 `u.impactLine`与 `u.saveBar({impact})` 在按钮旁显示后果：会重启写「保存后重启插件，网络会短暂中断」且按钮文字跟随为「保存并生效」（`restart` 动作写「重启插件，网络会短暂中断」），重载 DNS 写「保存后重载 DNS，域名解析可能短暂中断」，插件停用时写「插件未启用，设置会在启用后生效」，多步重启写次数；不重启且无提示时不显示多余文案。`workspace.preview` 响应新增 `reload`（`"yes"`/`"no"`），前端以它校准任务卡副标题（重启时「插件正在重启，网络可能短暂中断」、停用时「正在停用插件，网络可能短暂中断」且标题「正在停用插件」、重载 DNS 时「正在重载 DNS」、其他「正在保存」），与点击前预估不一致时以后端为准并 `console.warn`，缺 `reload` 字段时沿用前端判断。多步串行保存通过 `spec.stepInfo` 在阶段行显示「第 i / N 步」，中途失败写「已完成 x 步，第 y 步失败」并说明已完成部分已生效、未执行修改保留在页面。测试 `tests/fss4_ux_impact.js`（已进入 CI `nav-frontend`，连同补入的 `tests/fss4_ux_direct_apply.js`）用纯函数矩阵、`sh`/`busybox ash` 真实 `ux_configure` 的 `$reload`、真实 RPC `workspace.preview.reload` 及真实 `ssconfig.sh restart` 次数（0/1）做对照。顶栏仅在有未决/保护任务时显示「任务与恢复」按钮，打开 `openTasksModal`（标题 `任务与恢复`，支持可选 `taskId` 定位高亮）。
  - `confirm:false` 用于 `reload=no` 直接保存：后台 `preview` 通过后立即 `confirm` 并做快照核对，不弹确认框；成功提示统一为 `已保存`（`reload=no`）或 `已生效`（重启加载）。失败支持 `spec.onFailure(code)` 回调以便多步串行执行及时终止与解锁；断线绝不重发 `confirm`，只按原 `requestId` 查询。
  - DNS 主方案切换走 `u.dnsApplyDraft(plan)` → 既有 `change.preview/confirm/query` 窄通道（`allowedScopes` 仍严格为 `["dns.plan"]`）；后端 `shunt.*` 通道范围也未扩大。安全底线（原任务查询、写锁、恢复点、Fail-Closed 保护）保持不变。
- **全局组件**：顶栏状态胶囊（`aria-label="运行状态与服务控制"`）打开运行状态弹窗 `u.state.openRuntimeModal`；`?` 按钮（`aria-label="搜索功能与帮助"`）打开声明式搜索弹窗 `u.state.openHelpSearch`；`u.state.openTasksModal` 打开任务与保护处理弹窗。这三个全局 hook 分别由 paths 和 diagnostics/tools 模块挂载到 `u.state`。

## 执行边界（未变与变更说明）

- `change.preview/confirm` 真实写范围保持为 `dns.plan → ss_basic_dns_plan`；`shunt.preview/confirm` 保持单条已启用分流规则分支出口热切。两者后端协议范围本轮均未扩大。
- 工作台的规则增删改（含双栈出口一次提交）、合集、模式/出口、设备、名单、IPv6/WebRTC、节点与订阅导入保存、测速、维护计划等均走 #304 已有的受控 `workspace.*` 及对应维护/测速 RPC（浏览器不能传任意 DBus 键或 shell 命令）。
- 按现有后端白名单收敛的边界与后续后端扩展项详见 `doc/design/fss4-ux-ia-refactor-design.md` §0（规则编辑不改合集/无 IPv6 `direct` 选项、外部文件上传恢复与一键重置待后端 RPC 落地后再开放按钮、IPv6+WebRTC 同改串行两次 `family` 等）。
- 旧 `createController` 与旧表单 DOM 仍保留在包内作为未执行的代码，彻底物理移除旧 DOM/脚本并抽取纯模型库属于后续包体清理任务。

## 复跑与验收记录

在仓库根目录使用工作流 `build-release.yml` `nav-frontend` 对应环境（Linux Shell、`jq`、`flock`、Chrome、puppeteer-core）。Windows 本机无 `jq`/POSIX 环境的 shell 事务段会跳过或报环境缺失，Windows 结果不替代 Linux CI。

```sh
set -eu
node tests/fss4_nav.js
for suite in tasks paths network nodes maintenance tools diagnostics regression
do
  node "tests/fss4_ux_$suite.js"
done
node tests/fss4_ux_flow_pr3.js
node tests/fss4_ux_rule_diag_pr4.js
node tests/fss4_retarget.js
node tests/proxy_form_save.js
node tests/node_edit_save.js
node tests/fss4_nav_browser.js
node tests/fss4_ux_browser.js
python3 tests/test_fss4_m4_candidate.py -v
python3 tests/test_fss4_acceptance_baseline.py -v
```

`FSS4_UX_EVIDENCE_DIR` 指定 `fss4_ux_browser.js` 独立截图与 `ux-evidence.json` 目录；`FSS4_BROWSER_PACKAGES` 可指定逗号分隔的包 key（`hnd_full`、`hnd_lite`、`hnd_v8_full`、`hnd_v8_lite`）做局部复跑。`FSS4_NAV_EVIDENCE_DIR` 指定 `fss4_nav_browser.js` 的证据目录，生成 `browser-evidence.json`（四包各 62 项规范检查、16 条跨页旅程、6 张固定命名 PNG 与资产哈希，供 `fss4_m4_candidate.py` 离线门禁核验）及 `pr1-ux-flow-evidence*.json`（112 项 PR1/PR5 浏览器流程检查）。模拟 HTTP / WS 与本机 Chrome 结果不能替代真实路由器验收。

| 场景 | 已有回归（Windows 本机已跑） | 仍需 Linux CI / 实机确认 |
| --- | --- | --- |
| 13 页规范渲染、固定二级标签、标题一致 | `fss4_nav.js`、`fss4_ux_browser.js`（四包 × 双存储真实 Chrome） | Linux CI 同矩阵复跑 |
| 旧链接重定向与参数保留（33 hash / pageId / 旧格式） | `fss4_nav.js`、`fss4_ux_browser.js`、`fss4_nav_browser.js` | 真实路由器书签验收 |
| `view=classic` 直接启动新工作台、0 classic 链接/请求 | `fss4_nav.js`、两套浏览器 E2E | Linux CI |
| 路径图整体弹窗与规则编辑弹窗栈往返 | `fss4_ux_paths.js`、两套浏览器 E2E | 键盘/触屏实机验收 |
| DNS 一次确认、断线原单查询、仅保存→应用、冲突保留草稿 | `fss4_ux_flow_pr3.js`、`fss4_ux_dns_live.js`、`fss4_ux_tasks.js`（后者本机缺 `jq` 未跑）、`fss4_nav_browser.js` 内 PR1/PR5 112 项 | Linux CI 跑 `fss4_ux_tasks.js` 与 shell 事务段 |
| 页内草稿互不锁死、离开确认、串行保存失败解锁 | `fss4_ux_network.js`、`fss4_ux_diagnostics.js`、`fss4_ux_maintenance.js` | 实机断网/重启验收 |
| 四包 `gen_folder` 裁剪与 `sh -n`、M4 离线证据一致性 | `fss4_nav.js`（本机 WSL 跑了 `gen_folder` 四包暂存）、`test_fss4_acceptance_baseline.py`、`test_fss4_m4_candidate.py` | Linux CI 完整 `build.sh` 四包 tar 摘要、R12 rehearsal (`fcntl`) 与 `m4-candidate` 全量门禁 |

# Fancyss Horizon 4.0 多节点工作台

本文对应 [#262](https://github.com/astralmagic/Fancyss-Horizon/issues/262) 和 #263–#271。实现基线为 `next/4.0` 的 `0adf5a8b338857c43f1f1e4641075b0515dfb7fa`，版本为 4.0.0-dev.37。设计基准为 2026-12-22 的 3.6.10 交互画布 `preview.html`，SHA-256 为 `060622be5c35156a5f83f0deb53d06a2ca7d55aef6193a9228dc7e18486b0117`。本次开发没有更改真实写入白名单、迁移规则、服务脚本或版本号。

## 运行方式与回退

- 默认打开 `Module_shadowsocks.asp#home`。在 `init` 中保留固件导航，优先装载工作台，按顺序只读获取 ss、fss_data 和 fss_node。中途失败显示重试。ACL 与订阅按独立的读取状态展示，读取失败不能解释为零条。旧表单从当前文档移除，不运行旧编辑器、旧自动保存和旧桥接自动连接。
- 兼容管理使用独立文档 `Module_shadowsocks.asp?view=classic#目标路由`。用户先查看影响，再明确打开。仅以路由和可选字段定位，不传草稿、登录信息、节点地址或令牌。原页保留未提交修改。兼容页若改写路由器，回原页须重新读取并核实，受控提交仍由后端检查版本。
- UI 回退演练先取消弹窗，核实已保存版本与运行版本，记录原任务号并查单。无在途写入后，明确放弃本页临时修改或保留原标签页，另开兼容管理查验。返回时重新加载默认入口。切换页面不代表恢复业务配置，不会解除保护。未知任务禁止重发。若需撤回发布，应恢复整个前端资产集合及 ASP 引用，同一批次核对四包。

## 页面责任和状态

| 工作包 | 默认路由及实施位置 | 核心验收 |
| --- | --- | --- |
| A #263 | `tests/fss4_ux_browser.js`、`tests/fixtures/fss4_ux_control_index.json` | 两组独立数据、正常和紧凑视口、旧版四项复现、原型摘要和可重跑截图 |
| B #264 | `fss4-ux.js`、`fss4-ux-tasks.js` | 快照、会话草稿、弹窗和任务回执分开。共用底栏、范围比较、按稳定对象与字段撤回 |
| C #265 | dns、china、smart，见 `fss4-ux-network.js` | 一个主方案值。非活动参数保留，只有主方案可以在明确授权后保存或加载 |
| D #266 | devices、acl、wan，见同一网络模块 | ACL 初读、重试、迟到响应、设备与名单的修改及排除范围 |
| E #267 | home、status、welcome、rules、custom、flow、dual，见 `fss4-ux-paths.js` | 首页只读快照，编辑从草稿开始。取消回来源，加入后回规则页对应行，比较可直接重开对象 |
| F #268 | nodes、config、profiles、imports、speed，见 `fss4-ux-nodes.js` | 列表和卡片共享过滤、引用和节点身份。查看用途不切流。节点和档案密文不进入通用差异 |
| G #269 | help、library、defaults、prefs、rtc，见 `fss4-ux-tools.js` 与 `fss4-ux-fields.js`。update、backup、cron、core，见 `fss4-ux-maintenance.js` | 搜索旧字段和别名，40 个内置合集。保留隐藏项，独立核对维护操作及恢复文件 |
| H #270 | diag、fail、checks、dig、logs、main，见 `fss4-ux-diagnostics.js` | 入口判定先于路径，预测、测量、加载证据和任务回执分开。无证据时明确显示未知 |
| I #271 | 新工作台浏览器测试与历史兼容导航分开记录 | 四包 × 两种存储。候选 SHA、实机、人工可用性和 #93 发行另行核验 |

各页注册在同一工作台。公开目录含 233 个原表单、65 个动态项、81 个操作入口。另有 90 个旧入口指向同一对象。自动检查 469 行的归属和定位，只有一部分控件使用目录通用渲染器，动态对象由各页负责。索引通过不能作为逐字段写入、恢复或兼容性签收。

### 视觉与交互

- 适配固件面板，最大宽度 760 CSS px。常规正文 14 px，浅色文本、深色背景、薄边框和薄荷色操作。六组一级导航和当前二级标签在内容之前。页头、三段连续摘要、双栈表、诊断和底栏顺序固定。编辑弹窗包含明确标题、分支、取消和确认，键盘可循环焦点与退出。
- 原画布的 760 × 880 视口包含外层评审工具，产品区宽 732 px。固件模拟页同视口实测 750 px。正常样例须同时显示三条服务行与操作。长名称与 380 px 窄屏重排检查横向溢出，不能当作 200% 真机放大和读屏检查。原型的演练按钮和版本示例不进入产品。
- 正常数据为香港 01、东京 02、新加坡 03、洛杉矶 04、台北 05。Netflix 的 IPv4 前置为新加坡，落地从东京改为台北，独立 IPv6 保持洛杉矶。首页继续展示已保存快照。另一条规则可独立撤回。若 IPv6 跟随 IPv4，比较中显示联动。新建合集被草稿引用时，先列出依赖，再确认联动撤回。
- 四项旧问题使用另一组 HND / V8 数据，节点 2 和 8、IPv6 关闭、TV 例外、ChinaDNS-NG。验证 ACL 冷启动与返回、主方案往返、Netflix 2→8、SS-08 过滤后切换视图和取消用途。实际设备数及运行版本由证据决定，未使用画布中的成功状态填充页面。

### 执行边界

- 默认会话只预览。只有显式启用真实 DNS 桥且 probe、锁、版本和范围均通过，才允许围绕 `ss_basic_dns_plan` 的独立确认。加载已保存值不重写业务键，加载时的新草稿保留。故障策略保存、保护状态对账及 DNS 采样使用各自的能力与确认条件。无自动切换。
- 受控确认只派发一次。确认回执丢失由传输层先以原任务查询，仍未知时只提供原单查询。在途记录只在本会话保留任务号、类别、时间。重新加载后查到终态不能证明现在仍加载该版本，要求重新读取。保存和运行证据分别更新，晚到的回执保留后续修改。
- 节点、订阅、服务启停、设备与分流改动、非主方案 DNS 参数、测速和维护等没有新增通用执行器。有兼容入口的操作需另行进入，文件校验与业务模拟不表示已导入、安装、切流或恢复。禁止用真实用户凭据作为测试数据。

## 复跑与验收记录

在仓库根目录使用工作流 nav-frontend 对应环境。真实事务测试需要 Linux Shell、flock 等依赖。Chrome 和 puppeteer-core 路径按工作流提供。历史导航通过显式兼容入口运行。

```sh
set -eu
node tests/fss4_nav.js
for suite in tasks paths network nodes maintenance tools diagnostics
do
  node "tests/fss4_ux_$suite.js"
done
node tests/proxy_form_save.js
node tests/node_edit_save.js
node tests/fss4_nav_browser.js
node tests/fss4_ux_browser.js
python3 tests/test_fss4_m4_candidate.py -v
```

`FSS4_UX_EVIDENCE_DIR` 指定独立截图和 ux-evidence.json 目录。缺省按构建裁剪规则暂存。指定 `FSS4_UX_PACK_DIR` 时从各包解出的 `<key>/shadowsocks/{webs,res}` 读取。key 为 hnd_full、hnd_lite、hnd_v8_full、hnd_v8_lite。每包保存两种存储下的核心操作截图，HND Full 存储 2 额外保留 33 页截图。设备服务及 HTTP 仍为隔离样例。不要拿模拟 HTTP 和本机 Chrome 结果替代真实路由器。

| 原版场景 | 已有回归 | 还需确认 |
| --- | --- | --- |
| 01 单换出口 | browser、paths 的首页、编辑、比较与逐条撤回 | 装机人工任务 |
| 02 查看节点再取消 | browser、nodes 的筛选、用途和取消 | 触屏与实际名称 |
| 03 最后一条规则 | paths 的直连保护、容量及匹配限制 | 设备实际产物 |
| 04 系统故障 | diagnostics、health 的策略与证据分离 | 实际故障及恢复演练 |
| 05 订阅节点丢失 | nodes、paths 的引用身份与失效保护 | 真实订阅变更全流程 |
| 06 首节点 | paths、nodes 的空库、添加和启用前预览 | 真实新装和旧配置升级 |
| 07 优先级冲突 | paths、diagnostics 的排序与判定 | 两种真实 DNS 和双栈运行结果 |
| 08 电视入口 | network、browser、diagnostics 的 ACL 与预测 | 电视实测及复测 |
| 09 应用失败 | tasks 的受控 DNS 断线、查单和后续修改 | 真实失败、保护与恢复点验证。兜底仍只预览 |

本地结果来自 macOS 工作区与复用既有 geodata 的临时构建。开发验收与正式签收分开。进入集成前还需使用同一提交执行 Linux CI，核对所有候选包摘要、正常及受限分支、真实固件外框、键盘触屏和读屏，再由授权人员在目标设备检查运行、回退和脱敏证据。

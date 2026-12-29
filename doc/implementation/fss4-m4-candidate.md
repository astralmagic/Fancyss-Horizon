# M4 候选包离线复核

对应 [#93](https://github.com/astralmagic/Fancyss-Horizon/issues/93)。使用同一次集成构建的三份归档，保留 SHA-256、运行号和完整提交。PR 合并预览仅用于回归。内部版本号可能不变，不能据此复用证据。

## 如何定位候选

1. 在 `next/4.0` 的 push 运行中核实 Linux 所有必需作业和同一提交的独立 AnyTLS 结果。跳过发布是预期行为。核对 `fss4-m4-candidate` 归档内的 `origin=integration`、仓库、ref、提交、运行号、版本清单和四个单包摘要。未核实其中任何一项都不进入实机流程。
2. 在七天保留期内将 `fancyss-hnd-packages`、`fss4-nav-browser-evidence`、`fss4-m4-candidate` 的原始 ZIP 和 Actions 显示的各自摘要留存到受限位置。先核对每份 ZIP，再解压前两份到同一工作目录下的 `packages/` 和 `browser/`。只使用已审查的源码和受信任的 CI 归档。
3. 在该提交的 Linux 检出目录使用 CI 相同依赖。按运行页面设置 `GITHUB_REPOSITORY`、`GITHUB_REF`、`GITHUB_SHA`、`GITHUB_RUN_ID`，执行 `python3 tests/test_fss4_m4_candidate.py -v` 和 `python3 tests/fss4_m4_candidate.py "$WORKDIR" > "$WORKDIR/recheck.json"`。与第三份归档中的 `m4-candidate.json` 逐字节比较。程序只读输入，输出不授予安装或发布权限。

## 可从离线证据核实的范围

| 记录 | 自动核对 | 仍待补证 |
| --- | --- | --- |
| `candidate`、`reports` | 四包摘要、平台、版本、M1 模板与 R12 双窗口回执、M2/M3 的范围和逐包逐存储断言清单 | 独立复审 CI 来源、失败及重跑历史 |
| `browser`、`fields` | 每包 33 页、84 项检查、47 个跨页案例。逐文件比对浏览器输入与实际 tar。四包共 26 张截图。列出 Full 323、Lite 301 个原标识的定位和 9/6 类协议 | 按 [33 页操作表](fss4-m0-pages.md) 复核 760px、隐藏值、取消、错误、载荷、读回和补偿。Full 合并后 233 项，另有 65 个动态项及 81 个操作。分别核对 379 项、469 个入口及 40 个合集 |
| `scope` | #93 的 29 个前置、245 条要求和 10 条 XP 的原文摘要及观察点。9 个 SC、A–G、10 条 XP 各自列出关联回放 | 逐包、逐存储、逐层签收。关联回放、已有任务状态和条款结论分开统计。A–G 按 [Epic](https://github.com/astralmagic/Fancyss-Horizon/issues/80) 逐项走查 |
| `lifecycle`、`compatibility` | 32 条中排除 4 个旧格式新装。28 条在模拟 dbus 上读取初始快照。另用 3.6.13 版本与启停、热切偏好组合核对 16 次身份和引用投影 | 实际安装、清空、保存、加载、回退与重启。快照只读结果不能证明转换或恢复 |
| `performance` | 固定 3.6.10 基线、候选和 32 组输入摘要，另列 16 规则、8 目标和含落地 8 跳的边界夹具 | 按 [M1](fss4-m1-intake.md) 逐组采集至少 5 对，共 320 次以上。复核四指标的中位数、最大值和经批准的容差 |

## 旧字段对照

基线为 3.6.10 提交 `4bb0f0438b830e814964aba52c98d6b62d3bb252`。按该版 build.sh 的 Full / Lite 裁剪规则展开 ASP，用现有 `NODE_ASP_LIVE_AUDIT_SCRIPT` 中初始化导航前的控件枚举方法，读取带 ID 的 input、select、textarea，排除 button、submit 和矩阵中 7 个非持久控件。按 ID 排序，对紧凑 UTF-8 JSON 数组计算 SHA-256。两种硬件的同版本清单应一致。4.0 另扣除后加的热切偏好，再与该清单比对。

`ss_basic_mode` 与 `ss_node_table_mode` 分别表示方案与单节点模式。按后缀计有 91 / 80 对，扣除模式后，必须与节点编辑器返回的 90 / 79 对逐一相同。Full 和 Lite 各合并为 233 和 222 项。即使总数不变，替换任一旧标识或把两个模式合并仍会失败。

## 授权设备窗口

- 先在备用设备核验带外管理、空间、旧包、配置恢复点及原启停，按 M1、[M2](fss4-m2-rehearsal.md)、[M3](fss4-m3-rehearsal.md) 顺序留证。缺授权或恢复验证时停止。
- [3.6.13](https://github.com/astralmagic/Fancyss-Horizon/releases/tag/v3.6.13) 的版本清单和四包摘要来自发布资产元数据。现场先计算实物摘要。分别以启用和停用起步，核对升级前身份、ACL、双栈、未应用规则、热切偏好。升级后先只读打开、取消，再按授权仅存 DNS 并查原任务。恢复旧包与对应旧配置，核实登记、原启停、监听归属、实际业务、身份和引用。另测 Full → Lite → Full 的受限引用与恢复。两类往返都单独记录，不计入 28 条。
- 分别观察冷启动、热切、WAN 重拨、定时任务、断线与故障恢复。记录原始证据摘要、匿名设备及固件、输入、任务号、实际客户端路径、中断及恢复时间。失败保留原记录。重测追加关联记录，禁止覆盖失败。未授权变更、泄露、误切、静默直连、假成功或不可恢复写入立即停止。
- 任一包或来源变化均重新构建和回归。离线报告恒为 `BLOCKED`，不修改 [分层矩阵](fss4-acceptance-matrix.json)。放行另需独立证据审核及明确发布授权。

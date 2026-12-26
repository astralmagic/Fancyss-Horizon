# Fss4 订阅档案、旧版默认值、调度与同步预览（Issue #98）

## 1. 范围与 PR 拆分边界

本交付（PR1）完成 Issue #98 的纯 ES5 前端模型、只读配置解析、调度校验/下次执行计算、输入指纹与同步差异预览、非阻塞定时同步模型、脱敏日志历史以及 `#profiles` / `#defaults` 页面挂载，并严格复用阶段 0 已冻结的 `#106`（`Fss4Refs` `refs.plan`）与 `#107`（`Fss4Drafts` 只读草稿叠加、`Fss4Txn.receiptViewModel` 回执视图投影）真实契约：

- 节点与订阅 → 订阅档案：`#profiles`（接入 `#84` `Fss4Nav` 时挂载至 `#fss4-page-sub-profiles`）
- 节点与订阅 → 订阅默认值：`#defaults`（接入 `#84` `Fss4Nav` 时挂载至 `#fss4-page-sub-defaults`）

### PR1（本交付）vs PR2（后续实机写入执行器）

| 维度 | PR1（本交付） | PR2（后续后端执行器接入） |
| --- | --- | --- |
| 读写边界 | 只读读取 `db_ss`/`db_fss`（零下载、零写回）；内存会话预览、确认回执与故障注入测试 | 经 `#107` 统一写锁与可插拔执行器落盘 `ss_subprof_*`、`cru` 计划及增量节点写回 |
| `#106` 引用预检 | 自动从 `db_ss`/`db_fss` 水合系统/备选/分流/IPv6/WebRTC 真实引用并叠加已存在 `Fss4Drafts` 草稿，直接调用真实 `Fss4Refs.computeRefsPlanEnvelope`（`subscription.refresh` / `profile.remove` / `profile.purge` / `batch.delete`），严格 Fail-Closed | 服务端锁内按相同 `refs.plan` 规则复算，不信任客户端 `allowed` |
| `#107` 事务与草稿隔离 | 被动只读读取已存在的 `Fss4Drafts` 会话（`getDiffModel()`，不预建未请求会话）；任务回执经 `Fss4Txn.receiptViewModel` 投影；四类动作原子隔离、非阻塞定时同步、防双击幂等、冲突保留草稿 | 接入真实 HTTP/WS 传输与持久回执日志 |
| 3.6.10 兼容 | 完整保留 49 项设置/动作映射与全部旧函数，静态控件审计维持 `330 / 308` | 保持双存储（Schema 1 / Schema 2）与原生/Shell 回退路径同用例验收 |

## 2. 核心设计要点

1. **双页分离与值来源（Provenance）显式标注**：
   - 将按来源管理的 `#profiles`（30 项）与旧版公共 `#defaults`（19 项）彻底分离，完整覆盖 3.6.10 全部 49 项设置与操作。
   - 每个档案字段均追踪 `provenance`（`profile` / `legacy_default` / `current_edit`）与 `valueState`（`explicit_value` / `explicit_empty` / `explicit_disabled` / `explicit_inherit` / `inherited`），显式空串或显式关闭绝不误判为继承。
   - `ss_basic_sub_node_log` 与 `ss_basic_sub_keep_info_node` 严格限定为旧来源专属设置；修改 `#defaults` 先列出受影响的旧链接及继承档案，并保证绝不覆盖独立档案显式值，且不能借用档案“全部同步”。
2. **五类档案计划 + 旧版周计划与边界保护**：
   - 支持每天、每周、每月（1–31 日）、每隔（分钟 1–30、小时 1–23、天 1–30）、自定义（0–23 逗号列表 + 分钟）及旧版周计划。
   - **短月行为明示**：每月 29/30/31 日遇到无对应日期的月份（如平年 2 月、4/6/9/11 月）时，`computeNextRun` 按 cron 语义跳过短月顺延，并显式展示跳过说明。
   - **旧 24–30 小时间隔不静默截断且停用不死锁**：读取旧值 `24–30` 小时时保持原始值不静默改写，提示旧调度器历史有效值为 `23` 小时，启用状态下要求用户显式修正后再保存；关闭 `schedule_enabled` 停用计划时允许保存并保留告警，避免旧配置无法关闭计划。
   - **注册失败与防双击**：计划注册失败时保留旧活动计划并标为 `saved_unscheduled`（`nextAction: 'retry_schedule'`），重进页面不自动重试；确认采用 `planId + requestId + inputDigest` 幂等门禁，双击确认仅执行一次（同号异摘要返 `ID_REUSED`，同计划换号返 `PLAN_USED`，基线变更返 `CONFLICT` 并保留草稿且在界面显著提示）。
3. **输入指纹、原子同步预览、非阻塞定时同步与删档双路径**：
   - 输入指纹纳入脱敏 URL 摘要、解析器版本、过滤条件（`include`/`exclude`）及解析策略（Hy2/TFO/CG/不安全开关/XHTTP 下行策略）；保存档案保留上次同步的过滤/策略摘要，URL 不变而解析器/过滤/策略变更时显式提示重新解析，未供给新解析节点时保留现有节点（`reparseInputPending: true`，不误标消失或空结果），提供解析节点后展示 XHTTP 下行、HY2 端口/混淆及特殊字符凭据的脱敏前后对照；预览取消保证 `cachePublished: false`。
   - 单份同步按稳定 `uid` 与来源内唯一身份比对，分类为 `added` / `updated` / `unchanged` / `missing` / `pendingRepair`（`pendingRepair > 0` 或 `refs.plan` 阻断时拒绝提交）；节点消失绝不按同名替换，并通过真实 `Fss4Refs` 列出受影响的业务分支（如东京节点消失列出 Netflix 分支）；`save_and_sync_profile`（支持已有与新建档案）及 `save_and_subscribe` 均为原子提交，同步失败时不落盘档案/默认值/计划/版本并保留编辑器草稿。
   - 定时同步（`runScheduledSync`）按已保存版运行且零阻塞弹窗，保持当前打开编辑器不动；命中并发草稿或引用冲突时保留旧节点与旧缓存，并按 `Fss4Nav` 合法查询参数交由 `#82` 草稿页重新比较。
   - 全部同步仅派发启用档案（跳过停用档案），失败来源保留原节点/原缓存/原计划，支持“仅重试失败来源”。
   - 删档默认转为本地手工节点并保留稳定 `uid` 同时取消来源计划（严格遵守 `Fss4Refs` Fail-Closed 门禁）；主动清理节点及两类旧批删（`get_online_nodes(0/1)`）统一委托 `#89` `Fss4Refs` 引用预检。
4. **工程与安全约束**：
   - `fancyss/res/fss4-subscribe.js` 与 ASP 引导脚本均为纯 ES5（零 `let`/`const`/`=>`/模板字符串/`Object.assign`）、零 `.innerHTML`/内联 `onclick`/Web Storage；文本输入支持 IME 组合态与焦点/光标保留。
   - `redactText` / `redactTree` 递归脱敏完整订阅地址、`Authorization: Bearer/Basic/Token`、`user:pass@`、`?token=` 与嵌套 JSON 凭据，确保不进入预览、差异、日志、ViewModel 或 DOM；关闭实时输出窗口后仍可从历史找回脱敏任务日志。

## 3. 文件清单

- `fancyss/res/fss4-subscribe.js`（新增，纯 ES5 UMD `window.Fss4Subscribe` / `module.exports`）
- `fancyss/webs/Module_shadowsocks.asp`（加载 `/res/fss4-subscribe.js`、响应式样式、薄挂载容器 `#fss4-subscribe-root` / `#fss4-sub-profiles` / `#fss4-sub-defaults`、`init()`/`get_dbus_data()` 同步钩子、`#fss4-subscribe-page-script`）
- `build.sh`（将 `fss4-subscribe.js` 加入 `fss4-*.js` 打包白名单）
- `.github/workflows/build-release.yml`（四包资产检查追加 `fss4-subscribe.js`，新增 `phase2-batch2` 分片，PR 作业总数 `17 <= 20`）
- `tests/fss4_subscribe.js`（新增，单元、ES5 静态检查、`S106-05/06/11/17/20` & `S107-04/10` 真实集成测试）
- `tests/fss4_page_subscribe.js`（新增，精确 ASP `<script>` 顺序 + 严禁 `innerHTML` DOM + 真实 `Fss4Nav` 集成测试）
- `tests/test_fss4_maintenance.py`（更新 CI 分片计数至 15 / 总 PR 作业 17 及 `build.sh` 白名单断言）

## 4. 分层验证记录

| 验证层级 | 验证内容 | 状态 |
| --- | --- | --- |
| 源码测试（Linux 容器 `localhost/fss4-test:ubuntu24`） | `node tests/fss4_subscribe.js`、`node tests/fss4_page_subscribe.js`、`node tests/fss4_nav.js`、`python3 tests/test_fss4_roles.py -v`、`python3 tests/test_fss4_acceptance_baseline.py -v`、`node tests/proxy_form_save.js`、`node tests/node_edit_save.js`、`python3 tests/test_security_fixes.py -v` | 通过（见本轮验证输出） |
| 安装包检查（四包构建模拟） | `python3 tests/test_fss4_maintenance.py -v test_01 test_08`（HND / HND v8 的 Full / Lite 四包白名单与脚本闭合校验） | 通过（见本轮验证输出） |
| 实机验收（HND / HND v8 真实路由器） | 真实固件安装四包、真实订阅下载/定时任务注册与故障回退演练 | **未测** |

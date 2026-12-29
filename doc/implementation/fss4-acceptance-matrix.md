# Fancyss 4.0 Layered Acceptance Matrix & 3.6.10 Baseline Guide (`#93` PR1)

This companion guide documents the machine-validated acceptance matrix in
`doc/implementation/fss4-acceptance-matrix.json` and the deterministic fixed dataset
library in `tests/fss4_baseline_fixtures.py` for **Epic `#80` / Issue `#93`**
(baseline `next/4.0 @ 0628ef5`, compatibility target **3.6.10** across
`hnd_full`, `hnd_lite`, `hnd_v8_full`, `hnd_v8_lite`).

## 1. Fixed Dataset Library (`tests/fss4_baseline_fixtures.py`)

Run the CLI to inspect deterministic counts, digests, and strict zero-secret status:

```bash
python3 tests/fss4_baseline_fixtures.py --summary
python3 tests/fss4_baseline_fixtures.py --dump-digests
```

Datasets provided (every dataset carries a canonical key-sorted UTF-8 SHA-256 `datasetDigest`):

- **32-Combination Package x Schema x Lifecycle Matrix** (`4 x 2 x 4`):
  - Packages: `hnd_full`, `hnd_lite`, `hnd_v8_full`, `hnd_v8_lite`.
  - Storage schemas: `schema1` (`ssconf_basic_*_<id>`), `schema2` (`fss_node_<id>` + `fss_node_order` + `fss_data_schema="2"`).
  - Lifecycles: `fresh_install`, `upgrade_369`, `upgrade_3610`, `clear_and_restore`.
  - **Deduplication (`#93`)**: `fresh_install` + `schema1` (4 entries) is marked `not_applicable` with reason `"4.0 fresh install initializes Schema 2 directly; Schema 1 is legacy upgrade/restore only."` All remaining **28 entries** are `applicable` and verified live against `fancyss/scripts/ss_fss4_snapshot.sh`.
  - `upgrade_369` keeps 3.6.10-added keys (`ss_acl_match_1`, `ss_basic_node_ipv4_only`, `ss_basic_shunt_rules`) and the 5 real internal optimization keys (`ss_basic_fw_batch_restore`, `ss_basic_fp_reuse_dnsmasq`, `ss_basic_fp_reuse_chnroute`, `ss_basic_fp_reuse_xray`, `ss_basic_fp_reuse_airport_dns`) strictly absent.
  - `upgrade_3610` covers all four `ss_acl_match` modes (`""`, `"mac"`, `"ip"`, `"ip_mac"`), `ss_basic_node_ipv4_only`, and base64 `ss_basic_shunt_rules`.
  - `clear_and_restore` retains both schemas because 4.0 supports clearing and restoring both legacy Schema 1 and native Schema 2 backups; post-clear Schema 1 removes `fss_data_schema` (matching `ss_node_common.sh`) and both schemas reset the 5 internal optimization keys to `"0"` (matching `ss_fss4_backup.sh`).
- **4 Scale Tiers** (`scale_0`, `scale_1`, `scale_50`, `scale_500`):
  - `0`, `1` (shunt-compatible VLESS), `50` (mixed manual + 2 synthetic profiles), and `500` nodes across Full (9 protocols: `0,1,3,4,5,6,7,8,9`) and Lite (6 protocols: `0,1,3,4,5,8`; strictly excludes Full-only `6` NaïveProxy, `7` TUIC, `9` AnyTLS). SSR uses `rss_protocol`/`rss_obfs` and Trojan uses `trojan_uuid` matching `ss_fss4_snapshot.sh`.
- **Shunt Ceiling Fixture** (`shunt_ceiling`):
  - 16 active shunt rules referencing real `SHUNT_PRESET_MANIFEST` IDs, 8 distinct targets (counting both IPv4 `target_node_id` and explicit IPv6 `ipv6_node_id`), a live 8-hop `_dialer_proxy` front-dialer chain verified via `ss_fss4_refs.sh`, plus runnable negative fixtures for 9-hop depth (`CHAIN_DEPTH`), cycle (`CHAIN_CYCLE`), 17 rules (`ROW_LIMIT`), and 9 targets (`TARGET_LIMIT`).
- **Epic `#80` R12 Shared Baseline** (`r12_baseline`):
  - `3.6.10 Full`, identities `A:u2`/`A:u8`/`A:u41`, system `2`, backup `8`, fixed fallback `2`, `video` IPv4 `2` + IPv6 `41`, WebRTC IPv4 follow system, saved/loaded revision `12`, boot `B1`, WAN `4`, runEpoch `7`, TV ACL entry (`192.0.2.26` / `02:00:00:00:00:26`, mode `7`, TCP `443`, `video.invalid`).
- **10 Phase 0 Internal Method Sample Envelopes** (`build_phase0_method_envelopes()`):
  - Deterministic, zero-secret v1 `request`, `response`, `error`, and `rejection` envelopes for all 10 methods (`snapshot.read`, `refs.plan`, `input.stage`, `change.preview`, `change.confirm`, `change.query`, `routes.compile`, `routes.trace`, `health.evaluate`, `health.handoff`), indexed by canonical SHA-256 digest in `fss4-acceptance-matrix.json`.
- **Zero-Secret Hygiene**:
  - Hosts and IPs strictly use RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), RFC 3849 (`2001:db8::/32`), and RFC 2606 (`*.invalid`). Scanner detects PEM keys, credential/token URLs, proxy URIs (`ss://`, `vless://`, etc.), `::`-prefixed public IPv6, non-RFC5737 IPv4, live UUIDv4s, and base64-encoded secrets.

## 2. Automated Baseline & Coverage Audit Command

```bash
python3 tests/test_fss4_acceptance_baseline.py -v
```

Registered in `.github/workflows/build-release.yml` inside the existing `fss4-tests` `maintenance` shard (keeps total PR concurrent jobs `<= 20`). Live checks include:

1. Deterministic digest reproducibility & completeness for all 32 matrix entries, 4 scale tiers (Full/Lite), `shunt_ceiling`, `r12_baseline`, and all 10 Phase 0 method envelopes.
2. Live shell verification of all 28 applicable lifecycle KVs + `r12_baseline` through real `ss_fss4_snapshot.sh`, and `shunt_ceiling` valid 8-hop vs 9-hop `CHAIN_DEPTH` & `CHAIN_CYCLE` through real `ss_fss4_refs.sh`.
3. Live 4-package field & preset audit using `build.sh`'s real `gen_folder` Lite pruning (via `tests/fss4_nav.js::stagePackages()`), auditing 9 vs 6 protocols, 22 Full-only controls matching `FULL_ONLY_FIELDS`, one additional persisted Xray node hot-switch preference and seven non-persisted controls (`331/309` live non-button controls vs `323/301` persisted form IDs), per-preset coverage for all 40 `SHUNT_PRESET_MANIFEST` entries (`located`/`operable`/`commit`/`recovery`), 0 stranded controls, and 0 duplicate active IDs.
4. Strict JSON validation (duplicate-key rejection), on-disk existence check for every referenced test across all 30 sub-issues and 80 Phase 0 cases (`S106-01..S109-20`), full 7-field matrix/case schema check, and anti-inflation enforcement across all 29 `#93` predecessors (P0 + P1), 80 cases, scenarios, decisions, cross-page checks, 32 lifecycle rows, and 16 performance benchmark cells.
5. Recursive secret scan (strict RFC 5737 + base64 decode) across all generated datasets and matrix documents, plus `sanitize_record` redaction checks.

## 3. Layered Acceptance Rubric & Anti-Inflation Rules

Every tracked item reports four independent evidence layers (and Phase 0 cases additionally separate `schemaValidation`, `adapterUnit`, `packagedRegression`, and `hardware`):

| Layer | Meaning |
| --- | --- |
| `source` | Unit / contract / BusyBox / Node / shell CI verification against source tree |
| `packaged` | Built into `fancyss_{hnd,hnd_v8}_{full,lite}.tar.gz`, Lite pruning & manifest verified |
| `runtime_loaded` | Real router daemon/component reload & readback evidence (`loadedRevision` proven) |
| `hardware` | Authorized HND / HND v8 router real-client end-to-end & rollback verification |

Allowed status values are strictly `pass`, `fail`, `untested`, and `not_applicable`:

- **`skipped` is illegal** and never accepted or rolled into pass counts.
- **Design/source pass != runtime or hardware pass**: `runtime_loaded: "pass"` requires non-empty non-TBD `runtimeEvidence` (`commit`, `device`, `firmware`, `loadedRevision`, `evidencePath`); `hardware: "pass"` requires non-empty non-TBD `hardwareEvidence` (`commit`, `packageDigest`, `device`, `firmware`, `evidencePath`).
- **`releaseReady` stays `false` (`BLOCKED`)** until ALL 29 `#93` predecessors (P0 + P1), all 80 Phase 0 cases, all 9 scenarios, 7 decisions, 10 cross-page checks, 28 applicable lifecycle rows, confirmed 3.6.10 performance thresholds (`minRuns >= 5`), and authorized router hardware checks pass.

### Snapshot Summary (`next/4.0` Route B Beta Candidate)

| Scope | `source` | `packaged` | `runtime_loaded` | `hardware` |
| --- | --- | --- | --- | --- |
| Phase 0 (`#106`–`#109`, 4 issues / 80 cases) | 4 pass | 2 pass, 2 N/A | 4 untested | 4 untested |
| Phase 1 (`#84`, `#81`, `#82`, `#89`, `#92`) | 5 pass | 5 pass | 5 untested | 5 untested |
| Phase 2 (11 issues: `#86`–`#88`, `#90`, `#96`–`#102`) | 11 pass | 11 pass | 11 untested | 11 untested |
| Phase 3 (9 issues: `#83`, `#85`, `#91`, `#103`–`#105`, `#124`–`#126`) | 9 pass | 9 pass | 9 untested | 9 untested |
| Phase 4 (`#93` release gate; PR1 scaffold + M0–M4 offline CI pass) | 1 untested | 1 untested | 1 untested | 1 untested |
| **Total (30 sub-issues)** | **29 pass / 1 untested** | **27 pass / 2 N/A / 1 untested** | **30 untested** | **30 untested** |

S107-10 now passes the source replay in both schemas. The test registers only `profile:A` through the #107 router. Save changes only the watched weekday and queues nothing. Sync persists one restricted job, preserves the IPv6 draft (41) and does not advance loadedRevision. Unregistered scopes, cross-profile edits and stale previews fail closed. The fixture under `tests/fixtures` is excluded from packages. Device behavior remains untested. The same package exception applies to `S108-05..08` / `S108-20` because live DNS/shunt execution exercises unpackaged mock executors (`ss_fss4_dns.sh`/`ss_fss4_shunt.sh`).

Release Gate Verdict: **`BLOCKED`** (`real_router_hardware_untested`, `performance_thresholds_unconfirmed`).

### Batch 3.1-R · 复审与实机复核

本轮只核对源码回放、受控故障注入和四包前端资产。模拟 Shell 执行器不随包发布。以各包的 `browser-evidence.json` 核对下面的 12 条用例，加上原 9 条，每包独立执行 21 条。每包 84 项导航检查另计。离线跨页结果不替代 9 个 Canvas 场景、10 项 Epic 检查、运行版回读或授权实机结果。

| 关联与修复 | 离线跨页用例 | 实机操作与应保留的证据 | 实机状态 |
| --- | --- | --- | --- |
| #82 × #124 · #178 / #182 | `shunt-hot`、`shunt-rollback`、`shunt-reconnect` | 仅切换 IPv4 落地，核对共用前置、固定出口和 IPv6 标签。第二张表失败后核对逆序补偿、残留例外和保护链。断线查原单，确认执行至多一次。 | 未测 |
| #102 × #125 · #176 / #181 | `dns-plan`、`dns-tcp-loss`、`dns-wan6` | 两套解析方案各测 A、AAAA、UDP、TCP 和真实应答。中断单协议保留旧组。重拨期间注入旧回调，恢复后仅发布当前代一次，持久开关保持。 | 未测 |
| #104 × #89 · #177 / #180 | `backup-reference`、`backup-lite`、`backup-protected` | 两种存储各用旧格式与 JSON 导入失效引用，核对 Full→Lite 隔离与阻断。恢复中断后查原单，复检活动引用，无法证明时保留恢复点与保护。 | 未测 |
| #105 × #124 · #175 / #183 | `cron-collision`、`cron-downgrade`、`cron-stopped` | 重启与同步相撞只排队或拒绝。禁用热重载能力，记录降级原因和实际路径。队列等待时停服，冲突解除后核对进程仍停用。 | 未测 |
| #126 · #184 | 独立只读预检，另计 48 组组合 | 整包、Xray、规则分别核对原启停及 /data 可用性，保存三处分区预算与回退文件摘要。缺文件、错架构或不足一字节均应在停服、删除和登记前终止。跨进程交接、版本登记修复和旧程序恢复另行验收。 | 未测 |

每条按下方模板填入提交、包摘要、机型、固件、存储、入口、操作、预期和实测路径，附脱敏回执及恢复证据。设备执行前确认独立恢复点和授权。任何未授权出口变化、无法验证回退或误报加载均阻断放行。

## 4. Authorized Router Hardware & Performance Record Template

Fill in only after authorized real-device execution; redact all credentials, real tokens, proxy URIs, and live subscription URLs before committing evidence.

### Hardware Functional Verification Template

| Case / Matrix ID | Commit | Package & MD5 Digest | Resource Digest | Device & Firmware | Schema | Entry / Client | Expected Path | Observed Path & Recovery Time | Redacted Evidence Path | Status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `hnd_v8_full__schema2__upgrade_3610` | `TBD` | `fancyss_hnd_v8_full.tar.gz` (`TBD`) | `TBD` | `TBD` | `schema2` | `192.0.2.26` (`02:00:00:00:00:26`) | `TBD` | `TBD` | `TBD` | `untested` |

### Batch 3.2 · 离线证据和实机待测项

九条新增场景使用四包中的脚本、受控输入与隔离浏览器执行。每包合计 30 条跨页场景，另有 84 项导航检查。没有运行证据时，页面显示未知。设备写入、客户端结果和恢复演练均待实测。

| 事项 | 浏览器用例 | 上机核验与保留证据 |
| --- | --- | --- |
| #126 | `b32-update` | 从 3.6.10 分别以开、停起步，核对 /data 可用与缺失、三分区空间和程序副本。交接前后断线查原号，替换至多一次。登记失败仅修复登记，服务失败比对五段回读及原配置、身份和入口。回退失败保留保护。 |
| #83 | `b32-failover`、`b32-shared` | 备用 4 改 2 再清空，两入口一致。重拨和旧样本不得切换。固定、直连、拒绝及独立 IPv6 不变，跟随前置故障阻断交接。 |
| #85 | `b32-overview`、`b32-setup`、`b32-flow` | 核对零节点、单兼容、多兼容与仅单节点模式。取消导入、取消启用分别检查零写入与仅保留已保存节点。记录保存版和加载版，按出站去重。 |
| #91 | `b32-diag` | 电视和手机对照同一服务，检查入口停止点、双栈、前置、落地和实际请求。更换协议或加载代次使旧证据失效。 |
| #103 | `b32-dns`、`b32-history` | 分别发 A 与 AAAA，缺工具、离线、取消及超时均核对写入范围。独立核对六来源暂停、恢复、迟到和四类下载。重启仅限已加载 DNS 参数。 |

#### Batch 3.3 复审

每包保留 84 项导航检查。跨页用例在上轮 30 条的基础上增加以下 3 条，共 33 条。四包离线共 132 次，不计入设备验收。

| 事项 | 自动验证 | 实机继续核对 |
| --- | --- | --- |
| #126 | 安装器和更新器函数在临时目录注入登记、重启、通信失败，检查私有阶段记录 | 核对原启停、任务号、版本文件与登记。交接中断后查原任务，分别验证进程路径、端口归属、管理通信与稳定存活。验证整包回退后再解除保护。 |
| #83 | 独立进程逐次读取已确认策略与样本，检查双存储交接、未决回执、冷却与 WAN 重置 | 关页后核对采样与实际动作。确认显式跟随范围，主备回读失败保留保护。未开启默认自动动作。 |
| #85 | `b33-component` 验证 DNS 组件回执与整套方案独立，丢弃旧代证据 | 比对保存版、加载版及 DNS 运行回执，单独记录进程与业务路径。 |
| #91 | `b33-probe` 验证按需发起、单并发、离页取消和终端证据隔离 | 同一路径探测适配器和真实终端分别验证。设备无法复现目标路径时保留未验证。 |
| #103 | `b33-logs` 验证既有文件读取、版本缺失、脱敏和切换解析分组 | 核对六类来源、滚动截断和下载内容，检查设备时间与缺失版本。 |

浏览器场景使用离线回包。后台采样用例使用受控采集器输入，交接只提交计划。运行加载、真实切换、安装恢复及发布门禁状态保持未验。

#### Batch 3.4 复审

每包 84 项导航检查与 37 条跨页用例。新增四条在离线浏览器中使用受控回包。Linux 测试在隔离目录中运行。以下证据不改变运行加载、设备验收或发布状态。

| 范围 | 自动化核验 | 实机验收时记录 |
| --- | --- | --- |
| #126 | `b34-install` 在版本与规则页按原任务号查单。过期响应丢弃，历史交接与当前检查分开。旧包镜像在私有目录还原。 | 记录安装任务号，断连、重启后按原号查询。对照文件、登记、服务和 803 进程归属，实际建立通信。核验旧包与依赖回退、原启停状态和客户端连通性。 |
| #83 | 状态快照只采纳经绑定的 foreign4 样本。撤销授权或替换事件后禁止交接。隔离事务确认丢回包时只查原号。 | 关页后核对采样周期和授权边界。实际切换需另行授权，核对跟随分支、固定分支、冷却和重拨。生产自动执行仍关闭。 |
| #85 | `b34-runtime` 核对 Xray 两个监听端口、标签与出站顺序。缺证时未知。 | 运行详情中核对 10085 和 23456 的进程、路由顺序、加载前后变化与停服结果。另验规则条件及实际流量。 |
| #91 | `b34-control` 单次请求固定 HTTPS 目标，单独显示路由器 SOCKS 对照结果。 | 核对代理异常、TLS 失败、超时和非 204。分别用两个终端验证同域名不同分支。无同路径证据时不得判为通过。 |
| #103 | `b34-dig` 五组各一个固定样本，查询前后比对 DNS 版本和代次。切换 A / AAAA 或自定义后丢弃旧响应。 | 核对持久版 dig 和本机 53。记录空结果、NXDOMAIN、拒绝、超时、缓存及上游。无工具或无加载证据时不执行，自定义只预检。 |

#### Batch 3.5 复审

每包 84 项导航与 42 条跨页用例，四包共 168 次跨页验证。新增五条场景均用隔离数据。确认下表各项时记录提交、单包摘要、设备与固件、存储格式、原状态、操作、实际结果和恢复证据。不要上传原始 HAR、域名、地址、启动标识或凭据。

| 任务 | 自动化证据 | 实机操作与通过条件 |
| --- | --- | --- |
| #126 | `b35-reboot` 验证跨重启中断提示与旧记录兼容。隔离执行器切换目录并校验旧程序和依赖。 | 在授权设备上记录原启停与安装号。分别在准备和文件核验阶段中断并重启，按原号查单。不得自动重复安装。对照版本、登记、803 通信、实际进程、依赖和原服务。恢复未核实时保持保护。 |
| #83 | 读取 daemon 或 serve 的进程及状态文件，测试过期、进程冲突和丢回包。事务号、代次和分支证据齐全后才进入冷却。 | 关页、重拨、停服后核对样本来源。另行授权真实切换后，验证固定分支不变，跟随链完整，冷却为 60、180、300 秒。 |
| #85 | `b35-traffic` 验证共享代理出站去重、零流量、计数缺失和国内外双栈独立状态。 | 用两条规则共享一个代理出站，对照 Xray 累计值。重载时旧数据失效。停用采集或缺少监听归属时应显示未知。 |
| #91 | `b35-terminal` 本地核对脱敏 HAR。 `b35-browser` 验证当前浏览器对照与离页取消。 | 用手机与电视分别访问相同域名，核对近五分钟的主机、端口、协议和对端地址族。另取路由器的实际出站和前置证据。跨域失败不能判定出口失败，HAR 本身不能证明设备身份和出口。 |
| #103 | `b35-custom` 验证自定义域名按需发送、类型切换和迟到拒收。后端测试验证会话、查询代次和 dnsmasq 转发归属。 | 对照 A 与 AAAA、缓存、超时和无记录。仅已启用专用日志且能按序号与来源端口唯一关联时显示首跳类别。无日志时上游未知。断开 WS 后不得降级传参或重放。 |

生产自动切换与安装目录恢复执行器继续留在包外。设备运行、性能对照和发布状态须以另行验收结果为准。

#### Batch 3.6 复审

每包 84 项导航和 47 条跨页用例，四包合计 336 项导航和 188 次跨页验证。本轮增加 5 条离线用例。各项的实机结果仍待记录，沿用上表的设备、单包摘要、存储和恢复证据要求。

| 任务 | 离线用例 | 设备核对与判定 |
| --- | --- | --- |
| #126 | `b36-install` | 核对原启停和当前开关，分别记录 803 与 Xray 双端口的归属。注入外来监听或中途变更后不得报告稳定。需另测管理通信及业务访问。 |
| #83 | `b36-fresh` | 重启采集器或核心，保留此前十秒内的文件。旧轮次、仅刷新文件时间或启动时间不明时应显示未知。新一轮分别记录国内、国外 IPv4、IPv6。 |
| #85 | `b36-metrics` | 核对原生 stats-query 的就绪标志与计数。两条规则共用标签只算一次，直连及无关标签不计入。与同进程运行秒数、驻留内存对照，区分零和未知。 |
| #91 | `b36-dual` | 用同一设备和端口对照 IPv4 与 IPv6，分别核对入口、规则、前置、落地与停止原因。换端口后清除旧结果。已保存预测不能代替已加载或终端实测。 |
| #103 | `b36-alias` | 核对直接回答、多跳 CNAME、循环、空回答和无关域名。快速切换 A 与 AAAA，旧回包不得覆盖新请求或提前解锁。只记录跳数和同族记录数。 |

#### 同机对照数据

在受限目录运行 `python3 tests/fss4_device_comparison.py --template`，输出四包、两种存储和 0 / 1 / 50 / 500 节点共 32 组空模板。每组 3.6.10 与候选版各五轮，按同一轮次配对。单独保存 16 条规则与 8 个目标边界的对照记录。

- 同组固定设备、固件、输入、入口和客户端负载。设备匿名编号、固件标识、输入夹具和包文件均记录 SHA-256 小写摘要，源码使用完整提交号。不得记录地址、账号、密钥、原始配置或客户端标识。
- 每轮统一记录首次绘制毫秒、进程峰值内存 KiB、应用导致的中断毫秒与 DNS 请求耗时毫秒。保留零值。缺证时移除整条缺失记录，禁止用零补齐。
- 使用 `python3 tests/fss4_device_comparison.py paired.json` 汇总。混用设备、固件、输入、构建或重复轮次会报错。缺组显示 `untested`，齐全组仅进入 `awaiting_review`。需另行核对设备条件、阈值、原始测量和恢复证据，工具不修改放行状态。

### 3.6.10 Performance Comparison Template (`minRuns >= 5`, `device: TBD`, `tolerance: TBD`)

| Package | Scale Tier | Runs | First Paint ms (Med / Max vs 3.6.10) | Peak Memory KB (Med / Max vs 3.6.10) | Apply Interruption ms (Med / Max vs 3.6.10) | DNS Latency ms (Med / Max vs 3.6.10) | Package Digest | Status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `hnd_full` / `hnd_lite` / `hnd_v8_full` / `hnd_v8_lite` | `0` / `1` / `50` / `500` | `0/5` | `TBD` | `TBD` | `TBD` | `TBD` | `TBD` | `untested` |

#### Route B Beta 离线收尾（PR `#225` / `#256` / `#257`）

全部 29 项 `#93` 前置子任务已完成 `source`（`29/30`）与 `packaged`（`27/30` + `2 N/A`）离线验证并纳入四包 CI（`m4-candidate` + 336 导航 + 188 跨页 + M2/M3 逐包逐存储演练）：

- **双原生 L3 隧道（PR `#225`）**：在保持 `Module_shadowsocks.asp` 静态控件零漂移（`323/301` 持久化基线、`90/79` 传统同义对 + `28` 对 L3 动态同义对）下接入 `type=10`（WireGuard + FinalMask 与 RFC 9484 MASQUE H2/H3/WARP）及单节点热切/D2/D3/D4 校验；实机 RTT 剪刀差抓包保持 `未测`。
- **Stage 3.2/3.3 加固（PR `#256`）**：补齐 `fss4-diagnostics.js`/`fss4-logs.js`/`fss4-stage3.js` 的 ES5 `Promise`/`URL`/`Blob` 降级保护、全链路脱敏（含 L3 键与嵌套 `finalmask` 且保留 `ss_subprof_ids` 与 MAC）、L3 出口特征与 D2/D4 校验，以及 `#welcome` 四入口引导、`#update` 五段独立维护卡、`#diag` 出口分层和 `#fail` 两步受控保存入口。
- **受控路由桥 Beta 闭环（PR `#257`）**：在维持 `change.preview`/`change.confirm` 仅开放 `dns.plan` 的前提下，新增受控 WS RPC `change.reconcile`（先校验全部任务文件与在线 DNS 三段验证再解除 `guard.json`）与 `failover.save`（Schema 1/2 严格隔离、`backupUid`/Lite/L3 D4 校验、0600 恢复点、DBus 回读、逆序补偿及补偿失败 Fail-Closed 保护），并在 `#main` 提供显式触发的 Beta 桥接与对账卡片。
- **诚实门禁**：`runtime_loaded`（`0/30`）、`hardware`（`0/30`）与性能基准（`0/16` 矩阵格、`0/32` 成对实机对照模板）全部保持 `untested`，发布门禁继续为 **`BLOCKED`**，等待授权实机 Beta 验收与性能基线采集。

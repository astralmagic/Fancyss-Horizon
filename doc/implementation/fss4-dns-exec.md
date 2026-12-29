# 4.0 节点 DNS 分组、双协议就绪与 WAN 重连恢复（Issue #125）

## 1. 架构与交付边界

本交付面向 Epic #80 阶段 3 的 Issue #125（前置 #82、#89、#101、#102、#108），在已有阶段 0 受限模拟执行器 [ss_fss4_dns.sh](../../fancyss/scripts/ss_fss4_dns.sh) 基础上，补齐纯 ES5 客户端/共享编译、双协议核验、WAN6 并发事件恢复、TCP/DoT 空闲连接重连追踪与跨页联动回执模块 [fss4-dns-exec.js](../../fancyss/res/fss4-dns-exec.js)（`window.Fss4DnsExec` / `module.exports`）。

- **打包与隔离策略**：
  - `fancyss/res/fss4-dns-exec.js` 为只读纯模型/共享观测层（零 `.innerHTML`、零 Web Storage、零 `dummy_script.sh`、零 DBus/网络写、默认零外部探测），纳入 `build.sh` 四包（`hnd`/`hnd_v8` × `full`/`lite`）白名单，并由 [Module_shadowsocks.asp](../../fancyss/webs/Module_shadowsocks.asp) 在 `/res/fss4-imports.js` 之后、`/res/dns_servers.json.js` 之前加载。
  - `fancyss/scripts/ss_fss4_dns.sh` 保持纯受限模拟执行器（经 `ss_fss4_exec.sh` / `ss_fss4_txn.sh` 操作 mock store / scopeState，禁止调用真实 DBus、`dnsmasq`、`chinadns-ng`、`smartdns`、`dig`、`nslookup`、`iptables`/`ip6tables`），**继续排除在四个发布包之外**。

## 2. 四大核心契约

### 2.1 生成与预检（`compileDnsExecPlan`）

- 输入来源身份、Schema 1/Schema 2 节点域名、前置服务器域名（`_dialer_proxy` / `frontDomains` / `frontNodes`）、独立业务域名、节点 IPv4 限制（`ss_basic_node_ipv4_only`）、DNS 主方案（`1` ChinaDNS-NG / `2` SmartDNS）、`resourceDigest`、`#108` `tableId` 与 `#107` `epoch`（`bootId`、`wanEpoch`、`runEpoch`、`savedRevision`、`loadedRevision`）。
- **三类域名严格分离**：节点域名、前置域名与业务域名互不混用；开启 `nodeV4Only` 仅对节点/前置/专属节点域名生成 IPv4 限制（ChinaDNS-NG 覆盖全部节点/前置/专属来源分组的 `noIpv6Tags`、`chinadns-ng.no-ipv6.<tag>` 与 `ignlist`；SmartDNS 对所有节点/专属分组发射 `address /domain-set:<set>/#6` 与 `#4:ignlist,#6:-`），**绝不改变独立业务 IPv6 出口或业务域名 AAAA 策略**；上游引导域名集合 `bootstrap_dns` 保持 `-6` 且位于节点组之后。
- **来源聚合、覆盖与冲突告警**：按规范化域名聚合专属与普通来源，并在编译阶段落实运行态 `planSwitch` 与 `domainOverrides`（涵盖节点、前置域名及显式/专属来源）与 `removedSources` 过滤；同策略自动合并；不同策略在 `conflicts` 与页面联动中仅列出**最小脱敏来源名 + 脱敏域名（掩码标签）+ 现行选择**，按显式 `choiceOrder` 或输入顺序选择，**不新造覆盖优先级**。
- **冷启动与热重载等价**：规范化产物（`directGroups`、`upstreams`、`smartdns`、`chinaDnsNg`、`configRefs`、`candidateCore`、`candidateDigest`）不受脏运行缓存/队列/发布次数影响，且与 `sh fancyss/scripts/ss_fss4_dns.sh compile` 计算出的 64 位 SHA-256 `candidateDigest` **逐字节一致**。
- **Full/Lite 裁剪**：Lite 包下休眠的 Full 专属协议节点（类型 6/7/9）自动跳过预检，不误阻断无关 DNS 配置。

### 2.2 暂存、双协议切换与诚实核验（`evaluateDnsPublish`、`normalizeDnsReceipt`）

- **先预检后发布与引导隔离**：上游引导解析与全部分组预检（含 SmartDNS `chn`/`gfw` 1–16 边界、纯 AAAA `NO_NODE_A`）全部通过后才允许发布；引导查询结果限定在本次预检作用域（`scope: "precheck_only"`, `persistedToRuntimeCache: false`），失败绝不泄漏进持久运行缓存，旧配置、旧缓存与旧就绪记录完整保留。
- **双协议与受控本地查询核验**：独立核验本地 UDP 监听、TCP 监听（缺失默认 `false` 不就绪）、监听归属进程（拒绝拆分属主）与绑定地址（声明期望绑定地址时缺失实测绑定地址按失败处理，IPv4 `0.0.0.0` 不得冒充 IPv6 通配 `::`），并逐域核对受控本地 A/AAAA 查询（`keep` 策略返回 `NOERROR` 且匹配非空 AAAA 通过，域名级 AAAA 拒绝返回 `NODATA`/`REFUSED`/`NOERROR` 通过，检测业务 AAAA 误丢与节点 AAAA 过滤泄漏）。
- **单协议阻断、诚实回执与 Fail-Closed**：任一协议缺失（仅 UDP 或仅 TCP）严格禁止推进 `loadedRevision`——仅当存在已验证的旧 `loadedRevision`（非 `null`）且回滚回读完整时回退到 `old_running`（`savedRevision` 单调递增、`rollback: "restored"`）；旧 `loadedRevision` 为 `null`、旧 DNS 未验证或回滚失败时 Fail-Closed 进入 `protected`（`loadedRevision: null`、`guardState: "active"`、`releaseGuard: false`、`retainSnapshot: true`）。重放分支同样带入真实故障与实时监听核验，绝不凭历史 `rt.published` 伪造 `loaded`；`normalizeDnsReceipt` 要求显式 `listeners` + `verify` 回读完整且 `components.dns === "verified"`（除非带完整回读的显式无变更 no-op），且 `guardState === "active"` 或 `rollback === "failed"` 时 `releaseGuard` 恒为 `false`。
- **诚实分层就绪**：DNS 就绪严格独立于防火墙就绪（`firewall: "unverified"`）与整机就绪（`host: "unverified"`，`dnsImpliesFirewallReady: false`、`dnsImpliesHostReady: false`）；默认 `externalProbesSent: 0`，不向外部站点发送探测。

### 2.3 WAN6 并发事件恢复、集合隔离与 TCP/DoT 空闲重连（`processRecoveryEvents`、`evaluateNodeLookup`、`trackIdleConnection`）

- **统一版本与代次绑定**：WAN6 延后就绪、就绪回调、重拨、DNS 重载、订阅改域名、方案切换与来源移除全部绑定 `(configVersion, wanEpoch, tableId)`（绑定非空 `tableId` 时，缺失或失配 `tableId` 的新事件与队列遗留项均以 `STALE_EVENT_DISCARDED` 丢弃）；过期回调以 `STALE_EVENT_DISCARDED` 退出，写入与重复规则均为 `0`。
- **等待期间安全保护**：WAN6 未就绪时持久 IPv6 开关保持不变（`persistentIpv6Preserved: true`、`persistentWrites: 0`）；支持等待期间重拨、停用（`disable`）/ 用户关闭（`user_close`，清空排队任务且拒绝后续重排）、改 DNS、订阅改域名与移除来源（`source_remove`，先对来源标识脱敏再入队并持久化 `removedSources`）；失败按 `[60, 180, 300]` 秒限次退避（默认上限 3 次，`RETRY_EXHAUSTED` 后不再重试，成功后归零）。
- **节点仅 IPv4 与缓存/集合隔离**：开启 `nodeV4Only` 发布后仅丢弃节点/前置域名的过期 AAAA 缓存，保留业务 AAAA 缓存；多跳前置链路逐跳丢弃缓存 AAAA；纯 AAAA 节点显式返回 `NO_NODE_A`，禁止静默改投直连。DNS 动态学习集合（`white_list`/`black_list`/`*_list6`）与 `#101` 静态集合（`*_static*`）、分流派生集合（`fss_shunt_*`）及节点直连集合（`ignlist*`）保持严格隔离。
- **受控 TCP/DoT 上游主动关空闲连接（上游对照 `cfaf202`）**：`trackIdleConnection` 记录空闲关闭次数、重连次数、查询超时错误与未恢复超时计数（未恢复超时直接标为 `healthy: false`）、活动/峰值连接占用与泄漏计数（`leakedConnections === 0`），并在未接入真实网络/实机时如实标记 `evidence.realNetworkTransport: "untested"` 与 `evidence.routerHardware: "untested"`。
- **#109 并发冲突仲裁**：`evaluateWanFailoverConflict` 接入真实 `Fss4Health`（`arbitrateEvents`、`stepHealth`、`applyActionOutcome`）并经真实回调队列重放核对，实算 `oldCallbacksReplayed` 与 `restartLocked` 状态。

### 2.4 共享页面联动与回执（`buildPageObservation`）

严格面向 Issue #125 指定的四个页面输出脱敏视图模型（`pageId` 白名单严格限定 `#90`、`#91`、`#102`、`#103`）：
- `#90`（设备、入口与 WebRTC，`#devices`/`#rtc`，`fancyss/res/fss4-network.js` 已按需惰性接入只读 `Fss4DnsExec.buildPageObservation` 并在模块缺失时安全降级为 `unknown`）
- `#91`（路径诊断 `#diag` / 检测设置 `#checks`，共享契约就绪）
- `#102`（DNS 方案与上游配置 `#dns`/`#china`/`#smart`，`fancyss/res/fss4-dns-config.js` 已按需惰性接入只读 `Fss4DnsExec.buildPageObservation` 并在模块缺失时安全降级为 `unknown`）
- `#103`（DNS 测试 `#dig` / 历史与日志 `#logs`，共享契约就绪）

统一分列 `expected`、`running`（未核验 `loadedVerified` 时绝不凭 `rt.published` 伪造 `loaded` 或非空 `loadedRevision`）、`drift`、`sourceConflicts`（仅最小脱敏来源名与掩码域名）、`listeners`（UDP/TCP + 查询）、`readinessLayers`、`setIsolation`、`resourceDigest`、`lastFailure`、`nextRetryAt`、`idleConnection` 与 `evidenceLevel`，绝不泄露订阅 URL、非 HTTP URI 凭据、密码或 Token（同时保留非敏感索引键 `ss_subprof_ids`）。

## 3. 阶段 0 索引的 12 组回归用例覆盖

| 用例编号 | 核心验证点 | 两套 DNS 覆盖 | 验证入口 |
| --- | --- | --- | --- |
| `S107-07` | 仅 UDP 就绪且旧 DNS 未验证 → `protected`、`loadedRevision: null`、`releaseGuard: false` | ChinaDNS-NG + SmartDNS | `tests/fss4_dns_exec.js` + `tests/test_fss4_dns.py` + `tests/test_fss4_maintenance.py` |
| `S107-11` | 仅改 DNS 与追加 `ss_basic_node_ipv4_only` 升级为 `full_restart`、`REPLAN` 且 `reusePlan: false` | ChinaDNS-NG + SmartDNS | `tests/fss4_dns_exec.js` + `tests/test_fss4_dns.py` |
| `S107-14` | 已写未加载断电（`cut: saved`）→ `old_running`、`autoApply: false` | ChinaDNS-NG + SmartDNS | `tests/fss4_dns_exec.js` |
| `S107-15` | 重载中失联带保护（`cut: loading`）→ `protected`、`loadedRevision: null`、`autoRetry: false` | ChinaDNS-NG + SmartDNS | `tests/fss4_dns_exec.js` + `tests/test_fss4_dns.py` |
| `S108-02` | MAC 绑定跨 IP 续租在双栈入口与两套 DNS 一致命中（`ext: false`） | ChinaDNS-NG + SmartDNS | `tests/fss4_dns_exec.js`（实 `Fss4Routes`） |
| `S108-05` | 纯 AAAA 节点开启 `nodeV4Only` → `NO_NODE_A`、禁直连、业务 AAAA 不全局丢弃 | ChinaDNS-NG + SmartDNS | `tests/fss4_dns_exec.js` + `ss_fss4_dns.sh node-lookup` |
| `S108-06` | 多跳前置链路逐跳丢弃过期 AAAA 缓存并改查 A | ChinaDNS-NG + SmartDNS | `tests/fss4_dns_exec.js` + `ss_fss4_dns.sh node-lookup` |
| `S108-08` | WAN6 延后且过期回调（`wanEpoch: 4` vs `5`）→ 丢弃、`config6: node`、`runtime6: pending`、`change4: false` | ChinaDNS-NG + SmartDNS | `tests/fss4_dns_exec.js` + `ss_fss4_dns.sh event` |
| `S108-09` | 同域重叠 4 组向量（`AB`/`BA` × `override`/`fallback`/`reject`）在两套 DNS 判定一致 | ChinaDNS-NG + SmartDNS | `tests/fss4_dns_exec.js`（实 `Fss4Routes`） |
| `S108-20` | 同数量不同摘要触发失效；冷启与局部重载产物 `0` 语义差异 | ChinaDNS-NG + SmartDNS | `tests/fss4_dns_exec.js` + `ss_fss4_dns.sh compile` |
| `S109-05` | 重拨与故障切换同轮排队先刷新 WAN 代次（`first: wan`、`window: 0`、`switches: 0`） | ChinaDNS-NG + SmartDNS | `tests/fss4_dns_exec.js` |
| `S109-08` | 去重成功计数连击（`[1,1,2,3]` 于 `s3` 重置）与重启 3 次上限（`fourthBeforeReset: false`） | ChinaDNS-NG + SmartDNS | `tests/fss4_dns_exec.js` |

## 4. 分层验证矩阵

| 验证层级 | 状态 | 说明与证据 |
| --- | --- | --- |
| 源码自动化测试（Linux Podman `localhost/fss4-test:ubuntu24`） | **已通过** | `sh -n build.sh` / `bash -n build.sh` / `sh -n fancyss/scripts/ss_fss4_dns.sh` / `node --check fancyss/res/fss4-dns-exec.js` / `node --check fancyss/res/fss4-network.js` / `node --check fancyss/res/fss4-dns-config.js`；`tests/fss4_dns_exec.js`（默认 sh / BusyBox / BusyBox applets 全壳层一致性 + SHA-256 `candidateDigest` 一致）；`tests/test_fss4_dns.py`（默认 / BusyBox / BusyBox applets）；`tests/test_node_ipv4_only.py`；`tests/test_wan_ipv6_recovery.py`；`tests/test_dns_dual_proto_hosts.py`；`tests/fss4_network.js`；`tests/fss4_page_network.js`；`tests/fss4_dns_config.js`；`tests/fss4_page_dns_config.js`；`tests/fss4_wblist.js`；`tests/fss4_nav.js`；`tests/test_fss4_roles.py`；`tests/test_fss4_acceptance_baseline.py`；`tests/test_security_fixes.py` |
| 四包打包与 CI 矩阵检查 | **已通过** | `build.sh` 白名单（含 `fss4-dns-exec.js`，排除 `ss_fss4_dns.sh`）、`.github/workflows/build-release.yml` 四包校验与 `phase3-batch1` 分片（15 分片 / 17 ≤ 20 PR 作业），经 `tests/test_fss4_maintenance.py`（`test_01`、`test_08` 实包 tar）验证 |
| 受控真实 TCP/DoT 网络上游空闲断连压测 | **未测** | 本轮仅通过受控事件夹具验证状态机与连接计数；真实远程/回环 TCP/DoT 进程长稳待后续实机或网络测试环境补齐 |
| 防火墙与路由器实机验收（HND / HND v8 Full/Lite） | **未测** | 未在真实路由器硬件上安装运行，防火墙就绪与整机就绪均如实标为未测 |

### M2 · WAN6 延迟恢复的证据

回调和队列按配置版本、WAN 代次、路由表标识核对，只有双方均未绑定表时才允许旧格式无表记录。相同任务号在新代次可以执行，同代重放仍去重。等待项只有收到布尔值为真的 WAN6 就绪回读才能完成，回调名称、IPv4 重拨与残缺队列均不能证明 IPv6 可用。已移除来源的迟到域名更新丢弃，静态规则及学习集合保持独立。执行器仍限模拟存储，真实监听和上游需另验。

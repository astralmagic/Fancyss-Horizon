# 防火墙切换基线、保护覆盖与故障注入审计报告（#67-A）

> **基线提交**：`astralmagic/fancyss_hnd_LTS` `lts` @ `631dd94`（已合入 `#65`、`#66`、`#40`、`#24`、`#68-A/B/C`）  
> **关联 Issue**：`#67`（`67-A`）  
> **范围边界**：本 PR 仅固化基线清单、规则/流量等价模拟器、故障注入测试与真机探测脚本，**不改变任何默认运行路径**。

---

## 一、五条防火墙/重载切换入口盘点

| 切换入口 | 代码位置 | 持锁方式 | 当前 Guard 覆盖 | 当前清装方式 | 已知基线缺口（**非预期，待 `67-B` 修复**） |
|---|---|---|---|---|---|
| **1. 冷启动**（`apply_ss`，`status!=1` 且无 `.status_pending`） | `fancyss/ss/ssconfig.sh:11108-11346` | `koolss.lock`（外层 `ss_config.sh` 持 `fancyss.lock`） | 无（冷启尚无运行态） | `creat_ipset` → `add_white_black` → 启代理/DNS → `load_iptables`（失败则 `flush_iptables` + `flush_ipset`） | 模式 7 冷启时 `creat_ipset` 早于 `add_white_black`，首次先装载静态文本 `chnroute*.txt`，待重启后才加载 DAT 导出 |
| **2. Fail-Closed 完整重启**（`apply_ss`，`status==1` 或 `.status_pending`） | `fancyss/ss/ssconfig.sh:11151-11310` | `koolss.lock` | ✅ `install_fail_closed_guard` → 切换 → `verify_proxy_ingress_rules` → `remove_fail_closed_guard` | `reconcile_fail_closed_ipsets` → `flush_iptables`（`iptables-restore -n`）→ `load_iptables`（逐条 `iptables`/`ip6tables`） | 装载阶段仍为逐条调用；`verify_proxy_ingress_rules` 仅核对 TCP 主入口与部分阻断链，未全覆盖 UDP TPROXY / DNS 劫持 / WebRTC |
| **3. NAT 事件重载**（`apply_ss_by_nat`） | `fancyss/ss/ssconfig.sh:11548-11606` | `koolss.lock`（`start_nat` 先查 `fss_socks5_open_bin` 再加锁） | ⚠️ **仅 `waiting` 分支有 Guard**（`reload_waiting_ipv6_firewall`） | 非 `waiting` 分支（L11597-11603）直接无保护 `flush_iptables` → `load_iptables` | **P1 缺口**：无 `FSS_FC_GUARD`/`FSS_FC_GUARD6`、无 `FSS_FAIL_CLOSED_RESTART=1`、无 `verify_proxy_ingress_rules` |
| **4. ACL/规则局部重载**（`reload_iptables_only`） | `fancyss/ss/ssconfig.sh:11625-11696` | `koolss.lock`（`ss_config.sh` 失败回退 `start_fancyss`） | ⚠️ **仅 `waiting` 分支有 Guard** | 非 `waiting` 分支（L11686-11690）直接无保护 `flush_iptables` → `load_iptables` | **P1 缺口**：无 `FSS_FC_GUARD`/`FSS_FC_GUARD6`、无 `FSS_FAIL_CLOSED_RESTART=1`（`_start_iptables` 失败会触发 `load_iptables` 清理全套 `ipset`！）、无 `verify_proxy_ingress_rules` |
| **5. DNS 局部重载**（`reload_dns_only` / `reload_dns_process`） | `fancyss/ss/ssconfig.sh:12113-12267` | `koolss.lock` | 不动防火墙 | `fss_dns_reload_snapshot` → 停/启 DNS → 失败 `fss_dns_reload_restore` | 保留防火墙与 `FSS_SHUNT_DNS_READY_FILE` 状态；需在 `67-C` 中避免指纹误命中绕过校验 |

> [!IMPORTANT]
> 另有 2 处基线技术债同步记录：
> - `flush_ip6tables()`（L9586-9655）仍使用 `run_bg` 逐条清理，未与 `flush_iptables()`（L9513-9563）一样采用 `ip6tables-restore -n`。
> - `flush_ipset()` 的 legacy 回退分支（L8428-8450）在 `ipset -R` 失败时漏删 `white_static*` / `black_static*`；IPv4 `table 310` 仅在 `flush_ipset` 中清理，而 IPv6 `table 310` 在 `flush_iptables` 中清理。

---

## 二、插件自有对象与第三方/固件规则边界清单

### 1. 插件自有链
| 地址族 | 表 | 业务链 | 临时保护链（**严禁被候选规则声明/清理**） |
|---|---|---|---|
| **IPv4** | `nat` | `SHADOWSOCKS`、`SHADOWSOCKS_EXT`、`SHADOWSOCKS_GLO`、`SHADOWSOCKS_GFW`、`SHADOWSOCKS_CHN`、`SHADOWSOCKS_GAM`、`SHADOWSOCKS_HOM`、`SHADOWSOCKS_SHU`、`SHADOWSOCKS_DNS_<vlan>` | — |
| **IPv4** | `mangle` | `SHADOWSOCKS`、`SHADOWSOCKS_GFW`、`SHADOWSOCKS_CHN`、`SHADOWSOCKS_GAM`、`SHADOWSOCKS_GLO`、`SHADOWSOCKS_SHU`、`SHADOWSOCKS_HOM`、`SHADOWSOCKS_WEBRTC`、`FSS_ANYTLS_MB4` | — |
| **IPv4** | `filter` | `SHADOWSOCKS`、`SHADOWSOCKS_GFW`、`SHADOWSOCKS_CHN`、`SHADOWSOCKS_GAM`、`SHADOWSOCKS_GLO`、`SHADOWSOCKS_SHU`、`SHADOWSOCKS_HOM`、`SHADOWSOCKS_WEBRTC` | `FSS_FC_GUARD`、`FSS_FC_GUARD_TMP`、`FSS_FC_GUARD_OUT`、`FSS_FC_GUARD_OUT_TMP` |
| **IPv6** | `nat` | `SHADOWSOCKS6`、`SHADOWSOCKS6_GLO`、`SHADOWSOCKS6_GFW`、`SHADOWSOCKS6_CHN`、`SHADOWSOCKS6_GAM`、`SHADOWSOCKS6_HOM`、`SHADOWSOCKS6_SHU`、`SHADOWSOCKS6_DNS_<vlan>` | — |
| **IPv6** | `mangle` | `SHADOWSOCKS6`、`SHADOWSOCKS6_GFW`、`SHADOWSOCKS6_CHN`、`SHADOWSOCKS6_GAM`、`SHADOWSOCKS6_GLO`、`SHADOWSOCKS6_SHU`、`SHADOWSOCKS6_HOM`、`SHADOWSOCKS6_WEBRTC`、`FSS_ANYTLS_MB6` | — |
| **IPv6** | `filter` | `SHADOWSOCKS6`、`SHADOWSOCKS6_GFW`、`SHADOWSOCKS6_CHN`、`SHADOWSOCKS6_GAM`、`SHADOWSOCKS6_GLO`、`SHADOWSOCKS6_SHU`、`SHADOWSOCKS6_HOM`、`SHADOWSOCKS6_WEBRTC`、`SHADOWSOCKS6_BLOCK`、`SHADOWSOCKS6_BLOCK_ACT`、`SHADOWSOCKS6_BLOCK_GFW`、`SHADOWSOCKS6_BLOCK_CHN`、`SHADOWSOCKS6_BLOCK_GAM`、`SHADOWSOCKS6_BLOCK_GLO`、`SHADOWSOCKS6_BLOCK_HOM`、`SHADOWSOCKS6_BLOCK_SHU` | `FSS_FC_GUARD6`、`FSS_FC_GUARD6_TMP`、`FSS_FC_GUARD6_OUT`、`FSS_FC_GUARD6_OUT_TMP` |

### 2. 内建链挂点顺序与第三方/固件保留项
- **IPv4 `nat/PREROUTING`**：`-I PREROUTING <KP_NU+1> -p tcp -j SHADOWSOCKS`（若存在第三方 `KOOLPROXY` 链则紧随其后）；开启 DNS 劫持时再插入 `-I PREROUTING <INSET_NU+1+k> -i br<v> -p udp --dport 53 -j SHADOWSOCKS_DNS_<v>`。必须保留固件 `VSERVER`、`PUPNP` 及第三方 `KOOLPROXY` 位置。
- **IPv4 `nat/OUTPUT`**：非回家模式追加 `router -> REDIRECT 3333`；`ip_prefix_hex` 标记流向 `SHADOWSOCKS_EXT`。
- **IPv4 `mangle/PREROUTING` / `OUTPUT` / 第三方链**：`WebRTC proxy` 置顶 `-I PREROUTING 1 -i br+ -p udp -j SHADOWSOCKS_WEBRTC`；`-A PREROUTING -p udp -j SHADOWSOCKS`（UDP/53 在 `SHADOWSOCKS` 内于 DNAT 全链路成功后先于 TPROXY 返回）；`OUTPUT` 对 `router` UDP/53 打标 `0x7/0xffffffff`；固件 `QOSO0` 保持 `ip_prefix_hex` 放行；第三方 `MERLINKBOX_PROXY` 仅挂接/清理 `FSS_ANYTLS_MB4`。
- **IPv4 `filter/FORWARD` / `OUTPUT`**：临时保护 `FSS_FC_GUARD` / `FSS_FC_GUARD_OUT` 始终置顶位置 1；业务层挂 `UDP 443 -> SHADOWSOCKS` 与 `WebRTC reject -> SHADOWSOCKS_WEBRTC`。
- **IPv6 `nat`/`mangle`/`filter`**：对称挂接 `SHADOWSOCKS6`、`SHADOWSOCKS6_DNS_<v>`、`SHADOWSOCKS6_WEBRTC`、`SHADOWSOCKS6_BLOCK`（reject/waiting 模式）及 `MERLINKBOX_PROXY_V6 -> FSS_ANYTLS_MB6`；TCP/UDP TPROXY 端口由 `get_tproxy_port6()` 决定（`3334` 独立出口或 `3333` 跟随主节点）。

### 3. 标记、策略路由与 ipset 清单
- **Fwmark**：`0x07` / `0x7/0xffffffff`（双栈 UDP TPROXY 与路由 DNS 重路由）、`ip_prefix_hex`（LAN `/24` 十六进制掩码）、`ipaddr_hex`（单 IP/CIDR `SHADOWSOCKS_EXT` 掩码）。
- **策略路由**：IPv4 `ip rule add fwmark 0x07 table 310` + `local 0.0.0.0/0 dev lo table 310`；IPv6 `ip -6 rule add fwmark 0x07 table 310` + `local ::/0 dev lo table 310`。
- **ipset**：静态（`ignlist*`、`white_static*`、`black_static*`、`chnroute*`）、动态无超时（`white_list*`、`black_list*`）、动态 `timeout 86400`（`chnlist*`、`gfwlist*`、`router*`，其中 `router` 静态 DNS 上游使用 `timeout 0`）、模式 7 逐规则 IPv6（`fss_shunt_rule6`、`fss_shunt_dns_net6`）及原子交换临时集（`*_tmp`、`*_fc_tmp`、`*_bak<N>`）。

---

## 三、可复跑自动化基线与故障注入命令

```bash
# 1. 运行 67-A 防火墙全矩阵基线、流量等价模拟与多点故障注入测试
PYTHONPATH=tests python3 -m unittest tests/test_firewall_baseline_and_fault_inject.py -v

# 2. 联动运行现有护城河回归套
PYTHONPATH=tests python3 -m unittest \
  tests/test_fail_closed_failover.py \
  tests/test_partial_reload.py \
  tests/test_acl_three_match_modes.py \
  tests/test_dualstack_game_dns_hijack.py \
  tests/test_ipv6_outbound.py \
  tests/test_webrtc_block.py \
  tests/test_node_ipv4_only.py
```

### 真机探测与耗时采样脚本（HND / HND v8）
仓库新增只读优先探测脚本 `scripts/probe_67a_firewall_baseline.sh`：
- **只读能力探测**（默认，不改防火墙状态）：
  ```sh
  sh /koolshare/scripts/probe_67a_firewall_baseline.sh
  ```
  采集机型、固件版本、内核版本、`iptables`/`ip6tables`/`iptables-restore`/`ip6tables-restore` 版本与 `-n`/`--wait` 支持度、关键 `xt_*` 模块、锁文件工具与当前节点/规则规模。
- **显式耗时采样**（需显式传 `--run-bench [N]`，仅在维护窗口执行）：
  分别对稳态重启、NAT 重载、ACL 局部重载与 DNS 局部重载采样 N 轮并输出中位数、P95 与失败计数。

> [!NOTE]
> **实机硬件数据状态**：本 PR 已完成隔离仿真环境下的全矩阵基线、数据包路由裁决与故障注入验证；HND（`armv7hf`）与 HND v8（`aarch64`）真实路由器中位数/P95 原始耗时与持续零直连泄漏证据将在硬件验收阶段补充归档。在此之前，`67-B` 与 `67-C` 的优化路径均保持默认关闭。

---

## 四、致谢（借鉴上游 fancyss 的改进）

感谢 `hq450` 维护 `fancyss`。本基线审计与后续 `67-B`/`67-C` 优化方向参考了原仓库的架构与性能实践，并在 `fancyss_hnd_LTS` 上结合本仓 Fail-Closed、ACL 三模式、WebRTC 与 IPv6 策略模型独立适配：

- 项目地址：https://github.com/hq450/fancyss
- 参考版本与条目：
  - `3.6.9`：`iptables-restore -n` / `ip6tables-restore -n` 批量原子提交与 `dnsmasq`/`chnroute`/`xray.json` 多级指纹复用提速
  - `3.6.10`：基础规则指纹印记复用优化

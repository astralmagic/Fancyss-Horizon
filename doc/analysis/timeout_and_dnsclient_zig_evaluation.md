# `timeout-zig` 与 `dnsclient-zig` 采用评估与决策报告（#68-C）

> **评估基线**：`fancyss_hnd_LTS` `lts`（`925fd5c`） vs 上游 `hq450/fancyss` @ `a0663a6376de056dcc9dbf86ba0e07d781a19c97`（`3.6.7`）  
> **关联 Issue**：`#68`（`68-C`）  
> **结论摘要**：**两者本轮均暂缓替换/内置默认二进制（Defer，不阻塞本轮统一发版）**。其中 `timeout-zig` 列为**条件采用候选**（待独立 PR 补齐子模块、CI 白名单与真机验证后可选引入），`dnsclient-zig` 因存在协议安全/健壮性回归（缺失响应来源地址、QNAME 与 TC 截断校验等）且体积净增，继续沿用现有 `dnsclient`。

---

## 一、体积与 JFFS 空间增量对比

按当前仓库与上游 `a0663a6` 产物字节数核算（替换原 `dnsclient` + 新增 `timeout-zig`）：

| 架构 | 现有 `dnsclient` | 上游 `dnsclient-zig` | `dnsclient` 净增 | 上游 `timeout-zig` | 合计净增 |
|---|---:|---:|---:|---:|---:|
| **HND (`armv7hf`)** | 9,944 B（32 位 ARM 动态链接） | 14,956 B（静态） | +5,012 B | 10,904 B | **+15,916 B (~15.5 KB)** |
| **HND v8 (`aarch64`)** | 9,944 B（与 `bin-hnd` 相同的 32 位 ARM 动态链接二进制） | 14,512 B（原生 `aarch64` 静态） | +4,568 B | 9,664 B | **+14,232 B (~13.9 KB)** |

- **对 `#65-D` 空间预检的影响**：合计净增约 14–16 KB（UPX 压缩后在 JFFS2 进一步压缩空间影响更小），不会单独触及 `/jffs` 临界线；但若后续正式引入，仍需纳入 `65-D` 包体与升级峰值实测矩阵。

---

## 二、`timeout-zig`（`v0.1.0`）单项评估

### 1. 来源与实现概览
- **来源**：`hq450/fancyss/tool/timeout-zig`（`VERSION=0.1.0`，`src/main.zig` 共 459 行，无 libc 依赖）。
- **对照组**：本仓 `fancyss/scripts/ss_base.sh` 中的 `__timeout_init` / `__timeout_run`（优先探测 GNU `timeout`，检测并规避 BusyBox `timeout` 超时返回 0 的固件差异，最终回退到纯 Shell 后台定时器 + `/tmp/.timeout_${$}_${_cmd_pid}` 标记文件）。

### 2. 行为与兼容性核对
| 验证维度 | 现有 `ss_base.sh` 封装 | 上游 `timeout-zig v0.1.0` | 评估结论 |
|---|---|---|---|
| 正常退出码透传 | 支持 | `WIFEXITED` 透传退出码；信号终止返回 `128 + sig` | 一致 |
| 超时退出码 `124` | 规避 BusyBox 0 返回值，手动返回 `124` | 默认返回 `124`（`EXIT_TIMEOUT`）；`-k` 触发 `SIGKILL` 返回 `137`（`128+9`）；支持 `--preserve-status` | 更规范、覆盖 `-k` 语义 |
| 参数格式兼容 | 内部封装统一调用 | 同时支持 GNU 位置参数 `DURATION CMD` 与 BusyBox `-t DUR CMD`，支持小数与 `s/m/h/d` 后缀 | 兼容良好 |
| 信号转发 | Shell 回退无法可靠转发多信号 | 自管道 `pipe2(NONBLOCK\|CLOEXEC)` + `poll` 转发 `TERM`/`INT`/`HUP`/`ALRM` | 明显更优 |
| 命令不存在/不可执行 | 依赖子 Shell 返回码 | 显式返回 `127`（`ENOENT`）与 `126`（`EACCES`/`ENOEXEC`/`EISDIR`） | 符合 POSIX/GNU 规范 |
| 子进程与进程组回收 | Shell 回退仅 `kill $_cmd_pid`，孙进程可能残留且需 `/tmp/.timeout_*` 临时文件 | 非 `--foreground` 下调用 `setpgid(0,0)` 并 `kill(-pid, sig)`，整组回收且零 `/tmp` 文件 | **核心收益点** |

### 3. 源码安全与 Linux 4.1 ABI 审查
- **系统调用审计**：直接调用 `pipe2`、`fork`、`setpgid`、`poll`、`waitpid`、`clock_gettime(MONOTONIC)`、`execve`、`kill`、`read`、`write`、`sigaction`，均为 Linux 2.6.27+ 基础系统调用，无 libc、无 `statx`/`copy_file_range`/`openat2`/`close_range` 等 post-4.1 syscall，**Linux 4.1 ABI 完全兼容**。
- **代码细节观察（非阻塞，引入前建议微调）**：
  1. `execvpDirect`（L207）遇到 `PATH` 中的空条目（如 `::` 或尾随 `:`）按 POSIX 语义视作 `.`，在 root 路由器环境中建议跳过空 `PATH` 段而非搜索当前目录。
  2. `forwarded_sig`（L21）使用单槽 `cmpxchgStrong(0, ...)`，短时连续收到两个不同信号时仅转发首个；正常停服场景可接受。
  3. 上游仅提供了 `parseDurationMs` 与 `parseSignal` 单元测试，引入本仓前应补充 `fork/exec` 超时 `124`、`-k` 强杀 `137`、进程组回收与 `127` 不存在命令的集成测试。

### 4. 构建集成缺口与回退方案
- 当前 `.github/workflows/build-zig-tools.yml` 的目标白名单（`VALIDATED_TARGETS`）与 `binaries/Makefile`、`build.sh` `sync_binary()` 均未包含 `timeout-zig`。
- **回退方案**：即使未来引入 `/koolshare/bin/timeout-zig`，`ss_base.sh` 中的 `__timeout_init`/`__timeout_run` 仍必须保留原系统 `timeout` 与 Shell 定时器回退路径，删除二进制即可无缝回退。

### 5. `timeout-zig` 最终决策
> **结论：本轮暂缓默认内置（Defer），列为条件采用候选（Conditional Adopt）。**  
> **理由**：收益真实（消除 `/tmp/.timeout_*` 临时文件与孙进程残留风险、统一不同 Merlin 固件的 `timeout` 行为），安全与 Linux 4.1 ABI 风险低，体积成本可控（+9.7~10.9 KB）；但现有 `__timeout_run` 在当前 LTS 分支运行稳定，且尚未完成独立子模块建仓、CI 白名单接入、双架构 `qemu-user`/`seccomp` 实测与真机验收，因此不纳入本轮发版阻塞项，待后续独立 PR 补齐上述证据后启用。

---

## 三、`dnsclient-zig`（`v0.1.0`）单项评估

### 1. 来源与实现概览
- **来源**：`hq450/fancyss/tool/dnsclient-zig`（`VERSION=0.1.0`，`src/main.zig` 共 822 行，无 libc 依赖，原生编译为各架构静态二进制）。
- **对照组**：本仓现有 `fancyss/bin-hnd/dnsclient` 与 `fancyss/bin-hnd_v8/dnsclient`（两者为同一份 9,944 B 的 32 位 ARM EABI5 glibc 动态链接二进制，依赖 `/lib/ld-linux.so.3`）。

### 2. 现有调用点核对
梳理本仓全部 `dnsclient` 调用点：

| 调用位置 | 实际调用命令 | 与上游 `dnsclient-zig` 行为对比 |
|---|---|---|
| `fancyss/ss/ssconfig.sh:548` | `dnsclient -4 -q -p 53 -t 1 -i 1 @${dns_ip} ${host} \| head -n1` | 兼容（均输出裸 IP） |
| `fancyss/ss/ssconfig.sh:2193`（含 `68-B`） | `dnsclient -46` / `-4 -p 53 -t 1 -i 1 @127.0.0.1 ${host} \| head -n1` | 兼容（均支持 `-4`/`-46` 优先顺序与空答案退出码 `1`） |
| `fancyss/ss/ssconfig.sh:5377`（含 `68-B`） | `dnsclient -46` / `-4 -p 53 -t 1 -i 1 @127.0.0.1 ${host} \| head -n1` | 兼容 |
| `fancyss/scripts/ss_shunt_hot_reload.sh:162`（`68-B`） | `dnsclient -4 -p 53 -t 1 -i 1 @127.0.0.1 "${addr}"` | 兼容（热重载额外叠加 `nslookup` 补全多 A 记录） |
| `fancyss/ss/ssconfig.sh:10839-10841` | `dnsclient -46 -t 5 -i 2 @127.0.0.1 <domain>` | 兼容 |
| `fancyss/scripts/ss_dns_test.sh:83` | `dnsclient -46 -p 53 -t 3 -i 1 @127.0.0.1 "${line}" \| head -n1` | 兼容 |
| `fancyss/scripts/ss_node_subscribe.sh:8360` | `dnsclient -p 53 -t 2 -i 1 @223.5.5.5 ${DOMAIN} \| grep -E "^IP" \| awk '{print $2}'`（用于写入代理 `router` ipset） | **历史遗留不匹配**（实测反汇编确认，现有 `9,944 B` `bin-hnd/dnsclient` 同样将 `-q`/`--ip-only` 视为空操作且仅输出单条裸 IP，此管道在替换前即已为空，并非 `dnsclient-zig` 新引入回归；若后续修复该管道，需改用多记录输出） |

### 3. 源码安全与协议边界审查（构成当前暂缓替换的核心依据）
- **系统调用审计**：仅使用 `socket`、`sendto`、`poll`、`recvfrom`、`clock_gettime`、`getpid`、`write`、`close`，**Linux 4.1 ABI 兼容**。
- **相对现有 `dnsclient` 的协议校验回归与加固缺口（替换前必须修复）**：
  1. **缺失 TC 截断位与响应 Question(QNAME) 校验（功能/安全回归）**（L428–453）：实测反汇编确认，现有 `bin-hnd/dnsclient` 会校验 `TC` 截断标志（`"response was truncated"`）及响应域名与请求一致（`"the response domain does not match the request"`）；而 `dnsclient-zig` 仅校验 `txid`、`QR` 和 `rcode`，未验证响应中的 `QNAME`/`QTYPE`，也不处理 `TC=1` 截断。
  2. **未校验响应来源地址**（L582）：使用未 `connect()` 的 UDP Socket 且 `recvfrom(fd, &rbuf, rbuf.len, 0, null, null)` 忽略对端源 IP 与端口，未过滤非目标 `@server:port` 伪造回包。
  3. **超时解析整数溢出**（L125、L130）：`parseTimeoutMs` 中 `sec * 1000` 未使用溢出检查乘法，超大数值输入会在 Debug/ReleaseSafe 下触发溢出。
  4. **事务 ID 随机性偏弱**（L94–108）：`genTxId` 基于单调时钟 + PID + 栈地址做 SplitMix64 混淆，未调用 `getrandom`（对 `@127.0.0.1` 影响较小，对公网 `@223.5.5.5` 抗猜测能力弱于内核随机源）。

### 4. 回退方案与 `dnsclient-zig` 最终决策
- **回退方案**：不替换现有 `fancyss/bin-*/dnsclient`，零变更、零回退成本。
- **最终决策**：
> **结论：暂缓替换默认 `dnsclient`（Defer）。**  
> **理由**：虽然 `dnsclient-zig` 带来源码可控性与 `hnd_v8` 原生 64 位静态链接（免依赖 32 位 ARM glibc）的潜在优势，但现有 `9,944 B` `dnsclient` 体积更小（省 4.5–5.0 KB）、已支持 `-4`/`-6`/`-46`/`-64` 与 `68-B` 所需的纯 IPv4 查询，且已具备 `TC` 截断和响应 `QNAME` 校验。上游 `dnsclient-zig` 在上述 4 项协议/安全校验上存在明显缺口，当前直接替换净收益为负。若未来因去 32 位兼容库或源码可控性需要迁移，须先完成：(1) 为 `dnsclient-zig` 补齐 `connect()` 对端绑定、`QNAME`/`TC` 核验、溢出安全超时解析与 `getrandom` TxID；(2) 视需要同步清理 `ss_node_subscribe.sh:8360` 历史 `grep -E "^IP"` 管道；(3) 补齐 `build-zig-tools.yml` 五架构构建、`seccomp` 校验及真机验证。

---

## 四、致谢（借鉴上游 fancyss 的改进）

感谢 `hq450` 维护 `fancyss`。本评估报告对照分析了原仓库的轻量静态 Zig 工具源码与构建产物：

- 项目地址：https://github.com/hq450/fancyss
- 参考版本与条目：
  - `3.6.7`：纯 Zig 轻量静态工具 `timeout-zig` 与 `dnsclient-zig` 重写

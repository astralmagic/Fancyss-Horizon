# TUIC Client v2.x 兼容性评估与版本固定决策（Issue #12）

> - **评估日期**：2026-12-20
> - **当前固定版本**：`tuic-client v1.8.11`（`arm64`: 1,693,136 B / 1.61 MiB；`armv7`: 1,063,684 B / 1.01 MiB，均已 UPX 压缩并带 `md5sum.txt`）
> - **上游评估基线**：`Itsusinn/tuic` `v2.0.0` – `v2.5.0`（2026-12-19）；`hq450/fancyss` `v2.2.0-minimal`

---

## 一、核心结论（决策）

**LTS 稳定分支继续固定并离线校验复用 `tuic-client v1.8.11`，不在 Issue #12 范围内直接切换至 TUIC v2.x。**

原因归纳为三项硬性工程约束：

1. **配置硬不兼容（`deny_unknown_fields` 直接拒启）**
   - 核对 `Itsusinn/tuic v2.5.0` `crates/tuic-client/src/config.rs`（L55、L455、L825）：现代 `ConfigFile` 与旧版 `Relay` 反序列化结构体均显式标注 `#[serde(deny_unknown_fields, default)]`，并且 `migrate_relay()` 先用 `Relay` 校验全部旧字段。
   - `v2.x` 已将 `v1.8.11` 的 `relay.startup_mode` 移除并替换为顶层布尔字段 `lazy: bool`（默认 `true`）。
   - 而本仓 `fancyss/ss/ssconfig.sh`（L7220）当前在 `start_tuic()` 中显式向 `/koolshare/ss/tuic.json` 注入 `relay.startup_mode: "eager"`：
     ```sh
     echo "{\"local\": {\"server\": \"127.0.0.1:23456\"},\"log_level\": \"warn\"}" | run jq --argjson args "$RELAY" '. + {relay: ($args + {startup_mode: "eager"})}' >/koolshare/ss/tuic.json
     ```
   - 直接替换 `tuic-client` 为 `v2.x` 二进制会导致所有现有 TUIC 节点在启动阶段立刻因 `unknown field 'startup_mode'` 崩溃退出。

2. **官方包体大幅膨胀与源码裁剪维护成本**
   - 官方 `Itsusinn/tuic v2.5.0` musl 产物同时内置 `quinn + rustls + aws-lc-rs` 与 `quiche + BoringSSL` 双后端且含 `.eh_frame` 展开表：
     - `tuic-client-aarch64-linux-musl`：**8,797,720 B（8.39 MiB）**，UPX 后约 **2.54+ MiB**（较 `v1.8.11` 的 1.61 MiB 净增约 +0.93 MiB `/jffs`）；
     - `tuic-client-armv7-linux-musl`：**7,917,812 B（7.55 MiB）**，UPX 后约 **2.15+ MiB**（较 `v1.8.11` 的 1.01 MiB 净增约 +1.14 MiB `/jffs`）。
   - 上游 `hq450/fancyss` 为控制体积编写了约 20 KB 的深度源码替换脚本 `make_latest_minimal.sh`（`v2.2.0-minimal` 降至 `arm64` 1.16 MiB / `armv7` 1.07 MiB），但需直接覆写 `main.rs`、`config.rs`、`plugin.rs`、`connection/mod.rs`，每逢上游重构（如 `v2.2.0` → `v2.4.0` → `v2.5.0` 的 Wind 0.4/0.5 与 `crates/` 目录重构）都需重写侵入式补丁。

3. **符合 Issue #12 既定边界与 LTS 稳定性原则**
   - Issue #12 原文明确约束：「不升级 TUIC v2 协议适配，若需要应另开独立功能 issue」。
   - `v1.8.11` 已包含 TUIC v5 协议与 UDP session 修复，并已在 HND / HND v8 上稳定运行且可离线确定性打包；本 PR 修复 `binaries/tuic-client/get_latest.sh`，解决上游移除 `v1.8.11` Release（404）后在线刷新脚本报错退出的问题。

---

## 二、方案对比矩阵

| 维度 | 固定 `v1.8.11`（本决策） | 官方 `v2.5.0` | 自编 `v2.x-minimal`（参考上游） |
| :--- | :--- | :--- | :--- |
| `arm64` UPX 体积 | **1.61 MiB** | ~2.6+ MiB（原始 8.39 MiB） | ~1.16 MiB（`v2.2.0-minimal`） |
| `armv7` UPX 体积 | **1.01 MiB** | ~2.2+ MiB（原始 7.55 MiB） | ~1.07 MiB（`v2.2.0-minimal`） |
| 现有 `tuic.json`（含 `startup_mode`） | ✅ 原生兼容 | ❌ `deny_unknown_fields` 报错 | ❌ 需同步迁移 `ssconfig.sh` & `webtest` |
| 上游 `v1.8.11` 404 时更新脚本表现 | ✅ 自动校验并复用本地固定版本 | 依赖在线拉取 | 需维护 Rust + Zig + 源码替换脚本 |
| 维护风险 | 极低（离线确定性校验） | 高（`/jffs` 空间压力 + 配置破坏） | 中高（跟随上游重构维护补丁） |

---

## 三、未来若单开 TUIC v2 适配 Issue 的前置清单

若后续需要支持 ECH / 后量子 TLS / Bbr3Lfn 等 TUIC v2 特性，应单开独立功能 Issue 并同步完成：

1. 将 `fancyss/ss/ssconfig.sh` 的 `start_tuic()` 与 `webtest` 生成逻辑中的 `relay.startup_mode: "eager"` 迁移为 `v2` 字段（`lazy: false` 或按需 `lazy: true`），并对用户已有 `ss_basic_tuic_json` 中的旧字段做白名单/迁移过滤；
2. 决定采用 `make_latest_lite.sh`（低侵入裁剪，仅关闭 Quiche + 开启 `panic = "abort"`）或 `make_latest_minimal.sh`，并在 CI 中固定 Rust/Zig 工具链与 Linux 4.1 `seccomp` 校验；
3. 在 HND 与 HND v8 真机实测 TUIC TCP/UDP、0-RTT、断线重连、`ss_proc_status.sh` 版本解析与 `webtest` 测速。

---

## 四、致谢（借鉴上游 fancyss 的改进）

感谢 `hq450` 维护 `fancyss`。本次对 TUIC v2.x 体积拆分与精简构建方案（`v2.2.0-minimal` / `v2.2.0-lite`）的评估参考了原仓库文档与工程实践：
- 项目地址：https://github.com/hq450/fancyss
- 参考版本：`fancyss 3.6.0` / `3.6.2`

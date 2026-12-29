**请使用附件 `upgrade-hnd-full-v2.sh` 和 `SHA256SUMS-v2`。** 原版入口在部分 ASUS 固件上会调用 `/usr/sbin/sh` 指向的内存工具。v2 显式调用 `/bin/sh`，也检查子进程使用的路径。dev.38 安装包没有更换。请勿使用旧脚本或源码快照里的旧入口。

**仅供备用机测试，限已安装 3.6.13 HND Full 的路由器。** 此 Beta 通过 SSH 手动升级。LTS 更新源继续提供 3.6.13。HND v8、Lite、其他版本和新装均不适用。

安装包来自 [独立 Beta 分支的 Linux 构建](https://github.com/astralmagic/Fancyss-Horizon/actions/runs/52506526417)，源码 [e65d016](https://github.com/astralmagic/Fancyss-Horizon/commit/e65d016c92bbfafd6f077d9417b8781e6770381c)。包内版本为 `4.0.0-dev.38`，附件保留原始字节。此次更新兼容没有 `id` 和 `command` 的精简固件，保留管理员及文件所有者校验，覆盖状态采集、DNS 诊断和安装回执读取。请使用本页的包和脚本，勿沿用 dev.37。脚本在 Linux 上使用模拟设备测试，实机升级及恢复仍待验证。

**开始前** 请备份插件配置和节点，确认可以从局域网直接管理设备，并在电脑上保留 [3.6.13 HND Full 原包](https://github.com/astralmagic/Fancyss-Horizon/releases/download/v3.6.13/fancyss_hnd_full.tar.gz)。请将两个同名包放入不同目录。升级可能迁移节点数据、重启插件并中断网络，无法保证自动回退。请勿同时更新、切换节点或修改配置。

### 1. 获取 v2 并只读查询当前版本

在路由器的管理员 SSH 会话中执行。使用独立目录，保留旧文件。若已下载过 v2，请核实原任务和文件校验值，勿覆盖旧文件。

```sh
(umask 077 && mkdir /tmp/fss4-v2-e65d016) &&
cd /tmp/fss4-v2-e65d016 &&
curl -q -4fsSL --connect-timeout 15 --max-time 120 --proto '=https' --proto-redir '=https' 'https://github.com/astralmagic/Fancyss-Horizon/releases/download/beta-4.0.0-dev.38-hnd-full-e65d016/upgrade-hnd-full-v2.sh' -o upgrade-hnd-full-v2.sh &&
sum="$(sha256sum upgrade-hnd-full-v2.sh)" &&
[ "${sum%% *}" = 'c9eb1382304c457307ddc1216ea85d7bef281317c8ce25873cb676cddf6515b2' ] &&
/bin/sh ./upgrade-hnd-full-v2.sh status
```

任意一步失败都请停止。所有升级操作都须先通过 SHA-256 校验。下面两种情况只选一种。如果已经启动过安装器、有回执、显示新版本、断线或无法确认上次停在哪一步，请先核对原任务，勿重复安装或自行删除锁。

### 2. 选择匹配的预检

- **首次升级** 使用 `check`。若存在安装暂存目录，普通升级将停止。
- **仅限旧脚本报 `Error: Address /tmp/shadowsocks/install.sh is invalid`**，且随后显示 `dw/dh/db` 用法、仍为 3.6.13、没有安装任务号或回执、原暂存目录仍在，使用 `resume-check`。确认没有其他安装在进行。

```sh
cd /tmp/fss4-v2-e65d016 &&
sum="$(sha256sum upgrade-hnd-full-v2.sh)" &&
[ "${sum%% *}" = 'c9eb1382304c457307ddc1216ea85d7bef281317c8ce25873cb676cddf6515b2' ] &&
/bin/sh ./upgrade-hnd-full-v2.sh check
```

遇到上述地址错误时，将最后的 `check` 换成 `resume-check`。预检只在临时目录下载、加锁并校验，不会启动安装器。续装预检还会比对原目录与重新验证的安装包，遇到多余、缺失、改动或链接文件即停止。

### 3. 预检通过并确认备份后，仅执行一次

```sh
cd /tmp/fss4-v2-e65d016 &&
sum="$(sha256sum upgrade-hnd-full-v2.sh)" &&
[ "${sum%% *}" = 'c9eb1382304c457307ddc1216ea85d7bef281317c8ce25873cb676cddf6515b2' ] &&
/bin/sh ./upgrade-hnd-full-v2.sh install
```

只有通过 `resume-check` 的现场才把最后的 `install` 换成 `resume`。它会再次检查，保留原目录至临时备份区，只从新校验的副本启动安装器。请留意输出的备份路径和任务号。保持供电与 SSH 连接。

路由器无法直接下载时，也可用 SCP 经 SSH 传入本页的已校验安装包。预检和安装均须在最后一个参数后追加同一安装包的绝对路径。请勿关闭证书校验。

### 4. 核对结果

```sh
/bin/sh /tmp/fss4-v2-e65d016/upgrade-hnd-full-v2.sh status
```

核对三个版本值、原启停值、新任务号及 `returned verified`。若重启后临时脚本已丢失，可直接查看 `cat /koolshare/configs/fancyss/install-v1/latest`。回执缺失、旧任务号或 `repair` 均需保留现场排查。即使显示 `restart_returned`，仍需验证管理通信、节点选择、DNS 和客户端实际出口。恢复时需同时核实旧程序及升级前配置，单独降级不保证恢复数据。

### SHA-256

```text
644c636dc4cf1644345b4c6fbc49e332b5eb27519c32f73cc43dee96705589ef  fancyss_hnd_full.tar.gz
c9eb1382304c457307ddc1216ea85d7bef281317c8ce25873cb676cddf6515b2  upgrade-hnd-full-v2.sh
```

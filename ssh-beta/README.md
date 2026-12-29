**仅供备用机测试，限已安装 3.6.13 HND Full 的路由器。** 此 Beta 通过 SSH 手动升级。LTS 更新源继续提供 3.6.13。HND v8、Lite、其他版本和新装均不适用。

安装包来自 [独立 Beta 分支的 Linux 构建](https://github.com/astralmagic/Fancyss-Horizon/actions/runs/52506526417)，源码 [e65d016](https://github.com/astralmagic/Fancyss-Horizon/commit/e65d016c92bbfafd6f077d9417b8781e6770381c)。包内版本为 `4.0.0-dev.38`，附件保留原始字节。此次更新兼容没有 `id` 和 `command` 的精简固件，保留管理员及文件所有者校验，覆盖状态采集、DNS 诊断和安装回执读取。请使用本页的包和脚本，勿沿用 dev.37。脚本在 Linux 上使用模拟设备测试，实机升级及恢复仍待验证。

**开始前** 请备份插件配置和节点，确认可以从局域网直接管理设备，并在电脑上保留 [3.6.13 HND Full 原包](https://github.com/astralmagic/Fancyss-Horizon/releases/download/v3.6.13/fancyss_hnd_full.tar.gz)。请将两个同名包放入不同目录。升级可能迁移节点数据、重启插件并中断网络，无法保证自动回退。请勿同时更新、切换节点或修改配置。

### 1. 在路由器的管理员 SSH 会话中预检

```sh
(umask 077 && mkdir /tmp/fss4-beta-e65d016) &&
cd /tmp/fss4-beta-e65d016 &&
curl -q -4fsSL --connect-timeout 15 --max-time 120 --proto '=https' --proto-redir '=https' 'https://github.com/astralmagic/Fancyss-Horizon/releases/download/beta-4.0.0-dev.38-hnd-full-e65d016/upgrade-hnd-full.sh' -o upgrade-hnd-full.sh &&
sum="$(sha256sum upgrade-hnd-full.sh)" &&
[ "${sum%% *}" = '0739578b5a90f8995b77e3130e205ca4a9867d316b3df35d904b51e1fd6e45d5' ] &&
sh ./upgrade-hnd-full.sh check
```

校验失败时停止。预检会临时占用升级锁、下载并解压安装包，核对包型、节点、主备引用和空间。它不调用安装器，也不修改插件配置、启停状态或更新源。如果目录已存在，先核对上次任务。

也可以在电脑上校验附件后用 SCP 经 SSH 传到路由器的私有临时目录。此时给 `check` 和 `install` 都加上同一个包的绝对路径，如 `sh /tmp/fss4-beta-e65d016/upgrade-hnd-full.sh check /tmp/fss4-beta-e65d016/fancyss_hnd_full.tar.gz`。请勿关闭证书校验。

### 2. 预检通过、备份就绪后，单独执行一次

```sh
cd /tmp/fss4-beta-e65d016 &&
sum="$(sha256sum upgrade-hnd-full.sh)" &&
[ "${sum%% *}" = '0739578b5a90f8995b77e3130e205ca4a9867d316b3df35d904b51e1fd6e45d5' ] &&
sh ./upgrade-hnd-full.sh install
```

安装会再次取包并预检。保持供电和 SSH 连接。记录输出的任务号。若断线或报错，先重连查看原任务，勿重复安装或手动删除锁。

```sh
sh /tmp/fss4-beta-e65d016/upgrade-hnd-full.sh status
```

核对三个版本值、原启停值、新任务号及 `returned verified`。若重启后临时脚本已丢失，可直接查看 `cat /koolshare/configs/fancyss/install-v1/latest`。回执缺失、旧任务号或 `repair` 均需保留现场排查。即使显示 `restart_returned`，仍需验证管理通信、节点选择、DNS 和客户端实际出口。恢复时需同时核实旧程序及升级前配置，单独降级不保证恢复数据。

### SHA-256

```text
644c636dc4cf1644345b4c6fbc49e332b5eb27519c32f73cc43dee96705589ef  fancyss_hnd_full.tar.gz
0739578b5a90f8995b77e3130e205ca4a9867d316b3df35d904b51e1fd6e45d5  upgrade-hnd-full.sh
```

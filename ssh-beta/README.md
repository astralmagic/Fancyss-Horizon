# Fancyss Horizon 4.0.0-dev.41 · HND Full 独立实机测试

仅适用于已安装 4.0.0-dev.39 或 4.0.0-dev.40 的 HND Full 备用设备。请保留原版本安装包和相应配置备份，确认有本地管理通道。未完成硬件、回滚和稳定性验收。

先在电脑上核对可信构建提供的 SHA256SUMS。将已核验的安装包和脚本传到路由器同一私有临时目录，用 SSH 进入该目录。请勿通过软件中心、LTS 在线更新或直接调用包内 install.sh。

```sh
/bin/sh ./upgrade-hnd-full.sh status
/bin/sh ./upgrade-hnd-full.sh check "$PWD/fancyss_hnd_full.tar.gz"
```

预检只读取配置并临时解包，不会运行安装器。预检通过后仍须由操作者决定是否安装。安装可能短暂中断连接，请保持供电和 SSH 连接。

```sh
/bin/sh ./upgrade-hnd-full.sh install "$PWD/fancyss_hnd_full.tar.gz"
```

### 慢网与断点续传

使用新版启动脚本且**发布标签和归档摘要与脚本匹配**时，也可省略本地包路径。先运行 `/bin/sh ./upgrade-hnd-full.sh check`。下载中断后重新运行同一条预检命令即可续传。脚本将分片保存在以完整包 SHA-256 命名的私有临时目录。单次传输最多 30 分钟，每次调用默认最多尝试 4 次。服务器不接受续传或合并后的摘要有变化时，最多重新完整下载一次，若在第 4 次才发现此问题则额外尝试一次。首次安装预留 96 MiB 临时空间，续传时扣除已有的私有缓存。

确认安装时运行 `/bin/sh ./upgrade-hnd-full.sh install`。该步骤会重新核对缓存摘要、包型、版本、原服务脚本、核心与可用空间，复用已验证的文件。重启路由器会丢失临时缓存。仅存在文件或下载完成均不足以授权解包。

### 已发布的 dev.41 历史脚本

原始 [dev.41 独立 Beta](https://github.com/astralmagic/Fancyss-Horizon/releases/tag/beta-4.0.0-dev.41-hnd-full-m4) 启动脚本仍有 240 秒下载限制。若使用该版本，请在私有空目录中单独续传原始包，再指定本地路径预检。以下摘要仅适用于历史发布的 21,330,314 字节文件和配套脚本。后续构建应使用配套的本地文件和 SHA256SUMS。

```sh
umask 077
base=https://github.com/astralmagic/Fancyss-Horizon/releases/download/beta-4.0.0-dev.41-hnd-full-m4
curl -q -4fsSL --proto '=https' --proto-redir '=https' --max-time 1800 \
    -C - -o fancyss_hnd_full.tar.gz "$base/fancyss_hnd_full.tar.gz" &&
printf '%s\n' \
    '4927d557226e7c84ba6e3368c67049501405deac1c595b076b7f2dbfe4841aab  fancyss_hnd_full.tar.gz' \
    '4a83620e0549d952f895fb04ead2c43d223f0f9e33b657770bf191dd2a75d3b7  upgrade-hnd-full.sh' | sha256sum -c - &&
/bin/sh ./upgrade-hnd-full.sh check "$PWD/fancyss_hnd_full.tar.gz"
```

此处需要已下载的原始启动脚本。若服务器不支持续传，请在电脑上下载校验后通过 SCP 传输。脚本中的 `resume-check` 和 `resume` 仅接手完整且尚未执行的原暂存目录，与网络断点续传无关。

### 安装异常

安装开始后如有异常，请先查 `status`，保留现场和任务号，勿重试安装或删除锁。新版启动脚本保留本次交接标记，拒绝对未核验的同一包再次发起安装。它会在安装器报错时比对原版本登记、启停值、服务脚本和 Xray 核心，无法代替完整配置恢复或运行验证。文件和登记核验通过后，另行检查管理通信、DNS、实际出口、节点与备用引用、双栈路径和窄屏显示。

# Fancyss Horizon 4.0.0-dev.43 · HND Full SSH Beta

仅供已安装 dev.39、dev.40、dev.41 或 dev.42 的 HND Full 备用设备测试。请先导出配置，保留旧包和本地管理通道。安装可能短暂中断网络。硬件、回滚和稳定性仍待实测。

本版包含 #311 的一次确认、断线后查询原任务和规则诊断往返。已安装 dev.42 的设备请使用本页对应的 dev.43 脚本和安装包，旧脚本无法升级到本版。已是 dev.43 时请勿重复安装。

## 预检

从 [dev.43 预发布页](https://github.com/astralmagic/Fancyss-Horizon/releases/tag/beta-4.0.0-dev.43-hnd-full-m4) 下载 `upgrade-hnd-full.sh`，核对页面列出的 SHA-256。将脚本放在路由器的私有临时目录，SSH 进入该目录后执行以下命令。

```sh
/bin/sh ./upgrade-hnd-full.sh status
/bin/sh ./upgrade-hnd-full.sh check
```

预检会下载、校验并临时解包，不会运行安装器。请核对原版本、目标版本和启用值。出现上次安装待核验、包型不符或版本不一致时请停止。

## 安装

确认预检通过后执行以下命令。保持供电和 SSH 连接。请勿通过软件中心、LTS 在线更新或直接执行包内 install.sh。

```sh
/bin/sh ./upgrade-hnd-full.sh install
/bin/sh ./upgrade-hnd-full.sh status
```

确认三个版本均为 4.0.0-dev.43、原启停值不变，且有新任务号和 `returned verified` 回执。另行核验管理页、DNS、实际出口、节点和备用引用、双栈路径与窄屏显示。

安装开始后如有异常，请先查 `status`，保留现场和任务号，勿重复安装或删除锁。未完成核验时脚本保留交接标记。文件和登记核验不能代替实际运行验证。

## 统一出口

升级会保留旧出口。按规则分流时，若「分流与出口 → 规则与出口」显示「统一出口」，请打开它，核对未命中节点和「内部请求」的变化，选择「预检统一出口 → 确认并应用」。应用时网络可能短暂中断。生效后插件代理请求跟随未命中出口，固定规则保持不变。选择直连时，需要代理的内部请求将不可用。

## 慢网和本地包

下载中断后重新运行 `check` 即可续传。单次传输最多 30 分钟，默认最多尝试 4 次。若服务器拒绝续传或拼接后摘要不符，脚本最多从头重下一次。首次预留 96 MiB 临时空间。安装时复核并复用已校验的缓存，重启会丢失临时缓存。不要用 `resume` 或 `resume-check` 续传下载。

也可以在电脑上从同一发布页下载 `fancyss_hnd_full.tar.gz` 并核对摘要，通过 SCP 传到脚本所在目录。预检和安装时均指定绝对路径。

```sh
/bin/sh ./upgrade-hnd-full.sh check "$PWD/fancyss_hnd_full.tar.gz"
```

本地包预检通过后，确认安装时运行 `/bin/sh ./upgrade-hnd-full.sh install "$PWD/fancyss_hnd_full.tar.gz"`。

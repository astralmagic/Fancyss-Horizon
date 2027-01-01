# Fancyss Horizon 4.0.0-dev.45 · HND Full SSH Beta

仅供已安装 dev.39、dev.40、dev.41、dev.42、dev.43 或 dev.44 的 HND Full 备用设备测试。请先导出配置，准备经过核验的恢复包，保留本地管理通道。安装可能短暂中断网络。尚未实测降版和长期稳定性。

本次验证中，Windows Defender 标记了原 dev.43 HND 包中的 isutf8 和 sponge，告警原因尚未确定。请勿执行或恢复这两份旧文件。若设备仍装有被标记的版本，先核验并替换两项工具，再进行可能调用旧脚本的操作。升级脚本不会事先替换旧工具。

dev.45 采用 5 组 13 页新版界面，集成 dev.44 的修复，解决 gstatic 列表冲突、DNS 探测依赖和待确认时的操作提示问题。HND 两项文本工具改由源码编译，只实现插件所用的调用方式。请使用与安装包一起生成的 dev.45 升级脚本。

## 预检

本包未发布。请核对本地 SHA256SUMS，将脚本及本地安装包放在路由器的私有临时目录，SSH 进入该目录后执行以下命令。

```sh
/bin/sh ./upgrade-hnd-full.sh status
/bin/sh ./upgrade-hnd-full.sh check "$PWD/fancyss_hnd_full.tar.gz"
```

上述本地预检会校验安装包并临时解包，不会运行安装器。请核对原版本、目标版本和启用值。出现上次安装待核验、包型不符或版本不一致时请停止。

## 安装

确认预检通过后执行以下命令。保持供电和 SSH 连接。请勿通过软件中心、LTS 在线更新或直接执行包内 install.sh。

```sh
/bin/sh ./upgrade-hnd-full.sh install "$PWD/fancyss_hnd_full.tar.gz"
/bin/sh ./upgrade-hnd-full.sh status
```

确认三个版本均为 4.0.0-dev.45、原启停值不变，且有新任务号和 `returned verified` 回执。另行核验管理页、DNS、实际出口、节点和备用引用、双栈路径与窄屏显示。

安装开始后如有异常，请先查 `status`，保留现场和任务号，勿重复安装或删除锁。未完成核验时脚本保留交接标记。文件和登记核验不能代替实际运行验证。

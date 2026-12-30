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

异常时停止操作，先查 status，保留现场和任务号，勿重试安装或删除锁。文件和登记核验通过后，另行检查管理通信、DNS、实际出口、节点与备用引用、双栈路径和窄屏显示。未知结果只查原任务，不重复提交。

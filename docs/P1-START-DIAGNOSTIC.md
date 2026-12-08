# P1 Start 拒绝诊断

基于 `46d9bee156864bd27ef7bc1491808b7763bd672a`。诊断记录为固定阶段、固定原因和数字状态。不会写入票据、摘要、启动 ID、PID、原始 Mach 消息、`launchctl` 输出或接收端信息。Mach ingress 在接收窗口结束时汇总一次，普通接收超时不会覆盖已捕获的拒绝。Observer 输出握手阶段、基线前后具体固定 job、进程清单失配、子进程退出码或信号。`observer_job_before` 与 `observer_job_after` 的 `status=-1` 意味没有可用的 launchctl 退出码，其他值为该命令的退出码。票据验证日志细分签名、绑定、时钟、未来窗口和过期，预留日志记录槽位、锁和文件拒绝。

## USB SSH 读取

此补丁不增加启动参数或服务。诊断只追加到预先存在的 `/var/jb/var/db/openhc-owner-candidate/start-diagnostic.log`，并仅接受 root 所有的 `0700` 真实恢复根和 `0600`、单硬链接的普通诊断文件。文件不存在、权限不符、符号链接或达到体积阈值时静默跳过，拒绝和退出结果不依赖日志。应用、launchd plist 和现有 Observer FD 不需要改动。诊断本身不会创建文件、改变恢复根目录 mtime 或操作 journal。

如协调者已获准准备下一次诊断，在 Start 仍停用时核实数据库目录、恢复根及候选日志文件的实际文件类型、所有者和权限。仅在日志文件此前不存在且父目录已验证时，以 root 和 `umask 077` 使用 noclobber 单独创建该文件。不要覆盖既有文件，也不要用创建动作之后的根目录 mtime 去推断此前尝试。之后可用现有 USB SSH 会话以 root 读取该单一文件，设备无需 `log` 命令。安装、签发和正常 Start 授权条件仍照旧。

`status` 需要与 `phase` 和 `reason` 一起解释。`mach_ingress` 的接收错是 Mach 返回码，`observer_wait` 的 `exit` 和 `signal` 分别给原始退出码和信号编号，`reservation` 的文件系统失败可带 errno。其余 `0` 是占位。日志缺失无法单独排除某条失败路径。此补丁不会回填 21:18 的故障证据。

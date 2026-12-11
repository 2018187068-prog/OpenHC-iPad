# Demo v1 本机启动与恢复

本切片只连接软件启动链，不安装、不启动 launchd job，也不操作设备蓝牙。它不使用项目 P‑256 策略、OHCST005/006、组合 CDHash 或 Start 票据；设备代码签名、必要 entitlement、真实 FE35/FE36 与 HiCar 认证仍在原处。

## 构建和接入

- `theos/demo-local/Sources.mk` 是 Theos 的源清单。四个本机入口分别为 `DemoLauncher.c`、`DemoGuard.c`、`DemoObserver.c`、`DemoOwner.m`。Owner 使用 `OHC_DEMO_LOCAL_OWNER`、ARC、OpenHCBridge framework 搜索路径、清单中的 frameworks 与 `-Wl,-dead_strip`。Observer 用 `OHC_DEMO_LOCAL_OBSERVER`；未定义这些宏时 P1 不启用 Demo 接入。Owner 中遗留接口只链接拒绝实现，不能为 Demo 产生授权。
- App 路径 `/var/jb/Applications/OpenHCDemo.app/OpenHCDemo`，签名标识 `org.openhc.demo-v1`。固定工具路径前缀为 `/var/jb/usr/libexec/openhc-demo-v1/`，文件名为 `openhc-demo-launcher`、`openhc-demo-guard`、`openhc-demo-observer`、`openhc-demo-owner`、`OpenHC-BTdaemon`。
- Launcher job `org.openhc.demo-v1.launcher` 需要 `RunAtLoad`、`KeepAlive` 及 `Sockets/Control`：`SockType=stream`、`SockPathName=/var/run/openhc-demo-v1.sock`、`SockPathMode=438`（十进制）。Launcher 按仓库 `theos/scan-no-radio-once/JobProbe.c` 的 ABI 解析 `launch_activate_socket`，校验唯一返回的 AF_UNIX stream listener、地址和 root 所有的 socket 节点。不自行 bind，也没有继承任意 listener 的回退。 Darwin 通过 `proc_pidfdinfo(getpid(), fd, PROC_PIDFDSOCKETINFO, ...)` 只读核对同一描述符的 `SO_ACCEPTCONN` 内核标志。XNU `xnu-8020.140.41` 的 `sogetoptlock` 对该选项返回 `ENOPROTOOPT`，旧 Launcher 将校验失败统一记为 `EPROTO`（100）。JobProbe 使用同一 `launch_activate_socket` 调用 ABI，也有旧的 `getsockopt` 检查。
- App 编译 `DemoClient.c`、`DemoDarwin.c`。`ohc_demo_client_start_with_network()` 在现有 App 对端检查通过的 Start 连接中提交一次 App Keychain 配置快照；没有配置沿用原单字节命令。Keychain 的编辑与快照在单独的后台串行队列上执行。提交 Start 帧之前可在主线程取消，不等 Keychain；已提交的帧和 Stop 仍走单一 socket 队列。Start 返回单次会话 fd，失败为 `-1/errno`；`ohc_demo_client_stop(fd)` 发送取消，不代表已恢复。App 持有该 fd 并在主线程之外用 `ohc_demo_client_read(fd, &event, fds, timeout_ms)` 读取，返回 `1`（事件）、`0`（EOF）或 `-1/errno`；仅帧首前的 `ETIMEDOUT` 可以重试。Stop 后继续读至 `IDLE` 或 `RECOVERY_REQUIRED`；未见最终状态的 EOF 不表示恢复成功。
- `OWNER_CONNECTED` 通过同一帧的 `SCM_RIGHTS` 一次交付 `[control, media]` 和 `ohc_video_binding`。帧首用 `recvmsg` 读取，后续定长内容容许短读，描述符数量、阶段不符或帧内意外 EOF 会关闭接收的副本并废弃连接。主线程用 `+[OHCScanOwnerForeground adoptOriginalControlDescriptor:mediaDescriptor:binding:maximumWidth:maximumHeight:]` 消费这两个 fd（上限 1920×1080），然后启动其观察泵。**这个事件不是出码。** 只有 Owner 的原有 `PAIRING`（实际 RFCOMM/SDP 双就绪之后）能显示二维码/PIN。App Stop/退出时立即撤下自己的旧界面；迟到 UI 回调须按当前会话解绑，不接到新 Start。
- Owner 编译时的字符串宏 `OHC_DEMO_KEYCHAIN_ACCESS_GROUP` 选择现有本机 Keychain access group，须与设备 entitlement 一致。空组或缺失资料明确失败，不读取环境或 App 输入、不引入配置签发方。运行时重用已有 receiver 记录、保护信任存储、控制器 BD_ADDR 来源、Kotlin 解析和实际手机认证。Keychain 失败的 OSStatus 出现在 Owner 阶段的详情位，不输出材料。

## 固定 BTdaemon 派生

从固定 vendor tree `fde9029b73cb4336c34ae5b7847289d147a2eda7`（历史提交 `40e17e07aac2fd46901d2a700d4b6cdb5277a3c6`）的隔离副本执行：

```sh
python3 scripts/demo-local-derive-btdaemon.py \
  path/to/build_openhc_candidate.sh path/to/build_demo_candidate.sh
OPENHC_ROOT="$PWD" SDK="$(xcrun --sdk iphoneos --show-sdk-path)" OUT=/absolute/output/OpenHC-BTdaemon \
  zsh path/to/build_demo_candidate.sh
```

派生器要求锚点单次匹配，创建新的 recipe 和 C 文件，不修改原源文件。复用 vendor 的 iOS 控制器/传输和 scan Owner 的既有 BTstack 命令白名单；不编译 P1 启动签发或 daemon admission。Guard 在同一次 Start 创建匿名 socketpair，daemon fd4 和 Owner fd6 是其两端；没有命名 BTstack socket，也不接收重连。daemon fd3 是 Guard 私有通道：`R` 是启动 ACK，输入/EOF 请求停机，`O` 仅在观察到 BTstack 的 `HCI_STATE_OFF` 事件、当前仍为 OFF 且关闭了 HCI 后返回。`R`、停止命令成功、进程退出都不是 OFF 证据。固定 `stack/` 目录只存原 BTstack 受限本机状态，不提供连接入口。

## 状态与恢复边界

1. Launcher 从实际 accepted socket 的 Darwin peer audit token、有效签名标识和固定进程路径校验 App。Guard 在接受 Start、读取 Stop、交付 fd 前复验。公开 socket mode 只是连接权限。一个 Launcher 只保有一个直接 Guard，重复 Start 返回忙；App EOF、子进程退出、父进程失联或 240 秒到期都进入停止。
2. Guard 持有 root 0700 Demo 状态目录中的 `guard.lock` 和同一 P1 `start.lock`，拒绝已存在的 P1 活动槽、legacy job/进程或待恢复状态。直接的私有子进程继承相关锁，Guard 崩溃不会在子进程仍活动时释放互斥。独立 Observer 先确认 Apple job 和进程原基线且无竞争；没有确认就不改变蓝牙。
3. 第一条 effect 前通过 `pending.next`、文件 fsync、原子 rename、目录 fsync 持久化 `pending`。Guard 只执行 P1 `ScanNativeFixedCandidate.c` 中同样的固定 `launchctl unload/load` argv：卸载 `com.apple.bluetoothd.plist`，再卸载 `com.apple.BlueTool.plist`，恢复时重新加载基线中缺席的作业。Demo 也通过固定 `com.apple.BTServer.le.plist` 卸载及加载 LE 作业，恢复时必要时执行不带 `-k` 的 `kickstart system/com.apple.BTServer.le`。Observer 须将该作业的 PID 与唯一的 `/usr/sbin/BTLEServer` 进程匹配，Guard 才能确认恢复。命令启动 errno、原始 wait status 与 Observer 的 `launchctl print`/双取样完整进程清单分开。Observer 复用 `ScanTargetRecoveryFacts.c` 原解析/采样；三个 Apple jobs（含 BTServer.le）和 Apple/私有进程均确认不在，才允许私有 daemon 启动。成功 exit 不替代观察。
4. Guard 记录 daemon spawn intent 后才启动私有 BTdaemon/Owner。Owner 收到绑定后使用既有会话状态机、受限控制通道和既有 `openhc_btstack_scan_wifi_authenticated_fd()`，不会退回公共端点。一次 generation/deadline 覆盖启动、出码、连接和撤销，进程不复用。
5. Stop 先撤销 Owner 的 Guard 通道并回收直接子进程，再要求 daemon OFF 并收集独立私有进程不存在证据。仅在私有栈已不存在时恢复 Apple jobs，并再次独立确认原基线。缺少 OFF、独立状态不确定、退出或持久化失败时不报告 `IDLE`，保留 `pending` 并拒绝新 Start。Launcher 重启或 Guard 退出后启动固定 `--recover`，其只处理 Demo 记录、重试独立采样及必要的 Apple 恢复；未持久化 OFF 的中断会话即使恢复到 Apple 原基线也仍为未决。它不会从磁盘 PID 发信号，不提供 App 可调用的清除记录入口。

`DEMO_CHECKIN stage=<阶段> errno=<数字>` 区分 launchd 符号、激活调用、描述符数量、地址、节点所有者及模式、socket 类型、监听查询和 FD 配置错误。`listen-symbol` 表示查询符号缺失，`listen-probe` 表示调用错误或返回长度不符，`not-listening` 表示查询成功但监听标志未置位。

`DEMO_STAGE` 日志保留具体阶段、errno、子进程 wait status（或 Owner 的 Keychain OSStatus）。Stop、私有 OFF、基线、IDLE、RECOVERY_REQUIRED 事件以及其他原始非零错误会以 `DEMO_STAGE stage=... errno=... child_status=...` 追加到同一 root 0600 有界诊断文件；原有 `DEMO_CHECK`、`DEMO_RESTORE` 摘要保持不变。在获准真机试验中，从该文件读取并筛选这些固定字段。`stage=9/10/13/14/15` 分别对应 STOPPING、PRIVATE_OFF、BASELINE_CHECK、IDLE 和 RECOVERY_REQUIRED。每轮检查最多记录一条摘要，不新增探测，不记录进程路径、PID、原始 launchctl 输出、二维码、PIN、密钥或身份资产。

Owner 的 FE35 worker 正常返回时，Guard 另记录固定数值摘要 `DEMO_OWNER_RESULT returned=... cleanup_confirmed=... status=...`。这用于区分 worker 的协议结果与 Owner 进程退出状态；不记录协议包或认证材料。

- `DEMO_CHECK check=release` 汇报最后一次 Observer 采样的 `probe_errno`、`reason`、`job`、`launch_exit`，以及完成采样数 `complete`。`blockers` 是本轮完整采样中不满足项的并集：`0x01` bluetoothd job、`0x02` BlueTool job、`0x04` BTServer.le job、`0x08` Apple 进程、`0x10` 私有进程、`0x20` 未确认 LE 进程正在运行（仅基线检查）。`complete=0 blockers=0x00` 表示没有完整样本，不能证明全部缺席。`check=baseline-before` 和 `baseline-after` 比较恢复基线，`private-before-restore` 只检查私有栈缺席。
- `reason` 对应 `ScanTargetRecoveryFacts.h` 的固定枚举：0 为完整采样，1 为观察预算用尽，2/3 为首次 job 查询未确认/冲突，4–8 为进程枚举或冲突，9 为清单未知，10 为 bluetoothd PID 与 job 不一致，11/12 为二次 job 查询未确认/发生变化，13 为 Observer 传输或退出异常。`job` 从 1 到 6 依次为 bluetoothd、BlueTool、BTServer.le、私有 BTstack、旧恢复 job、P1 Start，0 表示没有目标 job。`launch_exit=-1` 表示未取得可用退出码。一次成功卸载或两个进程退出均不确认 BTServer.le 的中间状态。
- `DEMO_RESTORE mode=session` 是原会话的恢复结论。`RECOVERY_REQUIRED` 终止该 App 会话，当时并未确认恢复。Launcher 回收 Guard 后会另起 `--recover`；`mode=launcher-retry outcome=pending-cleared errno=0` 才表示该次重试独立确认了基线并持久化清除 `pending`。它不更新已结束的 App 会话。两条结论属于不同时间，不矛盾。

在已授权的 root SSH 会话中，等本次 Start 及 Launcher 恢复重试结束后，用以下命令核对文件和读取摘要：

```sh
ls -ld /var/jb/var/db/openhc-demo-v1 /var/jb/var/db/openhc-demo-v1/bluetooth-diagnostics.log
cat /var/jb/var/db/openhc-demo-v1/bluetooth-diagnostics.log
```

先确认目录为 root 0700，日志为 root 0600 普通文件，再执行读取。Guard 在经过鉴权并确认无未决 Demo 或 P1 冲突之后开启新记录，Launcher 重试在原会话后追加日志，重试摘要带 `mode=launcher-retry`。原会话最多写入 2 KiB，全文件最多 4 KiB；阶段行不会占用各自上限前最后 512 字节的摘要空间。请在下一次 Start 前保存本次记录，并核对修改时间。诊断以尽力写入为限，缺行或尾部不完整时无法据此确认恢复结果。

## 软件检查与尚未验证项

- `sh scripts/demo-local-run-tests.sh` 在 Linux 或 macOS 运行生命周期、分段帧/描述符及 Guard 进程夹具。可用 `sh scripts/demo-local-run-tests.sh stop` 或 `sh scripts/demo-local-run-tests.sh restart` 单独选择 Guard 场景。`python3 scripts/demo-local-derive-tests.py` 核实固定 vendor 派生与 BlueTool 固定 effect 路径。
- Launcher 夹具向生产校验交付临时 Unix socket，覆盖监听前后的状态、拒绝阶段及失败时关闭返回的描述符。macOS 夹具使用真实 `proc_pidfdinfo`，Linux 夹具使用本机 `SO_ACCEPTCONN` 查询。夹具替代 launchd 调用和节点所有者字段。
- `stop` 分别在私有 daemon 尚未回复启动 ACK 时发送 Stop 和关闭请求写端。生产 Guard 必须取消启动，独立收到 OFF、确认恢复后才发布 `IDLE`，且删除实际 `pending` 文件。
- `restart` 先模拟两项卸载完成但 BTServer.le 仍登记，断言 release 摘要只报告该项，随后原会话因进程清单变化而未能恢复，独立 `--recover` 复采基线并持久清除 `pending`。随后在 `OWNER_CONNECTED` 后让 daemon 子进程以状态 42 退出且不返回 OFF。生产 Guard 记录子进程退出，在临时文件系统保留实际 `pending`。从干净进程执行生产 `--recover` 入口后，即使 Apple 基线样本已确认，仍要求恢复，并拒绝下一次 Start。断言重试未启动任何子进程，且保留原记录及 inode。诊断夹具另核对原会话和重试的摘要顺序、严格 0600、链接及非普通文件拒绝、大小上限和短写回滚。诊断路径被符号链接占用时，原会话仍报告需要恢复，重试仍清除 pending。
- 进程夹具只替换固定安装路径、签名身份与 Observer、launchctl、Owner、BTdaemon 可执行文件。Guard 入口、socket/描述符传递、子进程退出码、持久化和重启判定走生产代码。夹具不执行真实 Launcher 的 launchd check-in、Apple 观察与蓝牙操作，也不模拟断电后的存储持久性。
- Windows 主机内的 Linux 虚拟机以非 root 身份运行了生命周期、IPC 和两项 Guard 进程夹具。Windows 本地运行了派生测试，并交叉链接了 Darwin arm64 Guard 进程夹具。Darwin 运行结果、完整 iPhoneOS Objective-C/BTdaemon 链接和包审计由整合 CI 验证。`launch_activate_socket` 在目标 iPadOS 的可用性、有效签名 audit-token 校验、真实控制器独占和 BlueTool OFF/基线均未在本机软件测试证明；阶段 B 在获准设备上验证。

## 阶段 C：Demo 自建 Personal Hotspot 路径（待真机验收）

用户确认 Showcase 可在其越狱 iPad 上用同一台 iPad 的自建热点连接手机。这确认了测试拓扑，不验证 Demo 的 HiCar 加入、接口或恢复。本实现沿用固定参考 Showcase `ce9d1d50758f67307deb3f00c901a8e82894930c` 的 MIS ON/OFF 和 MobileWiFi discovery 请求，不借用其配置、蓝牙或恢复进程，也不重启 Wi‑Fi、改 iPad 名称或修改系统热点密码。设置中填写 iPad **现有**热点 SSID/密码；这两项由用户配置，不由 MIS 读取。本地配置只经本应用 Keychain 和私有进程内存/通道传递；连接串经认证蓝牙会话下发给手机。配置从不写入日志或 `pending`。

- **启动：** 扫码和 FE36 认证前不请求热点或 discovery。通过原会话 FE36 和密钥交接后，deferred factory 校验同代次、原 deadline 和配置，在原 Owner 私有通道请求 ARM。Guard 从 MIS 和 `bridge100` 复采 OFF/down，持久写入 v2 `ARMED` 后才回 ACK。原 Owner 再检查 OFF/down、Guard 通道和原 deadline，至多请求一次 ON；已有热点、未知基线、丢失 ACK 或已撤销的通道不启动。ON 后按 Showcase 的节奏请求 Wi‑Fi discovery；不在同代次重发 ON。
- **就绪与授权：** 只有 MIS ON、`bridge100` up 且观察到它的 IPv4/掩码与真实 AP BSSID/频率时才给 Nearby 就绪。按现有 `WifiConnectionInfo.pickPhoneAddress` 规则的主机号顺序、在实际掩码内选择给手机的拟用地址。连接串由蓝牙先下发，因此不等待已入网的租约，也不把拟用地址当认证。接受 TCP 后必须同时匹配该地址、FE36 会话加密上报的 MAC、实时 AP 站点和 `bridge100` 邻居。Nearby listener/accepted、DMSDP 和媒体 socket 均要求同一个非零 `bridge100` 索引；后续连接继续核验实际对端，不从首个 TCP 连接推定授权。若手机使用了不同的 DHCP 地址，当前最小实现会拒绝该连接。
- **停止与恢复：** Stop 先关闭 Guard 通道，回收 Owner，使其不能再提交 ON 或 discovery；Owner 的幂等 close 只关本地 listener/配置。当前 Guard 在回收 Owner 后、全新 `--recover` 在取得相同排他锁后，依据持久记录尝试恢复热点。有确认的活动状态时先持久记为 `OFF_ATTEMPTED`，再由有界 helper 撤销发现并请求 MIS OFF；每轮最多一次 OFF，若发生在落盘与调用之间的崩溃或首次 OFF 无效，新 Guard 可在仍观察到活动状态时重试。OFF/down 需要多次观察跨越至少 1 秒静稳期；未知或超时保留 `pending` 并拒绝新 Start。旧 v1 记录只恢复蓝牙；记录损坏或版本未知时不执行恢复。热点恢复不取决于蓝牙 observer 成功，但两者都恢复后才清掉 `pending`。

Demo 的恢复责任来自已确认的初始 OFF/down、本代次的持久 ARM 和受控的进程退出顺序，不是系统排他的热点归属 token。不要在 Demo 启动到恢复结束期间用系统设置或其他应用手动开启热点。MIS/发现调用是私有 API，静稳期仅覆盖有界观察窗口，不证明进程退出时系统已取消/排空迟到的 ON，也不能区分该窗口内其他进程手动启用的 AP。

真机验收须用批准签名包和原配对手机：退出 Showcase 并确认 OFF/down；验证认证前无动作、MIS discovery 与 AP 参数确实有效、手机使用的地址和 FE36 MAC 可在站点/邻居表关联、socket scope 及媒体可用；再验证正常 Stop、Owner 退出和新 Guard 恢复后的 OFF/down、蓝牙恢复与 `pending` 清除。专项验证 iOS 上的异步 ON/OFF/发现时序及失败时留存记录。本实现未连接设备、未运行热点，不宣称 Demo 已显示首帧。

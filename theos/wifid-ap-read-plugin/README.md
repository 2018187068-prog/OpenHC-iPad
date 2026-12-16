# wifid / ap1 只读诊断候选（独立包，不是 Demo 后端）

基线 `9244f9a96f6494c3d428aace3680c8ccc95c28d3`，目标 iPad5,1 / 19H422 / Dopamine rootless。问题只有一个：**在 wifid 进程内，现有 ap1 GET 请求能否返回两个一致的有效样本？** 这不是已验证的系统服务 getter。包不提供原始 BSSID 给任何调用方，不启动 Demo，不改变个人热点或网络状态。成功也不代表这就是外部设备看到的热点、认证成功或可以投屏。

## 依据与限制

* `../scan-owner/ScanHotspotRadioABI.h` 把 iOS 请求封装的来源固定到 `amineross/share` `6c41cb1f/src/Share.m`，读侧结构引用 `OpenIntelWireless/itlwm` `53c51c2c`。该基线的 Git 树只有这个引用，没有 `Share.m` 原件；本机也未找到原件，未独立复核该外部源码。不能从支持信道表推导工作信道，也没有已核实的 19H422 私有 selector/符号，故不猜测或调用它们。
* 实际实现对照 `../scan-owner/ScanHotspotRadio.c`，直接复用上述 ABI 头。只在 `ap1` 发 `_IOWR('i',201,...)` 的三个 GET：`MODE=15`、`BSSID=9`、`CHANNEL=4`。这里的双向 ioctl 封装传入查询描述符、取回结果，不是 SET。没有扫描、支持信道查询、站点表、en0/桥 MAC 替代、MIS 调用或链路控制。与 Demo 不同，某项 GET 失败仍诊断另外两项；这不是对 Demo 准入的放宽。
* `Probe.c` 两次校验结构长度、v1、非零单播地址、频道与 2.4/5 GHz 标记，检查前/中/后接口索引。只有两次地址相同才有 `bssid_present=1`，两次工作信道及 flags 相同才有 `channel_present=1`；只有两次 MODE 都是 HOST 且信道稳定才输出数值。无 HOST 证据时存在位只说明 ap1 返回字段，不能解释成热点读数。接口变更或 close 失败不发布存在位或频道。原始地址只在采样栈内比较，不进 IPC、文件或日志。
* 参考 `../scan-owner/ScanOwnerPeer.c` 和 `../demo-local/DemoDarwin.c` 的内核凭据、路径及节点检查；独立的诊断端点不服务 App。`OpenHCAPRead.plist` 仅匹配 `wifid`，构造函数再核对进程名，异步启动专用串行队列，不挂钩、不改系统函数。启动时未预置根目录则不起监听，未收到通过验证的固定请求则不读无线接口。

## 本地检查和构建（从本目录运行）

```sh
mkdir -p build
cc -std=c11 -Wall -Wextra -Werror -DOHC_AP_FIXTURE Probe.c fixture.c -o build/fixture
./build/fixture
# 已准备好 Apple iPhoneOS SDK、仓库配套的递归 Theos、ldid、dpkg-deb 后，单独打包：
make package FINALPACKAGE=1 TARGET_CODESIGN=ldid TARGET_CODESIGN_FLAGS=-S
```

夹具仅模拟 ioctl、接口和关闭结果，不加载 dylib、不测试 Darwin IPC。不要在生产编译定义 `OHC_AP_FIXTURE`。没有新增签名权限；不使用 `make install`。Windows 下的 Zig + 通用 Darwin 头文件生成目标对象也不是 iPhoneOS SDK 链接、Theos 包或设备运行证据。

## 负责人部署前审计与单次验证

1. 核对构建来源 SHA、工具链版本、加密交付和解密后包 SHA-256；独立检查 `dpkg-deb -I`、`-c` 和解包的 control/data。应为 `org.openhc.wifid-ap-read`、`iphoneos-arm64`，rootless 有效载荷仅 `/var/jb/Library/MobileSubstrate/DynamicLibraries/OpenHCAPRead.{dylib,plist}` 及 `/var/jb/usr/libexec/openhc-ap-read`，root 拥有、组/其他用户不可写。确认 plist 唯一过滤项 `Executables=[wifid]`，无维护脚本、自动重启、启动项、额外 entitlement、fixture 或其他包改动。用 `file`、`otool -L`、`nm -u`、`ldid -e` 核查 arm64、依赖、导入及权限，检查目标注入器是否已提供包依赖；不要为试验更换注入器。
2. 仅在已授权的同一设备和空闲窗口核实回退路径、包管理、蓝牙、会话和恢复基线；确认系统服务实际为 root 的 `/usr/sbin/wifid`，支持按该名称注入且允许访问以下本机路径。任一条件不明先停，不提权、不改沙箱、不强停服务。系统守护进程载入第三方代码本身有稳定性风险，必须先有不依赖 Wi-Fi 的救援通道及停用该包的方案。
3. 经批准由负责人用既有流程部署独立包。在**授权加载之前**由 root 新建 `/private/var/db/openhc-wifid-ap`，权限 `0700`；若已有目录/节点则停下核对来源，不清除。`/private` 到该目录的各级必须是非符号链接、root 所有且组/其他用户不可写。仅在已批准的独立加载窗口生效，安装包不等于已加载；本项目不发重启、注入、开关热点或射频命令。核实进程确已加载对应候选，`read.sock` 为 root `0600`。目录缺失、路径不符、沙箱拒绝或遗留 socket 都可能导致无监听，**不是** GET 失败。
4. 在已独立确认个人热点运行的窗口，由 root **无参数**执行 `/var/jb/usr/libexec/openhc-ap-read` 一次。两端比对 `getpeereid`、完整 `LOCAL_PEERTOKEN`、`proc_pidpath` 与固定的 root 所有文件；不接受任意 root 客户端、mobile、环境变量路径或请求参数。这是受控主机上的路径与身份检查，不是代码签名证明。协议是本机 AF_UNIX 流，四字节 `AP1\n` 加写端 EOF，回复 `Probe.h` 的固定 100 字节本机 v1 帧及 EOF。读帧限时 1.5 秒，短帧、额外字节或身份不符即关闭；不会改变 wifid 的全局信号处理或 umask。
5. IPC 失败时，插件仅尝试以 `O_EXCL|O_NOFOLLOW` 在已保护的诊断目录新建 root-only `ipc-failure`，内容只会是源码中固定的失败阶段名称；文件已经存在时保留原证据，不覆盖。检查该文件前确认 root 所有、普通文件且权限 `0600`；不要读取、记录或输出其他进程/无线数据。
6. 只保留脱敏输出、包摘要、目标版本和独立确认的热点状态。`mode/bssid/channel=类别:rc:errno`，仅 `rc=-1` 保存当时 errno；`valid` 是样本通过结构校验，`skipped` 是未查。退出 `1` 是本机 IPC/身份/帧失败，`2` 是收到诊断但证据不全，`0` 是 HOST、BSSID 与工作信道通过双样本检查。`status=complete` 只表示采样过程完成。采样过程完成时，两次 valid 但存在位为 0 表示不一致。遇 `ioctl_error` 保留原错误，遇长度/版本错误先查目标 ABI，不添加猜测性回退。
7. 独立对照同一热点的实际工作信道。**本帧无法证明地址和外部观测逐字节相等**；要证明真实 BSSID 仍需另行审查同机受保护的等值比对，只允许回传匹配结论，禁止记录或转发原值。此前不得接入 OpenHC 或声称完成真机读取。窗口结束后按预审方案停用/回退本包，确认不再加载且系统与恢复基线一致；卸包不等于已卸载驻留 dylib。仅由负责人核实归属且无监听后处置本次专属节点，状态不明保留证据。插件不删除任何节点。

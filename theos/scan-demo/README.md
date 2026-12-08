# OpenHC Demo v0.1.0（蓝牙地址探针）

这是独立的 arm64 rootless iPad App，最低 iPadOS 15.0。点击 **Start** 只验证该 App 进程能否通过 IOKit 读取本机蓝牙控制器地址；界面只报告成功或不可读，不显示或保存地址，也不启动蓝牙服务、显示二维码或连接手机。本包不包含 helper、LaunchDaemon 或 BTdaemon，不替换已有的 OpenHC 探针。

## 已复用和仍阻塞的链路

- IOKit reader 与 P1 `e56cc3610ebf384ab2b1a6096a832127d9977a30` 的 `ScanLocalControllerIdentity` 一致。既有证据只覆盖 iPad5,1 / 19H422 上以 root 运行的只读探针；本包用与实际 UI 相同的进程和签名上下文做只读验证。不允许用安卓地址、占位值或 BLE UUID 替代本机地址。
- 真正的会话要由已授权的 owner 启动 FE35，等该尝试的 RFCOMM 与 SDP 都就绪后，由原 `ScanReceiverSession` 发布二维码。二维码和 FE36 使用会话同一个随机六位 PIN；同一份 iPad 地址参与二维码和握手身份构造。`openhc-identity.json` 仍是 owner 的本地运行时配置，不属于 UI 资源，不上传 CI 或塞进安装包。
- 当前分支没有可部署的可信 owner 启动入口。已核对的 P1 候选仍链接拒绝授权的设备提供方、BTdaemon 默认拒绝 provision，UIKit 的生产状态查询也不报告可启动。私有 BTdaemon 需要经授权的 guard 按会话生成为直接子进程，不能作为独立常驻 launchd 服务直接启动。其个人非商业候选材料不发布到公开 CI 或公共安装包。仅打包这些候选不能让设备获得真实 FE35 会话，也不能把模拟授权算成可部署版本。
- 待验证：同签名 UIKit 进程可读 IOKit；个人设备上受信 BTdaemon/launcher/owner 的部署、真实双就绪及 Stop 后恢复；荣耀扫码后同 PIN 的 FE36，再验证同会话网络、首帧、PCM 和触控。

## 构建与安装（只读探针）

1. 在 macOS/Xcode 已就绪的环境安装 Theos、`ldid` 和 `dpkg-deb`，设置 `THEOS`。从仓库根目录执行：

   ```sh
   make -C theos/scan-demo clean
   make -C theos/scan-demo package FINALPACKAGE=1 TARGET_CODESIGN=ldid TARGET_CODESIGN_FLAGS=-S
   python3 scripts/check-scan-demo-archive.py --require-xz theos/scan-demo/packages/com.gcbond.openhc-demo_0.1.0_iphoneos-arm64.deb
   ```

   也可在独立的 **OpenHC Demo controller-probe package** CI 成功后下载 `.deb` 和 `SHA256SUMS`，用 `shasum -a 256 -c SHA256SUMS` 核对。包由 `ldid` 临时签名，不适用于未越狱的 iPad。
2. 将 `.deb` 复制到已启用 rootless 越狱的 arm64 iPad。用设备上的包管理器安装，或在设备已有的 root shell 中运行 `dpkg -i /path/to/com.gcbond.openhc-demo_0.1.0_iphoneos-arm64.deb`。如果安装后没有图标，执行 `/var/jb/usr/bin/uicache -p /var/jb/Applications/OpenHCDemo.app`。
3. 打开 **OpenHC Demo v0.1**，点 **Start**。只记录「已读到」或「无法读取」；不测试扫码或配对。可用 `dpkg -r com.gcbond.openhc-demo` 卸载。

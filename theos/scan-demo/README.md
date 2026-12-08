# OpenHC Demo v0.1.0（UI 预览）

这是独立的 arm64 rootless iPad App，最低 iPadOS 15.0。点击 **Start** 会明确提示未接入可信会话服务；不会启动蓝牙、显示二维码/PIN，或连接手机。重复点击不会创建会话。它不安装 helper 或 LaunchDaemon，也不替换已有的 OpenHC 探针。

## `openhc-identity.json`

这个文件是 live owner 的运行时输入，不是 UIKit 界面的配置。现有 `ScanOwnerIdentityConfiguration.m` 将它交给 bridge 解析，结合 iPad 的本地蓝牙地址组装接收端与认证配置。JSON 本身既不能启动 owner，也不能授权 App 获得会话。目前此分支没有可用的可信 owner 入口；真正的扫码、认证与连接要等 P1 owner 接入。

本预览不读取、不解析也不打包此文件。不要为构建 Demo 把真实 JSON 放进 `Resources`、Git、CI 或安装包。安装此版本不需要提供身份材料。

## 构建与安装

1. 在 macOS/Xcode 已就绪的环境安装 Theos、`ldid` 和 `dpkg-deb`，设置 `THEOS`。从仓库根目录执行：

   ```sh
   make -C theos/scan-demo clean
   make -C theos/scan-demo package FINALPACKAGE=1 TARGET_CODESIGN=ldid TARGET_CODESIGN_FLAGS=-S
   python3 scripts/check-scan-demo-archive.py --require-xz theos/scan-demo/packages/com.gcbond.openhc-demo_0.1.0_iphoneos-arm64.deb
   ```

   也可从 **OpenHC Demo UI package** CI 下载 `.deb` 和 `SHA256SUMS`，用 `shasum -a 256 -c SHA256SUMS` 核对。包由 `ldid` 临时签名，不适用于未越狱的 iPad。
2. 将 `.deb` 复制到已启用 rootless 越狱的 arm64 iPad。用设备上的包管理器安装，或在设备已有的 root shell 中运行 `dpkg -i /path/to/com.gcbond.openhc-demo_0.1.0_iphoneos-arm64.deb`。如果安装后没有图标，执行 `/var/jb/usr/bin/uicache -p /var/jb/Applications/OpenHCDemo.app`。
3. 打开 **OpenHC Demo v0.1**，点 **Start**。验收标准是显示「无法启动」及原因，没有二维码，也没有任何配对或连接动作。可用 `dpkg -r com.gcbond.openhc-demo` 卸载。

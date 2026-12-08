ARCHS = arm64
TARGET = iphone:clang:latest:15.0
THEOS_PACKAGE_SCHEME = rootless
THEOS_PLATFORM_DEB_COMPRESSION_TYPE = xz

include $(THEOS)/makefiles/common.mk

# 使用自定义 dpkg 脚本
override _THEOS_PLATFORM_DPKG_DEB := $(THEOS_PROJECT_DIR)/../../scripts/scan-demo-dpkg-deb.sh

# App 名称
APPLICATION_NAME = OpenHCDemo

# 所有源文件：主入口 + scan-ui + scan-owner + dmsdp + crypto
OpenHCDemo_FILES = \
    main.m \
    ../scan-ui/ScanQRCode.m \
    ../scan-ui/ScanQRBitmap.c \
    ../scan-ui/HotspotReadiness.c \
    ../scan-ui/vendor/qrcodegen/qrcodegen.c \
    ../scan-owner/ScanOwnerForeground.m \
    ../scan-owner/ScanOwnerForegroundMach.m \
    ../scan-owner/ScanOwnerForegroundStartUnavailable.m \
    ../scan-owner/OHCForegroundVideoPipe.m \
    ../scan-owner/ScanVideoChannel.c \
    ../scan-owner/ScanOwner.m \
    ../scan-owner/ScanOwnerRuntime.m \
    ../scan-owner/ScanOwnerConfiguration.m \
    ../scan-owner/ScanOwnerForegroundStartMach.m \
    ../scan-owner/ScanOwnerIdentityConfiguration.m \
    ../scan-owner/ScanOwnerKeychainConfiguration.m \
    ../scan-owner/ScanOwnerForegroundStartUnavailable.m \
    ../scan-owner/ScanOwnerOriginalUnavailable.m \
    ../scan-owner/ScanOwnerConfigurationUnavailable.m \
    ../mach-receipt-candidate/MachReceipt.c \
    ../mach-receipt-candidate/OwnerSessionReply.c

# 所有框架
OpenHCDemo_FRAMEWORKS = \
    UIKit \
    Foundation \
    CoreFoundation \
    CoreGraphics \
    QuartzCore \
    VideoToolbox \
    CoreMedia \
    CoreVideo \
    AVFoundation \
    OpenHCBridge

# Bridge framework 路径
OPENHC_BRIDGE_FRAMEWORK_DIR ?= $(THEOS_PROJECT_DIR)/../../artifacts/iosArm64

# 编译 flags
OpenHCDemo_CFLAGS = \
    -F$(OPENHC_BRIDGE_FRAMEWORK_DIR) \
    -DOPENHC_RECEIVER_PROJECTION_CONSUMER \
    -DOHC_FOREGROUND_ORIGINAL_START \
    -DOHC_MACH_OWNER_CLIENT_ONLY \
    -DOPENHC_MACH_RENDEZVOUS_IDENTITY \
    -DOPENHC_MACH_OWNER_SESSION \
    -DOPENHC_DEMO_BUILD

OpenHCDemo_LDFLAGS = -F$(OPENHC_BRIDGE_FRAMEWORK_DIR)
OpenHCDemo_OBJCFLAGS = -fobjc-arc

include $(THEOS_MAKE_PATH)/application.mk

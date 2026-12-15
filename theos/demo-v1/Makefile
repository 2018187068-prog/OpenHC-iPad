ARCHS = arm64
TARGET = iphone:clang:latest:15.0
THEOS_PACKAGE_SCHEME = rootless
THEOS_INSTALL_PREFIX = /var/jb
THEOS_PACKAGE_INSTALL_PREFIX = /var/jb
THEOS_PLATFORM_DEB_COMPRESSION_TYPE = xz

include $(THEOS)/makefiles/common.mk
override _THEOS_PLATFORM_DPKG_DEB := $(THEOS_PROJECT_DIR)/../../scripts/scan-demo-dpkg-deb.sh

include ../demo-local/Sources.mk

APPLICATION_NAME = OpenHCDemo
OpenHCDemo_FILES = main.m DemoViewController.m DemoHotspotSettings.m \
    ../scan-ui/ScanQRCode.m ../scan-ui/ScanQRBitmap.c ../scan-ui/vendor/qrcodegen/qrcodegen.c \
    ../scan-ui/OHCProjectionSurface.m ../scan-owner/ScanOwnerForeground.m \
    ../scan-owner/OHCForegroundVideoPipe.m ../scan-owner/ScanVideoChannel.c ../OHCAppleVideoSink.m \
    $(OHC_DEMO_LOCAL_APP)
OpenHCDemo_FRAMEWORKS = UIKit Foundation CoreFoundation CoreGraphics QuartzCore AVFoundation VideoToolbox CoreMedia CoreVideo AudioToolbox Security LocalAuthentication OpenHCBridge
OpenHCDemo_CFLAGS = -I../demo-local -I../scan-ui -I../scan-owner -F$(OPENHC_BRIDGE_FRAMEWORK_DIR) \
    -Wall -Wextra -Werror
OpenHCDemo_LDFLAGS = -F$(OPENHC_BRIDGE_FRAMEWORK_DIR)
OpenHCDemo_OBJCFLAGS = -fobjc-arc
OpenHCDemo_INSTALL_PATH = /Applications
OpenHCDemo_RESOURCE_DIRS = Resources
# Keep the runtime peer identity and give the App only its own default Keychain group.
OpenHCDemo_CODESIGN_FLAGS = -S$(THEOS_PROJECT_DIR)/AppEntitlements.plist -Iorg.openhc.demo-v1

TOOL_NAME = openhc-demo-launcher openhc-demo-guard openhc-demo-observer openhc-demo-owner
openhc-demo-launcher_FILES = $(OHC_DEMO_LOCAL_LAUNCHER)
openhc-demo-guard_FILES = $(OHC_DEMO_LOCAL_GUARD)
openhc-demo-observer_FILES = $(OHC_DEMO_LOCAL_OBSERVER)
openhc-demo-owner_FILES = $(OHC_DEMO_LOCAL_OWNER)
openhc-demo-launcher_CFLAGS = -I../demo-local -Wall -Wextra -Werror
openhc-demo-guard_CFLAGS = -I../demo-local -Wall -Wextra -Werror
openhc-demo-observer_CFLAGS = -I../demo-local $(OHC_DEMO_LOCAL_OBSERVER_FLAGS) -Wall -Wextra -Werror
openhc-demo-owner_CFLAGS = -I../demo-local -I../scan-owner -F$(OPENHC_BRIDGE_FRAMEWORK_DIR) \
    $(OHC_DEMO_LOCAL_OWNER_FLAGS) -DOHC_DEMO_KEYCHAIN_ACCESS_GROUP=\"$(OHC_DEMO_KEYCHAIN_ACCESS_GROUP)\" \
    -Wall -Wextra -Werror
openhc-demo-launcher_LDFLAGS = -F$(OPENHC_BRIDGE_FRAMEWORK_DIR)
openhc-demo-guard_LDFLAGS = -F$(OPENHC_BRIDGE_FRAMEWORK_DIR)
openhc-demo-observer_LDFLAGS = -F$(OPENHC_BRIDGE_FRAMEWORK_DIR)
openhc-demo-owner_LDFLAGS = -F$(OPENHC_BRIDGE_FRAMEWORK_DIR) $(OHC_DEMO_LOCAL_OWNER_LDFLAGS)
openhc-demo-launcher_FRAMEWORKS = Foundation CoreFoundation Security
openhc-demo-guard_FRAMEWORKS = Foundation CoreFoundation Security
openhc-demo-observer_FRAMEWORKS = Foundation CoreFoundation Security
openhc-demo-owner_FRAMEWORKS = $(OHC_DEMO_LOCAL_OWNER_FRAMEWORKS)
openhc-demo-observer_OBJCFLAGS = -fobjc-arc
openhc-demo-owner_OBJCFLAGS = -fobjc-arc
openhc-demo-launcher_INSTALL_PATH = /usr/libexec/openhc-demo-v1
openhc-demo-guard_INSTALL_PATH = /usr/libexec/openhc-demo-v1
openhc-demo-observer_INSTALL_PATH = /usr/libexec/openhc-demo-v1
openhc-demo-owner_INSTALL_PATH = /usr/libexec/openhc-demo-v1
openhc-demo-launcher_CODESIGN_FLAGS = -S
openhc-demo-guard_CODESIGN_FLAGS = -S
ifeq ($(OHC_DEMO_DEVICE_CANDIDATE),1)
openhc-demo-observer_CODESIGN_FLAGS = -S$(THEOS_PROJECT_DIR)/HotspotEntitlements.plist
else
openhc-demo-observer_CODESIGN_FLAGS = -S
endif
openhc-demo-owner_CODESIGN_FLAGS = -S

# Backend-built fixed-FD daemon input. The package script installs this binary
# after the Theos role build and audits its hash against the supplied input.
DEMO_V1_BTDAEMON_INSTALL_PATH = /usr/libexec/openhc-demo-v1/OpenHC-BTdaemon

include $(THEOS_MAKE_PATH)/application.mk
include $(THEOS_MAKE_PATH)/tool.mk
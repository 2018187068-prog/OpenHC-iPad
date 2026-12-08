ARCHS = arm64
TARGET = iphone:clang:latest:15.0
THEOS_PACKAGE_SCHEME = rootless
THEOS_PLATFORM_DEB_COMPRESSION_TYPE = xz

include $(THEOS)/makefiles/common.mk

# Match scan-ui's root-owned rootless archive layout.
override _THEOS_PLATFORM_DPKG_DEB := $(THEOS_PROJECT_DIR)/../../scripts/scan-demo-dpkg-deb.sh

APPLICATION_NAME = OpenHCDemo
# Read-only controller observation. No radio command or owner authority.
OpenHCDemo_FILES = main.m ScanLocalControllerIdentity.c
OpenHCDemo_FRAMEWORKS = UIKit Foundation CoreFoundation
OpenHCDemo_CFLAGS = -Wall -Wextra -Werror
OpenHCDemo_OBJCFLAGS = -fobjc-arc

include $(THEOS_MAKE_PATH)/application.mk

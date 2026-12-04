ARCHS = arm64
TARGET = iphone:clang:latest:15.0
THEOS_PACKAGE_SCHEME = rootless
THEOS_PLATFORM_DEB_COMPRESSION_TYPE = xz
include $(THEOS)/makefiles/common.mk
override _THEOS_PLATFORM_DPKG_DEB := $(THEOS_PROJECT_DIR)/../../scripts/scan-demo-dpkg-deb.sh

LIBRARY_NAME = libopenhcplatformstatus
libopenhcplatformstatus_FILES = PlatformStatusPlugin.c PlatformStatusCore.c
libopenhcplatformstatus_CFLAGS = -Wall -Wextra -Werror -fvisibility=hidden
libopenhcplatformstatus_INSTALL_PATH = /usr/lib

include $(THEOS_MAKE_PATH)/library.mk

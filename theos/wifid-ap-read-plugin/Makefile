ARCHS = arm64
TARGET = iphone:clang:latest:15.0
THEOS_PACKAGE_SCHEME = rootless
THEOS_PLATFORM_DEB_COMPRESSION_TYPE = xz
include $(THEOS)/makefiles/common.mk
override _THEOS_PLATFORM_DPKG_DEB := $(THEOS_PROJECT_DIR)/../../scripts/scan-demo-dpkg-deb.sh

TWEAK_NAME = OpenHCAPRead
OpenHCAPRead_FILES = Plugin.c Probe.c Local.c
OpenHCAPRead_CFLAGS = -std=c11 -Wall -Wextra -Werror -fvisibility=hidden

TOOL_NAME = openhc-ap-read
openhc-ap-read_FILES = Reader.c Local.c
openhc-ap-read_CFLAGS = -std=c11 -Wall -Wextra -Werror -fvisibility=hidden
openhc-ap-read_INSTALL_PATH = /usr/libexec

include $(THEOS_MAKE_PATH)/tweak.mk
include $(THEOS_MAKE_PATH)/tool.mk

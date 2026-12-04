ARCHS = arm64
TARGET = iphone:clang:latest:15.0
THEOS_PACKAGE_SCHEME = rootless
THEOS_PLATFORM_DEB_COMPRESSION_TYPE = xz
include $(THEOS)/makefiles/common.mk
override _THEOS_PLATFORM_DPKG_DEB := $(THEOS_PROJECT_DIR)/../../scripts/scan-demo-dpkg-deb.sh

# Standalone observation package; no automatically discovered job or maintainer scripts.
TOOL_NAME = openhc-no-radio-job-probe
openhc-no-radio-job-probe_FILES = JobProbe.c
openhc-no-radio-job-probe_INSTALL_PATH = /usr/libexec/openhc-no-radio-once
openhc-no-radio-job-probe_CFLAGS = -Wall -Wextra -Werror
include $(THEOS_MAKE_PATH)/tool.mk

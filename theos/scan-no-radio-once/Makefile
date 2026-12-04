ARCHS = arm64
TARGET = iphone:clang:latest:15.0
THEOS_PACKAGE_SCHEME = rootless
include $(THEOS)/makefiles/common.mk

# Build-only standalone probe. No control, layout, job or deployed package.
TOOL_NAME = openhc-no-radio-job-probe
openhc-no-radio-job-probe_FILES = JobProbe.c
openhc-no-radio-job-probe_CFLAGS = -Wall -Wextra -Werror
include $(THEOS_MAKE_PATH)/tool.mk

ARCHS = arm64
TARGET = iphone:clang:latest:15.0
THEOS_PACKAGE_SCHEME = rootless

include $(THEOS)/makefiles/common.mk

TOOL_NAME = openhc-bridge-check
openhc-bridge-check_FILES = main.m platform-probe.m ownership-probe.m session-owner-probe.c btstack-probe.c fe35-control-bridge.m OHCAppleSpeakerSink.m fe35-bridge-smoke.m
openhc-bridge-check_FRAMEWORKS = Foundation OpenHCBridge AVFoundation AudioToolbox
openhc-bridge-check_CFLAGS = -F$(THEOS_PROJECT_DIR)/../artifacts/iosArm64
openhc-bridge-check_LDFLAGS = -F$(THEOS_PROJECT_DIR)/../artifacts/iosArm64
openhc-bridge-check_OBJCFLAGS = -fobjc-arc
openhc-bridge-check_INSTALL_PATH = /usr/bin

include $(THEOS_MAKE_PATH)/tool.mk

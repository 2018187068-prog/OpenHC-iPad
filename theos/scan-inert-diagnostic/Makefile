ARCHS = arm64
TARGET = iphone:clang:latest:15.0
THEOS_PACKAGE_SCHEME = rootless
THEOS_PLATFORM_DEB_COMPRESSION_TYPE = xz
include $(THEOS)/makefiles/common.mk

# Normalize archive ownership instead of retaining Darwin builder IDs.
override _THEOS_PLATFORM_DPKG_DEB := $(THEOS_PROJECT_DIR)/../../scripts/scan-demo-dpkg-deb.sh

# Standalone target. No production client, grant, authority, bridge, job,
# entitlements file, maintainer scripts, or automatic device install.
APPLICATION_NAME = OpenHCInertDiagnostic
OpenHCInertDiagnostic_FILES = InertUIKit.m InertDeniedLinks.m InertProcess.c ../scan-ui/ReceiverController.m
OpenHCInertDiagnostic_FRAMEWORKS = UIKit Foundation QuartzCore
OpenHCInertDiagnostic_CFLAGS = -DID_PARENT_ONLY
OpenHCInertDiagnostic_OBJCFLAGS = -fobjc-arc
TOOL_NAME = openhc-inert-child
openhc-inert-child_FILES = InertChild.c InertProcess.c
openhc-inert-child_CFLAGS = -DID_CHILD_ONLY
openhc-inert-child_INSTALL_PATH = /usr/libexec/openhc-inert-diagnostic
include $(THEOS_MAKE_PATH)/application.mk
include $(THEOS_MAKE_PATH)/tool.mk

ARCHS = arm64
TARGET = iphone:clang:latest:15.0
# Rootless package placement only; do not add Theos rootless module linker paths.
THEOS_PACKAGE_SCHEME =
THEOS_PACKAGE_INSTALL_PREFIX = /var/jb
THEOS_PLATFORM_DEB_COMPRESSION_TYPE = xz
include $(THEOS)/makefiles/common.mk

override _THEOS_PLATFORM_DPKG_DEB := $(THEOS_PROJECT_DIR)/../../scripts/scan-demo-dpkg-deb.sh

APPLICATION_NAME = OpenHCLocalSessionIPad
OpenHCLocalSessionIPad_FILES = main.m ../scan-ui/ReceiverController.m ../scan-ui/LocalSessionService.m
OpenHCLocalSessionIPad_FRAMEWORKS = UIKit Foundation QuartzCore
OpenHCLocalSessionIPad_CFLAGS = -DOPENHC_LOCAL_SESSION_DEVICE_CANDIDATE
OpenHCLocalSessionIPad_OBJCFLAGS = -fobjc-arc
include $(THEOS_MAKE_PATH)/application.mk

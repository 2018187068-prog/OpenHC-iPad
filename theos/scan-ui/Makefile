ARCHS = arm64
TARGET = iphone:clang:latest:15.0
THEOS_PACKAGE_SCHEME = rootless
# Native dpkg removed lzma output; Theos deb.mk exposes this compression knob.
THEOS_PLATFORM_DEB_COMPRESSION_TYPE = xz

include $(THEOS)/makefiles/common.mk

# Explicit archive writer: Darwin dm.pl otherwise preserves the builder IDs.
override _THEOS_PLATFORM_DPKG_DEB := $(THEOS_PROJECT_DIR)/../../scripts/scan-demo-dpkg-deb.sh

APPLICATION_NAME = OpenHCScanProbe
OpenHCScanProbe_FILES = main.m ReceiverController.m HotspotReadiness.c ../scan-owner/ScanOwnerForeground.m ../scan-owner/ScanOwnerForegroundMach.m ../scan-owner/ScanOwnerForegroundStartUnavailable.m ../mach-receipt-candidate/MachReceipt.c ../mach-receipt-candidate/OwnerSessionReply.c ScanQRCode.m ScanQRBitmap.c vendor/qrcodegen/qrcodegen.c ../OHCAppleVideoSink.m OHCProjectionSurface.m ../scan-owner/OHCForegroundVideoPipe.m ../scan-owner/ScanVideoChannel.c
OpenHCScanProbe_FRAMEWORKS = UIKit Foundation CoreFoundation CoreGraphics QuartzCore OpenHCBridge VideoToolbox CoreMedia CoreVideo AVFoundation
OPENHC_BRIDGE_FRAMEWORK_DIR ?= $(THEOS_PROJECT_DIR)/../../artifacts/iosArm64
OpenHCScanProbe_CFLAGS = -F$(OPENHC_BRIDGE_FRAMEWORK_DIR) -DOPENHC_RECEIVER_PROJECTION_CONSUMER -DOHC_FOREGROUND_ORIGINAL_START -DOHC_MACH_OWNER_CLIENT_ONLY -DOPENHC_MACH_RENDEZVOUS_IDENTITY -DOPENHC_MACH_OWNER_SESSION
OpenHCScanProbe_LDFLAGS = -F$(OPENHC_BRIDGE_FRAMEWORK_DIR)
OpenHCScanProbe_OBJCFLAGS = -fobjc-arc

# Actual Start IPC client; still denied until independent device providers and
# an authorized receiver configuration are present. No policy/key fallback.
ifeq ($(OPENHC_P1_START_LINK),1)
ifeq ($(strip $(OPENHC_START_POLICY_INCLUDE_DIR)),)
$(error OPENHC_START_POLICY_INCLUDE_DIR must contain independently supplied StartTrustPolicyKey.h)
endif
OpenHCScanProbe_FILES := $(filter-out ../scan-owner/ScanOwnerForegroundStartUnavailable.m,$(OpenHCScanProbe_FILES))
OpenHCScanProbe_FILES += ../scan-owner/ScanOwnerForegroundStartMach.m ../mach-receipt-candidate/StartIngressMach.c ../mach-receipt-candidate/StartTrustPolicy.c ../scan-owner/ScanPrivateStackPeerIdentity.c ../scan-owner/ScanPrivateStackPeerIdentityDarwin.c
OpenHCScanProbe_CFLAGS += -DOHC_FOREGROUND_DEVICE_START_REQUEST -I$(OPENHC_START_POLICY_INCLUDE_DIR)
OpenHCScanProbe_FRAMEWORKS += Security
endif

include $(THEOS_MAKE_PATH)/application.mk

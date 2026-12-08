ARCHS = arm64
TARGET = iphone:clang:latest:15.0
THEOS_PACKAGE_SCHEME = rootless
THEOS_PLATFORM_DEB_COMPRESSION_TYPE = xz
include $(THEOS)/makefiles/common.mk
override _THEOS_PLATFORM_DPKG_DEB := $(THEOS_PROJECT_DIR)/../../scripts/scan-demo-dpkg-deb.sh

# Separate explicitly denied candidate package. No job, postinst, grant, config
# or test authority. Manual installation/execution is NOT authorized by build.
TOOL_NAME = openhc-scan-owner openhc-native-guard openhc-native-launcher
OHC_OWNER_SOURCE = ../scan-owner
OHC_OWNER_COMMON = $(OHC_OWNER_SOURCE)/ScanNativeRecoveryCandidate.c $(OHC_OWNER_SOURCE)/ScanNativeFixedCandidate.c $(OHC_OWNER_SOURCE)/ScanNativeAuthorityUnavailable.c $(OHC_OWNER_SOURCE)/ScanPrivateDescriptors.c $(OHC_OWNER_SOURCE)/ScanRecoveryRecord.c $(OHC_OWNER_SOURCE)/ScanRecoveryJournal.c $(OHC_OWNER_SOURCE)/ScanStartRoleIssuer.c $(OHC_OWNER_SOURCE)/ScanLeaseChannel.c $(OHC_OWNER_SOURCE)/ScanLeaseProtocol.c
OHC_OWNER_CONFIG = $(OHC_OWNER_SOURCE)/ScanOwnerConfiguration.m
OHC_OWNER_CONFIG_UNAVAILABLE = $(OHC_OWNER_SOURCE)/ScanOwnerConfigurationUnavailable.m
OHC_OWNER_CONFIG_PROVIDER = $(OHC_OWNER_CONFIG_UNAVAILABLE)
openhc-scan-owner_FILES = $(OHC_OWNER_COMMON) $(OHC_OWNER_CONFIG) $(OHC_OWNER_CONFIG_PROVIDER) $(OHC_OWNER_SOURCE)/ScanOwnerIdentityConfiguration.m $(OHC_OWNER_SOURCE)/ScanLocalControllerIdentity.c $(OHC_OWNER_SOURCE)/ScanOwnerCandidateMain.m $(OHC_OWNER_SOURCE)/ScanOwnerAssembly.m $(OHC_OWNER_SOURCE)/ScanOwnerOriginal.c $(OHC_OWNER_SOURCE)/ScanOwnerOriginalUnavailable.c $(OHC_OWNER_SOURCE)/ScanOwner.c $(OHC_OWNER_SOURCE)/ScanOwnerPeer.c $(OHC_OWNER_SOURCE)/ScanOwnerRuntime.m $(OHC_OWNER_SOURCE)/ScanProcessLeaseAdapter.m $(OHC_OWNER_SOURCE)/ScanLeaseOriginal.c $(OHC_OWNER_SOURCE)/ScanVideoChannel.c $(OHC_OWNER_SOURCE)/OHCForegroundVideoPipe.m ../fe35-control-bridge.m ../OHCAppleSpeakerSink.m ../OHCAppleVideoSink.m ../btstack-probe.c
openhc-native-guard_FILES = $(OHC_OWNER_COMMON) $(OHC_OWNER_CONFIG) $(OHC_OWNER_CONFIG_UNAVAILABLE) $(OHC_OWNER_SOURCE)/ScanNativeGuardCandidateMain.c $(OHC_OWNER_SOURCE)/ScanNativeLease.c $(OHC_OWNER_SOURCE)/ScanRecoveryObserverChannel.c $(OHC_OWNER_SOURCE)/ScanRecoveryObserverAdapter.c $(OHC_OWNER_SOURCE)/ScanGuardForegroundHandoff.c
OHC_MACH_SOURCE = ../mach-receipt-candidate
openhc-native-launcher_FILES = $(OHC_OWNER_COMMON) $(OHC_OWNER_SOURCE)/ScanNativeLauncherCandidateMain.c $(OHC_OWNER_SOURCE)/ScanFixedLauncherForeground.c $(OHC_OWNER_SOURCE)/ScanFixedLauncherForegroundUnavailable.c $(OHC_OWNER_SOURCE)/ScanGuardForegroundHandoff.c $(OHC_OWNER_SOURCE)/ScanRecoveryObserverAdapter.c $(OHC_MACH_SOURCE)/OwnerSessionGrant.c $(OHC_MACH_SOURCE)/OwnerSessionReply.c $(OHC_MACH_SOURCE)/MachReceipt.c $(OHC_MACH_SOURCE)/ReceiptIdentity.c
OPENHC_BRIDGE_FRAMEWORK_DIR ?= $(THEOS_PROJECT_DIR)/../../artifacts/iosArm64
openhc-scan-owner_CFLAGS = -F$(OPENHC_BRIDGE_FRAMEWORK_DIR) -Wall -Wextra -Werror
openhc-native-guard_CFLAGS = -DOHC_GUARD_DIRECT_OWNER -DOHC_GUARD_FOREGROUND_HANDOFF -F$(OPENHC_BRIDGE_FRAMEWORK_DIR) -Wall -Wextra -Werror
openhc-native-launcher_CFLAGS = -DOHC_FIXED_LAUNCHER_FOREGROUND -DOHC_FIXED_OWNER_GRANT -DOHC_OWNER_GRANT_GUARD_HANDOFF -DOPENHC_MACH_OWNER_SESSION -DOPENHC_MACH_RENDEZVOUS_IDENTITY -DOPENHC_MACH_RENDEZVOUS_RESPONDER -Wall -Wextra -Werror
openhc-scan-owner_OBJCFLAGS = -fobjc-arc
openhc-native-guard_OBJCFLAGS = -fobjc-arc
openhc-scan-owner_LDFLAGS = -F$(OPENHC_BRIDGE_FRAMEWORK_DIR)
openhc-native-guard_LDFLAGS = -F$(OPENHC_BRIDGE_FRAMEWORK_DIR)
openhc-scan-owner_FRAMEWORKS = Foundation CoreFoundation OpenHCBridge QuartzCore VideoToolbox CoreMedia CoreVideo AVFoundation AudioToolbox
openhc-native-guard_FRAMEWORKS = Foundation OpenHCBridge
openhc-scan-owner_INSTALL_PATH = /usr/libexec/openhc-owner-candidate
openhc-native-guard_INSTALL_PATH = /usr/libexec/openhc-owner-candidate
openhc-native-launcher_INSTALL_PATH = /usr/libexec/openhc-owner-candidate

# P1 production-shaped IPC/exec linkage with explicit unavailable device
# authority. This builds the path; it is not permission to install or Start.
# Preserve all core foreground, audio, touch and original-deadline inputs.
ifeq ($(OPENHC_P1_START_LINK),1)
ifeq ($(strip $(OPENHC_START_POLICY_INCLUDE_DIR)),)
$(error OPENHC_START_POLICY_INCLUDE_DIR must contain independently supplied StartTrustPolicyKey.h)
endif
OHC_P1_NETWORK = $(OHC_OWNER_SOURCE)/ScanDeviceNearbyNetwork.m $(OHC_OWNER_SOURCE)/ScanDeviceNearbyNetworkPlatformUnavailable.m \
    $(OHC_OWNER_SOURCE)/ScanHotspotMIS.m $(OHC_OWNER_SOURCE)/ScanHotspotLifecycle.c
OHC_OWNER_CONFIG_PROVIDER = $(OHC_OWNER_SOURCE)/ScanDeviceOwnerConfiguration.m $(OHC_P1_NETWORK)
OHC_P1_PEER = $(OHC_OWNER_SOURCE)/ScanPrivateStackPeerIdentity.c $(OHC_OWNER_SOURCE)/ScanPrivateStackPeerIdentityDarwin.c
OHC_P1_EXEC = $(OHC_OWNER_SOURCE)/ScanGuardExecBootstrap.c $(OHC_OWNER_SOURCE)/ScanGuardExecCustody.c $(OHC_OWNER_SOURCE)/ScanPrivateStackIssuer.c
OHC_P1_RELEASE = $(OHC_OWNER_SOURCE)/ScanOwnerExecRelease.c $(OHC_OWNER_SOURCE)/ScanOwnerExecReleaseUnavailable.c $(OHC_OWNER_SOURCE)/ScanPrivateStackOwnerChannel.c
OHC_P1_POLICY = $(OHC_MACH_SOURCE)/StartTrustPolicy.c
OHC_P1_KEYCHAIN = $(OHC_OWNER_SOURCE)/ScanOwnerKeychainIdentity.m
OHC_P1_KEYCHAIN_FLAGS = -DOHC_START_RECEIVER_KEYCHAIN_CHECK
ifneq ($(strip $(OPENHC_START_KEYCHAIN_ACCESS_GROUP)),)
OHC_P1_KEYCHAIN_FLAGS += -DOHC_START_KEYCHAIN_ACCESS_GROUP='"$(OPENHC_START_KEYCHAIN_ACCESS_GROUP)"'
endif
openhc-native-launcher_FILES += $(OHC_P1_KEYCHAIN)
openhc-native-launcher_OBJCFLAGS += -fobjc-arc $(OHC_P1_KEYCHAIN_FLAGS)
openhc-native-guard_FILES += $(OHC_P1_KEYCHAIN) $(OHC_OWNER_SOURCE)/ScanOwnerIdentityConfiguration.m $(OHC_OWNER_SOURCE)/ScanLocalControllerIdentity.c $(OHC_OWNER_SOURCE)/ScanOwnerProtectedTrust.m
openhc-native-guard_OBJCFLAGS += $(OHC_P1_KEYCHAIN_FLAGS) -DOHC_START_GUARD_RECEIVER_PREFLIGHT -DOHC_GUARD_EXEC_CUSTODY
ifneq ($(strip $(OPENHC_START_RECEIVER_TARGET_SHA256)),)
openhc-native-guard_OBJCFLAGS += -DOHC_START_RECEIVER_TARGET_SHA256='"$(OPENHC_START_RECEIVER_TARGET_SHA256)"'
endif
openhc-scan-owner_OBJCFLAGS += $(OHC_P1_KEYCHAIN_FLAGS)
openhc-native-launcher_FILES += $(OHC_P1_PEER) $(OHC_P1_EXEC) $(OHC_P1_POLICY) $(OHC_MACH_SOURCE)/StartIngressMach.c $(OHC_OWNER_SOURCE)/ScanFixedLauncherCustody.c $(OHC_OWNER_SOURCE)/ScanPrivateStackIssuerLaunch.c $(OHC_OWNER_SOURCE)/ScanDeviceStartIngress.c $(OHC_OWNER_SOURCE)/ScanStartDeviceProfile.c $(OHC_OWNER_SOURCE)/ScanStartDevicePlatformUnavailable.c
OHC_P1_SESSION = $(OHC_OWNER_SOURCE)/ScanDevicePrivateStackRoot.c $(OHC_OWNER_SOURCE)/ScanPrivateStackSessionCreate.c
openhc-native-launcher_FILES += $(OHC_OWNER_SOURCE)/ScanStartObserver.c $(OHC_OWNER_SOURCE)/ScanRecoveryObserverChannel.c $(OHC_P1_SESSION) $(OHC_OWNER_SOURCE)/ScanTargetRecoveryFacts.c $(OHC_OWNER_SOURCE)/ScanPrivateStackObservation.c $(OHC_OWNER_SOURCE)/ScanPrivateStackEndpoint.c
TOOL_NAME += openhc-start-observer
openhc-start-observer_CODESIGN_FLAGS = -S
openhc-start-observer_INSTALL_PATH = /usr/libexec/openhc-owner-candidate
openhc-start-observer_CFLAGS = -DOHC_START_RECOVERY_SERVICE -I$(OPENHC_START_POLICY_INCLUDE_DIR) -Wall -Wextra -Werror
openhc-start-observer_FRAMEWORKS = Security CoreFoundation
openhc-start-observer_FILES = $(OHC_OWNER_COMMON) $(OHC_P1_SESSION) $(OHC_P1_PEER) $(OHC_P1_POLICY) $(OHC_OWNER_SOURCE)/ScanStartObserverMain.c $(OHC_OWNER_SOURCE)/ScanTargetRecoveryFacts.c \
    $(OHC_OWNER_SOURCE)/ScanRecoveryObserverChannel.c \
    $(OHC_OWNER_SOURCE)/ScanPrivateStackObservation.c \
    $(OHC_OWNER_SOURCE)/ScanPrivateStackEndpoint.c
openhc-native-launcher_CFLAGS += -DOHC_FIXED_LAUNCHER_EXEC_CUSTODY -DOHC_START_LAUNCHER_ROLES -I$(OPENHC_START_POLICY_INCLUDE_DIR)
openhc-native-launcher_FRAMEWORKS += Foundation CoreFoundation Security LocalAuthentication
openhc-native-guard_FILES += $(OHC_P1_PEER) $(OHC_P1_EXEC) $(OHC_P1_RELEASE) $(OHC_P1_POLICY) $(OHC_OWNER_SOURCE)/ScanDeviceGuardCustody.c $(OHC_OWNER_SOURCE)/ScanOnDemandFacts.c $(OHC_OWNER_SOURCE)/ScanOnDemandGuard.c $(OHC_OWNER_SOURCE)/ScanOnDemandGuardUnavailable.c $(OHC_OWNER_SOURCE)/ScanOnDemandJournal.c $(OHC_P1_SESSION)
openhc-native-guard_FILES += $(OHC_OWNER_SOURCE)/ScanRecoveryPreparation.c \
    $(OHC_OWNER_SOURCE)/ScanPrivateStackLifecycle.c \
    $(OHC_OWNER_SOURCE)/ScanPrivateStackChild.c \
    $(OHC_OWNER_SOURCE)/ScanPrivateStackChildIdentity.c \
    $(OHC_OWNER_SOURCE)/ScanPrivateStackGuardChannel.c
openhc-native-guard_CFLAGS += -DOHC_GUARD_ON_DEMAND_CANDIDATE -DOHC_GUARD_EXEC_CUSTODY -DOHC_GUARD_PRIVATE_STACK_EXEC -DOHC_GUARD_PRIVATE_OWNER_RELEASE -DOHC_OWNER_EXEC_CONFIG_CUSTODY -DOHC_START_GUARD_ROLES -DOHC_START_RECEIVER_KEYCHAIN_IMPORT -I$(OPENHC_START_POLICY_INCLUDE_DIR)
openhc-native-guard_FRAMEWORKS += CoreFoundation Security LocalAuthentication
openhc-scan-owner_FILES += $(OHC_OWNER_SOURCE)/ScanHotspotNeighbor.c $(OHC_OWNER_SOURCE)/ScanHotspotRadio.c $(OHC_P1_PEER) $(OHC_P1_SESSION) $(OHC_OWNER_SOURCE)/ScanPrivateStackEndpoint.c $(OHC_OWNER_SOURCE)/ScanOwnerExecRelease.c $(OHC_OWNER_SOURCE)/ScanDeviceOwnerCustody.c $(OHC_P1_POLICY) \
    $(OHC_OWNER_SOURCE)/ScanOwnerKeychainIdentity.m \
    $(OHC_OWNER_SOURCE)/ScanOwnerKeychainConfiguration.m \
    $(OHC_OWNER_SOURCE)/ScanOwnerProtectedTrust.m
openhc-scan-owner_FRAMEWORKS += Security LocalAuthentication
openhc-scan-owner_CFLAGS += -DOHC_OWNER_REQUIRE_PRIVATE_RELEASE -DOHC_OWNER_EXEC_CONFIG_CUSTODY -DOHC_OWNER_EXEC_IMPORT -I$(OPENHC_START_POLICY_INCLUDE_DIR)
endif
include $(THEOS_MAKE_PATH)/tool.mk

# Include from theos/demo-v1/Makefile. Separate executables; no P1 issuer sources.
OHC_DEMO_LOCAL := ../demo-local
OHC_DEMO_P1 := ../scan-owner
OHC_DEMO_LOCAL_LAUNCHER := $(addprefix $(OHC_DEMO_LOCAL)/,DemoLauncher.c DemoDarwin.c)
OHC_DEMO_LOCAL_GUARD := $(addprefix $(OHC_DEMO_LOCAL)/,DemoGuard.c DemoDarwin.c DemoLifecycle.c DemoHotspotRecovery.c)
OHC_DEMO_LOCAL_OBSERVER := $(addprefix $(OHC_DEMO_LOCAL)/,DemoObserver.c DemoDarwin.c DemoHotspotDiscovery.m) $(addprefix $(OHC_DEMO_P1)/,ScanHotspotRadio.c ScanTargetRecoveryFacts.c ScanLeaseChannel.c ScanLeaseProtocol.c ScanHotspotMIS.m)
OHC_DEMO_LOCAL_APP := $(OHC_DEMO_LOCAL)/DemoClient.c $(OHC_DEMO_LOCAL)/DemoDarwin.c
OHC_DEMO_LOCAL_OWNER := $(addprefix $(OHC_DEMO_LOCAL)/,DemoOwner.m DemoDarwin.c DemoNearbyNetwork.m DemoHotspotDiscovery.m) \
    $(addprefix $(OHC_DEMO_P1)/,ScanOwnerRuntime.m ScanOwner.c ScanOwnerPeer.c ScanOwnerOriginal.c \
        ScanOwnerOriginalUnavailable.c ScanNativeAuthorityUnavailable.c ScanNativeRecoveryCandidate.c ScanOwnerConfiguration.m \
        ScanOwnerConfigurationUnavailable.m ScanOwnerIdentityConfiguration.m ScanLocalControllerIdentity.c \
        ScanOwnerProtectedTrust.m ScanDeviceNearbyNetwork.m ScanDeviceNearbyNetworkPlatformUnavailable.m \
        ScanHotspotMIS.m ScanHotspotLifecycle.c ScanHotspotNeighbor.c ScanHotspotRadio.c \
        ScanLeaseChannel.c ScanLeaseProtocol.c ScanPrivateDescriptors.c ScanRecoveryRecord.c \
        ScanVideoChannel.c OHCForegroundVideoPipe.m) \
    ../fe35-control-bridge.m ../btstack-probe.c ../OHCAppleSpeakerSink.m ../OHCAppleVideoSink.m
OHC_DEMO_LOCAL_OWNER_FRAMEWORKS := Foundation CoreFoundation Security LocalAuthentication OpenHCBridge QuartzCore VideoToolbox CoreMedia CoreVideo AVFoundation AudioToolbox
OHC_DEMO_LOCAL_OWNER_FLAGS := -DOHC_DEMO_LOCAL_OWNER
OHC_DEMO_LOCAL_OBSERVER_FLAGS := -DOHC_DEMO_LOCAL_OBSERVER
OHC_DEMO_LOCAL_OWNER_LDFLAGS := -Wl,-dead_strip

#pragma once
#import <TargetConditionals.h>

#if defined(OPENHC_LOCAL_SESSION_DEVICE_CANDIDATE)
#if !TARGET_OS_IOS || TARGET_OS_SIMULATOR || TARGET_OS_MACCATALYST || !defined(__arm64__) || \
    defined(OPENHC_LOCAL_SESSION_CANDIDATE) || defined(OPENHC_RECEIVER_OWNER_SIM_FIXTURE) || \
    defined(OPENHC_SCAN_UI_TEST) || defined(OPENHC_LOCAL_SESSION_APP)
#error The local iPad candidate requires its own arm64 iOS device build.
#endif
#elif !TARGET_OS_SIMULATOR || !defined(OPENHC_LOCAL_SESSION_CANDIDATE)
#error The local session is unavailable outside its isolated candidate builds.
#endif

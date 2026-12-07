#import "ScanTargetHotspotBaseline.h"
#import <Foundation/Foundation.h>
#import <dispatch/dispatch.h>
#include <dlfcn.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

@protocol OHCSharingObserver <NSObject>
+ (id<OHCSharingObserver>)sharedManager;
- (void)getState:(int *)state andReason:(int *)reason;
@end

/* Values observed by the pinned Showcase receiver's MISManager integration. */
enum { SharingDisabled = 1022, SharingEnabled = 1023 };

static bool intPointerArgument(NSMethodSignature *signature, NSUInteger index) {
    const char *type = [signature getArgumentTypeAtIndex:index];
    if (type && (*type == 'o' || *type == 'N')) ++type;
    return type && (!strcmp(type, "^i") || !strcmp(type, "^I"));
}

ohc_target_hotspot_baseline ohc_target_hotspot_observe(void) {
    @autoreleasepool {
        @try {
            static dispatch_once_t loaded;
            static Class<OHCSharingObserver> managerClass;
            dispatch_once(&loaded, ^{
                if (dlopen("/System/Library/PreferenceBundles/WirelessModemSettings.bundle/"
                           "WirelessModemSettings", RTLD_LAZY | RTLD_LOCAL))
                    managerClass = NSClassFromString(@"MISManager");
            });
            if (![managerClass respondsToSelector:@selector(sharedManager)])
                return OHC_TARGET_HOTSPOT_UNKNOWN;
            id<OHCSharingObserver> manager = [managerClass sharedManager];
            NSMethodSignature *signature = [(NSObject *)manager methodSignatureForSelector:
                @selector(getState:andReason:)];
            if (signature.numberOfArguments != 4 || strcmp(signature.methodReturnType, @encode(void)) ||
                !intPointerArgument(signature, 2) || !intPointerArgument(signature, 3))
                return OHC_TARGET_HOTSPOT_UNKNOWN;

            int first = INT_MIN, firstReason = INT_MIN, second = INT_MIN, secondReason = INT_MIN;
            [manager getState:&first andReason:&firstReason];
            [manager getState:&second andReason:&secondReason];
            if (first != second || firstReason == INT_MIN || firstReason != secondReason)
                return OHC_TARGET_HOTSPOT_UNKNOWN;
            if (first == SharingDisabled) return OHC_TARGET_HOTSPOT_DISABLED;
            if (first == SharingEnabled) return OHC_TARGET_HOTSPOT_ENABLED;
        } @catch (__unused NSException *exception) {
            return OHC_TARGET_HOTSPOT_UNKNOWN;
        }
        return OHC_TARGET_HOTSPOT_UNKNOWN;
    }
}

#ifdef OHC_TARGET_HOTSPOT_DIAGNOSTIC
int main(void) {
    const ohc_target_hotspot_baseline state = ohc_target_hotspot_observe();
    const char *text = state == OHC_TARGET_HOTSPOT_ENABLED ? "ENABLED" :
        state == OHC_TARGET_HOTSPOT_DISABLED ? "DISABLED" : "UNKNOWN";
    printf("SCAN_TARGET_HOTSPOT_SETTING=%s;READ_ONLY;MIS_MANAGER\n", text);
    return state == OHC_TARGET_HOTSPOT_UNKNOWN ? 83 : 0;
}
#endif

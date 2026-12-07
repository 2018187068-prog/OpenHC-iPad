#import "../scan-owner/ScanOwnerForeground.h"
#import "../scan-ui/ScanQRCode.h"
#import "../scan-ui/HotspotReadiness.h"

/* The inherited view can ask for status, but this target never opens a plugin. */
ohc_platform_plugin_result ohc_platform_status_read_from_path(const char *path,
                                                              ohc_platform_status_snapshot *out) {
    (void)path;
    if (!out) return OHC_PLATFORM_PLUGIN_QUERY_FAILED;
    *out = (ohc_platform_status_snapshot){.bridge100_state = OHC_PLATFORM_BRIDGE_UNKNOWN};
    return OHC_PLATFORM_PLUGIN_MISSING;
}

/* Link-only denial seam. The unchanged receiver view can render and install
 * its targets; no actual foreground client, bridge, or issuer is linked. */
@implementation OHCScanOwnerForeground
+ (dispatch_block_t)connectProductionWithCompletion:(OHCScanOwnerConnectionCompletion)completion {
    return [self connectProductionWithStartCompletion:^(OHCScanOwnerForeground *client,ohc_start_error failure){
        (void)failure;completion(client);
    }];
}
+ (dispatch_block_t)connectProductionWithStartCompletion:(OHCScanOwnerStartCompletion)completion {
    /* Link-only denial; there is no transport in this target. */
    __block OHCScanOwnerStartCompletion callback=[completion copy];
    dispatch_async(dispatch_get_main_queue(),^{
        OHCScanOwnerStartCompletion result=callback;callback=nil;
        if(result)result(nil,OHC_START_ERROR_GENERIC);
    });
    return ^{callback=nil;};
}
+ (NSString *)productionBlockReason {return @"TEST ONLY — no production client linked";}
+ (void)queryProductionOwnerState:(void (^)(BOOL))result {if(result)result(YES);}
- (instancetype)initWithConnectedDescriptor:(int)fd {
    (void)fd;
    self=[super init];
    return nil;
}
- (void)discardUnstartedConnection {}
- (void)start {}
- (void)stop {}
- (void)background {}
@end
UIImage *OHCScanQRCode(NSString *text,NSInteger scale,NSInteger *width) {
    (void)text;(void)scale;(void)width;return nil;
}

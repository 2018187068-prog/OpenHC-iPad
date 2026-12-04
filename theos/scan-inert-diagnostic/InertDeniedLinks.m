#import "../scan-owner/ScanOwnerForeground.h"
#import "../scan-ui/ScanQRCode.h"

/* Link-only denial seam. The unchanged receiver view can render and install
 * its targets; no actual foreground client, bridge, or issuer is linked. */
@implementation OHCScanOwnerForeground
+ (instancetype)productionClient {return nil;}
+ (NSString *)productionBlockReason {return @"TEST ONLY — no production client linked";}
+ (void)queryProductionOwnerState:(void (^)(BOOL))result {if(result)result(YES);}
- (instancetype)initWithConnectedDescriptor:(int)fd {
    (void)fd;
    self=[super init];
    return nil;
}
- (void)start {}
- (void)stop {}
- (void)background {}
@end
UIImage *OHCScanQRCode(NSString *text,NSInteger scale,NSInteger *width) {
    (void)text;(void)scale;(void)width;return nil;
}

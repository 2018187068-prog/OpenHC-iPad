#import <UIKit/UIKit.h>
/* Receiver entry, distinct from the retained synthetic test carrier. No PIN,
 * address, path, environment switch or native admission input is accepted. */
@interface OHCReceiverController : UIViewController
@property(nonatomic, readonly) UILabel *statusLabel;
#ifndef OPENHC_LOCAL_SESSION_DEVICE_CANDIDATE
@property(nonatomic, readonly) UILabel *hotspotStatusLabel;
@property(nonatomic, readonly) UIButton *refreshHotspotButton;
@property(nonatomic, readonly) UIImageView *qrView;
@property(nonatomic, readonly) UILabel *pinLabel;
#endif
@property(nonatomic, readonly) UIButton *startButton;
@property(nonatomic, readonly) UIButton *stopButton;
#ifndef OPENHC_LOCAL_SESSION_DEVICE_CANDIDATE
- (void)refreshHotspotReadiness;
#ifdef OPENHC_SCAN_UI_TEST
- (void)refreshHotspotReadinessForTestingAtPluginPath:(NSString *)path;
#endif
#endif
#if defined(OPENHC_RECEIVER_PROJECTION_CONSUMER)
/* In controller-view coordinates; CGRectNull until a live frame is enqueued.
 * Geometry only: not a touch opt-in or evidence of a visible frame. */
- (CGRect)projectedVideoRect;
#endif
- (void)startReceiver;
- (void)stopReceiver;
- (void)invalidateForBackground;
- (void)resumeForeground;
@end
@interface OHCReceiverDelegate : UIResponder <UIApplicationDelegate>
@property(nonatomic, strong) UIWindow *window;
@property(nonatomic, strong) OHCReceiverController *controller;
@end

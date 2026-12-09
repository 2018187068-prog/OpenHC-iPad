#import <UIKit/UIKit.h>
#import "../scan-owner/ScanOwnerForeground.h"
#import "ScanQRCode.h"
#include "DemoClient.h"
#include <errno.h>
#include <unistd.h>

@interface OHCdemoAppDelegate : UIResponder <UIApplicationDelegate>
@property(nonatomic, strong) UIWindow *window;
@end

@interface DemoViewController : UIViewController
@end

@interface DemoViewController ()
@property(nonatomic, strong) UILabel *phaseLabel;
@property(nonatomic, strong) UILabel *errorLabel;
@property(nonatomic, strong) UILabel *pairingLabel;
@property(nonatomic, strong) UIImageView *qrView;
@property(nonatomic, strong) UIButton *startButton;
@property(nonatomic, strong) UIButton *stopButton;
@property(nonatomic, strong) UIView *videoView;
@property(nonatomic) int session;
@property(nonatomic) BOOL running;
@property(nonatomic) BOOL stopping;
@property(nonatomic) uint64_t generation;
@property(nonatomic, strong) OHCScanOwnerForeground *owner;
@end

@implementation DemoViewController

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = UIColor.systemBackgroundColor;
    self.title = @"OpenHC Demo";

    UIStackView *stack = [[UIStackView alloc] initWithFrame:CGRectZero];
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 12;
    stack.alignment = UIStackViewAlignmentFill;
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:stack];

    UILabel *(^label)(NSString *) = ^UILabel *(NSString *text) {
        UILabel *result = [UILabel new];
        result.text = text;
        result.numberOfLines = 0;
        result.font = [UIFont preferredFontForTextStyle:UIFontTextStyleBody];
        return result;
    };
    self.phaseLabel = label(@"阶段：IDLE");
    self.errorLabel = label(@"errno：0");
    self.pairingLabel = label(@"二维码：未就绪\nPIN：未就绪");
    [stack addArrangedSubview:self.phaseLabel];
    [stack addArrangedSubview:self.errorLabel];
    [stack addArrangedSubview:self.pairingLabel];

    self.qrView = [UIImageView new];
    self.qrView.contentMode = UIViewContentModeScaleAspectFit;
    self.qrView.backgroundColor = UIColor.whiteColor;
    self.qrView.hidden = YES;
    self.qrView.translatesAutoresizingMaskIntoConstraints = NO;
    [stack addArrangedSubview:self.qrView];
    [self.qrView.heightAnchor constraintEqualToConstant:220].active = YES;

    self.videoView = [UIView new];
    self.videoView.backgroundColor = UIColor.blackColor;
    self.videoView.translatesAutoresizingMaskIntoConstraints = NO;
    [stack addArrangedSubview:self.videoView];
    [self.videoView.heightAnchor constraintEqualToConstant:180].active = YES;

    UIStackView *buttons = [[UIStackView alloc] initWithFrame:CGRectZero];
    buttons.axis = UILayoutConstraintAxisHorizontal;
    buttons.spacing = 12;
    UIButton *start = [UIButton buttonWithType:UIButtonTypeSystem];
    [start setTitle:@"Start" forState:UIControlStateNormal];
    [start addTarget:self action:@selector(startPressed:) forControlEvents:UIControlEventTouchUpInside];
    UIButton *stop = [UIButton buttonWithType:UIButtonTypeSystem];
    [stop setTitle:@"Stop" forState:UIControlStateNormal];
    [stop addTarget:self action:@selector(stopPressed:) forControlEvents:UIControlEventTouchUpInside];
    self.startButton = start;
    self.stopButton = stop;
    [buttons addArrangedSubview:start];
    [buttons addArrangedSubview:stop];
    [stack addArrangedSubview:buttons];

    [NSLayoutConstraint activateConstraints:@[
        [stack.leadingAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.leadingAnchor constant:20],
        [stack.trailingAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.trailingAnchor constant:-20],
        [stack.topAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.topAnchor constant:20]
    ]];
    self.stopButton.enabled = NO;
}

- (void)updatePhase:(uint32_t)stage error:(int32_t)error child:(int32_t)child {
    dispatch_async(dispatch_get_main_queue(), ^{
        self.phaseLabel.text = [NSString stringWithFormat:@"阶段：%u", stage];
        self.errorLabel.text = [NSString stringWithFormat:@"errno：%d  child_status：%d", error, child];
    });
}

- (void)clearPairing {
    self.qrView.image = nil;
    self.qrView.hidden = YES;
    self.pairingLabel.text = @"二维码：未就绪\nPIN：未就绪";
}

- (void)adoptOwnerForEvent:(ohc_demo_event)event control:(int)control media:(int)media {
    if (control < 0 || media < 0) return;
    OHCScanOwnerForeground *owner = [OHCScanOwnerForeground adoptOriginalControlDescriptor:control
        mediaDescriptor:media binding:event.video maximumWidth:4096 maximumHeight:4096];
    if (!owner) return;
    self.owner = owner;
    __weak DemoViewController *weakSelf = self;
    owner.publication = ^(NSString *kind, uint64_t generation, NSString *qr, NSString *pin) {
        dispatch_async(dispatch_get_main_queue(), ^{
            DemoViewController *strongSelf = weakSelf;
            if (!strongSelf || !strongSelf.running || (strongSelf.generation && generation != strongSelf.generation)) return;
            if ([kind isEqualToString:@"PAIRING_READY"] && qr.length && pin.length) {
                UIImage *image = OHCScanQRCode(qr, 3, NULL);
                if (!image) return;
                strongSelf.qrView.image = image;
                strongSelf.qrView.hidden = NO;
                strongSelf.pairingLabel.text = [NSString stringWithFormat:@"二维码：已就绪\nPIN：%@", pin];
            } else if ([kind isEqualToString:@"CLEAR_PAIRING"] || [kind isEqualToString:@"WITHDRAWN"]) {
                [strongSelf clearPairing];
            }
        });
    };
    [owner start];
}

- (void)readLoop {
    int session = self.session;
    while (self.running) {
        ohc_demo_event event = {0};
        int ownerFds[2] = {-1, -1};
        int result = ohc_demo_client_read(session, &event, ownerFds, 250);
        if (result < 0) {
            int error = errno;
            if (error == ETIMEDOUT) continue;
            if (ownerFds[0] >= 0) close(ownerFds[0]);
            if (ownerFds[1] >= 0) close(ownerFds[1]);
            close(session);
            dispatch_async(dispatch_get_main_queue(), ^{
                if (self.running) {
                    [self updatePhase:event.stage error:error child:event.child_status];
                    [self finishSessionWithStatus:@"阶段：读取失败"];
                }
            });
            return;
        }
        if (result == 0) {
            close(session);
            dispatch_async(dispatch_get_main_queue(), ^{
                if (self.running) [self finishSessionWithStatus:@"阶段：连接已结束"];
            });
            return;
        }
        [self updatePhase:event.stage error:event.error child:event.child_status];
        if (event.stage == OHC_DEMO_STAGE_OWNER_CONNECTED && ownerFds[0] >= 0 && ownerFds[1] >= 0) {
            int controlFD = ownerFds[0];
            int mediaFD = ownerFds[1];
            dispatch_async(dispatch_get_main_queue(), ^{
                if (self.running && !self.stopping) {
                    [self adoptOwnerForEvent:event control:controlFD media:mediaFD];
                } else {
                    close(controlFD);
                    close(mediaFD);
                }
            });
        }
        if (event.stage == OHC_DEMO_STAGE_IDLE || event.stage == OHC_DEMO_STAGE_RECOVERY_REQUIRED) {
            dispatch_async(dispatch_get_main_queue(), ^{
                if (self.running) [self finishSessionWithStatus:event.stage == OHC_DEMO_STAGE_IDLE ? @"阶段：IDLE" : @"阶段：RECOVERY_REQUIRED"];
            });
            return;
        }
    }
}

- (void)startPressed:(id)sender {
    (void)sender;
    if (self.running) return;
    [self clearPairing];
    int session = ohc_demo_client_start();
    if (session < 0) {
        self.phaseLabel.text = @"阶段：START_FAILED";
        self.errorLabel.text = [NSString stringWithFormat:@"errno：%d", errno];
        return;
    }
    self.session = session;
    self.running = YES;
    self.stopping = NO;
    self.startButton.enabled = NO;
    self.stopButton.enabled = YES;
    self.phaseLabel.text = @"阶段：STARTING";
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{ [self readLoop]; });
}

- (void)finishSessionWithStatus:(NSString *)status {
    self.running = NO;
    self.stopping = NO;
    if (self.owner) [self.owner stop];
    self.owner = nil;
    self.startButton.enabled = YES;
    self.stopButton.enabled = NO;
    self.phaseLabel.text = status;
    [self clearPairing];
}

- (void)stopPressed:(id)sender {
    (void)sender;
    if (!self.running) return;
    if (self.stopping) return;
    self.stopping = YES;
    if (self.owner) [self.owner stop];
    (void)ohc_demo_client_stop(self.session);
    self.phaseLabel.text = @"阶段：STOPPING";
}

- (void)dealloc {
    if (self.running) (void)ohc_demo_client_stop(self.session);
}
@end

@implementation OHCdemoAppDelegate
- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)options {
    (void)application; (void)options;
    self.window = [[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
    self.window.rootViewController = [[UINavigationController alloc] initWithRootViewController:[DemoViewController new]];
    [self.window makeKeyAndVisible];
    return YES;
}
- (void)applicationWillResignActive:(UIApplication *)application {
    (void)application;
    DemoViewController *controller = (DemoViewController *)[(UINavigationController *)self.window.rootViewController topViewController];
    [controller stopPressed:nil];
}
@end

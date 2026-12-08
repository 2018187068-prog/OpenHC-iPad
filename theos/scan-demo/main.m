// OpenHC-iPad 第一版粗糙 Demo
// 作者：AI 统筹安排
// 目标：把所有模块串起来，做出一个能跑的 Demo
// UI 可以简陋，核心功能（扫码/认证/投屏/音频/触控）要能连荣耀手机

#import <UIKit/UIKit.h>
#import "ScanOwnerForeground.h"
#import "ScanQRCode.h"
#include "ScanVideoChannel.h"
#include "HotspotReadiness.h"
#include "OHCForegroundVideoPipe.h"

// 简单的状态显示
@interface DemoStatusView : UIView
@property(nonatomic, strong) UILabel *statusLabel;
@property(nonatomic, strong) UILabel *infoLabel;
@property(nonatomic, strong) UIButton *startButton;
@property(nonatomic, strong) UIButton *stopButton;
@property(nonatomic, strong) UIImageView *qrView;
@property(nonatomic, strong) UILabel *pinLabel;
@property(nonatomic, strong) UIStackView *mainStack;
@end

@implementation DemoStatusView

- (instancetype)initWithFrame:(CGRect)frame {
    if ((self = [super initWithFrame:frame])) {
        self.backgroundColor = [UIColor systemBackgroundColor];
        
        // 标题
        UILabel *title = [[UILabel alloc] init];
        title.text = @"OpenHC · 第一版 Demo";
        title.font = [UIFont preferredFontForTextStyle:UIFontTextStyleLargeTitle];
        title.textAlignment = NSTextAlignmentCenter;
        
        // 状态标签
        self.statusLabel = [[UILabel alloc] init];
        self.statusLabel.text = @"准备就绪";
        self.statusLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleHeadline];
        self.statusLabel.numberOfLines = 0;
        self.statusLabel.textColor = [UIColor systemGreenColor];
        
        // 信息标签
        self.infoLabel = [[UILabel alloc] init];
        self.infoLabel.text = @"触摸屏 · 视频 · 音频 · 认证";
        self.infoLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleBody];
        self.infoLabel.textAlignment = NSTextAlignmentCenter;
        self.infoLabel.textColor = [UIColor secondaryLabelColor];
        
        // 二维码显示
        self.qrView = [[UIImageView alloc] init];
        self.qrView.backgroundColor = [UIColor whiteColor];
        self.qrView.contentMode = UIViewContentModeCenter;
        self.qrView.hidden = YES;
        self.qrView.layer.magnificationFilter = kCAFilterNearest;
        self.qrView.layer.minificationFilter = kCAFilterNearest;
        
        // PIN 码显示
        self.pinLabel = [[UILabel alloc] init];
        self.pinLabel.font = [UIFont monospacedDigitSystemFontOfSize:32 weight:UIFontWeightMedium];
        self.pinLabel.textAlignment = NSTextAlignmentCenter;
        self.pinLabel.hidden = YES;
        
        // Start 按钮
        self.startButton = [UIButton buttonWithType:UIButtonTypeSystem];
        [self.startButton setTitle:@"Start · 开始" forState:UIControlStateNormal];
        [self.startButton addTarget:self action:@selector(startAction) forControlEvents:UIControlEventTouchUpInside];
        self.startButton.titleLabel.font = [UIFont boldSystemFontOfSize:20];
        
        // Stop 按钮
        self.stopButton = [UIButton buttonWithType:UIButtonTypeSystem];
        [self.stopButton setTitle:@"Stop · 停止" forState:UIControlStateNormal];
        [self.stopButton addTarget:self action:@selector(stopAction) forControlEvents:UIControlEventTouchUpInside];
        self.stopButton.titleLabel.font = [UIFont boldSystemFontOfSize:20];
        self.stopButton.enabled = NO;
        
        // 主布局
        self.mainStack = [[UIStackView alloc] initWithArrangedSubviews:@[
            title,
            self.statusLabel,
            self.infoLabel,
            self.qrView,
            self.pinLabel,
            self.startButton,
            self.stopButton
        ]];
        self.mainStack.axis = UILayoutConstraintAxisVertical;
        self.mainStack.spacing = 16;
        self.mainStack.alignment = UIStackViewAlignmentCenter;
        self.mainStack.translatesAutoresizingMaskIntoConstraints = NO;
        
        [self addSubview:self.mainStack];
        
        // 约束
        [NSLayoutConstraint activateConstraints:@[
            [self.mainStack.centerXAnchor constraintEqualToAnchor:self.centerXAnchor],
            [self.mainStack.centerYAnchor constraintEqualToAnchor:self.centerYAnchor],
            [self.mainStack.widthAnchor constraintLessThanOrEqualToConstant:480],
            [self.mainStack.leadingAnchor constraintGreaterThanOrEqualToAnchor:self.leadingAnchor constant:20],
            [self.mainStack.trailingAnchor constraintLessThanOrEqualToAnchor:self.trailingAnchor constant:-20],
            [self.qrView.widthAnchor constraintEqualToConstant:240],
            [self.qrView.heightAnchor constraintEqualToConstant:240]
        ]];
    }
    return self;
}

- (void)startAction {
    NSLog(@"Demo: Start button pressed");
    self.statusLabel.text = @"启动中...";
    self.statusLabel.textColor = [UIColor systemOrangeColor];
    self.startButton.enabled = NO;
    self.stopButton.enabled = YES;
    
    // TODO: 连接 scan-owner 开始认证
    // TODO: 触发 FE35/FE36 认证流程
    // TODO: 显示二维码和 PIN
}

- (void)stopAction {
    NSLog(@"Demo: Stop button pressed");
    self.statusLabel.text = @"已停止";
    self.statusLabel.textColor = [UIColor systemGrayColor];
    self.startButton.enabled = YES;
    self.stopButton.enabled = NO;
    self.qrView.hidden = YES;
    self.pinLabel.hidden = YES;
    
    // TODO: 停止认证和连接
}

- (void)showPairing:(NSString *)qrCode pin:(NSString *)pin {
    UIImage *qr = OHCScanQRCode([qrCode UTF8String], 4, NULL);
    if (qr) {
        self.qrView.image = qr;
        self.qrView.hidden = NO;
    }
    self.pinLabel.text = pin;
    self.pinLabel.hidden = NO;
    self.statusLabel.text = @"扫码中...";
    self.statusLabel.textColor = [UIColor systemGreenColor];
}

- (void)updateStatus:(NSString *)status color:(UIColor *)color {
    self.statusLabel.text = status;
    self.statusLabel.textColor = color;
}

@end

// App Delegate
@interface DemoAppDelegate : NSObject <UIApplicationDelegate>
@property(strong, nonatomic) UIWindow *window;
@property(strong, nonatomic) DemoStatusView *rootView;
@end

@implementation DemoAppDelegate

- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)options {
    self.window = [[UIWindow alloc] initWithFrame:[UIScreen mainScreen].bounds];
    
    self.rootView = [[DemoStatusView alloc] initWithFrame:self.window.bounds];
    self.window.rootViewController = [UIViewController new];
    self.window.rootViewController.view = self.rootView;
    
    [self.window makeKeyAndVisible];
    
    NSLog(@"OpenHC Demo v0.1.0 started");
    return YES;
}

- (void)applicationWillResignActive:(UIApplication *)application {
    NSLog(@"Demo: Application will resign active");
}

- (void)applicationDidEnterBackground:(UIApplication *)application {
    NSLog(@"Demo: Application entered background");
}

- (void)applicationWillEnterForeground:(UIApplication *)application {
    NSLog(@"Demo: Application will enter foreground");
}

- (void)applicationDidBecomeActive:(UIApplication *)application {
    NSLog(@"Demo: Application became active");
}

- (void)applicationWillTerminate:(UIApplication *)application {
    NSLog(@"Demo: Application will terminate");
}

@end

int main(int argc, char * argv[]) {
    @autoreleasepool {
        return UIApplicationMain(argc, argv, nil, NSStringFromClass(DemoAppDelegate.class));
    }
}

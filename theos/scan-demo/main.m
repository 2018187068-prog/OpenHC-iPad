#import <UIKit/UIKit.h>
#include "ScanLocalControllerIdentity.h"

@interface OHCDemoController : UIViewController
@end

@implementation OHCDemoController {
    UILabel *_statusLabel;
    UIButton *_startButton;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = UIColor.systemBackgroundColor;

    UILabel *title = [UILabel new];
    title.text = @"OpenHC Demo";
    title.font = [UIFont preferredFontForTextStyle:UIFontTextStyleTitle1];
    title.adjustsFontForContentSizeCategory = YES;
    title.numberOfLines = 0;

    _statusLabel = [UILabel new];
    _statusLabel.text = @"此构建仅检查本机蓝牙地址，不启动配对。";
    _statusLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleBody];
    _statusLabel.adjustsFontForContentSizeCategory = YES;
    _statusLabel.numberOfLines = 0;
    _statusLabel.accessibilityIdentifier = @"demo.status";

    _startButton = [UIButton buttonWithType:UIButtonTypeSystem];
    UIButtonConfiguration *buttonConfiguration = [UIButtonConfiguration filledButtonConfiguration];
    buttonConfiguration.title = @"Start";
    _startButton.configuration = buttonConfiguration;
    _startButton.accessibilityIdentifier = @"demo.start";
    [_startButton addTarget:self action:@selector(startTapped) forControlEvents:UIControlEventTouchUpInside];

    UIStackView *stack = [[UIStackView alloc] initWithArrangedSubviews:@[title, _statusLabel, _startButton]];
    stack.axis = UILayoutConstraintAxisVertical;
    stack.alignment = UIStackViewAlignmentLeading;
    stack.spacing = 16;
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:stack];

    UILayoutGuide *safe = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [stack.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:24],
        [stack.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-24],
        [stack.centerYAnchor constraintEqualToAnchor:safe.centerYAnchor],
    ]];
}

- (void)startTapped {
    if (!_startButton.enabled) return;
    _startButton.enabled = NO;
    _statusLabel.text = @"正在检查本机蓝牙地址…";
    __weak OHCDemoController *weak = self;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        uint8_t address[6];
        const bool available = ohc_owner_read_local_bd_addr(address);
        // Return only the availability bit to UIKit. Never log or persist the address.
        dispatch_async(dispatch_get_main_queue(), ^{
            OHCDemoController *controller = weak;
            if (!controller) return;
            controller->_statusLabel.text = available
                ? @"已读到本机蓝牙地址；没有可用的可信 FE35 会话服务，不出码。"
                : @"当前进程无法读取本机蓝牙地址；未启动配对。";
            controller->_startButton.enabled = YES;
            UIAccessibilityPostNotification(UIAccessibilityAnnouncementNotification, controller->_statusLabel.text);
        });
    });
}

@end

@interface OHCDemoDelegate : UIResponder <UIApplicationDelegate>
@end
@implementation OHCDemoDelegate
@end

@interface OHCDemoSceneDelegate : UIResponder <UIWindowSceneDelegate>
@property(nonatomic, strong) UIWindow *window;
@end

@implementation OHCDemoSceneDelegate

- (void)scene:(UIScene *)scene willConnectToSession:(__unused UISceneSession *)session
    options:(__unused UISceneConnectionOptions *)options {
    if (![scene isKindOfClass:UIWindowScene.class]) return;
    self.window = [[UIWindow alloc] initWithWindowScene:(UIWindowScene *)scene];
    self.window.rootViewController = [OHCDemoController new];
    [self.window makeKeyAndVisible];
}

@end

int main(int argc, char *argv[]) {
    @autoreleasepool {
        return UIApplicationMain(argc, argv, nil, NSStringFromClass(OHCDemoDelegate.class));
    }
}

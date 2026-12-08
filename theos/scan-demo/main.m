#import <UIKit/UIKit.h>

@interface OHCDemoController : UIViewController
@end

@implementation OHCDemoController {
    UILabel *_statusLabel;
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
    _statusLabel.text = @"界面预览 · 不支持手机连接";
    _statusLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleBody];
    _statusLabel.adjustsFontForContentSizeCategory = YES;
    _statusLabel.numberOfLines = 0;
    _statusLabel.accessibilityIdentifier = @"demo.status";

    UIButton *start = [UIButton buttonWithType:UIButtonTypeSystem];
    UIButtonConfiguration *buttonConfiguration = [UIButtonConfiguration filledButtonConfiguration];
    buttonConfiguration.title = @"Start";
    start.configuration = buttonConfiguration;
    start.accessibilityIdentifier = @"demo.start";
    [start addTarget:self action:@selector(startTapped) forControlEvents:UIControlEventTouchUpInside];

    UIStackView *stack = [[UIStackView alloc] initWithArrangedSubviews:@[title, _statusLabel, start]];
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
    // Same default-deny behavior as scan-ui without its trusted owner handoff.
    // Do not start radio effects or display a fabricated QR or PIN.
    _statusLabel.text = @"无法启动：此版本未接入可信会话服务，不会生成二维码。";
    UIAccessibilityPostNotification(UIAccessibilityAnnouncementNotification, _statusLabel.text);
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

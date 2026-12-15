#import <AVFoundation/AVFoundation.h>
#import <UIKit/UIKit.h>
#import "../scan-owner/OHCForegroundVideoPipe.h"
#import "../scan-owner/ScanOwnerForeground.h"
#import "DemoHotspotSettings.h"
#import "OHCProjectionSurface.h"
#import "ScanQRCode.h"
#include "DemoClient.h"
#include "DemoHotspotRecovery.h"
#include "DemoUISession.h"
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <sys/socket.h>
#include <string.h>

@interface OHCdemoAppDelegate : UIResponder <UIApplicationDelegate>
@property(nonatomic, strong) UIWindow *window;
@end

// Retained by queued operations, independently of the current UI generation.
@interface DemoPendingStart : NSObject {
@public
    demo_start_admission admission;
}
@end
@implementation DemoPendingStart
- (instancetype)init {
    if ((self = [super init])) atomic_init(&admission, DEMO_START_AWAITING);
    return self;
}
@end

@interface DemoViewController : UIViewController
- (void)runArmedHotspotTest;
@end

@interface DemoViewController ()
@property(nonatomic, strong) UILabel *phaseLabel;
@property(nonatomic, strong) UILabel *errorLabel;
@property(nonatomic, strong) UILabel *pairingLabel;
@property(nonatomic, strong) UIImageView *qrView;
@property(nonatomic, strong) UIButton *startButton;
@property(nonatomic, strong) UIButton *stopButton;
@property(nonatomic, strong) UIButton *hotspotTestButton;
@property(nonatomic) BOOL testingHotspot;
@property(nonatomic) BOOL hotspotRequested;
@property(nonatomic) BOOL hotspotBridgeWasReady;
@property(nonatomic) demo_test_radio hotspotRadio;
@property(nonatomic) BOOL hotspotDisassociatePossible;
@property(nonatomic) BOOL hotspotDisassociateReported; // Distinguishes a Guard report from a lost socket.
@property(nonatomic) BOOL hotspotRetestAllowed;
@property(nonatomic, strong) UIButton *hotspotSettingsButton;
@property(nonatomic, strong) UILabel *hotspotSettingsResult;
@property(nonatomic, strong) UILabel *nearbyDenialLabel;
@property(nonatomic, copy) NSString *lastConnectionMilestone;
@property(nonatomic, strong) UIView *videoView;
@property(nonatomic, strong) dispatch_queue_t sessionIO;
@property(nonatomic, strong) dispatch_queue_t settingsIO;
@property(nonatomic, strong) DemoPendingStart *pendingStart; // Main queue only.
@property(nonatomic) int session; // Accessed only on sessionIO.
@property(nonatomic) uint64_t socketGeneration; // Accessed only on sessionIO.
@property(nonatomic, strong) OHCScanOwnerForeground *owner;
@end

@implementation DemoViewController {
    ohc_demo_ui_session _ui;
    OHCProjectionSurface *_projectionSurface;
    OHCForegroundVideoPipe *_projectionPipe;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = UIColor.systemBackgroundColor;
    self.title = @"OpenHC Demo";
    self.sessionIO = dispatch_queue_create("org.openhc.demo-v1.session", DISPATCH_QUEUE_SERIAL);
    self.settingsIO = dispatch_queue_create("org.openhc.demo-v1.settings", DISPATCH_QUEUE_SERIAL);
    self.session = -1;
    self.hotspotRetestAllowed = YES;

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
    UIButton *test = [UIButton buttonWithType:UIButtonTypeSystem];
    [test setTitle:@"热点测试" forState:UIControlStateNormal];
    [test addTarget:self action:@selector(hotspotTestPressed:) forControlEvents:UIControlEventTouchUpInside];
    self.hotspotTestButton = test;
    [buttons addArrangedSubview:start];
    [buttons addArrangedSubview:test];
    [buttons addArrangedSubview:stop];
    self.hotspotSettingsButton = [UIButton buttonWithType:UIButtonTypeSystem];
    [self.hotspotSettingsButton setTitle:@"热点配置" forState:UIControlStateNormal];
    [self.hotspotSettingsButton addTarget:self action:@selector(hotspotSettingsPressed:) forControlEvents:UIControlEventTouchUpInside];
    [buttons addArrangedSubview:self.hotspotSettingsButton];
    [stack addArrangedSubview:buttons];
    self.hotspotSettingsResult = label(nil);
    self.hotspotSettingsResult.hidden = YES;
    [stack addArrangedSubview:self.hotspotSettingsResult];
    self.nearbyDenialLabel = label(nil);
    self.nearbyDenialLabel.hidden = YES;
    [stack addArrangedSubview:self.nearbyDenialLabel];

    [NSLayoutConstraint activateConstraints:@[
        [stack.leadingAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.leadingAnchor constant:20],
        [stack.trailingAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.trailingAnchor constant:-20],
        [stack.topAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.topAnchor constant:20]
    ]];
    self.stopButton.enabled = NO;
}

- (void)applyHotspotSettings:(OSStatus (^)(void))operation successMessage:(NSString *)successMessage {
    self.hotspotSettingsButton.enabled = NO;
    self.hotspotSettingsResult.hidden = YES;
    // Serialize edits with snapshots, never with socket Stop.
    dispatch_async(self.settingsIO, ^{
        OSStatus status;
        @autoreleasepool {
            status = operation();
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            NSString *message = successMessage;
            if (status == errSecInteractionNotAllowed) {
                message = @"请解锁设备后重试热点配置。";
            } else if (status != errSecSuccess) {
                message = @"无法读写本应用的热点配置。";
            }
            self.hotspotSettingsResult.text = message;
            self.hotspotSettingsResult.hidden = NO;
            self.hotspotSettingsButton.enabled = YES;
        });
    });
}

- (void)hotspotSettingsPressed:(__unused UIButton *)sender {
    UIAlertController *dialog = [UIAlertController alertControllerWithTitle:@"热点配置"
        message:@"输入这台 iPad 现有的个人热点名称和密码。保存只替换本应用配置，不改动系统热点，也不会立即启动热点。"
        preferredStyle:UIAlertControllerStyleAlert];
    void (^configureField)(UITextField *, NSString *, BOOL) = ^(UITextField *field, NSString *label, BOOL secure) {
        field.placeholder = label;
        field.accessibilityLabel = label;
        field.secureTextEntry = secure;
        field.autocapitalizationType = UITextAutocapitalizationTypeNone;
        field.autocorrectionType = UITextAutocorrectionTypeNo;
        field.spellCheckingType = UITextSpellCheckingTypeNo;
        field.textContentType = @"";
    };
    [dialog addTextFieldWithConfigurationHandler:^(UITextField *field) {
        configureField(field, @"网络名称（SSID）", NO);
    }];
    [dialog addTextFieldWithConfigurationHandler:^(UITextField *field) {
        configureField(field, @"口令", YES);
    }];
    UITextField *nameField = dialog.textFields[0];
    UITextField *passphraseField = dialog.textFields[1];
    UIAlertAction *save = [UIAlertAction actionWithTitle:@"保存" style:UIAlertActionStyleDefault handler:^(__unused UIAlertAction *action) {
        NSString *name = [nameField.text copy];
        NSString *passphrase = [passphraseField.text copy];
        nameField.text = nil;
        passphraseField.text = nil;
        [self applyHotspotSettings:^OSStatus{
            return [DemoHotspotSettings saveNetworkName:name passphrase:passphrase];
        } successMessage:@"热点配置已保存。"];
    }];
    save.enabled = NO;
    __weak UIAlertAction *weakSave = save;
    __weak UITextField *weakName = nameField;
    __weak UITextField *weakPassphrase = passphraseField;
    void (^updateSave)(UIAction *) = ^(__unused UIAction *action) {
        weakSave.enabled = weakName.text.length > 0 && weakPassphrase.text.length > 0;
    };
    [nameField addAction:[UIAction actionWithTitle:@"" image:nil identifier:nil handler:updateSave] forControlEvents:UIControlEventEditingChanged];
    [passphraseField addAction:[UIAction actionWithTitle:@"" image:nil identifier:nil handler:updateSave] forControlEvents:UIControlEventEditingChanged];
    [dialog addAction:save];
    [dialog addAction:[UIAlertAction actionWithTitle:@"清除已保存配置" style:UIAlertActionStyleDestructive
        handler:^(__unused UIAlertAction *action) {
            nameField.text = nil;
            passphraseField.text = nil;
            [self applyHotspotSettings:^OSStatus{
                return [DemoHotspotSettings clearCredentials];
            } successMessage:@"热点配置已清除。"];
        }]];
    [dialog addAction:[UIAlertAction actionWithTitle:@"取消" style:UIAlertActionStyleCancel
        handler:^(__unused UIAlertAction *action) {
            nameField.text = nil;
            passphraseField.text = nil;
        }]];
    [self presentViewController:dialog animated:YES completion:nil];
}

- (void)updatePhase:(uint32_t)stage error:(int32_t)error child:(int32_t)child {
    self.phaseLabel.text = [NSString stringWithFormat:@"阶段：%u", stage];
    self.errorLabel.text = [NSString stringWithFormat:@"errno：%d  child_status：%d",
        demo_ui_record_error(&_ui, error), child];
}

- (void)clearPairing {
    self.qrView.image = nil;
    self.qrView.hidden = YES;
    self.pairingLabel.text = @"二维码：未就绪\nPIN：未就绪";
}

- (void)removeProjection {
    OHCForegroundVideoPipe *pipe = _projectionPipe;
    _projectionPipe = nil;
    [_projectionSurface removeFromSuperview];
    _projectionSurface = nil;
    [pipe close];
}

- (void)attachProjectionForGeneration:(uint64_t)generation ownerGeneration:(uint64_t)ownerGeneration {
    if (_projectionPipe || !demo_ui_can_publish(&_ui, generation, ownerGeneration)) return;

    ohc_video_binding binding = {0};
    int width = 0, height = 0;
    int fd = [self.owner takeVideoForGeneration:ownerGeneration binding:&binding maximumWidth:&width maximumHeight:&height];
    if (fd < 0) return;

    // Each session gets its own layer: an old pipe can still flush while it closes.
    OHCProjectionSurface *surface = [[OHCProjectionSurface alloc] initWithFrame:CGRectZero];
    surface.hidden = YES;
    surface.translatesAutoresizingMaskIntoConstraints = NO;
    AVSampleBufferDisplayLayer *layer = (AVSampleBufferDisplayLayer *)surface.layer;
    layer.videoGravity = AVLayerVideoGravityResizeAspect;
    OHCAppleVideoSink *sink = [[OHCAppleVideoSink alloc] initWithLayer:layer maximumWidth:width maximumHeight:height];
    __weak DemoViewController *weakSelf = self;
    __weak OHCScanOwnerForeground *owner = self.owner;
    // The pipe consumes the taken fd on both successful and failed initialization.
    OHCForegroundVideoPipe *pipe = [[OHCForegroundVideoPipe alloc] initWithDescriptor:fd binding:binding writer:NO sink:sink
        authorize:^BOOL(uint64_t g, int64_t deadline) { return [owner authorizesTakenVideoGeneration:g deadline:deadline]; }
        revoke:^(__unused uint64_t g) {} ownerQueue:dispatch_get_main_queue()
        result:^(uint64_t g, __unused uint64_t units, __unused uint64_t decoded, uint64_t enqueued, BOOL terminal) {
            DemoViewController *strongSelf = weakSelf;
            if (!strongSelf || !strongSelf->_projectionPipe || strongSelf.owner != owner ||
                !demo_ui_can_publish(&strongSelf->_ui, generation, g)) return;
            if (terminal || ![owner authorizesTakenVideoGeneration:g deadline:binding.deadline]) {
                [strongSelf stopPressed:nil];
            } else if (enqueued) {
                strongSelf->_projectionSurface.hidden = NO;
            }
        }];
    if (!pipe || ![pipe bindOwnerGeneration:ownerGeneration deadline:binding.deadline
        profileCommitment:[NSData dataWithBytes:binding.profile length:sizeof(binding.profile)]]) {
        [pipe close];
        [self stopPressed:nil];
        return;
    }
    _projectionPipe = pipe;
    _projectionSurface = surface;
    [self.videoView addSubview:surface];
    [NSLayoutConstraint activateConstraints:@[
        [surface.leadingAnchor constraintEqualToAnchor:self.videoView.leadingAnchor],
        [surface.trailingAnchor constraintEqualToAnchor:self.videoView.trailingAnchor],
        [surface.topAnchor constraintEqualToAnchor:self.videoView.topAnchor],
        [surface.bottomAnchor constraintEqualToAnchor:self.videoView.bottomAnchor],
    ]];
}

- (void)adoptOwnerForEvent:(ohc_demo_event)event control:(int)control media:(int)media
        generation:(uint64_t)generation {
    if (!demo_ui_deliver_owner(&_ui, generation, event.video.generation, control, media)) return;
    OHCScanOwnerForeground *owner = [OHCScanOwnerForeground adoptOriginalControlDescriptor:control
        mediaDescriptor:media binding:event.video maximumWidth:4096 maximumHeight:4096];
    if (!owner) return;
    _ui.owner_generation = event.video.generation;
    self.owner = owner;
    __weak DemoViewController *weakSelf = self;
    owner.publication = ^(NSString *kind, uint64_t ownerGeneration, NSString *qr, NSString *pin) {
        dispatch_async(dispatch_get_main_queue(), ^{
            DemoViewController *strongSelf = weakSelf;
            if (!strongSelf || !demo_ui_can_publish(&strongSelf->_ui, generation, ownerGeneration)) return;
            if ([kind isEqualToString:@"PAIRING_READY"] && qr.length && pin.length) {
                UIImage *image = OHCScanQRCode(qr, 3, NULL);
                if (!image) return;
                strongSelf.qrView.image = image;
                strongSelf.qrView.hidden = NO;
                strongSelf.pairingLabel.text = [NSString stringWithFormat:@"二维码：已就绪\nPIN：%@", pin];
                strongSelf.lastConnectionMilestone = @"二维码已就绪";
            } else if ([kind isEqualToString:@"CONTROL_CONNECTED"]) {
                strongSelf.lastConnectionMilestone = @"蓝牙控制已连接";
            } else if ([kind isEqualToString:@"FE36_AUTHENTICATED"]) {
                strongSelf.lastConnectionMilestone = @"手机认证已完成";
            } else if ([kind isEqualToString:@"CLEAR_PAIRING"]) {
                [strongSelf clearPairing];
            } else if ([kind isEqualToString:@"WITHDRAWN"]) {
                [strongSelf clearPairing];
                [strongSelf removeProjection];
            } else if ([kind isEqualToString:@"NETWORK_CONNECTED"]) {
                strongSelf.lastConnectionMilestone = @"网络已连接";
                [strongSelf attachProjectionForGeneration:generation ownerGeneration:ownerGeneration];
            }
        });
    };
    [owner start];
}

- (void)finishSessionWithStatus:(NSString *)status generation:(uint64_t)generation {
    if (!demo_ui_finish(&_ui, generation)) return;
    if (self.testingHotspot && self.hotspotDisassociatePossible) {
        status = [status stringByAppendingFormat:@"\n%@", [self hotspotTestEn0RecoveryStatus]];
    }
    self.hotspotDisassociatePossible = NO;
    self.hotspotDisassociateReported = NO;
    self.pendingStart = nil;
    [self removeProjection];
    if (self.owner) [self.owner stop];
    self.owner = nil;
    self.startButton.enabled = YES;
    self.hotspotTestButton.enabled = self.hotspotRetestAllowed;
    self.stopButton.enabled = NO;
    self.testingHotspot = NO;
    self.phaseLabel.text = self.lastConnectionMilestone
        ? [NSString stringWithFormat:@"%@\n最后确认：%@", status, self.lastConnectionMilestone]
        : status;
    [self clearPairing];
}

- (NSString *)hotspotTestEn0RecoveryStatus {
    struct ifaddrs *head=NULL;
    if (getifaddrs(&head)) {
        self.hotspotRetestAllowed = NO;
        return @"无法读取 en0 链路和 IPv4 状态，已停止后续热点测试";
    }
    BOOL present=NO,active=NO,ipv4=NO;
    for(const struct ifaddrs *item=head;item;item=item->ifa_next) {
        if(!item->ifa_name || strcmp(item->ifa_name,"en0"))continue;
        present=YES;
        if(item->ifa_flags&IFF_UP)active=YES;
        if(item->ifa_addr && item->ifa_addr->sa_family==AF_INET)ipv4=YES;
    }
    freeifaddrs(head);
    if (active && ipv4) {
        if (self.hotspotDisassociateReported) return @"en0 链路标志为 UP，且有 IPv4";
        self.hotspotRetestAllowed = NO;
        return @"en0 链路标志为 UP，且有 IPv4。断关联操作是否已结束未知，已停止后续热点测试";
    }
    self.hotspotRetestAllowed = NO;
    if (!present) return @"en0 接口缺失，已停止后续热点测试";
    return [NSString stringWithFormat:@"en0 链路标志%@ UP，%@ IPv4，已停止后续热点测试",
        active ? @"为" : @"不是", ipv4 ? @"有" : @"无"];
}

- (void)closeSessionOnIOQueue {
    close(self.session);
    self.session = -1;
    self.socketGeneration = 0;
}

- (void)showHotspotTestEvent:(ohc_demo_event)event {
    if (event.stage == OHC_DEMO_STAGE_HOTSPOT_TEST_REQUESTED ||
        event.stage == OHC_DEMO_STAGE_IDLE || event.stage == OHC_DEMO_STAGE_REJECTED ||
        event.stage == OHC_DEMO_STAGE_RECOVERY_REQUIRED) {
        self.hotspotDisassociatePossible = event.child_status != 0;
        self.hotspotDisassociateReported = YES;
    }
    if (event.error) {
        [self updatePhase:event.stage error:event.error child:0];
        if (event.stage == OHC_DEMO_STAGE_REJECTED) {
            self.phaseLabel.text = event.error == EBUSY ? @"热点测试：已有会话或热点正在使用" :
                event.error == EAGAIN ? @"热点测试：无法确认热点已关闭" : @"热点测试失败";
        }
        return;
    }
    if (event.stage == OHC_DEMO_STAGE_HOTSPOT_TEST_REQUESTED) {
        self.hotspotRequested = YES;
        if (!_ui.stopping) self.phaseLabel.text = @"热点开启请求已发送，等待系统就绪";
    } else if (!_ui.stopping && event.stage == OHC_DEMO_STAGE_HOTSPOT_TEST_STATUS) {
        unsigned packed = (unsigned)event.child_status;
        unsigned state = (packed >> DEMO_TEST_STATUS_MIS_SHIFT) & 0xff, bridge = packed & 0xff;
        unsigned radio = packed >> DEMO_TEST_STATUS_RADIO_SHIFT;
        NSArray<NSString *> *bridges = @[@"未知", @"缺失", @"未启用", @"无 IPv4", @"就绪"];
        if (state > OHC_HOTSPOT_ON || bridge >= bridges.count || radio > DEMO_TEST_RADIO_UNAVAILABLE) return;
        NSString *system = state == OHC_HOTSPOT_ON ? @"开启" : state == OHC_HOTSPOT_OFF ? @"关闭" : @"未知";
        BOOL ready = self.hotspotRequested && state == OHC_HOTSPOT_ON && bridge == DEMO_TEST_BRIDGE_READY;
        self.hotspotBridgeWasReady |= ready;
        self.hotspotRadio = (demo_test_radio)radio;
        NSArray<NSString *> *radioResults = @[@"未读取", @"读取成功", @"读取失败", @"未取得结果"];
        self.phaseLabel.text = [NSString stringWithFormat:@"系统热点：%@｜bridge100：%@｜无线参数：%@",
            system, bridges[bridge], radioResults[radio]];
    } else if (event.stage == OHC_DEMO_STAGE_STOPPING) {
        self.phaseLabel.text = @"正在停止热点测试";
    }
}

- (void)scheduleReadForGeneration:(uint64_t)generation {
    // Read one bounded frame at a time so a queued Stop can use the same socket.
    dispatch_async(self.sessionIO, ^{
        if (self.session < 0 || self.socketGeneration != generation) return;
        ohc_demo_event event = {0};
        int ownerFds[2] = {-1, -1};
        int result = ohc_demo_client_read(self.session, &event, ownerFds, 250);
        int error = result < 0 ? errno : 0;
        if (error == ETIMEDOUT) {
            demo_ui_close_owner_fds(ownerFds[0], ownerFds[1]);
            [self scheduleReadForGeneration:generation];
            return;
        }
        BOOL terminal = result <= 0 || event.stage == OHC_DEMO_STAGE_IDLE ||
            event.stage == OHC_DEMO_STAGE_RECOVERY_REQUIRED;
        if (terminal) [self closeSessionOnIOQueue];
        int control = ownerFds[0];
        int media = ownerFds[1];
        dispatch_async(dispatch_get_main_queue(), ^{
            if (!demo_ui_matches(&self->_ui, generation)) {
                demo_ui_close_owner_fds(control, media);
                return;
            }
            if (self.testingHotspot) {
                demo_ui_close_owner_fds(control, media);
                if (result > 0) [self showHotspotTestEvent:event];
                if (terminal) {
                    NSString *status = @"热点测试连接已结束，未确认恢复";
                    if (result > 0 && event.stage == OHC_DEMO_STAGE_IDLE) {
                        if (!self.hotspotRequested) status = @"热点测试已取消";
                        else if (!self.hotspotBridgeWasReady) status = @"测试结束：网桥未就绪，热点已关闭";
                        else if (self.hotspotRadio == DEMO_TEST_RADIO_READY) status = @"网桥曾就绪，无线参数读取成功；热点已关闭";
                        else if (self.hotspotRadio == DEMO_TEST_RADIO_FAILED) status = @"网桥曾就绪，无线参数读取失败；热点已关闭";
                        else status = @"网桥曾就绪，无线参数未验证；热点已关闭";
                    } else if (result > 0) status = @"热点测试：关闭未确认，等待恢复";
                    else if (self->_ui.last_error && result == 0) status = self.phaseLabel.text;
                    [self finishSessionWithStatus:status generation:generation];
                }
                return;
            }
            if (result < 0) {
                [self updatePhase:event.stage error:error child:event.child_status];
            } else if (result > 0 && event.stage == OHC_DEMO_STAGE_NEARBY_CONFIG) {
                if (!self->_ui.stopping) [self showNearbyDenial:event];
            } else if (result > 0 && (!self->_ui.stopping || event.stage >= OHC_DEMO_STAGE_STOPPING)) {
                [self updatePhase:event.stage error:event.error child:event.child_status];
            }
            if (result > 0 && event.stage == OHC_DEMO_STAGE_OWNER_CONNECTED) {
                [self adoptOwnerForEvent:event control:control media:media generation:generation];
            } else {
                demo_ui_close_owner_fds(control, media);
            }
            if (terminal) {
                NSString *status;
                if (result < 0) status = @"阶段：读取失败";
                else if (result == 0) status = @"阶段：连接已结束";
                else if (event.stage == OHC_DEMO_STAGE_IDLE) status = @"阶段：IDLE";
                else status = @"阶段：RECOVERY_REQUIRED（本次会话未确认恢复）";
                [self finishSessionWithStatus:status generation:generation];
            }
        });
        if (!terminal) [self scheduleReadForGeneration:generation];
    });
}

- (void)showNearbyDenial:(ohc_demo_event)event {
    NSString *message;
    switch (event.child_status) {
        case DEMO_NETWORK_DENIED_UNSET: message = @"认证后：未配置热点"; break;
        case DEMO_NETWORK_DENIED_INPUT: message = @"认证后：无法读取本应用热点配置"; break;
        case DEMO_NETWORK_DENIED_INVALID: message = @"认证后：热点名称或口令格式无效"; break;
        case DEMO_NETWORK_DENIED_BASELINE: message = @"认证后：无法确认原热点已关闭"; break;
        case DEMO_NETWORK_DENIED_PLATFORM: message = @"认证后：设备无法启动受控热点"; break;
        default: return;
    }
    self.nearbyDenialLabel.text = message;
    self.nearbyDenialLabel.hidden = NO;
}

- (void)startPressed:(id)sender {
    (void)sender;
    uint64_t generation = demo_ui_begin(&_ui);
    if (!generation) return;
    self.lastConnectionMilestone = nil;
    self.nearbyDenialLabel.hidden = YES;
    [self clearPairing];
    self.startButton.enabled = NO;
    self.hotspotTestButton.enabled = NO;
    self.stopButton.enabled = YES;
    self.phaseLabel.text = @"阶段：STARTING";
    self.errorLabel.text = @"errno：0";
    DemoPendingStart *pending = [DemoPendingStart new];
    self.pendingStart = pending;
    dispatch_async(self.settingsIO, ^{
        if (demo_start_cancelled(&pending->admission)) return;
        NSMutableData *snapshot = [NSMutableData dataWithLength:sizeof(demo_network_input)];
        demo_network_input *network = snapshot.mutableBytes;
        @autoreleasepool {
            DemoHotspotCredentials *credentials = nil;
            OSStatus status = [DemoHotspotSettings loadCredentials:&credentials];
            if (status == errSecSuccess) {
                NSData *name = [credentials.networkName dataUsingEncoding:NSUTF8StringEncoding];
                NSData *passphrase = [credentials.passphrase dataUsingEncoding:NSUTF8StringEncoding];
                demo_network_pack(network, name.bytes, name.length, passphrase.bytes, passphrase.length);
            } else if (status != errSecItemNotFound) {
                network->state = DEMO_NETWORK_UNAVAILABLE;
            }
        }
        if (demo_start_cancelled(&pending->admission)) {
            demo_network_wipe(network);
            return;
        }
        dispatch_async(self.sessionIO, ^{
            demo_network_input *input = snapshot.mutableBytes;
            int session = ohc_demo_client_start_with_network(input, &pending->admission);
            int error = session < 0 ? errno : 0;
            demo_network_wipe(input);
            if (demo_start_cancelled(&pending->admission)) return;
            self.session = session;
            self.socketGeneration = session >= 0 ? generation : 0;
            if (session < 0) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    if (!demo_ui_matches(&self->_ui, generation)) return;
                    self.errorLabel.text = [NSString stringWithFormat:@"errno：%d", demo_ui_record_error(&self->_ui, error)];
                    [self finishSessionWithStatus:@"阶段：START_FAILED" generation:generation];
                });
                return;
            }
            [self scheduleReadForGeneration:generation];
        });
    });
}

- (void)hotspotTestPressed:(id)sender {
    (void)sender;
    if (!self.hotspotRetestAllowed) return;
    uint64_t generation = demo_ui_begin(&_ui);
    if (!generation) return;
    self.testingHotspot = YES;
    self.hotspotRequested = NO;
    self.hotspotBridgeWasReady = NO;
    self.hotspotRadio = DEMO_TEST_RADIO_UNSAMPLED;
    self.lastConnectionMilestone = nil;
    self.nearbyDenialLabel.hidden = YES;
    [self clearPairing];
    self.startButton.enabled = NO;
    self.hotspotTestButton.enabled = NO;
    self.stopButton.enabled = YES;
    self.phaseLabel.text = @"正在检查热点基线";
    self.errorLabel.text = @"errno：0";
    DemoPendingStart *pending = [DemoPendingStart new];
    self.pendingStart = pending;
    dispatch_async(self.sessionIO, ^{
        int session = ohc_demo_client_start_hotspot_test(&pending->admission);
        int error = session < 0 ? errno : 0;
        if (demo_start_cancelled(&pending->admission)) return;
        self.session = session;
        self.socketGeneration = session >= 0 ? generation : 0;
        if (session < 0) {
            dispatch_async(dispatch_get_main_queue(), ^{
                if (!demo_ui_matches(&self->_ui, generation)) return;
                self.errorLabel.text = [NSString stringWithFormat:@"errno：%d", demo_ui_record_error(&self->_ui, error)];
                [self finishSessionWithStatus:@"无法启动热点测试" generation:generation];
            });
            return;
        }
        // The one-byte test request was sent. Until Guard reports the outcome,
        // EOF or a failed Stop could leave a radio operation in flight.
        dispatch_async(dispatch_get_main_queue(), ^{
            if (demo_ui_matches(&self->_ui, generation)) self.hotspotDisassociatePossible = YES;
        });
        [self scheduleReadForGeneration:generation];
    });
}

- (void)runArmedHotspotTest {
    if (!self.hotspotRetestAllowed || _ui.running || _ui.hotspot_test_marker_consumed) return;

    // Pin the protected directory and check the empty marker without following links.
    int dir = open("/private/var/run/openhc-demo-v1", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir < 0) return;
    struct stat directory, marker;
    BOOL armed = fstat(dir, &directory) == 0 && directory.st_uid == 0 &&
        (directory.st_mode & 07777) == 0755 &&
        fstatat(dir, "openhc-demo-v1-hotspot-test.once", &marker, AT_SYMLINK_NOFOLLOW) == 0 &&
        demo_ui_take_hotspot_test_marker(&_ui, &marker, time(NULL));
    close(dir);
    if (!armed) return;

    [self hotspotTestPressed:nil];
    uint64_t generation = _ui.generation;
    __weak DemoViewController *weakSelf = self;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 25 * NSEC_PER_SEC), dispatch_get_main_queue(), ^{
        DemoViewController *strongSelf = weakSelf;
        if (strongSelf && strongSelf.testingHotspot &&
            demo_ui_can_auto_stop_hotspot_test(&strongSelf->_ui, generation)) {
            [strongSelf stopPressed:nil];
        }
    });
}

- (void)stopPressed:(id)sender {
    (void)sender;
    if (!demo_ui_stop(&_ui)) return;
    uint64_t generation = _ui.generation;
    DemoPendingStart *pending = self.pendingStart;
    if (pending && demo_start_cancel(&pending->admission)) {
        // Nothing committed to the socket, so no Guard recovery to wait for.
        [self finishSessionWithStatus:self.testingHotspot ? @"热点测试已取消" : @"阶段：IDLE" generation:generation];
        return;
    }
    [self clearPairing];
    [self removeProjection];
    self.stopButton.enabled = NO;
    self.phaseLabel.text = self.testingHotspot ? @"正在停止热点测试" : @"阶段：STOPPING";
    if (self.owner) [self.owner stop];
    dispatch_async(self.sessionIO, ^{
        if (self.session < 0 || self.socketGeneration != generation || ohc_demo_client_stop(self.session) == 0) return;
        // Closing cancels even when the Stop byte cannot be sent.
        int error = errno;
        [self closeSessionOnIOQueue];
        dispatch_async(dispatch_get_main_queue(), ^{
            if (!demo_ui_matches(&self->_ui, generation)) return;
            self.errorLabel.text = [NSString stringWithFormat:@"errno：%d", demo_ui_record_error(&self->_ui, error)];
            [self finishSessionWithStatus:self.testingHotspot ? @"停止请求发送失败，未确认恢复" : @"阶段：STOP_FAILED" generation:generation];
        });
    });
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
- (void)applicationDidBecomeActive:(UIApplication *)application {
    if (application.applicationState != UIApplicationStateActive) return;
    DemoViewController *controller = (DemoViewController *)[(UINavigationController *)self.window.rootViewController topViewController];
    [controller runArmedHotspotTest];
}
- (void)applicationWillResignActive:(UIApplication *)application {
    (void)application;
    DemoViewController *controller = (DemoViewController *)[(UINavigationController *)self.window.rootViewController topViewController];
    [controller stopPressed:nil];
}
@end

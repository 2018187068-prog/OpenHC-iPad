#import "ReceiverController.h"
#import <QuartzCore/QuartzCore.h>
#ifndef OPENHC_LOCAL_SESSION_DEVICE_CANDIDATE
#import "ScanQRCode.h"
#import "../scan-owner/ScanOwnerForeground.h"
#include "../scan-owner/ScanReceiverViewState.h"
#include "HotspotReadiness.h"
#endif
#if defined(OPENHC_MACH_RECEIPT_DEVICE_DIAGNOSTIC)
#import "../mach-receipt-candidate/ReceiverMachReceipt.h"
#include <time.h>
#if defined(OPENHC_MACH_RENDEZVOUS_PREFLIGHT) || defined(OPENHC_MACH_RENDEZVOUS_IDENTITY)
#define OHC_MACH_NAMED_LOOKUP 1
#include "Rendezvous.h"
#include <unistd.h>
#endif
#ifdef OPENHC_MACH_RENDEZVOUS_IDENTITY
#include "ReceiptIdentity.h"
#endif
#elif defined(OPENHC_LOCAL_SESSION_CANDIDATE) || defined(OPENHC_LOCAL_SESSION_DEVICE_CANDIDATE)
#import "LocalSessionCandidate.h"
#import "LocalSessionService.h"
#endif
#if defined(OPENHC_RECEIVER_PROJECTION_CONSUMER)
/* Consumer build only; the installed receiver has no trusted media delivery. */
#if defined(OPENHC_MACH_RECEIPT_DEVICE_DIAGNOSTIC) || defined(OPENHC_LOCAL_SESSION_DEVICE_CANDIDATE) || defined(ID_PARENT_ONLY)
#error Projection consumer is not a receipt, local-session, or inert diagnostic
#endif
#define OHC_RECEIVER_PROJECTION 1
#import "../scan-owner/OHCForegroundVideoPipe.h"
#endif
@interface OHCReceiverController ()
@property(nonatomic, strong) UILabel *statusLabel;
#ifndef OPENHC_LOCAL_SESSION_DEVICE_CANDIDATE
@property(nonatomic, strong) UILabel *hotspotStatusLabel;
@property(nonatomic, strong) UIButton *refreshHotspotButton;
@property(nonatomic, strong) UIImageView *qrView;
@property(nonatomic, strong) UILabel *pinLabel;
- (void)refreshHotspotReadinessFromPluginPath:(const char *)path;
- (void)adoptClient:(OHCScanOwnerForeground *)client forAttempt:(NSUInteger)attempt;
#endif
@property(nonatomic, strong) UIButton *startButton;
@property(nonatomic, strong) UIButton *stopButton;
@end
@implementation OHCReceiverController {
    NSUInteger _attempt;
    BOOL _foreground, _accepting;
#ifdef OHC_RECEIVER_PROJECTION
    UIStackView *_receiverStack;
    OHCProjectionSurface *_projectionView;
    OHCAppleVideoSink *_projectionSink;
    OHCForegroundVideoPipe *_projectionPipe;
    int64_t _projectionDeadline;
#endif
#ifndef OPENHC_LOCAL_SESSION_DEVICE_CANDIDATE
    OHCScanOwnerForeground *_client;
    dispatch_block_t _cancelConnection;
    ohc_owner_start_fence _ownerFence;
#endif
#if defined(OPENHC_MACH_RECEIPT_DEVICE_DIAGNOSTIC)
    dispatch_source_t _receiptPoll;
#ifdef OHC_MACH_NAMED_LOOKUP
    mach_port_t _lookupSend;
    BOOL _lookupInFlight;
#ifdef OPENHC_MACH_RENDEZVOUS_IDENTITY
    ohc_receipt_attempt _receipt;
    ohc_receipt_identity _namedIdentity;
#endif
#else
    ohc_receipt_attempt _receipt;
    mach_port_t _receiptEndpoint;
    OHCReceiptResponderPolicy _receiptPolicy;
    BOOL _receiptEndpointAssigned;
#endif
#elif defined(OPENHC_LOCAL_SESSION_CANDIDATE) || defined(OPENHC_LOCAL_SESSION_DEVICE_CANDIDATE)
    OHCLocalSessionService *_localSession;
#endif
#ifdef OPENHC_RECEIVER_OWNER_SIM_FIXTURE
    OHCScanOwnerFixtureSource _fixtureSource;
    NSUInteger _fixtureStartEntries;
    void (^_fixturePairingDisplayed)(uint64_t);
#endif
}
#if defined(OPENHC_MACH_RECEIPT_DEVICE_DIAGNOSTIC)
static uint64_t receiptDeadline(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) || now.tv_sec < 0 ||
        (uint64_t)now.tv_sec > UINT64_MAX / NSEC_PER_SEC - 11) return 0;
    return ((uint64_t)now.tv_sec + 10) * NSEC_PER_SEC + (uint64_t)now.tv_nsec;
}

#ifndef OHC_MACH_NAMED_LOOKUP
static bool verifyReceiptResponder(const audit_token_t *sender, void *context) {
    OHCReceiptResponderPolicy policy = (__bridge OHCReceiptResponderPolicy)context;
    return policy(sender);
}

- (BOOL)bindReceiptEndpoint:(mach_port_t)endpoint responderPolicy:(OHCReceiptResponderPolicy)policy {
    if (!NSThread.isMainThread || _receiptEndpointAssigned || !MACH_PORT_VALID(endpoint) || !policy ||
        mach_port_mod_refs(mach_task_self(), endpoint, MACH_PORT_RIGHT_SEND, 1) != KERN_SUCCESS) return NO;
    _receiptEndpointAssigned = YES;
    _receiptEndpoint = endpoint;
    _receiptPolicy = [policy copy];
    return YES;
}

#endif

- (void)releaseReceiptAttempt {
    if (_receiptPoll) dispatch_source_cancel(_receiptPoll);
    _receiptPoll = nil;
#ifdef OHC_MACH_NAMED_LOOKUP
#ifdef OPENHC_MACH_RENDEZVOUS_IDENTITY
    ohc_receipt_cancel(&_receipt);
    _namedIdentity = (ohc_receipt_identity){0};
#endif
    if (MACH_PORT_VALID(_lookupSend)) mach_port_deallocate(mach_task_self(), _lookupSend);
    _lookupSend = MACH_PORT_NULL;
#else
    ohc_receipt_cancel(&_receipt);
#endif
}

- (void)finishReceiptWithStatus:(NSString *)status {
    ++_attempt;
    _accepting = NO;
    [self releaseReceiptAttempt];
    self.statusLabel.text = status;
    self.startButton.enabled = _foreground;
    self.stopButton.enabled = NO;
}

#ifndef OHC_MACH_NAMED_LOOKUP
- (void)releaseReceiptEndpoint {
    if (MACH_PORT_VALID(_receiptEndpoint)) mach_port_deallocate(mach_task_self(), _receiptEndpoint);
    _receiptEndpoint = MACH_PORT_NULL;
    _receiptPolicy = nil;
}

- (void)revokeReceiptEndpoint {
    NSAssert(NSThread.isMainThread, @"receipt lifecycle on main");
    [self finishReceiptWithStatus:@"Mach receipt endpoint withdrawn"];
    _receiptEndpointAssigned = YES;
    [self releaseReceiptEndpoint];
}

#endif

#ifdef OHC_MACH_NAMED_LOOKUP
- (void)startMachReceipt {
    if (!_foreground || _accepting) return;
    if (_lookupInFlight) {
        self.statusLabel.text = @"Previous lookup still returning";
        return;
    }
    if (!MACH_PORT_VALID(bootstrap_port)) {
        [self finishReceiptWithStatus:@"Bootstrap port unavailable"];
        return;
    }
    NSUInteger attempt = ++_attempt;
    time_t clicked = time(NULL);
    uint64_t deadline = receiptDeadline();
    if (getuid() != 501 || geteuid() != 501 || !deadline || clicked == (time_t)-1) {
        [self finishReceiptWithStatus:@"Lookup unavailable for this process"];
        return;
    }
#ifdef OPENHC_MACH_RENDEZVOUS_IDENTITY
    if (!ohc_identity_load(&_namedIdentity, true)) {
        [self finishReceiptWithStatus:@"Mach receipt denied: pin policy invalid"];
        return;
    }
#endif
    _accepting = YES;
    self.startButton.enabled = NO;
    self.stopButton.enabled = YES;
    self.statusLabel.text = [NSString stringWithFormat:@"Looking up Mach service\nclick=%lld", (long long)clicked];
    __weak OHCReceiverController *weak = self;
    _lookupInFlight = YES;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        mach_port_t port = MACH_PORT_NULL;
        time_t started = time(NULL);
        kern_return_t result = bootstrap_look_up(bootstrap_port, OHC_RENDEZVOUS_LABEL, &port);
        time_t returned = time(NULL);
        dispatch_async(dispatch_get_main_queue(), ^{
            OHCReceiverController *controller = weak;
            if (controller) controller->_lookupInFlight = NO;
            if (!controller || controller->_attempt != attempt || !controller->_foreground || !controller->_accepting) {
                if (MACH_PORT_VALID(port)) mach_port_deallocate(mach_task_self(), port);
                return;
            }
            struct timespec now;
            controller->_lookupSend = port;
            if (clock_gettime(CLOCK_MONOTONIC, &now) != 0 ||
                (uint64_t)now.tv_sec * NSEC_PER_SEC + (uint64_t)now.tv_nsec >= deadline) {
                [controller finishReceiptWithStatus:@"Lookup window expired"];
                return;
            }
            BOOL hasSend = result == KERN_SUCCESS && ohc_rendezvous_has_right(port, MACH_PORT_TYPE_SEND);
            NSString *evidence = [NSString stringWithFormat:@"%@ (kr=%d, uid=501)\nclick=%lld rpc=%lld..%lld",
                hasSend ? @"Lookup returned a send right" : @"Lookup failed", result,
                (long long)clicked, (long long)started, (long long)returned];
            if (!hasSend) {
                [controller finishReceiptWithStatus:evidence];
                return;
            }
#ifdef OPENHC_MACH_RENDEZVOUS_IDENTITY
            if (!ohc_receipt_begin(&controller->_receipt, port, attempt, deadline, controller->_foreground,
                    ohc_identity_check, &controller->_namedIdentity)) {
                [controller finishReceiptWithStatus:@"Mach receipt send denied"];
                return;
            }
            controller.statusLabel.text = @"Waiting for authenticated diagnostic receipt…";
#else
            controller.statusLabel.text = evidence;
#endif
        });
    });
    _receiptPoll = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_main_queue());
    if (!_receiptPoll) {
        [self finishReceiptWithStatus:@"Lookup monitoring unavailable"];
        return;
    }
    dispatch_source_set_timer(_receiptPoll, dispatch_time(DISPATCH_TIME_NOW, 0), 100 * NSEC_PER_MSEC,
                              10 * NSEC_PER_MSEC);
    dispatch_source_set_event_handler(_receiptPoll, ^{
        OHCReceiverController *controller = weak;
        if (!controller || controller->_attempt != attempt || !controller->_foreground || !controller->_accepting)
            return;
        struct timespec now;
        if (MACH_PORT_VALID(controller->_lookupSend) &&
            !ohc_rendezvous_has_right(controller->_lookupSend, MACH_PORT_TYPE_SEND)) {
            [controller finishReceiptWithStatus:@"Lookup send right revoked"];
        } else if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
            [controller finishReceiptWithStatus:@"Lookup clock unavailable"];
        } else if ((uint64_t)now.tv_sec * NSEC_PER_SEC + (uint64_t)now.tv_nsec >= deadline) {
#ifdef OPENHC_MACH_RENDEZVOUS_IDENTITY
            [controller finishReceiptWithStatus:@"Mach attempt expired"];
#else
            [controller finishReceiptWithStatus:@"Lookup window expired"];
#endif
#ifdef OPENHC_MACH_RENDEZVOUS_IDENTITY
        } else if (controller->_receipt.reply_receive) {
            ohc_receipt_result receipt = ohc_receipt_poll(&controller->_receipt, attempt, controller->_foreground);
            if (receipt != OHC_RECEIPT_PENDING) {
                NSString *status = @"Mach receipt denied";
                if (receipt == OHC_RECEIPT_OBSERVED) {
                    status = ohc_rendezvous_has_right(controller->_lookupSend, MACH_PORT_TYPE_SEND) ?
#ifdef OPENHC_MACH_ISSUER_DIAGNOSTIC
                        @"Owner and Guard lease endpoints checked (diagnostic only)" : @"Lookup send right revoked";
#else
                        @"Authenticated Mach request observed (diagnostic only)" : @"Lookup send right revoked";
#endif
                } else if (controller->_namedIdentity.last == OHC_IDENTITY_SPI_DENIED)
                    status = @"Mach receipt denied: identity query unavailable or denied";
                else if (controller->_namedIdentity.last == OHC_IDENTITY_MISMATCH)
                    status = @"Mach receipt denied: responder identity mismatch";
                [controller finishReceiptWithStatus:status];
            }
#endif
        }
    });
    dispatch_resume(_receiptPoll);
}
#else
- (void)startMachReceipt {
    if (!_foreground || _accepting) return;
    NSUInteger attempt = ++_attempt;
    uint64_t deadline = receiptDeadline();
    if (!_receiptPolicy || !ohc_receipt_begin(&_receipt, _receiptEndpoint, attempt, deadline,
            _foreground, verifyReceiptResponder, (__bridge void *)_receiptPolicy)) {
        [self finishReceiptWithStatus:@"Mach receipt denied"];
        return;
    }

    _accepting = YES;
    self.startButton.enabled = NO;
    self.stopButton.enabled = YES;
    self.statusLabel.text = @"Waiting for Mach receipt…";
    _receiptPoll = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_main_queue());
    if (!_receiptPoll) {
        [self finishReceiptWithStatus:@"Mach receipt denied"];
        return;
    }
    dispatch_source_set_timer(_receiptPoll, dispatch_time(DISPATCH_TIME_NOW, 0), 50 * NSEC_PER_MSEC,
                              5 * NSEC_PER_MSEC);
    __weak OHCReceiverController *weak = self;
    dispatch_source_set_event_handler(_receiptPoll, ^{
        OHCReceiverController *controller = weak;
        if (!controller || controller->_attempt != attempt || !controller->_foreground || !controller->_accepting)
            return;
        mach_port_type_t endpointType = 0;
        if (mach_port_type(mach_task_self(), controller->_receiptEndpoint, &endpointType) != KERN_SUCCESS ||
            !(endpointType & MACH_PORT_TYPE_SEND)) {
            [controller revokeReceiptEndpoint];
            return;
        }
        ohc_receipt_result result = ohc_receipt_poll(&controller->_receipt, controller->_attempt,
                                                      controller->_foreground);
        if (result != OHC_RECEIPT_PENDING) {
            [controller finishReceiptWithStatus:result == OHC_RECEIPT_OBSERVED ?
                @"Mach request observed" : @"Mach receipt denied"];
        }
    });
    dispatch_resume(_receiptPoll);
}
#endif
#elif defined(OPENHC_LOCAL_SESSION_CANDIDATE) || defined(OPENHC_LOCAL_SESSION_DEVICE_CANDIDATE)
+ (instancetype)localSessionCandidate {
    return [self localSessionCandidateWithClock:^NSTimeInterval{ return CACurrentMediaTime(); }];
}
+ (instancetype)localSessionCandidateWithClock:(NSTimeInterval (^)(void))clock {
    OHCReceiverController *controller = [self new];
    controller->_localSession = [[OHCLocalSessionService alloc] initWithClock:clock];
    return controller;
}
- (void)endLocalSessionWithStatus:(NSString *)status {
    ++_attempt;
    _accepting = NO;
    [_localSession cancel];
#ifndef OPENHC_LOCAL_SESSION_DEVICE_CANDIDATE
    [self clearPairing];
#endif
    self.startButton.enabled = _foreground && _localSession!=nil;
    self.stopButton.enabled = NO;
    self.statusLabel.text = status;
}
- (void)startLocalSession {
    if (!_foreground || _accepting) return;
    NSUInteger attempt = ++_attempt;
    OHCLocalSessionRequest *request = [_localSession issueForAttempt:attempt];
    if (!request) return;
    _accepting = YES;
    self.startButton.enabled = NO;
    self.stopButton.enabled = YES;
    self.statusLabel.text = @"Opening local session…";
    __weak OHCReceiverController *weak = self;
    dispatch_async(dispatch_get_main_queue(), ^{
        OHCReceiverController *controller = weak;
        if (!controller || controller->_attempt != attempt || !controller->_foreground || !controller->_accepting)
            return;
        BOOL started = [controller->_localSession startRequest:request attempt:attempt expired:^{
            OHCReceiverController *current = weak;
            if (current && current->_attempt == attempt && current->_foreground && current->_accepting)
                [current endLocalSessionWithStatus:@"Local session expired"];
        }];
        if (started) controller.statusLabel.text = @"Local session active";
        else [controller endLocalSessionWithStatus:@"Local session expired"];
    });
}
#endif
#ifndef OPENHC_LOCAL_SESSION_DEVICE_CANDIDATE
- (void)clearPairing {
    self.qrView.image=nil;self.qrView.hidden=YES;
    self.pinLabel.text=nil;self.pinLabel.hidden=YES;
}
#endif
- (void)viewDidLoad {
    [super viewDidLoad];
#ifndef OPENHC_LOCAL_SESSION_DEVICE_CANDIDATE
#ifdef OPENHC_LOCAL_SESSION_CANDIDATE
    if (!_localSession) _foreground=YES;
#else
    _foreground=YES;
#endif
    ohc_owner_fence_init(&_ownerFence);
#ifndef OHC_FOREGROUND_DEVICE_START_REQUEST
    /* Without the device Start transport, keep the initial request closed. */
    ohc_owner_fence_close(&_ownerFence);
#endif
#endif
    self.view.backgroundColor=UIColor.systemBackgroundColor;
    UILabel *title=[UILabel new];
    UILabel *limits=[UILabel new];limits.numberOfLines=0;
    self.statusLabel=[UILabel new];self.statusLabel.numberOfLines=0;
#if defined(OPENHC_MACH_RECEIPT_DEVICE_DIAGNOSTIC)
#ifdef OPENHC_MACH_RENDEZVOUS_PREFLIGHT
    title.text=@"OpenHC Mach Port Test";
    limits.text=@"Named service lookup";
    self.statusLabel.text=@"Lookup idle";
#else
    title.text=@"OpenHC Mach Receipt";
    limits.text=@"Diagnostic only";
    self.statusLabel.text=@"Mach receipt idle";
#endif
#elif defined(OPENHC_LOCAL_SESSION_DEVICE_CANDIDATE)
    title.text=@"OpenHC Local iPad · TEST ONLY";
    limits.text=@"Local only · No wireless · 0.1.0";
    self.statusLabel.text=@"Local session idle";
#else
    title.text=@"OpenHC Receiver · candidate R1";
    limits.text=@"生产接入：拒绝。目标启动 / 私有 FD / 调用者 / 独立恢复未验证。\nH.264 实验接线；DMSDP 服务为空，音频和触摸控制不可用。";
#ifdef OHC_FOREGROUND_DEVICE_START_REQUEST
    self.statusLabel.text=@"点击 Start Receiver 请求启动";
#else
    self.statusLabel.text=[@"Start blocked: " stringByAppendingString:OHCScanOwnerForeground.productionBlockReason];
#endif
    self.hotspotStatusLabel=[UILabel new];self.hotspotStatusLabel.numberOfLines=0;[self refreshHotspotReadiness];
    self.refreshHotspotButton=[UIButton buttonWithType:UIButtonTypeSystem];
    [self.refreshHotspotButton setTitle:@"Refresh hotspot status" forState:UIControlStateNormal];
    [self.refreshHotspotButton addTarget:self action:@selector(refreshHotspotReadiness) forControlEvents:UIControlEventTouchUpInside];
    self.qrView=[UIImageView new];self.qrView.contentMode=UIViewContentModeCenter;
    self.qrView.layer.magnificationFilter=kCAFilterNearest;self.qrView.layer.minificationFilter=kCAFilterNearest;
    self.pinLabel=[UILabel new];self.pinLabel.font=[UIFont monospacedDigitSystemFontOfSize:28 weight:UIFontWeightMedium];
#endif
    self.startButton=[UIButton buttonWithType:UIButtonTypeSystem];[self.startButton setTitle:@"Start Receiver" forState:UIControlStateNormal];
    [self.startButton addTarget:self action:@selector(startReceiver) forControlEvents:UIControlEventTouchUpInside];
    self.stopButton=[UIButton buttonWithType:UIButtonTypeSystem];[self.stopButton setTitle:@"Stop Receiver" forState:UIControlStateNormal];
    [self.stopButton addTarget:self action:@selector(stopReceiver) forControlEvents:UIControlEventTouchUpInside];self.stopButton.enabled=NO;
#ifdef OPENHC_LOCAL_SESSION_DEVICE_CANDIDATE
    NSArray<UIView *> *views=@[title,limits,self.statusLabel,self.startButton,self.stopButton];
#else
    NSArray<UIView *> *views=@[title,limits,self.statusLabel,self.hotspotStatusLabel,self.refreshHotspotButton,self.qrView,self.pinLabel,self.startButton,self.stopButton];
#endif
    UIStackView *stack=[[UIStackView alloc] initWithArrangedSubviews:views];
    stack.axis=UILayoutConstraintAxisVertical;stack.spacing=16;stack.alignment=UIStackViewAlignmentCenter;stack.translatesAutoresizingMaskIntoConstraints=NO;
    [self.view addSubview:stack];
#ifdef OHC_RECEIVER_PROJECTION
    _receiverStack=stack;
#endif
    [NSLayoutConstraint activateConstraints:@[
        [stack.centerXAnchor constraintEqualToAnchor:self.view.centerXAnchor],
        [stack.centerYAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.centerYAnchor],
        [stack.widthAnchor constraintLessThanOrEqualToConstant:520],
        [stack.leadingAnchor constraintGreaterThanOrEqualToAnchor:self.view.safeAreaLayoutGuide.leadingAnchor constant:20],
        [stack.trailingAnchor constraintLessThanOrEqualToAnchor:self.view.safeAreaLayoutGuide.trailingAnchor constant:-20]]];
#if defined(OPENHC_MACH_RECEIPT_DEVICE_DIAGNOSTIC)
    self.startButton.enabled=_foreground;
#elif defined(OPENHC_LOCAL_SESSION_DEVICE_CANDIDATE)
    self.startButton.enabled=_foreground && _localSession!=nil;
#else
    [NSLayoutConstraint activateConstraints:@[[self.qrView.widthAnchor constraintEqualToConstant:280],[self.qrView.heightAnchor constraintEqualToConstant:280]]];
    [self clearPairing];self.startButton.enabled=NO;
#ifdef OPENHC_LOCAL_SESSION_CANDIDATE
    if (_localSession) {
        title.text = @"OpenHC Local Session";
        limits.text = @"Simulator candidate";
        self.statusLabel.text = @"Local session idle";
        self.hotspotStatusLabel.hidden = YES;
        self.refreshHotspotButton.hidden = YES;
        [_localSession setForeground:_foreground];
        self.startButton.enabled = _foreground;
        return;
    }
#endif
#ifdef OHC_FOREGROUND_DEVICE_START_REQUEST
    /* The Launcher checks exclusive custody and durable recovery before
     * starting a Guard, even after an App restart. */
    self.startButton.enabled=_foreground && ohc_owner_start_allowed(&_ownerFence);
#else
    [OHCScanOwnerForeground queryProductionOwnerState:^(BOOL unavailable) {
        /* No client/UI value can assert restoration or an idle root owner. */
        (void)unavailable;self.startButton.enabled=NO;
    }];
#endif
#endif
}
#ifndef OPENHC_LOCAL_SESSION_DEVICE_CANDIDATE
#ifdef OPENHC_RECEIVER_OWNER_SIM_FIXTURE
/* Seed only the first Start in the separately linked Simulator app.
 * Neither this source nor this fence reset is in the installed receiver. */
- (BOOL)primeOwnerSmokeConnectionSource:(OHCScanOwnerFixtureSource)source {
    if(!NSThread.isMainThread || !self.isViewLoaded || !_foreground ||
       _attempt || _accepting || _fixtureSource || _client || !source ||
       ohc_owner_start_allowed(&_ownerFence) || self.startButton.enabled)return NO;
    _fixtureSource=[source copy];
    ohc_owner_fence_init(&_ownerFence);
    self.startButton.enabled=YES;
    return YES;
}
- (BOOL)primeOwnerSmokeClient:(OHCScanOwnerForeground *)client {
    if(!client)return NO;
    return [self primeOwnerSmokeConnectionSource:^dispatch_block_t(OHCScanOwnerConnectionCompletion deliver){
        deliver(client);
        return nil;
    }];
}
- (NSUInteger)ownerSmokeStartEntries {return _fixtureStartEntries;}
- (void)setOwnerSmokePairingDisplayed:(void (^)(uint64_t))callback {_fixturePairingDisplayed=[callback copy];}
- (BOOL)ownerSmokeRestartFenced {return ohc_owner_start_allowed(&_ownerFence)==false;}
#endif
- (void)refreshHotspotReadiness {
#ifdef OPENHC_LOCAL_SESSION_CANDIDATE
    if (_localSession) return;
#endif
    if (!_foreground) return;
    const char *path="/var/jb/usr/lib/libopenhcplatformstatus.dylib";
#ifdef OPENHC_SCAN_UI_TEST
    NSString *bundled=[[NSBundle mainBundle] pathForResource:@"libopenhcplatformstatus" ofType:@"dylib" inDirectory:@"Frameworks"];
    if (bundled) path=bundled.fileSystemRepresentation;
    else path="/openhc-test-plugin-missing.dylib";
#endif
    [self refreshHotspotReadinessFromPluginPath:path];
}
#ifdef OPENHC_SCAN_UI_TEST
- (void)refreshHotspotReadinessForTestingAtPluginPath:(NSString *)path {
    [self refreshHotspotReadinessFromPluginPath:path.fileSystemRepresentation];
}
#endif
- (void)refreshHotspotReadinessFromPluginPath:(const char *)path {
    ohc_platform_status_snapshot snapshot={0};
    ohc_platform_plugin_result result=ohc_platform_status_read_from_path(path,&snapshot);
    if(result==OHC_PLATFORM_PLUGIN_MISSING) {
        self.hotspotStatusLabel.text=@"Hotspot: UNKNOWN — OpenHC status plugin missing. Capability: UNKNOWN; bridge100: UNKNOWN; phone reachability: UNKNOWN.";
        return;
    }
    if(result==OHC_PLATFORM_PLUGIN_LOAD_FAILED) {
        self.hotspotStatusLabel.text=@"Hotspot: UNKNOWN — OpenHC status plugin could not be loaded. Capability: UNKNOWN; bridge100: UNKNOWN; phone reachability: UNKNOWN.";
        return;
    }
    if(result!=OHC_PLATFORM_PLUGIN_LOADED) {
        self.hotspotStatusLabel.text=@"Hotspot: UNKNOWN — OpenHC status plugin incompatible/unavailable. Capability: UNKNOWN; bridge100: UNKNOWN; phone reachability: UNKNOWN.";
        return;
    }
    NSString *bridge=@"UNKNOWN";
    switch(snapshot.bridge100_state) {
        case OHC_PLATFORM_BRIDGE_UP: bridge=@"UP (interface only)";break;
        case OHC_PLATFORM_BRIDGE_DOWN: bridge=@"DOWN";break;
        case OHC_PLATFORM_BRIDGE_ABSENT: bridge=@"ABSENT";break;
        default: break;
    }
    self.hotspotStatusLabel.text=[NSString stringWithFormat:
        @"Hotspot: %@; device capability: %@; bridge100: %@; phone reachability: %@.",
        snapshot.hotspot_availability==OHC_PLATFORM_VALUE_AVAILABLE?@"AVAILABLE":
            snapshot.hotspot_availability==OHC_PLATFORM_VALUE_UNAVAILABLE?@"UNAVAILABLE":@"UNKNOWN",
        snapshot.device_capability==OHC_PLATFORM_VALUE_AVAILABLE?@"AVAILABLE":
            snapshot.device_capability==OHC_PLATFORM_VALUE_UNAVAILABLE?@"UNAVAILABLE":@"UNKNOWN",
        bridge,
        snapshot.phone_connectability==OHC_PLATFORM_VALUE_AVAILABLE?@"AVAILABLE":
            snapshot.phone_connectability==OHC_PLATFORM_VALUE_UNAVAILABLE?@"UNAVAILABLE":@"UNKNOWN"];
}
#endif
- (void)startReceiver {
    NSAssert(NSThread.isMainThread,@"receiver on main");
#ifdef OPENHC_RECEIVER_OWNER_SIM_FIXTURE
    ++_fixtureStartEntries; /* Observe entry before any Start rejection. */
#endif
#if defined(OPENHC_MACH_RECEIPT_DEVICE_DIAGNOSTIC)
    [self startMachReceipt];
#elif defined(OPENHC_LOCAL_SESSION_CANDIDATE) || defined(OPENHC_LOCAL_SESSION_DEVICE_CANDIDATE)
    if (_localSession) {
        [self startLocalSession];
        return;
    }
#endif
#ifndef OPENHC_LOCAL_SESSION_DEVICE_CANDIDATE
    if(!_foreground || _accepting || !ohc_owner_start_allowed(&_ownerFence))return;
    [self clearPairing];NSUInteger attempt=++_attempt;
    /* Fence before requesting the handoff. Neither denial nor cancellation
     * can attest that the original owner/Guard restored its state. */
    ohc_owner_fence_close(&_ownerFence);
    _accepting=YES;self.startButton.enabled=NO;self.stopButton.enabled=YES;
    self.statusLabel.text=@"等待原 owner 的授权连接…";
    __weak OHCReceiverController *weak=self;
    OHCScanOwnerStartCompletion completion=^(OHCScanOwnerForeground *client,ohc_start_error failure) {
        OHCReceiverController *strong=weak;
        if(!strong || strong->_attempt!=attempt || !strong->_foreground ||
           !strong->_accepting || !strong->_ownerFence.closed) {
            [client discardUnstartedConnection];
            return;
        }
        strong->_cancelConnection=nil;
        if(!client) {
            ++strong->_attempt;strong->_accepting=NO;
            ohc_owner_fence_local_end(&strong->_ownerFence,OHC_LOCAL_WITHDRAWN);
            strong.stopButton.enabled=NO;
            NSString *reason=OHCScanOwnerForeground.productionBlockReason;
            switch(failure) {
                case OHC_START_ERROR_POLICY_MISSING:reason=@"启动政策缺失";break;
                case OHC_START_ERROR_CONFIGURATION_REJECTED:reason=@"接收端配置被拒绝";break;
                case OHC_START_ERROR_RECOVERY_BACKEND_UNAVAILABLE:reason=@"Guard 恢复后端不可用";break;
                default:break;
            }
            strong.statusLabel.text=[@"Start blocked: " stringByAppendingString:reason];
            return;
        }
        [strong adoptClient:client forAttempt:attempt];
    };
#ifdef OPENHC_RECEIVER_OWNER_SIM_FIXTURE
    if(_fixtureSource) {
        OHCScanOwnerFixtureSource source=_fixtureSource;_fixtureSource=nil;
        _cancelConnection=[OHCScanOwnerForeground connectFixtureSource:source completion:^(OHCScanOwnerForeground *client){
            completion(client,client?OHC_START_ERROR_NONE:OHC_START_ERROR_GENERIC);
        }];
        return;
    }
#endif
    _cancelConnection=[OHCScanOwnerForeground connectProductionWithStartCompletion:completion];
#endif
}
#ifndef OPENHC_LOCAL_SESSION_DEVICE_CANDIDATE
#ifdef OHC_RECEIVER_PROJECTION
- (void)removeProjection {
    OHCProjectionSurface *surface=_projectionView;
    OHCForegroundVideoPipe *pipe=_projectionPipe;
    _projectionView=nil;_projectionPipe=nil;_projectionSink=nil;_projectionDeadline=0;
    if(surface)[_receiverStack removeArrangedSubview:surface];
    [surface removeFromSuperview];[surface revokeInput];[pipe close];
}
- (CGRect)projectedVideoRect {
    NSAssert(NSThread.isMainThread,@"projection geometry on main");
    if(!_projectionView.superview || _projectionView.hidden || !_foreground || !_accepting ||
       ![_client authorizesTakenVideoGeneration:_ownerFence.generation deadline:_projectionDeadline])return CGRectNull;
    CGSize size=_projectionSink.presentationSize;
    if(size.width<=0 || size.height<=0 || CGRectIsEmpty(_projectionView.bounds))return CGRectNull;
    CGRect fit=AVMakeRectWithAspectRatioInsideRect(size,_projectionView.bounds);
    return [_projectionView convertRect:fit toView:self.view];
}
- (BOOL)bindProjectionInputForClient:(OHCScanOwnerForeground *)client generation:(uint64_t)generation
    deadline:(int64_t)deadline ready:(OHCProjectionInputReady)ready
    submit:(OHCProjectionInputSubmit)submit revoke:(dispatch_block_t)revoke {
    NSAssert(NSThread.isMainThread,@"projection input on main");
    if(!client || client!=_client || !generation || generation!=_ownerFence.generation ||
       deadline!=_projectionDeadline || CGRectIsNull([self projectedVideoRect]) || !ready)return NO;
    NSUInteger attempt=_attempt;
    __weak OHCReceiverController *weak=self;
    __weak OHCScanOwnerForeground *originalClient=client;
    return [_projectionView bindInputWithRect:^CGRect{
        OHCReceiverController *strong=weak;
        if(!strong)return CGRectNull;
        CGRect rect=[strong projectedVideoRect];
        return CGRectIsNull(rect)?CGRectNull:[strong->_projectionView convertRect:rect fromView:strong.view];
    } ready:^BOOL{
        OHCReceiverController *strong=weak;
        return strong && originalClient && originalClient==strong->_client && strong->_attempt==attempt &&
            strong->_ownerFence.generation==generation && strong->_projectionDeadline==deadline &&
            !CGRectIsNull([strong projectedVideoRect]) && ready();
    } submit:submit revoke:revoke];
}
- (void)revokeProjectionInputForClient:(OHCScanOwnerForeground *)client generation:(uint64_t)generation
    deadline:(int64_t)deadline {
    NSAssert(NSThread.isMainThread,@"projection input on main");
    if(client && client==_client && generation==_ownerFence.generation && deadline==_projectionDeadline)
        [_projectionView revokeInput];
}
- (void)enableProjectionInputForGeneration:(uint64_t)generation {
    __weak OHCScanOwnerForeground *client=_client;
    __weak OHCReceiverController *weak=self;
    int64_t deadline=_projectionDeadline;
    [self bindProjectionInputForClient:client generation:generation deadline:deadline ready:^BOOL{
        return [client canSubmitTouchForGeneration:generation deadline:deadline];
    } submit:^(int32_t action,double x,double y,void (^completion)(BOOL)) {
        OHCScanOwnerForeground *strong=client;
        if(strong)[strong submitTouchForGeneration:generation deadline:deadline action:action x:x y:y completion:completion];
        else completion(NO);
    } revoke:^{
        OHCReceiverController *strong=weak;
        if(strong && client && strong->_client==client && strong->_projectionView &&
           strong->_ownerFence.generation==generation && strong->_projectionDeadline==deadline)
            [strong stopReceiver];
    }];
}
- (void)attachProjectionForGeneration:(uint64_t)generation attempt:(NSUInteger)attempt {
    if(_projectionPipe || !_accepting || !_foreground || _attempt!=attempt ||
       _ownerFence.generation!=generation || self.qrView.image || !_receiverStack)return;
    ohc_video_binding binding={0};int width=0,height=0;
    int fd=[_client takeVideoForGeneration:generation binding:&binding maximumWidth:&width maximumHeight:&height];
    if(fd<0)return;
    OHCProjectionSurface *view=[[OHCProjectionSurface alloc] initWithFrame:CGRectZero];
    view.hidden=YES;view.userInteractionEnabled=NO;view.clipsToBounds=YES;
    view.backgroundColor=UIColor.blackColor;view.translatesAutoresizingMaskIntoConstraints=NO;
    AVSampleBufferDisplayLayer *layer=(AVSampleBufferDisplayLayer *)view.layer;
    layer.videoGravity=AVLayerVideoGravityResizeAspect;
    OHCAppleVideoSink *sink=[[OHCAppleVideoSink alloc] initWithLayer:layer maximumWidth:width maximumHeight:height];
    __weak OHCReceiverController *weak=self;
    __weak OHCScanOwnerForeground *client=_client;
    OHCForegroundVideoPipe *pipe=[[OHCForegroundVideoPipe alloc] initWithDescriptor:fd binding:binding writer:NO sink:sink
        authorize:^BOOL(uint64_t g,int64_t deadline){return [client authorizesTakenVideoGeneration:g deadline:deadline];}
        revoke:^(__unused uint64_t g){} ownerQueue:dispatch_get_main_queue()
        result:^(uint64_t g,__unused uint64_t units,__unused uint64_t decoded,uint64_t enqueued,BOOL terminal){
            OHCReceiverController *strong=weak;
            if(!strong || strong->_attempt!=attempt || strong->_client!=client || !strong->_projectionPipe ||
               strong->_ownerFence.generation!=g)return;
            if(terminal || ![client authorizesTakenVideoGeneration:g deadline:binding.deadline]) {
                // The normal media session is no longer usable. End the
                // original control session even if no touch was ever bound.
                [strong stopReceiver];return;
            }
            if(enqueued && strong->_projectionView.hidden) {
                strong->_projectionView.hidden=NO;
                [strong.view layoutIfNeeded];
                [strong enableProjectionInputForGeneration:g];
            }
        }];
    if(!pipe || ![pipe bindOwnerGeneration:generation deadline:binding.deadline
                    profileCommitment:[NSData dataWithBytes:binding.profile length:sizeof(binding.profile)]]){
        [pipe close];[self stopReceiver];return;
    }
    _projectionView=view;_projectionSink=sink;_projectionPipe=pipe;_projectionDeadline=binding.deadline;
    [_receiverStack insertArrangedSubview:view atIndex:_receiverStack.arrangedSubviews.count-2];
    NSLayoutConstraint *heightLimit=[view.heightAnchor constraintEqualToConstant:280];
    heightLimit.priority=UILayoutPriorityDefaultHigh;
    [NSLayoutConstraint activateConstraints:@[heightLimit,[view.widthAnchor constraintEqualToAnchor:_receiverStack.widthAnchor],
        [view.heightAnchor constraintLessThanOrEqualToAnchor:self.view.safeAreaLayoutGuide.heightAnchor multiplier:.32]]];
}
#endif
- (void)adoptClient:(OHCScanOwnerForeground *)client forAttempt:(NSUInteger)attempt {
    _client=client;
    self.statusLabel.text=@"等待原 owner 的真实 FE35 双就绪…";
    __weak OHCReceiverController *weak=self;
    _client.publication=^(NSString *kind,uint64_t generation,NSString *qr,NSString *pin) {
        OHCReceiverController *strong=weak;
        if(!strong || strong->_attempt!=attempt)return;
        if([kind isEqualToString:@"STARTED"]) {
            if(!ohc_owner_fence_bind(&strong->_ownerFence,generation)) {
                [strong stopReceiver];
                strong.statusLabel.text=@"FE35 session generation rejected; pairing remains hidden";
                return;
            }
            return;
        }
        if(!strong->_foreground || !strong->_accepting || !strong->_ownerFence.closed)return;
        /* WITHDRAWN is a local terminal from the current client, including
         * generation zero if its connection failed before STARTED. It can
         * only revoke this attempt; it never binds a generation or restores. */
        if([kind isEqualToString:@"WITHDRAWN"] && strong->_ownerFence.generation==generation) {
            ++strong->_attempt;
            strong->_accepting=NO;
            strong->_client.publication=nil;
            strong->_client=nil;
            [strong clearPairing];
#ifdef OHC_RECEIVER_PROJECTION
            [strong removeProjection];
#endif
            ohc_owner_fence_local_end(&strong->_ownerFence,OHC_LOCAL_WITHDRAWN);
            strong.stopButton.enabled=NO;strong.startButton.enabled=NO;
            strong.statusLabel.text=generation?@"会话已撤销；等待同 generation 的独立恢复证明；Start 仍锁定":
                @"FE35 会话未建立：控制连接已关闭；恢复状态未知，Start 仍锁定";
            return;
        }
        if(!generation || strong->_ownerFence.generation!=generation)return;
#ifdef OHC_RECEIVER_PROJECTION
        if(strong->_projectionPipe && ![strong->_client authorizesTakenVideoGeneration:generation
                deadline:strong->_projectionDeadline])[strong removeProjection];
#endif
        if([kind isEqualToString:@"CONTROL_CONNECTED"]) {
            NSLog(@"FE35_SCAN_PHASE phase=CONTROL_CONNECTED generation=%llu",(unsigned long long)generation);
            strong.statusLabel.text=@"FE35 控制已接入；未确认 FE36 认证";
            return; /* The existing CLEAR_PAIRING path owns QR/PIN revocation. */
        }
#ifdef OHC_RECEIVER_PROJECTION
        if([kind isEqualToString:@"TOUCH_READY"]) {
            [strong enableProjectionInputForGeneration:generation];
            return;
        }
#endif
        if([kind isEqualToString:@"FE36_AUTHENTICATED"]) {
            NSLog(@"FE35_SCAN_PHASE phase=FE36_AUTHENTICATED generation=%llu",(unsigned long long)generation);
            strong.statusLabel.text=@"FE36 认证已通过；尚未确认 Wi-Fi/TCP 接入";
            return;
        }
        if([kind isEqualToString:@"AUTH_HANDOFF"]) {
            NSLog(@"FE35_SCAN_PHASE phase=AUTH_HANDOFF generation=%llu",(unsigned long long)generation);
        }
        if([kind isEqualToString:@"PAIRING_READY"]) {
            UIImage *image=OHCScanQRCode(qr,3,NULL);
            if(!image){[strong stopReceiver];strong.statusLabel.text=@"二维码显示失败；已请求停止";return;}
            strong.qrView.image=image;strong.qrView.hidden=NO;strong.pinLabel.text=pin;strong.pinLabel.hidden=NO;
            NSLog(@"FE35_SCAN_PHASE phase=PAIRING_QR_DISPLAYED generation=%llu",(unsigned long long)generation);
            strong.statusLabel.text=@"FE35 双就绪；等待同会话扫码";
#ifdef OPENHC_RECEIVER_OWNER_SIM_FIXTURE
            if(strong->_fixturePairingDisplayed)strong->_fixturePairingDisplayed(generation);
#endif
        } else {
            [strong clearPairing];
            if([kind isEqualToString:@"AUTH_HANDOFF"])strong.statusLabel.text=@"同会话认证进行中（不是认证成功）";
            else if([kind isEqualToString:@"NETWORK_CONNECTED"]) {
                strong.statusLabel.text=@"原 lease 下 TCP 已接入；等待真实视频帧";
#ifdef OHC_RECEIVER_PROJECTION
                [strong attachProjectionForGeneration:generation attempt:attempt];
#endif
            }
            else if([kind isEqualToString:@"FIRST_FRAME_ENQUEUED"])strong.statusLabel.text=@"首帧已解码并入显示队列；不代表设备互通验收或完整投屏服务";
            else strong.statusLabel.text=@"配对信息已撤销";
        }
    };
    [_client start];
}
- (BOOL)cancelPendingConnection {
    dispatch_block_t cancel=_cancelConnection;_cancelConnection=nil;
    if(cancel)cancel();
    return cancel!=nil;
}
#endif
- (void)stopReceiver {
    NSAssert(NSThread.isMainThread,@"receiver on main");
#if defined(OPENHC_MACH_RECEIPT_DEVICE_DIAGNOSTIC)
    [self finishReceiptWithStatus:@"Mach receipt stopped"];
#elif defined(OPENHC_LOCAL_SESSION_CANDIDATE) || defined(OPENHC_LOCAL_SESSION_DEVICE_CANDIDATE)
    if (_localSession) {
        [self endLocalSessionWithStatus:@"Local session stopped"];
        return;
    }
#endif
#ifndef OPENHC_LOCAL_SESSION_DEVICE_CANDIDATE
    ++_attempt;_accepting=NO;[self clearPairing];
#ifdef OHC_RECEIVER_PROJECTION
    [self removeProjection];
#endif
    BOOL pending=[self cancelPendingConnection];
    OHCScanOwnerForeground *client=_client;_client=nil;client.publication=nil;[client stop];
    if(client || pending)ohc_owner_fence_local_end(&_ownerFence,OHC_LOCAL_STOP);
    self.statusLabel.text=client?@"已请求停止；等待独立恢复证明，Start 仍锁定":
        pending?@"已取消授权连接；原 owner 状态未知，Start 仍锁定":@"未发送停止；原 owner 状态未知，Start 仍锁定";
    self.startButton.enabled=_foreground && ohc_owner_start_allowed(&_ownerFence);self.stopButton.enabled=NO;
#endif
}
- (void)invalidateForBackground {
    _foreground=NO;
#ifndef OPENHC_LOCAL_SESSION_DEVICE_CANDIDATE
    self.refreshHotspotButton.enabled=NO;
#endif
#if defined(OPENHC_MACH_RECEIPT_DEVICE_DIAGNOSTIC)
    [self finishReceiptWithStatus:@"Mach receipt cancelled in background"];
#elif defined(OPENHC_LOCAL_SESSION_CANDIDATE) || defined(OPENHC_LOCAL_SESSION_DEVICE_CANDIDATE)
    if (_localSession) {
        [_localSession setForeground:NO];
        [self endLocalSessionWithStatus:@"Local session ended in background"];
        return;
    }
#endif
#ifndef OPENHC_LOCAL_SESSION_DEVICE_CANDIDATE
    ++_attempt;_accepting=NO;[self clearPairing];
#ifdef OHC_RECEIVER_PROJECTION
    [self removeProjection];
#endif
    BOOL pending=[self cancelPendingConnection];
    OHCScanOwnerForeground *client=_client;_client=nil;client.publication=nil;[client background];
    if(client || pending)ohc_owner_fence_local_end(&_ownerFence,OHC_LOCAL_BACKGROUND);
    self.statusLabel.text=client?@"后台：配对已撤销；等待独立恢复证明，Start 保持锁定":
        pending?@"后台：已取消授权连接；原 owner 状态未知，Start 保持锁定":@"后台；原 owner 状态未知，Start 保持锁定";
    self.startButton.enabled=NO;self.stopButton.enabled=NO;
#endif
}
- (void)resumeForeground {
    _foreground=YES;
#if defined(OPENHC_MACH_RECEIPT_DEVICE_DIAGNOSTIC)
    self.startButton.enabled = !_accepting;
#elif defined(OPENHC_LOCAL_SESSION_CANDIDATE) || defined(OPENHC_LOCAL_SESSION_DEVICE_CANDIDATE)
    if (_localSession) {
        [_localSession setForeground:YES];
        self.startButton.enabled = !_accepting;
        return;
    }
#endif
#ifndef OPENHC_LOCAL_SESSION_DEVICE_CANDIDATE
    self.refreshHotspotButton.enabled=YES;[self refreshHotspotReadiness];self.startButton.enabled=!_accepting && ohc_owner_start_allowed(&_ownerFence);
#endif
}
- (void)dealloc {
#if defined(OPENHC_MACH_RECEIPT_DEVICE_DIAGNOSTIC)
    [self releaseReceiptAttempt];
#ifndef OHC_MACH_NAMED_LOOKUP
    [self releaseReceiptEndpoint];
#endif
#elif defined(OPENHC_LOCAL_SESSION_CANDIDATE) || defined(OPENHC_LOCAL_SESSION_DEVICE_CANDIDATE)
    [_localSession cancel];
#endif
#ifndef OPENHC_LOCAL_SESSION_DEVICE_CANDIDATE
#ifdef OHC_RECEIVER_PROJECTION
    [_projectionView revokeInput];
    [_projectionPipe close];
#endif
    if(_cancelConnection)_cancelConnection();
    _client.publication=nil;[_client stop];
#endif
}
@end
@implementation OHCReceiverDelegate
- (BOOL)application:(UIApplication *)app didFinishLaunchingWithOptions:(NSDictionary *)options {
    (void)app;(void)options;self.window=[[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
#if defined(OPENHC_MACH_RECEIPT_DEVICE_DIAGNOSTIC)
    self.controller = [OHCReceiverController new];
#ifdef OPENHC_MACH_RECEIPT_PLATFORM_BINDING
    OHCConfigureReceiptEndpoint(self.controller);
#endif
#elif defined(OPENHC_LOCAL_SESSION_CANDIDATE) || defined(OPENHC_LOCAL_SESSION_DEVICE_CANDIDATE)
    self.controller = [OHCReceiverController localSessionCandidate];
#else
    self.controller=[OHCReceiverController new];
#endif
    self.window.rootViewController=self.controller;[self.window makeKeyAndVisible];return YES;
}
- (void)applicationWillResignActive:(UIApplication *)app {(void)app;[self.controller invalidateForBackground];}
- (void)applicationDidEnterBackground:(UIApplication *)app {(void)app;[self.controller invalidateForBackground];}
- (void)applicationDidBecomeActive:(UIApplication *)app {(void)app;[self.controller resumeForeground];}
@end

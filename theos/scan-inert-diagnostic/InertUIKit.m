#import "../scan-ui/ReceiverController.h"
#define ID_APP_STORAGE
#import "InertStorage.h"
#include <limits.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

static void showHolding(void *context) {
    dispatch_block_t update=(__bridge dispatch_block_t)context;
    dispatch_async(dispatch_get_main_queue(),update);
}

static const char childPath[]="/var/jb/usr/libexec/openhc-inert-diagnostic/openhc-inert-child";
/* Scope the durable fence to this diagnostic application's storage. The
 * marker is never read as evidence about the production Owner or recovery. */
static int openAppLibrary(uid_t owner,id_evidence *ev) {
    __attribute__((objc_precise_lifetime)) NSString *home=NSHomeDirectory();
    const char *homePath=home.fileSystemRepresentation;
    if(!id_data_home(homePath)){id_note(ev,"app-home-not-container",0);return -1;}
    NSError *lookupError=nil;
    __attribute__((objc_precise_lifetime)) NSURL *library=[NSFileManager.defaultManager URLForDirectory:NSLibraryDirectory
        inDomain:NSUserDomainMask appropriateForURL:nil create:NO error:&lookupError];
    if(!library.isFileURL) {
        if([lookupError.domain isEqualToString:NSPOSIXErrorDomain])id_note(ev,"library-locate-posix",(int)lookupError.code);
        else if([lookupError.domain isEqualToString:NSCocoaErrorDomain])id_note(ev,"library-locate-cocoa",(int)lookupError.code);
        else id_note(ev,"library-locate",0);
        return -1;
    }
    const char *libraryPath=library.fileSystemRepresentation;
    if(!id_data_library(homePath,libraryPath)) {
        id_note(ev,"library-not-in-app-home",0);return -1;
    }
    if(!owner){id_note(ev,"app-uid-root",0);return -1;}
    /* Probe only the Foundation-selected Library. Opening the container
     * root as a directory is not required; do not try alternate paths/flags. */
    int lib=open(libraryPath,ID_DIR_FLAGS);
    if(lib<0){id_note(ev,"library-direct-open",errno);return -1;}
    char opened[PATH_MAX];
    if(fcntl(lib,F_GETPATH,opened)<0)id_note(ev,"library-fd-path",errno);
    else if(!id_data_library(homePath,opened))id_note(ev,"library-fd-mismatch",0);
    else if(id_check_directory(lib,owner,false,ev,"library-stat","library-owner","library-mode"))return lib;
    close(lib);
    return -1;
}
static int openTestDirectory(id_evidence *ev) {
    uid_t owner=geteuid();
    int lib=openAppLibrary(owner,ev);
    if(lib<0)return -1;
    int dir=id_open_test_directory(lib,owner,ev);
    close(lib);
    return dir;
}

@interface InertController : OHCReceiverController
@end
@implementation InertController {
    atomic_bool _cancel;
    BOOL _running, _active, _fenced;
    uint64_t _generation;
    UIBackgroundTaskIdentifier _cleanupTask;
}
- (void)viewDidLoad {
    [super viewDidLoad];
    atomic_init(&_cancel,false);
    _cleanupTask=UIBackgroundTaskInvalid;
    self.statusLabel.text=@"TEST ONLY - private child launch; no pairing, Wi-Fi or Bluetooth.";
    UIView *stack=self.startButton.superview;
    if([stack isKindOfClass:UIStackView.class]) {
        NSArray<UIView *> *labels=((UIStackView *)stack).arrangedSubviews;
        if(labels.count>=2 && [labels[0] isKindOfClass:UILabel.class] && [labels[1] isKindOfClass:UILabel.class]) {
            ((UILabel *)labels[0]).text=@"OpenHC - TEST ONLY";
            ((UILabel *)labels[1]).text=@"Inert process diagnostic. Production Start remains unavailable.";
        }
    }
    [self.startButton setTitle:@"Start inert test" forState:UIControlStateNormal];
    [self.stopButton setTitle:@"Stop inert test" forState:UIControlStateNormal];
}
/* The inherited production view registers the actual Start and Stop selectors.
 * Only this separate executable supplies overrides; never call super here. */
- (void)startReceiver {
    if(!_active || _running || _fenced || _generation==UINT64_MAX)return;
    int64_t start=id_now();
    if(start<0){self.statusLabel.text=@"TEST ONLY - monotonic clock unavailable.";return;}
    uint64_t generation=++_generation;
    _running=YES;atomic_store(&_cancel,false);
    self.startButton.enabled=NO;self.stopButton.enabled=YES;
    self.statusLabel.text=@"TEST ONLY - waiting for private child receipt and reap.";
    __weak InertController *weak=self;
    _cleanupTask=[UIApplication.sharedApplication beginBackgroundTaskWithExpirationHandler:^{
        InertController *strong=weak;
        if(!strong)return;
        [strong stopReceiver];
        [strong finishBackgroundTask];
    }];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
        id_evidence evidence={0};
        int dir=openTestDirectory(&evidence),result=ID_FENCED;
        if(dir>=0) {
            uint8_t nonce[ID_NONCE];arc4random_buf(nonce,sizeof(nonce));
            dispatch_block_t update=^{
                if(self->_running && self->_generation==generation && !atomic_load(&self->_cancel))
                    self.statusLabel.text=@"TEST ONLY - synthetic snapshot verified; holding for Stop/background.";
            };
            result=id_run(dir,childPath,nonce,generation,start,&self->_cancel,&evidence,
                          showHolding,(__bridge void *)update);close(dir);
        }
        dispatch_async(dispatch_get_main_queue(),^{
            self->_running=NO;self->_fenced=result==ID_FENCED;
            [self finishBackgroundTask];
            self.startButton.enabled=self->_active && !self->_fenced;
            self.stopButton.enabled=NO;
            if(result==ID_FENCED)self.statusLabel.text=@"TEST ONLY - diagnostic fence or storage failure. Start blocked.";
            else if(result==ID_CANCEL_EOF_REAPED)self.statusLabel.text=@"TEST ONLY - CANCEL_EOF_REAPED; diagnostic fence cleared.";
            else if(result==ID_CANCEL_FORCED_REAP)self.statusLabel.text=@"TEST ONLY FAIL - CANCEL_FORCED_REAP; child reaped, not graceful.";
            else if(result==ID_CANCEL_OTHER_REAP)self.statusLabel.text=@"TEST ONLY FAIL - child reaped; graceful cancellation not confirmed.";
            else if(result==ID_CANCEL_NO_CHILD)self.statusLabel.text=@"TEST ONLY - cancelled before child launch; no reap measured.";
            else if(result==ID_PASS)self.statusLabel.text=@"TEST ONLY PASS - private receipt and direct-child reap. No pairing.";
            else if(result==ID_SPAWN_FAILED)self.statusLabel.text=@"TEST ONLY FAIL - fixed child launch rejected.";
            else self.statusLabel.text=@"TEST ONLY FAIL - launch, receipt, exit or deadline rejected.";
            self.statusLabel.text=[self.statusLabel.text stringByAppendingFormat:
                @"\n%s; error=%d; spawned=%d; reaped=%d",evidence.stage?evidence.stage:"unknown",
                evidence.error,evidence.spawned,evidence.reaped];
        });
    });
}
- (void)finishBackgroundTask {
    if(_cleanupTask==UIBackgroundTaskInvalid)return;
    UIBackgroundTaskIdentifier task=_cleanupTask;_cleanupTask=UIBackgroundTaskInvalid;
    [UIApplication.sharedApplication endBackgroundTask:task];
}
- (void)stopReceiver {
    if(!_running)return;
    atomic_store(&_cancel,true);
    self.stopButton.enabled=NO;
    self.statusLabel.text=@"TEST ONLY - cancellation requested; awaiting child cleanup.";
}
- (void)invalidateForBackground {
    _active=NO;self.startButton.enabled=NO;[self stopReceiver];
}
- (void)resumeForeground {
    _active=YES;self.startButton.enabled=!_running && !_fenced;
}
@end

@interface InertDelegate : OHCReceiverDelegate
@end
@implementation InertDelegate
- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)options {
    (void)application;(void)options;
    self.window=[[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
    self.controller=[InertController new];self.window.rootViewController=self.controller;
    [self.window makeKeyAndVisible];return YES;
}
@end
int main(int argc,char **argv) {
    @autoreleasepool { return UIApplicationMain(argc,argv,nil,NSStringFromClass(InertDelegate.class)); }
}

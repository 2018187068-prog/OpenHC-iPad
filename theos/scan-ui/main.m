#import "ScanDemo.h"
#import "ReceiverController.h"
int main(int argc, char *argv[]) {
    @autoreleasepool {
#ifdef OPENHC_SCAN_UI_TEST
#ifdef OPENHC_LOCAL_SESSION_APP
        return UIApplicationMain(argc, argv, nil, NSStringFromClass(OHCReceiverDelegate.class));
#else
        return UIApplicationMain(argc, argv, nil, NSStringFromClass(OHCScanDemoDelegate.class));
#endif
#else
        return UIApplicationMain(argc, argv, nil, NSStringFromClass(OHCReceiverDelegate.class));
#endif
    }
}

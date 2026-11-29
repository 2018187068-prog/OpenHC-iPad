#import "ScanDemo.h"
#import "ReceiverController.h"
int main(int argc, char *argv[]) {
    @autoreleasepool {
#ifdef OPENHC_SCAN_UI_TEST
        return UIApplicationMain(argc, argv, nil, NSStringFromClass(OHCScanDemoDelegate.class));
#else
        return UIApplicationMain(argc, argv, nil, NSStringFromClass(OHCReceiverDelegate.class));
#endif
    }
}

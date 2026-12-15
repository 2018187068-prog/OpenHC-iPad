#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <unistd.h>
#include "DemoHotspotDiscovery.h"

static void *manager;
static void (*set_discovery)(void *,int);

bool demo_hotspot_discovery_available(void) {
    if(geteuid()!=0)return false;
    static dispatch_once_t once;
    dispatch_once(&once,^{
        void *handle=dlopen("/System/Library/PrivateFrameworks/MobileWiFi.framework/MobileWiFi",RTLD_NOW|RTLD_LOCAL);
        if(!handle)return;
        void *(*create)(CFAllocatorRef,int)=dlsym(handle,"WiFiManagerClientCreate");
        void (*schedule)(void *,CFRunLoopRef,CFStringRef)=dlsym(handle,"WiFiManagerClientScheduleWithRunLoop");
        set_discovery=dlsym(handle,"WiFiManagerClientSetMISDiscoveryState");
        if(create && schedule && set_discovery) {
            manager=create(kCFAllocatorDefault,0);
            if(manager)schedule(manager,CFRunLoopGetMain(),kCFRunLoopDefaultMode);
        }
    });
    return manager && set_discovery;
}

bool demo_hotspot_discovery(bool enabled) {
    if(!demo_hotspot_discovery_available())return false;
    set_discovery(manager,enabled?1:0);
    return true;
}

/* Called once by --hotspot-test immediately before MIS ON. Keep the copied
 * device list and current network alive through the Showcase-matched call. */
bool demo_hotspot_test_disassociate_current_network(void) {
    @autoreleasepool {
        void *handle=dlopen("/System/Library/PrivateFrameworks/MobileWiFi.framework/MobileWiFi",RTLD_NOW|RTLD_LOCAL);
        if(!handle || !manager)return false;
        CFArrayRef (*copy_devices)(void *)=dlsym(handle,"WiFiManagerClientCopyDevices");
        void *(*copy_current)(void *)=dlsym(handle,"WiFiDeviceClientCopyCurrentNetwork");
        int (*disassociate)(void *)=dlsym(handle,"WiFiDeviceClientDisassociate");
        if(!copy_devices || !copy_current || !disassociate)return false;
        CFArrayRef devices=copy_devices(manager);
        void *device=devices && CFArrayGetCount(devices)>0 ? (void *)CFArrayGetValueAtIndex(devices,0) : NULL;
        void *network=device ? copy_current(device) : NULL;
        if(network) {
            const int rc=disassociate(device);
            fprintf(stderr,"demo hotspot test disassociate had_network=1 rc=%d\n",rc);
            CFRelease(network);
        } else {
            fprintf(stderr,"demo hotspot test disassociate had_network=0\n");
        }
        if(devices)CFRelease(devices);
        return true;
    }
}

void demo_hotspot_discovery_pump(void) {
    @autoreleasepool {
        (void)CFRunLoopRunInMode(kCFRunLoopDefaultMode,0,true);
    }
}

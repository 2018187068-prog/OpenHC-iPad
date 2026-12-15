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

void demo_hotspot_discovery_pump(void) {
    @autoreleasepool {
        (void)CFRunLoopRunInMode(kCFRunLoopDefaultMode,0,true);
    }
}

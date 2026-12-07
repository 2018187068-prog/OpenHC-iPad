#define _DARWIN_C_SOURCE 1
#import "ScanHotspotMIS.h"
#include "ScanLeaseChannel.h"
#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <net/if.h>
#include <ifaddrs.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* Capture selector ABI before calling. The fixed system bundle reference is
 * kept resident: Objective-C classes may outlive the first read. */
enum { mis_off=1022, mis_on=1023 };
static id mis_manager(void) {
    static id manager;
    static dispatch_once_t once;
    dispatch_once(&once,^{
        if(!dlopen("/System/Library/PreferenceBundles/WirelessModemSettings.bundle/WirelessModemSettings",RTLD_NOW|RTLD_LOCAL))return;
        @try {
            Class cls=NSClassFromString(@"MISManager");
            SEL shared=NSSelectorFromString(@"sharedManager");
            NSMethodSignature *sig=[cls methodSignatureForSelector:shared];
            if(!sig || sig.numberOfArguments!=2 || strcmp(sig.methodReturnType,@encode(id)))return;
            id (*method)(id,SEL)=(id (*)(id,SEL))[cls methodForSelector:shared];
            if(!method)return;
            id candidate=method(cls,shared);
            sig=[candidate methodSignatureForSelector:NSSelectorFromString(@"getState:andReason:")];
            if(!sig || sig.numberOfArguments!=4 || strcmp(sig.methodReturnType,@encode(void)) ||
               strcmp([sig getArgumentTypeAtIndex:2],@encode(int *)) || strcmp([sig getArgumentTypeAtIndex:3],@encode(int *)))return;
            sig=[candidate methodSignatureForSelector:NSSelectorFromString(@"setState:")];
            if(!sig || sig.numberOfArguments!=3 || strcmp(sig.methodReturnType,@encode(void)) ||
               strcmp([sig getArgumentTypeAtIndex:2],@encode(int)))return;
            manager=candidate;
        } @catch(__unused NSException *exception) {manager=nil;}
    });
    return manager;
}
static int64_t lease_now(void *unused) {(void)unused;return ohc_lease_now();}
static ohc_hotspot_bridge bridge_state(void) {
    struct ifaddrs *head=NULL;
    if(getifaddrs(&head))return OHC_HOTSPOT_BRIDGE_UNKNOWN;
    bool up=false, ipv4=false;
    for(const struct ifaddrs *p=head;p;p=p->ifa_next) {
        if(!p->ifa_name || strcmp(p->ifa_name,"bridge100") || !(p->ifa_flags&IFF_UP))continue;
        up=true;
        if(p->ifa_addr && p->ifa_addr->sa_family==AF_INET)ipv4=true;
    }
    freeifaddrs(head);
    if(!up)return OHC_HOTSPOT_BRIDGE_DOWN;
    return ipv4?OHC_HOTSPOT_BRIDGE_UP:OHC_HOTSPOT_BRIDGE_UNKNOWN;
}
static ohc_hotspot_facts sample(void *unused) {
    (void)unused;
    ohc_hotspot_facts facts={0};
    @autoreleasepool {
        @try {
            id manager=mis_manager();
            SEL action=NSSelectorFromString(@"getState:andReason:");
            void (*method)(id,SEL,int *,int *)=(void (*)(id,SEL,int *,int *))[manager methodForSelector:action];
            if(!method)return facts;
            int before=-1,after=-1,reason=-1;
            method(manager,action,&before,&reason);
            facts.bridge=bridge_state();
            method(manager,action,&after,&reason);
            if(before==after)facts.state=after==mis_off?OHC_HOTSPOT_OFF:after==mis_on?OHC_HOTSPOT_ON:OHC_HOTSPOT_UNKNOWN;
        } @catch(__unused NSException *exception) {return (ohc_hotspot_facts){0};}
    }
    return facts;
}
static bool request(void *unused,ohc_hotspot_state wanted) {
    (void)unused;
    if(geteuid()!=0 || (wanted!=OHC_HOTSPOT_OFF && wanted!=OHC_HOTSPOT_ON))return false;
    @try {
        id manager=mis_manager();
        SEL action=NSSelectorFromString(@"setState:");
        void (*method)(id,SEL,int)=(void (*)(id,SEL,int))[manager methodForSelector:action];
        if(!method)return false;
        method(manager,action,wanted==OHC_HOTSPOT_ON?mis_on:mis_off);
        return true;
    } @catch(__unused NSException *exception) {return false;}
}
bool ohc_hotspot_mis_platform(ohc_hotspot_platform *out) {
    if(!out)return false;
    *out=(ohc_hotspot_platform){0};
    if(geteuid()!=0 || !mis_manager())return false;
    *out=(ohc_hotspot_platform){lease_now,sample,request,NULL};
    return true;
}

bool ohc_hotspot_mis_baseline_off(void) {
    ohc_hotspot_platform platform;
    if(!ohc_hotspot_mis_platform(&platform))return false;
    const ohc_hotspot_facts facts=platform.sample(platform.context);
    return facts.state==OHC_HOTSPOT_OFF && facts.bridge==OHC_HOTSPOT_BRIDGE_DOWN;
}

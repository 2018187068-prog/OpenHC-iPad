/* Copied from the OpenHC P1 controller probe at e56cc3610ebf384ab2b1a6096a832127d9977a30. */
#include "ScanLocalControllerIdentity.h"
#include <TargetConditionals.h>
#include <string.h>
#if TARGET_OS_IOS && !TARGET_OS_SIMULATOR
#include <CoreFoundation/CoreFoundation.h>
#include <dlfcn.h>
#include <mach/mach.h>

/* Use the system IOKit image. iOS SDKs need not expose the private registry
 * declarations. These signatures are the IOKitLib registry ABI. */
typedef kern_return_t (*registry_iterator_fn)(mach_port_t,const char *,uint32_t,mach_port_t *);
typedef mach_port_t (*next_fn)(mach_port_t);
typedef boolean_t (*valid_fn)(mach_port_t);
typedef kern_return_t (*name_fn)(mach_port_t,const char *,char *);
typedef CFTypeRef (*property_fn)(mach_port_t,CFStringRef,CFAllocatorRef,uint32_t);
typedef kern_return_t (*release_fn)(mach_port_t);

static bool plausible(const uint8_t address[6]) {
    static const uint8_t absent[][6]={{0},{2,0,0,0,0,0},{255,255,255,255,255,255}};
    for (unsigned i=0;i<sizeof(absent)/sizeof(absent[0]);i++)
        if (!memcmp(address,absent[i],6)) return false;
    return true;
}
#endif

bool ohc_owner_read_local_bd_addr(uint8_t address[static 6]) {
    memset(address,0,6);
#if TARGET_OS_IOS && !TARGET_OS_SIMULATOR
    void *lib=dlopen("/System/Library/Frameworks/IOKit.framework/IOKit",RTLD_LOCAL|RTLD_NOW);
    if (!lib) return false;
    registry_iterator_fn make=(registry_iterator_fn)dlsym(lib,"IORegistryCreateIterator");
    next_fn next=(next_fn)dlsym(lib,"IOIteratorNext");
    valid_fn iterator_valid=(valid_fn)dlsym(lib,"IOIteratorIsValid");
    name_fn name=(name_fn)dlsym(lib,"IORegistryEntryGetNameInPlane");
    property_fn property=(property_fn)dlsym(lib,"IORegistryEntryCreateCFProperty");
    release_fn release=(release_fn)dlsym(lib,"IOObjectRelease");
    mach_port_t iterator=MACH_PORT_NULL;
    const char plane[128]="IODeviceTree";
    uint8_t candidate[6]={0};
    bool found=false,complete=false;
    /* kIORegistryIterateRecursively = 1. No parent/global property fallback. */
    if (!make || !next || !iterator_valid || !name || !property || !release ||
        make(MACH_PORT_NULL,plane,1,&iterator)!=KERN_SUCCESS || !MACH_PORT_VALID(iterator)) goto done;
    for (unsigned n=0;n<8192;n++) {
        mach_port_t entry=next(iterator);
        if (!entry) {complete=iterator_valid(iterator);break;}
        char node[128]={0}; /* io_name_t */
        kern_return_t named=name(entry,plane,node);
        if (named!=KERN_SUCCESS || !memchr(node,0,sizeof(node))) {release(entry);break;}
        if (!strcmp(node,"bluetooth")) {
            CFTypeRef value=property(entry,CFSTR("local-mac-address"),kCFAllocatorDefault,0);
            bool valid=!found && value && CFGetTypeID(value)==CFDataGetTypeID() &&
                CFDataGetLength((CFDataRef)value)==6;
            if (valid) CFDataGetBytes((CFDataRef)value,CFRangeMake(0,6),candidate);
            if (value) CFRelease(value);
            if (!valid || !plausible(candidate)) {release(entry);break;}
            found=true;
        }
        release(entry);
    }
done:
    if (MACH_PORT_VALID(iterator)) release(iterator);
    dlclose(lib);
    if (complete && found) memcpy(address,candidate,6);
    return complete && found;
#else
    return false;
#endif
}

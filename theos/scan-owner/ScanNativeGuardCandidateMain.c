#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#ifdef OPENHC_MACH_ISSUER_DIAGNOSTIC
#include "IssuerDiagnostic.h"
int main(void) { return ohc_issuer_child_main(OHC_ISSUER_GUARD_ENTRY); }
#else
#include "ScanNativeGuardProvision.h"
#include <stdio.h>
#if defined(__APPLE__) || defined(OHC_GUARD_SPAWN_TEST)
#include "ScanLeaseChannel.h"
#include "ScanPrivateDescriptors.h"
#include "ScanRecoveryObserverChannel.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static bool read_pins(ohc_guard_provision_pins *pins) {
    const int fd=OHC_GUARD_PINS_FD;
    struct stat st;
    int flags=fcntl(fd,F_GETFL);
    if(flags<0 || (flags&O_ACCMODE)!=O_RDONLY || fstat(fd,&st) || !S_ISFIFO(st.st_mode) ||
       fcntl(fd,F_SETFL,flags|O_NONBLOCK)<0)return false;
    ssize_t n;
    do n=read(fd,pins,sizeof(*pins));while(n<0 && errno==EINTR);
    if(n!=(ssize_t)sizeof(*pins))return false;
    uint8_t extra;
    do n=read(fd,&extra,1);while(n<0 && errno==EINTR);
    return n==0 && ohc_guard_provision_pins_valid(pins,ohc_lease_now());
}
static int64_t observer_now(void *context) {
    (void)context;return ohc_lease_now();
}
static bool lease_timeout(const ohc_guard_provision_pins *pins,int *timeout) {
    int64_t now=ohc_lease_now(),deadline=pins->binding.launch.deadline;
    if(now<0 || now>=deadline)return false;
    *timeout=deadline-now>100?100:(int)(deadline-now);
    return true;
}
static bool reject_pending_lease(const ohc_guard_provision_pins *pins) {
    const int fd=OHC_GUARD_LEASE_FD;
    int flags=fcntl(fd,F_GETFL);
    if(!ohc_private_connected_stream(fd) || flags<0 || fcntl(fd,F_SETFL,flags|O_NONBLOCK)<0)return false;
#ifdef __APPLE__
    int one=1;
    if(setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof(one))<0)return false;
#endif
    /* An early Owner request can only receive DENIED. It supplies neither
     * baseline evidence nor a new generation or deadline. */
    struct pollfd p={.fd=fd,.events=POLLIN};
    int ready=poll(&p,1,0);
    if(ready<=0)return ready==0;
    int timeout;
    ohc_lease_frame frame;
    if(!lease_timeout(pins,&timeout) || !ohc_lease_read(fd,&frame,timeout) ||
       frame.op!=OHC_L_ARM || frame.sequence!=1 || frame.flags || frame.status ||
       frame.generation!=pins->binding.launch.generation || frame.deadline!=pins->binding.launch.deadline ||
       !lease_timeout(pins,&timeout))return false;
    frame.op=OHC_L_DENIED;
    return ohc_lease_write(fd,&frame,timeout);
}
#endif

int main(int argc,char **argv) {
    (void)argv;
#if defined(__APPLE__) || defined(OHC_GUARD_SPAWN_TEST)
    const char *diagnostic="NATIVE_GUARD_DIRECT_EXEC_PROVISION_AUTHORITY_UNAVAILABLE_DENIED\n";
    ohc_guard_provision_pins pins;
    ohc_observer_channel channel={0};
    bool observer_consumed=false;
    if(argc!=1 || fcntl(OHC_GUARD_OBSERVER_FD,F_SETFD,FD_CLOEXEC)<0 ||
       fcntl(OHC_GUARD_LEASE_FD,F_SETFD,FD_CLOEXEC)<0 ||
       fcntl(OHC_GUARD_PINS_FD,F_SETFD,FD_CLOEXEC)<0 || !read_pins(&pins) ||
       !reject_pending_lease(&pins))goto deny;
    observer_consumed=true;
    if(!ohc_observer_channel_adopt(&channel,OHC_GUARD_OBSERVER_FD,
        &pins.binding,pins.guard_incarnation))goto deny;
    ohc_recovery_source source;
    ohc_recovery_observer observer={0};
    ohc_native_sample sample;
    diagnostic="NATIVE_GUARD_INDEPENDENT_PREARM_SAMPLE_DENIED\n";
    if(ohc_observer_channel_source(&channel,&source) &&
       ohc_recovery_observer_init(&observer,&source,&pins.binding,pins.guard_incarnation,observer_now,NULL) &&
       ohc_recovery_observer_sample(&observer,1,OHC_OBSERVE_PREARM,&sample)) {
        /* Evidence only. The inherited bundle cannot issue effect authority or
         * configuration, so there is no ARM or service effect in this entry. */
        diagnostic="NATIVE_GUARD_EFFECT_AUTHORITY_UNAVAILABLE_DENIED\n";
    }
deny:
    if(observer_consumed)ohc_observer_channel_close(&channel);
    else (void)close(OHC_GUARD_OBSERVER_FD);
    (void)close(OHC_GUARD_LEASE_FD);
    (void)close(OHC_GUARD_PINS_FD);
    fputs(diagnostic,stderr);
#else
    (void)argc;
    fputs("NATIVE_GUARD_CANDIDATE_AUTHORITY_UNAVAILABLE_DENIED\n",stderr);
#endif
    return 78;
}
#endif

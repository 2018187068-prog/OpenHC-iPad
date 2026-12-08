#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif
#include "../theos/scan-owner/ScanNativeRecoveryCandidate.h"
#ifndef _WIN32
#include "../theos/scan-owner/ScanOnDemandGuard.h"
#include "../theos/scan-owner/ScanStartObserverReap.h"
#include <signal.h>
#include <unistd.h>
#endif
#include <assert.h>
#include <stdio.h>
#include <string.h>
#ifndef _WIN32
static int64_t monotonic_ms(void) {
    struct timespec t;
    assert(!clock_gettime(CLOCK_MONOTONIC,&t));
    return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}
static int64_t rollback_clock(void) {
    static unsigned calls;
    return calls++?9:10;
}
static void observer_reap_cases(void) {
    int held[2];assert(!pipe(held));
    const pid_t child=fork();assert(child>=0);
    if(child==0) {
        close(held[1]);char byte;
        _exit(read(held[0],&byte,1)==0?0:1);
    }
    close(held[0]);
    assert(ohc_start_observer_reap_until(child,monotonic_ms,monotonic_ms()+25)==OHC_OBSERVER_EXIT_UNCONFIRMED);
    assert(waitpid(child,NULL,WNOHANG)==0);
    assert(ohc_start_observer_reap_until(child,rollback_clock,100)==OHC_OBSERVER_EXIT_UNCONFIRMED);
    assert(waitpid(child,NULL,WNOHANG)==0);
    close(held[1]);
    assert(ohc_start_observer_reap_until(child,monotonic_ms,monotonic_ms()+2000)==OHC_OBSERVER_EXIT_CLEAN);
    assert(ohc_start_observer_reap_until(child,monotonic_ms,monotonic_ms()+2000)==OHC_OBSERVER_EXIT_UNCONFIRMED);
    const pid_t broken=fork();assert(broken>=0);
    if(broken==0)_exit(78);
    int status=0;
    assert(ohc_start_observer_reap_status(broken,monotonic_ms,monotonic_ms()+2000,&status)==OHC_OBSERVER_EXIT_ABNORMAL);
    assert(WIFEXITED(status) && WEXITSTATUS(status)==78);
    const pid_t signaled=fork();assert(signaled>=0);
    if(signaled==0) {
        raise(SIGTERM);
        _exit(1);
    }
    assert(ohc_start_observer_reap_status(signaled,monotonic_ms,monotonic_ms()+2000,&status)==OHC_OBSERVER_EXIT_ABNORMAL);
    assert(WIFSIGNALED(status) && WTERMSIG(status)==SIGTERM);
    assert(ohc_start_observer_reap_until(broken,monotonic_ms,monotonic_ms()+2000)==OHC_OBSERVER_EXIT_UNCONFIRMED);
    puts("OBSERVER_CLOSE_REAP_TIMEOUT_EOF_AND_ABNORMAL_OK;NO_DEVICE_EFFECTS");
}
#endif
int main(void) {
    assert(ohc_native_authority_acquire()==NULL);
#ifndef _WIN32
    assert(!ohc_on_demand_guard_recovery_ready(NULL,NULL));
    observer_reap_cases();
#endif
    ohc_native_binding binding;memset(&binding,0xa5,sizeof(binding));
    assert(!ohc_native_authority_binding(NULL,&binding));
    for(size_t i=0;i<sizeof(binding);i++)assert(((const unsigned char *)&binding)[i]==0);
    ohc_native_sample sample;memset(&sample,0xa5,sizeof(sample));
    assert(!ohc_native_authority_sample(NULL,99,&sample));
    for(size_t i=0;i<sizeof(sample);i++)assert(((const unsigned char *)&sample)[i]==0);
    int ownerControl=4,ownerMedia=5;
    assert(!ohc_native_authority_owner_descriptors(NULL,0,&ownerControl,&ownerMedia));
    assert(ownerControl==-1 && ownerMedia==-1);
    int recoveryDirectory=6;uint8_t incarnation[16];memset(incarnation,0xa5,sizeof(incarnation));
    assert(!ohc_native_authority_recovery(NULL,&recoveryDirectory,incarnation));
    assert(recoveryDirectory==-1);
    for(size_t i=0;i<sizeof(incarnation);i++)assert(incarnation[i]==0);
    assert(!ohc_native_authority_recovery(NULL,NULL,NULL));
    int privateBTstack=-2;
    assert(!ohc_native_authority_owner_btstack_descriptor(NULL,NULL,0,&privateBTstack));
    assert(privateBTstack==-1);
    assert(ohc_native_authority_lease_descriptor(NULL,false,0)==-1);
    for(int i=-1;i<=OHC_N_EFFECT_COUNT;i++) {
        assert(!ohc_native_authority_effect(NULL,(ohc_native_effect)i));
        assert(!ohc_native_fixed_apply(NULL,(ohc_native_effect)i));
        const char *const *v=ohc_native_fixed_argv((ohc_native_effect)i);
        if((i>=OHC_N_UNLOAD_DAEMON && i<=OHC_N_START_ORIGINAL) || i==OHC_N_LOAD_TOOL || i==OHC_N_LOAD_DAEMON) {
            assert(v && v[0]);
            if(i!=OHC_N_START_ORIGINAL) {
                assert(!strcmp(v[0],"/var/jb/usr/bin/launchctl"));
                assert(!strcmp(v[1],"unload") || !strcmp(v[1],"load"));
                assert(v[2] && v[3]==NULL);
                assert(!strcmp(v[2],"/System/Library/LaunchDaemons/com.apple.bluetoothd.plist") ||
                       !strcmp(v[2],"/System/Library/LaunchDaemons/com.apple.BlueTool.plist") ||
                       !strcmp(v[2],"/var/jb/Library/LaunchDaemons/ch.ringwald.BTstack.plist"));
            }else assert(v[1]==NULL);
        }else assert(v==NULL);
    }
    assert(!ohc_native_fixed_launch_guard(NULL));
    assert(ohc_native_fixed_original_state(NULL)==OHC_N_CHILD_UNKNOWN);
    puts("RECEIVER_NATIVE_FIXED_ALLOWLIST_OK=7;DEPLOYMENT_AUTHORITY_NULL;NO_EFFECTS_EXECUTED");return 0;
}

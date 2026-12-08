#ifndef OHC_SCAN_START_OBSERVER_REAP_H
#define OHC_SCAN_START_OBSERVER_REAP_H
#include "ScanPrivateStackSessionCreate.h"
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <sys/wait.h>
#include <time.h>

typedef enum {
    OHC_OBSERVER_EXIT_UNCONFIRMED=0,
    OHC_OBSERVER_EXIT_CLEAN,
    OHC_OBSERVER_EXIT_ABNORMAL
} ohc_observer_exit;

/* The caller owns the original direct child. A timeout grants no right to
 * remove its reservation or signal it; it may still be serving the Guard. */
static inline ohc_observer_exit ohc_start_observer_reap_status(pid_t child,int64_t (*clock_ms)(void),
    int64_t deadline,int *observed_status) {
    if(child<=0 || !clock_ms)return OHC_OBSERVER_EXIT_UNCONFIRMED;
    int64_t previous=0;
    for(;;) {
        int status=0;
        const pid_t result=waitpid(child,&status,WNOHANG);
        if(result==child) {
            if(observed_status)*observed_status=status;
            return WIFEXITED(status) && WEXITSTATUS(status)==0?OHC_OBSERVER_EXIT_CLEAN:OHC_OBSERVER_EXIT_ABNORMAL;
        }
        if(result<0 && errno!=EINTR)return OHC_OBSERVER_EXIT_UNCONFIRMED;
        const int64_t now=clock_ms();
        if(now<previous || now>=deadline)return OHC_OBSERVER_EXIT_UNCONFIRMED;
        previous=now;
        const int64_t remaining=deadline-now;
        const struct timespec turn={.tv_nsec=(long)(remaining<20?remaining:20)*1000000L};
        (void)nanosleep(&turn,NULL);
    }
}
static inline ohc_observer_exit ohc_start_observer_reap_until(pid_t child,int64_t (*clock_ms)(void),int64_t deadline) {
    return ohc_start_observer_reap_status(child,clock_ms,deadline,NULL);
}
/* Consume the original process-local pin once. An unconfirmed wait or
 * disposal bars release of the Start slot. */
static inline bool ohc_start_observer_dispose_session(ohc_private_stack_session *session,
    bool permitted,ohc_observer_exit exit_result) {
    if(!session->active)return true;
    if(permitted && exit_result==OHC_OBSERVER_EXIT_CLEAN)
        return ohc_private_stack_session_close_empty(session);
    ohc_private_stack_session_release(session);
    return false;
}
#endif

#ifndef OHC_SCAN_START_OBSERVER_REAP_H
#define OHC_SCAN_START_OBSERVER_REAP_H
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <sys/wait.h>
#include <time.h>

/* The caller owns the original direct child. A timeout grants no right to
 * remove its reservation or signal it; it may still be serving the Guard. */
static inline bool ohc_start_observer_reap_until(pid_t child,int64_t (*clock_ms)(void),int64_t deadline) {
    if(child<=0 || !clock_ms)return false;
    int64_t previous=0;
    for(;;) {
        const pid_t result=waitpid(child,NULL,WNOHANG);
        if(result==child)return true;
        if(result<0 && errno!=EINTR)return false;
        const int64_t now=clock_ms();
        if(now<previous || now>=deadline)return false;
        previous=now;
        const int64_t remaining=deadline-now;
        const struct timespec turn={.tv_nsec=(long)(remaining<20?remaining:20)*1000000L};
        (void)nanosleep(&turn,NULL);
    }
}
#endif

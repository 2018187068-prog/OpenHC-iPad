#include "ScanNativeRecoveryCandidate.h"
#include <stdio.h>
#ifdef __APPLE__
#include <time.h>
static int64_t now(void) {
    struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t))return -1;
    return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}
#endif
int main(int argc,char **argv) {
    (void)argv;if(argc!=1)return 78;
    ohc_native_authority *a=ohc_native_authority_acquire();
#ifdef __APPLE__
    ohc_native_candidate s={0};
    if(a && ohc_native_begin(&s,a,now())) {
        /* Independent actor owns sampling, original child wait and fixed
         * recovery, not the UI/worker's completion claims. Unknown evidence
         * stops effects and retains its unresolved durable fence. */
        while(s.state!=OHC_N_RESTORED && s.state!=OHC_N_UNRESOLVED) {
            (void)ohc_native_tick(&s,now());
            struct timespec pause={0,20000000};(void)nanosleep(&pause,NULL);
        }
        return s.state==OHC_N_RESTORED?0:79;
    }
#else
    (void)a;
#endif
    fputs("NATIVE_GUARD_CANDIDATE_AUTHORITY_UNAVAILABLE_DENIED\n",stderr);return 78;
}

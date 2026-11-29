#include "ScanLaunchCandidate.h"
#include <stdio.h>
#include <time.h>
#ifdef _WIN32
#include <windows.h>
#endif
/* Candidate invocation: openhc-scan-launch-candidate, no arguments, inherited
 * private bootstrap fd3 only. Not installed or launchd-registered. The fixed
 * backend is unavailable, so this executable cannot start an owner/guard or
 * modify services. A future reviewed native backend must execute the fixed
 * Trial effect mapping, not accept command/path/UID/PID/PONG claims from fd3.
 * This is executable fail-closed integration, not a functioning target launcher. */
int main(int argc,char **argv) {
    (void)argv;if(argc!=1)return 78;
    ohc_launch_candidate s;ohc_launch_init(&s);
#ifdef _WIN32
    LARGE_INTEGER t,f;
    if(!QueryPerformanceCounter(&t) || !QueryPerformanceFrequency(&f))return 78;
    const int64_t now=t.QuadPart/f.QuadPart*1000+(t.QuadPart%f.QuadPart)*1000/f.QuadPart;
#else
    struct timespec t;
    if(clock_gettime(CLOCK_MONOTONIC,&t))return 78;
    const int64_t now=(int64_t)t.tv_sec*1000+t.tv_nsec/1000000;
#endif
    /* Local monotonic time is not authority. The unavailable backend cannot
     * grant a launch even with a structurally complete descriptor. */
    bool started=ohc_launch_begin(&s,3,now);ohc_launch_dispose(&s);
    if(started)return 79;
    fputs("RECEIVER_LAUNCH_PLATFORM_BACKEND_UNPROVEN_DENIED\n",stderr);return 78;
}

#include "ScanLaunchCandidate.h"
/* Deployment link only. No argv/environment/preference/test macro alters this
 * provider. It performs no launch, descriptor transfer, service or radio I/O.
 * fd is borrowed here because no trusted transport is available to consume it. */
ohc_launch_actor *ohc_launch_platform_open(int fd,bool resume,ohc_launch_binding *b,uint8_t incarnation[16]) {
    (void)fd;(void)resume;(void)b;(void)incarnation;return NULL;
}
bool ohc_launch_platform_arm(ohc_launch_actor *a,const ohc_launch_binding *b) {(void)a;(void)b;return false;}
bool ohc_launch_platform_start_original(ohc_launch_actor *a,const ohc_launch_binding *b) {(void)a;(void)b;return false;}
void ohc_launch_platform_stop(ohc_launch_actor *a,const ohc_launch_binding *b) {(void)a;(void)b;}
bool ohc_launch_platform_query(ohc_launch_actor *a,uint64_t q,ohc_launch_observation *o) {(void)a;(void)q;(void)o;return false;}
void ohc_launch_platform_close(ohc_launch_actor *a) {(void)a;}

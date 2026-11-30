#ifndef OHC_RECOVERY_TEST_SUPPORT_H
#define OHC_RECOVERY_TEST_SUPPORT_H
#include "../theos/scan-owner/ScanRecoveryJournal.h"
#include <string.h>
/* Linked only into inert standalone executables, never deployment objects. */
struct ohc_native_authority { ohc_native_binding binding; };
static ohc_native_binding test_binding(void) {
    ohc_native_binding b={0};
    memset(b.launch.instance,1,16);memset(b.launch.caller_token,2,32);memset(b.launch.guard_token,3,32);
    b.launch.generation=9;b.launch.connection=11;b.launch.policy_epoch=13;b.launch.deadline=10000;
    memcpy(b.video.instance,b.launch.instance,16);b.video.generation=9;b.video.deadline=10000;
    memset(b.video.peer,4,32);memset(b.video.profile,5,32);return b;
}
ohc_native_authority *ohc_native_authority_acquire(void) {return NULL;}
bool ohc_native_authority_binding(ohc_native_authority *a,ohc_native_binding *b) {if(!a || !b)return false;*b=a->binding;return true;}
bool ohc_native_authority_sample(ohc_native_authority *a,uint64_t q,ohc_native_sample *s) {(void)a;(void)q;(void)s;return false;}
bool ohc_native_fixed_apply(ohc_native_authority *a,ohc_native_effect e) {(void)a;(void)e;return false;}
ohc_native_child ohc_native_fixed_original_state(ohc_native_authority *a) {(void)a;return OHC_N_CHILD_UNKNOWN;}
static ohc_recovery_record test_record(void) {
    ohc_recovery_record r={.binding=test_binding(),.sequence=1};memset(r.guard_incarnation,6,16);return r;
}
#endif

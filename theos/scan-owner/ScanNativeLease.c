#include "ScanNativeLease.h"
bool ohc_native_lease_step(ohc_lease_guard *s,const ohc_native_binding *b,
        ohc_native_state native,const ohc_lease_frame *f,int64_t now,bool *stop) {
    if(!s || !b || !f || !stop)return false;
    if(native!=OHC_N_ACTIVE || f->generation!=b->launch.generation ||
       f->deadline!=b->launch.deadline || !ohc_lease_step(s,f,now)) {*stop=true;return false;}
    if(f->op==OHC_L_RESTORE || f->op==OHC_L_DELEGATE)*stop=true;
    /* An ACK of RESTORE is interpreted as verified recovery by the process
     * adapter. This owner is still alive: refuse that ACK, then native guard
     * cancels/waits and independently restores with its durable journal. */
    return f->op!=OHC_L_RESTORE;
}

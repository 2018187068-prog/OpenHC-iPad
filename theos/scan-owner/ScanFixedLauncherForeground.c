#include "ScanFixedLauncherForeground.h"
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

static void close_receive(ohc_fixed_launcher_foreground_input *in) {
    if(MACH_PORT_VALID(in->receive))
        (void)mach_port_mod_refs(mach_task_self(),in->receive,MACH_PORT_RIGHT_RECEIVE,-1);
    in->receive=MACH_PORT_NULL;
}
void ohc_fixed_launcher_input_close(ohc_fixed_launcher_foreground_input *in) {
    close_receive(in);
    if(in->proof.fd>=0)(void)close(in->proof.fd);
    if(in->publisher>=0 && in->publisher!=in->proof.fd)(void)close(in->publisher);
    *in=(ohc_fixed_launcher_foreground_input)OHC_FIXED_LAUNCHER_INPUT_EMPTY;
}
bool ohc_fixed_launcher_foreground_adopt(ohc_fixed_launcher_foreground *s,
    ohc_native_authority *a,ohc_start_role_issuer *issuer,const ohc_start_role_pin *pin,
    ohc_fixed_launcher_foreground_input *in) {
    if(!s || s->issuer || !pin || !in || in->proof.attempted || in->proof.accepted ||
       !ohc_start_role_issuer_pinned(issuer,a,pin))return false;
    ohc_guard_provision_pins expected={.version=OHC_GUARD_PROVISION_VERSION,.size=sizeof(expected),
        .attempt=pin->attempt,.binding=pin->binding};
    memcpy(expected.guard_incarnation,pin->guard,16);
    mach_port_type_t type=0;
    if(!ohc_guard_foreground_pin_matches(&in->proof.pin,&expected) ||
       !MACH_PORT_VALID(in->receive) || mach_port_type(mach_task_self(),in->receive,&type) ||
       !(type&MACH_PORT_TYPE_RECEIVE) || !ohc_identity_check(&in->sender,&in->identity) ||
       in->publisher<=2 || in->publisher==in->proof.fd ||
       !ohc_guard_foreground_prepare(in->proof.fd) || !ohc_guard_foreground_prepare(in->publisher))return false;
    if(in->publisher<=OHC_GUARD_FOREGROUND_FD) {
        int high=fcntl(in->publisher,F_DUPFD_CLOEXEC,OHC_GUARD_FOREGROUND_FD+1);
        if(high<0)return false;
        (void)close(in->publisher);in->publisher=high;
    }
    if(!ohc_start_role_issuer_retain(issuer))return false;
    *s=(ohc_fixed_launcher_foreground){.input=*in,.authority=a,.issuer=issuer,.pin=*pin};
    *in=(ohc_fixed_launcher_foreground_input)OHC_FIXED_LAUNCHER_INPUT_EMPTY;
    return true;
}
int ohc_fixed_launcher_foreground_take_publisher(ohc_fixed_launcher_foreground *s) {
    if(!s || !s->issuer)return -1;
    int fd=s->input.publisher;s->input.publisher=-1;
    return fd;
}
bool ohc_fixed_launcher_foreground_pump(ohc_fixed_launcher_foreground *s) {
    if(!s || !s->issuer || !ohc_start_role_issuer_refresh(s->issuer))return false;
    if(!s->grant.sealed) {
        switch(ohc_guard_foreground_poll(&s->input.proof)) {
        case OHC_GUARD_FOREGROUND_PENDING:return true;
        case OHC_GUARD_FOREGROUND_ACCEPTED:break;
        default:return false;
        }
        if(!ohc_owner_grant_init_guard_handoff(&s->grant,s->authority,s->issuer,&s->pin,
                &s->input.proof,&s->input.identity,&s->input.sender,s->input.proof.pin.deadline_ns))return false;
    }
    if(!ohc_guard_foreground_live(&s->input.proof))return false;
    if(!s->grant.spent) {
        ohc_owner_grant_receive(s->input.receive,&s->grant);
        if(s->grant.spent)close_receive(&s->input);
    }
    /* The proof's publisher interprets EOF as cancellation. Keep this end
     * alive after grant, until Guard begins Stop/recovery or authority ends. */
    return ohc_guard_foreground_live(&s->input.proof);
}
void ohc_fixed_launcher_foreground_close(ohc_fixed_launcher_foreground *s) {
    if(!s || !s->issuer)return;
    ohc_owner_grant_cancel(&s->grant);
    ohc_start_role_issuer_revoke(s->issuer);
    ohc_start_role_issuer_release(s->issuer);
    ohc_fixed_launcher_input_close(&s->input);
    *s=(ohc_fixed_launcher_foreground){0};
}

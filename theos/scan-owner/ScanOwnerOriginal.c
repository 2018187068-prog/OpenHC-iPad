#include "ScanOwnerOriginal.h"
#include "ScanPrivateDescriptors.h"
#include "ScanRecoveryJournal.h"
#include <limits.h>
#include <string.h>
bool ohc_owner_original_peer(ohc_native_authority *a,const ohc_native_binding *b,
        int c,int m,int l,int64_t now,ohc_owner_peer *p) {
    ohc_native_binding fresh;ohc_owner_peer peer={0};
    if(p)memset(p,0,sizeof(*p));
    if(!a || !b || !p || now<0 || now>INT64_MAX-3000 ||
       b->launch.generation>INT64_MAX || b->launch.deadline<=now || b->launch.deadline-now>OHC_LEASE_MAX_MS ||
       c<0 || m<0 || l<0 || c==m || c==l || m==l ||
       !ohc_native_authority_binding(a,&fresh) || !ohc_native_bindings_equal(b,&fresh))return false;
    ohc_recovery_record record={.binding=*b,.sequence=1};record.guard_incarnation[0]=1;
    uint8_t encoded[OHC_RECOVERY_RECORD_SIZE];
    if(!ohc_recovery_record_encode(&record,encoded) ||
       !ohc_private_connected_stream(c) || !ohc_private_connected_stream(m) ||
       !ohc_private_connected_stream(l) ||
       !ohc_native_authority_owner_validate(a,b,c,m,l,now,&peer) ||
       !peer.kernel_verified || !peer.endpoint_verified ||
       peer.connection!=b->launch.connection || peer.policy_epoch!=b->launch.policy_epoch ||
       memcmp(peer.token,b->launch.caller_token,sizeof(peer.token)))return false;
    *p=peer;return true;
}
bool ohc_owner_start_original(ohc_owner *o,ohc_owner_connection *connection,
        ohc_native_authority *a,const ohc_native_binding *b,int c,int m,int l,int64_t now) {
    ohc_owner_peer peer;
    if(!o || !connection || o->state!=OHC_IDLE || o->generation || connection->connected ||
       !ohc_owner_original_peer(a,b,c,m,l,now,&peer))return false;
    ohc_owner_connection opened;
    if(!ohc_owner_open(&opened,&peer))return false;
    /* No generation increment and no now+240000. This is the SAME original
     * bounded owner even when config/exec consumed part of its work budget. */
    o->generation=b->launch.generation;o->deadline=b->launch.deadline;
    o->last_now=now;o->phase_deadline=now+3000;o->peer=peer;o->state=OHC_ARMING;
    opened.started=true;opened.clock_set=true;opened.opened_at=now;*connection=opened;
    if(o->emit)o->emit(o->context,OHC_ARM_GUARD,o->generation,o->deadline);
    return true;
}
void ohc_owner_cancel_original(ohc_owner *o,ohc_owner_connection *connection,uint64_t generation,int64_t now) {
    if(!o || !connection || !generation || generation!=o->generation || o->state==OHC_IDLE)return;
    /* Existing disconnect cancels every active phase, unlike transport
     * notifications which are admitted only while RUNNING. No new grant or
     * recovery knowledge is created; tick retains the bounded cleanup fence. */
    ohc_owner_disconnect(o,connection,now);ohc_owner_tick(o,now);
}

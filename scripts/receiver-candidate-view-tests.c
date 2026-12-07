#include "../theos/scan-owner/ScanReceiverViewState.h"
#include "../theos/scan-owner/ScanOwner.h"
#include "../theos/scan-owner/ScanLeaseProtocol.h"
#include <stdio.h>
#include <stdlib.h>
static unsigned checks;
static unsigned effects;
static void effect(void *p,ohc_owner_effect e,uint64_t g,int64_t d) {
    (void)p;(void)e;(void)g;(void)d;++effects;
}
#define T(c) do {++checks;if(!(c)){fprintf(stderr,"RECEIVER_VIEW_FAILED=line%u\n",(unsigned)__LINE__);exit(2);}}while(0)
static ohc_receiver_view started(void) {
    ohc_receiver_view v;ohc_view_begin(&v);
    T(ohc_view_observe(&v,OHC_VIEW_STARTED,7,1100,100));
    T(!v.pairing_visible && !v.frame);return v;
}
static void owner_notice_cutoffs(void) {
    ohc_receiver_view v=started();
    T(ohc_view_observe(&v,OHC_VIEW_PAIRING,7,1000,101));
    T(ohc_view_observe(&v,OHC_VIEW_CLEAR,7,1000,102));
    T(!ohc_view_observe(&v,OHC_VIEW_CONTROL_CONNECTED,6,500,103));
    T(v.accepting && v.deadline==1000);
    T(ohc_view_observe(&v,OHC_VIEW_CONTROL_CONNECTED,7,900,104));
    T(v.control_seen && v.deadline==900 && !v.handed && !v.network);
    T(!ohc_view_observe(&v,OHC_VIEW_CONTROL_CONNECTED,7,800,105));
    T(v.deadline==900);
    T(ohc_view_observe(&v,OHC_VIEW_HANDOFF,7,900,106));
    T(ohc_view_observe(&v,OHC_VIEW_AUTHENTICATED,7,800,107));
    T(v.auth_seen && v.deadline==800 && !v.network && !v.frame);
    T(!ohc_view_observe(&v,OHC_VIEW_AUTHENTICATED,7,700,108));
    T(v.deadline==800);
    T(ohc_view_tick(&v,799));
    T(!ohc_view_tick(&v,800));
    T(!v.accepting && !v.pairing_visible && !v.auth_seen);
    T(!ohc_view_observe(&v,OHC_VIEW_NETWORK,7,800,801));
}
int main(void) {
    owner_notice_cutoffs();
    /* Even structurally complete kernel/endpoint facts cannot grant admission.
     * This compiles the actual production core WITHOUT a test-admit switch. */
    ohc_owner owner;ohc_owner_connection connection;
    ohc_owner_peer peer={0};peer.kernel_verified=peer.endpoint_verified=true;
    peer.token[0]=1;peer.connection=peer.policy_epoch=peer.endpoint_device=peer.endpoint_inode=1;
    ohc_owner_init(&owner,effect,NULL);T(ohc_owner_open(&connection,&peer));
    T(!ohc_owner_feed(&owner,&connection,&peer,"START\n",6,100));
    T(owner.state==OHC_IDLE && owner.generation==0 && effects==0);
    T(!ohc_lease_production_available());
    T(!ohc_receiver_new_enqueue(true,0,0)); /* consumed/dropped, no enqueue */
    T(!ohc_receiver_new_enqueue(false,0,1));
    T(ohc_receiver_new_enqueue(true,0,1));
    T(!ohc_receiver_new_enqueue(true,7,7));
    T(ohc_receiver_new_enqueue(true,7,8));
    T(!ohc_receiver_new_enqueue(true,UINT64_MAX,0));
    /* Native accept alone cannot publish; the common event is independent
     * of handoff and changes no owner effect or authentication state. */
    owner=(ohc_owner){.state=OHC_RUNNING,.generation=7,.deadline=1100,.last_now=100,.emit=effect};
    T(!ohc_owner_observe_control_connected(&owner,7,"CONTROL_CONNECTED",101,1000));
    owner.accepted=owner.revoked=true; /* native accept clears pairing first */
    T(!ohc_owner_observe_control_connected(&owner,7,"ACCEPTED",101,1000));
    T(!ohc_owner_observe_control_connected(&owner,7,"AUTH_HANDOFF",101,1000));
    T(!ohc_owner_observe_control_connected(&owner,6,"CONTROL_CONNECTED",101,1000));
    T(!ohc_owner_observe_control_connected(&owner,7,"CONTROL_CONNECTED",99,1000));
    T(!ohc_owner_observe_control_connected(&owner,7,"CONTROL_CONNECTED",1000,1000));
    T(!ohc_owner_observe_control_connected(&owner,7,"CONTROL_CONNECTED",1100,1200));
    owner.cancelled=true;
    T(!ohc_owner_observe_control_connected(&owner,7,"CONTROL_CONNECTED",101,1000));
    owner.cancelled=false;
    T(ohc_owner_observe_control_connected(&owner,7,"CONTROL_CONNECTED",101,1000));
    T(!ohc_owner_observe_control_connected(&owner,7,"CONTROL_CONNECTED",102,1000));
    T(!owner.handed && owner.state==OHC_RUNNING && effects==0);
    ohc_receiver_view v=started();
    T(!ohc_view_observe(&v,OHC_VIEW_PAIRING,6,1000,101));T(!v.pairing_visible);
    T(ohc_view_observe(&v,OHC_VIEW_PAIRING,7,1000,102));T(v.pairing_visible && v.deadline==1000);
    T(!ohc_view_observe(&v,OHC_VIEW_PAIRING,7,900,103));
    T(v.accepting && v.pairing_visible && v.deadline==1000);
    T(ohc_view_observe(&v,OHC_VIEW_CLEAR,7,1000,103));T(!v.pairing_visible && !v.pairing_allowed);
    T(!ohc_view_observe(&v,OHC_VIEW_PAIRING,7,1000,104));
    T(!ohc_view_observe(&v,OHC_VIEW_CONTROL_CONNECTED,6,1000,104));
    T(ohc_view_observe(&v,OHC_VIEW_CONTROL_CONNECTED,7,1000,104));
    T(v.control_seen && !v.handed && !v.network && !v.frame && !v.pairing_visible);
    T(!ohc_view_observe(&v,OHC_VIEW_CONTROL_CONNECTED,7,999,104));
    T(v.deadline==1000);
    T(!ohc_view_observe(&v,OHC_VIEW_AUTHENTICATED,7,1000,104)); /* before handoff */
    T(ohc_view_observe(&v,OHC_VIEW_HANDOFF,7,1000,105));T(!v.frame && !v.auth_seen);
    T(!ohc_view_observe(&v,OHC_VIEW_AUTHENTICATED,6,1000,105));
    T(ohc_view_observe(&v,OHC_VIEW_AUTHENTICATED,7,1000,105));
    T(v.auth_seen && !v.network && !v.frame && !v.pairing_visible);
    T(!ohc_view_observe(&v,OHC_VIEW_AUTHENTICATED,7,999,105));T(v.deadline==1000);
    T(!ohc_view_observe(&v,OHC_VIEW_HANDOFF,7,1000,106));
    T(!ohc_view_observe(&v,OHC_VIEW_FRAME,7,1000,107));
    T(ohc_view_observe(&v,OHC_VIEW_NETWORK,7,1000,108));T(!v.frame);
    T(ohc_view_observe(&v,OHC_VIEW_FRAME,7,1000,109));T(v.frame && !v.pairing_visible);
    T(ohc_view_tick(&v,999));T(!ohc_view_tick(&v,1000));
    T(!v.accepting && !v.frame && !v.pairing_visible && !v.auth_seen);
    T(!ohc_view_observe(&v,OHC_VIEW_AUTHENTICATED,7,1000,1001));
    T(!ohc_view_observe(&v,OHC_VIEW_PAIRING,7,1000,1001));
    v=started();T(!ohc_view_observe(&v,OHC_VIEW_PAIRING,7,1101,101));T(!v.accepting);
    v=started();T(!ohc_view_tick(&v,99));T(!v.accepting);
    v=started();T(!ohc_view_observe(&v,OHC_VIEW_STARTED,8,1100,101));T(!v.accepting);
    v=started();ohc_view_stop(&v);ohc_view_stop(&v);T(!v.accepting && !v.pairing_allowed);
    T(!ohc_view_observe(&v,OHC_VIEW_STARTED,9,1100,102));
    ohc_view_begin(&v);T(!ohc_view_observe(&v,OHC_VIEW_STARTED,0,1100,100));T(!v.accepting);
    ohc_view_begin(&v);T(!ohc_view_observe(&v,OHC_VIEW_STARTED,7,100,100));T(!v.accepting);
    v=started();T(!ohc_view_observe(&v,OHC_VIEW_FRAME,7,1100,101));T(!v.frame);
    T(!ohc_view_observe(&v,OHC_VIEW_NETWORK,7,1100,102));T(!v.network);
    T(!ohc_view_observe(&v,OHC_VIEW_HANDOFF,7,1100,103));T(!v.handed);
    v=started();T(!ohc_view_observe(&v,OHC_VIEW_PAIRING,7,101,101));T(!v.pairing_visible);
    v=started();T(!ohc_view_tick(&v,-1));
    v=started();T(ohc_view_observe(&v,OHC_VIEW_CLEAR,7,1100,101));
    T(!ohc_view_observe(&v,OHC_VIEW_HANDOFF,7,1100,102));T(!v.handed);
    ohc_view_begin(&v);T(!ohc_view_observe(&v,OHC_VIEW_PAIRING,7,1100,100));T(!v.pairing_visible);
    v=started();T(ohc_view_observe(&v,OHC_VIEW_PAIRING,7,1000,101));
    T(!ohc_view_observe(&v,OHC_VIEW_CONTROL_CONNECTED,7,1000,102)); /* before clear */
    T(v.pairing_visible && !v.control_seen);
    T(ohc_view_observe(&v,OHC_VIEW_CLEAR,7,1000,103));
    T(!ohc_view_observe(&v,OHC_VIEW_CONTROL_CONNECTED,7,1000,1000));
    T(!v.control_seen && !v.accepting);
    v=started();T(ohc_view_observe(&v,OHC_VIEW_PAIRING,7,1000,101));
    T(ohc_view_observe(&v,OHC_VIEW_CLEAR,7,1000,102));ohc_view_stop(&v);
    T(!ohc_view_observe(&v,OHC_VIEW_CONTROL_CONNECTED,7,1000,103));
    v=started();T(ohc_view_observe(&v,OHC_VIEW_PAIRING,7,1000,101));
    T(ohc_view_observe(&v,OHC_VIEW_CLEAR,7,1000,102));
    T(ohc_view_observe(&v,OHC_VIEW_CONTROL_CONNECTED,7,1000,103));
    T(ohc_view_observe(&v,OHC_VIEW_HANDOFF,7,1000,104));
    ohc_receiver_view expired=v;T(!ohc_view_observe(&expired,OHC_VIEW_AUTHENTICATED,7,1000,1000));
    T(!expired.auth_seen && !expired.accepting);
    ohc_view_stop(&v);T(!ohc_view_observe(&v,OHC_VIEW_AUTHENTICATED,7,1000,105));
    /* UI restart fence: none of these local facts certify owner restoration. */
    ohc_owner_start_fence f;ohc_owner_fence_init(&f);T(ohc_owner_start_allowed(&f));
    ohc_owner_fence_close(&f);T(!ohc_owner_start_allowed(&f));
    T(ohc_owner_fence_bind(&f,41));
    ohc_owner_fence_local_end(&f,OHC_LOCAL_STOP);T(!ohc_owner_start_allowed(&f));
    T(!ohc_owner_fence_restore(&f,41,false,true));
    T(!ohc_owner_fence_restore(&f,40,true,true));
    T(!ohc_owner_fence_restore(&f,41,true,false));
    T(!ohc_owner_start_allowed(&f));
    T(ohc_owner_fence_restore(&f,41,true,true));T(ohc_owner_start_allowed(&f));
    ohc_owner_fence_init(&f);ohc_owner_fence_close(&f);T(ohc_owner_fence_bind(&f,52));
    ohc_owner_fence_local_end(&f,OHC_LOCAL_BACKGROUND);T(!ohc_owner_fence_restore(&f,51,true,true));
    T(!ohc_owner_fence_restore(&f,52,true,false));T(!ohc_owner_start_allowed(&f));
    ohc_owner_fence_init(&f);ohc_owner_fence_close(&f);
    ohc_owner_fence_local_end(&f,OHC_LOCAL_EOF);T(!ohc_owner_fence_restore(&f,0,true,true));
    T(!ohc_owner_start_allowed(&f));
    ohc_owner_fence_init(&f);ohc_owner_fence_close(&f);T(ohc_owner_fence_bind(&f,63));
    ohc_owner_fence_local_end(&f,OHC_LOCAL_WITHDRAWN);T(!ohc_owner_start_allowed(&f));
    ohc_owner_fence_local_end(&f,OHC_LOCAL_CLEANED);T(!ohc_owner_start_allowed(&f));
    ohc_owner_fence_local_end(&f,OHC_LOCAL_WORKER_RETURN);T(!ohc_owner_start_allowed(&f));
    ohc_owner_fence_local_end(&f,OHC_LOCAL_EXPIRY);T(!ohc_owner_start_allowed(&f));
    T(ohc_owner_fence_restore(&f,63,true,true));T(ohc_owner_start_allowed(&f));
    ohc_owner_fence_init(&f);T(ohc_owner_start_allowed(&f)); /* nil factory remains retryable */
    printf("RECEIVER_VIEW_ASSERTIONS_OK=%u\n",checks);return 0;
}

/* Separately linked inert authority. No production provider/test flag changes. */
#include "receiver-recovery-test-support.h"
#include "../theos/scan-owner/ScanOwnerOriginal.h"
#include "../theos/scan-owner/ScanNativeLease.h"
#include <assert.h>
#include <stdio.h>
static struct ohc_native_authority issuer;
static unsigned effects,checks;static bool permit=true,wrongPeer=false,streams=true;
static unsigned emitted[OHC_RELEASED+1];
#define CHECK(x) do {assert(x);checks++;} while(0)
bool ohc_private_connected_stream(int fd) {return streams && (fd==3 || fd==4 || fd==5);}
bool ohc_native_authority_owner_validate(ohc_native_authority *a,const ohc_native_binding *b,
        int c,int m,int l,int64_t now,ohc_owner_peer *peer) {
    (void)now;
    if(!permit || a!=&issuer || !ohc_native_bindings_equal(b,&issuer.binding) || c!=3 || m!=4 || l!=5)return false;
    *peer=(ohc_owner_peer){.connection=b->launch.connection,.policy_epoch=b->launch.policy_epoch,
        .kernel_verified=true,.endpoint_verified=true};
    memcpy(peer->token,b->launch.caller_token,32);if(wrongPeer)peer->token[7]++;return true;
}
static void emit(void *context,ohc_owner_effect effect,uint64_t generation,int64_t deadline) {
    (void)context;emitted[effect]++;CHECK(generation==issuer.binding.launch.generation);
    CHECK(deadline==issuer.binding.launch.deadline);effects++;
}
static void reset(ohc_owner *owner,ohc_owner_connection *connection) {
    issuer.binding=test_binding();*connection=(ohc_owner_connection){0};
    ohc_owner_init(owner,emit,NULL);permit=true;wrongPeer=false;streams=true;effects=0;
    memset(emitted,0,sizeof(emitted));
}
int main(void) {
    const char stopFrame[]={'S','T','O','P',10,0},background[]={'B','A','C','K','G','R','O','U','N','D',10,0};
    const char startFrame[]={'S','T','A','R','T',10,0};
    ohc_owner owner;ohc_owner_connection connection;
    CHECK(test_record().sequence==1);
    for(unsigned mode=0;mode<20;mode++) {
        reset(&owner,&connection);ohc_native_binding binding=issuer.binding;int64_t now=100;
        switch(mode) {
            case 0:permit=false;break;case 1:wrongPeer=true;break;case 2:streams=false;break;
            case 3:binding.launch.generation++;break;case 4:binding.launch.deadline++;break;
            case 5:binding.launch.instance[15]++;break;case 6:binding.launch.caller_token[7]++;break;
            case 7:binding.launch.guard_token[7]++;break;case 8:binding.launch.connection++;break;
            case 9:binding.launch.policy_epoch++;break;case 10:binding.video.generation++;break;
            case 11:binding.video.deadline++;break;case 12:binding.video.instance[15]++;break;
            case 13:binding.video.peer[31]++;break;case 14:binding.video.profile[31]++;break;
            case 15:now=-1;break;case 16:now=binding.launch.deadline;break;
            case 17:now=binding.launch.deadline+1;break;
            case 18:issuer.binding.launch.generation=0;binding=issuer.binding;break;
            case 19:issuer.binding.launch.deadline=240101;issuer.binding.video.deadline=240101;binding=issuer.binding;now=0;break;
        }
        CHECK(!ohc_owner_start_original(&owner,&connection,&issuer,&binding,3,4,5,now));
        CHECK(!effects && owner.state==OHC_IDLE && !connection.connected);
    }
    reset(&owner,&connection);
    CHECK(!ohc_owner_start_original(&owner,&connection,NULL,&issuer.binding,3,4,5,100));CHECK(!effects);
    CHECK(!ohc_owner_start_original(&owner,&connection,&issuer,&issuer.binding,3,3,5,100));CHECK(!effects);
    for(unsigned mode=0;mode<7;mode++) {
        reset(&owner,&connection);ohc_native_binding original=issuer.binding;
        CHECK(ohc_owner_start_original(&owner,&connection,&issuer,&original,3,4,5,100));
        CHECK(owner.generation==9 && owner.deadline==10000 && effects==1);
        CHECK(!ohc_owner_start_original(&owner,&connection,&issuer,&original,3,4,5,101));
        ohc_owner_guard_ready(&owner,9,true,101);ohc_owner_working(&owner,9,true,102);
        CHECK(owner.state==OHC_RUNNING && owner.worker_started);
        if(mode==0)CHECK(ohc_owner_feed(&owner,&connection,&owner.peer,stopFrame,5,103));
        if(mode==1)CHECK(ohc_owner_feed(&owner,&connection,&owner.peer,background,11,103));
        if(mode==2)ohc_owner_disconnect(&owner,&connection,103);
        if(mode==3)ohc_owner_tick(&owner,10000);
        if(mode==4) {
            ohc_owner_peer changed=owner.peer;changed.token[7]++;
            CHECK(!ohc_owner_feed(&owner,&connection,&changed,stopFrame,5,103));
        }
        if(mode==5)CHECK(!ohc_owner_feed(&owner,&connection,&owner.peer,startFrame,6,103));
        if(mode==6)ohc_owner_tick(&owner,99);
        CHECK(owner.cancelled && owner.revoked && owner.deadline==10000 && owner.generation==9);
        ohc_owner_completed(&owner,9,(fe35_scan_completion){true,false,1},true,10001);
        CHECK(owner.state==OHC_DELEGATED && !owner.recovery_verified);
        ohc_owner_recovered(&owner,9,false);CHECK(owner.state==OHC_DELEGATED);
        ohc_owner_recovered(&owner,10,true);CHECK(owner.state==OHC_DELEGATED);
    }
    for(unsigned phase=0;phase<2;phase++) {
        reset(&owner,&connection);ohc_native_binding original=issuer.binding;
        CHECK(ohc_owner_start_original(&owner,&connection,&issuer,&original,3,4,5,100));
        if(phase)ohc_owner_guard_ready(&owner,9,true,101);
        CHECK(owner.state==(phase?OHC_TAKING:OHC_ARMING));
        unsigned before=effects;
        ohc_owner_cancel_original(&owner,&connection,10,102);CHECK(effects==before);
        ohc_owner_cancel_original(&owner,&connection,9,102);
        CHECK(owner.state==OHC_STOPPING && owner.revoked && !connection.connected);
        CHECK(owner.generation==9 && owner.deadline==10000 && owner.phase_deadline==1102);
        CHECK(!owner.worker_started && !emitted[OHC_RUN_WORKER] && emitted[OHC_CLEAR]==1);
        ohc_owner_guard_ready(&owner,9,true,103);ohc_owner_working(&owner,9,true,104);
        ohc_owner_cancel_original(&owner,&connection,9,200);
        CHECK(owner.state==OHC_STOPPING && owner.phase_deadline==1102);
        CHECK(effects==before+1 && emitted[OHC_TAKEOVER]==phase && !owner.worker_started);
        ohc_owner_tick(&owner,1102);CHECK(owner.state==OHC_DELEGATED && owner.delegated);
        before=effects;
        ohc_owner_guard_ready(&owner,9,true,1103);ohc_owner_working(&owner,9,true,1104);
        ohc_owner_recovered(&owner,9,false);ohc_owner_recovered(&owner,10,true);
        CHECK(effects==before && !owner.recovery_verified && owner.state==OHC_DELEGATED);
        CHECK(owner.generation==9 && owner.deadline==10000 && !owner.worker_started);
        CHECK(!emitted[OHC_RUN_WORKER] && !emitted[OHC_REQUEST_RESTORE] && !emitted[OHC_RELEASED]);
        CHECK(emitted[OHC_CLEAR]==1 && emitted[OHC_DELEGATE_GUARD]==1);
    }
    ohc_lease_guard lease={0};bool stop=false;
    ohc_lease_frame frame={OHC_L_ARM,9,1,10000,0,0};
    CHECK(ohc_native_lease_step(&lease,&issuer.binding,OHC_N_ACTIVE,&frame,100,&stop));CHECK(!stop);
    frame=(ohc_lease_frame){OHC_L_TAKEOVER,9,2,10000,0,0};
    CHECK(ohc_native_lease_step(&lease,&issuer.binding,OHC_N_ACTIVE,&frame,101,&stop));
    frame=(ohc_lease_frame){OHC_L_COMPLETE,9,3,10000,7,0};
    CHECK(ohc_native_lease_step(&lease,&issuer.binding,OHC_N_ACTIVE,&frame,102,&stop));CHECK(!lease.restored);
    frame=(ohc_lease_frame){OHC_L_RESTORE,9,4,10000,0,0};
    CHECK(!ohc_native_lease_step(&lease,&issuer.binding,OHC_N_ACTIVE,&frame,103,&stop));CHECK(stop && !lease.restored);
    for(unsigned mode=0;mode<4;mode++) {
        lease=(ohc_lease_guard){0};stop=false;frame=(ohc_lease_frame){OHC_L_ARM,9,1,10000,0,0};
        if(mode==0)frame.generation++;
        if(mode==1)frame.deadline++;
        if(mode==2)frame.sequence++;
        CHECK(!ohc_native_lease_step(&lease,&issuer.binding,mode==3?OHC_N_START:OHC_N_ACTIVE,&frame,100,&stop));
        CHECK(stop && !lease.armed && !lease.restored);
    }
    puts("OWNER_ORIGINAL_INERT_BINDING_STOP_AND_NATIVE_HANDOFF_OK");printf("ASSERTIONS=%u",checks);puts("");return 0;
}

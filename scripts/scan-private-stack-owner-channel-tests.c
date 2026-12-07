/* Runs the actual private socket protocol against inert identity observations. */
#define _DARWIN_C_SOURCE 1
#include "ScanPrivateStackOwnerChannel.h"
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <sys/socket.h>
#include <unistd.h>
#include <string.h>
static ohc_private_stack_peer_identity issuer={.token={1,0,0,0,0,2,7,1},.code_hash={8}};
static ohc_private_stack_peer_identity daemon={.token={1,0,0,0,0,4,7,1},.code_hash={6}};
static ohc_private_stack_peer_identity child={.token={1,0,0,0,0,3,7,1},.code_hash={9}};
static int64_t now;
static bool issuer_live, daemon_live, writer, direct_child;
static ohc_private_stack_peer_identity publisher;
static int writer_fd,reader_fd;
static ohc_private_stack_peer_identity exec_peer;
int64_t ohc_private_stack_peer_now(void){return now;}
bool ohc_private_stack_identity_self(ohc_private_stack_peer_identity *out){*out=writer?publisher:daemon;return true;}
bool ohc_private_stack_peer_identity_read(int fd,ohc_private_stack_peer_identity *out){
    if(fd==writer_fd){*out=daemon;return daemon_live;}
    if(fd==reader_fd){*out=publisher;return issuer_live;}
    *out=exec_peer;return fd==42;
}
bool ohc_private_stack_identity_direct_child(const ohc_private_stack_peer_identity *candidate,
    const ohc_private_stack_peer_identity *parent) {
    return direct_child && ohc_private_stack_peer_identity_equal(candidate,&child) &&
        ohc_private_stack_peer_identity_equal(parent,&publisher);
}
int main(void) {
    ohc_private_stack_role_pins pins={.issuer=issuer,.daemon=daemon,.transaction={.attempt=7,.guard={1}}};
    pins.transaction.binding.launch=(ohc_launch_binding){.generation=4,.connection=5,.policy_epoch=6,.deadline=1000};
    pins.transaction.binding.video=(ohc_video_binding){.generation=4,.deadline=1000};
    pins.guard=(ohc_private_stack_peer_identity){.token={1,0,0,0,0,5,7,1},.code_hash={4}};
    pins.observer.token[5]=6;
    for(int scenario=0;scenario<33;scenario++) {
        const int mode=scenario%16;
        const bool delegated=scenario>=16;
        const bool success=mode==0 && scenario!=32;
        direct_child=scenario!=32;
        publisher=delegated?pins.guard:issuer;
        bool (*adopt)(ohc_private_stack_owner_channel *,int,const ohc_private_stack_role_pins *,
            const uint8_t *,bool)=delegated?ohc_private_stack_owner_channel_adopt_guard:ohc_private_stack_owner_channel_adopt;
        ohc_private_stack_owner_channel tx={0},rx={0};
        ohc_private_stack_peer_identity owner={0};int fd[2];
        assert(!socketpair(AF_UNIX,SOCK_STREAM,0,fd));now=10;issuer_live=true;daemon_live=true;writer=true;writer_fd=fd[0];reader_fd=fd[1];exec_peer=child;
        assert(adopt(&tx,fd[0],&pins,child.code_hash,true));
        writer=false;
        assert(adopt(&rx,fd[1],&pins,child.code_hash,false));
        assert(ohc_private_stack_owner_channel_lookup(&rx,&pins,&owner)==OHC_STACK_OWNER_PENDING);
        ohc_start_role_pin pin=pins.transaction;
        ohc_recovery_journal journal={.writable=true,.last={.binding=pins.transaction.binding,
            .guard_incarnation={1},.state=OHC_N_START,.intent=OHC_N_START_ORIGINAL+1,.child=OHC_R_SPAWN_INTENT,
            .absent_baseline_query=1,.stack_child=OHC_R_RUNNING,.stack_session_inode=2,.stack_endpoint_inode=3}};
        if(mode==11)journal.last.revoked=true;
        if(mode==12)journal.last.intent=0;
        if(mode==13)journal.last.stack_endpoint_inode=0;
        if(mode==1)pin.binding.video.profile[8]^=1;
        if(mode==2)exec_peer.token[5]^=1;
        if(mode==3)exec_peer.code_hash[0]^=1;
        if(mode==14)exec_peer.token[5]=pins.guard.token[5];
        if(mode==15)exec_peer.token[5]=pins.observer.token[5];
        if(mode==4) {
            assert(write(tx.fd,tx.bytes,9)==9);
            assert(ohc_private_stack_owner_channel_lookup(&rx,&pins,&owner)==OHC_STACK_OWNER_PENDING);
            assert(write(tx.fd,"X",1)==1);
        } else {
            writer=true;
            if(mode==9)daemon_live=false;
            assert(ohc_private_stack_owner_channel_can_publish(&tx,&pin,&journal)==
                (mode!=1 && mode!=9 && (mode<11 || mode>=14)));
            assert(!tx.bound && !tx.acknowledged);
            char queued;
            assert(recv(rx.fd,&queued,1,MSG_DONTWAIT|MSG_PEEK)<0 &&
                (errno==EAGAIN || errno==EWOULDBLOCK));
            assert(ohc_private_stack_owner_channel_publish(&tx,&pin,&journal,mode>=14?(pid_t)exec_peer.token[5]:3,42)==
                (mode==0 || (mode>=5 && mode<=10 && mode!=9) || mode>=14));
            if(mode==0)assert(ohc_private_stack_owner_channel_receipt(&tx)==OHC_STACK_OWNER_PENDING);
            writer=false;
        }
        if(mode==5)issuer_live=false;
        if(mode==6)now=1000;
        if(mode==7)assert(write(tx.fd,"X",1)==1);
        if(mode==8 || mode==10) {
            ohc_private_stack_role_pins wrong=pins;
            if(mode==8)wrong.transaction.guard[0]^=1;else wrong.daemon.token[7]^=1;
            assert(ohc_private_stack_owner_channel_lookup(&rx,&wrong,&owner)==OHC_STACK_OWNER_REVOKED);
        }
        assert(ohc_private_stack_owner_channel_lookup(&rx,&pins,&owner)==(success?OHC_STACK_OWNER_BOUND:OHC_STACK_OWNER_REVOKED));
        if(mode>=14 || scenario==32) {
            writer=true;
            assert(ohc_private_stack_owner_channel_receipt(&tx)==OHC_STACK_OWNER_REVOKED);
            writer=false;
        }
        if(success) {
            assert(ohc_private_stack_peer_identity_equal(&owner,&child));
            writer=true;
            assert(ohc_private_stack_owner_channel_receipt(&tx)==OHC_STACK_OWNER_BOUND);
            assert(write(rx.fd,"A",1)==1); /* replay revokes the original stream */
            assert(ohc_private_stack_owner_channel_receipt(&tx)==OHC_STACK_OWNER_REVOKED);
            assert(!ohc_private_stack_owner_channel_publish(&tx,&pin,&journal,3,42));
            writer=false;
            assert(ohc_private_stack_owner_channel_lookup(&rx,&pins,&owner)==OHC_STACK_OWNER_REVOKED);
        }
        assert(!rx.active && !ohc_private_stack_peer_identity_valid(&owner));
        ohc_private_stack_owner_channel_close(&tx);ohc_private_stack_owner_channel_close(&rx);
    }
    puts("SCAN_PRIVATE_STACK_OWNER_CHANNEL_OK=33;ACTUAL_UNIX_STREAM;DELEGATED_GUARD_AND_DIRECT_CHILD;ONE_SHOT;NO_RADIO");
    return 0;
}

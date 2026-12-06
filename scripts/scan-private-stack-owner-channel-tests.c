/* Runs the actual private socket protocol against inert identity observations. */
#define _DARWIN_C_SOURCE 1
#include "ScanPrivateStackOwnerChannel.h"
#include <assert.h>
#include <stdio.h>
#include <sys/socket.h>
#include <unistd.h>
#include <string.h>
static ohc_private_stack_peer_identity issuer={.token={1,0,0,0,0,2,7,1},.code_hash={8}};
static ohc_private_stack_peer_identity daemon={.token={1,0,0,0,0,4,7,1},.code_hash={6}};
static ohc_private_stack_peer_identity child={.token={1,0,0,0,0,3,7,1},.code_hash={9}};
static int64_t now;
static bool issuer_live, daemon_live, writer;
static int writer_fd;
int64_t ohc_private_stack_peer_now(void){return now;}
bool ohc_private_stack_identity_self(ohc_private_stack_peer_identity *out){*out=writer?issuer:daemon;return true;}
bool ohc_private_stack_peer_identity_read(int fd,ohc_private_stack_peer_identity *out){
    *out=fd==writer_fd?daemon:issuer;return fd>=0 && (fd==writer_fd?daemon_live:issuer_live);
}
bool ohc_private_stack_identity_from_token(const uint32_t token[8],ohc_private_stack_peer_identity *out){
    *out=child;return !memcmp(child.token,token,sizeof(child.token));
}
int main(void) {
    ohc_private_stack_role_pins pins={.issuer=issuer,.daemon=daemon,.transaction={.attempt=7,.guard={1}}};
    pins.transaction.binding.launch=(ohc_launch_binding){.generation=4,.connection=5,.policy_epoch=6,.deadline=1000};
    pins.transaction.binding.video=(ohc_video_binding){.generation=4,.deadline=1000};
    for(int mode=0;mode<11;mode++) {
        ohc_private_stack_owner_channel tx={0},rx={0};
        ohc_private_stack_peer_identity owner={0};int fd[2];
        assert(!socketpair(AF_UNIX,SOCK_STREAM,0,fd));now=10;issuer_live=true;daemon_live=true;writer=true;writer_fd=fd[0];
        assert(ohc_private_stack_owner_channel_adopt(&tx,fd[0],&pins,child.code_hash,true));
        writer=false;
        assert(ohc_private_stack_owner_channel_adopt(&rx,fd[1],&pins,child.code_hash,false));
        assert(ohc_private_stack_owner_channel_lookup(&rx,&pins,&owner)==OHC_STACK_OWNER_PENDING);
        ohc_start_role_pin pin=pins.transaction;
        ohc_private_stack_peer_identity sent=child;
        if(mode==1)pin.binding.video.profile[8]^=1;
        if(mode==2)sent.token[7]^=1;
        if(mode==3)sent.code_hash[0]^=1;
        if(mode==4) {
            assert(write(tx.fd,tx.bytes,9)==9);
            assert(ohc_private_stack_owner_channel_lookup(&rx,&pins,&owner)==OHC_STACK_OWNER_PENDING);
            assert(write(tx.fd,"X",1)==1);
        } else {
            writer=true;
            if(mode==9)daemon_live=false;
            assert(ohc_private_stack_owner_channel_publish(&tx,&pin,&sent)==(mode==0 || (mode>=5 && mode!=9)));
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
        assert(ohc_private_stack_owner_channel_lookup(&rx,&pins,&owner)==(mode==0?OHC_STACK_OWNER_BOUND:OHC_STACK_OWNER_REVOKED));
        if(mode==0) {
            assert(ohc_private_stack_peer_identity_equal(&owner,&child));
            assert(!ohc_private_stack_owner_channel_publish(&tx,&pin,&child));
            assert(ohc_private_stack_owner_channel_lookup(&rx,&pins,&owner)==OHC_STACK_OWNER_REVOKED);
        }
        assert(!rx.active && !ohc_private_stack_peer_identity_valid(&owner));
        ohc_private_stack_owner_channel_close(&tx);ohc_private_stack_owner_channel_close(&rx);
    }
    puts("SCAN_PRIVATE_STACK_OWNER_CHANNEL_OK=11;ACTUAL_UNIX_STREAM;ONE_SHOT;NO_RADIO");
    return 0;
}

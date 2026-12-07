#include "../theos/scan-owner/ScanPrivateStackLifecycle.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

enum { BEFORE_SPAWN, SPAWN_CHECKPOINT_FAILED, NOT_READY, WRONG_IDENTITY, PROVISION_DENIED, SUCCESS };
static int mode;
static unsigned reap_count;
static ohc_private_stack_peer_identity self;

int64_t ohc_lease_now(void) {return 1000;}
bool ohc_native_bindings_equal(const ohc_native_binding *a,const ohc_native_binding *b) {
    return !memcmp(a,b,sizeof(*a));
}
bool ohc_private_stack_identity_self(ohc_private_stack_peer_identity *out) {*out=self;return true;}
bool ohc_private_stack_peer_identity_equal(const ohc_private_stack_peer_identity *a,
        const ohc_private_stack_peer_identity *b) {
    return !memcmp(a->token,b->token,sizeof(a->token)) && !memcmp(a->code_hash,b->code_hash,sizeof(a->code_hash));
}
bool ohc_private_stack_guard_channel_live(int fd) {return fd==8;}
bool ohc_private_stack_child_spawn(ohc_private_stack_child *child,ohc_recovery_journal *j,
        const ohc_private_stack_session *s,const char *exe) {
    assert(mode!=BEFORE_SPAWN && !strcmp(exe,"/fixture"));
    *child=(ohc_private_stack_child){.journal=j,.pid=9,.control=8,.attempted=true,.state=OHC_R_RUNNING};
    j->last.stack_session_inode=s->inode;j->last.stack_session_device=s->device;
    j->last.stack_child=mode==SPAWN_CHECKPOINT_FAILED?OHC_R_SPAWN_INTENT:OHC_R_RUNNING;
    return mode!=SPAWN_CHECKPOINT_FAILED;
}
bool ohc_private_stack_child_spawn_with_issuer(ohc_private_stack_child *c,ohc_recovery_journal *j,
        const ohc_private_stack_session *s,const char *exe,int issuer) {
    (void)c;(void)j;(void)s;(void)exe;(void)issuer;assert(0);return false;
}
bool ohc_private_stack_child_ready(ohc_private_stack_child *c,int64_t cutoff) {
    assert(c->pid==9 && cutoff==1500);return mode!=NOT_READY;
}
bool ohc_private_stack_child_identity(const ohc_private_stack_child *c,const uint8_t hash[20],
        int64_t cutoff,ohc_private_stack_peer_identity *out) {
    assert(c->pid==9 && cutoff==1500);
    *out=(ohc_private_stack_peer_identity){.token={9},.code_hash={hash[0]}};
    return mode!=WRONG_IDENTITY;
}
bool ohc_private_stack_child_quiesce(ohc_private_stack_child *c,int64_t cutoff) {
    assert(c->pid==9 && c->control==8 && cutoff==3000 && c->journal->last.intent==OHC_N_LOAD_STACK+1);
    c->pid=-1;c->control=-1;c->state=OHC_R_EXITED;reap_count++;
    return true;
}
static bool live(void *context,const ohc_private_stack_start_pins *pins) {
    assert(!context && pins->transaction.attempt==1);return mode!=BEFORE_SPAWN;
}
static bool provision(void *context,int fd,const ohc_private_stack_peer_identity *daemon,int64_t cutoff) {
    assert(!context && fd==8 && daemon->code_hash[0]==2 && cutoff==1500);
    return mode!=PROVISION_DENIED;
}
int main(void) {
    self.token[0]=1;self.code_hash[0]=1;
    const ohc_private_stack_session session={.active=true,.inode=3,.device=4};
    const ohc_private_stack_start_provider provider={.live=live,.provision=provision};
    for(mode=BEFORE_SPAWN;mode<=SUCCESS;mode++) {
        reap_count=0;
        ohc_recovery_journal journal={.writable=true};
        journal.last.binding.launch.deadline=1500;
        journal.last.binding.launch.guard_token[0]=1;
        journal.last.absent_baseline_query=1;
        journal.last.state=OHC_N_RELEASE_STACK;
        journal.last.intent=OHC_N_LOAD_STACK+1;
        ohc_private_stack_start_pins pins={.transaction={.attempt=1,.binding=journal.last.binding},
            .guard=self,.expected_daemon_hash={2}};
        ohc_private_stack_child child={.pid=-1,.control=-1};
        ohc_private_stack_peer_identity output={.token={42}};
        assert(ohc_private_stack_start(&child,&journal,&session,"/fixture",&pins,provider,&output)==(mode==SUCCESS));
        assert(journal.last.state==OHC_N_RELEASE_STACK && journal.last.intent==OHC_N_LOAD_STACK+1);
        assert(journal.last.stack_child==(mode==BEFORE_SPAWN?OHC_R_NOT_STARTED:
            mode==SPAWN_CHECKPOINT_FAILED?OHC_R_SPAWN_INTENT:OHC_R_RUNNING));
        assert(reap_count==(unsigned)(mode!=SUCCESS && mode!=BEFORE_SPAWN));
        assert(output.token[0]==(mode==SUCCESS?9u:0u) && child.control==(mode==SUCCESS?8:-1));
    }
    puts("PRIVATE_STACK_FAILED_START_QUIESCE_OK=6;NO_DEVICE_EFFECTS;NO_RESTORE_CLAIM");
    return 0;
}

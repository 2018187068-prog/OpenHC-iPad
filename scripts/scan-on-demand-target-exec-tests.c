/* Real Guard exec and target observer classifier with inert system inventory.
 * The private daemon socket, state request/reply, journal and child are real.
 * No target authority or radio implementation is linked into this fixture. */
#define OHC_ON_DEMAND_TARGET_OBSERVER 1
#include "scan-on-demand-exec-tests.c"
#include "../theos/scan-owner/ScanTargetRecoveryFacts.h"
#include "../theos/scan-owner/ScanTargetRecoveryFactsOS.h"

static snapshot target_snapshot;
#ifdef __APPLE__
static ohc_private_stack_peer_roles target_roles;
static ohc_private_stack_role_pins target_original;
static ohc_private_stack_peer_identity target_issuer,target_self;
static ohc_observer_channel *target_channel;
static void target_prepare(ohc_observer_channel *channel,const ohc_native_authority *authority) {
    target_channel=channel;target_issuer=authority->role_issuer_identity;
    assert(ohc_private_stack_identity_self(&target_self));
}
static bool target_original_live(const ohc_private_stack_role_pins *pins) {
    return target_channel && target_channel->active && !memcmp(pins,&target_original,sizeof(*pins)) &&
        ohc_native_bindings_equal(&pins->transaction.binding,&target_channel->binding) &&
        ohc_native_bindings_equal(&pins->transaction.binding,&target_snapshot.reply.sample.binding) &&
        !memcmp(pins->transaction.guard,target_channel->guard,16) &&
        !memcmp(pins->transaction.guard,target_snapshot.reply.sample.guard_incarnation,16) &&
        ohc_private_stack_peer_identity_equal(&pins->daemon,&target_snapshot.daemon_identity) &&
        ohc_private_stack_peer_identity_matches(target_channel->fd,(void *)&pins->guard);
}
static bool target_work_source(void *context,const ohc_private_stack_role_pins *pins,int64_t now) {
    return context==target_channel && now<pins->transaction.binding.launch.deadline && target_original_live(pins);
}
static bool target_recovery_source(void *context,const ohc_private_stack_role_pins *pins,int64_t now) {
    return context==target_channel && now>=pins->transaction.binding.launch.deadline &&
        now<pins->recovery_not_after && target_snapshot.reply.sample.original==OHC_N_CHILD_EXITED &&
        target_original_live(pins);
}
#endif
static const char *const target_labels[]={
    "com.apple.bluetoothd","com.apple.BlueTool","com.apple.BTServer.le","ch.ringwald.BTstack",
    "io.github.gcbond.openhc.stage0-power-recovery"
};
static const char *const target_paths[]={
    "/usr/sbin/bluetoothd","/usr/sbin/BlueTool","/usr/sbin/BTLEServer",OHC_T_STACK_PROGRAM
};
static bool target_live(int64_t end) {return ohc_lease_now()>=0 && ohc_lease_now()<end;}
bool ohc_t_os_job(unsigned which,int64_t end,ohc_t_job_output *out) {
    assert(which<OHC_T_JOB_COUNT && target_live(end));
    bool absent=which==OHC_T_JOB_STACK || which==OHC_T_JOB_LEGACY_RECOVERY ||
        target_snapshot.reply.sample.apple_jobs==OHC_N_ABSENT;
    int n;
    if(absent) {
        out->status=113;
        n=snprintf(out->bytes,sizeof(out->bytes),"Could not find service \"%s\" in domain for system\n",target_labels[which]);
    } else {
        out->status=0;
        n=snprintf(out->bytes,sizeof(out->bytes),
            "system/%s = {\n\tdomain = system\n\tprogram = %s\n\tstate = running\n\tpid = 10\n}\n",
            target_labels[which],target_paths[which]);
    }
    assert(n>0 && (size_t)n<sizeof(out->bytes));out->size=(size_t)n;return true;
}
bool ohc_t_os_pids(uint32_t out[OHC_T_PID_LIMIT],size_t *count,int64_t end) {
    assert(target_live(end));*count=1;out[0]=1;
    if(target_snapshot.reply.sample.apple_processes==OHC_N_PRESENT)out[(*count)++]=10;
    if(target_snapshot.stack_pid>0)out[(*count)++]=(uint32_t)target_snapshot.stack_pid;
    return true;
}
bool ohc_t_os_path(uint32_t pid,char out[OHC_T_PATH_BYTES],int64_t end) {
    assert(target_live(end));
    const char *path=pid==1?"/sbin/launchd":pid==10?"/usr/sbin/bluetoothd":fixture_executable;
    assert(pid==1 || pid==10 || pid==(uint32_t)target_snapshot.stack_pid);
    assert(strlen(path)<OHC_T_PATH_BYTES);strcpy(out,path);return true;
}
bool ohc_t_os_process(uint32_t pid,int64_t end,ohc_t_process *out) {
    (void)pid;(void)end;(void)out;assert(0);return false;
}
bool ohc_t_os_stack_path(char out[OHC_T_PATH_BYTES],int64_t end) {
    (void)out;(void)end;assert(0);return false;
}
int ohc_t_os_connect(uint32_t pid,int64_t end) {(void)pid;(void)end;assert(0);return -1;}
bool ohc_t_os_peer(int fd,int64_t end,ohc_t_peer *out) {
    (void)fd;(void)end;(void)out;assert(0);return false;
}
bool ohc_t_os_io(int fd,void *data,size_t size,bool sending,int64_t end) {
    unsigned char *bytes=data;
    while(size && target_live(end)) {
        int64_t remaining=end-ohc_lease_now();
        if(remaining<=0)return false;
        struct pollfd ready={.fd=fd,.events=sending?POLLOUT:POLLIN};
        int polled=poll(&ready,1,remaining>100?100:(int)remaining);
        if(polled<0 && errno==EINTR)continue;
        if(polled<0)return false;
        if(!polled)continue;
#ifdef __APPLE__
        ssize_t n=sending?send(fd,bytes,size,0):recv(fd,bytes,size,0);
#else
        ssize_t n=sending?send(fd,bytes,size,MSG_NOSIGNAL):recv(fd,bytes,size,0);
#endif
        if(n>0){bytes+=(size_t)n;size-=(size_t)n;continue;}
        if(n<0 && (errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK))continue;
        return false;
    }
    return !size && target_live(end);
}
void ohc_t_os_close(int fd) {close(fd);}
static bool target_peer(int fd,uint32_t pid,int64_t end,void *context) {
    assert(context==&target_snapshot && pid==(uint32_t)target_snapshot.stack_pid);
#ifdef __APPLE__
    if(!target_roles.attempted) {
        ohc_private_stack_peer_identity guard={0};
        if(!ohc_private_stack_peer_identity_read(target_channel->fd,&guard) ||
           memcmp(guard.token,target_channel->binding.launch.guard_token,sizeof(guard.token)) ||
           memcmp(guard.code_hash,target_self.code_hash,sizeof(guard.code_hash)))return false;
        target_original=(ohc_private_stack_role_pins){
            .transaction={.binding=target_channel->binding,.attempt=42},.issuer=target_issuer,
            .guard=guard,.daemon=target_snapshot.daemon_identity,.observer=target_self,
            .recovery_not_after=target_channel->binding.launch.deadline+60000};
        memcpy(target_original.transaction.guard,target_channel->guard,16);
        if(!ohc_private_stack_peer_roles_begin(&target_roles,&target_original,
            (ohc_private_stack_role_source){.live=target_work_source,.context=target_channel,
                .recovery_live=target_recovery_source}))return false;
    }
    return ohc_private_stack_peer_daemon(fd,pid,end,&target_roles);
#else
    return target_live(end) && peer_is(fd,&target_snapshot.stack_pid);
#endif
}
static bool target_observe(ohc_observer_channel *channel,int64_t end,observer_context *context) {
    /* Wait for the query before consuming the latest authenticated synthetic
     * transaction metadata. The actual target classifier performs its own OS
     * inventory and endpoint observation after the query is read. */
    struct pollfd query={.fd=channel->fd,.events=POLLIN};
    if(poll(&query,1,9000)<=0 || !(query.revents&POLLIN))return false;
    if(read(context->input,&target_snapshot,sizeof(target_snapshot))!=(ssize_t)sizeof(target_snapshot))return false;
    struct pollfd updates={.fd=context->input,.events=POLLIN};
    while(poll(&updates,1,0)>0 && (updates.revents&POLLIN)) {
        snapshot latest;
        if(read(context->input,&latest,sizeof(latest))!=(ssize_t)sizeof(latest))return false;
        target_snapshot=latest;
    }
    const ohc_native_sample *sample=&target_snapshot.reply.sample;
    ohc_target_recovery_transaction transaction={
        .phase=sample->fence==OHC_N_FENCE_PREARM?OHC_OBSERVE_PREARM:
            sample->fence==OHC_N_FENCE_FINALIZED?OHC_OBSERVE_FINAL:OHC_OBSERVE_RUNNING,
        .original=sample->original,.fence=sample->fence,.cleanup_at=target_snapshot.reply.cleanup_at
    };
    ohc_target_private_stack stack={.directory=context->directory,.canonical_directory=context->path,
        .authenticated_program=fixture_executable,.device=context->device,.inode=context->inode,
        .verify_peer=target_peer,.context=&target_snapshot};
    return ohc_target_recovery_serve_on_demand(channel,end,&transaction,&stack);
}

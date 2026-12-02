#include "../theos/scan-owner/ScanRecoveryProcessCollector.h"
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <assert.h>
#include <stdio.h>
#include <string.h>

#if defined(OHC_RECOVERY_HELPER_MAIN)
#include <poll.h>
#include <unistd.h>
int main(void) {
    char ready='R',proceed;
    if (write(3,&ready,1)!=1) return 22;
    struct pollfd gate={4,POLLIN,0};
    if (poll(&gate,1,2500)!=1 || !(gate.revents&(POLLIN|POLLHUP))) return 24;
    ssize_t n=read(4,&proceed,1);
    if (!n) return 23;
    return n==1 && proceed=='G' ? 0 : 24;
}
#else
typedef struct {
    ohc_recovery_source_result list_result;
    uint32_t pids[OHC_RECOVERY_COLLECTOR_LIMIT+1];
    size_t count;
    uint32_t fail_pid;
    const char *names[OHC_RECOVERY_COLLECTOR_LIMIT+1];
    bool underfill;
    size_t name_reads;
} fixture;

static ohc_recovery_source_result list_fixture(void *context,uint32_t *pids,size_t cap,size_t *count) {
    fixture *f=context;
    if (f->list_result!=OHC_RECOVERY_SOURCE_OK) return f->list_result;
    if (f->count>cap) { *count=f->count; return OHC_RECOVERY_SOURCE_TRUNCATED; }
    memcpy(pids,f->pids,(f->underfill?1:f->count)*sizeof(*pids)); *count=f->count;
    return OHC_RECOVERY_SOURCE_OK;
}
static bool name_fixture(void *context,uint32_t pid,char *out,size_t cap,size_t *size) {
    fixture *f=context;
    f->name_reads++;
    for (size_t i=0;i<f->count;i++) if (f->pids[i]==pid) {
        if (pid==f->fail_pid || !f->names[i]) return false;
        size_t n=strlen(f->names[i]); if (n>=cap) return false;
        memcpy(out,f->names[i],n+1); *size=n; return true;
    }
    return false;
}
static void injected_cases(void) {
    ohc_recovery_process_storage storage; ohc_process_inventory inv;
    fixture f={.list_result=OHC_RECOVERY_SOURCE_OK,.pids={42,7},.count=2,
        .names={"carplay_bt","unrelated"}};
    assert(ohc_recovery_collect_processes(&f,list_fixture,name_fixture,&storage,&inv)==OHC_PROCESS_INVENTORY_PARTIAL);
    assert(inv.count==2 && inv.rows[0].pid==7 && inv.rows[1].pid==42);
    assert(ohc_recovery_helpers_observed(&inv)==OHC_N_PRESENT);
    f.names[0]="unrelated"; f.names[1]="unrelated";
    assert(ohc_recovery_collect_processes(&f,list_fixture,name_fixture,&storage,&inv)==OHC_PROCESS_INVENTORY_PARTIAL);
    assert(ohc_recovery_helpers_observed(&inv)==OHC_N_UNKNOWN);
    f.count=0;
    assert(ohc_recovery_collect_processes(&f,list_fixture,name_fixture,&storage,&inv)==OHC_PROCESS_INVENTORY_PARTIAL);
    assert(ohc_recovery_helpers_observed(&inv)==OHC_N_UNKNOWN);
    f.list_result=OHC_RECOVERY_SOURCE_FAILED;
    assert(ohc_recovery_collect_processes(&f,list_fixture,name_fixture,&storage,&inv)==OHC_PROCESS_INVENTORY_FAILED);
    assert(ohc_recovery_helpers_observed(&inv)==OHC_N_UNKNOWN);
    f.list_result=OHC_RECOVERY_SOURCE_TRUNCATED;
    assert(ohc_recovery_collect_processes(&f,list_fixture,name_fixture,&storage,&inv)==OHC_PROCESS_INVENTORY_TRUNCATED);
    assert(ohc_recovery_helpers_observed(&inv)==OHC_N_UNKNOWN);
    f.list_result=OHC_RECOVERY_SOURCE_OK; f.count=1; f.pids[0]=9; f.names[0]="CarDisplaySim"; f.fail_pid=9;
    assert(ohc_recovery_collect_processes(&f,list_fixture,name_fixture,&storage,&inv)==OHC_PROCESS_INVENTORY_FAILED);
    assert(ohc_recovery_helpers_observed(&inv)==OHC_N_UNKNOWN);
    f.fail_pid=0;
    assert(ohc_recovery_collect_processes(&f,list_fixture,name_fixture,&storage,&inv)==OHC_PROCESS_INVENTORY_PARTIAL);
    assert(ohc_recovery_helpers_observed(&inv)==OHC_N_PRESENT);
    f.names[0]="bad/name";
    assert(ohc_recovery_collect_processes(&f,list_fixture,name_fixture,&storage,&inv)==OHC_PROCESS_INVENTORY_FAILED);
    assert(ohc_recovery_helpers_observed(&inv)==OHC_N_UNKNOWN);
    f.pids[0]=0;
    assert(ohc_recovery_collect_processes(&f,list_fixture,name_fixture,&storage,&inv)==OHC_PROCESS_INVENTORY_FAILED);
    assert(ohc_recovery_helpers_observed(&inv)==OHC_N_UNKNOWN);
    f.count=OHC_RECOVERY_COLLECTOR_LIMIT+1; f.pids[0]=1;
    assert(ohc_recovery_collect_processes(&f,list_fixture,name_fixture,&storage,&inv)==OHC_PROCESS_INVENTORY_TRUNCATED);
    assert(ohc_recovery_helpers_observed(&inv)==OHC_N_UNKNOWN);
    f.count=2; f.pids[0]=3; f.pids[1]=3; f.names[0]="a"; f.names[1]="b";
    assert(ohc_recovery_collect_processes(&f,list_fixture,name_fixture,&storage,&inv)==OHC_PROCESS_INVENTORY_FAILED);
    assert(ohc_recovery_helpers_observed(&inv)==OHC_N_UNKNOWN);
    f.count=2; f.pids[0]=11; f.pids[1]=12; f.names[0]="a"; f.names[1]="b";
    f.underfill=true; f.name_reads=0;
    assert(ohc_recovery_collect_processes(&f,list_fixture,name_fixture,&storage,&inv)==OHC_PROCESS_INVENTORY_FAILED);
    assert(!f.name_reads && !inv.rows && !inv.count && ohc_recovery_helpers_observed(&inv)==OHC_N_UNKNOWN);
    puts("RECOVERY_PROCESS_COLLECTOR_INJECTED_CASES_OK=12;NEVER_COMPLETE");
}

#if defined(__APPLE__)
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <spawn.h>
#include <signal.h>
#include <time.h>
#include <sys/wait.h>
#include <unistd.h>
extern char **environ;
static void close_fd(int *fd) { if (*fd>=0) { close(*fd); *fd=-1; } }
static bool set_cloexec(int fd) {
    int flags=fcntl(fd,F_GETFD);
    return flags>=0 && fcntl(fd,F_SETFD,flags|FD_CLOEXEC)==0;
}
static bool wait_owned_child(pid_t child,int *status,bool *owned,bool *reaped) {
    struct timespec delay={0,10000000};
    for (unsigned i=0;i<300;i++) {
        pid_t r=waitpid(child,status,WNOHANG);
        if (r==child) { *owned=false; *reaped=true; return true; }
        if (r<0 && errno==ECHILD) { *owned=false; return false; }
        if (r<0 && errno!=EINTR) return false;
        nanosleep(&delay,NULL);
    }
    kill(child,SIGKILL);
    for (;;) {
        pid_t r=waitpid(child,status,0);
        if (r==child) { *owned=false; *reaped=true; return false; }
        if (r<0 && errno==EINTR) continue;
        if (r<0 && errno==ECHILD) *owned=false;
        return false;
    }
}
static void terminate_owned_child(pid_t child,bool *owned,bool *reaped) {
    if (child<=0 || !*owned || *reaped) return;
    kill(child,SIGKILL);
    for (;;) {
        pid_t r=waitpid(child,NULL,0);
        if (r==child) { *owned=false; *reaped=true; return; }
        if (r<0 && errno==EINTR) continue;
        if (r<0 && errno==ECHILD) *owned=false;
        return;
    }
}
static bool owned_child_case(const char *helper,bool allow) {
    int raw[4]={-1,-1,-1,-1},moved[4]={-1,-1,-1,-1};
    pid_t child=0; bool child_owned=false,reaped=false,actions_ready=false,ok=false;
    posix_spawn_file_actions_t actions;
    if (pipe(&raw[0]) || pipe(&raw[2])) goto cleanup;
    for (size_t i=0;i<4;i++) if (!set_cloexec(raw[i])) goto cleanup;
    for (size_t i=0;i<4;i++) {
        moved[i]=fcntl(raw[i],F_DUPFD_CLOEXEC,10);
        if (moved[i]<0) goto cleanup;
    }
    for (size_t i=0;i<4;i++) close_fd(&raw[i]);
    if (posix_spawn_file_actions_init(&actions)!=0) goto cleanup;
    actions_ready=true;
    if (posix_spawn_file_actions_adddup2(&actions,moved[1],3)!=0 ||
        posix_spawn_file_actions_adddup2(&actions,moved[2],4)!=0) goto cleanup;
    for (size_t i=0;i<4;i++) if (posix_spawn_file_actions_addclose(&actions,moved[i])!=0) goto cleanup;
    char *args[]={(char *)helper,NULL};
    pid_t spawned_child=0;
    int spawned=posix_spawn(&spawned_child,helper,&actions,NULL,args,environ);
    if (spawned==0 && spawned_child>0) { child=spawned_child; child_owned=true; }
    if (posix_spawn_file_actions_destroy(&actions)!=0) { actions_ready=false; goto cleanup; }
    actions_ready=false;
    if (spawned!=0 || spawned_child<=0) goto cleanup;
    uint32_t owned_pid=(uint32_t)child;
    close_fd(&moved[1]); close_fd(&moved[2]);

    struct pollfd ready={moved[0],POLLIN,0}; char byte=0;
    if (poll(&ready,1,3000)!=1 || !(ready.revents&POLLIN) || read(moved[0],&byte,1)!=1 || byte!='R') goto cleanup;
    ohc_recovery_process_storage storage; ohc_process_inventory inv;
    if (ohc_darwin_collect_owned_child(owned_pid,&storage,&inv)!=OHC_PROCESS_INVENTORY_PARTIAL ||
        inv.count!=1 || inv.rows[0].pid!=owned_pid ||
        inv.rows[0].name_size!=sizeof("CarDisplaySim")-1 ||
        memcmp(inv.rows[0].name,"CarDisplaySim",sizeof("CarDisplaySim")-1) ||
        ohc_recovery_helpers_observed(&inv)!=OHC_N_PRESENT) goto cleanup;
    close_fd(&moved[0]);
    if (allow) {
        byte='G'; if (write(moved[3],&byte,1)!=1) goto cleanup;
    }
    close_fd(&moved[3]);
    int status=0; bool exited=wait_owned_child(child,&status,&child_owned,&reaped);
    if (!exited || !WIFEXITED(status) || WEXITSTATUS(status)!=(allow?0:23)) goto cleanup;
    if (ohc_darwin_collect_owned_child(owned_pid,&storage,&inv)!=OHC_PROCESS_INVENTORY_PARTIAL ||
        inv.count!=0 || ohc_recovery_helpers_observed(&inv)!=OHC_N_UNKNOWN) goto cleanup;
    ok=true;
cleanup:
    if (actions_ready) posix_spawn_file_actions_destroy(&actions);
    for (size_t i=0;i<4;i++) { close_fd(&raw[i]); close_fd(&moved[i]); }
    terminate_owned_child(child,&child_owned,&reaped);
    return ok;
}
#endif

int main(int argc,char **argv) {
    injected_cases();
#if defined(__APPLE__)
    assert(argc==2);
    if (signal(SIGPIPE,SIG_IGN)==SIG_ERR) return 1;
    if (!owned_child_case(argv[1],true) || !owned_child_case(argv[1],false)) return 1;
    puts("RECOVERY_PROCESS_COLLECTOR_DARWIN_OWN_CHILD=PASS;ABANDON_REFUSAL_REAPED=PASS;DOMAIN_ABSENCE=UNKNOWN");
#else
    (void)argc; (void)argv; puts("RECOVERY_PROCESS_COLLECTOR_DARWIN_RUNTIME=SKIPPED");
#endif
    return 0;
}
#endif

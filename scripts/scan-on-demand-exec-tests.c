/* Standalone synthetic provider link. Exercises the actual Guard entry after
 * exec, with real journal/socket/child custody and synthetic service inventory.
 * This file is never linked into a deployed target. */
#define OHC_ON_DEMAND_EXEC_FIXTURE 1
#define main on_demand_direct_fixture_main
#include "scan-on-demand-guard-tests.c"
#undef main
#include "../theos/scan-owner/ScanNativeGuardProvision.h"
#include "../theos/scan-owner/ScanOwnerConfigurationGate.h"
#include <spawn.h>
#include <time.h>
#ifdef OHC_ON_DEMAND_FOREGROUND_EXEC_FIXTURE
#include "../theos/scan-owner/ScanGuardForegroundHandoff.h"
static ohc_guard_foreground_pin provisioned_foreground;
#endif

#ifdef OHC_ON_DEMAND_TARGET_OBSERVER
static bool target_observe(ohc_observer_channel *,int64_t,observer_context *);
#ifdef __APPLE__
static void target_prepare(ohc_observer_channel *,const ohc_native_authority *);
#endif
#endif
int ohc_on_demand_guard_entry(int,char **);
static ohc_native_authority exec_authority;
static bool provisioned;
#ifdef OHC_ON_DEMAND_FIXED_OWNER_EXEC_FIXTURE
#include "../theos/scan-owner/ScanStartRoleIssuer.h"
static struct stat owner_sources[3];
static bool deny_release;
static pid_t unreleased_child;
bool ohc_owner_exec_release_guard(ohc_native_authority *a,const ohc_recovery_journal *j,
    pid_t child,int gate,int64_t deadline,bool *definitely_unsent,void *context) {
    assert(a==&exec_authority && !context && j->last.child==OHC_R_SPAWN_INTENT && child>0 &&
        deadline==j->last.binding.launch.deadline && ohc_lease_now()<deadline);
    struct pollfd ready={.fd=gate,.events=POLLIN};char byte=0;
    assert(poll(&ready,1,1000)==1 && read(gate,&byte,1)==1 && byte=='R');
    if(deny_release) {unreleased_child=child;*definitely_unsent=true;return false;}
    return write(gate,"G",1)==1;
}
static bool read_last(int,ohc_recovery_record *);
#endif
static void fixture_refresh(ohc_native_authority *a) {
    if(provisioned && a==&exec_authority) {
#ifdef OHC_ON_DEMAND_FIXED_OWNER_EXEC_FIXTURE
        /* Synthetic observer input: reflect the direct executor's durable
         * child result. The test claims no independent target process proof. */
        ohc_recovery_record record;
        if(read_last(12,&record)) {
            if(record.child==OHC_R_RUNNING)a->facts.sample.original=OHC_N_CHILD_RUNNING;
            if(record.child==OHC_R_EXITED) {
                a->facts.sample.original=OHC_N_CHILD_EXITED;
                if(unreleased_child>0) {
                    assert(waitpid(unreleased_child,NULL,WNOHANG)<0 && errno==ECHILD);
                    unreleased_child=-1;
                }
            }
        }
#endif
        fixture_snapshot(13,a);
    }
}

ohc_native_authority *ohc_native_authority_provision_guard(const ohc_guard_provision_pins *pins,
    int lease,int observer) {
    if(provisioned || lease!=7 || observer!=6 ||
       read(9,&exec_authority,sizeof(exec_authority))!=(ssize_t)sizeof(exec_authority) ||
       !ohc_guard_provision_pins_valid(pins,ohc_lease_now()) ||
       !ohc_native_bindings_equal(&pins->binding,&exec_authority.binding) ||
       memcmp(pins->guard_incarnation,exec_authority.facts.sample.guard_incarnation,16))return NULL;
#ifdef OHC_ON_DEMAND_FOREGROUND_EXEC_FIXTURE
    if(read(9,&provisioned_foreground,sizeof(provisioned_foreground))!=(ssize_t)sizeof(provisioned_foreground) ||
       !ohc_guard_foreground_pin_matches(&provisioned_foreground,pins))return NULL;
#endif
#ifdef OHC_ON_DEMAND_FIXED_OWNER_EXEC_FIXTURE
    if(read(9,owner_sources,sizeof(owner_sources))!=(ssize_t)sizeof(owner_sources) ||
       read(9,&deny_release,sizeof(deny_release))!=(ssize_t)sizeof(deny_release))return NULL;
    /* The synthetic provider accepts these fixture-only handles for Guard
     * use. Do not pass them to Owner even on hosts without CLOEXEC_DEFAULT. */
    for(int fd=10;fd<=13;fd++)if(fcntl(fd,F_SETFD,FD_CLOEXEC)<0)return NULL;
#endif
    close(9);exec_authority.path=exec_authority.session.path;provisioned=true;
    return &exec_authority;
}
#ifdef OHC_ON_DEMAND_FOREGROUND_EXEC_FIXTURE
bool ohc_native_authority_verify_guard_foreground(ohc_native_authority *a,
        const ohc_guard_provision_pins *pins,int publisher,ohc_guard_foreground_pin *pin) {
    if(!provisioned || a!=&exec_authority || publisher!=OHC_GUARD_FOREGROUND_FD ||
       !ohc_guard_foreground_pin_matches(&provisioned_foreground,pins))return false;
    *pin=provisioned_foreground;return true;
}
#endif
bool ohc_owner_configuration_preflight(ohc_native_authority *a,const ohc_native_binding *b,int64_t now) {
    return provisioned && a==&exec_authority && now>=0 && now<b->launch.deadline &&
        ohc_native_bindings_equal(b,&a->binding);
}
bool ohc_native_authority_recovery(ohc_native_authority *a,int *directory,uint8_t guard[16]) {
    if(!provisioned || a!=&exec_authority)return false;
    *directory=12;memcpy(guard,a->facts.sample.guard_incarnation,16);return true;
}
#ifdef OHC_ON_DEMAND_FIXED_OWNER_EXEC_FIXTURE
bool ohc_native_authority_verify_guard_owner(ohc_native_authority *a,const ohc_guard_provision_pins *pins,
    int control,int media,int lease) {
    if(!provisioned || a!=&exec_authority || !ohc_guard_foreground_pin_matches(&provisioned_foreground,pins))return false;
    int fds[]={control,media,lease};
    for(size_t i=0;i<sizeof(fds)/sizeof(*fds);i++) {
        struct stat info;
        if(fstat(fds[i],&info) || info.st_dev!=owner_sources[i].st_dev || info.st_ino!=owner_sources[i].st_ino)
            return false;
    }
    return true;
}
ohc_start_role_issuer *ohc_native_authority_start_roles(ohc_native_authority *a,ohc_start_role_pin *p) {
    (void)a;(void)p;abort(); /* No replacement issuer in the direct Guard. */
}
bool ohc_native_authority_effect(ohc_native_authority *a,ohc_native_effect effect) {
    return provisioned && a==&exec_authority &&
        (effect==OHC_N_START_ORIGINAL || effect==OHC_N_REVOKE) && ++a->effects[effect]==1;
}
#else
bool ohc_native_fixed_attach_recovery(ohc_native_authority *a,ohc_recovery_journal *j) {
    return provisioned && a==&exec_authority && j && j->writable && !j->failed &&
        ohc_native_bindings_equal(&a->binding,&j->last.binding);
}
#endif
static bool read_last(int directory,ohc_recovery_record *record) {
    int fd=openat(directory,"recovery.journal",O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    if(fd<0)return false;
    struct stat st;uint8_t bytes[OHC_RECOVERY_RECORD_SIZE];
    bool ok=!fstat(fd,&st) && st.st_size>=OHC_RECOVERY_RECORD_SIZE &&
        st.st_size%OHC_RECOVERY_RECORD_SIZE==0 &&
        pread(fd,bytes,sizeof(bytes),st.st_size-sizeof(bytes))==(ssize_t)sizeof(bytes) &&
        ohc_recovery_record_decode(record,bytes);
    close(fd);return ok;
}
typedef enum { EXEC_ACTIVE_EOF, EXEC_UNARMED_EOF, EXEC_DENY_ROLE, EXEC_EXPLICIT_STOP, EXEC_DENY_RELEASE } exec_mode;
static void run_exec(exec_mode mode) {
    const bool eof=mode==EXEC_UNARMED_EOF || mode==EXEC_DENY_RELEASE;
#ifdef OHC_ON_DEMAND_FIXED_OWNER_EXEC_FIXTURE
    const bool corrupt_role_pin=mode==EXEC_DENY_ROLE, release_denied=mode==EXEC_DENY_RELEASE;
#else
    assert(mode==EXEC_ACTIVE_EOF || mode==EXEC_UNARMED_EOF);
#endif
#ifdef __APPLE__
    char path[]="/private/tmp/ohc-guard-exec-XXXXXX";
#else
    char path[]="/tmp/ohc-guard-exec-XXXXXX";
#endif
    assert(mkdtemp(path));int directory=open(path,O_RDONLY|O_DIRECTORY|O_CLOEXEC);assert(directory>=0);
    ohc_native_authority a={.owner=-1,.owner_release=-1,.stack_child={.pid=-1,.control=-1},
        .session={.parent_fd=-1,.directory_fd=-1}};
    assert(ohc_private_stack_session_create(&a.session,directory,path));
    a.directory=a.session.directory_fd;a.path=a.session.path;
    uint8_t incarnation[16]={7};
    a.binding.launch.generation=a.binding.video.generation=42;
    a.binding.launch.deadline=a.binding.video.deadline=ohc_lease_now()+7000;
    a.binding.launch.connection=3;a.binding.launch.policy_epoch=4;
    a.binding.launch.instance[0]=a.binding.video.instance[0]=1;
    a.binding.launch.caller_token[0]=2;a.binding.launch.guard_token[0]=3;
    a.binding.video.peer[0]=4;a.binding.video.profile[0]=5;
    a.facts.sample.binding=a.binding;memcpy(a.facts.sample.guard_incarnation,incarnation,16);
    a.facts.sample.original=OHC_N_NOT_STARTED;a.facts.sample.fence=OHC_N_FENCE_PREARM;
    a.facts.sample.recovery_helpers=a.facts.competing_session=OHC_N_ABSENT;
    apple(&a,OHC_N_PRESENT);stack(&a,false);
    int observation[2],lease[2],pins_pipe[2],config[2],updates[2];
    assert(!socketpair(AF_UNIX,SOCK_STREAM,0,observation) && !socketpair(AF_UNIX,SOCK_STREAM,0,lease) &&
        !pipe(pins_pipe) && !pipe(config) && !pipe(updates));
#if defined(OHC_ON_DEMAND_TARGET_OBSERVER) && defined(__APPLE__)
    assert(ohc_private_stack_identity_self(&a.role_issuer_identity));
#endif
#ifdef OHC_ON_DEMAND_FOREGROUND_EXEC_FIXTURE
    int publisher[2];assert(!socketpair(AF_UNIX,SOCK_STREAM,0,publisher));
#ifdef OHC_ON_DEMAND_FIXED_OWNER_EXEC_FIXTURE
    int ctl[2],media[2];assert(!socketpair(AF_UNIX,SOCK_STREAM,0,ctl) && !socketpair(AF_UNIX,SOCK_STREAM,0,media));
#endif
#endif
    pid_t observer=fork();assert(observer>=0);
    if(!observer) {
#ifdef OHC_ON_DEMAND_FOREGROUND_EXEC_FIXTURE
        close(publisher[0]);close(publisher[1]);
#ifdef OHC_ON_DEMAND_FIXED_OWNER_EXEC_FIXTURE
        close(ctl[0]);close(ctl[1]);close(media[0]);close(media[1]);
#endif
#endif
        close(observation[0]);close(lease[0]);close(lease[1]);close(pins_pipe[0]);close(pins_pipe[1]);
        close(config[0]);close(config[1]);close(updates[1]);
        observer_context context={.input=updates[0],.directory=a.directory,.path=a.path,
            .device=a.session.device,.inode=a.session.inode};
#if defined(OHC_ON_DEMAND_TARGET_OBSERVER) && defined(__APPLE__)
        ohc_private_stack_peer_identity identity={0};
        assert(ohc_private_stack_identity_self(&identity));
        assert(ohc_fixture_stack_io(observation[1],&identity,sizeof(identity),true));
        assert(ohc_fixture_stack_io(observation[1],&a.binding,sizeof(a.binding),false));
#endif
        ohc_observer_channel channel={0};
        assert(ohc_observer_channel_adopt_on_demand(&channel,observation[1],&a.binding,incarnation));
#ifdef OHC_ON_DEMAND_TARGET_OBSERVER
#ifdef __APPLE__
        target_prepare(&channel,&a);
#endif
        while(target_observe(&channel,ohc_lease_now()+9000,&context)){}
#else
        while(ohc_observer_channel_serve(&channel,ohc_lease_now()+9000,collect,&context)){}
#endif
        _exit(0);
    }
    close(observation[1]);close(updates[0]);
#if defined(OHC_ON_DEMAND_TARGET_OBSERVER) && defined(__APPLE__)
    int bootstrap[2];assert(!socketpair(AF_UNIX,SOCK_STREAM,0,bootstrap));
    assert(ohc_fixture_stack_io(observation[0],&a.role_observer_identity,sizeof(a.role_observer_identity),false));
    ohc_private_stack_peer_identity observed={0};
    assert(ohc_private_stack_peer_identity_read(observation[0],&observed));
    assert(ohc_private_stack_peer_identity_equal(&observed,&a.role_observer_identity));
    assert(observed.token[5]==(uint32_t)observer && ohc_private_stack_identity_self(&a.role_issuer_identity));
    assert(!memcmp(observed.code_hash,a.role_issuer_identity.code_hash,sizeof(observed.code_hash)));
#endif
    ohc_guard_provision_pins pins={.version=OHC_GUARD_PROVISION_VERSION,.size=sizeof(pins),
        .attempt=42,.binding=a.binding};memcpy(pins.guard_incarnation,incarnation,16);
    /* The test-only ABI maps all inherited resources explicitly. No fixture
     * pointer, environment, or saved PID survives as an authority. */
    ohc_native_authority transported=a;
    transported.directory=transported.session.directory_fd=10;transported.session.parent_fd=11;
    transported.observer_fd=6;transported.snapshot_fd=13;transported.path=NULL;
    int sources[]={observation[0],lease[1],pins_pipe[0],config[0],a.directory,a.session.parent_fd,directory,updates[1]
#if defined(OHC_ON_DEMAND_TARGET_OBSERVER) && defined(__APPLE__)
        ,bootstrap[1]
#endif
    };
    const unsigned source_count=sizeof(sources)/sizeof(*sources);
    int copies[9];posix_spawn_file_actions_t actions;posix_spawnattr_t attributes;
#ifdef OHC_ON_DEMAND_FOREGROUND_EXEC_FIXTURE
    const int high=fcntl(publisher[1],F_DUPFD_CLOEXEC,32);assert(high>=0);
#endif
    assert(!posix_spawn_file_actions_init(&actions) && !posix_spawnattr_init(&attributes));
    for(unsigned i=0;i<source_count;i++){copies[i]=fcntl(sources[i],F_DUPFD_CLOEXEC,32);assert(copies[i]>=0);}
    for(unsigned i=0;i<source_count;i++)assert(!posix_spawn_file_actions_adddup2(&actions,copies[i],6+(int)i));
#ifdef OHC_ON_DEMAND_FOREGROUND_EXEC_FIXTURE
    /* fd 12 is already the synthetic journal directory. Use a distinct
     * fixture-only publisher slot, exactly as the combined Guard compile. */
    assert(!posix_spawn_file_actions_adddup2(&actions,high,OHC_GUARD_FOREGROUND_FD));
    assert(!posix_spawn_file_actions_addclose(&actions,high));
#ifdef OHC_ON_DEMAND_FIXED_OWNER_EXEC_FIXTURE
    const int role_sources[]={ctl[1],media[1],lease[0]};
    int role_duplicates[3];
    for(int i=0;i<3;i++) {
        assert(!fstat(role_sources[i],&owner_sources[i]));
        role_duplicates[i]=fcntl(role_sources[i],F_DUPFD_CLOEXEC,32);assert(role_duplicates[i]>=0);
        assert(!posix_spawn_file_actions_adddup2(&actions,role_duplicates[i],OHC_GUARD_OWNER_CONTROL_FD+i));
    }
#endif
#endif
#ifdef __APPLE__
    assert(!posix_spawnattr_setflags(&attributes,POSIX_SPAWN_CLOEXEC_DEFAULT));
#else
    /* Explicit fixture isolation, independent from the production child helper. */
#ifndef OHC_ON_DEMAND_FIXED_OWNER_EXEC_FIXTURE
    for(int fd=3;fd<6;fd++)assert(!posix_spawn_file_actions_addclose(&actions,fd));
#endif
#ifdef OHC_ON_DEMAND_FOREGROUND_EXEC_FIXTURE
    assert(!posix_spawn_file_actions_addclosefrom_np(&actions,OHC_GUARD_FOREGROUND_FD+1));
#else
    assert(!posix_spawn_file_actions_addclosefrom_np(&actions,14));
#endif
#endif
    char *const argv[]={(char *)fixture_executable,NULL};char *const environment[]={NULL};pid_t guard_pid=-1;
    assert(!posix_spawn(&guard_pid,fixture_executable,&actions,&attributes,argv,environment));
    posix_spawn_file_actions_destroy(&actions);posix_spawnattr_destroy(&attributes);
    for(unsigned i=0;i<source_count;i++)close(copies[i]);
#if defined(OHC_ON_DEMAND_TARGET_OBSERVER) && defined(__APPLE__)
    close(bootstrap[1]);
    ohc_private_stack_peer_identity guard_identity={0};
    assert(ohc_fixture_stack_io(bootstrap[0],&guard_identity,sizeof(guard_identity),false));
    assert(ohc_private_stack_peer_identity_read(bootstrap[0],&observed));
    assert(ohc_private_stack_peer_identity_equal(&observed,&guard_identity));
    assert(guard_identity.token[5]==(uint32_t)guard_pid &&
        !memcmp(guard_identity.code_hash,a.role_issuer_identity.code_hash,sizeof(guard_identity.code_hash)));
    char acknowledged='G';assert(ohc_fixture_stack_io(bootstrap[0],&acknowledged,1,true));
    close(bootstrap[0]);
    memcpy(a.binding.launch.guard_token,guard_identity.token,sizeof(guard_identity.token));
    a.facts.sample.binding=a.binding;pins.binding=a.binding;
    transported.binding=a.binding;transported.facts.sample.binding=a.binding;
    assert(ohc_fixture_stack_io(observation[0],&a.binding,sizeof(a.binding),true));
#endif
    assert(write(pins_pipe[1],&pins,sizeof(pins))==(ssize_t)sizeof(pins));close(pins_pipe[1]);
    assert(write(config[1],&transported,sizeof(transported))==(ssize_t)sizeof(transported));
#ifdef OHC_ON_DEMAND_FOREGROUND_EXEC_FIXTURE
    close(high);close(publisher[1]);
    ohc_guard_foreground_receiver proof={.fd=publisher[0],.pin={.guard=pins,
        .deadline_ns=(uint64_t)pins.binding.launch.deadline*UINT64_C(1000000)}};
    assert(ohc_guard_foreground_prepare(proof.fd));
    assert(write(config[1],&proof.pin,sizeof(proof.pin))==(ssize_t)sizeof(proof.pin));
#ifdef OHC_ON_DEMAND_FIXED_OWNER_EXEC_FIXTURE
    if(corrupt_role_pin)owner_sources[1].st_ino^=1; /* deterministic wrong media custody */
    assert(write(config[1],owner_sources,sizeof(owner_sources))==(ssize_t)sizeof(owner_sources));
    assert(write(config[1],&release_denied,sizeof(release_denied))==(ssize_t)sizeof(release_denied));
    for(int i=0;i<3;i++){close(role_sources[i]);close(role_duplicates[i]);}
#endif
#endif
    close(config[1]);
    close(observation[0]);close(lease[1]);close(pins_pipe[0]);close(config[0]);close(updates[1]);
#ifdef OHC_ON_DEMAND_FIXED_OWNER_EXEC_FIXTURE
    if(corrupt_role_pin) {
        int status;
        assert(waitpid(guard_pid,&status,0)==guard_pid && WIFEXITED(status) && WEXITSTATUS(status)==78);
        assert(waitpid(observer,&status,0)==observer && WIFEXITED(status) && WEXITSTATUS(status)==0);
        assert(faccessat(directory,"recovery.journal",F_OK,0)<0 && errno==ENOENT);
        assert(faccessat(directory,"recovery.lock",F_OK,0)<0 && errno==ENOENT);
        close(proof.fd);close(ctl[0]);close(media[0]);
        assert(ohc_private_stack_session_close_empty(&a.session));close(directory);assert(!rmdir(path));
        return;
    }
#endif
    ohc_recovery_record record={0};int64_t end=ohc_lease_now()+5000;
    for(;;) {
        const bool recorded=read_last(directory,&record);
#ifdef OHC_ON_DEMAND_FIXED_OWNER_EXEC_FIXTURE
        if(release_denied && recorded && record.state>=OHC_N_WAIT_EXIT && record.state<=OHC_N_RESTORED)break;
        assert(!release_denied || !recorded || record.state!=OHC_N_ACTIVE);
#endif
        if(recorded && record.state==OHC_N_ACTIVE)break;
        if((recorded && record.state==OHC_N_UNRESOLVED) || ohc_lease_now()>=end) {
            int guard_status=0,observer_status=0;
            const pid_t guard_exit=waitpid(guard_pid,&guard_status,WNOHANG);
            const pid_t observer_exit=waitpid(observer,&observer_status,WNOHANG);
            fprintf(stderr,"GUARD_EXEC_NOT_ACTIVE recorded=%d state=%d sequence=%llu intent=%u child=%d stack=%d "
                "guard_wait=%d guard_status=%d observer_wait=%d observer_status=%d\n",
                recorded,record.state,(unsigned long long)record.sequence,record.intent,record.child,record.stack_child,
                guard_exit<0?-1:guard_exit!=0,guard_status,observer_exit<0?-1:observer_exit!=0,observer_status);
            assert(false);
        }
        struct timespec pause={.tv_nsec=5000000};nanosleep(&pause,NULL);
    }
#ifdef OHC_ON_DEMAND_FOREGROUND_EXEC_FIXTURE
    /* ACTIVE and a live observer are insufficient before ARM. */
#ifdef OHC_ON_DEMAND_FIXED_OWNER_EXEC_FIXTURE
    if(!release_denied)
#endif
    assert(ohc_guard_foreground_poll(&proof)==OHC_GUARD_FOREGROUND_PENDING);
#endif
    if(!eof) {
#ifdef OHC_ON_DEMAND_FIXED_OWNER_EXEC_FIXTURE
        assert(write(ctl[0],&a.binding.launch.deadline,sizeof(a.binding.launch.deadline))==(ssize_t)sizeof(a.binding.launch.deadline));
        struct pollfd read_owner={.fd=ctl[0],.events=POLLIN};char ack=0;
        const int ready=poll(&read_owner,1,2000);
        const ssize_t got=ready==1?read(ctl[0],&ack,1):-1;
        if(ready!=1 || got!=1 || ack!='A') {
            const bool latest=read_last(directory,&record);
            fprintf(stderr,"FIXED_OWNER_ARM_MISSING ready=%d events=%d read=%ld journal=%d state=%d child=%d intent=%u\n",
                ready,read_owner.revents,(long)got,latest,record.state,record.child,record.intent);
            assert(false);
        }
#else
        ohc_lease_frame frame={.op=OHC_L_ARM,.generation=42,.sequence=1,.deadline=a.binding.launch.deadline};
        assert(ohc_lease_write(lease[0],&frame,1000) && ohc_lease_read(lease[0],&frame,1000) && frame.op==OHC_L_OK);
#endif
#ifdef OHC_ON_DEMAND_FOREGROUND_EXEC_FIXTURE
        struct pollfd read_proof={.fd=proof.fd,.events=POLLIN};
        assert(poll(&read_proof,1,1000)==1 && (read_proof.revents&POLLIN));
        assert(ohc_guard_foreground_poll(&proof)==OHC_GUARD_FOREGROUND_ACCEPTED &&
            ohc_guard_foreground_live(&proof));
        assert(ohc_guard_foreground_poll(&proof)==OHC_GUARD_FOREGROUND_DENIED);
#else
        frame.op=OHC_L_DELEGATE;frame.sequence=2;
        assert(ohc_lease_write(lease[0],&frame,1000) && ohc_lease_read(lease[0],&frame,1000) && frame.op==OHC_L_OK);
#endif
    }
#ifdef OHC_ON_DEMAND_FOREGROUND_EXEC_FIXTURE
#ifdef OHC_ON_DEMAND_FIXED_OWNER_EXEC_FIXTURE
    if(mode==EXEC_EXPLICIT_STOP) {
        /* Keep the publisher open. Only the original Owner's RESTORE frame
         * can start this stop; its response must not claim recovery. */
        assert(write(ctl[0],"S",1)==1);
        struct pollfd receipt={.fd=ctl[0],.events=POLLIN};char reply=0;
        assert(poll(&receipt,1,2000)==1 && read(ctl[0],&reply,1)==1 && reply=='D');
    } else if(!release_denied)
#endif
    /* Keep lease open: it is publisher EOF, not lease EOF, that must stop. */
    close(proof.fd);
#else
    close(lease[0]);
#endif
    int status;
    assert(waitpid(guard_pid,&status,0)==guard_pid && WIFEXITED(status) && WEXITSTATUS(status)==0);
#ifdef OHC_ON_DEMAND_FIXED_OWNER_EXEC_FIXTURE
    if(release_denied) {
        char unexpected;
        assert(read(proof.fd,&unexpected,1)==0); /* no foreground offer bytes */
    }
    if(mode==EXEC_EXPLICIT_STOP || release_denied)close(proof.fd);
    struct pollfd reaped={.fd=ctl[0],.events=POLLIN};char byte;
    assert(poll(&reaped,1,1000)==1 && read(ctl[0],&byte,1)==0);
    close(ctl[0]);close(media[0]);
#elif defined(OHC_ON_DEMAND_FOREGROUND_EXEC_FIXTURE)
    close(lease[0]);
#endif
    assert(waitpid(observer,&status,0)==observer && WIFEXITED(status) && WEXITSTATUS(status)==0);
    ohc_recovery_journal journal;
    assert(ohc_recovery_journal_open(&journal,directory,&a.binding,incarnation)==OHC_R_FINALIZED);
    assert(journal.last.child==OHC_R_EXITED && journal.last.stack_child==OHC_R_EXITED &&
        journal.last.stack_endpoint_inode && journal.last.revoked);
    ohc_recovery_journal_close(&journal);
    assert(!unlinkat(directory,"recovery.lock",0) && !unlinkat(directory,"recovery.journal",0));
    assert(ohc_private_stack_session_close_empty(&a.session));close(directory);assert(!rmdir(path));
}
int main(int argc,char **argv) {
#if defined(OHC_ON_DEMAND_TARGET_OBSERVER) && defined(__APPLE__)
    if(argc==3 && !strcmp(argv[1],"--inert-owner"))return inert_owner(argv[2]);
#endif
    if(argc==5)return inert_daemon(argv[2]);
    char executable[PATH_MAX];assert(realpath(argv[0],executable));fixture_executable=executable;
    struct stat config;
    if(!fstat(9,&config) && S_ISFIFO(config.st_mode)) {
#if defined(OHC_ON_DEMAND_TARGET_OBSERVER) && defined(__APPLE__)
        ohc_private_stack_peer_identity self={0};
        assert(ohc_private_stack_identity_self(&self) && ohc_fixture_stack_io(14,&self,sizeof(self),true));
        char acknowledged=0;
        assert(ohc_fixture_stack_io(14,&acknowledged,1,false) && acknowledged=='G');close(14);
#endif
        /* Unlike the actual launcher, this fixture fills the pins pipe after
         * spawn (after exchanging the real Guard audit token on Darwin).
         * Let the test issuer finish before entering the nonblocking parser. */
        /* Config is written only after the parent has sealed and closed pins. */
        struct pollfd ready={.fd=9,.events=POLLIN};
        assert(poll(&ready,1,2000)==1 && (ready.revents&POLLIN));
        return ohc_on_demand_guard_entry(argc,argv);
    }
    assert(argc==1);run_exec(EXEC_ACTIVE_EOF);run_exec(EXEC_UNARMED_EOF);
#ifdef OHC_ON_DEMAND_TARGET_OBSERVER
#ifdef __APPLE__
    puts("SCAN_PRIVATE_STACK_OWNER_RELEASE_EXEC_OK=2;DAEMON_RECEIPT_BEFORE_OWNER_REQUEST;REAL_PARSER;NO_RADIO");
    puts("SCAN_PRIVATE_STACK_GUARD_ROLE_EXEC_OK=2;ORIGINAL_BINDING;KERNEL_IDENTITIES;REAL_PARSER;SYNTHETIC_ISSUER;NO_RADIO");
#endif
    puts("SCAN_ON_DEMAND_TARGET_GUARD_EXEC_OK=2;REAL_STATE_IO_TARGET_CLASSIFIER;SYNTHETIC_SYSTEM_INVENTORY;NO_RADIO");
#endif
#ifdef OHC_ON_DEMAND_FIXED_OWNER_EXEC_FIXTURE
    run_exec(EXEC_DENY_ROLE);run_exec(EXEC_EXPLICIT_STOP);run_exec(EXEC_DENY_RELEASE);
    puts("SCAN_ON_DEMAND_FIXED_OWNER_EXEC_OK=5;UNRELEASED_DIRECT_REAP_NO_OFFER_RESTORED;WRONG_MEDIA_DENIED_PREARM;ORIGINAL_ARM;PUBLISHER_EOF;ORIGINAL_EXPLICIT_STOP;SYNTHETIC_OBSERVATIONS;NO_RADIO");
#elif defined(OHC_ON_DEMAND_FOREGROUND_EXEC_FIXTURE)
    puts("SCAN_ON_DEMAND_FOREGROUND_EXEC_OK=2;LEASE_BEFORE_OFFER;ONE_SHOT;PUBLISHER_EOF_RESTORES;SYNTHETIC_SERVICES;NO_RADIO");
#else
    puts("SCAN_ON_DEMAND_GUARD_EXEC_OK=2;DELEGATE_EOF;PRIVATE_DAEMON_REAP_JOURNAL_RESTORED;SYNTHETIC_SERVICES;NO_RADIO");
#endif
    return 0;
}

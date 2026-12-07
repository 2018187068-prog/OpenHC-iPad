#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "receiver-recovery-test-support.h"
#include "../theos/scan-owner/ScanPrivateDescriptors.h"
#include "../theos/scan-owner/ScanConfigRecordFD.h"
#include "../theos/scan-owner/ScanConfigRoleTransferInert.h"
#include "../theos/scan-owner/ScanConfigSnapshotInert.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
static unsigned checked;
#define CHECK(v) do {if(!(v)) {fprintf(stderr,"line=%d errno=%d\n",__LINE__,errno);abort();}checked++;} while(0)
static int directory(char path[64]) {
    strcpy(path,"/tmp/ohc-recovery-inert-XXXXXX");CHECK(mkdtemp(path)!=NULL);
    CHECK(!chmod(path,0700));int fd=open(path,O_RDONLY|O_DIRECTORY|O_CLOEXEC);CHECK(fd>=0);return fd;
}
static int first_free_private_fd(void) {
    for(int fd=8;fd<1024;fd++)if(fcntl(fd,F_GETFD)<0 && errno==EBADF)return fd;
    return -1;
}
static void remove_directory(int d,const char *path) {
    (void)unlinkat(d,"recovery.journal",0);(void)unlinkat(d,"recovery.lock",0);
    (void)unlinkat(d,"hardlink",0);(void)unlinkat(d,"target",0);close(d);CHECK(!rmdir(path));
}
static void append(ohc_recovery_journal *j,ohc_recovery_record r) {
    r.sequence=j->last.sequence+1;CHECK(ohc_recovery_journal_write(j,&r));
}
static void durable_restart(void) {
    char path[64];int d=directory(path);ohc_recovery_record r=test_record();
    ohc_recovery_journal j,other;
    CHECK(ohc_recovery_journal_open(&j,d,&r.binding,r.guard_incarnation)==OHC_R_FRESH);
    struct stat s;CHECK(!fstatat(d,"recovery.journal",&s,0) && s.st_size==OHC_RECOVERY_RECORD_SIZE);
    CHECK(ohc_recovery_journal_open(&other,d,&r.binding,r.guard_incarnation)==OHC_R_STORAGE_ERROR);
    r=j.last;r.state=OHC_N_RELEASE_APPLE;append(&j,r);r=j.last;r.state=OHC_N_RELEASE_STACK;append(&j,r);
    r=j.last;r.state=OHC_N_START;r.child=OHC_R_SPAWN_INTENT;r.intent=OHC_N_START_ORIGINAL+1;append(&j,r);
    ohc_recovery_journal_close(&j);
    ohc_native_binding requested=r.binding;requested.launch.generation++;requested.video.generation++;
    uint8_t fresh[16]={99};
    CHECK(ohc_recovery_journal_open(&j,d,&requested,fresh)==OHC_R_OUTSTANDING);
    CHECK(j.last.intent==OHC_N_START_ORIGINAL+1 && j.last.child==OHC_R_SPAWN_INTENT && !j.writable);
    CHECK(ohc_native_bindings_equal(&j.last.binding,&r.binding));
    CHECK(!memcmp(j.last.guard_incarnation,r.guard_incarnation,16));
    r=j.last;r.sequence++;r.child=OHC_R_EXITED;CHECK(!ohc_recovery_journal_write(&j,&r));
    ohc_recovery_journal_close(&j);remove_directory(d,path);
}
static void crash_window(void) {
    char path[64];int d=directory(path);ohc_recovery_record r=test_record();
    pid_t child=fork();CHECK(child>=0);
    if(!child) {
        ohc_recovery_journal j;
        if(ohc_recovery_journal_open(&j,d,&r.binding,r.guard_incarnation)!=OHC_R_FRESH)_exit(2);
        r=j.last;r.sequence++;r.intent=OHC_N_ARM+1;
        if(!ohc_recovery_journal_write(&j,&r))_exit(3);
        _exit(0); /* Kernel closes fds; no disposal/close callback can fake finalization. */
    }
    int status;CHECK(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    ohc_recovery_journal j;CHECK(ohc_recovery_journal_open(&j,d,&r.binding,r.guard_incarnation)==OHC_R_OUTSTANDING);
    CHECK(j.last.intent==OHC_N_ARM+1 && j.last.child==OHC_R_NOT_STARTED && !j.writable);
    ohc_recovery_journal_close(&j);remove_directory(d,path);
}
static void finalized_status(void) {
    char path[64];int d=directory(path);ohc_recovery_record r=test_record();ohc_recovery_journal j;
    CHECK(ohc_recovery_journal_open(&j,d,&r.binding,r.guard_incarnation)==OHC_R_FRESH);
    for(unsigned state=OHC_N_RELEASE_APPLE;state<=OHC_N_RESTORED;state++) {
        if(state==OHC_N_ACTIVE) {
            r=j.last;r.child=OHC_R_SPAWN_INTENT;r.intent=OHC_N_START_ORIGINAL+1;append(&j,r);
            r=j.last;r.child=OHC_R_RUNNING;r.intent=0;append(&j,r);
        }
        r=j.last;r.state=(ohc_native_state)state;
        if(state==OHC_N_WAIT_EXIT) {r.revoked=true;r.child=OHC_R_EXITED;}
        append(&j,r);
    }
    ohc_recovery_journal_close(&j);
    CHECK(ohc_recovery_journal_open(&j,d,&r.binding,r.guard_incarnation)==OHC_R_FINALIZED);
    CHECK(!j.writable && j.last.state==OHC_N_RESTORED);
    r=j.last;r.sequence++;CHECK(!ohc_recovery_journal_write(&j,&r));
    ohc_recovery_journal_close(&j);remove_directory(d,path);
}
static void unsafe_storage(void) {
    for(unsigned mode=0;mode<10;mode++) {
        char path[64];int d=directory(path);ohc_recovery_record r=test_record();ohc_recovery_journal j;
        if(mode<5) {
            CHECK(ohc_recovery_journal_open(&j,d,&r.binding,r.guard_incarnation)==OHC_R_FRESH);
            ohc_recovery_journal_close(&j);
            int fd=openat(d,"recovery.journal",O_RDWR|O_CLOEXEC);CHECK(fd>=0);
            if(mode==0)CHECK(!ftruncate(fd,0));
            if(mode==1)CHECK(!ftruncate(fd,OHC_RECOVERY_RECORD_SIZE-1));
            if(mode==2) {uint8_t bad=0;CHECK(pwrite(fd,&bad,1,0)==1);}
            if(mode==3)CHECK(!fchmod(fd,0640));
            if(mode==4)CHECK(!linkat(d,"recovery.journal",d,"hardlink",0));
            close(fd);
        } else if(mode==5)CHECK(!fchmod(d,0770));
        else if(mode==6)CHECK(!symlinkat("target",d,"recovery.journal"));
        else if(mode==7)CHECK(!symlinkat("target",d,"recovery.lock"));
        else if(mode==8) {
            char fifo[96];CHECK(snprintf(fifo,sizeof(fifo),"%s/recovery.lock",path)>0);
            CHECK(!mkfifo(fifo,0600));
        }
        else {
            int fd=openat(d,"recovery.lock",O_RDWR|O_CREAT|O_CLOEXEC,0666);CHECK(fd>=0);
            CHECK(!fchmod(fd,0666));close(fd);
        }
        CHECK(ohc_recovery_journal_open(&j,d,&r.binding,r.guard_incarnation)==OHC_R_STORAGE_ERROR);
        struct stat s;if(mode==6 || mode==7)CHECK(fstatat(d,"target",&s,0)<0 && errno==ENOENT);
        remove_directory(d,path);
    }
}
static void private_pairs(void) {
    struct ohc_native_authority issuer={.binding=test_binding()},wrong={.binding=test_binding()};
    CHECK(ohc_private_descriptors_create(NULL,100)==NULL);
    CHECK(ohc_private_descriptors_create(&issuer,issuer.binding.launch.deadline)==NULL);
    ohc_private_descriptors *p=ohc_private_descriptors_create(&issuer,100);CHECK(p!=NULL);
    CHECK(ohc_private_descriptors_take(p,&wrong,OHC_P_OWNER_CONTROL,100)==-1);
    int fd[OHC_P_ROLE_COUNT];
    for(unsigned i=0;i<OHC_P_ROLE_COUNT;i++) {
        fd[i]=ohc_private_descriptors_take(p,&issuer,(ohc_private_role)i,101);
        CHECK(fd[i]>=8 && ohc_private_connected_stream(fd[i]));
        CHECK((fcntl(fd[i],F_GETFD)&FD_CLOEXEC)!=0 && (fcntl(fd[i],F_GETFL)&O_NONBLOCK)!=0);
        CHECK(ohc_private_descriptors_take(p,&issuer,(ohc_private_role)i,101)==-1);
    }
    for(unsigned i=0;i<OHC_P_ROLE_COUNT;i+=2) {
        char value=(char)('a'+i),got=0;CHECK(send(fd[i],&value,1,0)==1);
        struct pollfd ready={fd[i+1],POLLIN,0};CHECK(poll(&ready,1,1000)==1);
        CHECK(recv(fd[i+1],&got,1,0)==1 && got==value);
        for(unsigned j=0;j<OHC_P_ROLE_COUNT;j++)if(j!=i+1) {
            CHECK(recv(fd[j],&got,1,0)<0 && (errno==EAGAIN || errno==EWOULDBLOCK));
        }
    }
    ohc_private_descriptors_revoke(p);ohc_private_descriptors_revoke(p);
    for(unsigned i=0;i<OHC_P_ROLE_COUNT;i++) {
        char got;struct pollfd ready={fd[i],POLLIN,0};CHECK(poll(&ready,1,1000)==1);
        CHECK(recv(fd[i],&got,1,0)==0);
    }
    ohc_private_descriptors_destroy(p);for(unsigned i=0;i<OHC_P_ROLE_COUNT;i++)close(fd[i]);
    /* Teardown closes every unissued role and the retained anchor shuts down
     * the opposite peer of a role already transferred to a child. */
    issuer.binding=test_binding();p=ohc_private_descriptors_create(&issuer,100);CHECK(p!=NULL);
    int transferred=ohc_private_descriptors_take(p,&issuer,OHC_P_OWNER_CONTROL,101);
    CHECK(transferred>=8 && ohc_private_connected_stream(transferred));
    ohc_private_descriptors_destroy(p);
    struct pollfd closedPeer={transferred,POLLIN,0};CHECK(poll(&closedPeer,1,1000)==1);
    char eof;CHECK(recv(transferred,&eof,1,0)==0);close(transferred);
    /* Mutation, clock rollback and original expiry revoke the entire transaction. */
    for(unsigned mode=0;mode<3;mode++) {
        issuer.binding=test_binding();p=ohc_private_descriptors_create(&issuer,100);CHECK(p!=NULL);
        if(mode==0)issuer.binding.video.profile[0]++;
        CHECK(ohc_private_descriptors_take(p,&issuer,OHC_P_OWNER_MEDIA,mode==1?99:(mode==2?10000:101))==-1);
        CHECK(ohc_private_descriptors_take(p,&issuer,OHC_P_OWNER_CONTROL,101)==-1);
        ohc_private_descriptors_destroy(p);
    }
}
static void private_owner_pair(void) {
    struct ohc_native_authority issuer={.binding=test_binding()},wrong={.binding=test_binding()};
    ohc_private_descriptors *p=ohc_private_descriptors_create(&issuer,100);CHECK(p!=NULL);
    int alias=9,control=-2,media=-2;
    CHECK(!ohc_private_descriptors_take_owner_pair(p,&issuer,101,&alias,&alias));
    CHECK(alias==-1);
    CHECK(!ohc_private_descriptors_take_owner_pair(p,&issuer,101,NULL,&media));CHECK(media==-1);
    control=media=-2;
    CHECK(!ohc_private_descriptors_take_owner_pair(p,&wrong,101,&control,&media));
    CHECK(control==-1 && media==-1);
    CHECK(ohc_private_descriptors_take_owner_pair(p,&issuer,101,&control,&media));
    CHECK(control>=8 && media>=8 && control!=media);
    CHECK(ohc_private_connected_stream(control) && ohc_private_connected_stream(media));
    CHECK((fcntl(control,F_GETFD)&FD_CLOEXEC)!=0 && (fcntl(media,F_GETFD)&FD_CLOEXEC)!=0);
    int againControl=12,againMedia=13;
    CHECK(!ohc_private_descriptors_take_owner_pair(p,&issuer,102,&againControl,&againMedia));
    CHECK(againControl==-1 && againMedia==-1);
    int foregroundControl=ohc_private_descriptors_take(p,&issuer,OHC_P_FOREGROUND_CONTROL,102);
    int foregroundMedia=ohc_private_descriptors_take(p,&issuer,OHC_P_FOREGROUND_MEDIA,102);
    CHECK(foregroundControl>=8 && foregroundMedia>=8);
    close(control);close(media);close(foregroundControl);close(foregroundMedia);
    ohc_private_descriptors_destroy(p);

    /* A consumed second role forces a partial take; the production helper
     * must close the first role before returning with unpublished outputs. */
    issuer.binding=test_binding();int expectedControl=first_free_private_fd();CHECK(expectedControl>=8);
    p=ohc_private_descriptors_create(&issuer,100);CHECK(p!=NULL);
    int foreground=ohc_private_descriptors_take(p,&issuer,OHC_P_FOREGROUND_CONTROL,101);
    int consumedMedia=ohc_private_descriptors_take(p,&issuer,OHC_P_OWNER_MEDIA,101);
    CHECK(foreground>=8 && consumedMedia>=8);
    control=media=-2;
    CHECK(!ohc_private_descriptors_take_owner_pair(p,&issuer,102,&control,&media));
    CHECK(control==-1 && media==-1);
    CHECK(fcntl(expectedControl,F_GETFD)<0 && errno==EBADF);
    close(foreground);close(consumedMedia);ohc_private_descriptors_destroy(p);

    /* A stale immutable binding, expired original deadline, and revoked
     * provisioner each reject without publishing either descriptor. */
    for(unsigned mode=0;mode<3;mode++) {
        issuer.binding=test_binding();p=ohc_private_descriptors_create(&issuer,100);CHECK(p!=NULL);
        if(mode==0)issuer.binding.video.profile[0]++;
        else if(mode==2)ohc_private_descriptors_revoke(p);
        control=media=-2;
        int64_t sample=mode==1?issuer.binding.launch.deadline:101;
        CHECK(!ohc_private_descriptors_take_owner_pair(p,&issuer,sample,&control,&media));
        CHECK(control==-1 && media==-1);
        ohc_private_descriptors_destroy(p);
    }
}
/* Test-only local bootstrap: no privilege, authentication, or service effect.
 * The harness constructs both connected channels; no listener or external input.
 * Request and lifecycle synchronization are separate so the request process can
 * exit and be reaped while the custodian and both role recipients remain live. */
static void wait_success(pid_t child) {
    int status;CHECK(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
}
static void put_byte(int fd,char c) { CHECK(send(fd,&c,1,0)==1); }
static void get_byte(int fd,int expected) {
    char c=0;struct pollfd ready={fd,POLLIN,0};
    CHECK(poll(&ready,1,2000)==1);
    CHECK(recv(fd,&c,1,0)==(expected<0?0:1));
    if(expected>=0)CHECK(c==expected);
}
static void private_sync(int pair[2]) {
    CHECK(!socketpair(AF_UNIX,SOCK_STREAM,0,pair));
    for(unsigned i=0;i<2;i++) {
        int moved=fcntl(pair[i],F_DUPFD_CLOEXEC,8);CHECK(moved>=8);
        close(pair[i]);pair[i]=moved;
    }
}
static int custody_recipient(bool owner) {
    /* Linux and macOS exercise real file actions and exec. Every provisioner
     * anchor stays CLOEXEC; fd6 is only a test sequencing channel. */
    CHECK(ohc_private_connected_stream(3) && ohc_private_connected_stream(4));
    if(owner) {
        CHECK(ohc_private_connected_stream(5));
        put_byte(3,'C');put_byte(4,'M');put_byte(5,'L');
    } else {
        CHECK(fcntl(5,F_GETFD)<0 && errno==EBADF);
        get_byte(3,'C');get_byte(4,'M');
    }
    put_byte(6,'R');get_byte(6,'P');
    if(owner) {
        put_byte(3,'c');put_byte(4,'m');put_byte(5,'l');
    } else {
        get_byte(3,'c');get_byte(4,'m');
    }
    put_byte(6,'P');
    get_byte(3,-1);get_byte(4,-1);if(owner)get_byte(5,-1);
    put_byte(6,'E');get_byte(6,'Q'); /* Neither exit can produce the other's EOF. */
    return 0;
}
static pid_t spawn_recipient(const char *self,bool owner,int control,int media,int lease,int *sync) {
    int pair[2];private_sync(pair);posix_spawn_file_actions_t actions;
    CHECK(!posix_spawn_file_actions_init(&actions));
    CHECK(!posix_spawn_file_actions_adddup2(&actions,control,3));
    CHECK(!posix_spawn_file_actions_adddup2(&actions,media,4));
    if(owner)CHECK(!posix_spawn_file_actions_adddup2(&actions,lease,5));
    else if(fcntl(5,F_GETFD)>=0)CHECK(!posix_spawn_file_actions_addclose(&actions,5));
    CHECK(!posix_spawn_file_actions_adddup2(&actions,pair[1],6));
    char *const args[]={(char *)self,owner?"custody-owner":"custody-foreground",NULL};
    char *const env[]={NULL};pid_t child=-1;
    int result=posix_spawn(&child,self,&actions,NULL,args,env);
    posix_spawn_file_actions_destroy(&actions);
    close(pair[1]);close(control);close(media);if(owner)close(lease);
    CHECK(!result && child>0);*sync=pair[0];return child;
}
static void after_launcher_exit(int request,int sync) {
    put_byte(request,'G');get_byte(request,-1);close(request);
    get_byte(sync,'X'); /* Confirms the request child exited and was reaped. */
}
static void checked_config_recipient(const char *executable,ohc_private_descriptors *p,
                                    ohc_native_authority *issuer,bool refuse) {
    int control=ohc_private_descriptors_take(p,issuer,OHC_P_OWNER_CONTROL,103);
    int peer=ohc_private_descriptors_take(p,issuer,OHC_P_FOREGROUND_CONTROL,103);
    CHECK(control>=8 && peer>=8);
    int channel[2],completion[2],record[2];
    CHECK(socketpair(AF_UNIX,SOCK_DGRAM,0,channel)==0);
    for(unsigned i=0;i<2;i++) {
        int moved=fcntl(channel[i],F_DUPFD_CLOEXEC,8);CHECK(moved>=8);
        close(channel[i]);channel[i]=moved;
    }
    private_sync(completion);private_sync(record);
    int source_flags=fcntl(record[0],F_GETFD);
    int writer_flags=fcntl(record[1],F_GETFD);
    CHECK(source_flags>=0 && (source_flags&FD_CLOEXEC));
    CHECK(writer_flags>=0 && (writer_flags&FD_CLOEXEC));
    uint8_t v1[]={1,1,'x',5,1,2,3,4,5,5,6,7,8,9,10,5,11,12,13,14,15};
    CHECK(send(record[1],v1,sizeof(v1),MSG_DONTWAIT)==(ssize_t)sizeof(v1));
    fe35_bridge_input_wipe(v1,sizeof(v1));
    CHECK(shutdown(record[1],SHUT_WR)==0);
    posix_spawn_file_actions_t actions;
    CHECK(posix_spawn_file_actions_init(&actions)==0);
    CHECK(posix_spawn_file_actions_adddup2(&actions,control,3)==0);
    CHECK(posix_spawn_file_actions_adddup2(&actions,channel[1],4)==0);
    CHECK(posix_spawn_file_actions_adddup2(&actions,completion[1],5)==0);
    char keeper[32];CHECK(snprintf(keeper,sizeof(keeper),"%ld",(long)getpid())>0);
    char *const args[]={(char *)executable,refuse?"refuse":"accept",keeper,NULL};
    char *const env[]={NULL};pid_t child=-1;
    int result=posix_spawn(&child,executable,&actions,NULL,args,env);
    posix_spawn_file_actions_destroy(&actions);
    close(control);close(channel[1]);close(completion[1]);
    CHECK(result==0 && child>0);
    unsigned char frame[OHC_CONFIG_ROLE_FRAME_SIZE];
    ohc_config_role_frame(frame,issuer->binding.launch.generation,(uint64_t)issuer->binding.launch.deadline);
    CHECK(ohc_config_role_send(channel[0],frame,sizeof(frame),&record[0],1));
    close(channel[0]);
    if(!refuse)put_byte(peer,'P');
    put_byte(completion[0],'G');
    get_byte(completion[0],refuse?'D':'R');
    if(!refuse) {
        int status;CHECK(waitpid(child,&status,WNOHANG)==0);
        /* Both endpoints are still owned when the anchor shuts them down. */
        ohc_private_descriptors_revoke(p);
        CHECK(ohc_private_descriptors_take(p,issuer,OHC_P_OWNER_MEDIA,104)==-1);
        get_byte(completion[0],'E');
        CHECK(waitpid(child,&status,WNOHANG)==0);
        put_byte(completion[0],'Q');
    }
    get_byte(completion[0],-1);wait_success(child);
    /* SCM borrows the source. Keep both originals through owned recipient reap. */
    CHECK(fcntl(record[0],F_GETFD)==source_flags);
    CHECK(fcntl(record[1],F_GETFD)==writer_flags);
    CHECK(close(record[0])==0);
    CHECK(close(record[1])==0);
    if(refuse) {
        /* Refusal exits first, without implicit revocation by the custodian. */
        int unused=ohc_private_descriptors_take(p,issuer,OHC_P_OWNER_MEDIA,104);
        CHECK(unused>=8);close(unused);
    }
    close(peer);close(completion[0]);
}
static void custody(const char *self,int request,int sync,bool partial,
                    const char *checked_recipient,bool refuse) {
    struct ohc_native_authority issuer={.binding=test_binding()};
    ohc_private_descriptors *p=NULL;bool used=false;
    /* Fixed synthetic transaction: a malformed request does not consume it,
     * and even an exact replay cannot allocate or take roles again. */
    for(unsigned i=0;i<3;i++) {
        char c;CHECK(recv(request,&c,1,0)==1);
        if(c=='T' && !used) {
            used=true;p=ohc_private_descriptors_create(&issuer,100);CHECK(p);
            put_byte(request,'A');
        } else put_byte(request,'D');
    }
    if(checked_recipient) {
        after_launcher_exit(request,sync);
        checked_config_recipient(checked_recipient,p,&issuer,refuse);
        ohc_private_descriptors_destroy(p);put_byte(sync,'K');return;
    }
    int fc=ohc_private_descriptors_take(p,&issuer,OHC_P_FOREGROUND_CONTROL,101);
    int fm=ohc_private_descriptors_take(p,&issuer,OHC_P_FOREGROUND_MEDIA,101);
    CHECK(fc>=8 && fm>=8);
    int c=-1,m=-1;
    if(partial) {
        int consumed=ohc_private_descriptors_take(p,&issuer,OHC_P_OWNER_MEDIA,101);
        CHECK(consumed>=8);
        CHECK(!ohc_private_descriptors_take_owner_pair(p,&issuer,102,&c,&m));
        CHECK(c==-1 && m==-1);
        after_launcher_exit(request,sync);
        ohc_private_descriptors_destroy(p);
        get_byte(fc,-1);get_byte(fm,-1);get_byte(consumed,-1);
        close(fc);close(fm);close(consumed);
        int status;CHECK(waitpid(-1,&status,WNOHANG)==-1 && errno==ECHILD);
        put_byte(sync,'F');return;
    }
    CHECK(ohc_private_descriptors_take_owner_pair(p,&issuer,102,&c,&m));
    int lease=ohc_private_descriptors_take(p,&issuer,OHC_P_OWNER_LEASE,102);
    int guard=ohc_private_descriptors_take(p,&issuer,OHC_P_GUARD_LEASE,102);
    CHECK(lease>=8 && guard>=8);
    int fgSync,ownerSync;
    pid_t fg=spawn_recipient(self,false,fc,fm,-1,&fgSync);
    pid_t owner=spawn_recipient(self,true,c,m,lease,&ownerSync);
    get_byte(guard,'L');get_byte(fgSync,'R');get_byte(ownerSync,'R');
    CHECK(ohc_private_descriptors_take(p,&issuer,OHC_P_OWNER_LEASE,103)==-1);
    after_launcher_exit(request,sync);
    put_byte(fgSync,'P');put_byte(ownerSync,'P');
    get_byte(guard,'l');get_byte(fgSync,'P');get_byte(ownerSync,'P');
    ohc_private_descriptors_revoke(p);
    CHECK(ohc_private_descriptors_take(p,&issuer,OHC_P_GUARD_LEASE,103)==-1);
    get_byte(guard,-1);get_byte(fgSync,'E');get_byte(ownerSync,'E');
    put_byte(fgSync,'Q');put_byte(ownerSync,'Q');wait_success(owner);wait_success(fg);
    close(guard);close(fgSync);close(ownerSync);ohc_private_descriptors_destroy(p);put_byte(sync,'V');
}
static void independent_custodian(const char *self,bool partial,const char *checked_recipient,bool refuse) {
    int request[2],sync[2];private_sync(request);private_sync(sync);
    pid_t keeper=fork();CHECK(keeper>=0);
    if(!keeper) {
        alarm(6);close(request[0]);close(sync[0]);custody(self,request[1],sync[1],partial,checked_recipient,refuse);
        close(sync[1]);_exit(0);
    }
    close(request[1]);close(sync[1]);
    pid_t launcher=fork();CHECK(launcher>=0);
    if(!launcher) {
        alarm(4);close(sync[0]);put_byte(request[0],'?');get_byte(request[0],'D');
        put_byte(request[0],'T');get_byte(request[0],'A');
        put_byte(request[0],'T');get_byte(request[0],'D');get_byte(request[0],'G');
        close(request[0]);_exit(0);
    }
    close(request[0]);wait_success(launcher);put_byte(sync[0],'X');
    get_byte(sync[0],checked_recipient?'K':partial?'F':'V');close(sync[0]);wait_success(keeper);
}
static int64_t config_clock(void *context) {
    int64_t *now = context;
    return (*now)++;
}

static int64_t config_clock_regress_at_eof(void *context) {
    int64_t step = config_clock(context);
    return step == 3 ? 1 : step;
}

static void config_record_fd(void) {
    enum { valid, open_writer, expired_after_eof, oversize, empty_eof,
           expired_before_recv, clock_before_recv, clock_at_eof, closed_slot };
    const ohc_config_read_stage stages[] = {
        OHC_CONFIG_READ_COMPLETE_EOF, OHC_CONFIG_READ_RECV_ERROR,
        OHC_CONFIG_READ_DEADLINE_AT_EOF, OHC_CONFIG_READ_OVERSIZE,
        OHC_CONFIG_READ_EMPTY_EOF, OHC_CONFIG_READ_DEADLINE_BEFORE_RECV,
        OHC_CONFIG_READ_CLOCK_BEFORE_RECV, OHC_CONFIG_READ_CLOCK_AT_EOF,
        OHC_CONFIG_READ_RECV_ERROR
    };
    const uint8_t v1[] = {1, 1, 'x', 1, 2, 1, 3, 1, 4};
    for (unsigned scenario = valid; scenario <= closed_slot; scenario++) {
        int pair[2];
        CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
        uint8_t bytes[FE35_BRIDGE_INPUT_MAX + 1] = {0};
        memcpy(bytes, v1, sizeof(v1));
        const size_t size = scenario == oversize ? sizeof(bytes) :
                            scenario == empty_eof || scenario == closed_slot ? 0 : sizeof(v1);
        if (size) CHECK(send(pair[1], bytes, size, MSG_DONTWAIT) == (ssize_t)size);
        if (scenario != open_writer) CHECK(shutdown(pair[1], SHUT_WR) == 0);
        /* Inject EBADF on an isolated vacant slot with no intervening opens. */
        if (scenario == closed_slot) CHECK(close(pair[0]) == 0);
        ohc_config_record record;
        memset(&record, 0xa5, sizeof(record));
        int64_t now = scenario == clock_before_recv ? -1 : 1;
        const int64_t deadline = scenario == expired_after_eof ? 3 : scenario == expired_before_recv ? 1 : 10;
        ohc_config_read_evidence evidence;
        CHECK(ohc_config_record_read_owned_evidence(pair[0], deadline,
            scenario == clock_at_eof ? config_clock_regress_at_eof : config_clock,
            &now, &record, &evidence) == (scenario == valid));
        CHECK(evidence.stage == stages[scenario]);
        const size_t stored = scenario == oversize ? FE35_BRIDGE_INPUT_MAX :
            scenario == expired_before_recv || scenario == clock_before_recv ? 0 : size;
        CHECK(evidence.bytes_stored == stored);
        if (scenario == open_writer) CHECK(evidence.recv_errno == EAGAIN || evidence.recv_errno == EWOULDBLOCK);
        else CHECK(evidence.recv_errno == (scenario == closed_slot ? EBADF : 0));
        CHECK(evidence.close_errno == (scenario == closed_slot ? EBADF : 0));
        CHECK(fcntl(pair[0], F_GETFD) == -1 && errno == EBADF);
        if (scenario == valid) {
            fe35_bridge_input input;
            CHECK(record.size == size && !memcmp(record.bytes, v1, size));
            CHECK(fe35_bridge_input_decode(record.bytes, record.size, &input));
            fe35_bridge_input_wipe(&input, sizeof(input));
            fe35_bridge_input_wipe(&record, sizeof(record));
        }
        const uint8_t *cleared = (const uint8_t *)&record;
        bool wiped = true;
        for (size_t i = 0; i < sizeof(record); i++) wiped &= cleared[i] == 0;
        CHECK(wiped);
        CHECK(close(pair[1]) == 0);
        if (scenario == oversize) puts("RECOVERY_CONFIG_RECORD_FD_CASES_OK=4");
    }
    puts("RECOVERY_CONFIG_RECORD_READ_EVIDENCE_CASES_OK=9");
}

static void config_role_transfer(void) {
    enum { accepted, no_rights, two_rights, max_rights, short_frame, duplicate_frame,
           malformed_frame, wrong_role, wrong_peer, wrong_binding, stale, wrong_deadline, expired, no_packet };
    const uint8_t v1[] = {1, 1, 'x', 1, 2, 1, 3, 1, 4};
    for (unsigned scenario = accepted; scenario <= no_packet; scenario++) {
        int channel[2], source[2], sync[2];
        CHECK(socketpair(AF_UNIX, SOCK_DGRAM, 0, channel) == 0);
        CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, source) == 0);
        private_sync(sync);
        const ohc_native_binding original = test_record().binding;
        const pid_t custodian = getpid();
        ohc_config_role_receiver receiver = {.endpoint = channel[1],
            .expected_custodian = custodian + (scenario == wrong_peer), .original = original};
        CHECK(send(source[1], v1, sizeof(v1), MSG_DONTWAIT) == sizeof(v1));
        CHECK(shutdown(source[1], SHUT_WR) == 0);
        const pid_t child = fork();
        CHECK(child >= 0);
        if (!child) {
            close(channel[0]);
            close(source[0]);
            close(source[1]);
            close(sync[0]);
            get_byte(sync[1], 'Q');
            ohc_native_binding requested = original;
            if (scenario == wrong_binding) requested.video.profile[0] ^= 1;
            const int64_t now = original.launch.deadline - (scenario != expired ? 10 : 0);
            int vacant[OHC_CONFIG_ROLE_MAX_SENT_RIGHTS];
            for (unsigned i = 0; i < OHC_CONFIG_ROLE_MAX_SENT_RIGHTS; i++) {
                vacant[i] = dup(sync[1]);
                CHECK(vacant[i] >= 0);
            }
            for (unsigned i = 0; i < OHC_CONFIG_ROLE_MAX_SENT_RIGHTS; i++) CHECK(close(vacant[i]) == 0);
            const int free_slot = vacant[0];
            int received = ohc_config_role_receive(&receiver, getppid(), &requested, now);
            CHECK(receiver.consumed);
            if (scenario == accepted) {
                CHECK(received == free_slot && (fcntl(received, F_GETFD) & FD_CLOEXEC));
                ohc_config_record incoming;
                int64_t clock = now;
                CHECK(ohc_config_record_read_owned(received, original.launch.deadline, config_clock, &clock, &incoming));
                CHECK(incoming.size == sizeof(v1) && !memcmp(incoming.bytes, v1, sizeof(v1)));
                fe35_bridge_input decoded;
                CHECK(fe35_bridge_input_decode(incoming.bytes, incoming.size, &decoded));
                fe35_bridge_input_wipe(&decoded, sizeof(decoded));
                fe35_bridge_input_wipe(&incoming, sizeof(incoming));
                /* Keep the old slot occupied as the duplicate datagram is rejected. */
                const int reused = dup(sync[1]);
                CHECK(reused == received);
                CHECK(ohc_config_role_receive(&receiver, getppid(), &requested, now) == -1);
                CHECK(fcntl(reused, F_GETFD) >= 0 && close(reused) == 0);
            } else {
                CHECK(received == -1);
            }
            const int probe = dup(sync[1]);
            CHECK(probe == free_slot && close(probe) == 0);
            for (unsigned i = 0; i < OHC_CONFIG_ROLE_MAX_SENT_RIGHTS; i++) {
                CHECK(fcntl(vacant[i], F_GETFD) == -1 && errno == EBADF);
            }
            close(channel[1]);
            close(sync[1]);
            _exit(0);
        }
        close(channel[1]);
        close(sync[1]);
        unsigned char frame[2 * OHC_CONFIG_ROLE_FRAME_SIZE];
        ohc_config_role_frame(frame, original.launch.generation - (scenario == stale),
                              (uint64_t)original.launch.deadline + (scenario == wrong_deadline));
        memcpy(frame + OHC_CONFIG_ROLE_FRAME_SIZE, frame, OHC_CONFIG_ROLE_FRAME_SIZE);
        if (scenario == wrong_role) frame[1] ^= 3;
        if (scenario == malformed_frame) frame[2] = 1;
        int copies[OHC_CONFIG_ROLE_MAX_SENT_RIGHTS + 1];
        for (size_t i = 0; i < sizeof(copies) / sizeof(copies[0]); i++) copies[i] = source[0];
        if (scenario == no_packet) {
            CHECK(!ohc_config_role_send(channel[0], frame, OHC_CONFIG_ROLE_FRAME_SIZE,
                                        copies, OHC_CONFIG_ROLE_MAX_SENT_RIGHTS + 1));
        }
        const size_t count = scenario == no_rights ? 0 : scenario == two_rights ? 2 :
                             scenario == max_rights ? OHC_CONFIG_ROLE_MAX_SENT_RIGHTS : 1;
        const size_t size = scenario == short_frame ? OHC_CONFIG_ROLE_FRAME_SIZE - 1 :
                            scenario == duplicate_frame ? sizeof(frame) : OHC_CONFIG_ROLE_FRAME_SIZE;
        if (scenario != no_packet) CHECK(ohc_config_role_send(channel[0], frame, size, copies, count));
        if (scenario == accepted) CHECK(ohc_config_role_send(channel[0], frame, size, copies, count));
        put_byte(sync[0], 'Q');
        wait_success(child);
        CHECK(fcntl(source[0], F_GETFD) >= 0 && fcntl(source[1], F_GETFD) >= 0);
        close(source[0]);
        close(source[1]);
        close(channel[0]);
        close(sync[0]);
    }
    puts("RECOVERY_CONFIG_ROLE_SCM_CASES_OK=14");
}

/* The kernel can reject unsupported control types before delivery. Exercise
 * the receiver's rejection branch with a synthetic, aligned control buffer. */
static void config_unexpected_control(void) {
    int pair[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    union { struct cmsghdr alignment; unsigned char bytes[2 * CMSG_SPACE(sizeof(int))]; } control = {0};
    struct msghdr message = {.msg_control = control.bytes, .msg_controllen = sizeof(control.bytes)};
    struct cmsghdr *entry = CMSG_FIRSTHDR(&message);
    entry->cmsg_level = SOL_SOCKET;
    entry->cmsg_type = SCM_RIGHTS;
    entry->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(entry), &pair[0], sizeof(int));
    entry = CMSG_NXTHDR(&message, entry);
    CHECK(entry != NULL);
    entry->cmsg_level = SOL_SOCKET;
    entry->cmsg_type = 0;
    entry->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(entry), &pair[1], sizeof(int));
    CHECK(ohc_config_role_collect(&message, true) == -1);
    CHECK(fcntl(pair[0], F_GETFD) == -1 && errno == EBADF);
    CHECK(close(pair[1]) == 0);
    puts("RECOVERY_CONFIG_ROLE_UNKNOWN_CONTROL_OK=1");
}

/* Model a returned control prefix using owned duplicates. No kernel receive
 * here can install rights beyond the supplied bytes. */
static void config_truncated_control(void) {
    int pair[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    for (size_t visible = 1; visible <= 2; visible++) {
        int rights[2];
        for (size_t i = 0; i < visible; i++) {
            rights[i] = dup(pair[0]);
            CHECK(rights[i] >= 0);
        }
        ohc_config_role_control control = {0};
        struct msghdr message = {.msg_control = control.bytes,
            .msg_controllen = CMSG_LEN(visible * sizeof(int)), .msg_flags = MSG_CTRUNC};
        struct cmsghdr *entry = CMSG_FIRSTHDR(&message);
        CHECK(entry != NULL);
        entry->cmsg_level = SOL_SOCKET;
        entry->cmsg_type = SCM_RIGHTS;
        /* First a complete-looking header with CTRUNC, then a clipped payload. */
        entry->cmsg_len = CMSG_LEN((visible == 1 ? visible : visible + 1) * sizeof(int));
        memcpy(CMSG_DATA(entry), rights, visible * sizeof(int));
        CHECK(ohc_config_role_collect(&message, true) == -1);
        for (size_t i = 0; i < visible; i++) {
            CHECK(fcntl(rights[i], F_GETFD) == -1 && errno == EBADF);
        }
        CHECK(fcntl(pair[0], F_GETFD) >= 0 && fcntl(pair[1], F_GETFD) >= 0);
    }
    CHECK(close(pair[0]) == 0 && close(pair[1]) == 0);
    puts("RECOVERY_CONFIG_ROLE_SYNTHETIC_CTRUNC_CASES_OK=2");
}

/* A fit-for-test independent custodian holds the snapshot in its own process.
 * Its direct guard/owner execs inherit only the private role and control
 * endpoints from this fixture, not the pinned record or its source fd. */
static const uint8_t snapshot_a[]={1,1,'x',5,1,2,3,4,5,5,6,7,8,9,10,5,11,12,13,14,15};

static void config_record_comparison(void) {
    fe35_bridge_input held, offered;
    CHECK(fe35_bridge_input_decode(snapshot_a,sizeof(snapshot_a),&held));
    offered=held;
    CHECK(ohc_config_input_matches(&offered,&held));
    offered.const_a[0]^=1;
    CHECK(!ohc_config_input_matches(&offered,&held));
    offered=held;
    offered.const_b_size--;
    CHECK(!ohc_config_input_matches(&offered,&held));
    offered=held;
    memset(offered.device_id,'x',sizeof(offered.device_id));
    CHECK(!ohc_config_input_matches(&offered,&held));
    fe35_bridge_input_wipe(&offered,sizeof(offered));
    fe35_bridge_input_wipe(&held,sizeof(held));
}

static void snapshot_bytes_out(int fd,const uint8_t *bytes,size_t size) {
    CHECK(send(fd,bytes,size,0)==(ssize_t)size);
}
static void snapshot_bytes_in(int fd,uint8_t bytes[sizeof(snapshot_a)]) {
    CHECK(recv(fd,bytes,sizeof(snapshot_a),MSG_WAITALL)==(ssize_t)sizeof(snapshot_a));
}
static int snapshot_send_role(int channel,const ohc_native_binding *binding,
                              const uint8_t *bytes,size_t size) {
    int stream[2];private_sync(stream);
    CHECK(shutdown(stream[0],SHUT_WR)==0); /* Recipient may only read. */
    snapshot_bytes_out(stream[1],bytes,size);
    CHECK(shutdown(stream[1],SHUT_WR)==0);
    unsigned char role[OHC_CONFIG_ROLE_FRAME_SIZE];
    ohc_config_role_frame(role,binding->launch.generation,(uint64_t)binding->launch.deadline);
    CHECK(ohc_config_role_send(channel,role,sizeof(role),&stream[0],1));
    CHECK(close(stream[0])==0);
    /* Keep the peer open through the recipient's write probe so a closed
     * peer cannot make a duplex descriptor pass the direction check. */
    return stream[1];
}
static int64_t snapshot_clock(void *now) { return *(const int64_t *)now; }
static void snapshot_read_role(ohc_config_role_receiver *role,int64_t now,ohc_config_record *record) {
    int fd=ohc_config_role_receive(role,getppid(),&role->original,now);
    CHECK(fd>=0 && (fcntl(fd,F_GETFD)&FD_CLOEXEC));
    struct sigaction ignore={.sa_handler=SIG_IGN},saved;
    CHECK(sigemptyset(&ignore.sa_mask)==0 && sigaction(SIGPIPE,&ignore,&saved)==0);
    CHECK(send(fd,"!",1,MSG_DONTWAIT)==-1 && errno==EPIPE);
    CHECK(sigaction(SIGPIPE,&saved,NULL)==0);
    ohc_config_read_evidence evidence={0};
    const bool complete=ohc_config_record_read_owned_evidence(fd,role->original.launch.deadline,
        snapshot_clock,&now,record,&evidence);
    if(!complete)fprintf(stderr,"snapshot_record_read stage=%u queued_bytes=%zu recv_errno=%d close_errno=%d\n",
        (unsigned)evidence.stage,evidence.bytes_stored,evidence.recv_errno,evidence.close_errno);
    CHECK(complete);
    CHECK(fcntl(fd,F_GETFD)==-1 && errno==EBADF);
    CHECK(record->size==sizeof(snapshot_a) && !memcmp(record->bytes,snapshot_a,record->size));
    fe35_bridge_input input;
    CHECK(fe35_bridge_input_decode(record->bytes,record->size,&input) &&
          fe35_bridge_input_shape_valid(&input) && !strcmp(input.device_id,"x"));
    fe35_bridge_input_wipe(&input,sizeof(input));
}
static int snapshot_role_child(bool guard,bool swap,const char *keeper) {
    CHECK(ohc_private_connected_stream(5));
    /* Spawn argument pins the expected synthetic parent, not a wire credential. */
    char expected[32];CHECK(snprintf(expected,sizeof(expected),"%ld",(long)getppid())>0);
    CHECK(!strcmp(expected,keeper));
    const ohc_native_binding binding=test_binding();
    ohc_config_role_receiver role={.endpoint=4,.expected_custodian=getppid(),.original=binding};
    ohc_config_record received;
    if(guard) {
        get_byte(5,'G');
        snapshot_read_role(&role,binding.launch.deadline-2,&received);
        /* Report the bytes actually inspected, not an approval flag or digest. */
        snapshot_bytes_out(5,received.bytes,received.size);
        fe35_bridge_input_wipe(&received,sizeof(received));
    } else {
        uint8_t offered[sizeof(snapshot_a)];memcpy(offered,snapshot_a,sizeof(offered));
        if(swap)offered[4]^=1; /* Another valid record, same device ID and length. */
        fe35_bridge_input input;
        CHECK(fe35_bridge_input_decode(offered,sizeof(offered),&input) &&
              fe35_bridge_input_shape_valid(&input) && !strcmp(input.device_id,"x"));
        fe35_bridge_input_wipe(&input,sizeof(input));
        snapshot_bytes_out(5,offered,sizeof(offered));
        /* The downstream marker can only follow reading/decoding the distinct
         * grant FD. The candidate buffer is erased before any grant is consumed. */
        fe35_bridge_input_wipe(offered,sizeof(offered));
        get_byte(5,swap?'D':'R');
        if(!swap) {
            snapshot_read_role(&role,binding.launch.deadline-1,&received);
            fe35_bridge_input_wipe(&received,sizeof(received));
            put_byte(5,'U');
        }
        snapshot_bytes_out(5,snapshot_a,sizeof(snapshot_a)); /* retry with A */
        get_byte(5,'D');
        /* No additional descriptor was published for a refusal or retry. */
        char byte;
        CHECK(recv(4,&byte,1,MSG_DONTWAIT)==-1 && (errno==EAGAIN || errno==EWOULDBLOCK));
    }
    CHECK(close(4)==0 && close(5)==0);
    return 0;
}
static pid_t snapshot_spawn(const char *self,const char *mode,int *channel,int *sync) {
    int role[2],control[2],moving[2];
    CHECK(socketpair(AF_UNIX,SOCK_DGRAM,0,role)==0);
    for(unsigned i=0;i<2;i++) {
        moving[i]=fcntl(role[i],F_DUPFD_CLOEXEC,8);CHECK(moving[i]>=8);
        CHECK(close(role[i])==0);
    }
    private_sync(control);
    posix_spawn_file_actions_t actions;
    CHECK(posix_spawn_file_actions_init(&actions)==0);
    CHECK(posix_spawn_file_actions_adddup2(&actions,moving[1],4)==0);
    CHECK(posix_spawn_file_actions_adddup2(&actions,control[1],5)==0);
    char keeper[32];CHECK(snprintf(keeper,sizeof(keeper),"%ld",(long)getpid())>0);
    char *const args[]={(char *)self,(char *)mode,keeper,NULL};char *const env[]={NULL};
    pid_t child=-1;CHECK(posix_spawn(&child,self,&actions,NULL,args,env)==0 && child>0);
    CHECK(posix_spawn_file_actions_destroy(&actions)==0);
    CHECK(close(moving[1])==0 && close(control[1])==0);
    *channel=moving[0];*sync=control[0];return child;
}
static void snapshot_process_custody(const char *self) {
    for(unsigned swap=0;swap<2;swap++) {
        const ohc_native_binding binding=test_binding();const int64_t end=binding.launch.deadline;
        ohc_inert_config_snapshot custody={0};
        CHECK(ohc_inert_config_pin(&custody,&binding,end-3,snapshot_a,sizeof(snapshot_a)));
        int channel,sync;pid_t child=snapshot_spawn(self,"snapshot-guard",&channel,&sync);
        int writer=snapshot_send_role(channel,&binding,custody.record,custody.size);put_byte(sync,'G');
        uint8_t observed[sizeof(snapshot_a)];snapshot_bytes_in(sync,observed);
        CHECK(close(writer)==0);
        CHECK(ohc_inert_config_guard(&custody,&binding,end-2,observed,sizeof(observed)));
        fe35_bridge_input_wipe(observed,sizeof(observed));
        get_byte(sync,-1);wait_success(child);CHECK(close(sync)==0 && close(channel)==0);

        child=snapshot_spawn(self,swap?"snapshot-owner-swap":"snapshot-owner-same",&channel,&sync);
        snapshot_bytes_in(sync,observed);
        uint8_t grant[FE35_BRIDGE_INPUT_MAX];
        size_t size=ohc_inert_config_take_record(&custody,&binding,end-1,observed,sizeof(observed),grant);
        CHECK(size==(swap?0:sizeof(snapshot_a)));
        writer=size?snapshot_send_role(channel,&binding,grant,size):-1;
        fe35_bridge_input_wipe(grant,sizeof(grant));put_byte(sync,swap?'D':'R');
        if(!swap) {get_byte(sync,'U');CHECK(close(writer)==0);}
        snapshot_bytes_in(sync,observed);CHECK(!memcmp(observed,snapshot_a,sizeof(observed)));
        CHECK(ohc_inert_config_take_record(&custody,&binding,end-1,observed,sizeof(observed),grant)==0);
        fe35_bridge_input_wipe(observed,sizeof(observed));put_byte(sync,'D');
        get_byte(sync,-1);wait_success(child);CHECK(close(sync)==0 && close(channel)==0);
    }
    puts("RECOVERY_CONFIG_SNAPSHOT_PROCESS_CASES_OK=2;EXEC_GUARD_OWNER;SCM_RIGHTS;NO_ARM_OR_RUNTIME");
}

int main(int argc,char **argv) {
    alarm(15);
    if(argc==3 && !strcmp(argv[1],"checked-config-custody")) {
        independent_custodian(argv[0],false,argv[2],false);
        independent_custodian(argv[0],false,argv[2],true);
        puts("RECOVERY_CONFIG_CUSTODY_CHECKED_PREFLIGHT_CASES_OK=2;HOST_ONLY;SYNTHETIC_ISSUER;NO_ARM");
        snapshot_process_custody(argv[0]);
        return 0;
    }
    if(argc==3 && !strcmp(argv[1],"snapshot-guard"))return snapshot_role_child(true,false,argv[2]);
    if(argc==3 && !strcmp(argv[1],"snapshot-owner-same"))return snapshot_role_child(false,false,argv[2]);
    if(argc==3 && !strcmp(argv[1],"snapshot-owner-swap"))return snapshot_role_child(false,true,argv[2]);
    if(argc==2 && !strcmp(argv[1],"custody-owner"))return custody_recipient(true);
    if(argc==2 && !strcmp(argv[1],"custody-foreground"))return custody_recipient(false);
    CHECK(argc==1);durable_restart();crash_window();finalized_status();unsafe_storage();private_pairs();private_owner_pair();
    config_record_fd();
    config_record_comparison();
    config_role_transfer();
    snapshot_process_custody(argv[0]);
    config_unexpected_control();
    config_truncated_control();
    independent_custodian(argv[0],false,NULL,false);independent_custodian(argv[0],true,NULL,false);
    puts("RECOVERY_INERT_CUSTODY_CASES_OK=2;REAL_REQUEST_EXIT_ROLE_EXEC_REVOKE;SYNTHETIC_ISSUER");
    printf("RECOVERY_POSIX_ASSERTIONS=%u;REAL_FSYNC_FLOCK_FORK_SOCKETPAIR;NO_SERVICE_EFFECTS\n",checked);return 0;
}

#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "receiver-recovery-test-support.h"
#include "../theos/scan-owner/ScanPrivateDescriptors.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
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
int main(void) {
    alarm(15);durable_restart();crash_window();finalized_status();unsafe_storage();private_pairs();private_owner_pair();
    printf("RECOVERY_POSIX_ASSERTIONS=%u;REAL_FSYNC_FLOCK_FORK_SOCKETPAIR;NO_SERVICE_EFFECTS\n",checked);return 0;
}

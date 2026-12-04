#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
#define ID_APP_STORAGE
#include "InertProcess.h"
#include "InertStorage.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static uint8_t nonce[ID_NONCE]={0x42};
static void pause_ms(long ms) {const struct timespec t={ms/1000,(ms%1000)*1000000};nanosleep(&t,NULL);}

static void client_case(const char *child,unsigned mode) {
    int p[2];assert(socketpair(AF_UNIX,SOCK_STREAM,0,p)==0);
    pid_t c=fork();assert(c>=0);
    if(!c) {
        close(p[0]);if(p[1]!=ID_FD){if(dup2(p[1],ID_FD)<0)_exit(80);close(p[1]);}
        char *const args[]={(char *)child,NULL};execv(child,args);_exit(81);
    }
    close(p[1]);uint8_t bytes[3*ID_FRAME]={0},reply[2*ID_FRAME+1];
    int64_t end=id_now()+(mode==8?-1:ID_WORK_MS);
    id_frame(bytes,ID_PIN,nonce,7,end);id_frame(bytes+ID_FRAME,ID_CONFIG,nonce,7,end);
    size_t n=2*ID_FRAME;
    switch(mode) {
    case 1:bytes[ID_FRAME+4]=ID_RECEIPT;break;
    case 2:bytes[ID_FRAME+8]^=1;break;
    case 3:bytes[ID_FRAME+31]^=1;break;
    case 4:n--;break;
    case 5:bytes[n++]=0xFF;break;
    case 6:memcpy(bytes+2*ID_FRAME,bytes+ID_FRAME,ID_FRAME);n+=ID_FRAME;break;
    case 7:n=0;break; /* parent EOF without a request */
    case 9:bytes[ID_FRAME+ID_META+2]^=1;break;
    case 11:bytes[n++]=ID_FINISH;break; /* finishing before the hold is rejected */
    default:break;
    }
    if(n)assert(write(p[0],bytes,n)==(ssize_t)n);
    if(mode==7)close(p[0]);
    else {
        size_t got=0;
        bool staged=mode==0 || mode==5 || mode==6 || mode==10 || mode==11;
        if(mode!=0 && mode!=10)assert(shutdown(p[0],SHUT_WR)==0);
        if(mode==0 || mode==10) {
            while(got<ID_FRAME) {
                ssize_t k=read(p[0],reply+got,ID_FRAME-got);assert(k>0);got+=(size_t)k;
            }
            assert(id_match(bytes+ID_FRAME,reply,ID_STAGED));
            if(mode==0) {
                pause_ms(ID_HOLD_MS+20);uint8_t finish=ID_FINISH;
                assert(write(p[0],&finish,1)==1);assert(shutdown(p[0],SHUT_WR)==0);
            } else assert(shutdown(p[0],SHUT_WR)==0); /* EOF while held, no finish */
        }
        while(got<sizeof(reply)) {
            ssize_t k=read(p[0],reply+got,sizeof(reply)-got);
            if(k<0){assert(errno==ECONNRESET && mode!=0);break;}
            if(!k)break;
            got+=(size_t)k;
        }
        assert(got==(mode==0?2*ID_FRAME:staged?ID_FRAME:0));
        if(staged)assert(id_match(bytes+ID_FRAME,reply,ID_STAGED));
        if(mode==0)assert(id_match(bytes+ID_FRAME,reply+ID_FRAME,ID_RECEIPT));
        close(p[0]);
    }
    int status;assert(waitpid(c,&status,0)==c);
    assert(WIFEXITED(status) && WEXITSTATUS(status)==(mode==10?ID_CHILD_EOF_WHILE_HELD:mode?1:0));
}

enum { FD_LIMIT=256 };
static void snapshot(bool fds[FD_LIMIT]) {
    for(int fd=0;fd<FD_LIMIT;fd++) {
        int flags=fcntl(fd,F_GETFD);
        assert(flags>=0 || errno==EBADF);
        fds[fd]=flags>=0;
    }
}
static void assert_fds(const bool before[FD_LIMIT]) {
    bool after[FD_LIMIT];snapshot(after);
    for(int fd=0;fd<FD_LIMIT;fd++)assert(before[fd]==after[fd]);
}
static void expect_clean(int dir,const bool before[FD_LIMIT]) {
    assert_fds(before);
    assert(faccessat(dir,"inert-unresolved",F_OK,0)<0 && errno==ENOENT);
    int status;assert(waitpid(-1,&status,WNOHANG)<0 && errno==ECHILD);
}
static void cancel_on_staged(void *arg) {atomic_store((atomic_bool *)arg,true);}
static void steal_wait_on_staged(void *arg) {
    int status;assert(waitpid(-1,&status,0)>0 && WIFEXITED(status));
    cancel_on_staged(arg);
}

static void storage_cases(int dir) {
    id_evidence ev={0};uid_t owner=geteuid();
    int target=id_open_test_directory(dir,owner,&ev);
    assert(target>=0 && !ev.stage);assert(close(target)==0);
    assert(id_open_test_directory(dir,owner^1u,&ev)<0 && !strcmp(ev.stage,"test-directory-owner"));
    assert(fchmodat(dir,id_test_directory,0755,0)==0);
    assert(id_open_test_directory(dir,owner,&ev)<0 && !strcmp(ev.stage,"test-directory-mode"));
    assert(unlinkat(dir,id_test_directory,AT_REMOVEDIR)==0);
    assert(symlinkat(".",dir,id_test_directory)==0);
    assert(id_open_test_directory(dir,owner,&ev)<0 && !strcmp(ev.stage,"test-directory-open"));
    assert(unlinkat(dir,id_test_directory,0)==0);
    assert(symlinkat(".",dir,"Application Support")==0);
    assert(id_open_test_directory(dir,owner,&ev)<0 && !strcmp(ev.stage,"legacy-support-open"));
    assert(unlinkat(dir,"Application Support",0)==0);
    assert(mkdirat(dir,"Application Support",0700)==0);
    int support=openat(dir,"Application Support",ID_DIR_FLAGS);assert(support>=0);
    assert(mkdirat(support,id_test_directory,0700)==0);
    int old=openat(support,id_test_directory,ID_DIR_FLAGS);assert(old>=0);
    /* Even a dangling old marker blocks. The new directory is not made. */
    assert(symlinkat("missing",old,"inert-unresolved")==0);
    assert(id_open_test_directory(dir,owner,&ev)<0 && !strcmp(ev.stage,"legacy-fence-present"));
    struct stat s;
    assert(fstatat(old,"inert-unresolved",&s,AT_SYMLINK_NOFOLLOW)==0 && S_ISLNK(s.st_mode));
    assert(fstatat(dir,id_test_directory,&s,AT_SYMLINK_NOFOLLOW)<0 && errno==ENOENT);
    assert(unlinkat(old,"inert-unresolved",0)==0 && close(old)==0);
    assert(unlinkat(support,id_test_directory,AT_REMOVEDIR)==0 && close(support)==0);
    assert(unlinkat(dir,"Application Support",AT_REMOVEDIR)==0);
    puts("INERT_STORAGE_OWNER_MODE_NOFOLLOW_LEGACY_CASES_OK");
}

int main(int argc,char **argv) {
    if(argc==1) { /* Unpackaged controls, never selected by UIKit. */
        if(strstr(argv[0],"crash-child")) {raise(SIGTERM);return 99;}
        bool force=strstr(argv[0],"forced-child")!=NULL, stolen=strstr(argv[0],"stolen-child")!=NULL;
        if(force || stolen) {
            uint8_t req[2*ID_FRAME];size_t got=0;
            while(got<sizeof(req)) {
                ssize_t k=read(ID_FD,req+got,sizeof(req)-got);assert(k>0);got+=(size_t)k;
            }
            req[ID_FRAME+4]=ID_STAGED;
            assert(write(ID_FD,req+ID_FRAME,ID_FRAME)==ID_FRAME);
            if(stolen)return 1;
        }
        for(;;)pause_ms(100);
    }
    assert(argc==3);
    /* Limit newly allocated FDs to the scanned range, including the spawn
     * duplicate's minimum of 10. No concurrent FD allocators in this driver. */
    struct rlimit cap;assert(getrlimit(RLIMIT_NOFILE,&cap)==0);
    if(cap.rlim_cur>FD_LIMIT){cap.rlim_cur=FD_LIMIT;assert(setrlimit(RLIMIT_NOFILE,&cap)==0);}
    for(unsigned mode=0;mode<=11;mode++)client_case(argv[1],mode);
    int dir=open(argv[2],O_RDONLY|O_DIRECTORY|O_CLOEXEC);assert(dir>=0);
    bool before[FD_LIMIT];snapshot(before);
    storage_cases(dir);assert_fds(before);
    atomic_bool cancel=ATOMIC_VAR_INIT(false);
    id_evidence evidence;
    assert(id_run(-1,argv[1],nonce,7,id_now(),&cancel,&evidence,NULL,NULL)==ID_FENCED);
    assert(!strcmp(evidence.stage,"fence-create") && evidence.error==EBADF && !evidence.spawned && !evidence.reaped);
    expect_clean(dir,before);
    assert(id_run(dir,argv[1],nonce,8,id_now(),&cancel,&evidence,NULL,NULL)==ID_PASS);
    assert(!strcmp(evidence.stage,"complete") && evidence.spawned && evidence.reaped && !evidence.error);
    expect_clean(dir,before);
    assert(id_run(dir,argv[1],nonce,14,id_now(),&cancel,NULL,cancel_on_staged,&cancel)==ID_CANCEL_EOF_REAPED);
    atomic_store(&cancel,false);expect_clean(dir,before);
    char adverse[4096];
    int len=snprintf(adverse,sizeof(adverse),"%s/crash-child",argv[2]);
    assert(len>0 && (size_t)len<sizeof(adverse));
    assert(id_run(dir,adverse,nonce,12,id_now(),&cancel,&evidence,NULL,NULL)==ID_SPAWN_FAILED);
    assert(!strcmp(evidence.stage,"posix-spawn") && evidence.error==ENOENT && !evidence.spawned && !evidence.reaped);
    expect_clean(dir,before);
    assert(symlink(argv[0],adverse)==0);
    assert(id_run(dir,adverse,nonce,13,id_now(),&cancel,NULL,NULL,NULL)==ID_REJECT);
    expect_clean(dir,before);assert(unlink(adverse)==0);
    int64_t begin=id_now();
    assert(id_run(dir,argv[0],nonce,9,begin,&cancel,NULL,NULL,NULL)==ID_REJECT);
    assert(id_now()-begin>=ID_WORK_MS && id_now()-begin<ID_WORK_MS+ID_CLEAN_MS+1000);
    expect_clean(dir,before);
    len=snprintf(adverse,sizeof(adverse),"%s/forced-child",argv[2]);
    assert(len>0 && (size_t)len<sizeof(adverse));assert(symlink(argv[0],adverse)==0);
    assert(id_run(dir,adverse,nonce,10,id_now(),&cancel,NULL,cancel_on_staged,&cancel)==ID_CANCEL_FORCED_REAP);
    atomic_store(&cancel,false);expect_clean(dir,before);assert(unlink(adverse)==0);
    len=snprintf(adverse,sizeof(adverse),"%s/stolen-child",argv[2]);
    assert(len>0 && (size_t)len<sizeof(adverse));assert(symlink(argv[0],adverse)==0);
    assert(id_run(dir,adverse,nonce,11,id_now(),&cancel,&evidence,steal_wait_on_staged,&cancel)==ID_FENCED);
    assert(!strcmp(evidence.stage,"cleanup-waitpid") && evidence.error==ECHILD && evidence.spawned && !evidence.reaped);
    atomic_store(&cancel,false);assert_fds(before);assert(unlink(adverse)==0);
    assert(faccessat(dir,"inert-unresolved",F_OK,0)==0);
    assert(id_run(dir,argv[1],nonce,15,id_now(),&cancel,&evidence,NULL,NULL)==ID_FENCED);
    assert(!strcmp(evidence.stage,"fence-present") && evidence.error==EEXIST && !evidence.spawned && !evidence.reaped);
    assert(faccessat(dir,"inert-unresolved",F_OK,0)==0);assert_fds(before);
    assert(unlinkat(dir,"inert-unresolved",0)==0);close(dir);
    puts("INERT_POSIX_EOF_FORCED_WAIT_LOSS_AND_FD_SNAPSHOTS_OK");return 0;
}

#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
#include "InertProcess.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

int64_t id_now(void) {
    struct timespec t;
    if(clock_gettime(CLOCK_MONOTONIC,&t) || t.tv_sec<0 || t.tv_sec>(INT64_MAX-1000)/1000)return -1;
    return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}
static bool live(int64_t *last,int64_t end,const atomic_bool *cancel) {
    return (!cancel || !atomic_load(cancel)) && id_time(last,id_now(),end);
}
static bool nonblock(int fd) {
    int f=fcntl(fd,F_GETFL);if(f<0 || fcntl(fd,F_SETFL,f|O_NONBLOCK))return false;
#ifdef __APPLE__
    int yes=1;if(setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&yes,sizeof(yes)))return false;
#endif
    return true;
}
static bool transfer(int fd,uint8_t *p,size_t n,bool write,int64_t *last,int64_t end,const atomic_bool *cancel) {
    for(size_t i=0;i<n;) {
        if(!live(last,end,cancel))return false;
        ssize_t r;
        if(write) {
#ifdef __APPLE__
            r=send(fd,p+i,n-i,0);
#else
            r=send(fd,p+i,n-i,MSG_NOSIGNAL);
#endif
        } else r=recv(fd,p+i,n-i,0);
        if(r>0){i+=(size_t)r;continue;}
        if(!r || (errno!=EAGAIN && errno!=EWOULDBLOCK && errno!=EINTR))return false;
        struct pollfd q={.fd=fd,.events=write?POLLOUT:POLLIN};
        if(poll(&q,1,15)<0 && errno!=EINTR)return false;
    }
    return live(last,end,cancel);
}
/* Distinguish peer EOF from timeout, read error, and an actual byte. */
static int read_byte(int fd,uint8_t *byte,int64_t *last,int64_t end,const atomic_bool *cancel) {
    while(live(last,end,cancel)) {
        ssize_t r=recv(fd,byte,1,0);
        if(r>=0)return live(last,end,cancel)?(int)r:-1;
        if(errno!=EAGAIN && errno!=EWOULDBLOCK && errno!=EINTR)return -1;
        struct pollfd q={.fd=fd,.events=POLLIN};
        if(poll(&q,1,15)<0 && errno!=EINTR)return -1;
    }
    return -1;
}
static bool eof(int fd,int64_t *last,int64_t end,const atomic_bool *cancel) {
    uint8_t trailing;
    return read_byte(fd,&trailing,last,end,cancel)==0;
}
#if !defined(ID_PARENT_ONLY)
int id_child(int fd) {
    uint8_t request[2*ID_FRAME];int64_t last=id_now();
    if(last<0 || last>INT64_MAX-ID_WORK_MS || !nonblock(fd))return 1;
    int64_t end=last+ID_WORK_MS;
    if(!transfer(fd,request,ID_FRAME,false,&last,end,NULL) || !id_pin(request,last))return 1;
    int64_t pinned=(int64_t)id_u64(request+32);if(pinned<end)end=pinned;
    uint8_t *config=request+ID_FRAME, finish=0;
    if(!transfer(fd,config,ID_FRAME,false,&last,end,NULL) || !id_config(request,config))return 1;
    int64_t staged=last;
    config[4]=ID_STAGED;
    if(!transfer(fd,config,ID_FRAME,true,&last,end,NULL))return 1;
    /* While holding, this read wakes immediately on parent EOF. EOF alone
     * never commits; require the explicit finish byte and then exact EOF. */
    int command=read_byte(fd,&finish,&last,end,NULL);
    if(command==0)return ID_CHILD_EOF_WHILE_HELD;
    if(command!=1 || finish!=ID_FINISH ||
       last-staged<ID_HOLD_MS || !eof(fd,&last,end,NULL))return 1;
    config[4]=ID_RECEIPT;
    return transfer(fd,config,ID_FRAME,true,&last,end,NULL)?0:1;
}

#endif
#if !defined(ID_CHILD_ONLY)
static int spawn_child(const char *path,int endpoint,pid_t *pid,int64_t *last,int64_t end,const atomic_bool *cancel) {
    int source=fcntl(endpoint,F_DUPFD_CLOEXEC,10);if(source<0)return errno;
    posix_spawnattr_t attr;posix_spawn_file_actions_t files;
    int r=posix_spawnattr_init(&attr);
    if(!r) {
#ifdef __APPLE__
        r=posix_spawnattr_setflags(&attr,POSIX_SPAWN_CLOEXEC_DEFAULT);
#endif
        if(!r)r=posix_spawn_file_actions_init(&files);
        if(!r) {
            r=posix_spawn_file_actions_adddup2(&files,source,ID_FD);
            char *const args[]={(char *)path,NULL};char *const env[]={NULL};
            if(!r && !live(last,end,cancel))r=ETIMEDOUT;
            if(!r) { pid_t spawned=-1;r=posix_spawn(&spawned,path,&files,&attr,args,env);if(!r)*pid=spawned; }
            posix_spawn_file_actions_destroy(&files);
        }
        posix_spawnattr_destroy(&attr);
    }
    close(source);return r;
}

/* After successful spawn, only this thread waits or signals the direct child.
 * Never use a stored PID after a failed wait or across an app restart. */
static bool reap(pid_t child,int *status,int64_t *last,bool *sentKill) {
    enum { EOF_GRACE_MS=800 };
    int64_t begin=id_now();if(begin<*last || begin<0 || begin>INT64_MAX-ID_CLEAN_MS)return false;
    int64_t end=begin+ID_CLEAN_MS;bool killed=false;
    for(;;) {
        if(!id_time(last,id_now(),end))return false;
        pid_t p=waitpid(child,status,WNOHANG);
        if(p==child)return true;
        if(p<0 && errno!=EINTR)return false;
        if(!id_time(last,id_now(),end))return false;
        if(!killed && p==0 && *last-begin>=EOF_GRACE_MS) {
            if(!kill(child,SIGKILL))*sentKill=true;
            else if(errno!=ESRCH)return false;
            killed=true;
        }
        const struct timespec pause={0,10000000};nanosleep(&pause,NULL);
    }
}

int id_run(int dir,const char *child,const uint8_t nonce[ID_NONCE],uint64_t generation,
           int64_t start,const atomic_bool *cancel,int *spawnError,
           void (*staged)(void *),void *context) {
    if(spawnError)*spawnError=0;
    if(start<0 || start>INT64_MAX-ID_WORK_MS)return ID_REJECT;
    int64_t last=start,end=start+ID_WORK_MS;
    if(cancel && atomic_load(cancel))return ID_CANCEL_NO_CHILD;
    if(!live(&last,end,NULL))return ID_REJECT;
    int lock=openat(dir,"inert-unresolved",O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    if(lock<0)return ID_FENCED;
    int persist=fsync(lock);int closed=close(lock);
    if(persist || closed || fsync(dir))return ID_FENCED; /* never spawn before durable intent */
    int s[2]={-1,-1},result=ID_REJECT,status=0;
    pid_t pid=-1;bool receipt=false,held=false;int launchError=0;
    struct sigaction disposition;
    uint8_t req[2*ID_FRAME],reply[ID_FRAME];
    id_frame(req,ID_PIN,nonce,generation,end);id_frame(req+ID_FRAME,ID_CONFIG,nonce,generation,end);
    if(id_pin(req,last) && !sigaction(SIGCHLD,NULL,&disposition) &&
       disposition.sa_handler==SIG_DFL && !(disposition.sa_flags&SA_NOCLDWAIT) &&
       !socketpair(AF_UNIX,SOCK_STREAM,0,s) &&
       !fcntl(s[0],F_SETFD,FD_CLOEXEC) && !fcntl(s[1],F_SETFD,FD_CLOEXEC) && nonblock(s[0]) &&
       !(launchError=spawn_child(child,s[1],&pid,&last,end,cancel))) {
        close(s[1]);s[1]=-1;
        if(transfer(s[0],req,sizeof(req),true,&last,end,cancel) &&
           transfer(s[0],reply,sizeof(reply),false,&last,end,cancel) &&
           id_match(req+ID_FRAME,reply,ID_STAGED) && end-last>ID_HOLD_MS) {
            held=true;
            int64_t heldSince=last;
            if(staged)staged(context);
            while(live(&last,end,cancel) && last-heldSince<ID_HOLD_MS) {
                const struct timespec pause={0,10000000};nanosleep(&pause,NULL);
            }
            uint8_t finish=ID_FINISH;
            receipt=transfer(s[0],&finish,1,true,&last,end,cancel) && !shutdown(s[0],SHUT_WR) &&
                    transfer(s[0],reply,sizeof(reply),false,&last,end,cancel) &&
                    id_match(req+ID_FRAME,reply,ID_RECEIPT) && eof(s[0],&last,end,cancel);
        }
    }
    bool cancelled=cancel && atomic_load(cancel),sentKill=false;
    if(s[0]>=0)close(s[0]);
    if(s[1]>=0)close(s[1]);
    if(pid>0 && !reap(pid,&status,&last,&sentKill))return ID_FENCED;
    if(cancelled) {
        if(pid<=0)result=ID_CANCEL_NO_CHILD;
        else if(sentKill && WIFSIGNALED(status) && WTERMSIG(status)==SIGKILL)result=ID_CANCEL_FORCED_REAP;
        else if(held && WIFEXITED(status) && WEXITSTATUS(status)==ID_CHILD_EOF_WHILE_HELD)result=ID_CANCEL_EOF_REAPED;
        else result=ID_CANCEL_OTHER_REAP;
    }
    else if(launchError){result=ID_SPAWN_FAILED;if(spawnError)*spawnError=launchError;}
    else if(receipt && WIFEXITED(status) && WEXITSTATUS(status)==0 && live(&last,end,cancel))result=ID_PASS;
    if(unlinkat(dir,"inert-unresolved",0))return ID_FENCED;
    if(fsync(dir)) {
        int fd=openat(dir,"inert-unresolved",O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
        if(fd>=0){(void)fsync(fd);(void)close(fd);(void)fsync(dir);}
        return ID_FENCED;
    }
    return result;
}

#endif

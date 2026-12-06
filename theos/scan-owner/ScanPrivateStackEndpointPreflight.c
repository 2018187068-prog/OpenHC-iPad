/* No-radio endpoint ABI preflight. No authority, package, or device activity
 * is provided by building this program. Run only as an approved diagnostic. */
#if defined(__APPLE__)
#include "ScanPrivateStackEndpoint.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <mach/message.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static bool byte_ready(int fd,char expected) {
    struct pollfd wait={.fd=fd,.events=POLLIN};
    char b;
    return poll(&wait,1,1000)==1 && (wait.revents&POLLIN) && read(fd,&b,1)==1 && b==expected;
}
static int child(const char *path) {
    ohc_private_stack_endpoint e={0};
    if(!ohc_private_stack_endpoint_open(&e,3,path))return 2;
    if(write(4,"R",1)!=1)goto failed;
    struct pollfd wait={.fd=e.listener,.events=POLLIN};
    if(poll(&wait,1,1500)!=1 || !(wait.revents&POLLIN))goto failed;
    int peer=accept(e.listener,NULL,NULL);
    if(peer<0)goto failed;
    int one=1;
    bool ok=!setsockopt(peer,SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof(one)) && write(peer,"P",1)==1 && byte_ready(peer,'X');
    (void)close(peer);
    return ohc_private_stack_endpoint_close(&e) && ok?0:3;
failed:
    (void)ohc_private_stack_endpoint_close(&e);return 3;
}
static bool verify(int fd,void *context) {
#if defined(LOCAL_PEERTOKEN)
    const pid_t child_pid=*(const pid_t *)context;
    uid_t uid;gid_t gid;audit_token_t token={{0}};socklen_t size=sizeof(token);
    return byte_ready(fd,'P') && !getpeereid(fd,&uid,&gid) &&
        !getsockopt(fd,SOL_LOCAL,LOCAL_PEERTOKEN,&token,&size) && size==sizeof(token) &&
        uid==geteuid() && uid==token.val[1] && gid==token.val[2] &&
        token.val[5]==(uint32_t)child_pid && token.val[7]!=0;
#else
    (void)fd;(void)context;return false;
#endif
}
static bool collect_child(pid_t pid) {
    const struct timespec pause={.tv_nsec=20000000};
    for(unsigned i=0;i<100;i++) {
        int status;
        pid_t got=waitpid(pid,&status,WNOHANG);
        if(got==pid)return WIFEXITED(status) && WEXITSTATUS(status)==0;
        if(got<0 && errno!=EINTR)return false;
        (void)nanosleep(&pause,NULL);
    }
    /* A direct, unreaped child, never a PID from a report or endpoint. */
    (void)kill(pid,SIGKILL);
    for(unsigned i=0;i<25;i++) {
        int status;pid_t got=waitpid(pid,&status,WNOHANG);
        if(got==pid || (got<0 && errno!=EINTR))break;
        (void)nanosleep(&pause,NULL);
    }
    return false;
}
int main(int argc,char **argv) {
    fprintf(stderr,"PREFLIGHT_STAGE=main argc=%d argv0=%s\n",argc,argc>0?argv[0]:"(null)");
    if(argc==3 && !strcmp(argv[1],"--endpoint-child"))return child(argv[2]);
    if(argc!=1 || argv[0][0]!='/')return 64;
    if(signal(SIGCHLD,SIG_DFL)==SIG_ERR){perror("signal");return 1;}
    char executable[PATH_MAX],path[]="/private/var/tmp/ohc-ep-abi-XXXXXX";
    if(!realpath(argv[0],executable)){perror("realpath");return 1;}
    if(!mkdtemp(path)){perror("mkdtemp");return 1;}
    fprintf(stderr,"PREFLIGHT_STAGE=prepared\n");
    int directory=open(path,O_RDONLY|O_NOFOLLOW|O_DIRECTORY|O_CLOEXEC);
    int ready[2]={-1,-1},copies[2]={-1,-1};
    pid_t pid=-1;bool success=false;
    if(directory<0 || pipe(ready))goto out;
    copies[0]=fcntl(directory,F_DUPFD_CLOEXEC,8);copies[1]=fcntl(ready[1],F_DUPFD_CLOEXEC,8);
    if(copies[0]<0 || copies[1]<0)goto out;
    posix_spawn_file_actions_t actions;posix_spawnattr_t attrs;
    if(posix_spawn_file_actions_init(&actions))goto out;
    if(!posix_spawnattr_init(&attrs)) {
        char *const args[]={executable,"--endpoint-child",path,NULL};
        char *const environment[]={"PATH=/usr/bin:/bin",NULL};
        if(!posix_spawnattr_setflags(&attrs,POSIX_SPAWN_CLOEXEC_DEFAULT) &&
           !posix_spawn_file_actions_adddup2(&actions,copies[0],3) &&
           !posix_spawn_file_actions_adddup2(&actions,copies[1],4) &&
           !posix_spawn_file_actions_addopen(&actions,0,"/dev/null",O_RDONLY,0) &&
           !posix_spawn_file_actions_addopen(&actions,1,"/dev/null",O_WRONLY,0) &&
           !posix_spawn_file_actions_addopen(&actions,2,"/dev/null",O_WRONLY,0)) {
            if(posix_spawn(&pid,executable,&actions,&attrs,args,environment))pid=-1;
        }
        (void)posix_spawnattr_destroy(&attrs);
    }
    (void)posix_spawn_file_actions_destroy(&actions);
    (void)close(ready[1]);ready[1]=-1;(void)close(copies[1]);copies[1]=-1;
    if(pid<=0)goto out;
    fprintf(stderr,"PREFLIGHT_STAGE=spawned\n");
    if(byte_ready(ready[0],'R')) {
        fprintf(stderr,"PREFLIGHT_STAGE=child-ready\n");
        int peer=ohc_private_stack_endpoint_probe(directory,path,verify,&pid);
        if(peer>=0) {
            fprintf(stderr,"PREFLIGHT_STAGE=peer-verified\n");
            int one=1;
            success=!setsockopt(peer,SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof(one)) && write(peer,"X",1)==1;
            (void)close(peer);
        }
    }
    fprintf(stderr,"PREFLIGHT_STAGE=collect-child\n");
    bool reaped=collect_child(pid);
    fprintf(stderr,"PREFLIGHT_STAGE=child-reaped-%d\n",reaped?1:0);
    /* Remove only the empty, unique directory; never unlink a residual or
     * unexpected socket from the parent. A residue reports failure. */
    success=success && reaped;
out:
    for(unsigned i=0;i<2;i++) {
        if(ready[i]>=0)(void)close(ready[i]);
        if(copies[i]>=0)(void)close(copies[i]);
    }
    if(directory>=0)(void)close(directory);
    if(rmdir(path))success=false;
    puts(success?"OHC_PRIVATE_ENDPOINT_ABI_OK;NO_RADIO":"OHC_PRIVATE_ENDPOINT_ABI_DENIED;NO_RADIO");
    return success?0:1;
}
#else
int main(void) {return 78;}
#endif

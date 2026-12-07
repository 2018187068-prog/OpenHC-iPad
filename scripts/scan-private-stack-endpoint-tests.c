#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE 1
#endif
#include "../theos/scan-owner/ScanPrivateStackEndpoint.h"
#include "../theos/scan-owner/ScanPrivateStackObservation.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static bool refuse_peer(int fd,void *context) {(void)fd;(void)context;return false;}
static bool matches_pid(int fd,void *context) {
    const pid_t expected=*(const pid_t *)context;
#ifdef __APPLE__
    pid_t pid=0;socklen_t size=sizeof(pid);
    return !getsockopt(fd,SOL_LOCAL,LOCAL_PEERPID,&pid,&size) && size==sizeof(pid) && pid==expected;
#else
    struct ucred peer={0};socklen_t size=sizeof(peer);
    return !getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&peer,&size) && size==sizeof(peer) && peer.pid==expected;
#endif
}
int main(void) {
#ifdef __APPLE__
    char dir[]="/private/tmp/ohc-private-endpoint-XXXXXX";
#else
    char dir[]="/tmp/ohc-private-endpoint-XXXXXX";
#endif
    assert(mkdtemp(dir));
    int d=open(dir,O_RDONLY|O_DIRECTORY|O_CLOEXEC);assert(d>=0);
    ohc_private_stack_endpoint e={0};
    struct stat pinned;assert(!fstat(d,&pinned));
    ohc_on_demand_facts observed={.sample={.query=91}};
    ohc_private_stack_observe_endpoint(&observed,d,dir,pinned.st_dev,pinned.st_ino,refuse_peer,NULL);
    assert(observed.endpoint==OHC_OD_ENDPOINT_ABSENT && !observed.session_inode && observed.sample.query==91);
    ohc_private_stack_observe_endpoint(&observed,d,dir,pinned.st_dev,pinned.st_ino+1,refuse_peer,NULL);
    assert(observed.endpoint==OHC_OD_ENDPOINT_UNKNOWN && !observed.endpoint_inode);
    assert(!fchmod(d,0755));
    assert(!ohc_private_stack_endpoint_open(&e,d,dir));
    ohc_private_stack_observe_endpoint(&observed,d,dir,pinned.st_dev,pinned.st_ino,refuse_peer,NULL);
    assert(observed.endpoint==OHC_OD_ENDPOINT_UNKNOWN && !observed.session_inode);
    assert(!fchmod(d,0700));
    assert(!symlinkat("not ours",d,"stack.sock"));
    assert(!ohc_private_stack_endpoint_open(&e,d,dir));
    struct stat node;
    assert(!fstatat(d,"stack.sock",&node,AT_SYMLINK_NOFOLLOW) && S_ISLNK(node.st_mode));
    assert(!unlinkat(d,"stack.sock",0));
    pid_t daemon;
    int ready[2],finish[2];assert(!pipe(ready) && !pipe(finish));
    daemon=fork();assert(daemon>=0);
    if(!daemon) {
        close(ready[0]);close(finish[1]);
        assert(ohc_private_stack_endpoint_open(&e,d,dir));
        assert(fcntl(e.listener,F_GETFD)&FD_CLOEXEC);
        assert(write(ready[1],"R",1)==1);
        int rejected=accept(e.listener,NULL,NULL);assert(rejected>=0);
        char unused;assert(read(rejected,&unused,1)==0 && !close(rejected));
        int client=accept(e.listener,NULL,NULL);assert(client>=0);
        assert(write(client,"D",1)==1);
        char token;assert(read(finish[0],&token,1)==1 && token=='X');
        assert(!close(client) && ohc_private_stack_endpoint_close(&e));
        _exit(0);
    }
    close(ready[1]);close(finish[0]);
    char token;assert(read(ready[0],&token,1)==1 && token=='R');
    assert(!fstatat(d,"stack.sock",&node,AT_SYMLINK_NOFOLLOW) && S_ISSOCK(node.st_mode) &&
        (node.st_mode&07777)==0600);
    assert(!ohc_private_stack_endpoint_open(&e,d,dir));
    const uint64_t inode=(uint64_t)node.st_ino;
    assert(ohc_private_stack_endpoint_connect_pinned(d,dir,0,matches_pid,&daemon)==-1);
    assert(ohc_private_stack_endpoint_connect_pinned(d,dir,inode+1,matches_pid,&daemon)==-1);
    pid_t wrong=getpid();
    assert(ohc_private_stack_endpoint_connect_pinned(d,dir,inode,matches_pid,&wrong)==-1);
    const int client=ohc_private_stack_endpoint_connect_pinned(d,dir,inode,matches_pid,&daemon);
    assert(client>=0 && (fcntl(client,F_GETFD)&FD_CLOEXEC) && (fcntl(client,F_GETFL)&O_NONBLOCK));
    struct pollfd message={.fd=client,.events=POLLIN};
    assert(poll(&message,1,1000)==1 && read(client,&token,1)==1 && token=='D');
    assert(write(finish[1],"X",1)==1);
    assert(!close(client));
    int status;assert(waitpid(daemon,&status,0)==daemon && WIFEXITED(status) && !WEXITSTATUS(status));
    assert(fstatat(d,"stack.sock",&node,AT_SYMLINK_NOFOLLOW)<0 && errno==ENOENT);
    assert(!close(ready[0]) && !close(finish[1]));
    /* Simulate replacement: keep the old inode pinned under a different name. */
    assert(ohc_private_stack_endpoint_open(&e,d,dir));
    assert(!renameat(d,"stack.sock",d,"held.sock"));
    int foreign=openat(d,"stack.sock",O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC,0600);assert(foreign>=0);
    assert(!ohc_private_stack_endpoint_close(&e));
    assert(!fstatat(d,"stack.sock",&node,AT_SYMLINK_NOFOLLOW) && S_ISREG(node.st_mode));
    assert(!close(foreign) && !unlinkat(d,"stack.sock",0) && !unlinkat(d,"held.sock",0));
    assert(!close(d) && !rmdir(dir));
    puts("SCAN_PRIVATE_STACK_ENDPOINT_OK;REAL_DAEMON_SOCKET;NO_BTSTACK_OR_RADIO");
}

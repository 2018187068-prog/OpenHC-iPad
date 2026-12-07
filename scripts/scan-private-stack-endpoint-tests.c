#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "../theos/scan-owner/ScanPrivateStackEndpoint.h"
#include "../theos/scan-owner/ScanPrivateStackObservation.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static bool refuse_peer(int fd,void *context) {(void)fd;(void)context;return false;}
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
        int client=accept(e.listener,NULL,NULL);assert(client>=0);
        assert(write(client,"D",1)==1);
        char token;assert(read(finish[0],&token,1)==1 && token=='X');
        assert(!close(client) && ohc_private_stack_endpoint_close(&e));
        _exit(0);
    }
    close(ready[1]);close(finish[0]);
    char token;assert(read(ready[0],&token,1)==1 && token=='R');
    struct sockaddr_un addr={.sun_family=AF_UNIX};
    int n=snprintf(addr.sun_path,sizeof(addr.sun_path),"%s/stack.sock",dir);
    assert(n>0 && (size_t)n<sizeof(addr.sun_path));
    assert(!fstatat(d,"stack.sock",&node,AT_SYMLINK_NOFOLLOW) && S_ISSOCK(node.st_mode) &&
        (node.st_mode&07777)==0600);
    assert(!ohc_private_stack_endpoint_open(&e,d,dir));
    const int client=socket(AF_UNIX,SOCK_STREAM,0);assert(client>=0);
#ifdef __APPLE__
    addr.sun_len=sizeof(addr);
#endif
    assert(!connect(client,(struct sockaddr *)&addr,sizeof(addr)));
    /* The child has accepted this connection and holds it until X. Do not
     * race either the child entering accept() or its closing the peer. */
    assert(read(client,&token,1)==1 && token=='D');
#ifdef __APPLE__
    /* Also verify the live peer PID; production pins the audit incarnation. */
    pid_t peer=0;socklen_t peer_size=sizeof(peer);
    assert(!getsockopt(client,SOL_LOCAL,LOCAL_PEERPID,&peer,&peer_size) && peer==daemon);
#endif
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

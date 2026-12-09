#include "DemoDarwin.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <dlfcn.h>
#include <sys/un.h>

/* The SDK does not promise this symbol on iOS. Resolve the same ABI as
 * JobProbe.c and fail explicitly rather than bind a second listener. */
static int inherited_listener(void) {
    typedef int (*activate_fn)(const char *,int **,size_t *);
    activate_fn activate=(activate_fn)dlsym(RTLD_DEFAULT,"launch_activate_socket");
    if(!activate) {errno=ENOSYS;return -1;}
    size_t count=0;int *fds=NULL;
    int error=activate(OHC_DEMO_SOCKET_NAME,&fds,&count);
    int fd=!error && fds && count==1?fds[0]:-1;
    struct sockaddr_un addr={0};
    socklen_t n=sizeof(addr);
    int type=0,listening=0;socklen_t t=sizeof(type),l=sizeof(listening);
    struct stat node;
    const char *canonical="/private" OHC_DEMO_SOCKET;
    bool valid=fd>=0 && !getsockname(fd,(struct sockaddr *)&addr,&n) &&
        addr.sun_family==AF_UNIX && memchr(addr.sun_path,0,sizeof(addr.sun_path)) &&
        (!strcmp(addr.sun_path,OHC_DEMO_SOCKET) || !strcmp(addr.sun_path,canonical)) &&
        !lstat(OHC_DEMO_SOCKET,&node) && S_ISSOCK(node.st_mode) && node.st_uid==0 &&
        (node.st_mode&07777)==0666 &&
        !getsockopt(fd,SOL_SOCKET,SO_TYPE,&type,&t) && t==sizeof(type) && type==SOCK_STREAM &&
        !getsockopt(fd,SOL_SOCKET,SO_ACCEPTCONN,&listening,&l) && l==sizeof(listening) && listening==1;
    for(size_t i=0;fds && i<count;i++)if(!valid || fds[i]!=fd)close(fds[i]);
    free(fds);
    if(!valid) {errno=error?error:EPROTO;return -1;}
    return fd;
}

static void reject(int fd, int error) {
    ohc_demo_event event = {.stage = OHC_DEMO_STAGE_REJECTED, .error = error};
    (void)demo_send_event(fd, &event, NULL, demo_now() + 500);
    close(fd);
}

int main(int argc, char **argv) {
    (void)argv;
    if (argc != 1 || geteuid()) return 78;
    int directory = demo_state_directory();
    if (directory < 0) return 74;
    int lock = openat(directory, "launcher.lock", O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    struct stat st;
    if (lock < 0 || fstat(lock,&st) || !S_ISREG(st.st_mode) || st.st_uid!=0 ||
        st.st_nlink!=1 || (st.st_mode&07777)!=0600 || flock(lock, LOCK_EX | LOCK_NB)) return 75;
    int listener = inherited_listener();
    if (listener < 0 || demo_configure_fd(listener)) {
        fprintf(stderr,"DEMO_CHECKIN errno=%d\n",errno);return 78;
    }
    /* A previous Guard crash leaves intent pending. Recovery is a fixed Guard
     * invocation, never an App-provided path or effect list. */
    pid_t recovery = 0;
    const char *const repair[] = {OHC_DEMO_GUARD, "--recover", NULL};
    int start_error = demo_spawn(OHC_DEMO_GUARD, repair, NULL, 0, &recovery);
    if (start_error) { fprintf(stderr, "DEMO_RECOVERY_SPAWN errno=%d\n", start_error); return 74; }
    int status;
    if (demo_wait(&recovery, &status, demo_now() + 45000)) return 74;
    pid_t guard = 0;
    for (;;) {
        if (guard > 0) {
            pid_t exited = waitpid(guard, &status, WNOHANG);
            if (exited == guard) {
                guard = 0;
                /* Independently recover even if Guard died between its final
                 * journal write and response. Its fixed lock excludes peers. */
                if (!demo_spawn(OHC_DEMO_GUARD, repair, NULL, 0, &recovery) &&
                    demo_wait(&recovery, &status, demo_now() + 45000)) return 74;
            }
        }
        if (demo_poll(listener, POLLIN, demo_now() + 100) <= 0) continue;
        int fd = accept(listener, NULL, NULL);
        if (fd < 0) continue;
        if (demo_configure_fd(fd) || !demo_app_peer(fd)) { reject(fd, EPERM); continue; }
        if (guard > 0) { reject(fd, EBUSY); continue; }
        const char *const args[] = {OHC_DEMO_GUARD, NULL};
        demo_fd_map map = {fd, 3};
        int error = demo_spawn(OHC_DEMO_GUARD, args, &map, 1, &guard);
        if (error) { guard = 0; reject(fd, error); }
        else close(fd);
    }
}

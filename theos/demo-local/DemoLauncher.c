#include "DemoDarwin.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stddef.h>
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

#if defined(__APPLE__)
/* iPhoneOS SDKs can omit sys/proc_info.h. These are the LP64
 * PROC_PIDFDSOCKETINFO size and soi_options offset from XNU xnu-8020.140.41.
 * Check the SDK's layout when available and reject a different runtime size. */
enum { socket_info_flavor = 3, socket_info_size = 792, socket_options_offset = 188 };
_Static_assert(sizeof(void *) == 8, "Darwin socket info requires LP64");
#if __has_include(<sys/proc_info.h>)
#include <sys/proc_info.h>
_Static_assert(socket_info_flavor == PROC_PIDFDSOCKETINFO &&
    socket_info_size == sizeof(struct socket_fdinfo) &&
    socket_options_offset == offsetof(struct socket_fdinfo, psi.soi_options),
    "Darwin socket info layout changed");
#endif
#endif

static int check_listening(int fd, const char **stage) {
#if defined(__APPLE__)
    /* Darwin exposes the kernel's accept flag in proc info. Its getsockopt
     * does not implement SO_ACCEPTCONN. Inspect this process's own descriptor. */
    typedef int (*fdinfo_fn)(int,int,int,void *,int);
    *stage="listen-symbol";
    fdinfo_fn fdinfo=(fdinfo_fn)dlsym(RTLD_DEFAULT,"proc_pidfdinfo");
    if (!fdinfo) return ENOSYS;
    *stage="listen-probe";
    uint64_t info[socket_info_size / sizeof(uint64_t)]={0};
    errno=0;
    int size=fdinfo(getpid(),fd,socket_info_flavor,info,sizeof(info));
    if (size!=(int)sizeof(info)) return size<=0 && errno ? errno : EPROTO;
    uint16_t options;
    memcpy(&options,(const unsigned char *)info+socket_options_offset,sizeof(options));
    bool listening=(options & SO_ACCEPTCONN)!=0;
#else
    int value=0;
    socklen_t size=sizeof(value);
    *stage="listen-probe";
    if (getsockopt(fd,SOL_SOCKET,SO_ACCEPTCONN,&value,&size)) return errno;
    if (size!=sizeof(value)) return EPROTO;
    bool listening=value==1;
#endif
    *stage="not-listening";
    return listening ? 0 : EPROTO;
}

static bool address_matches(const struct sockaddr_un *address, socklen_t size,
    const char *path, const char *canonical) {
    size_t offset=offsetof(struct sockaddr_un,sun_path);
    if (size<=offset || size>sizeof(*address) || address->sun_family!=AF_UNIX) return false;
    size_t length=strnlen(address->sun_path,size-offset);
    return (length==strlen(path) && !memcmp(address->sun_path,path,length)) ||
        (length==strlen(canonical) && !memcmp(address->sun_path,canonical,length));
}

static int validate_listener(int fd, const char *path, const char *canonical, const char **stage) {
    struct sockaddr_un address={0};
    socklen_t size=sizeof(address);
    *stage="getsockname";
    if (getsockname(fd,(struct sockaddr *)&address,&size)) return errno;
    *stage="address";
    if (!address_matches(&address,size,path,canonical)) return EPROTO;
    struct stat node;
    *stage="lstat";
    if (lstat(path,&node)) return errno;
    *stage="socket-node";
    if (!S_ISSOCK(node.st_mode)) return EPROTO;
    *stage="socket-owner";
    if (node.st_uid!=0) return EPROTO;
    *stage="socket-mode";
    if ((node.st_mode&07777)!=0666) return EPROTO;
    int type=0;
    socklen_t type_size=sizeof(type);
    *stage="socket-type";
    if (getsockopt(fd,SOL_SOCKET,SO_TYPE,&type,&type_size)) return errno;
    if (type_size!=sizeof(type) || type!=SOCK_STREAM) return EPROTO;
    return check_listening(fd,stage);
}

/* The SDK does not promise this symbol on iOS. Resolve the same ABI as
 * JobProbe.c and fail explicitly rather than bind a second listener. */
static int inherited_listener(const char *path, const char *canonical, const char **stage) {
    typedef int (*activate_fn)(const char *,int **,size_t *);
    *stage="activation-symbol";
    activate_fn activate=(activate_fn)dlsym(RTLD_DEFAULT,"launch_activate_socket");
    if (!activate) { errno=ENOSYS; return -1; }
    size_t count=0;
    int *fds=NULL;
    *stage="activation";
    int error=activate(OHC_DEMO_SOCKET_NAME,&fds,&count);
    int fd=-1;
    if (!error) {
        *stage="activation-fds";
        if (fds && count==1 && fds[0]>=0) {
            fd=fds[0];
            error=validate_listener(fd,path,canonical,stage);
        } else {
            error=EPROTO;
        }
    }
    if (error) {
        for (size_t i=0;fds && i<count;i++) (void)close(fds[i]);
    }
    free(fds);
    if (error) { errno=error; return -1; }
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
    const char *checkin_stage;
    int listener = inherited_listener(OHC_DEMO_SOCKET,"/private" OHC_DEMO_SOCKET,&checkin_stage);
    if (listener < 0) {
        fprintf(stderr,"DEMO_CHECKIN stage=%s errno=%d\n",checkin_stage,errno);
        return 78;
    }
    if (demo_configure_fd(listener)) {
        fprintf(stderr,"DEMO_CHECKIN stage=fd-configure errno=%d\n",errno);
        close(listener);
        return 78;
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

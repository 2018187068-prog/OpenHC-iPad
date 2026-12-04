#define _DARWIN_C_SOURCE
#include <dlfcn.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

/* Remains a probe even when the public macOS ABI is found on the target.
 * No alternate evidence from inherited FDs, UID, PPID, CLI or environment. */
int main(int argc,char **argv) {
    (void)argv;
    if(argc!=1)return 64;
    typedef int (*activate_fn)(const char *,int **,size_t *);
    activate_fn activate=(activate_fn)dlsym(RTLD_DEFAULT,"launch_activate_socket");
    if(!activate){puts("NO_RADIO_JOB=unknown-symbol;EFFECTS=0");return 78;}
    int *fds=NULL;
    size_t count=0;
    int err=activate("OpenHCNoRadioOnce",&fds,&count);
    if(err){printf("NO_RADIO_JOB=checkin-rejected;ERROR=%d;EFFECTS=0\n",err);return 78;}
    static const char parent[]="/private/var/openhc-no-radio-once";
    static const char endpoint[]="/private/var/openhc-no-radio-once/job.sock";
    struct sockaddr_un addr={0};
    _Static_assert(sizeof(endpoint)<=sizeof(addr.sun_path),"probe socket path must fit sun_path");
    struct stat st;
    int type=0,listening=0;
    socklen_t size=sizeof(addr),tlen=sizeof(type),llen=sizeof(listening);
    int fd=count==1 && fds?fds[0]:-1;
    size_t address_size=offsetof(struct sockaddr_un,sun_path)+sizeof(endpoint);
    int expected=fd>=0 && !getsockname(fd,(struct sockaddr *)&addr,&size) &&
        (size==address_size || size==address_size-1) &&
        addr.sun_family==AF_UNIX && !memcmp(addr.sun_path,endpoint,sizeof(endpoint)) &&
        !getsockopt(fd,SOL_SOCKET,SO_TYPE,&type,&tlen) && tlen==sizeof(type) && type==SOCK_STREAM &&
        !getsockopt(fd,SOL_SOCKET,SO_ACCEPTCONN,&listening,&llen) && llen==sizeof(listening) && listening==1 &&
        !lstat(parent,&st) && S_ISDIR(st.st_mode) && st.st_uid==0 && (st.st_mode&07777)==0700 &&
        !lstat(endpoint,&st) && S_ISSOCK(st.st_mode) && st.st_uid==0 && (st.st_mode&07777)==0600;
    for(size_t i=0;fds && i<count;i++)(void)close(fds[i]);
    free(fds);
    puts(expected?"NO_RADIO_JOB=candidate-socket;AUTHORITY=unverified;EFFECTS=0":
        "NO_RADIO_JOB=unknown-socket;EFFECTS=0");
    return 78;
}

#include "DemoDarwin.h"
#include "../scan-owner/ScanPrivateStackClientAdmission.h"
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

/* Only the Guard's inherited socketpair is eligible. No listening endpoint
 * or replacement Owner connection is installed by this process. */
static bool current(int fd) {
    struct pollfd guard={3,POLLIN,0};
    return fd==4 && demo_parent_is(OHC_DEMO_GUARD) && poll(&guard,1,0)==0;
}
static ohc_private_stack_client_role role(int fd,void *context) {
    (void)context;
    return current(fd)?OHC_PRIVATE_STACK_OWNER:OHC_PRIVATE_STACK_DENIED;
}
static bool request(int fd,uint16_t type,uint16_t channel,const uint8_t *data,uint16_t length,void *context) {
    (void)context;
    return current(fd) && ohc_private_stack_scan_owner_request(type,channel,data,length);
}
int openhc_demo_daemon_prepare(void) {
    struct stat st;
    uid_t uid;gid_t gid;
    if(geteuid()!=0 || !demo_parent_is(OHC_DEMO_GUARD) ||
       fstat(4,&st) || !S_ISSOCK(st.st_mode) || getpeereid(4,&uid,&gid) || uid!=0 ||
       demo_configure_fd(3) || demo_configure_fd(4))return -1;
    return ohc_private_stack_client_admission_install_roles(role,request,NULL)?0:-1;
}

/* No AF_UNIX pathname limit applies to this storage-only directory. */
bool openhc_demo_storage(const char *directory) {
    char *fixed=realpath(OHC_DEMO_STATE "/stack",NULL);
    struct stat st;
    bool ok=directory && fixed && !strcmp(directory,fixed) && !lstat(directory,&st) &&
        S_ISDIR(st.st_mode) && st.st_uid==0 && (st.st_mode&07777)==0700;
    free(fixed);
    return ok;
}

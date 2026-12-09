#define _DARWIN_C_SOURCE 1
#define _POSIX_C_SOURCE 200809L
#include "../theos/scan-owner/ScanDevicePrivateStackRoot.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void) {
    assert(geteuid()==0);
    assert(!mkdir(OHC_DEVICE_STACK_PARENT,0700));
    int old=ohc_device_stack_open_root(true,false);
    assert(old>=0);
    assert(ohc_device_stack_open_root(false,true)<0);
    ohc_private_stack_session legacy={0},maintenance={0},reopened={0};
    ohc_private_stack_session_pin legacy_pin,maintenance_pin;
    assert(ohc_private_stack_session_create(&legacy,old,OHC_DEVICE_STACK_ROOT));
    assert(ohc_private_stack_session_export(&legacy,&legacy_pin));
    assert(ohc_device_stack_reopen_session(&reopened,&legacy_pin));
    assert(!strcmp(reopened.path,legacy.path));
    ohc_private_stack_session_release(&reopened);
    assert(!ohc_private_stack_parent_exclusive(old,NULL));

    int next=ohc_device_stack_open_root(true,true);
    assert(next>=0 && ohc_private_stack_parent_exclusive(next,NULL));
    assert(ohc_private_stack_session_create(&maintenance,next,OHC_DEVICE_STACK_MAINTENANCE_ROOT));
    assert(ohc_private_stack_session_export(&maintenance,&maintenance_pin));
    assert(!mkdirat(old,maintenance_pin.name,0700)); /* same basename, different inode */
    assert(ohc_device_stack_reopen_session(&reopened,&maintenance_pin));
    assert(!strcmp(reopened.path,maintenance.path) && reopened.inode==maintenance.inode);
    ohc_private_stack_session_release(&reopened);
    assert(!ohc_device_stack_reopen_session(&reopened,&legacy_pin)); /* ordinary exclusivity unchanged */
    ohc_private_stack_session_pin wrong=maintenance_pin;
    wrong.inode^=1;
    assert(!ohc_device_stack_reopen_session(&reopened,&wrong));
    wrong=maintenance_pin;wrong.name[28]='x';
    assert(!ohc_device_stack_reopen_session(&reopened,&wrong));
    const int arm=ohc_device_stack_open_root(true,OHC_STACK_ARM_RETRY);
    const char *arm_path=ohc_device_stack_root_path(OHC_STACK_ARM_RETRY);
    ohc_private_stack_session retry={0};
    ohc_private_stack_session_pin retry_pin;
    assert(arm>=0 && ohc_private_stack_parent_exclusive(arm,NULL));
    assert(ohc_private_stack_session_create(&retry,arm,arm_path));
    assert(ohc_private_stack_session_export(&retry,&retry_pin));
    assert(!mkdirat(next,retry_pin.name,0700));
    assert(ohc_device_stack_reopen_session(&reopened,&retry_pin));
    assert(!strcmp(reopened.path,retry.path) && reopened.inode==retry.inode);
    ohc_private_stack_session_release(&reopened);
    assert(!ohc_device_stack_reopen_session(&reopened,&maintenance_pin));
    assert(!unlinkat(next,retry_pin.name,AT_REMOVEDIR));
    assert(ohc_device_stack_reopen_session(&reopened,&maintenance_pin));
    ohc_private_stack_session_release(&reopened);
    assert(!ohc_device_stack_old_sessions_quiet()); /* competing entry under legacy */
    assert(!unlinkat(old,maintenance_pin.name,AT_REMOVEDIR));
    assert(ohc_device_stack_old_sessions_quiet());
    const int blocker=openat(retry.directory_fd,"stack.sock",O_WRONLY|O_CREAT|O_EXCL,0600);
    assert(blocker>=0 && !close(blocker));
    assert(!ohc_device_stack_old_sessions_quiet());
    assert(!unlinkat(retry.directory_fd,"stack.sock",0));
    assert(!fchmod(retry.directory_fd,0755));
    assert(!ohc_device_stack_old_sessions_quiet());
    assert(!fchmod(retry.directory_fd,0700));
    const int post=ohc_device_stack_open_root(true,OHC_STACK_POST_RELEASE);
    const char *post_path=ohc_device_stack_root_path(OHC_STACK_POST_RELEASE);
    ohc_private_stack_session post_session={0};
    ohc_private_stack_session_pin post_pin;
    assert(post>=0 && ohc_device_stack_post_release_ready());
    assert(ohc_private_stack_session_create(&post_session,post,post_path));
    assert(!ohc_device_stack_post_release_ready());
    assert(ohc_private_stack_session_export(&post_session,&post_pin));
    assert(ohc_device_stack_reopen_session(&reopened,&post_pin));
    assert(reopened.inode==post_pin.inode && ohc_device_stack_old_sessions_quiet());
    ohc_private_stack_session_release(&reopened);
    const pid_t child=fork();assert(child>=0);
    if(!child) {
        assert(!setuid(65534));
        assert(!ohc_device_stack_old_sessions_quiet());
        assert(ohc_device_stack_open_root(true,OHC_STACK_POST_RELEASE)<0);
        _exit(0);
    }
    int child_status;
    assert(waitpid(child,&child_status,0)==child && WIFEXITED(child_status) && !WEXITSTATUS(child_status));
    assert(ohc_private_stack_session_close_empty(&post_session));
    assert(!close(post) && !rmdir(post_path));
    assert(ohc_private_stack_session_close_empty(&retry));
    assert(!close(arm) && !rmdir(arm_path));
    assert(!symlink(OHC_DEVICE_STACK_MAINTENANCE_ROOT,arm_path));
    assert(ohc_device_stack_open_root(true,OHC_STACK_ARM_RETRY)<0);
    assert(!unlink(arm_path));
    assert(!mkdirat(next,"unexpected",0700));
    assert(!ohc_device_stack_reopen_session(&reopened,&maintenance_pin));
    assert(!unlinkat(next,"unexpected",AT_REMOVEDIR));
    assert(ohc_private_stack_session_close_empty(&maintenance));
    assert(!ohc_device_stack_reopen_session(&reopened,&maintenance_pin));
    struct stat retained;
    assert(!fstatat(old,legacy.name,&retained,AT_SYMLINK_NOFOLLOW) &&
        (uint64_t)retained.st_ino==legacy_pin.inode && (uint64_t)retained.st_dev==legacy_pin.device);
    assert(ohc_private_stack_parent_exclusive(old,legacy.name));
    assert(!close(next) && !rmdir(OHC_DEVICE_STACK_MAINTENANCE_ROOT));
    assert(!symlink(OHC_DEVICE_STACK_ROOT,OHC_DEVICE_STACK_MAINTENANCE_ROOT));
    assert(ohc_device_stack_open_root(true,true)<0);
    assert(ohc_device_stack_reopen_session(&reopened,&legacy_pin));
    assert(!strcmp(reopened.path,legacy.path));
    ohc_private_stack_session_release(&reopened);
    assert(!unlink(OHC_DEVICE_STACK_MAINTENANCE_ROOT));
    assert(ohc_private_stack_session_close_empty(&legacy));
    assert(!close(old) && !rmdir(OHC_DEVICE_STACK_ROOT) && !rmdir(OHC_DEVICE_STACK_PARENT));
    puts("P1_MAINTENANCE_NAMESPACE_POSIX_OK;PINNED_FOUR_ROOTS;POST_RELEASE_QUIET_AND_NONROOT_DENIED;LEGACY_RETAINED;COLLISIONS_AND_SYMLINK_DENIED");
}

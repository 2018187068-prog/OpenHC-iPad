#define _DARWIN_C_SOURCE 1
#define _GNU_SOURCE 1
#define _XOPEN_SOURCE 700
#include "../theos/scan-owner/ScanPrivateStackSession.h"
#include "../theos/scan-owner/ScanStartObserverReap.h"
#include <fcntl.h>
#include <stdlib.h>
#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Only the session implementation uses this symbol in the offline build. */
static bool fail_sync;
static unsigned sync_calls;
int ohc_test_session_fsync(int fd) {
    sync_calls++;
    if(!fail_sync)return fsync(fd);
    errno=EIO;
    return -1;
}

static void disposal_faults(int parent,const char *root) {
    struct {
        bool permitted;
        ohc_observer_exit exit_result;
        bool sync_error;
        bool removed;
        bool confirmed;
    } cases[]={
        {true,OHC_OBSERVER_EXIT_CLEAN,false,true,true},
        {false,OHC_OBSERVER_EXIT_CLEAN,false,false,false},
        {true,OHC_OBSERVER_EXIT_ABNORMAL,false,false,false},
        {true,OHC_OBSERVER_EXIT_UNCONFIRMED,false,false,false},
        {true,OHC_OBSERVER_EXIT_CLEAN,true,true,false},
    };
    for(size_t i=0;i<sizeof(cases)/sizeof(cases[0]);i++) {
        ohc_private_stack_session owned={0};
        assert(ohc_private_stack_session_create(&owned,parent,root));
        char name[sizeof(owned.name)];memcpy(name,owned.name,sizeof(name));
        const unsigned before=sync_calls;
        fail_sync=cases[i].sync_error;
        assert(ohc_start_observer_dispose_session(&owned,cases[i].permitted,cases[i].exit_result)==cases[i].confirmed);
        fail_sync=false;
        assert(!owned.active && owned.parent_fd==-1 && owned.directory_fd==-1);
        assert(sync_calls-before==(cases[i].removed?1u:0u));
        struct stat info;
        if(cases[i].removed)assert(fstatat(parent,name,&info,AT_SYMLINK_NOFOLLOW)<0 && errno==ENOENT);
        else {
            assert(!fstatat(parent,name,&info,AT_SYMLINK_NOFOLLOW) && S_ISDIR(info.st_mode));
            assert(!unlinkat(parent,name,AT_REMOVEDIR));
        }
    }
}

int main(void){
    char root[PATH_MAX];
    strcpy(root,"/tmp/ohc-private-session-test-XXXXXX");
    assert(mkdtemp(root));
    char canonical_root[PATH_MAX];assert(realpath(root,canonical_root));
    strcpy(root,canonical_root);
    char session[PATH_MAX],canonical[PATH_MAX],socket_path[PATH_MAX];
    assert(snprintf(session,sizeof(session),"%s/session",root)>0);
    assert(mkdir(session,0700)==0);
    assert(ohc_private_stack_session_resolve(session,canonical,sizeof(canonical),socket_path,sizeof(socket_path)));
    assert(!strcmp(canonical,session));
    char expected_socket[PATH_MAX];
    assert(snprintf(expected_socket,sizeof(expected_socket),"%s/stack.sock",session)>0);
    assert(!strcmp(socket_path,expected_socket));
    char too_small[1];
    assert(!ohc_private_stack_session_resolve(session,canonical,sizeof(canonical),too_small,sizeof(too_small)));

    char noncanonical[PATH_MAX];
    assert(snprintf(noncanonical,sizeof(noncanonical),"%s/./session",root)>0);
    assert(!ohc_private_stack_session_resolve(noncanonical,canonical,sizeof(canonical),socket_path,sizeof(socket_path)));

    assert(chmod(session,0755)==0);
    assert(!ohc_private_stack_session_resolve(session,canonical,sizeof(canonical),socket_path,sizeof(socket_path)));
    assert(chmod(session,0700)==0);

    char blocker[PATH_MAX];
    assert(snprintf(blocker,sizeof(blocker),"%s/stack.sock",session)>0);
    FILE *file=fopen(blocker,"w"); assert(file); assert(fclose(file)==0);
    assert(!ohc_private_stack_session_resolve(session,canonical,sizeof(canonical),socket_path,sizeof(socket_path)));
    assert(unlink(blocker)==0);

    assert(rmdir(session)==0);
    char linkpath[PATH_MAX];
    assert(snprintf(linkpath,sizeof(linkpath),"%s/link",root)>0);
    assert(symlink(root,linkpath)==0);
    assert(!ohc_private_stack_session_resolve(linkpath,canonical,sizeof(canonical),socket_path,sizeof(socket_path)));
    assert(unlink(linkpath)==0);
    int parent=open(root,O_RDONLY|O_DIRECTORY|O_CLOEXEC);assert(parent>=0);
    ohc_private_stack_session created={0};
    assert(ohc_private_stack_session_create(&created,parent,root));
    assert(created.active && created.directory_fd>=0 && created.inode!=0 && strlen(created.name)==28);
    assert(ohc_private_stack_session_resolve(created.path,canonical,sizeof(canonical),socket_path,sizeof(socket_path)));
    assert(ohc_private_stack_session_close_empty(&created));

    /* A leftover pairing/TLV artifact prevents removing the session directory. */
    assert(ohc_private_stack_session_create(&created,parent,root));
    char leftover[PATH_MAX];assert(snprintf(leftover,sizeof(leftover),"%s/unexpected",created.path)>0);
    FILE *residue=fopen(leftover,"w");assert(residue && !fclose(residue));
    char residue_session[PATH_MAX];strcpy(residue_session,created.path);
    assert(!ohc_private_stack_session_close_empty(&created));
    assert(!unlink(leftover) && !rmdir(residue_session));

    /* Refuse to remove a replacement entry even if it is another 0700 directory. */
    assert(ohc_private_stack_session_create(&created,parent,root));
    char moved[32]="attacker-moved";
    assert(!renameat(parent,created.name,parent,moved));
    assert(!mkdirat(parent,created.name,0700));
    char replaced_name[32];strcpy(replaced_name,created.name);
    assert(!ohc_private_stack_session_close_empty(&created));
    struct stat replaced;assert(!fstatat(parent,replaced_name,&replaced,AT_SYMLINK_NOFOLLOW) && S_ISDIR(replaced.st_mode));
    assert(!unlinkat(parent,replaced_name,AT_REMOVEDIR) && !unlinkat(parent,moved,AT_REMOVEDIR));
    disposal_faults(parent,root);
    assert(!close(parent));
    assert(rmdir(root)==0);
    puts("SCAN_PRIVATE_STACK_SESSION_OK;OFFLINE;NO_RADIO;RANDOM_SESSION;INODE_SAFE_EMPTY_CLEANUP");
    return 0;
}

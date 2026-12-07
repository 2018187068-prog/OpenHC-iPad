#define _DARWIN_C_SOURCE 1
#define _GNU_SOURCE 1
#define _XOPEN_SOURCE 700
#include "../theos/scan-owner/ScanPrivateStackSession.h"
#include "../theos/scan-owner/ScanPrivateStackSessionCreate.h"
#include <fcntl.h>
#include <stdlib.h>
#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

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
    assert(!close(parent));
    assert(rmdir(root)==0);
    puts("SCAN_PRIVATE_STACK_SESSION_OK;OFFLINE;NO_RADIO;RANDOM_SESSION;INODE_SAFE_EMPTY_CLEANUP");
    return 0;
}

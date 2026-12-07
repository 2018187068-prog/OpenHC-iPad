#define _DARWIN_C_SOURCE 1
#define _POSIX_C_SOURCE 200809L
#include "../theos/scan-owner/ScanPrivateStackSessionCreate.h"
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

int main(void) {
#ifdef __APPLE__
    char path[]="/private/tmp/ohc-stack-pin-XXXXXX";
#else
    char path[]="/tmp/ohc-stack-pin-XXXXXX";
#endif
    assert(mkdtemp(path));
    const int parent=open(path,O_RDONLY|O_DIRECTORY|O_CLOEXEC);assert(parent>=0);
    ohc_private_stack_session original={0}, reopened={0};
    ohc_private_stack_session_pin pin, wrong;
    assert(ohc_private_stack_parent_exclusive(parent,NULL));
    assert(ohc_private_stack_session_create(&original,parent,path));
    assert(ohc_private_stack_session_export(&original,&pin));
    assert(!ohc_private_stack_parent_exclusive(parent,NULL));
    assert(ohc_private_stack_parent_exclusive(parent,pin.name));
    assert(ohc_private_stack_session_reopen(&reopened,parent,path,&pin));
    ohc_private_stack_session_release(&reopened);
    wrong=pin;wrong.name[4]='/';
    assert(!ohc_private_stack_session_reopen(&reopened,parent,path,&wrong));
    wrong=pin;wrong.inode^=8;
    assert(!ohc_private_stack_session_reopen(&reopened,parent,path,&wrong));
    assert(!renameat(parent,pin.name,parent,"original"));
    assert(!symlinkat("original",parent,pin.name));
    assert(!ohc_private_stack_session_reopen(&reopened,parent,path,&pin));
    assert(!ohc_private_stack_parent_exclusive(parent,pin.name));
    assert(!unlinkat(parent,pin.name,0));
    assert(!mkdirat(parent,pin.name,0700));
    assert(!ohc_private_stack_session_reopen(&reopened,parent,path,&pin));
    assert(!ohc_private_stack_session_close_empty(&original));
    assert(!unlinkat(parent,pin.name,AT_REMOVEDIR));
    assert(!unlinkat(parent,"original",AT_REMOVEDIR));
    assert(ohc_private_stack_parent_exclusive(parent,NULL));
    assert(!close(parent) && !rmdir(path));
    puts("PRIVATE_STACK_SESSION_PIN_OK;EXCLUSIVE_NAMESPACE;REPLACEMENT_AND_SYMLINK_DENIED;NO_RADIO");
    return 0;
}

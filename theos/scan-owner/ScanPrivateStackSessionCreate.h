#ifndef OHC_SCAN_PRIVATE_STACK_SESSION_CREATE_H
#define OHC_SCAN_PRIVATE_STACK_SESSION_CREATE_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <sys/un.h>

enum { OHC_PRIVATE_STACK_SESSION_PATH_MAX=sizeof(((struct sockaddr_un *)0)->sun_path) };
typedef struct {
    int parent_fd,directory_fd;
    char name[32];
    char path[OHC_PRIVATE_STACK_SESSION_PATH_MAX];
    uint64_t device,inode;
    bool active;
} ohc_private_stack_session;
/* Zero-initialize the handle. Create a cryptographically unpredictable,
 * owner-only child beneath a trusted, already-open parent. The parent must be
 * canonical, same-owner, and not group/other-writable; its platform provisioner
 * must additionally ensure unauthorized same-UID processes cannot mutate it.
 * Caller-supplied names are never accepted. */
bool ohc_private_stack_session_create(ohc_private_stack_session *,int parent_fd,
    const char *canonical_parent);
/* Removes only this exact, still-empty directory, syncs its parent and closes
 * the pins. False means cleanup is unconfirmed, including a failed sync after
 * removal. The pin is consumed in either case. */
bool ohc_private_stack_session_close_empty(ohc_private_stack_session *);
/* Identity-only transfer. The receiver supplies the expected canonical
 * parent, never a child-supplied path, and acquires its own descriptor. */
typedef struct {
    uint64_t device,inode;
    char name[29];
} ohc_private_stack_session_pin;
bool ohc_private_stack_session_export(const ohc_private_stack_session *,ohc_private_stack_session_pin *);
bool ohc_private_stack_session_reopen(ohc_private_stack_session *,int parent_fd,
    const char *canonical_parent,const ohc_private_stack_session_pin *);
/* Only check the provisioner's dedicated namespace, never system /tmp. */
bool ohc_private_stack_parent_exclusive(int parent_fd,const char *allowed_name);
/* Drop a borrowed/reopened handle without removing any filesystem object. */
void ohc_private_stack_session_release(ohc_private_stack_session *);
#endif

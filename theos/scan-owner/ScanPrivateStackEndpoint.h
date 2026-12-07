#ifndef OHC_SCAN_PRIVATE_STACK_ENDPOINT_H
#define OHC_SCAN_PRIVATE_STACK_ENDPOINT_H
#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>

/* Candidate for a daemon-owned, non-activating Unix listener. The sealed
 * provisioner must create and pin a new 0700 session directory below a
 * trusted, non-replaceable ancestor. Same-UID writers must not be admitted.
 * The caller is the daemon process, not launchd or an App. */
typedef struct {
    int directory, listener;
    dev_t device;
    ino_t inode;
    bool active;
} ohc_private_stack_endpoint;
/* Fixed basename; refuses existing entries rather than replacing them.
 * directory is borrowed; canonical_directory names the same pinned inode. */
bool ohc_private_stack_endpoint_open(ohc_private_stack_endpoint *,int directory,
    const char *canonical_directory);
/* Same-daemon teardown. Removes only the original verified socket node. */
bool ohc_private_stack_endpoint_close(ohc_private_stack_endpoint *);
/* Observer side: borrow the same pinned directory. The sealed verifier
 * validates the socket peer against the authorized daemon incarnation,
 * within its existing absolute deadline, and does not take ownership.
 * A returned fd is owned, nonblocking and CLOEXEC; state/power is not inferred. */
int ohc_private_stack_endpoint_probe(int directory,const char *canonical_directory,
    bool (*verify_peer)(int,void *),void *context);
/* Original Owner: require the exact listener inode independently witnessed
 * before BOUND, as well as the authenticated daemon incarnation. */
int ohc_private_stack_endpoint_connect_pinned(int directory,const char *canonical_directory,
    uint64_t listener_inode,bool (*verify_peer)(int,void *),void *context);
#endif

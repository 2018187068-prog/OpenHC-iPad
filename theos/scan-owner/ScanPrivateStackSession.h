#ifndef OHC_PRIVATE_STACK_SESSION_H
#define OHC_PRIVATE_STACK_SESSION_H
#include <stdbool.h>
#include <stddef.h>
/* Resolve an already-created canonical session directory and construct its
 * fixed stack.sock path only after owner/mode/inode and absence checks. */
bool ohc_private_stack_session_resolve(const char *directory,
    char *canonical_directory,size_t canonical_capacity,
    char *socket_path,size_t socket_capacity);
#endif

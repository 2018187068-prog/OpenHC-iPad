#ifndef OHC_INERT_PROCESS_H
#define OHC_INERT_PROCESS_H
#include <stdatomic.h>
#include "InertWire.h"
enum { ID_PASS, ID_REJECT, ID_CANCEL_NO_CHILD, ID_FENCED, ID_SPAWN_FAILED,
       ID_CANCEL_EOF_REAPED, ID_CANCEL_FORCED_REAP, ID_CANCEL_OTHER_REAP };
enum { ID_CHILD_EOF_WHILE_HELD=3 };
/* Application-private directory FD. Only the diagnostic app calls this. */
int id_run(int dir,const char *child,const uint8_t nonce[ID_NONCE],uint64_t generation,
           int64_t start,const atomic_bool *cancel,int *spawnError,
           void (*staged)(void *),void *context);
int64_t id_now(void);
int id_child(int fd);
#endif

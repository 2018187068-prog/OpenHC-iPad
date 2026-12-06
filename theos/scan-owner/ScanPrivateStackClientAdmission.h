#ifndef OHC_PRIVATE_STACK_CLIENT_ADMISSION_H
#define OHC_PRIVATE_STACK_CLIENT_ADMISSION_H
#include <stdbool.h>
/* BTdaemon accepts no clients unless an authenticated Guard-owned provider
 * is explicitly installed for this process/session. */
typedef bool (*ohc_private_stack_client_validator)(int fd,void *context);
bool ohc_private_stack_client_admission_install(ohc_private_stack_client_validator,void *context);
bool ohc_private_stack_client_admission_allows(int fd);
#endif

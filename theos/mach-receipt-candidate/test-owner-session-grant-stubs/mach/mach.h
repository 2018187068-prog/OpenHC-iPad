#pragma once
#ifndef OHC_OWNER_GRANT_POSIX_TEST
#error Test-only audit-token ABI shim. Do not link this as a Mach transport.
#endif
#include <stdint.h>
typedef struct { uint32_t val[8]; } audit_token_t;
typedef uint32_t mach_port_t;
typedef int32_t mach_msg_id_t;

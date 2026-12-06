#ifndef OHC_PRIVATE_STACK_CLIENT_ADMISSION_H
#define OHC_PRIVATE_STACK_CLIENT_ADMISSION_H
#include <stdbool.h>
#include <stdint.h>
/* BTdaemon accepts no clients unless an authenticated Guard-owned provider
 * is explicitly installed for this process/session. */
typedef bool (*ohc_private_stack_client_validator)(int fd,void *context);
/* Revalidate the exact original session, role and deadline on every request,
 * including retries. An observer role may allow only packet type 1, channel 0,
 * payload {0x01,0xf4,0x00} (GET_STATE). No provider is installed by this module. */
typedef bool (*ohc_private_stack_request_validator)(int fd,uint16_t packet_type,
    uint16_t channel,const uint8_t *payload,uint16_t length,void *context);
bool ohc_private_stack_client_admission_install_guarded(ohc_private_stack_client_validator,
    ohc_private_stack_request_validator,void *context);
bool ohc_private_stack_client_request_allows(int fd,uint16_t packet_type,
    uint16_t channel,const uint8_t *payload,uint16_t length);
/* Compatibility admission-only installation. Requests remain denied. */
bool ohc_private_stack_client_admission_install(ohc_private_stack_client_validator,void *context);
bool ohc_private_stack_client_admission_allows(int fd);
#endif

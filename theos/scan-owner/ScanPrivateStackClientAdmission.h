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
typedef enum {
    OHC_PRIVATE_STACK_DENIED,
    OHC_PRIVATE_STACK_OBSERVER,
    OHC_PRIVATE_STACK_OWNER
} ohc_private_stack_client_role;
/* The sealed provider authenticates the immutable peer incarnation and the
 * original Guard/session/issuer/deadline. A role supplied by the client or
 * derived only from PID, UID or path is insufficient. Serial run-loop only.
 * Observer requests and events are restricted by this module itself. */
typedef ohc_private_stack_client_role (*ohc_private_stack_role_validator)(int fd,void *context);
bool ohc_private_stack_client_admission_install_roles(ohc_private_stack_role_validator,
    ohc_private_stack_request_validator owner_requests,void *context);
ohc_private_stack_client_role ohc_private_stack_client_role_for(int fd);
#ifdef OHC_START_BTDAEMON_POLICY
bool ohc_private_stack_scan_owner_request(uint16_t type,uint16_t channel,const uint8_t *payload,uint16_t length);
#endif
bool ohc_private_stack_observer_request(uint16_t type,uint16_t channel,
    const uint8_t *payload,uint16_t length);
bool ohc_private_stack_observer_event(uint16_t type,uint16_t channel,
    const uint8_t *payload,uint16_t length);
bool ohc_private_stack_client_admission_install_guarded(ohc_private_stack_client_validator,
    ohc_private_stack_request_validator,void *context);
bool ohc_private_stack_client_request_allows(int fd,uint16_t packet_type,
    uint16_t channel,const uint8_t *payload,uint16_t length);
/* Compatibility admission-only installation. Requests remain denied. */
bool ohc_private_stack_client_admission_install(ohc_private_stack_client_validator,void *context);
bool ohc_private_stack_client_admission_allows(int fd);
#endif

#ifndef OHC_SCAN_OWNER_EXEC_CONFIG_H
#define OHC_SCAN_OWNER_EXEC_CONFIG_H
#include "ScanConfigRecordFD.h"
#include "ScanNativeGuardProvision.h"
#include "ScanRecoveryJournal.h"
#include "ScanPrivateStackPeerIdentity.h"
#include "ScanPrivateStackSessionCreate.h"
#include "../mach-receipt-candidate/StartTrustPolicy.h"

#define OHC_OWNER_EXEC_CONFIG_VERSION 2u

/* Private ABI shared by Guard and Owner from the same build. The digest pins
 * the signed policy's Keychain asset. The record is the original v1 derivative
 * retained by the authenticated Guard, not the Keychain asset itself. */
typedef struct {
    uint32_t version, record_size;
    uint64_t deadline_ns;
    ohc_guard_provision_pins pins;
    uint8_t receiver_config_digest[OHC_START_CONFIG_DIGEST_SIZE];
    struct {uint64_t device, inode;} roles[3];
    ohc_private_stack_session_pin stack_session;
    ohc_private_stack_peer_identity stack_daemon;
    uint64_t stack_endpoint_inode;
} ohc_owner_exec_config_header;

bool ohc_device_guard_owner_config_offer(ohc_native_authority *,const ohc_recovery_journal *,
    ohc_owner_exec_config_header *,const uint8_t owner_hash[OHC_START_CDHASH_SIZE],
    const ohc_private_stack_peer_identity *stack_daemon,const ohc_config_record **);
bool ohc_owner_exec_receive_config(int fd,ohc_owner_exec_config_header *,ohc_config_record *,ohc_private_stack_peer_identity *,ohc_private_stack_peer_identity *);
/* Consumes fd even on failure. No binding is exposed until private BOUND. */
ohc_native_authority *ohc_device_owner_import(int fd);
/* Copies only the original signed asset digest, never the receiver record.
 * Denies before BOUND/release, on binding change, or after record consumption. */
bool ohc_device_owner_config_digest(ohc_native_authority *,const ohc_native_binding *,uint8_t *digest);
void ohc_device_owner_custody_close(void);
#endif

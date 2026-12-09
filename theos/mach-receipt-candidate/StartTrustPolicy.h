#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Device Start image policy, not a Start grant. A pin identifies a role's
 * image only when compared with an independently obtained kernel audit token.
 * An actual grant also requires the original process incarnation and custody. */
typedef enum {
    OHC_START_UI, OHC_START_ISSUER, OHC_START_LAUNCHER, OHC_START_GUARD,
    OHC_START_OWNER, OHC_START_OBSERVER, OHC_START_BTDAEMON, OHC_START_ROLE_COUNT
} ohc_start_image_role;
enum { OHC_START_CDHASH_SIZE=20,
    OHC_START_POLICY_BODY_SIZE=16+OHC_START_ROLE_COUNT*OHC_START_CDHASH_SIZE,
    OHC_START_CONFIG_DIGEST_SIZE=32,
    OHC_START_POLICY_CONFIG_BODY_SIZE=OHC_START_POLICY_BODY_SIZE+OHC_START_CONFIG_DIGEST_SIZE,
    OHC_START_PRESENTATION_SIZE=68, /* two SHA-256 commitments and two BE16 dimensions */
    OHC_START_POLICY_PRESENTATION_BODY_SIZE=OHC_START_POLICY_CONFIG_BODY_SIZE+OHC_START_PRESENTATION_SIZE,
    OHC_START_MEDIA_RECORD_SIZE=54,
    OHC_START_POLICY_MEDIA_BODY_SIZE=OHC_START_POLICY_PRESENTATION_BODY_SIZE+OHC_START_MEDIA_RECORD_SIZE,
    OHC_START_CONTROLLER_DIGEST_SIZE=32,
    OHC_START_POLICY_CONTROLLER_BODY_SIZE=OHC_START_POLICY_MEDIA_BODY_SIZE+OHC_START_CONTROLLER_DIGEST_SIZE,
    OHC_START_POLICY_MAX_SIZE=OHC_START_POLICY_CONTROLLER_BODY_SIZE+72 };
typedef struct {
    int32_t screen_width, screen_height, video_width, video_height, fps, dpi, gop, bitrate, device_type;
} ohc_start_media_parameters;
typedef struct {
    uint64_t epoch;
    uint8_t hash[OHC_START_ROLE_COUNT][OHC_START_CDHASH_SIZE];
    uint8_t receiver_config_digest[OHC_START_CONFIG_DIGEST_SIZE];
    uint8_t media_peer[32],media_profile[32];
    uint16_t video_width,video_height;
    /* Populated by OHCST005 and OHCST006 with a canonical touch profile. */
    ohc_start_media_parameters media;
    bool has_media_parameters;
    uint8_t receiver_controller_digest[OHC_START_CONTROLLER_DIGEST_SIZE];
    bool has_receiver_controller;
    uint8_t signed_body_digest[32];
} ohc_start_trust_policy;

/* P-256/SHA-256 detached signature covers the format tag, big-endian
 * deployment epoch and the ordered, distinct nonzero CDHashes above. The
 * OHCST004 through OHCST006 reserve a zero slot for the legacy issuer. The
 * OHCST002 body also includes the receiver configuration digest. The verification
 * key and exact epoch are compiled into the role executables, not provided
 * by the peer, IPC, or manifest. On denial out is zero, never stale. */
bool ohc_start_trust_policy_verify(const uint8_t *,size_t,ohc_start_trust_policy *out);
/* Image-only policies carry a zero digest and cannot authorize device Start. */
bool ohc_start_trust_policy_has_receiver_config(const ohc_start_trust_policy *);
/* Match the raw local address against a verified policy and any fixed build pin.
 * Legacy policies require a fixed pin at device-binding entry points. */
bool ohc_start_trust_policy_matches_controller(const ohc_start_trust_policy *,
    const uint8_t address[6],const char *fixed_pin);
typedef enum {
    OHC_START_POLICY_LOADED,
    OHC_START_POLICY_MISSING,
    OHC_START_POLICY_UNREADABLE,
    OHC_START_POLICY_INVALID
} ohc_start_policy_load_result;
/* No caller-selected path or fallback to diagnostic policy. A diagnostic
 * result grants no authority; only LOADED yields a policy. */
ohc_start_policy_load_result ohc_start_trust_policy_load_checked(ohc_start_trust_policy *out);
bool ohc_start_trust_policy_load(ohc_start_trust_policy *out);

/* Fixed release-key authorization for a one-shot successor. Current boot and
 * monotonic window are sampled locally at reservation and again at offer. */
typedef enum {
    OHC_MAINTENANCE_DENIED, OHC_MAINTENANCE_VALID, OHC_MAINTENANCE_EXPIRED
} ohc_start_maintenance_status;
ohc_start_maintenance_status ohc_start_trust_maintenance_verify(const void *policy,const uint8_t *ticket,size_t length,
    const uint8_t *journal,size_t journal_length);
ohc_start_maintenance_status ohc_start_trust_arm_retry_verify(const void *policy,const uint8_t *ticket,size_t length,
    const uint8_t *evidence,size_t evidence_length);
ohc_start_maintenance_status ohc_start_trust_post_release_verify(const void *policy,const uint8_t *ticket,size_t length,
    const uint8_t *evidence,size_t evidence_length);
bool ohc_start_maintenance_clock(char boot[37],uint64_t *monotonic_ms);

/* Detached preservation authorization over the old ticket and exact directory pins. */
enum { OHC_PRESERVE_BODY_SIZE=101, OHC_PRESERVE_MAX_SIZE=173 };
bool ohc_start_trust_preservation_verify(const uint8_t *,size_t,const uint8_t *,size_t);

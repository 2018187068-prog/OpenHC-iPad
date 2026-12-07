#include "ScanStartDevicePlatform.h"
#include "ScanPrivateStackPeerIdentity.h"
#include <stdlib.h>
#include <string.h>

/* Retained facts for the original request. Only bind may issue authority. */
struct ohc_start_device_platform {
    ohc_private_stack_peer_identity caller;
    ohc_start_trust_policy policy;
};

ohc_start_device_platform *ohc_start_device_platform_pin(const ohc_start_trust_policy *policy,
    const audit_token_t *ui,ohc_start_device_profile *out) {
    if(!out)return NULL;
    *out=(ohc_start_device_profile){0};
    if(!policy || !ui || !policy->video_width || !policy->video_height)return NULL;
    ohc_private_stack_peer_identity caller={0};
    if(!ohc_private_stack_identity_from_token(ui->val,&caller) ||
       memcmp(caller.code_hash,policy->hash[OHC_START_UI],sizeof(caller.code_hash)))return NULL;
    ohc_start_device_platform *platform=calloc(1,sizeof(*platform));
    if(!platform)return NULL;
    platform->caller=caller;
    platform->policy=*policy;
    memcpy(out->peer,policy->media_peer,sizeof(out->peer));
    memcpy(out->profile,policy->media_profile,sizeof(out->profile));
    out->width=policy->video_width;
    out->height=policy->video_height;
    return platform;
}

void ohc_start_device_platform_close(ohc_start_device_platform *platform) {
    free(platform);
}

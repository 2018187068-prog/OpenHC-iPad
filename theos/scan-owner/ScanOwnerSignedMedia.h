#pragma once
#import <OpenHCBridge/OpenHCBridge.h>
#include "../mach-receipt-candidate/StartTrustPolicy.h"

/* Construct from media parameters already verified against the signed policy. */
OHCBHiSightConfig * _Nullable ohc_owner_signed_media_profile(const ohc_start_media_parameters * _Nonnull);
bool ohc_owner_media_profile_matches(OHCBHiSightConfig * _Nullable, const uint8_t * _Nonnull);

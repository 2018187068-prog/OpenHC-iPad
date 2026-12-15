#pragma once
#include <stdbool.h>

/* Fixed MobileWiFi discovery operation used by Showcase. Return only whether
 * the call was made; the AP and station still require independent observation. */
bool demo_hotspot_discovery_available(void);
bool demo_hotspot_discovery(bool enabled);
void demo_hotspot_discovery_pump(void);
/* Test-only radio perturbation; returns false only when MobileWiFi is unavailable. */
bool demo_hotspot_test_disassociate_current_network(void);

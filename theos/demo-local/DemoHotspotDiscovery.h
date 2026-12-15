#pragma once
#include <stdbool.h>

/* Fixed MobileWiFi discovery operation used by Showcase. Return only whether
 * the call was made; the AP and station still require independent observation. */
bool demo_hotspot_discovery_available(void);
bool demo_hotspot_discovery(bool enabled);
void demo_hotspot_discovery_pump(void);
/* Reports whether the disassociate call was made. No current network is a
 * no-op. Returns false only when the MobileWiFi operation is unavailable. */
bool demo_hotspot_disassociate_current_network(bool *attempted);

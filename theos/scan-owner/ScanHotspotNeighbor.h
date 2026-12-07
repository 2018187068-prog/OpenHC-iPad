#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* IPv4 is in network order. Match one fresh dynamic neighbor on the pinned
 * hotspot interface. A cache entry is only corroborating evidence and must
 * be paired with live AP association and scoped socket checks. */
bool ohc_hotspot_neighbor_matches(unsigned interface_index,uint32_t ipv4,const uint8_t station[6]);

#ifdef OHC_HOTSPOT_NEIGHBOR_TEST
bool ohc_hotspot_neighbor_scan(const void *,size_t,unsigned,uint32_t,const uint8_t *,int64_t);
#endif

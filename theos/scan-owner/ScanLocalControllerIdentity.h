#pragma once
#include <stdbool.h>
#include <stdint.h>

/* Privileged pre-effect observation only. Returns six bytes in display order.
 * No controller command, power operation, or pathname fallback. */
bool ohc_owner_read_local_bd_addr(uint8_t address[static 6]);

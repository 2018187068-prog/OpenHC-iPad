/* Copied from the OpenHC P1 controller probe at e56cc3610ebf384ab2b1a6096a832127d9977a30. */
#pragma once
#include <stdbool.h>
#include <stdint.h>

/* Privileged pre-effect observation only. Returns six bytes in display order.
 * No controller command, power operation, or pathname fallback. */
bool ohc_owner_read_local_bd_addr(uint8_t address[static 6]);

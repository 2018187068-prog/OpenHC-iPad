#ifndef OHC_PRIVATE_STACK_GUARD_CHANNEL_H
#define OHC_PRIVATE_STACK_GUARD_CHANNEL_H
#include <stdbool.h>
/* Borrow only inherited fd3. Require a same-UID parent peer and a connected
 * stream. These are custody checks; the sealed launcher still supplies code
 * identity and authority. No path or external socket can construct a Guard. */
bool ohc_private_stack_guard_channel_adopt(int fd);
/* EOF, unexpected input, or any error cancels. EAGAIN is the live idle state. */
bool ohc_private_stack_guard_channel_live(int fd);
#endif

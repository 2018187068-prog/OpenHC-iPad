#ifndef OHC_PRIVATE_STACK_GUARD_CHANNEL_H
#define OHC_PRIVATE_STACK_GUARD_CHANNEL_H
#include <stdbool.h>
/* Borrow only inherited fd3. Require a same-UID parent peer and a connected
 * stream. These are custody checks; the sealed launcher still supplies code
 * identity and authority. No path or external socket can construct a Guard. */
bool ohc_private_stack_guard_channel_adopt(int fd);
/* One fixed exec-readiness byte to the original Guard, before issuer
 * provisioning. It only permits identity capture, never authorizes work or
 * claims an endpoint/controller state. Nonblocking, with SIGPIPE suppressed.
 * After R the provisioning phase owns input; use live() again only once
 * that protocol has consumed its message. EOF remains a provisioning failure. */
bool ohc_private_stack_guard_channel_ready(int fd);
/* EOF, unexpected input, or any error cancels. EAGAIN is the live idle state. */
bool ohc_private_stack_guard_channel_live(int fd);
#endif

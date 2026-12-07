#pragma once
#define OHC_DEVICE_STACK_PARENT "/private/var/run"
#define OHC_DEVICE_STACK_NAME "openhc-p1"
#ifndef OHC_DEVICE_STACK_ROOT
#define OHC_DEVICE_STACK_ROOT OHC_DEVICE_STACK_PARENT "/" OHC_DEVICE_STACK_NAME
#endif
#ifndef OHC_DEVICE_STACK_DAEMON
#define OHC_DEVICE_STACK_DAEMON "/var/jb/usr/libexec/openhc-owner-candidate/OpenHC-BTdaemon-candidate"
#endif
/* Root-only, private volatile namespace. No path is supplied by the App.
 * Only the transaction Launcher is allowed to create it. */
#include <stdbool.h>
int ohc_device_stack_open_root(bool create);

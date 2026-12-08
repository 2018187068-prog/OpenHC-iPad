#pragma once
/* On the target iPad, /private/var/run is writable by the daemon group. */
#ifndef OHC_DEVICE_STACK_PARENT
#define OHC_DEVICE_STACK_PARENT "/private/var"
#endif
#ifndef OHC_DEVICE_STACK_NAME
#define OHC_DEVICE_STACK_NAME "openhc-p1"
#endif
#define OHC_DEVICE_STACK_MAINTENANCE_NAME "openhc-p1-maint"
#define OHC_DEVICE_STACK_MAINTENANCE_ROOT OHC_DEVICE_STACK_PARENT "/" OHC_DEVICE_STACK_MAINTENANCE_NAME
#ifndef OHC_DEVICE_STACK_ROOT
#define OHC_DEVICE_STACK_ROOT OHC_DEVICE_STACK_PARENT "/" OHC_DEVICE_STACK_NAME
#endif
#ifndef OHC_DEVICE_STACK_DAEMON
#define OHC_DEVICE_STACK_DAEMON "/var/jb/usr/libexec/openhc-owner-candidate/OpenHC-BTdaemon-candidate"
#endif
/* Root-only, private session namespace. No path is supplied by the App.
 * Only the transaction Launcher is allowed to create it. */
#include "ScanPrivateStackSessionCreate.h"
int ohc_device_stack_open_root(bool create,bool maintenance);
int ohc_device_stack_open_preservation_archive(void);
/* After role authentication, reopen the exact transferred pin in one fixed
 * namespace. A basename alone never selects a directory. */
bool ohc_device_stack_reopen_session(ohc_private_stack_session *,const ohc_private_stack_session_pin *);

#ifndef OHC_DEMO_CLIENT_H
#define OHC_DEMO_CLIENT_H
#include "DemoLocal.h"
#include "DemoNetworkInput.h"
#include "DemoStartAdmission.h"

/* Use one serialized I/O executor (not the UIKit main thread for reads).
 * Start returns a new socket or -1/errno. There is no implicit restart.
 * Stop sends cancellation; keep reading until IDLE/RECOVERY_REQUIRED/EOF.
 * Closing the socket also cancels. Close every returned descriptor once. */
int ohc_demo_client_start(void);
/* Supplies one explicit snapshot over the existing authenticated Start socket.
 * Optional admission must be claimed immediately before the Start frame. */
int ohc_demo_client_start_with_network(const demo_network_input *, demo_start_admission *);
int ohc_demo_client_start_hotspot_test(demo_start_admission *);
int ohc_demo_client_stop(int session);
/* Return 1/event, 0/EOF, -1/errno. owner_fds output is {-1,-1} unless the
 * same event transfers [control, media]. OWNER_CONNECTED is NOT FE35 ready;
 * display QR/PIN only from the existing Owner PAIRING publication. */
int ohc_demo_client_read(int session, ohc_demo_event *event, int owner_fds[2], int timeout_ms);
#endif

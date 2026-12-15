#ifndef OHC_DEMO_LOCAL_H
#define OHC_DEMO_LOCAL_H
#include <stdbool.h>
#include <stdint.h>
#include "../scan-owner/ScanVideoChannel.h"

#define OHC_DEMO_BIN "/var/jb/usr/libexec/openhc-demo-v1/"
#define OHC_DEMO_LAUNCHER OHC_DEMO_BIN "openhc-demo-launcher"
#define OHC_DEMO_GUARD OHC_DEMO_BIN "openhc-demo-guard"
#define OHC_DEMO_OBSERVER OHC_DEMO_BIN "openhc-demo-observer"
#define OHC_DEMO_OWNER OHC_DEMO_BIN "openhc-demo-owner"
#define OHC_DEMO_DAEMON OHC_DEMO_BIN "OpenHC-BTdaemon"
#define OHC_DEMO_APP "/var/jb/Applications/OpenHCDemo.app/OpenHCDemo"
#define OHC_DEMO_APP_ID "org.openhc.demo-v1"
#define OHC_DEMO_SOCKET "/var/run/openhc-demo-v1.sock"
#define OHC_DEMO_SOCKET_NAME "Control"
#define OHC_DEMO_STATE "/var/jb/var/db/openhc-demo-v1"

/* Shared by the production Guard and platform-independent request fixtures. */
static inline bool demo_command_allowed(bool authenticated_peer,char expected,char received) {
    return authenticated_peer && received==expected;
}

/* Local IPC only. Desktop/phone protocols are not routed through this channel. */
typedef enum {
    OHC_DEMO_STAGE_CHECKING = 1, OHC_DEMO_STAGE_JOURNAL,
    OHC_DEMO_STAGE_UNLOAD_DAEMON, OHC_DEMO_STAGE_UNLOAD_TOOL,
    OHC_DEMO_STAGE_RELEASE_CHECK, OHC_DEMO_STAGE_DAEMON,
    OHC_DEMO_STAGE_OWNER, OHC_DEMO_STAGE_OWNER_CONNECTED,
    OHC_DEMO_STAGE_STOPPING, OHC_DEMO_STAGE_PRIVATE_OFF,
    OHC_DEMO_STAGE_LOAD_TOOL, OHC_DEMO_STAGE_LOAD_DAEMON,
    OHC_DEMO_STAGE_BASELINE_CHECK, OHC_DEMO_STAGE_IDLE,
    OHC_DEMO_STAGE_RECOVERY_REQUIRED, OHC_DEMO_STAGE_REJECTED,
    OHC_DEMO_STAGE_UNLOAD_LE, OHC_DEMO_STAGE_LOAD_LE, OHC_DEMO_STAGE_START_LE,
    OHC_DEMO_STAGE_NEARBY_CONFIG, OHC_DEMO_STAGE_HOTSPOT_OFF,
    OHC_DEMO_STAGE_HOTSPOT_TEST_REQUESTED, OHC_DEMO_STAGE_HOTSPOT_TEST_STATUS
} ohc_demo_stage;

typedef enum {
    DEMO_TEST_BRIDGE_UNKNOWN, DEMO_TEST_BRIDGE_MISSING, DEMO_TEST_BRIDGE_DOWN,
    DEMO_TEST_BRIDGE_NO_IPV4, DEMO_TEST_BRIDGE_READY
} demo_test_bridge;

typedef enum {
    DEMO_TEST_RADIO_UNSAMPLED, DEMO_TEST_RADIO_READY, DEMO_TEST_RADIO_FAILED,
    DEMO_TEST_RADIO_UNAVAILABLE
} demo_test_radio;

/* HOTSPOT_TEST_STATUS child_status: bridge, MIS and radio outcome, low to high. */
#define DEMO_TEST_STATUS_MIS_SHIFT 8
#define DEMO_TEST_STATUS_RADIO_SHIFT 16

typedef struct {
    uint32_t stage;
    int32_t error;        /* errno-style value; zero on a successful transition */
    int32_t child_status; /* wait status, Owner Keychain OSStatus, or Nearby denial code */
    uint32_t reserved;
    ohc_video_binding video; /* valid ONLY with OWNER_CONNECTED and two fds */
} ohc_demo_event;
#endif

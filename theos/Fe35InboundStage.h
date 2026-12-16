#ifndef OHC_FE35_INBOUND_STAGE_H
#define OHC_FE35_INBOUND_STAGE_H
#include <string.h>

/* Private Demo bridge metadata in the otherwise unused SEND_FRAME channel slot.
 * Negative so it cannot be mistaken for an RFCOMM or Nearby channel. */
enum { OHC_FE35_SEND_PREAUTH_WIFI_BUSY = -1 };

/* Append-only wire codes for the private Demo Owner/Guard channel. */
enum { OHC_FE35_STAGE_TAG = 0x80, OHC_FE35_PACKET_META_SIZE = 6 };
static const char *const ohc_fe35_inbound_stages[] = {
    "UNCLASSIFIED", "GUARD", "CONNECT", "STATE", "RFCOMM_LISTEN", "RFCOMM_CHANNELS_BUSY",
    "FE35_SDP", "INCOMING_TIMEOUT", "INCOMING_EVENT_REJECTED",
    "INCOMING_EVENT_SHAPE", "INCOMING_CID_INVALID", "RFCOMM_ACCEPT",
    "INCOMING_OPEN", "OPEN_EVENT_REJECTED", "ACCEPT_FAILED",
    "INCOMING_OPEN_PROFILE", "BRIDGE_START", "CONTROL_STREAM",
    "BRIDGE_TICK_FAILED", "HANDSHAKE_TIMEOUT", "CONTROL_PACKET_REJECTED",
    "CONTROL_IO", "CONTROL_PACKET_SHAPE", "BRIDGE_FEED_FAILED",
    "BRIDGE_EVENT_INVALID", "BRIDGE_EVENT_DISPATCH", "AUTH_STREAM",
    "CONTROL_DISCONNECTED_EARLY", "SESSION_DEADLINE",
    "WIFI_AUTH_RELEASE", "WIFI_NEGOTIATION_TCP", "AUTHENTICATED_ENDPOINT_INVALID",
    "LOCAL_CONTROLLER_ADDRESS", "INCOMING_PACKET_ENVELOPE_REJECTED",
    "INCOMING_EVENT_CODE_REJECTED", "INCOMING_EVENT_LENGTH_REJECTED",
    "OPEN_EVENT_CODE_REJECTED", "OPEN_RESULT_FAILED",
    "OPEN_EVENT_LENGTH_REJECTED", "OPEN_PACKET_ENVELOPE_REJECTED", "INCOMING_OPEN_CLOSED",
    "AUTH_WAIT_INCOMING", "AUTH_WAIT_OPEN", "AUTH_EXCHANGE", "AUTH_INCOMING_PACKET_REJECTED",
    "AUTH_OPEN_PACKET_REJECTED", "AUTH_DATA_PACKET_REJECTED",
    "WIFI_AUTH_CLOSE_WAIT", "WIFI_AUTH_CLOSE_PACKET_REJECTED", "WIFI_AUTH_LISTENER_RELEASE",
    "WIFI_AUTH_COMMIT",
    "WIFI_BEGIN", "WIFI_NEGOTIATION", "WIFI_NETWORK", "WIFI_LISTEN",
    "WIFI_FE35_IO", "WIFI_FE35_PACKET_REJECTED", "WIFI_FE35_CLOSED", "WIFI_FE35_PROCESS",
    "WIFI_TCP_WAIT", "WIFI_TCP_ACCEPT", "WIFI_TCP_OWNERSHIP", "WIFI_TCP_CONTROL",
    "WIFI_FE35_CLOSED_BEFORE_LISTEN", "WIFI_FE35_CLOSED_LISTENING",
    "WIFI_FE35_CLOSED_TCP_WAIT", "WIFI_FE35_CLOSED_TCP_READY",
    "WIFI_FE35_CLOSED_LISTEN_REQUESTED",
    "WIFI_BRIDGE_ADDRESS_NOT_READY", "WIFI_RADIO_PARAMETERS_UNAVAILABLE",
    "WIFI_HOTSPOT_STATE_NOT_READY", "WIFI_NETWORK_READY_NEGOTIATION",
    "WIFI_NETWORK_READINESS_UNKNOWN", "WIFI_RADIO_INTERFACE_MISSING",
    "WIFI_RADIO_OPEN_FAILED", "WIFI_RADIO_MODE_QUERY_FAILED", "WIFI_RADIO_MODE_INVALID",
    "WIFI_RADIO_BSSID_QUERY_FAILED", "WIFI_RADIO_BSSID_INVALID",
    "WIFI_RADIO_CHANNEL_QUERY_FAILED", "WIFI_RADIO_CHANNEL_INVALID",
    "WIFI_RADIO_BAND_UNSUPPORTED", "WIFI_RADIO_INTERFACE_CHANGED",
    "WIFI_RADIO_SAMPLE_INCONSISTENT", "WIFI_RADIO_CLOSE_FAILED",
    "WIFI_DISCOVERY_INITIAL_WAIT", "WIFI_DISCOVERY_CALL_FAILED", "WIFI_NETWORK_CONFIG_FAILED",
    "WIFI_BRIDGE_INTERFACE_MISSING", "WIFI_BRIDGE_INTERFACE_DOWN", "WIFI_BRIDGE_IPV4_MISSING",
    "WIFI_BRIDGE_SUBNET_UNUSABLE", "WIFI_BRIDGE_IPV4_MULTIPLE", "WIFI_BRIDGE_INTERFACE_CHANGED",
    "WIFI_NETWORK_READY_NO_REQUEST", "WIFI_NETWORK_READY_CONFIRMATION_MISSING",
    "WIFI_NETWORK_READY_PREAUTH_BUSY_NO_REQUEST", "WIFI_NETWORK_READY_NO_CONTROL_DATA",
    "WIFI_NETWORK_READY_CONTROL_NO_REQUEST"
#if defined(OHC_DEMO_LOCAL_OWNER) || defined(OHC_FE35_GUARD_INBOUND_DIAGNOSTICS)
    ,"WIFI_FE35_PACKET_TYPE_REJECTED", "WIFI_FE35_PACKET_CHANNEL_REJECTED",
    "WIFI_FE35_PACKET_LENGTH_REJECTED", "WIFI_FE35_UNEXPECTED_CLOSE",
    "WIFI_FE35_EVENT_REJECTED", "WIFI_FE35_OTHER_CHANNEL",
    "WIFI_FE35_AUTH_CHANNEL_ACTIVE", "WIFI_FE35_AUTH_CHANNEL_CLOSED"
#endif
};
enum { OHC_FE35_STAGE_COUNT = sizeof(ohc_fe35_inbound_stages) / sizeof(ohc_fe35_inbound_stages[0]) };
_Static_assert(OHC_FE35_STAGE_TAG + OHC_FE35_STAGE_COUNT <= 256, "stage codes fit one byte");

static inline unsigned ohc_fe35_inbound_stage_code(const char *stage) {
    for (unsigned i = 1; i < OHC_FE35_STAGE_COUNT; ++i)
        if (stage && strcmp(stage, ohc_fe35_inbound_stages[i]) == 0) return i;
    return 0;
}

static inline int ohc_fe35_inbound_has_rejected_header(unsigned stage) {
    return stage == ohc_fe35_inbound_stage_code("INCOMING_EVENT_CODE_REJECTED") ||
           stage == ohc_fe35_inbound_stage_code("OPEN_EVENT_CODE_REJECTED") ||
           stage == ohc_fe35_inbound_stage_code("OPEN_EVENT_LENGTH_REJECTED") ||
           stage == ohc_fe35_inbound_stage_code("INCOMING_EVENT_LENGTH_REJECTED") ||
           stage == ohc_fe35_inbound_stage_code("OPEN_RESULT_FAILED");
}
/* Diagnostic wire only: LE16 type, LE16 size, LE16 event (256 if unread).
 * No CID, peer address, or packet body crosses the Owner/Guard boundary. */
static inline int ohc_fe35_inbound_has_packet_meta(unsigned stage) {
    return (ohc_fe35_inbound_has_rejected_header(stage) &&
            stage != ohc_fe35_inbound_stage_code("OPEN_RESULT_FAILED")) ||
           stage == ohc_fe35_inbound_stage_code("INCOMING_PACKET_ENVELOPE_REJECTED") ||
           stage == ohc_fe35_inbound_stage_code("OPEN_PACKET_ENVELOPE_REJECTED") ||
           stage == ohc_fe35_inbound_stage_code("CONTROL_PACKET_REJECTED") ||
           stage == ohc_fe35_inbound_stage_code("AUTH_INCOMING_PACKET_REJECTED") ||
           stage == ohc_fe35_inbound_stage_code("AUTH_OPEN_PACKET_REJECTED") ||
           stage == ohc_fe35_inbound_stage_code("AUTH_DATA_PACKET_REJECTED") ||
           stage == ohc_fe35_inbound_stage_code("WIFI_AUTH_CLOSE_PACKET_REJECTED")
#if defined(OHC_DEMO_LOCAL_OWNER) || defined(OHC_FE35_GUARD_INBOUND_DIAGNOSTICS)
           || stage == ohc_fe35_inbound_stage_code("WIFI_FE35_PACKET_REJECTED")
           || stage == ohc_fe35_inbound_stage_code("WIFI_FE35_PACKET_TYPE_REJECTED")
           || stage == ohc_fe35_inbound_stage_code("WIFI_FE35_PACKET_CHANNEL_REJECTED")
           || stage == ohc_fe35_inbound_stage_code("WIFI_FE35_PACKET_LENGTH_REJECTED")
           || stage == ohc_fe35_inbound_stage_code("WIFI_FE35_UNEXPECTED_CLOSE")
           || stage == ohc_fe35_inbound_stage_code("WIFI_FE35_EVENT_REJECTED")
           || stage == ohc_fe35_inbound_stage_code("WIFI_FE35_OTHER_CHANNEL")
           || stage == ohc_fe35_inbound_stage_code("WIFI_FE35_AUTH_CHANNEL_ACTIVE")
           || stage == ohc_fe35_inbound_stage_code("WIFI_FE35_AUTH_CHANNEL_CLOSED")
#endif
           ;
}
#endif

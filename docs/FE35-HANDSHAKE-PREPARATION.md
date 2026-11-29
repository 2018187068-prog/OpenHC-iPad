# Original FE35 fixture preparation boundary

This is a local causal experiment and fixture scheduling change, not a historical
CI root-cause fix or a HiCar/device acceptance result. Production transport,
protocol, sink, deadlines, result and cleanup assertions are unchanged.

## What can move

Only encrypted_command_request uses exclusively fixed synthetic constants, a
fixed command3 request and a fixed synthetic seed. Original run_case prepares
that request before creating its guard, listener, thread or Simulator process.
Preparation failure writes a fixed numeric/boolean timing certificate and
raises before any connection or launch. Incoming-timeout cases need no request.
The FE36 CID runner now uses the same prepared_request entry before all guard,
listener, thread and native-launch work; see FE36-RESIDENT-PEER-CRYPTO.md.
Other drive_peer callers retain their original generation placement.

Actual bridge_start is still read from the live socket, checked for kind7 and
the actual control CID, decoded with the original CRC/length/TLV checks and
required to have outer0/flag0. Actual handshake and command4 replies are still
decoded/decrypted and compared with the original expected values. No prepared
response, negotiated-input substitution or fallback is introduced.

## Diagnostics

Each original case writes handshake-timing.json once at its completion boundary
(or once on preparation failure). At most24 in-memory events use fixed labels:
fixture_prepare, openssl_encrypt/decrypt, bridge_start_decode,
handshake_reply_decode, command4_decode, request_send, handshake_reply_header,
auth_listener_conflict, auth_listener, auth_sdp_read and auth_flow.
Timing uses peer monotonic nanoseconds; operations can nest. Header events
contain only numeric kind/channel/size/opcode/length. No payload, seed, key,
identity or command line is persisted. Native incoming/cleanup records are
parsed with the existing strict numeric grammar and remain in their own
monotonic millisecond clock domain; never subtract peer and native clocks.

## Executable boundaries

test-fe35-handshake-preparation.py exercises the real strict drive_peer over TCP
against a scripted counterpart. It compares all outgoing wire bytes in memory
between live-generation and prepared-generation paths, including an injected
350ms preparation delay, and checks malformed live bridge_start rejection.
The counterpart is stimulus, not a real Kotlin bridge or HiCar phone. A failing
OpenSSL subprocess test verifies no socket, guard or process is created.

Five additional real loopback cases run unchanged transport_inbound from
theos/btstack-probe.c through the existing C carrier: baseline,2800ms preparation
before the connection, silent live session with prompt cleanup,2800ms blocked
live peer, and the same blocked peer with late fixed request data. The existing
bridge stub is deliberately retained, including its invalid Nearby start; these
cases prove production C session deadlines/cleanup only, never crypto success.
No stub frame is passed off as a validated live Kotlin start.

The original test session bound is2500ms (production30000ms); the original test
close-ACK bound is150ms (production5000ms). Prompt cleanup after a silent session
can confirm cleanup despite protocol failure; a peer blocked for2800ms misses
the close ACK window as well and must retain cleanup_confirmed0. Late data
cannot revive the failed session. Expectations are separate and exact for each
scenario, not unconditional acceptance of either cleanup value.

The existing incoming C/socket suite invokes these regressions on its existing
host/owner route. Windows uses the real Winsock adapter; Darwin/Linux local
cross-compilation is compile-only. Apple Simulator/Kotlin/VT and device behavior
require their actual platform runs. Maven Central429 is an independent external
dependency failure; this patch changes no dependency versions, repositories or
retry policy.

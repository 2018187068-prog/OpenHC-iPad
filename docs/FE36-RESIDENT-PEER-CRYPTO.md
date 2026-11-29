# FE36 resident synthetic peer crypto

This is a test-harness scheduling change, not a production protocol correction
or a root-cause claim. Run46228509671 (cdc5dfa2dd417e44698a46cf2580d662984a0d51)
passed45 of47 CID cases. extra_connection and wifi_live_dmsdp_stop failed before
their target actions. The recorded timings support contention between peer
synchronous crypto startup and the common2000ms lifetime; they do not establish
the final cause. No common, owner, native, socket or cleanup deadline changes.

## Preparation and actual live operations

The CID _run_case constructs one test-only PeerCrypto/ResidentWire and calls
the existing prepare_handshake_request before creating Documents/guard,
listeners, threads or launching the native fixture. Only the fixed synthetic
command3 request is prepared. Preparation failure raises and leaves those
resources absent. _run_prepared_case passes its exact bytes through the existing
drive_peer prepared_request parameter. ExitStack also closes partially created
listeners if setup fails; original process/thread/accepted-socket cleanup
assertions remain mandatory.

Every live encrypted Nearby response is still read in full, CRC/EA/exact-length/
seed-TLV checked, independently key-derived, actually decrypted, and compared
against the original expected plaintext. Each record executes a fresh AES key
schedule and CFB128 state; there is no response cache or prepared live decode.
Nearby WiFi and DMSDP use the same explicit resident facade. The synthetic-key
DMSDP peer uses fresh CTR state per IV and retains full-frame, exact plaintext,
consecutive CSeq and mandatory EOF checks. Native cases still export no DMSDP
key and require their existing immediate terminal EOF. The standalone JVM
phone and original FE35 default path retain OpenSSL unless explicitly supplied
the resident adapter.

peer_crypto.py is independent pure Python AES-128 with CFB128 and big-endian
CTR (modulo2^128), using standard-library threading/time only. It is not
application crypto, a subprocess, a native Apple host helper, an installed
service or a production backend. It creates no handles or key cache. Inputs
are bytes with16-byte keys/IVs, bounded to65536bytes. Invalid operations or an
algorithm exception fail sticky-closed. Reentrant/concurrent operations cancel
the active operation without waiting; close is idempotent. Active work checks
close between blocks and before returning. Expanded mutable schedules are
zeroed in finally; no promise is made about erasing Python immutable objects
or about constant-time execution. This adapter must remain synthetic-test-only.

## Independent oracles and local executable evidence

The existing owner entry executes test-peer-crypto.py before any CID launch.
It requires the already available OpenSSL executable; there is no new package
or Apple dependency. Fixed FIPS197 block/NIST SP800-38A CFB128/CTR vectors and a
pinned OpenHC CFB_16 synthetic vector are checked byte-for-byte. OpenSSL also
cross-checks0/1/15/16/17/31/32/36/100/4096/65536-byte inputs, partial blocks and
CTR wrap. Fixed synthetic Nearby requests must match the original OpenSSL
wire output. No application crypto implementation is used as the only oracle.

Host tests also drive the actual strict drive_peer over TCP with independent
OpenSSL-prepared responses, forbid all subprocess calls while connected,
validate live handshake/command4 decryption and auth registration, and require
FIN. A wrong register opcode is observed as numeric62529 and remains a failure
before auth_flow. A scripted host DMSDP counterpart exercises live_control and
dmsdp_control through actual sockets, exact OpenSSL-prepared wire bytes,
plaintext OPTIONS validation, actual Stop file and mandatory terminal FIN.
Separate real socket tests exercise partial Nearby EOF, actual CTR decryption,
wrong CSeq, truncated frames and missing FIN. Crypto failure, close, reentrancy,
concurrent use, bounded metadata and setup/preparation failures are covered.
These counterparts are host fixtures, not Apple, Kotlin or vendor peers.
An additional host-substitute launch drives the actual CID case runner through
extra_connection, checks the extra-CID event bytes and strict cleanup/FIN, and
verifies there was exactly one subprocess call (the substituted launch only).
Its injected native result/exit certificate is not Apple acceptance; synthetic
case success markers are captured rather than mixed into the owner gate log.

## Bounded diagnostics and required Apple gate

peer-crypto.json is written after teardown (also on preparation/setup failure).
It includes preparation_ok, resources_begin_ns, at most24 fixed handshake
events and at most256 crypto events, plus operation/dropped-event counts. Each
crypto event has only fixed mode, decrypt boolean, numeric size/block count,
monotonic start/end nanoseconds and ok. Durations are end_ns minus start_ns;
nested timings must not be summed. proxy-timing.log retains bounded monotonic
phase timestamps; adjacent phase differences describe intervals, not CPU time.
Never subtract these nanoseconds from native millisecond clocks.

Auth register conflict/listener/SDP observations record actual numeric
kind/channel/size/opcode/declared length before the unchanged strict assertion.
extra-connection-send-before/sent surround the actual event write. DMSDP
resource/session/control/OPTIONS and Stop-before/written phases identify
reachability, while the original reads, byte comparisons, cleanup predicates,
and FIN remain the acceptance oracles. Fixed exception categories include EOF,
socket timeout/reset/abort/broken-pipe/refused, generic OS error and peer-crypto;
unknown classes stay other. No arbitrary exception text, payload, seed, key,
identity, argv or credentials enter these new diagnostic records.

All new helper/test/document sources are explicit owner-manifest inputs; the
existing final source comparison remains required. No workflow or checker
changes. Windows host tests do not certify the Apple47CID gate, integrated13
socket scenarios/4 VT decode-display enqueues, originalvideo210/UI70/systemQR3,
both SDK generated-header compile/link or final dualDEB. The next reviewed
Apple owner gate must still complete all of those and final source cmp; cases
are not skipped or reclassified and no retries/budgets are added. Production
admission remains deny-all with empty DMSDP services and no device defaults.

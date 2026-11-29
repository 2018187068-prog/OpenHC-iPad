# Test-only auth SEND and close diagnostics

The existing BTstack test/Simulator build records auth SEND begin/end, its
requested byte length and completed fragment count, auth close command result,
and each close packet read begin/end. Records use the same native monotonic
clock, numeric fields and a fixed reason vocabulary. No wire bytes, CID,
identity, payload, key, PIN, argv or exception text is copied to the records.
There is no logging IO inside SEND or the close wait: at most 256 records are
stored per thread and flushed after transport teardown, with explicit overflow.
Length is capped at 4096. Recording preserves errno and does not decide success.

The reason allowlist is none, timeout, reset, eof, other, cancel, rejected,
unexpected and cap. Reset recognizes ECONNRESET/EPIPE; timeout recognizes the
observed deadline or ETIMEDOUT. Other errors are deliberately not described by
free text. A failed close command records its return value as other rather than
guessing which lower-level write failed. Read-end match is true only after the
existing complete parser accepts type 4, channel 0, event 0x81, size 4 and the
exact expected auth CID. Match is an observation, not overall cleanup certainty:
an earlier unexpected packet still makes cleanup fail.

`python3 scripts/test-fe36-auth-close-diagnostics.py` compiles the current
probe and a verbatim extraction of its auth close block, with injected OS IO
and a virtual monotonic clock. It executes the real SEND, framing parser,
150ms/64-packet test close loop and cleanup predicate. Its 24 cases cover
timely/fragmented ACK, boundary/late/absent ACK, truncated header/body, wrong
CID/event/type/channel/length, packet exhaustion, reset/other/timeout,
close-command failure, SEND fragmentation/partial failure/reentrant cancel,
record bounds and reset. Wrong packets followed by an exact ACK still fail
overall cleanup. No sleeps or alternate acceptance predicate are introduced.
The native output is validated against an exact token/numeric format.

On Windows use an installed compiler, for example `--cc "zig cc -target
x86_64-windows-gnu"`; the existing Windows test adapter supplies platform
declarations. This deterministic test is not actual socket or Apple runtime
evidence. The original socket, 47 CID, 13 integrated HiSight/four enqueue,
video210, UI70, system QR3, dual DEB and final source comparison gates remain.

Run 46233018286 observed a delivered negative INFORM and one proxy auth close
ACK, but native receipt was not certified. SEND_FAILED_CLOSE names the ordered
SEND, FAILED, CLOSE fixture actions, not a failed syscall. These diagnostics do
not establish the unknown receive failure or a production root cause.

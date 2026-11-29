# Original FE35 fixture launch isolation and video preflight

## Observed boundary

Run 46216251252, source 7b6e20be23d4684c549a03faca90e62f3994231c:
original FE35 success passed; the second original case timed out in the existing
30-second simctl launch. No PID, native status/result or cleanup record was
observed. Its peer thread was still live and isolation remained unproven.
That is not evidence of an intended listener-registration protocol failure or
proof of the historical intermittent cause.

## Narrow fixture ownership change

Only the original three-case runner uses OriginalCasePeer. Previously the main
thread shutdown/closed a listener while a different thread blocked in accept;
that did not establish portable cancellation. The one-shot listener now waits
in select with a private socketpair cancellation endpoint. The original 45s
accept allowance remains; the listener is nonblocking only so a readiness race
cannot enter another blocking accept. There is no accept retry or poll loop.

The peer thread owns listener/accepted-connection/cancellation-reader closure.
The main thread signals cancellation, shuts down/closes any owned connection to
unblock I/O, closes its cancellation writer and joins under the original shared
8-second allowance. Setup/thread-start failures close acquired resources.
An unsuccessful close or still-live thread cannot certify socket isolation.

Original launch30s, protocol I/O deadlines, result wait, process-exit observation
and all protocol/result/cleanup/isolation assertions remain. Launch is attempted
once; a failure still raises and aborts the case sequence. There is no guessed
PID, retry, process termination, or inference of app exit from socket shutdown.
Missing PID/process/native evidence stays unproven even if the local peer stops.
The outer FE35 smoke EXIT trap also skips Simulator shutdown on any failed run;
only its original successful owned-Simulator shutdown remains. A failed inner
case therefore cannot trigger another Simulator control operation via teardown.

The existing launch certificate now includes fixed peer accept/connection/stop/
join/finish and process-observation transitions with monotonic elapsed times,
plus socket closure booleans. Labels are allowlisted and bounded to 128 events;
only process state transitions are recorded, not each observation loop. Saturation
is flagged and fails the completion gate after teardown, never before cleanup. No argv,
address, payload, key or arbitrary exception text is added. These facts join the
existing before-close/final/successful evidence checkpoints; no new per-packet
file writes or observation-loop files are introduced.

## Earlier compile/link boundary, same runtime gates

check-scan-ui.sh --compile-only iphoneos|iphonesimulator reuses the complete
existing UI/video test carrier command, including apple-video-sink-tests.m,
actual OHCAppleVideoSink.m and this run's generated OpenHCBridge framework/header.
Both builds retain arm64 and iOS15 deployment targets. Header and linked output
SHA256 are logged. The compile-only path exits before signing/simctl/VT/UI/QR/
package operations and explicitly labels runtime as not run.

The owner script calls it for each SDK immediately after the existing strict
production SDK compile and before original FE35 launches. Any compiler/linker/
header-hash failure propagates under set -euo pipefail. There is no fallback.
The unchanged default UI route still compiles, signs, runs actual VT decode,
UIKit/system QR/lifecycle tests and audits the App package; the owner sequence
still requires FE35/47CID, UI and both packages. Isolation failure aborts before
later Simulator work. This preflight is not media acceptance or signing for a
device, and it adds no new application/demo target.

## Validation boundary

test-simulator-failure-evidence.py includes actual host loopback/socketpair and
thread tests for idle accept cancellation on injected launch timeout/nonzero/
unknown PID, connected I/O cancellation, peer EOF, setup/start/select/close/send
failure, persistence failure and noncooperative peer. Process/launch outcomes
are explicitly injected; these tests are not macOS Simulator execution evidence.
Shell command-routing tests execute the actual shell script with fake compiler
commands, checking both SDK routes, propagation and runtime-boundary retention;
they prove routing only, not Objective-C compilation or a generated-header ABI.
The actual smoke cleanup shell function is separately exercised with logged
control commands: nonzero exits stay nonzero without Simulator control, success
retains shutdown only for a Simulator booted by this script.

Real Apple SDK compile/link, Simulator cancellation behavior and subsequent
VT/UI/QR/47CID/package gates still require a reviewed owner run. Windows cannot
certify them. No production protocol, sink, dependency/mirror, deadline or
production-admission change is part of this patch.

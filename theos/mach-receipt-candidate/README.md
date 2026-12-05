# Mach receipt candidate for arm64 iOS

`MachReceipt.c` exposes a receipt-only exchange. Build the isolated object on
an Apple build host with the iPhoneOS SDK. Supply an output path in a scratch
location if retaining the object for review.

```bash
sdk=$(xcrun --sdk iphoneos --show-sdk-path)
xcrun --sdk iphoneos clang -isysroot "$sdk" -target arm64-apple-ios15.0 \
  -std=c11 -Wall -Wextra -Werror -c theos/mach-receipt-candidate/MachReceipt.c \
  -o "${TMPDIR:-/tmp}/openhc-mach-receipt-arm64.o"
```

The object is standalone and has no app or service target. The request and
response carry only an attempt number and its original absolute
`CLOCK_MONOTONIC` deadline in nanoseconds. Both accept only exact inline
frames with kernel audit trailers. The responder returns a single observation
receipt using the received send-once right. `OHC_RECEIPT_OBSERVED` records the
validated reply to that request. The API exposes no FE35 command, FD or lease.

## Deployment boundary

- The future platform supplies a trusted send right for the App and the
  matching receive right for an independent responder. They are borrowed by
  the API. The responder must exclusively drain a dedicated endpoint and
  serialize receive with port teardown. The App must keep the send right alive
  while `begin` runs. The platform stops dispatching and drops the receive
  right when retiring the endpoint. The App releases its send reference on
  endpoint withdrawal. The candidate allocates only its own reply receive
  right and asks the kernel for one send-once reply right per request.
- The platform must specify policies for both directions, checking the
  kernel-provided audit token against the approved peer image and live
  incarnation. Both policies must fail closed and stay valid through their
  respective calls. The App keeps the responder policy context alive until
  the attempt ends. A missing policy rejects the exchange. UID, PID, payload
  fields and possession of the reply right are insufficient for either policy.
- The future UIKit adapter invokes `begin` only from a live foreground Start
  with the current attempt and its original deadline in the shared monotonic
  clock domain. It serializes `begin`, `poll` and `cancel` with lifecycle events
  and passes the current attempt and foreground state into `poll`. It stops
  scheduling polls and cancels on Stop, loss of foreground, attempt revocation,
  endpoint withdrawal or destruction. Polling never waits for a message and
  rejects responses received for a stale attempt or past the original deadline.
  Cancelling destroys the private receive right and any queued replies. A
  responder may already have observed an in-flight request when cancellation
  occurs. The receipt has no external effect and cannot revive the attempt.

## Target checks after endpoint and policy delivery

A real foreground Start should return one observation to its own attempt.
A missing right or missing policy must fail closed. A same-UID process with
copied fields and a forwarded reply from an unapproved process must fail the
respective policy. A wrong attempt, mismatched deadline, duplicate reply or
reply after Stop, Home or expiry must yield no observation for the current
attempt. Exercise a saturated request queue and endpoint withdrawal to verify
send failure returns without blocking and releases the attempt's reply right.
The object build checks types and ABI layout. Apple SDK compilation and
kernel runtime tests are pending.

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

The object can be built by itself. The request and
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

## UIKit diagnostic build

On an Apple build host from the repository root:

```bash
out=$(mktemp -d)
bash theos/mach-receipt-candidate/build-ui.sh "$out/OpenHCMachReceipt.app"
xcrun vtool -show-build "$out/OpenHCMachReceipt.app/OpenHCMachReceipt"
xcrun otool -L "$out/OpenHCMachReceipt.app/OpenHCMachReceipt"
```

The isolated link target uses the shared `OHCReceiverController` button actions
and `OHCReceiverDelegate` lifecycle. The build produces a separate diagnostic
bundle with ID `com.gcbond.openhc-mach-receipt-diagnostic`. The App opens at
`Mach receipt idle`. With no endpoint configured, tapping Start shows
`Mach receipt denied` and leaves Stop disabled. With a live endpoint the action
starts one attempt and captures its ten-second monotonic deadline. Polling on
main checks the attempt and active state before it reads the reply. A verified
reply produces one `Mach request observed` status for that attempt. Stop, loss
of active state, deallocation and endpoint revocation release its reply right.

### Platform injection and withdrawal

The build accepts an optional second argument naming a reviewed Objective-C
translation unit. That unit implements `OHCConfigureReceiptEndpoint` from
`ReceiverMachReceipt.h`. The delegate calls it on main at controller creation.
The platform adapter supplies the trusted send right and the responder
identity policy to `bindReceiptEndpoint:responderPolicy:`. The controller
retains one send reference and the policy block. The platform releases its own
reference separately. The controller takes one binding per lifetime and rejects
further bindings after revocation. Deliver withdrawal on main through
`revokeReceiptEndpoint` before retiring the policy or ending the binding. Pending
polls also check for loss of the send right. The policy must remain bounded and
validate the exact responder incarnation throughout each check. A policy must
not reenter the controller or run a nested main run loop.

### Build the independent responder

```bash
out=$(mktemp -d)
bash theos/mach-receipt-candidate/build-responder.sh "$out/OpenHCMachReceiptResponder"
xcrun vtool -show-build "$out/OpenHCMachReceiptResponder"
xcrun otool -L "$out/OpenHCMachReceiptResponder"
```

With only the output argument, the responder prints `Mach receipt responder
requires a receive right and live sender policy` and exits with `EX_CONFIG`.
For a platform-bound build, pass the reviewed provider `.c` file as the second
argument. The build links that file and requires its
`OHCProvideReceiptResponderEndpoint` entry point. A provider that cannot acquire
the endpoint returns false and the responder exits with `EX_UNAVAILABLE`.

### Deployment contract

1. Register and launch the diagnostic App as
   `com.gcbond.openhc-mach-receipt-diagnostic` through the reviewed SpringBoard
   path. The responder needs its own temporary platform-managed process slot
   with an independently identifiable executable. The platform chooses and
   proves the registration and endpoint delivery mechanism on `19H422`.
2. In the responder task, `OHCProvideReceiptResponderEndpoint` transfers one
   dedicated, unguarded Mach receive right to `main`. It also supplies the
   per-message sender policy, endpoint liveness callback and a cleanup callback
   for any owned policy context. In the App task, `OHCConfigureReceiptEndpoint`
   binds a send right for that exact port and a policy for the exact responder
   incarnation. Port names are task-local. Pass rights through the approved
   platform mechanism and keep both executable identities tied to the same
   endpoint lifetime.
3. The responder invokes its sender policy with the kernel audit token from
   each well-formed live request. The App applies its responder policy to the
   reply's kernel audit token. The deployment must supply a platform-backed
   identity check for each direction and demonstrate rejection of a different
   image or incarnation under the same UID. The attempt and deadline correlate
   an observation receipt with the original Start.
4. The platform withdraws on both sides. It calls `revokeReceiptEndpoint` on
   the App's main thread and makes `endpoint_is_live` return false in the
   responder. The responder also exits on `SIGTERM` or `SIGINT`. Its main
   thread makes one nonblocking receive pass per 50 ms interval while live.
   It rechecks withdrawal around each sender policy call. Exit drops the
   receive right and then releases the provider context. An already approved
   reply may race with withdrawal. App-side revocation invalidates the attempt
   and destroys its reply port. The platform can retire the process slot and
   release any remaining send references after exit.

The first unresolved interface is trusted rendezvous for this SpringBoard
process and a separate responder on the target. `OHCProvideReceiptResponderEndpoint`
and `OHCConfigureReceiptEndpoint` are the two integration points. A platform
owner still needs to name and verify the target registration and right-transfer
API behind them, then supply the two identity policies. The recorded
`launchctl print user/501` and `launchctl print gui/501` calls both returned
non-success. They leave the approved endpoint delivery path unverified.

### Target acceptance after platform delivery

Use a SpringBoard-launched diagnostic App and a distinct responder process.
Tap Start and require exactly one `Mach request observed` for its attempt.
Then test missing inputs, a different same-UID requester with identical
fields, a forwarded reply from a different responder, and withdrawal or exit
while a reply is pending. Require the appropriate denial or cancellation and
verify that the responder exits and the receive right becomes unavailable.
Repeat after Stop or Home to check that a late receipt cannot update the next
attempt. The compile check covers the responder executable. Only the target
checks exercise endpoint delivery, identity policy and teardown together.

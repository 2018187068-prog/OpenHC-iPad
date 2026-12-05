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

### Independent responder review

On 19H422, `launchctl print user/501` and `launchctl print gui/501` both returned
non-success. This records the two query outcomes. The deployment review still
needs a proven way to give this SpringBoard process a trusted Mach send right
and an independent responder the paired receive right.

An independent, temporary responder can be prepared for source review around
`ohc_receipt_receive`. Its platform-supplied inputs are a dedicated receive
right and an authoritative sender policy. Its serial scheduler drains requests
while the reviewed endpoint is live. Shutdown stops dispatching, drops the
receive right, and notifies the UI binding on main. Registration and identity
configuration remain deployment decisions. A positive run requires the actual
SpringBoard Start and a distinct responder process with verified identities
in both directions. Exercise absent endpoint, same-UID spoof, withdrawn endpoint,
and delayed response across Stop or Home before recording acceptance.

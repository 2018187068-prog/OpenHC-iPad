# UIKit local session candidate

The Simulator bundle `com.gcbond.openhc-local-session-candidate` creates one
`OHCLocalSessionService` per `OHCReceiverController`. The existing Start button
calls `startReceiver`. UIKit requests a one-use token from its private service
reference for the current attempt. The service matches token identity and
attempt, checks foreground state and allows one pending or active session.
The original ten-second deadline starts at issuance and includes the delay
before the main queue handles Start.

The active session owns a main-queue expiration timer. Stop and loss of
foreground invalidate the attempt and release the timer and token. Controller
teardown also cancels the service. A queued Start checks its weak controller
reference and attempt before it can publish UI state. The timer checks its
request identity before invoking the controller. All session state is in
process memory. The local session reports status only and keeps pairing hidden.

`OPENHC_LOCAL_SESSION_CANDIDATE` gates the service and controller branch. The
service header requires the Simulator SDK. The device package is built through
the existing Theos target. The focused gate checks the extracted device app's
bundle ID and binary for candidate-only classes, selectors and markers.

## Apple verification

On a Mac with the existing App focused prerequisites, including Theos, the iOS
SDK and release bridge frameworks for device and Simulator, run the full gate.

```sh
bash scripts/check-scan-ui.sh
```

Look for `LOCAL_SESSION_UI_OK=1`, `LOCAL_SESSION_UI_BACKGROUND_OK=1` and
`LOCAL_SESSION_PRODUCTION_PACKAGE_ISOLATED=1`. The first two markers cover
UIKit button dispatch, attempt cancellation, expiration, controller teardown
and the focused app's actual background lifecycle. The third checks the built
device archive. For a standalone interactive Simulator app using the actual
receiver delegate, build it and use the printed bundle path on a booted
Simulator.

```sh
bash scripts/check-scan-ui.sh --local-session-app
xcrun simctl install "$SIMULATOR_UDID" "$LOCAL_SESSION_APP_PATH"
xcrun simctl launch "$SIMULATOR_UDID" com.gcbond.openhc-local-session-candidate
```

Windows host verification covers source contracts and build routes using tool
stubs. Apple compilation, runtime UI behavior and the actual device archive
require the Mac gate.

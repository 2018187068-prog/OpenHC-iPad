# One-time P1 receiver provisioning

The administrative Guard commands use the receiver Keychain entitlement compiled into the build.
They are not Start requests and do not arm recovery, open a session, change
Bluetooth, or write `owner-trust-v1`. The default Apple CI package has no
receiver group or target pin and cannot provision a device.

## Required project inputs

- Authorize an exact receiver asset with credentials interoperable with the
  Honor phone. A parseable v1 JSON is not proof of interoperability or rights
  to reuse it. Do not synthesize protocol keys or replace fields just to pass
  parsing. Prepare SHA-256 over the exact authorized file bytes offline.
- For a fresh development import, select `development_receiver` with the
  approved project public key and epoch in the public Apple workflow. It
  builds Launcher, Guard and Owner with the same fixed development group
  (`com.gcbond.openhc.p1-development`); App, Observer and BTdaemon have no
  receiver group. It does not upload a receiver asset or a controller pin.
  The new group does not read or migrate a historical item. Apple CI checks
  the package and synthetic API calls, not the target device's authorization
  of that entitlement. If the target rejects it, stop without changing trust.
- For a build without a fixed pin, prepare and seal an OHCST006 policy with
  `--receiver-controller-sha256-file` in both commands. The file contains the
  SHA-256 of the six raw bytes of the authorized iPad controller address in the
  order read by `ScanLocalControllerIdentity.c`. If no approved inventory
  value exists, separately authorize staging and running the standalone probe
  from the matching Apple artifact (not part of the DEBs). Verify its SHA-256,
  run `scan-local-controller-source-probe --binding-sha256` in a private
  device session, and remove only the staged probe. Success writes one
  lowercase 64-digit line; failure writes no digest and exits nonzero. The
  probe reads the same registry source as Guard, twice, with no radio control
  or Keychain operations. Keep the digest with the local signing inputs. The receiver
  configuration digest still covers the exact asset bytes. The signed policy
  also covers the six image CDHashes and media binding. Review the final
  entitlements, package digests and policy body before authorizing signature.
- Existing fixed-target builds may continue using OHCST005 with
  `OPENHC_START_RECEIVER_TARGET_SHA256`. A Guard with a fixed pin enforces it
  even when the signed policy also supplies a controller digest. A Guard with
  neither source of binding denies import, rollback and Start.

## Approved installation and rollback only

After separate approval, follow the normal P1 preflight and install the
matched packages, daemon and signed policy. Use an unlocked target iPad and
root operator; the import expects the exact asset as a root-owned, single-link
0600 regular file on stdin. Stage it under a private directory; do not pass
contents through argv, logs or the clipboard. With no concurrent Start run:

```sh
/var/jb/usr/libexec/openhc-owner-candidate/openhc-native-guard --import-receiver-identity < "$approved_asset"
```

Output is `receiver-identity=added` (0) or `receiver-identity=denied` (78).
The signed policy must match the live Guard image, target controller and
input asset. The existing receiver preflight parser also runs before insertion.
Any existing item causes denial: do not overwrite it or treat denial as an
absence check. Remove the staging file as part of the approved operation.
The normal Guard preflight remains mandatory before any device effects.

After Stop and independently confirmed recovery, or before any Start, use the
same Guard and signed policy on the same device to undo a successful import:

```sh
/var/jb/usr/libexec/openhc-owner-candidate/openhc-native-guard --rollback-receiver-identity
```

Expect `receiver-identity=removed` (0). On denial stop and keep the exact
Guard/policy for authorized recovery; do not broaden the delete query.
The command checks the importer marker and removes only the returned
persistent reference, without retrieving the secret. It does not roll back
pairing; if a Start is approved, agree in advance how its `owner-trust-v1`
changes will be handled. Then remove only the trial job, daemon, packages and
policy and restore the recorded baseline as in the deployment plan. Do not
remove recovery components while Bluetooth recovery remains unconfirmed.

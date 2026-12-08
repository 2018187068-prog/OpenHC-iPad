# One-time P1 receiver provisioning

The administrative Guard commands use the existing receiver Keychain group.
They are not Start requests and do not arm recovery, open a session, change
Bluetooth, or write `owner-trust-v1`. The default Apple CI package has no
receiver group or target pin and cannot provision a device.

## Required project inputs

- Authorize an exact receiver asset with credentials interoperable with the
  Honor phone. A parseable v1 JSON is not proof of interoperability or rights
  to reuse it. Do not synthesize protocol keys or replace fields just to pass
  parsing. Prepare SHA-256 over the exact authorized file bytes offline.
- Provision in the approved existing receiver Keychain access group, granted
  identically to Launcher, Guard, and Owner. Do not assume a historical group
  is authorized or add entitlements to a new executable.
- In the restricted Apple SDK build, set `OPENHC_START_RECEIVER_TARGET_SHA256`
  to lowercase SHA-256 of the six raw bytes of the authorized iPad's local
  controller address, in the byte order read by `ScanLocalControllerIdentity.c`.
  The controller pin is identifying metadata, not a secret or an entitlement;
  Field operators must derive it in the approved device inventory context,
  never from a model number. Do not pass it, the group, or the asset to public CI.
  Set the normal verifier public key/epoch and group. Use the project signing
  policy flow for the final six image pins, receiver asset digest and approved
  media binding. Review final entitlements and recompute all package and daemon
  SHA-256 values before signature and deployment approval.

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

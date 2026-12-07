# P1 Start integration, 2026-12-07

Base: 8e01e88619dfbc9a475674207c91e9c4925d0c7e. Selected Guard source:
40e17e07aac2fd46901d2a700d4b6cdb5277a3c6. This is a selective import,
not a Guard tree merge. Core foreground, media, absolute deadline and
independent recovery observation remain authoritative. No vendor import.

`OPENHC_P1_START_LINK=1` links the actual Mach Start client, Launcher
ingress, Guard exec custody and Owner release gates. It requires an explicit
StartTrustPolicyKey.h include directory. The separate platform provider
denies every authority request; configuration readers and authenticated
packets cannot substitute for an authorized receiver configuration,
independent observer custody or device effects ownership.

The P1 workflow builds four images from one commit. A temporary build-only
key supplies only the public-key compile input; its private half is deleted
before build, and no Start policy is issued. Artifacts cannot perform legal
Start. The package has no service jobs, installer scripts or receiver identity.
No install, launchctl operation or device access is part of this workflow.

Acceptance here: Linux/Darwin custody, failure and recovery fixtures; iPad
arm64 compilation and four actual linked images; package audits and a manifest
with source SHA, binary SHA256, CDHash, entitlements and dependencies.
Host fixture acceptance does not establish real iPad startup.

Remaining first-gate work: actual trusted platform/issuer/observer providers,
official iPad-applicable receiver configuration and separately approved device
deployment/acceptance. Auxiliary roles must join the same source/signing
manifest when implemented. Next gates require user confirmation.

Existing media regression remains open: run 47732052841 at
8bccedeea27cc9f297f5e70a269bae4c345b0762, Apple failure
same-peer-video-clean-control-eof:388 (assertion 327, errno 9).
This workflow does not resolve or relabel that result.

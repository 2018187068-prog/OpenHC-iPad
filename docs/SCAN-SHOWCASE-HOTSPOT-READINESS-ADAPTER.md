# Showcase read-only hotspot readiness adapter

## Source comparison and selected boundary

The pinned Showcase source at `D:/OpenHC-iPad-ref/showcase` starts Personal Hotspot through `MISManager` (`getState:andReason:` / `setState:`), requests Wi-Fi discovery with `WiFiManagerClientSetMISDiscoveryState`, and polls `bridge100` for `IFF_UP` before advancing the CarPlay flow (`source/Showcase.m`, `startHotspotAttempt`, `pollAP`, `is_ap_up`). The active CarPlay transition is not copied: it carries CarPlay SSID/configuration and subsequently loads BTstack, which is not HiCar pairing.

Showcase's BTstack is a separate launchd-managed `BTdaemon` behind `/tmp/BTstack`; the Showcase app's own recovery guard unloads it and restores Apple's Bluetooth baseline. Its internal flow provides no reviewed exclusive handoff/lease for OpenHC. Therefore this adapter does not touch MISManager, Wi-Fi power/discovery, launchctl, BTstack, credentials, or radio state.

OpenHC's actual QR/session path is `OHCReceiverController` -> `OHCScanOwnerForeground` -> original FE35 listener and SDP, with `PAIRING_READY` only after both native confirmations. The production owner client is intentionally unavailable and Start remains deny-all. The first safely connectable missing observation is the same read-only `bridge100`-present/up signal Showcase uses when deciding that its hotspot interface exists.

## Implementation boundary

`HotspotReadiness.c` reads `getifaddrs()` and classifies only exact interface `bridge100` and `IFF_UP`. The UIKit receiver displays that snapshot on initial foreground load and when returning to foreground. The status explicitly says read-only and does not claim SSID, hotspot ownership, peer join, FE35, HiCar readiness, or connection. No timer, network join, configuration read, privilege, job, helper, or Start admission is added.

Tests inject deterministic `ifaddrs` lists covering absent, similarly named, down, and up; Simulator UI assertions confirm the factual label and retain deny-all Start/empty QR. This is an adapter test and installable-app build, not physical hotspot/HiCar acceptance. Real wireless, BTstack transfer, recovery, and first-frame remain separate gates.

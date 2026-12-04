# OpenHC Platform Status Plugin (internal test slice)

This separate rootless package exposes only the fixed versioned C ABI in `PlatformStatusABI.h`. It has no launch daemon, tweak injection, arbitrary command dispatch, Bluetooth operation, hotspot lifecycle control, or Start authorization. The matching app loads `/var/jb/usr/lib/libopenhcplatformstatus.dylib`; the app distinguishes absent files from load failures and incompatible/unavailable queries. The read-only **Refresh hotspot status** action performs a fresh query without going through Start.

This slice reports `bridge100` presence and `IFF_UP` only. Hotspot availability, device capability, and phone connectability remain UNKNOWN; UP is not evidence of Personal Hotspot ownership, phone association, or HiCar readiness. It does not change production deny-all.

Build with the project's pinned Theos toolchain. Install/uninstall only as a paired internal test package under the device owner's existing protected workflow; do not test while Showcase owns a radio session.

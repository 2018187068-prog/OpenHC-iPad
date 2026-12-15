#!/usr/bin/env python3
"""Static checks for the Demo V1 build inputs on non-macOS hosts."""
from pathlib import Path
import re, sys
import plistlib
root = Path(__file__).resolve().parents[1]
required = [
    root / "theos/demo-v1/Makefile",
    root / "theos/demo-v1/control",
    root / "theos/demo-v1/Resources/Info.plist",
    root / "theos/demo-v1/HotspotEntitlements.plist",
    root / "theos/demo-v1/layout/Library/LaunchDaemons/org.openhc.demo-v1.launcher.plist",
    root / "theos/demo-v1/main.m",
    root / "theos/demo-v1/DemoViewController.m",
    root / "theos/demo-local/Sources.mk",
    root / "theos/demo-local/DemoClient.h",
    root / "theos/scan-owner/ScanOwnerForeground.m",
    root / "scripts/demo-v1-build.sh",
    root / "scripts/demo-v1-apple-verify.sh",
    root / "scripts/demo-v1-audit.py",
    root / "scripts/demo-v1-audit-summary.py",
    root / "theos/demo-local/DemoGuard.c",
    root / "theos/scan-owner/ScanTargetRecoveryFacts.h",
    root / "theos/scan-owner/ScanTargetRecoveryFacts.c",
    root / "scripts/demo-local-guard-tests.c",
    root / "scripts/demo-v1-ui-tests.sh",
    root / ".github/workflows/demo-v1.yml",
    root / ".github/openhc-demo-v1-recipient.agepub",
    root / "docs/DEMO-V1-BUILD.md",
]
missing = [str(p) for p in required if not p.is_file()]
if missing: raise SystemExit("missing: " + ", ".join(missing))
makefile = (root / "theos/demo-v1/Makefile").read_text()
for needle in ["ARCHS = arm64", "THEOS_PACKAGE_SCHEME = rootless", "openhc-demo-launcher", "DEMO_V1_BTDAEMON_INSTALL_PATH", "openhc-demo-launcher_CODESIGN_FLAGS = -S", "$(OHC_DEMO_LOCAL_APP)", "$(OHC_DEMO_LOCAL_LAUNCHER)", "$(OHC_DEMO_LOCAL_GUARD)", "$(OHC_DEMO_LOCAL_OBSERVER)", "$(OHC_DEMO_LOCAL_OWNER)", "$(OHC_DEMO_LOCAL_OWNER_FRAMEWORKS)", "$(OHC_DEMO_LOCAL_OWNER_LDFLAGS)", "../scan-owner/ScanOwnerForeground.m", "OHC_DEMO_KEYCHAIN_ACCESS_GROUP"]:
    if needle not in makefile: raise SystemExit("Makefile missing " + needle)
demo_guard = (root / "theos/demo-local/DemoGuard.c").read_text()
for needle in ["DEMO_CHECK mode=%s check=%s", "DEMO_RESTORE mode=%s", "BLOCK_LE_JOB=4", "BLOCK_APPLE_PROCESS=8", "BLOCK_PRIVATE_PROCESS=16", "private-absence-unconfirmed", "pending-cleared"]:
    if needle not in demo_guard: raise SystemExit("missing bounded Demo diagnosis " + needle)
demo_observer_header = (root / "theos/scan-owner/ScanTargetRecoveryFacts.h").read_text()
for needle in ["OHC_DEMO_OBS_PID_CHURN", "OHC_DEMO_OBS_PROCESS_CONFLICT", "OHC_DEMO_OBS_TRANSPORT"]:
    if needle not in demo_observer_header: raise SystemExit("missing fixed Observer reason " + needle)
demo_guard_fixture = (root / "scripts/demo-local-guard-tests.c").read_text()
for needle in ["RELEASE_LE_PRESENT", "blockers=0x0c", "private-absence-unconfirmed", "RETRY_RELEASE_RECOVERY",
               "STOP_DURING_LE_UNLOAD", "FAIL_LE_UNLOAD"]:
    if needle not in demo_guard_fixture: raise SystemExit("missing release/restore fixture " + needle)
if "ScanOwnerForegroundStartUnavailable.m" in makefile:
    raise SystemExit("Demo must not compile the P1 Mach Start fallback")
plist_path = root / "theos/demo-v1/Resources/Info.plist"
plist = plist_path.read_text(encoding="utf-8")
for needle in ["org.openhc.demo-v1", "OpenHCDemo"]:
    if needle not in plist: raise SystemExit("Info.plist missing " + needle)
info = plistlib.loads(plist_path.read_bytes())
if info.get("CFBundleIdentifier") != "org.openhc.demo-v1" or info.get("CFBundleExecutable") != "OpenHCDemo":
    raise SystemExit("Info.plist identity mismatch")
app_id = info["CFBundleIdentifier"]
demo_local_header = (root / "theos/demo-local/DemoLocal.h").read_text()
app_entitlements = plistlib.loads((root / "theos/demo-v1/AppEntitlements.plist").read_bytes())
hotspot_entitlements = plistlib.loads((root / "theos/demo-v1/HotspotEntitlements.plist").read_bytes())
if hotspot_entitlements != {
        "com.apple.MobileInternetSharing.allow": True,
        "com.apple.wifi.manager-access": True,
}:
    raise SystemExit("Observer hotspot entitlement allowlist mismatch")
if (app_entitlements != {"application-identifier": app_id}
        or f"OpenHCDemo_CODESIGN_FLAGS = -S$(THEOS_PROJECT_DIR)/AppEntitlements.plist -I{app_id}" not in makefile.splitlines()
        or f'#define OHC_DEMO_APP_ID "{app_id}"' not in demo_local_header.splitlines()):
    raise SystemExit("App signing flags and runtime peer identity must match Info.plist")
launch_path = root / "theos/demo-v1/layout/Library/LaunchDaemons/org.openhc.demo-v1.launcher.plist"
launch = launch_path.read_text(encoding="utf-8")
for needle in ["org.openhc.demo-v1.launcher", "/var/run/openhc-demo-v1.sock", "SockPathMode", "KeepAlive", "RunAtLoad"]:
    if needle not in launch: raise SystemExit("launchd plist missing " + needle)
launch_info = plistlib.loads(launch_path.read_bytes())
if launch_info.get("Label") != "org.openhc.demo-v1.launcher" or launch_info.get("RunAtLoad") is not True or launch_info.get("KeepAlive") is not True:
    raise SystemExit("launchd identity or lifecycle mismatch")
sockets = launch_info.get("Sockets", {}).get("Control", {})
if sockets.get("SockType") != "stream" or sockets.get("SockPathName") != "/var/run/openhc-demo-v1.sock" or sockets.get("SockPathMode") != 438:
    raise SystemExit("launchd Control socket mismatch")
if ("ifeq ($(OHC_DEMO_DEVICE_CANDIDATE),1)\nopenhc-demo-observer_CODESIGN_FLAGS = -S$(THEOS_PROJECT_DIR)/HotspotEntitlements.plist" not in makefile
        or "OHC_DEMO_DEVICE_CANDIDATE=\"$device_candidate_signing\"" not in (root / "scripts/demo-v1-build.sh").read_text()):
    raise SystemExit("hotspot entitlements must be limited to device-candidate Observer builds")
build_script = (root / "scripts/demo-v1-build.sh").read_text()
for needle in ["DEMO_V1_BTDAEMON_BINARY", "dpkg-deb -e", "dpkg-deb --build --root-owner-group"]:
    if needle not in build_script: raise SystemExit("build script missing " + needle)
audit_script = (root / "scripts/demo-v1-audit.py").read_text()
for needle in ["--fsys-tarfile", "archive owner must be 0:0", "duplicate payload entry"]:
    if needle not in audit_script: raise SystemExit("audit script missing " + needle)
workflow = (root / ".github/workflows/demo-v1.yml").read_text()
for needle in ["push:\n    branches:\n      - '2018187068-prog/demo-v1-build'", "workflow_dispatch:", "authorize_private_vendor_build:", "default: false", "fetch-depth: 0", "gradle-version: '8.13'", "demo-local-run-tests.sh", "Fetch the pinned Native crypto build input", "public-apple-link:", "private-full-build:", "runs-on: macos-15-intel", "github.event_name == 'workflow_dispatch' && github.event.repository.private == true && inputs.authorize_private_vendor_build == true", "--link-only"]:
    if needle not in workflow: raise SystemExit("workflow missing " + needle)
crypto_prepare = (root / "scripts/prepare-scan-owner-crypto.py").read_text()
for needle in ["SOURCE = '6d1731813d95e8e60f7628a7a06f95848668c6f2'", "git', 'cat-file', '-e'", "git', 'fetch', '--no-tags', '--depth=1', 'origin', SOURCE", "ensure_source_commit()", "git', 'diff', '--name-only', SOURCE"]:
    if needle not in crypto_prepare: raise SystemExit("crypto preparation missing " + needle)
if crypto_prepare.index("ensure_source_commit()\n    if subprocess.check_output") > crypto_prepare.index("git', 'diff', '--name-only', SOURCE"):
    raise SystemExit("pinned crypto source must be fetched before input diff")
apple_verify = (root / "scripts/demo-v1-apple-verify.sh").read_text()
for needle in ["40e17e07aac2fd46901d2a700d4b6cdb5277a3c6", "fde9029b73cb4336c34ae5b7847289d147a2eda7", "git fetch --no-tags \"$vendor_remote\"", "demo-local-derive-btdaemon.py", "build_demo_candidate.sh", "zsh \"$vendor_dir/build_demo_candidate.sh\"", "if [ \"$mode\" = link-only ]; then", "org.openhc.demo-v1.link-validation", "set the non-secret OHC_DEMO_KEYCHAIN_ACCESS_GROUP build value", "make -C \"$repo_root/theos/demo-v1\" stage"]:
    if needle not in apple_verify: raise SystemExit("Apple verification entry missing " + needle)
link_exit = apple_verify.index("  exit 0\nfi\n")
for command in ("git fetch", "git archive", "demo-local-derive-tests.py", "bash scripts/demo-v1-build.sh"):
    if command in apple_verify[:link_exit]:
        raise SystemExit("link-only must exit before " + command)
if apple_verify.index("demo-local-derive-tests.py") < apple_verify.index("pinned vendor tree mismatch"):
    raise SystemExit("vendor fixtures must run after pinned tree verification")
if "permissions:\n  contents: read\n  actions: read\n" not in workflow:
    raise SystemExit("workflow must keep read-only token permissions")
public = workflow.split("public-apple-link:", 1)[1].split("private-full-build:", 1)[0]
upload = """      - name: Upload the encrypted device candidate
        if: success() && steps.public-mode.outputs.mode == 'device-candidate' && steps.full-audit.outcome == 'success'
        uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: demo-v1-device-candidate-encrypted
          path: ${{ runner.temp }}/demo-v1-delivery/demo-v1-device-candidate.tar.age
          if-no-files-found: error
          retention-days: 1
          compression-level: 0
"""
if upload not in public or workflow.count("upload-artifact") != 1:
    raise SystemExit("workflow must only upload the fixed device ciphertext after a successful audit")
for needle in (
    "github.event_name == 'push'", "github.repository == '2018187068-prog/OpenHC-iPad'",
    "github.event.repository.private == false", "github.ref == 'refs/heads/2018187068-prog/demo-v1-build'",
    "github.run_attempt == '1'", "git interpret-trailers --parse", "OpenHC-Demo-V1-Full-Audit: yes",
    "OpenHC-Demo-V1-Device-Candidate: yes", "test \"$(git rev-parse HEAD)\" = \"$GITHUB_SHA\"",
    "if: steps.public-mode.outputs.mode != 'audit' && steps.public-mode.outputs.mode != 'device-candidate'",
    "if: steps.public-mode.outputs.mode == 'audit' || steps.public-mode.outputs.mode == 'device-candidate'",
    "cache-disabled: ${{ (steps.public-mode.outputs.mode == 'audit' || steps.public-mode.outputs.mode == 'device-candidate') }}",
    "BUILD_MODE: ${{ steps.public-mode.outputs.mode }}",
    "org.openhc.demo-v1.package-audit", "demo-v1-audit-summary.py",
    "--encrypt-to .github/openhc-demo-v1-recipient.agepub",
):
    if needle not in public: raise SystemExit("public audit guard or evidence missing " + needle)
linux = workflow.split("lifecycle-linux:", 1)[1].split("public-apple-link:", 1)[0]
for job, step in ((linux, "Linux"), (public, "macOS")):
    ui_fixture = job.split(f"- name: Run Demo UI session fixture on {step}", 1)[1].split("- ", 1)[0]
    if "run: bash scripts/demo-v1-ui-tests.sh" not in ui_fixture or "if:" in ui_fixture:
        raise SystemExit(f"Demo UI fixture must run in all {step} build modes")
link_step = public.split("- name: Run Darwin lifecycle", 1)[1].split("- name: Prepare the pinned age", 1)[0]
full_step = public.split("- name: Run full iPhoneOS", 1)[1].split("- name: Write public audit summary", 1)[0]
if "--link-only" not in link_step or "--link-only" in full_step or "--device-candidate" not in full_step or '2>&1' not in full_step or 'tee ' in full_step:
    raise SystemExit("public link-only or runner-local full-build logging changed")
if "secrets." in public or "DEMO_V1_BTDAEMON_BINARY" in public or "demo-v1-build.sh" in public:
    raise SystemExit("public audit must use the fixed Apple entry without secrets")
for script_path in [root / "scripts/demo-v1-build.sh", root / "scripts/demo-v1-apple-verify.sh"]:
    script = script_path.read_text()
    for needle in ["#!/usr/bin/env bash", "set -euo pipefail"]:
        if needle not in script: raise SystemExit(f"{script_path.name} missing {needle}")
    if script_path.name.endswith("apple-verify.sh"):
        for needle in ["Gradle 8\\.13", "prepare-scan-owner-crypto.py", "build-dmsdp-adapter.sh", "resolve-owner-dependencies.py", "linkReleaseFrameworkIosArm64", "demo-local-run-tests.sh", "demo-local-derive-tests.py"]:
            if needle not in script: raise SystemExit(f"Apple verification entry missing {needle}")
client_header = (root / "theos/demo-local/DemoClient.h").read_text()
for needle in ["ohc_demo_client_start", "ohc_demo_client_stop", "ohc_demo_client_read"]:
    if needle not in client_header: raise SystemExit("DemoClient.h missing " + needle)
# Demo must not regress to the generic transport's unscoped index 0.
bridge = (root / "theos/fe35-control-bridge.m").read_text()
listen = bridge.split("if(event==FE35_WIFI_LISTEN) {", 1)[1].split("if(event!=FE35_WIFI_NETWORK)", 1)[0]
scope_gate = "#if defined(OHC_OWNER_REQUIRE_PRIVATE_RELEASE) || defined(OHC_DEMO_LOCAL_OWNER)"
for needle in (scope_gate, "original_hotspot_interface(car.s_addr)",
               "!interface || !ohc_nearby_socket_on_interface(socketFD,interface)",
               "_receiverSockets.interface_index=interface;"):
    if needle not in listen:
        raise SystemExit("Demo Nearby listener/receiver bridge100 scope missing " + needle)
for path in (root / "scripts").glob("demo-v1-*.py"):
    compile(path.read_text(), str(path), "exec")
print("demo-v1 static checks: OK")

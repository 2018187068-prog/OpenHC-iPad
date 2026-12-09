#!/usr/bin/env python3
"""Static checks for the Demo V1 build inputs on non-macOS hosts."""
from pathlib import Path
import re, sys
import plistlib
root = Path(__file__).resolve().parents[1]
required = [
    root / "theos/demo-v1/Makefile",
    root / "theos/demo-v1/Resources/Info.plist",
    root / "theos/demo-v1/layout/Library/LaunchDaemons/org.openhc.demo-v1.launcher.plist",
    root / "theos/demo-v1/main.m",
    root / "theos/demo-v1/DemoViewController.m",
    root / "theos/demo-local/Sources.mk",
    root / "theos/demo-local/DemoClient.h",
    root / "theos/scan-owner/ScanOwnerForegroundStartUnavailable.m",
    root / "scripts/demo-v1-build.sh",
    root / "scripts/demo-v1-audit.py",
    root / ".github/workflows/demo-v1.yml",
    root / "docs/DEMO-V1-BUILD.md",
]
missing = [str(p) for p in required if not p.is_file()]
if missing: raise SystemExit("missing: " + ", ".join(missing))
makefile = (root / "theos/demo-v1/Makefile").read_text()
for needle in ["ARCHS = arm64", "THEOS_PACKAGE_SCHEME = rootless", "openhc-demo-launcher", "DEMO_V1_BTDAEMON_INSTALL_PATH", "openhc-demo-launcher_CODESIGN_FLAGS = -S", "$(OHC_DEMO_LOCAL_APP)", "$(OHC_DEMO_LOCAL_LAUNCHER)", "$(OHC_DEMO_LOCAL_GUARD)", "$(OHC_DEMO_LOCAL_OBSERVER)", "$(OHC_DEMO_LOCAL_OWNER)", "$(OHC_DEMO_LOCAL_OWNER_FRAMEWORKS)", "$(OHC_DEMO_LOCAL_OWNER_LDFLAGS)", "ScanOwnerForegroundStartUnavailable.m", "OHC_DEMO_KEYCHAIN_ACCESS_GROUP"]:
    if needle not in makefile: raise SystemExit("Makefile missing " + needle)
plist_path = root / "theos/demo-v1/Resources/Info.plist"
plist = plist_path.read_text(encoding="utf-8")
for needle in ["org.openhc.demo-v1", "OpenHCDemo"]:
    if needle not in plist: raise SystemExit("Info.plist missing " + needle)
info = plistlib.loads(plist_path.read_bytes())
if info.get("CFBundleIdentifier") != "org.openhc.demo-v1" or info.get("CFBundleExecutable") != "OpenHCDemo":
    raise SystemExit("Info.plist identity mismatch")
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
build_script = (root / "scripts/demo-v1-build.sh").read_text()
for needle in ["DEMO_V1_BTDAEMON_BINARY", "dpkg-deb -e", "dpkg-deb --build --root-owner-group"]:
    if needle not in build_script: raise SystemExit("build script missing " + needle)
audit_script = (root / "scripts/demo-v1-audit.py").read_text()
for needle in ["--fsys-tarfile", "archive owner must be 0:0", "duplicate payload entry"]:
    if needle not in audit_script: raise SystemExit("audit script missing " + needle)
workflow = (root / ".github/workflows/demo-v1.yml").read_text()
for needle in ["40e17e07aac2fd46901d2a700d4b6cdb5277a3c6", "fde9029b73cb4336c34ae5b7847289d147a2eda7", "demo-local-derive-btdaemon.py", "build_demo_candidate.sh", "zsh \"$vendor_dir/build_demo_candidate.sh\"", "brew install ldid dpkg", "git clone --depth 1 --recursive https://github.com/theos/theos.git", "if: always()", "build.log"]:
    if needle not in workflow: raise SystemExit("workflow missing " + needle)
if "test -x scripts/demo-local-derive-btdaemon.py || true" in workflow:
    raise SystemExit("workflow contains a no-op BTdaemon check")
client_header = (root / "theos/demo-local/DemoClient.h").read_text()
for needle in ["ohc_demo_client_start", "ohc_demo_client_stop", "ohc_demo_client_read"]:
    if needle not in client_header: raise SystemExit("DemoClient.h missing " + needle)
for path in (root / "scripts").glob("demo-v1-*.py"):
    compile(path.read_text(), str(path), "exec")
print("demo-v1 static checks: OK")

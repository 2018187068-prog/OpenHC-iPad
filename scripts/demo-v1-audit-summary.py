#!/usr/bin/env python3
"""Print only the result, signing checks and allowlisted hashes from the runner-local audit."""
import hashlib
import json
from pathlib import Path
import re
import sys

KEY_FILES = {
    "App": "Applications/OpenHCDemo.app/OpenHCDemo",
    "Launcher": "usr/libexec/openhc-demo-v1/openhc-demo-launcher",
    "Guard": "usr/libexec/openhc-demo-v1/openhc-demo-guard",
    "Observer": "usr/libexec/openhc-demo-v1/openhc-demo-observer",
    "Owner": "usr/libexec/openhc-demo-v1/openhc-demo-owner",
    "BTdaemon": "usr/libexec/openhc-demo-v1/OpenHC-BTdaemon",
    "LaunchDaemon plist": "Library/LaunchDaemons/org.openhc.demo-v1.launcher.plist",
}


EXECUTABLES = {path for name, path in KEY_FILES.items() if name != "LaunchDaemon plist"}


def summary(output_dir):
    packages = list(output_dir.glob("*.deb"))
    if len(packages) != 1:
        raise ValueError("expected one audited DEB")
    manifest = json.loads((output_dir / "manifest/demo-v1-manifest.json").read_text())
    if (manifest["format"] != 2 or manifest["status"] != "PAYLOAD_AUDIT_OK"
            or manifest["architecture"] not in {"iphoneos-arm64", "arm64"}):
        raise ValueError("invalid DEB audit result")
    package_hash = hashlib.sha256(packages[0].read_bytes()).hexdigest()
    hashes = {name: manifest["payload"][path]["sha256"] for name, path in KEY_FILES.items()}
    if (manifest["package_sha256"] != package_hash or manifest["bt_daemon_input_sha256"] != hashes["BTdaemon"]
            or any(not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest) for digest in hashes.values())):
        raise ValueError("invalid DEB audit hashes")
    signing = manifest["signing"]
    permissions = signing["permissions"]
    if (signing["tool"], signing["flags"], signing["entitlements_source"]) != ("ldid", "-S", "none"):
        raise ValueError("unexpected signing input")
    if set(permissions) != EXECUTABLES:
        raise ValueError("incomplete signing evidence")
    for evidence in permissions.values():
        if (set(evidence) != {"code_directory_present", "entitlement_keys"}
                or evidence["code_directory_present"] is not True or evidence["entitlement_keys"] != []):
            raise ValueError("invalid signing evidence")
    return "\n".join([
        "", f"Payload audit: PAYLOAD_AUDIT_OK ({manifest['architecture']})", "",
        f"- DEB SHA-256: `{package_hash}`",
        *(f"- {name} SHA-256: `{digest}`" for name, digest in hashes.items()),
        "", "Signing input `ldid -S` with no entitlements file", "",
        "| Role | Installed executable | Embedded CodeDirectory | Entitlement keys |",
        "| --- | --- | --- | --- |",
        *(f"| {name} | `/var/jb/{path}` | Present | None (XML and DER slots absent) |"
          for name, path in KEY_FILES.items() if path in EXECUTABLES),
    ])


if __name__ == "__main__":
    try:
        print(summary(Path(sys.argv[1])))
    except (KeyError, OSError, TypeError, ValueError):
        sys.exit("demo-v1-audit-summary: missing or invalid audited package evidence")

#!/usr/bin/env python3
"""Print only the result, signing checks and allowlisted hashes from the runner-local audit."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile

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
APP = KEY_FILES["App"]
APP_ID = "org.openhc.demo-v1"
APP_POLICY = "theos/demo-v1/AppEntitlements.plist"
APP_SIGNING_FLAGS = f"App: -S<AppEntitlements.plist> -I{APP_ID}"
OWNER = KEY_FILES["Owner"]
OBSERVER = KEY_FILES["Observer"]
DEVICE_GROUP = "com.gcbond.openhc.p1-development"
OWNER_POLICY = "theos/demo-v1/OwnerTestingEntitlements.plist"
OBSERVER_POLICY = "theos/demo-v1/HotspotEntitlements.plist"
OBSERVER_ENTITLEMENT_KEYS = [
    "com.apple.MobileInternetSharing.allow",
    "com.apple.wifi.manager-access",
]


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def summary(output_dir, *, device_candidate=False, recipient=None, ciphertext=None):
    packages = list(output_dir.glob("*.deb"))
    if len(packages) != 1:
        raise ValueError("expected one audited DEB")
    package = packages[0]
    manifest_path = output_dir / "manifest/demo-v1-manifest.json"
    if any(path.is_symlink() or not path.is_file() for path in (package, manifest_path)):
        raise ValueError("invalid package or manifest path")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if (manifest["format"] != 2 or manifest["status"] != "PAYLOAD_AUDIT_OK"
            or manifest["architecture"] not in {"iphoneos-arm64", "arm64"}):
        raise ValueError("invalid DEB audit result")
    package_hash = sha256(package)
    hashes = {name: manifest["payload"][path]["sha256"] for name, path in KEY_FILES.items()}
    if (manifest["package_sha256"] != package_hash or manifest["bt_daemon_input_sha256"] != hashes["BTdaemon"]
            or any(not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest) for digest in hashes.values())):
        raise ValueError("invalid DEB audit hashes")
    signing = manifest["signing"]
    permissions = signing["permissions"]
    flags = f"-S ({APP_SIGNING_FLAGS})"
    source = APP_POLICY
    if device_candidate:
        flags = f"-S ({APP_SIGNING_FLAGS}; Observer: -S<plist>; Owner: -S<plist>)"
        source += f"; {OBSERVER_POLICY}; {OWNER_POLICY}"
    signing_input = ("ldid", flags, source)
    if (signing["tool"], signing["flags"], signing["entitlements_source"]) != signing_input:
        raise ValueError("unexpected signing input")
    if device_candidate and manifest["package_id"] != "org.openhc.demo-v1":
        raise ValueError("invalid device candidate package ID")
    if set(permissions) != EXECUTABLES:
        raise ValueError("incomplete signing evidence")
    empty = {"code_directory_present": True, "entitlement_keys": []}
    for path, evidence in permissions.items():
        if not isinstance(evidence, dict):
            raise ValueError("invalid signing evidence")
        expected = empty
        if path == APP:
            der = evidence["der_entitlements_present"]
            if type(der) is not bool:
                raise ValueError("invalid signing evidence")
            expected = {**empty, "code_directory_identifier": APP_ID,
                        "entitlement_keys": ["application-identifier"], "application_identifier": APP_ID,
                        "der_entitlements_present": der}
        elif device_candidate and path == OBSERVER:
            der = evidence["der_entitlements_present"]
            if type(der) is not bool:
                raise ValueError("invalid signing evidence")
            expected = {**empty, "entitlement_keys": OBSERVER_ENTITLEMENT_KEYS,
                        "der_entitlements_present": der}
        elif device_candidate and path == OWNER:
            der = evidence["der_entitlements_present"]
            if type(der) is not bool:
                raise ValueError("invalid signing evidence")
            expected = {
                **empty,
                "entitlement_keys": ["keychain-access-groups"],
                "keychain_access_groups": [DEVICE_GROUP],
                "der_entitlements_present": der,
            }
        if evidence.get("code_directory_present") is not True or evidence != expected:
            raise ValueError("invalid signing evidence")
    signing_rows = []
    for name, path in KEY_FILES.items():
        if path not in EXECUTABLES:
            continue
        detail = "None (XML and DER slots absent)"
        if path == APP:
            der = "verified" if permissions[path]["der_entitlements_present"] else "absent"
            detail = f"`application-identifier` = `{APP_ID}` (XML verified, DER {der})"
        elif device_candidate and path == OBSERVER:
            der = "verified" if permissions[path]["der_entitlements_present"] else "absent"
            keys = ", ".join(f"`{key}`" for key in OBSERVER_ENTITLEMENT_KEYS)
            detail = f"{keys} = `true` (XML verified, DER {der})"
        elif device_candidate and path == OWNER:
            der = "verified" if permissions[path]["der_entitlements_present"] else "absent"
            detail = f"`keychain-access-groups` = `[{DEVICE_GROUP}]` (XML verified, DER {der})"
        directory = f"All slots match `{APP_ID}`" if path == APP else "Present"
        signing_rows.append(f"| {name} | `/var/jb/{path}` | {directory} | {detail} |")
    report = [
        "", f"Payload audit: PAYLOAD_AUDIT_OK ({manifest['architecture']})", "",
        f"- DEB SHA-256: `{package_hash}`",
        *(f"- {name} SHA-256: `{digest}`" for name, digest in hashes.items()),
    ]
    if device_candidate:
        report.extend([
            f"- Manifest SHA-256: `{sha256(manifest_path)}`",
            "", f"Package `org.openhc.demo-v1`; Owner signed using `{OWNER_POLICY}`",
            f"App signed using `ldid -S -I{APP_ID}`.",
            "Only Observer receives the two hotspot entitlements; Launcher, Guard, Owner, and BTdaemon use `ldid -S` without them.",
            "Signature declarations are audited here. Effective Keychain access requires device validation.",
        ])
    else:
        report.extend(["", f"App signing input `ldid -S -I{APP_ID}`. Other roles use `ldid -S`."])
    report.extend([
        "", "| Role | Installed executable | Embedded CodeDirectory | Entitlement keys |",
        "| --- | --- | --- | --- |", *signing_rows,
    ])
    if recipient is not None:
        notice = output_dir / "BTstack-LICENSE-AND-SCOPE.md"
        if notice.is_symlink() or not notice.is_file() or not notice.stat().st_size:
            raise ValueError("missing pinned BTstack notice")
        digest = encrypt_delivery(package, manifest_path, notice, recipient, ciphertext)
        report.extend(["", f"- Ciphertext SHA-256: `{digest}`"])
    return "\n".join(report)


def encrypt_delivery(package, manifest, notice, recipient_file, ciphertext):
    recipient = recipient_file.read_text(encoding="ascii").strip()
    # Pass exactly one native post-quantum recipient. Do not accept plugins,
    # identity files or a recipients list.
    if not re.fullmatch(r"age1pq1[023456789acdefghjklmnpqrstuvwxyz]+", recipient):
        raise ValueError("expected one native post-quantum age recipient")
    with tempfile.TemporaryDirectory(dir=ciphertext.parent) as tmp:
        encrypted = Path(tmp) / "encrypted"
        with encrypted.open("xb") as output, subprocess.Popen(
            ["age", "--encrypt", "--recipient", recipient],
            stdin=subprocess.PIPE,
            stdout=output,
            stderr=subprocess.DEVNULL,
        ) as age:
            try:
                with tarfile.open(fileobj=age.stdin, mode="w|") as tar:
                    tar.add(package, arcname="package.deb", recursive=False)
                    tar.add(manifest, arcname="manifest/demo-v1-manifest.json", recursive=False)
                    tar.add(notice, arcname="BTstack-LICENSE-AND-SCOPE.md", recursive=False)
            finally:
                age.stdin.close()
            if age.wait():
                raise ValueError("age encryption failed")
        digest = sha256(encrypted)
        encrypted.replace(ciphertext)
    return digest


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output_dir", type=Path)
    parser.add_argument("--device-candidate", action="store_true")
    parser.add_argument("--encrypt-to", type=Path)
    parser.add_argument("--ciphertext", type=Path)
    args = parser.parse_args()
    if bool(args.encrypt_to) != bool(args.ciphertext) or (args.encrypt_to and not args.device_candidate):
        parser.error("encryption requires --device-candidate, --encrypt-to and --ciphertext")
    try:
        print(summary(args.output_dir, device_candidate=args.device_candidate,
                      recipient=args.encrypt_to, ciphertext=args.ciphertext))
    except (KeyError, OSError, TypeError, ValueError, tarfile.TarError):
        sys.exit("demo-v1-audit-summary: invalid audit evidence or delivery encryption failed")

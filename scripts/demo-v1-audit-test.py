#!/usr/bin/env python3
"""Exercise the DEB auditor with synthetic payloads and no Apple binaries."""
import contextlib
import gzip
import hashlib
import io
import json
import plistlib
from pathlib import Path, PurePosixPath
import runpy
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
from unittest.mock import patch

AUDIT = Path(__file__).with_name("demo-v1-audit.py")
SUMMARY = Path(__file__).with_name("demo-v1-audit-summary.py")
APP = "Applications/OpenHCDemo.app/"
APP_ID = "org.openhc.demo-v1"
APP_XML = plistlib.dumps({"application-identifier": APP_ID})
APP_DER = bytes.fromhex("312e302c0c16") + b"application-identifier" + bytes.fromhex("0c12") + APP_ID.encode()
UNSIGNED_ID = "OpenHCDemo.804c181c.unsigned"
BT = "usr/libexec/openhc-demo-v1/OpenHC-BTdaemon"
OWNER = "usr/libexec/openhc-demo-v1/openhc-demo-owner"
OBSERVER = "usr/libexec/openhc-demo-v1/openhc-demo-observer"
GROUP = "com.gcbond.openhc.p1-development"
OWNER_POLICY = {"keychain-access-groups": [GROUP]}
OWNER_XML = plistlib.dumps(OWNER_POLICY)
# Known DER encoding from the matching P1 signer for a single UTF-8 group.
OWNER_DER = bytes.fromhex("313e303c0c166b6579636861696e2d6163636573732d67726f75707330220c20") + GROUP.encode()
OBSERVER_POLICY = {
    "com.apple.MobileInternetSharing.allow": True,
    "com.apple.wifi.manager-access": True,
}
OBSERVER_XML = plistlib.dumps(OBSERVER_POLICY)
OBSERVER_DER = bytes.fromhex(
    "315030220c1d636f6d2e6170706c652e776966692e6d616e616765722d616363657373010101"
    "302a0c25636f6d2e6170706c652e4d6f62696c65496e7465726e657453686172696e672e616c6c6f77010101"
)
OBSERVER_DER_FALSE = OBSERVER_DER.replace(bytes.fromhex("010101"), bytes.fromhex("010100"))
OBSERVER_DER_WRONG_TYPE = bytes.fromhex(
    "315630250c1d636f6d2e6170706c652e776966692e6d616e616765722d6163636573730c0474727565"
    "302d0c25636f6d2e6170706c652e4d6f62696c65496e7465726e657453686172696e672e616c6c6f770c0474727565"
)
PLIST = "Library/LaunchDaemons/org.openhc.demo-v1.launcher.plist"
BINARIES = [APP + "OpenHCDemo", BT] + [
    f"usr/libexec/openhc-demo-v1/openhc-demo-{role}"
    for role in ("launcher", "guard", "observer", "owner")
]
def code_directory(identifier=APP_ID, *, ident_offset=44, terminated=True):
    name = identifier.encode("ascii") + (b"\0" if terminated else b"")
    hash_offset = 44 + len(name)
    return (struct.pack(">9I4BI", 0xFADE0C02, hash_offset + 32, 0x20001, 2,
                        hash_offset, ident_offset, 0, 1, 48, 32, 2, 0, 12, 0)
            + name + bytes(32))


def macho(role, *extra_slots, with_directory=True, primary=None):
    # Synthetic arm64 executable with an embedded signature index and blobs.
    directory = code_directory() if primary is None else primary
    marker = role.encode()
    slots = ([(0, directory)] if with_directory else []) + list(extra_slots)
    index = bytearray()
    blobs = bytearray()
    index_end = 12 + 8 * len(slots)
    for slot, blob in slots:
        index.extend(struct.pack(">II", slot, index_end + len(blobs)))
        blobs.extend(blob)
    signature = struct.pack(">III", 0xFADE0CC0, index_end + len(blobs), len(slots)) + index + blobs
    header = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 2, 1, 16, 0, 0)
    command = struct.pack("<4I", 0x1D, 16, 48 + len(marker), len(signature))
    return header + command + marker + signature


def entitlement(slot, magic, payload):
    return slot, struct.pack(">II", magic, 8 + len(payload)) + payload


def signed_app(xml=APP_XML, der=None):
    slots = [(0x1000, code_directory()), entitlement(5, 0xFADE7171, xml)]
    if der is not None:
        slots.append(entitlement(7, 0xFADE7172, der))
    return macho("app", *slots)


FILES = {path: macho(path) for path in BINARIES}
FILES[BINARIES[0]] = signed_app()
FILES.update({APP + "Info.plist": b"org.openhc.demo-v1 OpenHCDemo", PLIST: b"launchd"})
ROOTLESS = "var/jb/"
CONTROL = b"Package: org.openhc.demo-v1\nVersion: 1\nArchitecture: iphoneos-arm64\nMaintainer: Test\nDescription: Synthetic audit fixture\n"
DPKG = shutil.which("dpkg-deb")


def tar_bytes(entries):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w") as archive:
        for member, data in entries:
            archive.addfile(member, io.BytesIO(data))
    return stream.getvalue()


def entry(name, data=b"", mode=0o644, kind=tarfile.REGTYPE):
    member = tarfile.TarInfo(name)
    member.mode, member.size, member.type = mode, len(data), kind
    return member, data


def deb_bytes(control, payload):
    result = bytearray(b"!<arch>\n")
    for name, data in (("debian-binary", b"2.0\n"), ("control.tar.gz", gzip.compress(control)),
                       ("data.tar.gz", gzip.compress(payload))):
        result.extend(f"{name:<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(data):<10}`\n".encode())
        result.extend(data)
        if len(data) % 2:
            result.extend(b"\n")
    return result


def check_encrypted_delivery(out, package, manifest_path, summarize):
    identity = out / "fixture.agekey"
    recipient = out / "fixture.agepub"
    subprocess.run(["age-keygen", "-o", str(identity)], check=True, stderr=subprocess.DEVNULL)
    recipient.write_bytes(subprocess.check_output(["age-keygen", "-y", str(identity)]))
    notice = out / "BTstack-LICENSE-AND-SCOPE.md"
    notice.write_bytes(b"Synthetic license notice")
    ciphertext = out / "delivery.tar.age"
    report = summarize(out, device_candidate=True, recipient=recipient, ciphertext=ciphertext)
    encrypted = ciphertext.read_bytes()
    assert hashlib.sha256(encrypted).hexdigest() in report
    command = ["age", "--decrypt", "-i", str(identity), str(ciphertext)]
    with tarfile.open(fileobj=io.BytesIO(subprocess.check_output(command)), mode="r:") as tar:
        assert tar.getnames() == ["package.deb", "manifest/demo-v1-manifest.json", notice.name]
        assert tar.extractfile("package.deb").read() == package.read_bytes()
        assert tar.extractfile("manifest/demo-v1-manifest.json").read() == manifest_path.read_bytes()
        assert tar.extractfile(notice.name).read() == notice.read_bytes()
    ciphertext.write_bytes(encrypted[:-1] + bytes([encrypted[-1] ^ 1]))
    assert subprocess.run(command, capture_output=True).returncode != 0
    print("PASS age delivery round trip and ciphertext tamper rejection")


def fixture(root, name, change, expected_error=None, *, ldid_result=(0, b""),
            device_candidate=False, owner_stdout=OWNER_XML, owner_der_present=False,
            observer_stdout=OBSERVER_XML, observer_der_present=False,
            app_stdout=APP_XML, app_der_present=False, package_id="org.openhc.demo-v1",
            observer_policy_bytes=None):
    package, out, bt = (root / f"{name}.{ext}" for ext in ("deb", "out", "bt"))
    bt.write_bytes(FILES[BT])
    fixture_files = dict(FILES)
    if device_candidate:
        fixture_files[OBSERVER] = macho("observer", entitlement(5, 0xFADE7171, OBSERVER_XML))
    directories = sorted({str(parent) for path in fixture_files for parent in PurePosixPath(ROOTLESS + path).parents})
    entries = [entry(("./" if path == "." else "./" + path), mode=0o755, kind=tarfile.DIRTYPE) for path in directories]
    entries += [
        entry("./" + ROOTLESS + path, data, 0o755 if path in BINARIES else 0o644)
        for path, data in fixture_files.items()
    ]
    change(entries)
    packaged_files = {member.name.removeprefix("./" + ROOTLESS): data for member, data in entries if member.isfile()}
    control = tar_bytes([entry("./control", CONTROL.replace(b"org.openhc.demo-v1", package_id.encode()))])
    payload = tar_bytes(entries)
    package.write_bytes(deb_bytes(control, payload))
    real_run = subprocess.run
    checked_binaries = []

    def run(command, **kwargs):
        if command[0] == "fixture-ldid":
            assert command[1] == "-e"
            binary = Path(command[2])
            rel = next(path for path in BINARIES if binary.as_posix().endswith("/data/" + ROOTLESS + path))
            assert binary.read_bytes() == packaged_files[rel]
            checked_binaries.append(rel)
            status, stdout = ldid_result
            if rel == BINARIES[0]:
                status, stdout = 0, app_stdout
            elif device_candidate and rel == OWNER:
                status, stdout = 0, owner_stdout
            elif device_candidate and rel == OBSERVER:
                status, stdout = 0, observer_stdout
            return subprocess.CompletedProcess(command, status, stdout=stdout, stderr=b"private fixture diagnostic")
        if DPKG:
            return real_run(command, **kwargs)
        assert command[0] == "dpkg-deb"
        args = command[1:]
        if args[0] == "-f":
            fields = {"Architecture": "iphoneos-arm64", "Package": package_id}
            return subprocess.CompletedProcess(command, 0, stdout=fields[args[2]] + "\n")
        if args[0] == "--fsys-tarfile":
            return subprocess.CompletedProcess(command, 0, stdout=payload)
        assert args[0] in {"-e", "-x"}
        with tarfile.open(fileobj=io.BytesIO(control if args[0] == "-e" else payload)) as archive:
            archive.extractall(args[2], filter="data")
        return subprocess.CompletedProcess(command, 0)

    argv = [str(AUDIT), str(package), "--output", str(out), "--bt-daemon", str(bt), "--ldid", "fixture-ldid"]
    if device_candidate:
        argv.append("--device-candidate")
    real_read_bytes = Path.read_bytes
    observer_policy_path = AUDIT.resolve().parents[1] / "theos/demo-v1/HotspotEntitlements.plist"

    def read_bytes(path):
        if observer_policy_bytes is not None and path.resolve() == observer_policy_path:
            return observer_policy_bytes
        return real_read_bytes(path)

    with patch.object(sys, "argv", argv), \
            patch.object(subprocess, "run", side_effect=run), \
            patch.object(Path, "read_bytes", read_bytes), contextlib.redirect_stdout(io.StringIO()):
        try:
            runpy.run_path(str(AUDIT), run_name="__main__")
        except SystemExit as exc:
            assert expected_error and expected_error in str(exc), (name, exc)
            assert "private fixture" not in str(exc)
        else:
            assert expected_error is None, name

    if expected_error:
        assert not out.exists(), name
    else:
        manifest = json.loads((out / "demo-v1-manifest.json").read_text())
        assert manifest["format"] == 2
        assert manifest["status"] == "PAYLOAD_AUDIT_OK"
        assert manifest["payload"] == {
            path: {"sha256": hashlib.sha256(data).hexdigest(), "mode": "0o755" if path in BINARIES else "0o644"}
            for path, data in packaged_files.items()
        }
        assert manifest["bt_daemon_input_sha256"] == manifest["payload"][BT]["sha256"]
        assert sorted(checked_binaries) == sorted(BINARIES)
        expected_signing = dict.fromkeys(BINARIES, {"code_directory_present": True, "entitlement_keys": []})
        expected_signing[BINARIES[0]] = {
            "code_directory_present": True, "code_directory_identifier": APP_ID,
            "entitlement_keys": ["application-identifier"], "application_identifier": APP_ID,
            "der_entitlements_present": app_der_present,
        }
        if device_candidate:
            assert manifest["package_id"] == "org.openhc.demo-v1"
            expected_signing[OBSERVER] = {
                "code_directory_present": True,
                "entitlement_keys": list(OBSERVER_POLICY),
                "der_entitlements_present": observer_der_present,
            }
            expected_signing[OWNER] = {
                "code_directory_present": True, "entitlement_keys": ["keychain-access-groups"],
                "keychain_access_groups": [GROUP], "der_entitlements_present": owner_der_present,
            }
        assert manifest["signing"]["permissions"] == expected_signing
        assert manifest["package_sha256"] == hashlib.sha256(package.read_bytes()).hexdigest()
        delivered = out / package.name
        shutil.copyfile(package, delivered)
        (out / "manifest").mkdir()
        (out / "demo-v1-manifest.json").rename(out / "manifest/demo-v1-manifest.json")
        summarize = runpy.run_path(str(SUMMARY))["summary"]
        if device_candidate:
            try:
                summarize(out)
            except ValueError as exc:
                assert "unexpected signing input" in str(exc)
            else:
                raise AssertionError("public summary accepted a device candidate")
            manifest_path = out / "manifest/demo-v1-manifest.json"
            report = summarize(out, device_candidate=True)
            assert all(f"`/var/jb/{path}`" in report for path in BINARIES)
            assert report.count("None (XML and DER slots absent)") == len(BINARIES) - 3
            assert GROUP in report and ("DER verified" if owner_der_present else "DER absent") in report
            assert all(key in report for key in OBSERVER_POLICY)
            assert ("DER verified" if observer_der_present else "DER absent") in report
            assert f"All slots match `{APP_ID}`" in report
            assert manifest["package_sha256"] in report and hashlib.sha256(manifest_path.read_bytes()).hexdigest() in report
            assert "private fixture" not in report and str(package) not in report
            if name == "device-owner-xml" and "--require-age" in sys.argv:
                check_encrypted_delivery(out, delivered, manifest_path, summarize)

            manifest["signing"]["permissions"][OWNER]["keychain_access_groups"].append("private fixture group")
            manifest_path.write_text(json.dumps(manifest))
            try:
                summarize(out, device_candidate=True)
            except ValueError as exc:
                assert "invalid signing evidence" in str(exc)
            else:
                raise AssertionError("device summary accepted an out-of-policy access group")
            print(f"PASS {name}")
            return
        report = summarize(out)
        assert "PAYLOAD_AUDIT_OK" in report and manifest["package_sha256"] in report
        assert f"All slots match `{APP_ID}`" in report
        assert report.count("None (XML and DER slots absent)") == len(BINARIES) - 1
        assert f"`application-identifier` = `{APP_ID}` (XML verified, DER {'verified' if app_der_present else 'absent'})" in report
        assert all(f"`/var/jb/{path}`" in report for path in BINARIES)
        assert "private fixture" not in report and str(package) not in report
        manifest_path = out / "manifest/demo-v1-manifest.json"
        permissions = manifest["signing"]["permissions"]
        app = BINARIES[0]
        app_evidence = permissions.pop(app)
        def reject_summary(expected):
            manifest_path.write_text(json.dumps(manifest))
            try:
                summarize(out)
            except ValueError as exc:
                assert expected in str(exc)
            else:
                raise AssertionError(f"public summary accepted {expected}")

        reject_summary("incomplete signing evidence")
        permissions[app] = app_evidence
        app_evidence["entitlement_keys"] = ["private fixture entitlement"]
        reject_summary("invalid signing evidence")
        app_evidence["entitlement_keys"] = ["application-identifier"]
        app_evidence["application_identifier"] = "com.example.other"
        reject_summary("invalid signing evidence")
        app_evidence["application_identifier"] = APP_ID
        app_evidence["code_directory_identifier"] = UNSIGNED_ID
        reject_summary("invalid signing evidence")
        app_evidence["code_directory_identifier"] = APP_ID
        permissions["private fixture path"] = app_evidence
        reject_summary("incomplete signing evidence")
        permissions.pop("private fixture path")
        manifest["signing"]["flags"] = "private fixture flag"
        reject_summary("unexpected signing input")
        manifest["signing"]["flags"] = f"-S (App: -S<AppEntitlements.plist> -I{APP_ID})"
        manifest_path.write_text(json.dumps(manifest))
        delivered.write_bytes(b"wrong package")
        try:
            summarize(out)
        except ValueError as exc:
            assert "invalid DEB audit hashes" in str(exc)
        else:
            raise AssertionError("public summary accepted a package hash mismatch")
    print(f"PASS {name}")


def main():
    if "--require-dpkg" in sys.argv and not DPKG:
        raise SystemExit("dpkg-deb is required")
    print("Using real dpkg-deb" if DPKG else "Using a Python tar extraction fixture for dpkg-deb")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        fixture(root, "valid-rootless", lambda _: None)
        fixture(root, "rootful-alias", lambda items: items.append(entry(BT)), "outside var/jb/")
        fixture(root, "duplicate-file", lambda items: items.append(entry(ROOTLESS + BT)), "duplicate payload entry")
        fixture(root, "file-directory-collision", lambda items: items.append(entry(ROOTLESS + BT, kind=tarfile.DIRTYPE)), "duplicate payload entry")
        fixture(root, "duplicate-directory", lambda items: items.append(entry(ROOTLESS.rstrip("/"), kind=tarfile.DIRTYPE)), "duplicate payload entry")
        fixture(root, "traversal-path", lambda items: items.append(entry(ROOTLESS + "../" + BT)), "non-canonical payload path")
        fixture(root, "absolute-path", lambda items: items.append(entry("/" + ROOTLESS + BT)), "non-canonical payload path")
        fixture(root, "dot-path", lambda items: items.append(entry(ROOTLESS + "./" + BT)), "non-canonical payload path")
        fixture(root, "unexpected-control", lambda items: items.append(entry("./control/extra")), "outside var/jb/")
        fixture(root, "unexpected-directory", lambda items: items.append(entry(ROOTLESS + "extra", kind=tarfile.DIRTYPE)), "unexpected payload directory")
        fixture(root, "symlink", lambda items: items.append(entry(ROOTLESS + "extra", kind=tarfile.SYMTYPE)), "non-regular payload entry")
        def app_entry(items):
            return next(member for member, _ in items if member.name == "./" + ROOTLESS + BINARIES[0])

        fixture(root, "non-root-owner", lambda items: setattr(app_entry(items), "uid", 501), "archive owner must be 0:0")
        fixture(root, "bad-mode", lambda items: setattr(app_entry(items), "mode", 0o644), "executable mode invalid")
        fixture(root, "missing-file", lambda items: items.pop(), "missing payload")
        def wrong_daemon(items):
            index = next(i for i, (member, _) in enumerate(items) if member.name == "./" + ROOTLESS + BT)
            items[index] = entry(ROOTLESS + BT, b"different", 0o755)

        fixture(root, "wrong-daemon", wrong_daemon, "differs from backend input")

        def replace_binary(items, role, data):
            index = next(i for i, (member, _) in enumerate(items) if member.name == "./" + ROOTLESS + role)
            items[index] = entry(items[index][0].name, data, 0o755)

        def replace_app(items, data):
            replace_binary(items, BINARIES[0], data)

        def set_owner(items, xml=OWNER_XML, der=None):
            slots = [entitlement(5, 0xFADE7171, xml)]
            if der is not None:
                slots.append(entitlement(7, 0xFADE7172, der))
            replace_binary(items, OWNER, macho("owner", *slots))

        def set_observer(items, data):
            set_owner(items)
            replace_binary(items, OBSERVER, data)

        unsigned = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 2, 0, 0, 0, 0)
        fixture(root, "unsigned", lambda items: replace_app(items, unsigned), "missing embedded code signature")
        fixture(root, "no-code-directory", lambda items: replace_app(
            items, macho("app", (2, struct.pack(">II", 0xFADE0C01, 8)), with_directory=False)),
            "missing primary CodeDirectory")
        fixture(root, "app-unsigned-filename-identifier", lambda items: replace_app(
            items, macho("app", (0x1000, code_directory()), primary=code_directory(UNSIGNED_ID))),
            "unexpected App CodeDirectory identifier in slot 0x0")
        fixture(root, "app-wrong-alternate-identifier", lambda items: replace_app(
            items, macho("app", (0x1000, code_directory(UNSIGNED_ID)))),
            "unexpected App CodeDirectory identifier in slot 0x1000")
        fixture(root, "app-identifier-prefix", lambda items: replace_app(
            items, macho("app", primary=code_directory(APP_ID + ".other"))),
            "unexpected App CodeDirectory identifier in slot 0x0")
        fixture(root, "app-duplicate-alternate-slot", lambda items: replace_app(
            items, macho("app", (0x1000, code_directory()), (0x1000, code_directory()))),
            "invalid CodeDirectory slot 0x1000")
        fixture(root, "app-unexpected-directory-slot", lambda items: replace_app(
            items, macho("app", (0x1005, code_directory()))), "invalid CodeDirectory slot 0x1005")
        fixture(root, "app-identifier-offset-outside-strings", lambda items: replace_app(
            items, macho("app", primary=code_directory(ident_offset=1000))),
            "invalid App CodeDirectory identifier bounds")
        fixture(root, "app-identifier-no-nul-before-hashes", lambda items: replace_app(
            items, macho("app", primary=code_directory(terminated=False))),
            "unterminated App CodeDirectory identifier")
        for slot, magic in [(5, 0xFADE7171), (7, 0xFADE7172), (2, 0xFADE7172)]:
            fixture(root, f"unexpected-entitlements-{slot}", lambda items: replace_binary(
                items, OWNER, macho("owner", (slot, struct.pack(">II", magic, 8)))), "unexpected embedded signing entitlements")
        fixture(root, "app-missing-entitlement", lambda items: replace_app(items, macho("app")),
                "missing XML signing entitlements")
        fixture(root, "app-wrong-application-identifier", lambda items: replace_app(
            items, signed_app(plistlib.dumps({"application-identifier": "com.example.other"}))),
            "unexpected entitlement keys or groups")
        fixture(root, "app-xml-and-der", lambda items: replace_app(items, signed_app(der=APP_DER)),
                app_der_present=True)
        fixture(root, "app-conflicting-der", lambda items: replace_app(items, signed_app(der=APP_DER[:-1] + b"x")),
                "unexpected DER signing entitlements")
        fixture(root, "app-ldid-disagreement", lambda _: None,
                "unexpected entitlement keys or groups", app_stdout=plistlib.dumps({}))
        fixture(root, "ldid-read-failed", lambda _: None, "ldid did not confirm", ldid_result=(1, b""))
        fixture(root, "ldid-unexpected-entitlements", lambda _: None, "ldid did not confirm",
                ldid_result=(0, b"private fixture entitlement"))

        fixture(root, "device-owner-xml", set_owner, device_candidate=True)
        fixture(root, "device-observer-xml-and-der", lambda items: set_observer(
            items, macho("observer", entitlement(5, 0xFADE7171, OBSERVER_XML),
                         entitlement(7, 0xFADE7172, OBSERVER_DER))),
            device_candidate=True, observer_der_present=True)
        fixture(root, "device-observer-missing-entitlements", lambda items: set_observer(
            items, macho("observer")), "missing XML signing entitlements", device_candidate=True)
        fixture(root, "device-observer-extra-entitlement", lambda items: set_observer(
            items, macho("observer", entitlement(5, 0xFADE7171,
                plistlib.dumps({**OBSERVER_POLICY, "fixture.extra": True})))),
            "unexpected entitlement keys or groups", device_candidate=True)
        fixture(root, "device-observer-wrong-value", lambda items: set_observer(
            items, macho("observer", entitlement(5, 0xFADE7171,
                plistlib.dumps({**OBSERVER_POLICY, "com.apple.MobileInternetSharing.allow": False})))),
            "unexpected entitlement keys or groups", device_candidate=True)
        fixture(root, "device-observer-xml-number", lambda items: set_observer(
            items, macho("observer", entitlement(5, 0xFADE7171, plistlib.dumps({
                "com.apple.MobileInternetSharing.allow": 1.0,
                "com.apple.wifi.manager-access": True})),
                entitlement(7, 0xFADE7172, OBSERVER_DER))),
            "unexpected entitlement keys or groups", device_candidate=True)
        fixture(root, "device-observer-ldid-number", lambda items: set_owner(items),
            "unexpected entitlement keys or groups", device_candidate=True,
            observer_stdout=plistlib.dumps({
                "com.apple.MobileInternetSharing.allow": 1.0,
                "com.apple.wifi.manager-access": True}))
        fixture(root, "device-observer-source-policy-number", lambda items: set_owner(items),
            "invalid Observer hotspot signing policy", device_candidate=True,
            observer_policy_bytes=plistlib.dumps({
                "com.apple.MobileInternetSharing.allow": 1.0,
                "com.apple.wifi.manager-access": True}))
        fixture(root, "device-observer-ldid-disagreement", set_owner,
            "unexpected entitlement keys or groups", device_candidate=True,
            observer_stdout=plistlib.dumps({}))
        fixture(root, "device-observer-false-der", lambda items: set_observer(
            items, macho("observer", entitlement(5, 0xFADE7171, OBSERVER_XML),
                entitlement(7, 0xFADE7172, OBSERVER_DER_FALSE))),
            "unexpected DER signing entitlements", device_candidate=True)
        fixture(root, "device-observer-wrong-type-der", lambda items: set_observer(
            items, macho("observer", entitlement(5, 0xFADE7171, OBSERVER_XML),
                entitlement(7, 0xFADE7172, OBSERVER_DER_WRONG_TYPE))),
            "unexpected DER signing entitlements", device_candidate=True)
        fixture(root, "device-observer-conflicting-der", lambda items: set_observer(
            items, macho("observer", entitlement(5, 0xFADE7171, OBSERVER_XML),
                entitlement(7, 0xFADE7172, OBSERVER_DER[:-1] + b"x"))),
            "unexpected DER signing entitlements", device_candidate=True)

        def sign_owner_with_wrong_app_identifier(items):
            set_owner(items)
            replace_app(items, macho("app", (0x1000, code_directory(UNSIGNED_ID))))

        fixture(root, "device-wrong-app-identifier", sign_owner_with_wrong_app_identifier,
                "unexpected App CodeDirectory identifier in slot 0x1000", device_candidate=True)
        fixture(root, "device-wrong-package-id", set_owner, "unexpected Demo package identifier",
                device_candidate=True, package_id="com.example.other")
        fixture(root, "device-owner-xml-and-der", lambda items: set_owner(items, der=OWNER_DER),
                device_candidate=True, owner_der_present=True)
        fixture(root, "device-missing-owner-group", lambda _: None,
                "missing XML signing entitlements", device_candidate=True)
        fixture(root, "device-wrong-owner-group", lambda items: set_owner(
            items, plistlib.dumps({"keychain-access-groups": ["other.group"]})),
            "unexpected entitlement keys or groups", device_candidate=True)
        fixture(root, "device-extra-owner-group", lambda items: set_owner(
            items, plistlib.dumps({"keychain-access-groups": [GROUP, "other.group"]})),
            "unexpected entitlement keys or groups", device_candidate=True)
        fixture(root, "device-extra-owner-key", lambda items: set_owner(
            items, plistlib.dumps({**OWNER_POLICY, "fixture.extra": True})),
            "unexpected entitlement keys or groups", device_candidate=True)
        fixture(root, "device-conflicting-owner-der", lambda items: set_owner(
            items, der=OWNER_DER[:-1] + b"x"), "unexpected DER signing entitlements", device_candidate=True)
        fixture(root, "device-duplicate-owner-key", lambda items: set_owner(
            items, OWNER_XML.replace(b"</dict>", b"<key>keychain-access-groups</key><array/></dict>")),
            "invalid XML entitlements", device_candidate=True)
        fixture(root, "device-ldid-disagreement", set_owner,
                "unexpected entitlement keys or groups", device_candidate=True, owner_stdout=plistlib.dumps({}))

        def sign_app_and_owner(items):
            set_owner(items)
            replace_app(items, signed_app(plistlib.dumps({"application-identifier": APP_ID, **OWNER_POLICY})))

        fixture(root, "device-extra-app-entitlement", sign_app_and_owner,
                "unexpected entitlement keys or groups", device_candidate=True)
        fixture(root, "public-rejects-device-owner", set_owner, "unexpected embedded signing entitlements")


if __name__ == "__main__":
    main()

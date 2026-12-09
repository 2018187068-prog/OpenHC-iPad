#!/usr/bin/env python3
"""Exercise the DEB auditor with synthetic payloads and no Apple binaries."""
import contextlib
import gzip
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import runpy
import shutil
import subprocess
import sys
import tarfile
import tempfile
from unittest.mock import patch

AUDIT = Path(__file__).with_name("demo-v1-audit.py")
SUMMARY = Path(__file__).with_name("demo-v1-audit-summary.py")
APP = "Applications/OpenHCDemo.app/"
BT = "usr/libexec/openhc-demo-v1/OpenHC-BTdaemon"
PLIST = "Library/LaunchDaemons/org.openhc.demo-v1.launcher.plist"
BINARIES = [APP + "OpenHCDemo", BT] + [
    f"usr/libexec/openhc-demo-v1/openhc-demo-{role}"
    for role in ("launcher", "guard", "observer", "owner")
]
FILES = {path: path.encode() for path in BINARIES}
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


def fixture(root, name, change, expected_error=None):
    package, out, bt = (root / f"{name}.{ext}" for ext in ("deb", "out", "bt"))
    bt.write_bytes(FILES[BT])
    directories = sorted({str(parent) for path in FILES for parent in PurePosixPath(ROOTLESS + path).parents})
    entries = [entry(("./" if path == "." else "./" + path), mode=0o755, kind=tarfile.DIRTYPE) for path in directories]
    entries += [
        entry("./" + ROOTLESS + path, data, 0o755 if path in BINARIES else 0o644)
        for path, data in FILES.items()
    ]
    change(entries)
    control = tar_bytes([entry("./control", CONTROL)])
    payload = tar_bytes(entries)
    package.write_bytes(deb_bytes(control, payload))
    real_run = subprocess.run
    checked_binaries = []

    def run(command, **kwargs):
        if command[0] == "fixture-ldid":
            assert command[1] == "-e"
            binary = Path(command[2])
            rel = binary.read_text()
            assert rel in BINARIES and binary.as_posix().endswith("/data/" + ROOTLESS + rel)
            checked_binaries.append(rel)
            return subprocess.CompletedProcess(command, 0, stdout="fixture permissions")
        if DPKG:
            return real_run(command, **kwargs)
        assert command[0] == "dpkg-deb"
        args = command[1:]
        if args[0] == "-f":
            return subprocess.CompletedProcess(command, 0, stdout="iphoneos-arm64\n")
        if args[0] == "--fsys-tarfile":
            return subprocess.CompletedProcess(command, 0, stdout=payload)
        assert args[0] in {"-e", "-x"}
        with tarfile.open(fileobj=io.BytesIO(control if args[0] == "-e" else payload)) as archive:
            archive.extractall(args[2], filter="data")
        return subprocess.CompletedProcess(command, 0)

    with patch.object(sys, "argv", [str(AUDIT), str(package), "--output", str(out),
                                   "--bt-daemon", str(bt), "--ldid", "fixture-ldid"]), \
            patch.object(subprocess, "run", side_effect=run), contextlib.redirect_stdout(io.StringIO()):
        try:
            runpy.run_path(str(AUDIT), run_name="__main__")
        except SystemExit as exc:
            assert expected_error and expected_error in str(exc), (name, exc)
        else:
            assert expected_error is None, name

    if expected_error:
        assert not out.exists(), name
    else:
        manifest = json.loads((out / "demo-v1-manifest.json").read_text())
        assert manifest["status"] == "PAYLOAD_AUDIT_OK"
        assert manifest["payload"] == {
            path: {"sha256": hashlib.sha256(data).hexdigest(), "mode": "0o755" if path in BINARIES else "0o644"}
            for path, data in FILES.items()
        }
        assert manifest["bt_daemon_input_sha256"] == manifest["payload"][BT]["sha256"]
        assert sorted(checked_binaries) == sorted(BINARIES)
        assert manifest["signing"]["permissions"] == dict.fromkeys(BINARIES, "fixture permissions")
        assert manifest["package_sha256"] == hashlib.sha256(package.read_bytes()).hexdigest()
        delivered = out / package.name
        shutil.copyfile(package, delivered)
        (out / "manifest").mkdir()
        (out / "demo-v1-manifest.json").rename(out / "manifest/demo-v1-manifest.json")
        summarize = runpy.run_path(str(SUMMARY))["summary"]
        report = summarize(out)
        assert "PAYLOAD_AUDIT_OK" in report and manifest["package_sha256"] in report
        assert "fixture permissions" not in report and str(package) not in report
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


if __name__ == "__main__":
    main()

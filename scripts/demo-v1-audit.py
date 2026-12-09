#!/usr/bin/env python3
"""Audit the Demo V1 DEB and emit a deterministic payload/hash manifest."""
from __future__ import annotations
import argparse, hashlib, io, json, pathlib, stat, struct, subprocess, tarfile, tempfile

EXPECTED = {
    "Applications/OpenHCDemo.app/Info.plist",
    "Applications/OpenHCDemo.app/OpenHCDemo",
    "usr/libexec/openhc-demo-v1/openhc-demo-launcher",
    "usr/libexec/openhc-demo-v1/openhc-demo-guard",
    "usr/libexec/openhc-demo-v1/openhc-demo-observer",
    "usr/libexec/openhc-demo-v1/openhc-demo-owner",
    "usr/libexec/openhc-demo-v1/OpenHC-BTdaemon",
    "Library/LaunchDaemons/org.openhc.demo-v1.launcher.plist",
}
ROOTLESS = "var/jb/"
EXPECTED_DIRS = {
    parent.as_posix()
    for path in EXPECTED
    for parent in pathlib.PurePosixPath(ROOTLESS + path).parents
}
EXECUTABLES = {path for path in EXPECTED if path.endswith("OpenHCDemo") or "/openhc-demo-" in path or path.endswith("/OpenHC-BTdaemon")}

def fail(message: str) -> None:
    raise SystemExit(f"demo-v1-audit: {message}")

def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def archive_path(member: tarfile.TarInfo) -> str:
    # dpkg-deb emits ./-prefixed paths. Reject other aliases before extraction.
    path = member.name.removeprefix("./")
    if member.isdir() and member.name in {".", "./"}:
        return "."
    if any(part in {"", ".", ".."} for part in path.split("/")):
        fail(f"non-canonical payload path {member.name!r}")
    return path

def audit_signing(path: str, binary: pathlib.Path, ldid: pathlib.Path) -> dict:
    # All six roles are thin arm64 executables signed with bare ldid -S.
    # Inspect the signature slots as well as ldid's XML extraction so a
    # DER-only entitlement cannot be mistaken for an empty permission set.
    raw = binary.read_bytes()
    if (len(raw) < 32 or struct.unpack_from("<II", raw) != (0xFEEDFACF, 0x0100000C)
            or struct.unpack_from("<I", raw, 12)[0] != 2):
        fail(f"expected a thin arm64 Mach-O executable for {path}")
    count, size = struct.unpack_from("<II", raw, 16)
    offset, end = 32, 32 + size
    if end > len(raw) or count > size // 8:
        fail(f"invalid Mach-O load commands for {path}")
    signature = None
    for _ in range(count):
        if offset + 8 > end:
            fail(f"invalid Mach-O load command for {path}")
        command, size = struct.unpack_from("<II", raw, offset)
        if size < 8 or size % 8 or offset + size > end:
            fail(f"invalid Mach-O load command for {path}")
        if command == 0x1D:  # LC_CODE_SIGNATURE
            if size != 16 or signature is not None:
                fail(f"invalid Mach-O signature command for {path}")
            signature = struct.unpack_from("<II", raw, offset + 8)
        offset += size
    if offset != end or signature is None:
        fail(f"missing embedded code signature for {path}")
    start, size = signature
    if start < end or size < 12 or start + size > len(raw):
        fail(f"invalid embedded code signature bounds for {path}")
    magic, length, slots = struct.unpack_from(">III", raw, start)
    index_end = 12 + 8 * slots
    if magic != 0xFADE0CC0 or not slots or not index_end <= length <= size:
        fail(f"invalid embedded code signature header for {path}")
    code_directory = False
    for index in range(slots):
        slot, at = struct.unpack_from(">II", raw, start + 12 + 8 * index)
        if not index_end <= at <= length - 8:
            fail(f"invalid embedded code signature slot for {path}")
        blob_magic, blob_size = struct.unpack_from(">II", raw, start + at)
        if not 8 <= blob_size <= length - at:
            fail(f"invalid embedded code signature blob for {path}")
        if slot in (5, 7) or blob_magic in (0xFADE7171, 0xFADE7172):
            fail(f"unexpected embedded signing entitlements for {path}")
        if slot == 0:
            if code_directory or blob_magic != 0xFADE0C02 or blob_size < 44:
                fail(f"invalid primary CodeDirectory for {path}")
            code_directory = True
    if not code_directory:
        fail(f"missing primary CodeDirectory for {path}")
    result = subprocess.run([str(ldid), "-e", str(binary)], capture_output=True)
    if result.returncode or result.stdout.strip():
        fail(f"ldid did not confirm empty signing entitlements for {path}")
    return {"code_directory_present": True, "entitlement_keys": []}

def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("deb", type=pathlib.Path)
    parser.add_argument("--output", type=pathlib.Path, required=True)
    parser.add_argument("--bt-daemon", type=pathlib.Path, required=True)
    parser.add_argument("--ldid", type=pathlib.Path)
    args = parser.parse_args()
    if not args.deb.is_file(): fail(f"missing DEB {args.deb}")
    if not args.bt_daemon.is_file(): fail(f"missing BTdaemon {args.bt_daemon}")
    with tempfile.TemporaryDirectory() as temp:
        temp_path = pathlib.Path(temp)
        control_path = temp_path / "control"
        subprocess.run(["dpkg-deb", "-e", str(args.deb), str(control_path)], check=True)
        for name in ("postinst", "prerm", "preinst", "postrm", "triggers"):
            if (control_path / name).exists(): fail(f"maintainer script present: {name}")
        architecture = subprocess.run(["dpkg-deb", "-f", str(args.deb), "Architecture"], check=True, text=True, capture_output=True).stdout.strip()
        if architecture not in {"iphoneos-arm64", "arm64"}: fail(f"unexpected package architecture {architecture}")
        archive = subprocess.run(["dpkg-deb", "--fsys-tarfile", str(args.deb)], check=True, capture_output=True).stdout
        archive_files = {}
        archive_paths = set()
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as payload:
            for member in payload:
                path = archive_path(member)
                if path in archive_paths:
                    fail(f"duplicate payload entry {path}")
                archive_paths.add(path)
                if member.uid != 0 or member.gid != 0:
                    fail(f"payload archive owner must be 0:0 for {path}")
                if member.isdir():
                    if path not in EXPECTED_DIRS:
                        fail(f"unexpected payload directory {path}")
                    continue
                if not member.isfile():
                    fail(f"non-regular payload entry {path}")
                if not path.startswith(ROOTLESS):
                    fail(f"payload file outside {ROOTLESS}: {path}")
                rel = path[len(ROOTLESS):]
                if rel not in EXPECTED:
                    fail(f"unexpected payload {rel}")
                archive_files[rel] = (path, member.mode)
        missing = sorted(EXPECTED - archive_files.keys())
        if missing: fail("missing payload " + ", ".join(missing))
        data_path = temp_path / "data"
        subprocess.run(["dpkg-deb", "-x", str(args.deb), str(data_path)], check=True)
        extracted = {}
        files = {}
        for rel, (path, mode) in archive_files.items():
            actual = data_path / path
            if not actual.is_file(): fail(f"missing extracted payload file {path}")
            extracted[rel] = actual
            files[rel] = {"sha256": sha256(actual.read_bytes()), "mode": oct(stat.S_IMODE(mode))}
        if files["Library/LaunchDaemons/org.openhc.demo-v1.launcher.plist"]["mode"] != "0o644":
            fail("launchd plist must be mode 0644")
        for path in EXECUTABLES:
            if files[path]["mode"] not in ("0o755", "0o775"):
                fail(f"executable mode invalid for {path}")
        info_bytes = extracted["Applications/OpenHCDemo.app/Info.plist"].read_bytes()
        if b"org.openhc.demo-v1" not in info_bytes or b"OpenHCDemo" not in info_bytes:
            fail("Info.plist does not contain the Demo bundle identity")
        bt_hash = sha256(args.bt_daemon.read_bytes())
        installed_bt = files["usr/libexec/openhc-demo-v1/OpenHC-BTdaemon"]["sha256"]
        if bt_hash != installed_bt: fail("installed BTdaemon differs from backend input")
        permissions = {
            path: audit_signing(path, extracted[path], args.ldid)
            for path in sorted(EXECUTABLES)
        } if args.ldid else {}
        args.output.mkdir(parents=True, exist_ok=True)
        manifest = {"format": 2, "package": str(args.deb), "architecture": architecture, "payload": files,
                    "package_sha256": sha256(args.deb.read_bytes()),
                    "bt_daemon_input_sha256": bt_hash,
                    "signing": {"tool": "ldid", "flags": "-S", "entitlements_source": "none", "permissions": permissions},
                    "status": "PAYLOAD_AUDIT_OK"}
        (args.output / "demo-v1-manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2, sort_keys=True))
    return 0
if __name__ == "__main__":
    main()
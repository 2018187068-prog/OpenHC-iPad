#!/usr/bin/env python3
"""Audit the Demo V1 DEB and emit a deterministic payload/hash manifest."""
from __future__ import annotations
from xml.parsers.expat import ExpatError
import argparse, hashlib, io, json, pathlib, plistlib, stat, struct, subprocess, tarfile, tempfile

APP = "Applications/OpenHCDemo.app/OpenHCDemo"
APP_ID = "org.openhc.demo-v1"
APP_POLICY = {"application-identifier": APP_ID}
APP_ENTITLEMENTS = "theos/demo-v1/AppEntitlements.plist"
APP_SIGNING_FLAGS = f"App: -S<AppEntitlements.plist> -I{APP_ID}"
EXPECTED = {
    "Applications/OpenHCDemo.app/Info.plist",
    APP,
    "usr/libexec/openhc-demo-v1/openhc-demo-launcher",
    "usr/libexec/openhc-demo-v1/openhc-demo-guard",
    "usr/libexec/openhc-demo-v1/openhc-demo-observer",
    "usr/libexec/openhc-demo-v1/openhc-demo-owner",
    "usr/libexec/openhc-demo-v1/OpenHC-BTdaemon",
    "Library/LaunchDaemons/org.openhc.demo-v1.launcher.plist",
}
ROOTLESS = "var/jb/"
OWNER = "usr/libexec/openhc-demo-v1/openhc-demo-owner"
OBSERVER = "usr/libexec/openhc-demo-v1/openhc-demo-observer"
OWNER_ENTITLEMENTS = pathlib.Path(__file__).resolve().parents[1] / "theos/demo-v1/OwnerTestingEntitlements.plist"
OBSERVER_ENTITLEMENTS = pathlib.Path(__file__).resolve().parents[1] / "theos/demo-v1/HotspotEntitlements.plist"
OBSERVER_POLICY = {
    "com.apple.MobileInternetSharing.allow": True,
    "com.apple.wifi.manager-access": True,
}
ENTITLEMENT_MAGIC = {5: 0xFADE7171, 7: 0xFADE7172}
CODE_DIRECTORY_MAGIC = 0xFADE0C02
CODE_DIRECTORY_SLOTS = {0, *range(0x1000, 0x1005)}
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

class UniqueEntitlementKeys(dict):
    def __setitem__(self, key, value):
        if key in self:
            raise ValueError("duplicate entitlement key")
        super().__setitem__(key, value)


def observer_policy_is_exact(policy: object) -> bool:
    return (isinstance(policy, dict) and set(policy) == set(OBSERVER_POLICY)
            and all(type(policy[key]) is bool and policy[key] is True for key in OBSERVER_POLICY))


def check_entitlements_xml(path: str, raw: bytes, expected: dict) -> None:
    try:
        parsed = plistlib.loads(raw, fmt=plistlib.FMT_XML, dict_type=UniqueEntitlementKeys)
    except (ValueError, TypeError, plistlib.InvalidFileException, ExpatError):
        fail(f"invalid XML entitlements for {path}")
    if path == OBSERVER:
        matches = observer_policy_is_exact(parsed)
    else:
        matches = parsed == expected
    if not matches:
        fail(f"unexpected entitlement keys or groups for {path}")


def expected_entitlements_der(policy: dict) -> bytes:
    def tlv(tag: int, payload: bytes) -> bytes:
        if len(payload) >= 128:
            fail("signing policy does not fit in short-form DER")
        return bytes((tag, len(payload))) + payload

    def text(value: str) -> bytes:
        return tlv(0x0C, value.encode("ascii"))

    def encode(value) -> bytes:
        if type(value) is bool:
            return tlv(0x01, b"\x01" if value else b"\0")
        if isinstance(value, str):
            return text(value)
        if isinstance(value, list) and all(isinstance(item, str) for item in value):
            return tlv(0x30, b"".join(text(item) for item in value))
        fail("unsupported value in signing policy")

    entries = sorted(tlv(0x30, text(key) + encode(value)) for key, value in policy.items())
    return tlv(0x31, b"".join(entries))


def audit_signing(path: str, binary: pathlib.Path, ldid: pathlib.Path, policy: dict | None) -> dict:
    # Check the slots independently of ldid's entitlement extraction.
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
    code_directories = set()
    entitlement_blobs = {}
    for index in range(slots):
        slot, at = struct.unpack_from(">II", raw, start + 12 + 8 * index)
        if not index_end <= at <= length - 8:
            fail(f"invalid embedded code signature slot for {path}")
        blob_magic, blob_size = struct.unpack_from(">II", raw, start + at)
        if not 8 <= blob_size <= length - at:
            fail(f"invalid embedded code signature blob for {path}")
        if slot in ENTITLEMENT_MAGIC or blob_magic in ENTITLEMENT_MAGIC.values():
            if policy is None:
                fail(f"unexpected embedded signing entitlements for {path}")
            if ENTITLEMENT_MAGIC.get(slot) != blob_magic or slot in entitlement_blobs:
                fail(f"invalid embedded signing entitlement slot for {path}")
            entitlement_blobs[slot] = raw[start + at + 8:start + at + blob_size]
        if slot == 0 or (path == APP and (slot in CODE_DIRECTORY_SLOTS or blob_magic == CODE_DIRECTORY_MAGIC)):
            if slot not in CODE_DIRECTORY_SLOTS or slot in code_directories or blob_magic != CODE_DIRECTORY_MAGIC or blob_size < 44:
                fail(f"invalid CodeDirectory slot {slot:#x} for {path}")
            code_directories.add(slot)
            if path == APP:
                blob = start + at
                hash_offset, ident_offset, special_slots = struct.unpack_from(">III", raw, blob + 16)
                hash_size = raw[blob + 36]
                strings_end = hash_offset - special_slots * hash_size
                if not hash_size or not 44 <= ident_offset < strings_end <= hash_offset <= blob_size:
                    fail(f"invalid App CodeDirectory identifier bounds in slot {slot:#x}")
                nul = raw.find(b"\0", blob + ident_offset, blob + strings_end)
                if nul < 0:
                    fail(f"unterminated App CodeDirectory identifier in slot {slot:#x}")
                if raw[blob + ident_offset:nul] != APP_ID.encode("ascii"):
                    fail(f"unexpected App CodeDirectory identifier in slot {slot:#x}")
    if 0 not in code_directories:
        fail(f"missing primary CodeDirectory for {path}")
    result = subprocess.run([str(ldid), "-e", str(binary)], capture_output=True)
    if policy is None:
        if result.returncode or result.stdout.strip():
            fail(f"ldid did not confirm empty signing entitlements for {path}")
        return {"code_directory_present": True, "entitlement_keys": []}
    if 5 not in entitlement_blobs:
        fail(f"missing XML signing entitlements for {path}")
    check_entitlements_xml(path, entitlement_blobs[5], policy)
    if result.returncode:
        fail(f"ldid could not inspect signing entitlements for {path}")
    check_entitlements_xml(path, result.stdout, policy)
    if 7 in entitlement_blobs and entitlement_blobs[7] != expected_entitlements_der(policy):
        fail(f"unexpected DER signing entitlements for {path}")
    evidence = {"code_directory_present": True, "entitlement_keys": list(policy),
                "der_entitlements_present": 7 in entitlement_blobs}
    if path == APP:
        evidence.update(code_directory_identifier=APP_ID, application_identifier=policy["application-identifier"])
    elif path == OWNER:
        evidence["keychain_access_groups"] = policy["keychain-access-groups"]
    return evidence

def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("deb", type=pathlib.Path)
    parser.add_argument("--output", type=pathlib.Path, required=True)
    parser.add_argument("--bt-daemon", type=pathlib.Path, required=True)
    parser.add_argument("--ldid", type=pathlib.Path)
    parser.add_argument("--device-candidate", action="store_true",
                        help="require the fixed Owner test-device signing policy")
    args = parser.parse_args()
    if args.device_candidate and args.ldid is None:
        parser.error("--device-candidate requires --ldid")
    owner_policy = None
    observer_policy = None
    if args.device_candidate:
        owner_policy = plistlib.loads(OWNER_ENTITLEMENTS.read_bytes(), dict_type=UniqueEntitlementKeys)
        groups = owner_policy.get("keychain-access-groups", [])
        if (set(owner_policy) != {"keychain-access-groups"} or not isinstance(groups, list)
                or len(groups) != 1 or not isinstance(groups[0], str) or not groups[0]):
            fail("invalid Owner test signing policy")
        observer_policy = plistlib.loads(OBSERVER_ENTITLEMENTS.read_bytes(), dict_type=UniqueEntitlementKeys)
        if not observer_policy_is_exact(observer_policy):
            fail("invalid Observer hotspot signing policy")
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
        if args.device_candidate:
            package_id = subprocess.run(["dpkg-deb", "-f", str(args.deb), "Package"],
                                        check=True, text=True, capture_output=True).stdout.strip()
            if package_id != "org.openhc.demo-v1":
                fail("unexpected Demo package identifier")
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
        policies = {APP: APP_POLICY, OWNER: owner_policy}
        if observer_policy is not None:
            policies[OBSERVER] = observer_policy
        permissions = {
            path: audit_signing(path, extracted[path], args.ldid, policies.get(path))
            for path in sorted(EXECUTABLES)
        } if args.ldid else {}
        signing = {"tool": "ldid", "flags": f"-S ({APP_SIGNING_FLAGS})",
                   "entitlements_source": APP_ENTITLEMENTS, "permissions": permissions}
        if owner_policy is not None:
            signing["flags"] = f"-S ({APP_SIGNING_FLAGS}; Observer: -S<plist>; Owner: -S<plist>)"
            signing["entitlements_source"] += "; theos/demo-v1/HotspotEntitlements.plist"
            signing["entitlements_source"] += "; theos/demo-v1/OwnerTestingEntitlements.plist"
        args.output.mkdir(parents=True, exist_ok=True)
        manifest = {"format": 2, "package": str(args.deb), "architecture": architecture, "payload": files,
                    "package_sha256": sha256(args.deb.read_bytes()),
                    "bt_daemon_input_sha256": bt_hash,
                    "signing": signing,
                    "status": "PAYLOAD_AUDIT_OK"}
        if owner_policy is not None:
            manifest["package_id"] = package_id
        (args.output / "demo-v1-manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2, sort_keys=True))
    return 0
if __name__ == "__main__":
    main()
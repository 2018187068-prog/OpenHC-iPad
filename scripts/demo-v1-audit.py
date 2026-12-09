#!/usr/bin/env python3
"""Audit the Demo V1 DEB and emit a deterministic payload/hash manifest."""
from __future__ import annotations
import argparse, hashlib, io, json, pathlib, stat, subprocess, tarfile, tempfile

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
EXECUTABLES = {path for path in EXPECTED if path.endswith("OpenHCDemo") or "/openhc-demo-" in path or path.endswith("/OpenHC-BTdaemon")}

def fail(message: str) -> None:
    raise SystemExit(f"demo-v1-audit: {message}")

def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def payload_path(relative: pathlib.Path) -> str:
    value = relative.as_posix()
    if value.startswith("var/jb/"):
        value = value[len("var/jb/"):]
    return value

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
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as payload:
            for member in payload.getmembers():
                rel = payload_path(pathlib.Path(member.name))
                if member.uid != 0 or member.gid != 0:
                    fail(f"payload archive owner must be 0:0 for {rel}")
                if member.isdir(): continue
                if not member.isfile(): fail(f"non-regular payload entry {rel}")
                if rel in archive_files: fail(f"duplicate payload entry {rel}")
                archive_files[rel] = member
        subprocess.run(["dpkg-deb", "-x", str(args.deb), str(temp_path)], check=True)
        files = {}
        for rel, member in archive_files.items():
            if rel == "control" or rel.startswith("control/"):
                continue
            path = temp_path / rel
            if not path.is_file(): fail(f"missing extracted payload file {rel}")
            files[rel] = {"sha256": sha256(path.read_bytes()), "mode": oct(stat.S_IMODE(member.mode))}
        missing = sorted(EXPECTED - files.keys())
        extra = sorted(files.keys() - EXPECTED)
        if missing: fail("missing payload " + ", ".join(missing))
        if extra: fail("unexpected payload " + ", ".join(extra))
        if files["Library/LaunchDaemons/org.openhc.demo-v1.launcher.plist"]["mode"] != "0o644":
            fail("launchd plist must be mode 0644")
        for path in EXECUTABLES:
            if files[path]["mode"] not in ("0o755", "0o775"):
                fail(f"executable mode invalid for {path}")
        info = (temp_path / "var/jb/Applications/OpenHCDemo.app/Info.plist")
        if not info.exists(): info = temp_path / "Applications/OpenHCDemo.app/Info.plist"
        info_bytes = info.read_bytes()
        if b"org.openhc.demo-v1" not in info_bytes or b"OpenHCDemo" not in info_bytes:
            fail("Info.plist does not contain the Demo bundle identity")
        bt_hash = sha256(args.bt_daemon.read_bytes())
        installed_bt = files["usr/libexec/openhc-demo-v1/OpenHC-BTdaemon"]["sha256"]
        if bt_hash != installed_bt: fail("installed BTdaemon differs from backend input")
        permissions = {}
        ldid = args.ldid or pathlib.Path("ldid")
        for path in sorted(EXECUTABLES):
            binary = temp_path / "var/jb" / path
            if not binary.exists(): binary = temp_path / path
            if args.ldid:
                result = subprocess.run([str(ldid), "-e", str(binary)], check=True, text=True, capture_output=True)
                permissions[path] = result.stdout
        args.output.mkdir(parents=True, exist_ok=True)
        manifest = {"format": 1, "package": str(args.deb), "architecture": architecture, "payload": files,
                    "bt_daemon_input_sha256": bt_hash,
                    "signing": {"tool": "ldid", "flags": "-S", "entitlements_source": "controlled build input", "permissions": permissions},
                    "status": "PAYLOAD_AUDIT_OK"}
        (args.output / "demo-v1-manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2, sort_keys=True))
    return 0
if __name__ == "__main__":
    main()
"""Compile and run default-deny BTdaemon socket admission tests."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--export-dir", type=Path, help="retain the iOS arm64 diagnostic executable")
    args = parser.parse_args()
    if args.export_dir and (os.name != "posix" or os.uname().sysname != "Darwin"):
        parser.error("--export-dir requires the native iPhoneOS SDK compiler")
    root = Path(__file__).resolve().parents[1]
    if os.name == "nt":
        if not shutil.which("zig"):
            print("SCAN_PRIVATE_STACK_ADMISSION_SKIPPED;NO_POSIX_COMPILER")
            return
        compiler = ["zig", "cc", "-target", "x86_64-linux-musl"]
    else:
        compiler = ["zig", "cc"] if shutil.which("zig") else ["cc"]
    with tempfile.TemporaryDirectory(prefix="ohc-private-admission-") as tmp:
        binary = Path(tmp) / ("admission-tests.elf" if os.name == "nt" else "admission-tests")
        subprocess.run([
            *compiler, "-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic",
            "-DOHC_START_BTDAEMON_POLICY", "-Itheos/scan-owner",
            "scripts/scan-private-stack-client-admission-tests.c",
            "theos/scan-owner/ScanPrivateStackClientAdmission.c", "-o", str(binary),
        ], cwd=root, check=True, timeout=120)
        vendor = root / "vendor/btstack-personal"
        dispatch = Path(tmp) / "dispatch-tests"
        includes = [root / "theos/scan-owner", vendor / "src", vendor / "port/ios",
                    vendor / "platform/daemon/src", vendor / "platform/posix"]
        sources = [root / "scripts/scan-private-stack-dispatch-tests.c",
                   root / "theos/scan-owner/ScanPrivateStackClientAdmission.c",
                   root / "theos/scan-owner/ScanPrivateStackEndpoint.c"]
        sources.extend(vendor / name for name in [
            "src/btstack_linked_list.c", "src/btstack_util.c", "src/btstack_run_loop.c",
            "src/btstack_run_loop_base.c", "platform/posix/btstack_run_loop_posix.c", "src/hci_dump.c"])
        subprocess.run([
            *compiler, "-std=c11", "-DHAVE_UNIX_SOCKETS",
            *("-I" + str(path) for path in includes), *(str(path) for path in sources),
            "-o", str(dispatch),
        ], cwd=root, check=True, timeout=120)
        bound = Path(tmp) / "bound-peer-tests"
        bound_sources = [source for source in sources if source.name != "scan-private-stack-dispatch-tests.c"]
        bound_sources.extend(root / name for name in [
            "scripts/scan-private-stack-peer-roles-tests.c",
            "theos/scan-owner/ScanPrivateStackPeerIdentity.c",
            "theos/scan-owner/ScanPrivateStackPeerRoles.c"])
        subprocess.run([
            *compiler, "-std=c11", "-DHAVE_UNIX_SOCKETS",
            *("-I" + str(path) for path in includes), *(str(path) for path in bound_sources),
            "-o", str(bound),
        ], cwd=root, check=True, timeout=120)
        channel = Path(tmp) / "owner-channel-tests"
        subprocess.run([
            *compiler, "-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic",
            "-Itheos/scan-owner", "scripts/scan-private-stack-owner-channel-tests.c",
            "theos/scan-owner/ScanPrivateStackOwnerChannel.c",
            "theos/scan-owner/ScanPrivateStackPeerIdentity.c", "-o", str(channel),
        ], cwd=root, check=True, timeout=120)
        if os.name == "nt":
            print("SCAN_PRIVATE_STACK_ADMISSION_COMPILED;NOT_EXECUTED_ON_WINDOWS")
        else:
            subprocess.run([str(binary)], check=True, timeout=10)
            subprocess.run([str(binary), "p1-scan"], check=True, timeout=10)
            subprocess.run([str(binary), "legacy"], check=True, timeout=10)
            subprocess.run([str(dispatch)], check=True, timeout=10)
            subprocess.run([str(dispatch), "observer"], check=True, timeout=10)
            subprocess.run([str(bound), "policy"], check=True, timeout=10)
            subprocess.run([str(bound)], check=True, timeout=10)
            subprocess.run([str(channel)], check=True, timeout=10)
        if os.name == "posix" and os.uname().sysname == "Darwin":
            native_sources = [str(source) for source in sources
                              if source.name != "scan-private-stack-dispatch-tests.c"]
            native_sources.extend(["scripts/scan-private-stack-peer-abi-tests.c",
                              "theos/scan-owner/ScanPrivateStackPeerIdentity.c",
                              "theos/scan-owner/ScanPrivateStackPeerIdentityDarwin.c",
                              "theos/scan-owner/ScanPrivateStackPeerRoles.c",
                              "theos/scan-owner/ScanPrivateStackDaemonAdmission.c",
                              "theos/scan-owner/ScanPrivateStackOwnerChannel.c",
                              "theos/scan-owner/ScanPrivateStackGuardChannel.c"])
            abi = Path(tmp) / "peer-abi"
            strict = ["-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic"]
            for source in ["ScanPrivateStackPeerIdentity", "ScanPrivateStackPeerIdentityDarwin",
                           "ScanPrivateStackPeerRoles", "ScanPrivateStackDaemonAdmission",
                           "ScanPrivateStackDaemonProvisionUnavailable"]:
                subprocess.run(["cc", *strict, "-c", str(root / "theos/scan-owner" / (source + ".c")),
                                "-o", str(Path(tmp) / (source + ".o"))], cwd=root, check=True, timeout=120)
            native_flags = ["-std=c11", "-DHAVE_UNIX_SOCKETS", *("-I" + str(path) for path in includes)]
            subprocess.run(["cc", *native_flags, *native_sources, "-o", str(abi)],
                           cwd=root, check=True, timeout=120)
            for mode in ["issuer", "eof", "input", "revoke", "idle", "exec"]:
                subprocess.run([str(abi), mode], check=True, timeout=10)
            sdk = subprocess.check_output(["xcrun", "--sdk", "iphoneos", "--show-sdk-path"],
                                          text=True).strip()
            subprocess.run(["xcrun", "--sdk", "iphoneos", "clang", "-arch", "arm64",
                            "-isysroot", sdk, "-mios-version-min=15.0", *native_flags, *native_sources,
                            "-o", str(Path(tmp) / "peer-abi-arm64")],
                           cwd=root, check=True, timeout=120)
            if args.export_dir:
                args.export_dir.mkdir(parents=True, exist_ok=True)
                shutil.copy2(Path(tmp) / "peer-abi-arm64", args.export_dir / "peer-abi-arm64")
            print("SCAN_PRIVATE_STACK_PEER_IOS_LINK_OK;BUILD_ONLY;NOT_DEVICE_EXECUTED")


if __name__ == "__main__":
    main()

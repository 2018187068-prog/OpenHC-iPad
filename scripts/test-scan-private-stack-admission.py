"""Compile and run default-deny BTdaemon socket admission tests."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def main():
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
            "-Itheos/scan-owner", "scripts/scan-private-stack-client-admission-tests.c",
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
        if os.name == "nt":
            print("SCAN_PRIVATE_STACK_ADMISSION_COMPILED;NOT_EXECUTED_ON_WINDOWS")
        else:
            subprocess.run([str(binary)], check=True, timeout=10)
            subprocess.run([str(binary), "legacy"], check=True, timeout=10)
            subprocess.run([str(dispatch)], check=True, timeout=10)
            subprocess.run([str(dispatch), "observer"], check=True, timeout=10)


if __name__ == "__main__":
    main()

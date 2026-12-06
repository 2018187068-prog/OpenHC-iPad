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
        if os.name == "nt":
            print("SCAN_PRIVATE_STACK_ADMISSION_COMPILED;NOT_EXECUTED_ON_WINDOWS")
        else:
            subprocess.run([str(binary)], check=True, timeout=10)


if __name__ == "__main__":
    main()

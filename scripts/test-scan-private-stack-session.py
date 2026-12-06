"""Compile and run the private BTstack session admission tests offline."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def main():
    root = Path(__file__).resolve().parents[1]
    if os.name == "nt":
        if not shutil.which("zig"):
            print("SCAN_PRIVATE_STACK_SESSION_SKIPPED;NO_POSIX_COMPILER")
            return
        compiler = ["zig", "cc", "-target", "x86_64-linux-musl"]
    else:
        compiler = ["zig", "cc"] if shutil.which("zig") else ["cc"]
    with tempfile.TemporaryDirectory(prefix="ohc-private-session-") as tmp:
        binary = Path(tmp) / ("session-tests.elf" if os.name == "nt" else "session-tests")
        subprocess.run([
            *compiler, "-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic",
            "-Itheos/scan-owner", "scripts/scan-private-stack-session-tests.c",
            "theos/scan-owner/ScanPrivateStackSession.c",
            "theos/scan-owner/ScanPrivateStackSessionCreate.c", "-o", str(binary),
        ], cwd=root, check=True, timeout=120)
        if os.name == "nt":
            print("SCAN_PRIVATE_STACK_SESSION_COMPILED;NOT_EXECUTED_ON_WINDOWS")
        else:
            subprocess.run([str(binary)], check=True, timeout=10)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Exercise host socket attribution and code identity; never admit a peer."""
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile


SOURCE = Path(__file__).with_name("darwin-peer-code-probe.c").resolve()
CC = ["xcrun", "--sdk", "macosx", "clang", "-std=c11", "-D_DARWIN_C_SOURCE",
      "-Wall", "-Wextra", "-Werror"]


def build_client(directory, label):
    client = directory / f"client-{label}"
    subprocess.run(CC + [f"-DOHC_PROBE_CLIENT={label}", str(SOURCE), "-o", str(client)],
                   check=True, timeout=30)
    subprocess.run(["/usr/bin/codesign", "--force", "--sign", "-", "--identifier",
                    f"local.fixture.peer-code.{label}", str(client)],
                   check=True, capture_output=True, timeout=15)
    subprocess.run(["/usr/bin/codesign", "--verify", "--strict", str(client)],
                   check=True, capture_output=True, timeout=15)
    signing = subprocess.run(["/usr/bin/codesign", "--display", "--verbose=4", str(client)],
                             check=True, capture_output=True, text=True, timeout=15)
    hashes = re.findall(r"^CDHash=([0-9a-f]{40})$", signing.stderr, re.MULTILINE)
    if len(hashes) != 1:
        raise RuntimeError("expected one fixture CodeDirectory hash")
    return client, hashes[0]


def probe(exe, endpoint, mode):
    result = subprocess.run([str(exe), mode], stdin=endpoint, capture_output=True,
                            text=True, timeout=4, check=True)
    return result.stdout.rstrip("\n")


def connected_case(exe, listener, address, client, mode, expected, close_first=False):
    with subprocess.Popen([str(client), str(address)], stdin=subprocess.PIPE) as child:
        try:
            conn, _ = listener.accept()
            with conn:
                if close_first:
                    child.stdin.close()
                    if child.wait(timeout=2) != 0:
                        raise RuntimeError("fixture peer failed to close and exit")
                seen = probe(exe, conn, mode)
                if seen not in expected or (not close_first and child.poll() is not None):
                    raise RuntimeError(f"unexpected peer-code fixture result: {mode}: {seen}")
        finally:
            child.stdin.close()
            if child.wait(timeout=9) != 0:
                raise RuntimeError("fixture peer did not cleanly exit")


def main():
    if sys.platform != "darwin":
        print("DARWIN_PEER_CODE_PROBE_NOT_RUN=non-macOS")
        return
    # Use a short private pathname so it always fits sockaddr_un.sun_path.
    with tempfile.TemporaryDirectory(prefix="ohc-peer-", dir="/tmp") as scratch:
        directory = Path(scratch)
        a, hash_a = build_client(directory, 1)
        b, hash_b = build_client(directory, 2)
        if hash_a == hash_b:
            raise RuntimeError("fixture code requirements are not distinct")
        exe = directory / "probe"
        subprocess.run(CC + [f'-DOHC_PROBE_HASH_A="{hash_a}"', f'-DOHC_PROBE_HASH_B="{hash_b}"',
                            str(SOURCE), "-framework", "Security", "-framework", "CoreFoundation",
                            "-o", str(exe)], check=True, timeout=30)
        address = directory / "peer.sock"
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            listener.bind(str(address))
            listener.listen(1)
            listener.settimeout(2)
            connected_case(exe, listener, address, a, "a", {"match"})
            connected_case(exe, listener, address, b, "b", {"match"})
            connected_case(exe, listener, address, b, "a", {"requirement-mismatch"})
            connected_case(exe, listener, address, a, "a", {"token-error"}, close_first=True)
            connected_case(exe, listener, address, a, "faults", {"faults=6"})
        if probe(exe, subprocess.DEVNULL, "a") != "bad-socket":
            raise RuntimeError("non-socket was not rejected")
    print("DARWIN_PEER_CODE_PROBE_CASES_OK=6;INJECTED_FAULTS=6;NON_ADMITTING_HOST_ONLY")


if __name__ == "__main__":
    main()

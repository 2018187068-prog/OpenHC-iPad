#!/usr/bin/env python3
"""Software-only checks of the pinned vendor transformation and effect map."""
from pathlib import Path
import runpy
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PIN = "40e17e07aac2fd46901d2a700d4b6cdb5277a3c6"
SOURCES = ("build_openhc_candidate.sh", "platform/daemon/src/daemon.c",
           "platform/daemon/src/socket_connection.c")

with tempfile.TemporaryDirectory(prefix="openhc-demo-vendor-test-") as work:
    root = Path(work)
    vendored = ROOT / "vendor/btstack-personal"
    for rel in SOURCES:
        source = vendored / rel
        raw = source.read_bytes() if source.is_file() else subprocess.check_output(
            ["git", "show", f"{PIN}:vendor/btstack-personal/{rel}"], cwd=ROOT)
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
    script = ROOT / "scripts/demo-local-derive-btdaemon.py"
    import sys
    subprocess.run([sys.executable, str(script), str(root / SOURCES[0]),
                    str(root / "build_demo_candidate.sh")], check=True)
    recipe = (root / "build_demo_candidate.sh").read_text()
    daemon = (root / "platform/daemon/src/openhc_demo_daemon.c").read_text()
    socket = (root / "platform/daemon/src/openhc_demo_socket_connection.c").read_text()
    assert "openhc_demo_adopt_owner(4)" in daemon
    assert "openhc_off_observed && hci_get_state() == HCI_STATE_OFF" in daemon
    assert "if (fd != 4) return -1;" in socket
    assert "ohc_private_stack_endpoint_open" not in socket
    assert "socket_connection_create_unix(" not in daemon
    for forbidden in ("ScanPrivateStackDaemonAdmission", "StartTrustPolicy", "ohc_private_stack_daemon_provision"):
        assert forbidden not in recipe + daemon + socket
    try:
        runpy.run_path(str(script))["render_daemon"]("vendor drift")
    except ValueError:
        pass
    else:
        raise AssertionError("anchor drift must fail closed")

p1 = (ROOT / "theos/scan-owner/ScanNativeFixedCandidate.c").read_text()
guard = (ROOT / "theos/demo-local/DemoGuard.c").read_text()
for fixed in ("/var/jb/usr/bin/launchctl", "/System/Library/LaunchDaemons/com.apple.bluetoothd.plist",
              "/System/Library/LaunchDaemons/com.apple.BlueTool.plist"):
    assert fixed in guard and fixed in p1
le_plist = "/System/Library/LaunchDaemons/com.apple.BTServer.le.plist"
assert le_plist in guard and le_plist not in p1
assert 'const char *const argv[]={SERVICE,load?"load":"unload",apple_jobs[job].plist,NULL};' in guard
print("Demo pinned vendor derivative and fixed effect map passed")

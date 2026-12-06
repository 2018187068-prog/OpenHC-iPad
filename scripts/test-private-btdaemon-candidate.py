"""Static guardrails for the personal-use BTdaemon source candidate."""
from pathlib import Path
import hashlib


def main():
    root = Path(__file__).resolve().parents[1]
    vendor = root / "vendor/btstack-personal"
    daemon = (vendor / "platform/daemon/src/daemon.c").read_text(encoding="utf-8")
    sockets = (vendor / "platform/daemon/src/socket_connection.c").read_text(encoding="utf-8")
    config = (vendor / "port/ios/btstack_config.h").read_text(encoding="utf-8")
    build = (vendor / "build_openhc_candidate.sh").read_text(encoding="utf-8-sig")
    assert b"\r" not in (vendor / "build_openhc_candidate.sh").read_bytes(), "candidate shell requires LF"
    provenance = (vendor / "OPENHC-CANDIDATE-PROVENANCE.md").read_text(encoding="utf-8")
    manifest = (vendor / "UPSTREAM-SHA256SUMS.txt").read_text(encoding="utf-8").splitlines()

    assert '"session-dir"' in daemon and "ohc_private_stack_session_resolve" in daemon
    assert "socket_connection_create_unix(btstack_session_socket) != 0" in daemon
    assert "refusing BTstack run loop" in daemon
    assert "SHOWCASE_DIR" not in daemon
    assert "umask(0077)" in daemon
    assert "notify_post(" not in daemon
    assert "BTSTACK_SET_SYSTEM_BLUETOOTH_ENABLED" in daemon
    assert "btstack_control_iphone_bt_set_enabled(packet[3])" not in daemon
    assert "btstack_control_iphone_bt_enabled()" not in daemon
    assert "unlink(path)" not in sockets and "chmod(path" not in sockets
    assert "ohc_private_stack_endpoint_open" in sockets
    assert "ohc_private_stack_client_admission_allows(fd)" in sockets
    assert sockets.count("ohc_private_stack_client_request_allows(")==2
    assert "conn->bytes_to_read > sizeof(conn->buffer) - sizeof(packet_header_t)" in sockets
    assert "close(fd);" in sockets
    assert "BTSTACK_UNIX" not in sockets
    client_header = (vendor / "platform/daemon/src/btstack_client.h").read_text(encoding="utf-8")
    assert "/tmp/BTstack" not in client_header
    allowed_modified = {"platform/daemon/src/btstack_client.h", "platform/daemon/src/btstack_server.h",
        "platform/daemon/src/daemon.c", "platform/daemon/src/socket_connection.c",
        "port/ios/btstack_config.h", "port/ios/src/btstack_control_iphone.m", "README.rootless.md"}
    for line in manifest:
        expected, rel = line.split("  ", 1)
        path = vendor / rel
        if rel == "build_btdaemon.sh":
            assert not path.exists(), "removed upstream signer must stay absent"
        elif rel in allowed_modified:
            assert path.is_file(), f"expected modified upstream file missing: {rel}"
        else:
            assert path.is_file() and hashlib.sha256(path.read_bytes()).hexdigest() == expected, f"unexpected upstream drift: {rel}"
    approved_additions = {"build_openhc_candidate.sh", "LICENSE-AND-SCOPE.md",
        "OPENHC-CANDIDATE-PROVENANCE.md", "UPSTREAM-SHA256SUMS.txt"}
    upstream_paths = {line.split("  ", 1)[1] for line in manifest}
    actual_paths = {path.relative_to(vendor).as_posix() for path in vendor.rglob("*") if path.is_file()}
    assert actual_paths - upstream_paths - approved_additions == set(), "unexpected vendor files added"
    assert "USE_LAUNCHD" not in config and "USE_SPRINGBOARD" not in config
    assert "btstack_device_name_db_corefoundation_instance" not in config
    assert "ldid" not in build and "codesign" not in build and "dpkg" not in build
    assert "ScanPrivateStackEndpoint.c" in build and "ScanPrivateStackSession.c" in build
    assert "ScanPrivateStackClientAdmission.c" in build
    assert "ScanPrivateStackDaemonAdmission.c" in build
    assert "btstack_run_loop_set_timer_handler(&openhc_admission_timer,openhc_admission_tick)" in daemon
    assert "ohc_private_stack_daemon_admission_refresh(&openhc_admission)" in daemon
    assert "ScanPrivateStackDaemonProvisionUnavailable.c" in build
    main_body = daemon[daemon.index("int main ("):]
    assert main_body.index("ohc_private_stack_guard_channel_ready(3)") < main_body.index("ohc_private_stack_daemon_provision(") < main_body.index("btstack_server_run(0)")
    unavailable = (root / "theos/scan-owner/ScanPrivateStackDaemonProvisionUnavailable.c").read_text(encoding="utf-8")
    assert "ohc_private_stack_daemon_admission_revoke(admission);" in unavailable and "return false;" in unavailable
    assert "ce9d1d50758f67307deb3f00c901a8e82894930c" in provenance
    admission = (root / "theos/scan-owner/ScanPrivateStackClientAdmission.c").read_text(encoding="utf-8")
    assert "ohc_private_stack_client_role_for(fd)!=OHC_PRIVATE_STACK_DENIED" in admission
    assert "connection->admitted_role != OHC_PRIVATE_STACK_OWNER" in sockets
    assert "ohc_private_stack_observer_event(type, channel, packet, size)" in sockets
    print("PRIVATE_BTDAEMON_CANDIDATE_GUARDRAILS_OK;DEFAULT_DENY;UNSIGNED;NOT_INSTALLED;NO_RADIO")


if __name__ == "__main__":
    main()

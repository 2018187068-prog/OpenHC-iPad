"""Drive the real FE35 CLI/Kotlin Native bridge with a local synthetic BTstack peer."""
import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import importlib.util
import errno
import json
import os
from pathlib import Path
import re
import select
import shutil
import socket
import stat
import struct
import subprocess
import threading
import time
import sys

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location(
    "btstack_socket_fixture", ROOT / "scripts/test-btstack-transport-socket.py")
_fixture = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_fixture)
_process_spec = importlib.util.spec_from_file_location(
    'scan_owner_process', ROOT / 'scripts/test-scan-owner-process.py')
_process = importlib.util.module_from_spec(_process_spec)
_process_spec.loader.exec_module(_process)

DEVICE_ID = b"CD1C73F369C5FE0B80808D3D0335EAF7D99B2AB9FE15403DC621C166FBADCB6F"
ROOT_KEY = bytes(16)
CONST_A = bytes(range(0x10, 0x20))
CONST_B = bytes(range(0x20, 0x30))
PHONE_FIRST = bytes.fromhex(_fixture.UPSTREAM_PHONE_FIRST)
EXPECTED_HANDSHAKE_REPLY = bytes.fromhex(
    "82810284c043443143373346333639433546453042383038303844334430333335"
    "454146374439394232414239464531353430334443363231433136364642414443"
    "423646868101")
EXPECTED_COMMAND4 = bytes.fromhex(
    "84a0809182938968696361724175746880900000fe3600001000800000805f9b34fb")
ASSERTIONS = 0
ASSERTION_LOCK = threading.Lock()


CASE_NATIVE_FILES = ('scan-events', 'fe35-cli-status.log', 'fe35-cli-result')


def preserve_case_evidence(guard, label):
    destination = ROOT / "artifacts/scan-owner/simulator-cases" / label
    destination.mkdir(parents=True, exist_ok=True)
    for name in CASE_NATIVE_FILES:
        source = guard / name
        if source.is_file():
            shutil.copyfile(source, destination / source.name)


def check(condition, label):
    global ASSERTIONS
    with ASSERTION_LOCK:
        ASSERTIONS += 1
    if not condition:
        raise AssertionError(label)


def validate_owner_guard_trace(status, trace, cleanup, process=False):
    """Test-only owner evidence; fixed labels, no payload/secret diagnostics.

    Independently check the native fixture's decision against existing ordered
    owner observations. A completed cleanup cannot undo an expired owner phase.
    """
    phases, expiries = {}, []
    last, lease, prelude_last, section = -1, None, -1, 0
    lines = status.splitlines()
    check(len(lines) <= 4096, "owner_guard_evidence_bound")
    for order, line in enumerate(lines):
        if line.startswith("OWNER_ASSEMBLY_PRELUDE_"):
            check((section, line) in ((0, "OWNER_ASSEMBLY_PRELUDE_BEGIN"),
                                      (1, "OWNER_ASSEMBLY_PRELUDE_END")), "owner_guard_prelude_boundary")
            section += 1
        elif line.startswith("OWNER_PHASE"):
            match = re.fullmatch(r'OWNER_PHASE effect=([0-9]+) state=([0-9]+) generation=([0-9]+) now=([0-9]+) deadline=([0-9]+) phase_deadline=([0-9]+) worker_started=([01])', line)
            check(match is not None, "owner_guard_phase_shape")
            effect, state, generation, now, deadline, phase, worker = map(int, match.groups())
            check(effect <= 9 and state <= 6, "owner_guard_generation_state")
            if section == 1:
                check(generation == 41 and not worker and effect in (0, 1, 3, 5, 6, 8) and
                      now >= prelude_last and deadline > 0, "owner_guard_prelude_phase")
                prelude_last = now
                continue
            check(section == 2 and generation == 1, "owner_guard_generation_state")
            check(now >= last and deadline > 0 and lease in (None, deadline), "owner_guard_clock_lease")
            lease, last = deadline, now
            phases.setdefault(effect, []).append(dict(order=order, state=state, now=now,
                                                     phase=phase, worker=worker))
        elif line.startswith("OWNER_EXPIRY"):
            match = re.fullmatch(r'OWNER_EXPIRY cause=phase state=([124]) now=([0-9]+) phase_deadline=([0-9]+)', line)
            check(match is not None, "owner_guard_expiry_shape")
            state, now, phase = map(int, match.groups())
            if section == 1:
                check(now >= prelude_last >= 0 and now >= phase > 0, "owner_guard_prelude_expiry")
                prelude_last = now
                continue
            check(section == 2 and state == 4 and now >= last and now >= phase > 0, "owner_guard_expiry_clock")
            check(not expiries, "owner_guard_expiry_once")
            expiries.append(dict(order=order, now=now, phase=phase))
            last = now
    check(section == 2, "owner_guard_prelude_boundary")
    # A private-process guard may recover only after the host broker closes;
    # run_scan_case verifies its actual recovery separately after this check.
    required = (0, 1, 2, 3, 4, 6)
    check(all(len(phases.get(e, [])) == 1 for e in required), "owner_guard_effects_once")
    check(len(phases.get(9, [])) in ((0, 1) if process else (1,)), "owner_guard_release_count")
    p = {e: values[0] for e, values in phases.items()}
    check(all(p[a]['order'] < p[b]['order'] for a, b in zip(required, required[1:])),
          "owner_guard_effect_order")
    check(all(p[e]['state'] == state for e, state in ((0, 1), (1, 2), (2, 3), (3, 3), (4, 3), (6, 4))) and
          (9 not in p or p[9]['state'] == 0),
          "owner_guard_effect_states")
    check(all(p[e]['worker'] == int(e not in (0, 1)) for e in required), "owner_guard_worker_lifetime")
    check(len(phases.get(5, [])) >= 1, "owner_guard_heartbeat_started")
    restores, delegates = len(phases.get(7, [])), len(phases.get(8, []))
    check((restores, delegates) in ((1, 0), (0, 1)), "owner_guard_exclusive_decision")
    decision = 8 if delegates else 7
    check(p[6]['order'] < p[decision]['order'] and
          (9 not in p or p[decision]['order'] < p[9]['order']) and
          p[decision]['state'] == (6 if delegates else 5), "owner_guard_decision_order")
    stop_deadline = p[6]['phase']
    check(1000 <= stop_deadline < lease and stop_deadline - 1000 <= p[4]['now'],
          "owner_guard_fixed_stop_deadline")
    if cleanup and delegates:
        check(len(expiries) == 1, "owner_guard_delegation_requires_expiry")
        expiry = expiries[0]
        check(p[4]['order'] < expiry['order'] < p[6]['order'] and
              expiry['phase'] == stop_deadline == p[8]['phase'] and
              p[8]['now'] >= expiry['now'], "owner_guard_expiry_before_delegation")
        expected = 2
    elif cleanup:
        completed = p[7]['phase'] - 3000
        check(not expiries and stop_deadline - 1000 <= completed < stop_deadline and
              p[7]['now'] >= completed, "owner_guard_restore_before_deadline")
        expected = 1
    else:
        check(delegates == 1, "owner_guard_uncertain_cleanup_delegates")
        expected = 3
    markers = re.findall(r'^OWNER_GUARD_DECISION=([0-9]+)$', trace, re.MULTILINE)
    check(markers == [str(expected)], "owner_guard_native_trace_agreement")
    return expected


def safe_launch_metadata(stdout, stderr, bundle_id, *, accept_pid=True):
    """Persist shape/known labels only, never arbitrary subprocess output."""
    def text(value):
        return value.decode('utf-8', 'replace') if isinstance(value, bytes) else value or ''
    def size(value):
        return len(value) if isinstance(value, bytes) else len((value or '').encode('utf-8'))
    # A native pid_t fits in a signed 32-bit integer. Do not parse arbitrary
    # subprocess output as a PID or publish diagnostic stream contents.
    match = re.fullmatch(re.escape(bundle_id) + r': ([1-9][0-9]{0,9})\s*', text(stdout))
    reported_pid = int(match[1]) if match else None
    if reported_pid is not None and not 1 < reported_pid <= 0x7fffffff:
        reported_pid = None
    labels = ('Failed to launch', 'Unable to boot', 'Unable to lookup',
              'Application is already running', 'Request denied')
    return dict(pid=reported_pid if accept_pid else None,
                stdout_shape='pid' if reported_pid else 'other' if stdout else 'empty',
                stdout_size=size(stdout), stderr_size=size(stderr),
                stderr_label=next((label for label in labels if label in text(stderr)), 'unclassified' if stderr else 'empty'))


FE35_TEST_BUNDLE = 'com.gcbond.openhc.fe35-cli-smoke'
# One recognized system record, not a completed launch or a unique attempt.
HOST_LOG_MESSAGE = ('Executing launch request for app(lication)?<' + FE35_TEST_BUNDLE.replace('.', '[.]') +
                    '([(][0-9A-Fa-f-]{36}[)])?> [(]FBApplicationProcess[)]')
HOST_LOG_BYTES = 64 * 1024
HOST_LOG_SECONDS = 3


def read_bounded_host_log(argv):
    """Read only into bounded memory; no shell, raw files, or stderr output."""
    child = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, bufsize=0)
    try:
        # Budget for reading/waiting after synchronous Popen, not a wall-clock
        # limit on spawn. Cleanup gets one separate, best-effort wait below.
        deadline = time.monotonic() + HOST_LOG_SECONDS
        raw = bytearray()
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([child.stdout], [], [], remaining)[0]:
                return 'unavailable', b''
            chunk = os.read(child.stdout.fileno(), min(4096, HOST_LOG_BYTES + 1 - len(raw)))
            if not chunk:
                remaining = deadline - time.monotonic()
                if remaining > 0 and child.wait(timeout=remaining) == 0:
                    return 'complete', raw
                return 'unavailable', b''
            if len(raw) + len(chunk) > HOST_LOG_BYTES:
                return 'truncated', b''
            raw.extend(chunk)
    finally:
        child.stdout.close()
        if child.poll() is None:
            child.kill()  # Only the direct, read-only host log helper.
            child.wait(timeout=0.25)  # A timeout propagates as unavailable; reap is not guaranteed.


def host_launch_diagnostic(start, end):
    unavailable = dict(status='unavailable', events=[], attempt='unknown')
    if sys.platform != 'darwin' or not timedelta(0) < end - start <= timedelta(seconds=60):
        return unavailable
    # CLI arguments have second precision; recheck each record against the
    # original, unrounded window below. Never broaden the predicate on failure.
    fmt = '%Y-%m-%d %H:%M:%S%z'
    predicate = ('process == "runningboardd" AND subsystem == "com.apple.runningboard" AND '
                 f'eventMessage MATCHES "{HOST_LOG_MESSAGE}"')
    try:
        status, raw = read_bounded_host_log([
            '/usr/bin/log', 'show', '--style', 'ndjson', '--no-pager', '--info', '--timezone', 'UTC',
            '--start', start.strftime(fmt), '--end', (end + timedelta(seconds=1)).strftime(fmt),
            '--predicate', predicate,
        ])
        if status != 'complete':
            return dict(unavailable, status='truncated' if status == 'truncated' else 'unavailable')
        lines = raw.splitlines()
        if not lines:
            return unavailable
        trailer = json.loads(lines[-1])
        if not isinstance(trailer, dict) or 'finished' not in trailer:
            return unavailable
        seen = False
        for line in lines[:-1]:
            row = json.loads(line)
            if not isinstance(row, dict) or 'finished' in row:
                return unavailable
            message = row.get('eventMessage')
            if (row.get('subsystem') != 'com.apple.runningboard' or
                    not str(row.get('processImagePath', '')).endswith('/runningboardd') or
                    not isinstance(message, str) or
                    not re.fullmatch(HOST_LOG_MESSAGE, message)):
                continue
            stamp = datetime.fromisoformat(row['timestamp'])
            if stamp.tzinfo is None:
                return unavailable
            seen |= start <= stamp <= end
        # A system record for this bundle in the window is not a receipt for
        # this invocation, a child identity, or proof of launch/exit/isolation.
        return dict(status='observed' if seen else 'empty', attempt='unknown',
                    events=['runningboard-launch-request-record'] if seen else [])
    except (OSError, subprocess.TimeoutExpired, ValueError, KeyError, TypeError, RecursionError):
        return unavailable


class LaunchAttemptEvidence:
    def __init__(self, destination, bundle_id, *other_files):
        self.sidecar = destination / 'host-launch-diagnostic.json'
        self.enabled = bundle_id == FE35_TEST_BUNDLE
        self.start = self.window = None
        # Do not combine evidence from two attempts in a reused artifact folder.
        for name in (self.sidecar.name, *CASE_NATIVE_FILES, *other_files):
            (destination / name).unlink(missing_ok=True)

    def before_launch(self):
        if self.enabled:
            self.start = datetime.now(timezone.utc)

    def timed_out(self):
        if self.start is not None:
            self.window = (self.start, datetime.now(timezone.utc))

    def diagnose_after_cleanup(self):
        if self.window is None:
            return
        try:
            self.sidecar.write_text(json.dumps(host_launch_diagnostic(*self.window),
                sort_keys=True) + '\n', encoding='ascii')
        except Exception:
            pass  # Optional evidence cannot replace the original launch failure.


def fixture_process_state(pid):
    # A result file precedes return from main; it is not proof of process exit.
    # Signal zero observes only. PID reuse is conservatively treated as live.
    if pid is None or sys.platform != 'darwin':
        return 'unproven'
    try:
        os.kill(pid, 0)
    except OSError as error:
        return 'exited' if error.errno == errno.ESRCH else 'observation-failed'
    return 'present'


def fixture_launch_progress(path):
    """Classify two fixture-only bytes without copying arbitrary file content."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_NOFOLLOW', 0))
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return 'read-failed'
            return {b'E': 'entered', b'ED': 'dispatch-ready'}.get(os.read(fd, 3), 'invalid')
        finally:
            os.close(fd)
    except FileNotFoundError:
        return 'not-observed'
    except OSError:
        return 'read-failed'


def exact(conn, count):
    result = bytearray()
    while len(result) < count:
        part = conn.recv(count - len(result))
        if not part:
            raise EOFError("peer closed before frame was complete")
        result.extend(part)
    return bytes(result)


def read_packet(conn, observe_typed=None):
    kind, channel, size = struct.unpack("<HHH", exact(conn, 6))
    if observe_typed is not None:
        observe_typed(kind, channel, size, None, None)
    body = exact(conn, size)
    if observe_typed is not None and kind == 1 and size >= 3:
        opcode, length = struct.unpack("<HB", body[:3])
        observe_typed(kind, channel, size, opcode, length)
    return kind, channel, body


def send_packet(conn, kind, channel, body):
    conn.sendall(struct.pack("<HHH", kind, channel, len(body)) + body)


def send_event(conn, code, params):
    send_packet(conn, 4, 0, bytes([code, len(params)]) + params)


def read_command(conn, ocf, params, observe_typed=None, *, observe_complete=None):
    kind, channel, size = struct.unpack("<HHH", exact(conn, 6))
    prefix = b""
    if observe_typed is not None:
        observe_typed(kind, channel, size, None, None)
        # Capture only the fixed command header before the unchanged shape
        # assertion. Never drain or accept an unexpected cleanup command.
        # This uses the existing socket bound, with no retry or new timeout.
        if kind == 1 and size >= 3:
            prefix = exact(conn, 3)
            opcode, length = struct.unpack("<HB", prefix)
            observe_typed(kind, channel, size, opcode, length)
    check((kind, channel, size) == (1, 0, len(params) + 3),
          "command header expected_ocf=" + hex(0xF400 | ocf) +
          " actual=(kind=" + str(kind) + ",channel=" + str(channel) + ",size=" + str(size) + ")")
    packet = prefix + exact(conn, size - len(prefix))
    # Full read of an expected-size candidate, not validated opcode/parameters.
    if observe_complete is not None:
        observe_complete()
    opcode, length = struct.unpack("<HB", packet[:3])
    body = packet[3:]
    check(opcode == (0xF400 | ocf), "command opcode")
    check(length == len(params), "command parameter length")
    check(body == params, "command parameters")


def ea(value):
    result = bytearray()
    while True:
        group = value & 0x7f
        value >>= 7
        result.append(group | (0x80 if value == 0 else 0))
        if value == 0:
            return bytes(result)


def read_ea(data, offset):
    value = 0
    for index in range(4):
        byte = data[offset + index]
        value |= (byte & 0x7f) << (7 * index)
        if byte & 0x80:
            return value, offset + index + 1
    raise AssertionError("unterminated EA")


def crc16_arc(data):
    crc = 0
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (0xA001 if crc & 1 else 0)
    return crc


def cipher_material(seed):
    h1 = bytes(CONST_A[(i + 3) % 16] ^ CONST_B[i] for i in range(16))
    derived = bytes(h1[(i - 5 + 16) % 16] ^ ROOT_KEY[i] for i in range(16))
    material = hmac.new(derived, seed, hashlib.sha256).digest()
    return material[:16], material[16:32]


class HandshakeTiming:
    """Fixed, bounded numeric diagnostics; durations nest, never sum clocks."""
    LABELS = ('fixture_prepare', 'openssl_encrypt', 'openssl_decrypt',
              'bridge_start_decode', 'handshake_reply_decode', 'command4_decode',
              'request_send', 'handshake_reply_header', 'auth_listener_conflict',
              'auth_listener', 'auth_sdp_read', 'auth_flow')

    def __init__(self):
        self.events = []

    def measure(self, label, operation, *args, **kwargs):
        if label not in self.LABELS:
            raise ValueError('handshake_timing_unknown_stage')
        start = time.monotonic_ns()
        ok = False
        try:
            value = operation(*args, **kwargs)
            ok = (value.returncode == 0 if label in ('openssl_encrypt', 'openssl_decrypt') else True)
            return value
        finally:
            if len(self.events) < 24:
                self.events.append(dict(stage=label, start_ns=start,
                    end_ns=time.monotonic_ns(), ok=ok))

    def header(self, kind, channel, size, opcode, length):
        if len(self.events) < 24:
            self.events.append(dict(stage='handshake_reply_header', at_ns=time.monotonic_ns(),
                kind=int(kind), channel=int(channel), size=int(size),
                opcode=-1 if opcode is None else int(opcode),
                length=-1 if length is None else int(length)))


def measured(timing, label, operation, *args, **kwargs):
    return (timing.measure(label, operation, *args, **kwargs) if timing is not None
            else operation(*args, **kwargs))


def aes_cfb(data, seed, decrypt=False, timing=None, crypto=None):
    key, iv = cipher_material(seed)
    if crypto is not None:
        return crypto.transform('cfb', data, key, iv, decrypt=decrypt)
    operation = "-d" if decrypt else "-e"
    result = measured(timing, 'openssl_decrypt' if decrypt else 'openssl_encrypt', subprocess.run,
        ["openssl", "enc", operation, "-aes-128-cfb", "-K", key.hex(), "-iv", iv.hex(), "-nopad"],
        input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    if result.returncode:
        raise RuntimeError("synthetic AES-CFB operation failed")
    return result.stdout


def aes_ctr(data, key, nonce):
    # Legacy standalone peer keeps its independent OpenSSL path. CID passes
    # ResidentWire explicitly and does not invoke a process for live records.
    result = subprocess.run(['openssl', 'enc', '-aes-128-ctr', '-K', key.hex(),
        '-iv', nonce.hex()], input=data, capture_output=True, check=True)
    return result.stdout


def encrypted_frame(outer_type, plaintext, seed, timing=None, crypto=None):
    encrypted = aes_cfb(plaintext, seed, timing=timing, crypto=crypto)
    flags = ea(1) + ea(10) + ea(1) + ea(8) + seed
    body = b"\x7f" + ea(outer_type) + flags + ea(len(encrypted)) + encrypted
    return body + struct.pack("<H", crc16_arc(body))


def decode_frame(frame, timing=None, crypto=None):
    check(len(frame) >= 8 and frame[0] == 0x7f, "Nearby frame header")
    check(struct.unpack("<H", frame[-2:])[0] == crc16_arc(frame[:-2]), "Nearby frame CRC")
    outer, pos = read_ea(frame, 1)
    flag, pos = read_ea(frame, pos)
    flag_size, pos = read_ea(frame, pos)
    flag_bytes = frame[pos:pos + flag_size]
    pos += flag_size
    size, pos = read_ea(frame, pos)
    payload = frame[pos:pos + size]
    check(pos + size + 2 == len(frame), "Nearby frame exact length")
    seed = None
    if flag & 1:
        tag, at = read_ea(flag_bytes, 0)
        seed_size, at = read_ea(flag_bytes, at)
        check(tag == 1 and seed_size == 8 and at + seed_size == len(flag_bytes), "Nearby seed TLV")
        seed = flag_bytes[at:]
        payload = aes_cfb(payload, seed, decrypt=True, timing=timing, crypto=crypto)
    return outer, flag, payload


def encrypted_command_request(timing=None, crypto=None):
    request = ea(2) + ea(19) + ea(9) + b"hicarAuth" + ea(0)
    payload = ea(3) + ea(len(request)) + request
    return encrypted_frame(2, payload, bytes(range(0xd1, 0xd9)), timing, crypto)


def prepare_handshake_request(timing, crypto=None):
    # Only fixed synthetic command3 depends on constants. Never precompute or
    # substitute bridge_start, negotiated inputs, or a live response decode.
    if crypto is None:
        return measured(timing, 'fixture_prepare', encrypted_command_request, timing)
    return measured(timing, 'fixture_prepare', encrypted_command_request, timing, crypto)


def assert_service_record(params, uuid, channel):
    check(uuid in params, "SDP UUID bytes")
    check(bytes([0x08, channel]) in params, "SDP RFCOMM channel bytes")
    check(b"\x09\x00\x04\x35\x0c" in params, "SDP protocol descriptor")


def register_channel(conn, channel, status, observe_typed=None):
    read_command(conn, 0x42, bytes([channel, 0, 2]), observe_typed)
    send_event(conn, 0x85, bytes([status, channel]))


def expect_cleanup(conn, expected_auth_channel=None, expected_auth_handle=None, include_disconnect=True):
    if expected_auth_handle is not None or expected_auth_channel is not None:
        if expected_auth_handle is not None:
            read_command(conn, 0x31, struct.pack("<I", expected_auth_handle))
        if expected_auth_channel is not None:
            read_command(conn, 0x43, bytes([expected_auth_channel, 0]))
        read_command(conn, 1, b"")
        send_event(conn, 0x60, bytes([2]))
    if include_disconnect:
        read_command(conn, 0x41, struct.pack("<HB", 0x2345, 0))
        send_event(conn, 0x81, struct.pack("<H", 0x2345))
    read_command(conn, 0x31, struct.pack("<I", 0x10001))
    read_command(conn, 0x43, bytes([16, 0]))
    read_command(conn, 1, b"")
    send_event(conn, 0x60, bytes([2]))


class IncomingBoundary:
    """Bounded in-memory diagnostics for owner-success only; one final write.

    Timestamps are monotonic ns in the peer process. Native ms values have their
    own clock domain: never subtract clocks across processes/platform APIs.
    """
    STAGES = ('initial_state', 'register_control_channel', 'register_fe35_sdp',
              'control_sdp_ack_before', 'control_sdp_ack_after',
              'incoming_and_open', 'incoming_send_before', 'incoming_send_after',
              'bridge_start', 'fragmented_phone_first_and_encrypted_request',
              'encrypted_handshake_response', 'register_auth_listener_channel',
              'register_auth_sdp', 'auth_listener_ready',
              'encrypted_command4_response', 'disconnect_and_cleanup')
    BRANCHES = ('initial-state', 'control-listener', 'control-sdp',
                'incoming-accept', 'bridge-start')

    def __init__(self):
        self.started_ns = time.monotonic_ns()
        self.events = []
        self.truncated = False
        self.lock = threading.Lock()

    def _append(self, event):
        with self.lock:
            if len(self.events) < 32:
                self.events.append(dict(at_ns=time.monotonic_ns(), **event))
            else:
                self.truncated = True

    def stage(self, label):
        if label not in self.STAGES:
            raise ValueError('incoming_boundary_unknown_stage')
        self._append(dict(stage=label))

    def typed(self, branch, kind, channel, size, opcode, length):
        if branch not in self.BRANCHES:
            raise ValueError('incoming_boundary_unknown_branch')
        self._append(dict(stage=branch, kind=int(kind), channel=int(channel), size=int(size),
                          opcode=-1 if opcode is None else int(opcode),
                          length=-1 if length is None else int(length)))

    def finish(self, status, thread_stopped):
        # Fixed numeric grammar only; do not copy arbitrary native/peer text.
        native = re.findall(r'^BTSTACK_FE35_INCOMING_BOUNDARY=(-?[0-9]+(?:,-?[0-9]+){7})$',
                            status, re.MULTILINE)
        cleanup = re.findall(r'^BTSTACK_FE35_INBOUND_CLEANUP_FACTS=([01](?:,[01]){8},[0-9]+)$',
                             status, re.MULTILINE)
        with self.lock:
            return dict(version=1, started_ns=self.started_ns, finished_ns=time.monotonic_ns(),
                        events=list(self.events), truncated=self.truncated,
                        peer_thread_stopped=bool(thread_stopped), native_records=len(native),
                        native_ms=list(map(int, native[0].split(','))) if len(native) == 1 else [],
                        cleanup_records=len(cleanup),
                        cleanup_facts=list(map(int, cleanup[0].split(','))) if len(cleanup) == 1 else [])


def drive_peer(conn, case, set_step, auth_flow=None, observe_packet=None, observe_early=None,
               observe_boundary=None, prepared_request=None, timing=None, crypto=None, observe_auth=None,
               observe_open=None):
    def early(branch):
        observer = (observe_auth if branch in ('auth-listener-conflict', 'auth-listener', 'auth-sdp')
                    else observe_early)
        if observer is None:
            return None
        return lambda k, c, s, o, n: observer(branch, k, c, s, o, n)

    set_step("initial_state")
    conn.settimeout(4)
    read_command(conn, 1, b"", early('initial-state'))
    send_event(conn, 0x60, bytes([2]))
    set_step("register_control_channel")
    register_channel(conn, 16, 0, early('control-listener'))

    set_step("register_fe35_sdp")
    kind, channel, sdp = read_packet(conn, early('control-sdp'))
    check((kind, channel, sdp[:3]) == (1, 0, bytes([0x30, 0xf4, len(sdp) - 3])), "control SDP command")
    check(b"\x19\xfe\x35" in sdp[3:], "FE35 service registration")
    assert_service_record(sdp[3:], b"\x19\xfe\x35", 16)
    if observe_boundary:
        observe_boundary('control_sdp_ack_before')
    send_event(conn, 0x90, bytes([0]) + struct.pack("<I", 0x10001))
    if observe_boundary:
        observe_boundary('control_sdp_ack_after')

    if case == "incoming_timeout":
        expect_cleanup(conn, include_disconnect=False)
        return

    cid = 0x2345
    set_step("incoming_and_open")
    if observe_boundary:
        observe_boundary('incoming_send_before')
    send_event(conn, 0x82, bytes.fromhex("a1a2a3a4a5a6") + bytes([16]) + struct.pack("<H", cid))
    if observe_boundary:
        observe_boundary('incoming_send_after')
    read_command(conn, 0x44, struct.pack("<H", cid), early('incoming-accept'),
                 observe_complete=(lambda: observe_open('open_accept_read_complete')) if observe_open else None)
    if observe_open:
        observe_open('open_accept_validated')
        observe_open('open_send_before')
    try:
        send_event(conn, 0x80, bytes([0]) + bytes.fromhex("a1a2a3a4a5a6" if auth_flow else "010203040506") +
                   struct.pack("<H", 0x5678) + bytes([16]) + struct.pack("<HHB", cid, 512, 1))
    except OSError:
        if observe_open:
            observe_open('open_send_failed')
        raise
    if observe_open:
        observe_open('open_send_after')

    kind, channel, start = read_packet(conn, early('bridge-start'))
    set_step("bridge_start")
    check((kind, channel) == (7, cid), "bridge start transport header")
    start_outer, start_flag, _ = measured(timing, 'bridge_start_decode', decode_frame, start, timing, crypto)
    check((start_outer, start_flag) == (0, 0), "bridge start frame bytes")

    request = prepared_request
    if request is None:
        request = (encrypted_command_request(timing) if crypto is None else
                   encrypted_command_request(timing, crypto))
    split = len(PHONE_FIRST) // 3
    set_step("fragmented_phone_first_and_encrypted_request")
    def send_request():
        send_packet(conn, 7, cid, PHONE_FIRST[:split])
        send_packet(conn, 7, cid, PHONE_FIRST[split:] + request)
    measured(timing, 'request_send', send_request)
    set_step("encrypted_handshake_response")
    kind, channel, handshake_reply = read_packet(conn, timing.header if timing is not None else None)
    if observe_packet is not None:
        observe_packet(kind, channel, handshake_reply)
    check((kind, channel) == (7, cid), "handshake reply transport header")
    outer, flag, payload = measured(timing, 'handshake_reply_decode', decode_frame, handshake_reply, timing, crypto)
    check((outer, flag, payload) == (0, 1, EXPECTED_HANDSHAKE_REPLY), "handshake reply frame bytes")

    set_step("register_auth_listener_channel")
    measured(timing, 'auth_listener_conflict', register_channel, conn, 16, 0x71, early('auth-listener-conflict'))
    measured(timing, 'auth_listener', register_channel, conn, 17, 0, early('auth-listener'))
    set_step("register_auth_sdp")
    kind, channel, sdp = measured(timing, 'auth_sdp_read', read_packet, conn, early('auth-sdp'))
    check((kind, channel, sdp[:3]) == (1, 0, bytes([0x30, 0xf4, len(sdp) - 3])), "auth SDP command")
    uuid128 = bytes.fromhex("1c0000fe3600001000800000805f9b34fb")
    check(uuid128 in sdp[3:], "auth SDP UUID128 callback")
    assert_service_record(sdp[3:], uuid128, 17)

    if case == "listener_registration_failure":
        send_event(conn, 0x90, bytes([1]) + struct.pack("<I", 0))
        expect_cleanup(conn, expected_auth_channel=17)
        return

    set_step("auth_listener_ready")
    send_event(conn, 0x90, bytes([0]) + struct.pack("<I", 0x10002))
    set_step("encrypted_command4_response")
    kind, channel, response_frame = read_packet(conn)
    check((kind, channel) == (7, cid), "listener response transport header")
    outer, flag, payload = measured(timing, 'command4_decode', decode_frame, response_frame, timing, crypto)
    check((outer, flag) == (2, 1), "encrypted command4 frame marker")
    check(payload == EXPECTED_COMMAND4, "encrypted command4 plaintext bytes")
    check(payload.startswith(b"\x84"), "command4 TLV tag")
    check(b"\x91\x82\x93" in payload, "command4 channel and business id")
    check(b"\xfe\x36\x00\x00\x10\x00\x80\x00\x00\x80\x5f\x9b\x34\xfb" in payload,
          "command4 UUID bytes")
    if auth_flow is not None:
        measured(timing, 'auth_flow', auth_flow, conn)
        return
    set_step("disconnect_and_cleanup")
    send_event(conn, 0x81, struct.pack("<H", cid))
    expect_cleanup(conn, expected_auth_channel=17, expected_auth_handle=0x10002)


class OriginalCasePeer:
    """One-shot fixture socket ownership, not a Simulator/process controller.

    Closing a listening socket from another thread does not portably cancel
    accept. Select an explicit socketpair wakeup instead; only the peer thread
    closes its listener. Cancellation never invents app exit or native cleanup.
    """
    def __init__(self, run_peer, phase):
        self.phase, self.run_peer = phase, run_peer
        self.lock = threading.RLock()
        self.stopping = False
        self.connected = False
        self.cancel_sent = False
        self.started = self.failed = False
        self.resources, self.closed = {}, set()
        self.close_ok = True
        try:
            server = self.resources['listener'] = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server.bind(('127.0.0.1', 0))
            server.listen(1)
            server.setblocking(False)
            self.endpoint = 'tcp:' + str(server.getsockname()[1])
            reader, writer = socket.socketpair()
            self.resources.update(cancel_reader=reader, cancel_writer=writer)
            writer.setblocking(False)
            self.worker = threading.Thread(target=self.serve, daemon=True)
        except BaseException:
            for name in self.resources:
                self.close(name)
            raise

    def close(self, name):
        with self.lock:
            if name in self.closed:
                return
            try:
                self.resources[name].close()
                self.closed.add(name)
            except OSError:
                self.close_ok = False

    def serve(self):
        try:
            self.phase('peer-accept-wait')
            # Same original 45s accept bound; cancellation adds no retry and
            # does not change the connected peer's existing protocol deadlines.
            server = self.resources['listener']
            ready, _, _ = select.select([server, self.resources['cancel_reader']], [], [], 45)
            with self.lock:
                if self.stopping or self.resources['cancel_reader'] in ready:
                    self.phase('peer-accept-cancelled')
                    return
                if server not in ready:
                    raise socket.timeout('fixture_accept_timeout')
                conn, _ = server.accept()
                self.resources['connection'] = conn
                self.connected = True
            self.phase('peer-connected')
            conn.settimeout(6)
            self.run_peer(conn)
        except Exception:
            self.failed = True
            self.phase('peer-failed')
        finally:
            self.close('listener')
            if 'connection' in self.resources:
                self.close('connection')
            self.close('cancel_reader')
            self.phase('peer-finished')

    def start(self):
        self.worker.start()
        self.started = True

    def stop(self, deadline):
        self.phase('peer-stop-requested')
        with self.lock:
            self.stopping = True
            if self.worker.is_alive():
                try:
                    self.resources['cancel_writer'].sendall(b'\x00')
                    self.cancel_sent = True
                except OSError:
                    # A failed wakeup is not success. Writer EOF is another
                    # readiness event, but actual thread exit is still required.
                    pass
                conn = self.resources.get('connection')
                if conn is not None:
                    try:
                        conn.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                    self.close('connection')
            self.close('cancel_writer')
        if self.started:
            self.worker.join(max(0, deadline - time.monotonic()))
        else:
            for name in self.resources:
                self.close(name)
        self.phase('peer-join-returned')
        return self.close_ok and len(self.closed) == len(self.resources)

    def facts(self):
        with self.lock:
            return dict(connected=self.connected, cancel_sent=self.cancel_sent, failed=self.failed,
                        close_ok=self.close_ok,
                        listener_closed='listener' in self.closed,
                        cancel_reader_closed='cancel_reader' in self.closed,
                        cancel_writer_closed='cancel_writer' in self.closed,
                        connection_closed='connection' not in self.resources or 'connection' in self.closed)


def run_case(args, case):
    global ASSERTIONS
    started_assertions = ASSERTIONS
    data_dir = Path(args.data_dir)
    documents = data_dir / "Documents"
    destination = ROOT / 'artifacts/scan-owner/simulator-cases' / ('fe35-' + case)
    guard = documents / ("fe35-guard-" + case)
    guard.mkdir(parents=True)  # Claim the directory before replacing prior evidence.
    timing = HandshakeTiming()
    prepared_request = None
    try:
        attempt = LaunchAttemptEvidence(destination, args.bundle_id, 'launch-evidence.json',
                                        'launch-evidence-before-close.json', 'handshake-timing.json')
    except Exception:
        guard.rmdir()
        raise
    try:
        if case != 'incoming_timeout':
            prepared_request = prepare_handshake_request(timing)
    except BaseException:
        # No listener/thread/process exists yet. Release the empty guard.
        guard.rmdir()
        destination.mkdir(parents=True, exist_ok=True)
        (destination / 'handshake-timing.json').write_text(json.dumps(dict(
            version=1, preparation_ok=False, listener_created=False, launch_attempted=False,
            events=timing.events), sort_keys=True) + '\n', encoding='ascii')
        raise
    (guard / "ready").write_text("READY\n", encoding="ascii")
    (guard / "deadline").write_text(str(int(time.time()) + 120) + "\n", encoding="ascii")
    (guard / "heartbeat").write_text("POWER_DRIVER_OWNS_THIS\n", encoding="ascii")
    result_file = guard / "fe35-cli-result"
    cli_log = guard / 'fe35-cli-status.log'
    errors = []
    phases = []
    phases_truncated = [False]
    phase_lock = threading.Lock()
    phase_labels = frozenset(('peer-accept-wait', 'peer-accept-cancelled', 'peer-connected',
        'peer-stop-requested', 'peer-join-returned', 'peer-failed', 'peer-finished',
        'launch-start', 'launch-timeout', 'launch-returned', 'result-observed',
        'process-exit-observed', 'host-sockets-closed', 'process-observed-unproven',
        'process-observed-present', 'process-observed-exited', 'process-observed-observation-failed',
        'initial_state', 'register_control_channel', 'register_fe35_sdp', 'incoming_and_open',
        'bridge_start', 'fragmented_phone_first_and_encrypted_request', 'encrypted_handshake_response',
        'register_auth_listener_channel', 'register_auth_sdp', 'auth_listener_ready',
        'encrypted_command4_response', 'disconnect_and_cleanup'))
    origin = time.monotonic()
    def phase(label):
        # Only fixed labels supplied by this fixture. No exception, argv,
        # endpoint, payload, key or device text enters the phase certificate.
        with phase_lock:
            if label not in phase_labels:
                raise ValueError('fixture_phase_label')
            if len(phases) >= 128:
                phases_truncated[0] = True
                return  # Diagnostic saturation must not skip resource teardown.
            phases.append(dict(phase=label, elapsed_ms=int((time.monotonic() - origin) * 1000)))

    def run_peer(conn):
        peer_step = ["accept"]
        try:
            def step(value):
                peer_step[0] = value
                phase(value)
            drive_peer(conn, case, step, prepared_request=prepared_request, timing=timing)
        except Exception as exc:
            peer.failed = True
            errors.append((peer_step[0], repr(exc)))
            phase('peer-failed')

    peer = OriginalCasePeer(run_peer, phase)
    worker = peer.worker
    endpoint = peer.endpoint
    guard_rel = "Documents/" + guard.name
    evidence = dict(case=case, outcome='failed', native_evidence_scope='fresh-case-directory',
                    launch=dict(pid=None), failure='unclassified', process_state='unproven')
    join_deadline = None
    launch_attempted = False
    launch_timeout = None
    last_process_state = None
    def observe_process():
        nonlocal last_process_state
        try:
            pid = evidence['launch'].get('pid')
            state = fixture_process_state(pid) if pid is not None else 'unproven'
        except Exception:
            state = 'observation-failed'
        if state not in ('unproven', 'present', 'exited', 'observation-failed'):
            state = 'observation-failed'
        if state != last_process_state:
            phase('process-observed-' + state)
            last_process_state = state
        evidence['process_state'] = state
        return state

    def persist(name='launch-evidence.json'):
        preserve_case_evidence(guard, 'fe35-' + case)
        with phase_lock:
            recorded_phases = list(phases)
        snapshot = dict(evidence, phases=recorded_phases, phases_truncated=phases_truncated[0], peer=peer.facts(), result_present=result_file.exists(),
                        status_present=cli_log.exists(), thread_stopped=not worker.is_alive())
        (destination / name).write_text(json.dumps(snapshot, sort_keys=True) + '\n', encoding='ascii')
    try:
        peer.start()
        phase('launch-start')
        try:
            launch_attempted = True
            attempt.before_launch()
            launch = subprocess.run([
                "xcrun", "simctl", "launch", args.udid, args.bundle_id,
                endpoint, guard_rel,
            ], capture_output=True, text=True, timeout=30)
        except subprocess.TimeoutExpired as error:
            launch_timeout = error
            attempt.timed_out()
            # A partial stream is not a completed simctl launch receipt. Keep
            # app/process state unknown; never inspect a PID from timed-out output.
            evidence['launch'] = dict(
                safe_launch_metadata(error.stdout, error.stderr, args.bundle_id, accept_pid=False),
                outcome='unknown', launch_output='partial', timeout_seconds=30)
            evidence['failure'] = 'launch-timeout'
            phase('launch-timeout')
            raise
        evidence['launch'] = dict(safe_launch_metadata(launch.stdout, launch.stderr, args.bundle_id),
                                  returncode=launch.returncode)
        phase('launch-returned')
        check(launch.returncode == 0, "simulator CLI process launched")
        check(evidence['launch']['pid'] is not None, 'exact launched PID required')
        cli_started = time.monotonic()
        expected_status = 0 if case == "success" else 1
        for _ in range(60):
            if result_file.exists():
                break
            time.sleep(0.25)
        check(result_file.exists(), "CLI bounded completion result")
        phase('result-observed')
        actual_status = result_file.read_text(encoding="ascii").strip()
        # Share the original eight-second join allowance with process exit;
        # result publication happens before main returns. Never reset this
        # monotonic bound, relaunch or terminate the app to manufacture exit.
        join_deadline = time.monotonic() + 8
        observe_process()
        while evidence['process_state'] == 'present':
            remaining = join_deadline - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(.05, remaining))
            if time.monotonic() >= join_deadline:
                break
            observe_process()
        check(evidence['process_state'] == 'exited', 'exact launched process exited')
        phase('process-exit-observed')
        worker.join(max(0, join_deadline - time.monotonic()))
        check(not worker.is_alive(), "synthetic peer completed")
        cli_status = cli_log.read_text(encoding="ascii", errors="replace") if cli_log.exists() else "missing"
        check(not errors and not peer.failed, "synthetic peer assertions: " + repr(errors) + "; CLI status log: " + cli_status)
        check(actual_status == str(expected_status),
              "CLI result status expected=" + str(expected_status) + " actual=" + actual_status +
              "; CLI status log: " + cli_status)
        check((guard / "heartbeat").read_text(encoding="ascii") == "POWER_DRIVER_OWNS_THIS\n",
              "Trial remains heartbeat owner")
        elapsed = time.monotonic() - cli_started
        check(elapsed < 10, "bounded CLI scenario completion after launch")
    except BaseException as error:
        if evidence['failure'] != 'launch-timeout':
            evidence['failure'] = 'assertion' if isinstance(error, AssertionError) else 'other'
        raise
    finally:
        def finish_attempt():
            # Preserve the pre-teardown snapshot even without a launch PID.
            try:
                observe_process()
                persist('launch-evidence-before-close.json')
            finally:
                finish_teardown()

        def finish_teardown():
            nonlocal join_deadline
            if join_deadline is None:
                join_deadline = time.monotonic() + 8
            sockets_closed = peer.stop(join_deadline)
            phase('host-sockets-closed')
            process_exited = observe_process() == 'exited'
            evidence['isolation'] = dict(process_exited=process_exited,
                thread_stopped=not worker.is_alive(), sockets_closed=sockets_closed,
                safe=process_exited and not worker.is_alive() and sockets_closed)
            if not evidence['isolation']['safe'] and evidence['failure'] == 'unclassified':
                evidence['failure'] = 'isolation-unproven'
            persist()
            status = cli_log.read_text(encoding='ascii', errors='replace') if cli_log.exists() else ''
            native = IncomingBoundary().finish(status, not worker.is_alive())
            (destination / 'handshake-timing.json').write_text(json.dumps(dict(
                version=1, preparation_ok=True, listener_created=True, launch_attempted=launch_attempted,
                events=list(timing.events), thread_stopped=not worker.is_alive(), native=dict(
                    native_records=native['native_records'], native_ms=native['native_ms'],
                    cleanup_records=native['cleanup_records'], cleanup_facts=native['cleanup_facts'])),
                sort_keys=True) + '\n', encoding='ascii')
        try:
            finish_attempt()
        except Exception:
            if launch_timeout is None:
                raise
            launch_timeout.add_note('FE35 secondary failure during teardown or evidence write')
        finally:
            attempt.diagnose_after_cleanup()
    check(evidence['isolation']['safe'], 'original FE35 case isolation proven')
    check(not phases_truncated[0], 'original FE35 phase evidence complete')
    evidence.update(outcome='passed', failure='none')
    persist()  # Final certificate is durable before guard deletion or success.
    shutil.rmtree(guard)
    print("FE35_KN_INBOUND_CASE_OK=" + case)
    print("FE35_KN_INBOUND_CASE_ASSERTIONS=" + str(ASSERTIONS - started_assertions))


def run_scan_case(args, case, owner=False, process=False):
    """Real transport/common; owner cases also inject test-only OS/lease effects."""
    documents = Path(args.data_dir) / "Documents"
    label = ("owner-process-" if process else "owner-" if owner else "scan-") + case
    destination = ROOT / "artifacts/scan-owner/simulator-cases" / label
    guard = documents / (("owner-process-" if process else "owner-guard-" if owner else "scan-guard-") + case)
    guard.mkdir(parents=True)  # Claim the directory before replacing prior evidence.
    attempt = LaunchAttemptEvidence(destination, args.bundle_id, 'launch-evidence.json',
                                    'launch-status.txt', 'incoming-boundary.json',
                                    'peer-status.txt', 'broker-exit.txt')
    (guard / "ready").write_text("READY\n", encoding="ascii")
    (guard / "deadline").write_text(str(int(time.time()) + 120) + "\n", encoding="ascii")
    (guard / "heartbeat").write_text("POWER_DRIVER_OWNS_THIS\n", encoding="ascii")
    result_file = guard / "fe35-cli-result"
    status_file = guard / "fe35-cli-status.log"
    launch_progress = guard / 'fixture-launch-progress'
    errors = []
    boundary = IncomingBoundary() if owner and case == 'success' and not process else None
    peer_progress = 'not-observed'
    peer_progress_lock = threading.Lock()

    def record_peer_progress(value):
        nonlocal peer_progress
        with peer_progress_lock:
            peer_progress = value

    def observed_peer_progress():
        with peer_progress_lock:
            return peer_progress
    broker = listener = None
    if process:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        binaries = {name: ROOT / 'artifacts/scan-owner/process/bin' / name
                    for name in ('broker-test', 'guard-test')}
        broker_directory = ROOT / 'artifacts/scan-owner/process' / ('simulator-' + case)
        broker = _process.Broker(binaries, broker_directory, listener=listener)
        (guard / 'process-port').write_text(str(listener.getsockname()[1]), encoding='ascii')
        # Broker owns the inherited one-shot listener. Retain no parent copy
        # that could keep accepting/queuing connections after its first accept.
        listener.close()

    def trace_has(line):
        trace_file = guard / "scan-events"
        return trace_file.exists() and line in trace_file.read_text(encoding="ascii")

    def cleanup(conn, sdp=True):
        # A callback sink writes this synchronously before the first removal.
        if sdp:
            read_command(conn, 0x31, struct.pack("<I", 0x10001))
        else:
            read_command(conn, 0x43, bytes([16, 0]))
        check(trace_has("EVENT=CLEAR_PAIRING\nEVENT=CLOSE_CONTROL_TRANSPORT"),
              "pairing revoked before daemon cleanup")
        if sdp:
            read_command(conn, 0x43, bytes([16, 0]))
        read_command(conn, 1, b"")
        if case == "cleanup_failure":
            return
        send_event(conn, 0x60, bytes([2]))
        check(conn.recv(1) == b"", "cleanup commands sent exactly once, client closed")

    def serve(connection):
        try:
            with connection as conn:
                conn.settimeout(6)
                if process:
                    process_events = (broker.directory / 'events').read_text(encoding='ascii')
                    check('INERT_TAKEOVER' in process_events,
                          'independent guard READY/takeover acknowledged before native transport opened')
                if owner and case == "success":
                    drive_peer(conn, "success", boundary.stage if boundary else lambda _: None,
                               observe_early=boundary.typed if boundary else None,
                               observe_boundary=boundary.stage if boundary else None)
                    return
                read_command(conn, 1, b"")
                record_peer_progress('state-request-read')
                send_event(conn, 0x60, bytes([2]))
                record_peer_progress('state-reply-sent')
                if case in ("stop_rfcomm_wait", "deadline_wait"):
                    # Synchronize on the actual registration request so simulator
                    # launch latency cannot turn this into cancellation during the
                    # preceding state query. No ack means no registration ownership:
                    # cancellation must not publish SDP or unregister the channel.
                    read_command(conn, 0x42, bytes([16, 0, 2]))
                    record_peer_progress('rfcomm-request-read')
                    if case == "stop_rfcomm_wait":
                        (guard / "stop").write_text("STOP\n", encoding="ascii")
                    check(conn.recv(1) == b"", "cancelled pending registration closes socket cleanly")
                    check(trace_has("EVENT=CLEAR_PAIRING\nEVENT=CLOSE_CONTROL_TRANSPORT"),
                          "pending registration cancellation revokes before socket close")
                    return
                read_command(conn, 0x42, bytes([16, 0, 2]))
                record_peer_progress('rfcomm-request-read')
                if case == "rfcomm_failure":
                    send_event(conn, 0x85, bytes([4, 16]))
                    check(conn.recv(1) == b"", "failed RFCOMM owns no resources")
                    return
                send_event(conn, 0x85, bytes([0, 16]))
                kind, channel, record = read_packet(conn)
                check((kind, channel, record[:3]) == (1, 0, bytes([0x30, 0xf4, len(record) - 3])),
                      "scan SDP command")
                assert_service_record(record[3:], b"\x19\xfe\x35", 16)
                check(not trace_has("EVENT=PAIRING_READY"), "RFCOMM alone cannot publish pairing")
                if case == "sdp_failure":
                    # Garbage handle on failure is not ownership acknowledgement.
                    send_event(conn, 0x90, bytes([4]) + struct.pack("<I", 0x1ffff))
                    cleanup(conn, sdp=False)
                    return
                if case == "stop_sdp_wait":
                    # Deliver a late successful ack after Stop revoked the session.
                    if owner:
                        (guard / "stop").write_text("STOP\n", encoding="ascii")
                        revoke_deadline = time.monotonic() + 1
                        while not trace_has("EVENT=CLEAR_PAIRING") and time.monotonic() < revoke_deadline:
                            time.sleep(.01)
                    else:
                        time.sleep(.10)
                    check(trace_has("EVENT=CLEAR_PAIRING"), "Stop during SDP wait revoked pairing")
                    send_event(conn, 0x90, bytes([0]) + struct.pack("<I", 0x10001))
                    cleanup(conn, sdp=False)
                    return
                send_event(conn, 0x90, bytes([0]) + struct.pack("<I", 0x10001))
                cleanup(conn)
        except Exception as exc:
            errors.append(repr(exc))

    destination.mkdir(parents=True, exist_ok=True)
    peer = OriginalCasePeer(serve, lambda _: None)
    thread = None
    launch_metadata = dict(outcome='not-attempted', returncode=None, process_exited=False,
                           native_evidence_scope='fresh-case-directory')
    join_deadline = None
    primary = None
    secondary = []

    def final_step(label, run):
        try:
            return run()
        except Exception as error:
            # Fixed labels only; do not publish arbitrary I/O or broker errors.
            secondary.append((label, error))
            return None

    def observe_scan_process():
        pid = launch_metadata.get('pid')
        try:
            state = fixture_process_state(pid) if pid is not None else 'unproven'
        except Exception:
            state = 'observation-failed'
        launch_metadata.update(process_state=state, process_exited=state == 'exited')
        return state

    try:
        thread = peer.worker
        peer.start()
        launch_metadata['outcome'] = 'unknown'
        try:
            attempt.before_launch()
            launch = subprocess.run(["xcrun", "simctl", "launch", args.udid, args.bundle_id,
                peer.endpoint, "Documents/" + guard.name,
                ("owner_" if owner else "") + ("process_" if process else "") + case],
                capture_output=True, text=True, timeout=30)
        except subprocess.TimeoutExpired as exc:
            attempt.timed_out()
            # Partial streams can look like a complete launch response. They
            # are diagnostic only: no PID, observation or Simulator control.
            launch_metadata.update(safe_launch_metadata(exc.stdout, exc.stderr, args.bundle_id, accept_pid=False),
                                   outcome='timeout', launch_output='partial', timeout_seconds=30)
            # Positive observations here precede host cancellation. An absent
            # file is only a snapshot, not evidence the app did not enter/return.
            launch_metadata['before_peer_stop'] = dict(
                fixture_progress=fixture_launch_progress(launch_progress),
                fixture_result_observed=final_step('timeout-result-observation', result_file.is_file),
                peer_connected=(final_step('timeout-peer-facts', peer.facts) or {}).get('connected'),
                peer_progress=observed_peer_progress())
            raise
        launch_metadata.update(safe_launch_metadata(launch.stdout, launch.stderr, args.bundle_id,
                                                   accept_pid=launch.returncode == 0),
                               outcome='returned', launch_output='complete', returncode=launch.returncode)
        final_step('launch-status-write', lambda: (destination / 'launch-status.txt').write_text(
            json.dumps(launch_metadata, sort_keys=True) + '\n', encoding='ascii'))
        check(launch.returncode == 0, "scan fixture launched")
        for _ in range(60):
            if result_file.exists():
                break
            time.sleep(.25)
        check(result_file.exists(), "scan fixture bounded completion; evidence=" + label)
        join_deadline = time.monotonic() + 8
        result = result_file.read_text(encoding="ascii").strip()
        trace_file = guard / "scan-events"
        if result != "0":
            # The assembly prelude may fail before the normal owner creates
            # scan-events or connects. Neither missing trace nor cleanup may
            # replace the first explicit native result/status failure.
            status = final_step('native-status-read', lambda: status_file.read_text(
                encoding="ascii", errors="replace"))
            try:
                failed_trace = trace_file.read_text(encoding="ascii", errors="replace")
            except OSError:
                failed_trace = "unavailable"
            check(False, "scan fixture result=" + result + "; CLI status: " +
                  (status if status is not None else "unavailable") + "; named fixture trace: " + failed_trace)
        while observe_scan_process() == 'present':
            remaining = join_deadline - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(.05, remaining))
        check(launch_metadata['process_exited'], 'exact scan fixture process exit proven')
        thread.join(max(0, join_deadline - time.monotonic()))
        check(peer.stop(join_deadline), "scan peer sockets closed")
        status = status_file.read_text(encoding="ascii", errors="replace")
        check(not thread.is_alive() and not errors and not peer.failed, "scan socket assertions " + repr(errors) + status)
        trace = trace_file.read_text(encoding="ascii")
        expected_ready = int(case in ("ready_stop", "ready_timeout", "cleanup_failure", "background", "disconnect", "success"))
        check(trace.count("EVENT=PAIRING_READY\n") == expected_ready, "dual readiness once " + trace)
        expected_clear = 2 if owner and case == "success" else 1
        check(trace.count("EVENT=CLEAR_PAIRING\n") == expected_clear, "clear for accepted/terminal transition " + trace)
        check(trace.count("EVENT=CLOSE_CONTROL_TRANSPORT\n") == 1, "close exactly once " + trace)
        check(trace.count("CALLBACK=CLEANED\n") == 1, "cleaned exactly once " + trace)
        check("COUNTS=" + str(expected_ready) + "," + str(expected_clear) + ",1,1" in trace, "late and old callbacks inert")
        expected_cleanup = int(case in ("ready_stop", "ready_timeout", "rfcomm_failure", "sdp_failure", "background", "disconnect", "success"))
        completion = "COMPLETION=1," + str(expected_cleanup) + (",0\n" if owner and case == "success" else ",1\n")
        check(trace.count(completion) == 1, "typed worker return and independent cleanup certainty " + trace)
        check(trace.index("CALLBACK=CLEANED\n") < trace.index(completion),
              "CLEANED precedes typed return and is not cleanup success")
        check("hicar://" not in status + trace, "QR never enters diagnostic output")
        if owner:
            check("OWNER_ASSERT_FAIL=" not in trace, "all named owner assertions passed " + trace)
            if process and case == "ready_stop":
                check(trace.count("OWNER_RECEIVER_CONTROLLER_START_STOP_OK=1;RESTART_FENCED=1\n") == 1,
                      "actual receiver buttons and closed restart fence")
            validate_owner_guard_trace(status, trace, expected_cleanup, process=process)
            check(trace.count("OWNER_CORE_CLEAR\n") == 1, "owner revoked once " + trace)
            check(trace.index("OWNER_CORE_CLEAR\n") < trace.index("EVENT=CLEAR_PAIRING\n") <
                  trace.index("EVENT=CLOSE_CONTROL_TRANSPORT\n"),
                  "owner revoke precedes common terminal events and native teardown " + trace)
            expected_boundary = ('real-owner-native-common-private-channel-guard-process;injected-OS-admission-and-inert-Trial'
                                 if process else 'synthetic-OS-and-lease-real-owner-native-common')
            check('OWNER_BOUNDARIES=' + expected_boundary in trace,
                  "explicit synthetic effect boundary, real integrated code")
            check("OWNER_HANDOFF_SAME_PIN=" + str(int(case == "success")) in trace,
                  "same common PIN one-shot handoff; not authentication success")
            if case == "success":
                check("FE36_AUTH_OBJC_SOCKET_CASES_OK=4" in status,
                      "actual owner handoff feeds exported Native auth, four real-crypto socket cases")
        if process:
            # Simulator executable has returned; closing host relay transfers no
            # restore authority. Guard observes its actual host-broker parent exit.
            broker.close()
            listener.close()
            _process.wait_recovery(broker.directory)
            process_events = (broker.directory / 'events').read_text(encoding='ascii')
            check(process_events.count('ARM_IMMUTABLE') == 1, 'process guard immutable arm once')
            check(process_events.count('INERT_TAKEOVER') == 1, 'process guard READY before work')
            check(process_events.count('INERT_RESTORE_ONCE') == 1, 'independent inert recovery once')
            if case == 'cleanup_failure':
                check('RETURN_UNCERTAIN' in process_events and 'PARENT_EXIT_OBSERVED' in process_events,
                      'cleanup uncertainty cannot restore concurrently with live broker owner')
            else:
                check('RETURN_CLEAN_EXITED' in process_events, 'typed completion precedes guard restore')
        check((guard / "heartbeat").read_text(encoding="ascii") == "POWER_DRIVER_OWNS_THIS\n",
              "scan never owns power heartbeat")
    except BaseException as error:
        primary = error
        raise
    finally:
        # Preserve the pending native/launch/assertion failure. Each step is
        # attempted independently, and the first teardown failure alone still
        # fails an otherwise successful case.
        if join_deadline is None:
            join_deadline = time.monotonic() + 8
        sockets_closed = final_step('peer-stop', lambda: peer.stop(join_deadline)) is True
        process_exited = observe_scan_process() == 'exited'
        thread_stopped = final_step('peer-thread-state', lambda: not peer.worker.is_alive()) is True
        peer_facts = final_step('peer-facts', peer.facts)
        launch_metadata.update(thread_stopped=thread_stopped, sockets_closed=sockets_closed,
                               safe=process_exited and thread_stopped and sockets_closed,
                               peer=peer_facts, fixture_progress=fixture_launch_progress(launch_progress),
                               peer_progress=observed_peer_progress())

        final_step('case-evidence-copy', lambda: preserve_case_evidence(guard, label))
        if boundary is not None:
            def write_boundary():
                log = status_file
                status = log.read_text(encoding='ascii', errors='replace') if log.is_file() else ''
                (destination / 'incoming-boundary.json').write_text(
                    json.dumps(boundary.finish(status, thread_stopped), sort_keys=True) + '\n', encoding='ascii')
            final_step('boundary-write', write_boundary)
        final_step('peer-status-write', lambda: (destination / 'peer-status.txt').write_text(
            'thread_alive=' + str(not thread_stopped) + '\nerrors=' + repr(errors), encoding='utf-8'))
        if process:
            def close_broker():
                if not broker.log.closed:
                    broker.close()
            final_step('broker-close', close_broker)
            final_step('broker-exit-write', lambda: (destination / 'broker-exit.txt').write_text(
                'returncode=' + str(broker.process.poll()), encoding='ascii'))
        if secondary:
            launch_metadata['secondary_errors'] = [step for step, _ in secondary]
        final_step('launch-evidence-write', lambda: (destination / 'launch-evidence.json').write_text(
            json.dumps(launch_metadata, sort_keys=True) + '\n', encoding='ascii'))
        attempt.diagnose_after_cleanup()
        if secondary:
            if primary is None:
                raise secondary[0][1]
            primary.add_note('scan secondary failures: ' + ', '.join(step for step, _ in secondary))
    shutil.rmtree(guard)
    print(("SCAN_OWNER_NATIVE_COMMON_CASE_OK=" if owner else "SCAN_NATIVE_SOCKET_CASE_OK=") + case)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--udid", required=True)
    parser.add_argument("--bundle-id", required=True)
    parser.add_argument("--data-dir", required=True)
    parser.add_argument("--fe36-only-case", choices=("wifi_live_dmsdp_setup", "wifi_live_dmsdp_video_stop", "wifi_live_dmsdp_pcm_stop", "wifi_live_dmsdp_touch_stop", "wifi_live_dmsdp_touch_eof"))
    args = parser.parse_args()
    if getattr(args, "fe36_only_case", None):
        cid_spec = importlib.util.spec_from_file_location('fe36_cid_io', ROOT / 'scripts/test-fe36-cid-simulator.py')
        cid = importlib.util.module_from_spec(cid_spec)
        cid_spec.loader.exec_module(cid)
        if cid.run_case(args, sys.modules[__name__], args.fe36_only_case) is not True:
            raise AssertionError("focused FE36 same-session case did not pass")
        if args.fe36_only_case == "wifi_live_dmsdp_touch_eof":
            print("FE36_SAME_SESSION_MEDIA_EOF_CLEANUP_OK=1")
            print("FE36_SAME_SESSION_SYNTHETIC_RESTORE_FENCE_OK=1")
        elif args.fe36_only_case == "wifi_live_dmsdp_touch_stop":
            print("FE36_SAME_SESSION_TOUCH_WIRE_STOP_OK=1")
        elif args.fe36_only_case == "wifi_live_dmsdp_pcm_stop":
            print("FE36_SAME_SESSION_PCM_RENDER_STOP_OK=1")
        elif args.fe36_only_case == "wifi_live_dmsdp_video_stop":
            print("FE36_SAME_SESSION_VIDEO_DECODE_ENQUEUE_STOP_OK=1")
        else:
            print("FE36_SAME_SESSION_DMSDP_SETUP_OK=1")
        return
    for case in ("success", "listener_registration_failure", "incoming_timeout"):
        run_case(args, case)
    print("FE35_KN_INBOUND_ASSERTIONS=" + str(ASSERTIONS))
    for case in ("ready_stop", "rfcomm_failure", "sdp_failure", "stop_rfcomm_wait",
                 "stop_sdp_wait", "deadline_wait", "ready_timeout", "cleanup_failure"):
        run_scan_case(args, case)
    print("SCAN_NATIVE_SOCKET_TESTS_OK=8")
    for case in ("success", "ready_stop", "background", "disconnect", "rfcomm_failure", "sdp_failure",
                 "stop_rfcomm_wait", "stop_sdp_wait", "deadline_wait", "ready_timeout", "cleanup_failure"):
        run_scan_case(args, case, owner=True)
    print("SCAN_OWNER_NATIVE_COMMON_CASES_OK=11")
    for case in ('ready_stop', 'disconnect', 'cleanup_failure'):
        run_scan_case(args, case, owner=True, process=True)
    print('SCAN_OWNER_PROCESS_NATIVE_COMMON_CASES_OK=3')
    cid_spec = importlib.util.spec_from_file_location('fe36_cid_io', ROOT / 'scripts/test-fe36-cid-simulator.py')
    cid = importlib.util.module_from_spec(cid_spec)
    cid_spec.loader.exec_module(cid)
    cid.run_all(args, sys.modules[__name__])
    print("FE35_AND_SCAN_KN_ASSERTIONS=" + str(ASSERTIONS))


if __name__ == "__main__":
    main()

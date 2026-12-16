"""Actual production C incoming/cleanup socket regression, no device contact.

The bridge and owner callback are existing test effects. Production framing,
incoming deadline and cleanup code execute unchanged. Explicit modes inject
one send/close error at the OS boundary; the remaining cases use real socket IO.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import re
import select
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('incoming_peer', ROOT / 'scripts/test-fe35-cli-inbound-simulator.py')
peer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(peer)


def event(code, params, channel=0):
    body = bytes([code, len(params)]) + params
    return struct.pack('<HHH', 4, channel, len(body)) + body


def run_case(executable, case, mode):
    evidence = peer.IncomingBoundary()
    commands, errors = [], []
    reached_open = case == 'prequeued_open' or case.startswith('open_')
    attempted_accept = reached_open or mode == 5
    with tempfile.TemporaryDirectory(prefix='oh-incoming-') as directory:
        guard = Path(directory)
        (guard / 'ready').write_text('READY\n', encoding='ascii')
        (guard / 'deadline').write_text(str(int(time.time()) + 120) + '\n', encoding='ascii')
        (guard / 'heartbeat').write_text('POWER_DRIVER_OWNS_THIS\n', encoding='ascii')
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(('127.0.0.1', 0))
        server.listen(1)
        server.settimeout(8)

        def command(conn, ocf, params):
            before = len(commands)
            def observed(kind, channel, size, opcode, length):
                if opcode is not None:
                    commands.append(dict(kind=kind, channel=channel, size=size, opcode=opcode,
                                         length=length, at_ns=time.monotonic_ns()))
            peer.read_command(conn, ocf, params, observed)
            assert len(commands) == before + 1

        def serve():
            try:
                with server.accept()[0] as conn:
                    conn.settimeout(6)
                    if case == 'original_strict_late':
                        def delayed(label):
                            evidence.stage(label)
                            if label == 'control_sdp_ack_after':
                                time.sleep(.35)
                        try:
                            peer.drive_peer(conn, 'success', evidence.stage,
                                            observe_early=evidence.typed, observe_boundary=delayed)
                        except AssertionError as error:
                            assert 'expected_ocf=0xf444 actual=(kind=1,channel=0,size=7)' in str(error)
                        else:
                            raise AssertionError('original strict peer must reject timed-out cleanup')
                        return
                    evidence.stage('initial_state')
                    command(conn, 1, b'')
                    conn.sendall(event(0x60, b'\x02'))
                    evidence.stage('register_control_channel')
                    command(conn, 0x42, bytes([16, 0, 2]))
                    conn.sendall(event(0x85, bytes([0, 16])))
                    evidence.stage('register_fe35_sdp')
                    kind, channel, body = peer.read_packet(conn)
                    assert (kind, channel, body[:2]) == (1, 0, b'\x30\xf4')
                    assert body[2] == len(body) - 3
                    peer.assert_service_record(body[3:], b'\x19\xfe\x35', 16)
                    ack = event(0x90, b'\x00' + struct.pack('<I', 0x10001))
                    incoming = event(0x82, bytes.fromhex('a1a2a3a4a5a6') + bytes([16]) + struct.pack('<H', 0x2345))
                    evidence.stage('control_sdp_ack_before')
                    # Prequeued event provides a deterministic before-deadline
                    # control, without changing the C deadline or mocking time.
                    notifications = b''
                    features = (event(0x0b, b'\x00\x78\x56' + bytes(8)) +
                                event(0x23, b'\x00\x78\x56\x01\x01' + bytes(8)))
                    if case == 'prequeued_open':
                        notifications = event(0x6e, b'') + event(0x04, bytes(9) + b'\x01')
                        notifications += event(0x0f, b'\x00\x01\x09\x04')
                        notifications += event(0x61, b'\x01')
                        notifications += event(0x03, bytes.fromhex('0078560000000000000100'))
                        notifications += features
                        notifications += event(0x1b, b'\x78\x56\x05')
                        notifications += event(0x1d, b'\x00\x78\x56\x18\xcc')
                        notifications += event(0x14, b'\x00\x78\x56\x00\x00\x00')
                        notifications += event(0x38, b'\x78\x56\x00\x7d')
                        notifications += event(0xe0, b'\x78\x56\x02')
                        notifications += event(0x06, b'\x00\x78\x56')
                        notifications += event(0x08, b'\x00\x78\x56\x01')
                        notifications += event(0x12, b'\x00' + bytes(7))
                    if case == 'missing_clean':
                        notifications = features
                    conn.sendall(ack + notifications + (incoming if attempted_accept else b''))
                    evidence.stage('control_sdp_ack_after')
                    if case == 'incoming_unknown_code':
                        # Send only the event header: rejected event parameters
                        # must not be read before cleanup begins.
                        conn.sendall(event(0x99, b'xyz')[:8])
                    if case.startswith('late_'):
                        time.sleep(.35)  # deliberately exceeds original test150ms
                        evidence.stage('incoming_send_before')
                        conn.sendall(incoming)
                        evidence.stage('incoming_send_after')
                    if reached_open:
                        command(conn, 0x44, struct.pack('<H', 0x2345))
                        opened = event(0x80, b'\x00' + bytes.fromhex('010203040506') +
                                       struct.pack('<H', 0x5678) + bytes([16]) +
                                       struct.pack('<HHB', 0x2345, 512, 1))
                        if case == 'prequeued_open':
                            channel_notifications = (event(0x83, struct.pack('<HB', 0x2345, 0)) +
                                                     event(0x87, b'\x8d', 0x2345) +
                                                     event(0x88, bytes(7), 0x2345) +
                                                     event(0x89, struct.pack('<H', 0x2345), 0x2345))
                            conn.sendall(notifications + channel_notifications + opened +
                                         channel_notifications + notifications)
                            kind, channel, body = peer.read_packet(conn)
                            assert (kind, channel, body) == (7, 0x2345, b'\x7f\x80\x80\x80')
                            conn.sendall(event(0x81, struct.pack('<H', 0x2345)))
                            command(conn, 0x41, struct.pack('<HB', 0x2345, 0))
                            conn.sendall(event(0x81, struct.pack('<H', 0x2345)))
                        elif case == 'open_partial_body_timeout':
                            conn.sendall(opened[:11])  # complete headers, three body bytes
                        elif case == 'open_no_header_timeout':
                            conn.sendall(features)
                        elif case == 'open_bad_length':
                            conn.sendall(opened[:7] + b'\x0e')
                        elif case == 'open_wrong_envelope':
                            conn.sendall(event(0x87, b'\x8d', 0x2346)[:6])
                        elif case == 'open_wrong_note_cid':
                            conn.sendall(event(0x83, struct.pack('<HB', 0x2346, 0)))
                        elif case == 'open_malformed_note':
                            conn.sendall(event(0x06, bytes(2))[:8])
                        elif case == 'open_closed':
                            conn.sendall(event(0x81, struct.pack('<H', 0x2345)))
                        elif case == 'open_failed':
                            conn.sendall(features + event(0x80, b'\x0d' + opened[9:-1]))
                        elif case == 'open_eof':
                            conn.shutdown(socket.SHUT_WR)  # client still sends cleanup
                        elif case == 'open_rejected':
                            conn.sendall(opened[:6] + b'\x99' + opened[7:8])
                    if mode != 1:
                        command(conn, 0x31, struct.pack('<I', 0x10001))
                    if mode != 2:
                        command(conn, 0x43, bytes([16, 0]))
                    if mode != 3:
                        command(conn, 1, b'')
                        if case in ('late_barrier_eof', 'open_eof'):
                            return
                        if case == 'barrier_timeout':
                            assert conn.recv(1) == b''
                            return
                        if case == 'barrier_wrong_channel':
                            body = b'\x60\x01\x02'
                            conn.sendall(struct.pack('<HHH', 4, 1, 3) + body)
                        else:
                            conn.sendall(event(0x60, b'\x02'))
                    assert conn.recv(1) == b'', 'no extra command, actual socket closed'
            except BaseException as error:
                # Persist only a fixed error label; raw fixture exception remains
                # in the local assertion, not in the diagnostic certificate.
                errors.append(error)

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            proc = subprocess.run([str(executable), 'tcp:' + str(server.getsockname()[1]),
                                   directory, str(mode)], capture_output=True, text=True, timeout=10)
            thread.join(7)
            assert not thread.is_alive(), case
            assert not errors, (case, errors, proc.stdout, proc.stderr)
            assert proc.returncode == 0, (case, proc.returncode, proc.stdout, proc.stderr)
            cleanup = case in ('incoming_unknown_code', 'prequeued_open', 'missing_clean', 'late_clean')
            assert re.findall(r'^FE35_INCOMING_C_COMPLETION=(.*)$', proc.stdout, re.M) == ['1,' + str(int(cleanup)) + ',1'], (case, proc.stdout)
            assert 'FE35_INCOMING_C_CALLBACKS=1,1,1\n' in proc.stdout
            assert 'FE35_INCOMING_C_FAULTS=' + str(int(mode != 0)) + '\n' in proc.stdout
            assert proc.stdout.count('BTSTACK_TEST_BRIDGE_CLOSE_CALLED\n') == 1
            stage = ('INCOMING_EVENT_CODE_REJECTED' if case == 'incoming_unknown_code' else
                     'CONTROL_DISCONNECTED_EARLY' if case == 'prequeued_open' else
                     'OPEN_EVENT_CODE_REJECTED' if case == 'open_rejected' else
                     'OPEN_EVENT_LENGTH_REJECTED' if case in ('open_bad_length', 'open_malformed_note') else
                     'OPEN_PACKET_ENVELOPE_REJECTED' if case in ('open_wrong_envelope', 'open_wrong_note_cid') else
                     'INCOMING_OPEN_CLOSED' if case == 'open_closed' else
                     'OPEN_RESULT_FAILED' if case == 'open_failed' else
                     'RFCOMM_ACCEPT' if mode == 5 else
                     'INCOMING_OPEN' if reached_open else 'INCOMING_TIMEOUT')
            assert 'BTSTACK_FE35_INBOUND_PRIMARY_STAGE=' + stage + '\n' in proc.stdout
            headers = re.findall(r'^BTSTACK_FE35_REJECTED_EVENT (.*)$', proc.stdout, re.M)
            assert headers == {'incoming_unknown_code': ['code=153 param_length=3'],
                               'open_rejected': ['code=153 param_length=15'],
                               'open_bad_length': ['code=128 param_length=14'],
                               'open_malformed_note': ['code=6 param_length=2'],
                               'open_failed': ['code=128 status=13']}.get(case, []), (case, headers)
            packets = re.findall(r'^BTSTACK_FE35_REJECTED_PACKET (.*)$', proc.stdout, re.M)
            assert packets == {'incoming_unknown_code': ['type=4 size=5 event=153'],
                               'open_rejected': ['type=4 size=17 event=153'],
                               'open_bad_length': ['type=4 size=17 event=128'],
                               'open_wrong_envelope': ['type=4 size=3 event=256'],
                               'open_wrong_note_cid': ['type=4 size=5 event=131'],
                               'open_malformed_note': ['type=4 size=4 event=6']}.get(case, []), (case, packets)
            certificate = evidence.finish(proc.stdout, not thread.is_alive())
            assert certificate['native_records'] == certificate['cleanup_records'] == 1
            start, deadline, end, received, cleanup_start, cleanup_end, status, confirmed = certificate['native_ms']
            assert 0 < deadline - start <= 150
            assert start <= end <= cleanup_start <= cleanup_end
            assert status == 1 and confirmed == int(cleanup)
            accept = re.findall(r'^BTSTACK_FE35_ACCEPT_WRITE before_ms=(\d+) success_ms=(-?\d+)$', proc.stdout, re.M)
            assert len(accept) == int(attempted_accept), (case, accept)
            if attempted_accept:
                before, success = map(int, accept[0])
                assert end <= before <= cleanup_start
                if mode == 5:
                    assert success == -1
            records = re.findall(r'^BTSTACK_FE35_OPEN_READ (.*)$', proc.stdout, re.M)
            assert len(records) == int(reached_open), (case, records)
            if reached_open:
                fields = {key: int(value) for key, value in (item.split('=') for item in records[0].split())}
                assert before <= success <= fields['start_ms'] <= fields['deadline_ms'] <= fields['start_ms'] + 150
                assert fields['start_ms'] <= fields['end_ms'] <= cleanup_start
                assert fields['attempts'] == {'prequeued_open': 20, 'open_no_header_timeout': 3,
                                              'open_failed': 3}.get(case, 1)
                expected_open = {
                    'prequeued_open': (0, 3, 15, 15, 0, 4, 128, 1),
                    'open_no_header_timeout': (-1, 1, 0, 6, 1, 0, 0, 0),
                    'open_partial_body_timeout': (-1, 3, 3, 15, 1, 0, 0, 0),
                    'open_eof': (-1, 1, 0, 6, fields['reason'], 0, 0, 0),
                    'open_rejected': (-2, 2, 2, 2, 0, 0, 0, 0),
                    'open_bad_length': (-2, 2, 2, 2, 0, 0, 0, 0),
                    'open_wrong_envelope': (-2, 1, 6, 6, 0, 0, 0, 0),
                    'open_wrong_note_cid': (-2, 2, 3, 3, 0, 0, 0, 0),
                    'open_malformed_note': (-2, 2, 2, 2, 0, 0, 0, 0),
                    'open_closed': (0, 3, 2, 2, 0, 4, 129, 0),
                    'open_failed': (0, 3, 14, 14, 0, 4, 128, 0),
                }[case]
                assert tuple(fields[k] for k in ('received','subread','bytes','wanted','reason','type','event','opened')) == expected_open, (case, fields)
                if case == 'open_eof':
                    # A half-close may report POLLHUP without readiness on Winsock.
                    assert fields['reason'] in (3, 4) and fields['end_ms'] < fields['deadline_ms']
                if case.endswith('_timeout'):
                    assert fields['end_ms'] >= fields['deadline_ms']
            if case == 'prequeued_open':
                assert received == 0 and end < deadline
                assert certificate['cleanup_facts'] == [1,1,0,0,1,1,1,0,0,0]
            elif attempted_accept:
                assert received == 0 and end < deadline
                assert certificate['cleanup_facts'] == [int(case != 'open_eof'),1,0,0,1,0,0,0,0,
                                                        10 if case == 'open_eof' else 0]
            else:
                if case == 'incoming_unknown_code':
                    assert received == -2 and end < deadline
                else:
                    assert received == -1 and end >= deadline
                failure = {1:8, 2:9, 3:10, 4:11}.get(mode, 0 if cleanup else 10)
                expected = [int(cleanup or mode == 4), int(mode != 4),0,0,0,0,0,0,0,failure]
                assert certificate['cleanup_facts'] == expected, (case,certificate)
                if not mode:
                    # Reproduce the exact observed *shape*, independently learn
                    # the actual opcode; this does not identify the old run's opcode.
                    source = certificate['events'] if case == 'original_strict_late' else commands
                    first = next(c for c in source if c.get('opcode') == 0xf431)
                    assert (first['kind'],first['channel'],first['size'],first['length']) == (1,0,7,4)
            assert (guard / 'heartbeat').read_text(encoding='ascii') == 'POWER_DRIVER_OWNS_THIS\n'
            assert not any(x in proc.stdout + proc.stderr for x in ('a1a2a3a4a5a6', 'KEY!', 'hicar://'))
            return dict(case=case, mode=mode, protocol_status=1, cleanup_confirmed=cleanup,
                        certificate=certificate, commands=commands, native_stdout=proc.stdout)
        finally:
            server.close()


def wifi_handoff_cases(executable):
    controller = event(0x1b, b'\x78\x56\x05')
    modem = event(0x87, b'\x8d', channel=0x2345)
    wrong_cid = event(0x87, b'\x8d', channel=0x3456)
    cases = (
        ('controller', controller, True, '0,0', '1,0,1'),
        ('modem', modem, True, '0,0', '1,0,1'),
        ('notification_only', modem, False, '-1,3', '1,-1,0'),
        ('wrong_cid', wrong_cid, True, '-1,3', '-2,-2,0'),
    )
    for label, note, complete, release_result, wifi_result in cases:
        for mode in ('listener-release', 'wifi-receive'):
            case = mode + '_' + label
            with socket.socket() as server:
                server.bind(('127.0.0.1', 0))
                server.listen(1)
                server.settimeout(8)
                daemon = 'tcp:' + str(server.getsockname()[1])
                with subprocess.Popen([str(executable), daemon, mode], stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE, text=True) as proc:
                    with server.accept()[0] as conn:
                        conn.settimeout(6)
                        if mode == 'listener-release':
                            peer.read_command(conn, 0x31, struct.pack('<I', 0x10002))
                            peer.read_command(conn, 0x43, bytes([17, 0]))
                            peer.read_command(conn, 1, b'')
                            followup = event(0x60, b'\x02')
                            expected = 'FE35_LISTENER_RELEASE=' + release_result
                        else:
                            followup = struct.pack('<HHHB', 7, 0x2345, 1, 1)
                            expected = 'FE35_WIFI_RECEIVE=' + wifi_result
                        conn.sendall(note + (followup if complete else b''))
                        if not complete:
                            conn.shutdown(socket.SHUT_WR)
                        stdout, stderr = proc.communicate(timeout=6)
                assert proc.returncode == 0, (case, proc.returncode, stdout, stderr)
                assert expected in stdout.splitlines(), (case, expected, stdout, stderr)
            yield dict(case=case, native_stdout=stdout)


def auth_handoff_case(executable, mode):
    wrong_close_cid = mode == 'auth-close-wrong-cid'
    wrong_barrier_cid = mode == 'auth-barrier-wrong-cid'
    control_cid, auth_cid = (0xffff if wrong_close_cid else 0x2345), 0x2346
    ready_case = mode.startswith('wifi-ready-')
    active_fe36_case = mode in ('wifi-ready-fe36-active-tail', 'wifi-ready-fe36-active-zero',
                               'wifi-ready-fe36-active-oversize')
    fe36_overlap = mode == 'wifi-ready-fe36-overlap' or active_fe36_case
    cleanup_control_first = mode in ('wifi-cleanup-fe35-first', 'wifi-cleanup-fe36-unconfirmed')
    native_mode = mode if ready_case or mode in ('auth-commit-failure', 'wifi-begin-failure', 'wifi-network-failure') else 'auth-handoff'
    if cleanup_control_first:
        native_mode = 'wifi-network-failure'
    address = bytes.fromhex('010203040506')
    with tempfile.TemporaryDirectory(prefix='oh-auth-handoff-') as directory, socket.socket() as server:
        guard = Path(directory)
        (guard / 'ready').write_text('READY\n', encoding='ascii')
        (guard / 'deadline').write_text(str(int(time.time()) + 120) + '\n', encoding='ascii')
        server.bind(('127.0.0.1', 0))
        server.listen(1)
        server.settimeout(8)
        daemon = 'tcp:' + str(server.getsockname()[1])
        with subprocess.Popen([str(executable), daemon, directory, native_mode], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True) as proc:
            with server.accept()[0] as conn:
                conn.settimeout(6)

                def register_service(channel, uuid, handle):
                    peer.register_channel(conn, channel, 0)
                    kind, envelope, body = peer.read_packet(conn)
                    assert (kind, envelope, body[:3]) == (1, 0, bytes([0x30, 0xf4, len(body) - 3]))
                    peer.assert_service_record(body[3:], uuid, channel)
                    peer.send_event(conn, 0x90, struct.pack('<BI', 0, handle))

                def open_channel(channel, cid, mtu=512):
                    peer.send_event(conn, 0x82, address + struct.pack('<BH', channel, cid))
                    peer.read_command(conn, 0x44, struct.pack('<H', cid))
                    peer.send_event(conn, 0x80, b'\x00' + address + struct.pack('<HBHHB', 0x5678, channel, cid, mtu, 1))

                peer.read_command(conn, 1, b'')
                peer.send_event(conn, 0x60, b'\x02')
                register_service(16, b'\x19\xfe\x35', 0x10001)
                open_channel(16, control_cid)
                assert peer.read_packet(conn) == (7, control_cid, b'\x7f\x80\x80\x80')
                coalesced_busy = mode == 'wifi-ready-coalesced-busy'
                peer.send_packet(conn, 7, control_cid, b'\x7fC' if coalesced_busy else b'\x7f')
                peer.register_channel(conn, 16, 0x71)
                register_service(17, bytes.fromhex('1c0000fe3600001000800000805f9b34fb'), 0x10002)
                assert peer.read_packet(conn) == (7, control_cid, b'\x7f\x80\x80\x81\x04')
                busy_reply = (7, control_cid, bytes.fromhex('7f84808482828383'))
                if coalesced_busy:
                    assert peer.read_packet(conn) == busy_reply
                open_channel(17, auth_cid, 64 if active_fe36_case else 512)
                if mode in ('wifi-ready-busy', 'wifi-ready-other-send', 'wifi-ready-request', 'wifi-ready-accept'):
                    marker = b'O' if mode == 'wifi-ready-other-send' else b'B'
                    peer.send_packet(conn, 7, control_cid, b'\x7f' + marker)
                    assert peer.read_packet(conn) == busy_reply
                peer.send_packet(conn, 7, auth_cid, b'\x01')
                # Authentication succeeds on the wire before the Wi-Fi handoff.
                assert peer.read_packet(conn) == (7, auth_cid, b'\x02')
                if fe36_overlap:
                    peer.send_packet(conn, 7, control_cid, b'\x7fR')
                first_fragment = b'\x00\x00' if mode == 'wifi-fe35-process-failure' else b'\x7f\x84'
                if not ready_case and not cleanup_control_first:
                    peer.send_packet(conn, 7, auth_cid if wrong_close_cid else control_cid, first_fragment)
                elif mode in ('wifi-ready-unrecognized', 'wifi-ready-coalesced-busy', 'wifi-ready-request'):
                    # Read during auth cleanup but interpreted by the authenticated bridge on replay.
                    peer.send_packet(conn, 7, control_cid, b'\x7fR' if mode == 'wifi-ready-request' else b'\x7fI')
                if not fe36_overlap and not wrong_close_cid and not cleanup_control_first:
                    peer.send_event(conn, 0x81, struct.pack('<H', auth_cid))
                peer.read_command(conn, 0x31, struct.pack('<I', 0x10002))
                peer.read_command(conn, 0x43, bytes([17, 0]))
                peer.read_command(conn, 1, b'')
                if not wrong_close_cid and not ready_case and not cleanup_control_first:
                    peer.send_packet(conn, 7, auth_cid if wrong_barrier_cid else control_cid, b'\x81\x80')
                if wrong_barrier_cid or wrong_close_cid:
                    # An unexpected auth data packet now fails at the listener barrier.
                    if wrong_close_cid:
                        peer.read_command(conn, 0x41, struct.pack('<HB', auth_cid, 0))
                        peer.send_event(conn, 0x81, struct.pack('<H', auth_cid))
                        # Preserve the 0xffff control CID case; the shared helper assumes 0x2345.
                        peer.read_command(conn, 0x31, struct.pack('<I', 0x10002))
                        peer.read_command(conn, 0x43, bytes([17, 0]))
                        peer.read_command(conn, 1, b'')
                        peer.send_event(conn, 0x60, b'\x02')
                        peer.read_command(conn, 0x41, struct.pack('<HB', control_cid, 0))
                        peer.send_event(conn, 0x81, struct.pack('<H', control_cid))
                        peer.expect_cleanup(conn, include_disconnect=False)
                    else:
                        peer.expect_cleanup(conn, expected_auth_channel=17, expected_auth_handle=0x10002)
                else:
                    peer.send_event(conn, 0x60, b'\x02')
                    if cleanup_control_first:
                        # Both CIDs are still open on entry to final cleanup.
                        peer.read_command(conn, 0x41, struct.pack('<HB', auth_cid, 0))
                        peer.send_event(conn, 0x81, struct.pack('<H', control_cid))
                        peer.send_event(conn, 0x81, struct.pack('<H', control_cid))
                        if mode == 'wifi-cleanup-fe35-first':
                            peer.send_event(conn, 0x81, struct.pack('<H', auth_cid))
                            peer.send_event(conn, 0x81, struct.pack('<H', auth_cid))
                    elif ready_case:
                        if mode in ('wifi-ready-accept', 'wifi-ready-fe36-overlap', 'wifi-ready-fe36-active-tail',
                                    'wifi-ready-fe36-active-zero', 'wifi-ready-fe36-active-oversize'):
                            if not fe36_overlap:
                                peer.send_packet(conn, 7, control_cid, b'\x7fA')
                            assert peer.read_packet(conn) == (7, control_cid, b'\x7fA')
                            if mode == 'wifi-ready-fe36-active-tail':
                                peer.send_packet(conn, 7, auth_cid, bytes([0x55]) * 63)
                                if select.select([conn], [], [], 0.01)[0]:
                                    # Old code rejects the active tail and begins FE36 cleanup.
                                    tail_result = peer.read_packet(conn)
                                    kind, channel, body = tail_result
                                    assert kind == 1 and channel == 0 and len(body) == 6, tail_result
                                    opcode, length = struct.unpack('<HB', body[:3])
                                    assert (opcode, length, body[3:]) == (0xf441, 3, struct.pack('<HB', auth_cid, 0)), tail_result
                                    peer.send_event(conn, 0x81, struct.pack('<H', auth_cid))
                                    peer.expect_cleanup(conn)
                                else:
                                    # The Demo owner keeps polling; a subsequent FE35 frame must reach its bridge.
                                    peer.send_packet(conn, 7, control_cid, b'\x7fI')
                                    peer.read_command(conn, 0x41, struct.pack('<HB', auth_cid, 0))
                                    peer.send_event(conn, 0x81, struct.pack('<H', auth_cid))
                                    peer.expect_cleanup(conn)
                            elif mode in ('wifi-ready-fe36-active-zero', 'wifi-ready-fe36-active-oversize'):
                                payload = b'' if mode.endswith('-zero') else bytes([0x55]) * 65
                                peer.send_packet(conn, 7, auth_cid, payload)
                                peer.read_command(conn, 0x41, struct.pack('<HB', auth_cid, 0))
                                peer.send_event(conn, 0x81, struct.pack('<H', auth_cid))
                            elif fe36_overlap:
                                peer.send_event(conn, 0x81, struct.pack('<H', auth_cid))
                        if mode == 'wifi-ready-fe36-closed-reject':
                            peer.send_packet(conn, 7, auth_cid, bytes([0x55]) * 63)
                        elif mode == 'wifi-ready-unknown-channel-reject':
                            peer.send_packet(conn, 7, 0x7777, bytes([0x55]) * 63)
                        elif not active_fe36_case:
                            peer.send_event(conn, 0x81, struct.pack('<H', control_cid))
                    elif mode == 'auth-handoff':
                        # The stub replies only after receiving both fragments in order.
                        assert peer.read_packet(conn) == (7, control_cid, b'\x7f\x80\x80\x80')
                        peer.send_event(conn, 0x81, struct.pack('<H', control_cid))
                    elif mode == 'wifi-fe35-packet-rejected':
                        assert peer.read_packet(conn) == (7, control_cid, b'\x7f\x80\x80\x80')
                        peer.send_packet(conn, 0xff, 0, b'')
                    elif mode == 'wifi-fe35-event-accepted-not-close':
                        assert peer.read_packet(conn) == (7, control_cid, b'\x7f\x80\x80\x80')
                        peer.send_event(conn, 0x82, address + struct.pack('<BH', 16, 0x9999))
                    elif mode == 'wifi-fe35-close-rejected':
                        assert peer.read_packet(conn) == (7, control_cid, b'\x7f\x80\x80\x80')
                        peer.send_event(conn, 0x81, b'')
                    elif mode == 'wifi-fe35-unexpected-close':
                        assert peer.read_packet(conn) == (7, control_cid, b'\x7f\x80\x80\x80')
                        peer.send_event(conn, 0x81, struct.pack('<H', 0x9999))
                    if mode != 'wifi-ready-fe36-active-tail':
                        peer.expect_cleanup(conn, include_disconnect=not cleanup_control_first)
                stdout, stderr = proc.communicate(timeout=6)
    status, stage = {
        'wifi-ready-silent': ('1,1,1,1,0', 'WIFI_NETWORK_READY_NO_CONTROL_DATA'),
        'wifi-ready-busy': ('1,1,1,1,0', 'WIFI_NETWORK_READY_PREAUTH_BUSY_NO_REQUEST'),
        'wifi-ready-coalesced-busy': ('1,1,1,1,1', 'WIFI_NETWORK_READY_PREAUTH_BUSY_NO_REQUEST'),
        'wifi-ready-other-send': ('1,1,1,1,0', 'WIFI_NETWORK_READY_NO_CONTROL_DATA'),
        'wifi-ready-unrecognized': ('1,1,1,1,1', 'WIFI_NETWORK_READY_CONTROL_NO_REQUEST'),
        'wifi-ready-request': ('1,1,1,1,1', 'WIFI_NETWORK_READY_NEGOTIATION'),
        'wifi-ready-accept': ('1,1,1,1,1', 'WIFI_NETWORK_READY_CONFIRMATION_MISSING'),
        'wifi-ready-fe36-overlap': ('1,1,1,1,1', 'WIFI_NETWORK_READY_CONFIRMATION_MISSING'),
        'wifi-ready-fe36-active-tail': ('1,1,1,1,2', 'WIFI_TCP_WAIT'),
        'wifi-ready-fe36-active-zero': ('1,0,1,1,1', 'WIFI_FE35_AUTH_CHANNEL_ACTIVE'),
        'wifi-ready-fe36-active-oversize': ('1,0,1,1,1', 'WIFI_FE35_AUTH_CHANNEL_ACTIVE'),
        'wifi-ready-fe36-closed-reject': ('1,0,1,1,0', 'WIFI_FE35_AUTH_CHANNEL_CLOSED'),
        'wifi-ready-unknown-channel-reject': ('1,0,1,1,0', 'WIFI_FE35_OTHER_CHANNEL'),
        'auth-handoff': ('1,1,1,1,2', 'WIFI_FE35_CLOSED_BEFORE_LISTEN'),
        'auth-commit-failure': ('1,1,1,0,0', 'WIFI_AUTH_COMMIT'),
        'auth-barrier-wrong-cid': ('1,0,0,0,0', 'WIFI_AUTH_LISTENER_RELEASE'),
        'auth-close-wrong-cid': ('1,0,0,0,0', 'WIFI_AUTH_LISTENER_RELEASE'),
        'wifi-begin-failure': ('1,1,1,0,0', 'WIFI_BEGIN'),
        'wifi-network-failure': ('1,1,1,1,0', 'WIFI_NETWORK'),
        'wifi-cleanup-fe35-first': ('1,1,1,1,0', 'WIFI_NETWORK'),
        'wifi-cleanup-fe36-unconfirmed': ('1,0,1,1,0', 'WIFI_NETWORK'),
        'wifi-fe35-packet-rejected': ('1,1,1,1,2', 'WIFI_FE35_PACKET_TYPE_REJECTED'),
        'wifi-fe35-event-accepted-not-close': ('1,0,1,1,2', 'WIFI_FE35_EVENT_REJECTED'),
        'wifi-fe35-close-rejected': ('1,1,1,1,2', 'WIFI_FE35_EVENT_REJECTED'),
        'wifi-fe35-unexpected-close': ('1,0,1,1,2', 'WIFI_FE35_UNEXPECTED_CLOSE'),
        'wifi-fe35-process-failure': ('1,1,1,1,1', 'WIFI_FE35_PROCESS'),
    }[mode]
    expected = 'FE35_AUTH_HANDOFF=' + status
    assert proc.returncode == 0 and expected in stdout.splitlines(), (mode, expected, stdout, stderr)
    assert re.findall(r'^BTSTACK_FE35_INBOUND_PRIMARY_STAGE=(.*)$', stdout, re.M) == [stage], (mode, stage, stdout)
    if mode == 'wifi-fe35-packet-rejected':
        assert 'BTSTACK_FE35_REJECTED_PACKET type=255 size=0 event=256' in stdout.splitlines(), (mode, stdout)
    expected_rejected_packet = {
        'wifi-fe35-event-accepted-not-close': 'BTSTACK_FE35_REJECTED_PACKET type=4 size=11 event=130',
        'wifi-fe35-close-rejected': 'BTSTACK_FE35_REJECTED_PACKET type=4 size=2 event=129',
        'wifi-fe35-unexpected-close': 'BTSTACK_FE35_REJECTED_PACKET type=4 size=4 event=129',
        'wifi-ready-fe36-active-zero': 'BTSTACK_FE35_REJECTED_PACKET type=7 size=0 event=256',
        'wifi-ready-fe36-active-oversize': 'BTSTACK_FE35_REJECTED_PACKET type=7 size=65 event=256',
    }.get(mode)
    if expected_rejected_packet:
        assert expected_rejected_packet in stdout.splitlines(), (mode, stdout)
    if cleanup_control_first:
        facts = ('1,1,0,0,1,1,1,1,1,0' if mode == 'wifi-cleanup-fe35-first'
                 else '0,1,0,0,1,1,1,1,0,5')
        assert 'BTSTACK_FE35_INBOUND_CLEANUP_FACTS=' + facts in stdout.splitlines(), (mode, stdout)
    return dict(case=mode, native_stdout=stdout)


def wifi_close_stage_cases(executable):
    proc = subprocess.run([str(executable), 'tcp:0', 'wifi-close-stages'], capture_output=True,
                          text=True, check=False)
    expected = ('FE35_WIFI_CLOSE_STAGES=' +
                'WIFI_FE35_CLOSED_BEFORE_LISTEN,WIFI_FE35_CLOSED_LISTENING,'
                'WIFI_FE35_CLOSED_TCP_WAIT,WIFI_FE35_CLOSED_TCP_READY')
    assert proc.returncode == 0 and expected in proc.stdout.splitlines(), (expected, proc.stdout, proc.stderr)
    readiness = ('FE35_WIFI_CLOSE_READINESS=' +
                 'WIFI_BRIDGE_ADDRESS_NOT_READY,WIFI_RADIO_PARAMETERS_UNAVAILABLE,'
                 'WIFI_HOTSPOT_STATE_NOT_READY,WIFI_NETWORK_READY_NEGOTIATION,'
                 'WIFI_NETWORK_READINESS_UNKNOWN')
    assert readiness in proc.stdout.splitlines(), (readiness, proc.stdout, proc.stderr)
    assert 'FE35_WIFI_PARTIAL_BUSY=-1,0,1,0' in proc.stdout.splitlines(), (proc.stdout, proc.stderr)
    radio = ('FE35_WIFI_RADIO_DIAGNOSTICS=' +
             'WIFI_RADIO_INTERFACE_MISSING,WIFI_RADIO_OPEN_FAILED,WIFI_RADIO_MODE_QUERY_FAILED,'
             'WIFI_RADIO_MODE_INVALID,WIFI_RADIO_BSSID_QUERY_FAILED,WIFI_RADIO_BSSID_INVALID,'
             'WIFI_RADIO_CHANNEL_QUERY_FAILED,WIFI_RADIO_CHANNEL_INVALID,WIFI_RADIO_BAND_UNSUPPORTED,'
             'WIFI_RADIO_INTERFACE_CHANGED,WIFI_RADIO_SAMPLE_INCONSISTENT,WIFI_RADIO_CLOSE_FAILED')
    assert radio in proc.stdout.splitlines(), (radio, proc.stdout, proc.stderr)
    discovery = ('FE35_WIFI_DISCOVERY_DIAGNOSTICS=WIFI_DISCOVERY_INITIAL_WAIT,WIFI_DISCOVERY_CALL_FAILED,'
                 'WIFI_NETWORK_CONFIG_FAILED,WIFI_FE35_CLOSED_LISTENING')
    assert discovery in proc.stdout.splitlines(), (discovery, proc.stdout, proc.stderr)
    bridge = ('FE35_WIFI_BRIDGE_DIAGNOSTICS=WIFI_BRIDGE_INTERFACE_MISSING,WIFI_BRIDGE_INTERFACE_DOWN,'
              'WIFI_BRIDGE_IPV4_MISSING,WIFI_BRIDGE_SUBNET_UNUSABLE,WIFI_BRIDGE_IPV4_MULTIPLE,'
              'WIFI_BRIDGE_INTERFACE_CHANGED,WIFI_FE35_CLOSED_LISTENING')
    assert bridge in proc.stdout.splitlines(), (bridge, proc.stdout, proc.stderr)
    return dict(case='wifi-close-stage-readiness', native_stdout=proc.stdout)


def tcp_control_case(executable, cid):
    with socket.socket() as server, socket.socket() as tcp_server:
        for listener in (server, tcp_server):
            listener.bind(('127.0.0.1', 0))
            listener.listen(1)
            listener.settimeout(8)
        daemon, tcp_address = ('tcp:' + str(listener.getsockname()[1]) for listener in (server, tcp_server))
        with subprocess.Popen([str(executable), daemon, 'tcp-control', tcp_address], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True) as proc:
            with server.accept()[0] as conn, tcp_server.accept()[0] as tcp:
                conn.sendall(event(0x83, struct.pack('<HB', cid, 0)) + event(0x81, struct.pack('<H', 0x2345)))
                tcp.sendall(b'\x01')
                stdout, stderr = proc.communicate(timeout=6)
    same_cid = cid == 0x2345
    mode = 'tcp-control-line-status' if same_cid else 'tcp-control-wrong-cid'
    expected = 'FE35_TCP_CONTROL=' + ('-1,1,1,0,1' if same_cid else '-1,0,0,1,0')
    assert proc.returncode == 0 and expected in stdout.splitlines(), (mode, expected, stdout, stderr)
    return dict(case=mode, native_stdout=stdout)


def diagnostic_regression():
    left, right = socket.socketpair()
    try:
        left.settimeout(2)
        right.settimeout(2)
        boundary = peer.IncomingBoundary()
        peer.send_packet(left, 1, 0, struct.pack('<HB', 0xf431, 4) + b'KEY!')
        try:
            peer.read_command(right, 0x44, struct.pack('<H', 0x2345),
                              lambda *args: boundary.typed('incoming-accept', *args))
        except AssertionError as error:
            assert 'expected_ocf=0xf444' in str(error)
        else:
            raise AssertionError('strict accept assertion must still reject cleanup command')
        assert peer.exact(right, 4) == b'KEY!', 'diagnostic consumes fixed header only, never payload'
        certificate = boundary.finish('untrusted text KEY! hicar://\n', True)
        assert len(certificate['events']) == 2
        assert certificate['events'][1]['opcode'] == 0xf431
        assert certificate['events'][1]['length'] == 4
        assert 'KEY!' not in json.dumps(certificate) and 'hicar://' not in json.dumps(certificate)
        for _ in range(100):
            boundary.stage('incoming_send_before')
        bounded = boundary.finish('', False)
        assert len(bounded['events']) == 32 and bounded['truncated']
        try:
            boundary.stage('KEY!')
        except ValueError:
            pass
        else:
            raise AssertionError('diagnostic label allowlist')
    finally:
        left.close()
        right.close()

    # The marker describes receipt, not validation. Neither a truncated
    # expected-size candidate nor an unexpected-size frame is reported complete.
    body = struct.pack('<HBH', 0xf444, 2, 0x2345)
    for packet, error, complete in (
        (struct.pack('<HHH', 1, 0, 5) + body, None, True),
        (struct.pack('<HHH', 1, 0, 5) + body[:-1], EOFError, False),
        (struct.pack('<HHH', 1, 0, 7) + body + b'xx', AssertionError, False),
        (struct.pack('<HHH', 1, 0, 5) + body[:-1] + b'\x00', AssertionError, True),
    ):
        left, right = socket.socketpair()
        with left, right:
            right.settimeout(2)
            left.sendall(packet)
            left.shutdown(socket.SHUT_WR)
            marks = []
            try:
                peer.read_command(right, 0x44, struct.pack('<H', 0x2345), lambda *_: None,
                                  observe_complete=lambda: marks.append('complete'))
            except (AssertionError, EOFError) as exc:
                assert type(exc) is error
            else:
                assert error is None
            assert marks == (['complete'] if complete else [])


def run_suite(executable, output=None):
    diagnostic_regression()
    cases = [('incoming_unknown_code',0), ('prequeued_open',0), ('open_no_header_timeout',0), ('open_partial_body_timeout',0),
             ('open_eof',0), ('open_rejected',0), ('open_bad_length',0), ('open_wrong_envelope',0),
             ('open_wrong_note_cid',0), ('open_malformed_note',0), ('open_closed',0),
             ('open_failed',0), ('missing_clean',0), ('late_clean',0),
             ('late_barrier_eof',0), ('original_strict_late',0),
             ('barrier_wrong_channel',0), ('barrier_timeout',0),
             ('remove_handle_send_failure',1), ('remove_channel_send_failure',2),
             ('barrier_send_failure',3), ('socket_close_failure',4), ('accept_send_failure',5)]
    rows = []
    for case, mode in cases:
        rows.append(run_case(executable, case, mode))
        print('FE35_INCOMING_PRODUCTION_C_SOCKET_CASE_OK=' + case)
    handoff = [*wifi_handoff_cases(executable),
               auth_handoff_case(executable, 'auth-handoff'),
               auth_handoff_case(executable, 'auth-commit-failure'),
               auth_handoff_case(executable, 'auth-barrier-wrong-cid'),
               auth_handoff_case(executable, 'auth-close-wrong-cid'),
               auth_handoff_case(executable, 'wifi-begin-failure'),
               auth_handoff_case(executable, 'wifi-network-failure'),
               auth_handoff_case(executable, 'wifi-cleanup-fe35-first'),
               auth_handoff_case(executable, 'wifi-cleanup-fe36-unconfirmed'),
               auth_handoff_case(executable, 'wifi-fe35-packet-rejected'),
               auth_handoff_case(executable, 'wifi-fe35-event-accepted-not-close'),
               auth_handoff_case(executable, 'wifi-fe35-close-rejected'),
               auth_handoff_case(executable, 'wifi-fe35-unexpected-close'),
               auth_handoff_case(executable, 'wifi-fe35-process-failure'),
               *(auth_handoff_case(executable, 'wifi-ready-' + case) for case in
                 ('silent', 'busy', 'coalesced-busy', 'other-send', 'unrecognized', 'request', 'accept', 'fe36-overlap', 'fe36-active-tail', 'fe36-active-zero', 'fe36-active-oversize',
                  'fe36-closed-reject', 'unknown-channel-reject')),
               wifi_close_stage_cases(executable),
               tcp_control_case(executable, 0x2345), tcp_control_case(executable, 0x2346)]
    for row in handoff:
        rows.append(row)
        print('FE35_INCOMING_PRODUCTION_C_SOCKET_CASE_OK=' + row['case'])
    if output:
        Path(output).write_text(json.dumps(dict(boundary='actual-production-C-real-loopback;injected-bridge-owner-and-five-syscall-faults;not-device',
                                               results=rows), indent=2) + '\n', encoding='ascii')
    print('FE35_INCOMING_PRODUCTION_C_SOCKET_CASES_OK=' + str(len(rows)))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--executable', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    def run_all(executable):
        run_suite(executable, args.output)
        command = [sys.executable, str(ROOT / 'scripts/test-fe35-handshake-preparation.py'),
                   '--executable', str(executable)]
        if args.output:
            command += ['--output', str(args.output.with_name(args.output.stem + '-preparation.json'))]
        subprocess.run(command, check=True)
    if args.executable:
        run_all(args.executable)
    else:
        with tempfile.TemporaryDirectory(prefix='oh-incoming-build-') as directory:
            executable = Path(directory) / 'incoming-test'
            subprocess.run(['clang','-std=c11','-Wall','-Wextra','-Werror',
                            str(ROOT / 'scripts/fe35-incoming-boundary-test.c'),
                            str(ROOT / 'scripts/fe35-control-bridge-test-stub.c'),
                            '-o',str(executable)], check=True)
            run_all(executable)


if __name__ == '__main__':
    main()

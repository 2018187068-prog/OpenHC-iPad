"""Fixture-only timing and real loopback; C carrier never proves Kotlin crypto."""
import argparse
import importlib.util
import json
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import threading
import time
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('preparation_peer', ROOT / 'scripts/test-fe35-cli-inbound-simulator.py')
peer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(peer)


def plain_start():
    body = b'\x7f' + peer.ea(0) + peer.ea(0) + peer.ea(0) + peer.ea(1) + b'\x00'
    return body + struct.pack('<H', peer.crc16_arc(body))


def wire_exchange(module=peer, prepared=False, prep_delay=0, bad_start=False):
    """Exercise original strict drive_peer over TCP with a scripted counterpart.

    The counterpart is protocol stimulus, not a Kotlin/C implementation. Full
    outgoing wire bytes are returned in memory for equality, never persisted.
    """
    timing = peer.HandshakeTiming()
    request = None
    if prepared:
        original = peer.encrypted_command_request
        def slow(timing=None):
            time.sleep(prep_delay)
            return original(timing)
        with patch.object(peer, 'encrypted_command_request', side_effect=slow):
            request = peer.prepare_handshake_request(timing)
    # Independent deterministic counterpart replies are ready before connection.
    reply = peer.encrypted_frame(0, peer.EXPECTED_HANDSHAKE_REPLY, bytes(range(8)))
    command4 = peer.encrypted_frame(2, peer.EXPECTED_COMMAND4, bytes(range(8, 16)))
    server = socket.socket()
    server.bind(('127.0.0.1', 0))
    server.listen(1)
    server.settimeout(5)
    errors, stages, wire = [], [], bytearray()
    def serve():
        try:
            with server.accept()[0] as conn:
                kwargs = dict(prepared_request=request, timing=timing) if module is peer else {}
                module.drive_peer(conn, 'success', stages.append, **kwargs)
        except BaseException as error:
            errors.append(error)
    worker = threading.Thread(target=serve, daemon=True)
    worker.start()
    def packet(conn, kind, channel, body):
        peer.send_packet(conn, kind, channel, body)
    def command(conn, opcode, params=b''):
        packet(conn, 1, 0, struct.pack('<HB', 0xf400 | opcode, len(params)) + params)
    def receive(conn):
        value = peer.read_packet(conn)
        wire.extend(struct.pack('<HHH', value[0], value[1], len(value[2])) + value[2])
        return value
    try:
        with socket.create_connection(server.getsockname(), timeout=5) as conn:
            command(conn, 1); receive(conn)
            command(conn, 0x42, bytes([16, 0, 2])); receive(conn)
            uuid = b'\x19\xfe\x35'
            record = uuid + bytes([8, 16]) + b'\x09\x00\x04\x35\x0c'
            command(conn, 0x30, record); receive(conn); receive(conn)
            command(conn, 0x44, struct.pack('<H', 0x2345)); receive(conn)
            packet(conn, 7, 0x2345, b'bad' if bad_start else plain_start())
            if bad_start:
                assert conn.recv(1) == b''
            else:
                assert receive(conn) == (7, 0x2345, peer.PHONE_FIRST[:len(peer.PHONE_FIRST)//3])
                receive(conn)
                packet(conn, 7, 0x2345, reply)
                command(conn, 0x42, bytes([16, 0, 2])); receive(conn)
                command(conn, 0x42, bytes([17, 0, 2])); receive(conn)
                record = bytes.fromhex('1c0000fe3600001000800000805f9b34fb') + bytes([8, 17]) + b'\x09\x00\x04\x35\x0c'
                command(conn, 0x30, record); receive(conn)
                packet(conn, 7, 0x2345, command4); receive(conn)
                command(conn, 0x31, struct.pack('<I', 0x10002))
                command(conn, 0x43, bytes([17, 0]))
                command(conn, 1); receive(conn)
                command(conn, 0x41, struct.pack('<HB', 0x2345, 0)); receive(conn)
                command(conn, 0x31, struct.pack('<I', 0x10001))
                command(conn, 0x43, bytes([16, 0]))
                command(conn, 1); receive(conn)
        worker.join(5)
        assert not worker.is_alive()
        if bad_start:
            assert len(errors) == 1 and isinstance(errors[0], AssertionError)
            assert 'Nearby frame header' in str(errors[0])
            assert 'fragmented_phone_first_and_encrypted_request' not in stages
        else:
            assert not errors, errors
        return bytes(wire), dict(events=timing.events, bad_start=bad_start, thread_stopped=True)
    finally:
        server.close()
        worker.join(5)


def preparation_failure():
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        args = SimpleNamespace(data_dir=str(root), udid='synthetic', bundle_id='synthetic')
        with patch.object(peer, 'ROOT', root), \
             patch.object(peer.socket, 'socket') as sock, \
             patch.object(peer.subprocess, 'run', return_value=subprocess.CompletedProcess(
                 [], 1, b'KEY!', b'KEY!')) as openssl:
            try:
                peer.run_case(args, 'success')
            except RuntimeError:
                pass
            else:
                raise AssertionError('preparation must fail closed')
            sock.assert_not_called()
            assert openssl.call_count == 1 and openssl.call_args.args[0][0] == 'openssl'
        path = root / 'artifacts/scan-owner/simulator-cases/fe35-success/handshake-timing.json'
        text = path.read_text()
        value = json.loads(text)
        assert not value['preparation_ok'] and not value['listener_created'] and not value['launch_attempted']
        documents = root / 'Documents'
        guard = documents / 'fe35-guard-success'
        assert documents.is_dir()
        assert not guard.exists(), 'failed preparation releases the claimed guard'
        assert list(documents.iterdir()) == [], 'no launch runner files remain in Documents'
        assert not (guard / 'fe35-cli-result').exists()
        assert not (guard / 'fe35-cli-status.log').exists()
        assert not value['events'][0]['ok']
        assert not value['events'][-1]['ok'] and 'KEY!' not in text
        return value


def c_deadline(executable, pre_delay, live_delay, late_data=False, prompt_cleanup=False):
    # Actual production transport session loop and cleanup; existing bridge stub
    # only. No decoding/handshake-success claim. Do not change its invalid start.
    timing = peer.HandshakeTiming()
    original = peer.encrypted_command_request
    def delayed(timing=None):
        time.sleep(pre_delay)
        return original(timing)
    with patch.object(peer, 'encrypted_command_request', side_effect=delayed):
        request = peer.prepare_handshake_request(timing)
    with tempfile.TemporaryDirectory() as directory:
        guard = Path(directory)
        for name, text in [('ready', 'READY\n'), ('deadline', str(int(time.time()) + 120) + '\n'),
                           ('heartbeat', 'POWER_DRIVER_OWNS_THIS\n')]:
            (guard / name).write_text(text)
        server = socket.socket()
        server.bind(('127.0.0.1', 0)); server.listen(1); server.settimeout(8)
        errors, headers = [], []
        def serve():
            try:
                with server.accept()[0] as conn:
                    conn.settimeout(6)
                    peer.read_command(conn, 1, b''); peer.send_event(conn, 0x60, b'\x02')
                    peer.register_channel(conn, 16, 0)
                    kind, channel, body = peer.read_packet(conn)
                    assert (kind, channel, body[:2]) == (1, 0, b'\x30\xf4')
                    ack = bytes([0x90, 5, 0]) + struct.pack('<I', 0x10001)
                    incoming = bytes([0x82, 9]) + bytes.fromhex('a1a2a3a4a5a6') + bytes([16]) + struct.pack('<H', 0x2345)
                    # Prequeue incoming so this test measures the session loop,
                    # independent of the separately tested 150ms incoming bound.
                    conn.sendall(struct.pack('<HHH',4,0,len(ack)) + ack + struct.pack('<HHH',4,0,len(incoming)) + incoming)
                    peer.read_command(conn, 0x44, struct.pack('<H', 0x2345))
                    peer.send_event(conn, 0x80, b'\x00' + bytes.fromhex('010203040506') + struct.pack('<H',0x5678) + bytes([16]) + struct.pack('<HHB',0x2345,512,1))
                    assert peer.read_packet(conn) == (7,0x2345,b'\x7f\x80\x80\x80')
                    start = time.monotonic_ns()
                    if not prompt_cleanup:
                        time.sleep(live_delay)
                    if late_data:
                        # The same fixed bytes now arrive after the unchanged C
                        # 2500ms test deadline. Late data cannot reopen session.
                        peer.send_packet(conn,7,0x2345,peer.PHONE_FIRST + request)
                    elif not live_delay:
                        peer.send_event(conn,0x81,struct.pack('<H',0x2345))
                    def observed(k,c,s,o,n):
                        if o is not None:
                            headers.append(dict(kind=k,channel=c,size=s,opcode=o,length=n,
                                                elapsed_ns=time.monotonic_ns()-start))
                    peer.read_command(conn,0x41,struct.pack('<HB',0x2345,0),observed)
                    peer.send_event(conn,0x81,struct.pack('<H',0x2345))
                    peer.read_command(conn,0x31,struct.pack('<I',0x10001))
                    peer.read_command(conn,0x43,bytes([16,0]))
                    peer.read_command(conn,1,b''); peer.send_event(conn,0x60,b'\x02')
                    assert conn.recv(1) == b''
            except BaseException as error:
                errors.append(error)
        thread = threading.Thread(target=serve,daemon=True); thread.start()
        try:
            proc = subprocess.run([str(executable),'tcp:'+str(server.getsockname()[1]),directory,'0'],
                                  capture_output=True,text=True,timeout=10)
            thread.join(7)
            assert not thread.is_alive() and not errors, (errors,proc.stdout)
            assert proc.returncode == 0
            # A blocked peer misses the unchanged 150ms test close ACK budget;
            # silence with an active cleanup responder can still confirm cleanup.
            cleanup = not live_delay or prompt_cleanup
            assert 'FE35_INCOMING_C_COMPLETION=1,'+str(int(cleanup))+',1\n' in proc.stdout, proc.stdout
            stage = 'SESSION_DEADLINE' if live_delay else 'CONTROL_DISCONNECTED_EARLY'
            assert 'BTSTACK_FE35_INBOUND_PRIMARY_STAGE='+stage+'\n' in proc.stdout,proc.stdout
            certificate = peer.IncomingBoundary().finish(proc.stdout,True)
            expected = [1,1,0,0,1,1,1,0,0,0] if cleanup else [0,1,0,0,1,1,0,0,0,7]
            assert certificate['cleanup_facts'] == expected, certificate
            assert headers[0]['opcode'] == 0xf441
            if live_delay:
                # Existing native clock: this interval includes OPEN/start
                # dispatch as well as the loop; do not label it exact loop time.
                assert certificate['native_ms'][4] - certificate['native_ms'][2] >= 2500
            return dict(pre_delay_ms=int(pre_delay*1000),
                blocked_peer_ms=0 if prompt_cleanup else int(live_delay*1000),
                late_data=late_data,prompt_cleanup=prompt_cleanup,cleanup_confirmed=cleanup,
                events=timing.events,headers=headers,certificate=certificate,stage=stage,
                native_stdout=proc.stdout)
        finally:
            server.close(); thread.join(7)


def run_suite(executable, output=None):
    before, _ = wire_exchange()
    after, timing = wire_exchange(prepared=True,prep_delay=.35)
    assert before == after, 'entire outgoing wire must remain identical'
    _, bad = wire_exchange(prepared=True,bad_start=True)
    failed = preparation_failure()
    left, right = socket.socketpair()
    header = peer.HandshakeTiming()
    try:
        left.settimeout(2); right.settimeout(2)
        peer.send_packet(left,1,0,struct.pack('<HB',0xf431,4)+b'KEY!')
        peer.read_packet(right,header.header)
        assert len(header.events) == 2
        assert (header.events[-1]['kind'],header.events[-1]['channel'],header.events[-1]['size'],
                header.events[-1]['opcode'],header.events[-1]['length']) == (1,0,7,0xf431,4)
        assert 'KEY!' not in json.dumps(header.events)
    finally:
        left.close(); right.close()
    bounded = peer.HandshakeTiming()
    for _ in range(32):
        bounded.header(1,0,7,0xf431,4)
    assert len(bounded.events) == 24
    try:
        bounded.measure('KEY!', lambda: None)
    except ValueError:
        pass
    else:
        raise AssertionError('fixed stage allowlist required')
    assert 'KEY!' not in json.dumps(bounded.events)
    c_cases = [c_deadline(executable,0,0), c_deadline(executable,2.8,0),
               c_deadline(executable,0,2.8,prompt_cleanup=True),
               c_deadline(executable,0,2.8), c_deadline(executable,0,2.8,late_data=True)]
    result = dict(boundary='fixture-and-actual-production-C-transport;injected-bridge;not-Kotlin-or-device',
        wire_equal=True,wire_size=len(before),prepared=timing,bad_start=bad,
        preparation_failure=failed,typed_header=header.events,c_cases=c_cases)
    if output:
        Path(output).write_text(json.dumps(result,indent=2)+'\n',encoding='ascii')
    print('FE35_HANDSHAKE_PREPARATION_TESTS_OK=8')
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--executable',type=Path,required=True)
    parser.add_argument('--output',type=Path)
    args = parser.parse_args()
    run_suite(args.executable,args.output)

"""Independent host-peer regression, never an Apple/application runtime claim.

OpenSSL is deliberately used only while preparing or cross-checking synthetic
fixtures, before any native launch. Socket tests prohibit subprocess execution.
"""
import hashlib
import hmac
import importlib.util
import contextlib
import io
import json
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import threading
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import peer_crypto as aes


ROOT = Path(__file__).resolve().parent


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


wire = load('crypto_wire', 'test-fe35-cli-inbound-simulator.py')
cid = load('crypto_cid', 'test-fe36-cid-simulator.py')


def openssl(mode, data, key, iv, decrypt=False):
    # Never log argv, data, key, IV, or stderr. All inputs here are fixed synthetic.
    result = subprocess.run(['openssl', 'enc', '-d' if decrypt else '-e',
        '-aes-128-' + mode, '-K', key.hex(), '-iv', iv.hex(), '-nopad'],
        input=data, capture_output=True, check=False)
    if result.returncode:
        raise AssertionError('offline-openssl-failed')
    return result.stdout


KEY = bytes.fromhex('2b7e151628aed2a6abf7158809cf4f3c')
IV = bytes(range(16))
PLAIN = bytes.fromhex('6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51'
    '30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710')
CFB = bytes.fromhex('3b3fd92eb72dad20333449f8e83cfb4ac8a64537a0b3a93fcde3cdad9f1ce58b'
    '26751f67a3cbb140b1808cf187a4f4dfc04b05357c5d1c0eeac4c66f9ff7f2e6')
CTR_IV = bytes.fromhex('f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff')
CTR = bytes.fromhex('874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff'
    '5ae4df3edbd5d35e5b4f09020db03eab1e031dda2fbe03d1792170a0f3009cee')


class CryptoTests(unittest.TestCase):
    def test_fips_block_and_nist_modes_independent_goldens(self):
        expanded = aes.expand_key(bytes(range(16)))
        self.assertEqual(aes.encrypt_block(bytes.fromhex('00112233445566778899aabbccddeeff'),
            expanded).hex(), '69c4e0d86a7b0430d8cdb78070b4c55a')
        for mode, iv, golden in (('cfb', IV, CFB), ('ctr', CTR_IV, CTR)):
            with self.subTest(mode=mode):
                peer = aes.PeerCrypto()
                self.assertEqual(peer.transform(mode, PLAIN, KEY, iv), golden)
                self.assertEqual(peer.transform(mode, golden, KEY, iv, decrypt=True), PLAIN)
                self.assertEqual(openssl(mode, PLAIN, KEY, iv), golden)
                self.assertEqual(openssl(mode, golden, KEY, iv, True), PLAIN)
                peer.close()

    def test_fixed_pinned_nearby_golden_and_independent_key_derivation(self):
        # OpenHC @8132399... core/nearby/.../TestSupport.kt CFB_16[3],
        # KEYS_16 + SEED_0. Fixed fixture constants, no application crypto call.
        derived = bytes.fromhex('35323f3c393633303d3a3734313e3b38')
        material = hmac.new(derived, bytes(range(1, 9)), hashlib.sha256).digest()
        plain = bytes((i * 7 + 3) & 255 for i in range(16))
        golden = bytes.fromhex('0b9518028b5bf87c033caf121c8f83d1')
        peer = aes.PeerCrypto()
        self.assertEqual(peer.transform('cfb', plain, material[:16], material[16:]), golden)
        self.assertEqual(openssl('cfb', plain, material[:16], material[16:]), golden)
        peer.close()

    def test_openssl_boundaries_partial_blocks_and_ctr_wrap(self):
        peer = aes.PeerCrypto()
        for mode in ('cfb', 'ctr'):
            for size in (0, 1, 15, 16, 17, 31, 32, 36, 100, 4096, 65536):
                data = bytes((7 * i + 3) & 255 for i in range(size))
                iv = bytes([255]) * 16 if mode == 'ctr' else IV
                expected = openssl(mode, data, KEY, iv)
                actual = peer.transform(mode, data, KEY, iv)
                self.assertEqual(actual, expected)
                self.assertEqual(peer.transform(mode, expected, KEY, iv, decrypt=True), data)
        peer.close()

    def test_invalid_inputs_fail_sticky_and_close_is_idempotent(self):
        for mode, data, key, iv, decrypt in (
            ('cbc', b'x', KEY, IV, False), ('cfb', bytearray(b'x'), KEY, IV, False),
            ('cfb', b'x', KEY[:-1], IV, False), ('ctr', b'x', KEY, IV[:-1], False),
            ('cfb', bytes(65537), KEY, IV, False), ('cfb', b'x', KEY, IV, 1)):
            peer = aes.PeerCrypto()
            with self.assertRaises(aes.PeerCryptoError):
                peer.transform(mode, data, key, iv, decrypt=decrypt)
            self.assertTrue(peer.closed)
            with self.assertRaises(aes.PeerCryptoError):peer.transform('cfb', b'x', KEY, IV)
            peer.close();peer.close()

    def test_block_failure_clears_schedule_and_no_reuse(self):
        peer = aes.PeerCrypto(); schedules = []
        def fail(block, schedule):
            schedules.append(schedule)
            raise ValueError('PRIVATE_EXCEPTION_TEXT')
        with patch.object(aes, 'encrypt_block', side_effect=fail):
            with self.assertRaises(ValueError):peer.transform('cfb', b'x', KEY, IV)
        self.assertTrue(peer.closed)
        self.assertEqual(schedules[0], bytes(176))
        self.assertFalse(peer.events[-1]['ok'])
        self.assertNotIn('PRIVATE', json.dumps(peer.snapshot()))

    def test_close_during_operation_never_returns_success(self):
        peer = aes.PeerCrypto(); block = aes.encrypt_block
        def cancel(data, expanded):
            peer.close()
            return block(data, expanded)
        with patch.object(aes, 'encrypt_block', side_effect=cancel):
            with self.assertRaises(aes.PeerCryptoError):peer.transform('cfb', bytes(32), KEY, IV)
        self.assertFalse(peer.events[-1]['ok'])

    def test_reentrant_operation_fails_both_and_remains_closed(self):
        peer = aes.PeerCrypto(); block = aes.encrypt_block
        def reenter(data, expanded):
            with self.assertRaises(aes.PeerCryptoError):peer.transform('ctr', b'x', KEY, IV)
            return block(data, expanded)
        with patch.object(aes, 'encrypt_block', side_effect=reenter):
            with self.assertRaises(aes.PeerCryptoError):peer.transform('cfb', b'x', KEY, IV)
        self.assertTrue(peer.closed)

    def test_concurrent_use_cancels_active_operation_without_deadlock(self):
        peer = aes.PeerCrypto(); block = aes.encrypt_block
        entered, release = threading.Event(), threading.Event(); errors = []
        def blocked(data, expanded):
            entered.set()
            if not release.wait(2):raise AssertionError('offline-thread-bound')
            return block(data, expanded)
        def run():
            try:peer.transform('cfb', bytes(32), KEY, IV)
            except Exception as error:errors.append(error)
        with patch.object(aes, 'encrypt_block', side_effect=blocked):
            thread = threading.Thread(target=run);thread.start()
            try:
                self.assertTrue(entered.wait(2))
                with self.assertRaises(aes.PeerCryptoError):peer.transform('ctr', b'x', KEY, IV)
            finally:
                release.set();thread.join(2)
        self.assertFalse(thread.is_alive())
        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], aes.PeerCryptoError)
        self.assertTrue(peer.closed)

    def test_every_frame_reexecutes_crypto_and_diagnostics_are_bounded_numeric(self):
        peer = aes.PeerCrypto()
        for _ in range(260):peer.transform('cfb', b'x', KEY, IV, decrypt=True)
        data = peer.snapshot()
        self.assertEqual(data['operations'], 260)
        self.assertEqual(len(data['events']), 256)
        self.assertEqual(data['dropped_events'], 4)
        self.assertTrue(all(e['blocks'] == 1 and e['ok'] for e in data['events']))
        self.assertTrue(all(e['end_ns'] >= e['start_ns'] for e in data['events']))
        peer.close()


class WiringTests(unittest.TestCase):
    def test_exact_positive_forwarding_fragment_drain_close_ack_and_eof(self):
        # Both channels are real loopback TCP; production forwarding and ACK
        # helpers run unchanged. Scripted endpoints grant no native acceptance.
        def pair():
            with socket.socket() as listener:
                listener.bind(('127.0.0.1',0));listener.listen(1)
                client=socket.create_connection(listener.getsockname(),timeout=2)
                server=listener.accept()[0];server.settimeout(2)
                return client,server
        native,proxy=pair();phone,forward=pair()
        observations=cid.AuthProxyObservations();errors=[];pending=[]
        response=b'{"synthetic":"'+b'X'*201+b'"}'
        def command(conn,opcode,params):
            cid.require_cleanup_command(wire.read_packet(conn),opcode,params,wire.check,lambda _:None)
        def run():
            try:
                self.assertEqual(cid.forward_auth_response(wire,proxy,forward,0x3456,3,
                    'success',lambda _:None,pending,observations.add),(False,False,False))
                cid.send_positive_close_ack(wire,proxy,0x3456,command,observations.add)
                proxy.shutdown(socket.SHUT_WR)
                self.assertEqual(proxy.recv(1),b'')
            except BaseException as error: errors.append(error)
        thread=threading.Thread(target=run);thread.start()
        try:
            for at in range(0,len(response),17):
                wire.send_packet(native,7,0x3456,response[at:at+17])
            wire.send_packet(native,1,0,struct.pack('<HBHB',0xf441,3,0x3456,0))
            size,=struct.unpack('!I',wire.exact(phone,4))
            self.assertEqual(wire.exact(phone,size),response)
            self.assertEqual(wire.read_packet(native),(4,0,b'\x81\x02\x56\x34'))
            self.assertEqual(native.recv(1),b'')  # no second ACK
            native.shutdown(socket.SHUT_WR);thread.join(3)
            self.assertFalse(thread.is_alive());self.assertEqual(errors,[]);self.assertEqual(pending,[])
            ends=[r for r in observations.records if r[1]==2]
            self.assertEqual([r[3] for r in ends],list(range(1,len(ends)+1)))
            self.assertEqual(sum(r[4] for r in ends),len(response))
            self.assertEqual(ends[-1][5],len(response))
            self.assertEqual([r[1] for r in observations.records[-6:]],[3,4,5,6,7,8])
            self.assertNotIn('synthetic',observations.render());self.assertNotIn('X'*10,observations.render())
            for _ in range(1100):observations.add(1,3,0,0,0,0)
            self.assertEqual(len(observations.records),1024);self.assertTrue(observations.overflow)
        finally:
            for sock in (native,proxy,phone,forward):sock.close()
            thread.join(3)

    def test_positive_ack_failure_is_numeric_and_never_success(self):
        observations=cid.AuthProxyObservations()
        class FailedWire:
            def send_event(self,*_):raise OSError('PRIVATE_CONTENT')
        with self.assertRaises(OSError):
            cid.send_positive_close_ack(FailedWire(),None,0x3456,lambda *_:None,observations.add)
        self.assertEqual([r[1] for r in observations.records],[7,8])
        self.assertEqual(observations.records[-1][-1],-1)
        self.assertNotIn('PRIVATE',observations.render())

    def test_exact_forwarding_partial_eof_and_wrong_close_never_ack(self):
        left,right=socket.socketpair();left.settimeout(1);right.settimeout(1)
        observations=cid.AuthProxyObservations()
        try:
            right.sendall(struct.pack('<HHH',7,0x3456,12)+b'{}')
            right.shutdown(socket.SHUT_WR)
            with self.assertRaises(EOFError):
                cid.forward_auth_response(wire,left,None,0x3456,3,'success',lambda _:None,[],observations.add)
            self.assertEqual(observations.records[-1][-1],-1)
        finally:left.close();right.close()
        for body in (struct.pack('<HBHB',0xf441,3,0x3457,0), b'\x41\xf4'):
            left,right=socket.socketpair();left.settimeout(1);right.settimeout(1)
            observations=cid.AuthProxyObservations()
            try:
                wire.send_packet(right,1,0,body)
                def command(conn,opcode,params):
                    cid.require_cleanup_command(wire.read_packet(conn),opcode,params,wire.check,lambda _:None)
                with self.assertRaises(AssertionError):
                    cid.send_positive_close_ack(wire,left,0x3456,command,observations.add)
                self.assertEqual(observations.records,[])
            finally:left.close();right.close()

    def test_exact_negative_forwarding_retains_one_terminal_ack(self):
        for case,code in (('wrong_pin',17),('forged_signature',29)):
            left,right=socket.socketpair();phone,forward=socket.socketpair()
            for sock in (left,right,phone,forward):sock.settimeout(1)
            try:
                response=json.dumps({'oper_type':3,'data':json.dumps(
                    {'message':0x8080,'payload':{'errorCode':code}})}).encode()
                for at in range(0,len(response),17):wire.send_packet(right,7,0x3456,response[at:at+17])
                wire.send_packet(right,1,0,struct.pack('<HBHB',0xf441,3,0x3456,0))
                observations=cid.AuthProxyObservations();pending=[]
                self.assertEqual(cid.forward_auth_response(wire,left,forward,0x3456,3,case,
                    lambda _:None,pending,observations.add),(False,True,True))
                size,=struct.unpack('!I',wire.exact(phone,4))
                self.assertEqual(wire.exact(phone,size),response)
                self.assertEqual(wire.read_packet(right),(4,0,b'\x81\x02\x56\x34'))
                left.shutdown(socket.SHUT_WR);self.assertEqual(right.recv(1),b'')
                self.assertEqual(pending,[])
            finally:
                for sock in (left,right,phone,forward):sock.close()

    def test_fixed_request_wire_unchanged_and_live_decode_not_cached(self):
        expected = wire.prepare_handshake_request(wire.HandshakeTiming())
        peer = aes.PeerCrypto(); resident = aes.ResidentWire(wire, peer)
        with patch.object(subprocess, 'run', side_effect=AssertionError('live-subprocess-forbidden')):
            self.assertEqual(resident.prepare_handshake_request(wire.HandshakeTiming()), expected)
            seed = bytes(range(8))
            first = resident.encrypted_frame(2, b'live-one', seed)
            second = resident.encrypted_frame(2, b'live-two', seed)
            self.assertNotEqual(first, second)
            for _ in range(2):
                self.assertEqual(resident.decode_frame(first), (2, 1, b'live-one'))
                self.assertEqual(resident.decode_frame(second), (2, 1, b'live-two'))
            self.assertEqual(sum(e['decrypt'] for e in peer.events), 4)
        peer.close()

    def test_crc_seed_and_exact_length_oracles_remain_enforced(self):
        peer = aes.PeerCrypto(); resident = aes.ResidentWire(wire, peer)
        frame = resident.encrypted_frame(2, b'payload', bytes(8))
        corrupt = bytearray(frame);corrupt[-1] ^= 1
        with self.assertRaisesRegex(AssertionError, 'CRC'):resident.decode_frame(bytes(corrupt))
        for body, label in ((frame[:-3], 'exact length'),
                            (frame[:4] + b'\x82' + frame[5:-2], 'seed TLV')):
            altered = body + struct.pack('<H', wire.crc16_arc(body))
            with self.assertRaisesRegex(AssertionError, label):resident.decode_frame(altered)
        # A different valid seed with recomputed CRC must really decrypt with
        # that seed, not return a cached known plaintext.
        body = bytearray(frame[:-2]);body[6] ^= 1
        changed = bytes(body) + struct.pack('<H', wire.crc16_arc(body))
        self.assertNotEqual(resident.decode_frame(changed)[2], b'payload')
        peer.close()

    def test_preparation_precedes_every_resource_and_failure_creates_none(self):
        for fail in (False, True):
            with tempfile.TemporaryDirectory() as folder:
                root = Path(folder);order = [];adapters = []
                args = SimpleNamespace(data_dir=folder, bundle_id='synthetic')
                def factory():
                    adapter = aes.PeerCrypto();adapters.append(adapter);return adapter
                def prepare(timing, crypto=None):
                    order.append('prepare')
                    self.assertFalse((root / 'Documents').exists())
                    if fail:raise aes.PeerCryptoError('peer-crypto-invalid-input')
                    return wire.prepare_handshake_request(timing, crypto=crypto)
                def run(_args, h, case, isolation, request, timing, resources, evidence_sources, guard):
                    order.append('resources')
                    self.assertEqual(h.decode_frame(request)[0:2], (2, 1))
                    isolation.update(safe=True,process_exited=True,thread_stopped=True)
                harness = SimpleNamespace(ROOT=root,HandshakeTiming=wire.HandshakeTiming,
                    LaunchAttemptEvidence=wire.LaunchAttemptEvidence,
                    prepare_handshake_request=prepare,decode_frame=wire.decode_frame)
                with patch.object(cid, 'PeerCrypto', side_effect=factory), \
                     patch.object(cid, '_run_prepared_case', side_effect=run) as setup, \
                     patch.object(socket, 'socket') as sockets, \
                     patch.object(threading, 'Thread') as threads, \
                     patch.object(subprocess, 'run') as launch:
                    if fail:
                        with self.assertRaises(aes.PeerCryptoError):cid._run_case(args,harness,'success',{},{})
                        setup.assert_not_called()
                    else:cid._run_case(args,harness,'success',{},{})
                    sockets.assert_not_called();threads.assert_not_called();launch.assert_not_called()
                self.assertEqual(order, ['prepare'] if fail else ['prepare','resources'])
                self.assertTrue(adapters[0].closed)
                data = json.loads((root / 'artifacts/scan-owner/simulator-cases/fe36-cid-success/peer-crypto.json').read_text())
                self.assertEqual(data['preparation_ok'], not fail)
                self.assertEqual(data['resources_begin_ns'] is None, fail)
                if not fail:
                    prepare_event = next(e for e in data['handshake_events'] if e['stage']=='fixture_prepare')
                    self.assertLessEqual(prepare_event['end_ns'], data['resources_begin_ns'])
                self.assertFalse((root / 'Documents').exists())

    def test_setup_failure_closes_listener_and_crypto(self):
        with tempfile.TemporaryDirectory() as folder:
            created=[];adapters=[]
            class Listener:
                def __init__(self,*_):self.closed=False;created.append(self)
                def bind(self,_):raise OSError('PRIVATE_BIND_TEXT')
                def close(self):self.closed=True
            def factory():
                peer=aes.PeerCrypto();adapters.append(peer);return peer
            harness=SimpleNamespace(ROOT=Path(folder),HandshakeTiming=wire.HandshakeTiming,
                LaunchAttemptEvidence=wire.LaunchAttemptEvidence,
                prepare_handshake_request=wire.prepare_handshake_request)
            with patch.object(cid,'PeerCrypto',side_effect=factory),patch.object(socket,'socket',Listener):
                with self.assertRaises(OSError):cid._run_case(SimpleNamespace(data_dir=folder, bundle_id='synthetic'),harness,'success',{},{})
            self.assertTrue(created and all(s.closed for s in created))
            self.assertTrue(adapters[0].closed)
            text=(Path(folder)/'artifacts/scan-owner/simulator-cases/fe36-cid-success/peer-crypto.json').read_text()
            self.assertNotIn('PRIVATE',text)

    def exchange(self, mismatch=False):
        # These OpenSSL-generated counterpart bytes exist before any sockets.
        reply=wire.encrypted_frame(0,wire.EXPECTED_HANDSHAKE_REPLY,bytes(range(8)))
        command4=wire.encrypted_frame(2,wire.EXPECTED_COMMAND4,bytes(range(8,16)))
        peer=aes.PeerCrypto();h=aes.ResidentWire(wire,peer);timing=wire.HandshakeTiming()
        request=h.prepare_handshake_request(timing)
        listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen(1);listener.settimeout(2)
        phases=[];failures=[];reached=[]
        def drive():
            try:
                with listener.accept()[0] as conn:
                    h.drive_peer(conn,'success',phases.append,prepared_request=request,timing=timing,
                        auth_flow=lambda _:reached.append(True),
                        observe_early=lambda branch,k,c,s,o,n:cid.observe_early_packet(branch,k,c,s,o,n,phases.append),
                        observe_auth=lambda branch,k,c,s,o,n:cid.observe_early_packet(branch,k,c,s,o,n,phases.append))
            except Exception as error:failures.append(error)
        def command(conn,opcode,params=b''):
            wire.send_packet(conn,1,0,struct.pack('<HB',0xf400|opcode,len(params))+params)
        def receive(conn):return wire.read_packet(conn)
        try:
            with patch.object(subprocess,'run',side_effect=AssertionError('live-subprocess-forbidden')):
                thread=threading.Thread(target=drive);thread.start()
                try:
                    with socket.create_connection(listener.getsockname(),timeout=2) as conn:
                        command(conn,1);self.assertEqual(receive(conn),(4,0,b'\x60\x01\x02'))
                        command(conn,0x42,bytes([16,0,2]));receive(conn)
                        command(conn,0x30,b'\x19\xfe\x35\x08\x10\x09\x00\x04\x35\x0c')
                        receive(conn);receive(conn)
                        command(conn,0x44,struct.pack('<H',0x2345));receive(conn)
                        body=b'\x7f\x80\x80\x80\x81\x00'
                        wire.send_packet(conn,7,0x2345,body+struct.pack('<H',wire.crc16_arc(body)))
                        one,two=receive(conn),receive(conn)
                        self.assertEqual(one[2]+two[2],wire.PHONE_FIRST+request)
                        wire.send_packet(conn,7,0x2345,reply)
                        command(conn,0x41 if mismatch else 0x42,bytes([16,0,2]))
                        if mismatch:
                            self.assertEqual(conn.recv(1),b'')
                        else:
                            self.assertEqual(receive(conn),(4,0,b'\x85\x02\x71\x10'))
                            command(conn,0x42,bytes([17,0,2]));receive(conn)
                            command(conn,0x30,bytes.fromhex('1c0000fe3600001000800000805f9b34fb')+
                                b'\x08\x11\x09\x00\x04\x35\x0c');receive(conn)
                            wire.send_packet(conn,7,0x2345,command4)
                            self.assertEqual(conn.recv(1),b'')
                finally:
                    listener.close();thread.join(3)
                    self.assertFalse(thread.is_alive())
            if mismatch:
                self.assertEqual(len(failures),1)
                self.assertEqual(str(failures[0]),'command opcode')
                self.assertFalse(reached)
                self.assertIn('early-auth-listener-conflict-kind-1-channel-0-size-6-opcode-62529-declared-length-3',phases)
            else:
                self.assertFalse(failures)
                self.assertEqual(reached,[True])
                self.assertEqual(sum(e['decrypt'] for e in peer.events),2)
                self.assertTrue(all(e['blocks']>0 and e['ok'] for e in peer.events))
        finally:listener.close();peer.close()

    def test_real_loopback_handshake_live_crypto_no_process_and_fin(self):
        self.exchange()

    def test_real_register_mismatch_records_actual_opcode_without_reaching_action(self):
        self.exchange(mismatch=True)

    def test_case_runner_extra_connection_actual_write_and_cleanup(self):
        # Native launch/result/process-exit are explicit host substitutes. The
        # actual CID runner, socket peer, crypto and cleanup parser execute.
        reply=wire.encrypted_frame(0,wire.EXPECTED_HANDSHAKE_REPLY,bytes(range(8)))
        command4=wire.encrypted_frame(2,wire.EXPECTED_COMMAND4,bytes(range(8,16)))
        request=wire.encrypted_command_request()
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);observed=[]
            def launch(argv,**_):
                with socket.create_connection(('127.0.0.1',int(argv[-3].split(':')[1])),timeout=2) as conn:
                    def command(opcode,params=b''):
                        wire.send_packet(conn,1,0,struct.pack('<HB',0xf400|opcode,len(params))+params)
                    def event(code,params=None):
                        kind,channel,body=wire.read_packet(conn)
                        self.assertEqual((kind,channel,body[:1]),(4,0,bytes([code])))
                        self.assertEqual(body[1],len(body)-2)
                        if params is not None:self.assertEqual(body[2:],params)
                        return body[2:]
                    command(1);event(0x60)
                    command(0x42,bytes([16,0,2]));event(0x85)
                    command(0x30,b'\x19\xfe\x35\x08\x10\x09\x00\x04\x35\x0c')
                    event(0x90);event(0x82)
                    command(0x44,struct.pack('<H',0x2345));event(0x80)
                    body=b'\x7f\x80\x80\x80\x81\x00'
                    wire.send_packet(conn,7,0x2345,body+struct.pack('<H',wire.crc16_arc(body)))
                    self.assertEqual(wire.read_packet(conn)[2]+wire.read_packet(conn)[2],wire.PHONE_FIRST+request)
                    wire.send_packet(conn,7,0x2345,reply)
                    command(0x42,bytes([16,0,2]));event(0x85,bytes([0x71,16]))
                    command(0x42,bytes([17,0,2]));event(0x85,bytes([0,17]))
                    command(0x30,bytes.fromhex('1c0000fe3600001000800000805f9b34fb')+
                        b'\x08\x11\x09\x00\x04\x35\x0c');event(0x90)
                    wire.send_packet(conn,7,0x2345,command4)
                    peer=bytes.fromhex('a1a2a3a4a5a6')
                    event(0x82,peer+bytes([17])+struct.pack('<H',0x3456))
                    command(0x44,struct.pack('<H',0x3456));event(0x80)
                    event(0x82,peer+bytes([17])+struct.pack('<H',0x3457))
                    observed.append('actual-extra-connection-bytes')
                    command(0x41,struct.pack('<HB',0x3456,0));event(0x81,struct.pack('<H',0x3456))
                    for channel,handle in ((17,0x10002),(16,0x10001)):
                        if channel==16:
                            command(0x41,struct.pack('<HB',0x2345,0));event(0x81,struct.pack('<H',0x2345))
                        command(0x31,struct.pack('<I',handle));command(0x43,bytes([channel,0]));command(1)
                        event(0x60)
                    conn.shutdown(socket.SHUT_WR)
                    self.assertEqual(conn.recv(1),b'')
                (root/'Documents/auth-cid-extra_connection/scan-events').write_text('HOST_SUBSTITUTE_NOT_NATIVE\n')
                (root/'Documents/auth-cid-extra_connection/fe35-cli-result').write_text('0')
                return SimpleNamespace(returncode=0,stdout='synthetic: 12345\n',stderr='')
            with patch.object(wire,'ROOT',root),patch.object(subprocess,'run',side_effect=launch) as process, \
                 patch.object(cid,'simulator_process_exited',return_value=True), \
                 contextlib.redirect_stdout(io.StringIO()):
                self.assertTrue(cid.run_case(SimpleNamespace(data_dir=folder,udid='synthetic',
                    bundle_id='synthetic'),wire,'extra_connection'))
                self.assertEqual(process.call_count,1)  # launch only; no live OpenSSL
            evidence=root/'artifacts/scan-owner/simulator-cases/fe36-cid-extra_connection'
            phases=(evidence/'proxy-phases.log').read_text().splitlines()
            self.assertEqual(observed,['actual-extra-connection-bytes'])
            self.assertLess(phases.index('extra-connection-send-before'),phases.index('extra-connection-sent'))
            timing=json.loads((evidence/'peer-crypto.json').read_text())
            self.assertTrue(timing['crypto']['closed'])
            self.assertEqual(sum(e['decrypt'] for e in timing['crypto']['events']),2)
            self.assertTrue(json.loads((evidence/'case-outcome.json').read_text())['isolation']['safe'])
            self.assertFalse((root/'Documents/auth-cid-extra_connection').exists())

    def test_live_dmsdp_stop_reaches_real_options_then_stop_and_fin(self):
        # Counterpart is a scripted host only. It uses OpenSSL for fixtures
        # before the sockets run; peer live_control/dmsdp_control are unchanged
        # strict drivers. This does not certify Native cleanup or owner expiry.
        def tlv(tag,value=b''):return wire.ea(tag)+wire.ea(len(value))+value
        listeners=[]
        for _ in range(2):
            listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen(1)
            listener.settimeout(2);listeners.append(listener)
        session_listener,control_listener=listeners
        port=session_listener.getsockname()[1];control_port=control_listener.getsockname()[1]
        def plain(outer,payload):
            body=b'\x7f'+wire.ea(outer)+wire.ea(0)+wire.ea(0)+wire.ea(len(payload))+payload
            return body+struct.pack('<H',wire.crc16_arc(body))
        device=b'CD1C73F369C5FE0B80808D3D0335EAF7D99B2AB9FE15403DC621C166FBADCB6F'
        starts=(plain(0,tlv(15,b'fixed')),plain(0,tlv(1,b'\x02')+tlv(3,device)+tlv(5,b'\x01')))
        replies=[]
        for business in (19,20):
            tag=b'SYNTHETIC'
            replies.append(wire.encrypted_frame(2,tlv(4,wire.ea(1)+wire.ea(0)+wire.ea(3)+
                wire.ea(business)+wire.ea(len(tag))+tag+wire.ea(0)),bytes(range(8))))
        replies.append(wire.encrypted_frame(4,tlv(4,wire.ea(0)+wire.ea(port)+wire.ea(3)+
            wire.ea(20)+wire.ea(5)+b'DMSDP'+wire.ea(1)),bytes(range(8))))
        request=tlv(3,wire.ea(3)+wire.ea(20)+wire.ea(5)+b'DMSDP'+wire.ea(1))
        expected_resource=wire.encrypted_frame(4,request,bytes.fromhex('a1a2a3a4a5a6a7a8'))
        outbound=[wire.encrypted_frame(0,tlv(2,b'\x02')+tlv(4,b'SYNTHETIC_PHONE')+
            tlv(6,b'\x01'),bytes.fromhex('f1f2f3f4f5f6f7f8'))]
        for business in (19,20):
            tag=b'SYNTHETIC'
            outbound.append(wire.encrypted_frame(2,tlv(3,wire.ea(3)+wire.ea(business)+
                wire.ea(len(tag))+tag+wire.ea(1)),bytes.fromhex('c1c2c3c4c5c6c7c8')))
        body=b'\x7f\x81\x90\x00'+struct.pack('!H',control_port)+bytes(13)
        session_reply=body+struct.pack('<H',wire.crc16_arc(body))
        options=b'OPTIONS * DMSDP/1.0\r\nCryptoVer: 1\r\nCryptoAbility: 222\r\nCryptoAlg: aes128-ctr\r\nUdpKA: 0\r\nKaRetry: 160\r\nLowDelay: 1\r\nCSeq: 1\r\n\r\n'
        peer=aes.PeerCrypto();h=aes.ResidentWire(wire,peer)
        left,right=socket.socketpair();left.settimeout(2);right.settimeout(2)
        failures=[];phases=[];stop_written=threading.Event()
        def phase(label):
            phases.append(label)
            if label=='dmsdp-stop-written':stop_written.set()
        with tempfile.TemporaryDirectory() as folder:
            guard=Path(folder)
            def run():
                try:cid.live_control(left,None,h,guard,'wifi_live_dmsdp_stop',0,phase)
                except Exception as error:failures.append(error)
                finally:left.close()
            try:
                with patch.object(subprocess,'run',side_effect=AssertionError('live-subprocess-forbidden')):
                    thread=threading.Thread(target=run);thread.start()
                    try:
                        right.sendall(b''.join(starts))
                        for expected_wire in outbound:
                            self.assertEqual(wire.exact(right,len(expected_wire)),expected_wire)
                        right.sendall(replies[0]+replies[1])
                        # Exact fixed encrypted resource bytes, not a phase marker.
                        self.assertEqual(wire.exact(right,len(expected_resource)),expected_resource)
                        right.sendall(replies[2]);self.assertEqual(right.recv(1),b'')
                        with session_listener.accept()[0] as session:
                            session.settimeout(2)
                            request_body=b'\x7f\x81\x90'+bytes(16)
                            self.assertEqual(wire.exact(session,21),request_body+
                                struct.pack('<H',wire.crc16_arc(request_body)))
                            session.sendall(session_reply)
                            self.assertEqual(session.recv(1),b'')
                            with control_listener.accept()[0] as control:
                                control.settimeout(2)
                                control.sendall(b'\x00'+struct.pack('!H',len(options))+options)
                                # Signal arrives only after exact OPTIONS validation.
                                self.assertTrue(stop_written.wait(2))
                                self.assertEqual((guard/'stop').read_text(),'STOP\n')
                                control.shutdown(socket.SHUT_WR)
                                self.assertEqual(control.recv(1),b'')
                            session.shutdown(socket.SHUT_WR)
                        right.shutdown(socket.SHUT_WR)
                    finally:
                        right.close()
                        for listener in listeners:listener.close()
                        thread.join(3)
                        self.assertFalse(thread.is_alive())
                self.assertFalse(failures)
                expected=['dmsdp-resource-request-send-before','dmsdp-resource-request-sent',
                    'dmsdp-resource-response-validated','dmsdp-session-connected',
                    'dmsdp-session-response-validated','dmsdp-control-connected','dmsdp-options-validated',
                    'dmsdp-stop-write-before','dmsdp-stop-written',
                    'dmsdp-listener-session-control-lifecycle-validated','live-dmsdp-terminal-closed']
                self.assertEqual([p for p in phases if p in expected],expected)
                self.assertTrue(all(e['ok'] for e in peer.events))
            finally:
                left.close();right.close();peer.close()
                for listener in listeners:listener.close()

    def test_partial_nearby_socket_eof_never_decrypts_or_accepts_frame(self):
        peer=aes.PeerCrypto();h=aes.ResidentWire(wire,peer)
        frame=h.encrypted_frame(2,b'complete-payload',bytes(8))
        count=peer.operations
        for size in (1,3,len(frame)-1):
            left,right=socket.socketpair();left.settimeout(1)
            try:
                right.sendall(frame[:size]);right.shutdown(socket.SHUT_WR)
                with self.assertRaises(EOFError):cid.read_tcp_frame(left,h)
                self.assertEqual(peer.operations,count)
            finally:left.close();right.close()
        peer.close()

    def test_ctr_terminal_actual_decrypt_cseq_eof_and_negative_frames(self):
        # Independently seal before opening sockets; retain mandatory complete
        # frames, consecutive CSeq and EOF oracle. No identity decrypt here.
        def frame(sequence, truncate=False):
            text=f'GET_PARAMETER * DMSDP/1.0\r\nCSeq: {sequence}\r\n\r\n'.encode('ascii')
            sealed=IV+openssl('ctr',text,KEY,IV)
            raw=b'\xab'+struct.pack('!H',len(sealed))+sealed
            return raw[:-1] if truncate else raw
        good=frame(3)+frame(4)
        for raw,exception,fin in ((good,None,True),(frame(4),AssertionError,True),
                (frame(3,True),EOFError,True),(good,socket.timeout,False)):
            peer=aes.PeerCrypto();h=aes.ResidentWire(wire,peer)
            left,right=socket.socketpair();left.settimeout(.1)
            try:
                right.sendall(raw)
                if fin:right.shutdown(socket.SHUT_WR)
                with patch.object(subprocess,'run',side_effect=AssertionError('live-subprocess-forbidden')):
                    if exception:
                        with self.assertRaises(exception):
                            cid.require_dmsdp_terminal_eof(left,h,lambda data,iv:h.aes_ctr(data,KEY,iv))
                    else:
                        cid.require_dmsdp_terminal_eof(left,h,lambda data,iv:h.aes_ctr(data,KEY,iv))
                        self.assertEqual(peer.operations,2)
            finally:left.close();right.close();peer.close()

    def test_exception_diagnostics_fixed_classification_and_redaction(self):
        for error,label in ((OSError('PRIVATE'),'os-error'),(EOFError('PRIVATE'),'EOFError'),
            (socket.timeout('PRIVATE'),'socket-timeout'),(ConnectionResetError('PRIVATE'),'socket-reset'),
            (BrokenPipeError('PRIVATE'),'socket-broken-pipe'),(RuntimeError('PRIVATE'),'other'),
            (aes.PeerCryptoError('PRIVATE'),'peer-crypto')):
            self.assertEqual(cid.safe_exception_name(error),label)


if __name__ == '__main__':
    unittest.main()

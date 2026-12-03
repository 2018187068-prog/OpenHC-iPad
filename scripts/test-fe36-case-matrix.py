"""Deterministic matrix/process adapters; no Simulator or Native runtime claim."""
import ast
import contextlib
import errno
import importlib.util
import io
import json
import os
import stat
import struct
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

root = Path(__file__).resolve().parent
def load(name, path):
    spec = importlib.util.spec_from_file_location(name, root / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
cid = load('matrix_cid', 'test-fe36-cid-simulator.py')
wire = load('matrix_wire', 'test-fe35-cli-inbound-simulator.py')
SAFE_EVIDENCE_OPEN = bool(getattr(os, 'O_NONBLOCK', 0) and getattr(os, 'O_NOFOLLOW', 0))

class MatrixTests(unittest.TestCase):
    def test_live_tcp_reset_preserves_failure_and_acknowledges_only_actual_close(self):
        for mode in ('exact', 'wrong-cid', 'incomplete', 'expired', 'ack-fails', 'pre-connect'):
            with self.subTest(mode=mode):
                phases, writes, reads = [], [], []
                evidence = cid.RemoteCloseEvidence()
                evidence.cleanup_deadline = None if mode == 'pre-connect' else (10 if mode == 'expired' else 11)
                close_cid = 0x2345
                body = struct.pack('<HBHB', 0xf441, 3, close_cid + (mode == 'wrong-cid'), 0)
                incoming = bytearray(struct.pack('<HHH', 1, 0, len(body)) + body)
                if mode == 'incomplete':
                    incoming.pop()

                def recv(size):
                    reads.append(size)
                    part = bytes(incoming[:size])
                    del incoming[:size]
                    return part

                def sendall(data):
                    if mode == 'ack-fails':
                        raise BrokenPipeError()
                    writes.append(data)

                daemon = SimpleNamespace(recv=recv, sendall=sendall, settimeout=lambda _: None)

                def cleanup(conn):
                    cid.require_cleanup_command(wire.read_packet(conn), 0x41, struct.pack('<HB', close_cid, 0),
                                                wire.check, phases.append)
                    cid.acknowledge_control_close(conn, wire, close_cid, phases.append)

                reset = ConnectionResetError('original TCP failure')

                def drive():
                    raise reset

                with patch.object(cid.time, 'monotonic', return_value=10), self.assertRaises(ConnectionResetError) as caught:
                    cid.with_remote_close_cleanup(drive, daemon, evidence, cleanup, phases.append)
                self.assertIs(caught.exception, reset)
                self.assertEqual(bool(reads), mode not in ('expired', 'pre-connect'))
                if mode == 'exact':
                    self.assertEqual(writes, [struct.pack('<HHHBBH', 4, 0, 4, 0x81, 2, close_cid)])
                    self.assertIn('live-tcp-failure-cleanup-exchange-observed', phases)
                else:
                    self.assertEqual(writes, [])
                    self.assertNotIn('cleanup-control-ack-send-after', phases)
                    self.assertEqual(any(p.startswith('live-tcp-failure-cleanup-unknown') for p in phases),
                                     mode != 'pre-connect')

    def test_live_tcp_remote_close_write_does_not_prove_cid_closed(self):
        for write_fails in (False, True):
            with self.subTest(write_fails=write_fails):
                evidence = cid.RemoteCloseEvidence()
                evidence.cleanup_deadline = 11
                phases, writes = [], []
                failure = ConnectionResetError('TCP or write failure')

                def sendall(data):
                    writes.append(data[:1] if write_fails else data)
                    if write_fails:
                        raise failure

                daemon = SimpleNamespace(sendall=sendall)

                def drive():
                    evidence.send(daemon, wire, 0x2345, phases.append)
                    raise failure

                with patch.object(cid.time, 'monotonic', return_value=10), self.assertRaises(ConnectionResetError) as caught:
                    cid.with_remote_close_cleanup(drive, daemon, evidence,
                                                  lambda _: self.fail('cleanup must not guess CID state'), phases.append)
                self.assertIs(caught.exception, failure)
                self.assertEqual(len(writes), 1)
                self.assertEqual(evidence.state, 'write-uncertain' if write_fails else 'write-complete')
                self.assertIn('live-tcp-remote-close-' + evidence.state, phases)
                self.assertIn('live-tcp-failure-cleanup-unknown', phases)

    def matrix(self, runner, fails=True):
        with tempfile.TemporaryDirectory() as folder:
            harness = SimpleNamespace(ROOT=Path(folder))
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                if fails:
                    with self.assertRaisesRegex(AssertionError, 'matrix incomplete or failed'):
                        cid.run_all(None, harness, runner)
                else:
                    cid.run_all(None, harness, runner)
            data = json.loads((harness.ROOT / 'artifacts/scan-owner/simulator-cases/fe36-matrix.json').read_text())
            return data, output.getvalue()

    def test_all_original_cases_required_before_suite_ok(self):
        visited=[]
        def run(_args, _h, case):
            visited.append(case);return True
        data,output=self.matrix(run,False)
        self.assertEqual(visited,list(cid.CASES+cid.WIFI_CASES+cid.LIVE_CASES))
        self.assertEqual(len(data),47)
        self.assertTrue(all(e['outcome']=='passed' for e in data))
        self.assertIn('FE36_CID_TRANSPORT_AUTH_CASES_OK=25',output)
        self.assertIn('FE36_NEARBY_TCP_TRANSPORT_CASES_OK=10',output)
        self.assertIn('FE36_LIVE_TCP_CONTROL_CASES_OK=12',output)

    def test_early_and_late_isolated_failures_reach_every_later_target(self):
        visited=[]
        def run(_args,_h,case):
            visited.append(case)
            if case in ('background','wifi_malformed'):
                raise cid.IsolatedCaseFailure('handshake-transport-shape')
            return True
        data,output=self.matrix(run)
        self.assertEqual(visited,list(cid.CASES+cid.WIFI_CASES+cid.LIVE_CASES))
        self.assertEqual([e['case'] for e in data if e['outcome']=='failed'],['background','wifi_malformed'])
        self.assertNotIn('CASES_OK=',output)
        self.assertEqual(data[-1]['outcome'],'passed')

    def test_stuck_case_stops_and_names_unrun(self):
        visited=[]
        def run(_args,_h,case):
            visited.append(case)
            if case=='stop':raise cid.UnsafeCaseFailure('process-or-daemon-still-live')
            return True
        data,output=self.matrix(run)
        stopped=list(cid.CASES).index('stop')
        self.assertEqual(len(visited),stopped+1)
        self.assertEqual(data[stopped]['outcome'],'unsafe')
        self.assertTrue(all(e['outcome']=='unrun' for e in data[stopped+1:]))
        self.assertNotIn('CASES_OK=',output)

    def test_setup_error_and_unproven_isolation_stop_with_redaction(self):
        marker='DO_NOT_LOG_PRIVATE_ERROR'
        for error in (FileNotFoundError(marker),AssertionError(marker)):
            def run(*_):raise error
            data,output=self.matrix(run)
            self.assertEqual(data[0]['outcome'],'unsafe')
            self.assertNotIn(marker,json.dumps(data)+output)
            self.assertTrue(all(e['outcome']=='unrun' for e in data[1:]))
            self.assertNotIn('CASES_OK=',output)

    def test_missing_certificate_cannot_be_promoted(self):
        data,output=self.matrix(lambda *_:None)
        self.assertEqual(data[0]['label'],'missing-isolation-certificate')
        self.assertEqual(data[1]['outcome'],'unrun')
        self.assertNotIn('CASES_OK=',output)

    def test_exact_launch_pid_required(self):
        self.assertEqual(cid.simulator_pid(SimpleNamespace(stdout='org.example.fixture: 12345\n'),'org.example.fixture'),12345)
        for text in ('org.example.fixture: 1','other: 12345','org.example.fixture: 12345\nprivate',None):
            with self.assertRaises(cid.UnsafeCaseFailure):
                cid.simulator_pid(SimpleNamespace(stdout=text),'org.example.fixture')

    def test_host_exit_observation_fails_closed(self):
        with patch.object(cid.sys,'platform','darwin'):
            with patch.object(cid.os,'kill',side_effect=OSError(errno.ESRCH,'absent')):
                self.assertTrue(cid.simulator_process_exited(12345))
            with patch.object(cid.os,'kill',return_value=None) as check:
                self.assertFalse(cid.simulator_process_exited(12345))
                check.assert_called_once_with(12345,0)
            with patch.object(cid.os,'kill',side_effect=OSError(errno.EPERM,'private')):
                with self.assertRaises(cid.UnsafeCaseFailure):cid.simulator_process_exited(12345)
        with patch.object(cid.sys,'platform','win32'):
            with self.assertRaises(cid.UnsafeCaseFailure):cid.simulator_process_exited(12345)

    def lifecycle(self, *, alive=False, exited=True, result=True, launch_code=0):
        with tempfile.TemporaryDirectory() as folder:
            folder=Path(folder);sockets=[]
            class Socket:
                def __init__(self,*_):self.closed=False;sockets.append(self)
                def bind(self,_):pass
                def listen(self,_):pass
                def settimeout(self,_):pass
                def getsockname(self):return ('127.0.0.1',12345)
                def shutdown(self,_):pass
                def close(self):self.closed=True
            class Thread:
                def __init__(self,**_):pass
                def start(self):pass
                def join(self,_):pass
                def is_alive(self):return alive
            def launch(*_,**__):
                guard=folder/'Documents/auth-cid-wrong_pin'
                (guard/'scan-events').write_text('SYNTHETIC_LIFECYCLE_ONLY\n')
                if result:(guard/'fe35-cli-result').write_text('0')
                (guard/'fe35-cli-status.log').write_text(
                    'BTSTACK_FE35_OPEN_READ start_ms=10 deadline_ms=160 end_ms=12 attempts=1 '
                    'received=0 subread=3 bytes=15 wanted=15 reason=0 type=4 event=128 opened=1\n')
                return SimpleNamespace(returncode=launch_code,stdout='synthetic: 12345\n',stderr='')
            def preserve(g,label):
                wire.preserve_case_evidence(g,label)
            harness=SimpleNamespace(ROOT=folder,check=wire.check,preserve_case_evidence=preserve,
                LaunchAttemptEvidence=wire.LaunchAttemptEvidence,
                HandshakeTiming=wire.HandshakeTiming, prepare_handshake_request=wire.prepare_handshake_request)
            args=SimpleNamespace(data_dir=str(folder),udid='synthetic',bundle_id='synthetic')
            with patch.object(wire,'ROOT',folder),patch.object(cid.socket,'socket',Socket), \
                 patch.object(cid.threading,'Thread',Thread),patch.object(cid.subprocess,'run',side_effect=launch), \
                 patch.object(cid,'simulator_process_exited',return_value=exited),patch.object(cid.time,'sleep'), \
                 contextlib.redirect_stdout(io.StringIO()):
                try:
                    certificate=cid.run_case(args,harness,'wrong_pin');error=None
                except Exception as caught:
                    certificate=None;error=caught
            evidence=folder/'artifacts/scan-owner/simulator-cases/fe36-cid-wrong_pin'
            data=json.loads((evidence/'case-outcome.json').read_text())
            self.assertTrue((evidence/'scan-events').is_file())
            self.assertTrue(all(s.closed for s in sockets))
            return certificate,error,data

    def test_case_success_requires_both_exit_and_thread_stop(self):
        certificate,error,data=self.lifecycle()
        self.assertIs(certificate,True);self.assertIsNone(error)
        self.assertEqual(data['isolation'],{'safe':True,'thread_stopped':True,'process_exited':True})
        self.assertEqual(data['outcome_evidence']['native_open_read']['class'],
                         'opened' if SAFE_EVIDENCE_OPEN else 'unknown')
        self.assertEqual(data['outcome_evidence']['host_bridge_start']['class'], 'unknown')

    def test_live_process_or_stuck_daemon_cannot_continue(self):
        for kwargs in ({'alive':True},{'exited':False}):
            certificate,error,data=self.lifecycle(**kwargs)
            self.assertIsNone(certificate)
            self.assertIsInstance(error,cid.UnsafeCaseFailure)
            self.assertFalse(data['isolation']['safe'])
            self.assertEqual(data['outcome'],'unsafe')
            self.assertTrue(all(row['class'] == 'unknown' for row in data['outcome_evidence'].values()))

    def test_process_observer_failure_still_closes_sockets_and_stops_daemon(self):
        with tempfile.TemporaryDirectory() as folder:
            folder=Path(folder); sockets=[]; threads=[]
            class Socket:
                def __init__(self,*_):self.closed=False;sockets.append(self)
                def bind(self,_):pass
                def listen(self,_):pass
                def settimeout(self,_):pass
                def getsockname(self):return ('127.0.0.1',12345)
                def shutdown(self,_):pass
                def close(self):self.closed=True
            class Thread:
                def __init__(self,**_):threads.append(self)
                def start(self):pass
                def join(self,_):pass
                def is_alive(self):return False
            def launch(*_,**__):return SimpleNamespace(returncode=0,stdout='synthetic: 12345\n',stderr='')
            harness=SimpleNamespace(ROOT=folder,check=wire.check,preserve_case_evidence=lambda *_:None,
                LaunchAttemptEvidence=wire.LaunchAttemptEvidence,
                HandshakeTiming=wire.HandshakeTiming, prepare_handshake_request=wire.prepare_handshake_request)
            args=SimpleNamespace(data_dir=str(folder),udid='synthetic',bundle_id='synthetic')
            def observer(_):raise cid.UnsafeCaseFailure('host-process-observation-failed')
            with patch.object(cid.socket,'socket',Socket),patch.object(cid.threading,'Thread',Thread), \
                 patch.object(cid.subprocess,'run',side_effect=launch),patch.object(cid,'simulator_process_exited',side_effect=observer):
                with self.assertRaises(cid.UnsafeCaseFailure):cid.run_case(args,harness,'wrong_pin')
            self.assertTrue(sockets and all(s.closed for s in sockets))
            self.assertTrue(threads)
            evidence=folder/'artifacts/scan-owner/simulator-cases/fe36-cid-wrong_pin/case-outcome.json'
            self.assertTrue(evidence.is_file())
            self.assertIn('host-process-observation-failed',evidence.read_text())

    def test_exited_fixture_missing_result_fails_but_is_isolated(self):
        certificate,error,data=self.lifecycle(result=False)
        self.assertIsInstance(error,cid.IsolatedCaseFailure)
        self.assertEqual(data['label'],'fixture-result')
        self.assertTrue(data['isolation']['safe'])

    def test_launch_failure_stops_even_when_thread_stopped(self):
        _,error,data=self.lifecycle(launch_code=1)
        self.assertIsInstance(error,cid.UnsafeCaseFailure)
        self.assertEqual(data['label'],'simulator-launch-nonzero')
        self.assertFalse(data['isolation']['safe'])

    def test_outcome_evidence_is_additive_after_teardown(self):
        opened = ('BTSTACK_FE35_OPEN_READ start_ms=10 deadline_ms=160 end_ms=12 attempts=1 '
                  'received=0 subread=3 bytes=15 wanted=15 reason=0 type=4 event=128 opened=1')
        timeout = ('BTSTACK_FE35_OPEN_READ start_ms=10 deadline_ms=160 end_ms=161 attempts=1 '
                   'received=-1 subread=1 bytes=0 wanted=6 reason=1 type=0 event=0 opened=0')
        advanced = 'bridge_start\nfragmented_phone_first_and_encrypted_request\ndaemon-finished\n'
        asserted = 'bridge_start\nexception-AssertionError-assertion-bridge-start-transport\ndaemon-finished\n'
        for native, host, error, label, native_class, host_class in (
                (opened + '\n', advanced, None, 'none', 'opened', 'assertions-cleared'),
                (timeout + '\n', asserted, AssertionError('CID daemon completed: PRIVATE'),
                 'daemon-failure', 'empty-header-timeout', 'transport-assertion'),
                (timeout + '\n' + opened + '\n', asserted + asserted,
                 AssertionError('CID daemon completed: PRIVATE'), 'daemon-failure', 'unknown', 'unknown'),
                (None, None, AssertionError('CID production-code assertions success'),
                 'fixture-result', 'unknown', 'unknown')):
            with self.subTest(native_class=native_class, host_class=host_class), tempfile.TemporaryDirectory() as d:
                root = Path(d)
                args = SimpleNamespace(data_dir=d)
                harness = SimpleNamespace(ROOT=root, preserve_case_evidence=lambda *_: None)
                rows = {root / name: (value or '').encode('ascii')
                        for name, value in (('native', native), ('host', host))}
                def settled(_args, _h, _case, isolation, sources):
                    sources.update(native=root / 'native', host=root / 'host')
                    isolation.update(safe=True, process_exited=True, thread_stopped=True)
                    if error is not None:
                        raise error
                with patch.object(cid, '_run_case', settled), patch.object(
                        cid, 'outcome_evidence_lines', lambda path: cid.decode_outcome_evidence(rows[path])):
                    if error is None:
                        self.assertIs(cid.run_case(args, harness, 'success'), True)
                    else:
                        with self.assertRaises(cid.IsolatedCaseFailure) as cm:
                            cid.run_case(args, harness, 'success')
                        self.assertEqual(cm.exception.label, label)
                outcome = root / 'artifacts/scan-owner/simulator-cases/fe36-cid-success/case-outcome.json'
                data = json.loads(outcome.read_text())
                self.assertEqual(data.pop('outcome_evidence'), {
                    'native_open_read': {'clock_domain': 'native-monotonic-unmapped', 'class': native_class},
                    'host_bridge_start': {'clock_domain': 'host-monotonic-unmapped', 'class': host_class}})
                self.assertEqual(data, {'case': 'success', 'label': label,
                    'outcome': 'passed' if error is None else 'failed',
                    'exception': 'none' if error is None else 'AssertionError',
                    'isolation': {'safe': True, 'process_exited': True, 'thread_stopped': True}})
                self.assertNotIn('PRIVATE', outcome.read_text())

    def test_outcome_evidence_refuses_malformed_unbounded_or_ambiguous_logs(self):
        native = ('BTSTACK_FE35_OPEN_READ start_ms=10 deadline_ms=160 end_ms=161 attempts=1 '
                  'received=-1 subread=1 bytes=0 wanted=6 reason=1 type=0 event=0 opened=0')
        for lines in ([native + ' PRIVATE'], [native, native],
                      [native.replace('attempts=1', 'attempts=0')],
                      [native.replace('opened=0', 'opened=1')],
                      [native.replace('end_ms=161', 'end_ms=159')],
                      [native.replace('deadline_ms=160', 'deadline_ms=9')],
                      [native.replace('deadline_ms=160', 'deadline_ms=10')]):
            self.assertEqual(cid.classify_native_open_read(lines), 'unknown')
        frame = ['bridge_start', 'exception-AssertionError-assertion-bridge-start-frame', 'daemon-finished']
        self.assertEqual(cid.classify_host_bridge_start(frame), 'frame-assertion')
        for lines in (frame[:-1], [frame[0], frame[1] + '-PRIVATE', frame[2]],
                      [frame[0], frame[1], frame[1], frame[2]],
                      frame + ['diagnostic-capacity-exceeded'], frame + ['extra-phase'],
                      ['fragmented_phone_first_and_encrypted_request'] + frame):
            self.assertEqual(cid.classify_host_bridge_start(lines), 'unknown')
        advance = 'fragmented_phone_first_and_encrypted_request'
        for bogus in ('bridge_start=other', 'bridge-start', advance + ':conflict', 'daemon-finished-extra',
                      'daemon_finished'):
            self.assertEqual(cid.classify_host_bridge_start(
                ['bridge_start', advance, bogus, 'daemon-finished']), 'unknown')
        for data in (native.encode(), b'bad\xff\n', b' ' * cid.OUTCOME_EVIDENCE_MAX_BYTES + b'\n'):
            self.assertEqual(cid.decode_outcome_evidence(data), [])

    @unittest.skipUnless(SAFE_EVIDENCE_OPEN, 'requires OS nonblocking/no-follow flags')
    def test_outcome_evidence_filesystem_object_rejection(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            regular = root / 'regular'
            regular.write_bytes(b'daemon-finished\n')
            self.assertEqual(cid.outcome_evidence_lines(regular), ['daemon-finished'])
            rejected = [root]
            if hasattr(os, 'symlink'):
                link = root / 'link'
                link.symlink_to(regular)
                rejected.append(link)
            if hasattr(os, 'mkfifo'):
                fifo = root / 'fifo'
                os.mkfifo(fifo)
                rejected.append(fifo)
            with patch.object(cid.os, 'open', side_effect=AssertionError('unexpected open')):
                for path in rejected:
                    with self.subTest(path=path.name):
                        self.assertEqual(cid.outcome_evidence_lines(path), [])

    def test_outcome_evidence_checks_descriptor_after_open_and_has_no_unsafe_fallback(self):
        path = Path('synthetic-evidence')
        regular = SimpleNamespace(st_mode=stat.S_IFREG, st_size=4)
        replaced = SimpleNamespace(st_mode=stat.S_IFIFO, st_size=4)
        with patch.multiple(cid.os, O_NONBLOCK=8, O_NOFOLLOW=16, create=True), \
             patch.object(cid.os, 'lstat', return_value=regular), \
             patch.object(cid.os, 'open', return_value=40) as opened, \
             patch.object(cid.os, 'fstat', return_value=replaced), \
             patch.object(cid.os, 'read') as read, patch.object(cid.os, 'close') as close:
            self.assertEqual(cid.outcome_evidence_lines(path), [])
            opened.assert_called_once_with(path, cid.os.O_RDONLY | 8 | 16 | getattr(cid.os, 'O_NOCTTY', 0))
            read.assert_not_called()
            close.assert_called_once_with(40)
        with patch.object(cid.os, 'O_NOFOLLOW', 0, create=True), patch.object(cid.os, 'open') as opened:
            self.assertEqual(cid.outcome_evidence_lines(path), [])
            opened.assert_not_called()

    def test_outcome_evidence_read_failure_preserves_original_disposition(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            args = SimpleNamespace(data_dir=d)
            harness = SimpleNamespace(ROOT=root, preserve_case_evidence=lambda *_: None)
            regular = SimpleNamespace(st_mode=stat.S_IFREG, st_size=10)
            def settled(_args, _h, _case, isolation, sources):
                isolation.update(safe=True, process_exited=True, thread_stopped=True)
                sources['host'] = root / 'unreadable'
                raise AssertionError('CID daemon completed: PRIVATE')
            with patch.object(cid, '_run_case', settled), \
                 patch.multiple(cid.os, O_NONBLOCK=8, O_NOFOLLOW=16, create=True), \
                 patch.object(cid.os, 'lstat', return_value=regular), \
                 patch.object(cid.os, 'open', return_value=40), \
                 patch.object(cid.os, 'fstat', return_value=regular), \
                 patch.object(cid.os, 'read', side_effect=OSError(errno.EIO, 'PRIVATE')) as read, \
                 patch.object(cid.os, 'close') as close:
                with self.assertRaises(cid.IsolatedCaseFailure) as cm:
                    cid.run_case(args, harness, 'success')
                self.assertEqual(cm.exception.label, 'daemon-failure')
                read.assert_called_once_with(40, cid.OUTCOME_EVIDENCE_MAX_BYTES + 1)
                close.assert_called_once_with(40)
            result = root / 'artifacts/scan-owner/simulator-cases/fe36-cid-success/case-outcome.json'
            data = json.loads(result.read_text())
            self.assertEqual((data['outcome'], data['label']), ('failed', 'daemon-failure'))
            self.assertEqual(data['isolation'], dict(safe=True, process_exited=True, thread_stopped=True))
            self.assertTrue(all(row['class'] == 'unknown' for row in data['outcome_evidence'].values()))
            self.assertNotIn('PRIVATE', result.read_text())

    def test_every_reachable_literal_assertion_has_fixed_token(self):
        selected={
            'test-fe35-cli-inbound-simulator.py': {'drive_peer','decode_frame','read_ea','read_command','assert_service_record'},
            'test-fe36-cid-simulator.py': {'wifi_negotiate','require_cleanup_command','negative_inform',
                                        'acknowledge_negative_close','_run_case','_run_prepared_case',
                                        'read_tcp_frame','live_control','dmsdp_control'},
        }
        checked=0
        for name,functions in selected.items():
            tree=ast.parse((root/name).read_text())
            for function in tree.body:
                if not isinstance(function,ast.FunctionDef) or function.name not in functions:continue
                for node in ast.walk(function):
                    if not isinstance(node,ast.Call):continue
                    label=None
                    func=node.func
                    if ((isinstance(func,ast.Name) and func.id=='check') or
                        (isinstance(func,ast.Attribute) and func.attr=='check')) and len(node.args)>1:
                        label=node.args[1]
                    if isinstance(func,ast.Name) and func.id=='AssertionError' and node.args:label=node.args[0]
                    if isinstance(label,ast.Constant) and isinstance(label.value,str):
                        self.assertNotEqual(cid.safe_label(label.value),'unclassified',label.value);checked+=1
        self.assertGreater(checked,40)
        for case in cid.CASES+cid.WIFI_CASES+cid.LIVE_CASES:
            self.assertEqual(cid.safe_label('CID production-code assertions '+case),'fixture-result')
        self.assertEqual(cid.safe_label('CID daemon completed: DO_NOT_LOG'),'daemon-failure')
        self.assertEqual(cid.safe_label('command header expected_ocf=PRIVATE'),'command-header')
        self.assertEqual(cid.safe_label('DO_NOT_LOG'),'unclassified')

if __name__=='__main__':unittest.main()

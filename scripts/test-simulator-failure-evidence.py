"""Injected process-state regressions plus real host loopback; no Apple pass claim."""
import importlib.util
import contextlib
from datetime import datetime, timedelta, timezone
import errno
import io
import json
import os
from pathlib import Path
import socket
import shutil
import subprocess
import tempfile
import time
from types import SimpleNamespace
import unittest
import threading
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location('sim', Path(__file__).with_name('test-fe35-cli-inbound-simulator.py'))
sim = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sim)
cid_spec = importlib.util.spec_from_file_location('cid', Path(__file__).with_name('test-fe36-cid-simulator.py'))
cid = importlib.util.module_from_spec(cid_spec)
cid_spec.loader.exec_module(cid)


class Socket:
    def setsockopt(self, *_): pass
    def bind(self, _): pass
    def listen(self, _): pass
    def settimeout(self, _): pass
    def getsockname(self): return ('127.0.0.1', 12345)
    def close(self): pass
    def shutdown(self, _): pass


class Thread:
    def __init__(self, **_): pass
    def start(self): pass
    def is_alive(self): return False
    def join(self, _): pass


class EvidenceTests(unittest.TestCase):
    def inbound_failure(self, timeout=False, result=False, status=1, states=('exited',),
                        stdout='synthetic: 12345', alive=False, expect_success=False, through_main=False,
                        bundle='synthetic', diagnostic_error=False, helper_wait_timeout=None):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            documents = root / 'Documents'
            documents.mkdir()
            (documents / 'fe35-cli-status.log').write_text('previous-case-must-not-be-attributed')
            (documents / 'fe35-cli-result').write_text('0')
            args = SimpleNamespace(data_dir=str(root), udid='synthetic', bundle_id=bundle)
            launches = []
            fixed_start = datetime(2026, 1, 1, tzinfo=timezone.utc)
            fixed_end = fixed_start + timedelta(seconds=30)
            launch_error = subprocess.TimeoutExpired('secret-command', 30,
                output=f'{bundle}: 12345'.encode(), stderr=b'secret PIN key credentials')
            def launch(command, **__):
                launches.append(True)
                if result:
                    (root / command[6] / 'fe35-cli-result').write_text(str(status))
                if timeout:
                    raise launch_error
                return subprocess.CompletedProcess([], 0, stdout, 'secret PIN key credentials')
            # Deterministic injected process states and monotonic clock; no
            # model of Apple launch behavior is claimed by this regression.
            clock = [0.0]
            observed = []
            sequence = iter(states)
            def observe(_):
                value = next(sequence, states[-1])
                observed.append(value)
                if isinstance(value, Exception): raise value
                return value
            def sleep(seconds): clock[0] += seconds
            joins = []
            closed = []
            class OwnedSocket(Socket):
                def close(self): closed.append(True)
            class PeerThread(Thread):
                def is_alive(self): return alive
                def join(self, seconds): joins.append(seconds)
            class InjectedPeer:
                # Process-decision unit tests only. Separate tests below run
                # the actual owned listener/cancel sockets and real threads.
                def __init__(self, *_):
                    self.worker = PeerThread()
                    self.endpoint = 'tcp:12345'
                    self.failed = False
                def start(self): self.worker.start()
                def stop(self, deadline):
                    OwnedSocket().close()
                    self.worker.join(max(0, deadline - clock[0]))
                    return True
                def facts(self): return dict(injected=True)
            case = 'success' if through_main else 'incoming_timeout'
            evidence = root / ('artifacts/scan-owner/simulator-cases/fe35-' + case)
            evidence.mkdir(parents=True)
            sidecar = evidence / 'host-launch-diagnostic.json'
            sidecar.write_text('{"status":"observed","events":["runningboard-launch-request-record"],"attempt":"unknown"}')
            consulted = []
            actual_diagnose = sim.host_launch_diagnostic
            def diagnose(start, end):
                consulted.append((start, end, bool(closed), (evidence / 'handshake-timing.json').is_file()))
                if diagnostic_error:
                    raise RuntimeError('unpublishable diagnostic error')
                if helper_wait_timeout is not None:
                    child = Mock()
                    child.poll.return_value = None
                    child.wait.side_effect = [subprocess.TimeoutExpired('helper', sim.HOST_LOG_SECONDS), 0] \
                        if helper_wait_timeout == 'exit' else subprocess.TimeoutExpired('helper', 0.25)
                    ready = [child.stdout] if helper_wait_timeout == 'exit' else []
                    with patch.object(sim.sys, 'platform', 'darwin'), \
                         patch.object(sim.subprocess, 'Popen', return_value=child), \
                         patch.object(sim.select, 'select', return_value=(ready, [], [])), \
                         patch.object(sim.os, 'read', return_value=b''):
                        diagnostic = actual_diagnose(start, end)
                    child.kill.assert_called_once()
                    self.assertEqual([call.kwargs['timeout'] for call in child.wait.call_args_list],
                                     [sim.HOST_LOG_SECONDS, 0.25] if ready else [0.25])
                    return diagnostic
                return dict(status='observed', events=['runningboard-launch-request-record'], attempt='unknown')
            with patch.object(sim, 'ROOT', root), \
                 patch.object(sim, 'datetime') as host_clock, \
                 patch.object(sim, 'host_launch_diagnostic', side_effect=diagnose), \
                 patch.object(sim, 'prepare_handshake_request', return_value=b'fixture'), \
                 patch.object(sim, 'OriginalCasePeer', InjectedPeer), \
                 patch.object(sim.threading, 'Thread', PeerThread), patch.object(sim.subprocess, 'run', side_effect=launch), \
                 patch.object(sim.time, 'sleep', side_effect=sleep), patch.object(sim.time, 'monotonic', side_effect=lambda: clock[0]), \
                 patch.object(sim, 'fixture_process_state', side_effect=observe), \
                 patch.object(sim.socket, 'socket', return_value=OwnedSocket()), \
                 patch.object(sim.argparse.ArgumentParser, 'parse_args', return_value=args), \
                 patch.object(sim, 'run_scan_case') as later:
                host_clock.now.side_effect = [fixed_start, fixed_end]
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    if expect_success:
                        sim.run_case(args, 'incoming_timeout')
                    else:
                        with self.assertRaises(subprocess.TimeoutExpired if timeout else AssertionError) as caught:
                            if through_main:
                                sim.main()
                            else:
                                sim.run_case(args, 'incoming_timeout')
                        if timeout:
                            self.assertIs(caught.exception, launch_error)
                        self.assertNotIn('CASE_OK', output.getvalue())
                        self.assertNotIn('FE35_KN_INBOUND_ASSERTIONS', output.getvalue())
                    later.assert_not_called()
            self.assertEqual(len(launches), 1)
            expected_query = timeout and bundle == sim.FE35_TEST_BUNDLE
            self.assertEqual(consulted, [(fixed_start, fixed_end, True, True)] if expected_query else [])
            self.assertEqual(sidecar.is_file(), expected_query and not diagnostic_error)
            if sidecar.is_file():
                expected = dict(status='unavailable', events=[], attempt='unknown') if helper_wait_timeout else dict(
                    status='observed', events=['runningboard-launch-request-record'], attempt='unknown')
                self.assertEqual(json.loads(sidecar.read_text(encoding='ascii')), expected)
            raw = (evidence / 'launch-evidence.json').read_text()
            data = json.loads(raw)
            self.assertEqual(data['native_evidence_scope'], 'fresh-case-directory')
            self.assertFalse(data['status_present'])
            self.assertFalse((evidence / 'fe35-cli-status.log').exists())
            self.assertEqual(data['thread_stopped'], not alive)
            self.assertNotIn('secret', raw)
            self.assertNotIn('credentials', raw)
            self.assertTrue(closed)
            self.assertTrue(all(0 <= seconds <= 8 for seconds in joins))
            data['test_clock_elapsed'] = clock[0]
            data['test_observations'] = observed
            return data

    def test_inbound_timeout_persists_partial_launch_and_unproven_exit(self):
        data = self.inbound_failure(timeout=True, states=('present',))
        self.assertEqual(data['failure'], 'launch-timeout')
        self.assertEqual(data['launch']['outcome'], 'unknown')
        self.assertEqual(data['launch']['launch_output'], 'partial')
        self.assertEqual(data['launch']['timeout_seconds'], 30)
        self.assertIsNone(data['launch']['pid'])
        self.assertEqual(data['process_state'], 'unproven')
        self.assertFalse(data['isolation']['process_exited'] or data['isolation']['safe'])
        self.assertEqual(data['test_observations'], [])
        self.assertEqual(data['outcome'], 'failed')

    def test_host_log_is_optional_and_runs_only_after_timeout_cleanup(self):
        self.inbound_failure(bundle=sim.FE35_TEST_BUNDLE)
        for error in (False, True):
            with self.subTest(diagnostic_error=error):
                data = self.inbound_failure(timeout=True, bundle=sim.FE35_TEST_BUNDLE,
                                            diagnostic_error=error, through_main=True)
                self.assertEqual(data['failure'], 'launch-timeout')
                self.assertEqual(data['process_state'], 'unproven')
                self.assertFalse(data['isolation']['safe'])

    def test_stale_host_diagnostic_is_removed_before_preparation_or_stops_attempt(self):
        for unlink_fails in (False, True):
            with self.subTest(unlink_fails=unlink_fails), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                folder = root / 'artifacts/scan-owner/simulator-cases/fe35-success'
                folder.mkdir(parents=True)
                sidecar = folder / 'host-launch-diagnostic.json'
                sidecar.write_text('{"status":"observed"}')
                timing = folder / 'handshake-timing.json'
                timing.write_text('previous timing')
                args = SimpleNamespace(data_dir=str(root), bundle_id=sim.FE35_TEST_BUNDLE)
                def fail_preparation(_):
                    self.assertFalse(sidecar.exists())
                    raise RuntimeError('preparation failed')
                unlink = patch.object(Path, 'unlink', side_effect=PermissionError('unlink failed')) \
                    if unlink_fails else contextlib.nullcontext()
                with unlink, patch.object(sim, 'ROOT', root), \
                     patch.object(sim, 'prepare_handshake_request', side_effect=fail_preparation) as prepare, \
                     patch.object(sim, 'OriginalCasePeer') as peer, \
                     patch.object(sim.subprocess, 'run') as launch, \
                     patch.object(sim, 'host_launch_diagnostic') as diagnostic:
                    with self.assertRaises(PermissionError if unlink_fails else RuntimeError):
                        sim.run_case(args, 'success')
                peer.assert_not_called()
                launch.assert_not_called()
                diagnostic.assert_not_called()
                if unlink_fails:
                    prepare.assert_not_called()
                    self.assertEqual(timing.read_text(), 'previous timing')
                    self.assertTrue(sidecar.is_file())
                else:
                    prepare.assert_called_once()
                    self.assertFalse(sidecar.exists())
                    self.assertFalse(json.loads(timing.read_text())['launch_attempted'])

    def test_host_helper_exit_and_reap_timeouts_leave_original_launch_failure(self):
        for wait in ('exit', 'reap'):
            with self.subTest(wait=wait):
                data = self.inbound_failure(timeout=True, bundle=sim.FE35_TEST_BUNDLE,
                                            through_main=True, helper_wait_timeout=wait)
                self.assertEqual(data['failure'], 'launch-timeout')
                self.assertEqual(data['process_state'], 'unproven')
                self.assertFalse(data['isolation']['safe'])

    def test_host_log_allowlists_event_source_bundle_shape_and_exact_window(self):
        start = datetime(2026, 1, 1, 12, 0, 0, 125000, tzinfo=timezone.utc)
        end = start + timedelta(seconds=30)
        uuid = '12345678-1234-1234-1234-123456789abc'
        message = f'Executing launch request for app<{sim.FE35_TEST_BUNDLE}({uuid})> (FBApplicationProcess)'
        row = dict(eventMessage=message, timestamp=(start + timedelta(seconds=1)).isoformat(),
                   subsystem='com.apple.runningboard', processImagePath='/private/path/runningboardd',
                   processID=12345, privateField='synthetic-secret')
        ignored = [dict(row, eventMessage=message.replace(sim.FE35_TEST_BUNDLE, sim.FE35_TEST_BUNDLE + '.other')),
                   dict(row, processImagePath='/private/path/OtherApp'),
                   dict(row, subsystem='com.apple.other'),
                   dict(row, eventMessage=message + ' arbitrary message'),
                   dict(row, timestamp=(start - timedelta(microseconds=1)).isoformat()),
                   dict(row, timestamp=(end + timedelta(microseconds=1)).isoformat())]
        def blob(*rows):
            return ('\n'.join(json.dumps(value) for value in (*rows, {'finished': 1})) + '\n').encode()
        with patch.object(sim.sys, 'platform', 'darwin'), \
             patch.object(sim, 'read_bounded_host_log') as read:
            for status, raw, expected in (
                    ('complete', blob(*ignored, row), 'observed'),
                    ('complete', blob(dict(row, eventMessage=message.replace('app<', 'application<'))), 'observed'),
                    ('complete', blob(*ignored), 'empty'),
                    ('complete', blob(), 'empty'),
                    ('complete', blob(dict(row, timestamp='invalid')), 'unavailable'),
                    ('complete', json.dumps(row).encode(), 'unavailable'),
                    ('unavailable', b'', 'unavailable'),
                    ('truncated', blob(row), 'truncated')):
                with self.subTest(expected=expected, length=len(raw)):
                    read.reset_mock()
                    read.return_value = status, raw
                    self.assertEqual(sim.host_launch_diagnostic(start, end), dict(
                        status=expected, attempt='unknown',
                        events=['runningboard-launch-request-record'] if expected == 'observed' else []))
                    self.assertEqual(read.call_count, 1)
                    argv = read.call_args.args[0]
                    self.assertEqual(argv[:2], ['/usr/bin/log', 'show'])
                    self.assertEqual(argv[argv.index('--start') + 1], '2026-01-01 12:00:00+0000')
                    self.assertEqual(argv[argv.index('--end') + 1], '2026-01-01 12:00:31+0000')
                    self.assertIn(sim.HOST_LOG_MESSAGE, argv[-1])
                    self.assertNotIn(uuid, ' '.join(argv))
            read.reset_mock()
            self.assertEqual(sim.host_launch_diagnostic(end, start)['status'], 'unavailable')
            read.assert_not_called()

    def test_host_log_reader_bounds_output_and_time_and_only_kills_helper(self):
        class Child:
            stdout = io.BytesIO()
            def poll(self): return None if not waits else 0
            def kill(self): killed.append(True)
            def wait(self, timeout):
                waits.append(timeout)
                return rc
        for ready, chunks, rc, expected, kill in (
                (True, [b'abcd', b''], 0, ('complete', b'abcd'), False),
                (True, [b'abcd', b''], 1, ('unavailable', b''), False),
                (True, [b'abcd', b'e'], 0, ('truncated', b''), True),
                (False, [], 0, ('unavailable', b''), True)):
            with self.subTest(expected=expected):
                waits, killed = [], []
                child = Child()
                child.stdout = io.BytesIO()
                child.stdout.fileno = lambda: 17
                with patch.object(sim, 'HOST_LOG_BYTES', 4), \
                     patch.object(sim.time, 'monotonic', return_value=10), \
                     patch.object(sim.subprocess, 'Popen', return_value=child) as spawn, \
                     patch.object(sim.select, 'select', return_value=([child.stdout] if ready else [], [], [])) as select, \
                     patch.object(sim.os, 'read', side_effect=chunks) as read:
                    self.assertEqual(sim.read_bounded_host_log(['/usr/bin/log', 'show']), expected)
                self.assertTrue(child.stdout.closed)
                self.assertEqual(bool(killed), kill)
                self.assertEqual(waits, [0.25 if kill else sim.HOST_LOG_SECONDS])
                self.assertEqual([call.args[1] for call in read.call_args_list], [5, 1] if ready else [])
                self.assertTrue(all(call.args[-1] == sim.HOST_LOG_SECONDS for call in select.call_args_list))
                self.assertEqual(spawn.call_args.kwargs['stderr'], subprocess.DEVNULL)

    def test_inbound_missing_result_preserves_failed_evidence(self):
        self.assertEqual(self.inbound_failure()['failure'], 'assertion')

    def test_inbound_wrong_result_still_fails(self):
        self.assertEqual(self.inbound_failure(result=True, status=0)['outcome'], 'failed')

    def test_result_is_not_a_process_exit_certificate(self):
        data = self.inbound_failure(result=True, states=('present',))
        self.assertEqual(data['outcome'], 'failed')
        self.assertEqual(data['process_state'], 'present')
        self.assertFalse(data['isolation']['safe'])
        self.assertLessEqual(data['test_clock_elapsed'], 8.000001)

    def test_live_then_exited_within_same_join_budget(self):
        data = self.inbound_failure(result=True, states=('present', 'exited'), expect_success=True)
        self.assertEqual(data['outcome'], 'passed')
        self.assertTrue(data['isolation']['safe'])
        self.assertEqual(data['test_observations'][0], 'present')
        self.assertEqual(data['process_state'], 'exited')

    def test_missing_exact_pid_fails_closed(self):
        data = self.inbound_failure(result=True, stdout='unrecognized output')
        self.assertEqual(data['process_state'], 'unproven')
        self.assertFalse(data['isolation']['safe'])

    def test_permission_observation_failure_stops(self):
        data = self.inbound_failure(result=True, states=('observation-failed',))
        self.assertFalse(data['isolation']['safe'])

    def test_unexpected_observation_exception_stops(self):
        data = self.inbound_failure(result=True, states=(RuntimeError('secret'),))
        self.assertEqual(data['process_state'], 'observation-failed')
        self.assertFalse(data['isolation']['safe'])

    def test_pid_reappearing_after_exit_fails_conservatively(self):
        data = self.inbound_failure(result=True, states=('exited', 'present'))
        self.assertFalse(data['isolation']['safe'])

    def test_thread_still_live_fails_closed(self):
        data = self.inbound_failure(result=True, alive=True)
        self.assertFalse(data['isolation']['safe'])

    def test_actual_main_aborts_next_launch_when_pid_never_exits(self):
        data = self.inbound_failure(result=True, states=('present',), through_main=True)
        self.assertFalse(data['isolation']['safe'])

    def test_fixed_launch_shapes_and_redaction(self):
        data = sim.safe_launch_metadata('secret: 99', 'Request denied secret', 'synthetic')
        self.assertIsNone(data['pid'])
        self.assertEqual(data['stderr_label'], 'Request denied')
        self.assertNotIn('secret', json.dumps(data))
        self.assertIsNone(sim.safe_launch_metadata('synthetic: 1', '', 'synthetic')['pid'])
        self.assertEqual(sim.safe_launch_metadata(None, None, 'synthetic')['stdout_shape'], 'empty')

    def test_process_observation_is_conservative(self):
        with patch.object(sim.sys, 'platform', 'darwin'), patch.object(sim.os, 'kill') as kill:
            self.assertEqual(sim.fixture_process_state(12345), 'present')
            kill.assert_called_once_with(12345, 0)
            kill.side_effect = OSError(errno.ESRCH, 'secret')
            self.assertEqual(sim.fixture_process_state(12345), 'exited')
            kill.side_effect = OSError(errno.EPERM, 'secret')
            self.assertEqual(sim.fixture_process_state(12345), 'observation-failed')
        self.assertEqual(sim.fixture_process_state(None), 'unproven')

    def loopback_launch_timeout(self, write_failure=None, run_main=False, phase_flood=False):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            args = SimpleNamespace(data_dir=str(root), udid='synthetic', bundle_id='synthetic')
            accepted = threading.Event()
            peers = []
            threads = []
            launches = []
            real_thread = threading.Thread
            write_text = Path.write_text
            def thread_factory(**kwargs):
                value = real_thread(**kwargs)
                threads.append(value)
                return value
            def write(path, *args, **kwargs):
                if path.name == write_failure:
                    raise OSError('injected evidence disk failure')
                return write_text(path, *args, **kwargs)
            def blocked_peer(conn, case, step, **__):
                if phase_flood:
                    for _ in range(160): step('initial_state')
                accepted.set()
                conn.recv(1)
            def launch(argv, **_):
                launches.append(argv)
                peers.append(socket.create_connection(('127.0.0.1', int(argv[-2].split(':')[1])), timeout=2))
                self.assertTrue(accepted.wait(2))
                # Syntactically PID-shaped partial stdout must not become a
                # launch or exit certificate after simctl itself timed out.
                raise subprocess.TimeoutExpired('redacted', 30, output=b'synthetic: 12345')
            try:
                with patch.object(sim, 'ROOT', root), patch.object(sim, 'drive_peer', side_effect=blocked_peer), \
                     patch.object(sim, 'prepare_handshake_request', return_value=b'fixture'), \
                     patch.object(sim.subprocess, 'run', side_effect=launch), \
                     patch.object(sim.threading, 'Thread', side_effect=thread_factory), \
                     patch.object(Path, 'write_text', write), \
                     patch.object(sim.argparse.ArgumentParser, 'parse_args', return_value=args), \
                     patch.object(sim, 'run_scan_case') as later:
                    output = io.StringIO()
                    with contextlib.redirect_stdout(output):
                        with self.assertRaises(subprocess.TimeoutExpired) as raised:
                            if run_main:
                                sim.main()
                            else:
                                sim.run_case(args, 'incoming_timeout')
                    if write_failure:
                        self.assertEqual(raised.exception.__notes__, [
                            'FE35 secondary failure during teardown or evidence write'])
                    later.assert_not_called()
                    self.assertNotIn('CASE_OK', output.getvalue())
                    self.assertNotIn('FE35_KN_INBOUND_ASSERTIONS', output.getvalue())
                self.assertEqual(len(launches), 1)
                self.assertTrue(threads and all(not thread.is_alive() for thread in threads))
                if not write_failure:
                    case = 'success' if run_main else 'incoming_timeout'
                    data = json.loads((root / ('artifacts/scan-owner/simulator-cases/fe35-' + case) / 'launch-evidence.json').read_text())
                    self.assertTrue(data['thread_stopped'])
                    self.assertFalse(data['isolation']['safe'])
                    self.assertEqual(data['process_state'], 'unproven')
                    self.assertEqual(data['launch']['outcome'], 'unknown')
                    self.assertEqual(data['launch']['launch_output'], 'partial')
                    self.assertEqual(data['launch']['timeout_seconds'], 30)
                    self.assertIsNone(data['launch']['pid'])
                    self.assertFalse(data['isolation']['process_exited'] or data['isolation']['safe'])
                    self.assertEqual(data['phases_truncated'], phase_flood)
                    self.assertLessEqual(len(data['phases']), 128)
                self.assertEqual(peers[0].recv(1), b'')
                return data if not write_failure else None
            finally:
                for peer in peers: peer.close()

    def test_launch_timeout_closes_actual_accepted_socket_and_thread(self):
        self.loopback_launch_timeout()

    def test_before_close_evidence_failure_cannot_bypass_socket_thread_cleanup(self):
        self.loopback_launch_timeout(write_failure='launch-evidence-before-close.json')

    def test_after_close_evidence_failure_remains_nonzero_and_cleaned(self):
        self.loopback_launch_timeout(write_failure='launch-evidence.json')

    def test_actual_main_aborts_remaining_cases_on_launch_timeout(self):
        self.loopback_launch_timeout(run_main=True)

    def test_phase_saturation_cannot_bypass_actual_socket_thread_cleanup(self):
        self.loopback_launch_timeout(phase_flood=True)

    def no_connection_failure(self, mode):
        """Actual idle loopback listener/thread, injected launch outcome only."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            args = SimpleNamespace(data_dir=str(root), udid='synthetic', bundle_id='synthetic')
            instances, calls = [], []
            real_peer = sim.OriginalCasePeer
            def owned(*args):
                peer = real_peer(*args)
                instances.append(peer)
                return peer
            def launch(argv, **kwargs):
                self.assertEqual(kwargs['timeout'], 30)
                calls.append(True)
                if mode == 'timeout':
                    raise subprocess.TimeoutExpired('secret-command', 30, stderr=b'secret-key')
                return subprocess.CompletedProcess([], 1 if mode == 'nonzero' else 0,
                                                   'unrecognized secret output', '')
            with patch.object(sim, 'ROOT', root), \
                 patch.object(sim, 'prepare_handshake_request', return_value=b'fixture'), \
                 patch.object(sim, 'OriginalCasePeer', side_effect=owned), \
                 patch.object(sim.subprocess, 'run', side_effect=launch), \
                 patch.object(sim, 'drive_peer') as drive, \
                 patch.object(sim.argparse.ArgumentParser, 'parse_args', return_value=args), \
                 patch.object(sim, 'run_scan_case') as later:
                began = time.monotonic()
                with self.assertRaises(subprocess.TimeoutExpired if mode == 'timeout' else AssertionError):
                    sim.main()
                self.assertLess(time.monotonic() - began, 8)
                later.assert_not_called()
                drive.assert_not_called()
            self.assertEqual(len(calls), 1)
            peer = instances[0]
            self.assertFalse(peer.worker.is_alive())
            self.assertTrue(all(sock.fileno() == -1 for sock in peer.resources.values()))
            path = root / 'artifacts/scan-owner/simulator-cases/fe35-success/launch-evidence.json'
            raw = path.read_text()
            data = json.loads(raw)
            self.assertNotIn('secret', raw)
            self.assertTrue(data['thread_stopped'] and data['isolation']['sockets_closed'])
            self.assertFalse(data['isolation']['safe'])
            self.assertEqual(data['process_state'], 'unproven')
            self.assertIsNone(data['launch']['pid'])
            stages = [event['phase'] for event in data['phases']]
            self.assertIn('peer-accept-cancelled', stages)
            self.assertIn('peer-join-returned', stages)
            self.assertIn('peer-finished', stages)
            self.assertEqual([event['elapsed_ms'] for event in data['phases']],
                             sorted(event['elapsed_ms'] for event in data['phases']))
            self.assertTrue((root / 'Documents/fe35-guard-success').is_dir())
            return data

    def test_real_idle_accept_cancelled_after_missing_pid_timeout(self):
        self.no_connection_failure('timeout')

    def test_real_idle_accept_cancelled_after_nonzero_launch(self):
        self.no_connection_failure('nonzero')

    def test_real_idle_accept_cancelled_after_unknown_launch_stdout(self):
        self.no_connection_failure('missing-pid')

    def test_real_peer_eof_closes_all_owned_sockets(self):
        phases, received = [], []
        peer = sim.OriginalCasePeer(lambda conn: received.append(conn.recv(1)), phases.append)
        peer.start()
        with socket.create_connection(('127.0.0.1', int(peer.endpoint.split(':')[1])), timeout=2):
            pass
        peer.worker.join(2)
        self.assertFalse(peer.worker.is_alive())
        self.assertTrue(peer.stop(time.monotonic() + 2))
        self.assertEqual(received, [b''])
        self.assertEqual(phases.count('peer-connected'), 1)
        self.assertTrue(all(sock.fileno() == -1 for sock in peer.resources.values()))

    def test_cancel_socket_setup_failure_closes_actual_listener(self):
        sockets = []
        real_socket = socket.socket
        def create(*args, **kwargs):
            result = real_socket(*args, **kwargs)
            sockets.append(result)
            return result
        with patch.object(sim.socket, 'socket', side_effect=create), \
             patch.object(sim.socket, 'socketpair', side_effect=OSError('injected setup failure')):
            with self.assertRaises(OSError):
                sim.OriginalCasePeer(lambda _: None, lambda _: None)
        self.assertEqual(len(sockets), 1)
        self.assertEqual(sockets[0].fileno(), -1)

    def test_peer_thread_start_failure_closes_actual_resources(self):
        peer = sim.OriginalCasePeer(lambda _: None, lambda _: None)
        with patch.object(peer.worker, 'start', side_effect=RuntimeError('injected thread failure')):
            with self.assertRaises(RuntimeError): peer.start()
        self.assertTrue(peer.stop(time.monotonic() + 2))
        self.assertTrue(all(sock.fileno() == -1 for sock in peer.resources.values()))

    def test_run_case_thread_start_failure_is_not_a_launch_attempt(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            args = SimpleNamespace(data_dir=str(root), udid='synthetic', bundle_id='synthetic')
            with patch.object(sim, 'ROOT', root), \
                 patch.object(sim.threading.Thread, 'start', side_effect=RuntimeError('injected start failure')), \
                 patch.object(sim.subprocess, 'run') as launch:
                with self.assertRaises(RuntimeError): sim.run_case(args, 'incoming_timeout')
                launch.assert_not_called()
            destination = root / 'artifacts/scan-owner/simulator-cases/fe35-incoming_timeout'
            timing = json.loads((destination / 'handshake-timing.json').read_text())
            data = json.loads((destination / 'launch-evidence.json').read_text())
            self.assertFalse(timing['launch_attempted'])
            self.assertTrue(data['isolation']['sockets_closed'] and data['thread_stopped'])
            self.assertFalse(data['isolation']['safe'])

    def test_cancel_send_failure_requires_actual_eof_wakeup_and_join(self):
        peer = sim.OriginalCasePeer(lambda _: self.fail('must not connect'), lambda _: None)
        actual = peer.resources['cancel_writer']
        class SendFailure:
            def sendall(self, _): raise OSError('injected send failure')
            def close(self): actual.close()
        peer.resources['cancel_writer'] = SendFailure()
        peer.start()
        self.assertTrue(peer.stop(time.monotonic() + 2))
        self.assertFalse(peer.worker.is_alive())
        self.assertFalse(peer.facts()['cancel_sent'])
        self.assertTrue(peer.facts()['cancel_reader_closed'])

    def test_accept_select_failure_is_not_peer_success(self):
        stages = []
        peer = sim.OriginalCasePeer(lambda _: self.fail('must not run'), stages.append)
        with patch.object(sim.select, 'select', side_effect=OSError('secret')):
            peer.start()
            peer.worker.join(2)
        self.assertTrue(peer.stop(time.monotonic() + 2))
        self.assertTrue(peer.failed)
        self.assertIn('peer-failed', stages)
        self.assertNotIn('secret', json.dumps(peer.facts()))

    def test_close_failure_cannot_certify_socket_cleanup(self):
        peer = sim.OriginalCasePeer(lambda _: None, lambda _: None)
        actual = peer.resources['cancel_writer']
        class CloseFailure:
            def close(self):
                actual.close()
                raise OSError('injected ambiguous close')
        peer.resources['cancel_writer'] = CloseFailure()
        self.assertFalse(peer.stop(time.monotonic() + 2))
        self.assertFalse(peer.facts()['close_ok'])

    def test_noncooperative_peer_is_not_certified_stopped(self):
        entered, release = threading.Event(), threading.Event()
        def hold(conn):
            entered.set()
            release.wait(3)
        peer = sim.OriginalCasePeer(hold, lambda _: None)
        peer.start()
        try:
            with socket.create_connection(('127.0.0.1', int(peer.endpoint.split(':')[1])), timeout=2):
                self.assertTrue(entered.wait(2))
                self.assertFalse(peer.stop(time.monotonic()))
                self.assertTrue(peer.worker.is_alive())
        finally:
            release.set()
            peer.worker.join(2)
        self.assertFalse(peer.worker.is_alive())
        self.assertTrue(all(sock.fileno() == -1 for sock in peer.resources.values()))

    def cid_failure(self, exception):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            args = SimpleNamespace(data_dir=str(root), udid='synthetic', bundle_id='synthetic')
            def launch(*_, **__):
                guard = root / 'Documents/auth-cid-wrong_pin'
                (guard / 'scan-events').write_text('CID_PHONE_EXCEPTION name=AuthFixture reason=static-assertion\n')
                if exception:
                    raise subprocess.TimeoutExpired('synthetic', 30)
                return subprocess.CompletedProcess([], 1)
            with patch.object(sim, 'ROOT', root), patch.object(cid.socket, 'socket', return_value=Socket()), \
                 patch.object(cid.threading, 'Thread', Thread), patch.object(cid.subprocess, 'run', side_effect=launch):
                with self.assertRaises(cid.UnsafeCaseFailure):
                    cid.run_case(args, sim, 'wrong_pin')
            evidence = root / 'artifacts/scan-owner/simulator-cases/fe36-cid-wrong_pin'
            self.assertIn('AuthFixture', (evidence / 'scan-events').read_text())
            # The injected Thread never runs the peer. Only the actual launch
            # call is observed; a raised launch cannot have a returned marker.
            expected = ['native-launch-before']
            if not exception:
                expected.append('native-launch-returned')
            self.assertEqual((evidence / 'proxy-phases.log').read_text().splitlines(), expected)
            timing = (evidence / 'proxy-timing.log').read_text().splitlines()
            self.assertEqual(len(timing), len(expected))
            parsed = [line.split(' ', 1) for line in timing]
            self.assertEqual([label for _, label in parsed], expected)
            self.assertTrue(all(stamp.isascii() and stamp.isdecimal() for stamp, _ in parsed))
            stamps = [int(stamp) for stamp, _ in parsed]
            self.assertTrue(all(stamp > 0 for stamp in stamps))
            self.assertEqual(stamps, sorted(stamps))
            # Exact lists prohibit peer/readiness/input/target-case/false-success
            # progress. No PID/result is invented for either failed launch.
            outcome = json.loads((evidence / 'case-outcome.json').read_text())
            self.assertEqual(outcome['outcome'], 'unsafe')
            self.assertEqual(outcome['isolation'],
                             {'safe': False, 'process_exited': False, 'thread_stopped': True})
            self.assertFalse((evidence / 'fe35-cli-result').exists())
            self.assertNotIn('synthetic', '\n'.join(timing))

    def test_cid_launch_failure(self): self.cid_failure(False)
    def test_cid_launch_exception(self): self.cid_failure(True)

    def test_cid_timeout_preserves_original_error_when_diagnostic_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            args = SimpleNamespace(data_dir=str(root), udid='synthetic', bundle_id=sim.FE35_TEST_BUNDLE)
            destination = root / 'artifacts/scan-owner/simulator-cases/fe36-cid-wrong_pin'
            destination.mkdir(parents=True)
            for name in (*sim.CASE_NATIVE_FILES, 'host-launch-diagnostic.json'):
                (destination / name).write_text('previous-attempt')
            start = datetime(2026, 1, 1, tzinfo=timezone.utc)
            end = start + timedelta(seconds=30)
            timeout = subprocess.TimeoutExpired('synthetic', 30, output=f'{args.bundle_id}: 12345'.encode())
            sockets = []
            class TrackedSocket(Socket):
                closed = False
                def __init__(self, *_): sockets.append(self)
                def close(self): self.closed = True
            cleanup_at_diagnosis = []
            def diagnose(*window):
                cleanup_at_diagnosis.append(bool(sockets) and all(sock.closed for sock in sockets))
                raise RuntimeError('diagnostic failure')
            with patch.object(sim, 'ROOT', root), patch.object(sim, 'datetime') as clock, \
                 patch.object(cid.socket, 'socket', TrackedSocket), patch.object(cid.threading, 'Thread', Thread), \
                 patch.object(sim, 'host_launch_diagnostic', side_effect=diagnose) as diagnostic, \
                 patch.object(cid, 'simulator_process_exited') as observe, \
                 patch.object(cid.subprocess, 'run', side_effect=timeout) as launch:
                clock.now.side_effect = (start, end)
                with self.assertRaises(cid.UnsafeCaseFailure) as raised:
                    cid.run_case(args, sim, 'wrong_pin')
                observe.assert_not_called()
                launch.assert_called_once()
                diagnostic.assert_called_once_with(start, end)
            self.assertEqual(cleanup_at_diagnosis, [True])
            self.assertEqual(raised.exception.label, 'simulator-launch-timeout')
            self.assertIs(raised.exception.__cause__.__cause__, timeout)
            report = json.loads((destination / 'launch-result.json').read_text())
            self.assertTrue(report['timedOut'])
            self.assertEqual(report['stdoutShape'], 'exact-bundle-pid')
            self.assertFalse(report['pidCertified'])
            self.assertFalse(any((destination / name).exists() for name in
                                 (*sim.CASE_NATIVE_FILES, 'host-launch-diagnostic.json')))

    def scan_launch_timeout(self, owner=False, connected=False, write_failure=False, progress=None,
                            partial=True, process=False, diagnostic_error=False, current_result=False,
                            exchange_state=False):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            documents = root / 'Documents'
            documents.mkdir()
            (documents / 'fe35-cli-status.log').write_text('stale-previous-case')
            (documents / 'fe35-cli-result').write_text('0')
            label = 'owner-process-disconnect' if process else ('owner-' if owner else 'scan-') + 'rfcomm_failure'
            destination = root / 'artifacts/scan-owner/simulator-cases' / label
            destination.mkdir(parents=True)
            for name in (*sim.CASE_NATIVE_FILES, 'host-launch-diagnostic.json', 'launch-status.txt'):
                (destination / name).write_text('stale-artifact')
            args = SimpleNamespace(data_dir=str(root), udid='synthetic', bundle_id=sim.FE35_TEST_BUNDLE)
            launch_error = subprocess.TimeoutExpired('secret-command', 30,
                output=f'{args.bundle_id}: 12345'.encode() if partial else None,
                stderr=b'Request denied secret\xff' if partial else None)
            peers, calls = [], []
            peer_connected = threading.Event()
            actual_peer = sim.OriginalCasePeer
            def make_peer(*args):
                driver, phase = args
                def observe(label):
                    if label == 'peer-connected':
                        peer_connected.set()
                    phase(label)
                peer = actual_peer(driver, observe)
                peers.append(peer)
                return peer
            def launch(command, **kwargs):
                calls.append(command)
                self.assertEqual(kwargs['timeout'], 30)
                marker = root / command[6] / 'fixture-launch-progress'
                self.assertFalse(marker.exists())
                if progress is not None:
                    marker.write_bytes(progress)
                if current_result:
                    (marker.parent / 'fe35-cli-result').write_text('93\n')
                if connected:
                    port = int(command[5].split(':')[1])
                    conn = socket.create_connection(('127.0.0.1', port), timeout=2)
                    self.addCleanup(conn.close)
                    self.assertTrue(peer_connected.wait(2))
                    if exchange_state:
                        sim.send_packet(conn, 1, 0, b'\x01\xf4\x00')
                        self.assertEqual(sim.read_packet(conn), (4, 0, b'\x60\x01\x02'))
                        sim.send_packet(conn, 1, 0, b'\x42\xf4\x03\x10\x00\x02')
                        self.assertEqual(sim.read_packet(conn), (4, 0, b'\x85\x02\x04\x10'))
                raise launch_error
            class Broker:
                def __init__(self, _, path, listener):
                    self.directory = path
                    path.mkdir(parents=True)
                    self.log = open(path / 'broker.log', 'w')
                    self.process = SimpleNamespace(poll=lambda: 0)
                def close(self): self.log.close()
            actual_scan = sim.run_scan_case
            def scan(args, case, owner=False, process=False):
                if process and case == 'disconnect':
                    actual_scan(args, case, owner=owner, process=process)
                elif process and case == 'cleanup_failure':
                    self.fail('matrix continued after unsafe process launch')
            actual_preserve = sim.preserve_case_evidence
            def preserve(*args):
                if write_failure:
                    raise OSError('injected evidence failure')
                return actual_preserve(*args)
            start = datetime(2026, 1, 1, tzinfo=timezone.utc)
            end = start + timedelta(seconds=30)
            fixed_diagnostic = dict(status='observed', events=['runningboard-launch-request-record'], attempt='unknown')
            cleanup_at_diagnosis = []
            def diagnose(*window):
                cleanup_at_diagnosis.append((peers[0].worker.is_alive(),
                    (destination / 'launch-evidence.json').is_file()))
                if diagnostic_error:
                    raise RuntimeError('diagnostic failure')
                return fixed_diagnostic
            with patch.object(sim, 'ROOT', root), \
                 patch.object(sim, 'datetime') as clock, \
                 patch.object(sim, 'host_launch_diagnostic', side_effect=diagnose) as diagnostic, \
                 patch.object(sim, 'OriginalCasePeer', side_effect=make_peer), \
                 patch.object(sim.subprocess, 'run', side_effect=launch), \
                 patch.object(sim, 'preserve_case_evidence', side_effect=preserve), \
                 patch.object(sim, 'fixture_process_state', return_value='exited') as observe, \
                 patch.object(sim._process, 'Broker', Broker):
                clock.now.side_effect = (start, end)
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    with self.assertRaises(subprocess.TimeoutExpired) as raised:
                        if process:
                            with patch.object(sim, 'run_case'), patch.object(sim, 'run_scan_case', side_effect=scan), \
                                 patch.object(sim.argparse.ArgumentParser, 'parse_args', return_value=args):
                                sim.main()
                        else:
                            sim.run_scan_case(args, 'rfcomm_failure', owner=owner)
                observe.assert_not_called()
                diagnostic.assert_called_once_with(start, end)
                self.assertIs(raised.exception, launch_error)
            self.assertEqual(cleanup_at_diagnosis, [(False, True)])
            self.assertNotIn('CASE_OK', output.getvalue())
            self.assertEqual(len(calls), 1)  # no control/retry after ambiguous launch
            self.assertEqual(len(peers), 1)
            self.assertFalse(peers[0].worker.is_alive())
            self.assertTrue(all(s.fileno() == -1 for s in peers[0].resources.values()))
            destination = root / 'artifacts/scan-owner/simulator-cases' / label
            raw = (destination / 'launch-evidence.json').read_text()
            evidence = json.loads(raw)
            self.assertEqual(evidence['outcome'], 'timeout')
            self.assertEqual(evidence['fixture_progress'], {
                None: 'not-observed', b'E': 'entered', b'ED': 'dispatch-ready',
            }.get(progress, 'invalid'))
            if write_failure:
                self.assertEqual(evidence['secondary_errors'], ['case-evidence-copy'])
            self.assertEqual(evidence['timeout_seconds'], 30)
            self.assertEqual(evidence['launch_output'], 'partial')
            self.assertEqual(evidence['stdout_shape'], 'pid' if partial else 'empty')
            self.assertEqual(evidence['stdout_size'], len(f'{args.bundle_id}: 12345') if partial else 0)
            self.assertEqual(evidence['stderr_size'], len(b'Request denied secret\xff') if partial else 0)
            self.assertEqual(evidence['stderr_label'], 'Request denied' if partial else 'empty')
            self.assertIsNone(evidence['pid'])
            self.assertIsNone(evidence['returncode'])
            self.assertEqual(evidence['process_state'], 'unproven')
            self.assertFalse(evidence['process_exited'] or evidence['safe'])
            self.assertTrue(evidence['thread_stopped'] and evidence['sockets_closed'])
            self.assertEqual(evidence['peer']['connected'], connected)
            self.assertEqual(evidence['before_peer_stop']['fixture_result_observed'], current_result)
            self.assertEqual(evidence['before_peer_stop']['fixture_progress'], evidence['fixture_progress'])
            self.assertEqual(evidence['before_peer_stop']['peer_progress'],
                             'rfcomm-request-read' if exchange_state else 'not-observed')
            self.assertNotIn('secret', raw)
            self.assertFalse((destination / 'fe35-cli-status.log').exists())
            self.assertFalse((destination / 'scan-events').exists())
            if current_result:
                self.assertEqual((destination / 'fe35-cli-result').read_text(), '93\n')
            else:
                self.assertFalse((destination / 'fe35-cli-result').exists())
            self.assertFalse((destination / 'launch-status.txt').exists())
            sidecar = destination / 'host-launch-diagnostic.json'
            if diagnostic_error:
                self.assertFalse(sidecar.exists())
            else:
                self.assertEqual(json.loads(sidecar.read_text()), fixed_diagnostic)

    def test_scan_timeout_cancels_real_idle_peer(self): self.scan_launch_timeout()
    def test_owner_timeout_cancels_real_idle_peer(self): self.scan_launch_timeout(owner=True)
    def test_owner_timeout_closes_real_connected_peer(self): self.scan_launch_timeout(owner=True, connected=True)
    def test_scan_timeout_records_state_and_rfcomm_progress(self):
        self.scan_launch_timeout(connected=True, exchange_state=True)
    def test_owner_timeout_evidence_failure_still_closes_peer(self): self.scan_launch_timeout(owner=True, write_failure=True)

    def test_scan_timeout_diagnostic_failure_keeps_current_result_and_original_exception(self):
        self.scan_launch_timeout(progress=b'ED', diagnostic_error=True, current_result=True)

    def test_guard_conflicts_preserve_previous_attempt_and_stop_before_control(self):
        cases = (
            ('fe35-success', 'fe35-guard-success', lambda args: sim.run_case(args, 'success')),
            ('owner-process-disconnect', 'owner-process-disconnect',
             lambda args: sim.run_scan_case(args, 'disconnect', owner=True, process=True)),
            ('fe36-cid-wrong_pin', 'auth-cid-wrong_pin', lambda args: cid.run_case(args, sim, 'wrong_pin')),
        )
        names = (*sim.CASE_NATIVE_FILES, 'host-launch-diagnostic.json', 'launch-evidence.json',
                 'launch-evidence-before-close.json', 'launch-status.txt', 'launch-result.json',
                 'handshake-timing.json', 'case-outcome.json', 'peer-crypto.json')
        for label, guard_name, run in cases:
            for race in (False, True):
                with self.subTest(label=label, race=race), tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    guard = root / 'Documents' / guard_name
                    destination = root / 'artifacts/scan-owner/simulator-cases' / label
                    destination.mkdir(parents=True)
                    previous = {name: ('previous-' + name).encode('ascii') for name in names}
                    for name, contents in previous.items():
                        (destination / name).write_bytes(contents)
                    mkdir = Path.mkdir

                    def seed_guard():
                        mkdir(guard, parents=True)
                        (guard / 'scan-events').write_bytes(b'previous-guard-trace')

                    def contend(path, *args, **kwargs):
                        if race and path == guard:
                            seed_guard()
                        return mkdir(path, *args, **kwargs)

                    if not race:
                        seed_guard()
                    args = SimpleNamespace(data_dir=str(root), bundle_id=sim.FE35_TEST_BUNDLE)
                    with patch.object(Path, 'mkdir', contend), patch.object(sim, 'ROOT', root), \
                         patch.object(sim, 'OriginalCasePeer') as peer, patch.object(sim.socket, 'socket') as listener, \
                         patch.object(sim.subprocess, 'run') as launch:
                        if label.startswith('fe36'):
                            with self.assertRaisesRegex(cid.UnsafeCaseFailure, 'preexisting-case-directory'):
                                run(args)
                        else:
                            with self.assertRaises(FileExistsError):
                                run(args)
                    peer.assert_not_called()
                    listener.assert_not_called()
                    launch.assert_not_called()
                    self.assertEqual({p.name: p.read_bytes() for p in destination.iterdir()}, previous)
                    self.assertEqual((guard / 'scan-events').read_bytes(), b'previous-guard-trace')

    def test_process_disconnect_timeout_aborts_main_without_pid_or_output(self):
        self.scan_launch_timeout(process=True, partial=False, progress=b'ED')

    def test_process_disconnect_partial_pid_does_not_authorize_observation(self):
        self.scan_launch_timeout(process=True, progress=b'ED')

    def test_scan_timeout_preserves_fixture_progress_without_claiming_exit(self):
        for marker in (b'E', b'ED', b'EDsecret'):
            with self.subTest(marker=marker):
                self.scan_launch_timeout(progress=marker)

    def test_scan_progress_read_error_is_diagnostic_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(sim.fixture_launch_progress(Path(tmp)), 'read-failed')

    def check_failure(self, process, launch_failure):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            documents = root / 'Documents'
            args = SimpleNamespace(data_dir=str(root), udid='synthetic', bundle_id='synthetic')
            label = ('owner-process-' if process else 'scan-') + 'ready_stop'

            class Broker:
                def __init__(self, binaries, path, listener):
                    self.directory = path
                    path.mkdir(parents=True)
                    self.log = open(path / 'broker.log', 'w')
                    self.process = SimpleNamespace(poll=lambda: 0)
                def close(self): self.log.close()

            def launch(*_, **__):
                guard = documents / label.replace('scan-', 'scan-guard-')
                (guard / 'scan-events').write_text('OWNER_ASSERT_FAIL=synthetic-timeout\n')
                (guard / 'fe35-cli-status.log').write_text('synthetic lease phase\n')
                return subprocess.CompletedProcess([], 1 if launch_failure else 0, 'synthetic pid', '')

            class InjectedPeer:
                def __init__(self, *_):
                    self.worker = Thread()
                    self.endpoint = 'tcp:12345'
                    self.failed = False
                def start(self): self.worker.start()
                def stop(self, _): return True
                def facts(self): return dict(injected=True)

            with patch.object(sim, 'ROOT', root), patch.object(sim.socket, 'socket', return_value=Socket()), \
                 patch.object(sim.threading, 'Thread', Thread), patch.object(sim.subprocess, 'run', side_effect=launch), \
                 patch.object(sim.time, 'sleep'), patch.object(sim._process, 'Broker', Broker), \
                 patch.object(sim, 'OriginalCasePeer', InjectedPeer):
                with self.assertRaisesRegex(AssertionError, 'scan fixture launched' if launch_failure else 'bounded completion'):
                    sim.run_scan_case(args, 'ready_stop', owner=process, process=process)
            evidence = root / 'artifacts/scan-owner/simulator-cases' / label
            self.assertEqual((evidence / 'scan-events').read_text(), 'OWNER_ASSERT_FAIL=synthetic-timeout\n')
            self.assertIn('synthetic lease phase', (evidence / 'fe35-cli-status.log').read_text())
            self.assertTrue((evidence / 'launch-status.txt').is_file())
            if process:
                self.assertEqual((evidence / 'broker-exit.txt').read_text(), 'returncode=0')
            self.assertFalse((evidence / 'fe35-cli-result').exists())

    def test_owner_assembly_failure_precedes_missing_trace_and_exit(self):
        for observed_state in ('present', 'exited'):
            with self.subTest(observed_state=observed_state), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                documents = root / 'Documents'
                args = SimpleNamespace(data_dir=str(root), udid='synthetic', bundle_id='synthetic')
                diagnostic = 'OWNER_ASSEMBLY_ASSERT_FAIL line=167 check=14'

                def launch(*_, **__):
                    guard = documents / 'owner-guard-success'
                    (guard / 'fe35-cli-status.log').write_text(diagnostic + '\n')
                    (guard / 'fe35-cli-result').write_text('91\n')
                    return subprocess.CompletedProcess([], 0, 'synthetic: 12345', '')

                with patch.object(sim, 'ROOT', root), \
                     patch.object(sim.subprocess, 'run', side_effect=launch) as simctl, \
                     patch.object(sim, 'fixture_process_state', return_value=observed_state) as observer:
                    with self.assertRaisesRegex(AssertionError, r'(?s)result=91.*' + diagnostic + '.*trace: unavailable'):
                        sim.run_scan_case(args, 'success', owner=True)
                simctl.assert_called_once()  # no retry/terminate
                observer.assert_called_once_with(12345)
                evidence = root / 'artifacts/scan-owner/simulator-cases/owner-success'
                self.assertEqual((evidence / 'fe35-cli-result').read_text(), '91\n')
                self.assertEqual((evidence / 'fe35-cli-status.log').read_text().strip(), diagnostic)
                self.assertFalse((evidence / 'scan-events').exists())
                isolation = json.loads((evidence / 'launch-evidence.json').read_text())
                self.assertEqual(isolation['process_state'], observed_state)
                self.assertTrue(isolation['sockets_closed'] and isolation['thread_stopped'])
                self.assertFalse(isolation['peer']['connected'])
                self.assertEqual(isolation['process_exited'], observed_state == 'exited')
                self.assertEqual(isolation['safe'], observed_state == 'exited')

    def test_owner_assembly_result_survives_status_and_evidence_io_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            documents = root / 'Documents'
            status_file = documents / 'owner-guard-success/fe35-cli-status.log'
            args = SimpleNamespace(data_dir=str(root), udid='synthetic', bundle_id='synthetic')

            def launch(*_, **__):
                status_file.write_text('OWNER_ASSEMBLY_ASSERT_FAIL line=167 check=14\n')
                status_file.with_name('fe35-cli-result').write_text('91\n')
                return subprocess.CompletedProcess([], 0, 'synthetic: 12345', '')

            actual_read = Path.read_text

            def read(path, *args, **kwargs):
                if path == status_file:
                    raise OSError('unpublishable status error')
                return actual_read(path, *args, **kwargs)

            with patch.object(sim, 'ROOT', root), \
                 patch.object(sim.subprocess, 'run', side_effect=launch) as simctl, \
                 patch.object(sim, 'fixture_process_state', return_value='present'), \
                 patch.object(sim, 'preserve_case_evidence', side_effect=OSError('unpublishable copy error')), \
                 patch.object(Path, 'read_text', read):
                with self.assertRaisesRegex(AssertionError, 'result=91; CLI status: unavailable') as raised:
                    sim.run_scan_case(args, 'success', owner=True)
            simctl.assert_called_once()
            self.assertEqual(raised.exception.__notes__, [
                'scan secondary failures: native-status-read, case-evidence-copy, boundary-write'])
            evidence = root / 'artifacts/scan-owner/simulator-cases/owner-success/launch-evidence.json'
            isolation = json.loads(evidence.read_text())
            self.assertEqual(isolation['secondary_errors'], ['native-status-read', 'case-evidence-copy', 'boundary-write'])
            self.assertTrue(isolation['sockets_closed'] and isolation['thread_stopped'])
            self.assertFalse(isolation['process_exited'] or isolation['safe'])
            self.assertNotIn('unpublishable', evidence.read_text())

    def test_scan_success_result_cannot_replace_exact_exit(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            documents = root / 'Documents'
            args = SimpleNamespace(data_dir=str(root), udid='synthetic', bundle_id='synthetic')

            def launch(*_, **__):
                (documents / 'owner-guard-success/fe35-cli-result').write_text('0\n')
                return subprocess.CompletedProcess([], 0, 'synthetic: 12345', '')

            with patch.object(sim, 'ROOT', root), \
                 patch.object(sim.subprocess, 'run', side_effect=launch) as simctl, \
                 patch.object(sim, 'fixture_process_state', return_value='observation-failed') as observe:
                with self.assertRaisesRegex(AssertionError, 'exact scan fixture process exit proven'):
                    sim.run_scan_case(args, 'success', owner=True)
            simctl.assert_called_once()
            self.assertTrue(observe.call_args_list)
            self.assertTrue(all(call.args == (12345,) for call in observe.call_args_list))
            evidence = root / 'artifacts/scan-owner/simulator-cases/owner-success'
            isolation = json.loads((evidence / 'launch-evidence.json').read_text())
            self.assertEqual((isolation['launch_output'], isolation['pid'], isolation['returncode']), ('complete', 12345, 0))
            self.assertEqual(isolation['process_state'], 'observation-failed')
            self.assertFalse(isolation['process_exited'] or isolation['safe'])

    def test_result_missing(self): self.check_failure(False, False)
    def test_process_result_missing(self): self.check_failure(True, False)
    def test_launch_failure(self): self.check_failure(False, True)
    def test_process_launch_failure(self): self.check_failure(True, True)


class CarrierPreflightContractTests(unittest.TestCase):
    """Execute real shell routing with fake compiler commands, NOT Apple proof."""
    def bash(self):
        bash = shutil.which('bash')
        if bash is None and Path('C:/Program Files/Git/bin/bash.exe').is_file():
            bash = 'C:/Program Files/Git/bin/bash.exe'
        if bash is None:
            self.skipTest('shell contract test requires bash; not an Apple compile')
        return bash

    def run_shell(self, sdk=None, fail_link=False):
        bash = self.bash()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'scripts').mkdir()
            shutil.copyfile(Path(__file__).with_name('check-scan-ui.sh'), root / 'scripts/check-scan-ui.sh')
            resources = root / 'theos/scan-ui/Resources'
            resources.mkdir(parents=True)
            (resources / 'Info.plist').write_text('<?xml version="1.0"?><plist version="1.0"><dict/></plist>')
            for target in ('iosArm64', 'iosSimulatorArm64'):
                header = root / ('bridge/build/bin/' + target + '/releaseFramework/OpenHCBridge.framework/Headers/OpenHCBridge.h')
                header.parent.mkdir(parents=True)
                header.write_text('contract fixture, not generated Kotlin declarations')
            bin_dir = root / 'bin'
            bin_dir.mkdir()
            scripts = {
                'xcrun': '#!/bin/bash\nprintf "CALL\\nARG:%s\\n" "$@" >> "$COMMAND_LOG"\n'
                          'if [[ "$FAIL_LINK" == 1 && "$*" == *apple-video-sink-tests.m* ]]; then exit 17; fi\n'
                          'while [[ "$#" -gt 0 ]]; do if [[ "$1" == -o ]]; then shift; touch "$1"; fi; shift; done\n',
                'shasum': '#!/bin/bash\nprintf "HEADER_HASH_ARG:%s\\n" "$*" >> "$COMMAND_LOG"\n',
                'python3': '#!/bin/bash\ncase "$1" in -) cat >/dev/null;; *test-scan-qr-cpu.py) echo CPU_CHECK >> "$COMMAND_LOG";; esac\n',
                'codesign': '#!/bin/bash\necho SIGN_BOUNDARY >> "$COMMAND_LOG"\nexit 19\n',
            }
            for name, script in scripts.items():
                path = bin_dir / name
                path.write_text(script, encoding='ascii', newline='\n')
                path.chmod(0o755)
            log = root / 'commands.log'
            env = dict(os.environ, RUNNER_TEMP=(root / 'out').as_posix(),
                       COMMAND_LOG=log.as_posix(), FAIL_LINK=str(int(fail_link)))
            env['PATH'] = str(bin_dir) + os.pathsep + env['PATH']
            argv = [bash, (root / 'scripts/check-scan-ui.sh').as_posix()]
            if sdk == 'local-session':
                argv += ['--local-session-app']
            elif sdk is not None:
                argv += ['--compile-only', sdk]
            proc = subprocess.run(argv, capture_output=True, text=True, env=env, timeout=15)
            return proc, log.read_text() if log.exists() else ''

    def test_both_sdk_routes_use_actual_carrier_and_current_framework_path(self):
        for sdk, target, minimum in (('iphoneos', 'iosArm64', '-miphoneos-version-min=15.0'),
                                     ('iphonesimulator', 'iosSimulatorArm64', '-mios-simulator-version-min=15.0')):
            with self.subTest(sdk=sdk):
                proc, log = self.run_shell(sdk)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIn('APPLE_VIDEO_CARRIER_COMPILE_LINK_OK=' + sdk + ';RUNTIME_NOT_RUN=1', proc.stdout)
                self.assertIn('ARG:' + sdk, log)
                self.assertIn('ARG:' + minimum, log)
                self.assertIn('/' + target + '/releaseFramework', log)
                self.assertIn('apple-video-sink-tests.m', log)
                self.assertIn('OHCAppleVideoSink.m', log)
                self.assertIn('Headers/OpenHCBridge.h', log)
                for forbidden in ('simctl', 'SIGN_BOUNDARY', 'CPU_CHECK', 'make', 'LocalSessionService.m',
                                  '-DOPENHC_LOCAL_SESSION_CANDIDATE'):
                    self.assertNotIn(forbidden, log)

    def test_carrier_link_failure_propagates_and_has_no_pass_marker(self):
        proc, log = self.run_shell('iphonesimulator', fail_link=True)
        self.assertEqual(proc.returncode, 17)
        self.assertNotIn('COMPILE_LINK_OK', proc.stdout)
        self.assertNotIn('HEADER_HASH_ARG', log)
        self.assertNotIn('SIGN_BOUNDARY', log)

    def test_default_runtime_route_still_reaches_original_signing_boundary(self):
        proc, log = self.run_shell()
        self.assertEqual(proc.returncode, 19)
        self.assertIn('CPU_CHECK', log)
        self.assertIn('SIGN_BOUNDARY', log)
        self.assertNotIn('RUNTIME_NOT_RUN', proc.stdout)
        self.assertIn('LocalSessionService.m', log)
        self.assertIn('-DOPENHC_LOCAL_SESSION_CANDIDATE', log)
        self.assertNotIn('-DOPENHC_LOCAL_SESSION_APP', log)

    def test_local_session_app_builds_with_receiver_delegate_flag(self):
        proc, log = self.run_shell('local-session')
        self.assertEqual(proc.returncode, 19, proc.stderr)
        self.assertIn('ARG:iphonesimulator', log)
        self.assertIn('LocalSessionService.m', log)
        self.assertIn('-DOPENHC_LOCAL_SESSION_APP', log)
        self.assertIn('SIGN_BOUNDARY', log)
        self.assertNotIn('simctl', log)
        self.assertNotIn('CPU_CHECK', log)

    def test_invalid_sdk_fails_before_commands(self):
        proc, log = self.run_shell('invalid')
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(log, '')

    def run_smoke_cleanup(self, status, booted):
        # Execute the actual EXIT function with a logged xcrun shell function.
        # No Simulator exists here; this proves the post-failure control gate.
        source = Path(__file__).with_name('test-fe35-cli-smoke-simulator.sh').read_text()
        cleanup = source[source.index('cleanup() {'):source.index('\ntrap cleanup EXIT')]
        program = ('booted_by_test=' + str(booted) + '\ndata_dir=""\nudid=synthetic\n'
                   'xcrun() { printf "SIMULATOR_CONTROL:%s\\n" "$*"; }\n' + cleanup +
                   '\n(exit ' + str(status) + ')\ncleanup\n')
        return subprocess.run([self.bash(), '-c', program], capture_output=True, text=True, timeout=5)

    def test_failed_smoke_cleanup_never_controls_simulator(self):
        for status in (1, 17, 124):
            with self.subTest(status=status):
                proc = self.run_smoke_cleanup(status, 1)
                self.assertEqual(proc.returncode, status)
                self.assertNotIn('SIMULATOR_CONTROL:', proc.stdout)
                self.assertIn('FE35_FAILED_RUN_NO_FURTHER_SIMULATOR_CONTROL=1', proc.stderr)

    def test_successful_smoke_cleanup_retains_owned_shutdown(self):
        proc = self.run_smoke_cleanup(0, 1)
        self.assertEqual(proc.returncode, 0)
        self.assertIn('SIMULATOR_CONTROL:simctl shutdown synthetic', proc.stdout)

    def test_smoke_cleanup_never_shuts_down_unowned_simulator(self):
        proc = self.run_smoke_cleanup(0, 0)
        self.assertEqual(proc.returncode, 0)
        self.assertNotIn('SIMULATOR_CONTROL:', proc.stdout)


if __name__ == '__main__': unittest.main()

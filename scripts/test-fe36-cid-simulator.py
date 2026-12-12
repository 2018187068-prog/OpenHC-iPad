"""Actual production transport/owner/ObjC/Native auth; synthetic BTstack/phone.
Phone crypto is separately coded ObjC from upstream TestPhone, NOT a vendor peer.
Length-prefix proxy is only a fixture control channel; FE36 sees raw JSON bytes.
No frames, PIN, keys or identity values are included in assertion diagnostics.
"""
import json
import errno
import hashlib
import os
from pathlib import Path
import shutil
import socket
import stat
import struct
import subprocess
import threading
import time
import re
import sys
from contextlib import ExitStack
from types import SimpleNamespace
from peer_crypto import PeerCrypto, PeerCryptoError, ResidentWire

CASES = ('success', 'wrong_pin', 'forged_signature', 'wrong_peer', 'wrong_open_peer',
         'wrong_cid', 'control_cid_reuse', 'extra_connection', 'malformed_open',
         'wrong_data_cid', 'reopened_cid', 'wrong_listener',
         'control_close', 'auth_disconnect', 'auth_cid_close_failure',
         'auth_listener_barrier_failure', 'control_cid_close_failure',
         'final_cleanup_barrier_failure', 'stop', 'background', 'deadline', 'send_failure', 'cleanup_failure', 'pending_stop',
         'late_cleanup_data')
WIFI_CASES = ('wifi_success', 'wifi_pending', 'wifi_duplicate', 'wifi_stop', 'wifi_expiry',
              'wifi_malformed', 'wifi_unsupported', 'wifi_tcp_failure', 'wifi_disconnect',
              'wifi_cleanup_failure')
LIVE_CASES = ('wifi_live_disconnect', 'wifi_live_remote_close', 'wifi_live_peer_eof',
              'wifi_live_stop', 'wifi_live_background', 'wifi_live_owner_eof',
              'wifi_live_expiry', 'wifi_live_malformed', 'wifi_live_dmsdp_setup',
              'wifi_live_dmsdp_stop', 'wifi_live_dmsdp_malformed', 'wifi_live_dmsdp_duplicate',
              'wifi_live_dmsdp_video_stop', 'wifi_live_dmsdp_pcm_stop', 'wifi_live_dmsdp_touch_stop', 'wifi_live_dmsdp_touch_eof')
# Hosted Simulator launch has been observed to start the fixture after 30 s.
# Retain the independent PID certification and application/protocol deadlines.
SIMCTL_LAUNCH_TIMEOUT_SECONDS = 60
DAEMON_ACCEPT_TIMEOUT_SECONDS = SIMCTL_LAUNCH_TIMEOUT_SECONDS + 5
PROCESS_EXIT_WAIT_ATTEMPTS = 80
PROCESS_EXIT_WAIT_INTERVAL_SECONDS = 0.25
DAEMON_SOCKET_TIMEOUT_SECONDS = 6
DAEMON_JOIN_GRACE_SECONDS = 8


def safe_label(value):
    labels = {
        'FE35 retained for authenticated WiFi negotiation': 'transport-shape',
        'actual encrypted Nearby WiFi frame': 'nearby-envelope',
        'Nearby frame header': 'nearby-header',
        'Nearby frame CRC': 'nearby-crc',
        'EA unterminated': 'nearby-ea',
        'Nearby seed TLV': 'nearby-seed-tlv',
        'Nearby frame exact length': 'nearby-exact-length',
        'pinned WiFi data-channel acceptance role and frequency': 'wifi-accept-payload',
        'unsupported channel NO_CHANNEL': 'wifi-unsupported-payload',
        'duplicate request repeats original frequency': 'wifi-duplicate-accept',
        'duplicate MAC produces no second connection-info response': 'wifi-duplicate-mac-drained',
        'network and listener ready before peer MAC request': 'wifi-listener-request',
        'reference connection info uses actual listening TCP port': 'wifi-connection-info',
        'all auth SEND bytes use owned CID and negotiated MTU': 'auth-send-shape',
        'bounded auth JSON reply': 'auth-reply-bound',
        'handshake reply transport header': 'handshake-transport-shape',
        'handshake reply frame bytes': 'handshake-payload',
        'unterminated EA': 'nearby-ea',
        'command opcode': 'command-opcode',
        'command parameter length': 'command-parameter-length',
        'command parameters': 'command-parameters',
        'SDP UUID bytes': 'sdp-uuid',
        'SDP RFCOMM channel bytes': 'sdp-channel',
        'SDP protocol descriptor': 'sdp-protocol',
        'control SDP command': 'control-sdp-command',
        'FE35 service registration': 'control-service-registration',
        'bridge start transport header': 'bridge-start-transport',
        'bridge start frame bytes': 'bridge-start-frame',
        'auth SDP command': 'auth-sdp-command',
        'auth SDP UUID128 callback': 'auth-sdp-uuid',
        'listener response transport header': 'listener-response-transport',
        'encrypted command4 frame marker': 'command4-frame',
        'encrypted command4 plaintext bytes': 'command4-payload',
        'command4 TLV tag': 'command4-tlv',
        'command4 channel and business id': 'command4-channel-business',
        'command4 UUID bytes': 'command4-uuid',
        'actual common request is pending before network readiness': 'wifi-request-pending',
        'listener cannot start before confirmed negotiation': 'wifi-listener-premature',
        'owned TCP boundary is closed at bounded slice completion': 'wifi-tcp-close',
        'CID fixture launch': 'fixture-launch',
        'diagnostic capacity retained': 'diagnostic-capacity',
        'CID transport socket released': 'transport-socket-release',
        'complete handshake PAKE1 PAKE2 signed exchange': 'auth-exchange-complete',
        'negative auth terminal close acknowledged': 'auth-negative-close-ack',
        'pending verified candidate revoked before unacknowledged close': 'auth-pending-revoked',
        'bounded synthetic phone request': 'phone-request-bound',
        'positive pairing cannot terminate before reply': 'auth-positive-premature-terminal',
        'all named CID assertions passed': 'fixture-named-assertions',
        'auth disconnect native status retained': 'auth-cleanup-status',
        'one final native cleanup predicate': 'auth-cleanup-predicate-count',
        'native cleanup evidence matches injected case': 'auth-cleanup-evidence-match',
        'one typed auth disconnect completion': 'auth-completion-count',
        'auth disconnect remains a protocol failure': 'auth-protocol-failure',
        'typed cleanup matches independent native predicate': 'auth-cleanup-predicate-match',
        'guard delegation follows native cleanup certainty': 'auth-cleanup-delegation',
        'only bounded-auth or owned TCP boundary consumes key': 'key-delivery-count',
        'lease remains sole heartbeat owner': 'lease-heartbeat-owner',
        'auth envelope object required': 'auth-envelope-object',
        'auth message object required': 'auth-message-object',
        'unexpected auth INFORM terminal': 'auth-unexpected-inform',
        'exact one-shot auth close required': 'auth-close-one-shot',
        'live TCP frame header': 'tcp-header',
        'live TCP EA bound': 'tcp-ea-bound',
        'live TCP frame bound': 'tcp-frame-bound',
        'live TCP pinned connectId': 'tcp-connect-id',
        'live TCP pinned initiator': 'tcp-initiator',
        'live TCP encrypted business rejection': 'tcp-business-rejection',
        'live TCP encrypted disconnect ACK': 'tcp-disconnect-ack',
        'live TCP owned socket closed after terminal': 'tcp-terminal-close',
        'DMSDP resource response': 'dmsdp-resource-response',
        'DMSDP session negotiation response': 'dmsdp-session-response',
        'DMSDP plaintext OPTIONS': 'dmsdp-options',
        'DMSDP plaintext crypto ACK': 'dmsdp-crypto-ack',
        'DMSDP encrypted TCP keepalive': 'dmsdp-tcp-keepalive',
        'DMSDP owned endpoints close': 'dmsdp-endpoints-close',
        'DMSDP frame bound': 'dmsdp-frame-bound',
        'DMSDP device info response': 'dmsdp-device-info',
        'DMSDP encrypted time sync ACK': 'dmsdp-time-sync',
        'same FE36 full media peer EOF cleanup': 'same-session-media-eof-cleanup',
        'same FE36 held synthetic recovery fence': 'same-session-synthetic-recovery',
        'same FE36 DMSDP session detach settled': 'same-session-dmsdp-detach',
        'same FE36 native touch wire Stop marker': 'same-session-touch-stop',
        'same FE36 native PCM render and Stop evidence': 'same-session-pcm-stop',
        'same FE36 native decode enqueue and Stop evidence': 'same-session-video-stop',
    }
    # Dynamic assertion families emit only fixed tokens, never their suffix.
    if value.startswith('CID daemon completed: '):
        return 'daemon-failure'
    if value.startswith('command header expected_ocf='):
        return 'command-header'
    if value in {'CID production-code assertions ' + c for c in CASES + WIFI_CASES + LIVE_CASES}:
        return 'fixture-result'
    if value in {'CID cleanup command component=' + hex(c) for c in (1, 0x31, 0x41, 0x43)}:
        return 'cleanup-command'
    return labels.get(value, 'unclassified')


class IsolatedCaseFailure(AssertionError):
    def __init__(self, label, exception='AssertionError'):
        self.label, self.exception = label, exception
        super().__init__('isolated case failed: ' + label)


class UnsafeCaseFailure(AssertionError):
    def __init__(self, label):
        self.label = label
        super().__init__('case isolation unproven: ' + label)


def simulator_pid(launch, bundle_id):
    # simctl reports its launched host process PID. Never parse arbitrary text
    # as a PID and never signal a process to obtain isolation.
    match = re.fullmatch(re.escape(bundle_id) + r': ([1-9][0-9]*)\s*', launch.stdout or '')
    if not match or int(match[1]) <= 1:
        raise UnsafeCaseFailure('launch-pid-unproven')
    return int(match[1])

def _safe_bytes(value):
    if value is None:return b''
    return value if isinstance(value,bytes) else str(value).encode('utf-8','replace')

def _record_launch_result(returncode,stdout,stderr,bundle_id,destination,timed_out=False):
    out,err=_safe_bytes(stdout),_safe_bytes(stderr)
    try:out_text=out.decode('utf-8','replace')
    except Exception:out_text=''
    shape='empty' if not out else ('exact-bundle-pid' if re.fullmatch(
        re.escape(bundle_id)+r': ([1-9][0-9]*)\s*',out_text) else 'other')
    record={'returncode':returncode,'timedOut':bool(timed_out),'stdoutShape':shape,
            'stdoutBytes':len(out),'stdoutSha256':hashlib.sha256(out).hexdigest(),
            'stderrCategory':'empty' if not err else 'nonempty',
            'stderrBytes':len(err),'stderrSha256':hashlib.sha256(err).hexdigest(),
            'pidCertified':False,'pidCertification':'not-attempted'}
    destination.mkdir(parents=True,exist_ok=True)
    (destination/'launch-result.json').write_text(json.dumps(record,sort_keys=True)+'\n',encoding='ascii')
    if timed_out:return None
    if returncode!=0:raise UnsafeCaseFailure('simulator-launch-nonzero')
    try:pid=simulator_pid(SimpleNamespace(stdout=out_text),bundle_id)
    except UnsafeCaseFailure:
        record['pidCertification']='unproven'
        (destination/'launch-result.json').write_text(json.dumps(record,sort_keys=True)+'\n',encoding='ascii')
        raise
    record['pidCertified']=True;record['pidCertification']='exact-bundle-pid'
    (destination/'launch-result.json').write_text(json.dumps(record,sort_keys=True)+'\n',encoding='ascii')
    return pid

def test_nonzero_launch_with_fixture_files_remains_unsafe():
    import tempfile
    with tempfile.TemporaryDirectory(prefix='cid-launch-result-') as root:
        destination=Path(root)/'fe36-cid-send_failure';destination.mkdir()
        (destination/'fe35-cli-result').write_text('0\n',encoding='ascii')
        (destination/'scan-events').write_text('CID_COMPLETION=1,1,0,0\n',encoding='ascii')
        try:_record_launch_result(1,'com.example.app: 1234\n','simctl failed',
                                  'com.example.app',destination)
        except UnsafeCaseFailure as error:assert error.label=='simulator-launch-nonzero'
        else:raise AssertionError('nonzero simctl launch was accepted')
        result=json.loads((destination/'launch-result.json').read_text(encoding='ascii'))
        assert result['returncode']==1 and result['stdoutShape']=='exact-bundle-pid'
        assert not result['pidCertified'] and result['pidCertification']=='not-attempted'
        assert result['stderrCategory']=='nonempty' and result['stderrSha256']==hashlib.sha256(b'simctl failed').hexdigest()
        assert 'simctl failed' not in (destination/'launch-result.json').read_text(encoding='ascii')
    try:_record_launch_result(0,'unrelated output\n','','com.example.app',Path(tempfile.mkdtemp()))
    except UnsafeCaseFailure as error:assert error.label=='launch-pid-unproven'
    else:raise AssertionError('uncertified launch output was accepted')


def simulator_process_exited(pid):
    if sys.platform != 'darwin':
        raise UnsafeCaseFailure('host-process-observation-unavailable')
    try:
        os.kill(pid, 0)  # existence check only; Simulator processes run on host
    except OSError as error:
        if error.errno == errno.ESRCH:
            return True
        raise UnsafeCaseFailure('host-process-observation-failed') from error
    return False  # includes PID reuse: fail closed rather than assume exit


def safe_exception_name(error):
    if isinstance(error, PeerCryptoError):
        return 'peer-crypto'
    if isinstance(error, OSError):
        for cls, label in ((TimeoutError, 'socket-timeout'),
                           (ConnectionResetError, 'socket-reset'),
                           (ConnectionAbortedError, 'socket-aborted'),
                           (BrokenPipeError, 'socket-broken-pipe'),
                           (ConnectionRefusedError, 'socket-refused')):
            if isinstance(error, cls):
                return label
        return 'os-error'
    known = {'AssertionError', 'EOFError', 'TimeoutError', 'error', 'IndexError',
             'ValueError', 'UnicodeError', 'struct.error'}
    name = type(error).__name__
    return name if name in known else 'other'


def observe_early_packet(branch, kind, channel, size, opcode, length, phase):
    # Fixed branch names and numeric fields only: no payload or exception text.
    if branch not in ('initial-state', 'control-listener', 'control-sdp',
                      'incoming-accept', 'bridge-start', 'auth-listener-conflict',
                      'auth-listener', 'auth-sdp'):
        raise ValueError('unknown early packet branch')
    fields = (kind, channel, size, opcode, length)
    if any(value is not None and (type(value) is not int or not 0 <= value <= 65535)
           for value in fields):
        raise ValueError('invalid early packet metadata')
    phase('early-' + branch + '-kind-' + str(kind) + '-channel-' + str(channel) +
          '-size-' + str(size) + '-opcode-' + ('unavailable' if opcode is None else str(opcode)) +
          '-declared-length-' + ('unavailable' if length is None else str(length)))


def flush_proxy_evidence(guard, diagnostics, timings):
    # Called only after socket/thread teardown; no diagnostic disk IO in the
    # incoming/open critical path. Even early launch/protocol errors get a flush.
    failed = False
    for name, lines in (('proxy-phases.log', diagnostics), ('proxy-timing.log', timings)):
        try:
            (guard / name).write_text('\n'.join(lines) + '\n', encoding='ascii')
        except OSError:
            failed = True
    if failed:
        raise OSError('proxy-evidence-write-failed')


def observe_handshake_packet(kind, channel, body, crc16, phase):
    # Only fixed field names, numeric transport metadata and validation states.
    phase('handshake-packet-kind-' + str(kind) + '-channel-' + str(channel) +
          '-size-' + str(len(body)))
    if kind == 1 and len(body) >= 3:
        opcode, length = struct.unpack('<HB', body[:3])
        phase('handshake-command-opcode-' + str(opcode) + '-length-' + str(length) +
              '-exact-length-' + str(len(body) == length + 3).lower())
    if kind == 7:
        metadata = inspect_nearby_frame(body, crc16)
        phase('handshake-frame-' + '-'.join(str(k) + '-' + str(v).lower()
                                             for k, v in metadata.items()))


def inspect_nearby_frame(frame, crc16):
    """Return framing metadata only; never retain or render frame contents."""
    result = {'frame_bytes': len(frame), 'header': False, 'crc': 'unavailable',
              'outer': 'unavailable', 'encrypted': 'unavailable', 'length': 'unavailable'}
    if not frame or frame[0] != 0x7f:
        result['header'] = 'not-nearby'
        return result
    result['header'] = True
    if len(frame) >= 3:
        expected_crc = struct.unpack('<H', frame[-2:])[0]
        result['crc'] = expected_crc == crc16(frame[:-2])
    def ea(at):
        value = 0
        for i in range(4):
            pos = at + i
            if pos >= len(frame):
                return None
            byte = frame[pos]
            value |= (byte & 0x7f) << (7 * i)
            if byte & 0x80:
                return value, pos + 1
        return None
    outer = ea(1)
    if outer is None:
        return result
    result['outer'] = outer[0]
    flag = ea(outer[1])
    if flag is None:
        return result
    result['encrypted'] = bool(flag[0] & 1)
    flag_length = ea(flag[1])
    if flag_length is None:
        return result
    payload_length_at = flag_length[1] + flag_length[0]
    payload_length = ea(payload_length_at)
    if payload_length is None:
        return result
    payload_start = payload_length[1]
    result['payload_bytes'] = max(0, len(frame) - payload_start - 2)
    result['length'] = payload_start + payload_length[0] + 2 == len(frame)
    return result


class RemoteCloseEvidence:
    def __init__(self):
        self.state = 'not-sent'
        self.cleanup_deadline = None

    def send(self, daemon, h, cid, phase):
        phase('live-tcp-remote-close-send-before')
        self.state = 'write-uncertain'
        h.send_event(daemon, 0x81, struct.pack('<H', cid))
        self.state = 'write-complete'
        phase('live-tcp-remote-close-send-after')


class CleanupSocket:
    """Keep partial I/O inside the already-running host observation window."""
    def __init__(self, sock, deadline):
        self.sock, self.deadline = sock, deadline

    def bound(self):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('cleanup observation window elapsed')
        self.sock.settimeout(remaining)

    def recv(self, size):
        self.bound()
        return self.sock.recv(size)

    def sendall(self, data):
        self.bound()
        return self.sock.sendall(data)


def with_remote_close_cleanup(drive, daemon, evidence, cleanup, observe):
    try:
        drive()
    except Exception:
        if evidence.cleanup_deadline is not None:
            observe('live-tcp-remote-close-' + evidence.state)
            if evidence.state == 'not-sent':
                try:
                    cleanup(CleanupSocket(daemon, evidence.cleanup_deadline))
                except Exception as secondary:
                    observe('live-tcp-failure-cleanup-unknown-' + safe_exception_name(secondary))
                else:
                    observe('live-tcp-failure-cleanup-exchange-observed')
            else:
                # Neither a complete nor a partial local write proves receipt.
                observe('live-tcp-failure-cleanup-unknown')
        raise


def wifi_resource_request(h, channel):
    value = h.ea(channel) + h.ea(3) + h.ea(0)
    return h.ea(1) + h.ea(len(value)) + value


def wifi_negotiate(conn, h, guard, case, phase, remote_close=None, key_receipt=None):
    """Actual Nearby wire packets; injected loopback network, no WiFi hardware effects."""
    cid = 0x2345

    def tlv(tag, value=b''):
        return h.ea(tag) + h.ea(len(value)) + value

    def send(outer, payload):
        frame = h.encrypted_frame(outer, payload, bytes(range(0xe1, 0xe9)))
        for at in range(0, len(frame), 17):
            h.send_packet(conn, 7, cid, frame[at:at + 17])

    def check(condition, label):
        try:
            h.check(condition, label)
        except AssertionError:
            phase('wifi-assertion-' + safe_label(label))
            raise

    def receive(outer):
        phase('wifi-response-read-start')
        try:
            kind, channel, body = h.read_packet(conn)
        except Exception as error:
            phase('wifi-response-read-error-' + safe_exception_name(error))
            raise
        shape = ('kind-actual-' + str(kind) + '-expected-7-channel-actual-' + str(channel) +
                 '-expected-' + str(cid) + '-size-' + str(len(body)))
        if kind == 1 and len(body) >= 3:
            opcode, length = struct.unpack('<HB', body[:3])
            shape += '-opcode-' + hex(opcode) + '-parameters-' + str(length)
        elif kind == 4 and len(body) >= 2:
            shape += '-event-' + hex(body[0]) + '-parameters-' + str(body[1])
        phase('wifi-response-packet-' + shape)
        check((kind, channel) == (7, cid), 'FE35 retained for authenticated WiFi negotiation')
        metadata = inspect_nearby_frame(body, h.crc16_arc)
        metadata['outer_expected'] = outer
        metadata['encrypted_expected'] = True
        phase('wifi-response-frame-' + '-'.join(
            key + '-' + str(value).lower().replace(' ', '_') for key, value in metadata.items()))
        try:
            got, encrypted, payload = h.decode_frame(body)
        except AssertionError as error:
            phase('wifi-response-decoder-assertion-' + safe_label(str(error)))
            raise
        except Exception as error:
            phase('wifi-response-decoder-error-' + safe_exception_name(error))
            raise
        phase('wifi-response-decoded-outer-' + str(got) + '-expected-' + str(outer) +
              '-encrypted-' + str(encrypted) + '-expected-1-payload-bytes-' + str(len(payload)))
        check((got, encrypted) == (outer, 1), 'actual encrypted Nearby WiFi frame')
        return payload

    phase('wifi-resource-request')
    if case == 'wifi_malformed':
        send(4, tlv(1, b'\x83'))  # missing required capability TLV
        return
    channel = 8 if case == 'wifi_unsupported' else 3
    request = wifi_resource_request(h, channel)
    # The live setup case has already sent this request across the two auth release waits.
    if case != 'wifi_live_dmsdp_setup':
        send(4, request)
    if case == 'wifi_pending':
        # Safe typed state marker is flushed by the actual C loop only after the common
        # pending-request event. No arbitrary delay or new protocol/owner deadline.
        status = guard / 'fe35-cli-status.log'
        bound = time.monotonic() + 2
        while time.monotonic() < bound:
            if status.exists() and 'BTSTACK_WIFI_NETWORK_PENDING' in status.read_text():
                break
            time.sleep(.005)
        h.check(status.exists() and 'BTSTACK_WIFI_NETWORK_PENDING' in status.read_text(),
                'actual common request is pending before network readiness')
        h.check(not (guard / 'tcp-port').exists(), 'listener cannot start before confirmed negotiation')
        (guard / 'network-ready').write_text('SYNTHETIC_READY\n', encoding='ascii')
    reply = receive(4)
    if case == 'wifi_unsupported':
        check(reply == tlv(2, h.ea(8) + h.ea(255)), 'unsupported channel NO_CHANNEL')
        (guard / 'stop').write_text('STOP\n', encoding='ascii')
        return
    expected = tlv(2, h.ea(3) + h.ea(1) + tlv(3, b'\x01' + h.ea(2437)))
    check(reply == expected, 'pinned WiFi data-channel acceptance role and frequency')
    if case == 'wifi_duplicate':
        send(4, request)
        check(receive(4) == expected, 'duplicate request repeats original frequency')
    result = tlv(7, h.ea(3) + h.ea(1))
    send(4, result)
    check(receive(33) == tlv(1), 'network and listener ready before peer MAC request')
    if case == 'wifi_duplicate':
        send(4, result)  # must not create another listener/MAC request
    send(33, tlv(2, b'02:12:34:56:78:9a'))
    connection = receive(33)
    port = int((guard / 'tcp-port').read_text())
    expected_info = ('127.0.0.2##SYNTHETIC\n02:11:22:33:44:55\nsynthetic-pass\n2437'
                     '##version:3##' + str(port) + '##hicarApIp:127.0.0.1').encode()
    check(connection == tlv(3, expected_info), 'reference connection info uses actual listening TCP port')
    phase('wifi-info-sent-control-still-owned')
    if case == 'wifi_duplicate':
        # Prove the duplicate MAC was consumed without a reply on RFCOMM before
        # opening TCP, which otherwise races the still-pending Bluetooth data.
        send(33, tlv(2, b'02:12:34:56:78:9a'))
        send(4, request)
        check(receive(4) == expected, 'duplicate MAC produces no second connection-info response')
    if case == 'wifi_stop':
        (guard / 'stop').write_text('STOP\n', encoding='ascii')
        return
    if case == 'wifi_expiry':
        return  # retain original owner deadline; cleanup parser waits for expiry, no new budget
    if case == 'wifi_disconnect':
        h.send_event(conn, 0x81, struct.pack('<H', cid))
        return
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:
        tcp.settimeout(6)
        # This is the injected network proxy's real source, not configured phone WiFi.
        # The negative case supplies a different trusted association to the actual C accept gate.
        tcp.bind(('127.0.0.1', 0))
        tcp.connect(('127.0.0.1', port))
        if remote_close is not None:
            # Spend only the existing host socket allowance, starting at connect.
            remote_close.cleanup_deadline = time.monotonic() + DAEMON_SOCKET_TIMEOUT_SECONDS
        phase('wifi-actual-tcp-connect')
        if case in LIVE_CASES:
            live_control(tcp, conn, h, guard, case, cid, phase, remote_close=remote_close,
                         key_receipt=key_receipt)
            return
        check(tcp.recv(1) == b'', 'owned TCP boundary is closed at bounded slice completion')


def read_tcp_frame(tcp, h):
    """Bounded actual Nearby stream framing; never render received bytes."""
    raw = bytearray(h.exact(tcp, 1))
    h.check(raw == b'\x7f', 'live TCP frame header')
    def ea():
        value = 0
        for i in range(4):
            byte = h.exact(tcp, 1)[0]; raw.append(byte)
            value |= (byte & 0x7f) << (7*i)
            if byte & 0x80:
                return value
        raise AssertionError('live TCP EA bound')
    ea(); ea(); flag_size = ea()
    h.check(flag_size <= 64, 'live TCP frame bound')
    raw.extend(h.exact(tcp, flag_size))
    size = ea(); h.check(size <= 65536, 'live TCP frame bound')
    raw.extend(h.exact(tcp, size+2))
    return h.decode_frame(bytes(raw))


def receive_synthetic_phone_key(listener, h):
    """Receive one bounded test-only key from the in-Simulator synthetic phone."""
    peer, address = listener.accept()
    message = bytearray()
    try:
        peer.settimeout(3)
        h.check(address[0] == '127.0.0.1', 'synthetic phone key peer is loopback')
        message = bytearray(h.exact(peer, 24))
        h.check(message[:8] == b'OHCKEY01', 'synthetic phone key receipt envelope')
        return bytearray(message[8:24])
    finally:
        message[:] = bytes(len(message))
        peer.close()


def live_control(tcp, daemon, h, guard, case, control_cid, phase, receiver_key=None,
                 remote_close=None, key_receipt=None):
    tlv = lambda tag, value=b'': h.ea(tag)+h.ea(len(value))+value
    phase('live-tcp-connect-id-read')
    first = read_tcp_frame(tcp, h)
    h.check(first[:2] == (0, 0) and first[2].startswith(tlv(15)[:1]), 'live TCP pinned connectId')
    device = b'CD1C73F369C5FE0B80808D3D0335EAF7D99B2AB9FE15403DC621C166FBADCB6F'
    phase('live-tcp-initiator-read')
    h.check(read_tcp_frame(tcp, h) == (0, 0, tlv(1,b'\x02')+tlv(3,device)+tlv(5,b'\x01')),
            'live TCP pinned initiator')
    if case == 'wifi_live_dmsdp_setup' and daemon is not None:
        h.send_event(daemon, 0x83, struct.pack('<HB', control_cid, 0))
    # Actual upstream framing/cipher, deliberately fragmented then coalesced.
    def send(outer, payload):
        tcp.sendall(h.encrypted_frame(outer, payload, bytes.fromhex('e1e2e3e4e5e6e7e8')))
    handshake = tlv(2,b'\x02')+tlv(4,b'SYNTHETIC_PHONE')+tlv(6,b'\x01')
    raw = h.encrypted_frame(0, handshake, bytes.fromhex('f1f2f3f4f5f6f7f8'))
    phase('live-tcp-handshake-send')
    tcp.sendall(raw[:3]);tcp.sendall(raw[3:])
    tag = b'SYNTHETIC'
    requests = b''.join(h.encrypted_frame(2, tlv(3,h.ea(3)+h.ea(b)+h.ea(len(tag))+tag+h.ea(1)),
        bytes.fromhex('c1c2c3c4c5c6c7c8')) for b in (19,20))
    phase('live-tcp-business-requests-send')
    tcp.sendall(requests)
    for business in (19,20):
        phase('live-tcp-business-response-read-' + str(business))
        expected=tlv(4,h.ea(1)+h.ea(0)+h.ea(3)+h.ea(business)+h.ea(len(tag))+tag+h.ea(0))
        h.check(read_tcp_frame(tcp,h)==(2,1,expected),'live TCP encrypted business rejection')
    phase('live-tcp-handshake-and-encrypted-rejection-validated')
    if case.startswith('wifi_live_dmsdp_'):
        if case in ('wifi_live_dmsdp_setup', 'wifi_live_dmsdp_video_stop', 'wifi_live_dmsdp_pcm_stop', 'wifi_live_dmsdp_touch_stop', 'wifi_live_dmsdp_touch_eof') and key_receipt is not None:
            phase('fe36-session-key-receipt-before')
            receiver_key = receive_synthetic_phone_key(key_receipt, h)
            phase('fe36-session-key-received-privately')
        try:
            dmsdp_control(tcp,h,guard,case,phase,key=receiver_key)
        finally:
            if isinstance(receiver_key, bytearray):
                receiver_key[:] = bytes(len(receiver_key))
        h.check(tcp.recv(1)==b'','live TCP owned socket closed after terminal')
        phase('live-dmsdp-terminal-closed')
        return
    if case == 'wifi_live_remote_close':
        (remote_close or RemoteCloseEvidence()).send(daemon, h, control_cid, phase)
    if case in ('wifi_live_stop','wifi_live_background','wifi_live_owner_eof'):
        (guard / 'stop').write_text('STOP\n',encoding='ascii')
    elif case == 'wifi_live_peer_eof':
        tcp.shutdown(socket.SHUT_WR)
    elif case == 'wifi_live_malformed':
        raw = bytearray(h.encrypted_frame(2,tlv(3),bytes(8)));raw[-1]^=1;tcp.sendall(raw)
    elif case != 'wifi_live_expiry':
        phase('live-tcp-disconnect-send')
        send(33,tlv(5))
        phase('live-tcp-disconnect-ack-read')
        h.check(read_tcp_frame(tcp,h)==(33,1,tlv(6)),'live TCP encrypted disconnect ACK')
    phase('live-tcp-terminal-eof-read')
    h.check(tcp.recv(1)==b'','live TCP owned socket closed after terminal')
    phase('live-tcp-terminal-closed')


def require_dmsdp_terminal_eof(control,h,decrypt=None,first_sequence=3):
    # A FIN follows bytes already queued by the original owner's keepalive.
    # The synthetic-key JVM peer must validate each complete encrypted GET,
    # in exact sequence, before requiring EOF; never discard arbitrary output.
    # Native cases have no exported key and retain their immediate EOF check.
    for sequence in range(first_sequence,first_sequence+8):
        first=control.recv(1)
        if first==b'':return
        h.check(decrypt is not None and first==b'\xab','DMSDP terminal frame flag')
        size=struct.unpack('!H',h.exact(control,2))[0]
        h.check(16<size<=65535,'DMSDP terminal frame bound')
        payload=h.exact(control,size)
        expected=f'GET_PARAMETER * DMSDP/1.0\r\nCSeq: {sequence}\r\n\r\n'.encode('ascii')
        h.check(decrypt(payload[16:],payload[:16])==expected,'DMSDP terminal queued keepalive')
    h.check(control.recv(1)==b'','DMSDP owned endpoints close')


def same_session_pcm(h, guard, key, send_payload, record, control, read_control, phase):
    """Return the owned audio peer after actual native offline PCM rendering."""
    next_sequence = 3  # OPTIONS used 1 and the initial encrypted keepalive used 2.

    def read_dms():
        nonlocal next_sequence
        for _ in range(8):
            flag, payload = read_control(control)
            h.check(flag == 0xab and len(payload) > 16, 'same FE36 encrypted speaker control')
            plain = h.aes_ctr(payload[16:], bytes(key), payload[:16])
            if not plain.startswith(b'GET_PARAMETER '):
                return plain
            expected = f'GET_PARAMETER * DMSDP/1.0\r\nCSeq: {next_sequence}\r\n\r\n'.encode('ascii')
            h.check(plain == expected, 'same FE36 ordered speaker keepalive')
            next_sequence += 1
        raise AssertionError('same FE36 speaker control keepalive bound')

    phase('same-fe36-speaker-discovery')
    send_payload(record(3, h.ea(104) + struct.pack('!I', 4)), 6)
    service = read_dms()
    h.check(service[:1] == b'$' and struct.unpack('!IiH', service[1:11]) == (3, -1, len(service)-11),
            'same FE36 speaker service record')
    command, at = h.read_ea(service, 11)
    info = json.loads(service[at:])
    h.check(command == 102 and info['serviceType'] == 4 and info['serviceId'] == 'speaker1',
            'same FE36 explicit PCM speaker discovery')
    phase('same-fe36-speaker-options')
    send_payload(record(4, b'1', message_type=1), 7)
    body = b'msdp_trigger_method: OPTIONS\r\n'
    message = (b'SET_PARAMETER * DMSDP/1.0\r\nCSeq: 21\r\nServiceID: speaker1\r\nServiceType: 3\r\n'
               b'DataSessionID: 314\r\nSimple: 1\r\nParaAudio: SampleRate=48000;Format=16;ChannelNum=2;Codec=0\r\n' +
               f'Content-Length: {len(body)}\r\n\r\n'.encode('ascii') + body)
    send_payload(message, 8)
    h.check(read_dms().startswith(b'DMSDP/1.0 200 OK\r\n'), 'same FE36 speaker OPTIONS ACK')
    phase('same-fe36-speaker-setup')
    setup = read_dms()
    match = re.search(rb'client_port=([0-9]{1,5})', setup)
    h.check(setup.startswith(b'SETUP * DMSDP/1.0\r\n') and match is not None, 'same FE36 PCM SETUP')
    port = int(match[1])
    h.check(0 < port <= 65535, 'same FE36 PCM listener port')
    audio = socket.create_connection(('127.0.0.1', port), timeout=4)
    try:
        sequence = re.search(rb'\r\nCSeq: ([0-9]{1,10})\r\n', setup)
        h.check(sequence is not None, 'same FE36 speaker SETUP sequence')
        setup_sequence = int(sequence[1])
        h.check(setup_sequence == next_sequence, 'same FE36 ordered speaker SETUP')
        phase('same-fe36-speaker-pcm-render')
        send_payload(f'DMSDP/1.0 200 OK\r\nCSeq: {setup_sequence}\r\n\r\n'.encode('ascii'), 9)
        for sequence, amplitude in ((1, 0x4000), (2, 0x2000)):
            rtp = struct.pack('!BBHII', 0x80, 96, sequence, 0, 1008)
            payload = rtp + struct.pack('<h', amplitude) * 1024
            audio.sendall(struct.pack('!I', len(payload)) + payload)
        evidence = guard / 'pcm-rendered'
        deadline = time.monotonic() + 4
        while not evidence.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        h.check(evidence.is_file() and evidence.read_text() == 'PCM_RENDERED\n',
                'same FE36 actual native ordered PCM render')
        return audio, setup_sequence + 1
    except BaseException:
        audio.close()
        raise


def hisight_video_stop(h, guard, phase, key, send_payload, record, dms_control, read_control, pcm=False, touch=False, disconnect=False):
    """Independent phone wire peer, using this synthetic FE36 session's key."""
    next_dms_sequence = 3
    def request(method, sequence, body):
        content = body.encode('ascii')
        return (f'{method} * RTSP/1.0\r\nCSeq: {sequence}\r\n'
                f'Content-Type: text/parameters\r\nContent-Length: {len(content)}\r\n\r\n').encode('ascii') + content

    def seal(data):
        nonce = bytes(range(0x60, 0x70))
        return nonce + h.aes_ctr(data, bytes(key), nonce)

    with ExitStack() as peers, socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener, \
            socket.socket(socket.AF_INET, socket.SOCK_STREAM) as video_listener:
        for server in (listener, video_listener):
            server.bind(('127.0.0.1', 0))
            server.listen(1)
            server.settimeout(4)
        remote_listener = None
        if touch:
            remote_listener = peers.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
            remote_listener.bind(('127.0.0.1', 0))
            remote_listener.listen(1)
            remote_listener.settimeout(4)
        send_payload(record(5, h.ea(101) + h.ea(listener.getsockname()[1])), 5)
        control, _ = listener.accept()
        with control:
            control.settimeout(4)

            def read_hs(encrypted=True):
                size = struct.unpack('!I', h.exact(control, 4))[0]
                h.check(0 < size <= 65536, 'same FE36 HiSight frame bound')
                payload = h.exact(control, size)
                if encrypted:
                    h.check(len(payload) > 16, 'same FE36 HiSight encrypted payload')
                    payload = h.aes_ctr(payload[16:], bytes(key), payload[:16])
                return payload

            def send_hs(data, encrypted=True):
                payload = seal(data) if encrypted else data
                control.sendall(struct.pack('!I', len(payload)) + payload)

            def ack(sequence, encrypted=True):
                reply = read_hs(encrypted)
                pattern = (rb'RTSP/1.0 200 OK\r\nDate: [0-9]{4}-[0-9]{2}-[0-9]{2} '
                           rb'[0-9]{2}:[0-9]{2}:[0-9]{2} (AM|PM) '
                           rb'(Sun|Mon|Tue|Wed|Thu|Fri|Sat)\r\nCseq: ' +
                           str(sequence).encode('ascii') + rb'\r\n\r\n')
                h.check(re.fullmatch(pattern, reply) is not None,
                        'same FE36 HiSight ACK ' + str(sequence))

            body = 'encrypt_description: encrypt_list=aes128ctr;version=1\r\n'
            h.check(read_hs(False) == request('ANNOUNCE', 1, body), 'same FE36 HiSight ANNOUNCE')
            send_hs(request('ANNOUNCE', 10, body), False)
            ack(10, False)
            send_hs(request('GET_PARAMETER', 11, 'his_version\r\nhis_video_formats\r\nhis_audio_codecs\r\nhis_uibc_capability\r\n'))
            caps = b'his_version: 1.1\r\nhis_video_formats: codecs 1;fps 30;dpi 160;scr-w 64;scr-h 64;width 64;height 64\r\n'
            touch_caps = 'his_uibc_capability: input_category_list=GENERIC;generic_cap_list=left_point_down, left_point_up, left_move;\r\n'
            if touch:
                caps += touch_caps.encode('ascii')
            expected = (f'RTSP/1.0 200 OK\r\nCseq: 11\r\nContent-Type: text/parameters\r\nContent-Length: {len(caps)}\r\n\r\n').encode('ascii') + caps
            h.check(read_hs() == expected, 'same FE36 explicit video capabilities')
            selection = 'his_video_formats: codecs 1;width 32;height 32;fps 30\r\n'
            if touch:
                selection += touch_caps
            send_hs(request('SET_PARAMETER', 12, selection))
            ack(12)
            send_hs(request('SET_PARAMETER', 13, 'his_trigger_method: SETUP\r\n'))
            ack(13)
            h.check(read_hs() == b'SETUP * RTSP/1.0\r\nCSeq: 2\r\nTransport: RTP/AVP/UDP;unicast;client_port=0\r\n\r\n', 'same FE36 video SETUP')
            remote_port = remote_listener.getsockname()[1] if touch else -1
            send_hs((f'RTSP/1.0 200 OK\r\nCSeq: 2\r\nTransport: RTP/AVP/UDP;unicast;server_port={video_listener.getsockname()[1]};remotectl_port={remote_port}\r\n\r\n').encode('ascii'))
            video, _ = video_listener.accept()
            with video:
                video.settimeout(4)
                remote = None
                if touch:
                    remote, _ = remote_listener.accept()
                    peers.enter_context(remote)
                    remote.settimeout(4)
                h.check(read_hs() == b'PLAY * RTSP/1.0\r\nCSeq: 3\r\nTransport: RTP/AVP/UDP;unicast;client_port=-1\r\n\r\n', 'same FE36 video PLAY')
                send_hs(b'RTSP/1.0 200 OK\r\nCSeq: 3\r\n\r\n')
                send_hs(request('GET_PARAMETER', 14, ''))
                h.check(read_hs() == b'RTSP/1.0 200 OK\r\nCseq: 14\r\n\r\n', 'same FE36 PLAY barrier')
                annex = (guard / 'phone-video-annexb').read_bytes()
                h.check(0 < len(annex) < 65500, 'real system encoder Annex B fixture')
                nonce = bytes(range(0x90, 0xa0))
                rtp = bytes.fromhex('80e0000100015f9001020304')
                pes = bytes.fromhex('000001e00000848005210005bf21')
                payload = rtp + pes + nonce + h.aes_ctr(annex, bytes(key), nonce)
                video.sendall(struct.pack('!I', len(payload)) + payload)
                phase('same-fe36-video-frame-sent')
                deadline = time.monotonic() + 4
                evidence = guard / 'video-enqueued'
                while not evidence.exists() and time.monotonic() < deadline:
                    time.sleep(0.01)
                h.check(evidence.is_file() and evidence.read_text() == 'FRAME_ENQUEUED\n',
                        'same FE36 actual native decode and enqueue')
                audio = None
                if pcm:
                    audio, next_dms_sequence = same_session_pcm(h, guard, key, send_payload, record, dms_control, read_control, phase)
                    peers.enter_context(audio)
                    phase('same-fe36-pcm-offline-render-validated')
                if disconnect:
                    # Observe clean HiSight control detach before testing the
                    # still-live remote-control socket. Video FIN ends the session.
                    phase('same-fe36-hisight-control-half-close')
                    control.shutdown(socket.SHUT_WR)
                    h.check(control.recv(1) == b'', 'same FE36 HiSight control half-close settled')
                if touch:
                    for index, action in enumerate((0, 2, 1)):
                        phase(('same-fe36-touch-down', 'same-fe36-touch-move', 'same-fe36-touch-up')[index])
                        (guard / f'touch-request-{index}').write_text('TOUCH\n', encoding='ascii')
                        frame = h.exact(remote, 36)
                        h.check(frame[:4] == struct.pack('!I', 36), 'same FE36 touch frame length')
                        plain = h.aes_ctr(frame[20:], bytes(key), frame[4:20])
                        expected = bytes([255, 255, 255, 255, 255, 255, action, 0, 7, 1,
                                          0, 0, 8 * (index + 1), 0, 16, 0])
                        h.check(plain == expected, 'same FE36 ordered owner touch wire')
                    evidence = guard / 'touch-drained'
                    deadline = time.monotonic() + 4
                    while not evidence.exists() and time.monotonic() < deadline:
                        time.sleep(0.01)
                    h.check(evidence.is_file() and evidence.read_text() == 'TOUCH_DRAINED\n',
                            'same FE36 owner confirmed actual touch drain')
                    phase('same-fe36-touch-down-move-up-wire-validated')
                if disconnect:
                    phase('same-fe36-full-media-peer-eof')
                    video.shutdown(socket.SHUT_WR)
                else:
                    (guard / 'stop').write_text('STOP\n', encoding='ascii')
                if remote is not None:
                    h.check(remote.recv(1) == b'', 'same FE36 Stop closes touch socket')
                if audio is not None:
                    h.check(audio.recv(1) == b'', 'same FE36 Stop closes PCM socket')
                h.check(video.recv(1) == b'', 'same FE36 Stop closes video socket')
            if not disconnect:
                h.check(control.recv(1) == b'', 'same FE36 Stop closes HiSight socket')
        phase('same-fe36-video-decode-enqueue-stop-validated')
    return next_dms_sequence


def dmsdp_control(tcp,h,guard,case,phase,key=None):
    phase('dmsdp-resource-request-send-before')
    tlv=lambda tag,value=b'':h.ea(tag)+h.ea(len(value))+value
    request=tlv(3,h.ea(3)+h.ea(20)+h.ea(5)+b'DMSDP'+h.ea(1))
    tcp.sendall(h.encrypted_frame(4,request,bytes.fromhex('a1a2a3a4a5a6a7a8')))
    phase('dmsdp-resource-request-sent')
    outer,encrypted,response=read_tcp_frame(tcp,h)
    tag,at=h.read_ea(response,0);size,at=h.read_ea(response,at)
    status,at=h.read_ea(response,at);port,at=h.read_ea(response,at)
    expected=tlv(4,h.ea(0)+h.ea(port)+h.ea(3)+h.ea(20)+h.ea(5)+b'DMSDP'+h.ea(1))
    h.check((outer,encrypted,tag,status)==(4,1,4,0) and 0<port<=65535 and response==expected,'DMSDP resource response')
    phase('dmsdp-resource-response-validated')
    # Closing Nearby must retain actual DMSDP listeners and the same original owner.
    tcp.shutdown(socket.SHUT_WR)
    touch_case = case in ('wifi_live_dmsdp_touch_stop', 'wifi_live_dmsdp_touch_eof')
    with socket.create_connection(('127.0.0.1',port),timeout=4) as session:
        phase('dmsdp-session-connected')
        session.settimeout(4)
        body=b'\x7f\x81\x90'+bytes(16);crc=h.crc16_arc(body)
        frame=body+struct.pack('<H',crc)
        if case=='wifi_live_dmsdp_malformed':
            session.sendall(frame[:-1]+bytes([frame[-1]^1]))
            h.check(session.recv(1)==b'','DMSDP owned endpoints close');return
        session.sendall(frame[:5]);session.sendall(frame[5:])
        reply=h.exact(session,21)
        control_port=struct.unpack('!H',reply[4:6])[0]
        expected=b'\x7f\x81\x90\x00'+struct.pack('!H',control_port)+bytes(13)
        h.check(0<control_port<=65535 and reply==expected+struct.pack('<H',h.crc16_arc(expected)),'DMSDP session negotiation response')
        phase('dmsdp-session-response-validated')
        if case=='wifi_live_dmsdp_duplicate':
            with socket.create_connection(('127.0.0.1',port),timeout=4) as duplicate:
                h.check(duplicate.recv(1)==b'','DMSDP owned endpoints close')
            h.check(session.recv(1)==b'','DMSDP owned endpoints close');return
        session.shutdown(socket.SHUT_WR)
        if touch_case:
            h.check(session.recv(1) == b'', 'same FE36 DMSDP session detach settled')
        def read_control(control):
            head=h.exact(control,3);size=struct.unpack('!H',head[1:])[0]
            h.check(0<size<=65535,'DMSDP frame bound')
            return head[0],h.exact(control,size)
        with socket.create_connection(('127.0.0.1',control_port),timeout=4) as control:
            phase('dmsdp-control-connected')
            control.settimeout(4)
            terminal_decrypt=None
            terminal_sequence=3
            options=b'OPTIONS * DMSDP/1.0\r\nCryptoVer: 1\r\nCryptoAbility: 222\r\nCryptoAlg: aes128-ctr\r\nUdpKA: 0\r\nKaRetry: 160\r\nLowDelay: 1\r\nCSeq: 1\r\n\r\n'
            h.check(read_control(control)==(0,options),'DMSDP plaintext OPTIONS')
            phase('dmsdp-options-validated')
            if case=='wifi_live_dmsdp_stop':
                phase('dmsdp-stop-write-before')
                (guard/'stop').write_text('STOP\n',encoding='ascii')
                phase('dmsdp-stop-written')
            else:
                selection=b'SET_PARAMETER * DMSDP/1.0\r\nCSeq: 2\r\nCryptoVer: 1\r\nCryptoSwitch: 222\r\nCryptoAlg: aes128-ctr\r\nUdpKA: 0\r\n\r\n'
                control.sendall(b'\x00'+struct.pack('!H',len(selection))+selection)
                ack=b'DMSDP/1.0 200 OK\r\nCSeq: 2\r\nCryptoVer: 1\r\nCryptoSwitch: 222\r\nCryptoAlg: aes128-ctr\r\nPlatform: 0\r\n\r\n'
                h.check(read_control(control)==(0,ack),'DMSDP plaintext crypto ACK')
                if key is not None:
                    # Independent peer uses only the synthetic FE36 phone key relayed in this test fixture.
                    iv=bytes(range(16));text=b'GET_PARAMETER * DMSDP/1.0\r\nCSeq: 3\r\n\r\n'
                    def ctr(data,nonce):
                        return h.aes_ctr(data,bytes(key),nonce)
                    terminal_decrypt=ctr
                    sealed=iv+ctr(text,iv);control.sendall(b'\xab'+struct.pack('!H',len(sealed))+sealed)
                    flag,payload=read_control(control)
                    h.check(flag==0xab and ctr(payload[16:],payload[:16])==b'GET_PARAMETER * DMSDP/1.0\r\nCSeq: 2\r\n\r\n','DMSDP encrypted TCP keepalive')
                    def send_payload(data,number):
                        nonce=bytes([number])*16;sealed=nonce+ctr(data,nonce)
                        control.sendall(b'\xab'+struct.pack('!H',len(sealed))+sealed)
                    def record(module,data,message_type=-1):
                        return b'$'+struct.pack('!IiH',module,message_type,len(data))+data
                    # Existing authorized synthetic identity; no Native key export.
                    info=h.ea(101)+json.dumps({'deviceId':'SYNTHETIC_PHONE','deviceType':3},separators=(',',':')).encode()
                    discovery = b'' if case in ('wifi_live_dmsdp_pcm_stop', 'wifi_live_dmsdp_touch_stop', 'wifi_live_dmsdp_touch_eof') else record(3,h.ea(104)+struct.pack('!I',0xffffffff))
                    send_payload(record(3,info)+discovery,2)
                    flag,payload=read_control(control);plain=ctr(payload[16:],payload[:16])
                    command,at=h.read_ea(plain,11)
                    expected={'deviceId':'CD1C73F369C5FE0B80808D3D0335EAF7D99B2AB9FE15403DC621C166FBADCB6F',
                        'deviceName':'Synthetic','deviceType':4,'bluetoothMac':'A0:B1:C2:D3:E4:F5','btName':'Synthetic',
                        'localIp':'127.0.0.1','remoteIp':'127.0.0.1','port':-1,'businessId':1,'properties':{'2003':'A1B2C3D4'}}
                    h.check(flag==0xab and plain[:1]==b'$' and struct.unpack('!IiH',plain[1:11])==(3,-1,len(plain)-11)
                        and command==101 and json.loads(plain[at:])==expected,'DMSDP device info response')
                    sync=b'SET_PARAMETER * DMSDP/1.0\r\nTimeServerPort: 1234\r\nTimeUsHigh: 1\r\nTimeUsLow: -1\r\nCSeq: 8\r\n\r\n'
                    # Duplicate101/empty104 produce no echo; next output is sync ACK.
                    send_payload(record(3,info),3);send_payload(sync,4)
                    flag,payload=read_control(control)
                    h.check(flag==0xab and ctr(payload[16:],payload[:16])==b'DMSDP/1.0 200 OK\r\nCSeq: 8\r\n\r\n','DMSDP encrypted time sync ACK')
                    if case in ('wifi_live_dmsdp_video_stop', 'wifi_live_dmsdp_pcm_stop', 'wifi_live_dmsdp_touch_stop', 'wifi_live_dmsdp_touch_eof'):
                        terminal_sequence=hisight_video_stop(h, guard, phase, key, send_payload, record, control, read_control,
                                           pcm=case in ('wifi_live_dmsdp_pcm_stop', 'wifi_live_dmsdp_touch_stop', 'wifi_live_dmsdp_touch_eof'),
                                           touch=case in ('wifi_live_dmsdp_touch_stop', 'wifi_live_dmsdp_touch_eof'),
                                           disconnect=case == 'wifi_live_dmsdp_touch_eof')
                    else:
                        send_payload(record(5,h.ea(101)+h.ea(7236)),5)
                control.shutdown(socket.SHUT_WR)
            require_dmsdp_terminal_eof(control,h,terminal_decrypt,terminal_sequence)
        h.check(session.recv(1)==b'','DMSDP owned endpoints close')
    phase('dmsdp-listener-session-control-lifecycle-validated')


def consume_negative_auth_close(kind, channel, body, auth_cid):
    """Recognize exactly one production auth-CID close command.

    read_packet returns the complete command body: opcode (u16), parameter
    length (u8), then CID (u16) and status (u8). Malformed or unrelated
    commands stay in the pending queue for strict cleanup parsing.
    """
    expected = struct.pack('<HBHB', 0xf441, 3, auth_cid, 0)
    return kind == 1 and channel == 0 and body == expected


def require_cleanup_command(packet, ocf, params, check, phase):
    kind, channel, body = packet
    if kind == 1 and len(body) >= 3:
        opcode, length = struct.unpack('<HB', body[:3])
        phase('received-command-' + hex(opcode) + '-length-' + str(length))
    check((kind, channel, body) == (1, 0, struct.pack('<HB', 0xf400 | ocf, len(params)) + params),
          'CID cleanup command component=' + hex(ocf))


def acknowledge_control_close(conn, h, cid, observe):
    observe('cleanup-control-ack-send-before')
    h.send_event(conn, 0x81, struct.pack('<H', cid))
    observe('cleanup-control-ack-send-after')


def negative_inform(response, case):
    outer = json.loads(response)
    if not isinstance(outer, dict):
        raise AssertionError('auth envelope object required')
    if outer.get('oper_type') != 3:
        return False
    inner = json.loads(outer['data'])
    if not isinstance(inner, dict):
        raise AssertionError('auth message object required')
    if inner.get('message') != 0x8080:
        return False
    expected = {'wrong_pin': 17, 'forged_signature': 29}.get(case)
    payload = inner.get('payload')
    if (expected is None or type(inner['message']) is not int or
            type(outer['oper_type']) is not int or not isinstance(payload, dict) or
            type(payload.get('errorCode')) is not int or payload['errorCode'] != expected):
        raise AssertionError('unexpected auth INFORM terminal')
    return True


def acknowledge_negative_close(packet, auth_cid, send_ack, already_closed=False):
    if already_closed or not consume_negative_auth_close(*packet, auth_cid):
        raise AssertionError('exact one-shot auth close required')
    send_ack()
    return True


def forward_auth_response(h, conn, peer_socket, auth_cid, exchange, case,
                          phase, pending, observe):
    """Exact live proxy path; metadata only, buffered by the caller."""
    response = bytearray()
    failed = terminal_auth_closed = False
    ordinal = 0
    while True:
        phase('exchange-' + str(exchange) + '-auth-output-read')
        ordinal += 1
        observe(1, exchange, ordinal, 0, len(response), 0)
        try:
            kind, channel, body = h.read_packet(conn)
        except BaseException:
            observe(2, exchange, ordinal, 0, len(response), -1)
            raise
        observe(2, exchange, ordinal, len(body), len(response) + len(body), kind)
        if kind == 1:
            if consume_negative_auth_close(kind, channel, body, auth_cid):
                terminal_auth_closed = acknowledge_negative_close(
                    (kind, channel, body), auth_cid,
                    lambda: h.send_event(conn, 0x81, struct.pack('<H', auth_cid)),
                    terminal_auth_closed)
                phase('auth-close-ack-0x81-sent')
            else:
                pending.append((kind, channel, body))
            failed = True
            break
        h.check((kind, channel) == (7, auth_cid) and 0 < len(body) <= 37,
                'all auth SEND bytes use owned CID and negotiated MTU')
        response.extend(body)
        h.check(len(response) <= 4096, 'bounded auth JSON reply')
        try:
            json.loads(response)
            break
        except (ValueError, UnicodeError):
            continue
    terminal_inform = not failed and negative_inform(response, case)
    if terminal_inform:
        phase('exchange-' + str(exchange) + '-validated-inform')
    phase('exchange-' + str(exchange) + '-phone-response-write')
    observe(3, exchange, ordinal, 4, len(response), 0)
    try:
        peer_socket.sendall(struct.pack('!I', 0 if failed else len(response)))
    except BaseException:
        observe(4, exchange, ordinal, 4, len(response), -1)
        raise
    observe(4, exchange, ordinal, 4, len(response), 0)
    if not failed:
        observe(5, exchange, ordinal, len(response), len(response), 0)
        try:
            peer_socket.sendall(response)
        except BaseException:
            observe(6, exchange, ordinal, len(response), len(response), -1)
            raise
        observe(6, exchange, ordinal, len(response), len(response), 0)
    if failed:
        h.check(case in ('wrong_pin', 'forged_signature'), 'positive pairing cannot terminate before reply')
    elif terminal_inform:
        phase('negative-inform-delivered-auth-close-read')
        terminal_auth_closed = acknowledge_negative_close(
            h.read_packet(conn), auth_cid,
            lambda: h.send_event(conn, 0x81, struct.pack('<H', auth_cid)),
            terminal_auth_closed)
        phase('auth-close-ack-0x81-sent')
    return failed, terminal_inform, terminal_auth_closed


def send_positive_close_ack(h, conn, auth_cid, command, observe):
    # command() retains the exact existing packet validation and one-shot read.
    command(conn, 0x41, struct.pack('<HB', auth_cid, 0))
    observe(7, 3, 0, 4, 0, 0)
    try:
        h.send_event(conn, 0x81, struct.pack('<H', auth_cid))
    except BaseException:
        observe(8, 3, 0, 4, 0, -1)
        raise
    observe(8, 3, 0, 4, 0, 0)


class AuthProxyObservations:
    """Fixed numeric records; no formatting or IO on the live path."""
    CAPACITY = 1024

    def __init__(self):
        self.records = []
        self.overflow = False

    def add(self, operation, exchange, ordinal, size, cumulative, result):
        if len(self.records) == self.CAPACITY:
            self.overflow = True
            return
        self.records.append((time.monotonic_ns(), operation, exchange, ordinal,
                             size, cumulative, result))

    def render(self):
        return ''.join('AUTH_PROXY_META ' + ' '.join(map(str, r)) + '\n'
                       for r in self.records) + 'AUTH_PROXY_META_SUMMARY records=' + str(
                           len(self.records)) + ' overflow=' + str(int(self.overflow)) + ' clock_domain=host-monotonic-unmapped\n'


class PreexistingCaseDirectory(UnsafeCaseFailure):
    def __init__(self):
        super().__init__('preexisting-case-directory')


def _run_case(args, h, case, isolation, evidence_sources):
    destination = h.ROOT / 'artifacts/scan-owner/simulator-cases' / ('fe36-cid-' + case)
    guard = Path(args.data_dir) / 'Documents' / ('auth-cid-' + case)
    if guard.exists():
        raise PreexistingCaseDirectory()
    crypto = PeerCrypto()
    wire = ResidentWire(h, crypto)
    timing = h.HandshakeTiming()
    prepared, resources_begin_ns = False, None
    primary = None
    try:
        # Only the fixed synthetic request is computed here. No guard, listener,
        # thread, native launch, negotiated input, or live decode exists yet.
        request = wire.prepare_handshake_request(timing)
        prepared = True
        resources_begin_ns = time.monotonic_ns()
        with ExitStack() as resources:
            _run_prepared_case(args, wire, case, isolation, request, timing, resources, evidence_sources, guard)
    except BaseException as error:
        primary = error
        raise
    finally:
        try:
            crypto.close()
            if not isinstance(primary, PreexistingCaseDirectory):
                destination.mkdir(parents=True, exist_ok=True)
                (destination / 'peer-crypto.json').write_text(json.dumps(dict(
                    preparation_ok=prepared, resources_begin_ns=resources_begin_ns,
                    handshake_events=timing.events, crypto=crypto.snapshot()), sort_keys=True) + '\n', encoding='ascii')
        except Exception:
            if primary is None:
                raise
            primary.add_note('CID secondary failure during crypto cleanup or evidence write')


def _run_prepared_case(args, h, case, isolation, request, timing, resources, evidence_sources, guard):
    try:
        guard.mkdir(parents=True)
    except FileExistsError as error:
        raise PreexistingCaseDirectory() from error
    destination = h.ROOT / 'artifacts/scan-owner/simulator-cases' / ('fe36-cid-' + case)
    attempt = h.LaunchAttemptEvidence(destination, args.bundle_id, 'launch-result.json',
        'case-outcome.json', 'peer-crypto.json', 'proxy-phases.log', 'proxy-timing.log', 'auth-proxy-meta.log')
    resources.callback(attempt.diagnose_after_cleanup)
    (guard / 'ready').write_text('READY\n', encoding='ascii')
    (guard / 'deadline').write_text(str(int(time.time()) + 120), encoding='ascii')
    (guard / 'heartbeat').write_text('POWER_DRIVER_OWNS_THIS\n', encoding='ascii')
    result = guard / 'fe35-cli-result'
    daemon = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    resources.callback(daemon.close)
    daemon.bind(('127.0.0.1', 0))
    daemon.listen(1)
    # Accept may begin before simctl starts the fixture. Keep the peer live
    # for the launch budget plus initial worker startup, then bound socket I/O separately.
    daemon.settimeout(DAEMON_ACCEPT_TIMEOUT_SECONDS)
    phone = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    resources.callback(phone.close)
    phone.bind(('127.0.0.1', 0))
    phone.listen(1)
    phone.settimeout(6)
    (guard / 'phone-port').write_text(str(phone.getsockname()[1]), encoding='ascii')
    key_receipt = None
    if case in ('wifi_live_dmsdp_setup', 'wifi_live_dmsdp_video_stop', 'wifi_live_dmsdp_pcm_stop', 'wifi_live_dmsdp_touch_stop', 'wifi_live_dmsdp_touch_eof'):
        key_receipt = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        resources.callback(key_receipt.close)
        key_receipt.bind(('127.0.0.1', 0))
        key_receipt.listen(1)
        key_receipt.settimeout(8)
        (guard / 'test-key-port').write_text(str(key_receipt.getsockname()[1]), encoding='ascii')
    initial_wifi_frame = None
    if case == 'wifi_live_dmsdp_setup':
        initial_wifi_frame = h.encrypted_frame(4, wifi_resource_request(h, 3), bytes(range(0xe1, 0xe9)))
    errors, step = [], ['accept']
    diagnostics = []
    timings = []
    diagnostic_overflow = [False]
    auth_observations = AuthProxyObservations()
    def observe_phase(label):
        if diagnostics and diagnostics[-1] == label:
            return
        if len(diagnostics) >= 4095:
            if not diagnostic_overflow[0]:
                diagnostic_overflow[0] = True
                diagnostics.append('diagnostic-capacity-exceeded')
                timings.append(str(time.monotonic_ns()) + ' diagnostic-capacity-exceeded')
            return
        diagnostics.append(label)
        timings.append(str(time.monotonic_ns()) + ' ' + label)
    def phase(label):
        step[0] = label
        observe_phase(label)
    pending = []
    socket_lock = threading.Lock()
    sockets, closing = [daemon, phone], [False]

    def accept(listener):
        accepted = listener.accept()[0]
        with socket_lock:
            if closing[0]:
                accepted.close()
                raise UnsafeCaseFailure('accept-after-case-close')
            sockets.append(accepted)
        return accepted
    auth_cid, control_cid = 0x3456, 0x2345
    peer = bytes.fromhex('a1a2a3a4a5a6')

    def packet(conn):
        return pending.pop(0) if pending else h.read_packet(conn)

    def command(conn, ocf, params):
        phase('cleanup-command-' + hex(ocf))
        require_cleanup_command(packet(conn), ocf, params, h.check, phase)

    def reset_cleanup_peer(conn):
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
        conn.close()

    def cleanup(conn, owned_auth=True, remote_auth_closed=False, auth_services=True,
                remote_control_write_complete=False):
        step[0] = 'typed_cleanup'
        if owned_auth and not remote_auth_closed:
            if case == 'success':
                send_positive_close_ack(h, conn, auth_cid, command, auth_observations.add)
            else:
                command(conn, 0x41, struct.pack('<HB', auth_cid, 0))
            if case == 'auth_cid_close_failure':
                reset_cleanup_peer(conn)
                return
            if case == 'pending_stop':
                (guard / 'stop').write_text('STOP\n', encoding='ascii')
                h.check(conn.recv(1) == b'', 'pending verified candidate revoked before unacknowledged close')
                return
            if case != 'success':
                h.send_event(conn, 0x81, struct.pack('<H', auth_cid))
        if auth_services:
            command(conn, 0x31, struct.pack('<I', 0x10002))
            command(conn, 0x43, bytes([17, 0]))
            command(conn, 1, b'')
            if case == 'auth_listener_barrier_failure':
                reset_cleanup_peer(conn)
                return
            h.send_event(conn, 0x60, bytes([2]))
        if not remote_control_write_complete:
            command(conn, 0x41, struct.pack('<HB', control_cid, 0))
            if case == 'control_cid_close_failure':
                reset_cleanup_peer(conn)
                return
        if case == 'late_cleanup_data':
            # A real crypto candidate exists; this unexpected FE35 payload
            # before the close ACK must revoke it, never be silently skipped.
            h.send_packet(conn, 7, control_cid, b'{}')
        if not remote_control_write_complete:
            acknowledge_control_close(conn, h, control_cid, observe_phase)
        command(conn, 0x31, struct.pack('<I', 0x10001))
        command(conn, 0x43, bytes([16, 0]))
        command(conn, 1, b'')
        if case == 'final_cleanup_barrier_failure':
            reset_cleanup_peer(conn)
            return
        if case == 'cleanup_failure':
            conn.shutdown(socket.SHUT_RDWR)
        else:
            observe_phase('cleanup-final-barrier-send-before')
            h.send_event(conn, 0x60, bytes([2]))
            observe_phase('cleanup-final-barrier-send-after')
            h.check(conn.recv(1) == b'', 'CID transport socket released')
            observe_phase('cleanup-final-barrier-eof')

    def flow(conn):
        step[0] = 'fe36_incoming'
        incoming_peer = bytes([0x77]) * 6 if case == 'wrong_peer' else peer
        incoming_cid = control_cid if case == 'control_cid_reuse' else auth_cid
        incoming_channel = 18 if case == 'wrong_listener' else 17
        if case in ('success', 'wifi_live_dmsdp_setup'):
            h.send_event(conn, 0x06, b'\x00\x78\x56')
            h.send_packet(conn, 4, control_cid, b'\x87\x01\x8d')
        h.send_event(conn, 0x82, incoming_peer + bytes([incoming_channel]) + struct.pack('<H', incoming_cid))
        if case in ('wrong_peer', 'control_cid_reuse', 'wrong_listener'):
            cleanup(conn, owned_auth=False)
            return
        h.read_command(conn, 0x44, struct.pack('<H', auth_cid))
        if case in ('success', 'wifi_live_dmsdp_setup'):
            h.send_packet(conn, 4, auth_cid, b'\x87\x01\x8d')
        open_peer = bytes([0x78]) * 6 if case == 'wrong_open_peer' else peer
        open_cid = auth_cid + 1 if case == 'wrong_cid' else auth_cid
        mtu = 0 if case == 'malformed_open' else 37
        h.send_event(conn, 0x80, bytes([0]) + open_peer + struct.pack('<H', 0x5678) +
                     bytes([17]) + struct.pack('<HHB', open_cid, mtu, 1))
        if case in ('success', 'wifi_live_dmsdp_setup'):
            h.send_event(conn, 0x83, struct.pack('<HB', auth_cid, 0))
        if case in ('wrong_open_peer', 'wrong_cid', 'malformed_open'):
            cleanup(conn)
            return
        if case == 'wrong_data_cid':
            h.send_packet(conn, 7, auth_cid + 1, b'{}')
            cleanup(conn)
            return
        if case == 'reopened_cid':
            h.send_event(conn, 0x80, bytes([0]) + peer + struct.pack('<H', 0x5678) +
                         bytes([17]) + struct.pack('<HHB', auth_cid, 37, 1))
            cleanup(conn)
            return
        if case == 'extra_connection':
            phase('extra-connection-send-before')
            h.send_event(conn, 0x82, peer + bytes([17]) + struct.pack('<H', auth_cid + 1))
            phase('extra-connection-sent')
            cleanup(conn)
            return
        if case == 'control_close':
            h.send_event(conn, 0x81, struct.pack('<H', control_cid))
            cleanup(conn)
            return
        if case in ('auth_disconnect', 'auth_listener_barrier_failure',
                    'control_cid_close_failure', 'final_cleanup_barrier_failure'):
            h.send_event(conn, 0x81, struct.pack('<H', auth_cid))
            cleanup(conn, remote_auth_closed=True)
            return
        if case == 'auth_cid_close_failure':
            h.send_packet(conn, 7, auth_cid, bytes(38))
            cleanup(conn)
            return
        if case in ('stop', 'background', 'deadline'):
            phase('cancellation-request-' + case if case != 'deadline' else
                  'cancellation-await-original-deadline')
            if case in ('stop', 'background'):
                (guard / 'stop').write_text('STOP\n', encoding='ascii')
            cleanup(conn)
            return
        if case == 'send_failure':
            request = json.dumps({'oper_type': 1, 'data': json.dumps({'deviceId': 'SYNTHETIC_PHONE',
                                  'has_pin': True, 'usb_connection': False}), 'version': 'SYNTHETIC_PHONE_VERSION'}).encode()
            for at in range(0, len(request), 37):
                h.send_packet(conn, 7, auth_cid, request[at:at + 37])
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
            return  # Actual reset; send/read/cleanup must fail without key.
        phase('phone-accept')
        terminal_auth_closed = False
        with accept(phone) as peer_socket:
            peer_socket.settimeout(6)
            for exchange in range(4):
                phase('exchange-' + str(exchange) + '-phone-header-read')
                size, = struct.unpack('!I', h.exact(peer_socket, 4))
                h.check(0 < size <= 4096, 'bounded synthetic phone request')
                request = h.exact(peer_socket, size)
                at = 0
                phase('exchange-' + str(exchange) + '-auth-input-write')
                while at < size:
                    n = min(1 + at % 37, size - at)
                    h.send_packet(conn, 7, auth_cid, request[at:at + n])
                    at += n
                failed, terminal_inform, closed = forward_auth_response(
                    h, conn, peer_socket, auth_cid, exchange, case,
                    phase, pending, auth_observations.add)
                terminal_auth_closed = terminal_auth_closed or closed
                if failed or terminal_inform:
                    break
            h.check(case not in ('success',) + WIFI_CASES + LIVE_CASES or exchange == 3,
                    'complete handshake PAKE1 PAKE2 signed exchange')
        if case in ('wrong_pin', 'forged_signature'):
            h.check(terminal_auth_closed, 'negative auth terminal close acknowledged')
        if case in WIFI_CASES + LIVE_CASES:
            phase('wifi-auth-cid-confirmed-release')
            command(conn, 0x41, struct.pack('<HB', auth_cid, 0))
            if case == 'wifi_live_dmsdp_setup':
                h.send_event(conn, 0x08, b'\x00\x78\x56\x01')
                h.send_packet(conn, 4, auth_cid, b'\x87\x01\x8d')
                h.send_event(conn, 0x83, struct.pack('<HB', control_cid, 0))
                h.send_packet(conn, 7, control_cid, initial_wifi_frame[:17])
            h.send_event(conn, 0x81, struct.pack('<H', auth_cid))
            command(conn, 0x31, struct.pack('<I', 0x10002))
            command(conn, 0x43, bytes([17, 0]))
            command(conn, 1, b'')
            if case == 'wifi_live_dmsdp_setup':
                h.send_event(conn, 0x1b, b'\x78\x56\x05')
                h.send_packet(conn, 4, control_cid, b'\x87\x01\x8d')
                for at in range(17, len(initial_wifi_frame), 17):
                    h.send_packet(conn, 7, control_cid, initial_wifi_frame[at:at + 17])
            h.send_event(conn, 0x60, bytes([2]))
            if case == 'wifi_live_dmsdp_setup':
                h.send_event(conn, 0x83, struct.pack('<HB', control_cid, 0))
            remote_close = RemoteCloseEvidence() if case == 'wifi_live_remote_close' else None
            if remote_close is None:
                wifi_negotiate(conn, h, guard, case, phase, key_receipt=key_receipt)
            else:
                def failure_cleanup(bounded_conn):
                    failed_step = step[0]
                    try:
                        cleanup(bounded_conn, owned_auth=False, auth_services=False)
                    finally:
                        step[0] = failed_step

                with_remote_close_cleanup(
                    lambda: wifi_negotiate(conn, h, guard, case, phase, remote_close, key_receipt),
                    conn, remote_close, failure_cleanup, observe_phase)
            cleanup(conn, owned_auth=False, auth_services=False,
                    remote_control_write_complete=remote_close is not None and remote_close.state == 'write-complete')
            return
        cleanup(conn, owned_auth=not terminal_auth_closed,
                remote_auth_closed=terminal_auth_closed)

    def serve():
        try:
            with accept(daemon) as conn:
                conn.settimeout(DAEMON_SOCKET_TIMEOUT_SECONDS)
                h.drive_peer(conn, 'success', phase, auth_flow=flow,
                             prepared_request=request, timing=timing,
                             observe_boundary=observe_phase, observe_open=observe_phase,
                             observe_packet=lambda k, c, b: observe_handshake_packet(
                                 k, c, b, h.crc16_arc, phase),
                             observe_early=lambda branch, k, c, s, o, n: observe_early_packet(
                                 branch, k, c, s, o, n, phase),
                             observe_auth=lambda branch, k, c, s, o, n: observe_early_packet(
                                 branch, k, c, s, o, n, phase))
        except Exception as error:
            label = safe_label(str(error)) if isinstance(error, AssertionError) else 'none'
            errors.append((step[0], safe_exception_name(error), label))
            phase('exception-' + safe_exception_name(error) + '-assertion-' + label)
        finally:
            phase('daemon-finished')

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    pid = None
    timeout_failure = None
    try:
        phase('native-launch-before')
        try:
            attempt.before_launch()
            launch = subprocess.run(['xcrun', 'simctl', 'launch', args.udid, args.bundle_id,
                                 'tcp:' + str(daemon.getsockname()[1]), 'Documents/' + guard.name,
                                 'auth_' + case], capture_output=True, text=True, timeout=SIMCTL_LAUNCH_TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired as error:
            attempt.timed_out()
            timeout_failure = UnsafeCaseFailure('simulator-launch-timeout')
            destination=h.ROOT/'artifacts/scan-owner/simulator-cases'/('fe36-cid-'+case)
            try:
                _record_launch_result(None,error.stdout,error.stderr,args.bundle_id,destination,timed_out=True)
            except OSError:
                pass  # A failed evidence write does not change launch certainty.
            raise timeout_failure from error
        phase('native-launch-returned')
        destination=h.ROOT/'artifacts/scan-owner/simulator-cases'/('fe36-cid-'+case)
        pid = _record_launch_result(launch.returncode,launch.stdout,launch.stderr,args.bundle_id,destination)
        for _ in range(PROCESS_EXIT_WAIT_ATTEMPTS):
            if simulator_process_exited(pid):
                break
            time.sleep(PROCESS_EXIT_WAIT_INTERVAL_SECONDS)
    finally:
        def teardown():
            join_deadline = time.monotonic() + DAEMON_JOIN_GRACE_SECONDS
            try:
                process_already_exited = pid is not None and simulator_process_exited(pid)
            except UnsafeCaseFailure:
                process_already_exited = False
                isolation['process_observation_failed'] = True
                isolation['failure_label'] = 'host-process-observation-failed'
            if process_already_exited:
                # Let a normal EOF/last ACK finish naturally before teardown.
                # The same original eight-second join budget bounds both paths.
                thread.join(max(0, join_deadline - time.monotonic()))
            with socket_lock:
                closing[0] = True
                for sock in sockets:
                    try:
                        sock.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                    sock.close()
            thread.join(max(0, join_deadline - time.monotonic()))
            isolation['thread_stopped'] = not thread.is_alive()
            try:
                isolation['process_exited'] = pid is not None and simulator_process_exited(pid)
            except UnsafeCaseFailure:
                isolation['process_exited'] = False
                isolation['process_observation_failed'] = True
                isolation['failure_label'] = 'host-process-observation-failed'
            isolation['safe'] = isolation['thread_stopped'] and isolation['process_exited']

        def copy_evidence():
            try:
                flush_proxy_evidence(guard, list(diagnostics), list(timings))
                (guard / 'auth-proxy-meta.log').write_text(auth_observations.render(), encoding='ascii')
            finally:
                h.preserve_case_evidence(guard, 'fe36-cid-' + case)
                destination = h.ROOT / 'artifacts/scan-owner/simulator-cases' / ('fe36-cid-' + case)
                for name in ('proxy-phases.log', 'proxy-timing.log', 'auth-proxy-meta.log'):
                    if (guard / name).is_file():
                        shutil.copyfile(guard / name, destination / name)
                        if name == 'proxy-phases.log' and isolation['safe']:
                            evidence_sources['host'] = destination / name
        try:
            try:
                teardown()
            finally:
                copy_evidence()
        except Exception:
            if timeout_failure is None:
                raise
            timeout_failure.add_note('CID secondary failure during teardown or evidence copy')
    if not isolation.get('safe'):
        raise UnsafeCaseFailure(isolation.get('failure_label', 'process-or-daemon-still-live'))
    # Reached only after safe teardown and the current attempt's evidence copy.
    evidence_sources['native'] = destination / 'fe35-cli-status.log'
    h.check(not diagnostic_overflow[0], 'diagnostic capacity retained')
    h.check(not thread.is_alive() and not errors, 'CID daemon completed: ' + repr(errors))
    h.check(result.exists() and result.read_text().strip() == '0', 'CID production-code assertions ' + case)
    trace = (guard / 'scan-events').read_text()
    h.check('CID_ASSERT_FAIL=' not in trace, 'all named CID assertions passed')
    if case == 'wifi_live_dmsdp_touch_eof':
        h.check('FE36_SAME_SESSION_MEDIA_EOF_CLEANUP_OK=1' in trace, 'same FE36 full media peer EOF cleanup')
        h.check('FE36_SAME_SESSION_SYNTHETIC_RESTORE_FENCE_OK=1' in trace, 'same FE36 held synthetic recovery fence')
    if case == 'wifi_live_dmsdp_touch_stop':
        h.check('FE36_SAME_SESSION_TOUCH_WIRE_STOP_OK=1' in trace, 'same FE36 native touch wire Stop marker')
    if case in ('wifi_live_dmsdp_pcm_stop', 'wifi_live_dmsdp_touch_stop'):
        h.check('FE36_SAME_SESSION_PCM_RENDER_STOP_OK=1' in trace, 'same FE36 native PCM render and Stop evidence')
    if case in ('wifi_live_dmsdp_video_stop', 'wifi_live_dmsdp_pcm_stop', 'wifi_live_dmsdp_touch_stop'):
        h.check('FE36_SAME_SESSION_VIDEO_DECODE_ENQUEUE_STOP_OK=1' in trace,
                'same FE36 native decode enqueue and Stop evidence')
    expected_cleanup_facts = {
        'auth_disconnect': (1, 1, 0, 0, 1, 1, 1, 1, 1, 0),
        'auth_cid_close_failure': (0, 1, 0, 0, 1, 1, 0, 1, 0, 5),
        'auth_listener_barrier_failure': (0, 1, 0, 0, 1, 1, 0, 1, 1, 3),
        'control_cid_close_failure': (0, 1, 0, 0, 1, 1, 0, 1, 1, 7),
        'final_cleanup_barrier_failure': (0, 1, 0, 0, 1, 1, 1, 1, 1, 10),
    }
    if case in expected_cleanup_facts:
        status = guard / 'fe35-cli-status.log'
        h.check(status.is_file(), 'auth disconnect native status retained')
        facts = re.findall(r'^BTSTACK_FE35_INBOUND_CLEANUP_FACTS=(\d+),(\d+),(\d+),(\d+),(\d+),(\d+),(\d+),(\d+),(\d+),(\d+)$',
                           status.read_text(errors='replace'), re.MULTILINE)
        h.check(len(facts) == 1, 'one final native cleanup predicate')
        h.check(tuple(map(int, facts[0])) == expected_cleanup_facts[case],
                'native cleanup evidence matches injected case')
        completion = re.findall(r'^CID_COMPLETION=(\d+),(\d+),(\d+),(\d+)$', trace, re.MULTILINE)
        h.check(len(completion) == 1, 'one typed auth disconnect completion')
        returned, confirmed, status_code, delegated = map(int, completion[0])
        h.check(returned == 1 and status_code == 1, 'auth disconnect remains a protocol failure')
        expected_cleanup = expected_cleanup_facts[case][0] == 1
        h.check(bool(confirmed) == expected_cleanup, 'typed cleanup matches independent native predicate')
        h.check(bool(delegated) == (not expected_cleanup), 'guard delegation follows native cleanup certainty')
    boundary = case in ('success', 'wifi_success', 'wifi_pending', 'wifi_duplicate', 'wifi_cleanup_failure')
    h.check(trace.count('TRUSTED_KEY_CALLBACK') == int(boundary), 'only bounded-auth or owned TCP boundary consumes key')
    h.check((guard / 'heartbeat').read_text() == 'POWER_DRIVER_OWNS_THIS\n', 'lease remains sole heartbeat owner')
    shutil.rmtree(guard)
    print('FE36_CID_TRANSPORT_AUTH_CASE_OK=' + case)


# Secondary evidence only. Both sources are bounded fixture logs; nothing from
# them is copied verbatim into the outcome or used to certify isolation.
OUTCOME_EVIDENCE_MAX_BYTES = 128 * 1024
OPEN_READ_ROW = re.compile(
    r'BTSTACK_FE35_OPEN_READ start_ms=([0-9]{1,19}) deadline_ms=([0-9]{1,19}) '
    r'end_ms=([0-9]{1,19}) attempts=([0-9]{1,2}) received=(0|-1|-2) '
    r'subread=([1-3]) bytes=([0-9]{1,4}) wanted=([0-9]{1,4}) reason=([0-8]) '
    r'type=([0-9]{1,5}) event=([0-9]{1,3}) opened=([01])')


def decode_outcome_evidence(data):
    if len(data) <= OUTCOME_EVIDENCE_MAX_BYTES and data.endswith(b'\n'):
        try:
            return data.decode('ascii').replace('\r\n', '\n')[:-1].split('\n')
        except UnicodeError:
            pass
    return []


def outcome_evidence_lines(path):
    nonblock = getattr(os, 'O_NONBLOCK', 0)
    nofollow = getattr(os, 'O_NOFOLLOW', 0)
    if path is None or not nonblock or not nofollow:
        return []  # No portable blocking or symlink-following fallback.
    try:
        # Skip known nonregular objects before opening. Recheck the actual
        # descriptor: the pathname may change between lstat and open.
        if not stat.S_ISREG(os.lstat(path).st_mode):
            return []
        fd = os.open(path, os.O_RDONLY | nonblock | nofollow | getattr(os, 'O_NOCTTY', 0))
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= OUTCOME_EVIDENCE_MAX_BYTES:
                return []
            data = os.read(fd, OUTCOME_EVIDENCE_MAX_BYTES + 1)
            if len(data) != info.st_size:
                return []  # Short or changing log; do not classify a prefix.
        finally:
            os.close(fd)
    except (OSError, ValueError):
        return []
    return decode_outcome_evidence(data)


def classify_native_open_read(lines):
    rows = [line for line in lines if line.lstrip().startswith('BTSTACK_FE35_OPEN_READ')]
    match = OPEN_READ_ROW.fullmatch(rows[0]) if len(rows) == 1 else None
    if match is None:
        return 'unknown'
    start, deadline, end, attempts, received, subread, size, wanted, reason, kind, event, opened = (
        map(int, match.groups()))
    if not (0 < start <= end < 2**63 and start < deadline < 2**63 and 1 <= attempts <= 64):
        return 'unknown'
    # Match only the two observed shapes: validated open (stage 3/event 0x80),
    # or empty transport header with FE36_D_TIMEOUT (stage 1/reason 1).
    if (received, subread, size, wanted, reason, kind, event, opened) == (0, 3, 15, 15, 0, 4, 128, 1):
        return 'opened'
    if ((received, subread, size, wanted, reason, kind, event, opened) == (-1, 1, 0, 6, 1, 0, 0, 0)
            and end >= deadline):
        return 'empty-header-timeout'
    return 'unknown'


def classify_host_bridge_start(lines):
    advance = 'fragmented_phone_first_and_encrypted_request'
    markers = ('bridge_start', advance, 'daemon-finished')
    # Reject a suspect row even if an exact row for that marker also exists.
    marker_prefixes = tuple(marker.replace('-', '_') for marker in markers)
    if any(line.lstrip().lower().replace('-', '_').startswith(marker_prefixes)
           and line not in markers for line in lines):
        return 'unknown'
    if (lines.count('bridge_start') != 1 or lines.count('daemon-finished') != 1
            or any(line.lstrip().startswith('diagnostic-capacity-exceeded') for line in lines)):
        return 'unknown'
    # The launcher may return while the separate daemon is recording its phases.
    # Ignore that unrelated host marker, not the order of the daemon's tokens.
    if (lines.count('native-launch-returned') > 1
            or any(line != line.strip() for line in lines)):
        return 'unknown'
    lines = [line for line in lines if line != 'native-launch-returned']
    start = lines.index('bridge_start')
    finished = lines.index('daemon-finished')
    if finished != len(lines) - 1:
        return 'unknown'
    exceptions = [i for i, line in enumerate(lines) if line.lstrip().startswith('exception')]
    if exceptions == [start + 1] and finished == start + 2 and advance not in lines:
        return {
            'exception-AssertionError-assertion-bridge-start-transport': 'transport-assertion',
            'exception-AssertionError-assertion-bridge-start-frame': 'frame-assertion',
        }.get(lines[exceptions[0]], 'unknown')
    if not exceptions and lines.count(advance) == 1 and start < lines.index(advance) < finished:
        return 'assertions-cleared'
    return 'unknown'


def summarize_outcome_evidence(sources):
    # No timestamps, IDs, payloads or cross-clock comparison.
    return {
        'native_open_read': {'clock_domain': 'native-monotonic-unmapped',
                             'class': classify_native_open_read(outcome_evidence_lines(sources.get('native')))},
        'host_bridge_start': {'clock_domain': 'host-monotonic-unmapped',
                              'class': classify_host_bridge_start(outcome_evidence_lines(sources.get('host')))},
    }


def run_case(args, h, case):
    isolation = {'safe': False, 'process_exited': False, 'thread_stopped': False}
    outcome = 'unsafe'
    label = 'case-interrupted'
    exception = 'none'
    evidence_sources = {}
    failure = None
    guard_conflict = False
    try:
        _run_case(args, h, case, isolation, evidence_sources)
        outcome, label = 'passed', 'none'
        return True
    except Exception as error:
        guard_conflict = isinstance(error, PreexistingCaseDirectory)
        exception = safe_exception_name(error)
        if isinstance(error, UnsafeCaseFailure):
            label = error.label
        else:
            label = safe_label(str(error)) if isinstance(error, AssertionError) else 'case-exception'
        if isolation['safe'] and isinstance(error, AssertionError) and not isinstance(error, UnsafeCaseFailure):
            outcome = 'failed'
            failure = IsolatedCaseFailure(label, exception)
        else:
            failure = UnsafeCaseFailure(label)
        raise failure from error
    finally:
        destination = h.ROOT / 'artifacts/scan-owner/simulator-cases' / ('fe36-cid-' + case)
        try:
            if not guard_conflict:
                destination.mkdir(parents=True, exist_ok=True)
                (destination / 'case-outcome.json').write_text(json.dumps({
                    'case': case, 'outcome': outcome, 'label': label,
                    'exception': exception, 'isolation': isolation,
                    'outcome_evidence': summarize_outcome_evidence(evidence_sources)}, sort_keys=True) + '\n', encoding='ascii')
        except Exception:
            if failure is None or outcome == 'failed':
                raise  # Missing outcome evidence must not allow the matrix to continue.
            failure.add_note('CID secondary failure during outcome evidence write')


def run_all(args, harness, runner=None):
    test_nonzero_launch_with_fixture_files_remains_unsafe()
    print('FE36_LAUNCH_EVIDENCE_REGRESSION_OK=2;NONZERO_AND_UNCERTIFIED_REMAIN_UNSAFE')
    runner = run_case if runner is None else runner
    matrix = [{'case': case, 'outcome': 'unrun', 'label': 'not-started'}
              for case in CASES + WIFI_CASES + LIVE_CASES]
    destination = harness.ROOT / 'artifacts/scan-owner/simulator-cases'
    destination.mkdir(parents=True, exist_ok=True)
    try:
        for entry in matrix:
            try:
                if runner(args, harness, entry['case']) is not True:
                    raise UnsafeCaseFailure('missing-isolation-certificate')
                entry.update(outcome='passed', label='none')
            except IsolatedCaseFailure as error:
                entry.update(outcome='failed', label=error.label, exception=error.exception)
            except Exception as error:
                entry.update(outcome='unsafe', label=error.label if isinstance(error, UnsafeCaseFailure)
                             else 'setup-or-unproven-isolation', exception=safe_exception_name(error))
                break
    finally:
        (destination / 'fe36-matrix.json').write_text(json.dumps(matrix, indent=2) + '\n', encoding='ascii')
        for entry in matrix:
            print('FE36_CASE_OUTCOME=' + entry['case'] + ':' + entry['outcome'] + ':' + entry['label'])
    if any(entry['outcome'] != 'passed' for entry in matrix):
        raise AssertionError('FE36 matrix incomplete or failed; see fe36-matrix.json')
    print('FE36_CID_TRANSPORT_AUTH_CASES_OK=' + str(len(CASES)))
    print('FE36_NEARBY_TCP_TRANSPORT_CASES_OK=' + str(len(WIFI_CASES)))
    print('FE36_LIVE_TCP_CONTROL_CASES_OK=' + str(len(LIVE_CASES)))

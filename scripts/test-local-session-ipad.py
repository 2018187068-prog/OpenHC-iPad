"""Host-only archive mutations and real preprocessing of the candidate build gates."""
import importlib.util
import io
import os
from pathlib import Path
import plistlib
import shutil
import struct
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('candidate', ROOT / 'scripts/check-local-session-ipad-archive.py')
gate = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gate)


def fixture_macho(platform=2, library=None, imported=b'', slot=0):
    def path_command(cmd, prefix, path):
        size = (prefix + len(path) + 8) & ~7
        return (struct.pack('<3I', cmd, size, prefix).ljust(prefix, b'\0') + path).ljust(size, b'\0')

    commands = struct.pack('<6I', 0x32, 24, platform, 0xF0000, 0x120000, 0)
    commands += path_command(0xE, 12, b'/usr/lib/dyld')
    commands += path_command(0xC, 24, b'/System/Library/Frameworks/UIKit.framework/UIKit')
    count = 4
    if library:
        commands += path_command(0xC, 24, library)
        count += 1
    strings = b'OHCReceiverController\0OHCReceiverDelegate\0OHCLocalSessionService\0startReceiver\0stopReceiver\0' + imported
    # Synthetic signature structure only; it cannot satisfy codesign verification.
    blob = struct.pack('>7I', 0xFADE0CC0, 28, 1, slot, 20, 0xFADE0C02, 8)
    commands += struct.pack('<4I', 0x1D, 16, 32+len(commands)+16+len(strings), len(blob))
    return struct.pack('<8I', 0xFEEDFACF, 0x0100000C, 0, 2, count, len(commands), 0, 0) + commands + strings + blob


def fixture_deb(macho=None, *, extra_control=None, extra_data=None, info=None, metadata=None):
    def tar(entries):
        data = io.BytesIO()
        with tarfile.open(fileobj=data, mode='w:xz') as writer:
            for name, mode, content in entries:
                member = tarfile.TarInfo(name)
                member.mode = mode
                if content is None:
                    member.type = tarfile.DIRTYPE
                    writer.addfile(member)
                else:
                    member.size = len(content)
                    writer.addfile(member, io.BytesIO(content))
        return data.getvalue()

    def ar(name, content):
        return (name.ljust(16).encode() + b'0'.ljust(12) + b'0'.ljust(6)*2 + b'644'.ljust(8) +
                str(len(content)).ljust(10).encode() + b'`\n' + content + b'\n' * (len(content) % 2))

    controls = [('control', 0o644, metadata or (gate.TARGET / 'control').read_bytes())]
    if extra_control:
        controls.append(extra_control)
    paths = [(p, 0o755, None) for p in ('var', 'var/jb', 'var/jb/Applications', gate.APP)]
    paths.extend([(gate.APP+'/Info.plist', 0o644, plistlib.dumps(info or gate.INFO)),
                  (gate.APP+'/'+gate.EXE, 0o755, macho or fixture_macho())])
    if extra_data:
        paths.append(extra_data)
    return b'!<arch>\n' + ar('debian-binary', b'2.0\n') + ar('control.tar.xz', tar(controls)) + ar('data.tar.xz', tar(paths))


def check_fixtures():
    assert gate.check_deb(fixture_deb()) == fixture_macho()
    for name, raw in (
        ('MACH_IOS_15_DEVICE', fixture_deb(fixture_macho(platform=7))),
        ('MACH_DYLIB:', fixture_deb(fixture_macho(library=b'@rpath/libShared.dylib'))),
        ('MACH_FORBIDDEN_REFERENCE', fixture_deb(fixture_macho(imported=b'_socket\0'))),
        ('MACH_SIGNATURE_ENTITLEMENTS', fixture_deb(fixture_macho(slot=7))),
        ('CONTROL_SCRIPTS', fixture_deb(extra_control=('postinst', 0o755, b'#!/bin/sh\n'))),
        ('DATA_LAYOUT', fixture_deb(extra_data=('var/jb/usr/bin/shared', 0o755, b'unwanted'))),
        ('DATA_PLIST', fixture_deb(info={**gate.INFO, 'UIBackgroundModes': ['audio']})),
        ('DATA_PLIST', fixture_deb(info={**gate.INFO, 'CFBundleIdentifier': 'com.gcbond.openhc-local-session-candidate'})),
        ('CONTROL_IDENTITY', fixture_deb(metadata=(gate.TARGET/'control').read_bytes().replace(
            gate.PACKAGE.encode(), b'com.gcbond.openhc-scan-probe'))),
        ('CONTROL_FIELD:Replaces', fixture_deb(metadata=(gate.TARGET/'control').read_bytes() +
                                              b'Replaces: com.gcbond.openhc-scan-probe\n')),
    ):
        try:
            gate.check_deb(raw)
        except gate.archive.InvalidArchive as error:
            assert str(error).startswith(name), (name, error)
        else:
            raise AssertionError(name)
    print('LOCAL_SESSION_IPAD_ARCHIVE_FIXTURES_OK rejected=10 (synthetic, unsigned)')


def check_source():
    assert not (gate.TARGET/'layout').exists()
    assert {p.name for p in (gate.TARGET/'Resources').iterdir()} == {'Info.plist'}
    assert plistlib.loads((gate.TARGET/'Resources/Info.plist').read_bytes()) == gate.INFO
    gate.check_control((gate.TARGET/'control').read_bytes())
    recipe = (gate.TARGET/'Makefile').read_text().splitlines()
    assert [line for line in recipe if '_FILES =' in line] == [
        f'{gate.EXE}_FILES = main.m ../scan-ui/ReceiverController.m ../scan-ui/LocalSessionService.m']
    assert [line for line in recipe if '_FRAMEWORKS =' in line] == [
        f'{gate.EXE}_FRAMEWORKS = UIKit Foundation QuartzCore']
    production = (ROOT/'theos/scan-ui/Makefile').read_text()
    assert 'LocalSession' not in production and 'LOCAL_SESSION' not in production
    main = (gate.TARGET/'main.m').read_text()
    assert 'UIApplicationMain(argc, argv, nil, NSStringFromClass(OHCReceiverDelegate.class))' in main

    cc = ['zig', 'cc'] if shutil.which('zig') else ['clang']
    with tempfile.TemporaryDirectory(prefix='openhc-ipad-preprocess-') as tmp:
        stub = Path(tmp)
        for header in ('UIKit/UIKit.h', 'QuartzCore/QuartzCore.h', 'Foundation/Foundation.h',
                       'TargetConditionals.h', 'mach/mach.h'):
            path = stub/header
            path.parent.mkdir(exist_ok=True)
            path.touch()
        source = ROOT/'theos/scan-ui'
        define = '-DOPENHC_LOCAL_SESSION_DEVICE_CANDIDATE'
        device = ['-DTARGET_OS_IOS=1', '-D__arm64__=1']
        sim = ['-DTARGET_OS_IOS=1', '-DTARGET_OS_SIMULATOR=1']

        def pp(file, flags, ok=True):
            command = cc + ['-E', '-P', '-x', 'objective-c', '-U__arm64__', '-I', str(stub), *flags, str(file)]
            result = subprocess.run(command, capture_output=True, env={**os.environ, 'LC_ALL': 'C'}, timeout=60)
            assert (result.returncode == 0) == ok, (file, flags, result.stderr)
            return result.stdout

        controller = pp(source/'ReceiverController.m', [define, *device])
        for allowed in (b'@selector(startReceiver)', b'@selector(stopReceiver)', b'[_localSession issueForAttempt:attempt]',
                        b'controller->_attempt != attempt', b'setForeground:NO', b'[_localSession cancel]'):
            assert allowed in controller, allowed
        for forbidden in (b'OHCScanOwnerForeground', b'ohc_owner_fence', b'refreshHotspotReadiness', b'OHCScanQRCode',
                          b'primeOwnerSmoke', b'Hotspot:', b'queryProductionOwnerState'):
            assert forbidden not in controller, forbidden
        delegate = controller.split(b'@implementation OHCReceiverDelegate', 1)[1]
        assert b'[OHCReceiverController localSessionCandidate]' in delegate
        assert b'startReceiver' not in delegate and b'startLocalSession' not in delegate
        diagnostic = '-DOPENHC_MACH_RECEIPT_DEVICE_DIAGNOSTIC'
        binding = '-DOPENHC_MACH_RECEIPT_PLATFORM_BINDING'
        file = source/'ReceiverController.m'
        receipt = pp(file, [define, diagnostic, *device])
        for allowed in (b'action:@selector(startReceiver)', b'[self startMachReceipt]',
                        b'ohc_receipt_begin(&_receipt', b'ohc_receipt_poll(&controller->_receipt',
                        b'ohc_receipt_cancel(&_receipt', b'[controller revokeReceiptEndpoint]',
                        b'controller->_attempt != attempt', b'Mach receipt denied'):
            assert allowed in receipt, allowed
        for forbidden in (b'OHCScanOwnerForeground', b'OHCLocalSessionService',
                          b'ohc_platform_status_read_from_path', b'OHCConfigureReceiptEndpoint'):
            assert forbidden not in receipt, forbidden
        assert b'ohc_receipt_begin' not in controller
        bound = pp(file, [define, diagnostic, binding, *device])
        assert b'OHCConfigureReceiptEndpoint(self.controller)' in bound
        pp(file, [define, diagnostic, *sim], ok=False)
        pp(file, [define, diagnostic, *device, '-DOPENHC_RECEIVER_OWNER_SIM_FIXTURE'], ok=False)
        preflight = '-DOPENHC_MACH_RENDEZVOUS_PREFLIGHT'
        preflight_source = ROOT/'theos/mach-receipt-candidate'
        lookup = pp(file, [define, diagnostic, preflight, '-I', str(preflight_source), *device])
        for required in (b'bootstrap_look_up(bootstrap_port', b'controller->_attempt != attempt',
                         b'mach_port_deallocate(mach_task_self(), port)', b'Lookup send right revoked',
                         b'time_t clicked = time(', b'time_t started = time(', b'time_t returned = time(',
                         b'rpc=%lld..%lld'):
            assert required in lookup, required
        for forbidden in (b'ohc_receipt_begin(&_receipt', b'ohc_receipt_poll(&controller->_receipt',
                          b'Mach request observed', b'connectProductionWithCompletion', b'connectProductionWithStartCompletion'):
            assert forbidden not in lookup, forbidden
        header = source/'LocalSessionBuild.h'
        pp(header, ['-DOPENHC_LOCAL_SESSION_CANDIDATE', *sim])
        for flags in ([], [define, *sim], [define, '-DTARGET_OS_IOS=1'],
                      [define, *device, '-DTARGET_OS_MACCATALYST=1'],
                      [define, *device, '-DOPENHC_LOCAL_SESSION_CANDIDATE'],
                      [define, *device, '-DOPENHC_RECEIVER_OWNER_SIM_FIXTURE'],
                      ['-DOPENHC_LOCAL_SESSION_CANDIDATE', *device]):
            pp(header, flags, ok=False)
    print('LOCAL_SESSION_IPAD_SOURCE_GATE_OK (host preprocessing; not Apple compilation)')


if __name__ == '__main__':
    check_source()
    check_fixtures()

#!/usr/bin/env python3
"""Gate the standalone rootless iPad candidate; never install or run its binary."""
import argparse
import hashlib
import importlib.util
import pathlib
import plistlib
import re
import struct

ROOT = pathlib.Path(__file__).resolve().parents[1]
TARGET = ROOT / 'theos/local-session-ipad'
SPEC = importlib.util.spec_from_file_location(
    'archive_reader', ROOT / 'scripts/check-scan-demo-archive.py')
archive = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(archive)
require = archive.require

EXE = 'OpenHCLocalSessionIPad'
PACKAGE = 'com.gcbond.openhc-local-session-ipad'
VERSION = '0.1.0'
APP = f'var/jb/Applications/{EXE}.app'
DEB = f'{PACKAGE}_{VERSION}_iphoneos-arm64.deb'
INFO = {
    'CFBundleExecutable': EXE, 'CFBundleIdentifier': PACKAGE,
    'CFBundleName': 'OpenHC Local iPad', 'CFBundleDisplayName': 'OpenHC LOCAL TEST',
    'CFBundlePackageType': 'APPL', 'CFBundleVersion': '1',
    'CFBundleShortVersionString': VERSION, 'LSRequiresIPhoneOS': True,
    'MinimumOSVersion': '15.0', 'UIDeviceFamily': [2], 'UILaunchScreen': {},
}
FIELDS = {'Package': PACKAGE, 'Version': VERSION, 'Architecture': 'iphoneos-arm64',
          'Depends': 'firmware (>= 15.0)', 'Name': 'OpenHC Local iPad (TEST ONLY)'}
OPTIONAL_FIELDS = {'Section', 'Description', 'Maintainer', 'Author', 'Installed-Size', 'Priority'}
LIBS = {f'/System/Library/Frameworks/{name}.framework/{name}'
        for name in ('UIKit', 'Foundation', 'QuartzCore', 'CoreFoundation')}
LIBS |= {'/usr/lib/libSystem.B.dylib', '/usr/lib/libobjc.A.dylib'}
FORBIDDEN = re.compile(
    rb'OHCScanOwner|ohc_owner_|ohc_platform_|libopenhcplatform|/var/jb/|BTdaemon|BTstack|'
    rb'NSURLSession|NSURLConnection|NSXPC|CFSocket|CFMessagePort|CoreBluetooth|MobileWiFi|'
    rb'(?:^|\0)_(?:socket|socketpair|connect|accept|bind|listen|sendto|recvfrom|getaddrinfo|'
    rb'nw_[a-z_]+|xpc_[a-z_]+|bootstrap_[a-z_]+|dlopen|dlsym|posix_spawnp?|fork|execve|system)\0')


def check_control(raw):
    fields = {}
    for line in raw.decode('utf-8').splitlines():
        if line.startswith(' ') and 'Description' in fields:
            continue  # Debian long description, never a new field.
        key, sep, value = line.partition(': ')
        require(sep and key in FIELDS.keys() | OPTIONAL_FIELDS and key not in fields,
                'CONTROL_FIELD:'+key)
        fields[key] = value
    require(all(fields.get(key) == value for key, value in FIELDS.items()), 'CONTROL_IDENTITY')


def check_macho(raw):
    require(len(raw) >= 32, 'MACH_HEADER')
    magic, arch, subtype, kind, count, size, _, _ = struct.unpack_from('<8I', raw)
    require((magic, arch, subtype, kind) == (0xFEEDFACF, 0x0100000C, 0, 2), 'MACH_ARM64_EXECUTABLE')
    end = 32 + size
    require(end <= len(raw) and count <= size // 8, 'MACH_LOAD_BOUNDS')
    offset = 32
    builds = signatures = loaders = 0
    libs = set()
    for _ in range(count):
        require(offset + 8 <= end, 'MACH_LOAD_HEADER')
        cmd, size = struct.unpack_from('<2I', raw, offset)
        require(size >= 8 and size % 8 == 0 and offset + size <= end, 'MACH_LOAD_SIZE')
        command = raw[offset:offset+size]
        offset += size
        # Reject both rpath/DYLD environment and legacy platform commands.
        require(cmd not in (0x8000001C, 0x27, 0x24, 0x25, 0x2F, 0x30, 0x6, 0x7, 0x9), 'MACH_UNSAFE_LOAD')
        if cmd == 0x32:  # LC_BUILD_VERSION; 2 = iOS device, 7 = simulator.
            require(size >= 24 and struct.unpack_from('<2I', command, 8) == (2, 0xF0000), 'MACH_IOS_15_DEVICE')
            builds += 1
        if cmd == 0x1D:  # LC_CODE_SIGNATURE; cryptographic verification is a separate Apple gate.
            require(size == 16, 'MACH_SIGNATURE_COMMAND')
            start, length = struct.unpack_from('<2I', command, 8)
            require(length >= 12 and end <= start and start + length == len(raw), 'MACH_SIGNATURE_BOUNDS')
            magic, blob_size, slots = struct.unpack_from('>3I', raw, start)
            require(magic == 0xFADE0CC0 and 12 <= blob_size <= length and
                    0 < slots <= (blob_size - 12) // 8, 'MACH_SIGNATURE_SUPERBLOB')
            for i in range(slots):
                slot, at = struct.unpack_from('>2I', raw, start+12+i*8)
                require(slot not in (5, 7) and 12 + 8*slots <= at <= blob_size - 8,
                        'MACH_SIGNATURE_ENTITLEMENTS_OR_OFFSET')
                blob_magic = struct.unpack_from('>I', raw, start+at)[0]
                require(blob_magic not in (0xFADE7171, 0xFADE7172), 'MACH_SIGNATURE_ENTITLEMENTS')
            signatures += 1
        if cmd in (0xC, 0x80000018, 0x8000001F, 0x20, 0x80000023, 0xE):
            is_loader = cmd == 0xE
            minimum = 12 if is_loader else 24
            require(size >= minimum, 'MACH_DYLIB_LOAD')
            name_offset = struct.unpack_from('<I', command, 8)[0]
            require(minimum <= name_offset < size, 'MACH_DYLIB_OFFSET')
            name, sep, _ = command[name_offset:].partition(b'\0')
            lib = name.decode('ascii')
            if is_loader:
                require(sep and lib == '/usr/lib/dyld', 'MACH_DYLINKER')
                loaders += 1
            else:
                require(sep and lib in LIBS, 'MACH_DYLIB:'+lib)
                libs.add(lib)
    require(offset == end and builds == signatures == loaders == 1, 'MACH_LOAD_CONTRACT')
    require('/System/Library/Frameworks/UIKit.framework/UIKit' in libs, 'MACH_UIKIT')
    require(all(token in raw for token in (b'OHCReceiverController', b'OHCReceiverDelegate', b'OHCLocalSessionService',
                                           b'startReceiver\0', b'stopReceiver\0')), 'MACH_SHARED_RECEIVER')
    require(not FORBIDDEN.search(raw), 'MACH_FORBIDDEN_REFERENCE')


def check_deb(raw):
    control, data = archive.read_deb(raw)
    require(data.startswith(b'\xfd7zXZ\x00'), 'DATA_COMPRESSION_NOT_XZ')
    control = archive.read_tar(control)
    require(set(control) == {'control'}, 'CONTROL_SCRIPTS_OR_UNEXPECTED_FILES')
    member, payload = control['control']
    require(member.isreg() and member.mode == 0o644, 'CONTROL_MODE')
    check_control(payload)
    data = archive.read_tar(data)
    dirs = {'var', 'var/jb', 'var/jb/Applications', APP}
    info, binary = APP+'/Info.plist', APP+'/'+EXE
    require(set(data) == dirs | {info, binary}, 'DATA_LAYOUT')
    for name in dirs:
        require(data[name][0].isdir() and data[name][0].mode == 0o755, 'DATA_DIRECTORY:'+name)
    for name, mode in ((info, 0o644), (binary, 0o755)):
        require(data[name][0].isreg() and data[name][0].mode == mode, 'DATA_FILE:'+name)
    require(plistlib.loads(data[info][1]) == INFO, 'DATA_PLIST')
    check_macho(data[binary][1])
    return data[binary][1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('deb', type=pathlib.Path)
    parser.add_argument('--binary-out', type=pathlib.Path, help='write only the audited Mach-O for signature verification')
    args = parser.parse_args()
    require(args.deb.name == DEB, 'ARCHIVE_FILENAME')
    raw = args.deb.read_bytes()
    binary = check_deb(raw)
    if args.binary_out:
        with args.binary_out.open('xb') as out:
            out.write(binary)
    print(f'LOCAL_SESSION_IPAD_LAYOUT_MACHO_OK sha256={hashlib.sha256(raw).hexdigest()} (verify signature on Apple)')


if __name__ == '__main__':
    main()

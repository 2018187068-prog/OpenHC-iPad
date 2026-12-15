#!/usr/bin/env python3
"""Inspect the standalone package as data; encrypt exactly the bytes audited."""
import hashlib
import math
import io
import json
import os
from pathlib import Path, PurePosixPath
import plistlib
import re
import runpy
import struct
import subprocess
import tarfile
import tempfile

# Reuse the repository's ar/tar readers (root:root, no links, no duplicate paths).
archive = runpy.run_path(str(Path(__file__).with_name('check-scan-demo-archive.py')))
require = archive['require']
PACKAGE = {
    'Package': 'org.openhc.wifid-ap-read', 'Version': '0.1.0',
    'Architecture': 'iphoneos-arm64', 'Depends': 'firmware (>= 15.0), mobilesubstrate',
}
BASE = 'var/jb/Library/MobileSubstrate/DynamicLibraries/OpenHCAPRead'
DYLIB, PLIST, READER = BASE + '.dylib', BASE + '.plist', 'var/jb/usr/libexec/openhc-ap-read'
FILES = {DYLIB: 0o755, PLIST: 0o644, READER: 0o755}
DIRS = {str(p) for f in FILES for p in PurePosixPath(f).parents if str(p) != '.'}
LIBSYSTEM = '/usr/lib/libSystem.B.dylib'
RECIPIENT = Path('.github/openhc-demo-v1-recipient.agepub')
RECIPIENT_SHA256 = '72fcf3d29c7dba7e1c736afb8c80f51c34f637c039a46b45ba3f545d42136fbc'


def digest(data):
    return hashlib.sha256(data).hexdigest()


def output(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True).stdout.strip()


class UniqueKeys(dict):
    def __setitem__(self, key, value):
        require(key not in self, 'DUPLICATE_PLIST_KEY')
        super().__setitem__(key, value)


def read_deb(raw):
    require(raw.startswith(b'!<arch>\n'), 'DEB_AR_MAGIC')
    members = {}
    offset = 8
    while offset < len(raw):
        header = raw[offset:offset + 60]
        require(len(header) == 60 and header[58:60] == b'`\n', 'DEB_AR_HEADER')
        try:
            name = header[:16].decode('ascii').strip()
            size = int(header[48:58].decode('ascii').strip())
        except (UnicodeDecodeError, ValueError) as error:
            raise archive['InvalidArchive']('DEB_AR_HEADER_FIELD') from error
        if name.endswith('/'):
            name = name[:-1]
        require(name in {'debian-binary', 'control.tar.xz', 'data.tar.xz'}, 'DEB_AR_MEMBER_NAME')
        require(size >= 0 and offset + 60 + size <= len(raw), 'DEB_AR_BOUNDS')
        require(name not in members, 'DEB_AR_DUPLICATE')
        members[name] = raw[offset + 60:offset + 60 + size]
        next_offset = offset + 60 + size
        if size % 2:
            require(next_offset < len(raw) and raw[next_offset:next_offset + 1] == b'\n', 'DEB_AR_PADDING')
            next_offset += 1
        offset = next_offset
    require(offset == len(raw) and set(members) == {'debian-binary', 'control.tar.xz', 'data.tar.xz'},
            'DEB_AR_MEMBERS')
    require(members['debian-binary'] == b'2.0\n', 'DEB_VERSION')
    return members['control.tar.xz'], members['data.tar.xz']


def read_tar(raw):
    # Reject extension metadata that dpkg may interpret differently from tarfile.
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r:*') as tar:
        require(not tar.pax_headers, 'TAR_GLOBAL_PAX')
        require(all(not member.pax_headers for member in tar.getmembers()), 'TAR_PAX_METADATA')
    return archive['read_tar'](raw)


def audit_deb(raw):
    control, data = read_deb(raw)
    control = read_tar(control)
    require(set(control) == {'control'}, 'MAINTAINER_SCRIPT_OR_EXTRA_CONTROL_FILE')
    member, text = control['control']
    require(member.isreg() and member.mode == 0o644, 'CONTROL_MODE')
    fields = {}
    allowed = PACKAGE.keys() | {'Name', 'Description', 'Maintainer', 'Author', 'Section', 'Installed-Size'}
    for line in text.decode().splitlines():
        key, sep, value = line.partition(': ')
        require(sep and key in allowed and key not in fields, 'CONTROL_FIELD')
        fields[key] = value
    require(PACKAGE.items() <= fields.items(), 'PACKAGE_IDENTITY_OR_DEPENDENCIES')
    require(data.startswith(b'\xfd7zXZ\0'), 'DATA_NOT_XZ')
    data = read_tar(data)
    require(set(data) == DIRS | FILES.keys(), 'ROOTLESS_LAYOUT')
    for path in DIRS:
        member = data[path][0]
        require(member.isdir() and member.mode == 0o755, 'DIRECTORY_MODE')
    for path, mode in FILES.items():
        member = data[path][0]
        require(member.isreg() and member.mode == mode, 'FILE_TYPE_OR_MODE')
    plist = plistlib.loads(data[PLIST][1], dict_type=UniqueKeys)
    require(plist == {'Filter': {'Executables': ['wifid']}}, 'FILTER_SCOPE')
    return {path: data[path][1] for path in FILES}


def audit_signature(blob, code):
    # Package admission remains stricter than offline integrity verification.
    slots = verify_signature_integrity(blob, code)
    require(2 not in slots, 'CODE_DIRECTORY_SPECIAL_SLOTS')


def verify_signature_integrity(blob, code):
    """Verify the signed bytes and return the observed slots, not a trust decision."""
    # ldid -e alone cannot establish that a DER-only entitlement is absent.
    require(len(blob) >= 12, 'SIGNATURE_HEADER')
    magic, length, count = struct.unpack_from('>3I', blob)
    first = 12 + count * 8
    require(magic == 0xFADE0CC0 and first <= length <= len(blob), 'SIGNATURE_BOUNDS')
    require(not any(blob[length:]), 'SIGNATURE_PADDING')
    seen = set()
    requirements = None
    code_directories = []
    ranges = []
    for i in range(count):
        slot, at = struct.unpack_from('>2I', blob, 12 + i * 8)
        require(slot not in seen and first <= at <= length - 8, 'SIGNATURE_INDEX')
        seen.add(slot)
        magic, size = struct.unpack_from('>2I', blob, at)
        require(8 <= size <= length - at, 'SIGNATURE_SLOT_BOUNDS')
        ranges.append((at, at + size))
        require(slot not in (5, 7, 0x10000) and magic not in (0xFADE7171, 0xFADE7172, 0xFADE0B01),
                'ENTITLEMENTS_OR_CMS')
        if slot == 2 or magic == 0xFADE0C01:
            requirements = blob[at:at + size]
            require(slot == 2 and requirements == struct.pack('>3I', 0xFADE0C01, 12, 0),
                    'REQUIREMENTS_CONTENT')
        if magic == 0xFADE0C02:
            code_directories.append((slot, blob[at:at + size]))
    require(0 in seen and any(slot == 0 for slot, _ in code_directories), 'MISSING_CODE_DIRECTORY')
    ranges.sort()
    require(all(a[1] <= b[0] for a, b in zip(ranges, ranges[1:])), 'SIGNATURE_OVERLAP')
    for slot, directory in code_directories:
        audit_code_directory(directory, code, requirements)
    return frozenset(seen)


def audit_code_directory(directory, code, requirements=None):
    require(len(directory) >= 44, 'CODE_DIRECTORY')
    magic, length, version, flags = struct.unpack_from('>4I', directory)
    require(magic == 0xFADE0C02 and length == len(directory) and version >= 0x20001, 'CODE_DIRECTORY_HEADER')
    # XNU cs_blobs.h: each revision extends the fixed CodeDirectory header.
    header_sizes = ((0x20001, 44), (0x20100, 48), (0x20200, 52), (0x20300, 64),
                    (0x20400, 88), (0x20500, 96), (0x20600, 108))
    header_size = max(size for rev, size in header_sizes if version >= rev)
    require(length >= header_size, 'CODE_DIRECTORY_HEADER')
    require(flags & 0x2, 'SIGNATURE_NOT_ADHOC')
    hash_offset, ident_offset, special_slots, code_slots, code_limit = struct.unpack_from('>5I', directory, 16)
    hash_size, hash_type, _, page_size = struct.unpack_from('>4B', directory, 36)
    require(0 < hash_size <= 48 and hash_type in (1, 2, 3, 4), 'CODE_DIRECTORY_HASH_TYPE')
    hash_name = {1: 'sha1', 2: 'sha256', 3: 'sha256', 4: 'sha384'}[hash_type]
    digest_size = {'sha1': 20, 'sha256': 32, 'sha384': 48}[hash_name]
    require(hash_size == (20 if hash_type == 3 else digest_size), 'CODE_DIRECTORY_HASH_SIZE')
    # Security's signingLimit() uses a nonzero extended limit. Do not allow
    # the two lengths to describe different signed ranges.
    limit64 = struct.unpack_from('>Q', directory, 56)[0] if version >= 0x20300 else 0
    if code_limit == 0xffffffff:
        require(limit64 != 0, 'CODE_LIMIT_64')
        code_limit = limit64
    else:
        require(limit64 in (0, code_limit), 'CODE_LIMIT_64')
    # The code limit is in the Mach-O; the hash offset is in this directory.
    require(0 < code_limit == len(code), 'CODE_LIMIT')
    require(special_slots == (2 if requirements is not None else 0), 'CODE_DIRECTORY_SPECIAL_SLOTS')
    hash_start = hash_offset - special_slots * hash_size
    require(header_size <= hash_start <= hash_offset <= length, 'CODE_DIRECTORY_HASH_OFFSET')
    require(header_size <= ident_offset < hash_start and directory.find(b'\0', ident_offset, hash_start) >= 0,
            'CODE_DIRECTORY_IDENTIFIER')
    require(page_size <= 30, 'CODE_DIRECTORY_PAGE_SIZE')
    if version >= 0x20100:
        require(struct.unpack_from('>I', directory, 44)[0] == 0, 'CODE_DIRECTORY_SCATTER')
    page_bytes = (1 << page_size) if page_size else max(code_limit, 1)
    expected_slots = math.ceil(code_limit / page_bytes)
    require(code_slots == expected_slots and hash_offset + code_slots * hash_size <= length,
            'CODE_DIRECTORY_SLOT_COUNT')
    if requirements is not None:
        # Special slots precede code page zero, in reverse order: -2, -1.
        expected = hashlib.new(hash_name, requirements).digest()[:hash_size]
        require(directory[hash_start:hash_start + hash_size] == expected, 'REQUIREMENTS_HASH')
        require(not any(directory[hash_start + hash_size:hash_offset]), 'UNEXPECTED_INFO_HASH')
    for index in range(code_slots):
        page = code[index * page_bytes:min((index + 1) * page_bytes, code_limit)]
        expected = hashlib.new(hash_name, page).digest()[:hash_size]
        actual = directory[hash_offset + index * hash_size:hash_offset + (index + 1) * hash_size]
        require(actual == expected, 'CODE_PAGE_HASH')


def audit_macho(path, raw, temp):
    dylib = path == DYLIB
    magic, cpu, subtype, kind, count, size, _, _ = struct.unpack_from('<8I', raw)
    require((magic, cpu, subtype, kind) == (0xFEEDFACF, 0x0100000C, 0, 6 if dylib else 2),
            'EXPECTED_THIN_ARM64_DYLIB_OR_READER')
    offset, end = 32, 32 + size
    require(end <= len(raw) and count <= size // 8, 'LOAD_COMMAND_BOUNDS')
    builds = signatures = 0
    dylib_ids, loaders = [], []
    for _ in range(count):
        cmd, size = struct.unpack_from('<2I', raw, offset)
        require(size >= 8 and not size % 8 and offset + size <= end, 'LOAD_COMMAND_SIZE')
        # An extra load must not masquerade as the first (install-name) otool row.
        if cmd in (0xD, 0xE):  # LC_ID_DYLIB, LC_LOAD_DYLINKER
            start = struct.unpack_from('<I', raw, offset + 8)[0]
            require((24 if cmd == 0xD else 12) <= start < size, 'LOAD_NAME_OFFSET')
            name, nul, _ = raw[offset + start:offset + size].partition(b'\0')
            require(nul, 'LOAD_NAME_TERMINATOR')
            (dylib_ids if cmd == 0xD else loaders).append(name)
        if cmd == 0x32:  # LC_BUILD_VERSION: iOS device, minimum 15.0
            require(size >= 24 and struct.unpack_from('<2I', raw, offset + 8) == (2, 0xF0000), 'IOS_DEVICE')
            builds += 1
        if cmd == 0x1D:  # LC_CODE_SIGNATURE
            require(size == 16, 'SIGNATURE_COMMAND')
            at, length = struct.unpack_from('<2I', raw, offset + 8)
            require(at >= end and at + length <= len(raw), 'SIGNATURE_RANGE')
            audit_signature(raw[at:at + length], raw[:at])
            signatures += 1
        offset += size
    require(offset == end and builds == signatures == 1, 'MACHO_LOAD_CONTRACT')
    require(dylib_ids == ([b'@rpath/OpenHCAPRead.dylib'] if dylib else []), 'DYLIB_ID')
    require(loaders == ([] if dylib else [b'/usr/lib/dyld']), 'DYNAMIC_LOADER')
    require(b'fixture' not in raw.lower() and b'AP_READ_SYNTHETIC' not in raw, 'FIXTURE_MARKER')
    binary = temp / PurePosixPath(path).name
    binary.write_bytes(raw)
    require(not output('ldid', '-e', binary), 'LDID_ENTITLEMENTS')
    # otool lists LC_ID_DYLIB first for a dylib, then all its linked libraries.
    lines = output('xcrun', 'otool', '-L', binary).splitlines()
    names = [line.strip().rpartition(' (compatibility version ')[0] for line in lines[1:]]
    expected = ['@rpath/OpenHCAPRead.dylib', LIBSYSTEM] if dylib else [LIBSYSTEM]
    require(names == expected, 'MACHO_DEPENDENCIES:' + path)
    imports = set(output('xcrun', 'nm', '-uj', binary).splitlines())
    require(not any('fixture' in name.lower() for name in imports), 'FIXTURE_IMPORT')
    if dylib:
        require({'_ioctl', '_if_nametoindex'} <= imports, 'MISSING_PRODUCTION_PROBE')
    else:
        require('_connect' in imports and b'AP_READ_V1 status=' in raw, 'MISSING_FIXED_READER')
    return {'dependencies': names[int(dylib):], 'imports': sorted(imports), 'entitlements': []}


def deliver(temp, age, package, manifest):
    recipient = RECIPIENT.read_bytes().strip()
    require(digest(recipient) == RECIPIENT_SHA256 and recipient.startswith(b'age1pq1'), 'RECIPIENT')
    bundle = io.BytesIO()
    with tarfile.open(fileobj=bundle, mode='w') as tar:
        for name, data in [('package.deb', package), ('manifest.json', manifest)]:
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(data), 0o600
            tar.addfile(info, io.BytesIO(data))
    encrypted = subprocess.run([age, '--encrypt', '--recipients-file', RECIPIENT],
                               input=bundle.getvalue(), capture_output=True, check=True).stdout
    require(encrypted.startswith(b'age-encryption.org/v1\n'), 'MISSING_CIPHERTEXT')
    out = temp / 'ap-read-delivery'
    out.mkdir()
    (out / 'candidate.tar.age').write_bytes(encrypted)
    (out / 'summary.txt').write_text(
        'Standalone package audit passed; no device checks.\n\n'
        f'Source SHA: {os.environ["GITHUB_SHA"]}\n\nDEB SHA-256: {digest(package)}\n\n'
        f'Manifest SHA-256: {digest(manifest)}\n\nCiphertext SHA-256: {digest(encrypted)}\n',
        encoding='ascii')


def main():
    sha = os.environ['GITHUB_SHA']
    require(re.fullmatch('[0-9a-f]{40}', sha) and output('git', 'rev-parse', 'HEAD') == sha, 'SOURCE_SHA')
    subprocess.run(['git', 'diff', '--exit-code', '--quiet', 'HEAD', '--'], check=True)
    temp = Path(os.environ['RUNNER_TEMP'])
    age = temp / 'age/age'
    packages = Path('theos/wifid-ap-read-plugin/packages')
    candidates = list(packages.glob('*.deb'))
    require(not packages.is_symlink() and len(candidates) == 1, 'EXPECTED_ONE_DEB')
    deb = candidates[0]
    require(deb.is_file() and not deb.is_symlink(), 'DEB_TYPE')
    package = deb.read_bytes()
    data = audit_deb(package)
    with tempfile.TemporaryDirectory(dir=temp) as work:
        work = Path(work)
        snapshot = work / 'candidate.deb'
        snapshot.write_bytes(package)
        for key, value in PACKAGE.items():
            require(output('dpkg-deb', '-f', snapshot, key) == value, 'DPKG_FIELD:' + key)
        extracted = work / 'dpkg-extracted'
        extracted.mkdir()
        subprocess.run(['dpkg-deb', '-x', snapshot, extracted], check=True, capture_output=True)
        extracted_paths = {p.relative_to(extracted).as_posix() for p in extracted.rglob('*')}
        expected_paths = set(DIRS) | set(FILES)
        require(extracted_paths == expected_paths, 'DPKG_DATA_LAYOUT')
        for path, mode in {**{p: 0o755 for p in DIRS}, **FILES}.items():
            item = extracted / path
            require(not item.is_symlink() and item.stat().st_mode & 0o777 == mode, 'DPKG_DATA_MODE:' + path)
            if path in FILES:
                require(item.read_bytes() == data[path], 'DPKG_DATA_CONTENT:' + path)
        binaries = {path: audit_macho(path, data[path], work) for path in (DYLIB, READER)}
    tools = {
        'xcode': output('xcodebuild', '-version'), 'iphoneos': output('xcrun', '--sdk', 'iphoneos', '--show-sdk-version'),
        'clang': output('xcrun', 'clang', '--version').splitlines()[0],
        'theos_sha': output('git', '-C', os.environ['THEOS'], 'rev-parse', 'HEAD'),
        'ldid': output('brew', 'list', '--versions', 'ldid'),
        'dpkg-deb': output('dpkg-deb', '--version').splitlines()[0], 'age': output(age, '--version'),
    }
    require(all(tools.values()), 'TOOL_VERSIONS')
    manifest = {'source_sha': sha, 'tools': tools, 'package': PACKAGE, 'package_sha256': digest(package),
                'files': {path: digest(raw) for path, raw in data.items()}, 'binaries': binaries}
    deliver(temp, age, package, json.dumps(manifest, sort_keys=True, indent=2).encode())


if __name__ == '__main__':
    main()

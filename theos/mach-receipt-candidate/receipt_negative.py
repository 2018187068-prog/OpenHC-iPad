#!/usr/bin/env python3
"""Build or independently audit one signature-only negative of the 47489091412 DEB."""
import argparse
import hashlib
import importlib.util
import io
import lzma
import os
from pathlib import Path
import struct
import subprocess
import tarfile
import tempfile

import receipt_identity_policy as policy

SPEC = importlib.util.spec_from_file_location('layout', policy.HERE / 'audit-rendezvous.py')
layout = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(layout)
archive = layout.archive
BASELINE = '674cd736f6213888f6126fff4779a93e527c50ffeef4c642f3df2071ca88a120'
PUBLIC_KEY_SHA256 = 'e7a5e39fd471ae93752ccfd9018e8185d45205fc15b416860366f91e13b8b046'
# Equal-length identifiers keep the signature allocation and every non-signature
# byte fixed. Reject signer versions that change any of those bytes.
ROLES = {'app': (policy.APP, 'XpenHCMachPortTest', 8),
         'responder': (policy.RESPONDER, 'xesponder', 28)}
require = policy.require


def original(path):
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == BASELINE, 'BASELINE_SHA256_MISMATCH')
    layout.audit(raw, identity=True)
    return raw


def signature_offset(raw):
    magic, cpu, _, kind, count, size = struct.unpack_from('<6I', raw)
    require(magic == 0xfeedfacf and cpu == 0x100000c and kind == 2 and 32 + size <= len(raw),
            'EXPECTED_THIN_ARM64_EXECUTABLE')
    at, signatures = 32, []
    for _ in range(count):
        command, width = struct.unpack_from('<II', raw, at)
        require(8 <= width <= 32 + size - at, 'LOAD_COMMAND_BOUNDS')
        if command == 0x1d:
            require(width == 16, 'SIGNATURE_COMMAND_SIZE')
            signatures.append(struct.unpack_from('<II', raw, at + 8))
        at += width
    require(at == 32 + size and len(signatures) == 1, 'EXPECTED_ONE_SIGNATURE_COMMAND')
    start, length = signatures[0]
    require(at <= start < len(raw) and start + length == len(raw), 'SIGNATURE_NOT_AT_EOF')
    return start


def verify_bytes(before, after):
    start = signature_offset(before)
    require(len(before) == len(after) and after[:start] == before[:start], 'NON_SIGNATURE_BYTES_CHANGED')
    require(before[start:] != after[start:], 'SIGNATURE_NOT_CHANGED')


def compare(baseline, control, role):
    layout.audit(control, identity=True)
    ctl, data = archive.read_deb(baseline)
    other_ctl, other_data = archive.read_deb(control)
    require(ctl == other_ctl, 'CONTROL_ARCHIVE_CHANGED')
    exact, changed = archive.read_tar(data), archive.read_tar(other_data)
    require(exact.keys() == changed.keys(), 'PAYLOAD_PATHS_CHANGED')
    target, _, _ = ROLES[role]
    fields = ('name', 'type', 'uid', 'gid', 'mode', 'size', 'mtime', 'uname', 'gname')
    for path, (member, content) in exact.items():
        other, blob = changed[path]
        require(all(getattr(member, f) == getattr(other, f) for f in fields), f'METADATA_CHANGED:{path}')
        if path == target:
            verify_bytes(content, blob)
        else:
            require(content == blob, f'UNEXPECTED_PAYLOAD_CHANGE:{path}')
    return changed[target][1], exact[policy.POLICY][1]


def repack(baseline, target, blob):
    control, data = archive.read_deb(baseline)
    updated = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:xz') as src, \
         tarfile.open(fileobj=updated, mode='w', format=tarfile.GNU_FORMAT) as output:
        for item in src:
            if item.isreg():
                payload = blob if item.name.removeprefix('./') == target else src.extractfile(item).read()
                require(item.size == len(payload), 'MEMBER_SIZE_CHANGED')
                output.addfile(item, io.BytesIO(payload))
            else:
                output.addfile(item)

    def member(name, payload):
        return (f'{name:16}{0:12}{0:6}{0:6}{"100644":8}{len(payload):10}`\n'.encode() + payload +
                (b'\n' if len(payload) % 2 else b''))

    return (b'!<arch>\n' + member('debian-binary', b'2.0\n') + member('control.tar.xz', control) +
            member('data.tar.xz', lzma.compress(updated.getvalue())))


def verify_role(key, executable, identifier, pair, pin_offset):
    result = subprocess.run([os.environ['CANDIDATE_LDID'], '-h', str(executable)],
                            capture_output=True, text=True, check=True)
    report = result.stdout + '\n' + result.stderr
    require([line for line in report.splitlines() if line.startswith('Identifier=')] ==
            [f'Identifier={identifier}'], 'CONTROL_IDENTIFIER')
    require('flags=0x2(adhoc)' in report and 'TeamIdentifier=not set' in report, 'CONTROL_SIGNING_FLAGS')
    actual = policy.digest(key, executable)
    require(actual not in (pair[8:28], pair[28:48]), 'CONTROL_CDHASH_STILL_PINNED')
    subprocess.run(['codesign', '--verify', '--strict', '--test-requirement',
                    f'=identifier "{identifier}"', str(executable)], check=True)
    for args in ([os.environ['CANDIDATE_LDID'], '-e'], ['codesign', '--display', '--entitlements', '-']):
        require(not subprocess.run([*args, str(executable)], capture_output=True, check=True).stdout,
                'CONTROL_ENTITLEMENTS_PRESENT')
    print(f'NEGATIVE_ROLE_CDHASH pinned={pair[pin_offset:pin_offset + 20].hex()} control={actual.hex()}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('make', 'audit'))
    parser.add_argument('role', choices=ROLES)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('control', type=Path)
    parser.add_argument('public_key', type=Path)
    args = parser.parse_args()
    target, identifier, pin_offset = ROLES[args.role]
    baseline = original(args.baseline)
    require(hashlib.sha256(args.public_key.read_bytes()).hexdigest() == PUBLIC_KEY_SHA256,
            'REVIEWED_RELEASE_PUBLIC_KEY_SHA256_MISMATCH')
    # Authenticate the baseline's two role pins and key before accepting a delta.
    original_payload = layout.audit(baseline, identity=True)
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        for name, data in original_payload.items():
            (tmp / name).write_bytes(data)
        pair = policy.pins(*(policy.digest(args.public_key, tmp / name)
                             for name in ('OpenHCMachPortTest', 'responder')))
        signed = original_payload['identity.policy']
        policy.verify(args.public_key, signed[:48], signed[48:], pair)
        binary = tmp / Path(target).name
        if args.mode == 'make':
            require(not os.path.lexists(args.control), 'CONTROL_OUTPUT_MUST_NOT_EXIST')
            subprocess.run([os.environ['CANDIDATE_LDID'], '-S', '-Cadhoc', f'-I{identifier}', str(binary)], check=True)
            control = repack(baseline, target, binary.read_bytes())
        else:
            control = args.control.read_bytes()
        blob, signed = compare(baseline, control, args.role)
        binary.write_bytes(blob)
        verify_role(args.public_key, binary, identifier, signed, pin_offset)
        if args.mode == 'make':
            policy.new_file(args.control, control)
    print(f'NEGATIVE_SIGNATURE_ONLY_OK role={args.role} baseline={BASELINE} '
          f'control={hashlib.sha256(control).hexdigest()}')


if __name__ == '__main__':
    main()

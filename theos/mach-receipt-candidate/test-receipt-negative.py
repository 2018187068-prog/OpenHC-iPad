#!/usr/bin/env python3
"""Host delta-gate regression using the pinned original DEB, never signs a control."""
import hashlib
import struct
import sys
from pathlib import Path

import receipt_negative as negative


def main():
    baseline = negative.original(Path(sys.argv[1]))
    _, data = negative.archive.read_deb(baseline)
    files = negative.archive.read_tar(data)
    signed = files[negative.policy.POLICY][1]
    key = negative.policy.HERE / 'ReceiptIdentityRelease02.pem'
    assert hashlib.sha256(key.read_bytes()).hexdigest() == negative.PUBLIC_KEY_SHA256
    negative.policy.verify(key, signed[:48], signed[48:], signed[:48])
    for role, (target, _, pin) in negative.ROLES.items():
        content = files[target][1]
        start = negative.signature_offset(content)
        # The archived binary's one SHA-256 CodeDirectory is the manifest pin.
        slot, offset = struct.unpack_from('>II', content, start + 12)
        magic, size = struct.unpack_from('>II', content, start + offset)
        assert slot == 0 and magic == 0xfade0c02 and content[start + offset + 37] == 2
        assert hashlib.sha256(content[start + offset:start + offset + size]).digest()[:20] == signed[pin:pin + 20]

        # Deliberately not a valid signature. Exercise only byte/layout checks.
        mutated = content[:-1] + bytes([content[-1] ^ 1])
        control = negative.repack(baseline, target, mutated)
        assert negative.compare(baseline, control, role) == (mutated, signed)
        wrong_role = next(r for r in negative.ROLES if r != role)
        corrupt_code = bytes([content[0] ^ 1]) + mutated[1:]
        tampered_policy = signed[:-1] + bytes([signed[-1] ^ 1])
        for case, requested_role, expected in (
            (baseline, role, 'SIGNATURE_NOT_CHANGED'),
            (control, wrong_role, ('UNEXPECTED_PAYLOAD_CHANGE', 'SIGNATURE_NOT_CHANGED')),
            (negative.repack(baseline, target, corrupt_code), role, 'NON_SIGNATURE_BYTES_CHANGED'),
            (negative.repack(control, negative.policy.POLICY, tampered_policy), role, 'UNEXPECTED_PAYLOAD_CHANGE'),
        ):
            try:
                negative.compare(baseline, case, requested_role)
            except ValueError as e:
                expected = (expected,) if isinstance(expected, str) else expected
                assert any(key in str(e) for key in expected), e
            else:
                raise AssertionError(f'{role}: accepted invalid delta: {expected}')
    print('BASELINE_CDHASH_AND_SIGNATURE_DELTA_GATES_OK (no signed controls)')


if __name__ == '__main__':
    main()

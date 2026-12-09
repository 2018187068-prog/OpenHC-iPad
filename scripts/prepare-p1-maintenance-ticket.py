"""Produce only the unsigned OHCMT001 body for an independently approved review."""
import argparse
from pathlib import Path
import re
import struct


CLOCK = re.compile(
    r'BOOT=([0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}) '
    r'MONOTONIC_MS=([0-9]{1,20}) POLICY_SHA256=([0-9a-f]{64})'
)
DIGEST = re.compile('[0-9a-fA-F]{64}')


def make_body(clock, journal_digest, window_ms):
    match = CLOCK.fullmatch(clock.strip())
    if not match or not DIGEST.fullmatch(journal_digest):
        raise ValueError('Expected one Launcher clock line and the approved evidence SHA-256')
    boot, tick, policy_digest = match.groups()
    tick = int(tick)
    policy = bytes.fromhex(policy_digest)
    journal = bytes.fromhex(journal_digest)
    if (not any(policy) or not any(journal) or not 0 < window_ms <= 120_000
            or tick + window_ms >= 1 << 64):
        raise ValueError('Invalid digest or monotonic approval interval')
    return b'OHCMT001' + policy + journal + boot.encode('ascii') + struct.pack('>QQ', tick, tick + window_ms)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--clock', type=Path, required=True, help='Launcher --maintenance-clock output file')
    evidence = parser.add_mutually_exclusive_group(required=True)
    evidence.add_argument('--original-journal-sha256')
    evidence.add_argument('--arm-retry-evidence-sha256', help='SHA-256 of the OHCARM01 evidence bundle')
    evidence.add_argument('--post-release-evidence-sha256', help='SHA-256 of the OHCPOST1 evidence bundle')
    parser.add_argument('--window-ms', type=int, default=120_000)
    parser.add_argument('--output', type=Path, required=True, help='New unsigned binary body')
    args = parser.parse_args()
    try:
        digest = next(value for value in (args.original_journal_sha256, args.arm_retry_evidence_sha256,
                                         args.post_release_evidence_sha256) if value is not None)
        body = make_body(args.clock.read_text(encoding='ascii'), digest, args.window_ms)
        with args.output.open('xb') as output:
            output.write(body)
    except (OSError, ValueError) as error:
        parser.error(str(error))


if __name__ == '__main__':
    main()

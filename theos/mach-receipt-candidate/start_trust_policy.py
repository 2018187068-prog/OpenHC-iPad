#!/usr/bin/env python3
"""Prepare independently signed, deployment-specific Start image pins."""
import argparse
from pathlib import Path
import subprocess
import tempfile

from receipt_identity_policy import digest, new_file, public_point, require

ROLES = ('ui', 'issuer', 'launcher', 'guard', 'owner', 'observer', 'btdaemon')
TAG = b'OHCST001'
KEY_TAG = b'OHCSTKEY'


def policy_body(epoch, hashes, config_digest=None, presentation=None):
    require(0 < epoch < 2**64, 'Expected positive uint64 deployment epoch')
    require(len(hashes) == len(ROLES) == len(set(hashes)) and
            all(len(pin) == 20 and any(pin) for pin in hashes), 'Invalid or duplicate Start role CDHash')
    body = epoch.to_bytes(8, 'big') + b''.join(hashes)
    if config_digest is None:
        require(presentation is None, 'Presentation requires receiver configuration')
        return TAG + body
    require(len(config_digest) == 32 and any(config_digest), 'Expected nonzero SHA-256 configuration digest')
    if presentation is None:
        return b'OHCST002' + body + config_digest
    peer, profile, width, height = presentation
    require(all(len(pin) == 32 and any(pin) for pin in (peer, profile)), 'Invalid media commitment')
    require(all(0 < size <= 4096 for size in (width, height)), 'Invalid video dimensions')
    return (b'OHCST003' + body + config_digest + peer + profile +
            width.to_bytes(2, 'big') + height.to_bytes(2, 'big'))


def verifier_pin(key, epoch):
    require(0 < epoch < 2**64, 'Expected positive uint64 deployment epoch')
    return KEY_TAG + epoch.to_bytes(8, 'big') + public_point(key)


def header(key, epoch):
    pin = verifier_pin(key, epoch)
    encoded = ', '.join(f'0x{x:02x}' for x in pin)
    return ('static const unsigned char ohc_start_trust_verifier_pin[81] = { '
            f'{encoded} }};\n').encode()


def audit_verifier_pin(key, epoch, binary):
    require(verifier_pin(key, epoch) in binary.read_bytes(),
            f'Missing embedded Start verifier key and epoch in {binary.name}')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    modes = p.add_subparsers(dest='mode', required=True)
    for mode in ('header', 'prepare', 'seal'):
        sub = modes.add_parser(mode)
        sub.add_argument('public_key', type=Path)
        sub.add_argument('epoch', type=int)
        sub.add_argument('output', type=Path)
        if mode != 'header':
            sub.add_argument('--receiver-config-sha256', help='Approved receiver asset digest as 64 hexadecimal digits')
            sub.add_argument('--presentation', nargs=4, metavar=('PEER_SHA256', 'PROFILE_SHA256', 'WIDTH', 'HEIGHT'),
                             help='Media binding selected for this deployment')
            for role in ROLES:
                sub.add_argument('--' + role, required=True, type=Path)
        if mode == 'seal':
            sub.add_argument('--signature', required=True, type=Path)
    a = p.parse_args()
    if a.mode == 'header':
        data = header(a.public_key, a.epoch)
    else:
        config_digest = None
        if a.receiver_config_sha256 is not None:
            require(len(a.receiver_config_sha256) == 64, 'Expected 64 hexadecimal digits')
            config_digest = bytes.fromhex(a.receiver_config_sha256)
        presentation = None
        if a.presentation:
            peer, profile, width, height = a.presentation
            presentation = (bytes.fromhex(peer), bytes.fromhex(profile), int(width), int(height))
        hashes = []
        for role in ROLES:
            binary = getattr(a, role)
            audit_verifier_pin(a.public_key, a.epoch, binary)
            hashes.append(digest(a.public_key, binary))
        data = policy_body(a.epoch, hashes, config_digest, presentation)
        if a.mode == 'seal':
            # Take only a detached signature. Re-audit the exact ordered images
            # before publishing; the private release signing key never enters this tool.
            sig = a.signature.read_bytes()
            require(8 <= len(sig) <= 72, 'Invalid signature size')
            with tempfile.TemporaryDirectory(prefix='openhc-start-seal-') as name:
                snapshot = Path(name) / 'signature.der'
                snapshot.write_bytes(sig)
                subprocess.run(['openssl', 'dgst', '-sha256', '-verify', str(a.public_key),
                                '-signature', str(snapshot)], input=data, check=True, capture_output=True)
            data += sig
    new_file(a.output, data)


if __name__ == '__main__':
    main()

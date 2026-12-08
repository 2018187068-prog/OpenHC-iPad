#!/usr/bin/env python3
"""Prepare independently signed, deployment-specific Start image pins."""
import argparse
import hashlib
import struct
import os
import re
from pathlib import Path
import subprocess
import tempfile

from receipt_identity_policy import digest, new_file, public_point, require

ROLES = ('ui', 'issuer', 'launcher', 'guard', 'owner', 'observer', 'btdaemon')
TAG = b'OHCST001'
KEY_TAG = b'OHCSTKEY'


def media_record(values):
    require(len(values) == 9 and all(0 <= value <= 0x7fffffff for value in values), 'Invalid media fields')
    require(all(values[:6]) and values[-1] in (4, 5), 'Invalid touch profile')
    return b'OPENHC-HISIGHT-V1' + struct.pack('>9IB', *values, 1)


def policy_body(epoch, hashes, config_digest=None, presentation=None, *, direct_start=False,
                media_values=None, controller_digest=None):
    require(media_values is None or direct_start, 'Media parameters require Direct Start')
    if controller_digest is not None:
        require(media_values is not None and len(controller_digest) == 32 and any(controller_digest),
                'Expected a nonzero controller SHA-256 with signed media parameters')
    require(0 < epoch < 2**64, 'Expected positive uint64 deployment epoch')
    if direct_start:
        require(len(hashes) == len(ROLES) and hashes[ROLES.index('issuer')] == bytes(20) and
                config_digest is not None and presentation is not None, 'Invalid direct Start role set')
    require(len(hashes) == len(ROLES) == len(set(hashes)) and
            all(len(pin) == 20 and (any(pin) or (direct_start and role == 'issuer'))
                for role, pin in zip(ROLES, hashes)), 'Invalid or duplicate Start role CDHash')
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
    tag = b'OHCST004' if direct_start else b'OHCST003'
    record = b''
    if media_values is not None:
        record = media_record(media_values)
        require(tuple(media_values[2:4]) == (width, height) and hashlib.sha256(record).digest() == profile,
                'Presentation dimensions or commitment differ from the touch profile')
        tag = b'OHCST005'
    if controller_digest is not None:
        tag = b'OHCST006'
        record += controller_digest
    return tag + body + config_digest + peer + profile + width.to_bytes(2, 'big') + height.to_bytes(2, 'big') + record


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


def daemon_cdhash(binary):
    archs = subprocess.run(['lipo', '-archs', str(binary)], check=True, capture_output=True, text=True)
    require(archs.stdout.split() == ['arm64'], 'Expected thin arm64 Bluetooth daemon')
    result = subprocess.run([os.environ['CANDIDATE_LDID'], '-h', str(binary)], check=True,
                            capture_output=True, text=True)
    hashes = re.findall(r'^CDHash=([a-f0-9]{40})$', result.stdout + '\n' + result.stderr, re.M)
    require(len(hashes) == 1, 'Expected exact signed Bluetooth daemon CDHash')
    return bytes.fromhex(hashes[0])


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
            sub.add_argument('--receiver-controller-sha256-file', type=Path,
                             help='Local file containing the SHA-256 of the six raw controller bytes')
            sub.add_argument('--presentation', nargs=4, metavar=('PEER_SHA256', 'PROFILE_SHA256', 'WIDTH', 'HEIGHT'),
                             help='Media binding selected for this deployment')
            sub.add_argument('--direct-start', action='store_true',
                             help='Pin the direct Mach Start images and external Bluetooth daemon')
            sub.add_argument('--media-peer', help='Media peer commitment for the signed touch profile')
            sub.add_argument('--media-values', nargs=9, type=int,
                             metavar=('SW', 'SH', 'VW', 'VH', 'FPS', 'DPI', 'GOP', 'BITRATE', 'DEVICE_TYPE'),
                             help='Signed touch profile. Use zero only for absent GOP or bitrate.')
            for role in ROLES:
                sub.add_argument('--' + role, required=role != 'issuer', type=Path)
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
        controller_digest = None
        if a.receiver_controller_sha256_file is not None:
            controller_hex = a.receiver_controller_sha256_file.read_bytes().strip()
            require(re.fullmatch(rb'[0-9a-fA-F]{64}', controller_hex), 'Invalid controller digest file')
            controller_digest = bytes.fromhex(controller_hex.decode('ascii'))
        presentation = None
        if a.presentation:
            peer, profile, width, height = a.presentation
            presentation = (bytes.fromhex(peer), bytes.fromhex(profile), int(width), int(height))
        if a.media_peer is not None:
            require(presentation is None and a.media_values is not None,
                    'Use --media-peer with --media-values in place of --presentation')
            presentation = (bytes.fromhex(a.media_peer), hashlib.sha256(media_record(a.media_values)).digest(),
                            *a.media_values[2:4])
        require((a.issuer is None) == a.direct_start, 'Direct Start reserves the legacy issuer slot')
        hashes = []
        for role in ROLES:
            binary = getattr(a, role)
            if a.direct_start and role == 'issuer':
                hashes.append(bytes(20))
                continue
            if a.direct_start and role == 'btdaemon':
                audit_verifier_pin(a.public_key, a.epoch, binary)
                hashes.append(daemon_cdhash(binary))
                continue
            audit_verifier_pin(a.public_key, a.epoch, binary)
            hashes.append(digest(a.public_key, binary))
        data = policy_body(a.epoch, hashes, config_digest, presentation, direct_start=a.direct_start,
                           media_values=a.media_values, controller_digest=controller_digest)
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

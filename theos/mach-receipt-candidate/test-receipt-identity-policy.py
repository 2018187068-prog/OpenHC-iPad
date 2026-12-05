#!/usr/bin/env python3
"""Host checks of offline policy and DEB layout only; never a peer authority test."""
import importlib.util
import io
import lzma
from pathlib import Path
from pathlib import PurePosixPath
import subprocess
import tarfile
import tempfile
import unittest

import receipt_identity_policy as policy

SPEC = importlib.util.spec_from_file_location('layout', policy.HERE / 'audit-rendezvous.py')
layout = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(layout)


def openssl(*args):
    subprocess.run(['openssl', *map(str, args)], check=True, capture_output=True)


def archive(identity, policy_leaf=True, cancel=False):
    info, control = (policy.metadata(cancel) if identity else
                     tuple((policy.HERE / f).read_bytes() for f in ('RendezvousApp.plist', 'RendezvousControl')))
    files = {f'{layout.APP}/Info.plist': info, policy.APP: b'app', policy.RESPONDER: b'responder',
             layout.JOB: (policy.HERE / 'RendezvousJob.plist').read_bytes()}
    if policy_leaf:
        files[policy.POLICY] = b'layout-only placeholder'

    def tree(members):
        buf = io.BytesIO()
        parents = {str(d) for f in members for d in PurePosixPath(f).parents} - {'.'}
        with tarfile.open(fileobj=buf, mode='w') as tar:
            for d in sorted(parents):
                info = tarfile.TarInfo(d)
                info.mode = 0o755
                info.type = tarfile.DIRTYPE
                tar.addfile(info)
            for name, contents in members.items():
                info = tarfile.TarInfo(name)
                info.mode = layout.FILES.get(name, 0o644)
                info.size = len(contents)
                tar.addfile(info, io.BytesIO(contents))
        return lzma.compress(buf.getvalue())

    def member(name, data):
        hdr = f'{name + "/":16}{0:12}{0:6}{0:6}{"100644":8}{len(data):10}`\n'.encode()
        return hdr + data + (b'\n' if len(data) % 2 else b'')

    return (b'!<arch>\n' + member('debian-binary', b'2.0\n') +
            member('control.tar.xz', tree({'control': control})) + member('data.tar.xz', tree(files)))


class ReceiptPolicyTest(unittest.TestCase):
    def test_signed_policy_negative_cases(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            for label in ('trusted', 'different'):
                openssl('genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
                        '-out', d / f'{label}.key')
                openssl('pkey', '-in', d / f'{label}.key', '-pubout', '-out', d / f'{label}.pem')
            app_hash, rsp_hash = bytes(range(20)), bytes(range(20, 40))
            body = policy.pins(app_hash, rsp_hash)
            (d / 'pins').write_bytes(body)
            openssl('dgst', '-sha256', '-sign', d / 'trusted.key', '-out', d / 'sig', d / 'pins')
            sig = (d / 'sig').read_bytes()
            key = d / 'trusted.pem'
            self.assertEqual(len(policy.public_point(key)), 65)
            policy.verify(key, body, sig, body)
            with self.assertRaises(subprocess.CalledProcessError):
                policy.verify(d / 'different.pem', body, sig, body)
            modified = policy.pins(rsp_hash, app_hash)
            with self.assertRaises(subprocess.CalledProcessError):
                policy.verify(key, modified, sig, modified)
            with self.assertRaises(ValueError):
                policy.verify(key, body, sig, modified)
            with self.assertRaises(subprocess.CalledProcessError):
                policy.verify(key, body, sig[:-1] + bytes([sig[-1] ^ 1]), body)
            for invalid in (lambda: policy.pins(app_hash, app_hash), lambda: policy.pins(bytes(20), rsp_hash),
                            lambda: policy.public_point(d / 'trusted.key')):
                with self.assertRaises(ValueError):
                    invalid()

    def test_cancellation_layout_is_versioned(self):
        delay = archive(True, cancel=True)
        self.assertEqual(set(layout.audit(delay, cancel=True)),
                         {'OpenHCMachPortTest', 'responder', 'identity.policy'})
        with self.assertRaises(layout.archive.InvalidArchive):
            layout.audit(delay, identity=True)
        with self.assertRaises(layout.archive.InvalidArchive):
            layout.audit(archive(True), cancel=True)

    def test_layout_modes_are_separate(self):
        self.assertEqual(set(layout.audit(archive(False, False))), {'OpenHCMachPortTest', 'responder'})
        self.assertEqual(set(layout.audit(archive(True), True)), {'OpenHCMachPortTest', 'responder', 'identity.policy'})
        for data, identity in ((archive(True), False), (archive(False), False),
                               (archive(False, False), True), (archive(True, False), True)):
            with self.assertRaises(layout.archive.InvalidArchive):
                layout.audit(data, identity)


if __name__ == '__main__':
    unittest.main()

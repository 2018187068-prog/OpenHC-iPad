#!/usr/bin/env python3
import copy
import importlib.util
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
import zipfile

spec = importlib.util.spec_from_file_location('issuer_ci', Path(__file__).with_name('issuer-ci.py'))
ci = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ci)

COMMIT = 'a' * 40
SHA = 'b' * 64
MARKER = ci.provenance('owner/repo', COMMIT, 100, 2)
OTHER_MARKER = ci.provenance('owner/repo', COMMIT, 99, 1)
PUBLIC = b'public fixture'


def fixture(marker, image_marker):
    stage = io.BytesIO()
    files = {**ci.package.metadata(), **{image: b'macho' + image_marker for image in ci.package.IMAGES}}
    with tarfile.open(fileobj=stage, mode='w:gz') as archive:
        for name, data in files.items():
            member = tarfile.TarInfo('stage/' + name)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    parts = {'provenance.json': marker, 'policy-public.pem': PUBLIC, 'pins.bin': b'pins fixture',
             'stage.tar.gz': stage.getvalue()}
    parts['SHA256SUMS'] = ci.checksums(parts)
    result = io.BytesIO()
    with zipfile.ZipFile(result, 'w') as zip_archive:
        for name, data in parts.items():
            zip_archive.writestr(name, data)
    return result.getvalue()


class IssuerCITest(unittest.TestCase):
    def test_selects_exact_successful_run_and_attempt(self):
        run = dict(id=100, head_sha=COMMIT, workflow_id=1, event='workflow_dispatch',
                   status='completed', conclusion='success', run_attempt=2)
        artifact = dict(id=200, name='issuer-stage-100-2', workflow_run=dict(id=100, head_sha=COMMIT),
                        expired=False, size_in_bytes=1, digest=f'sha256:{SHA}')
        self.assertEqual(ci.select_artifact(run, [artifact], COMMIT, 1, '100', SHA), artifact)
        for changes in (dict(name='issuer-stage-100-1'), dict(workflow_run=dict(id=99, head_sha=COMMIT)),
                        dict(digest='sha256:' + 'c' * 64), dict(expired=True)):
            variant = {**artifact, **changes}
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                ci.select_artifact(run, [variant], COMMIT, 1, '100', SHA)
        for variant in ({**run, 'head_sha': 'c' * 40}, {**run, 'conclusion': 'failure'}):
            with self.subTest(run=variant), self.assertRaises(ValueError):
                ci.select_artifact(variant, [artifact], COMMIT, 1, '100', SHA)
        with self.assertRaises(ValueError):
            ci.select_artifact(run, [artifact, copy.deepcopy(artifact)], COMMIT, 1, '100', SHA)

    def test_checks_download_digest_and_rejects_replayed_images(self):
        correct = fixture(MARKER, MARKER)
        checks = ((correct, ci.sha256(correct), PUBLIC, None),
                  (correct, SHA, PUBLIC, 'ZIP SHA-256 mismatch'),
                  (correct, ci.sha256(correct), b'other public key', 'public key'),
                  (fixture(OTHER_MARKER, OTHER_MARKER), None, PUBLIC, 'Build run'),
                  (fixture(MARKER, OTHER_MARKER), None, PUBLIC, 'Missing run binding'))
        for data, digest, public, denial in checks:
            with self.subTest(denial=denial), tempfile.TemporaryDirectory() as tmp:
                args = (data, digest or ci.sha256(data), MARKER, public, Path(tmp))
                if denial:
                    with self.assertRaisesRegex(ValueError, denial):
                        ci.unpack(*args)
                else:
                    ci.unpack(*args)
                    self.assertTrue((Path(tmp) / 'pins.bin').is_file())

    def test_strict_signature_verification_is_mandatory(self):
        script = Path(__file__).with_name('audit-issuer-images.sh').read_text()
        self.assertIn('set -euo pipefail', script.splitlines())
        verification = [line.strip() for line in script.splitlines() if 'codesign --verify' in line]
        self.assertEqual(verification, [r'codesign --verify --strict --test-requirement "=identifier \"$identifier\"" "$exe"'])
        workflow_path = Path(__file__).resolve().parents[2] / '.github/workflows/scan-app-focused.yml'
        issuer = workflow_path.read_text().split('\n  issuer-apple:\n', 1)[1]
        self.assertEqual(issuer.count('bash "$base/audit-issuer-images.sh"'), 3)
        self.assertNotIn('continue-on-error', issuer)
        self.assertLess(issuer.index('strict-audit-after-seal'), issuer.index('issuer-deb-${{'))


if __name__ == '__main__':
    unittest.main()

#!/usr/bin/env python3
"""Verify an issuer build artifact before passing its stage to the offline-policy sealer."""
import base64
import hashlib
import importlib.util
import io
import json
import os
import re
from pathlib import Path, PurePosixPath
import subprocess
import sys
import tarfile
import zipfile

from receipt_identity_policy import new_file, public_point, require

spec = importlib.util.spec_from_file_location('issuer_package', Path(__file__).with_name('issuer-package.py'))
package = importlib.util.module_from_spec(spec)
spec.loader.exec_module(package)
ARTIFACT_LIMIT = 16 * 1024 * 1024
PAYLOAD = {'provenance.json', 'policy-public.pem', 'pins.bin', 'stage.tar.gz', 'SHA256SUMS'}


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def provenance(repo, commit, run, attempt):
    return (json.dumps(dict(repository=repo, source_commit=commit, run_id=str(run),
                            run_attempt=str(attempt), phase='issuer-build'), sort_keys=True) + '\n').encode()


def artifact_name(run, attempt):
    return f'issuer-stage-{run}-{attempt}'


def select_artifact(run, artifacts, commit, workflow_id, source, expected_sha):
    require(run['id'] == int(source) and run['head_sha'] == commit and run['workflow_id'] == workflow_id and
            run['event'] == 'workflow_dispatch' and run['status'] == 'completed' and run['conclusion'] == 'success',
            'Expected successful issuer workflow on the current source commit')
    name = artifact_name(source, run['run_attempt'])
    matches = [artifact for artifact in artifacts if artifact['name'] == name]
    require(len(matches) == 1, 'Expected one issuer artifact from the completed run attempt')
    artifact = matches[0]
    require(artifact['workflow_run']['id'] == int(source) and artifact['workflow_run']['head_sha'] == commit and
            not artifact['expired'] and 0 < artifact['size_in_bytes'] <= ARTIFACT_LIMIT and
            artifact['digest'] == f'sha256:{expected_sha}', 'Artifact provenance or SHA-256 mismatch')
    return artifact


def checksums(parts):
    return ''.join(f'{sha256(parts[name])}  {name}\n' for name in sorted(PAYLOAD - {'SHA256SUMS'})).encode()


def check_marker(stage, marker):
    for name in package.IMAGES:
        require(marker in (stage / name).read_bytes(), f'Missing run binding in {name}')


def unpack(data, expected_sha, marker, public, destination):
    require(len(data) <= ARTIFACT_LIMIT and sha256(data) == expected_sha, 'Downloaded ZIP SHA-256 mismatch')
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        entries = archive.infolist()
        require(len(entries) == len(PAYLOAD) and {entry.filename for entry in entries} == PAYLOAD and
                sum(entry.file_size for entry in entries) <= ARTIFACT_LIMIT, 'Unexpected issuer ZIP layout')
        parts = {entry.filename: archive.read(entry) for entry in entries}
    require(parts['provenance.json'] == marker and parts['policy-public.pem'] == public and
            parts['SHA256SUMS'] == checksums(parts), 'Build run, public key or payload mismatch')
    expected = {'stage/' + path for path in (*package.metadata(), *package.IMAGES)}
    directories = {parent.as_posix() for path in expected for parent in PurePosixPath(path).parents} - {'.'}
    with tarfile.open(fileobj=io.BytesIO(parts['stage.tar.gz']), mode='r:gz') as stage:
        seen = set()
        total = 0
        for member in stage:
            require(member.name not in seen and (member.isdir() and member.name in directories or
                    member.isfile() and member.name in expected), 'Unexpected issuer tar member')
            seen.add(member.name)
            if member.isfile():
                total += member.size
                require(total <= ARTIFACT_LIMIT, 'Issuer tar payload too large')
                path = destination / member.name
                path.parent.mkdir(parents=True, exist_ok=True)
                with stage.extractfile(member) as leaf:
                    new_file(path, leaf.read())
                if member.name.removeprefix('stage/') in package.IMAGES:
                    path.chmod(0o755)
        require(expected <= seen, 'Incomplete issuer stage')
    package.check_stage(destination / 'stage', False)
    check_marker(destination / 'stage', marker)
    new_file(destination / 'pins.bin', parts['pins.bin'])


def api(path):
    return subprocess.check_output(['gh', 'api', path])


def main():
    mode, root_name = sys.argv[1:]
    root = Path(root_name)
    repo, commit, current_run, attempt = (os.environ[f'GITHUB_{key}'] for key in
                                         ('REPOSITORY', 'SHA', 'RUN_ID', 'RUN_ATTEMPT'))
    if mode == 'publish':
        parts = {name: (root / name).read_bytes() for name in PAYLOAD - {'SHA256SUMS'}}
        check_marker(root.parent / 'build/stage', parts['provenance.json'])
        new_file(root / 'SHA256SUMS', checksums(parts))
        return
    source = os.environ['ISSUER_BUILD_RUN']
    expected_sha = os.environ['ISSUER_ARTIFACT_SHA']
    sig = os.environ['ISSUER_SIGNATURE']
    public = base64.b64decode(os.environ['ISSUER_PUBLIC_KEY'], validate=True)
    require(len(public) <= 512, 'Expected base64 P-256 public PEM')
    pub = root / 'policy-public.pem'
    new_file(pub, public)
    public_point(pub)
    if mode == 'build':
        require(not any((source, expected_sha, sig)), 'Build accepts only the public key')
        new_file(root / 'provenance.json', provenance(repo, commit, current_run, attempt))
    elif mode == 'seal':
        require(re.fullmatch(r'[1-9][0-9]{0,19}', source) and int(source) < int(current_run) and
                re.fullmatch(r'[a-f0-9]{64}', expected_sha), 'Expected an earlier run ID and literal ZIP SHA-256')
        signature = base64.b64decode(sig, validate=True)
        require(8 <= len(signature) <= 72, 'Expected offline P-256 DER signature')
        prefix = f'repos/{repo}/actions'
        run = json.loads(api(f'{prefix}/runs/{source}'))
        workflow = json.loads(api(f'{prefix}/workflows/scan-app-focused.yml'))
        listing = json.loads(api(f'{prefix}/runs/{source}/artifacts?per_page=100'))
        artifact = select_artifact(run, listing['artifacts'], commit, workflow['id'], source, expected_sha)
        marker = provenance(repo, commit, source, run['run_attempt'])
        unpack(api(f"{prefix}/artifacts/{artifact['id']}/zip"), expected_sha, marker, public, root)
        new_file(root / 'signature.der', signature)
        new_file(root / 'seal-source.json', json.dumps(dict(run_id=source, artifact_id=artifact['id'],
                 artifact_sha256=expected_sha, source_commit=commit), sort_keys=True).encode() + b'\n')
    else:
        raise ValueError('Unknown issuer workflow phase')


if __name__ == '__main__':
    main()

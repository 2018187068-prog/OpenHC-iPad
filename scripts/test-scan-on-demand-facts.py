"""Compile and run the on-demand observation policy with no native effects."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def main():
    root = Path(__file__).resolve().parents[1]
    owner = Path('theos/scan-owner')
    compiler = ['zig', 'cc'] if os.name == 'nt' and shutil.which('zig') else ['cc']
    with tempfile.TemporaryDirectory(prefix='scan-on-demand-facts-') as temp:
        fixture = Path(temp) / ('fixture.exe' if os.name == 'nt' else 'fixture')
        subprocess.run([
            *compiler, '-std=c11', '-Wall', '-Wextra', '-Werror', '-pedantic',
            'scripts/scan-on-demand-facts-tests.c',
            str(owner / 'ScanOnDemandFacts.c'),
            str(owner / 'ScanNativeRecoveryCandidate.c'),
            str(owner / 'ScanNativeAuthorityUnavailable.c'),
            '-o', str(fixture),
        ], cwd=root, check=True, timeout=120)
        subprocess.run([str(fixture)], check=True, timeout=10)
        if os.name == 'posix':
            common = ('ScanOnDemandFacts', 'ScanOnDemandJournal', 'ScanRecoveryJournal',
                      'ScanRecoveryRecord', 'ScanNativeRecoveryCandidate', 'ScanPrivateStackSessionCreate',
                      'ScanRecoveryObserverChannel', 'ScanLeaseChannel', 'ScanLeaseProtocol')
            for kind, extra in [('journal', ()), ('guard', ('ScanOnDemandGuard', 'ScanPrivateStackEndpoint', 'ScanPrivateStackChild', 'ScanPrivateStackGuardChannel', 'ScanPrivateStackObservation'))]:
                output = Path(temp) / kind
                subprocess.run([
                    *compiler, '-std=c11', '-Wall', '-Wextra', '-Werror', '-pedantic',
                    f'scripts/scan-on-demand-{kind}-tests.c',
                    *(str(owner / (name + '.c')) for name in (*common, *extra)),
                    '-o', str(output),
                ], cwd=root, check=True, timeout=120)
                subprocess.run([str(output)], check=True, timeout=20)
            endpoint = Path(temp) / 'endpoint'
            subprocess.run([
                *compiler, '-std=c11', '-Wall', '-Wextra', '-Werror', '-pedantic',
                'scripts/scan-private-stack-endpoint-tests.c',
                str(owner / 'ScanPrivateStackEndpoint.c'),
                str(owner / 'ScanPrivateStackObservation.c'), '-o', str(endpoint),
            ], cwd=root, check=True, timeout=120)
            subprocess.run([str(endpoint)], check=True, timeout=20)


if __name__ == '__main__':
    main()

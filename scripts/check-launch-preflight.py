"""Strict redacted preflight report reader. Never issues authority or runs a tool."""
import argparse
from pathlib import Path
import re

NUMBERS = {
    'rootless_link', 'transport_ok', 'ambient_fd_closed', 'child_reaped',
    'spawn_error', 'peer_token_errno', 'peer_token_child_pid_match', 'peer_ids_match',
    'issuer_authority', 'independent_recovery',
}
TEXT = {'schema', 'platform', 'ambient_close', 'machine', 'os_release',
        'os_build', 'production_admission'}


def check(data, target=False):
    if len(data) > 2048:
        raise ValueError('REPORT_TOO_LARGE')
    lines = data.decode('ascii').splitlines()
    report = {}
    for line in lines:
        key, separator, value = line.partition('=')
        if not separator or key in report or key not in NUMBERS | TEXT:
            raise ValueError('UNKNOWN_OR_DUPLICATE_FIELD')
        if key in NUMBERS:
            if not re.fullmatch(r'0|[1-9][0-9]{0,9}', value):
                raise ValueError('INVALID_NUMBER')
            value = int(value)
            if key not in {'spawn_error', 'peer_token_errno'} and value not in (0, 1):
                raise ValueError('INVALID_BOOLEAN')
        elif not re.fullmatch(r'[A-Za-z0-9.,_-]{1,63}', value):
            raise ValueError('INVALID_METADATA')
        report[key] = value
    if report.keys() != NUMBERS | TEXT:
        raise ValueError('MISSING_FIELD')
    if report['schema'] != 'openhc-launch-preflight-v1':
        raise ValueError('WRONG_SCHEMA')
    if (report['issuer_authority'], report['independent_recovery'],
            report['production_admission']) != (0, 0, 'deny-all'):
        raise ValueError('AUTHORITY_OR_RECOVERY_CLAIM_FORBIDDEN')
    modes = {'darwin': 'cloexec-default', 'posix-harness': 'explicit-test-only'}
    if report['platform'] not in modes or report['ambient_close'] != modes[report['platform']]:
        raise ValueError('WRONG_PLATFORM_BOUNDARY')
    if report['peer_token_errno'] and (report['peer_token_child_pid_match'] or report['peer_ids_match']):
        raise ValueError('UNSUPPORTED_TOKEN_CLAIM')
    if (report['transport_ok'], report['ambient_fd_closed'], report['child_reaped'],
            report['spawn_error']) != (1, 1, 1, 0):
        raise ValueError('SELF_EXEC_TRANSPORT_FAILED')
    if target and (report['platform'] != 'darwin' or
                   not report['machine'].startswith('iPad') or
                   report['os_build'] == 'unavailable' or not report['rootless_link']):
        raise ValueError('EXPECTED_IPAD_ROOTLESS_METADATA_MISSING')
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('report', type=Path)
    parser.add_argument('--target-ipad', action='store_true')
    args = parser.parse_args()
    report = check(args.report.read_bytes(), args.target_ipad)
    print('PREFLIGHT_REPORT_VALID;platform=' + report['platform'] +
          ';PEER_API=' + ('unsupported' if report['peer_token_errno'] else 'observed') +
          ';ISSUER=UNPROVEN;CONFIG_PROVIDER=UNPROVEN;RECOVERY=UNPROVEN;ADMISSION=deny-all')

#!/usr/bin/env python3
"""Execute the current native auth SEND/parser/close block with virtual IO/time.

This is deterministic native host evidence, not live socket or Apple evidence.
Only the OS clock/IO boundary is replaced; no alternate cleanup acceptance code.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cc', default=os.environ.get('CC', 'cc'),
                        help='compiler command; e.g. clang or zig cc -target x86_64-windows-gnu')
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    source = (ROOT / 'theos/btstack-probe.c').read_text()
    start = '        if(auth_cid && !auth_disconnected) {'
    end = '        if (auth_channel || auth_handle) {'
    if source.count(start) != 1 or source.count(end) != 1:
        raise RuntimeError('auth-close-block-not-unique')
    block = source.split(start, 1)[1].split(end, 1)[0]
    block = start + block
    with tempfile.TemporaryDirectory(prefix='fe36-auth-close-') as directory:
        temp = Path(directory)
        (temp / 'fe36-auth-close-block.h').write_text(block)
        executable = temp / ('auth-close.exe' if os.name == 'nt' else 'auth-close')
        command = shlex.split(args.cc, posix=True) + [
            '-std=c11', '-Wall', '-Wextra', '-Werror', '-I', str(temp),
            'scripts/fe36-auth-close-diagnostics-test.c',
            'scripts/fe35-control-bridge-test-stub.c', '-o', str(executable)]
        if os.name == 'nt':
            command += ['-DOPENHC_WINDOWS_SOCKET_TEST', '-lws2_32']
        build = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
        print(build.stdout + build.stderr, end='')
        if build.returncode:
            raise SystemExit(build.returncode)
        result = subprocess.run([str(executable)], cwd=ROOT, capture_output=True, text=True)
        print(result.stdout + result.stderr, end='')
        if result.returncode:
            raise SystemExit(result.returncode)
        lines = result.stdout.splitlines()
        record = re.compile(r'FE36_AUTH_IO op=(send-begin|send-end|close-write|close-read-begin|close-read-end|close-end) '
                            r'result=-?[0-9]+ reason=(none|timeout|reset|eof|other|cancel|rejected|unexpected|cap) '
                            r'elapsed_ms=-?[0-9]+ length=[0-9]+ count=[0-9]+ type=[0-9]+ event=[0-9]+ match=[01]')
        summary = re.compile(r'FE36_AUTH_IO_SUMMARY records=([0-9]+) overflow=([01])')
        progress = re.compile(r'FE36_AUTH_READ packet=[0-9]+ stage=[0-9]+ wanted=[0-9]+ bytes=[0-9]+ waits=[0-9]+ '
                              r'result=-?[0-9]+ reason=[0-9]+ begin_ms=-?[0-9]+ end_ms=-?[0-9]+ '
                              r'wait_begin_ms=-?[0-9]+ wait_end_ms=-?[0-9]+ wait_result=-?[0-9]+')
        progress_summary = re.compile(r'FE36_AUTH_READ_SUMMARY records=[0-9]+ overflow=[01] clock_domain=native-monotonic-unmapped')
        assert all(record.fullmatch(line) or summary.fullmatch(line) or progress.fullmatch(line)
                   or progress_summary.fullmatch(line) for line in lines[:-1])
        assert sum(bool(summary.fullmatch(line)) for line in lines) == 19
        assert 'FE36_AUTH_IO_SUMMARY records=256 overflow=1' in lines
        assert lines[-1] == 'FE36_AUTH_CLOSE_DIAGNOSTIC_CASES_OK=24'
        evidence = dict(cases=24, mode='deterministic-native-host-injected-clock-io',
                        production_runtime=False, apple_runtime=False,
                        auth_close_block_sha256=hashlib.sha256(block.encode()).hexdigest(),
                        compiler=shlex.split(args.cc),
                        compile_exit=build.returncode, run_exit=result.returncode,
                        output_sha256=hashlib.sha256(result.stdout.encode()).hexdigest(),
                        exact_output_allowlist=True, bound_ms=150, packet_cap=64)
        if args.output:
            args.output.write_text(json.dumps(evidence, indent=2) + '\n')


if __name__ == '__main__':
    main()

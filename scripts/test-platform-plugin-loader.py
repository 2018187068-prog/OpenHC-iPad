#!/usr/bin/env python3
"""Exercise the real read-only loader using isolated synthetic libraries."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
UI = ROOT / 'theos/scan-ui'

HARNESS = r'''#include "HotspotReadiness.h"
#include <assert.h>
#include <stdio.h>

static void check(const char *path, ohc_platform_plugin_result expected) {
    ohc_platform_status_snapshot out = {99, 99, 99, 99, 99, 99};
    assert(ohc_platform_status_read_from_path(path, &out) == expected);
    if (expected == OHC_PLATFORM_PLUGIN_LOADED) {
        assert(out.abi_version == OHC_PLATFORM_STATUS_ABI_VERSION);
        assert(out.struct_size == sizeof(out));
        assert(out.bridge100_state == OHC_PLATFORM_BRIDGE_UP);
    } else {
        assert(out.abi_version == 0 && out.struct_size == 0);
        assert(out.bridge100_state == OHC_PLATFORM_BRIDGE_UNKNOWN);
    }
    assert(out.hotspot_availability == OHC_PLATFORM_VALUE_UNKNOWN);
    assert(out.device_capability == OHC_PLATFORM_VALUE_UNKNOWN);
    assert(out.phone_connectability == OHC_PLATFORM_VALUE_UNKNOWN);
}

int main(int argc, char **argv) {
    assert(argc == 13);
    check(NULL, OHC_PLATFORM_PLUGIN_QUERY_FAILED);
    check("", OHC_PLATFORM_PLUGIN_QUERY_FAILED);
    assert(ohc_platform_status_read_from_path(argv[1], NULL) == OHC_PLATFORM_PLUGIN_QUERY_FAILED);
    check(argv[1], OHC_PLATFORM_PLUGIN_LOADED);
    check(argv[2], OHC_PLATFORM_PLUGIN_MISSING);
    check(argv[3], OHC_PLATFORM_PLUGIN_LOAD_FAILED); /* symlink to valid library */
    check(argv[4], OHC_PLATFORM_PLUGIN_LOAD_FAILED); /* regular non-library */
    check(argv[5], OHC_PLATFORM_PLUGIN_ABI_MISMATCH); /* missing symbol */
    check(argv[6], OHC_PLATFORM_PLUGIN_QUERY_FAILED); /* provider reported failure */
    for (int i = 7; i < argc; ++i) check(argv[i], OHC_PLATFORM_PLUGIN_ABI_MISMATCH);
    check(argv[1], OHC_PLATFORM_PLUGIN_LOADED); /* a prior error does not poison refresh */
    puts("PLATFORM_STATUS_LOADER_RUNTIME_OK=1;SYNTHETIC_LIBRARIES_ONLY=1");
}
'''

PROVIDER = r'''#include "HotspotReadiness.h"
int ohc_platform_status_query_v1(ohc_platform_status_snapshot *out, uint32_t size) {
    if (!out || size < sizeof(*out)) return -1;
    *out = (ohc_platform_status_snapshot){
        .abi_version = OHC_PLATFORM_STATUS_ABI_VERSION,
        .struct_size = sizeof(*out),
        .bridge100_state = OHC_PLATFORM_BRIDGE_UP,
    };
    MUTATION
    return 0;
}
'''


def main():
    cc = shlex.split(os.environ.get('CC', 'cc')) + ['-std=gnu11', '-Wall', '-Wextra', '-Werror', '-I', UI]
    with tempfile.TemporaryDirectory(prefix='openhc-loader-') as temp:
        work = Path(temp)
        harness, source, binary = work / 'harness.c', work / 'provider.c', work / 'loader'
        harness.write_text(HARNESS, encoding='ascii')
        subprocess.run([*cc, harness, UI / 'HotspotReadiness.c', '-ldl', '-o', binary], check=True, timeout=60)

        def provider(name, mutation=''):
            lib = work / (name + '.so')
            code = 'int unrelated(void) { return 0; }\n' if name == 'no-symbol' else PROVIDER.replace('MUTATION', mutation)
            source.write_text(code, encoding='ascii')
            subprocess.run([*cc, '-shared', '-fPIC', source, '-o', lib], check=True, timeout=60)
            return lib

        good = provider('good')
        symlink = work / 'symlink.so'
        symlink.symlink_to(good)
        invalid = work / 'invalid.so'
        invalid.write_bytes(b'not a shared library')
        cases = [provider('no-symbol'), provider('query-error', 'return -1;')]
        for field, value in (
            ('abi_version', '99'), ('struct_size', 'sizeof(*out) - 1'),
            ('bridge100_state', 'OHC_PLATFORM_BRIDGE_UP + 1'),
            ('hotspot_availability', '-1'), ('device_capability', '99'),
            ('phone_connectability', '99'),
        ):
            cases.append(provider(field, f'out->{field} = {value};'))
        subprocess.run([binary, good, work / 'absent.so', symlink, invalid, *cases], check=True, timeout=10)


if __name__ == '__main__':
    main()

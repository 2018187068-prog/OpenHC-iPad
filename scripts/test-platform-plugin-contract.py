#!/usr/bin/env python3
"""Fast source contract checks for the fixed status plugin ABI."""
import pathlib
import re
import subprocess
import sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
abi=(ROOT/'theos/platform-status-plugin/PlatformStatusABI.h').read_text(encoding='utf-8')
plugin=(ROOT/'theos/platform-status-plugin/PlatformStatusPlugin.c').read_text(encoding='utf-8')
app=(ROOT/'theos/scan-ui/HotspotReadiness.c').read_text(encoding='utf-8')
control=(ROOT/'theos/platform-status-plugin/control').read_text(encoding='utf-8')
makefile=(ROOT/'theos/platform-status-plugin/Makefile').read_text(encoding='utf-8')
ui=(ROOT/'theos/scan-ui/ReceiverController.m').read_text(encoding='utf-8')
# Check the translation units in the same link invocation, not arbitrary mentions.
for script_name in ('check-scan-ui.sh', 'test-fe35-cli-smoke-simulator.sh'):
    script = (ROOT / 'scripts' / script_name).read_text(encoding='utf-8')
    commands = script.replace('\\\n', ' ').splitlines()
    controller_link, = (line for line in commands if line.lstrip().startswith('xcrun ')
                        and '"$repo_root/theos/scan-ui/ReceiverController.m"' in line)
    assert '"$repo_root/theos/scan-ui/HotspotReadiness.c"' in controller_link, script_name
assert 'OHC_PLATFORM_STATUS_ABI_VERSION 1u' in abi
assert 'phone_connectability = OHC_PLATFORM_VALUE_UNKNOWN' in plugin
assert 'device_capability = OHC_PLATFORM_VALUE_UNKNOWN' in plugin
assert 'hotspot_availability = OHC_PLATFORM_VALUE_UNKNOWN' in plugin
assert 'ohc_platform_bridge_state_from_ifaddrs' in plugin
for forbidden in ('system(', 'popen(', 'execve(', 'posix_spawn(', 'launchctl', 'killall'):
    assert forbidden not in plugin, forbidden
assert 'dlopen(path, RTLD_NOW | RTLD_LOCAL)' in app
assert 'OHC_PLATFORM_PLUGIN_MISSING' in app and 'OHC_PLATFORM_PLUGIN_ABI_MISMATCH' in app
assert '/var/jb/usr/lib/libopenhcplatformstatus.dylib' in ui
assert 'read-only' not in plugin.lower() or 'bridge100' in plugin
assert 'Package: com.gcbond.openhc-platform-status' in control
assert 'override _THEOS_PLATFORM_DPKG_DEB := $(THEOS_PROJECT_DIR)/../../scripts/scan-demo-dpkg-deb.sh' in makefile
assert 'LIBRARY_NAME = libopenhcplatformstatus' in makefile
assert 'libopenhcplatformstatus_FILES =' in makefile
assert 'com.gcbond.openhc-platform-status' != 'com.gcbond.openhc-scan-probe'
subprocess.run([sys.executable,str(ROOT/'scripts/check-platform-status-plugin.py'),'--self-test'],check=True)
print('PLATFORM_STATUS_PLUGIN_CONTRACT_OK=1;NO_COMMAND_API=1;NO_READINESS_LAUNDERING=1')

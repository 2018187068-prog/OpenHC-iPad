"""Exercise the two real Mach turns using distinct Darwin role images."""
from pathlib import Path
import re
import subprocess as sp
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
MACH = ROOT / 'theos/mach-receipt-candidate'
OWNER = ROOT / 'theos/scan-owner'
TEST = ROOT / 'scripts/start-ingress-mach-tests.c'


def app_failure_wiring():
    # Portable wiring check, not a substitute for the signed Mach fixture.
    source = (OWNER / 'ScanOwnerForegroundStartMach.m').read_text(encoding='utf-8')
    local = source.index('OHC_START_ERROR_POLICY_MISSING : OHC_START_ERROR_GENERIC')
    assert local < source.index('bootstrap_look_up(')
    assert 'state!=OHC_START_WAIT)[self finish:state==OHC_START_ACCEPTED failure:failure]' in source
    finish = source[source.index('- (void)finish:'):source.index('- (void)begin {')]
    assert finish.index('_delivery=nil;') < finish.index('delivery(MACH_PORT_NULL')
    ui = (ROOT / 'theos/scan-ui/ReceiverController.m').read_text(encoding='utf-8')
    start = ui[ui.index('- (void)startReceiver {'):ui.index('- (void)removeProjection {')]
    for error in ('POLICY_MISSING', 'CONFIGURATION_REJECTED', 'RECOVERY_BACKEND_UNAVAILABLE'):
        assert f'case OHC_START_ERROR_{error}:' in start
    assert start.index('strong->_attempt!=attempt') < start.index('switch(failure)')
    assert start.index('ohc_owner_fence_local_end(') < start.index('switch(failure)')
    print('START_APP_REFUSAL_WIRING_OK;SOURCE_ONLY;NO_DEVICE')


def app_cleanup_wiring():
    source = (OWNER / 'ScanDeviceStartIngress.c').read_text(encoding='utf-8')
    cleanup = source[source.index('void ohc_device_start_ingress_close('):source.index('ohc_device_start_ingress *ohc_device_start_ingress_take(')]
    ordered = [
        'guard_reaped && s->recovery_directory>=0',
        'ohc_recovery_journal_read_bound(s->recovery_directory,&s->sealed.binding,',
        's->sealed.guard_incarnation,&record) && record.state==OHC_N_RESTORED',
        'const bool stack_disposed=ohc_start_observer_close(&s->observer,clear_stack);',
        'if(clear_stack && stack_disposed)',
        'ohc_recovery_start_discard_checked(s->recovery_root,s->recovery_lock,s->recovery_directory,s->legacy_lock)',
        'close(s->recovery_lock)',
    ]
    offsets = [cleanup.index(marker) for marker in ordered]
    assert offsets == sorted(offsets)
    print('START_APP_DISPOSAL_ORDER_OK;SOURCE_ONLY;NO_DEVICE')


def maintenance_wiring():
    entry = (OWNER / 'ScanDeviceStartIngress.c').read_text(encoding='utf-8')
    reserve = entry.index('ohc_recovery_start_reserve_checked(')
    offer = entry.index('ohc_recovery_maintenance_begin_offer(')
    assert reserve < offer < entry.index('s->guard_offer_attempted=true;', offer)
    main = (OWNER / 'ScanNativeLauncherCandidateMain.c').read_text(encoding='utf-8')
    admin = main[main.index('static int run_maintenance('):main.index('int main(int argc,')]
    assert admin.index('geteuid()!=0') < admin.index('ohc_recovery_start_lock(')
    assert admin.index('ohc_recovery_start_lock(') < admin.index('ohc_recovery_maintenance_stage(')
    assert 'ohc_start_trust_maintenance_verify,&policy' in admin
    assert admin.index('geteuid()!=0') < admin.index('ohc_recovery_post_release_stage(')
    assert entry.index('ohc_start_observer_baseline(') < entry.index('ohc_recovery_post_release_reserve(')
    assert entry.index('ohc_recovery_post_release_begin_offer(') < entry.index('s->guard_offer_attempted=true;')
    namespace = re.sub(r'\s+', '', entry)
    assert ('constohc_device_stack_namespacespace=s->post_release?OHC_STACK_POST_RELEASE:'
            's->arm_retry?OHC_STACK_ARM_RETRY:'
            's->legacy_lock>=0?OHC_STACK_MAINTENANCE:OHC_STACK_NORMAL;') in namespace
    assert ('if(s->recovery_directory<0||'
            '!ohc_start_observer_bind_guard(&s->observer,sealed,s->recovery_directory,space))'
            'returnNULL;') in namespace
    for filename, pin in (('ScanDeviceGuardCustody.c', '&c->private_session'),
                          ('ScanStartObserverMain.c', '&binding->private_session'),
                          ('ScanDeviceOwnerCustody.c', 'pin'),
                          ('ScanPrivateStackDaemonProvisionUnavailable.c', 'pin')):
        source = (OWNER / filename).read_text(encoding='utf-8')
        assert re.search(r'ohc_device_stack_reopen_session\([^,]+,' + re.escape(pin) + r'\)', source)
    print('P1_MAINTENANCE_ENTRY_WIRING_OK;SOURCE_ONLY;NO_DEVICE')


def main():
    app_failure_wiring()
    app_cleanup_wiring()
    maintenance_wiring()
    if sys.platform != 'darwin':
        print('SKIP: authenticated Mach Start fixture requires Darwin')
        return
    with tempfile.TemporaryDirectory(prefix='openhc-mach-start-') as name:
        d = Path(name)
        roles = [d / role for role in ('ui', 'launcher')]
        cc = ('xcrun', '--sdk', 'macosx', 'clang', '-std=c11', '-Wall', '-Wextra', '-Werror', '-pedantic')
        source = [MACH / 'StartIngressMach.c', OWNER / 'ScanPrivateStackPeerIdentityDarwin.c',
                  OWNER / 'ScanPrivateStackPeerIdentity.c', TEST]
        hashes = []
        for exe, ui in zip(roles, (1, 0)):
            sp.run([*cc, f'-DOHC_START_TEST_UI={ui}', *source, '-o', exe], check=True, timeout=60)
            sp.run(['codesign', '--force', '--sign', '-', exe], check=True, timeout=30, capture_output=True)
            p = sp.run(['codesign', '-d', '--verbose=4', exe], check=True, timeout=30, capture_output=True)
            match = re.findall(rb'^CDHash=([0-9a-f]{40})$', p.stderr, re.M)
            assert len(match) == 1
            hashes.append(bytes.fromhex(match[0].decode()))
        assert len(set(hashes)) == 2
        pins = d / 'pins'
        pins.write_bytes(b''.join(hashes))
        sp.run([roles[1], roles[0], pins], check=True, timeout=45)
        ipad = ('xcrun', '--sdk', 'iphoneos', 'clang', '-arch', 'arm64', '-miphoneos-version-min=15.0',
                *cc[4:], '-DOPENHC_MACH_RENDEZVOUS_IDENTITY', '-DOPENHC_MACH_OWNER_SESSION')
        for name in ('StartIngressMach', 'OwnerSessionGrant'):
            sp.run([*ipad, '-DOHC_OWNER_GRANT_GUARD_HANDOFF', '-DOHC_FIXED_OWNER_GRANT', '-c',
                    MACH / (name + '.c'), '-o', d / (name + '.o')], check=True, timeout=60)
        for name in ('ScanDeviceStartIngress', 'ScanFixedLauncherCustody', 'ScanFixedLauncherForeground',
                     'ScanNativeLauncherCandidateMain'):
            sp.run([*ipad, '-DOHC_OWNER_GRANT_GUARD_HANDOFF', '-DOHC_FIXED_OWNER_GRANT',
                    '-DOHC_FIXED_LAUNCHER_EXEC_CUSTODY', '-c', OWNER / (name + '.c'),
                    '-o', d / (name + '.o')], check=True, timeout=60)
        for name in ('ScanOwnerForegroundStartMach', 'ScanOwnerForegroundMach', 'ScanOwnerForeground'):
            sp.run([*ipad, '-fobjc-arc', '-DOHC_FOREGROUND_ORIGINAL_START', '-c', OWNER / (name + '.m'), '-o', d / (name + '.o')],
                   check=True, timeout=60)
        print('START_MACH_INGRESS_IPADOS_ARM64_OBJECTS_OK=9;LAUNCHER_AND_FOREGROUND;NOT_LINKED_OR_DEPLOYED')


if __name__ == '__main__':
    main()

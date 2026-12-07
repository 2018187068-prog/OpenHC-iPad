"""Add the P1 policy verifier to the already pinned BTdaemon recipe copy."""
from pathlib import Path
import sys


def render(original):
    patches = {
        'CFLAGS=( -isysroot $SDK': 'CFLAGS=( -DOHC_START_BTDAEMON_POLICY -I"$OPENHC_START_POLICY_INCLUDE_DIR" -isysroot $SDK',
        'LDFLAGS=( -framework Foundation': 'LDFLAGS=( -framework Security -framework Foundation',
        '  $OPENHC_ROOT/theos/scan-owner/ScanPrivateStackDaemonProvisionUnavailable.c ${LDFLAGS[@]} -o $OUT':
            '  $OPENHC_ROOT/theos/mach-receipt-candidate/StartTrustPolicy.c \\\n'
            '  $OPENHC_ROOT/theos/scan-owner/ScanPrivateStackDaemonProvisionUnavailable.c ${LDFLAGS[@]} -o $OUT',
        'SDK=${SDK:?set SDK to the local iPhoneOS SDK path}':
            'SDK=${SDK:?set SDK to the local iPhoneOS SDK path}\n'
            ': "${OPENHC_START_POLICY_INCLUDE_DIR:?set policy header directory}"\n'
            'test -s "$OPENHC_START_POLICY_INCLUDE_DIR/StartTrustPolicyKey.h"',
    }
    for before, after in patches.items():
        if original.count(before) != 1:
            raise ValueError('Pinned BTdaemon build recipe changed; refusing to patch')
        original = original.replace(before, after)
    return original


if __name__ == '__main__':
    original = Path(sys.argv[1]).resolve()
    derived = Path(sys.argv[2]).resolve()
    if original.parent != derived.parent:
        raise SystemExit('Derived recipe must resolve its vendor files beside the original')
    recipe = render(original.read_text(encoding='utf-8'))
    with derived.open('x', encoding='utf-8', newline='\n') as out:
        out.write(recipe)

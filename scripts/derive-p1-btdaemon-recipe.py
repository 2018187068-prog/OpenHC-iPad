"""Add the P1 policy verifier to the already pinned BTdaemon recipe copy."""
from pathlib import Path
import sys


def replace(source, before, after):
    if source.count(before) != 1:
        raise ValueError('Pinned BTdaemon source changed; refusing to patch')
    return source.replace(before, after)


def render(original):
    patches = {
        'CFLAGS=( -isysroot $SDK': 'CFLAGS=( -DOHC_START_BTDAEMON_POLICY -I"$OPENHC_START_POLICY_INCLUDE_DIR" -isysroot $SDK',
        '$ROOT/platform/daemon/src/btstack.c $ROOT/platform/daemon/src/daemon.c':
            '$ROOT/platform/daemon/src/btstack.c $ROOT/platform/daemon/src/openhc_p1_daemon.c',
        '$ROOT/platform/daemon/src/daemon_cmds.c $ROOT/platform/daemon/src/socket_connection.c':
            '$ROOT/platform/daemon/src/daemon_cmds.c $ROOT/platform/daemon/src/openhc_p1_socket_connection.c',
        'LDFLAGS=( -framework Foundation': 'LDFLAGS=( -framework Security -framework Foundation',
        '  $OPENHC_ROOT/theos/scan-owner/ScanPrivateStackDaemonProvisionUnavailable.c ${LDFLAGS[@]} -o $OUT':
            '  $OPENHC_ROOT/theos/mach-receipt-candidate/StartTrustPolicy.c \\\n'
            '  $OPENHC_ROOT/theos/scan-owner/ScanPrivateStackIssuer.c \\\n'
            '  $OPENHC_ROOT/theos/scan-owner/ScanDevicePrivateStackRoot.c \\\n'
            '  $OPENHC_ROOT/theos/scan-owner/ScanPrivateStackSessionCreate.c \\\n'
            '  $OPENHC_ROOT/theos/scan-owner/ScanPrivateStackDaemonProvisionUnavailable.c ${LDFLAGS[@]} -o $OUT',
        'SDK=${SDK:?set SDK to the local iPhoneOS SDK path}':
            'SDK=${SDK:?set SDK to the local iPhoneOS SDK path}\n'
            ': "${OPENHC_START_POLICY_INCLUDE_DIR:?set policy header directory}"\n'
            'test -s "$OPENHC_START_POLICY_INCLUDE_DIR/StartTrustPolicyKey.h"',
    }
    for before, after in patches.items():
        original = replace(original, before, after)
    return original


def render_daemon(source):
    patches = {
        'static ohc_private_stack_daemon_admission openhc_admission;':
            'static ohc_private_stack_daemon_admission openhc_admission;\n'
            'static bool openhc_owner_power;\n',
        '                    client->power_mode   = HCI_POWER_OFF;':
            '                    client->power_mode   = HCI_POWER_ON;',
        '                    btstack_linked_list_add(&clients, (btstack_linked_item_t *) client);':
            '                    btstack_linked_list_add(&clients, (btstack_linked_item_t *) client);\n'
            '                    /* Only the pinned, one-shot Owner reaches this event. */\n'
            '                    stop_power_off_timer();\n'
            '                    openhc_owner_power = true;\n'
            '                    hci_power_control(HCI_POWER_ON);',
        '                    // start power off, if last active client\n'
        '                    if (!clients_require_power_on()){\n'
        '                        start_power_off_timer();\n'
        '                    }':
            '                    /* The observer needs live OFF evidence before Guard unload. */\n'
            '                    stop_power_off_timer();\n'
            '                    openhc_owner_power = false;\n'
            '                    hci_power_control(HCI_POWER_OFF);',
        '    btstack_run_loop_set_timer(timer,100);':
            '    if (openhc_owner_power && (openhc_admission.roles.work_revoked ||\n'
            '        (openhc_admission.owner_channel && !openhc_admission.owner_channel->active))) {\n'
            '        stop_power_off_timer();\n'
            '        openhc_owner_power = false;\n'
            '        hci_power_control(HCI_POWER_OFF);\n'
            '    }\n'
            '    btstack_run_loop_set_timer(timer,100);',
    }
    patches.update({
        'ohc_private_stack_daemon_provision(&openhc_admission,3)':
            'ohc_private_stack_daemon_provision_session(&openhc_admission,3,btstack_server_storage_path)',
        '    socket_connection_register_packet_callback(&daemon_client_handler);':
            '    socket_connection_register_packet_callback(&daemon_client_handler);\n'
            '    if (!ohc_private_stack_daemon_listening(&openhc_admission)) return -1;',
    })
    for before, after in patches.items():
        source = replace(source, before, after)
    return source


def render_socket_connection(source):
    # Admission already verifies each connection. Consume the Owner socket
    # once, even after close. Observer sockets retain their existing behavior.
    source = replace(source, 'static btstack_linked_list_t parked = NULL;',
                     'static btstack_linked_list_t parked = NULL;\nstatic bool openhc_owner_socket_admitted;')
    source = replace(source, '    if (role == OHC_PRIVATE_STACK_DENIED) return NULL;',
                     '    if (role == OHC_PRIVATE_STACK_DENIED ||\n'
                     '        (role == OHC_PRIVATE_STACK_OWNER && openhc_owner_socket_admitted)) return NULL;')
    return replace(source, '    btstack_linked_list_add( &connections, &conn->linked_connection.item);\n    \n    return conn;',
                   '    btstack_linked_list_add( &connections, &conn->linked_connection.item);\n'
                   '    if (role == OHC_PRIVATE_STACK_OWNER) openhc_owner_socket_admitted = true;\n\n    return conn;')


if __name__ == '__main__':
    original = Path(sys.argv[1]).resolve()
    derived = Path(sys.argv[2]).resolve()
    if original.parent != derived.parent:
        raise SystemExit('Derived recipe must resolve its vendor files beside the original')
    recipe = render(original.read_text(encoding='utf-8'))
    daemon = original.parent / 'platform/daemon/src'
    outputs = (
        (derived, recipe),
        (daemon / 'openhc_p1_daemon.c', render_daemon((daemon / 'daemon.c').read_text(encoding='utf-8'))),
        (daemon / 'openhc_p1_socket_connection.c',
         render_socket_connection((daemon / 'socket_connection.c').read_text(encoding='utf-8'))),
    )
    for path, content in outputs:
        with path.open('x', encoding='utf-8', newline='\n') as out:
            out.write(content)

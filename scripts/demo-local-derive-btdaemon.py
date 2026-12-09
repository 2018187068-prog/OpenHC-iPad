#!/usr/bin/env python3
# Derive the fixed-FD Demo daemon from the pinned vendor recipe.
# Exact single-match patches fail on vendor drift and preserve original files.
from pathlib import Path
import sys


def replace(source, before, after):
    count = source.count(before)
    if count != 1:
        raise ValueError(f'Expected one vendor anchor, found {count}: {before[:100]!r}')
    return source.replace(before, after, 1)


def render_recipe(source):
    source = replace(source, '$ROOT/platform/daemon/src/daemon.c',
                     '$ROOT/platform/daemon/src/openhc_demo_daemon.c')
    source = replace(source, '$ROOT/platform/daemon/src/socket_connection.c',
                     '$ROOT/platform/daemon/src/openhc_demo_socket_connection.c')
    source = replace(source, '-DHAVE_UNIX_SOCKETS',
                     '-DHAVE_UNIX_SOCKETS -DOHC_START_BTDAEMON_POLICY')
    source = replace(source, '-I$OPENHC_ROOT/theos/scan-owner',
                     '-I$OPENHC_ROOT/theos/demo-local -I$OPENHC_ROOT/theos/scan-owner')
    start = source.index('  $OPENHC_ROOT/theos/scan-owner/ScanPrivateStackEndpoint.c \\\n')
    end = source.index('${LDFLAGS[@]} -o $OUT', start)
    source = source[:start] + (
        '  $OPENHC_ROOT/theos/demo-local/DemoBTdaemon.c \\\n'
        '  $OPENHC_ROOT/theos/demo-local/DemoDarwin.c \\\n'
        '  $OPENHC_ROOT/theos/scan-owner/ScanPrivateStackClientAdmission.c ') + source[end:]
    return source


def render_daemon(source):
    source = replace(source, '#include "ScanPrivateStackSession.h"\n', '')
    source = replace(source, '#include "ScanPrivateStackGuardChannel.h"\n#include "ScanPrivateStackDaemonAdmission.h"\nstatic ohc_private_stack_daemon_admission openhc_admission;', r'''#include "DemoDarwin.h"
#include <signal.h>
extern int openhc_demo_daemon_prepare(void);
extern bool openhc_demo_storage(const char *);
extern int openhc_demo_adopt_owner(int);
static void openhc_demo_stop(void);
static bool openhc_stopping, openhc_off_observed;
static int openhc_power_error;
static volatile sig_atomic_t openhc_signal;
static int64_t openhc_stop_deadline;
static void openhc_demo_off(void) {
    if (!openhc_stopping) return;
    const char off = OHC_DEMO_OFF_BYTE;
    hci_close();
    int error = demo_write(3, &off, 1, demo_now() + 1000);
    exit(error ? 74 : 0);
}''')
    source = replace(source, '            hci_state = packet[2];',
                     '            hci_state = packet[2];\n'
                     '            openhc_off_observed = hci_state == HCI_STATE_OFF;\n'
                     '            /* The run-loop timer consumes the OFF witness outside this callback. */')
    begin = source.index('static void daemon_sigint_handler(int param){')
    end = source.index('// MARK: manage power off timer', begin)
    source = source[:begin] + r'''static void daemon_sigint_handler(int param){
    (void)param;
    openhc_signal = 1;
}
static btstack_data_source_t openhc_guard_source;
static void openhc_demo_stop(void){
    if (openhc_stopping) return;
    openhc_stopping = true;
    openhc_stop_deadline = demo_now() + 7000;
    btstack_run_loop_disable_data_source_callbacks(&openhc_guard_source, DATA_SOURCE_CALLBACK_READ);
    hci_power_control(HCI_POWER_OFF);
}
static void openhc_guard_handler(btstack_data_source_t *source,btstack_data_source_callback_type_t type){
    (void)source;(void)type;
    openhc_demo_stop();
}
static btstack_timer_source_t openhc_admission_timer;
static void openhc_admission_tick(btstack_timer_source_t *timer){
    if (openhc_signal || !demo_parent_is(OHC_DEMO_GUARD)) openhc_demo_stop();
    if (openhc_stopping && openhc_off_observed && hci_get_state() == HCI_STATE_OFF) openhc_demo_off();
    if (openhc_stopping && demo_now() >= openhc_stop_deadline) exit(74);
    btstack_run_loop_set_timer(timer,100);
    btstack_run_loop_add_timer(timer);
}

''' + source[end:]
    source = replace(source, '    if (!ohc_private_stack_daemon_admission_refresh(&openhc_admission)) return -1;\n', '')
    begin = source.index('    /* No transport/client loop may run unless the private listener was created')
    end = source.index('    socket_connection_register_packet_callback(&daemon_client_handler);', begin)
    source = source[:begin] + source[end:]
    source = replace(source, '    socket_connection_register_packet_callback(&daemon_client_handler);',
                     '    socket_connection_register_packet_callback(&daemon_client_handler);\n'
                     '    if (openhc_demo_adopt_owner(4) || openhc_power_error) return -1;\n'
                     '    const char ready = OHC_DEMO_READY_BYTE;\n'
                     '    if (demo_write(3, &ready, 1, demo_now() + 1000)) return -1;')
    begin = source.index('    /* The Guard captures the exec incarnation')
    end = source.index('\n}\n', begin)
    source = source[:begin] + r'''    if (openhc_demo_daemon_prepare()) return 78;
    signal(SIGTERM, daemon_sigint_handler);
    return btstack_server_run(0);''' + source[end:]
    source = replace(source, '!ohc_private_stack_guard_channel_adopt(3)',
                     '(!demo_parent_is(OHC_DEMO_GUARD) || demo_configure_fd(3))')
    source = replace(source, '                    client->power_mode   = HCI_POWER_OFF;',
                     '                    client->power_mode   = HCI_POWER_ON;')
    source = replace(source, '                    btstack_linked_list_add(&clients, (btstack_linked_item_t *) client);',
                     '                    btstack_linked_list_add(&clients, (btstack_linked_item_t *) client);\n'
                     '                    stop_power_off_timer();\n'
                     '                    openhc_power_error = hci_power_control(HCI_POWER_ON);')
    source = replace(source, '                    // start power off, if last active client\n'
                     '                    if (!clients_require_power_on()){\n'
                     '                        start_power_off_timer();\n'
                     '                    }',
                     '                    stop_power_off_timer();\n'
                     '                    hci_power_control(HCI_POWER_OFF);')
    source = replace(source, '    printf("OpenHC private BTstack candidate at %s\\n", btstack_session_socket);',
                     '    puts("OpenHC private Demo BTstack");')
    source = replace(source, '                    log_info("BTstack up and running at %s",  bd_addr_to_str(addr));',
                     '                    log_info("Private BTstack controller ready");')
    source = replace(source, 'static char btstack_session_socket[sizeof(((struct sockaddr_un *)0)->sun_path)];\n', '')
    source = replace(source, ' || !btstack_session_socket[0]', '')
    start = source.index('    char canonical[PATH_MAX];', source.index('static bool btstack_configure_private_session'))
    end = source.index('    return btstack_server_storage_path != NULL;', start)
    source = (source[:start] + '    if (!openhc_demo_storage(directory)) return false;\n'
              '    btstack_server_storage_path = strdup(directory);\n' + source[end:])
    return source


def render_socket(source):
    anchor = 'void static socket_connection_emit_connection_closed(connection_t *connection){'
    source = replace(source, anchor, r'''int openhc_demo_adopt_owner(int fd){
    if (fd != 4) return -1;
    connection_t *connection = socket_connection_register_new_connection(fd);
    if (!connection) return -1;
    socket_connection_emit_connection_opened(connection);
    return 0;
}

''' + anchor)
    start = source.index('static ohc_private_stack_endpoint private_stack_endpoint')
    end = source.index('\n/**\n * create socket connection to BTdaemon', start)
    source = source[:start] + 'int socket_connection_create_unix(char *path){ (void)path; return -1; }\n' + source[end:]
    source = replace(source, '#include "ScanPrivateStackEndpoint.h"\n', '')
    source = replace(source, '    if (bytes_read <= 0){',
                     '    if (bytes_read < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) return;\n'
                     '    if (bytes_read <= 0){')
    return source


def main():
    original, derived = (Path(arg).resolve() for arg in sys.argv[1:])
    if original.parent != derived.parent:
        raise ValueError('The derived recipe must sit beside the original')
    daemon = original.parent / 'platform/daemon/src'
    outputs = (
        (derived, render_recipe(original.read_text(encoding='utf-8'))),
        (daemon / 'openhc_demo_daemon.c', render_daemon((daemon / 'daemon.c').read_text(encoding='utf-8'))),
        (daemon / 'openhc_demo_socket_connection.c', render_socket((daemon / 'socket_connection.c').read_text(encoding='utf-8'))),
    )
    if any(path.exists() for path, _ in outputs):
        raise ValueError('Derived output already exists')
    for path, content in outputs:
        with path.open('x', encoding='utf-8', newline='\n') as output:
            output.write(content)


if __name__ == '__main__':
    main()

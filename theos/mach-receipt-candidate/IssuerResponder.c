#include "IssuerDiagnostic.h"
#include "IssuerLease.h"
#include "MachReceipt.h"
#ifdef OPENHC_MACH_OWNER_SESSION
#include "OwnerSessionReply.h"
#endif
#include "ReceiptIdentity.h"
#include "Rendezvous.h"
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <sys/socket.h>
#include <unistd.h>

static volatile sig_atomic_t stopping;
static const struct timespec interval = {.tv_nsec = 10 * 1000 * 1000};

static void stop(int sig) { (void)sig; stopping = 1; }

typedef struct {
    mach_port_t service;
    ohc_receipt_identity app, launcher, guard;
    audit_token_t app_token;
    mach_port_t app_reply;
    pid_t child;
    ohc_issuer_transaction transaction;
    bool started;
    int status;
    uint64_t cutoff, attempt;
    int transfer;
    ohc_issuer_lease_pair lease;
} issuer;

static bool app_alive(issuer *state) {
    return !stopping && ohc_identity_check(&state->app_token, &state->app) &&
        ohc_rendezvous_has_right(state->app_reply, MACH_PORT_TYPE_SEND_ONCE);
}

static bool gate_child(const audit_token_t *sender, mach_port_t reply, uint64_t nonce,
    uint64_t deadline, void *context) {
    issuer *state = context;
    ohc_issuer_entry entry = state->transaction.consumed == 0 ?
        OHC_ISSUER_LAUNCHER_ENTRY : OHC_ISSUER_GUARD_ENTRY;
    ohc_receipt_identity *pin = entry == OHC_ISSUER_LAUNCHER_ENTRY ? &state->launcher : &state->guard;
    if (state->transaction.consumed == OHC_ISSUER_GUARD_ENTRY ||
        sender->val[5] != (uint32_t)state->child ||
        nonce != state->transaction.nonce[entry - 1] || deadline != state->transaction.deadline ||
        !ohc_rendezvous_has_right(reply, MACH_PORT_TYPE_SEND_ONCE)) return false;
    bool identity = ohc_identity_check(sender, pin);
    bool live = app_alive(state);
    bool consumed = ohc_issuer_consume(&state->transaction, entry, nonce, deadline,
        ohc_issuer_now(), live, identity);
    if (!consumed) {
        state->status = state->transaction.revoked ? 64 :
            entry == OHC_ISSUER_LAUNCHER_ENTRY ? 62 : 63;
    }
    if (!consumed) return false;
    if (!app_alive(state)) { state->transaction.revoked = true; state->status = 64; return false; }
    const ohc_issuer_lease_tag tag = {state->attempt, deadline, nonce};
    if (!ohc_issuer_lease_offer(&state->lease, entry - 1, state->transfer, &tag)) {
        state->status = 77;
        return false;
    }
    return true;
}

static bool launch(issuer *state) {
    int channel[2], transfer[2];
    if (!ohc_issuer_socket_pair(SOCK_DGRAM, transfer)) return false;
    state->transfer = transfer[0];
    int child_transfer = fcntl(transfer[1], F_DUPFD_CLOEXEC, 8);
    close(transfer[1]);
    if (child_transfer < 0) return false;
    if (pipe(channel) != 0) { close(child_transfer); return false; }
    /* Reserve a source distinct from the child slot. The remaining pipe
     * ends are excluded by CLOEXEC_DEFAULT. Both frames fit in one write. */
    int source = fcntl(channel[0], F_DUPFD_CLOEXEC, 8);
    const ohc_issuer_challenge challenges[2] = {
        {state->transaction.nonce[0], state->transaction.deadline},
        {state->transaction.nonce[1], state->transaction.deadline},
    };
    bool ready = source >= 0 && write(channel[1], challenges, sizeof(challenges)) == sizeof(challenges);
    close(channel[0]);
    close(channel[1]);
    if (!ready) {
        if (source >= 0) close(source);
        close(child_transfer);
        return false;
    }
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attributes;
    bool actions_ready = posix_spawn_file_actions_init(&actions) == 0;
    bool attributes_ready = posix_spawnattr_init(&attributes) == 0;
    char *const argv[] = {(char *)OHC_ISSUER_LAUNCHER_PATH, NULL};
    char *const env[] = {NULL};
    bool prepared = actions_ready && attributes_ready &&
        posix_spawnattr_setflags(&attributes, POSIX_SPAWN_CLOEXEC_DEFAULT) == 0 &&
        posix_spawn_file_actions_adddup2(&actions, source, OHC_ISSUER_PRIVATE_FD) == 0 &&
        posix_spawn_file_actions_adddup2(&actions, child_transfer, OHC_ISSUER_LEASE_FD) == 0 && app_alive(state);
    uint64_t now = ohc_issuer_now();
    bool spawned = prepared && now && now < state->transaction.deadline &&
        posix_spawn(&state->child, OHC_ISSUER_LAUNCHER_PATH, &actions, &attributes, argv, env) == 0;
    if (actions_ready) posix_spawn_file_actions_destroy(&actions);
    if (attributes_ready) posix_spawnattr_destroy(&attributes);
    close(source);
    close(child_transfer);
    return spawned;
}

static bool gate_app(const audit_token_t *sender, mach_port_t reply, uint64_t attempt,
    uint64_t deadline, void *context) {
    issuer *state = context;
    uint64_t now = ohc_issuer_now();
    if (state->started || !attempt || !now || deadline <= now ||
        deadline > state->cutoff || deadline - now > UINT64_C(10000000000) || !ohc_identity_check(sender, &state->app) ||
        !ohc_rendezvous_has_right(reply, MACH_PORT_TYPE_SEND_ONCE)) return false;

    state->started = true;
    state->app_token = *sender;
    state->app_reply = reply;
    state->attempt = attempt;
    state->transaction.deadline = deadline;
    arc4random_buf(state->transaction.nonce, sizeof(state->transaction.nonce));
    if (!state->transaction.nonce[0] || !state->transaction.nonce[1] ||
        state->transaction.nonce[0] == state->transaction.nonce[1] || !ohc_issuer_lease_open(&state->lease) || !launch(state)) {
        state->status = 61;
        return false;
    }
    for (;;) {
        int status;
        pid_t waited = waitpid(state->child, &status, WNOHANG);
        if (waited == state->child) {
            if (WIFEXITED(status) && WEXITSTATUS(status) == 75) state->status = 65;
            if (WIFEXITED(status) && WEXITSTATUS(status) == 76) state->status = 77;
            bool done = state->transaction.consumed == OHC_ISSUER_GUARD_ENTRY &&
                WIFEXITED(status) && WEXITSTATUS(status) == 0;
            state->child = -1;
            if (done) {
                now = ohc_issuer_now();
                ohc_issuer_lease_close(&state->lease);
                close(state->transfer);state->transfer = -1;
                if (app_alive(state) && now && now < deadline) return true;
                state->status = 64;
            }
            break;
        }
        /* Exclusive wait custody prevents PID reuse. A failed wait ends
         * custody, so no signals or further handoffs use that PID. */
        if (waited < 0) {
            if (errno == EINTR) continue;
            state->child = -1;
            break;
        }
        now = ohc_issuer_now();
        if (!now || now >= deadline || !app_alive(state)) {
            state->transaction.revoked = true;
            state->status = 64;
            break;
        }
        (void)ohc_receipt_receive_gated(state->service, gate_child, state);
        if (state->status) break;
        nanosleep(&interval, NULL);
    }
    ohc_issuer_lease_close(&state->lease);
    if (state->child > 0) {
        /* Signal only the unreaped direct child. Bound collection even if
         * the kernel has not yet scheduled the terminating process. */
        kill(state->child, SIGKILL);
        for (unsigned retry = 0; retry < 20; ++retry) {
            if (waitpid(state->child, NULL, WNOHANG) != 0) break;
            nanosleep(&interval, NULL);
        }
    }
    if (!state->status) {
        state->status = state->transaction.consumed == OHC_ISSUER_GUARD_ENTRY ? 66 :
            state->transaction.consumed == OHC_ISSUER_LAUNCHER_ENTRY ? 63 : 62;
    }
    return false;
}

#ifdef OPENHC_MACH_OWNER_SESSION
static bool gate_owner(const audit_token_t *sender, mach_port_t reply, uint64_t attempt,
    uint64_t deadline, void *context) {
    issuer *state = context;
    uint64_t now = ohc_issuer_now();
    return !stopping && attempt && now && deadline > now && deadline <= state->cutoff &&
        deadline - now <= UINT64_C(10000000000) &&
        ohc_rendezvous_has_right(reply, MACH_PORT_TYPE_SEND_ONCE) &&
        ohc_identity_check(sender, &state->app);
}
/* No production grant: the installed diagnostic neither retains the sealed
 * start-role issuer nor has an admitted independent Guard. The future grant
 * must make ohc_start_role_take_foreground() on the original authority/pin
 * after live Guard admission, not construct a pair here or reuse gate_app. */
#endif

int main(void) {
    if (getuid() != 501 || geteuid() != 501) return 67;
    struct sigaction action = {.sa_handler = stop}, children = {.sa_handler = SIG_DFL};
    if (sigemptyset(&action.sa_mask) || sigemptyset(&children.sa_mask) ||
        sigaction(SIGTERM, &action, NULL) || sigaction(SIGINT, &action, NULL) ||
        sigaction(SIGCHLD, &children, NULL)) return 67;
    issuer state = {.transfer = -1, .lease = OHC_ISSUER_LEASE_EMPTY};
    if (!ohc_identity_load_role(&state.app, OHC_ISSUER_APP) ||
        !ohc_identity_load_role(&state.launcher, OHC_ISSUER_LAUNCHER) ||
        !ohc_identity_load_role(&state.guard, OHC_ISSUER_GUARD)) return 68;
    if (bootstrap_check_in(bootstrap_port, OHC_RENDEZVOUS_LABEL, &state.service) != KERN_SUCCESS ||
        !ohc_rendezvous_has_right(state.service, MACH_PORT_TYPE_RECEIVE)) return 69;
    uint64_t now = ohc_issuer_now();
    state.cutoff = now + UINT64_C(60000000000);
    while (now && now < state.cutoff && !stopping && !state.started) {
#ifdef OPENHC_MACH_OWNER_SESSION
        if (ohc_receipt_receive_with_owner(state.service, gate_app, gate_owner, NULL, &state)) state.status = 60;
#else
        if (ohc_receipt_receive_gated(state.service, gate_app, &state)) state.status = 60;
#endif
        nanosleep(&interval, NULL);
        now = ohc_issuer_now();
    }
    ohc_issuer_lease_close(&state.lease);
    if (state.transfer >= 0) close(state.transfer);
    /* Let UIKit poll the final observation while the named send right is
     * still valid. Do not dispatch another transaction during this window. */
    while (state.status == 60 && now && now < state.transaction.deadline && !stopping) {
        nanosleep(&interval, NULL);
        now = ohc_issuer_now();
    }
    if (mach_port_mod_refs(mach_task_self(), state.service, MACH_PORT_RIGHT_RECEIVE, -1)) return 69;
    return state.status ? state.status : state.started ? 66 : 45;
}

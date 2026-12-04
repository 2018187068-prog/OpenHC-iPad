#ifndef OHC_SCAN_OWNER_STATE_DIRECTORY_H
#define OHC_SCAN_OWNER_STATE_DIRECTORY_H

/* Read-only deployment check. The trusted bootstrap must already have
 * verified the physical rootless root and keep this borrowed FD valid for
 * the call. This function does not resolve /var/jb, authenticate the root's
 * provenance, or grant caller/recovery authority. No path or environment
 * input. Returns an owned CLOEXEC FD for var/lib/openhc/owner, or -1/errno.
 * A future issuer must retain the FD for the journal, not reopen by path. */
int ohc_owner_state_directory_open(int verified_root);
/* Same verification, isolated sibling leaf; never the recovery journal. */
int ohc_owner_noradio_state_directory_open(int verified_root);

#endif

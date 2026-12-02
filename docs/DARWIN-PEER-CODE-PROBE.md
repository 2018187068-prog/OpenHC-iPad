# Non-admitting Darwin host peer-code probe

`python3 scripts/test-darwin-peer-code-probe.py` runs only on macOS. The
existing hosted `macos-15` Owner job builds the executable and the two fixture
clients with the macOS SDK. The clients are independently built and ad hoc
signed in a private temporary directory; they need no certificate, Team ID,
entitlements, or real identity data. The runner strictly verifies the signatures
and pins two distinct CodeDirectory hashes from the local build as explicit
requirements. The connecting peer sends no application bytes and does not
supply a PID, path, token, or signing requirement.

The observer borrows a freshly accepted AF_UNIX stream endpoint. It samples
`SOL_LOCAL / LOCAL_PEERTOKEN`, rejects wrong-size and all-zero token samples,
passes the full token as `CFData` under `kSecGuestAttributeAudit` to
`SecCodeCopyGuestWithAttributes`, and requires `SecCodeCheckValidity` with the
independent explicit requirement. It accepts no PID or UID lookup fallback.
The observer resamples the token and refuses changes or observed disappearance.
This is not atomic with exec, process exit, or later use of the connection.
The runner independently reaps only its own clients and runs bounded cases,
including a client closed and reaped before sampling. No token, PID, path, or
hash is emitted in the result markers.

Apple XNU [`bsd/sys/un.h`][un] and [`bsd/kern/uipc_usrreq.c`][usrreq]
at `xnu-11417.121.6` define `LOCAL_PEERTOKEN` and show that
it uses the connected peer socket's `last_pid` to look up a task token **at
query time**. This is socket attribution, not a credential for a later
writer after FD transfer, an immutable connector credential, or a way to
authenticate the original app behind an inherited socketpair. Apple Security's
[`SecCode.h`][seccode] guards the guest lookup with
`TARGET_OS_OSX`; the Apple headers do not provide that lookup as a public
iPhoneOS API. A Darwin socket declaration alone does not establish availability
of the full chain on iPad. [Apple TN3127][tn3127] documents `cdhash` requirements;
these pins approve only these ephemeral fixture builds, not a production signer.

Nothing links this code into a provider or launch path. A production design
still needs a supported target identity API, an independently reviewed signed
executable policy, and evidence binding identity to the exact non-delegated
handoff. Configuration provenance, descriptor custody and recovery remain
separate requirements. Production stays deny-all.

[un]: https://github.com/apple-oss-distributions/xnu/blob/xnu-11417.121.6/bsd/sys/un.h
[usrreq]: https://github.com/apple-oss-distributions/xnu/blob/xnu-11417.121.6/bsd/kern/uipc_usrreq.c
[seccode]: https://github.com/apple-oss-distributions/Security/blob/db15acbe6a7f257a859ad9a3bb86097bfe0679d9/OSX/libsecurity_codesigning/lib/SecCode.h
[tn3127]: https://developer.apple.com/documentation/technotes/tn3127-inside-code-signing-requirements

# Owner Start grant: transaction seam (not installed)

`OwnerSessionGrant.c` joins the existing owner-request receive gate and its
`ohc_owner_reply` encoder to the real role issuer and observer adapter. The
fixture is the separate responder: it drives `ohc_owner_grant_receive` over an
unnamed service port on Darwin. The installed `IssuerResponder` still passes a
null grant; its diagnostic app/launcher/Guard policy is **not** a production
identity source and cannot initialize an installed Start grant.

## Who owns the transaction

The intended context owner is the **fixed native launcher process, on the
serial executor that runs `ohc_native_fixed_launch_guard`**. This executor
already retains `startIssuer` and `startPin` for that Start and is the one place
that can authorize transferring the untouched foreground ends. Keep the Mach
receive loop on that executor, with the verified foreground audit pin, native
authority and observer/channel in the same transaction lifecycle. Do not run
this in UIKit, the diagnostic `IssuerResponder` process, or a Guard process
that imported only the Owner roles. No FD/pointer is exported to bridge a
process boundary other than the real encoded foreground reply itself.

Before installing a context, the launcher must have: (1) an exact kernel audit
token pinned at a trusted foreground authorization boundary and an independently
approved executable identity capable of a live incarnation-aware check; (2) the
single original `CLOCK_MONOTONIC` nanosecond cutoff, never derived back from native
milliseconds (the native cutoff is its floor, so native work can end slightly
earlier, never later); (3) the real sealed authority and its already retained
role issuer/pin, with trusted native configuration, original lease and private
recovery state; and (4) the real adapter over a separately authenticated,
incarnation-pinned observer with fresh admission evidence. The grant does not
learn pins from requests, create or look up a replacement issuer, or take new
leases. The fixture provides isolated inert substitutes only for these external
inputs, not for the grant checks or role/observer adapters.

The launcher owns the context until cancellation or terminal teardown, not until
the reply call returns. Serialize `ohc_owner_grant_cancel` before freeing its
borrowed authority, observer or channel context; permanently clear pointers and
revoke untaken roles. The bridge holds an issuer reference, so early provider
revocation/destruction (which must revoke before freeing authority) denies via
the retained issuer rather than relooking up a replacement or dereferencing freed
authority. Surface lifecycle cancellation before dropping the service or
progressing native teardown, including deadline expiry. After the exact take the
context stays spent even if conversion or send fails: the real encoder closes
both transferred FDs and discards unsent fileports. After send succeeds the
client owns the fileports/FDs (cancel destroys those queued; the recipient closes
those already imported), and the native launcher/Guard still owns Stop/recovery.

No deployable authority is supplied by this milestone. The launcher does not
yet possess the production audit identity provisioning, sealed configuration and
original deadline, independently authenticated target observer, or verified
service routing required here. The platform and target acceptance gaps in
`docs/SCAN-OWNER-PRODUCTION-AUTHORITY-DECISION.md` remain open.

## Fixture

- Darwin: `python3 theos/mach-receipt-candidate/test-owner-session-grant.py`
  exercises the actual receive gate, encoder, decode and both original endpoints;
  it also covers an encoded denial without a take, a replay on a fresh reply
  port, cancellation with queued fileports, and receive-right destruction
  after take inside the real encoder (both peers must see EOF even if Mach reports send success).
  The service is local and the test obtains its sender pin in a separate Mach
  exchange before any Start.
- Other POSIX hosts: the same command runs the callback tests independently of
  Mach, with real socketpair custody and real adapter admission. Tests prove
  mismatches/non-admission leave both original endpoints untaken, no duplicate,
  and cancellation/revocation closes both. Only the transport ABI types needed
  to compile the callback are stubbed; this mode never simulates Mach replies.
- Windows (or any host with Zig): `python theos/mach-receipt-candidate/test-owner-session-grant.py --compile-only`
  strictly compiles and links the full Darwin fixture and bridge for arm64 macOS.

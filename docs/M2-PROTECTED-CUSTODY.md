# M2: Local custodian decision and proof boundary

**Selected for an inert experiment only:** a trusted local custodian is a
separate process from the request launcher. It creates and retains the socket
pairs and revocation anchors; it directly spawns and reaps its original child.
Production remains deny-all. No production transport or privilege grant is
selected by the experiment.

## Origin and threat scope

- Project route: the original receiver/lease stays on one generation and
  absolute deadline; Stop or loss revokes its access. The locally administered
  rootless Theos/`ldid -S` route does not require official Apple signing.
  `docs/SCAN-OWNER-INTEGRATION.md` (historical `dd061e5`) explicitly excludes
  protection against an attacker who already controls root. The trusted local
  administrator/bootstrap and installed trusted code are the proposed TCB;
  foreground inputs, peers, ordinary mobile apps, paths supplied by clients and
  all request metadata are outside it. Installer trust is not app admission.
- Restoration safety is not optional. `5b4ee73` and
  `scripts/btstack-power-recovery.sh` establish independent recovery;
  `3605d6e` adds durability and private-role ownership; `1f170ca` binds native
  recovery and resume evidence to the independently pinned guard incarnation.
  Unknown exit/baseline/OFF stays fenced, publication must come from the
  independent guard, and restart must not turn a historical record into a
  live result or renew the original deadline.
- Exact-exec/provenance details were added as implementation safeguards, not
  as a claim that the device defends against malicious root. The historical
  `dd061e5` integration notes require a reviewed root-controlled caller policy
  with exec/PID-reuse and endpoint replacement coverage; `053bace` expressly
  rules out making socket peer metadata authority; `8a48616` limits the field
  preflight to inert self-exec and FD mechanics. Keep the established admission
  check: the issuer must bind foreground and guard/owner roles to the intended
  original execution, not a look-up by PID, path, UID, socket or echoed token.
  No contract change is required for this experiment. If a later design relies
  on administrator-managed execution constraints, the specific constraints
  and race handling must be reviewed rather than implicitly trusted.

## Mechanism comparison

| Design | Privilege, custody and replay | Exit/crash and recovery | Target proof still needed |
| --- | --- | --- | --- |
| Local trusted helper, separate from the requester (selected for inert test) | Admin-controlled custodian; any real fixed service access would be separately privileged. It owns anchors and directly owns its original child, issues fixed roles once per protected original transaction and offers no arbitrary privileged command API. | Requester exit does not remove anchors. A custodian/guard crash can sever wait custody and drop anchors; two surviving delivered endpoints may still be live, so crash is not revocation or restoration proof. Persist unresolved state; no adoption by saved PID, automatic replacement or publication. | How the authorized mobile foreground and exact intended guard exec obtain protected, instance-bound roles; constrained native permissions, lifecycle, peer loss and durable independent observations. |
| `launchd`-style managed custodian (potential later lifecycle wrapper) | Trusted admin config may select process and domain. The managed process, not the plist, owns anchors and child; it still needs the same single-use protected issuer. The existing ping helper is not this policy. | Management may decouple launcher exit and supervise crashes; restart loses the original live child/FD custody unless separately proven, and cannot publish recovery from restart or prior state. | Actual target launch domain, permissions and lifecycle; exact exec and foreground authorization are not implied by launchd or DAC. |
| Current denied path and descriptor provisioner | Fixed spawns can map owner fd3/4/5, with anchors in the provisioner. No role issuer is linked; guard spawn does not carry a bootstrap capability. Socket metadata cannot construct a grant. | No deployed custodian across launcher exit. Journal and independent incarnation checks are useful but never a substitute for live actor custody or recovery evidence. | Protected issuer and custody, plus separate native observers. No authority from paths/PIDs/UIDs, FD numbers, or `LOCAL_PEERTOKEN`. |

## Narrow offline evidence and next proof card

`receiver-recovery-posix-tests.c` uses one fixed, synthetic request on a private
channel supplied by the test parent, not an external API or proof of caller
identity. In the success case an independent custodian uses the real
`ScanPrivateDescriptors` provisioner, gives disjoint roles to two real inert
exec children, verifies the requester has exited and been reaped, verifies all
three original role pairs still carry data, then revokes and observes EOF
while both recipients remain alive. The same request is refused on replay;
invalid input does not consume the request. A separate partial-take case leaves
no role child or published owner pair and finishes by revoking the taken peers.
No service calls, ARM, provider configuration, target identity, or recovery
publication occur. It does not exercise target privilege, exec authentication,
production spawn flags, or guard crash recovery. The test is part of the
existing POSIX runner; compile/link alone is not execution evidence.

The next separately authorized target proof, once an enforcing protection is
named, is a no-ARM test with inert images on the actual install: issue once
only to the pinned foreground and guard, refuse unauthorized same-user,
substituted/re-executed and replay instances with otherwise unchanged request
data; launcher exit must leave the custodian able to revoke. Retain only
bounded yes/no outcomes, no identity material. No install, bootstrap, target
access or execution is authorized by this card.

Independent work does not need to wait for issuer selection: keep structural
snapshot consistency/refusal in the existing config adapter, identify real
local config provenance without copying credentials, and define narrow typed
observations for original child exit, exact Apple/BTstack jobs/processes,
baseline registration, OFF and durable finalization. Unknown observations
must not publish restoration. The incarnation/fresh-query and structural
config checks are already covered in the audited software; this slice changes
none of those providers.

### Recovery helper inventory adapter

`scripts/btstack-power-trial.py` uses `service()` for fixed `launchctl print`
registration queries. Its `processes()` collects bounded `ps` text, decodes
with replacement and filters rows before `named()` compares the final field's
basename. The post-restore `Trial.restore()` checks both helper names there.
`scripts/btstack-power-recovery.sh` uses a separate bounded `ps` invocation in
`process_absent()` for BTdaemon and bluetoothd, and `registered()` checks fixed
jobs. Its `RESTORED` marker is not an inventory of the two helpers. Neither
interface supplies explicit unfiltered coverage and untruncated executable-name
semantics to native recovery. Exit zero, job registration, and child reap are
not sufficient evidence for helper absence. Do not mark these outputs COMPLETE.

`ScanRecoveryProcessInventory.h` converts borrowed, bounded, typed process
rows into `recovery_helpers` for exactly one observation. It requires exact
basenames and ordered unique positive PIDs, rejects ambiguous or unsupported
names rather than normalizing them, and does not treat an empty inventory as
complete. A validated partial inventory can show presence, never absence;
failed or truncated inventories cannot show either. The inert fixture supplies
synthetic rows and exercises the existing OFF, finalized and fresh-publication
gates. Only a separately validated collector can attest successful coverage of
the relevant process domain and exact untruncated names. PID is a duplicate-row
check here, not executable identity or authority. No collector, provider link,
target permission, or live observation is supplied by this adapter.

The separate `ScanRecoveryProcessCollector.h` is a host fixture collector, not
a production integration. Its injected seam sorts and validates bounded PID
and name results, rejects duplicate and unreadable entries, and always emits
PARTIAL. Process races and PID reuse cannot be ruled out by this observer and
never establish absence. The Darwin fixture filters the owned-child listing
to its exact blocked synthetic PID before calling `proc_name`; it does not
read names for other children. The kernel API can return an empty result for
both no children and an unavailable listing, so empty remains UNKNOWN. The
fixture separately waits for its exact child. It never scans the real host
process table, and child scope cannot prove system-domain absence. These
`libproc` interfaces are XNU interfaces, not an established iPadOS production
contract. The process-name field does not prove executable basename, whether
the kernel name was truncated, or signing identity. Offline injected cases
and existing inventory tests model complete, partial, failed and truncated
states without real process identities.

### Deployment assumptions remain distinct

The deployment goal is a self-owned jailbroken iPad with trusted administrator
installation. That narrows the intended adversary model: this work does not
claim defense against an administrator or root who can replace installed code.
It does not remove the functional requirements that the original owner and
guard binding remain pinned, private role descriptors are issued once to the
intended execution, the original deadline is not renewed, and failure keeps
Bluetooth recovery fenced until independently supported. Exact executable
attribution and descriptor custody are current implementation constraints;
this host collector neither satisfies nor changes them. No tradeoff to those
contracts is proposed here. In particular, a child-only host observation
cannot establish iPad process coverage, target executable identity, Apple job
state, or that restoring Bluetooth is safe.

### BTServer.le registration adapter

The trial and recovery scripts query `system/com.apple.BTServer.le` alongside
separate process checks. The recovery script's `registered()` reduces its
lookup to command success. The trial script treats exit 113 as absence.
The adapter requires independently established scope and status semantics.
`ScanRecoveryServiceLookup.h` consumes a typed
result for one sample. Exact registration maps to PRESENT. A definitive
not-found in that same domain maps to ABSENT. Missing or mismatched identity,
ambiguous results and generic failures map to UNKNOWN. Registration and
process liveness remain separate observations.

An independent collector must establish the resolved system bootstrap domain,
the exact queried label and definitive status for each sample. A future
read-only validation should check whether the intended collector can reach
that domain and distinguish exact registration, same-domain not-found, and
wrong-domain or permission errors. The collector must obtain these facts from
its lookup. The request string and restoration actor's status are insufficient.
The native fixture tests fresh publication with injected evidence and the same
binding after a successful result. Deployment uses the unavailable provider.

The inert query bridge issues one fixed request per native sample. The
transport fills a fresh reply with the resolved domain, label and status.
Transport failure discards the entire reply. Deployment still uses the
unavailable provider.

A candidate backend is the trial's bounded `launchctl print` lookup, invoked
without a shell by the independent observer. A future separately authorized
read-only check would run under that observer's intended permissions and
compare the fixed lookup against an independently confirmed registered job,
a known-missing label in the same system domain, and a wrong-domain or
permission failure. It would verify that the response can establish resolved
scope and exact identity, including for absence, and distinguish definitive
not-found from generic failure. Exit 113 alone is insufficient. If any case
lacks that evidence, the corresponding result stays UNKNOWN.

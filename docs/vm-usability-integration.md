# VM usability integration: shared profile and CLI contract

**Status:** design baseline for tickets #66–#70, with implementation now present
in the profile-control and CLI paths. This document records contract intent; it
does not establish hosted KVM qualification or owner acceptance. Any implementation
divergence requires an explicit reviewed change to the contract. The integration PR remains based on
`e10ebd76e1e362c7b6e95bdb631d12c22b2e2d7f` on
`feat/vm-useability-tweaks`, targeting `feat/vm-approach-3`.

## Three distinct identities and a narrow host control plane

1. **Repository checkout** is development source and the public `./lab` CLI.
   A new named-profile `install` defaults to the committed full `HEAD` SHA;
   explicit `--sha` selects any exact locally available commit. An explicit
   runtime `update` also requires `--sha`.
2. **Installed runtime** is protected, immutable code at
   `/opt/little-mester/v3/<full-commit-sha>`. An install is verified against
   that commit and may be shared by profiles that pin the same SHA.
3. **Profile** is an independently persistent VM identity and state set. Its
   protected metadata pins one installed runtime SHA and owns its disk, seed,
   keys/known-host identity, workspace assignment, network resources, units,
   metrics state, service identities and configuration.

Changing branches or files in a checkout must not rebuild, invalidate, or
retarget any installed profile. Only an explicit install/update selection can
read another commit, and that selection never implicitly retargets an existing
profile. Commands that execute or start profile runtime
code resolve the profile's recorded SHA, validate that exact protected
installation, and dispatch through it; they must not derive the runtime from the
caller's current `HEAD`. Fixed-helper safety operations (`status`, `down`,
`reset`, `remove`, and profile display) may operate from valid protected profile
metadata when the runtime is missing, but never execute candidate code and
report the invalid pin. Invalid/unsafe profile metadata still fails closed. Profiles can pin
different SHAs. Identical immutable runtime bytes may be shared, but mutable VM
state and host resources may not. Metadata is protected from the guest and
workspace, validated fail-closed, and changed atomically.

An explicit `update --sha <SHA>` is implemented separately from profile install
and control-artifact update. It accepts only a stopped profile and a candidate
runtime whose manifest declares the fixed helper/runtime API contract. It syncs
the bounded, contract-derived managed guest launcher/config assets and, when
needed, installs the pinned OpenCode package through an offline libguestfs
transaction. The package adapter materializes only its enumerated package-file
set; it does not execute npm lifecycle scripts. Before any guest mutation, the
profile is durably gated against startup. The runtime SHA and manifest digest
are published only after package and launcher verification. Disk, workspace,
user configuration, authentication, sessions and other profile state are
retained. Complete normalized source and target managed-asset contracts are
compared, and out-of-scope guest assets are verified; unsafe or unknown writable
contents and API-incompatible candidates are refused. Retry an interrupted
transaction with the same target SHA. `install` on a profile already pinned to
another SHA refuses rather than replacing it. Fixed-helper safety operations
(`status`, `down`, `reset`, `remove`, and profile display) may still operate
from valid protected profile metadata when the pinned runtime is damaged or
missing.

The fixed host control plane is one small, root-owned helper at
`/usr/libexec/little-mester-vm/profile-control`, with an explicit protocol
version. It owns protected profile metadata, per-profile unit generation,
operation/runtime locks, the fixed bounded profile QMP stop path, and
installation inventory/pruning. Its request is a
bounded versioned record containing only an allowlisted operation, profile name
and operation-specific validated data; it accepts no arbitrary executable,
unit, QEMU option or privileged path. It never executes code from the mutable
checkout or guest workspace. It resolves and verifies the profile's manifest,
then loads only the runtime modules from that exact immutable `/opt/.../<SHA>`
tree and drops to the fixed service identity before lifecycle execution;
generated profile systemd units invoke the fixed helper. Profile installation cannot replace this helper,
upgrade another profile, or alter the existing `/usr/lib/little-mester-vm`
singleton runtime/units. A new runtime must declare a compatible helper API;
mismatch refuses with a safe diagnostic. Updating the helper itself is a
separate explicit owner operation, not an effect of `install`.

The distribution-independent first-use route is `./lab vm bootstrap`; helper
updates use the distinct `./lab vm control update` route. These commands require
a clean committed checkout, so the candidate SHA is an exact Git commit rather
than mutable working-tree bytes. The owner first runs
`./lab vm prepare-dependencies production`; the declared prerequisites include
fixed OpenSSL, `install`, and `tar` utilities as well as the existing VM tools.
Native package managers install declared host dependencies only.

First use creates a host-local Ed25519 development identity in
`/etc/little-mester-vm-development/`, with a root-owned `0700` directory and a
root-owned `0600` private key. The private key is never copied to the checkout,
owner home, guest, workspace, or signing process arguments. The owner reviews the
full candidate SHA and explicitly answers yes/no before native `sudo` authentication;
the fixed signer accepts only the two artifacts built from that exact committed
candidate. This is local development trust, not official release-signature
verification or a substitute for independently reviewed source.

An existing enrollment is never silently replaced. A mismatch between the
root-local development identity and enrolled trust refuses. `--migrate-trust` is
an explicit owner-approved transition for an existing legacy development key;
the candidate-bound yes/no approval occurs before native sudo authentication,
then the exact enrolled fingerprint is read through the privileged path and a
second yes/no confirmation is required before the new signer is generated or
used. It refuses while a maintenance transaction, recovery journal, profile
service, or job remains, verifies the old enrolled fingerprint under the
installer lock, and preserves the old key files. Concurrent first-use key
creation publishes a complete key with a no-clobber rename, so an invocation
cannot replace a signer created by another. Recover an interrupted transaction
with its existing staged artifact and existing trust before considering migration.

The owner tool stages the signed artifact, detached signature, public key, and
byte-identical signed runner entry point into a root-owned mode-`0700` transaction directory under
`/run/little-mester-vm-bootstrap`. Fixed system OpenSSL verifies the Ed25519
key type, the local trust identity, and the outer signature
before the signed bootstrap runner is started. The runner rechecks the complete
exact artifact inventory, canonical metadata, candidate SHA, and nested control
signature. It installs the runtime through the production Git-tree-proof
installer, prepares only the profile host substrate, enrolls the public key
without replacing existing trust, and invokes the production journaled signed
control installer. It does not execute mutable checkout files as root, change
the legacy singleton VM, or loosen sudoers. Root-only staging is intentionally
retained until reboot for interrupted-transaction diagnosis and recovery.

The local development identity is not a project release key. Hosted qualification
uses the same public CLI and production signing/installer primitives on disposable
hosted runners; each runner generates its own host-local identity after the
explicit candidate approval. No external signing secret or public-trust variable
is required, and hosted trust is never Ariadne or release trust.

The signed control artifact contains the fixed helper, minimal virtiofs root,
exact systemd guard files, runtime-lock tmpfiles rule, API/schema versions and
root-owned manifest. Later helper updates use the existing enrolled key to sign
both that nested control bundle and the outer bootstrap artifact. The outer
signature authenticates the complete candidate runtime—including
`vm-system-install`—before the root runner installs its Git-proof-bound bytes
and invokes the candidate installer. Git identity alone is not authorization to
execute candidate code as root. Recovery follows this same signed path and does
not issue the ordinary owner runtime-install request that is blocked by an
incomplete maintenance marker. The owner must type
`UPDATE PROFILE CONTROL <SHA>`; profile/runtime `install` and `update` do not
implicitly change the host helper. The public workflow is the same on Ubuntu,
Debian, Arch and CachyOS; distribution-specific package mapping remains limited
to the validated prerequisite adapter.
The signed sudoers policy authorizes only the fixed owner protocol and the two
operation-specific interactive routes (`interactive ssh *` and
`interactive tui *`). These rules use ordinary sudoers argument matching; no
sudo version or regular-expression feature is required. The helper strictly
validates the route, profile name, and request before dispatch, and refuses
anything outside those operations.

`./lab vm bootstrap [--recover]` and
`./lab vm control update [--recover]` are respectively the explicit
first-time/recovery setup and owner-authorized update/recovery entrypoint.
Neither uses apt, pacman, ALPM hooks or distribution-specific package
scriptlets to install Little Mester. The platform adapter may use apt or pacman
for declared host dependencies only, with the existing preview/approval
guarantees.
That adapter is the only distro-specific branch: it requires supported Linux,
a responsive systemd manager, accessible `/dev/kvm`, and the fixed host tools
needed by QEMU, virtiofsd, networking and the signed bootstrap verifier
(`openssl`, `tar`, and `install`). It previews and interactively installs only declared missing system
dependencies; it performs no system upgrade and makes no lifecycle or control-
artifact decisions. After this prerequisite gate, helper, runtime, profile and
systemd behavior is distribution-independent.
The common artifact installs a `systemd-tmpfiles` rule for the root-owned,
non-writable mode-`0755` `/run/little-mester-vm-control` directory. Before that
rule exists, the signed bootstrap or root fixed-system installer establishes
the directory with no-follow, descriptor-relative operations under `/run` and
validates its root ownership/mode; it creates the root-owned, single-link
mode-`0600` maintenance lock with `O_CREAT|O_NOFOLLOW` and verifies the opened
inode before locking. Any pre-existing symlink, unsafe parent or unexpected
file identity refuses. Maintenance, catalog, profile and host-admission locks
are root-owned, single-link regular files mode `0600`; immutable-SHA lock files
are root-owned mode `0644` so profile services can open them read-only for
shared locks, while only root can take an exclusive prune lock. The helper and
service wrapper use no-follow opens and validate identities on every
acquisition; no service account can replace a lock file.
Enrollment is one owner UID per host, recorded in root-owned
`/etc/little-mester-vm/control-owner.json` and added to
`lm-vm-control`; the helper verifies both that record and effective
group membership. A new login is required after group membership changes.

Every ordinary owner helper request acquires a shared
`/run/little-mester-vm-control/maintenance.lock` lease before reading profile
state and refuses if a root-owned control-transaction
marker exists. It holds the lease through helper-controlled host effects and
releases it before execing a client-only operation from the already-verified
immutable runtime. Common bootstrap/update/recovery use the lease exclusively;
only the matching signed recovery operation may inspect its own existing marker.
The control-artifact updater refuses while any managed profile unit/job is
active or pending.

The fixed singleton's current `system-acceptance.py` verifier requires exact
ordered `ExecStartPre` commands, but it only requires the expected code-update
drop-in to be present for the VM, proxy and metrics units; it does not reject all
extra drop-ins there. The protected updater/rollback verifier has the same
presence-only gap. This integration must tighten both verifiers, not weaken
them: with no common control manifest or profile guards, accept only the exact
baseline drop-in sets `{90-code-update-guard.conf}` for the VM, proxy and
metrics units. The workspace unit has two exact valid states: with a validated
workspace assignment, its set is `{20-workspace.conf, 90-code-update-guard.conf}`
and the `20` bytes must match that assignment; with no assignment, it must be
stopped and its set is `{90-code-update-guard.conf}` with no `20` drop-in or
workspace bind. With the common artifact installed, add only the exact
artifact-owned `95-profile-exclusion.conf` to the corresponding sets, plus
exactly one appended, ordered
`singleton-start-guard` command. The root-owned control manifest at
`/usr/libexec/little-mester-vm/control-manifest.json` binds artifact identity,
helper API/version and the exact bytes/digests of all four guards. Both
verifiers validate the no-follow root-owned, non-writable path ancestry, file
identity/mode, manifest schema and guard digests before
allowing the expanded sets. A missing/invalid manifest with any profile guard,
or a present manifest with missing/modified guards, fails closed; it never falls
back to the baseline. Any other drop-in, command, ordering, fragment or base-
unit difference fails.
Both verifiers explicitly recognize the no-assignment state only as a stopped
static installation layout; the full live owner-acceptance/TUI path still
requires an assigned workspace. If an assignment exists without the exact `20`
drop-in, or the drop-in exists without a valid assignment, verification fails.
The current `system-acceptance.py` reads an assignment unconditionally, so its
static installation-layout verification must gain this distinct no-assignment
case without weakening the live acceptance gate.
This verifier/owner-runner compatibility is owned by #70 and coordinated with
#67; it does not change the base units or `/usr/lib` singleton runtime. Tests
must show the fixed singleton passes its existing owner-acceptance path both
before and after common bootstrap, and rejects a modified/unowned guard.
The separate protected updater/rollback verifier in
`tools/vm-system-install._verify_effective_unit_guard` must accept the same
exact baseline or manifest-bound guard set and command order. Its code-only
update and rollback paths remain supported; they may not overwrite profile
guards or accept extra drop-ins. This compatibility is also owned by #70.

The common control-artifact publication/update is one journaled transaction on
all supported distributions. First use displays the exact candidate and requires
an explicit yes/no owner approval before native sudo authentication. A
root-only host-local development identity signs only the bounded artifacts
built from that committed candidate; the fixed OS OpenSSL verifier checks the
enrolled public key and signed outer artifact before the candidate runner
starts. Replacing pre-existing development trust requires the distinct explicit
`--migrate-trust` route and refuses while a transaction or profile service/job
remains. The runner installs exact committed runtime bytes from the production
Git-tree proof, then the authenticated candidate installer verifies and
publishes the nested signed control bundle. Later
`./lab vm control update` operations use the already-enrolled key and repeat the
outer-signature verification before any candidate installer runs as root. The
owner wrapper supplies only bounded root-staged signed artifacts, not arbitrary
privileged checkout paths. Package hooks do not install Little Mester and
mutable checkout source is not run as root.

The planned control bootstrap/update transaction acquires the exclusive
`/run/little-mester-vm-control/maintenance.lock` lease and
the fixed-system code-update lock, both nonblocking and in that order, then
takes the catalog and host-admission locks exclusively. When all four fixed
unit names are absent, initial signed bootstrap may establish a narrowly
allowlisted substrate while holding the maintenance lease: create/validate only
the exact `lm-vm-control` group, empty root-owned
`/etc/little-mester-vm` directory (mode `0750`, group `lm-vm-control`), and
empty root-owned `code-update.lock` (mode `0660`, same group, single link). Any
unexpected entry, membership, owner, mode, symlink or nonempty lock refuses.
This substrate step is idempotent and safe to retry if interrupted before the
transaction journal/marker, because the all-absent/no-state precondition proves
no VM unit or profile can be started; it never removes ambiguous objects. With
the exact lock established, bootstrap acquires it before publishing its
`profile-control` journal/marker or installing helper/guard assets. If fixed
units are installed, the config directory and existing code-update lock must
already validate; bootstrap does not reconstruct a missing legacy interlock.
Before first
bootstrap, the fixed singleton must be in one of two provable states: all four
component units are installed with exact `90-code-update-guard` drop-ins and
effective marker/lock guards (and the workspace drop-in matches its assignment,
or is absent together with the assignment), or all four fixed unit names are absent (not
masked) with no pre-existing unit drop-ins, singleton state, or queued jobs. In
the all-absent case bootstrap installs the manifest-bound `95` guards in
advance; a later fixed-system installer must preserve and verify them before
loading any singleton units. A partial, masked, malformed or otherwise
unverifiable component set refuses without mutation.
A normal bootstrap/update refuses
if either transaction marker or any incomplete fixed-system code-update/rollback
journal already exists. `--recover` is the sole exception: it accepts only a
well-formed `profile-control` marker with the matching durable journal and signed
artifact, and refuses a fixed-system marker or any unknown owner/schema. It
validates every profile mapping/schema, runtime manifest/API, the
candidate helper's declared supported API/schema ranges, and systemd state. It
refuses before publishing files if any record is malformed, any profile unit/job
is active or pending, any fixed-singleton component is active/activating/
deactivating or has a queued job, or the candidate would strand a profile.
Initial bootstrap additionally requires an empty profile catalog and no
existing profile units.

The legacy fixed-system updater and rollback must also acquire the exclusive
`/run/little-mester-vm-control/maintenance.lock` lease before the existing
fixed-system code-update lock, nonblocking,
so ordinary profile helper operations and singleton guards cannot overlap the
transaction. Both implementations use one bounded, root-owned mode-`0600`
versioned marker schema at `/etc/little-mester-vm/code-update.in-progress`:
`schema_version`, owner (`protected-fixed-system` or `profile-control`),
operation, unique transaction ID, candidate SHA/artifact SHA and the durable
journal identity. Its durable journal starts at a `prepared` phase and is
atomically published/fsynced before the marker; no protected asset changes
before both are durable. The systemd guards depend only on marker-path existence,
not its contents. The legacy updater/rollback writes its typed marker and durable
snapshot/journal before its first protected-file or unit-guard mutation; the
present `tools/vm-system-install` ordering writes/changes permanent guards
before the marker, so changing both update and rollback ordering is an
implementation requirement, not already-satisfied behavior.

The existing exact `protected-code-update-in-progress` bytes are recognized only
as a legacy v0 `protected-fixed-system` marker by the fixed-system rollback path.
Recovery requires explicit candidate SHA and one unambiguous durable snapshot
that proves the matching incomplete transaction; if multiple snapshots or
phases could match, refuse and preserve evidence. The common control installer
always treats a v0 marker as foreign and refuses it. New transactions never
write v0 markers. If a crash leaves a `prepared` journal without its marker, the
matching `--recover` operation may proceed only after proving every target still
matches the journal's pre-transaction identity; otherwise it refuses without
mutation. A marker without its matching journal, or any owner/transaction/SHA
mismatch, is never cleared or adopted. The common installer refuses any
pre-existing foreign marker and holds the exclusive code-update lock from
preflight through staging, atomic publication, `daemon-reload`, effective-unit
verification and commit.
The existing `90-code-update-guard` blocks singleton starts by both shared-lock
contention and marker presence. Ordinary profile helper requests refuse while
the marker exists.

The fixed-system update/rollback path recognizes a `profile-control` marker as
foreign and refuses before mutation; it never validates, overwrites or clears it.
Conversely, the common installer refuses a `protected-fixed-system` marker and
any incomplete fixed-system journal. These marker ownership and shared-lock
rules ensure neither recovery path can consume the other's transaction. On
success, only the owning transaction removes its marker after verifying the
exact marker owner/transaction ID, journal identity and effective systemd
configuration; the common control installer also verifies the installed signed
manifest. A committed journal with a leftover marker is reverified before
clearing. A crash releases the lock but leaves the marker and journal; no timeout or ordinary owner request
clears them. `./lab vm control update --recover` may resume or roll back only
the matching signed transaction after revalidating every journaled object. If
that proof fails, retain the marker for administrator inspection; there is no
unverified recovery bypass. If the installed helper itself cannot execute,
`./lab vm bootstrap --recover` reconstructs the same deterministic signed
artifact from the same clean commit and key, then recovers only a matching
`profile-control` bootstrap/update journal; it cannot clear or adopt a
fixed-system code-update marker.

Fresh fixed-system installation is also part of the protected transaction
contract. `tools/vm-system-install` acquires the exclusive maintenance lease
first. If `/etc/little-mester-vm` or `lm-vm-control` does not yet exist, it
safely creates only that exact root-owned config directory/group substrate while
holding the lease, validates the identities, then creates/acquires the existing
code-update lock (root:`lm-vm-control`, mode `0660`). When the common control
artifact is already installed, its exact manifest-owned files, enrollment and
profile directories/data are expected and preserved; unexpected contents,
memberships, ownership or modes outside that allowlist refuse. With the lock
held, it rechecks that all
four fixed unit names are absent (not masked), with no state, jobs or existing
unit drop-ins; if the common artifact is installed, its four manifest-bound
`95` guards must already be present and valid. The workspace unit is stopped and
unassigned, so the accepted set contains `90` and optional manifest-owned `95`,
but no `20` workspace drop-in. The fresh install publishes its
`protected-fixed-system` `install` journal and typed marker before creating VM
accounts, state directories, unit files or other protected assets. It installs
the `90-code-update-guard` drop-ins before publishing base unit fragments,
retains both exclusive locks through provisioning, `daemon-reload` and exact
effective-unit verification (baseline or manifest-bound guards, including the
no-assignment/no-`20` state), and removes
the marker only after commit. It never starts/enables the VM. A failed install
leaves its marker/journal; recovery may resume or roll back only exact
transaction-owned objects and never deletes pre-existing/unknown VM state.
The current fresh-install path creates accounts/assets before acquiring the
code-update lock and releases that lock before installation; moving lock
acquisition and adding this journal/marker/final-verification boundary are
implementation requirements.

Host unbootstrap is an explicit owner operation, separate from profile `remove`.
`./lab vm unbootstrap --preview` is read-only and returns the exact target plan
and digest. Applying it requires a second command,
`./lab vm unbootstrap --apply`, a fresh under-lock plan match,
and a fresh yes/no approval after the current plan is shown. The protected
installer internally binds the approval to that plan digest; the owner does not
copy or type a digest. It takes the exclusive maintenance
lease, code-update lock, catalog lock and host-admission lock nonblocking. It
refuses while any profile mapping/state, profile service/job, fixed singleton
service/job, incomplete transaction, ambiguous ownership record, busy lock, or
drifted managed target exists. No profile data is implicitly deleted to satisfy
these checks.

The transaction journals exact prior bytes/modes before changing only verified
profile-control targets. It restores pre-bootstrap files, removes managed
control assets, and removes bootstrap-created owner enrollment, owner group
membership, and workspace helper only when their ownership and current identity
still match. Enrolled development trust is always preserved, including trust
created by bootstrap, and is never silently rotated or removed. It always preserves the reusable code-update lock,
its `/etc/little-mester-vm` parent, and the `lm-vm-control` group as shared host
substrate; unlinking the lock inode during teardown could split the shared lock
domain. It also preserves shared `/usr/lib/little-mester-vm` substrate and the
minimal virtiofs package, the shared `/usr/libexec` parent, unrelated files, all
immutable runtime trees, profile/workspace data, the root-only development
signing identity in `/etc/little-mester-vm-development`, and the original singleton
development VM. Pre-existing or subsequently shared state is retained. A legacy
control installation without one committed pre-bootstrap journal is refused
and preserved rather than reconstructed from current files. After the control
manifest is gone, the signed `./lab vm unbootstrap --recover` route can resume
only the exact journaled transaction after displaying its transaction ID and
receiving explicit yes/no approval;
no ordinary operation or timeout clears a marker. Busy lock inodes under `/run`
remain until reboot. Missing or ambiguous ownership evidence always refuses
rather than guessing. After successful unbootstrap, repeat first use with the
clean committed checkout and `./lab vm bootstrap`; locally available Git
objects are sufficient, and this does not use hosted CI trust.

Local acceptance also has a narrowly scoped crash-recovery cleanup for the
temporary `lm-policy-<random>` system account used by the restricted-sudo probe.
It records the intended UID and owner in a root-owned marker under
`/var/lib/little-mester-vm/acceptance-probe-accounts` before account creation,
so the marker survives reboot. Cleanup verifies the exact no-home/no-login
account before removal and never scans or deletes unmarked accounts. If
interrupted, the owner may run `python3 tests/ci-kvm-profile.py
--cleanup-host-fixtures`; it does not require `GITHUB_SHA` and is separate from
hosted CI profile cleanup.
Unknown helper API or metadata schemas refuse before profile metadata, accounts,
units, or VM state are mutated. The legacy `/usr/lib/little-mester-vm` singleton
is not a bootstrap source and is neither copied nor updated.

For profile `install` and `update`, the owner-side CLI resolves the requested
commit and reads only Git objects using fixed `/usr/bin/git` operations with a
sanitized environment; it does not use working-tree bytes, checkout hooks,
filters, pagers or fsmonitor. The owner packages the allowlisted runtime blobs
and a bounded proof containing the exact commit object and the ancestor tree
objects needed for those paths. The fixed root helper receives only framed
binary proof/archive data, recomputes the Git SHA-1 object identities, verifies
that the commit names the supplied root tree, verifies each path's tree entries,
mode and blob object ID, and compares those IDs with the bytes it extracts. The
helper does not run candidate Git or candidate code as root. A supplied proof
must validate even when the same SHA already exists; reuse cannot skip proof or
archive validation.

Bootstrap, control update, and profile runtime install use only the selected
clean commit and locally available Git objects; they do not fetch source or
release metadata from GitHub. The owner-side builders use fixed local Git
object/tree operations, and the protected runtime installer revalidates the
Git-tree proof. This offline property does not apply to hosted CI orchestration:
CI signing trust remains separately provisioned and must never be substituted
for release or host-local development trust.

The fixed helper's runtime allowlist and API constants remain authoritative. Its
bounded extractor rejects traversal, duplicate/unexpected entries, links,
special files, unsafe modes, malformed tar framing and trailing data. Limits are
32 MiB for the archive, 2 MiB for the Git proof, 4 MiB per file and 16 MiB total
runtime file contents. Extraction occurs in a root-owned staging directory with
descriptor-relative/no-follow operations; files and directories are normalized
to the fixed runtime modes. The helper validates the candidate's declared API,
creates a root-owned manifest with commit SHA and per-file SHA-256, fsyncs, then
publishes `/opt/little-mester/v3/<SHA>` atomically. Existing installations are
never overwritten. Candidate code remains data throughout installation; later
lifecycle execution is only from the verified pinned tree under its profile
service identity.

The fixed owner protocol invokes
`/usr/libexec/little-mester-vm/profile-control` with **no arguments** by members
of `lm-vm-control`; interactive routes pass only operation-specific
`interactive ssh <profile>`, `interactive auth <profile>`, or
`interactive tui <profile>` arguments. The installed sudoers rules contain
wildcards only in those three route-specific
argument positions; strict helper validation rejects other arguments. No rule
grants a shell or `SETENV`. A group-scoped `env_keep` allowlist carries only
`TERM` for SSH/TUI. Named-profile browser authentication does not pass desktop
variables through sudo: the public wrapper runs the signed shared bridge in the
invoking owner's process and original desktop environment, while the fixed
helper stages the selected profile's pinned SSH identity/known-host material,
verifies the shared bridge assets, holds the lifecycle/runtime leases, and
checks cleanup. The helper also has a separate fixed internal systemd-only `singleton-start-guard`
mode named literally in the artifact-owned
drop-in, plus a fixed `profile-unit-stop` mode named by generated profile units;
neither is available through the sudoers rule or owner request schema.
Both systemd-only modes take a shared maintenance lease and fail closed on the
maintenance marker. `profile-unit-stop` does not reacquire a catalog/profile
lock already held by the initiating `down` operation.
The owner-facing helper reads one size-bounded JSON request from stdin and
validates `schema_version: 1`, exact keys, allowlisted operations and the
profile-name grammar. It derives the authorized owner UID only from sudo's
`SUDO_UID` invocation context, requires that UID to equal the root-owned enrolled
owner and be in the dedicated control group, and rejects direct/root or
mismatched invocations; a request cannot supply or override caller identity.
The VM, proxy and workspace service identities are never members of the owner
group. Protocol v1, mapping schema v2, runtime-manifest schema v1, helper API 3
and profile-runtime API 2 are separate explicit versions. Unknown or
incompatible versions fail before effects; ordinary operations do not migrate
metadata or update the control helper.

The protocol has operation-specific exact schemas: named `install` and `update`
carry only a profile name and full SHA; the separate `runtime-install` request
has exact proof/archive lengths followed by their binary payloads. Lifecycle,
inventory, prune, reset and remove accept only their documented typed fields. No
request accepts arbitrary argv, executable, unit name, environment, `cwd`, SSH
command or privileged path. The helper canonicalizes workspace/repository paths
as data and validates ownership, mount identity and overlap before use.
Destructive confirmation happens inside the fixed helper through `/dev/tty`; it
prints the effect summary and requires the exact operation/profile confirmation
or a short prune-plan digest. `--yes` and noninteractive stdin cannot bypass it.
Prune displays the complete sorted candidate list and confirms a digest bound to
the candidates and their relevant metadata; any change on locked rescan aborts
and requires a fresh preview.

Ordinary helper requests refuse while a control-transaction marker exists. The
fixed helper intentionally has no `control.update --recover` operation: use the
public `./lab vm control update [--recover]` owner route, which stages and signs
the exact outer bootstrap and nested control artifacts, authenticates the
candidate installer before root execution, and skips the ordinary runtime
install request that the marker blocks. If control
enrollment or recovery refuses, preserve the marker and journal for administrator
inspection. Do not execute mutable checkout code as root or clear an unverified
marker. No marker is auto-cleared by timeout.

The owner request arrives on stdin, then interactive operations reopen the
controlling terminal through `/dev/tty` for confirmation or terminal I/O; they
never treat piped request bytes as user input. For `ssh`/`tui`, the helper
requires a controlling TTY, replaces fds 0/1/2 with that terminal, and execs the
pinned runtime in the caller's foreground process group. It emits no JSON on the
terminal stream; sanitized refusal text goes to stderr and the SSH exit status
is returned unchanged.

The helper is the only root control-plane implementation: it owns profile CRUD,
metadata, authorization, accounts, unit generation, operation locks, systemd
actions and GC. It has no general privileged RPC channel. It performs each root
effect itself from fixed OS operations and validated metadata; runtime code
cannot request new root actions after dispatch. `up` commits any requested
workspace assignment, performs admission, starts the generated units, then launches the pinned client
entrypoint for guest readiness. `down` calls systemd's fixed profile units,
whose helper-owned `ExecStop` invokes only the bounded QMP `quit` for
that exact profile unit/MainPID/socket and waits for the verified QEMU process
to exit; this stop path remains usable if the pinned runtime tree is damaged.
`status`, install/create/reset/remove, profile display, inventory and prune are
handled by the helper. For `ssh`, `auth`, `tui`, and guest-level `verify`/`accept`,
it resolves and verifies the profile manifest, then executes one fixed entrypoint
from that exact `/opt/little-mester/v3/<SHA>` tree with an allowlisted operation
enum, sanitized environment and bounded typed context passed over a private
file descriptor. Python entrypoints use fixed `/usr/bin/python3 -B -I` (`-B`
prevents bytecode from modifying the immutable installation). Client operations
run as the enrolled owner; VM/proxy service operations run as their profile
service account. Service processes receive only fixed generated unit arguments
and profile-scoped writable roots. The helper never loads checkout Python/shell
modules as lifecycle code. Profile CRUD, systemd lifecycle, inventory and pruning
are control-plane operations on the fixed helper, not separate copies of the VM
lifecycle engine. The old global
`prepare-dependencies` command remains its documented compatibility exception
and cannot select or mutate a profile.

The fixed SSH/TUI operation has no caller-supplied argv, remote command, port,
key path or SSH option. It uses the profile's allocated loopback port and
canonical control-key/known-host files, validates `TERM` against a bounded
terminal-name grammar, and execs fixed `/usr/bin/ssh -F /dev/null -tt` options:
strict pinned-host verification, `IdentitiesOnly=yes`, `IdentityAgent=none`, no
password/keyboard-interactive authentication, no agent/X11/local/remote/dynamic
forwarding, no proxy command/jump, `EscapeChar=none`, and the single fixed guest
command `/usr/local/bin/lm-opencode`. The guest command attaches to OpenCode's
guest-local managed service; disconnect does not stop the backend or guest. The host SSH control private
key is generated once per profile into its canonical owner-owned `0600` file
through a unique same-directory temporary name, verified and atomically renamed; partial
files are cleaned only if their inode matches the operation journal. It is
never copied to `/tmp`, inherited from an agent, put in argv/environment/logs,
or staged in a workspace. The guest SSH host key is generated as protected
profile state, and its public half is pinned into `known_hosts` before the first
connection through the fixed seed/readiness path (not `ssh-keyscan` TOFU). Reset
removes both identities so the next guest is a new identity.

Profile metadata is the authoritative profile-to-SHA mapping, stored as one
root-owned atomic JSON record at
`/etc/little-mester-vm/profiles/<name>/profile.json`. Schema v1 has exactly the
owner UID, validated name, lifecycle state, nullable versioned transaction
record (operation, phase, durable step and expected manager-owned object
identities), runtime SHA and API versions, generated service account names and
planned/committed UID/GID values, deterministic unit names, workspace canonical
path plus filesystem identity/mount identity, and allocated SSH port; it
contains no credentials. Unknown fields/schema versions fail closed.
State, secrets/SSH identities and runtime sockets are under profile-scoped fixed
roots, never under `/opt` or the exported workspace. No separate
installation-reference database is introduced.

The design baseline prefers dedicated **static non-login system accounts per
profile** (separate VM/metrics and proxy roles), with generated collision-checked
names, no home directory, and exact profile-scoped filesystem permissions. This
is a design choice, not an owner-mandated systemd mechanism; a reviewed
`DynamicUser` alternative is acceptable only if it proves the same persistent
cross-unit disk/seed/socket ownership, profile isolation and cleanup contract.
The static baseline is chosen because the disk, seed, guest identity and
profile-owned files retain stable ownership across restarts and are shared by
the VM and metrics units; proxy state has a second stable identity. A
`DynamicUser` plus `StateDirectory=` could persist a single unit's state, but
cross-unit disk/seed ownership, the virtiofs host-owner service and cleanup need
additional systemd coordination. Static accounts are ordinary OS users with no home or
login, and are created/removed by the CLI helper; this is not a general identity
framework. Removal verifies the
generated account identity and absence of running processes before deleting
only those accounts; it verifies journaled UID/GID, system-range IDs,
groups, nologin shell, empty home and manager marker, and never runs a recursive
home deletion. A service for profile A must fail DAC access to profile B's
private state, while both may read the same root-owned immutable runtime. The
helper derives a bounded account/unit suffix from the host owner UID
and profile name (for example, separate `lmv-<digest>` and `lmp-<digest>`
accounts); the exact generated names are stored in that profile's protected
mapping and checked for collisions. The VM account alone receives supplementary
`kvm`; neither account is a member of the owner-control group. No arbitrary
profile name is interpolated into an account, unit, or filesystem path.

Each profile has isolated roots under
`/var/lib/little-mester-vm/profiles/<name>`,
`/etc/little-mester-vm/profiles/<name>`, and a private profile runtime directory
under `/run`. The fixed mutable layout is
`/var/lib/little-mester-vm/profiles/<name>/vm/{disk.qcow2,seed.iso,ssh_host_ed25519_key,ssh_host_ed25519_key.pub}`,
`/var/lib/little-mester-vm/profiles/<name>/client/{control_ed25519,control_ed25519.pub,known_hosts}`,
the authoritative mapping `/etc/little-mester-vm/profiles/<name>/profile.json`,
and runtime sockets/port files under `/run`; no other path is implicitly part
of a profile. The shared `/var/lib/little-mester-vm` parent is root-owned,
grouped to `lm-vm`, mode `0751`; the added other-execute bit permits path search
only, not directory listing. The per-profile state parent is root-owned mode
`0711`; `vm/` is VM-service-owned mode `0700`, while `client/` is enrolled-owner-owned mode
`0700`. The `/etc` profile directory and mapping are root-owned mode `0700` and
`0600` respectively. Per-profile systemd units use distinct
deterministic names and write allowlists; their `ExecStart` references that
profile's exact `/opt/little-mester/v3/<SHA>` code. The profile VM/metrics
identity alone can access its private VM state; the proxy identity alone can
access proxy state. Disks/seeds and private service files are mode `0600`, and root-owned profile
JSON/config is mode `0600`. The client-key directory is enrolled-owner-owned
mode `0700`; the SSH control private key is owner-owned mode `0600` (so OpenSSH
accepts it), its public key is mode `0644`, and `known_hosts` is owner-owned
mode `0600`. The guest host private key is VM-service-owned mode `0600`; neither
private identity is exposed through virtiofs. The virtiofs socket is mode
`0660` in a per-profile mode-`2710` runtime directory owned by the enrolled
owner UID and grouped to the profile VM account's private primary
group; the setgid bit gives the socket that group.

Profile-only host enrollment must prepare the shared state parent before the
first profile reservation: ensure the exact system group `lm-vm` exists with no
unexpected supplementary members, then create `/var/lib/little-mester-vm` as
root:`lm-vm` mode `0751` only when absent. This is shared directory substrate,
not singleton installation: do not create the `lm-vm` user, singleton units,
disk, seed, or credentials. An existing root-owned `lm-vm` parent at mode
`0751` is validated and preserved; the exact legacy `0750` parent is upgraded
to `0751` by the existing explicit state-directory migration. Symlinks,
unexpected owner/group/mode, and other partial state refuse. The fixed-system
installer may later enroll its service account and reuse this exact parent.
Profile ancestry validation accepts this root-owned parent without requiring
that the optional singleton account already exist; any legacy non-root-owned
exception remains limited to its complete exact identity and mode.

#### Phase 1 workspace access contract — qualification pending

The current implementation supports one explicitly assigned development-
workspace path per profile. This is present implementation and acceptance scope,
not a permanent `profile = one host directory/mount/service` architecture
invariant. Future designs may separate external development repositories from
Little Mester tickets, workflows, instructions, and project metadata, and may
assign contextual resources independently with host-enforced read-only or
read-write permissions and possibly controlled attach/remove. Keep every
assignment explicit, least-privilege, isolated, and owner-controlled. Mutable
metadata remains data; its location must not make it trusted executable
configuration or privileged runtime. Design and implementation are deferred.
The exact-one-workspace acceptance below remains the test contract for current
scope only.

The supported target is **owner-owned workspace files**, including mode-`0600`
files with a mapped owner secondary GID, guest-created owner-owned files, and
normal unprivileged host-owner editing. The implemented shared bootstrap maps only
the dedicated instance identity, the enrolled owner UID/primary GID, and a
bounded, numerically ordered, deduplicated snapshot of the owner's supplementary
GIDs (namespace GID `1001+`). Too many groups must refuse start, never silently
truncate the snapshot or substitute a broad ID range.
`system-vm-workspace.py::workspace_identity_maps` constructs and validates those
exact singleton map payloads and is wired into the namespace bootstrap. This is
implementation, not hosted qualification or evidence of end-to-end usability.

Foreign-UID files accessible only through supplementary group membership and
files with unmapped historical GIDs are **unsupported**. There is no membership
sync, custom virtiofsd build, ownership/mode/ACL repair, or less-confined fallback
for such files. A refused operation must remain refused. This is not a promise
of exact ordinary-owner DAC equivalence: scoped namespace capabilities are part
of the reviewed design. Group-only mode `0060` is not an owner-access fixture;
ordinary file owners do not fall through to the group permission bits.

The existing real guest acceptance path now requires read/write, rename/unlink,
and SGID-directory create operations on owner-owned secondary-GID fixtures,
checks unchanged host ownership/group/mode, performs a normal host-owner edit,
and reads that edit again after restart. These are qualification requirements,
**not evidence of a working launcher**. Qualification of the shared root bootstrap,
two-service hosted confinement under normal host policy, and the
full OpenCode/TUI stop/restart run are still pending. The legacy launch path
described below must not be treated as qualifying this contract.

The live workspace contract is immediate bidirectional visibility of completed
ordinary filesystem operations while the VM stays running; it is not a sync
service, eventual-consistency window, cache-flush recipe, or restart contract.
The pinned production virtiofsd 1.13.2 argv now selects `--cache=never` for every
shared workspace. In that release, `Never` returns zero attribute and entry
validity, disables readdir-plus and directory caching, and uses direct I/O for
regular files; the upstream default `auto` instead has nonzero metadata and
entry validity. See the [1.13.2 cache policy source](https://gitlab.com/virtio-fs/virtiofsd/-/raw/v1.13.2/src/passthrough/mod.rs)
and [CLI configuration](https://gitlab.com/virtio-fs/virtiofsd/-/raw/v1.13.2/src/main.rs).
This native policy provides the appropriate subsequent-open/stat/directory
coherence for an export also modified outside the guest. It is a correction to
the observed default policy, not proof that caching caused Run #403: that run
did not retain the actual stale bytes or metadata.

The named-profile qualification now records bounded base64 fixture contents,
sizes, host and guest file identities, modes, mtimes, and cross-view observation
timings. It probes new guest opens after host create/append/metadata changes,
new host opens after guest create/append/metadata changes, and immediate
directory-entry create/rename/unlink visibility in both directions. No delays,
retries, cache-flushes, or VM restart are used for this live-coherence check.
Noninteractive guest execution, interactive SSH and the TUI route have separate
required outcomes and timings from production VM startup. Where prerequisites
and security gates remain valid, an SSH/TUI/live-coherence failure does not
prevent independent lifecycle, guest-originated workspace persistence, and
two-profile isolation/concurrency checks. Workspace persistence uses a
guest-created marker observed on the host before and after forced-stop recovery.
The local checkout does not have the pinned virtiofsd executable on `PATH`, so
native daemon behavior still requires the hosted KVM run.

There are deliberate native filesystem compatibility limits. With `cache=never`,
virtiofsd uses FUSE direct I/O. Shared `mmap` is not enabled by default; 1.13.2
offers `--allow-mmap`, but its documentation restricts that option to a shared
directory with exclusive access. The host and guest here both modify the same
directory, so enabling it would violate the stated precondition and weaken the
coherence design. Private mappings remain distinct from shared mapping support;
tools that require `MAP_SHARED` on workspace files may be incompatible. Also,
host-originated changes are not pushed as guest inotify/fanotify events by this
native export. Subsequent filesystem operations observe the host changes, but
event-driven guest tools may need their own polling/manual reload behavior.
These are filesystem/daemon limits, not evidence that Git or another particular
tool fails; hosted qualification should report any actual tool incompatibility.
The hosted profile workflow no longer disables AppArmor's unprivileged-userns
restriction. It reports the runner policy unchanged; a profile startup refusal
is a failure, not a reason to relax policy.
The policy value is only an observation of that job's host: it does not prove
that AppArmor denied a particular operation, and a passing default-VM job on a
separate runner is not a same-host control. Profile startup failures now report
the fixed bootstrap stage/syscall and errno, plus bounded namespace/map,
capability, `NoNewPrivs`/seccomp, security-label, and redacted mount-summary
evidence. The profile CI artifact requests at most 80 structured kernel journal
records after the qualification cursor and emits only fixed event classes and
validated operation/class/mask/numeric tokens; it never emits raw messages,
profile labels, paths, command names, or other journal fields. If no qualification
cursor is available, kernel-journal collection is skipped and marked unavailable
instead of falling back to the boot journal. Startup evidence uses native
`journalctl` JSON field selection and queries only the generated unit, current boot,
and qualification cursor. A validated nonzero `InvocationID` is retained as an
additional attribution check when available, but is not required to retrieve the
unit's startup records. Trusted `_SYSTEMD_UNIT` metadata is used for service records;
manager records require PID 1's trusted systemd identity as well as the exact unit.
No `-n` tail is applied, so later routine manager or teardown entries do not
displace the initiating refusal before bounded collection.

The profile-unit and workspace collectors retain chronological output prefixes up
to 8 KiB and 64 KiB respectively, with a five-second execution timeout; both
continue draining after the capture limit rather than terminating journalctl.
Summaries separately cap projected records (20 profile-unit, 40 workspace), each
record at 8 KiB, and workspace prose at six messages of at most 512 UTF-8 bytes.
When capture is truncated, times out, or exits nonzero, complete sanitized records
already collected are retained as partial evidence; an incomplete final JSON record
is discarded and incompleteness is explicit. Workspace `REFUSED:` messages are
rendered before routine messages. Raw journal JSON is never emitted. Workspace
bootstrap records retain their fixed, path-free projection; prose is sanitized for
inline credentials, URLs, private-key material, and private workspace/profile and
other absolute paths. Structured failures are limited to four records. ExecStart
and ExecStartPost results are separately reduced to fixed code enums and numeric
statuses. The systemd unit-property/configuration evidence and bounded
failure-stage summary remain available. These summaries may help identify a plain
namespace, daemon, or readiness error when no kernel audit event exists, but are
diagnostic only, not hosted qualification evidence: rerun hosted KVM before
considering any sandbox-policy change. Workspace security-label evidence is
likewise reduced to
`unconfined`, `confined-enforce`, `confined-complain`, `confined-unknown`, or
`unavailable`, without the original profile identity.

A failed query reports its exit status and bounded, sanitized stderr. This is
diagnostic collection only; it does not alter the production readiness gate.

#### Workspace startup and reboot networking findings (2026-12)

Hosted run `48198735751` failed default, workspace-production, and named-profile
workspace startup at `remount-pinned-runtime-root-readonly` before virtiofsd
started. The root is already read-only under the unit's `ProtectSystem=strict`;
the candidate removes only the redundant `MS_BIND|MS_REMOUNT|MS_RDONLY` call. It
retains the private self-bind and fail-closed `statvfs` read-only verification. A
locked mount attribute is a plausible explanation for the failure, not a proven
cause. The run did not exercise candidate ordering and does not qualify startup.

Hosted run `48281733890` (source `025f73b5ca0b7f0a884895e51cb1cbc13795c4ad`)
still failed default workspace startup after the remount was removed. Its
`verify-pinned-runtime-root` record groups the pre-bind mount-target checks,
effective read-only check, and post-chroot path/identity checks; `errno=null`
does not distinguish a failed predicate from an `OSError`, because these
wrappers did not retain the originating errno. The profile artifact contains
no structured bootstrap record. Neither result identifies the failed runtime
predicate. The previous run's `EPERM` establishes only that the removed
remount failed on that earlier candidate. Sol Medium's source/evidence review
approves a bounded set of fixed-enum verification substages and retaining
systemd's read-only policy, the private mount namespace/self-bind,
`statvfs(ST_RDONLY)` verification, pinned-root/workspace identity checks, and
upstream virtiofsd confinement. The self-bind is not treated as a standalone
security boundary, and there is not enough mount-topology evidence to remove
it. Systemd/AppArmor policy is not to be relaxed based on these runs.

The pinned `virtiofsd` is upstream 1.13.2. Its namespace sandbox opens
`/proc/self`, then creates a fresh procfs after entering its own PID and mount
namespaces. Linux can reject that fresh proc mount in a noninitial user
namespace when inherited child mounts mask nonempty proc paths. Run 381's two
named-profile startup artifacts fail at the daemon's native `MountProc` with
`EPERM`; both named-profile units have `ProtectKernelTunables=yes`, which adds
proc/sys child mounts. This makes inherited locked child mounts a strong
explanation for those named-profile failures, not a proven complete cause. The
default unit does not set `ProtectKernelTunables`, and its exact lower-level
failure is unavailable; the named-profile evidence does not establish that the
default failure has the same cause or that the correction below resolves either
path at runtime.

The bootstrap now forks first, then gives only the child a private mount
namespace and makes its propagation private. Before entering the mapped user
namespace, it verifies the systemd-bound runtime root is `ST_RDONLY`, verifies
empty `/proc` and workspace targets, and makes a **nonrecursive** bind of the
service `/proc` root at the pinned root's `/proc`. The bind is checked for the
same proc mount identity, root, and options, exactly one target mount with no
descendants, and no target propagation. The source `/proc` may retain
systemd's child masks; they are deliberately not copied into the target. The
parent then writes and reads back the unchanged exact UID/GID maps. As mapped
namespace root, the child creates a second private mount namespace, rechecks
the read-only root and prepared proc target plus the empty workspace target,
binds only the verified assigned workspace, chroots, and execs the pinned
daemon with its unchanged native `--sandbox namespace` policy. A preparation
failure is reported to the parent before it can authorize map writing or exec;
there is no recursive-bind or sandbox-disabled fallback.

This has one explicit, bounded view difference: the private adapter child sees
the complete top-level proc root (without systemd's proc child masks) only until
upstream virtiofsd replaces it with its own procfs during native namespace
setup. The service namespace and `ExecStartPost` keep their original systemd
proc mount views, including masks where configured. The
change does not remove `ProtectKernelTunables`, alter the read-only runtime
bind, identity maps, AppArmor, capabilities, daemon sandbox, or service
settings. It does not make a hosted or live startup claim; production runtime
qualification remains outstanding.

The same run's transient guest passed initial boot but `config-tmux` exited 41
on a nonzero `cloud-init status --long`. The boot readiness gate masked the
status command's return code and rejected only textual `error` states, so it
could admit degraded/recoverable completion that the production classifier
rejects. The run does not establish the underlying status return code. Transient
readiness must use the production contract: return code 0, exact `done` /
`done`, and empty `errors` and `recoverable_errors`; only coherent clean
`not started` / `running` states and explicitly recognized transient SSH
transport failures may be retried within the existing deadline. Checker,
protocol, and unexpected exit failures are not retried.
Malformed, degraded, recoverable-error, and other inconclusive states fail
closed. Sol Medium approved this source/evidence correction; it is not hosted
KVM qualification.

Hosted run `48298242941` (candidate source `b60f4dec259a2dcf35871200ce64f8dfee8a40c0`)
established that the default runtime-root `statvfs()` check succeeded but did not
see `ST_RDONLY` after the helper's self-bind. That result does not show whether the
tree was writable or why the flag was absent. The source correction now uses
systemd `BindReadOnlyPaths=` for the exact pinned runtime root in both the default
and current named-profile workspace units, then retains the helper's fail-closed
read-only check. The redundant custom runtime-root self-bind is removed; private
mount namespace creation/propagation handling, restricted proc attachment, verified
writable workspace attachment, runtime digest/inode identity checks, and upstream
virtiofsd confinement remain. The explicit bind is mount policy, not an immutable
content guarantee, so the existing identity verification remains required.

The same run's named-profile unit failed without a structured bootstrap record.
The next candidate records separate bounded ExecStart/ExecStartPost numeric outcomes
and safe, invocation-scoped daemon/readiness failure classes, without raw journal
messages. Its transient cloud-init failure likewise remains unlocalized; the next
candidate reports the status command's bounded numeric exit and fixed classifications
plus each failed readiness predicate, without raw status JSON or stderr. These are
diagnostic improvements and a source-supported correction only; no hosted startup,
acceptance, or `virtiofsd` vertical slice is claimed until an owner-published run
passes the production service and readiness gates.

The reboot SSH timeout was separately associated with `systemd-networkd-wait-online`
and a NoCloud seed without explicit network configuration. The proposed seed now
sets IPv4 DHCP on the virtio NIC and disables DHCPv6 and router advertisements;
reboot readiness requires authenticated SSH, an IPv4 address, and an IPv4 default
route. This contract has not yet been tested in a transient guest.

The old procfs A/B/C and feasibility probes, diagnostic reproducer/workflow, and
alternate candidate-order bootstrap/workflow have been retired. They did not
establish the mount failure's cause or qualify production. Run IDs, review notes,
effective unit-policy comparisons, and experiment findings are preserved in
ticket 067. Do not disable AppArmor or change host policy based on those
observations. Hosted KVM reruns and full install-to-resume/two-profile
qualification remain outstanding.

The required contract for changed and unchanged assignment starts is to stop all old consumers and require
inactive units, `MainPID=0`, no pending jobs, and recursively empty cgroups before
assignment publication or later socket cleanup/restart. This revokes only holders
confined to the managed cgroups; it cannot revoke deliberately exported external
FDs or namespace handles, which the replacement bootstrap must not export.

The candidate still requires hosted qualification of shared pinned helper/root
provenance, production owner enrollment in service-only CI, legacy immutable
mapping/runtime compatibility, and default assignment revocation under the
production service manager. Local tests now exercise the default stop/job/cgroup
barrier and lifecycle-lock lifetime, but do not prove host or end-to-end behavior.
Service-only checks are limited observations: they do not
qualify revocation of a deliberate open-workspace-FD holder, SIGTERM-resistant
descendant or stale connected client, do not inventory every process/thread,
and namespace-inode comparisons alone do not prove network isolation. Full
revocation qualification remains pending; no passing local static/unit test
changes that status.

#### Workspace socket ownership and publication (hosted qualification pending)

Workspace sharing remains the deliberate host-owner identity exception: the
service sees only its assigned workspace, not other host paths or same-owner
processes. The profile unit starts a finite root bootstrap and executes the
confined `virtiofsd` inside the signed minimal root; systemd binds the canonical
workspace at `/workspace` and the profile runtime directory at `/run/profile`.
The listener is created and published by the root bootstrap, not by a daemon
with write access to the public socket directory. Both default and profile
socket directories are root-owned, group-owned by `lm-vm-control`, and mode
`0750`. This lets the enrolled owner traverse the directory while preventing
that owner or a VM service from replacing the public socket entry. The default
singleton workspace unit runs its trusted bootstrap as root with primary
`Group=lm-vm-control`, so systemd creates the runtime directories with the
required group; its effective acceptance and readiness policies require that
exact group and empty `SupplementaryGroups`. Generated profile workspace units
leave the primary group at root and their readiness policy requires the root
group. These role-specific contracts are not interchangeable; other groups
are not accepted as equivalent.

Profile socket nodes are owner-UID/profile-VM-GID mode `0660`; the VM process
runs as that owner and can connect to the socket, while the private group is
retained as socket metadata. The singleton socket node is owner-UID/
`lm-vm-control` mode `0660`; its fixed VM service has the matching supplementary
group. In both cases the parent directory is not writable by the owner or VM.
The workspace unit's `ExecStartPost`/readiness checks verify the daemon's
identity, namespace and accept-loop evidence and the exact socket metadata
without consuming the single-client listener.

Transient cloud-init failure diagnostics also include a small projection of
the already-read `cloud-init status --format=json` response: at most eight
unique messages plus a fixed truncation marker, bounded by the existing 8 KiB
output protocol. Only the four fixed stage names are attributed;
top-level aggregate messages not represented in a stage are `unattributed`.
`errors` severity is reported as unavailable, while known
`recoverable_errors` categories are normalized and unknown categories become
`other`. Stage attribution is not module or
logger attribution. The guest sanitizer removes common credential/token/key
forms and sensitive home/workspace/temp paths, with the host SSH reporter's
sanitizer retained as a second defense. This is diagnostic-only: the readiness
return codes, retries, deadline, and strict clean-done gate are unchanged, and
raw status JSON, user-data, and configuration are never emitted.

To avoid cross-mount `EXDEV` while retaining atomic no-replace publication, the
bootstrap stages the listener in a private temporary child of the protected
socket directory, prepares its owner/group/mode there, then publishes it with a
hard link in that same directory. An existing public endpoint is never
overwritten. Runtime-directory migration accepts only the exact known legacy
metadata, changes ownership/mode on the same directory inode without discarding
entries, and refuses unknown metadata. The workspace unit remains authoritative
for its runtime directories, startup timeout, and `ExecStartPost`.

These protections and local regression tests are not hosted qualification.
Hosted KVM evidence must still exercise the installed unit, daemon confinement,
socket access, and stop/cleanup behavior; no protected host has been changed by
this source work.

Hosted profile qualification must also use the public lifecycle to prove
workspace reassignment, not only initial assignment or internal helper calls:
start with workspace A, write and verify a guest marker, stop, explicitly
reassign to workspace B, and verify the guest can read/write B but cannot see
A's marker through the export. A later `up` without a workspace argument must
retain B and the same guest disk state. A denied/active reassignment must leave
the committed assignment and peer profile unchanged. The fixed default-instance
acceptance remains a separate gate and must continue to pass its existing
workspace service checks.

The focused owner-acceptance operation can start only the workspace unit when
all fixed VM services are stopped, verify its live runtime and socket, then stop
it and prove the other services remained inactive. It requires explicit owner
approval, never starts the VM or guest, and refuses mixed lifecycle state.
Running services are verified without a restart. This supplies a narrowly
scoped qualification path; actual hosted execution and owner acceptance remain
pending.

The fixed system VM remains available as the explicit transitional singleton
route (`./lab vm system ...`); installing or selecting a profile never adopts,
replaces, or retargets its `/var/lib/little-mester-vm` disk, `/etc` identity, or
`/usr/lib` runtime. Its component units are mutually exclusive with named
profile component units: either start path refuses while any unit on the other
side is active, activating, deactivating, or has a pending start job. Named profiles remain mutually
concurrent subject to resource admission. The original `feat/vm-approach`
development VM is a third, distinct implementation and is explicitly excluded
from this singleton gate; it must remain usable concurrently with profiles. The
guard does not alter that VM's code, unit, runtime or state and does not add a
resource cap to it.

The Phase 1 canonical-lifecycle decision, shared module boundaries, regression
gates and Child 4 state/cutover boundary are recorded in
[`vm-lifecycle-consolidation.md`](vm-lifecycle-consolidation.md).

The signed common control artifact installs the same minimal, manifest-owned guard in
drop-in directories for the fixed singleton's VM, proxy, workspace and metrics
units. Guarding each is necessary because systemd starts the main unit's required
dependencies before its `ExecStartPre`. Each drop-in adds only a fixed
`ExecStartPre=+/usr/libexec/little-mester-vm/profile-control
singleton-start-guard` call to the helper's internal
`singleton-start-guard`; none replaces a base unit, `ExecStart`, `/usr/lib`
runtime, disk, credentials or other configuration. Each invocation takes a
shared maintenance lease, a shared catalog/read lock, and a nonblocking shared
host-admission lock; it snapshots
profile unit/job states and reports exact blocking profile name(s). The shared
locks let all four component guards execute concurrently without false
contention. Profile start takes a shared catalog/read lock and the same
host-admission lock exclusively; profile assignment/catalog mutations take the
catalog lock exclusively. It checks all fixed-singleton unit/job states before
its own host resource admission. The guard does not inspect or gate
the original development VM, add a memory threshold/cgroup cap, or change the
singleton's existing resource behavior. Because singleton and profile units
cannot be active together, workspace assignments need not be compared for
concurrent access.

Systemd marks a guarded target unit `activating` before its guard runs. Profile
starts issue a nonblocking systemd start request while holding the exclusive
admission lock and release it as soon as their VM unit is observed activating or
failed, not after guest readiness. The singleton's component guards take the
shared lock and fail closed if a profile start owns it; if they acquire it first,
the profile start fails closed on the queued/activating singleton unit state.
Thus simultaneous requests either observe the other's pending/activating state
or one fails closed; neither relies on a race-prone preflight alone. The guard
checks the fixed singleton only, never the separate development VM. It is owned
and removed by the common installer only after singleton retirement is explicitly
authorized, the singleton is stopped, and the installer can prove the drop-in
bytes match its installed manifest. The comprehensive cleanup ticket owns that
retirement; profile install/remove never edits the drop-in.

The explicit `system` route forwards the existing singleton operations through
their current protected owner-acceptance/candidate-matching procedure; that
legacy checkout-derived `verify`/`accept` path is a scoped compatibility
exception, not a profile dispatcher or profile migration path. A bare profile lifecycle command such as `./lab vm up` means the
named `default` profile and never auto-detects or adopts singleton state. The
existing top-level
`./lab vm prepare-dependencies` remains the global host-prerequisite command,
separate from profile and singleton lifecycle dispatch.

### Runtime installation inventory and pruning

The root helper reads direct children of `/opt/little-mester/v3` without
following links. The reserved `.staging/` and `.gc-<SHA>-<nonce>` children are
reported as `unknown/incomplete`, never accepted as runtimes or automatically
deleted. Each new managed installation contains a root-owned,
read-only manifest with exactly `schema_version`, full `commit_sha`,
`profile_runtime_api`, `control_helper_api_min`, `control_helper_api_max`, and a
sorted array of `{path, git_mode, sha256}` entries. The root helper generates
the manifest from the verified Git tree; it is not copied as authority from the
candidate. It is created only after every tree entry passes safe-path, type/mode
and blob-integrity checks, and is validated before dispatch or pruning. A complete
managed installation for the same SHA is verified and reused; an incomplete,
modified or symlinked target is preserved and refused, never overwritten.
Validation walks the whole runtime with `lstat`/dirfd no-follow operations,
requires the exact inventory and required parent directories, root ownership,
no group/world write bits, regular single-link files, expected read/execute
modes and matching SHA-256 digests. The reserved manifest is the only
non-inventory file; any other node makes the install unknown/incomplete.
Pre-manager installations without a valid manifest (including installations
whose ownership or legacy use is unknown) are listed as `unknown/legacy` and
are never automatically classified as unused or pruned. A same-SHA unknown tree
is not silently adopted or overwritten.

```text
./lab vm installations
./lab vm prune --dry-run
./lab vm prune
```

`installations` reports each recognized SHA, profile references (including
stopped, `installing`, `resetting` and `removing` profiles), verified allocated
size, reference state, integrity state, liveness state and a safe reason.
Reference state is `referenced`, `unused`, `unknown/legacy`, or
`unknown/incomplete`; integrity is `verified` or `unknown/incomplete`; liveness
is `idle`, `busy`, or `unknown`. Unsafe
names/types/links are reported as unknown and retained. It never displays
credentials. `prune --dry-run` is read-only and reports candidates and total
reclaimable bytes. Because it does not create missing volatile coordination locks
after a reboot, it may report fewer eligible candidates than an explicit
`prune`, which may establish those locks and revalidate the trees under them.
`prune` requires an interactive TTY and a short `DELETE <plan digest>`
confirmation while still displaying every full candidate SHA and allocated size.
The digest binds the sorted candidate identities, allocated sizes, manifest
digests, and filesystem identities; prune re-scans and revalidates after
confirmation. There is no noninteractive `--yes` bypass.

Pruning is allowed only for an exact SHA-addressed tree with a valid manager
manifest, zero references in every authoritative profile mapping, no matching
or transitional systemd units, and no active per-install lock. Running services
hold a shared lock for their lifetime; profile/runtime operations hold locks
while resolving, creating, starting, removing or dispatching. The pruner takes
the catalog lock and a nonblocking exclusive per-SHA lock, then rechecks the
mapping and systemd state before removing the candidate from the installable
namespace. If the profile catalog cannot be
fully and safely scanned, pruning refuses rather than guessing. Unexpected
directories, malformed mappings, unknown legacy state, or lock/active-service
evidence are retained and reported. A changing/busy tree remains marked busy;
if integrity cannot be verified it is `unknown/incomplete`, not a prune
candidate. The helper may delete only the validated
`/opt/little-mester/v3/<full-SHA>` runtime tree; pruning can never delete a VM
disk, credentials, workspace, profile configuration, system account, or unit.
Removing a profile does not trigger pruning; its now-unreferenced managed
runtime remains available until a separate explicit prune.

The profile mapping is the reference source; there is no persistent reference
counter. Root-owned lock files and catalog/profile metadata live outside `/opt`,
workspaces and profile service write roots. Lock order is **maintenance lease →
catalog (shared for read, exclusive for mutation) → profile → host-admission
(exclusive) → SHA** for profile starts, **maintenance lease (shared) → catalog
(shared) → host-admission (shared)** for fixed-singleton component start guards,
**maintenance lease (exclusive) → fixed-system code-update lock (exclusive) →
catalog (exclusive) → host-admission (exclusive)** for common control
bootstrap/update, **maintenance lease (exclusive) → fixed-system code-update
lock (exclusive)** for legacy fixed-system update/rollback,
**maintenance lease → catalog → profile → SHA** for other profile dispatch, and
**maintenance lease (shared) → catalog (shared planning/exclusive revalidation)
→ SHA (exclusive per candidate)** for prune. Prune keeps maintenance shared so
an unrelated running profile does not block deletion of independently verified
unused runtime trees; the exclusive SHA leases serialize candidates against
install, pin, inventory and other prune operations. Every lock acquisition is
nonblocking; on contention
the helper releases locks already held and returns a bounded `BUSY` diagnostic
or retries from the beginning. It never waits for a lower-ranked lock while
holding a higher-ranked one. Catalog locks cover only atomic mapping/assignment
publication, final mapping removal, a bounded metadata snapshot, or the short
admission/start handoff through systemd's `activating` state. They are never held
for guest readiness. Inventory copies mapping/manifest metadata under the
catalog lock, releases it, then verifies runtime trees and allocated size under
per-SHA shared locks; a busy or changing tree is reported with liveness `busy`
and integrity `unknown/incomplete`, never waited on. Profile locks
and shared SHA locks may remain held for a TUI/lifecycle operation; the catalog
lock is released first. State-only journal updates are atomic under the profile
lock and do not change SHA references. Any operation that must reacquire the
catalog lock first releases the remaining locks, reacquires in order, and
revalidates its durable journal before continuing. A profile `up` that includes
workspace assignment/reassignment first takes the catalog lock exclusively,
then its profile lock, validates disjointness and atomically commits the
assignment. It releases the catalog lock before acquiring the exclusive
host-admission lock; while retaining the profile lock it revalidates the
committed profile journal, checks singleton unit/job state and resource
admission, then requests systemd start and releases admission once the VM unit
is observed activating or failed. Another profile's assignment sees the
committed mapping and cannot claim an overlapping workspace. A start without
assignment takes the catalog lock shared. No lock upgrade is attempted; if a
later step needs catalog access it releases lower-ranked locks and reacquires
in order. Thus slow Git reads, VM startup, stop, TUI sessions and tree deletion
do not hold the catalog lock.

Profile services and public dispatch hold a shared SHA lock through the fixed
helper and its verified runtime-module loading. Generated profile units invoke
only the fixed root helper; it validates the recorded manifest, loads the
selected immutable runtime modules, drops to the fixed service identity, and
executes the selected lifecycle operation. Lock files are root-owned and non-replaceable
under `/run/little-mester-vm-control`, and their stable parent is created by the
common bootstrap and recreated by `systemd-tmpfiles`. The runtime is opened and
manifest-verified before dispatch. The pruner takes a nonblocking exclusive SHA
lock; it cannot unlink a runtime while a service or dispatch holds a shared
lock. The pinned service entrypoint must `exec` QEMU without `-daemonize`.
Before `profile-unit-stop` sends its fixed QMP `quit`, it verifies the
exact generated unit, QEMU executable identity, MainPID/cgroup membership and
per-profile socket ownership; it never trusts a PID file or accepts a PID/QMP
command from the caller.

Prune first records and displays one sorted candidate set and total size. The
short confirmation digest is computed from that ordered set's full SHAs,
allocated sizes, manifest digests, and filesystem identities. After the owner
confirms that exact snapshot, the helper reacquires the catalog lock and rescans.
If membership, size, manifest, identity, or liveness changed, it aborts and asks
the owner to preview/confirm again; it never adds a newly eligible SHA to the
already confirmed set. For each confirmed candidate it rechecks all mappings and unit
states, takes the exclusive SHA lock nonblocking, and atomically renames only
that runtime directory to a root-owned `.gc-<SHA>-<nonce>` quarantine name on
the same filesystem. It retains the SHA lock, releases the catalog lock, and
then removes the quarantine tree descriptor-relatively without following links
or crossing mount points. This keeps long deletion out of the global catalog
critical section while preventing install/dispatch for that SHA. A crash or
unlink failure leaves the quarantine reported as `unknown/incomplete`; it is
never resumed as an install or automatically deleted again. A new install for
that SHA refuses while a matching quarantine remains. Active, activating,
deactivating, failed, masked/unknown, or otherwise transitional profile units
are not treated as stopped.

Install first resolves and validates the committed `HEAD` and descriptor as the
invoking owner. It briefly snapshots the profile mapping under ordered locks: a
`ready` mapping at that same SHA returns success after verifying the existing
runtime manifest; a different SHA or unsafe state refuses without mutation.
It releases the catalog lock before manifest/tree verification while retaining
the profile and shared-SHA locks. Missing/corrupt pinned runtime bytes are not
silently rebuilt by this fast path.
For a new or recoverable `installing` profile, it releases catalog/profile locks,
then reads committed Git blobs and extracts the bounded candidate into a unique
root-owned staging tree under the reserved
`/opt/little-mester/v3/.staging/` directory. No catalog lock is held during Git
reads, blob copying, digesting or extraction. For an existing SHA target, it
briefly acquires catalog/profile/shared-SHA locks to snapshot the runtime-root
and manifest identities, releases the catalog lock, and verifies the complete
tree while holding the profile/shared-SHA locks. It then releases those locks and
reacquires in order; final publication revalidates the profile snapshot and
runtime-root/manifest identities without rehashing the tree under the catalog
lock. If any identity changed, it releases locks and retries validation. No
full-tree hash runs while the catalog lock is held; unrelated profile metadata
operations continue during same-SHA verification. For a missing target, the
already-verified stage is atomically renamed while holding
the catalog and exclusive SHA locks. It then atomically publishes an
`installing` profile mapping under the catalog lock. If
an exact managed runtime already exists, the helper may remove only this
operation's stage after checking its recorded inode and full inventory; orphaned
stages from interrupted operations remain unknown and untouched. A
crash before runtime publication
leaves only a stage, which is never treated as an install or pruned; a crash
after runtime publication but before mapping publication leaves a valid
unreferenced managed runtime. A crash after mapping publication leaves the SHA
referenced and the profile name reserved. Repeating an `installing` profile/SHA resumes only
after exact artifact/account reconciliation; it refuses unknown or conflicting
artifacts and never cleans them automatically. Account names and planned
system UID/GID pairs are journaled
before account creation. Each generated account carries an exact manager marker;
recovery adopts only an exact name/UID/GID/shell/group/marker match and never
deletes or adopts an unmarked OS account. ID collisions cause a new planned ID
to be journaled before retry. Units are generated only after state ownership and
accounts verify. The profile becomes `ready` only after all artifacts and
effective units pass validation. All mapping/journal writes use root-owned temp
files, `fsync`, atomic rename and parent-directory `fsync`.

`down` stops every profile unit (VM, proxy, metrics, and workspace sharing),
waits for systemd to report each fully inactive and for all unit-cgroup
processes to exit, then preserves persistent state. Reset/remove do not
themselves stop or kill anything. A fresh reset, or a fresh remove of a ready
profile, requires every expected unit to be known, unmasked and fully inactive,
with no queued job, listener, socket owner or surviving process; `failed`,
`activating`, `deactivating`, unknown or masked states refuse before mutation.
Removal of an `installing` profile uses its journal to identify which generated
units were never created. During `removing` recovery, an absent/not-found unit
is accepted only if the durable removal intent records the exact unit-file
identity and phase; recovery daemon-reloads and verifies that it is absent with
no queued job or surviving cgroup process. All remaining units must still be
known, unmasked and inactive. An unjournaled missing/foreign unit, or any
failed/unknown/masked state, refuses. Reset never removes unit files, so its
recovery always requires all expected units to remain known and inactive. The
readiness/status output identifies the exact unit/process preventing the
operation.

After an exact TTY confirmation, reset atomically writes a versioned
`resetting` journal and retires only these fixed profile-owned leaves using
descriptor-relative no-follow checks: the leaves `vm/disk.qcow2`, `vm/seed.iso`,
`vm/ssh_host_ed25519_key` and its `.pub`, plus `client/control_ed25519`,
`client/control_ed25519.pub`, and
`client/known_hosts` under the profile's fixed `/var/lib/little-mester-vm/profiles/<name>/`
root. V1 stores no guest credentials, preferences or session snapshots outside
the guest disk; they are removed with that disk. The implementation never
walks or recursively deletes a workspace or caller-supplied path. The reset
journal retains the complete artifact identity record and moves each verified
leaf into a private transaction directory using an atomic no-replace rename
before unlinking it. A replaced inode, digest mismatch, symlink, unknown child,
or path escape stops recovery and retains all remaining evidence. Reset preserves
the profile mapping, runtime/base pins, service accounts/units, resources and
workspace assignment, then commits `unprovisioned` with provisioning evidence
cleared. A retry requires the same interactive confirmation, revalidates the
fully stopped predicate, then resumes from the durable phase. Other operations
refuse while `resetting`; `up` never provisions implicitly.

An explicit `install` on that same profile reprovisions its retained identity:
it uses the mapping's recorded runtime SHA, base, endpoint block, accounts,
units, and workspace, creates new independent disk/seed/SSH artifacts in a
transaction-owned private stage, journals their inode/digest evidence, then
publishes them with no-replace moves before returning the mapping to `ready`.
It cannot retarget the profile to the caller's current checkout SHA. An
interrupted transaction resumes only from matching staged identities; a
partially generated stage without published artifact evidence is preserved and
refused for manual recovery.

Remove similarly journals `removing`, retains the SHA reference and profile
name reservation, and requires the exact TTY phrase `remove NAME` plus a
fully-stopped, job-free profile before mutation. Ready and unprovisioned profiles
are removable. An interrupted fresh install is removable only at its initial
`preparing` phase when both state directories are empty and all generated unit,
runtime, and workspace-configuration paths are absent. Other partial install
states without per-artifact journal evidence refuse and remain for inspection;
the remover never guesses ownership from a filename.

Removal's durable phases are: (1) persist each exact generated unit/drop-in's
device, inode, and digest in the protected removal journal; unlink only that
recorded renderer-matching file after its per-file intent record, then
daemon-reload and verify all four units are absent, job-free, and process-free;
(2) remove only known profile runtime leaves and directories, rejecting unknown
objects and mount boundaries; (3) move each exact provisioning artifact from
the service-owned leaf into a private root-owned quarantine using descriptor-
relative no-follow/no-replace rename, revalidate it, journal retirement, and
unlink it; then remove only the empty `vm`, `client`, quarantine, and profile
state directories; (4) validate each recorded system UID/GID, primary and
supplementary group use, nologin shell, fixed home path, and exact GECOS manager
marker, then remove the verified generated user accounts and groups without
deleting a home; (5) reacquire catalog then profile lock, revalidate the
`removing` journal and absence of units/state/accounts, and unlink the mapping
as the final commit. An earlier blank GECOS is upgraded to the exact
`little-mester-vm-profile-v1/OWNER_UID/NAME/ROLE` marker only after the
protected mapping and complete OS/NSS identity match. The marker is
slash-delimited because colon is a passwd-field separator. A crash after any
phase resumes only when the journal intent and recorded identity prove that an
already-absent unit/file/account was removed or was expected absent; name reuse
is blocked until mapping unlink.
Legacy blank GECOS passes that exact identity check only for `down` and removal
preflight; all other profile loads require the exact owner-bound marker.
Any replacement, unmarked nonempty account comment, foreign group membership,
unknown object, or mount boundary stops recovery; it is never deleted or
adopted. Retries require TTY reconfirmation and revalidate the journal-aware
stopped predicate, including journal-proven absent units. Workspaces, installed
SHA runtimes, shared base images, other profiles and the singleton remain outside
the removal allowlist.

## Public command grammar

The profile option appears before the operation and defaults predictably to
`default`; optional full `--sha` appears in the same leading-option area and is
valid only for install/update. Install defaults to committed `HEAD`; update
requires an explicit SHA. Profile names match `[a-z][a-z0-9-]{0,31}` and the reserved names
`system`, `profiles`, `installations`, `prune`, `bootstrap`, `control`, and
`prepare-dependencies` are
rejected; there is no hidden current-profile selection. The shared baseline is:

```text
./lab vm [--profile NAME] [--sha SHA] install
./lab vm [--profile NAME] --sha SHA update  # fixed API-compatible, stopped profile only
./lab vm [--profile NAME] up [--dir WORKSPACE] [--unsafe-recurse] [--reassign]
./lab vm [--profile NAME] status|down|verify|accept|ssh|auth|tui
./lab vm [--profile NAME] exec [--timeout SECONDS] -- COMMAND [ARG ...]
./lab vm profiles list
./lab vm profiles show NAME
./lab vm [--profile NAME] reset       # explicit confirmation; destructive
./lab vm [--profile NAME] remove      # explicit confirmation; destructive
./lab vm installations
./lab vm prune --dry-run
./lab vm prune
./lab vm system up|down|status|ssh|auth|tui|verify|accept  # existing singleton
./lab vm prepare-dependencies [production|profile-update|acceptance|system-install] # existing global host prerequisite
```

Named-profile `auth` requires the selected VM to be active and uses that
profile's own SSH port, private identity, and pinned known-hosts file. The fixed
root helper stages those profile-specific SSH artifacts, verifies the signed
shared browser bridge and callback-listener assets, and holds the profile and
runtime leases while the owner-side wrapper runs the bridge. The bridge runs
directly in the invoking owner's process with its original desktop environment;
desktop session variables are not forwarded through sudo. Only `TERM` remains
in the profile sudoers environment allowlist for SSH/TUI. Temporary auth
material stays in the owner's private runtime directory and is removed only
after cleanup is proved; otherwise private evidence is preserved. This adds the
route, not evidence of successful provider authentication or a provider/model
call.

Bootstrap and helper update are explicit trust transitions, not profile
operations. The root bootstrap runner is taken from the exact signed artifact
only after fixed-utility signature and fingerprint verification; the candidate
runtime is then installed from Git-proof-bound bytes. Do not invoke the
low-level installer directly or treat mutable checkout files as a root
bootstrap source.

The fixed `system` route, `profiles`, `installations`, `prune`, `bootstrap`,
`control`, and `prepare-dependencies` are separate supported routes and reject
`--profile`; only named-profile commands accept that selector.

`exec` is the bounded noninteractive guest-command operation for the selected
profile (including the default `default` profile). It requires the explicit
`--` boundary, accepts at most 64 argv elements / 4 KiB of UTF-8 argument data,
rejects NUL, DEL and C0 control characters other than embedded newline and
tab, and has a 300-second default timeout with a hard 3600-second maximum. A
running VM is required; `exec` does not start or provision it. The command uses
only the selected profile's immutable pinned
runtime, owner-validated SSH identity and pinned host key. SSH options, target,
proxy/agent/X11 forwarding, and host-key policy remain fixed; argv is safely
quoted only for the remote guest shell, never interpreted by a host shell.
Stdout and stderr pass through unchanged and normal guest exit statuses are
returned. At the guest deadline, pinned GNU coreutils `timeout` sends KILL
immediately to its process group; cleanup is intentionally abrupt, with no TERM
grace. This handles an ordinary descendant that ignores TERM even if the direct
command would exit on TERM. A process that deliberately detaches or creates a
new session is outside the process-group guarantee. Because hard cleanup can
kill the timeout and remote shell before an SSH exit-status packet is sent, a
timed-out remote command can surface as SSH status 255; that value is preserved
and is not normalized, since it can also mean an unrelated transport failure.
The separate local SSH deadline is the guest timeout plus eight seconds; if that
transport deadline itself expires, the owner returns 124. Ordinary guest exit
statuses (including a genuine 255 from SSH) are passed through unchanged. The
local-sshd regression covers both a TERM-resistant command and a parent that
would exit on TERM while leaving a resistant child. Disconnect cancellation
does not promise immediate remote-command termination, but the guest timeout
remains its bounded eventual cleanup. There is no
local/remote PTY. Bytes from redirected or piped caller stdin are forwarded as
guest stdin;
if caller stdin is a terminal, guest stdin is EOF. The fixed helper receives a
bounded newline-terminated JSON request followed by raw stdin bytes; it reads
only the request line, so stdin is not command framing or part of the
privileged request.

Managed guest provisioning selects `/usr/bin/timeout` as the package-owned GNU
coreutils executable; the Resolute path resolves to `/usr/bin/gnutimeout` from
`gnu-coreutils`. Acceptance checks the resolved path, package owner/version and
bounded GNU version identity line, not incidental copyright/license banner
wording. The shared local OpenSSH regression uses a privately extracted,
integrity-pinned GNU binary rather than the host's `timeout`. It verifies normal
exit statuses, remote timeout and same-process-group descendant cleanup,
PID/start-time identity checks, SSH reaping, staged-credential cleanup, and the
distinction between remote timeout and the local transport deadline. Hosted
profile qualification checks the actual managed guest binary and remote timeout
behavior independently of the ordinary guest-exec marker.

Interactive-shell qualification uses the public strict host-key-pinned SSH
route. The fixed helper consumes the bounded authorization request before
opening the controlling TTY, drops privileges, and passes that TTY descriptor
to the shared authenticated SSH runner; request bytes and terminal input remain
separate. The local PTY queues a unique shell command and exit, and qualification
requires its guest output marker plus clean SSH completion. It does not edit,
create, or require `.bashrc` or any other guest startup file.

### Acceptance qualification boundary

The public profile CLI provides `verify` and `accept` in addition to lifecycle,
SSH, browser `auth`, TUI and bounded guest-exec operations. `./lab vm --profile NAME verify`
uses the fixed helper to check the selected protected profile mapping, recorded
runtime manifest, unit/drop-in bytes and loaded systemd state, assigned workspace
identity (if present), SSH artifacts and persistent disk identity. It does not
start, stop, repair, install or re-pin the profile; missing protected state is a
refusal, not an invitation to create it. A successful verification is a
read-only result and never grants acceptance.

`./lab vm --profile NAME accept` requires an interactive typed confirmation
bound to the selected profile and immutable runtime SHA. It loads the shared
acceptance engine only from that installed runtime and calls the public profile
commands for lifecycle and strict host-key-pinned guest execution. With an
assigned workspace it checks readiness, the selected runtime's private-target
proxy policy, network restrictions, metrics transport, immediate workspace
coherence, guest-disk persistence across a same-disk
restart, direct-egress refusal and the shared bounded TUI exit path. It restores
the initial running/stopped state after a failed attempt where possible; a
successful attempt leaves the profile running. Its TUI probe does not submit a
prompt or make a provider/model call. Reports are private and identify the
selected profile, runtime, workspace and disk.

The hosted named-profile and workspace-service jobs now exercise the public CLI
with a disposable root-only host-local development identity; they do not require
external signer secrets or public-trust variables and do not create a separate
installer path. They cover repeated bootstrap, refusal while fixtures remain,
profile removal, preview/authorized unbootstrap, preservation of trust/workspaces/
shared infrastructure, rebootstrap, and a subsequent public profile operation.
This change has not been dispatched to hosted CI, so none of those hosted
outcomes are claimed. Hosted Run #410 is historical baseline evidence only, not
a requalification of these changes. Hosted CI is not owner authorization,
physical-host acceptance, real provider authentication/model evidence, or an
Ariadne result.

Local syntax, contract, and relevant unit validation are tracked separately from
hosted qualification. No Ariadne host inspection or acceptance is claimed; exact
candidate review, hosted qualification, and owner acceptance remain distinct
gates.

See [the Ariadne profile runbook](vm-profile-ariadne-runbook.md) for the current
host-specific stop condition and owner handoff. Do not use the fixed singleton's
`system verify|accept` commands as substitutes for a named profile.

The singleton/default and named-profile TUI checks share
`lib/vm/tui-acceptance.py`: both wait for the rendered `Ask anything` prompt,
send Ctrl+C only after readiness, wait for the unique `Close Little Mester?`
dialog, send `q`, and require a clean exit. Launch commands and validated
environments remain route-specific. The check retains no raw terminal transcript,
uses bounded output and cleanup, and never submits a prompt or makes a model call.

#### CI lane source comparison and deferred consolidation (2026-12)

The four VM/workspace acceptance lanes compared here are separate workflow
jobs. This is a source comparison, not evidence that any hosted lane passed:

- `transient-qemu-integration` runs `tests/ci-kvm-stage.sh` through prepare,
  transient guest boot/cloud-init/SSH, protected config/TUI/service,
  restricted-reboot
  persistence, synthetic OAuth, and cleanup stages. It uses
  `build_ci_qemu_argv`, a disposable guest disk/seed and a CI-owned QEMU
  lifecycle. Its initial and restricted-restart network modes are not the
  production proxy/metrics route; synthetic OAuth does not use real credentials
  or model access.
- `production-systemd-vm-acceptance` runs `tests/ci-kvm-system-unit.py` on a
  fresh hosted KVM runner. It installs the candidate through the protected
  system installer, configures a disposable workspace, then invokes the installed
  owner-facing `tools/vm-owner-acceptance` with
  `--system-vm accept --approve-system-vm-lifecycle` and pinned SHA/repo/prefix
  arguments. This is the fixed singleton's systemd, guest and lifecycle
  contract, including its persistence and forced-stop recovery checks.
- `vm-workspace-services` runs
  `tests/ci-kvm-profile.py --workspace-services-only`. It installs the signed
  control artifact and two same-SHA profiles, then exercises two actual
  generated workspace services without starting QEMU or making guest requests:
  separate service identities/namespaces, peer denial, failed-start recovery,
  reassignment and cleanup.
- `vm-profile-integration` runs the same qualification program with its KVM
  path enabled. It tests the signed named-profile install and sparse overlay,
  the standalone workspace-unit gate, public profile boot/SSH/workspace/network/
  metrics/TUI paths, forced-stop recovery, and a concurrently running same-SHA
  peer with cross-profile isolation and independent shutdown. Before workspace
  service startup or QEMU boot, it also checks the installed restricted-caller
  sudo policy; native `visudo` parsing remains in the Python contract suite.

There is no standalone `profile-sudo-policy` CI job or `needs:` dependency:
the parser regression runs with the VM Python suite, and the actual installed
policy is qualified on the profile integration runner that consumes it.

There is real implementation reuse, but not one interchangeable acceptance
contract. The fixed singleton/default acceptance job does **not** invoke
`tests/ci-kvm-profile-observer.py`. It exercises overlapping production
confinement through the fixed-unit system acceptance path and
`system-vm-workspace.py::_native_workspace_ready`; this does not replace the
profile observer's retained-FD snapshot cross-check or the named-profile
two-profile peer probes.

The observer's `fd_table_snapshot_equivalent` result is supporting evidence,
not an exact kernel FD-table-owner proof: it records that the candidate proc-FD
directory and trusted host `/proc/<worker>/fd` view had the same bounded numeric
entries and referent identities across repeated observations. The ownership
assurance comes from the trusted implementation and protected launch chain in
combination with that cross-check and the independent process/namespace and
behavioral confinement probes. Pinned upstream virtiofsd 1.13.2 enters its new
PID/mount/network namespaces, mounts a fresh procfs there, bind-mounts its own
`/proc/self/fd` over `/proc`, opens that directory as `O_PATH`, and retains the
result in the sandbox object used by the worker. The protected adapter invokes
only the verified root-relative executable with fixed arguments and a scrubbed
environment; before `execve` it closes all descriptors except standard streams,
the verified listener, a close-on-exec handoff pipe, and validated protected
lifecycle locks. Readiness independently checks the worker's executable,
credentials, namespace/cgroup identity, listener, capabilities, and parent
lifecycle; the observer additionally tests peer visibility/signaling,
magic-link/traversal behavior, and kernel-control access.

Under the stated trust boundary (host kernel, root-owned launcher and verified
runtime are trusted; guests and other profiles are not), the concrete threat
behind exact owner attribution would be an untrusted party substituting a
foreign process's proc-FD directory or altering the worker's inherited table
so virtiofsd's internal FD lookups could resolve outside its authorized
workspace. The protected fixed launch does not accept a proc-FD path or
arbitrary inherited descriptors, and upstream opens `/proc/self/fd` from its
own freshly mounted procfs after entering the private PID namespace. No
remaining untrusted route for that substitution was identified. Requiring a
separate runtime ownership proof would therefore add a bespoke observer
mechanism without strengthening the stated threat model; the snapshot check
remains a useful mismatch/race detector, but is never described as proof of
ownership. If the trusted runtime/source premise changes, review source/build
provenance and the launch chain rather than treating snapshot equality as an
equivalent proof.

The production workspace adapters are concrete and intentionally role-specific.
The fixed unit, `systemd/little-mester-vm-workspace.service`, invokes the
installed `system-vm.py locked-service workspace --owner=@LM_VM_OWNER@` and then
`system-vm-workspace.py default-ready`. Its assigned-path bind is staged at the
fixed `/run/little-mester-vm-workspace-share` runtime before the helper mounts
and verifies the export. The named-profile renderer,
`profile-control.py::_expected_unit_text/_expected_workspace_dropin`, invokes
the installed profile-control service wrapper as `service workspace NAME`,
followed by `service workspace-socket-ready NAME`; its drop-in binds the
assigned path directly to `/workspace` and the profile runtime to `/run/profile`.
Per-profile IDs, socket ownership/access, and runtime paths are required for
profile isolation; protected assignments and host-admission/lifecycle checks
preserve each profile's independent state and resource governance. These are not
interchangeable with the singleton's shared owner/control identity and fixed
runtime.

The unit sources also differ in their actual systemd policy expressions: the
fixed unit sets `Group=lm-vm-control`, `UMask=0077`, three fixed
`RuntimeDirectory` paths at mode `0750`, and `ProtectHome=tmpfs`; it explicitly
sets `NoExecPaths=/` and an `ExecPaths` allowlist. The named unit leaves `Group`
unset, uses `UMask=0007`, one per-profile staging `RuntimeDirectory` at mode
`0700`, and `ProtectHome=yes`; it has no matching `NoExecPaths/ExecPaths`
allowlist and instead declares its additional kernel/SUID/address-family
restrictions. Both bound capabilities for bootstrap; the fixed unit spells out
the set while the named renderer uses `policy.BOOTSTRAP_CAP_NAMES` (currently
the same reviewed set). These are source-level role differences, not a request
for mechanical policy parity. The fixed share staging and `default-ready`
wrapper are candidates for historical-adapter review only during separately
authorized #57/M4 work; absent evidence, do not change them now.

Both workspace paths retain the shared
`system-vm-workspace.py::bootstrap_workspace` and
`workspace_ready -> _native_workspace_ready` checks, including native
virtiofsd confinement/readiness guarantees. Fixed and named production QEMU
services converge through `system-vm.py::exec_qemu/prepare_qemu_launch` to
`parent-qemu.py::build_system_qemu_argv`: the singleton supplies its disk and
seed FDs, while a named profile supplies its writable overlay plus pinned
read-only base and seed FDs. The transient guest lane alone uses
`build_ci_qemu_argv` and its CI-owned QEMU lifecycle. Singleton and named guest
seed generation both use `guest-bootstrap.py::build_foundation` and the shared
`parent-session-contract.py` contract.

Shutdown also has shared semantics but a duplicated protocol implementation:
the fixed unit calls `system-vm.py::qmp_powerdown_and_wait`, while the generated
profile unit calls `profile-control.py::_fixed_profile_qmp_powerdown_and_wait`.
Both bind to the systemd MainPID with a pidfd, authenticate the QMP peer and
service UID, send bounded `system_powerdown`, and wait for process exit. Their
entrypoint and per-instance runtime/socket checks are legitimate adapters; the
framing and bounded exchange are a historical duplication worth reviewing in
authorized #57/M4 consolidation, not part of this correction. The profile-only
`_fixed_profile_qmp_query_status` is a separate bounded qualification diagnostic,
not a second production shutdown contract.

These common primitives do not unify the trust/lifecycle paths: the fixed
singleton uses its fixed-system installer, installed helpers, and owner
acceptance; named profiles use the signed control/helper path plus each
profile's pinned runtime; transient CI owns temporary QEMU and guest artifacts.
Workspace-only qualification overlaps the profile lane's single-service
prerequisite check while uniquely proving two-service behavior without QEMU.

Sanitized run #391 provides a timing example, not a benchmark (the source and
stage observations are recorded append-only on #67): fixed production readiness
stages were 254,587 ms, 154,726 ms, and 173,045 ms, while the transient guest
job took about 214 seconds end-to-end, including CI setup and other stages. Its
guest boot/provisioning stage was 127,543 ms. The 25,707-ms restricted-restart
and persistence stage stops the CI-owned QEMU and relaunches it in restricted
mode against the same writable overlay, then checks SSH/cloud-init readiness
and persistence. It is not the production systemd unit's QEMU
stop/start/recovery lifecycle. CI setup and production-unit readiness are
different quantities; actual production startup/recovery readiness can affect
users, while hosted runner and guest boot/I/O conditions can affect observed
wall-clock. These run-specific values are not normalized or an owner-host
performance comparison.

For the separately authorized Phase 1 cleanup (#57), provisional consolidation
candidates are common provenance/dependency/stage-reporting/cleanup plumbing,
and genuinely duplicated fixture or assertion helpers where source comparison
shows identical semantics. Keep the lanes on independent fresh runners and
retain each lane's own failure/cleanup boundary. Do not merge transient and
production QEMU acceptance, remove the no-QEMU service lane, or force default
and named-profile acceptance to parity merely to reduce workflow count. No
consolidation or acceptance expansion is authorized by this note; confirm
candidate behavior against each contract and preserve meaningful negative tests.

- A first `install` defaults to the committed tree at full `HEAD`; explicit
  `--sha` selects any exact locally available commit (uncommitted working-tree
  changes are never installed). It creates or verifies/reuses the immutable
  install, then creates the selected profile. For an existing profile
  the owner runner obtains the SHA from the fixed helper's protected catalog;
  repeating `install` is idempotent at that SHA, and after reset it explicitly
  reprovisions at that SHA regardless of checkout branch. It never overwrites
  an existing runtime or silently retargets a profile. Separate `update --sha`
  requires a stopped profile and the fixed API compatibility contract, performs
   no guest/disk migration, and retains profile state; incompatible candidates
   refuse without changing the mapping. No `/opt` path is required in ordinary
   use. The flow requires the common compatible helper installed through
   `./lab vm bootstrap`; missing helper/enrollment names that prerequisite, not
   a checkout sudo fallback. Legacy/unknown trees are preserved and not
   auto-adopted.
- Runtime-executing profile operations use that profile's validated recorded
  SHA. Fixed-helper safety operations (`status`, `down`, `reset`, `remove`, and
  profile display) may operate from valid protected metadata if the runtime is
  missing or damaged, but do not execute it. `status` and `profiles show` expose
  the profile name, lifecycle and pinned
  revision, but not protected paths, credentials or secret material.
- `down` stops the selected profile and preserves all its persistent state.
  `reset` requires a stopped profile and exact interactive confirmation; it
  deletes that profile's guest disk/seed and host/guest SSH identities, then
  reports `unprovisioned`. Guest credentials, preferences and session state
  inside that disk are removed with it. Reset preserves the profile mapping,
  runtime/base pins, resource allocations, service accounts/units and workspace
  assignment. It leaves the profile stopped; a later explicit `install`
  reprovisions it, while `up` refuses without mutation. `remove` also requires a stopped
  profile and exact interactive confirmation; it removes only that profile's
  mapping, units, accounts, identities, assignment metadata, configuration and
  persistent disk/state. Neither command deletes or modifies workspace contents
  or immutable runtime installations. Neither performs installation GC.
  Noninteractive destructive calls refuse; interrupted operations are visible
  and resumable only through the same operation or owner inspection.
- `--unsafe-recurse` without `--dir` means the current directory (`--dir .`);
  an explicit `--dir` takes precedence over a positional workspace. A positional
  path takes precedence over implicit `.`. `--unsafe-recurse` counts as selecting
  `.` when no explicit path is supplied; if `.` differs from an existing
  assignment, `--reassign` is also required. Without either a path or that flag,
  `up` reuses the profile's prior assignment; a first `up` without a workspace
  fails. A missing/disappeared assignment fails closed rather than selecting
  another workspace. The flag authorizes that workspace assignment only, not
  access to protected runtime or another profile. A different clone is an
  ordinary workspace unless existing containment checks reject it. Reassignment
  requires explicit `--reassign`, a new explicit workspace selection, a stopped
  profile, and successful checks that reject overlap with every other profile's
  workspace and protected state. `--reassign` without a new workspace selection
  refuses. A validated first assignment or reassignment is committed atomically
  under catalog/profile locks before startup; if startup then fails, that
  assignment remains selected and no existing profile state is deleted.
- `installations` and `prune` are global operations; they reject `--profile`.
  Profile listing/show operations likewise reject a profile selector. `prune`
  never reclaims accounts, units, mutable state or workspaces.
- `prepare-dependencies` remains the existing global host-prerequisite command;
  it does not create, select, or mutate a profile and remains on the current
  owner-acceptance path. Native package changes are limited to host dependencies
  and retain their separate interactive approval/no-upgrade guarantees. The
  fixed-system `system` route has no profile selector.
- Every command on an existing profile reads the authoritative mapping;
  operations that execute or start runtime code verify the recorded SHA and
  immutable manifest first. Fixed-helper safety operations (`status`, `down`,
  `reset`, `remove`, and profile display) do not need a valid runtime tree and
  never execute candidate code; this permits safe stop/removal of a damaged
  install. `profiles list`, global inventory and prune are helper-only queries.
  Guest/user actions are delegated only to files in the exact verified
  `/opt/little-mester/v3/<SHA>` runtime. No public profile operation imports
  executable modules from the checkout.
- Pre-workspace-account schema-v2 mappings remain readable and manageable
  (`list`, `show`, `status`, `down`, and confirmed `remove`) without rewriting
  the mapping, changing its runtime pin, or resetting its guest state. Because
  the required workspace service identity cannot be inferred safely, `up` and
  workspace assignment/reassignment refuse these legacy mappings; no implicit
  migration or identity allocation is attempted.
- Profile SSH host ports are allocated from the managed profile range
  `22223–23222`, with the existing singleton port `22222` reserved. Allocation
  is serialized, recorded in the profile mapping and checked against existing
  listeners; a bind conflict refuses startup without silently reassigning.
  Proxy endpoints use per-profile services and runtime port files; metrics use
  per-profile services, private Unix sockets, and separate histories. QMP and
  virtiofs sockets use per-profile runtime directories. Profile unit
  names and system-account suffixes are manager-generated from the owner/profile
  identity, never accepted from CLI paths.
- Profile account ownership is stable. VM/metrics and proxy processes use distinct
  non-login accounts for each profile; `kvm` is supplementary only to the VM
   account. Workspace sharing runs inside the artifact-provided minimal root and
  namespace described above, with exactly one workspace bind and one profile
  socket bind. Cross-profile tests include actual in-unit read/write attempts
  against another profile's disk, seed, keys, configuration, sockets and metrics
   history, plus guest symlink/submount attempts. First assignment and
   reassignment reject overlaps against all profile mappings. The fixed
   singleton is handled only by mutual exclusion on systemd unit/job state, so
   no singleton workspace metadata or assignment is read or changed by profile
   operations. Canonical path, directory inode and mount
  identity are checked; same-path, ancestor/descendant, bind aliases and
  unprovable filesystem relationships refuse. Resolve the selected workspace
  from a no-follow directory fd, record device/inode plus `statx` mount ID and
  `/proc/self/mountinfo` mount-root identity, and compare each opened ancestor
  chain. If a path component changes during validation or disjointness cannot be
  proven, refuse. String-prefix checks alone are never accepted. The separate
  `feat/vm-approach` development VM is not gated or reconfigured by this rule.
- Per profile, QEMU remains bounded to 2 vCPUs and 4096 MiB guest RAM;
  `MemoryMax=5120M` and `MemorySwapMax=0` bound each profile VM unit to guest RAM
  plus a fixed 1024-MiB host-process overhead allowance. A nonblocking
  host-admission lock serializes the resource check and start handoff, not VM
  lifetimes. For every active/activating/deactivating profile VM or nonempty
  surviving VM cgroup, read exact cgroup-v2 `memory.max` and `memory.current`;
  require the expected 5120-MiB limit and compute unused profile headroom as
  `max(0, memory.max - memory.current)`. Include the requested profile's full
  5120-MiB cap. Require both `MemTotal - (existing profile caps + requested
  cap) >= 2048 MiB` and current host `/proc/meminfo` `MemAvailable >= existing
  profile headroom + requested 5120 MiB + 2048-MiB host reserve`. Thus existing
  profiles can grow to their configured limits without spending the new
  profile's budget or the host reserve. An unknown unit/cgroup, limit mismatch,
  impossible current value or unclassifiable process makes admission refuse.
  It parses exact byte and `/proc/meminfo` units; missing, conflicting or ambiguous data refuses before
  any start and never stops another VM. `MemAvailable` reflects memory currently
  used by the separate `feat/vm-approach` development VM and other host
  processes; no cap or lifecycle change is imposed on that VM. This is a
  start-time admission gate, not a hard reservation against an uncapped legacy
  VM growing later. The fixed singleton is refused by mutual exclusion and is
  not folded into profile reservations. Each profile receives 2 vCPUs; this
  contract makes no CPU throughput/latency guarantee. Named profiles may run
  concurrently when the memory gate passes; cgroup caps remain enforced.
- `verify` is read-only. `accept` is an explicitly authorized owner operation;
  neither fabricates provider authentication nor treats local mocks as host
  acceptance. Both resolve the selected profile's pinned runtime.
- An explicit compatible runtime update still requires a stopped profile. For a
  provisioned profile it verifies the exact old and target runtime launcher
  payloads, then uses the network-disabled Python libguestfs API directly (no
  guest command execution and no host mount) through the ordinary profile disk
  pathname after validating protected ancestry, profile/VM directory ownership
  and mode, disk identity and backing contract. Existing exclusive lifecycle
  locks and the inactive/zero-MainPID/empty-cgroup check exclude supported
  concurrent service starts. The documented legacy `lm-vm` parent exception
  remains accepted only at its non-writable `0750` mode; the dedicated VM UID
  has no login shell or supplementary groups, and the VM unit's writable path
  is the disk file, not its parent directory. These guarantees exclude a guest
  or profile owner replacing the pathname; this is not a defense against an
  already-authorized host root administrator or an unconfined process launched
  under the dedicated VM UID. It replaces only
  `/usr/local/libexec/lm-opencode` and `/usr/local/libexec/lm-opencode-auth`.
  The two exact `f189e5d` launcher
  digests are accepted only as migration inputs, including for a profile whose
  mapping was already advanced to the settings runtime; the fixed API caller
  writes and verifies the target bytes before the runtime pin is committed.
  Its only guest filesystem operations are bounded metadata/read/write, mode
  and owner setting, rename, and deletion of verified interrupted temporary
  files beside those launchers. Startup's
  guest-compatibility check remains exact and fail-closed. Workspace, user
  settings, authentication, sessions, disk identity and all other guest files
  are preserved. If offline update or pin publication fails, no success is
  reported; keep the profile stopped and retry the same update. Python
  libguestfs is isolated to the `profile-update` dependency scope, prepared
  with `./lab vm prepare-dependencies profile-update`; ordinary production
  preparation and non-update profile operations do not require it. The apt
  and pacman mappings install `python3-guestfs` and `python-libguestfs`,
  respectively, with appliance dependencies supplied by those packages. A
  missing-binding refusal names the preparation command and package mappings.
  Repeating update with the profile's already-pinned SHA runs the same bounded
  launcher repair without rewriting the runtime mapping, so it can repair stale
  guest bytes left by an earlier pin-only update.
- OpenCode owns ordinary profile-local CLI/TUI preferences in
  `~/.config/opencode/cli.json`; do not add a Little Mester settings command or
  setting-key allowlist. The protected launcher keeps required integrations and
  enforced server policy in root-managed assets and continues to disable
  workspace/project config. Settings, authentication, sessions and state remain
  on each profile's persistent guest disk.
- Guest profiles previously using the retired preference helper retain
  `~/.local/state/opencode/preferences.json` untouched, but its model/theme
  values are not auto-imported. An owner may reselect them in OpenCode; no
  automatic migration is claimed.

This is an additive profile-aware façade. Keep the legacy `feat/vm-approach`
VM and its existing commands/state as a separate fallback; do not silently
retarget or adopt that VM as a profile.

## Initial file ownership and integration seams

These boundaries avoid concurrent edits to dispatch and lifecycle files. A
stream should coordinate any needed change outside its ownership before editing
it; ownership can be adjusted by the design review, but not independently by
parallel streams.

| Ticket | Primary ownership | Shared seam / restriction |
|---|---|---|
| #67 profiles | Fixed root-owned control helper and protocol v1; common signed bootstrap/update transaction; authoritative mappings; manifest/inventory/prune; profile accounts, units, locks, paths and lifecycle; profile-aware runtime support and tests. Owns the four manifest-owned guard drop-ins on fixed-singleton component units and profile/singleton unit-state admission. | Runtime operations execute only from a profile-pinned `/opt/<SHA>` install. The singleton base units, `/usr/lib` runtime, disk and credentials are not replaced. The guards affect only the fixed singleton; they must not gate or alter `feat/vm-approach`. Do not edit public `lab` grammar; provide the fixed helper protocol to #70. Coordinate PTY and metrics seams with #69/#68. |
| #70 CLI/settings | `lab` public grammar and request construction for the fixed helper; common cross-distro bootstrap/update entrypoints; native OpenCode preference persistence; explicit preservation of `./lab vm prepare-dependencies`; legacy `lab-vm`/`tools/vm-owner-acceptance` compatibility dispatch; exact artifact allowlists in both `lib/vm/system-acceptance.py` and `tools/vm-system-install` update/rollback verification; generated-bytecode root fix plus install/provision/verify regressions. | No Little Mester settings command or setting-key allowlist. No profile metadata/lifecycle/GC policy here. Profile commands never load checkout lifecycle code. Preserve singleton as explicit `./lab vm system ...`; the existing global host-dependency command remains separate. Native package managers install dependencies only; the signed common artifact bootstraps/updates the helper and guards, while the fixed helper installs immutable SHA runtimes from committed Git trees. |
| #69 terminal | Shared fixed-system/profile TUI SSH/PTy helper and actual interactive regressions; document observed key semantics. | Request JSON is consumed before interactive I/O; helper then reopens `/dev/tty`, restores it to fd 0/1/2, and `exec`s the pinned client in the existing foreground process group. Require TTY on all three streams. The typed context contains only a resolved fixed loopback SSH port, canonical profile key/known-host paths, and validated TERM; no caller argv or remote command. Use fixed SSH options, `-tt`, `EscapeChar=none`, no forwarding, strict pinned host key, and fixed `/usr/local/bin/lm-opencode`. Preserve stdin bytes, output, resize/SIGWINCH, Ctrl+C, and exact SSH exit status; no JSON is mixed into TUI output. The client uses OpenCode's guest-local managed service; SSH disconnect does not stop the backend. SSH private key is generated atomically at its canonical protected path and never staged to `/tmp` or workspace. Do not edit `system-vm.py`; #67 owns the profile call site and #70 public routing. |
| #68 metrics | Host collector availability projection and TUI sensor-specific rendering; fixture, history, stale/error and renderer tests. | Keep the canonical collector contract in `parent-metrics.py`. `/metrics` returns exact `{source,run_id,sequence,timestamp,cpu,memory,gpu,availability,temperatures}`; `run_id` is new per service process and `sequence` increases once per completed collection attempt. Identical cached payloads keep the same sequence. `/history?n=60` returns completed samples `{run_id,sequence,timestamp,gpu_util,vram_pct,gpu_temp,availability}`; unavailable readings and VRAM with no valid denominator are `null`, never zero, and a repeated request does not append a duplicate sample. `availability` has exactly `cpu`, `memory`, `gpus`, `temperatures`, each `available` or a collector code (`no_device`, `no_sensors`, `unsupported`, `permission_denied`, `timeout`, `collector_failed`, `malformed`). Unavailable CPU/memory/temperatures are `null`; unavailable GPU is `[]` with its reason. Server sets `Cache-Control: no-store`; client requests with `cache:"no-store"`. #67 owns per-profile service/history state, unit, runtime port file and QEMU guestfwd binding. TUI polls every 500 ms, preserves null chart gaps and renders unavailable values as `—`. A valid response refreshes freshness only when `(run_id,sequence)` advances; same-sequence cached responses, HTTP errors and malformed payloads do not. Use guest-monotonic `performance.now()` receipt time and mark retained last-known values stale after 2 seconds without a newer valid sample. No new host listener or transport. |
| #66 integration | Contract, evidence ledger, common-base integration and final cross-stream verification. | No stream changes `feat/vm-approach-3`, pushes, merges, performs Ariadne operations, or reports owner acceptance without supplied evidence. |

Known legacy shared-routing facts: `./lab vm tui` currently flows through `lab` →
`tools/vm-owner-acceptance --system-vm tui` → `lab-vm system tui` →
`lib/vm/system-vm.py`, which opens SSH with a forced PTY to the fixed guest
 launcher; the guest client uses OpenCode's default guest-local managed service. The profile implementation
does not use that checkout-SHA dispatch path: the fixed control helper resolves
the profile, then starts its pinned `/opt/<SHA>` profile entrypoint. For legacy
`system verify|accept`, keep the existing owner-acceptance candidate/runner
match gate and its explicit authorization; those commands do not determine or
change a profile's runtime pin.

## Required cross-stream checks

- Candidate SHA A is installed and pinned; checkout moves to B; all operations
  still dispatch to A. A second profile pinned to B dispatches to B. Same-SHA
  profiles share immutable code only.
- Invalid names, symlinked/malformed profile metadata, traversal, absent or
  incomplete runtime SHA for runtime-executing operations, and cross-profile
  resource collisions fail closed; fixed-helper safety operations remain
  available from valid protected metadata.
- Profiles A/B have distinct service UIDs and paths: attempts by A's VM, metrics,
  proxy and minimal-root workspace service to read/write B's private state/socket,
  any host path outside A's workspace, or same-owner host processes fail; both
  profiles can read but not modify the shared immutable runtime. Removing/resetting
  A leaves B and every host workspace byte unchanged. Start the actual
  `virtiofsd` unit, verify it creates its socket in the narrowly writable
  `/run/profile` bind with the enrolled-owner UID/profile-VM GID and expected
  mode, and verify the VM can connect but cannot replace the socket; workspace
  contents remain writable only within the assigned share.
- Race-test fixed singleton vs profile starts from both entrypoints, including
  queued/activating/deactivating systemd states and simultaneous requests. Exactly
  one side of each singleton/profile race may proceed; independent profile starts
  may both proceed if admitted. Exercise guard drop-ins on all four singleton
  component units (VM, proxy, workspace, metrics), and verify refusals name
  blocking profiles. Verify the original development VM is not included in this
  gate and byte-exact removal of the manifest-owned singleton guard drop-ins
  occurs only after explicit retirement authorization.
- Exercise all four singleton component guards concurrently: their shared
  catalog/read and host-admission locks must not cause false contention. Race
  them against profile starts holding the exclusive host-admission lock and
  verify systemd queued/activating jobs close the check-to-start window.
- Run both fixed-system verifiers (`system-acceptance.py` and
  `tools/vm-system-install` update/rollback checks) before and after common
  bootstrap. They must accept the exact baseline/manifest-owned guard states and
  reject a missing, modified, reordered, extra or unowned guard file or command
  on each of the four units. The root-owned control manifest must bind exact
  guard bytes and helper version; the fixed singleton's base units,
  runtime, disk and credentials remain unchanged.
- Bootstrap-state tests cover both a fully installed fixed singleton with all
  four exact effective `90-code-update-guard` interlocks and a host with all
  four fixed unit names absent, no pre-existing drop-ins, state or jobs. For an
  installed singleton, the workspace verifier requires exact `20` bytes when
  assignment exists and no `20` drop-in when the stopped unit is unassigned. The
  absent case installs the four manifest-bound `95` files first; a later
  fixed-system install must preserve and verify them. A partial, masked or
  malformed unit set refuses.
- Prove the original `feat/vm-approach` development VM can remain running while
  multiple named profiles start; verify no unit, runtime, cgroup limit, lock or
  lifecycle route for that VM is changed. Admission fixtures use real
  `/proc/meminfo`/systemd-cgroup-shaped data and show host `MemAvailable` impacts
  the result, including memory used by the development VM.
- Memory admission fixtures include active profiles whose `memory.current` is
  well below `memory.max`; a new profile must reserve the existing profiles'
  unused cgroup headroom plus its own full cap and host reserve in `MemAvailable`,
  as well as the total-cap/`MemTotal` check. Boundary, malformed and impossible
  cgroup readings refuse without stopping any VM.
- `down` preserves a stopped profile; reset/remove effects, TTY confirmation,
  crash recovery, no-workspace-deletion and no-runtime-deletion are tested.
- Candidate SHA A is installed and used by profile A; a checkout at B still
  dispatches A. Profile B can pin B. The checkout's lifecycle modules are never
  loaded for profile operations.
- Inventory reports SHA, all profile references, size and status. Prune dry-run
  changes nothing; normal prune retains stopped references, live units, locks,
  malformed/unknown installations, and deletes only confirmed managed SHA trees.
  Candidate-set changes between preview and confirmation abort. It never removes
  VM state, accounts, units, credentials or workspaces.
- Common bootstrap artifact signature/key enrollment, exact sudoers authorization,
  owner enrollment, protocol/API mismatch-before-effects, unprivileged Git blob
  reads, exact extraction and no-checkout-code-execution are verified with
  adversarial repository and malformed request fixtures. Control-update tests
  cover shared/exclusive maintenance leases, compatibility preflight, typed
  marker ownership, atomic publication, interrupted recovery and refusal to
  remove the helper with profiles.
- Across reboot, `systemd-tmpfiles` recreates only the root-owned mode-`0755`
  lock directory. Symlinked/replaced lock paths, wrong owners/modes/link counts,
  and malformed lock files refuse; only the non-writable root-owned SHA lock
  permits profile services to take shared locks, and only root can take an
  exclusive prune lock.
- When the authenticated public workflow is implemented, run the same bootstrap,
  control-update, profile `install`, and lifecycle request schemas on supported
  Ubuntu, Debian, Arch and CachyOS hosts.
  Verify the signed control artifact, helper/runtime manifests, generated units and
  lifecycle results are distribution-independent; only the explicit
  `prepare-dependencies` adapter may differ (apt versus pacman). Neither native
  package manager installs, updates or removes the control helper, guards or
  SHA-addressed runtime.
- Bootstrap-race tests hold the existing fixed-system code-update lock while
  concurrent legacy singleton starts enter each component guard; assert either
  the start is observed queued/activating before bootstrap proceeds or the
  nonblocking start guard refuses. Common control-update tests race ordinary
  helper operations, fixed-system code update/rollback and systemd starts against
  the shared lock and owner-tagged marker. Prove each path refuses a foreign
  marker, only its owner can clear its exact transaction, and crashes preserve
  the marker until signed-journal recovery. Native package-manager hook failure
  is not part of the control-helper gate; apt/pacman are exercised only by the
  dependency adapter.
- Initial control bootstrap is fault-injected before and after creation of its
  missing config/group/code-lock substrate. It accepts only exact idempotent
  substrate on retry, acquires the code-update lock before journaling or
  installing helper/guards, and refuses unsafe existing config, lock, group or
  memberships. Installed-unit bootstrap refuses a missing legacy code lock.
- Fresh fixed-system installation is fault-injected from absent config/group
  through final verification: acquire the maintenance lease first, safely create
  only the lock substrate, journal/mark before VM accounts/assets, install `90`
  guards before base fragments, preserve/verify any manifest-owned `95` guards,
  and hold both locks through provision, daemon-reload and exact unassigned
  workspace-layout verification. Recovery touches only transaction-owned
  objects; it never starts the VM or deletes pre-existing state.
- Start a second profile pinned to an already-installed SHA while verification
  hashes the complete runtime tree. Assert the catalog lock is released during
  hashing, unrelated profile metadata operations complete, and final ordered-lock
  revalidation rejects changed mapping/runtime identities.
- `up --dir` assignment/reassignment takes catalog-exclusive then profile lock,
  commits a validated mapping, releases catalog before exclusive host admission,
  and starts only after revalidating the profile journal and singleton unit/job
  state. A competing assignment observes the committed mapping and rejects
  overlap; a start without assignment uses the shared catalog lock. Failed
  admission does not deadlock, upgrade a lock, or undo the explicitly committed
  assignment.
- Marker/journal fault injection covers the prepared-journal/marker gap,
  marker-without-journal, every asset mutation, commit and marker unlink for
  common bootstrap/update/removal and legacy fixed-system install/update/rollback.
  Only an unchanged
  prepared journal can recover without a marker; committed journals with a
  leftover marker are reverified before clearing. Foreign owner, transaction ID,
  candidate/artifact SHA, schema or object identity always refuses. The legacy
  fixed-system v0 marker is recoverable only by explicit fixed-system rollback
  with one matching snapshot; common control recovery refuses v0.
- Common-control removal fault injection exercises the signed bootstrap runner
  after the helper has been deleted: only exact artifact-owned files/guards are
  removed, the fixed `90` interlock and baseline singleton assets remain, and
  signed `bootstrap --recover` either resumes the matching removal or restores
  the exact signed control artifact. It verifies baseline/absent singleton
  layout (including assignment-matched or absent workspace `20`) before marker
  removal and never unlinks the active `/run` lock inode.
- Reset/remove fault injection covers every durable journal boundary, account
  removal, unit reload and final mapping commit. In `removing` recovery, absent
  units are accepted only when the durable intent/phase proves that exact
  manager-owned unit was removed (or never created by the recorded install
  phase); unjournaled absence, failed/unknown/masked units, jobs and surviving
  processes refuse. Recovery is idempotent, requires TTY reconfirmation, and
  never crosses into any workspace or `/opt` tree.
- PTY tests use the production helper/SSH path to verify request framing is not
  consumed as terminal input, real stdin bytes, resize/SIGWINCH, Ctrl+C, foreground
  process group, disconnect/reattach and exact exit-status handling.
- Metrics tests verify unique `(run_id,sequence)` progression, history nulls and
  no duplicate/cache-freshness extension; UI tests cover no-zero initial state,
  null chart gaps, error handling and the two-second monotonic stale threshold.
- CLI grammar/help/status matches this document and exposes active SHA without
  requiring hashes or internal paths from ordinary users.
- Exact-candidate tests/reviews and hosted CI are recorded separately from
  owner-run Ariadne results. No KVM lifecycle or interactive acceptance is
  inferred from mocks.

## Shared virtiofs runtime compatibility and repair

The host's installed `virtiofsd` is an input to the existing shared isolated-root
builder; Little Mester does not install, downgrade, freeze, or replace the host
package. For the immediate correction, the builder accepts exactly
`virtiofsd 1.13.2` and `virtiofsd 1.15.0`, after reviewed source/interface and
confinement checks. This is a bounded compatibility decision, not a general
policy of pinning every host dependency. Ticket #72 owns the deferred cross-cutting
dependency-lifecycle review; prefer supported ranges and capability/behavior
checks where justified, and evaluate the existing signed private-root path for
dependencies that truly need precise control.

The root inventory includes the source executable's exact ELF `PT_INTERP` path
as well as its dynamic libraries. A staged daemon must pass the shared manifest
verifier and execute its version probe inside that staged root before it can be
published. Readiness uses the same root verifier and isolated probe; it never
falls back to a host-side daemon lookup. The actual workspace argv explicitly
sets `--inode-file-handles=never`, `--sandbox=namespace`,
`--no-announce-submounts`, and `--cache=never`; the explicit inode-handle choice
prevents virtiofsd 1.15.0's `prefer` default from adding a capability requirement
or changing the file-handle security boundary. Default kill-on-violation
seccomp and all existing identity, capability, process, socket, and readiness
checks remain required. A version string or successful `--version` execution
alone does not qualify namespace confinement or guest I/O behavior.

Only explicit `./lab vm control update` may repair a missing or damaged shared
root. It stages and executes the candidate before publication under the existing
exclusive maintenance transaction; failed staging/validation preserves the
currently published root. An interrupted repair is resumed only by the matching
signed `./lab vm control update --recover` path. Ordinary startup reports the
affected shared-root prerequisite and recommends control update; it does not
repair. The operation preserves enrolled trust, profile runtime pins, disks,
workspaces, and unrelated host infrastructure. No separate repair command or
installer is introduced.

The signed control bundle installs a dedicated shared workspace adapter for
named profiles; it does not overwrite the singleton's workspace helper or any
immutable profile runtime. The adapter uses the shared `runtime-root.py`
verification API, which owns the reviewed daemon-version policy and runs the
probe only after validating the isolated-root inventory. Thus a profile pinned
to `3582061` can use the reviewed 1.15.0 daemon after a successful control
update without changing its runtime pin, disk, workspace, or settings. The
profile's lifecycle and application code remain pinned to its immutable
runtime. This is source/test evidence for the designed path, not physical-host
effectiveness or confinement qualification.

Schema-2 control manifests bind each protected asset's mode, size, and digest
and name the committed transaction-journal receipt that records the candidate
bytes. Before a signed replacement, the updater authenticates current assets
against that receipt; a missing, malformed, ambiguous, or mismatched receipt
fails closed. A legacy schema-1 manifest is accepted only when exactly one
committed journal coherently matches its helper, guards, and every installed
target. Journal `prior` snapshots are not treated as installation provenance.

Upstream source review for the immediate version pair: 1.13.2 uses the reviewed
namespace sandbox, default `seccomp=kill`, and defaults inode file handles to
`never`. 1.15.0 keeps those controls available but changes the inode-file-handle
default to `prefer`, rechecks/drops supplementary groups after entering its user
namespace, and uses `open_tree`/`move_mount` in its namespace mount setup. The
explicit argv preserves the reviewed no-file-handles policy; the namespace
setup changes still require actual isolated execution and integration tests.
Upstream sources: [`v1.13.2/src/main.rs`](https://gitlab.com/virtio-fs/virtiofsd/-/blob/v1.13.2/src/main.rs),
[`v1.13.2/src/sandbox.rs`](https://gitlab.com/virtio-fs/virtiofsd/-/blob/v1.13.2/src/sandbox.rs),
[`v1.15.0/src/main.rs`](https://gitlab.com/virtio-fs/virtiofsd/-/blob/v1.15.0/src/main.rs),
[`v1.15.0/src/sandbox.rs`](https://gitlab.com/virtio-fs/virtiofsd/-/blob/v1.15.0/src/sandbox.rs),
and the [1.15.0 release notes](https://gitlab.com/virtio-fs/virtiofsd/-/releases/v1.15.0).

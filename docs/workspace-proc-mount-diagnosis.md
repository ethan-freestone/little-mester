# Workspace proc-mount mechanism diagnosis

`tools/diagnostics/workspace-proc-mount-repro.py` is an **offline-prepared,
explicitly opt-in disposable-VM mechanism reproducer using production
primitives; controlled unit approximation**. It is not full production
bootstrap/equivalence or qualification, does not establish a cause, and must
not be treated as authorization to change sandbox policy or bootstrap order.

## Scope

The runner imports the selected assigned profile's pinned
`system-vm-workspace.py` and uses its `BootstrapOperations`,
`_production_namespace_recipe()`, and `_prepare_final_root()` directly. Its
only bootstrap wrapper is the parent-written UID/GID-map handshake and a direct
PID1 fork. PID1 executes the real production minimal-root bind and restricted
proc-mount operation. PID1 collects namespace evidence through `/proc/self`
while it is still alive, then transfers bounded metadata and raw mountinfo to
the parent over private pipes. The parent retains and verifies the raw evidence
before explicitly releasing PID1 for reap; a release-pipe EOF aborts and kills
the exact direct child instead of implicitly reaping PID1 on a timer. The
wrapper does not inspect the child through a numeric `/proc/<pid>` path. It does
not call candidate order, attach a workspace, pivot, run workspace execution,
or start `virtiofsd`. It does not add a seam or alter production module control
flow.

## Execution paths and meaning of parity

The production service, offline tests, and mechanism reproducer have related
but distinct evidence scopes:

1. **Live VM / hosted production qualification.** The generated profile
   workspace unit starts the fixed `profile-control service workspace`
   entrypoint. `profile-control.py::_service_workspace_ordered()` verifies the
   ready profile mapping and runtime manifest, resolves
   `_workspace_policy(instance)`, and calls the production
   `lib/vm/system-vm-workspace.py` implementation. The policy file is selected
   from the profile's immutable runtime at
   `/srv/little-mester-ci/v3/<runtime-sha>/lib/vm/system-vm-workspace.py`.
   `tests/ci-kvm-profile.py --workspace-services-only` installs and signs that
   runtime, checks its complete installed tree, reports the exact workspace
   module path and SHA-256, then starts the generated production workspace unit
   with `systemctl`. This service-only qualification does not start QEMU.
2. **Offline automated tests.** Unit/contract tests load that same source file
   or a fixture copy of it, and mock only privileged host boundaries such as
   mount operations. The shared-path contract test verifies that the generated
   production service dispatch and the diagnostic worker resolve the same
   pinned runtime file. These tests detect source/path drift; mocked operations
   are not live startup qualification and do not claim a mount succeeded on a
   real VM.
3. **A/B mechanism reproducer.** The runner loads the selected profile's same
   pinned module through `profile-control._workspace_policy(instance)` and uses
   its `BootstrapOperations`, `_production_namespace_recipe()`, and
   `_prepare_final_root()`. It compares two specially prepared diagnostic
   units, not the production workspace unit's complete startup. It is therefore
   shared-implementation evidence, **not full production equivalence or
   qualification**.

Ordinary PR/push CI runs production service qualification and the separately
gated candidate-order lane; the latter still attempts the production baseline
first and leaves `workspace_order_candidate=NOT_EXERCISED` if that prerequisite
fails. It is not this A/B setting comparison. The root-only
`workspace-proc-mount-repro.py --run` runner is absent from ordinary CI.

## Manual hosted route and owner authorization

The only hosted route for the A/B runner is
`.github/workflows/workspace-proc-mount-diagnostic.yml`, triggered by
`workflow_dispatch` only. It runs only from `main`, requires a non-empty,
validated disposable-runner name and the explicit `yes` authorization input,
and targets the `workspace-proc-mount-diagnostic` GitHub Environment. Before
using this route, repository owners must configure that Environment in
**Settings → Environments** with required reviewer(s) from the VM/repository
owners, prevent self-review, restrict deployment branches to `main`, and
enable the option that prevents administrators bypassing protection rules.
An unconfigured GitHub Environment does not add a reviewer gate, so the hosted
route must remain blocked until those repository settings are in place.
Reviewers should verify the workflow source SHA and the exact dispatch inputs
before approving the deployment.

After approval, the workflow reuses `tests/ci-kvm-profile.py` to install the
signed runtime and provision/assign a ready `ci-profile`; the dedicated
`--workspace-diagnostic-prepare-only` mode verifies its assignment and confirms
the production workspace, QEMU, proxy, and metrics services remain stopped. It
then creates the existing owner-marker schema for the exact input name and
profile with safe, non-writable ancestry and an owner-only marker directory,
mode `0600`, a four-hour expiry, and a recorded device/inode/digest. The existing
root runner is invoked with both
`--run` and the exact `--acknowledge-disposable-vm NAME`; neither its marker
validation nor its other authorization gates are weakened. Cleanup removes the
profile's runtime evidence and verifies all production services are stopped; it
retains the persistent profile state until the fresh hosted runner is disposed.
Marker cleanup unlinks only the marker whose identity, mode, content, and digest
match this workflow attempt. If marker cleanup cannot prove identity, it fails
closed and preserves the file.

The entered name is an **owner designation/attestation**, not machine detection
or proof that an arbitrary host is disposable. This manual workflow always uses
a fresh GitHub-hosted runner; the owner must authorize that specific disposable
runner through both the affirmative dispatch input and protected Environment
review. The marker helper refuses PR/push, non-`main`, non-affirmative, and root
invocations when given those workflow-context values; those checks are
defense-in-depth, not independent proof of GitHub identity. The human input and
protected Environment review are the authorization boundary. The job does not
upload artifacts: raw evidence stays in the
runner's root-only local evidence directory, while only the diagnostic's
allowlisted report is emitted to the job log. No `--run` invocation is made by
normal CI.

The runner reads the actual `profile-control.py` generated workspace unit and
drop-in for the selected assigned profile and verifies them against the
protected installed files. It prepares two private diagnostic units from that
text. The allowlisted substitutions are:

- diagnostic unit identity and description;
- diagnostic `ExecStart` and cleared `ExecStartPost`;
- `Type=oneshot`, cleared notify access, and `RemainAfterExit` so the worker can
  capture evidence and leave the unit available for inspection, with fixed
  `TimeoutStartSec` and `TimeoutStopSec` values;
- unique diagnostic `RuntimeDirectory` and the matching staging-path
  replacement in `ReadWritePaths`, plus the exact root-only evidence directory;
- for B only, `ProtectKernelTunables=no` instead of the generated
  `ProtectKernelTunables=yes`.

The generated workspace bind drop-in is copied byte-for-byte into both units.
All other generated unit text and every captured effective systemd property
must match the production workspace unit after those substitutions. The runner
captures a fixed property set, including exact effective command argv and
service hooks, root/image/working-directory and environment settings, sandbox
properties, loaded `FragmentPath`/`DropInPaths`, and `NeedDaemonReload`. It
anchors loaded paths to exact file bytes/digests and refuses unexpected
fragments/drop-ins, reload-needed state, missing non-hook properties, or any
unexplained difference. Both diagnostic units are validated after
`daemon-reload` and before either start. Each worker independently re-reads and
validates the generated production unit and its own loaded diagnostic unit
before calling the production namespace/mount wrapper. The service's
property-induced mount topology is expected; mount topology itself is not used
as an A/B equivalence mismatch. The runner does not change the production
profile unit. There is no AppArmor/sysctl toggle or broader property bisection.

Five systemd 255 complex-array properties that `systemctl show` cannot safely
serialize (`RootImageOptions`, `SetCredential`, `SetCredentialEncrypted`,
`LoadCredential`, and `LoadCredentialEncrypted`) are not requested. The runner
instead proves each directive absent from the exact generated production unit,
drop-in, and diagnostic-unit sources before relying on the text property
snapshot. An `[unprintable]` property value is always refused.

### Dependency scope and systemd serialization

This check is deliberately limited to upstream systemd 255. It validates the
unit's exact `Names`/`Following` alias identity and `DefaultDependencies`, then
checks captured dependency vectors against source-known unit relations and
stable systemd 255 defaults. This is **not exact dependency-graph
reconstruction**: `RequiresMountsFor` is checked exactly, while `Requires` and
`After` use a bounded candidate-edge allowlist consisting of the expected
source-known/default edges plus only possible mount-unit ancestors of those
exact paths. The check does not claim those candidate mount edges exist and
does not infer mount-unit state from a mountinfo snapshot or the service's
  private namespace. Finally, A and B's *observed* dependency vectors must match,
  apart from the explicit runtime-path substitution in `RequiresMountsFor` and
  the runtime-mount-unit name normalization in the `Requires` and `After`
  vectors.

A manager-side snapshot of PID 1's `/proc/1/mountinfo` is captured before
`daemon-reload` and before either diagnostic unit can start. The bytes are kept
in the root-only run directory as `manager-mountinfo.raw`; its SHA-256 and PID 1
mount-namespace identity are pinned in each generated worker `ExecStart`. Each
worker verifies both the stored digest and the current `/proc/1/mountinfo`
bytes, as well as the current `/proc/1/ns/mnt` identity, before proceeding. A
changed mount table is refused even if the namespace identity is unchanged.
The worker never uses this snapshot to infer dependency edges and never derives
them from its own `/proc/self/mountinfo`, which may include PrivateTmp and other
systemd sandbox mounts.

The only start requests use systemd 255's exact
`--job-mode=ignore-dependencies` option, and only for the two unique diagnostic
oneshot units. Upstream transaction handling suppresses requirement and ordering
dependency expansion for that start transaction, so the diagnostic comparison
cannot start dependency jobs. The runner still validates captured direct
dependency vectors against source-known/static expectations and bounded
mount-edge candidates, requires activation/ordering prerequisites to be already
active and job-free, requires conflict targets to be inactive and job-free, and
refuses start/stop trigger relationships. The option is never used for the
production profile unit or any other service. This behavior is pinned to the
v255 transaction path in
[`src/core/manager.c`](https://github.com/systemd/systemd/blob/v255/src/core/manager.c)
and
[`src/core/transaction.c`](https://github.com/systemd/systemd/blob/v255/src/core/transaction.c).

The expected `SliceOf` relation is empty for an ordinary service attached to
`system.slice`: systemd's `Slice=`/`unit_slice_name()` cgroup property is
distinct from the `SliceOf` dependency set. The fixture is based on upstream
systemd v255 `src/core/dbus-unit.c` (`property_get_dependencies`, `SliceOf`, and
`Slice` properties), not a target capture:
<https://github.com/systemd/systemd/blob/v255/src/core/dbus-unit.c>.

There is intentionally **no general host-wide unit audit**. The only starts are
the two unique diagnostic starts with v255 `--job-mode=ignore-dependencies`,
which suppresses recursive requirement and ordering expansion for that start
transaction. The runner still validates the direct effective prerequisites:
activation/ordering prerequisites must already be active and job-free, conflict
targets must be inactive and job-free, and start/stop triggers are refused. The
selected profile's own services must also be inactive and job-free; the worker
repeats these checks before entering the namespace wrapper. Auditing unrelated
host-unit definitions is outside the scope of this bounded diagnostic and is not
justified as a check of the uniquely authorized start. Those definitions are
explicitly out of scope, and this is not global host-unit attestation.

The effective-property and `Exec*` text fixtures are based on upstream systemd
255 serialization semantics, not a live capture from the target VM. In
particular, `systemctl show` prints unavailable timestamps inside brackets
(`start_time=[n/a]`, `stop_time=[n/a]`) and incomplete commands with
`code=(null) ; status=0/`; the extended form uses `flags=`. These forms follow
the v255 property formatter in `src/systemctl/systemctl-show.c`:
<https://github.com/systemd/systemd/blob/v255/src/systemctl/systemctl-show.c>.
The same v255 formatter emits `SocketBindAllow` and `SocketBindDeny` only while
iterating configured elements, so empty arrays produce no property line. The
parser normalizes only that known omitted-empty case; any printed nonempty value
is retained and refused by production effective-policy validation.
This offline-only pass does not invoke host systemd. Any discrepancy between a
disposable VM's actual `systemctl show` output and the pinned 255 format remains
a blocker: capture and resolve it from the version-pinned systemd source or
output rather than broadening the parser by guesswork.

`RuntimeMaxSec` is not emitted or relied on for these `Type=oneshot` units:
systemd 255 ignores it for oneshot services, so it is not a runtime backstop.
This follows the v255 `RuntimeMaxSec=` documentation in
`man/systemd.service.xml`:
<https://github.com/systemd/systemd/blob/v255/man/systemd.service.xml>.
The actual startup bounds are `TimeoutStartSec=30s` and the orchestration's
45-second `systemctl start` client deadline; the namespace map handshake is
12 seconds, PID1 evidence collection is bounded at 18 seconds, and the wrapper
wait has a 35-second internal deadline plus up to 7 seconds for child reap/stop
handling (the 30-second systemd startup timeout normally fires first). Stop uses
`TimeoutStopSec=5s` and each stop request has a 10-second client timeout.
Failure to prove inactive state and an empty cgroup is not timed out into lock
release: recovery retries until proof is obtained.

## Authorization and invocation

Do **not** run this from a production host. Programmatic checks do not prove
that a machine is disposable: the owner must separately authorize the exact
disposable VM, and the owner-created marker is an attestation, not VM detection.
No authorization to run this comparison is implied by implementing it.

For the separate hosted route, do not hand-create the marker: the manual
workflow creates it only after the affirmative dispatch and protected
Environment review, then removes the exact recorded file during cleanup. For a
separately owner-authorized local disposable VM run, follow the marker procedure
below and use the exact owner-authorized VM name.

Before a future authorized run, the profile owner must create
`~/.config/little-mester-vm/disposable-host-marker.json`, owned by that profile
owner and mode `0600`, in owner-only directories. Its exact JSON fields are
`schema`, `vm_name`, `profile`, `purpose`, and `expires_unix`. Generate a fresh
numeric expiry at creation time; for example, this prints a valid marker
document expiring in one hour (do not reuse an old generated value):

```python
import json
import time

print(json.dumps({
    "schema": 1,
    "vm_name": "the-owner-selected-disposable-vm-name",
    "profile": "the-assigned-profile",
    "purpose": "workspace-proc-mount-mechanism-reproducer",
    "expires_unix": int(time.time()) + 3600,
}, indent=2))
```

`expires_unix` must be in the future and no more than 24 hours away. Save the
generated document at the marker path with the required owner/mode. The owner
must separately authorize the same VM name. Only after that authorization, an
operator could invoke the runner from a readable source checkout as root:

```text
python3 -B tools/diagnostics/workspace-proc-mount-repro.py \
  --run --profile PROFILE --acknowledge-disposable-vm VM_NAME
```

Without both `--run` and the exact `--acknowledge-disposable-vm` name, the
runner is inert/refuses. A run additionally requires root, the matching
owner-created expiring marker, the selected profile's assignment and generated
unit integrity, and all selected profile services stopped/inactive with no
pending jobs. It holds the profile lifecycle lock for the comparison. A/B unit
names, runtime directories, and evidence paths are unique per run. The runner
also holds shared installed-code, maintenance, pinned-runtime, and profile
operation leases across helper import, primitive use, and cleanup. Catchable
`SIGTERM` is recorded and handled at safe checkpoints. During recovery, the
runner repeatedly requests stop and verifies both diagnostic units are inactive,
job-free, and have empty cgroups; it retains every parent lease and remains
alive until those conditions are proved. Repeated `SIGTERM` cannot interrupt
this hold. Once process/unit inactivity is proved, exact-file cleanup may fail
closed and preserve remaining files without risking lifecycle overlap; locks are
released only after inactivity proof. This recovery hold has no deadline.
`SIGKILL`, kernel failure, or host failure can prevent Python cleanup and remain
hard limits. After such an interruption, an owner must inspect private run
evidence, diagnostic unit files under `/run/systemd/system`, systemd unit/job
state, and cgroups, then manually stop/verify the units and remove only
identity-verified files before allowing profile lifecycle operations again.

Runtime unit fragments and drop-in directories/files are created directly
under `/run/systemd/system` with exclusive creation, not via runtime-unit
symlinks. They are root-owned with mode `0600` files and `0700` drop-in
directories so the copied bind paths remain private. The mutation ledger
records each path/inode immediately after creation and before subsequent writes,
chmod/chown, or reload operations. If any object's identity is uncertain,
cleanup fails closed and retains the evidence and remaining configuration
rather than unlinking an unverified path.

**This runner has not been run.** Any future invocation requires separate
owner authorization naming the disposable VM.

## Private evidence and report

Evidence is retained locally under
`/var/lib/little-mester-vm/diagnostics/workspace-proc-mount-repro/<run-id>`.
The evidence tree and its subdirectories are root-owned mode `0700`; every
file is root-owned mode `0600`. Raw unit/drop-in text, the manager-side
`/proc/1/mountinfo` snapshot, complete raw `/proc/self/mountinfo` captured
inside PID1 and transferred over the bounded pipe protocol, and bounded raw
kernel journal output (when available) are kept only in those files. They are
never printed, logged by the runner, or uploaded.
The systemd worker has stdout/stderr unused by the runner; the only stdout
output is the small allowlisted report. The report includes hashes, not raw
unit text or mountinfo paths/sources.

The allowlisted report includes the source commit/dirty state and hashes,
profile runtime SHA, unit/drop-in/effective-property digests, exact namespace
links (including `pid` and `pid_for_children`), UID/GID maps, selected
capability/NoNewPrivs/seccomp fields, security-label class, complete mountinfo
line count and digest, safe proc-tree projection and omissions, stage/syscall/
errno, effective `ProtectKernelTunables` and syscall-related properties,
kernel/systemd versions, and a kernel-warning classification when journal data
is available. Kernel journal matching is host-wide time correlation/observation
only; it does not identify or attribute a message to this diagnostic child.
Raw kernel messages remain private and are never placed in the report. Errno is
captured before evidence collection. There is no fsopen/fsconfig side
experiment; an fs-context FD is not treated as an oracle for the v6.8
fsmount-path `mount_too_revealing()` check.

## Interpretation of the first comparison only

| A (`ProtectKernelTunables=yes`) | B (only `ProtectKernelTunables=no`) | Report |
| --- | --- | --- |
| proc mount fails | proc mount succeeds and verifies | **differential only** |
| proc mount fails | proc mount fails | **setting insufficient** |
| proc mount succeeds and verifies | proc mount succeeds and verifies | **non-reproduction** |
| any other result, mismatch, or unknown | any | **inconclusive** |

None of these outcomes identifies a root cause. A differential is only an
observation between these two diagnostic invocations. This mechanism
reproducer does not qualify the full production bootstrap, workspace service,
guest/workspace behavior, or any candidate order.

## Offline checks

The test `tests/vm-workspace-proc-mount-repro.test.py` is unprivileged. It pins
the production primitive/flag order and exercises PID1 `/proc/self` evidence
collection, bounded evidence-packet transfer and release/EOF behavior, the
unit/property diff, wrapper identity/map/signal/cleanup helpers, errno
preservation, systemd 255-style omitted empty Exec hooks and command
serialization (including omitted-empty `SocketBindAllow`/`SocketBindDeny`,
bracketed unavailable timestamps and incomplete
`status=0/` forms), rejection of unexpected command flags/trailing fields, loaded
fragment/drop-in mismatch refusal before a worker attempt, comparison-gated
classification, deferred SIGTERM cleanup, partial runtime-file installation
cleanup, stop-failure/nonempty-cgroup recovery while locks remain held, refusal
gates, and raw-data exclusion with fixtures and mocks. It
also pins source-derived dependency vectors and possible mount-ancestor
candidates, A/B vector equality, diagnostic-only ignore-dependencies start
arguments, rejection of changed mountinfo with an unchanged namespace, the five
non-serializable property source checks, empty `SliceOf`, and mount-unit escaping,
dependency prerequisite state/job gates, the bounded no-host-wide-audit scope,
systemd 255 defaults and timeout inheritance. It never invokes `--run` or
executes the namespace/mount path.

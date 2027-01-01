# Persistent VM lifecycle consolidation

## Architecture decision and current routing

`./lab vm` is the canonical persistent-VM lifecycle and selects named profiles.
It owns per-profile identity, exact-SHA runtime pins, explicit install/update/
reset/remove transactions, workspace assignment, and protected systemd
admission. An unassigned workspace is represented by `null`; a guest-local
workspace is represented by `{"kind":"guest-local"}`. Host-assigned and
guest-local profiles use the same lifecycle engine without crossing credential
or provider-authentication boundaries.

The public `lab-vm parent`, `./lab vm system ...`, owner-acceptance
`--parent-accept`, and owner-acceptance `--system-vm` dispatches are retired.
The current named-profile runtime and host-install dependency set omit
parent-only lifecycle modules; exact historical runtime inventory shapes remain
verifiable for already-pinned SHAs. The fixed helper can use only an
allowlisted set of profile capabilities from a pinned `system-vm.py` module; it
does not invoke a historical module's direct singleton CLI. Historical
parent-state, launcher, gate, and supervisor files are inventory data and are
not loadable through the current runtime-module allowlist. They may still be
executable files inside an old exact-SHA runtime tree; direct out-of-band
execution of such a tree is not disabled by inventory verification.

This is a source and installer boundary, not a claim that old artifacts have
been removed from any owner's host. A pre-existing fixed systemd unit can still
refer to its previously installed `system-vm.py`; fixed-name collision guards
prevent it from running alongside an admitted named profile but do not
uninstall or disable that legacy unit. Existing units, disks, state, runtime
trees, and credentials were not inspected or changed. Any deployed cutover or
retirement of such an installed unit requires separate authorization.

| Route/artifact | Durable identity and implementation | Current disposition |
| --- | --- | --- |
| Retired `lab-vm parent` route | Historical `parent-v3/default` owner-private state, disk, supervisor, guest-local workspace, and recovery journal. | Shell dispatch and parent-only modules in new profile payloads are absent. Historical inventories remain pinned for exact-SHA verification; shared QEMU, provisioning, session and metrics code remains. No owner state was inspected or changed. |
| Retired `./lab vm system ...` route | Historical fixed systemd singleton, `/var/lib/little-mester-vm` disk, `/etc` identity, fixed ports, and host-workspace export. | Public dispatch, fixed-singleton lifecycle acceptance, and checked-in fixed service-unit/sudoers sources are removed. Fixed-name collision guards remain in profile admission. Existing installed artifacts, if any, were not inspected or changed; CI has no fixed-singleton or namespace-diagnostic lane. |
| `./lab vm ...` / named profiles | Per-profile managed overlay, root-controlled mapping and transactions, service identities, workspace mode, exact-SHA runtime pin, and systemd-owned lifecycle. | Canonical owner-facing route. |

No generalized migration framework is planned absent a demonstrated
valuable-data need. Any future owner-state inspection, migration, service
retirement, or cutover requires separate authorization and a reviewed,
data-preserving disposition.

## Current callers and owners

- **Parent:** its public dispatch and parent-only lifecycle modules are removed
  from the new source path. `parent-qemu.py`, shared provisioning, session,
  metrics, and guest-probe capabilities remain with their shared regression
  coverage. Parent journals and process records remain private to their owner
  and are not inspected by this change.
- **Fixed singleton:** its public dispatch, fixed lifecycle acceptance, and
  checked-in fixed service-unit/sudoers sources are removed. `system-vm.py`
  retains the named-profile QEMU, metrics-readiness, and guest-SSH capabilities;
  it is not a fixed-singleton lifecycle implementation. Residual fixed-name
  collision guards remain in profile admission. `vm-instance.py` constructs
  only named-profile descriptors; fixed unit names survive only as guard data
  and frozen historical runtime inventory entries. `system-vm-workspace.py`
  contains the shared policy/profile adapter, not a default assignment or
  service entrypoint. Existing installed artifacts, if any, are not inspected
  or changed, and no fixed-singleton or namespace qualification lane remains.
- **Named profiles:** bare `./lab vm ...` selects the named `default` profile;
  explicit profile commands enter `profile-control.py` and the signed
  `profile-control-core.py`. Native MCP/`lm-dev`, Ariadne and the
  named-profile hosted lane use this path. Profile admission is guarded against
  the fixed singleton units, while separate profiles are isolated and
  independently admitted.

## Shared implementation boundaries

- `profile-control.py` and its fixed signed control core own named-profile
  authorization, mappings, admission and transactions. Systemd owns profile
  service lifetime; `vm-instance.py` validates instance identities.
- `system-vm.py` is the named-profile runtime for QEMU launch, metrics
  readiness, SSH readiness, and guest-command policy. Profile operations that
  execute the per-profile copy continue to verify and lease its exact recorded
  SHA.
- `parent-qemu.py` and `parent-provision.py` contain shared QEMU and image
  policy used by more than the parent. They are not parent-only deletion
  candidates.
- `guest-bootstrap.py::build_foundation()` and
  `parent-session-contract.py` assemble the v3 guest foundation and protected
  session for named profiles. `build_legacy_parent_base()` remains a
  compatibility primitive for the old parent guest contract.
- Parent-specific state-journal, process-supervisor, launcher, gate, and
  update-transaction modules are removed from the new source path. Their
  historical owner state is untouched; shared QEMU/provision/session/metrics
  code is not treated as parent lifecycle authority.

Named-profile service hooks use the `vm-instance.py` QMP policy through the
fixed signed-control bundle, passing the exact QEMU PID, private QMP runtime
and socket, and profile service UID/GID. Service stop/status does not import
caller-selected or per-profile runtime code. No fixed-singleton QMP wrapper or
lifecycle route remains. The old parent-owned QMP/supervisor lifecycle is
retired with its owner route; retained QEMU argument and provisioning helpers
do not provide a durable process supervisor.

Named-profile shutdown uses the validated-instance systemd transaction in
`vm-instance.py`: canonical closed unit graphs, bounded state reads, pending-job
refusal, one complete stop request, and final stopped-state verification. The
shared result carries the final deadline-checked state proof, so profile
control does not repeat post-stop systemd reads. The same absolute deadline
covers profile cgroup proofs and workspace revocation checks; cgroup walks
check it between filesystem operations and refuse before cleanup or publication
if it expires. A complete absent graph returns its first proof for
profile-specific repeated job/cgroup checks; loaded profiles go directly
through the shared stop transaction without a duplicate preflight read. Profile
`down` uses the copy in the fixed signed-control bundle and does not load the
selected candidate runtime. Profile control still owns confirmed-absence
cgroup proofs and exact post-stop cgroup validation, using the canonical unit
path if systemd clears `ControlGroup` after stop. No fixed-singleton shutdown
route is shipped by the current source or installer.
Operations that execute profile runtime code, including workspace assignment,
retain their existing runtime lease and pass the validated instance descriptor
to shared profile policy instead of raw unit names.

The fixed helper imports historical API-2/API-3 runtime modules only under the
selected profile SHA and exposes the profile QEMU, metrics, readiness, and
guest-SSH capabilities it uses. The provisioner facade similarly exposes only
base and profile-overlay primitives, not the historical parent disk-creation
operation. The helper does not expose a historical lifecycle module's `main`,
fixed `locked-service`, or shutdown entrypoints. Parent-only modules retained
in frozen historical inventories are not loaded by the current helper. This
does not neutralize old service units or runtime trees that may already be
installed outside this repository.

## Behavior and regression gates

| Contract | Existing evidence to preserve | Remaining named-profile gates |
| --- | --- | --- |
| Startup and readiness | Shared parent-QEMU/provisioning/session tests retain primitive coverage; named profiles use `tests/vm-profile-control.test.py`, `tests/vm-systemd.test.py`, and `tests/ci-kvm-profile.py`. Retired lifecycle engines have no qualification lane. | The named-profile lane includes guest-local first-boot and restart-persistence probes; those do not establish full lifecycle convergence. Exact-candidate hosted KVM qualification remains unverified. |
| Stop and recovery | Named profiles use `tests/vm-profile-control.test.py` and `tests/ci-kvm-profile.py`; parent lifecycle recovery tests and fixed-singleton acceptance are removed with those routes. | Preserve same-disk/workspace/host-key behavior on named profiles, with pending units, stale/foreign sockets and holders, and ambiguity refusal. No legacy owner recovery was run. |
| SSH, auth, TUI and acceptance | Named-profile acceptance uses `tests/vm-systemd.test.py`, `vm-browser-auth.test.py`, `ci-qemu-oauth-bridge.test.py`, and `ci-kvm-profile.py`. Retired fixed/parent acceptance routes have refusal tests. | Keep profile owner consent/model interaction and post-restart history/auth persistence gates. No fixed-singleton acceptance is run. |
| Workspace, metrics and isolation | Named-profile coverage uses `tests/vm-systemd.test.py`, `vm-profile-control.test.py`, `ci-kvm-profile.py`, and `ci-kvm-profile-diagnostics.test.py`. The obsolete standalone namespace-diagnostic lane is removed. | Retain peer-isolation, selected-workspace identity, read-only metrics and foreign-resource refusal checks on the canonical graph; fixed-name collision guards still refuse admission conflicts. |
| Runtime pin and transactions | Profiles: `tests/vm-profile-control.test.py`, `vm-profile-install-smoke.test.py`, `vm-profile-account-commands.test.py`, and `ci-kvm-profile.py`; exact legacy inventories are covered by `vm-profile-control.test.py`. | Preserve old installed exact-SHA trees and receipts byte-for-byte. A smaller new archive must not invalidate historical pins or their verification. |

The route/payload retirement does not retire security, recovery, deadline,
runtime-verification, or first-boot regressions. Historical parent tests remain
where they validate shared code or preserved exact-SHA artifacts; named-profile
tests qualify the canonical owner-facing lifecycle. No owner-state behavior is
claimed as migrated.

Historical runbooks and workflow inventories are not current lifecycle
authority. `docs/parent-lifecycle-acceptance.md` and
`docs/workflows/phase1-owner-functional-acceptance.md` are archived and must not
be run; `docs/vm-v3-phase1-smoke.md`, `docs/systemd-vm.md`,
`docs/vm-stage-a-owner-acceptance.md`, and
`docs/workflows/phase1-b0-overlap-inventory.md` retain historical context with
retirement boundaries. The earlier `docs/workflows/phase1-continuous-execution.md`
describes a superseded program workflow. Current implementation, test, and
qualification ownership is described by this document and ticket #75.

## First-boot network readiness

The v3 guest has an allowlisted QEMU proxy and intentionally has no guest DNS.
The attempted non-deferred NoCloud `write_files` override is **not** a
deterministic first-boot fix: `cloud-init-network.service` and
`systemd-networkd-wait-online.service` are both ordered before
`network-online.target`, but neither is ordered before the other. Systemd can
load/start the wait unit before cloud-init writes the drop-in, and writing a
drop-in does not reload a unit already loaded by the manager. NoCloud
`network-config` configures links and addresses; it does not replace that
unit's `ExecStart`.

Child 3 therefore restores `defer: true`. First boot retains the existing
DNS-required wait; the drop-in is written at cloud-final and takes effect on a
later guest boot. The hosted profile lane checks that later boot only, after a
controlled stop/up. It brackets the probe with the guest boot ID and requires
one stable ID different from the initial boot. It reads the typed D-Bus
`ExecStart` property (`a(sasbttttuii)`) and requires exactly one record with
the exact wait-online executable and argv elements, `CLD_EXITED`/status zero,
and positive ordered monotonic timestamps. The record's timestamps must match
the unit's main-process timestamps; `InvocationID` must remain stable around
the property read, and `systemctl show` must report no pending reload and a
successful result. It does not label this as first-boot qualification.

Existing image preparation downloads and verifies the pinned cloud image,
then converts it or creates a qcow2 overlay; it has no pre-boot filesystem
customization stage. Python libguestfs already exists for explicit stopped
profile updates, but only in the optional `profile-update` dependency mode,
not ordinary profile/fixed provisioning. A pre-boot edit of a fresh disk is a
possible avenue, not an implementation recommendation: the exact network-wait
diagnostic measured 120.164 seconds for the DNS-required wait and 0.011
seconds for the routable-only diagnostic (a 120.153-second service-level
opportunity), but the host-side edit cost and net end-to-end gain have not
been measured. This workspace has no guestfs module, `virt-customize`,
`guestfish`, `qemu-img`, or QEMU, so that measurement was not available here.

Such an edit would need to be limited to a newly created disk from the
SHA-verified base, run offline, and revalidate disk identity/overlay geometry
and the exact root-owned 0644 unit file before publication. Its maintenance
cost includes making the guestfs appliance and cross-distro bindings a normal
provisioning dependency, plus tests for failure cleanup and old profile pins;
today they are optional update infrastructure. Child 5 (Testing, CI and
automated acceptance) owns deterministic first-boot resolution as a
pre-Phase-1-merge gate. It must measure net first-start benefit including
customization time, bind the actual executed wait to its successful invocation,
and preserve strict cloud-init, pinned-SSH, proxy and restricted-egress gates.
Until then, no first-boot improvement is claimed.

## Retirement and migration boundary

The route and payload boundary removes parent-only lifecycle modules from new
profile archives and install dependencies while freezing their historical
runtime inventories for existing exact-SHA pins. Fixed-singleton unit and
sudoers source assets and their lifecycle qualification path are removed from
this repository; fixed-name admission guards remain. No already-installed
service artifact, legacy runtime tree, disk, state, workspace content, or
credential was inspected, removed, or rewritten. The shared QEMU, provisioning,
session, guest-probe, and metrics contracts remain in place.

The current tree physically removes the parent state journal, launcher, gate,
supervisor, their old update transaction, the parent read-only safety gate and
owner-parent SSH endpoint diagnostic. It also removes all four fixed-singleton
base service files, fixed-singleton sudoers, and the parent/fixed CI lanes and
tests that qualified those engines. The owner-approved
`tools/vm-parent-runtime-gate.py` scratch probe and its historical record remain
only for isolated QEMU/qemu-img FD and writer-lock compatibility; it creates
fresh scratch artifacts and is not a persistent-VM lifecycle qualification
route.

Consequently, source-level single-engine convergence is established for the
current repository and generated profile payloads. Exact-candidate hosted
qualification remains pending, and single-engine deployment is not established
for an arbitrary existing host that may still have the old fixed service units
or runtime installed; resolving that deployment state is a separate
owner-authorized gate, not an inferred success from source deletion.

Any later cutover must separately establish the value and disposition of each
existing disk/state path, map guest-local versus host-assigned workspace
semantics, preserve owner credentials and authentication boundaries, and
provide an owner-reviewed rollback. It must not adopt a standalone parent disk
as a profile overlay or run two writable guests with conflicting identities.
No owner VM lifecycle operation or state cutover was performed for this change.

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
The new named-profile runtime and host-install dependency set omit parent-only
lifecycle modules; exact historical runtime inventory shapes remain verifiable
for already-pinned SHAs. This does not authorize access to, adoption of,
migration of, or cleanup of either legacy state path. Existing disks, state,
installed services, runtime trees, and credentials are left untouched.

| Route/artifact | Durable identity and implementation | Current disposition |
| --- | --- | --- |
| Retired `lab-vm parent` route | Historical `parent-v3/default` owner-private state, disk, supervisor, guest-local workspace, and recovery journal. | Shell dispatch and parent-only modules in new profile payloads are absent. Historical inventories remain pinned for exact-SHA verification; shared QEMU, provisioning, session and metrics code remains. No owner state was inspected or changed. |
| Retired `./lab vm system ...` route | Historical fixed systemd singleton, `/var/lib/little-mester-vm` disk, `/etc` identity, fixed ports, and host-workspace export. | Public dispatch, fixed-singleton acceptance entrypoint, and hosted fixed-singleton KVM job are retired. Existing installed service artifacts and shared source implementations remain for compatibility; CI retains only profile bootstrap and separate namespace diagnostics. |
| `./lab vm ...` / named profiles | Per-profile managed overlay, root-controlled mapping and transactions, service identities, workspace mode, exact-SHA runtime pin, and systemd-owned lifecycle. | Canonical owner-facing route. |

No generalized migration framework is planned absent a demonstrated
valuable-data need. Any future owner-state inspection, migration, service
retirement, or cutover requires separate authorization and a reviewed,
data-preserving disposition.

## Current callers and owners

- **Parent:** its public dispatch is retired. `parent-qemu.py`, provisioning,
  session, metrics, and other parent-era modules still have shared consumers or
  regression coverage. Parent journals and process records remain private to
  their owner and are not inspected by this change.
- **Fixed singleton:** its public dispatch and owner-acceptance route are
  retired. `system-vm.py`, fixed installer/unit assets, and fixed-unit
  admission guards remain for shared runtime capabilities and compatibility
  with existing installations. No hosted fixed-singleton lifecycle
  qualification remains. Fixed-unit admission remains guarded against
  named-profile units.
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
- `system-vm.py` is the common fixed/profile QEMU and SSH-readiness
  implementation. Profile operations that execute the per-profile copy
  continue to verify and lease its exact recorded SHA.
- `parent-qemu.py` and `parent-provision.py` contain shared QEMU and image
  policy used by more than the parent. They are not parent-only deletion
  candidates.
- `guest-bootstrap.py::build_foundation()` and
  `parent-session-contract.py` assemble the v3 guest foundation and protected
  session for fixed and named instances. `build_legacy_parent_base()` remains
  a compatibility bootstrap for the old parent guest contract.
- The parent state journal and process supervisor remain parent-specific:
  their durable run identity and recovery checks are not interchangeable with
  systemd MainPID or profile transaction state.

The retained fixed/profile QMP helpers share the `vm-instance.py` policy
implementation. The fixed singleton wrapper remains only for installed-unit
compatibility; profile service hooks use the copy in the fixed signed-control
bundle, passing the exact QEMU PID, private QMP runtime and socket, and profile
service UID/GID. Neither path imports caller-selected or per-profile runtime
code for service stop/status. The public fixed-singleton lifecycle route is
retired. The parent QMP path remains separate because it verifies a recorded
durable process identity and supervisor transition rather than a systemd
MainPID.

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
route remains available.
Operations that execute profile runtime code, including workspace assignment,
retain their existing runtime lease and pass the validated instance descriptor
to the shared fixed/profile policy instead of raw unit names.

## Behavior and regression gates

| Contract | Existing evidence to preserve | Required before eventual retirement/rerouting |
| --- | --- | --- |
| Startup and readiness | Parent/fixed tests retain regression coverage, not public lifecycle dispatch. Named profiles use `tests/vm-profile-control.test.py`, `tests/vm-systemd.test.py`, and `tests/ci-kvm-profile.py`. | The named-profile lane includes guest-local first-boot and restart-persistence probes; those do not establish full lifecycle convergence. Exact-candidate hosted KVM qualification remains unverified. |
| Stop and recovery | Parent tests cover historical helpers; named profiles use `tests/vm-profile-control.test.py` and `tests/ci-kvm-profile.py`. | Preserve same-disk/workspace/host-key behavior on named profiles, with pending units, stale/foreign sockets and holders, and ambiguity refusal. No legacy owner recovery was run. |
| SSH, auth, TUI and acceptance | Named-profile acceptance uses `tests/vm-systemd.test.py`, `vm-browser-auth.test.py`, `ci-qemu-oauth-bridge.test.py`, and `ci-kvm-profile.py`. Retired fixed/parent acceptance routes have refusal tests. | Keep profile owner consent/model interaction and post-restart history/auth persistence gates. No fixed-singleton acceptance is run. |
| Workspace, metrics and isolation | Named-profile coverage uses `tests/vm-systemd.test.py`, `vm-profile-control.test.py`, `ci-kvm-profile.py`, and `ci-kvm-profile-diagnostics.test.py`; shared namespace diagnostics remain separate. | Retain peer-isolation, selected-workspace identity, read-only metrics and foreign-resource refusal checks on the canonical graph. |
| Runtime pin and transactions | Profiles: `tests/vm-profile-control.test.py`, `vm-profile-install-smoke.test.py`, `vm-profile-account-commands.test.py`, and `ci-kvm-profile.py`; exact legacy inventories are covered by `vm-profile-control.test.py`. | Preserve old installed exact-SHA trees and receipts byte-for-byte. A smaller new archive must not invalidate historical pins or their verification. |

The route/payload retirement does not retire security, recovery, deadline,
runtime-verification, or first-boot regressions. Historical parent tests remain
where they validate shared code or preserved exact-SHA artifacts; named-profile
tests qualify the canonical owner-facing lifecycle. No owner-state behavior is
claimed as migrated.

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
runtime inventories for existing exact-SHA pins. It does not delete or rewrite
legacy runtime trees, fixed installer/unit artifacts, disks, state, workspace
content, or credentials. The shared QEMU, provisioning, session, guest-probe,
and metrics contracts remain in place.

Any later cutover must separately establish the value and disposition of each
existing disk/state path, map guest-local versus host-assigned workspace
semantics, preserve owner credentials and authentication boundaries, and
provide an owner-reviewed rollback. It must not adopt a standalone parent disk
as a profile overlay or run two writable guests with conflicting identities.
No owner VM lifecycle operation or state cutover was performed for this change.

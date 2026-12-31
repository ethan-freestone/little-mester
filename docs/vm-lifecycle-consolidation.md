# Persistent VM lifecycle consolidation

## Architecture decision

Named profiles are the intended canonical persistent-VM lifecycle. This is a
target architecture, not permission to redirect commands to a different disk or
to retire a route before its state and supported behavior have a safe
disposition.

| Current path | Lifecycle and durable identity | Child 3 disposition |
| --- | --- | --- |
| `lab-vm parent` | Owner-private `parent-v3/default` state and disk; supervisor-owned QEMU/proxy process; guest-local workspace and parent-specific recovery journal. | Retain the working legacy route until Child 4 has owner-authorized disposition for its state. Do not redirect it merely because a named profile is also called `default`. |
| `./lab vm system ...` | Fixed systemd singleton with a distinct `/var/lib/little-mester-vm` disk, `/etc` identity, fixed ports and host-workspace export. | Keep as an explicit transitional route until its state and owner acceptance are dispositioned. It is not a synonym for profile `default`. |
| `./lab vm ...` / named profiles | Per-profile managed overlay, root-controlled mapping and transactions, profile service identities, selected host workspace, exact-SHA runtime pin and systemd-owned lifecycle. | Canonical target for persistent lifecycle behavior and future public routing. |

The profile manager is the strongest canonical owner because it already
provides per-instance identity, runtime pins, explicit install/update/reset/
remove transactions, workspace assignment and protected systemd admission.
There is no intrinsic guest capability that requires a separate parent
implementation. The current commands do, however, promise different disk,
workspace, provisioning, recovery and acceptance contracts. Their names alone
are not an adoption mechanism.

The public `lab-vm parent` and `./lab vm system` routes are therefore transitional
compatibility surfaces, not a commitment to preserve every historical command
indefinitely. Child 4 owns any actual state inspection, migration, retirement
or routing cutover. Until then, both old state paths remain addressable only
through their existing owners. No general migration framework is justified
without first establishing which valuable state needs transfer.

## Current callers and owners

- **Parent:** the `lab-vm parent` dispatch enters `parent-launcher.py`,
  `parent-state.py` and `parent-supervisor.py`; `parent-gate.py` authorizes
  child operations. Parent acceptance, safety-gate and endpoint-diagnostic
  tools have additional explicit callers. Its journal and process records are
  private to the invoking owner.
- **Fixed singleton:** `./lab vm system ...` enters the fixed system route,
  `system-vm.py` and the installed systemd unit graph. The fixed installer,
  owner-acceptance tooling and the production-systemd hosted lane are callers.
  Fixed singleton admission is guarded against named-profile units.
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

Profile service QMP stop/status and fixed-singleton QMP operations now share
the `vm-instance.py` policy implementation. The fixed singleton wrapper uses
the root-installed copy; profile service hooks use the copy in the fixed
signed-control bundle, passing the exact QEMU PID, private QMP runtime and
socket, and profile service UID/GID. Neither path imports caller-selected or
per-profile runtime code for service stop/status. The parent QMP path remains
separate because it verifies a recorded durable process identity and
supervisor transition rather than a systemd MainPID.

Fixed and named-profile shutdown now share the validated-instance systemd
transaction in `vm-instance.py`: canonical closed unit graphs, bounded state
reads, pending-job refusal, one complete stop request, and final stopped-state
verification. The shared result carries the final deadline-checked state proof,
so profile control does not repeat post-stop systemd reads. The same absolute
deadline covers profile cgroup proofs and workspace revocation checks; cgroup
walks check it between filesystem operations and refuse before cleanup or
publication if it expires. A complete absent graph returns its first proof for
profile-specific repeated job/cgroup checks; loaded profiles go directly
through the shared stop transaction without a duplicate preflight read. The
fixed route uses its root-installed policy and retains `sudo -n`; profile `down`
uses the copy in the fixed signed-control bundle and does not load the selected
candidate runtime. Profile control still owns confirmed-absence cgroup proofs
and exact post-stop cgroup validation, using the canonical unit path if systemd
clears `ControlGroup` after stop.
Operations that execute profile runtime code, including workspace assignment,
retain their existing runtime lease and pass the validated instance descriptor
to the shared fixed/profile policy instead of raw unit names.

## Behavior and regression gates

| Contract | Existing evidence to preserve | Required before eventual retirement/rerouting |
| --- | --- | --- |
| Startup and readiness | Parent: `tests/vm-parent-launcher.test.py`, `vm-parent-gate.test.py`, `vm-parent-supervisor.test.py`; fixed: `tests/vm-systemd.test.py`, `ci-kvm-system-unit.py`; profiles: `tests/vm-profile-control.test.py`, `ci-kvm-profile.py`. | Public-route tests for already-running idempotence, concurrent or transitional starts, expected disk/runtime identity, strict cloud-init and pinned SSH readiness, and refusal without mutation. |
| Stop and recovery | Parent: `tests/vm-parent-state.test.py`, `vm-parent-supervisor.test.py`, `vm-parent-qmp.test.py`, `vm-parent-safety-gate.test.py`; fixed: `tests/vm-systemd.test.py`, `ci-kvm-system-unit.py`; profiles: `tests/vm-profile-control.test.py`, `ci-kvm-profile.py`. | Same-disk/workspace/host-key persistence after restart; pending units, stale/foreign sockets and holders, interrupted transitions, and ambiguity refusal without signaling or deleting foreign evidence. |
| SSH, auth, TUI and acceptance | Parent: `tools/vm-owner-acceptance` and owner-only lifecycle runbook; fixed/profile: `tests/vm-systemd.test.py`, `vm-browser-auth.test.py`, `ci-qemu-oauth-bridge.test.py`, `ci-kvm-profile.py`, and fixed owner acceptance. | Profile-targeted owner M2 evidence must include real consent/model interaction and post-restart history/auth persistence. Profile `accept` is not a replacement for those owner-only gates. |
| Workspace, metrics and isolation | Fixed/profile: `tests/vm-systemd.test.py`, `vm-profile-control.test.py`, `ci-kvm-system-unit.py`, `ci-kvm-profile.py`, and `ci-kvm-profile-diagnostics.test.py`. Parent guest-local workspace/probes and metrics have separate parent tests. | Retain peer-isolation, selected-workspace identity, read-only metrics and foreign-resource refusal checks on the canonical production graph. |
| Runtime pin and transactions | Profiles: `tests/vm-profile-control.test.py`, `vm-profile-install-smoke.test.py`, `vm-profile-account-commands.test.py`, and `ci-kvm-profile.py`; fixed: `tests/vm-systemd.test.py` and `ci-kvm-system-unit.py`; parent: `tests/vm-parent-runtime-gate.test.py`. | Preserve old installed exact-SHA trees, manifests and receipts byte-for-byte. A smaller new archive must not invalidate historical pins or their verification. |

Parent-specific tests may leave the future canonical route only after each
supported behavior has a tested replacement or an explicit owner-approved
retirement. Fixed-singleton tests likewise remain until its distinct production,
recovery, isolation and cleanup guarantees are covered on the canonical route.
No test is retired solely because its implementation is slated for removal.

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

The four parent-specific lifecycle modules (`parent-state.py`,
`parent-supervisor.py`, `parent-launcher.py` and `parent-gate.py`) total 4,754
lines at the Child 3 base. This is a gross candidate surface, not a net-savings
claim or deletion target. Parent runtime inventories also include shared
provisioning, QEMU, session, guest-probe and metrics contracts that must remain
until their consumers and historical pins are separately resolved.

Before any cutover, Child 4 must establish the value and disposition of each
existing disk/state path, map parent guest-local workspace versus profile host
workspace semantics, and preserve an owner-reviewed rollback. It must not
adopt a standalone parent disk as a profile overlay or run two writable guests
with conflicting identities. Child 3 changes no owner VM, persistent state,
workspace or credential store.

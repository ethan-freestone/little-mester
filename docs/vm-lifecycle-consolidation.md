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
- `system-vm.py` is the common fixed/profile QEMU, SSH-readiness and
  systemd-lifecycle implementation. Profile operations that use the
  per-profile copy continue to verify and lease its exact recorded SHA.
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
The routable-only override for `systemd-networkd-wait-online.service` is now
written during cloud-init's network stage (not deferred to cloud-final), before
the network-online dependency is started. This applies to freshly seeded fixed
and named guests. The hosted profile lane verifies that the first-start guest
loaded `--any -o routable`, did not load `--dns`, and completed the wait.

Strict cloud-init and pinned-SSH readiness remain blocking. The host timeout,
QEMU restricted networking, proxy allowlist and egress-negative probes are
unchanged. Existing disks do not receive this seed change through a runtime
repin; the next hosted exact-source run must provide the post-change
first-boot and subsequent-boot timing evidence against ticket #73.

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

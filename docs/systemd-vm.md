# Fixed systemd VM slice

This is a separate, fresh-disk VM from the older owner-managed parent and from
the transient smoke runs. It uses only `/var/lib/little-mester-vm/disk.qcow2`
and `seed.iso`; it never adopts an existing VM disk. The system unit's
`ExecStart` is the fixed QEMU binary itself, with a direct, explicitly locked
qcow2 block node, so QEMU is the unit's MainPID. The existing parent launcher
remains available as an owner-facing compatibility path.

Smoke and system guests use the shared `lib/vm/guest-bootstrap.py` foundation
for the pinned proxy configuration, rootless Docker, user-directory checks,
and OpenCode provisioning. Smoke selects its existing virtiofs workspace;
the persistent system VM requires an explicitly assigned host directory,
exported read/write at guest `/workspace` by an owner-scoped `virtiofsd`
service. Hosted KVM CI and
smoke also obtain their QEMU machine, block, and network arguments from the
same protected `parent-qemu.py` builder; CI retains its separate disposable
lifecycle owner.

The v3 guest's protected metrics display uses a read-only host service over a
mode-0600 Unix socket owned by the VM service identity. QEMU's restricted
`guestfwd` maps guest `10.0.2.100:19532` to that socket; no host TCP metrics
listener is created. Named profiles use separate sockets and histories, and
their QEMU unit waits for its own metrics socket to become ready. The endpoint
accepts only `GET /metrics` and bounded `GET /history?n=1..60`; it has no write
routes and is not part of the egress proxy. The legacy parent does not load this
v3-only plugin or mapping.

After the exact candidate is installed under `/opt/little-mester/v3/<commit>`,
an owner may explicitly install the fixed account, units, sudoers file, config,
and fresh disk with:

```sh
sudo /opt/little-mester/v3/<commit>/tools/vm-system-install
```

After a fresh install, a protected host-code update path is available while the
VM, proxy, workspace-share, and metrics services are already stopped:

```sh
sudo /opt/little-mester/v3/<new-commit>/tools/vm-system-install \
  --update-code-only --previous-sha <previous-full-commit>
```

The implementation snapshots the fixed prior protected target inventory,
interlocks updates and starts, installs fixed start guards, replaces protected
host assets, reloads systemd without starting anything, and checks that the
disk, seed, identity keys, assignment, and workspace drop-in identities remain
unchanged. It never updates guest files or starts the VM. The matching
code-only rollback command is documented in
[`guest-compatibility-update.md`](guest-compatibility-update.md). These commands
are not owner-supported until the exact implementation commit is reviewed and
hosted production-systemd acceptance is complete. Actual guest compatibility is
established only during a separately authorized start; unknown/mismatch blocks
normal routes. If a file or service is unsafe or active, the updater refuses.

The protected runtime is installed under `/usr/lib/little-mester-vm`, a path
available on both Ubuntu and merged-`/usr` distributions such as Arch. The
installer verifies root ownership and non-writable ancestry before creating any
host account, directory, or file. Installation requires the host already to
have `/dev/kvm` group-owned by the existing `kvm` group with group read/write
permission, plus the listed QEMU,
image, ISO, SSH, and socat tools. The installer deliberately does not change
device rules, install packages, enable or start units, or remove pre-existing
artifacts. It downloads and verifies the pinned base image only when explicitly
invoked. Any pre-existing VM disk, seed, identity, or partial-provisioning
artifact is preserved and blocks the installer for owner inspection; the
installer does not attempt automatic state adoption or repair. If the owner is
newly added to `lm-vm-control`, a new login is needed for group
membership to take effect.

The fixed owner interface is:

```sh
lab-vm system up|down|status|ssh|auth|tui
```

This is the current **single fixed system VM**, not a named-profile interface.
It uses shared singleton state and systemd resources; its `down` behavior is
not a promise of non-destructive persistent-profile shutdown. The separate
`./lab vm` dispatcher and this fixed `lab-vm system` interface do not yet
provide independent named profiles or per-profile runtime pins. Do not infer
profile isolation from their existing workspace reassignment or from multiple
SHA-addressed source trees.

The legacy `./lab` command also has a thin VM dispatcher. It pins the current
checkout's full Git commit and forwards operations to the existing owner
acceptance/runtime path; it does not implement a second VM controller:

```sh
./lab vm up --dir PATH [--unsafe-recurse] [--reassign]
./lab vm down|status|ssh|auth|tui|verify|accept
./lab vm prepare-dependencies production|acceptance|system-install
```

The existing shared host capability checker currently supports apt on Ubuntu
and pacman on Arch and CachyOS; its present package map rejects Debian. The
profile-integration support contract explicitly adds Debian as an apt-backed
host before implementation is accepted. The small platform adapter must map
exactly Ubuntu, Debian, Arch and CachyOS to apt/apt/pacman/pacman respectively;
other distribution IDs remain unsupported unless separately reviewed and
validated. It checks fixed
executable paths, `/usr/bin/python3` imports, KVM access, and a responsive
systemd manager. Production dependencies do not
include `pexpect`; acceptance does. When packages are missing, it previews the
native transaction with versions, asks separately for package approval, then
rechecks. Apt targets the reviewed versions and leaves its final native summary
and confirmation visible; pacman likewise leaves its final transaction and
confirmation visible, with no noninteractive auto-confirmation. Decline any
unexpected replacement, removal, or upgrade. The bootstrap never runs a
system upgrade or removes packages. Pacman setup refuses when `pacman -Qu`
reports pending upgrades and never runs `-Sy`; it
uses only cached sync databases and cannot prove remote database freshness.
The owner must have recently completed a full system upgrade against those
repositories and must decline if that is uncertain; the tool never performs
that maintenance itself. Unsupported distribution identities, unsafe
previews, non-installable requirements, and
noninteractive missing-dependency cases fail without attempting installation.
The exact same platform checks, package mappings, interactive preview/refusal
behavior and dependency tests are required on Debian as on Ubuntu, and on Arch
as on CachyOS. This adapter installs system dependencies only; the common signed
control artifact and owner-authorized installer remain distribution-independent.
Read-only `verify` and owner preflight do not invoke package setup. Pinned
deployment and VM lifecycle approvals remain separate.
Hosted CI reads the same apt package definitions for its VM host and local
acceptance utilities while retaining independent job setup and cleanup.

The SHA-pinned owner-acceptance command offers read-only verification, a
workspace-unit-only qualification, and full VM lifecycle acceptance:

```sh
tools/vm-owner-acceptance --system-vm verify --sha <commit> --repo <source-repository>
tools/vm-owner-acceptance --system-vm workspace-accept --approve-system-vm-lifecycle \
  --sha <commit> --repo <source-repository>
tools/vm-owner-acceptance --system-vm accept --sha <commit> --repo <source-repository>
```

`verify` never changes lifecycle state. `accept` requires the exact interactive
confirmation or `--approve-system-vm-lifecycle`, checks the deployed candidate,
network restrictions, OpenCode TUI, and same-disk persistence across restart,
then leaves the VM running. `workspace-accept` requires the same explicit
approval, verifies the protected workspace assignment and production unit, and
starts/stops only the workspace unit when the fixed VM services are all stopped.
It verifies the live confined daemon and socket without consuming the
single-client listener, then proves the workspace service is inactive and the VM,
proxy, and metrics services remain unchanged. Mixed lifecycle states are
preserved and refused; when all services were already running, it verifies them
without restarting anything. This focused operation never starts the VM or guest.
Hosted CI invokes the full `accept` command, then runs CI-only forced-stop fault
injection and disposable cleanup. Neither this
command nor the fixed owner interface accepts a unit, disk path, QEMU option,
arbitrary systemd property, or remote command. `up` waits for cloud-init, SSH,
and the protected session-contract readiness checks, mounts the assigned
workspace at `/workspace`, and proves host↔guest read/write access. `status`
prints the assigned canonical directory. The first `up` must provide `--dir`;
later starts reuse the protected assignment. Repository self-development
requires `--unsafe-recurse`, and changing an assignment requires `--reassign`
while the fixed VM is stopped. `auth` uses the existing bounded browser
callback bridge.

### Deployed unit verification diagnostics

The fixed candidate verifier compares allowlisted effective properties for the
QEMU, proxy, workspace, and metrics services in addition to verifying the
candidate unit/drop-in files. On a mismatch it remains fail-closed. Its
diagnostic identifies each failed existing comparison by fixed service and
property, with bounded expected and safe observed labels; it does not print raw
`systemctl show`, unit contents, environment, or journal output. Ordered
`ExecStartPre` and exact locked-service command checks remain strict. These
diagnostics explain a rejection; they do not by themselves make the effective
policy comparison exhaustive or authorize an owner VM operation.

For the fixed maintenance guard, verification resolves the fixed unit name with
the system D-Bus Manager `GetUnit` method and reads its effective
`Unit.Conditions` using the fixed system-D-Bus JSON output format. It validates
the negated condition's type, trigger flag, and fixed maintenance-marker path;
missing, conflicting, malformed, unsupported, or unavailable evidence fails
closed. These observations do not establish a root cause for a mismatch and
are not an exhaustive validation of all effective systemd policy.

OpenCode's native CLI/TUI settings are available in the guest. Press `Ctrl+P`
and select **Open settings**, or edit the profile-local
`~/.config/opencode/cli.json`. OpenCode writes the file with mode `0600`; it is
stored on the persistent guest disk and is independent for each profile.

The protected launcher keeps `XDG_CONFIG_HOME` in that guest user's home so
these writes succeed. It still supplies the required exit-confirm (and, for the
system VM, host-metrics) TUI integrations and their protected keybindings via
`OPENCODE_CLI_CONFIG_CONTENT`, points server configuration at the root-owned
`/etc/opencode/opencode.json`, and keeps
`OPENCODE_DISABLE_PROJECT_CONFIG=1`. This does not add a Little Mester settings
command or a preference-key allowlist. OpenCode's normal global plugin discovery
remains available inside the guest; those plugins run as `mester` and can access
guest-visible files and the assigned workspace. The VM remains the host-isolation
boundary; project/workspace configuration remains disabled.

On guests previously using the retired Little Mester preference helper, the old
`~/.local/state/opencode/preferences.json` file is left untouched but is not
automatically imported. Re-select any old theme/model preference through
OpenCode; the legacy file remains on disk for owner inspection or a future
explicit migration.

The proxy is a separate `lm-vm-proxy` service. Its bounded TCP readiness probe
must pass before QEMU starts; losing the proxy stops the VM unit. QEMU shutdown
uses a fixed private QMP socket and waits for the exact MainPID to exit. A
failed/expired QMP exchange returns failure; systemd then applies the declared
control-group TERM/KILL fallback. Automatic restart is disabled.

### Profile-aware CLI

The CLI keeps the mutable repository checkout, immutable protected runtime at
`/opt/little-mester/v3/<SHA>`, and persistent VM profiles distinct. Named-profile
operations use the profile's recorded runtime pin; only explicit `install`
selects the checkout's committed SHA. The default profile is selected by the
bare `./lab vm` route, while `--profile NAME` selects another profile. See
[`vm-usability-integration.md`](vm-usability-integration.md) for the implementation
contract and trust boundaries. Switching checkout branches does not retarget an
installed profile; identical immutable runtimes may be shared while profile state
remains isolated. The current source implementation and local qualification do
not substitute for hosted KVM/production-systemd qualification or owner
acceptance, which remain separate evidence.

Owner design decision (2026-11-24): named profiles must remain usable alongside
the original `feat/vm-approach` development VM. That VM is distinct from this
fixed system singleton and is not gated, recapped, or redesigned by the profile
integration. Only the transitional fixed singleton and named profile VMs are
mutually exclusive. The common signed control artifact may add minimal
`/etc/systemd` start-guard drop-ins to the fixed singleton's component units;
native package managers are reserved for system dependencies. The guards must
not replace the base units, protected runtime, disk, credentials, or affect the
original development VM. Profile start admission checks actual host `MemAvailable`,
active profiles' unused cgroup headroom, requested profile caps, and a host
reserve.
The singleton gate/drop-ins are temporary and their authorized retirement/removal
belongs in the later comprehensive cleanup roadmap (#57), after its required
gates and explicit owner authorization.

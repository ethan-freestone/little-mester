# Ariadne named-profile runbook

**Current disposition: preserve all three Ariadne profiles and their existing
runtime pins.** The owner reports successful same-SHA installation and retained
workspace/disk state on candidate `d4e41a1`; this is owner-reported physical-host
evidence, not independently verified acceptance. The shared control correction
in this worktree is not yet committed, signed, published, or installed.

The owner reports that `ariadne-test-3` installed in six seconds while
`ariadne-test-1` remained active; all three profiles still reference verified
runtime `3582061d95434849395acdff9fc1a7b2af05937f`. `ariadne-test-2` restarted in
152.377 seconds, retained its reassigned workspace C and guest-local disk marker;
`ariadne-test-1` verification passed, and its two workspace markers and guest
disk marker remain accessible. These reports support the exercised operations
only; they do not establish broad isolation, host-reboot recovery, or complete
profile acceptance.

The current blockers are distinct. Two `ariadne-test-2 down` attempts reportedly
refused because `vm-stage-reporting.py` was unavailable, leaving its four
generated units active and preventing the signed control update. The source
correction adds the reporter and host browser-auth bridge to the signed shared
control bundle, makes reporting non-authoritative for stop/cleanup, and adds
bounded startup progress without changing profile pins. Historical runtime
trees with absent volatile SHA locks remain unknown in read-only inventory and
dry-run; only explicit prune may recreate those locks under exclusive leases.
Prune has not been attempted. The owner-reported browser-auth retries still do
not establish the underlying provider/authentication cause; the fixed auth and
cleanup diagnostics are locally tested, but real browser auth has not been
requalified. No profile was repinned, OpenCode upgraded, runtime manually
removed, or hosted workflow dispatched.

Older paragraphs below about the legacy workspace identity refusal and
candidate `0bc7f09d177cdbb9967cd1a95e845d1c5b2fc3c5` are historical. The latest
reported Ariadne workspace reassignments and restarts supersede that refusal as
the current blocker; do not repeat a legacy revalidation unless the current
public CLI specifically refuses and its diagnostic requires it.

## Evidence and limits

- Earlier owner reports included a protected-catalog `sudo: a password is
  required` refusal and the virtiofsd 1.15.0/missing-loader incompatibility.
  The later successful public control update repaired the shared root; neither
  earlier report is the current blocker.
- The reported control update repaired the shared root and retained the damaged
  previous root without changing the pinned runtime, disk, workspace assignment,
  or original development VM. No independent host inspection was performed.
- An earlier start refused because the volatile coordination lock for pinned
  runtime `3582061d95434849395acdff9fc1a7b2af05937f` was absent. Runtime
  consumers may recreate a missing SHA lock; inventory and dry-run remain
  non-mutating, while explicit prune may establish locks under exclusive leases.
  The later owner-reported restart demonstrates the exercised runtime-consumer
  path only; it does not qualify reboot recovery for every operation.
- The earlier workspace refusal was explained by source: legacy schema-2 records
  persisted path/device/inode/mount ID, and live mount observations differed.
  The owner's later reported workspace reassignment/restart supersedes that
  refusal for the exercised profile. Retain native filesystem, Btrfs
  subvolume/file-handle, symlink, ownership/mode, mount-boundary, overlap, and
  race checks; actual Btrfs host-remount qualification remains outstanding.
- Current Ariadne start and persistence evidence is owner-reported as summarized
  above; no independent host inspection or full profile acceptance is claimed.
  Preserve exact diagnostics and all transaction/runtime state on any new
  refusal. Never create a lock manually, remove a marker/journal, replace trust,
  unbootstrap, or retry a different transaction route as a workaround.
- Hosted Run #410 is a hosted KVM qualification baseline only. It is not
  physical-host acceptance, owner authorization, real provider/model evidence,
  or Ariadne evidence.
- The public bootstrap/update routes manage local development trust; they are
  not release-signature verification. The new signer is a root-only,
  host-local Ed25519 identity. Existing enrolled trust is preserved and a
  mismatch refuses unless the owner explicitly requests `--migrate-trust` after
  resolving any interrupted transaction. Migration does not delete the old key
  files. Do not substitute the low-level installer, mutable checkout code, or a
  root shell.
- Exact transaction recovery, when applicable, uses the existing root-staged
  signed artifact and its candidate installer under the currently enrolled
  trust; it does not sign again or require the legacy encrypted key's passphrase.
  Missing, ambiguous, or mismatched marker/journal/staging is a stop condition.
- Hosted named-profile qualification uses the public CLI and creates disposable
  host-local development trust on each ephemeral runner. It needs no external
  signing secret and is not Ariadne or release trust. The earlier named-profile
  integration baseline received earlier independent Sol reviews, but they do not
  cover this current shared-control/auth/liveness/startup-progress correction.
  The most recent historical Sol-reviewed commit was
  `f2fd388d11a31619df5a3ca7a0d613d15560f9c1`; its historical local validation is
  not evidence for this worktree. Final Sol review and local validation of the
  current candidate remain pending; no hosted qualification is claimed.

## Safe continuation for the reporter-blocked stop

The current installed helper reportedly refuses `down` before shutdown because
the shared reporter file is absent. The ordinary signed control update correctly
refuses while any generated profile unit or job remains active. Do not stop the
QEMU process manually, remove sockets/locks, or bypass the control transaction.
An owner-authorized host administrator can use systemd's existing exact profile
unit graph as a one-time graceful-stop route. Its VM unit `ExecStop` invokes the
fixed QMP shutdown helper; systemd then applies the unit's existing timeout and
control-group policy. This is an administrative workaround for the broken
installed reporter, not a replacement lifecycle implementation.

First, during an agreed maintenance window, have the profile owner and host
administrator review `./lab vm profiles list` and `show` for **every** profile.
Agree that no owner or administrator will run profile lifecycle commands or
direct systemd starts until the control update is complete. Obtain explicit
owner approval to stop every running named profile; the signed control update
requires all named-profile units/jobs stopped. Set `OWNER_UID` to the UID
independently confirmed by the owner (do not derive it from `sudo id -u`). Keep
the literal profile list synchronized with the reviewed catalog. The command
below never uses a wildcard or creates a lock. It takes the existing shared
maintenance lease (compatible with QEMU's inherited shared lease), then the
exclusive host-admission lock (to block a concurrent public `up`), and upgrades
maintenance to exclusive only after the exact units are stopped and proved
empty. The agreed maintenance window must also exclude concurrent owner `down`
commands and direct administrator-initiated systemd starts; the shared lease
alone does not exclude them. Before stopping each profile, the script invokes
the installed read-only profile verifier under the owner-bound identity. That
verifier compares each complete unit fragment byte-for-byte with the signed
helper's renderer, rejecting unmodeled execution-context directives as well as
changed command prefixes.

```bash
sudo -v
sudo -n /usr/bin/python3 -I - <<'PY'
import fcntl
import hashlib
import json
import os
import pathlib
import re
import shlex
import stat
import subprocess

OWNER_UID = 1000  # replace only after independent owner confirmation
PROFILE_NAMES = ("ariadne-test-1", "ariadne-test-2", "ariadne-test-3")
UNIT_RE = re.compile(
    r"little-mester-vm-profile-[0-9a-f]{12}(?:-(?:proxy|workspace|metrics))?\.service")
LOCK_DIR = "/run/little-mester-vm-control"
HELPER = "/usr/libexec/little-mester-vm/profile-control"
SHOW_PROPERTIES = (
    "LoadState", "ActiveState", "MainPID", "ControlGroup", "FragmentPath",
    "DropInPaths", "NeedDaemonReload", "ExecCondition", "ExecStartPre",
    "ExecStart", "ExecStartPost", "ExecStop", "ExecStopPre", "ExecStopPost",
    "ExecReload", "OnFailure", "OnSuccess", "SuccessAction", "FailureAction",
    "StartLimitAction", "JobTimeoutAction", "Description", "Restart", "KillMode",
    "KillSignal", "TimeoutStopUSec", "SendSIGKILL", "User",
)

def refuse(message):
    raise SystemExit("STOP: " + message)

lock_dir_fd = os.open(LOCK_DIR, os.O_RDONLY | os.O_DIRECTORY
                      | os.O_NOFOLLOW | os.O_CLOEXEC)
lock_dir_info = os.fstat(lock_dir_fd)
if (not stat.S_ISDIR(lock_dir_info.st_mode) or lock_dir_info.st_uid != 0
        or lock_dir_info.st_gid != 0 or stat.S_IMODE(lock_dir_info.st_mode) != 0o755):
    refuse("existing control-lock directory has unsafe metadata")
def take_existing_lock(name, operation, label):
    fd = os.open(name, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC,
                 dir_fd=lock_dir_fd)
    info = os.fstat(fd)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
        refuse("existing " + label + " lock has unsafe metadata")
    try:
        fcntl.flock(fd, operation | fcntl.LOCK_NB)
    except BlockingIOError:
        refuse(label + " lock is busy; do not bypass it")
    return fd

maintenance_fd = take_existing_lock("maintenance.lock", fcntl.LOCK_SH, "maintenance")
admission_fd = take_existing_lock("host-admission.lock", fcntl.LOCK_EX, "host admission")

def run_systemctl(*args, timeout=20):
    result = subprocess.run(
        ["/usr/bin/systemctl", *args], stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        text=True, timeout=timeout, check=False)
    if result.returncode:
        refuse("systemd query/stop failed")
    return result.stdout

def show(unit):
    output = run_systemctl(
        "show", "--no-pager", *[f"--property={name}" for name in SHOW_PROPERTIES], unit)
    values = {}
    for line in output.splitlines():
        key, separator, value = line.partition("=")
        if not separator or key not in SHOW_PROPERTIES or key in values:
            refuse("systemd returned ambiguous effective-unit properties")
        values[key] = value
    if set(values) != set(SHOW_PROPERTIES):
        refuse("systemd omitted effective-unit properties")
    return values

def command_record(value):
    raw = value.strip()
    if not raw:
        return None
    records = re.findall(r"\{([^{}]*)\}", raw)
    if len(records) != 1 or re.sub(r"\{[^{}]*\}", "{}", raw) != "{}":
        refuse("effective command has multiple or malformed records")
    paths, argvs = [], []
    for field in records[0].split(";"):
        field = field.strip()
        if field.startswith("path="):
            paths.append(field[5:].strip())
        elif field.startswith("argv[]="):
            argvs.append(field[7:].strip())
        elif field and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", field) is None:
            refuse("effective command record is malformed")
    if len(paths) != 1 or len(argvs) != 1:
        refuse("effective command path/argv is incomplete or ambiguous")
    try:
        argv = tuple(shlex.split(argvs[0]))
    except ValueError:
        refuse("effective command argv cannot be parsed")
    return paths[0], argv

def verify_fixed_renderer(profile):
    # The enrolled root helper re-renders every unit from the protected profile
    # mapping and compares the complete fragment bytes, not only selected
    # systemd properties or Exec lines. This also rejects WorkingDirectory,
    # RootDirectory, environment, and other unreviewed execution-context edits.
    request = json.dumps(
        {"schema_version": 1, "operation": "verify", "name": profile},
        separators=(",", ":")).encode("ascii") + b"\n"
    result = subprocess.run(
        ["/usr/bin/python3", "-I", HELPER], input=request,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        env={"PATH": "/usr/bin:/bin", "SUDO_UID": str(OWNER_UID)},
        timeout=120, check=False)
    if result.returncode:
        refuse("installed helper rejected full profile renderer verification")

def verify_workspace_dropin(unit, paths):
    expected_path = f"/etc/systemd/system/{unit}.d/20-workspace.conf"
    if not paths:
        return
    if paths != (expected_path,):
        refuse("workspace unit has an unexpected effective drop-in set")
    path = pathlib.Path(expected_path)
    info = os.lstat(path)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
            or stat.S_IMODE(info.st_mode) != 0o644 or info.st_nlink != 1):
        refuse("workspace drop-in has unsafe metadata")
    lines = path.read_text(encoding="ascii").splitlines()
    binds = [line for line in lines if line.startswith("BindPaths=")]
    allowed = {"[Service]", "RootDirectoryStartOnly=yes", *binds}
    if (lines.count("[Service]") != 1 or len(binds) != 2 or len(lines) != len(allowed)
            or any(line not in allowed for line in lines)
            or not any(line.endswith(":/workspace") for line in binds)
            or not any(line.endswith(":/run/profile") for line in binds)):
        refuse("workspace drop-in contains unexpected effective directives")

def verify_effective(unit, profile, role):
    values = show(unit)
    expected_fragment = f"/etc/systemd/system/{unit}"
    if (values["LoadState"] != "loaded" or values["FragmentPath"] != expected_fragment
            or values["NeedDaemonReload"] != "no"
            or values["ActiveState"] not in ("inactive", "failed", "active")
            or re.fullmatch(r"(?:0|[1-9][0-9]*)", values["MainPID"]) is None):
        refuse("unit fragment/load/reload evidence is not the expected current file")
    if role == "vm" and values["User"] != str(OWNER_UID):
        refuse("VM service identity differs from the owner-bound renderer")
    if ((values["ActiveState"] == "active" and values["MainPID"] == "0")
            or (values["ActiveState"] in ("inactive", "failed")
                and values["MainPID"] != "0")):
        refuse("unit ActiveState/MainPID evidence is inconsistent")
    dropins = tuple(values["DropInPaths"].split())
    if role == "workspace":
        verify_workspace_dropin(unit, dropins)
    elif dropins:
        refuse("unit has an unexpected effective drop-in")
    option = ("-B", "-I") if role in ("workspace", "metrics") else ("-I",)
    action = "qemu" if role == "vm" else role
    expected_argv = ("/usr/bin/python3", *option, HELPER, "service", action, profile)
    if command_record(values["ExecStart"]) != ("/usr/bin/python3", expected_argv):
        refuse("effective start command differs from the fixed profile renderer")
    expected_start_pre = None
    if role == "workspace":
        expected_start_pre = ("/usr/bin/python3", (
            "/usr/bin/python3", "-I", HELPER, "service", "workspace-check", profile))
    if command_record(values["ExecCondition"]) is not None:
        refuse("unit has an unexpected effective ExecCondition")
    if command_record(values["ExecStartPre"]) != expected_start_pre:
        refuse("effective start-pre command differs from the fixed profile renderer")
    post_operation = {
        "vm": "guest-ready",
        "proxy": "proxy-ready",
        "workspace": "workspace-socket-ready",
        "metrics": "metrics-ready",
    }[role]
    post_arguments = ("$MAINPID",) if role == "vm" else ()
    post_option = ("-B", "-I") if role in ("workspace", "metrics") else ("-I",)
    expected_start_post = (
        "/usr/bin/python3",
        ("/usr/bin/python3", *post_option, HELPER, "service", post_operation,
         profile, *post_arguments))
    if command_record(values["ExecStartPost"]) != expected_start_post:
        refuse("effective start-post command differs from the fixed profile renderer")
    expected_stop = None
    if role == "vm":
        expected_stop = ("/usr/bin/python3", (
            "/usr/bin/python3", "-I", HELPER, "service", "qmp-stop", profile, "$MAINPID"))
    expected_description = f"Little Mester named VM profile {profile}"
    if role != "vm":
        expected_description = {
            "proxy": f"Little Mester restricted egress proxy for profile {profile}",
            "workspace": f"Little Mester workspace export for profile {profile}",
            "metrics": f"Little Mester isolated host metrics for profile {profile}",
        }[role]
    if (values["Description"] != expected_description
            or command_record(values["ExecStop"]) != expected_stop
            or values["ExecStopPre"] or values["ExecStopPost"] or values["ExecReload"]
            or values["Restart"] != "no"):
        refuse("effective stop command differs from the fixed graceful QMP route")
    if (values["OnFailure"] or values["OnSuccess"]
            or values["SuccessAction"] != "none"
            or values["FailureAction"] != "none"
            or values["StartLimitAction"] != "none"
            or values["JobTimeoutAction"] != "none"):
        refuse("unit has an unexpected effective lifecycle action or failure hook")
    expected_timeout = {"vm": "25s", "proxy": "10s", "workspace": "10s", "metrics": "5s"}[role]
    # systemd exposes the effective KillSignal as its numeric signal value.
    # The fixed VM renderer explicitly sets SIGTERM; other profile roles use
    # systemd's SIGTERM default. Do not approve a route that could escalate to
    # a different signal after the bounded graceful-stop timeout.
    if (values["KillMode"] != "control-group" or values["KillSignal"] != "15"
            or values["TimeoutStopUSec"] != expected_timeout
            or values["SendSIGKILL"] != "yes"):
        refuse("effective stop timeout/cgroup policy differs from the fixed renderer")
    expected_cgroup = f"/system.slice/{unit}"
    if (values["ControlGroup"] not in ("", expected_cgroup)
            or (values["ActiveState"] == "active"
                and values["ControlGroup"] != expected_cgroup)):
        refuse("unit control-group path is unexpected")
    return values

def mountinfo_unescape(value):
    return re.sub(r"\\([0-7]{3})", lambda match: chr(int(match.group(1), 8)), value)

def require_cgroup_membership_files(directory, *, require_empty):
    for name in ("cgroup.procs", "cgroup.threads"):
        path = directory / name
        try:
            before = os.lstat(path)
        except OSError:
            refuse("cgroup membership evidence is unavailable")
        if not stat.S_ISREG(before.st_mode) or stat.S_ISLNK(before.st_mode):
            refuse("cgroup membership evidence is not a regular cgroup file")
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError:
            refuse("cgroup membership evidence cannot be opened safely")
        try:
            opened = os.fstat(fd)
            if ((opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino)
                    or not stat.S_ISREG(opened.st_mode)):
                refuse("cgroup membership evidence changed while opening")
            if require_empty and os.read(fd, 1):
                refuse("post-stop profile cgroup still contains a process/thread")
        finally:
            os.close(fd)

def validate_cgroup_mount():
    matches = []
    try:
        with open("/proc/self/mountinfo", "r", encoding="ascii") as mountinfo:
            for line in mountinfo:
                left, separator, right = line.partition(" - ")
                before, after = left.split(), right.split()
                if not separator or len(before) < 6 or len(after) < 3:
                    refuse("cgroup mount table is malformed")
                if mountinfo_unescape(before[4]) == "/sys/fs/cgroup":
                    matches.append((mountinfo_unescape(before[3]), after[0]))
    except (OSError, UnicodeError, ValueError):
        refuse("cgroup mount table cannot be inspected")
    if matches != [("/", "cgroup2")]:
        refuse("/sys/fs/cgroup is not one unambiguous root cgroup2 mount")
    mount = pathlib.Path("/sys/fs/cgroup")
    try:
        mount_info = os.lstat(mount)
        system_slice = mount / "system.slice"
        slice_info = os.lstat(system_slice)
    except OSError:
        refuse("system.slice cgroup is unavailable")
    if (not stat.S_ISDIR(mount_info.st_mode) or stat.S_ISLNK(mount_info.st_mode)
            or not stat.S_ISDIR(slice_info.st_mode) or stat.S_ISLNK(slice_info.st_mode)):
        refuse("cgroup mount or system.slice identity is unsafe")
    require_cgroup_membership_files(system_slice, require_empty=False)
    return system_slice

system_slice = validate_cgroup_mount()

profiles = {}
for name in PROFILE_NAMES:
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,31}", name):
        refuse("profile name list is malformed")
    identity = hashlib.sha256(f"{OWNER_UID}:{name}".encode("ascii")).hexdigest()[:12]
    prefix = f"little-mester-vm-profile-{identity}"
    profiles[name] = {
        "vm": prefix + ".service",
        "proxy": prefix + "-proxy.service",
        "workspace": prefix + "-workspace.service",
        "metrics": prefix + "-metrics.service",
    }
target_units = {unit for roles in profiles.values() for unit in roles.values()}
jobs = run_systemctl("list-jobs", "--no-legend", "--no-pager")
if any(UNIT_RE.fullmatch(word) for line in jobs.splitlines() for word in line.split()):
    refuse("a generated profile systemd job is pending")
listed = run_systemctl("list-units", "--all", "--type=service", "--no-legend", "--no-pager")
for line in listed.splitlines():
    columns = line.split()
    if columns and UNIT_RE.fullmatch(columns[0]):
        if len(columns) < 4:
            refuse("generated profile unit state is malformed")
        if columns[2] in ("active", "activating", "deactivating", "reloading") \
                and columns[0] not in target_units:
            refuse("an unlisted generated profile unit is active; expand owner-reviewed scope")

for profile, roles in profiles.items():
    verify_fixed_renderer(profile)
    for role, unit in roles.items():
        verify_effective(unit, profile, role)

run_systemctl("stop", *sorted(target_units), timeout=60)

def require_empty_cgroup(unit, control_group):
    expected = f"/system.slice/{unit}"
    if control_group not in ("", expected):
        refuse("post-stop control-group identity changed")
    # systemd normally clears ControlGroup after stop and may already have
    # removed the unit cgroup. Its parent mount and system.slice membership
    # files must be proved first; only then is absence meaningful.
    root = system_slice / unit
    try:
        root_info = os.lstat(root)
    except FileNotFoundError:
        validate_cgroup_mount()
        return
    except OSError:
        refuse("post-stop unit cgroup cannot be inspected")
    if not stat.S_ISDIR(root_info.st_mode) or stat.S_ISLNK(root_info.st_mode):
        refuse("post-stop cgroup path is unsafe")
    pending = [root]
    while pending:
        current = pending.pop()
        require_cgroup_membership_files(current, require_empty=True)
        with os.scandir(current) as entries:
            for entry in entries:
                if entry.is_symlink():
                    refuse("post-stop cgroup tree contains a symlink")
                if entry.is_dir(follow_symlinks=False):
                    pending.append(pathlib.Path(entry.path))

jobs = run_systemctl("list-jobs", "--no-legend", "--no-pager")
if any(UNIT_RE.fullmatch(word) for line in jobs.splitlines() for word in line.split()):
    refuse("generated profile job remains after stop")
listed = run_systemctl("list-units", "--all", "--type=service", "--no-legend", "--no-pager")
for line in listed.splitlines():
    columns = line.split()
    if columns and UNIT_RE.fullmatch(columns[0]):
        if len(columns) < 4:
            refuse("post-stop generated profile unit state is malformed")
        if columns[2] in ("active", "activating", "deactivating", "reloading"):
            refuse("generated profile unit remains active or transitional")
system_slice = validate_cgroup_mount()
for profile, roles in profiles.items():
    for role, unit in roles.items():
        values = verify_effective(unit, profile, role)
        if values["ActiveState"] not in ("inactive", "failed") or values["MainPID"] != "0":
            refuse("post-stop unit state/MainPID is not inactive/zero")
        require_empty_cgroup(unit, values["ControlGroup"])
try:
    fcntl.flock(maintenance_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    refuse("another maintenance lease remains after stop; do not update yet")
print("Generated profile units are stopped; systemd jobs and cgroup processes are absent.")
PY
```

If a config check, stop result, lock upgrade, or postcondition differs, stop and
preserve the state for administrator review. A failed lock upgrade is not
permission to proceed with update. Do not stop the fixed singleton units or the
separate `feat/vm-approach` development VM. Keep the maintenance window in force
until the public control update is complete; the script releases its lock when it
exits, so do not permit another operator/start between the stop and update. Once
all generated named-profile services/jobs and cgroups are proven stopped, use a
clean checkout of the final independently
reviewed, committed candidate, verify its exact full SHA, and run the ordinary
public `./lab vm control update` flow. Approve only the exact displayed candidate
through the enrolled signed-control route. The update installs the shared
reporter, browser-auth bridge, and callback-listener dependency without changing
any profile runtime pin.

After successful update, use public `down` for each profile whose services were
stopped so the fixed helper performs its guarded stale-artifact cleanup, then
restart only profiles the owner wants running with `./lab vm --profile NAME up`
using their existing workspace assignments (no `--dir`, `--reassign`, install,
or runtime update). Run public `verify`, `status`, and `profiles show` and retain
the output. Any refusal is a stop condition. This session has not operated on
the host, installed the candidate, or tested this recovery route physically.

## Runtime inventory and safe reclamation after reboot

`./lab vm installations` and `./lab vm prune --dry-run` remain read-only. If a
historical SHA's volatile coordination lock is missing after reboot, they report
that runtime unknown/incomplete and do not create the lock; the dry-run can
therefore show no eligible candidates and zero bytes. This is intentional and
not a reason to create lock files manually. Only the explicit
`./lab vm prune` operation may establish missing locks, and only for unreferenced
candidate trees under exclusive per-SHA deletion leases. It rechecks the
protected catalog, exact runtime manifest/inventory, allocated size, and
generated systemd units/jobs. A mapped active profile is attributed to its
verified runtime pin; a pending, unmapped, mismatched, unsafe, or otherwise
ambiguous unit keeps the runtime unknown/busy. Eligible candidates are displayed
and deletion requires the exact interactive confirmation; changed references,
identity, size, manifest, or liveness aborts before quarantine. Do not run prune
just to normalize locks. Actual pruning and physical post-reboot reclamation
remain unqualified and have not been attempted on Ariadne.

## Shared virtiofs-root prerequisite repair

The owner reports that the earlier control update already succeeded on Ariadne.
This is owner evidence, not an independently inspected host transaction. Do not
repeat that old candidate merely to repair the virtiofs root. The current shared
control candidate is needed to install the missing reporter/auth bridge and
progress fixes, not to revalidate an already-reassigned workspace. It can be
installed only after the generated profile services/jobs are gracefully stopped
as described above. Do not update/downgrade the host virtiofsd package, hand-edit
the root, or rebuild/recreate a profile.

For the owner-reported successful repair, the control update staged and validated
the shared root and the old damaged root was retained. For a future independent
root diagnostic, and only after any interrupted transaction has been reviewed,
the same public route is:

```text
./lab vm control update
```

Review and approve the exact displayed candidate SHA. The update stages the
shared root, validates its inventory, and executes the daemon's version probe
inside that isolated root before publication. If validation fails, the current
published root is retained. This control update does not change the profile's
pinned runtime SHA, disk, workspace assignment, trust, or the original
`feat/vm-approach` VM. If the operation is interrupted, stop and preserve the
marker, journal, and staging; after administrator verification of the matching
transaction, resume only with:

```text
./lab vm control update --recover
```

The earlier signed root correction installed a separate shared workspace adapter
and centralized the reviewed daemon-version check in the shared
`runtime-root.py` verifier. The named profile therefore consults control-plane
policy for the host daemon instead of the `3582061` runtime's older
workspace-policy copy. A successful control update is intended to allow the
existing profile pin to remain unchanged while it accepts the reviewed
1.15.0 daemon; do **not** run `profile update --sha` for this repair. The update
still preserves the profile's disk, workspace assignment, trust, and original
`feat/vm-approach` VM. Startup does not repair the shared root automatically.
That historical root repair does not by itself establish physical-host startup,
guest I/O, or owner acceptance. The later owner-reported restarts are recorded at
the top of this runbook and remain unverified by this session.

## New profile installation (not the Ariadne resume path)

The Ariadne profile already exists; do not use this new-install flow to resume
it. For a different, newly authorized profile, use a reviewed clean checkout and
record its exact full commit SHA before install. A new install defaults to
committed `HEAD`; `--sha` selects an exact locally available commit. Reinstalling
an existing profile does not retarget it. An explicit update requires a
separately reviewed compatible SHA and a stopped profile; it performs no
guest/disk migration. Keep the legacy
`feat/vm-approach` development VM untouched. Use an owner-chosen workspace path
and do not enable recursive repository sharing unless explicitly approved.

```text
./lab vm prepare-dependencies production
./lab vm profiles list
git rev-parse --verify 'HEAD^{commit}'
./lab vm --profile <new-profile> --sha <reviewed-40-character-commit> install
./lab vm --profile <new-profile> up --dir /owner/approved/workspace
./lab vm --profile <new-profile> verify
./lab vm --profile <new-profile> accept
```

Replace each placeholder with its approved literal value; do not paste the
angle-bracket placeholders. Run the sequence only after the reviewed
candidate is committed, the owner/admin explicitly approve the selected local
development-trust route, bootstrap completes, helper authorization succeeds
noninteractively, and the owner approves the workspace and lifecycle. The
dependency command previews declared prerequisites
and waits for explicit approval before package changes. If `profiles list`
reports `sudo: a password is required`, stop and have the administrator
diagnose narrow helper authorization and owner enrollment; do not infer that
bootstrap is absent or weaken sudoers. `verify` does not grant acceptance.
`accept` asks for exact typed confirmation bound to the profile and pinned
runtime; it may start, stop and restart that profile, and successful acceptance
leaves it running. If any preflight or verification refuses, retain the
diagnostic; do not switch to `./lab vm system accept`, which targets the fixed
singleton, not this profile.

For a later, separately reviewed compatible runtime, use the distinct explicit
update operation only while the profile is stopped:

```text
./lab vm --profile ariadne-test-1 --sha <reviewed-compatible-40-character-commit> update
./lab vm --profile ariadne-test-1 verify
```

It changes only the protected runtime pin when the fixed API contract passes;
disk, workspace, settings and authentication state are retained. Incompatible
candidates refuse without mapping changes. Do not use reset/remove as an update
workaround.

## Reversible host unbootstrap and repeat first use

Unbootstrap is optional and is deliberately unavailable while any named profile,
profile service/job, or incomplete control transaction remains. If the preview
refuses, stop: do not delete profile data or clear a marker to make unbootstrap
pass. The original `feat/vm-approach` VM is not a cleanup target.

From the same clean committed checkout whose full SHA is installed, first inspect
the read-only plan:

```text
./lab vm unbootstrap --preview
```

Review every action and the listed preserve actions. Applying recomputes the plan
under the protected installer locks and asks for explicit yes/no approval after
showing the current plan:

```text
./lab vm unbootstrap --apply
```

The protected installer refuses if the plan changed. It restores journaled
pre-bootstrap files and removes only verified
profile-control-managed assets. It preserves profile data/workspaces, immutable
runtime trees, shared VM packages and substrate, unrelated host state, the
original development VM, enrolled trust, and the root-only local development
signing identity. Owner group membership and the workspace helper are removed
only when their ownership evidence and current identity still match. The
reusable `lm-vm-control` group, `/etc/little-mester-vm` directory,
and code-update lock remain as shared host substrate; pre-existing or newly
shared state is preserved. A legacy control install without a committed
pre-bootstrap journal is not guessed at: preview refuses and preserves it for
administrator review.

If an unbootstrap transaction is interrupted, retain its marker and journal and
use only the explicit recovery route after reviewing the same host:

```text
./lab vm unbootstrap --recover
```

Recovery displays the exact interrupted transaction ID and requires a yes/no
approval at the terminal.
If ownership evidence is missing/ambiguous, a target drifted, or profiles remain,
stop and ask the administrator to inspect it. Never remove transaction files by
hand. To use profiles again after a successful unbootstrap, repeat the normal
dependency preview and `./lab vm bootstrap` steps above. The local bootstrap
uses the committed Git objects in that clean checkout; it does not need to fetch
from GitHub. Hosted CI creates disposable host-local trust on ephemeral runners
and does not use Ariadne's trust.

If local acceptance is interrupted during its restricted-sudo probe, the
owner can clean only the exact root-marked temporary account with:

```text
python3 tests/ci-kvm-profile.py --cleanup-host-fixtures
```

Its persistent marker survives reboot; malformed markers or changed account
identity are preserved for administrator review. This local cleanup does not
use the hosted CI `GITHUB_SHA` path.

## Manual acceptance walkthrough and evidence checklist

After command-level acceptance, the owner must separately:

1. Confirm profile name, exact runtime SHA, workspace assignment and final
   running state from `verify`/`profiles show`.
2. Complete the real provider sign-in flow and verify one expected model
   response. Do not record credentials, tokens, prompts or model output.
3. Change an ordinary supported setting and verify persistence after restart,
   without weakening enforced permissions, plugins, provider/network policy or
   workspace sharing.
4. Check useful host metrics and exercise the TUI. The automated acceptance TUI
   probe submits no prompt and makes no model call.
5. Confirm the original `feat/vm-approach` development VM remains unchanged and
   usable; do not stop, reprovision or cap it as part of this workflow.
6. Record date/host identity, reviewed commit, installed runtime SHA, private
   acceptance report identifier, command outcomes and owner-observed results.
   Redact credentials and private workspace data.

Passing hosted CI does not replace any of these owner observations.

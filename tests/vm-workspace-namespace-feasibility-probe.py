#!/usr/bin/env python3
"""Opt-in namespace-order feasibility probe; NOT a production launcher fix.

This script is inert unless all of its command-line acknowledgements, its
dedicated systemd invocation, and a private /run scratch directory are proved.
It is for an explicitly authorized disposable systemd/KVM host only. Never run
it on a production host or as a test/CI job. It does not start virtiofsd or any
other daemon. It reads only the read-only cap_last_cap ABI constant and never
reads mutable sysctl values or writes a host tunable. A PASS is evidence for this
exact kernel/service invocation only; it is not authorization to change the
production launcher or its hardening.

The later authorized invocation must use the exact dedicated Type=notify unit
name below and the root-owned 0711 (traversal-only, not listable)
/run/little-mester-vm-profile-feasibility-probe RuntimeDirectory. The probe
creates one random child there, owned by the exact service UID/GID at mode 0700,
and uses only that child as mount scratch. The future test unit must have the
same effective hardening as production and only the narrow scratch exception
needed for test artifacts; do not broaden access to /run or unrelated paths.
Use an Environment value matching AUTH_ENV/AUTH_VALUE. The supplied service
IDs must resolve to the exact owner/profile-specific non-login workspace
account and primary group. It must retain the production NNP, exact
CapabilityBoundingSet, ProtectKernelTunables, ProtectKernelModules, AppArmor,
user-namespace and syscall policy; do not add a unit here or weaken production
policy to make the probe pass. The command additionally requires three explicit
CLI acknowledgements/map arguments. The policy flag is an operator attestation:
the script checks effective NNP, capability, proc/sys mount, AppArmor-label,
namespace, and cgroup evidence, but does not claim to introspect every systemd
manager property or syscall filter. Package provenance must be checked
separately; it is reported as unresolved by this probe.

Candidate order under test:
  PID namespace -> private mount namespace -> restricted proc mount while
  still in the initial user namespace -> user namespace and parent-written
  exact maps -> child-owned mount/network namespaces -> attach proc and a
  synthetic workspace -> pivot/detach -> drop setup capabilities to the
  reviewed daemon set (never CAP_SYS_ADMIN) -> NNP.

Current production order is different: user namespace -> parent-written maps
and identity restoration -> combined mount/PID/network namespace creation ->
private mount propagation -> PID1 fork -> minimal-root bind -> fresh restricted
proc mount. The fresh-proc operation below is only a candidate-specific
comparison: this candidate's PID namespace is initial-userns-owned, unlike the
production PID namespace. Its errno is not a reproduction of production.

Every failure is BLOCKED; there is no fallback to a less-restricted proc,
weaker systemd policy, or a different namespace order. This script deliberately
does not claim that mocked unit tests prove kernel feasibility.
"""

from __future__ import annotations

import argparse
import ctypes
import errno
import grp
import hashlib
import json
import os
import pathlib
import pwd
import re
import secrets
import select
import signal
import socket
import stat
import struct
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from typing import Any

PROBE_UNIT = "little-mester-vm-profile-feasibility-probe.service"
SCRATCH_RUNTIME_NAME = "little-mester-vm-profile-feasibility-probe"
AUTH_ENV = "LM_VM_PROFILE_PROBE_AUTHORIZED"
AUTH_VALUE = "DISPOSABLE_SYSTEMD_HOST_ONLY"
MAX_PACKET = 4096
MAX_MOUNTINFO = 256 * 1024
MAX_STATUS = 16 * 1024
MAX_SUPPLEMENTARY_GIDS = 64
WORKER_TIMEOUT = 24.0
CHILD_TIMEOUT = 18.0
MAX_SCRATCH_ENTRIES = 512
MAX_SCM_RIGHTS_FDS = 253

# Capability numbers used by the reviewed workspace unit's existing bound.
CAP_CHOWN = 0
CAP_DAC_OVERRIDE = 1
CAP_FOWNER = 3
CAP_FSETID = 4
CAP_SETGID = 6
CAP_SETUID = 7
CAP_SETPCAP = 8
CAP_SYS_CHROOT = 18
CAP_SYS_ADMIN = 21
CAP_MKNOD = 27
CAP_SETFCAP = 31
CAP_SYS_MODULE = 16
DAEMON_CAPS = frozenset((0, 1, 3, 4, 6, 7, 27, 31))
EXPECTED_CAP_BND = frozenset((
    CAP_CHOWN, CAP_DAC_OVERRIDE, CAP_FOWNER, CAP_FSETID, CAP_SETGID,
    CAP_SETUID, CAP_SETPCAP, CAP_SYS_CHROOT, CAP_SYS_ADMIN, CAP_MKNOD,
    CAP_SETFCAP,
))
REQUIRED_CAP_EFF = frozenset((
    CAP_CHOWN, CAP_SETGID, CAP_SETUID, CAP_SETPCAP, CAP_SYS_CHROOT,
    CAP_SYS_ADMIN,
))

# Linux clone flags and mount flags. Keep these explicit: the ordering is the
# experiment, and importing production launcher code would invalidate it.
CLONE_NEWNS = 0x00020000
CLONE_NEWUSER = 0x10000000
CLONE_NEWPID = 0x20000000
CLONE_NEWNET = 0x40000000
MS_RDONLY = 1
MS_NOSUID = 2
MS_NODEV = 4
MS_NOEXEC = 8
MS_REMOUNT = 32
MS_BIND = 4096
MS_REC = 16384
MS_PRIVATE = 1 << 18
MS_SLAVE = 1 << 19
MNT_DETACH = 2
PR_SET_NO_NEW_PRIVS = 38
PR_CAPBSET_READ = 23
PR_CAPBSET_DROP = 24
PR_CAP_AMBIENT = 47
PR_CAP_AMBIENT_CLEAR_ALL = 4
CAP_HEADER_VERSION_3 = 0x20080522
NS_GET_USERNS = 0xB701
PIVOT_ROOT_SYSCALL = {"x86_64": 155, "aarch64": 41}
PROC_MOUNT_FLAGS = MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC
PROC_RESTRICTED_OPTIONS = "hidepid=2"
# mountinfo renders the hidepid=2 mount input as its canonical display value.
PROC_RESTRICTED_SUPEROPTIONS = frozenset(("ro", "hidepid=invisible"))

# These kernel-facing proc paths are kept read-only or hidden in the final
# proc view. The executable still gets /proc/self/fd, which virtiofsd needs.
PROC_READONLY_PATHS = ("sys", "sysrq-trigger", "irq", "bus")
PROC_MASK_PATHS = (
    ("kcore", "file"),
    ("keys", "file"),
    ("kallsyms", "file"),
    ("modules", "file"),
    ("timer_list", "file"),
    ("latency_stats", "file"),
    ("sched_debug", "file"),
    ("acpi", "dir"),
    ("bus", "dir"),
    ("driver", "dir"),
    ("fs", "dir"),
    ("irq", "dir"),
    ("scsi", "dir"),
)
FINAL_ROOT_ENTRIES = ("proc", "sys", "workspace")
STAGE_ORDER = (
    "pid_namespace_created",
    "mount_namespace_created",
    "initial_mount_propagation_private",
    "pid1_forked",
    "pre_userns_proc_mounted",
    "pid_namespace_parent_owner_verified",
    "user_namespace_created",
    "uid_gid_maps_parent_written",
    "child_identity_restored",
    "child_identity_parent_verified",
    "child_mount_namespace_created",
    "child_network_namespace_created",
    "child_mount_propagation_private",
    "candidate_fresh_proc_comparison_attempted",
    "minimal_root_bind_mounted",
    "pre_userns_proc_attached",
    "synthetic_workspace_bound",
    "proc_restrictions_applied",
    "pivot_root_succeeded",
    "old_root_detached",
    "capabilities_dropped",
    "no_new_privileges_set",
    "final_evidence_collected",
)
PRODUCTION_ORDER_REFERENCE = (
    "user_namespace_created",
    "uid_gid_maps_parent_written",
    "child_identity_restored",
    "mount_pid_network_namespaces_created_together",
    "mount_propagation_private",
    "pid1_forked",
    "minimal_root_bound",
    "fresh_restricted_proc_mounted",
)


class ProbeBlocked(RuntimeError):
    """A required safety precondition or candidate kernel operation failed."""

    def __init__(self, stage: str, reason: str, error_number: int | None = None):
        super().__init__(reason)
        self.stage = stage
        self.reason = reason
        self.error_number = error_number

    def evidence(self) -> dict[str, Any]:
        result: dict[str, Any] = {"stage": self.stage, "reason": self.reason}
        if self.error_number is not None:
            result["errno"] = self.error_number
            result["errno_name"] = errno.errorcode.get(self.error_number, "UNKNOWN")
        return result


@dataclass(frozen=True)
class IdentityMaps:
    uid_map: str
    gid_map: str
    service_uid: int
    service_gid: int
    owner_uid: int
    owner_gid: int
    supplementary_gids: tuple[int, ...]


@dataclass
class ScratchDirectory:
    """Pinned fixed RuntimeDirectory; generated mount scratch lives below it."""

    path: pathlib.Path
    fd: int
    device: int
    inode: int
    root_identity: tuple[int, int] | None = None
    run_identity: tuple[int, int] | None = None
    parent_source: tuple[str, str, str] | None = None
    service_uid: int = -1
    service_gid: int = -1

    def close(self) -> None:
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1


@dataclass(frozen=True)
class CandidateProcMount:
    """Previously audited proc mount allowed as the sole generated child mount.

    Mount IDs are namespace-local and may change when a mount namespace is
    cloned.  The retained inode identity and stable mountinfo attributes bind
    the expected mount instead; each namespace's mount ID is used only for a
    local path-to-mountinfo association.
    """

    child_name: str
    device: str
    root: str
    fstype: str
    source: str
    options: frozenset[str]
    superoptions: frozenset[str]
    optional: tuple[str, ...]
    inode_identity: tuple[int, int]


@dataclass
class PidNamespaceProof:
    """Initial-userns-held proof for the exact PID1 process and PID namespace."""

    pid: int
    namespace_fd: int
    pidfd: int
    pid_namespace_inode: int
    owner_userns_inode: int

    def evidence(self) -> dict[str, int]:
        return {
            "pid_namespace_inode": self.pid_namespace_inode,
            "owner_userns_inode": self.owner_userns_inode,
        }

    def close(self) -> None:
        failure: OSError | None = None
        for name in ("namespace_fd", "pidfd"):
            descriptor = getattr(self, name)
            if descriptor < 0:
                continue
            setattr(self, name, -1)
            try:
                os.close(descriptor)
            except OSError as error:
                failure = failure or error
        if failure is not None:
            raise failure


class StageLedger:
    """Runtime guard against accidentally reordering the experiment."""

    def __init__(self, events: list[str] | None = None):
        self.events = list(events or [])

    def record(self, stage: str) -> None:
        index = len(self.events)
        if index >= len(STAGE_ORDER) or STAGE_ORDER[index] != stage:
            expected = STAGE_ORDER[index] if index < len(STAGE_ORDER) else "<complete>"
            raise ProbeBlocked("protocol-order", f"expected={expected}, observed={stage}")
        self.events.append(stage)

    def perform(self, stage: str, operation: Callable[[], Any]) -> Any:
        """Run the real operation first, then record its completed stage."""
        result = operation()
        self.record(stage)
        return result


def validate_stage_order(events: list[str]) -> None:
    if tuple(events) != STAGE_ORDER:
        raise ProbeBlocked("protocol-order", "candidate stage evidence is incomplete or reordered")


def identity_maps(*, service_uid: int, service_gid: int, owner_uid: int,
                  owner_gid: int, supplementary_gids: list[int] | tuple[int, ...]
                  ) -> IdentityMaps:
    """Construct the same narrow two-UID / bounded-GID map shape as production."""
    values = (service_uid, service_gid, owner_uid, owner_gid)
    if any(type(value) is not int or value < 0 or value >= 2**32 - 1 for value in values):
        raise ProbeBlocked("identity-map", "IDs must be unsigned 32-bit values below the overflow ID")
    if (not 1 <= service_uid < 1000 or not 1 <= service_gid < 1000 or owner_uid == 0
            or service_uid == owner_uid or service_gid == owner_gid):
        raise ProbeBlocked("identity-map", "service IDs must be private-account IDs and owner IDs distinct")
    if not isinstance(supplementary_gids, (list, tuple)) or len(supplementary_gids) > 65536:
        raise ProbeBlocked("identity-map", "supplementary GID input is malformed or oversized")
    if any(type(gid) is not int or gid < 0 or gid >= 2**32 - 1
           for gid in supplementary_gids):
        raise ProbeBlocked("identity-map", "supplementary GIDs are malformed")
    secondary = tuple(sorted(set(supplementary_gids) - {owner_gid}))
    if len(secondary) > MAX_SUPPLEMENTARY_GIDS or service_gid in secondary:
        raise ProbeBlocked("identity-map", "supplementary GIDs exceed the reviewed narrow map policy")
    uid_text = f"0 {service_uid} 1\n1000 {owner_uid} 1\n"
    gid_rows = ((0, service_gid), (1000, owner_gid),
                *((1001 + index, gid) for index, gid in enumerate(secondary)))
    gid_text = "".join(f"{inside} {outside} 1\n" for inside, outside in gid_rows)
    return IdentityMaps(uid_text, gid_text, service_uid, service_gid,
                        owner_uid, owner_gid, secondary)


def _validate_profile_service_identity(maps: IdentityMaps, profile_name: str) -> str:
    """Bind supplied service IDs to this owner's exact non-login workspace account."""
    if (not isinstance(profile_name, str)
            or re.fullmatch(r"[a-z][a-z0-9-]{0,31}", profile_name) is None
            or profile_name in {"system", "profiles", "installations", "prune",
                                "bootstrap", "control", "prepare-dependencies"}):
        raise ProbeBlocked("service-account-preflight", "profile name is invalid or reserved")
    try:
        owner = pwd.getpwuid(maps.owner_uid)
        account_id = hashlib.sha256(
            f"{maps.owner_uid}:{profile_name}".encode("ascii")).hexdigest()[:12]
        account_name = f"lmw-{account_id}"
        expected_marker = (
            f"little-mester-vm-profile-v1/{maps.owner_uid}/{profile_name}/workspace")
        user = pwd.getpwnam(account_name)
        group = grp.getgrnam(account_name)
        uid_user = pwd.getpwuid(maps.service_uid)
        gid_group = grp.getgrgid(maps.service_gid)
        all_users = pwd.getpwall()
        all_groups = grp.getgrall()
        group_ids = os.getgrouplist(user.pw_name, user.pw_gid)
        owner_group_ids = os.getgrouplist(owner.pw_name, owner.pw_gid)
    except (KeyError, OSError, OverflowError) as error:
        raise ProbeBlocked("service-account-preflight",
                           "exact owner/profile service account or group is unavailable") from error
    if owner.pw_gid != maps.owner_gid:
        raise ProbeBlocked("service-account-preflight", "owner GID differs from the NSS primary group")
    expected_supplementary = tuple(sorted(set(owner_group_ids) - {maps.owner_gid}))
    if maps.supplementary_gids != expected_supplementary:
        raise ProbeBlocked("service-account-preflight",
                           "supplementary map IDs differ from the exact profile owner's NSS groups")
    if (user.pw_name != account_name or user.pw_uid != maps.service_uid
            or user.pw_gid != maps.service_gid or uid_user.pw_name != account_name
            or group.gr_name != account_name or group.gr_gid != maps.service_gid
            or gid_group.gr_name != account_name or user.pw_gecos != expected_marker
            or user.pw_dir != "/var/empty" or user.pw_shell != "/usr/sbin/nologin"
            or not 1 <= user.pw_uid < 1000 or not 1 <= group.gr_gid < 1000
            or user.pw_uid == maps.owner_uid):
        raise ProbeBlocked("service-account-preflight",
                           "supplied IDs do not match the exact non-login profile workspace account")
    if (group.gr_mem or set(group_ids) != {maps.service_gid}
            or [entry.pw_name for entry in all_users if entry.pw_uid == maps.service_uid]
            != [account_name]
            or [entry.pw_name for entry in all_users if entry.pw_gid == maps.service_gid]
            != [account_name]
            or any(account_name in entry.gr_mem for entry in all_groups)):
        raise ProbeBlocked("service-account-preflight",
                           "profile workspace account/group is not private and dedicated")
    return account_name


def _parse_id_map(data: bytes, stage: str) -> tuple[tuple[int, int, int], ...]:
    """Parse bounded kernel ID-map text, including its space-padded readback form."""
    if not isinstance(data, bytes) or len(data) > 4096:
        raise ProbeBlocked(stage, "identity map is malformed or exceeds the fixed bound")
    try:
        text = data.decode("ascii")
    except UnicodeError as error:
        raise ProbeBlocked(stage, "identity map is not ASCII") from error
    if not text or "\r" in text or "\0" in text:
        raise ProbeBlocked(stage, "identity map is empty or has invalid line endings")
    text = text.removesuffix("\n")
    lines = text.split("\n")
    if not lines or any(not line for line in lines):
        raise ProbeBlocked(stage, "identity map contains an empty row")
    parsed: list[tuple[int, int, int]] = []
    for line in lines:
        if re.fullmatch(r"[ \t]*[0-9]+[ \t]+[0-9]+[ \t]+[0-9]+[ \t]*", line) is None:
            raise ProbeBlocked(stage, "identity map row does not contain exactly three decimal fields")
        row = tuple(int(field, 10) for field in line.split())
        if (len(row) != 3 or any(value >= 2**32 for value in row)
                or row[2] == 0 or row[0] + row[2] > 2**32
                or row[1] + row[2] > 2**32):
            raise ProbeBlocked(stage, "identity map row values are out of range")
        parsed.append(row)
    return tuple(parsed)


def _verify_map_readback(actual: bytes, expected: str, *, kind: str,
                         stage: str) -> tuple[tuple[int, int, int], ...]:
    actual_rows = _parse_id_map(actual, stage)
    expected_rows = _parse_id_map(expected.encode("ascii"), stage)
    if actual_rows != expected_rows:
        raise ProbeBlocked(stage, f"{kind} map differs from the exact ordered parent-written rows")
    return actual_rows


def _read_bounded(path: pathlib.Path, maximum: int) -> bytes:
    try:
        with path.open("rb") as stream:
            value = stream.read(maximum + 1)
    except OSError as error:
        raise ProbeBlocked("preflight-read", f"required evidence unavailable: {path.name}", error.errno) from error
    if len(value) > maximum:
        raise ProbeBlocked("preflight-read", f"bounded evidence exceeded: {path.name}")
    return value


def _status_fields(data: bytes) -> dict[str, str]:
    fields: dict[str, str] = {}
    try:
        for line in data.decode("ascii").splitlines():
            if ":" in line:
                key, value = line.split(":", 1)
                fields[key] = value.strip()
    except UnicodeError as error:
        raise ProbeBlocked("status-parse", "status evidence was not ASCII") from error
    return fields


def _cap_set(hex_value: str, field: str) -> frozenset[int]:
    try:
        value = int(hex_value, 16)
    except ValueError as error:
        raise ProbeBlocked("capability-preflight", f"malformed {field}") from error
    if value < 0 or value >= 1 << 64:
        raise ProbeBlocked("capability-preflight", f"out-of-range {field}")
    return frozenset(bit for bit in range(64) if value & (1 << bit))


def parse_mountinfo(data: bytes) -> list[dict[str, Any]]:
    if len(data) > MAX_MOUNTINFO:
        raise ProbeBlocked("mountinfo-parse", "mountinfo exceeded the fixed bound")
    try:
        rows = data.decode("ascii").splitlines()
    except UnicodeError as error:
        raise ProbeBlocked("mountinfo-parse", "mountinfo was not ASCII") from error
    parsed: list[dict[str, Any]] = []
    for row in rows:
        fields = row.split()
        try:
            separator = fields.index("-")
            mountpoint = fields[4].replace("\\040", " ").replace("\\011", "\t")
            root = fields[3].replace("\\040", " ").replace("\\011", "\t")
            parsed.append({
                "mount_id": int(fields[0]),
                "parent_id": int(fields[1]),
                "device": fields[2],
                "mountpoint": mountpoint,
                "root": root,
                "options": frozenset(fields[5].split(",")),
                "optional": tuple(fields[6:separator]),
                "fstype": fields[separator + 1],
                "source": fields[separator + 2],
                "superoptions": frozenset(fields[separator + 3].split(",")),
            })
        except (ValueError, IndexError) as error:
            raise ProbeBlocked("mountinfo-parse", "malformed mountinfo row") from error
    if not parsed:
        raise ProbeBlocked("mountinfo-parse", "empty mountinfo")
    return parsed


def _mount_row(mounts: list[dict[str, Any]], mountpoint: str) -> dict[str, Any] | None:
    matches = [row for row in mounts if row["mountpoint"] == mountpoint]
    return matches[-1] if matches else None


def _effective_mount_row(mounts: list[dict[str, Any]], path: str) -> dict[str, Any] | None:
    matches = [(index, row) for index, row in enumerate(mounts)
               if path == row["mountpoint"] or path.startswith(row["mountpoint"].rstrip("/") + "/")]
    return max(matches, key=lambda item: (len(item[1]["mountpoint"]), item[0]))[1] if matches else None


def _validate_restricted_proc_mount(row: dict[str, Any] | None, stage: str) -> None:
    if row is None or row["fstype"] != "proc" or row["root"] != "/" or row["source"] != "proc":
        raise ProbeBlocked(stage, "candidate mount is not the expected proc filesystem root")
    required = {"ro", "nosuid", "nodev", "noexec"}
    forbidden = {"rw", "suid", "dev", "exec"}
    if not required.issubset(row["options"]) or forbidden.intersection(row["options"]):
        raise ProbeBlocked(stage, "proc mount lost a required restrictive mount flag")
    if row["superoptions"] != PROC_RESTRICTED_SUPEROPTIONS:
        raise ProbeBlocked(stage, "proc mount did not retain the exact restricted superblock options")
    if re.fullmatch(r"[0-9]+:[0-9]+", row["device"]) is None:
        raise ProbeBlocked(stage, "proc mount device identity is malformed")


def _validate_runtime_mount(mounts: list[dict[str, Any]], *, path: pathlib.Path,
                            expected_parent_source: tuple[str, str, str] | None = None,
                            candidate_proc_mount: CandidateProcMount | None = None
                            ) -> tuple[dict[str, Any], dict[str, Any]]:
    """Require systemd's exact direct RuntimeDirectory bind as the only /run RW mount.

    systemd v255's ``compile_bind_mounts()`` compiles RuntimeDirectory as a bind
    whose source and destination are both the exact /run/<name> path; the
    namespace code applies that source as a bind mount.  Consequently its
    mountinfo root is the inherited /run mount root plus that direct child name.
    """
    expected_path = pathlib.Path("/run") / SCRATCH_RUNTIME_NAME
    if not isinstance(path, pathlib.Path) or os.fspath(path) != str(expected_path):
        raise ProbeBlocked(
            "scratch-preflight", "writable RuntimeDirectory is not the exact fixed direct /run path")
    runtime_path = str(path)
    runtime_rows = [item for item in mounts if item["mountpoint"] == runtime_path]
    row = runtime_rows[-1] if runtime_rows else None
    effective = _effective_mount_row(mounts, runtime_path)
    parent = _effective_mount_row(mounts, str(path.parent))
    root = _effective_mount_row(mounts, "/")
    if (len(runtime_rows) != 1 or row is None or effective is None or parent is None or root is None
            or row["mountpoint"] != runtime_path
            or effective["mount_id"] != row["mount_id"]):
        raise ProbeBlocked("scratch-preflight", "fixed RuntimeDirectory is not the exact expected mountpoint")

    for ancestor_path, ancestor in (("/", root), ("/run", parent)):
        if "ro" not in ancestor["options"] or "rw" in ancestor["options"]:
            raise ProbeBlocked(
                "scratch-preflight", f"strict systemd policy did not make {ancestor_path} effectively read-only")

    nested_rows = []
    for candidate in mounts:
        mountpoint = candidate["mountpoint"]
        if mountpoint.startswith(runtime_path.rstrip("/") + "/"):
            nested_rows.append(candidate)
        if ((mountpoint == "/run" or mountpoint.startswith("/run/"))
                and mountpoint != runtime_path and "rw" in candidate["options"]):
            raise ProbeBlocked(
                "scratch-preflight", "a broader or unrelated /run mount is writable")

    proc_row: dict[str, Any] | None = None
    if candidate_proc_mount is None:
        if nested_rows:
            raise ProbeBlocked("scratch-preflight", "unexpected nested mount exists below RuntimeDirectory")
    else:
        if (not isinstance(candidate_proc_mount, CandidateProcMount)
                or re.fullmatch(r"namespace-feasibility-[0-9a-f]{32}",
                                candidate_proc_mount.child_name) is None):
            raise ProbeBlocked("scratch-preflight", "candidate proc mount is not under the exact generated child")
        expected_proc_path = str(path / candidate_proc_mount.child_name / "pre-userns-proc")
        if (len(nested_rows) != 1 or nested_rows[0]["mountpoint"] != expected_proc_path):
            raise ProbeBlocked(
                "scratch-preflight", "RuntimeDirectory contains a mount other than the exact candidate proc child")
        proc_row = nested_rows[0]
        _validate_restricted_proc_mount(proc_row, "scratch-preflight")
        if (proc_row["parent_id"] != row["mount_id"]
                or (proc_row["device"], proc_row["root"], proc_row["fstype"], proc_row["source"],
                    proc_row["options"], proc_row["superoptions"], proc_row["optional"])
                != (candidate_proc_mount.device, candidate_proc_mount.root,
                    candidate_proc_mount.fstype, candidate_proc_mount.source,
                    candidate_proc_mount.options, candidate_proc_mount.superoptions,
                    candidate_proc_mount.optional)):
            raise ProbeBlocked(
                "scratch-preflight", "candidate proc mount identity or RuntimeDirectory parent changed")

    if (row["parent_id"] != parent["mount_id"]
            or row["device"] != parent["device"]
            or row["fstype"] != parent["fstype"]
            or row["source"] != parent["source"]):
        raise ProbeBlocked("scratch-preflight", "RuntimeDirectory mount source or parent differs from /run")
    if "rw" not in row["options"] or "ro" in row["options"]:
        raise ProbeBlocked("scratch-preflight", "fixed RuntimeDirectory is not effectively writable")

    parent_mountpoint = pathlib.PurePosixPath(parent["mountpoint"])
    runtime_pure_path = pathlib.PurePosixPath(runtime_path)
    try:
        relative_path = runtime_pure_path.relative_to(parent_mountpoint)
    except ValueError as error:
        raise ProbeBlocked(
            "scratch-preflight", "RuntimeDirectory is not below the inherited /run mount") from error
    parent_root = pathlib.PurePosixPath(parent["root"])
    if not parent_root.is_absolute():
        raise ProbeBlocked("scratch-preflight", "inherited /run mount root is not absolute")
    expected_root = str(parent_root.joinpath(*relative_path.parts))
    if row["root"] != expected_root:
        raise ProbeBlocked(
            "scratch-preflight", "RuntimeDirectory bind root is not its exact source under inherited /run")

    for restrictive in ("nosuid", "nodev", "noexec"):
        if restrictive in parent["options"] and restrictive not in row["options"]:
            raise ProbeBlocked(
                "scratch-preflight", f"RuntimeDirectory mount lost parent restriction: {restrictive}")
    source = (parent["device"], parent["fstype"], parent["source"])
    if expected_parent_source is not None and source != expected_parent_source:
        raise ProbeBlocked("scratch-preflight", "RuntimeDirectory mount identity changed")
    return row, parent


def _check_mount_namespace_private(mounts: list[dict[str, Any]], stage: str) -> None:
    if any(any(item.startswith(("shared:", "master:", "propagate_from:"))
               for item in row["optional"]) for row in mounts):
        raise ProbeBlocked(stage, "a mount still has shared/slave propagation metadata")


def verify_systemd_invocation(*, env: dict[str, str], cgroup: bytes,
                              current_pid: int) -> str:
    """Require this direct process to be the dedicated transient unit's main PID."""
    if env.get(AUTH_ENV) != AUTH_VALUE:
        raise ProbeBlocked("systemd-opt-in", f"{AUTH_ENV} acknowledgement is missing")
    invocation = env.get("INVOCATION_ID", "")
    if re.fullmatch(r"[0-9a-fA-F]{32}", invocation) is None:
        raise ProbeBlocked("systemd-invocation", "systemd INVOCATION_ID is unavailable")
    if env.get("SYSTEMD_EXEC_PID") != str(current_pid):
        raise ProbeBlocked("systemd-invocation", "process is not the direct systemd ExecStart PID")
    try:
        lines = cgroup.decode("ascii").splitlines()
    except UnicodeError as error:
        raise ProbeBlocked("systemd-invocation", "cgroup evidence is not ASCII") from error
    unified = [line.split(":", 2)[2] for line in lines
               if line.startswith("0::") and line.count(":") >= 2]
    if unified != [f"/system.slice/{PROBE_UNIT}"]:
        raise ProbeBlocked("systemd-invocation", "process is not in the dedicated probe service cgroup")
    if env.get("NOTIFY_SOCKET", "") == "":
        raise ProbeBlocked("systemd-invocation", "systemd service notification context is absent")
    return invocation.lower()


def verify_runtime_directory(*, env: dict[str, str], scratch: pathlib.Path) -> None:
    path = scratch.path if isinstance(scratch, ScratchDirectory) else scratch
    if env.get("RUNTIME_DIRECTORY") != str(path):
        raise ProbeBlocked("systemd-invocation", "scratch is not this unit's exact RuntimeDirectory")


def _check_initial_namespace_and_policy(*, env: dict[str, str], current_pid: int) -> dict[str, Any]:
    invocation = verify_systemd_invocation(
        env=env, cgroup=_read_bounded(pathlib.Path("/proc/self/cgroup"), 4096),
        current_pid=current_pid)
    if os.getuid() != 0 or os.geteuid() != 0:
        raise ProbeBlocked("identity-preflight", "probe service must begin with root UID")
    expected_full_map = ((0, 0, 4294967295),)
    uid_map = _parse_id_map(_read_bounded(pathlib.Path("/proc/self/uid_map"), 4096),
                            "identity-preflight")
    gid_map = _parse_id_map(_read_bounded(pathlib.Path("/proc/self/gid_map"), 4096),
                            "identity-preflight")
    if uid_map != expected_full_map or gid_map != expected_full_map:
        raise ProbeBlocked("identity-preflight", "probe must begin in the initial user namespace")

    status = _status_fields(_read_bounded(pathlib.Path("/proc/self/status"), MAX_STATUS))
    caps = {key: _cap_set(status.get(key, ""), key)
            for key in ("CapEff", "CapPrm", "CapInh", "CapBnd", "CapAmb")}
    if caps["CapBnd"] != EXPECTED_CAP_BND:
        raise ProbeBlocked("capability-preflight", "capability bounding set differs from reviewed policy")
    if CAP_SYS_MODULE in caps["CapEff"] or CAP_SYS_MODULE in caps["CapPrm"]:
        raise ProbeBlocked("capability-preflight", "CAP_SYS_MODULE must remain unavailable")
    if not REQUIRED_CAP_EFF.issubset(caps["CapEff"]):
        raise ProbeBlocked("capability-preflight", "required setup capabilities are not effective")
    if caps["CapAmb"]:
        raise ProbeBlocked("capability-preflight", "ambient capabilities must be empty")
    if status.get("NoNewPrivs") != "1":
        raise ProbeBlocked("capability-preflight", "NoNewPrivileges is not effective")
    if pathlib.Path("/proc/self/ns/user").stat().st_ino != pathlib.Path("/proc/1/ns/user").stat().st_ino:
        raise ProbeBlocked("identity-preflight", "service is not in the initial user namespace")

    apparmor = _read_bounded(pathlib.Path("/proc/self/attr/current"), 1024).decode("utf-8", "strict").strip()
    if not apparmor or len(apparmor) > 512:
        raise ProbeBlocked("apparmor-preflight", "AppArmor label is missing or out of bounds")

    # Require the effective service mount topology to already express the
    # systemd kernel-protection policy. These are read-only observations only.
    mounts = parse_mountinfo(_read_bounded(pathlib.Path("/proc/self/mountinfo"), MAX_MOUNTINFO))
    for path in ("/proc/sys", "/proc/sysrq-trigger", "/proc/irq", "/proc/bus", "/sys"):
        row = _effective_mount_row(mounts, path)
        if row is None or "ro" not in row["options"]:
            raise ProbeBlocked("kernel-protection-preflight", f"{path} is not effectively read-only")
    for path in ("/proc/sys/kernel/hostname", "/proc/sysrq-trigger"):
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CLOEXEC | os.O_NONBLOCK)
        except OSError as error:
            if error.errno not in (errno.EROFS, errno.EACCES, errno.EPERM):
                raise ProbeBlocked("kernel-protection-preflight", f"cannot prove {path} non-writable",
                                   error.errno) from error
        else:
            os.close(fd)
            raise ProbeBlocked("kernel-protection-preflight", f"{path} accepts a writable open")
    try:
        cap_last = int(pathlib.Path("/proc/sys/kernel/cap_last_cap").read_text(encoding="ascii").strip())
    except (OSError, UnicodeError, ValueError) as error:
        error_number = error.errno if isinstance(error, OSError) else None
        raise ProbeBlocked("capability-preflight", "cap_last_cap is unavailable read-only", error_number) from error
    if not 0 <= cap_last <= 63:
        raise ProbeBlocked("capability-preflight", "cap_last_cap exceeds the bounded capset ABI")
    kernel = os.uname()
    if (len(kernel.release) > 128
            or re.fullmatch(r"[A-Za-z0-9._+~-]{1,128}", kernel.release) is None
            or len(kernel.machine) > 32
            or re.fullmatch(r"[A-Za-z0-9_+-]{1,32}", kernel.machine) is None):
        raise ProbeBlocked("kernel-preflight", "kernel release or machine identity is malformed")
    initial_userns = os.stat("/proc/self/ns/user").st_ino
    initial_mountns = os.stat("/proc/self/ns/mnt").st_ino
    if os.stat("/proc/self/ns/mnt").st_ino == os.stat("/proc/1/ns/mnt").st_ino:
        raise ProbeBlocked("systemd-invocation", "service mount namespace is not private")
    return {
        "invocation_id": invocation,
        "cap_last_cap": cap_last,
        "apparmor_label": apparmor,
        "cap_bnd": sorted(caps["CapBnd"]),
        "cap_eff": sorted(caps["CapEff"]),
        "sys_module_cap_absent": CAP_SYS_MODULE not in caps["CapBnd"],
        "kernel_release": kernel.release,
        "kernel_machine": kernel.machine,
        "kernel_package_provenance": "not-verified",
        "initial_userns_inode": initial_userns,
        "initial_mountns_inode": initial_mountns,
    }


def _directory_metadata_is_safe(info: os.stat_result | Any, label: str) -> None:
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0
            or stat.S_IMODE(info.st_mode) & 0o022):
        raise ProbeBlocked("scratch-preflight", f"{label} is not a root-owned protected directory")


def _open_directory_at(parent_fd: int, name: str, label: str) -> int:
    try:
        descriptor = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                             dir_fd=parent_fd)
    except OSError as error:
        raise ProbeBlocked("scratch-preflight", f"{label} is unavailable or a symlink",
                           error.errno) from error
    try:
        _directory_metadata_is_safe(os.fstat(descriptor), label)
        entry = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        if (not stat.S_ISDIR(entry.st_mode)
                or (entry.st_dev, entry.st_ino) != (
                    os.fstat(descriptor).st_dev, os.fstat(descriptor).st_ino)):
            raise ProbeBlocked("scratch-preflight", f"{label} changed while being pinned")
        return descriptor
    except Exception:
        os.close(descriptor)
        raise


def _open_directory_at_identity(parent_fd: int, name: str, label: str,
                                expected_identity: tuple[int, int], *,
                                path_only: bool = False) -> int:
    """No-follow lookup pinned to a previously verified root-owned inode."""
    if path_only and not getattr(os, "O_PATH", 0):
        raise ProbeBlocked("scratch-preflight", "O_PATH is required for traversal-only scratch ancestry")
    access_flag = getattr(os, "O_PATH", os.O_RDONLY) if path_only else os.O_RDONLY
    try:
        descriptor = os.open(name, access_flag | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                             dir_fd=parent_fd)
    except OSError as error:
        raise ProbeBlocked("scratch-preflight", f"{label} is unavailable or a symlink",
                           error.errno) from error
    try:
        info = os.fstat(descriptor)
        entry = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        identity = (info.st_dev, info.st_ino)
        if (not stat.S_ISDIR(info.st_mode) or identity != expected_identity
                or (entry.st_dev, entry.st_ino) != expected_identity
                or stat.S_IMODE(info.st_mode) & 0o022):
            raise ProbeBlocked("scratch-preflight", f"{label} no longer matches its root-owned identity")
        return descriptor
    except Exception:
        os.close(descriptor)
        raise


def _mount_id_for_fd(descriptor: int) -> int:
    try:
        fields = _read_bounded(pathlib.Path(f"/proc/self/fdinfo/{descriptor}"), 4096).decode(
            "ascii").splitlines()
        values = [line.split(":", 1)[1].strip() for line in fields
                  if line.startswith("mnt_id:")]
        if len(values) != 1 or not values[0].isdecimal():
            raise ProbeBlocked("scratch-preflight", "directory mount identity is unavailable")
        return int(values[0])
    except UnicodeError as error:
        raise ProbeBlocked("scratch-preflight", "directory mount identity is malformed") from error


def _validate_scratch(path: pathlib.Path, maps: IdentityMaps) -> ScratchDirectory:
    expected = pathlib.Path("/run") / SCRATCH_RUNTIME_NAME
    if not isinstance(path, pathlib.Path) or os.fspath(path) != str(expected):
        raise ProbeBlocked("scratch-preflight", f"scratch must be the exact direct /run/{SCRATCH_RUNTIME_NAME} directory")
    root_fd = run_fd = scratch_fd = -1
    try:
        root_fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        root_info = os.fstat(root_fd)
        _directory_metadata_is_safe(root_info, "/")
        run_fd = _open_directory_at(root_fd, "run", "/run")
        run_info = os.fstat(run_fd)
        scratch_fd = _open_directory_at(run_fd, SCRATCH_RUNTIME_NAME, "RuntimeDirectory")
        runtime_info = os.fstat(scratch_fd)
        if stat.S_IMODE(runtime_info.st_mode) != 0o711:
            raise ProbeBlocked("scratch-preflight", "RuntimeDirectory must be root-owned traversal-only mode 0711")
        if os.listdir(scratch_fd):
            raise ProbeBlocked("scratch-preflight", "RuntimeDirectory must be empty")
        mounts = parse_mountinfo(_read_bounded(
            pathlib.Path("/proc/self/mountinfo"), MAX_MOUNTINFO))
        runtime_mount, parent_mount = _validate_runtime_mount(mounts, path=expected)
        if (_mount_id_for_fd(run_fd) != parent_mount["mount_id"]
                or _mount_id_for_fd(scratch_fd) != runtime_mount["mount_id"]):
            raise ProbeBlocked("scratch-preflight", "RuntimeDirectory descriptors do not match effective mounts")
        info = os.fstat(scratch_fd)
        pinned = ScratchDirectory(
            expected, scratch_fd, info.st_dev, info.st_ino,
            (root_info.st_dev, root_info.st_ino), (run_info.st_dev, run_info.st_ino),
            (parent_mount["device"], parent_mount["fstype"], parent_mount["source"]),
            maps.service_uid, maps.service_gid)
        scratch_fd = -1
        return pinned
    except ProbeBlocked:
        raise
    except OSError as error:
        raise ProbeBlocked("scratch-preflight", "scratch directory could not be safely pinned",
                           error.errno) from error
    finally:
        for descriptor in (scratch_fd, run_fd, root_fd):
            if descriptor >= 0:
                os.close(descriptor)


def _reopen_generated_scratch(*, scratch: ScratchDirectory, child_name: str,
                              expected_identity: tuple[int, int],
                              initial_userns_inode: int, stage: str,
                              candidate_proc_mount: CandidateProcMount | None = None) -> int:
    """Resolve the exact pinned /run tree in the *current* mount namespace.

    A directory FD survives unshare(CLONE_NEWNS), but its path remains attached
    to the old mount tree.  It must therefore never be used as a mount target
    after a namespace transition.  This lookup starts at the new namespace's
    root and pins each fixed, no-follow /run ancestor before checking the
    original device/inode identities.
    """
    expected_runtime = pathlib.Path("/run") / SCRATCH_RUNTIME_NAME
    if (os.fspath(scratch.path) != str(expected_runtime)
            or re.fullmatch(r"namespace-feasibility-[0-9a-f]{32}", child_name) is None
            or (candidate_proc_mount is not None
                and (not isinstance(candidate_proc_mount, CandidateProcMount)
                     or candidate_proc_mount.child_name != child_name))
            or len(expected_identity) != 2
            or any(type(value) is not int or value < 0 for value in expected_identity)
            or scratch.root_identity is None or scratch.run_identity is None
            or scratch.parent_source is None or scratch.service_uid < 0 or scratch.service_gid < 0):
        raise ProbeBlocked(stage, "scratch re-anchor request is outside the exact direct /run tree")

    root_fd = run_fd = runtime_fd = child_fd = proc_fd = -1
    try:
        root_fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        root_info = os.fstat(root_fd)
        in_initial_userns = _current_namespace_inode("user") == initial_userns_inode
        if in_initial_userns:
            _directory_metadata_is_safe(root_info, "/")
            run_fd = _open_directory_at(root_fd, "run", "/run")
            runtime_fd = _open_directory_at(run_fd, SCRATCH_RUNTIME_NAME, "RuntimeDirectory")
        else:
            # In the child userns, host-root-owned ancestors may report the
            # overflow UID. Their root ownership was established by preflight;
            # no-follow lookup plus the retained device/inode chain proves the
            # same ancestry without trusting translated owner fields.
            if ((root_info.st_dev, root_info.st_ino) != scratch.root_identity
                    or not stat.S_ISDIR(root_info.st_mode)
                    or stat.S_IMODE(root_info.st_mode) & 0o022):
                raise ProbeBlocked(stage, "root ancestry identity changed in the child mount namespace")
            run_fd = _open_directory_at_identity(
                root_fd, "run", "/run", scratch.run_identity, path_only=True)
            runtime_fd = _open_directory_at_identity(
                run_fd, SCRATCH_RUNTIME_NAME, "RuntimeDirectory",
                (scratch.device, scratch.inode), path_only=True)
        runtime_info = os.fstat(runtime_fd)
        if ((runtime_info.st_dev, runtime_info.st_ino) != (scratch.device, scratch.inode)
                or (in_initial_userns and runtime_info.st_uid != 0)
                or stat.S_IMODE(runtime_info.st_mode) != 0o711):
            raise ProbeBlocked(stage, "RuntimeDirectory identity or exact direct /run placement changed")
        mounts = parse_mountinfo(_read_bounded(
            pathlib.Path("/proc/self/mountinfo"), MAX_MOUNTINFO))
        runtime_mount, parent_mount = _validate_runtime_mount(
            mounts, path=expected_runtime,
            expected_parent_source=scratch.parent_source,
            candidate_proc_mount=candidate_proc_mount)
        if (_mount_id_for_fd(run_fd) != parent_mount["mount_id"]
                or _mount_id_for_fd(runtime_fd) != runtime_mount["mount_id"]):
            raise ProbeBlocked(stage, "RuntimeDirectory descriptor no longer matches the exact narrow mount")
        child_fd = os.open(
            child_name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
            dir_fd=runtime_fd)
        child_info = os.fstat(child_fd)
        named_info = os.stat(child_name, dir_fd=runtime_fd, follow_symlinks=False)
        child_owner = (scratch.service_uid, scratch.service_gid) if in_initial_userns else (0, 0)
        if (not stat.S_ISDIR(named_info.st_mode)
                or (child_info.st_dev, child_info.st_ino) != expected_identity
                or (named_info.st_dev, named_info.st_ino) != expected_identity
                or (child_info.st_uid, child_info.st_gid) != child_owner
                or stat.S_IMODE(child_info.st_mode) != 0o700
                or _mount_id_for_fd(child_fd) != runtime_mount["mount_id"]):
            raise ProbeBlocked(stage, "generated scratch identity changed during namespace re-anchor")
        if candidate_proc_mount is not None:
            proc_fd = os.open(
                "pre-userns-proc", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=child_fd)
            proc_info = os.fstat(proc_fd)
            proc_named = os.stat("pre-userns-proc", dir_fd=child_fd, follow_symlinks=False)
            proc_mountpoint = str(expected_runtime / child_name / "pre-userns-proc")
            proc_mount = _mount_row(mounts, proc_mountpoint)
            if (proc_mount is None or not stat.S_ISDIR(proc_info.st_mode)
                    or (proc_info.st_dev, proc_info.st_ino) != candidate_proc_mount.inode_identity
                    or (proc_named.st_dev, proc_named.st_ino) != candidate_proc_mount.inode_identity
                    or _mount_id_for_fd(proc_fd) != proc_mount["mount_id"]):
                raise ProbeBlocked(stage, "pre-userns proc mount identity changed during namespace re-anchor")
        result = child_fd
        child_fd = -1
        return result
    except ProbeBlocked:
        raise
    except OSError as error:
        raise ProbeBlocked(stage, "fixed-path scratch re-anchor failed", error.errno) from error
    finally:
        for descriptor in (proc_fd, child_fd, runtime_fd, run_fd, root_fd):
            if descriptor >= 0:
                os.close(descriptor)


def _require_service_uid_unused(service_uid: int) -> None:
    """Refuse to chown private scratch to a UID with an existing live process."""
    try:
        entries = os.listdir("/proc")
    except OSError as error:
        raise ProbeBlocked("service-uid-preflight", "cannot inspect bounded process inventory",
                           error.errno) from error
    if len(entries) > 131072:
        raise ProbeBlocked("service-uid-preflight", "process inventory exceeds the fixed bound")
    for entry in entries:
        if not entry.isdecimal():
            continue
        try:
            status = _status_fields(_read_bounded(pathlib.Path("/proc") / entry / "status", MAX_STATUS))
        except ProbeBlocked as error:
            if error.error_number == errno.ENOENT:
                continue
            raise ProbeBlocked("service-uid-preflight", "cannot audit process identities",
                               error.error_number) from error
        if service_uid in (int(value) for value in status.get("Uid", "").split()):
            raise ProbeBlocked("service-uid-preflight", "mapped service UID already has a live process")


def _libc() -> Any:
    return ctypes.CDLL(None, use_errno=True)


def _unshare(flags: int, stage: str) -> None:
    libc = _libc()
    if libc.unshare(flags) != 0:
        number = ctypes.get_errno()
        raise ProbeBlocked(stage, "unshare was refused", number)


def _mount(source: str | None, target: pathlib.Path, filesystem: str | None,
           flags: int, data: str | None, stage: str) -> None:
    libc = _libc()
    source_arg = None if source is None else os.fsencode(source)
    target_arg = os.fsencode(target)
    fs_arg = None if filesystem is None else os.fsencode(filesystem)
    data_arg = None if data is None else os.fsencode(data)
    if libc.mount(source_arg, target_arg, fs_arg, ctypes.c_ulong(flags), data_arg) != 0:
        number = ctypes.get_errno()
        raise ProbeBlocked(stage, "mount operation was refused", number)


def _umount(target: pathlib.Path, flags: int, stage: str) -> None:
    libc = _libc()
    if libc.umount2(os.fsencode(target), flags) != 0:
        number = ctypes.get_errno()
        raise ProbeBlocked(stage, "unmount operation was refused", number)


def _syscall(number: int, *arguments: Any, stage: str) -> None:
    libc = _libc()
    if libc.syscall(ctypes.c_long(number), *arguments) != 0:
        error_number = ctypes.get_errno()
        raise ProbeBlocked(stage, "syscall was refused", error_number)


def _send_packet(sock: socket.socket, value: dict[str, Any]) -> None:
    data = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")
    if len(data) > MAX_PACKET:
        data = b'{"status":"BLOCKED","stage":"protocol","reason":"packet-too-large"}'
    sock.sendall(data)


def _recv_packet_data(sock: socket.socket, deadline: float, stage: str,
                      *, require_credentials: bool = False
                      ) -> tuple[dict[str, Any], tuple[int, int, int] | None]:
    remaining = deadline - time.monotonic()
    if remaining <= 0 or not select.select([sock], [], [], max(0, remaining))[0]:
        raise ProbeBlocked(stage, "bounded namespace handshake timed out")
    cmsg_cloexec = getattr(socket, "MSG_CMSG_CLOEXEC", None)
    if cmsg_cloexec is None:
        raise ProbeBlocked(stage, "kernel cannot receive control descriptors close-on-exec")
    credential_size = struct.calcsize("=3i")
    ancillary_size = (socket.CMSG_SPACE(credential_size)
                      + socket.CMSG_SPACE(MAX_SCM_RIGHTS_FDS * struct.calcsize("=i")))
    raw, ancillary, flags, _address = sock.recvmsg(MAX_PACKET + 1, ancillary_size, cmsg_cloexec)

    # recvmsg() may install SCM_RIGHTS descriptors even when the payload is
    # malformed or control data is truncated.  Collect and close every complete
    # descriptor before deciding whether any part of the message is acceptable.
    received_fds: list[int] = []
    ancillary_error: str | None = None
    credentials: tuple[int, int, int] | None = None
    credential_count = 0
    rights_received = False
    scm_rights = getattr(socket, "SCM_RIGHTS", -1)
    scm_credentials = getattr(socket, "SCM_CREDENTIALS", -1)
    for level, kind, data in ancillary:
        if level != socket.SOL_SOCKET:
            ancillary_error = ancillary_error or "unknown ancillary message"
            continue
        if kind == scm_rights:
            rights_received = True
            whole_bytes = len(data) - (len(data) % struct.calcsize("=i"))
            received_fds.extend(value[0] for value in struct.iter_unpack("=i", data[:whole_bytes])
                                if value[0] >= 0)
            if whole_bytes != len(data) or len(received_fds) > MAX_SCM_RIGHTS_FDS:
                ancillary_error = ancillary_error or "malformed or excessive SCM_RIGHTS data"
            continue
        if kind == scm_credentials:
            credential_count += 1
            if len(data) != credential_size:
                ancillary_error = ancillary_error or "kernel sender credentials are malformed"
                continue
            parsed = struct.unpack("=3i", data)
            if parsed[0] <= 0 or parsed[1] < 0 or parsed[2] < 0:
                ancillary_error = ancillary_error or "kernel sender credentials are invalid"
            elif credentials is None:
                credentials = parsed
            continue
        ancillary_error = ancillary_error or "unknown ancillary message"

    close_error: OSError | None = None
    for descriptor in received_fds:
        try:
            os.close(descriptor)
        except OSError as error:
            close_error = close_error or error
    if close_error is not None:
        raise ProbeBlocked(stage, "received ancillary descriptor could not be closed", close_error.errno) from close_error
    if rights_received:
        ancillary_error = ancillary_error or "SCM_RIGHTS descriptors are forbidden by this protocol"
    if credential_count > 1:
        ancillary_error = ancillary_error or "duplicate kernel sender credentials"
    if require_credentials and credential_count == 0:
        ancillary_error = ancillary_error or "kernel sender credentials are unavailable"
    if not require_credentials and credential_count:
        ancillary_error = ancillary_error or "unexpected kernel sender credentials"
    if ancillary_error is not None:
        raise ProbeBlocked(stage, ancillary_error)
    if flags & (getattr(socket, "MSG_TRUNC", 0) | getattr(socket, "MSG_CTRUNC", 0)):
        raise ProbeBlocked(stage, "namespace handshake payload or ancillary data was truncated")
    if not raw or len(raw) > MAX_PACKET:
        raise ProbeBlocked(stage, "namespace handshake packet is empty or oversized")
    try:
        result = json.loads(raw)
    except (UnicodeError, json.JSONDecodeError) as error:
        raise ProbeBlocked(stage, "namespace handshake packet is malformed") from error
    if not isinstance(result, dict):
        raise ProbeBlocked(stage, "namespace handshake packet has the wrong shape")
    return result, credentials


def _recv_packet(sock: socket.socket, deadline: float, stage: str) -> dict[str, Any]:
    return _recv_packet_data(sock, deadline, stage)[0]


def _recv_packet_with_credentials(sock: socket.socket, deadline: float, stage: str
                                  ) -> tuple[dict[str, Any], tuple[int, int, int]]:
    packet, credentials = _recv_packet_data(
        sock, deadline, stage, require_credentials=True)
    assert credentials is not None
    return packet, credentials


def _verify_sender_credentials(credentials: tuple[int, int, int], *, pid: int,
                               uid: int, gid: int, stage: str) -> None:
    if credentials != (pid, uid, gid):
        raise ProbeBlocked(stage, "kernel sender credentials do not match the retained PID1 identity")


def _waitpid_bounded(pid: int, deadline: float, stage: str) -> int:
    while True:
        try:
            waited, status = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            raise ProbeBlocked(stage, "child process was already reaped")
        if waited:
            return status
        if time.monotonic() >= deadline:
            raise ProbeBlocked(stage, "child process did not exit within bounded cleanup")
        time.sleep(0.01)


def _kill_and_reap(pid: int, stage: str, timeout: float = 2.0) -> int:
    try:
        os.kill(pid, signal.SIGKILL)
    except OSError as error:
        if error.errno != errno.ESRCH:
            raise ProbeBlocked(stage, "could not signal owned namespace child", error.errno) from error
    return _waitpid_bounded(pid, time.monotonic() + timeout, stage)


def _write_map(path: pathlib.Path, value: str, stage: str) -> None:
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CLOEXEC)
        try:
            data = value.encode("ascii")
            written = os.write(fd, data)
            if written != len(data):
                raise ProbeBlocked(stage, "parent-written identity map was short")
        finally:
            os.close(fd)
    except ProbeBlocked:
        raise
    except OSError as error:
        raise ProbeBlocked(stage, "parent could not write the exact identity map", error.errno) from error


def _read_map(path: pathlib.Path, stage: str) -> bytes:
    try:
        with path.open("rb") as stream:
            value = stream.read(4097)
    except OSError as error:
        raise ProbeBlocked(stage, "identity map could not be read back", error.errno) from error
    if len(value) > 4096:
        raise ProbeBlocked(stage, "identity map exceeded the fixed bound")
    return value


def _namespace_owner_inode(name: str, stage: str) -> int:
    return _namespace_owner_inode_path(pathlib.Path(f"/proc/self/ns/{name}"), name, stage)


def _namespace_owner_inode_fd(descriptor: int, name: str, stage: str) -> int:
    owner = int(_libc().ioctl(descriptor, NS_GET_USERNS, 0))
    if owner < 0:
        number = ctypes.get_errno()
        raise ProbeBlocked(stage, f"NS_GET_USERNS failed for {name}", number)
    try:
        return os.fstat(owner).st_ino
    except OSError as error:
        raise ProbeBlocked(stage, f"namespace owner is unavailable for {name}", error.errno) from error
    finally:
        os.close(owner)


def _namespace_owner_inode_path(path: pathlib.Path, name: str, stage: str) -> int:
    descriptor = -1
    owner = -1
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
        owner = int(_libc().ioctl(descriptor, NS_GET_USERNS, 0))
        if owner < 0:
            number = ctypes.get_errno()
            raise ProbeBlocked(stage, f"NS_GET_USERNS failed for {name}", number)
        return os.fstat(owner).st_ino
    except ProbeBlocked:
        raise
    except OSError as error:
        raise ProbeBlocked(stage, f"namespace ownership is unavailable for {name}", error.errno) from error
    finally:
        if owner >= 0:
            os.close(owner)
        if descriptor >= 0:
            os.close(descriptor)


def _current_namespace_inode(name: str) -> int:
    try:
        return os.stat(f"/proc/self/ns/{name}").st_ino
    except OSError as error:
        raise ProbeBlocked("namespace-evidence", f"namespace ID unavailable: {name}", error.errno) from error


def _pidfd_exited(pidfd: int) -> bool:
    poller = select.poll()
    poller.register(pidfd, select.POLLIN | select.POLLHUP | select.POLLERR)
    return bool(poller.poll(0))


def _capture_child_pid_namespace_proof(pid: int, *, initial_userns_inode: int,
                                       reported_inode: int) -> PidNamespaceProof:
    """Pin PID1's namespace and process before the child enters its userns."""
    pidfd = namespace_fd = -1
    pidfd_open = getattr(os, "pidfd_open", None)
    if pidfd_open is None:
        raise ProbeBlocked("pid-namespace-parent-proof", "pidfd_open is unavailable")
    try:
        pidfd = pidfd_open(pid, 0)
        if _pidfd_exited(pidfd):
            raise ProbeBlocked("pid-namespace-parent-proof", "PID1 exited before namespace proof")
        path = pathlib.Path("/proc") / str(pid) / "ns/pid"
        namespace_fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
        namespace_inode = os.fstat(namespace_fd).st_ino
        owner_inode = _namespace_owner_inode_fd(
            namespace_fd, "pid", "pid-namespace-parent-owner-audit")
        if (type(reported_inode) is not int or reported_inode != namespace_inode
                or owner_inode != initial_userns_inode or _pidfd_exited(pidfd)):
            raise ProbeBlocked("pid-namespace-parent-proof",
                               "retained PID namespace inode/owner/process proof did not match")
        proof = PidNamespaceProof(
            pid, namespace_fd, pidfd, namespace_inode, owner_inode)
        namespace_fd = pidfd = -1
        return proof
    except ProbeBlocked:
        raise
    except OSError as error:
        raise ProbeBlocked("pid-namespace-parent-proof",
                           "child PID namespace FD or pidfd is unavailable", error.errno) from error
    finally:
        for descriptor in (namespace_fd, pidfd):
            if descriptor >= 0:
                os.close(descriptor)


def _verify_child_pid_namespace_binding(proof: PidNamespaceProof, *, pid: int,
                                        initial_userns_inode: int) -> None:
    """Verify the retained immutable namespace FD, not mutable /proc/PID state.

    Linux cannot move the calling task into another PID namespace: setns(pid)
    selects the PID namespace for subsequently created children, and
    unshare(CLONE_NEWPID) likewise affects only subsequent children. This PID1
    path performs neither operation, so the retained namespace FD remains the
    exact active namespace for the pidfd-bound process. The pidfd remains a
    stable process handle across PID reuse and binds the later wait/reap; its
    becoming readable after the credential-bound PASS packet is a valid exit
    race, not loss of identity.
    """
    if (proof.pid != pid or proof.namespace_fd < 0 or proof.pidfd < 0
            or proof.owner_userns_inode != initial_userns_inode):
        raise ProbeBlocked("pid-namespace-parent-proof", "retained PID namespace/process proof is incomplete")
    try:
        namespace_inode = os.fstat(proof.namespace_fd).st_ino
    except OSError as error:
        raise ProbeBlocked("pid-namespace-parent-proof", "retained PID namespace FD is unavailable",
                           error.errno) from error
    owner_inode = _namespace_owner_inode_fd(
        proof.namespace_fd, "pid", "pid-namespace-parent-owner-audit")
    if namespace_inode != proof.pid_namespace_inode or owner_inode != initial_userns_inode:
        raise ProbeBlocked("pid-namespace-parent-proof",
                           "retained PID namespace identity changed before result")


def _namespace_evidence_before_drop(initial_userns_inode: int,
                                    parent_pid_namespace_inode: int) -> dict[str, int]:
    """Collect child-owned namespace evidence; ancestor PID ownership is parent-proved."""
    evidence = {
        "pid": _current_namespace_inode("pid"),
        "mnt": _current_namespace_inode("mnt"),
        "net": _current_namespace_inode("net"),
        "user": _current_namespace_inode("user"),
        "mnt_owner_userns": _namespace_owner_inode("mnt", "namespace-owner-audit"),
        "net_owner_userns": _namespace_owner_inode("net", "namespace-owner-audit"),
    }
    if evidence["pid"] != parent_pid_namespace_inode:
        raise ProbeBlocked("pid-namespace-parent-proof",
                           "child PID namespace differs from the parent-proved namespace")
    if evidence["user"] == initial_userns_inode:
        raise ProbeBlocked("namespace-owner-audit", "child did not enter its mapped user namespace")
    if evidence["mnt_owner_userns"] != evidence["user"] or evidence["net_owner_userns"] != evidence["user"]:
        raise ProbeBlocked("namespace-owner-audit", "child mount/network namespace ownership is incorrect")
    return evidence


def _make_private(stage: str) -> list[dict[str, Any]]:
    _mount(None, pathlib.Path("/"), None, MS_REC | MS_PRIVATE, None, stage)
    mounts = parse_mountinfo(_read_bounded(pathlib.Path("/proc/self/mountinfo"), MAX_MOUNTINFO))
    _check_mount_namespace_private(mounts, stage)
    return mounts


def _initialize_worker_namespaces(ledger: StageLedger,
                                 reanchor_scratch: Callable[[], Any] | None = None) -> None:
    """Actual candidate sequence used by the worker before the PID1 fork."""
    ledger.perform("pid_namespace_created", lambda: _unshare(CLONE_NEWPID, "pid-namespace"))

    def create_mount_namespace() -> None:
        _unshare(CLONE_NEWNS, "initial-mount-namespace")
        if reanchor_scratch is not None:
            reanchor_scratch()

    ledger.perform("mount_namespace_created", create_mount_namespace)
    ledger.perform("initial_mount_propagation_private",
                   lambda: _make_private("initial-mount-propagation"))


def _mount_proc_before_userns(ledger: StageLedger,
                              proc_stage: pathlib.Path,
                              proc_display: pathlib.Path) -> dict[str, Any]:
    """Mount and audit candidate proc while PID1 is still in the initial userns."""
    def mount_and_check() -> dict[str, Any]:
        _mount("proc", proc_stage, "proc", PROC_MOUNT_FLAGS, PROC_RESTRICTED_OPTIONS,
               "pre-userns-proc-mount")
        return _check_proc_mount(proc_stage, stage="pre-userns-proc-audit",
                                 mountpoint=str(proc_display))

    return ledger.perform("pre_userns_proc_mounted", mount_and_check)


def _record_parent_pid_namespace_proof(ledger: StageLedger, *, response: dict[str, Any],
                                       current_pid_inode: int,
                                       initial_userns_inode: int) -> dict[str, int]:
    proof = response.get("pid_namespace_proof")
    def verify_parent_proof() -> None:
        if (response.get("kind") != "pidns-proved"
                or not isinstance(proof, dict)
                or proof.get("pid_namespace_inode") != current_pid_inode
                or proof.get("owner_userns_inode") != initial_userns_inode):
            raise ProbeBlocked("identity-map-handshake", "parent PID namespace proof is missing or mismatched")

    ledger.perform("pid_namespace_parent_owner_verified", verify_parent_proof)
    return proof


def _require_packet_kind(packet: dict[str, Any], expected: str) -> None:
    if packet.get("kind") != expected:
        raise ProbeBlocked("identity-map-handshake", f"parent did not confirm {expected}")


def _blocked_child_result(packet: dict[str, Any], stage: str) -> dict[str, Any]:
    if packet.get("status") != "BLOCKED" or not isinstance(packet.get("evidence"), dict):
        raise ProbeBlocked(stage, "child failure packet cannot assert PASS or malformed evidence")
    return {"status": "BLOCKED", "evidence": packet["evidence"]}


def _create_child_owned_namespaces(ledger: StageLedger,
                                   reanchor_scratch: Callable[[], Any] | None = None) -> None:
    """Actual mapped-child mount/network namespace operations in candidate order."""
    def create_mount() -> None:
        _unshare(CLONE_NEWNS, "child-mount-namespace")
        if reanchor_scratch is not None:
            reanchor_scratch()
        if _namespace_owner_inode("mnt", "child-mount-namespace-owner") != _current_namespace_inode("user"):
            raise ProbeBlocked("child-mount-namespace-owner", "child mount namespace has the wrong owner")

    def create_network() -> None:
        _unshare(CLONE_NEWNET, "child-network-namespace")
        if _namespace_owner_inode("net", "child-network-namespace-owner") != _current_namespace_inode("user"):
            raise ProbeBlocked("child-network-namespace-owner", "child network namespace has the wrong owner")

    ledger.perform("child_mount_namespace_created", create_mount)
    ledger.perform("child_network_namespace_created", create_network)
    ledger.perform("child_mount_propagation_private",
                   lambda: _make_private("child-mount-propagation"))


def _mapped_child_namespace_protocol(
        ledger: StageLedger, *, response: dict[str, Any],
        pid_namespace_proof: dict[str, int], verify_maps: Callable[[], Any],
        restore_identity: Callable[[], Any],
        verify_parent_identity: Callable[[], Any],
        reanchor_scratch: Callable[[], Any] | None = None) -> dict[str, int]:
    """Shared, observable map -> identity -> child namespace protocol."""
    ledger.perform("uid_gid_maps_parent_written",
                   lambda: _require_packet_kind(response, "maps-written"))
    verify_maps()
    ledger.perform("child_identity_restored", restore_identity)
    ledger.perform("child_identity_parent_verified", verify_parent_identity)
    _create_child_owned_namespaces(ledger, reanchor_scratch)
    return pid_namespace_proof


@dataclass(frozen=True)
class ChildProtocolOperations:
    """Injectable kernel/socket boundary for the real PID1 handshake order."""

    mount_proc: Callable[..., dict[str, Any]]
    create_userns: Callable[[StageLedger], Any]
    current_pid_inode: Callable[[], int]
    send: Callable[..., Any]
    receive: Callable[..., dict[str, Any]]
    read_map: Callable[..., bytes]
    verify_map: Callable[..., Any]
    map_namespace_protocol: Callable[..., dict[str, int]]


def _default_child_protocol_operations() -> ChildProtocolOperations:
    return ChildProtocolOperations(
        mount_proc=_mount_proc_before_userns,
        create_userns=lambda ledger: ledger.perform(
            "user_namespace_created", lambda: _unshare(CLONE_NEWUSER, "user-namespace")),
        current_pid_inode=lambda: _current_namespace_inode("pid"),
        send=_send_packet,
        receive=_recv_packet,
        read_map=_read_map,
        verify_map=_verify_map_readback,
        map_namespace_protocol=_mapped_child_namespace_protocol,
    )


def _run_child_identity_protocol(
        *, operations: ChildProtocolOperations, ledger: StageLedger,
        control: socket.socket, deadline: float, maps: IdentityMaps,
        initial_userns_inode: int, proc_stage: pathlib.Path,
        proc_display: pathlib.Path, restore_identity: Callable[[], Any],
        reanchor_scratch: Callable[[], Any]) -> tuple[dict[str, Any], dict[str, int]]:
    """Execute proc -> parent PID proof -> userns -> maps -> mapped identity."""
    proc_evidence = operations.mount_proc(ledger, proc_stage, proc_display)
    operations.send(control, {
        "kind": "pidns-ready", "pid_namespace_inode": operations.current_pid_inode(),
    })
    proof_response = operations.receive(control, deadline, "pid-namespace-proof-handshake")
    pid_namespace_proof = _record_parent_pid_namespace_proof(
        ledger, response=proof_response, current_pid_inode=operations.current_pid_inode(),
        initial_userns_inode=initial_userns_inode)
    operations.create_userns(ledger)
    operations.send(control, {"kind": "userns-ready"})
    response = operations.receive(control, deadline, "identity-map-handshake")

    def verify_maps() -> None:
        operations.verify_map(
            operations.read_map(pathlib.Path("/proc/self/uid_map"), "identity-map-readback"),
            maps.uid_map, kind="UID", stage="identity-map-readback")
        operations.verify_map(
            operations.read_map(pathlib.Path("/proc/self/gid_map"), "identity-map-readback"),
            maps.gid_map, kind="GID", stage="identity-map-readback")

    def restore_and_report() -> None:
        restore_identity()
        operations.send(control, {"kind": "mapped-ready"})

    def verify_parent_identity() -> None:
        confirmation = operations.receive(control, deadline, "mapped-identity-handshake")
        if confirmation.get("kind") != "continue":
            raise ProbeBlocked("mapped-identity-handshake",
                               "parent could not verify mapped PID1 identity")

    proof = operations.map_namespace_protocol(
        ledger, response=response, pid_namespace_proof=pid_namespace_proof,
        verify_maps=verify_maps,
        restore_identity=restore_and_report,
        verify_parent_identity=verify_parent_identity,
        reanchor_scratch=reanchor_scratch)
    return proc_evidence, proof


def _read_proc_status(proc_root: pathlib.Path) -> dict[str, str]:
    return _status_fields(_read_bounded(proc_root / "self/status", MAX_STATUS))


def _check_proc_mount(path: pathlib.Path, *, stage: str, expected_pid: str = "1",
                      mountpoint: str | None = None) -> dict[str, Any]:
    mounts = parse_mountinfo(_read_bounded(path / "self/mountinfo", MAX_MOUNTINFO))
    row = _mount_row(mounts, mountpoint or str(path))
    _validate_restricted_proc_mount(row, stage)
    status = _read_proc_status(path)
    nspid = status.get("NSpid", "").split()
    if status.get("Pid") != expected_pid or not nspid or nspid[-1] != expected_pid:
        raise ProbeBlocked(stage, "proc view does not identify this PID-namespace init")
    return {"proc_fstype": row["fstype"], "proc_flags": sorted(row["options"]),
            "pid": status.get("Pid"), "nspid": nspid}


def _capture_candidate_proc_mount(*, scratch: ScratchDirectory, child_name: str,
                                  scratch_fd: int) -> CandidateProcMount:
    """Retain inode and mountinfo identity after the audited pre-userns mount."""
    if (scratch.parent_source is None
            or re.fullmatch(r"namespace-feasibility-[0-9a-f]{32}", child_name) is None):
        raise ProbeBlocked("pre-userns-proc-audit", "candidate proc mount is outside the fixed generated child")
    expected_path = str(scratch.path / child_name / "pre-userns-proc")
    mounts = parse_mountinfo(_read_bounded(pathlib.Path("/proc/self/mountinfo"), MAX_MOUNTINFO))
    row = _mount_row(mounts, expected_path)
    _validate_restricted_proc_mount(row, "pre-userns-proc-audit")
    proc_fd = -1
    try:
        proc_fd = os.open("pre-userns-proc", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                          | os.O_CLOEXEC, dir_fd=scratch_fd)
        info = os.fstat(proc_fd)
        if not stat.S_ISDIR(info.st_mode):
            raise ProbeBlocked("pre-userns-proc-audit", "candidate proc mount root is not a directory")
        device = f"{os.major(info.st_dev)}:{os.minor(info.st_dev)}"
        if device != row["device"] or _mount_id_for_fd(proc_fd) != row["mount_id"]:
            raise ProbeBlocked("pre-userns-proc-audit", "candidate proc path does not match its mountinfo row")
        identity = CandidateProcMount(
            child_name, row["device"], row["root"], row["fstype"], row["source"],
            row["options"], row["superoptions"], row["optional"],
            (info.st_dev, info.st_ino))
        _validate_runtime_mount(
            mounts, path=scratch.path, expected_parent_source=scratch.parent_source,
            candidate_proc_mount=identity)
        return identity
    except ProbeBlocked:
        raise
    except OSError as error:
        raise ProbeBlocked("pre-userns-proc-audit", "candidate proc mount identity is unavailable",
                           error.errno) from error
    finally:
        if proc_fd >= 0:
            os.close(proc_fd)


def _fd_numbers() -> list[int]:
    directory_fd = -1
    try:
        directory_fd = os.open("/proc/self/fd", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        # os.listdir(fd) may transiently fdopendir(dup(fd)); that duplicate is
        # already closed when listdir returns.  Filter every candidate through
        # fstat so its short-lived number cannot poison the final inventory.
        candidates = sorted({int(name) for name in os.listdir(directory_fd)
                             if name.isdecimal() and int(name) != directory_fd})
        live: list[int] = []
        for descriptor in candidates:
            try:
                os.fstat(descriptor)
            except OSError as error:
                if error.errno == errno.EBADF:
                    continue
                raise ProbeBlocked(
                    "descriptor-audit", "cannot verify a candidate process descriptor", error.errno) from error
            live.append(descriptor)
        return live
    except ProbeBlocked:
        raise
    except OSError as error:
        raise ProbeBlocked("descriptor-audit", "cannot inspect process descriptor table", error.errno) from error
    finally:
        if directory_fd >= 0:
            os.close(directory_fd)


def _close_except(keep: set[int]) -> None:
    for descriptor in _fd_numbers():
        if descriptor not in keep:
            try:
                os.close(descriptor)
            except OSError as error:
                if error.errno != errno.EBADF:
                    raise ProbeBlocked("descriptor-audit", "could not close inherited descriptor",
                                       error.errno) from error


def _mount_readonly_bind(path: pathlib.Path, stage: str) -> None:
    _mount(str(path), path, None, MS_BIND | MS_REC, None, stage)
    flags = MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC
    _mount(None, path, None, flags, None, stage)


def _fd_path(descriptor: int) -> pathlib.Path:
    return pathlib.Path(f"/proc/self/fd/{descriptor}")


def _mkdir_openat(parent_fd: int, name: str, mode: int, stage: str) -> int:
    try:
        os.mkdir(name, mode=mode, dir_fd=parent_fd)
        return os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                       dir_fd=parent_fd)
    except OSError as error:
        raise ProbeBlocked(stage, "descriptor-relative directory creation failed", error.errno) from error


def _create_mask_sources(mask_dir_fd: int, base: pathlib.Path) -> dict[str, pathlib.Path]:
    sources: dict[str, pathlib.Path] = {}
    for name, kind in PROC_MASK_PATHS:
        source = base / "masks" / name
        try:
            if kind == "dir":
                fd = _mkdir_openat(mask_dir_fd, name, 0, "scratch-setup")
            else:
                fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                             | os.O_CLOEXEC, 0, dir_fd=mask_dir_fd)
            try:
                os.fchmod(fd, 0)
            finally:
                os.close(fd)
        except OSError as error:
            raise ProbeBlocked("scratch-setup", "could not create an inaccessible proc mask", error.errno) from error
        sources[name] = source
    return sources


def _mask_proc_paths(proc_target: pathlib.Path, sources: dict[str, pathlib.Path],
                     stage_data: dict[str, Any]) -> None:
    for name, kind in PROC_MASK_PATHS:
        target = proc_target / name
        try:
            target_info = os.lstat(target)
        except FileNotFoundError:
            stage_data.setdefault("proc_masks_absent", []).append(name)
            continue
        except OSError as error:
            raise ProbeBlocked("proc-restrictions", f"cannot inspect /proc/{name}", error.errno) from error
        expected_directory = kind == "dir"
        if stat.S_ISDIR(target_info.st_mode) != expected_directory:
            raise ProbeBlocked("proc-restrictions", f"unexpected object type at /proc/{name}")
        _mount(str(sources[name]), target, None, MS_BIND, None, "proc-restrictions")
        flags = MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC
        _mount(None, target, None, flags, None, "proc-restrictions")
        stage_data.setdefault("proc_masks_applied", []).append(name)


def _parse_mnt_flags(mounts: list[dict[str, Any]], path: str) -> frozenset[str]:
    row = _effective_mount_row(mounts, path)
    if row is None:
        raise ProbeBlocked("final-mount-audit", f"no mount covers {path}")
    return row["options"]


def _check_write_open_refused(path: str, *, stage: str) -> int:
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError as error:
        if error.errno not in (errno.EROFS, errno.EACCES, errno.EPERM):
            raise ProbeBlocked(stage, f"cannot prove path non-writable: {path}", error.errno) from error
        return error.errno
    else:
        os.close(fd)
        raise ProbeBlocked(stage, f"writable open unexpectedly succeeded: {path}")


def _drop_capabilities_to_daemon_set(cap_last: int) -> None:
    libc = _libc()
    # Mirror the production daemon's already-reviewed capability set. In
    # particular, CAP_SYS_ADMIN and setup-only caps must not survive.
    for capability in range(cap_last + 1):
        present = libc.prctl(PR_CAPBSET_READ, capability, 0, 0, 0)
        if present < 0:
            number = ctypes.get_errno()
            raise ProbeBlocked("capability-drop", "cannot inspect capability bounding set", number)
        if (present and capability not in DAEMON_CAPS
                and libc.prctl(PR_CAPBSET_DROP, capability, 0, 0, 0) != 0):
            number = ctypes.get_errno()
            raise ProbeBlocked("capability-drop", "cannot drop capability bounding bit", number)
    if libc.prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) != 0:
        number = ctypes.get_errno()
        raise ProbeBlocked("capability-drop", "cannot clear ambient capabilities", number)
    header = (ctypes.c_uint32 * 2)(CAP_HEADER_VERSION_3, 0)
    data_type = ctypes.c_uint32 * 6
    data = data_type(0, 0, 0, 0, 0, 0)
    for capability in DAEMON_CAPS:
        word, bit = divmod(capability, 32)
        base = word * 3
        data[base] |= 1 << bit  # effective
        data[base + 1] |= 1 << bit  # permitted
    if libc.capset(header, data) != 0:
        number = ctypes.get_errno()
        raise ProbeBlocked("capability-drop", "capset could not clear effective/permitted/inheritable sets", number)


def _set_nnp() -> None:
    if _libc().prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        number = ctypes.get_errno()
        raise ProbeBlocked("no-new-privileges", "PR_SET_NO_NEW_PRIVS was refused", number)


def _verify_final_caps() -> dict[str, Any]:
    status = _status_fields(_read_bounded(pathlib.Path("/proc/self/status"), MAX_STATUS))
    caps = {key: _cap_set(status.get(key, ""), key)
            for key in ("CapEff", "CapPrm", "CapInh", "CapBnd", "CapAmb")}
    if (caps["CapEff"] != DAEMON_CAPS or caps["CapPrm"] != DAEMON_CAPS
            or caps["CapInh"] or caps["CapBnd"] != DAEMON_CAPS or caps["CapAmb"]):
        raise ProbeBlocked("final-capability-audit", "final capability sets differ from the reviewed daemon set")
    if status.get("NoNewPrivs") != "1":
        raise ProbeBlocked("final-capability-audit", "NoNewPrivs is not set in the final root")
    return {"cap_eff": sorted(DAEMON_CAPS), "cap_prm": sorted(DAEMON_CAPS),
            "cap_inh": [], "cap_bnd": sorted(DAEMON_CAPS),
            "cap_amb": [], "no_new_privs": True}


def _final_audit(*, scratch_path: pathlib.Path, expected_identity: tuple[int, int],
                 maps: IdentityMaps, namespace_evidence: dict[str, int],
                 initial_apparmor: str,
                 report_fd: int, apparmor_before: str, cap_last: int,
                 evidence: dict[str, Any]) -> dict[str, Any]:
    if pathlib.Path("/").stat().st_ino != pathlib.Path("/proc/1/root").stat().st_ino:
        raise ProbeBlocked("pivot-audit", "PID1 root is not the new namespace root")
    if os.readlink("/proc/1/root") != "/":
        raise ProbeBlocked("pivot-audit", "PID1 root path is not the new root")
    if tuple(sorted(os.listdir("/"))) != FINAL_ROOT_ENTRIES:
        raise ProbeBlocked("pivot-audit", "minimal root contains unexpected entries")
    parent_fd = os.open("..", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    root_fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        if (os.fstat(parent_fd).st_dev, os.fstat(parent_fd).st_ino) != (
                os.fstat(root_fd).st_dev, os.fstat(root_fd).st_ino):
            raise ProbeBlocked("pivot-audit", "old root remains reachable through dot-dot")
    finally:
        os.close(parent_fd)
        os.close(root_fd)

    mounts = parse_mountinfo(_read_bounded(pathlib.Path("/proc/self/mountinfo"), MAX_MOUNTINFO))
    _check_mount_namespace_private(mounts, "final-mount-audit")
    scratch_prefix = str(scratch_path).rstrip("/")
    if any(row["mountpoint"] == scratch_prefix
           or row["mountpoint"].startswith(scratch_prefix + "/") for row in mounts):
        raise ProbeBlocked("pivot-audit", "old-root scratch mounts remain visible after detach")
    if any(row["mountpoint"] == "/sys" or row["mountpoint"].startswith("/sys/") for row in mounts):
        raise ProbeBlocked("final-mount-audit", "/sys is mounted into the minimal root")
    if os.listdir("/sys"):
        raise ProbeBlocked("final-mount-audit", "minimal-root /sys is not empty")
    proc_flags = _parse_mnt_flags(mounts, "/proc")
    if not {"ro", "nosuid", "nodev", "noexec"}.issubset(proc_flags):
        raise ProbeBlocked("final-mount-audit", "final proc mount lost restrictive flags")
    for subpath in ("/proc/sys", "/proc/sysrq-trigger", "/proc/irq", "/proc/bus"):
        if "ro" not in _parse_mnt_flags(mounts, subpath):
            raise ProbeBlocked("final-mount-audit", f"{subpath} is not read-only")
    workspace_mount = _effective_mount_row(mounts, "/workspace")
    if (workspace_mount is None or workspace_mount["mountpoint"] != "/workspace"
            or "rw" not in workspace_mount["options"]):
        raise ProbeBlocked("workspace-audit", "synthetic workspace bind is not writable as in production")
    tunable_errno = _check_write_open_refused(
        "/proc/sys/kernel/hostname", stage="final-kernel-path-audit")
    sysrq_errno = _check_write_open_refused(
        "/proc/sysrq-trigger", stage="final-kernel-path-audit")
    cap_last_read = int(pathlib.Path("/proc/sys/kernel/cap_last_cap").read_text(encoding="ascii").strip())
    if cap_last_read != cap_last:
        raise ProbeBlocked("final-kernel-path-audit", "cap_last_cap changed across namespace setup")

    for name, _kind in PROC_MASK_PATHS:
        target = pathlib.Path("/proc") / name
        try:
            info = os.lstat(target)
        except FileNotFoundError:
            continue
        if name in evidence.get("proc_masks_applied", []):
            if info.st_mode & 0o777:
                raise ProbeBlocked("final-proc-mask-audit", f"/proc/{name} mask is not mode 000")
            try:
                if stat.S_ISDIR(info.st_mode):
                    os.listdir(target)
                else:
                    os.open(target, os.O_RDONLY | os.O_CLOEXEC)
            except OSError as error:
                if error.errno not in (errno.EACCES, errno.EPERM):
                    raise ProbeBlocked("final-proc-mask-audit", f"/proc/{name} mask is not inaccessible",
                                       error.errno) from error
            else:
                raise ProbeBlocked("final-proc-mask-audit", f"/proc/{name} mask remained accessible")

    status = _read_proc_status(pathlib.Path("/proc"))
    if os.getpid() != 1 or status.get("Pid") != "1" or status.get("NSpid", "").split()[-1:] != ["1"]:
        raise ProbeBlocked("final-pid-audit", "target is not PID 1 in its proc view")
    uid_map = _read_bounded(pathlib.Path("/proc/self/uid_map"), 4096)
    gid_map = _read_bounded(pathlib.Path("/proc/self/gid_map"), 4096)
    uid_rows = _verify_map_readback(uid_map, maps.uid_map, kind="UID", stage="final-map-audit")
    gid_rows = _verify_map_readback(gid_map, maps.gid_map, kind="GID", stage="final-map-audit")
    workspace_info = os.stat("/workspace")
    if (workspace_info.st_dev, workspace_info.st_ino) != expected_identity:
        raise ProbeBlocked("workspace-audit", "synthetic workspace inode changed across bind")
    if workspace_info.st_uid != 1000 or workspace_info.st_gid != 1000:
        raise ProbeBlocked("workspace-audit", "synthetic workspace did not map to namespace ID 1000")
    try:
        marker = os.open("/workspace/probe-marker", os.O_RDONLY | os.O_CLOEXEC)
        os.close(marker)
    except OSError as error:
        raise ProbeBlocked("workspace-audit", "synthetic workspace marker is unavailable", error.errno) from error

    apparmor_after = _read_bounded(pathlib.Path("/proc/self/attr/current"), 1024).decode("utf-8", "strict").strip()
    if apparmor_after != apparmor_before or apparmor_before != initial_apparmor:
        raise ProbeBlocked("apparmor-audit", "AppArmor label changed during the candidate setup")
    for name in ("pid", "mnt", "net", "user"):
        if _current_namespace_inode(name) != namespace_evidence[name]:
            raise ProbeBlocked("namespace-owner-audit", f"{name} namespace changed after ownership audit")
    cap_evidence = _verify_final_caps()
    if any(CAP_SYS_ADMIN in caps for caps in (
            _cap_set(_status_fields(_read_bounded(pathlib.Path("/proc/self/status"), MAX_STATUS)).get(key, ""), key)
            for key in ("CapEff", "CapPrm", "CapInh", "CapBnd", "CapAmb"))):
        raise ProbeBlocked("final-capability-audit", "CAP_SYS_ADMIN remains in an exec-relevant set")

    # Close every inherited service/host descriptor. The one bounded report
    # socket is checked now, used exactly once, and immediately closed.
    _close_except({report_fd})
    descriptors = _fd_numbers()
    if descriptors != [report_fd]:
        raise ProbeBlocked("descriptor-audit", "non-report descriptors survived the final close")
    descriptor_target = os.readlink(f"/proc/self/fd/{report_fd}")
    if not descriptor_target.startswith("socket:"):
        raise ProbeBlocked("descriptor-audit", "report descriptor is not the private control socket")
    evidence.update({
        "pid": 1,
        "nspid": status.get("NSpid", "").split(),
        "uid_map": [" ".join(str(value) for value in row) for row in uid_rows],
        "gid_map": [" ".join(str(value) for value in row) for row in gid_rows],
        "proc_flags": sorted(proc_flags),
        "synthetic_workspace_bind_rw": True,
        "kernel_write_open_errno": tunable_errno,
        "sysrq_write_open_errno": sysrq_errno,
        "sys_mount_absent": True,
        "old_root_detached": True,
        "dotdot_is_new_root": True,
        "workspace_device_inode": [workspace_info.st_dev, workspace_info.st_ino],
        "apparmor_label_unchanged": True,
        "namespace_ids": namespace_evidence,
        "capabilities": cap_evidence,
        "exec_attempted": False,
        "daemon_started": False,
        "remaining_fds_before_report": descriptors,
        "report_fd_closed_after_send": True,
        "host_descriptors_and_namespace_handles_closed": True,
        "module_syscall_filter_not_exercised": True,
    })
    return evidence


def _validate_pass_evidence(evidence: dict[str, Any], *, maps: IdentityMaps,
                            preflight: dict[str, Any]) -> None:
    """Reject PASS packets unless all independently bound evidence is present."""
    if not isinstance(evidence, dict) or evidence.get("status") != "PASS":
        raise ProbeBlocked("final-evidence", "PASS evidence packet has the wrong shape")
    if evidence.get("result_scope") != "this-disposable-systemd-invocation-only":
        raise ProbeBlocked("final-evidence", "PASS scope is missing or overstated")
    events = evidence.get("stages")
    validate_stage_order(events if isinstance(events, list) else [])
    if (evidence.get("candidate_order") != list(STAGE_ORDER)
            or evidence.get("production_order_reference") != list(PRODUCTION_ORDER_REFERENCE)):
        raise ProbeBlocked("final-evidence", "candidate/production order comparison is incomplete")
    comparison = evidence.get("candidate_fresh_proc_comparison")
    if (not isinstance(comparison, dict)
            or comparison.get("comparison_scope") != "candidate-specific-only"
            or comparison.get("not_production_reproduction") is not True
            or comparison.get("candidate_pid_namespace_owner") != "initial-user-namespace"
            or comparison.get("production_pid_namespace_owner") != "post-user-namespace"
            or comparison.get("status") not in ("BLOCKED", "MOUNTED")):
        raise ProbeBlocked("final-evidence", "candidate-only proc comparison evidence is incomplete")
    uid_rows = _parse_id_map(maps.uid_map.encode("ascii"), "final-evidence")
    gid_rows = _parse_id_map(maps.gid_map.encode("ascii"), "final-evidence")
    if (evidence.get("uid_map") != [" ".join(map(str, row)) for row in uid_rows]
            or evidence.get("gid_map") != [" ".join(map(str, row)) for row in gid_rows]):
        raise ProbeBlocked("final-evidence", "normalized final map evidence differs from requested maps")
    namespaces = evidence.get("namespace_ids")
    proof = evidence.get("pid_namespace_parent_proof")
    if (not isinstance(namespaces, dict) or not isinstance(proof, dict)
            or proof.get("binding_checked_before_result") is not True
            or type(proof.get("pid_namespace_inode")) is not int
            or type(proof.get("owner_userns_inode")) is not int
            or proof.get("pid_namespace_inode") != namespaces.get("pid")
            or proof.get("owner_userns_inode") != preflight.get("initial_userns_inode")
            or namespaces.get("pid_owner_userns") != preflight.get("initial_userns_inode")
            or namespaces.get("mnt_owner_userns") != namespaces.get("user")
            or namespaces.get("net_owner_userns") != namespaces.get("user")
            or any(type(namespaces.get(name)) is not int for name in (
                "pid", "mnt", "net", "user", "pid_owner_userns",
                "mnt_owner_userns", "net_owner_userns"))):
        raise ProbeBlocked("final-evidence", "parent-bound namespace ownership evidence is incomplete")
    if (evidence.get("parent_verified_mapped_uid") != maps.service_uid
            or evidence.get("parent_verified_mapped_gid") != maps.service_gid
            or type(evidence.get("parent_verified_pid")) is not int
            or evidence.get("pid_namespace_binding_method") != (
                "retained-namespace-fd-and-pidfd; active-pid-namespace-is-immutable")):
        raise ProbeBlocked("final-evidence", "parent mapped identity evidence is incomplete")
    restrictive_proc = {"ro", "nosuid", "nodev", "noexec"}
    for key in ("pre_userns_proc", "attached_proc"):
        proc = evidence.get(key)
        nspid = proc.get("nspid") if isinstance(proc, dict) else None
        if (not isinstance(proc, dict) or proc.get("proc_fstype") != "proc"
                or proc.get("pid") != "1" or not isinstance(nspid, list)
                or not nspid or not all(isinstance(value, str) for value in nspid)
                or nspid[-1] != "1"
                or not isinstance(proc.get("proc_flags"), list)
                or not all(isinstance(value, str) for value in proc["proc_flags"])
                or not restrictive_proc.issubset(proc["proc_flags"])):
            raise ProbeBlocked("final-evidence", f"required restricted proc evidence is missing: {key}")
    if (not isinstance(evidence.get("proc_flags"), list)
            or not all(isinstance(value, str) for value in evidence["proc_flags"])
            or not restrictive_proc.issubset(evidence["proc_flags"])):
        raise ProbeBlocked("final-evidence", "final proc mount flags are incomplete")
    for key in ("kernel_write_open_errno", "sysrq_write_open_errno"):
        if (type(evidence.get(key)) is not int
                or evidence.get(key) not in (errno.EROFS, errno.EACCES, errno.EPERM)):
            raise ProbeBlocked("final-evidence", f"required read-only evidence is missing: {key}")
    applied = evidence.get("proc_masks_applied")
    absent = evidence.get("proc_masks_absent")
    expected_masks = {name for name, _kind in PROC_MASK_PATHS}
    if (not isinstance(applied, list) or not isinstance(absent, list)
            or not all(isinstance(value, str) for value in [*applied, *absent])
            or len(set(applied)) != len(applied) or len(set(absent)) != len(absent)
            or set(applied) & set(absent) or set(applied) | set(absent) != expected_masks):
        raise ProbeBlocked("final-evidence", "proc mask inventory is incomplete")
    for key in ("synthetic_workspace_bind_rw", "sys_mount_absent", "old_root_detached",
                "dotdot_is_new_root", "apparmor_label_unchanged", "report_fd_closed_after_send",
                "host_descriptors_and_namespace_handles_closed"):
        if evidence.get(key) is not True:
            raise ProbeBlocked("final-evidence", f"required final evidence is missing: {key}")
    if evidence.get("exec_attempted") is not False or evidence.get("daemon_started") is not False:
        raise ProbeBlocked("final-evidence", "probe must not exec or start the daemon")
    device_inode = evidence.get("workspace_device_inode")
    if (not isinstance(device_inode, list) or len(device_inode) != 2
            or any(type(value) is not int for value in device_inode)
            or evidence.get("module_syscall_filter_not_exercised") is not True):
        raise ProbeBlocked("final-evidence", "workspace or syscall non-execution evidence is incomplete")
    caps = evidence.get("capabilities")
    if (not isinstance(caps, dict) or caps.get("cap_eff") != sorted(DAEMON_CAPS)
            or caps.get("cap_prm") != sorted(DAEMON_CAPS)
            or caps.get("cap_inh") != [] or caps.get("cap_bnd") != sorted(DAEMON_CAPS)
            or caps.get("cap_amb") != [] or caps.get("no_new_privs") is not True):
        raise ProbeBlocked("final-evidence", "final capability evidence is incomplete")
    if any(type(value) is not int for key in ("cap_eff", "cap_prm", "cap_inh", "cap_bnd", "cap_amb")
           for value in caps[key]):
        raise ProbeBlocked("final-evidence", "final capability evidence has malformed values")


def _probe_child(*, control: socket.socket, result_socket_fd: int,
                 scratch: ScratchDirectory, scratch_name: str,
                 scratch_identity: tuple[int, int], scratch_display: pathlib.Path,
                 scratch_fd: int,
                 maps: IdentityMaps, preflight: dict[str, Any], expected_identity: tuple[int, int],
                 events: list[str], deadline: float) -> None:
    control_fd = control.fileno()
    # The PID1 candidate must not inherit service locks, stdio, or namespace
    # descriptors. Keep only the bounded parent-control channel.
    try:
        os.close(result_socket_fd)
    except OSError:
        pass
    _close_except({control_fd, scratch_fd})
    ledger = StageLedger(events)
    scratch_root = _fd_path(scratch_fd)
    proc_stage = scratch_root / "pre-userns-proc"
    # The initial scratch anchor was opened in the worker's new mount
    # namespace. Later target paths are re-opened from the exact fixed /run
    # ancestry after the child-owned mount namespace transition.
    if os.getpid() != 1:
        raise ProbeBlocked("pid-namespace", "first child is not PID 1")
    if _current_namespace_inode("user") != preflight["initial_userns_inode"]:
        raise ProbeBlocked("namespace-order", "PID1 did not begin in the initial user namespace")
    # This is the critical candidate operation: mount proc for the new PID
    # namespace before entering the less-privileged user namespace.
    def restore_identity() -> None:
        try:
            os.setgroups([])
            os.setresgid(0, 0, 0)
            os.setresuid(0, 0, 0)
        except OSError as error:
            raise ProbeBlocked("mapped-identity", "could not enter the mapped service identity",
                               error.errno) from error
        if ((os.getuid(), os.geteuid(), os.getgid(), os.getegid()) != (0, 0, 0, 0)
                or os.getgroups()):
            raise ProbeBlocked("mapped-identity", "child identity or supplementary groups differ from policy")

    candidate_proc_mount: CandidateProcMount | None = None
    operations = _default_child_protocol_operations()
    mount_proc = operations.mount_proc

    def mount_proc_and_capture(*args: Any) -> dict[str, Any]:
        nonlocal candidate_proc_mount
        evidence = mount_proc(*args)
        candidate_proc_mount = _capture_candidate_proc_mount(
            scratch=scratch, child_name=scratch_name, scratch_fd=scratch_fd)
        return evidence

    operations = replace(operations, mount_proc=mount_proc_and_capture)

    def reanchor_child_scratch() -> None:
        nonlocal scratch_fd
        if candidate_proc_mount is None:
            raise ProbeBlocked(
                "child-mount-scratch-reanchor", "the audited pre-userns proc mount identity is unavailable")
        anchored = _reopen_generated_scratch(
            scratch=scratch, child_name=scratch_name,
            expected_identity=scratch_identity,
            initial_userns_inode=preflight["initial_userns_inode"],
            stage="child-mount-scratch-reanchor",
            candidate_proc_mount=candidate_proc_mount)
        previous = scratch_fd
        scratch_fd = anchored
        os.close(previous)

    proc_evidence, pid_proof = _run_child_identity_protocol(
        operations=operations, ledger=ledger,
        control=control, deadline=deadline, maps=maps,
        initial_userns_inode=preflight["initial_userns_inode"],
        proc_stage=proc_stage, proc_display=scratch_display / "pre-userns-proc",
        restore_identity=restore_identity, reanchor_scratch=reanchor_child_scratch)

    # All post-transition mount paths are rebuilt from the descriptor freshly
    # opened in the child-owned mount namespace. The pre-transition proc mount
    # is the same directory inode in the cloned tree, but no old FD is reused as
    # a target in this namespace.
    scratch_root = _fd_path(scratch_fd)
    proc_stage = scratch_root / "pre-userns-proc"
    root = scratch_root / "root"
    fresh_proc = scratch_root / "fresh-proc"
    workspace_path = scratch_root / "synthetic-workspace"
    mask_sources = {name: scratch_root / "masks" / name
                    for name, _kind in PROC_MASK_PATHS}

    # Candidate-specific comparison only. Production creates its PID namespace
    # after entering the user namespace; this candidate's PID namespace is
    # initial-userns-owned, so this errno does not reproduce production.
    fresh_result: dict[str, Any]
    try:
        _mount("proc", fresh_proc, "proc", PROC_MOUNT_FLAGS, PROC_RESTRICTED_OPTIONS,
               "candidate-fresh-proc-comparison")
    except ProbeBlocked as error:
        fresh_result = {"status": "BLOCKED", "failure_stage": error.stage,
                        "errno": error.error_number,
                        "errno_name": errno.errorcode.get(error.error_number or 0, "UNKNOWN")}
    else:
        try:
            try:
                fresh_result = {"status": "MOUNTED", **_check_proc_mount(
                    fresh_proc, stage="fresh-proc-audit",
                    mountpoint=str(scratch_display / "fresh-proc"))}
            except ProbeBlocked as error:
                fresh_result = {"status": "BLOCKED", "failure_stage": error.stage,
                                "errno": error.error_number,
                                "errno_name": errno.errorcode.get(error.error_number or 0, "UNKNOWN")}
        finally:
            _umount(fresh_proc, MNT_DETACH, "fresh-proc-cleanup")
    fresh_result.update({
        "comparison_scope": "candidate-specific-only",
        "not_production_reproduction": True,
        "candidate_pid_namespace_owner": "initial-user-namespace",
        "production_pid_namespace_owner": "post-user-namespace",
    })
    ledger.record("candidate_fresh_proc_comparison_attempted")

    # Keep proc_stage as a sibling, not below root: this bind is deliberately
    # non-recursive, so the pre-mounted proc is attached as a separate mount.
    _mount(str(root), root, None, MS_BIND, None, "minimal-root-bind")
    ledger.record("minimal_root_bind_mounted")
    _mount(str(proc_stage), root / "proc", None, MS_BIND, None, "attach-pre-userns-proc")
    if os.stat(proc_stage).st_ino != os.stat(root / "proc").st_ino:
        raise ProbeBlocked("attach-pre-userns-proc", "attached proc mount is not the pre-userns instance")
    attached_proc_evidence = _check_proc_mount(
        root / "proc", stage="attached-proc-audit",
        mountpoint=str(scratch_display / "root" / "proc"))
    ledger.record("pre_userns_proc_attached")
    _mount(str(workspace_path), root / "workspace", None, MS_BIND, None, "bind-synthetic-workspace")
    workspace_info = os.stat(root / "workspace")
    if (workspace_info.st_dev, workspace_info.st_ino) != expected_identity:
        raise ProbeBlocked("bind-synthetic-workspace", "synthetic workspace inode changed during bind")
    ledger.record("synthetic_workspace_bound")

    # Preserve relevant kernel path restrictions explicitly inside the new
    # root; fresh proc does not inherit the service's protected proc submounts.
    for name in PROC_READONLY_PATHS:
        target = root / "proc" / name
        try:
            os.lstat(target)
        except FileNotFoundError:
            continue
        _mount_readonly_bind(target, "proc-readonly-submount")
    _mount_readonly_bind(root / "proc", "final-proc-readonly-bind")
    mask_data: dict[str, Any] = {"proc_masks_applied": [], "proc_masks_absent": []}
    _mask_proc_paths(root / "proc", mask_sources, mask_data)
    ledger.record("proc_restrictions_applied")

    machine = os.uname().machine
    syscall_number = PIVOT_ROOT_SYSCALL.get(machine)
    if syscall_number is None:
        raise ProbeBlocked("pivot-root", "unsupported pivot_root syscall ABI")
    old_root_fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    new_root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fchdir(new_root_fd)
        os.close(scratch_fd)
        ledger.perform("pivot_root_succeeded", lambda: _syscall(
            syscall_number, ctypes.c_char_p(b"."), ctypes.c_char_p(b"."), stage="pivot-root"))
        os.fchdir(old_root_fd)
        def detach_old_root() -> None:
            _mount(None, pathlib.Path("."), None, MS_REC | MS_SLAVE, None, "old-root-slave")
            _umount(pathlib.Path("."), MNT_DETACH, "old-root-detach")
        ledger.perform("old_root_detached", detach_old_root)
        os.fchdir(new_root_fd)
    finally:
        os.close(new_root_fd)
        os.close(old_root_fd)
    os.chdir("/")

    apparmor_before = _read_bounded(pathlib.Path("/proc/self/attr/current"), 1024).decode(
        "utf-8", "strict").strip()
    if apparmor_before != preflight["apparmor_label"]:
        raise ProbeBlocked("apparmor-audit", "AppArmor label changed before capability drop")
    namespace_evidence = _namespace_evidence_before_drop(
        preflight["initial_userns_inode"], pid_proof["pid_namespace_inode"])
    ledger.perform("capabilities_dropped",
                   lambda: _drop_capabilities_to_daemon_set(preflight["cap_last_cap"]))
    ledger.perform("no_new_privileges_set", _set_nnp)
    evidence: dict[str, Any] = {
        "status": "PASS",
        "result_scope": "this-disposable-systemd-invocation-only",
        "candidate_fresh_proc_comparison": fresh_result,
        "candidate_order": list(STAGE_ORDER),
        "production_order_reference": list(PRODUCTION_ORDER_REFERENCE),
        "pre_userns_proc": proc_evidence,
        "attached_proc": attached_proc_evidence,
        **mask_data,
    }
    final = _final_audit(
        scratch_path=scratch_display, expected_identity=expected_identity,
        maps=maps, namespace_evidence=namespace_evidence,
        initial_apparmor=preflight["apparmor_label"], apparmor_before=apparmor_before,
        cap_last=preflight["cap_last_cap"], report_fd=control_fd, evidence=evidence)
    ledger.record("final_evidence_collected")
    validate_stage_order(ledger.events)
    final["stages"] = ledger.events
    _send_packet(control, {"kind": "result", "status": "PASS", "evidence": final})
    control.close()
    os._exit(0)


def _prepare_scratch(root_fd: int, maps: IdentityMaps) -> tuple[
        pathlib.Path, dict[str, pathlib.Path], tuple[int, int]]:
    base = _fd_path(root_fd)
    opened: list[int] = []
    try:
        minimal_fd = _mkdir_openat(root_fd, "root", 0o700, "scratch-setup")
        opened.append(minimal_fd)
        proc_fd = _mkdir_openat(minimal_fd, "proc", 0o755, "scratch-setup")
        sys_fd = _mkdir_openat(minimal_fd, "sys", 0o755, "scratch-setup")
        root_workspace_fd = _mkdir_openat(minimal_fd, "workspace", 0o755, "scratch-setup")
        opened.extend((proc_fd, sys_fd, root_workspace_fd))
        mask_dir_fd = _mkdir_openat(root_fd, "masks", 0o700, "scratch-setup")
        opened.append(mask_dir_fd)
        masks = _create_mask_sources(mask_dir_fd, base)
        workspace_fd = _mkdir_openat(root_fd, "synthetic-workspace", 0o755, "scratch-setup")
        opened.append(workspace_fd)
        marker_fd = os.open("probe-marker", os.O_WRONLY | os.O_CREAT | os.O_EXCL
                            | os.O_NOFOLLOW | os.O_CLOEXEC, 0o444, dir_fd=workspace_fd)
        opened.append(marker_fd)
        payload = b"namespace-feasibility-probe\n"
        if os.write(marker_fd, payload) != len(payload):
            raise ProbeBlocked("scratch-setup", "synthetic workspace marker write was short")
        os.fchown(marker_fd, maps.owner_uid, maps.owner_gid)
        os.fchmod(marker_fd, 0o444)
        os.fchown(workspace_fd, maps.owner_uid, maps.owner_gid)
        os.fchmod(workspace_fd, 0o755)
        workspace_info = os.fstat(workspace_fd)
        identity = workspace_info.st_dev, workspace_info.st_ino

        for name in ("pre-userns-proc", "fresh-proc"):
            descriptor = _mkdir_openat(root_fd, name, 0o755, "scratch-setup")
            opened.append(descriptor)
            os.fchown(descriptor, maps.service_uid, maps.service_gid)
            os.fchmod(descriptor, 0o755)

        # Keep the mask payloads host-root-owned mode 000. Every traversable
        # directory is descriptor-chowned to the mapped service identity.
        for descriptor, mode in (
                (root_fd, 0o700), (minimal_fd, 0o700), (proc_fd, 0o755),
                (sys_fd, 0o755), (root_workspace_fd, 0o755), (mask_dir_fd, 0o700)):
            os.fchown(descriptor, maps.service_uid, maps.service_gid)
            os.fchmod(descriptor, mode)
        return base / "synthetic-workspace", masks, identity
    except ProbeBlocked:
        raise
    except OSError as error:
        raise ProbeBlocked("scratch-setup", "could not build bounded synthetic filesystem", error.errno) from error
    finally:
        for descriptor in reversed(opened):
            try:
                os.close(descriptor)
            except OSError:
                pass


def _assert_no_mounts_below(path: pathlib.Path) -> None:
    mounts = parse_mountinfo(_read_bounded(pathlib.Path("/proc/self/mountinfo"), MAX_MOUNTINFO))
    prefix = str(path).rstrip("/")
    if any(row["mountpoint"] == prefix or row["mountpoint"].startswith(prefix + "/")
           for row in mounts):
        raise ProbeBlocked("scratch-preflight", "generated scratch subtree already contains a mount")


def _scratch_tree_inventory(root_fd: int) -> dict[tuple[str, ...], tuple[int, int, int]]:
    inventory: dict[tuple[str, ...], tuple[int, int, int]] = {}

    def visit(directory_fd: int, prefix: tuple[str, ...]) -> None:
        try:
            names = os.listdir(directory_fd)
        except OSError as error:
            raise ProbeBlocked("scratch-identity", "generated tree cannot be inventoried",
                               error.errno) from error
        for name in names:
            if name in (".", "..") or "/" in name or "\0" in name:
                raise ProbeBlocked("scratch-identity", "generated tree contains an invalid name")
            relative = (*prefix, name)
            if len(inventory) >= MAX_SCRATCH_ENTRIES:
                raise ProbeBlocked("scratch-identity", "generated tree exceeds its entry bound")
            try:
                info = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
            except OSError as error:
                raise ProbeBlocked("scratch-identity", "generated entry changed during inventory",
                                   error.errno) from error
            kind = stat.S_IFMT(info.st_mode)
            inventory[relative] = (info.st_dev, info.st_ino, kind)
            if stat.S_ISDIR(info.st_mode):
                try:
                    child_fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                                       | os.O_CLOEXEC, dir_fd=directory_fd)
                except OSError as error:
                    raise ProbeBlocked("scratch-identity", "generated directory changed during inventory",
                                       error.errno) from error
                try:
                    child_info = os.fstat(child_fd)
                    if (child_info.st_dev, child_info.st_ino) != (info.st_dev, info.st_ino):
                        raise ProbeBlocked("scratch-identity", "generated directory identity changed")
                    visit(child_fd, relative)
                finally:
                    os.close(child_fd)
            elif not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ProbeBlocked("scratch-identity", "generated tree contains an unexpected object type")

    visit(root_fd, ())
    return inventory


def _remove_scratch_tree(*, scratch: ScratchDirectory, name: str, root_fd: int,
                         expected_top: tuple[int, int],
                         expected_inventory: dict[tuple[str, ...], tuple[int, int, int]],
                         display_path: pathlib.Path) -> None:
    """Remove only the pinned generated inode after verifying its whole inventory."""
    try:
        parent_info = os.fstat(scratch.fd)
        pinned_info = os.fstat(root_fd)
        named_info = os.stat(name, dir_fd=scratch.fd, follow_symlinks=False)
    except OSError as error:
        raise ProbeBlocked("scratch-cleanup", "scratch identity cannot be revalidated", error.errno) from error
    if ((parent_info.st_dev, parent_info.st_ino) != (scratch.device, scratch.inode)
            or (pinned_info.st_dev, pinned_info.st_ino) != expected_top
            or (named_info.st_dev, named_info.st_ino) != expected_top
            or not stat.S_ISDIR(named_info.st_mode)):
        raise ProbeBlocked("scratch-cleanup", "generated scratch identity changed; cleanup refused")
    _assert_no_mounts_below(display_path)
    if _scratch_tree_inventory(root_fd) != expected_inventory:
        raise ProbeBlocked("scratch-cleanup", "generated tree identity changed; cleanup refused")

    def remove_contents(directory_fd: int, prefix: tuple[str, ...]) -> None:
        for child_name in os.listdir(directory_fd):
            relative = (*prefix, child_name)
            expected = expected_inventory.get(relative)
            if expected is None:
                raise ProbeBlocked("scratch-cleanup", "unrecognized generated entry; cleanup refused")
            try:
                info = os.stat(child_name, dir_fd=directory_fd, follow_symlinks=False)
            except OSError as error:
                raise ProbeBlocked("scratch-cleanup", "generated entry changed before cleanup",
                                   error.errno) from error
            if (info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode)) != expected:
                raise ProbeBlocked("scratch-cleanup", "generated entry identity changed; cleanup refused")
            if stat.S_ISDIR(info.st_mode):
                try:
                    child_fd = os.open(child_name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                                       | os.O_CLOEXEC, dir_fd=directory_fd)
                except OSError as error:
                    raise ProbeBlocked("scratch-cleanup", "generated directory changed before cleanup",
                                       error.errno) from error
                try:
                    child_info = os.fstat(child_fd)
                    if (child_info.st_dev, child_info.st_ino) != expected[:2]:
                        raise ProbeBlocked("scratch-cleanup", "generated directory identity changed")
                    remove_contents(child_fd, relative)
                finally:
                    os.close(child_fd)
                current = os.stat(child_name, dir_fd=directory_fd, follow_symlinks=False)
                if (current.st_dev, current.st_ino) != expected[:2]:
                    raise ProbeBlocked("scratch-cleanup", "generated directory was replaced")
                os.rmdir(child_name, dir_fd=directory_fd)
            else:
                current = os.stat(child_name, dir_fd=directory_fd, follow_symlinks=False)
                if (current.st_dev, current.st_ino) != expected[:2]:
                    raise ProbeBlocked("scratch-cleanup", "generated file was replaced")
                os.unlink(child_name, dir_fd=directory_fd)

    try:
        remove_contents(root_fd, ())
        named_info = os.stat(name, dir_fd=scratch.fd, follow_symlinks=False)
        if (named_info.st_dev, named_info.st_ino) != expected_top:
            raise ProbeBlocked("scratch-cleanup", "generated scratch directory was replaced")
        os.rmdir(name, dir_fd=scratch.fd)
    except ProbeBlocked:
        raise
    except OSError as error:
        raise ProbeBlocked("scratch-cleanup", "generated scratch tree could not be removed",
                           error.errno) from error


def _write_parent_maps(pid: int, maps: IdentityMaps, parent_cgroup: bytes) -> None:
    proc = pathlib.Path("/proc") / str(pid)
    try:
        if (proc / "setgroups").read_text(encoding="ascii").strip() != "allow":
            raise ProbeBlocked("identity-map", "child setgroups policy is not allow")
    except OSError as error:
        raise ProbeBlocked("identity-map", "child setgroups policy cannot be read", error.errno) from error
    _write_map(proc / "uid_map", maps.uid_map, "parent-uid-map-write")
    _write_map(proc / "gid_map", maps.gid_map, "parent-gid-map-write")
    _verify_map_readback(_read_map(proc / "uid_map", "parent-map-readback"),
                         maps.uid_map, kind="UID", stage="parent-map-readback")
    _verify_map_readback(_read_map(proc / "gid_map", "parent-map-readback"),
                         maps.gid_map, kind="GID", stage="parent-map-readback")
    try:
        if (proc / "cgroup").read_bytes() != parent_cgroup:
            raise ProbeBlocked("parent-cgroup-audit", "PID1 left the dedicated service cgroup")
    except OSError as error:
        raise ProbeBlocked("parent-cgroup-audit", "PID1 cgroup cannot be verified", error.errno) from error


@dataclass(frozen=True)
class WorkerProtocolOperations:
    """Injectable boundary for the real worker/child result handshake."""

    receive: Callable[..., tuple[dict[str, Any], tuple[int, int, int]]]
    send: Callable[..., Any]
    current_userns_inode: Callable[[], int]
    capture_namespace_proof: Callable[..., PidNamespaceProof]
    write_maps: Callable[..., Any]
    verify_sender: Callable[..., Any]
    verify_namespace_binding: Callable[..., Any]
    validate_stages: Callable[[list[str]], Any]
    validate_pass: Callable[..., Any]
    waitpid: Callable[..., int]
    kill_and_reap: Callable[..., int]
    monotonic: Callable[[], float]


def _default_worker_protocol_operations() -> WorkerProtocolOperations:
    return WorkerProtocolOperations(
        receive=_recv_packet_with_credentials,
        send=_send_packet,
        current_userns_inode=lambda: _current_namespace_inode("user"),
        capture_namespace_proof=_capture_child_pid_namespace_proof,
        write_maps=_write_parent_maps,
        verify_sender=_verify_sender_credentials,
        verify_namespace_binding=_verify_child_pid_namespace_binding,
        validate_stages=validate_stage_order,
        validate_pass=_validate_pass_evidence,
        waitpid=_waitpid_bounded,
        kill_and_reap=_kill_and_reap,
        monotonic=time.monotonic,
    )


def _coordinate_pid1(*, channel: socket.socket, child_pid: int,
                     maps: IdentityMaps, preflight: dict[str, Any],
                     parent_cgroup: bytes, deadline: float,
                     retained_proofs: list[PidNamespaceProof],
                     mark_reaped: Callable[[], Any],
                     operations: WorkerProtocolOperations | None = None) -> dict[str, Any]:
    """Run the same map, identity, PASS, and reap ordering used by the worker."""
    ops = operations or _default_worker_protocol_operations()
    result: dict[str, Any]
    first, first_credentials = ops.receive(channel, deadline, "pid1-initial-handshake")
    ops.verify_sender(first_credentials, pid=child_pid, uid=0, gid=0,
                      stage="pid1-initial-handshake")
    if first.get("kind") == "result":
        result = _blocked_child_result(first, "pid1-initial-handshake")
    elif first.get("kind") == "pidns-ready":
        if ops.current_userns_inode() != preflight["initial_userns_inode"]:
            raise ProbeBlocked("pid-namespace-parent-proof",
                               "handshake worker is not in the initial user namespace")
        reported_inode = first.get("pid_namespace_inode")
        if type(reported_inode) is not int:
            raise ProbeBlocked("pid-namespace-parent-proof",
                               "child did not report its PID namespace inode")
        proof = ops.capture_namespace_proof(
            child_pid, initial_userns_inode=preflight["initial_userns_inode"],
            reported_inode=reported_inode)
        retained_proofs.append(proof)
        ops.send(channel, {"kind": "pidns-proved",
                           "pid_namespace_proof": proof.evidence()})
        userns, userns_credentials = ops.receive(
            channel, deadline, "user-namespace-handshake")
        ops.verify_sender(userns_credentials, pid=child_pid, uid=0, gid=0,
                          stage="user-namespace-handshake")
        if userns.get("kind") != "userns-ready":
            if userns.get("kind") == "result":
                result = _blocked_child_result(userns, "user-namespace-handshake")
            else:
                raise ProbeBlocked("user-namespace-handshake",
                                   "PID1 did not confirm user namespace creation")
            userns_ready = False
        else:
            userns_ready = True
        if userns_ready:
            # Parent-written maps happen only after the PID namespace has been
            # pinned in the initial userns and the child confirms userns entry.
            ops.write_maps(child_pid, maps, parent_cgroup)
            ops.send(channel, {"kind": "maps-written"})
            mapped, mapped_credentials = ops.receive(
                channel, deadline, "mapped-identity-handshake")
            ops.verify_sender(mapped_credentials, pid=child_pid, uid=maps.service_uid,
                              gid=maps.service_gid, stage="mapped-identity-parent-audit")
            if mapped.get("kind") != "mapped-ready":
                if mapped.get("kind") == "result":
                    result = _blocked_child_result(mapped, "mapped-identity-handshake")
                else:
                    raise ProbeBlocked("mapped-identity-handshake",
                                       "PID1 did not confirm mapped identity")
            else:
                ops.send(channel, {"kind": "continue"})
                final, final_credentials = ops.receive(
                    channel, deadline, "final-evidence-handshake")
                ops.verify_sender(final_credentials, pid=child_pid, uid=maps.service_uid,
                                  gid=maps.service_gid, stage="final-evidence-handshake")
                result = {"status": final.get("status", "BLOCKED"),
                          "evidence": final.get("evidence", {})}
                if (result["status"] not in ("PASS", "BLOCKED")
                        or not isinstance(result["evidence"], dict)):
                    raise ProbeBlocked("final-evidence-handshake", "child result packet is malformed")
                if result["status"] == "PASS":
                    ops.verify_namespace_binding(
                        proof, pid=child_pid,
                        initial_userns_inode=preflight["initial_userns_inode"])
                    events = result["evidence"].get("stages")
                    ops.validate_stages(events if isinstance(events, list) else [])
                    namespace_ids = result["evidence"].get("namespace_ids")
                    if not isinstance(namespace_ids, dict):
                        raise ProbeBlocked("final-evidence", "namespace ID evidence is incomplete")
                    if namespace_ids.get("pid") != proof.pid_namespace_inode:
                        raise ProbeBlocked("pid-namespace-parent-proof",
                                           "final PID namespace differs from retained namespace FD")
                    namespace_ids["pid_owner_userns"] = proof.owner_userns_inode
                    result["evidence"]["pid_namespace_parent_proof"] = {
                        **proof.evidence(), "binding_checked_before_result": True,
                    }
                    result["evidence"]["parent_verified_mapped_uid"] = maps.service_uid
                    result["evidence"]["parent_verified_mapped_gid"] = maps.service_gid
                    result["evidence"]["parent_verified_pid"] = child_pid
                    result["evidence"]["pid_namespace_binding_method"] = (
                        "retained-namespace-fd-and-pidfd; active-pid-namespace-is-immutable")
                    ops.validate_pass(result["evidence"], maps=maps, preflight=preflight)
    else:
        raise ProbeBlocked("pid1-initial-handshake", "unexpected PID1 handshake message")

    # A child result precedes its exit. Reap it successfully before allowing a
    # PASS to cross the worker boundary; timeout and signal paths remain BLOCKED.
    try:
        wait_status = ops.waitpid(child_pid, ops.monotonic() + 2.0, "pid1-cleanup")
    except ProbeBlocked as error:
        ops.kill_and_reap(child_pid, "pid1-cleanup")
        mark_reaped()
        raise ProbeBlocked("pid1-cleanup", "PID1 did not exit within bounded cleanup") from error
    mark_reaped()
    if result["status"] == "PASS" and wait_status != 0:
        raise ProbeBlocked("pid1-cleanup", "PID1 exited unsuccessfully after reporting PASS")
    return result


def _worker_main(*, result_socket: socket.socket, scratch: ScratchDirectory,
                 scratch_name: str, scratch_identity: tuple[int, int],
                 scratch_display: pathlib.Path, scratch_fd: int, maps: IdentityMaps,
                 preflight: dict[str, Any], expected_identity: tuple[int, int]) -> None:
    result: dict[str, Any]
    _close_except({result_socket.fileno(), scratch_fd})
    parent_cgroup = _read_bounded(pathlib.Path("/proc/self/cgroup"), 4096)
    ledger = StageLedger()
    control_worker: socket.socket | None = None
    child_pid: int | None = None
    pid_namespace_proofs: list[PidNamespaceProof] = []

    def reanchor_worker_scratch() -> None:
        nonlocal scratch_fd
        anchored = _reopen_generated_scratch(
            scratch=scratch, child_name=scratch_name,
            expected_identity=scratch_identity,
            initial_userns_inode=preflight["initial_userns_inode"],
            stage="worker-mount-scratch-reanchor")
        previous = scratch_fd
        scratch_fd = anchored
        os.close(previous)

    def cleanup_child(stage: str) -> ProbeBlocked | None:
        nonlocal child_pid
        if child_pid is None:
            return None
        try:
            _kill_and_reap(child_pid, stage)
            child_pid = None
            return None
        except ProbeBlocked as error:
            return error
    try:
        _initialize_worker_namespaces(ledger, reanchor_worker_scratch)
        if _namespace_owner_inode("mnt", "initial-mount-namespace-owner") != preflight["initial_userns_inode"]:
            raise ProbeBlocked("initial-mount-namespace-owner", "initial mount namespace owner changed")
        worker_channel, child_channel = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        # Credentials are required only on the worker's receiving endpoint;
        # the child receives ordinary parent protocol packets on child_channel.
        worker_channel.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        control_worker = worker_channel
        child_pid = ledger.perform("pid1_forked", os.fork)
        if child_pid == 0:
            worker_channel.close()
            try:
                _probe_child(
                    control=child_channel, result_socket_fd=result_socket.fileno(),
                    scratch=scratch, scratch_name=scratch_name,
                    scratch_identity=scratch_identity,
                    scratch_display=scratch_display, scratch_fd=scratch_fd,
                    maps=maps, preflight=preflight,
                    expected_identity=expected_identity, events=ledger.events,
                    deadline=time.monotonic() + CHILD_TIMEOUT)
            except Exception as error:  # noqa: BLE001 - fork boundary must return bounded failure evidence
                if isinstance(error, ProbeBlocked):
                    failure = error.evidence()
                elif isinstance(error, OSError):
                    failure = {"stage": "unexpected-os-error", "reason": "bounded OS operation failed",
                               "errno": error.errno, "errno_name": errno.errorcode.get(error.errno or 0, "UNKNOWN")}
                else:
                    failure = {"stage": "unexpected-error", "reason": type(error).__name__[:64]}
                try:
                    _send_packet(child_channel, {"kind": "result", "status": "BLOCKED", "evidence": failure})
                except OSError:
                    pass
                try:
                    child_channel.close()
                except OSError:
                    pass
                os._exit(1)
        child_channel.close()
        deadline = time.monotonic() + CHILD_TIMEOUT
        def mark_child_reaped() -> None:
            nonlocal child_pid
            child_pid = None

        result = _coordinate_pid1(
            channel=worker_channel, child_pid=child_pid, maps=maps,
            preflight=preflight, parent_cgroup=parent_cgroup,
            deadline=deadline, retained_proofs=pid_namespace_proofs,
            mark_reaped=mark_child_reaped)
    except ProbeBlocked as error:
        cleanup_error = cleanup_child("pid1-failure-cleanup")
        evidence = error.evidence()
        if cleanup_error is not None:
            evidence["cleanup_uncertain"] = True
            evidence["cleanup_failure"] = cleanup_error.evidence()
        result = {"status": "BLOCKED", "evidence": evidence}
    except OSError as error:
        cleanup_error = cleanup_child("pid1-os-error-cleanup")
        evidence: dict[str, Any] = {
            "stage": "worker-os-error", "reason": "bounded OS operation failed",
            "errno": error.errno, "errno_name": errno.errorcode.get(error.errno or 0, "UNKNOWN"),
        }
        if cleanup_error is not None:
            evidence["cleanup_uncertain"] = True
            evidence["cleanup_failure"] = cleanup_error.evidence()
        result = {"status": "BLOCKED", "evidence": evidence}
    except Exception as error:  # noqa: BLE001 - worker boundary must not strand the caller
        cleanup_error = cleanup_child("pid1-unexpected-error-cleanup")
        evidence = {
            "stage": "worker-unexpected-error", "reason": type(error).__name__[:64],
        }
        if cleanup_error is not None:
            evidence["cleanup_uncertain"] = True
            evidence["cleanup_failure"] = cleanup_error.evidence()
        result = {"status": "BLOCKED", "evidence": evidence}
    finally:
        if control_worker is not None:
            control_worker.close()
    for pid_namespace_proof in pid_namespace_proofs:
        try:
            pid_namespace_proof.close()
        except OSError as error:
            result = {
                "status": "BLOCKED",
                "evidence": {
                    "stage": "pid-namespace-parent-proof",
                    "reason": "retained namespace or pidfd could not be closed",
                    "errno": error.errno,
                    "errno_name": errno.errorcode.get(error.errno or 0, "UNKNOWN"),
                },
            }
    try:
        os.close(scratch_fd)
    except OSError as error:
        result = {
            "status": "BLOCKED",
            "evidence": {
                "stage": "scratch-descriptor-close",
                "reason": "worker scratch anchor could not be closed",
                "errno": error.errno,
                "errno_name": errno.errorcode.get(error.errno or 0, "UNKNOWN"),
            },
        }
    _send_packet(result_socket, result)
    result_socket.close()
    if child_pid is not None:
        # The launcher will time out and kill this still-owned process group.
        # Never let an unreaped PID1 become an untracked orphan or clean its tree.
        while True:
            signal.pause()
    os._exit(0)


def _create_pinned_scratch_child(scratch: ScratchDirectory, maps: IdentityMaps
                                 ) -> tuple[str, int, tuple[int, int]]:
    if (scratch.fd < 0 or (os.fstat(scratch.fd).st_dev, os.fstat(scratch.fd).st_ino)
            != (scratch.device, scratch.inode)
            or scratch.service_uid != maps.service_uid or scratch.service_gid != maps.service_gid
            or scratch.parent_source is None):
        raise ProbeBlocked("scratch-preflight", "pinned RuntimeDirectory identity changed")
    runtime_info = os.fstat(scratch.fd)
    if (not stat.S_ISDIR(runtime_info.st_mode) or runtime_info.st_uid != 0
            or stat.S_IMODE(runtime_info.st_mode) != 0o711):
        raise ProbeBlocked("scratch-preflight", "fixed RuntimeDirectory is not root-owned mode 0711")
    mounts = parse_mountinfo(_read_bounded(
        pathlib.Path("/proc/self/mountinfo"), MAX_MOUNTINFO))
    runtime_mount, _parent_mount = _validate_runtime_mount(
        mounts, path=scratch.path, expected_parent_source=scratch.parent_source)
    if _mount_id_for_fd(scratch.fd) != runtime_mount["mount_id"]:
        raise ProbeBlocked("scratch-preflight", "pinned RuntimeDirectory is not the effective fixed mount")
    for _attempt in range(4):
        name = f"namespace-feasibility-{secrets.token_hex(16)}"
        try:
            os.mkdir(name, mode=0o700, dir_fd=scratch.fd)
        except FileExistsError:
            continue
        except OSError as error:
            raise ProbeBlocked("scratch-setup", "descriptor-relative scratch creation failed",
                               error.errno) from error
        try:
            descriptor = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                                 | os.O_CLOEXEC, dir_fd=scratch.fd)
            info = os.fstat(descriptor)
            named = os.stat(name, dir_fd=scratch.fd, follow_symlinks=False)
            if ((info.st_dev, info.st_ino) != (named.st_dev, named.st_ino)
                    or not stat.S_ISDIR(named.st_mode)):
                os.close(descriptor)
                raise ProbeBlocked("scratch-setup", "new scratch directory changed while being pinned")
            os.fchown(descriptor, maps.service_uid, maps.service_gid)
            os.fchmod(descriptor, 0o700)
            prepared = os.fstat(descriptor)
            named = os.stat(name, dir_fd=scratch.fd, follow_symlinks=False)
            if ((prepared.st_dev, prepared.st_ino) != (info.st_dev, info.st_ino)
                    or (named.st_dev, named.st_ino) != (info.st_dev, info.st_ino)
                    or (prepared.st_uid, prepared.st_gid) != (maps.service_uid, maps.service_gid)
                    or stat.S_IMODE(prepared.st_mode) != 0o700):
                os.close(descriptor)
                raise ProbeBlocked("scratch-setup", "private scratch ownership or mode did not stick")
            return name, descriptor, (prepared.st_dev, prepared.st_ino)
        except ProbeBlocked:
            raise
        except OSError as error:
            raise ProbeBlocked("scratch-setup", "new scratch directory could not be pinned",
                               error.errno) from error
    raise ProbeBlocked("scratch-setup", "could not allocate a unique scratch directory")


def _kill_worker_group_and_reap(pid: int, stage: str) -> None:
    try:
        os.killpg(pid, signal.SIGKILL)
    except OSError as error:
        if error.errno != errno.ESRCH:
            raise ProbeBlocked(stage, "could not terminate the namespace worker group",
                               error.errno) from error
    _kill_and_reap(pid, stage)


def _run_candidate(*, scratch: ScratchDirectory, maps: IdentityMaps,
                   preflight: dict[str, Any]) -> dict[str, Any]:
    temporary_name: str | None = None
    temporary_fd = -1
    temporary_identity: tuple[int, int] | None = None
    expected_inventory: dict[tuple[str, ...], tuple[int, int, int]] | None = None
    temporary_display: pathlib.Path | None = None
    result_parent: socket.socket | None = None
    result_worker: socket.socket | None = None
    worker_pid: int | None = None
    safe_to_cleanup = True
    try:
        temporary_name, temporary_fd, temporary_identity = _create_pinned_scratch_child(scratch, maps)
        temporary_display = scratch.path / temporary_name
        _workspace, _masks, identity = _prepare_scratch(temporary_fd, maps)
        _assert_no_mounts_below(temporary_display)
        expected_inventory = _scratch_tree_inventory(temporary_fd)
        result_parent, result_worker = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        worker_pid = os.fork()
        if worker_pid == 0:
            result_parent.close()
            try:
                os.setpgid(0, 0)
            except OSError:
                pass
            _worker_main(result_socket=result_worker, scratch=scratch,
                         scratch_name=temporary_name,
                         scratch_identity=temporary_identity,
                         scratch_display=temporary_display, scratch_fd=temporary_fd,
                         maps=maps, preflight=preflight, expected_identity=identity)
            os._exit(1)
        result_worker.close()
        result_worker = None
        try:
            os.setpgid(worker_pid, worker_pid)
        except OSError:
            pass
        deadline = time.monotonic() + WORKER_TIMEOUT
        response = _recv_packet(result_parent, deadline, "worker-result")
        try:
            wait_status = _waitpid_bounded(worker_pid, time.monotonic() + 2.0,
                                           "worker-cleanup")
            worker_pid = None
        except ProbeBlocked as error:
            safe_to_cleanup = False
            _kill_worker_group_and_reap(worker_pid, "worker-cleanup")
            worker_pid = None
            raise ProbeBlocked("worker-cleanup", "worker did not exit within bounded cleanup") from error
        if not os.WIFEXITED(wait_status) or os.WEXITSTATUS(wait_status) != 0:
            raise ProbeBlocked("worker-cleanup", "namespace worker exited unsuccessfully")
        if response.get("status") not in ("PASS", "BLOCKED") or not isinstance(response.get("evidence"), dict):
            raise ProbeBlocked("worker-result", "namespace worker returned malformed evidence")
        if response.get("status") == "PASS":
            _validate_pass_evidence(response["evidence"], maps=maps, preflight=preflight)
        if response["evidence"].get("cleanup_uncertain") is True:
            safe_to_cleanup = False
        return response
    except ProbeBlocked:
        if worker_pid is not None:
            safe_to_cleanup = False
            _kill_worker_group_and_reap(worker_pid, "worker-failure-cleanup")
            worker_pid = None
        raise
    except OSError as error:
        if worker_pid is not None:
            safe_to_cleanup = False
            _kill_worker_group_and_reap(worker_pid, "worker-os-error-cleanup")
            worker_pid = None
        raise ProbeBlocked("candidate-setup", "bounded namespace worker failed", error.errno) from error
    finally:
        if result_parent is not None:
            result_parent.close()
        if result_worker is not None:
            result_worker.close()
        cleanup_failure: ProbeBlocked | None = None
        if temporary_fd >= 0 and safe_to_cleanup and worker_pid is None:
            if (temporary_name is None or temporary_identity is None or expected_inventory is None
                    or temporary_display is None):
                cleanup_failure = ProbeBlocked(
                    "scratch-cleanup", "generated tree inventory is incomplete; cleanup refused")
            else:
                try:
                    _remove_scratch_tree(
                        scratch=scratch, name=temporary_name, root_fd=temporary_fd,
                        expected_top=temporary_identity, expected_inventory=expected_inventory,
                        display_path=temporary_display)
                except ProbeBlocked as error:
                    cleanup_failure = error
        elif temporary_fd >= 0:
            cleanup_failure = ProbeBlocked(
                "scratch-cleanup", "worker cleanup is uncertain; generated tree retained")
        if temporary_fd >= 0:
            try:
                os.close(temporary_fd)
            except OSError as error:
                cleanup_failure = ProbeBlocked(
                    "scratch-cleanup", "pinned generated directory descriptor could not close",
                    error.errno)
        if cleanup_failure is not None:
            raise cleanup_failure


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=("NOT RUN by default. Disposable systemd/KVM feasibility probe only; "
                     "only on an explicitly authorized disposable host; not a production launcher fix. "
                     "The fresh-proc result is a candidate-specific comparison, not a production reproduction."),
        epilog=(f"Requires a direct ExecStart in {PROBE_UNIT} (Type=notify), its exact RUNTIME_DIRECTORY, "
                f"{AUTH_ENV}={AUTH_VALUE}, and unchanged reviewed systemd policy. The future test unit "
                "must have the same effective hardening and only the narrow scratch exception needed "
                "for test artifacts. "
                f"The fixed /run/{SCRATCH_RUNTIME_NAME} RuntimeDirectory is root-owned mode 0711; "
                "a random service-owned 0700 child is the only mount scratch. "
                "Candidate order is PID/mount namespaces and proc-before-userns; current production "
                "enters userns and writes maps before combined mount/PID/network creation. "
                "The fresh-proc errno is candidate-only because PID namespace ownership differs. "
                "Importing, test discovery, and invocation without every explicit opt-in are inert."))
    parser.add_argument("--run-privileged-probe", action="store_true",
                        help="explicitly opt in to namespace/mount syscalls")
    parser.add_argument("--ack-disposable-host", action="store_true",
                        help="confirm this is an authorized disposable systemd/KVM host")
    parser.add_argument("--ack-equivalent-systemd-policy", action="store_true",
                        help="confirm the dedicated unit exactly preserves reviewed hardening")
    parser.add_argument("--scratch", type=pathlib.Path,
                        help=(f"exact root-owned 0711 traversal-only RuntimeDirectory /run/{SCRATCH_RUNTIME_NAME}; "
                              "the probe creates a private service-owned 0700 child"))
    parser.add_argument("--profile-name", help="exact protected profile name for the workspace service account")
    parser.add_argument("--service-uid", type=int,
                        help="host UID of the exact non-login profile workspace account")
    parser.add_argument("--service-gid", type=int,
                        help="host primary GID of that exact profile workspace group")
    parser.add_argument("--owner-uid", type=int, help="host UID mapped to namespace UID 1000")
    parser.add_argument("--owner-gid", type=int, help="host GID mapped to namespace GID 1000")
    parser.add_argument("--owner-supplementary-gid", type=int, action="append", default=[],
                        help="exact additional host GID map row; repeat as needed")
    return parser


def _emit(status: str, evidence: dict[str, Any]) -> None:
    payload = json.dumps(evidence, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    line = f"NAMESPACE_FEASIBILITY={status} {payload}"
    if len(line.encode("ascii", "replace")) > MAX_PACKET:
        line = 'NAMESPACE_FEASIBILITY=BLOCKED {"stage":"report","reason":"bounded-evidence-exceeded"}'
    print(line, flush=True)


def _notify_ready() -> None:
    address = os.environ.get("NOTIFY_SOCKET", "")
    if not address or address[0] not in ("/", "@"):
        raise ProbeBlocked("systemd-notification", "systemd notify socket is unavailable")
    if address.startswith("@"):
        address = "\0" + address[1:]
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notify:
            notify.connect(address)
            notify.sendall(b"STATUS=Disposable namespace feasibility probe completed\nREADY=1")
    except OSError as error:
        raise ProbeBlocked("systemd-notification", "cannot report completion to disposable unit",
                           error.errno) from error


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if not (args.run_privileged_probe and args.ack_disposable_host
            and args.ack_equivalent_systemd_policy and args.scratch is not None
            and args.profile_name is not None
            and all(value is not None for value in (
                args.service_uid, args.service_gid, args.owner_uid, args.owner_gid))):
        _emit("NOT_RUN", {"reason": "explicit-opt-in-and-exact-map-arguments-required"})
        return 2
    preflight: dict[str, Any] | None = None
    scratch: ScratchDirectory | None = None
    try:
        maps = identity_maps(
            service_uid=args.service_uid, service_gid=args.service_gid,
            owner_uid=args.owner_uid, owner_gid=args.owner_gid,
            supplementary_gids=args.owner_supplementary_gid)
        _validate_profile_service_identity(maps, args.profile_name)
        preflight = _check_initial_namespace_and_policy(env=dict(os.environ), current_pid=os.getpid())
        _require_service_uid_unused(maps.service_uid)
        scratch = _validate_scratch(args.scratch, maps)
        verify_runtime_directory(env=dict(os.environ), scratch=scratch)
        response = _run_candidate(scratch=scratch, maps=maps, preflight=preflight)
        scratch.close()
        scratch = None
        status = response["status"]
        evidence = response["evidence"]
        evidence.setdefault("kernel_release", preflight["kernel_release"])
        evidence.setdefault("kernel_machine", preflight["kernel_machine"])
        evidence.setdefault("kernel_package_provenance", "not-verified")
        evidence.setdefault("sys_module_cap_absent", preflight["sys_module_cap_absent"])
        if status == "PASS":
            _notify_ready()
            _emit(status, evidence)
            return 0
        _emit("BLOCKED", evidence)
        return 1
    except ProbeBlocked as error:
        evidence = error.evidence()
        if preflight is not None:
            evidence.setdefault("kernel_release", preflight["kernel_release"])
            evidence.setdefault("kernel_machine", preflight["kernel_machine"])
            evidence.setdefault("kernel_package_provenance", "not-verified")
        _emit("BLOCKED", evidence)
        return 1
    except (OSError, ValueError, UnicodeError) as error:
        number = error.errno if isinstance(error, OSError) else None
        failure: dict[str, Any] = {"stage": "preflight", "reason": type(error).__name__[:64]}
        if number is not None:
            failure["errno"] = number
            failure["errno_name"] = errno.errorcode.get(number, "UNKNOWN")
        if preflight is not None:
            failure["kernel_release"] = preflight["kernel_release"]
            failure["kernel_machine"] = preflight["kernel_machine"]
            failure["kernel_package_provenance"] = "not-verified"
        _emit("BLOCKED", failure)
        return 1
    except Exception as error:  # noqa: BLE001 - fail closed without traceback or unbounded details
        failure = {"stage": "unexpected", "reason": type(error).__name__[:64]}
        if preflight is not None:
            failure["kernel_release"] = preflight["kernel_release"]
            failure["kernel_machine"] = preflight["kernel_machine"]
            failure["kernel_package_provenance"] = "not-verified"
        _emit("BLOCKED", failure)
        return 1
    finally:
        if scratch is not None:
            try:
                scratch.close()
            except OSError:
                pass


if __name__ == "__main__":
    raise SystemExit(main())

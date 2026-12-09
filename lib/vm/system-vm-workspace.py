#!/usr/bin/env python3
"""Strict single-directory assignment policy for the fixed system VM."""

from __future__ import annotations

import argparse
import ctypes
import errno
import fcntl
import grp
import importlib.machinery
import importlib.util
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
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from enum import Enum


class Refused(RuntimeError):
    """Workspace state is unsafe, stale, or outside the fixed policy."""


@dataclass(frozen=True)
class Workspace:
    path: pathlib.Path
    identity: tuple[int, int]
    uid: int
    unsafe_recurse: bool = False


ASSIGNMENT = pathlib.Path("/etc/little-mester-vm/workspace.json")
DROPIN_DIR = pathlib.Path("/etc/systemd/system/little-mester-vm-workspace.service.d")
DROPIN = DROPIN_DIR / "20-workspace.conf"
SOCKET_DIR = pathlib.Path("/run/little-mester-vm-workspace")
SOCKET = SOCKET_DIR / "virtiofs.sock"
SHARE_DIR = pathlib.Path("/run/little-mester-vm-workspace-share")
VM_UNIT = "little-mester-vm.service"
DEFAULT_UNITS = (
    VM_UNIT, "little-mester-vm-proxy.service",
    "little-mester-vm-workspace.service", "little-mester-vm-metrics.service",
)
CODE_UPDATE_LOCK = pathlib.Path("/etc/little-mester-vm/code-update.lock")
CODE_UPDATE_MARKER = pathlib.Path("/etc/little-mester-vm/code-update.in-progress")
CGROUP_ROOT = pathlib.Path("/sys/fs/cgroup")
MAX_OWNER_SUPPLEMENTARY_GROUPS = 64
RUNTIME_ROOT = pathlib.Path("/usr/lib/little-mester-vm/virtiofs-root")
RUNTIME_VIRTIOFSD = RUNTIME_ROOT / "usr/bin/virtiofsd"
RUNTIME_PROC = RUNTIME_ROOT / "proc"
RUNTIME_WORKSPACE = RUNTIME_ROOT / "workspace"
LISTENER_FD = 64
BOOTSTRAP_DIAGNOSTIC_LIMIT = 4096
BOOTSTRAP_PROC_TREE_LIMIT = 2048
BOOTSTRAP_PROC_TREE_ENTRIES = 8
BOOTSTRAP_PROC_TREE_MAX_MATCHED = 16384
BOOTSTRAP_KERNEL_RELEASE_LIMIT = 128
PID1_HANDOFF_RECORD = struct.Struct("!4sBIQQ")
PID1_HANDOFF_MAGIC = b"LMWP"
PID1_HANDOFF_VERSION = 2
PID1_HANDOFF_ACK = b"A"
PID1_HANDOFF_MAX_RIGHTS = 8
PID1_HANDOFF_FDINFO_LIMIT = 4096
PID_NAMESPACE_NSTYPE = 0x20000000
NS_GET_NSTYPE = (0xB7 << 8) | 0x3
WORKSPACE_DIAGNOSTIC_PREFIX = "workspace_diagnostic_v1 "
# journalctl applies this to MESSAGE, keeping unrelated unit chatter from
# consuming the bounded chronological capture used by the hosted diagnostics.
WORKSPACE_DIAGNOSTIC_JOURNAL_GREP = (
    r"^(workspace_diagnostic_v1 |workspace_pid_namespace_lookup_failure |"
    r"workspace_pid1_handoff_failure |workspace namespace child refused:)"
)
WORKSPACE_DIAGNOSTIC_VERSION = 1
WORKSPACE_DIAGNOSTIC_MAX_BYTES = 8192
WORKSPACE_DIAGNOSTIC_ERRNO_MAX = 4095
WORKSPACE_DIAGNOSTIC_ERRNO_NAMES = frozenset(errno.errorcode.values())
WORKSPACE_DIAGNOSTIC_ERROR_TOKENS = frozenset((
    "unavailable", "UNAVAILABLE", "invalid", "OVERSIZED",
    *WORKSPACE_DIAGNOSTIC_ERRNO_NAMES,
))
WORKSPACE_DIAGNOSTIC_LOOKUP_STAGES = frozenset(("namespace-open", "namespace-fstat"))
WORKSPACE_DIAGNOSTIC_HANDOFF_STAGES = frozenset((
    "close-endpoints", "identity", "pidfd-open", "namespace-open", "namespace-fstat",
    "namespace-identity",
    "namespace-close", "continue-pid1", "continue-close", "record", "send",
    "release", "release-eof", "release-record", "abort-pidfd-signal",
    "abort-reap", "pidfd-close", "unknown",
))
WORKSPACE_DIAGNOSTIC_BOOTSTRAP_OPERATIONS = {
    "unshare-user-namespace": "unshare(CLONE_NEWUSER)",
    "unshare-pid-mount-namespaces": "unshare(CLONE_NEWNS|CLONE_NEWPID)",
    "unshare-mount-network-namespaces": "unshare(CLONE_NEWNS|CLONE_NEWNET)",
    "unshare-mount-pid-network-namespaces":
        "unshare(CLONE_NEWNS|CLONE_NEWPID|CLONE_NEWNET)",
    "unshare-native-mount-namespace": "unshare(CLONE_NEWNS)",
    "make-mount-tree-private": "mount",
    "bind-minimal-root": "mount",
    "bind-pinned-runtime-root": "mount",
    "remount-pinned-runtime-root-readonly": "mount",
    "mount-readonly-procfs": "mount",
    "attach-prepared-proc": "mount",
    "bind-restricted-proc-view": "mount",
    "verify-restricted-proc-view": "verify",
    "bind-assigned-workspace": "mount",
    "enter-pinned-runtime-root": "chroot",
    "runtime-root-chdir": "chdir",
    "verify-pinned-runtime-root": "verify",
    "pivot-root": "pivot_root",
    "make-old-root-slave": "mount",
    "detach-old-root": "umount2(MNT_DETACH)",
    "drop-capability-bounding-set": "prctl",
    "set-exec-capabilities": "capset",
    "set-no-new-privileges": "prctl",
    "bootstrap-refused": "unknown",
}
WORKSPACE_DIAGNOSTIC_CLEANUP_STAGES = frozenset((
    "release-eof", "abort-pidfd-signal", "abort-reap", "pidfd-close",
    "namespace-close", "continue-close",
))
WORKSPACE_DIAGNOSTIC_LEGACY_LOOKUP_RE = re.compile(
    r"workspace_pid_namespace_lookup_failure stage=([a-z][a-z0-9-]{0,63}) "
    r"errno=(none|[0-9]{1,5}) errno_name=(none|[A-Z][A-Z0-9]{0,31})\Z")
WORKSPACE_DIAGNOSTIC_LEGACY_HANDOFF_RE = re.compile(
    r"workspace_pid1_handoff_failure stage=([a-z][a-z0-9-]{0,63}) "
    r"errno=(none|[0-9]{1,5}) errno_name=(none|[A-Z][A-Z0-9]{0,31})\Z")
WORKSPACE_DIAGNOSTIC_LEGACY_BOOTSTRAP_RE = re.compile(
    r"workspace namespace child refused: workspace bootstrap stage="
    r"([a-z][a-z0-9-]{0,63}) syscall=([A-Za-z0-9_()|]+) failed "
    r"errno=([0-9]{1,5}) \(([A-Z][A-Z0-9]{0,31})\); child_state=(\{.*\})\Z")


def normalize_workspace_diagnostic_errno(value: object) -> tuple[int | None, str]:
    """Normalize errno once for every workspace diagnostic producer and reader."""
    if type(value) is not int or not 0 < value <= WORKSPACE_DIAGNOSTIC_ERRNO_MAX:
        return None, "none"
    return value, errno.errorcode.get(value, "UNKNOWN")


def encode_workspace_diagnostic(kind: str, stage: str,
                                error_number: object = None, *,
                                child_state: dict | None = None) -> str:
    """Encode only registered, bounded, non-sensitive workspace failure facts."""
    if type(kind) is not str:
        kind = ""
    if type(stage) is not str:
        stage = ""
    if kind == "namespace-lookup":
        if stage not in WORKSPACE_DIAGNOSTIC_LOOKUP_STAGES:
            stage = "namespace-open"
        operation = None
    elif kind == "pid1-handoff":
        if stage not in WORKSPACE_DIAGNOSTIC_HANDOFF_STAGES:
            stage = "unknown"
        operation = None
    elif kind == "bootstrap":
        if stage not in WORKSPACE_DIAGNOSTIC_BOOTSTRAP_OPERATIONS:
            stage = "bootstrap-refused"
        operation = WORKSPACE_DIAGNOSTIC_BOOTSTRAP_OPERATIONS[stage]
    else:
        kind, stage, operation = "pid1-handoff", "unknown", None

    number, name = normalize_workspace_diagnostic_errno(error_number)
    record: dict[str, object] = {
        "version": WORKSPACE_DIAGNOSTIC_VERSION,
        "kind": kind,
        "stage": stage,
        "errno": number,
        "error": name,
    }
    if operation is not None:
        record["syscall"] = operation
    if child_state is not None:
        if kind != "bootstrap" or stage != "mount-readonly-procfs" \
                or type(child_state) is not dict:
            raise ValueError("child state is not valid for this workspace diagnostic")
        child_state = _workspace_diagnostic_without_nspid(child_state)
        try:
            state_bytes = json.dumps(
                child_state, sort_keys=True, separators=(",", ":"),
                ensure_ascii=True).encode("ascii")
        except (TypeError, ValueError, RecursionError):
            raise ValueError("workspace child state cannot be encoded") from None
        if len(state_bytes) > BOOTSTRAP_DIAGNOSTIC_LIMIT:
            raise ValueError("workspace child state exceeds its fixed bound")
        record["child_state"] = child_state
    message = WORKSPACE_DIAGNOSTIC_PREFIX + json.dumps(
        record, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    if len(message.encode("ascii")) > WORKSPACE_DIAGNOSTIC_MAX_BYTES:
        raise ValueError("workspace diagnostic exceeds its fixed bound")
    return message


def _workspace_diagnostic_object_without_duplicates(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("duplicate workspace diagnostic key")
        value[key] = item
    return value


def _workspace_diagnostic_json(message: str) -> object:
    return json.loads(
        message, object_pairs_hook=_workspace_diagnostic_object_without_duplicates,
        parse_constant=lambda _value: (_ for _ in ()).throw(
            ValueError("invalid workspace diagnostic number")))


def _workspace_diagnostic_without_nspid(value: dict) -> dict:
    """Drop NSpid before bootstrap child state is emitted or leaves decoding."""
    status = value.get("status")
    if type(status) is dict and "NSpid" in status:
        value = dict(value)
        value["status"] = {key: item for key, item in status.items() if key != "NSpid"}
    return value


def _workspace_diagnostic_errno_fields(number: object, name: object) -> tuple[int | None, str] | None:
    if number is None:
        return (None, "none") if name == "none" else None
    if type(number) is not int:
        return None
    normalized = normalize_workspace_diagnostic_errno(number)
    return normalized if normalized == (number, name) else None


def decode_workspace_diagnostic(message: object) -> tuple[dict[str, object] | None, bool]:
    """Decode current diagnostics and narrowly recognized journal-era messages.

    The boolean says whether the input claimed a registered diagnostic format;
    unrelated journal messages are not malformed diagnostics.
    """
    if not isinstance(message, str):
        return None, False
    prefixes = (
        WORKSPACE_DIAGNOSTIC_PREFIX,
        "workspace_pid_namespace_lookup_failure ",
        "workspace_pid1_handoff_failure ",
        "workspace namespace child refused:",
    )
    recognized = message.startswith(prefixes)
    if not recognized:
        return None, False
    if len(message.encode("utf-8", "replace")) > WORKSPACE_DIAGNOSTIC_MAX_BYTES:
        return None, True

    if message.startswith(WORKSPACE_DIAGNOSTIC_PREFIX):
        try:
            value = _workspace_diagnostic_json(message[len(WORKSPACE_DIAGNOSTIC_PREFIX):])
        except (TypeError, ValueError, json.JSONDecodeError, RecursionError):
            return None, True
        if type(value) is not dict or value.get("version") != WORKSPACE_DIAGNOSTIC_VERSION \
                or type(value.get("version")) is not int:
            return None, True
        kind, stage = value.get("kind"), value.get("stage")
        if type(kind) is not str or type(stage) is not str:
            return None, True
        if kind == "namespace-lookup":
            allowed, expected = WORKSPACE_DIAGNOSTIC_LOOKUP_STAGES, {"version", "kind", "stage", "errno", "error"}
            operation = None
        elif kind == "pid1-handoff":
            allowed, expected = WORKSPACE_DIAGNOSTIC_HANDOFF_STAGES, {"version", "kind", "stage", "errno", "error"}
            operation = None
        elif kind == "bootstrap":
            allowed = frozenset(WORKSPACE_DIAGNOSTIC_BOOTSTRAP_OPERATIONS)
            expected = {"version", "kind", "stage", "errno", "error", "syscall"}
            operation = WORKSPACE_DIAGNOSTIC_BOOTSTRAP_OPERATIONS.get(stage)
        else:
            return None, True
        fields = _workspace_diagnostic_errno_fields(value.get("errno"), value.get("error"))
        has_child_state = "child_state" in value
        expected_keys = expected
        if has_child_state:
            if kind != "bootstrap" or stage != "mount-readonly-procfs":
                return None, True
            expected_keys = expected | {"child_state"}
        if (set(value) != expected_keys or stage not in allowed or fields is None
                or (operation is not None and value.get("syscall") != operation)):
            return None, True
        child_state = None
        if has_child_state:
            child_state = value.get("child_state")
            if type(child_state) is not dict:
                return None, True
            try:
                child_state_bytes = json.dumps(
                    child_state, sort_keys=True, separators=(",", ":"),
                    ensure_ascii=True).encode("ascii")
            except (TypeError, ValueError, RecursionError):
                return None, True
            if len(child_state_bytes) > BOOTSTRAP_DIAGNOSTIC_LIMIT:
                return None, True
        result: dict[str, object] = {
            "kind": kind, "stage": stage, "errno": fields[0], "error": fields[1],
        }
        if operation is not None:
            result["syscall"] = operation
        if has_child_state:
            result["child_state"] = _workspace_diagnostic_without_nspid(child_state)
        return result, True

    lookup = WORKSPACE_DIAGNOSTIC_LEGACY_LOOKUP_RE.fullmatch(message)
    if lookup is not None:
        stage, raw_number, name = lookup.groups()
        if stage not in WORKSPACE_DIAGNOSTIC_LOOKUP_STAGES:
            return None, True
        number: object = None if raw_number == "none" else int(raw_number)
        fields = _workspace_diagnostic_errno_fields(number, name)
        if fields is None:
            return None, True
        return {"kind": "namespace-lookup", "stage": stage,
                "errno": fields[0], "error": fields[1]}, True

    handoff = WORKSPACE_DIAGNOSTIC_LEGACY_HANDOFF_RE.fullmatch(message)
    if handoff is not None:
        stage, raw_number, name = handoff.groups()
        if stage not in WORKSPACE_DIAGNOSTIC_HANDOFF_STAGES:
            return None, True
        number = None if raw_number == "none" else int(raw_number)
        fields = _workspace_diagnostic_errno_fields(number, name)
        if fields is None:
            return None, True
        return {"kind": "pid1-handoff", "stage": stage,
                "errno": fields[0], "error": fields[1]}, True

    bootstrap = WORKSPACE_DIAGNOSTIC_LEGACY_BOOTSTRAP_RE.fullmatch(message)
    if bootstrap is None:
        return None, True
    stage, operation, raw_number, name, child_json = bootstrap.groups()
    number = int(raw_number)
    fields = _workspace_diagnostic_errno_fields(number, name)
    expected_operation = WORKSPACE_DIAGNOSTIC_BOOTSTRAP_OPERATIONS.get(stage)
    if (stage == "bootstrap-refused" or fields is None
            or expected_operation is None or operation != expected_operation):
        return None, True
    try:
        child_state = _workspace_diagnostic_json(child_json)
    except (TypeError, ValueError, json.JSONDecodeError, RecursionError):
        child_state = None
    if type(child_state) is not dict:
        child_state = None
    else:
        child_state = _workspace_diagnostic_without_nspid(child_state)
    return {
        "kind": "bootstrap", "stage": stage, "syscall": operation,
        "errno": fields[0], "error": fields[1], "child_state": child_state,
    }, True


def workspace_diagnostic_is_primary(record: dict[str, object]) -> bool:
    """Return whether an event is an initiating failure rather than cleanup."""
    kind = record.get("kind")
    stage = record.get("stage")
    if kind in {"namespace-lookup", "bootstrap"}:
        return True
    return kind == "pid1-handoff" and stage not in WORKSPACE_DIAGNOSTIC_CLEANUP_STAGES
# Filesystem types useful in bounded mount diagnostics. Anything else is
# normalized so mountinfo cannot smuggle arbitrary text into failure logs.
BOOTSTRAP_FILESYSTEMS = frozenset((
    "9p", "autofs", "bpf", "btrfs", "cgroup", "cgroup2", "configfs",
    "debugfs", "devpts", "devtmpfs", "efivarfs", "ext2", "ext3", "ext4",
    "f2fs", "fuse", "fuseblk", "iso9660", "mqueue", "nfs", "nfs4",
    "overlay", "proc", "ramfs", "rootfs", "securityfs", "squashfs",
    "sysfs", "tmpfs", "tracefs", "udf", "vfat", "virtiofs", "xfs",
))
# virtiofsd 1.13.2 main.rs capability policy, with inode handles disabled.
DAEMON_CAPS = frozenset((0, 1, 3, 4, 6, 7, 27, 31))
# The adapter pre-creates only the identity user namespace; native virtiofsd
# 1.13.2 owns its remaining namespace, proc, pivot, seccomp, and cap setup.
REVIEWED_VIRTIOFSD_VERSIONS = frozenset(("virtiofsd 1.13.2",))
# Needed only until the daemon's chroot/capng initialization has completed.
EXEC_CAPS = DAEMON_CAPS | {8, 18}  # SETPCAP, SYS_CHROOT
BOOTSTRAP_CAP_NAMES = (
    "CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER CAP_FSETID CAP_SETGID CAP_SETUID "
    "CAP_SETPCAP CAP_SYS_CHROOT CAP_SYS_ADMIN CAP_MKNOD CAP_SETFCAP")


class BootstrapOrder(str, Enum):
    """Reviewed namespace recipes; the candidate is never the default."""

    PRODUCTION = "production"
    PID_MOUNT_FIRST_CANDIDATE = "pid-mount-first-candidate"


class PidNamespaceOwner(str, Enum):
    """The user namespace which owns the PID namespace created by a recipe."""

    MAPPED_USER_NAMESPACE = "mapped-user-namespace"
    INITIAL_USER_NAMESPACE = "initial-user-namespace"


BOOTSTRAP_PID_NAMESPACE_OWNERS = {
    BootstrapOrder.PRODUCTION: PidNamespaceOwner.MAPPED_USER_NAMESPACE,
    BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE: PidNamespaceOwner.INITIAL_USER_NAMESPACE,
}


@dataclass(frozen=True)
class WorkspaceIdentityMaps:
    """Exact parent-written map payloads for the reviewed bootstrap contract.

    These are kernel uid_map/gid_map rows, not virtiofsd --uid-map/--gid-map
    arguments. The daemon must enter chroot as namespace root, with no inherited
    supplementary membership; mapping an ID does not grant group membership.
    """

    uid_map: str
    gid_map: str


@dataclass(frozen=True)
class ProcMountEvidence:
    """One mountinfo record captured in the namespace where it is visible."""

    mount_id: str
    root: str
    mountpoint: str
    mount_options: frozenset[str]
    filesystem: str
    source: str = "proc"
    optional_fields: frozenset[str] = frozenset()
    super_options: frozenset[str] = frozenset()
    device: str = ""


@dataclass(frozen=True)
class CandidateScratch:
    """Generated candidate scratch plus its pre-transition ancestry identities."""

    staging_root: pathlib.Path
    child_name: str
    root_identity: tuple[int, int]
    run_identity: tuple[int, int]
    staging_identity: tuple[int, int]
    scratch_identity: tuple[int, int]
    proc_mountpoint_identity: tuple[int, int]
    service_uid: int
    service_gid: int

    @property
    def scratch_path(self) -> pathlib.Path:
        return self.staging_root / self.child_name

    @property
    def proc_path(self) -> pathlib.Path:
        return self.scratch_path / "pre-userns-proc"


@dataclass(frozen=True)
class PreparedProcMount:
    """Restricted proc mount identified by current paths, never an old-namespace FD."""

    scratch: CandidateScratch
    source_identity: tuple[int, int]
    pid_namespace_identity: tuple[int, int]


def owner_secondary_gids(owner_gid: int, supplementary_gids: list[int] | tuple[int, ...]
                         ) -> tuple[int, ...]:
    """Validate and order an NSS snapshot without broadening or truncating it."""
    if (type(owner_gid) is not int or not 0 <= owner_gid < 2**32 - 1
            or not isinstance(supplementary_gids, (list, tuple))
            or len(supplementary_gids) > 65536
            or any(type(gid) is not int or not 0 <= gid < 2**32 - 1
                   for gid in supplementary_gids)):
        raise Refused("workspace owner supplementary GID snapshot is malformed")
    secondary = tuple(sorted(set(supplementary_gids) - {owner_gid}))
    if len(secondary) > MAX_OWNER_SUPPLEMENTARY_GROUPS:
        raise Refused("workspace owner supplementary GID snapshot exceeds its fixed bound")
    return secondary


def workspace_identity_maps(*, service_uid: int, service_gid: int,
                             owner_uid: int, owner_gid: int,
                             supplementary_gids: list[int] | tuple[int, ...]
                             ) -> WorkspaceIdentityMaps:
    """Construct bounded singleton maps; never truncate or map host root UID.

    Account allocation/private-account verification remains the caller's job.
    Secondary inode GIDs must be mapped for scoped namespace DAC capabilities;
    foreign-UID/group-only access and unmapped historical GIDs are unsupported.
    This constructor does not change any host file metadata or group membership.
    """
    if (type(service_uid) is not int or not 1 <= service_uid < 1000
            or type(service_gid) is not int or not 1 <= service_gid < 1000
            or type(owner_uid) is not int or not 1 <= owner_uid < 2**32 - 1
            or type(owner_gid) is not int or not 0 <= owner_gid < 2**32 - 1
            or service_uid == owner_uid or service_gid == owner_gid):
        raise Refused("workspace namespace service/owner identities are invalid or overlap")
    secondary = owner_secondary_gids(owner_gid, supplementary_gids)
    if service_gid in secondary:
        raise Refused("workspace service GID must not belong to the owner")
    uid_rows = ((0, service_uid), (1000, owner_uid))
    gid_rows = ((0, service_gid), (1000, owner_gid),
                *((1001 + index, gid) for index, gid in enumerate(secondary)))
    return WorkspaceIdentityMaps(
        uid_map="".join(f"{inside} {outside} 1\n" for inside, outside in uid_rows),
        gid_map="".join(f"{inside} {outside} 1\n" for inside, outside in gid_rows))


def _inside(path: pathlib.Path, parent: pathlib.Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def validate_workspace(raw_path: str, *, uid: int, home: pathlib.Path,
                       repository: pathlib.Path, protected_roots: tuple[pathlib.Path, ...],
                       mountpoints=(), unsafe_recurse: bool = False) -> Workspace:
    if type(uid) is not int or uid <= 0 or not isinstance(raw_path, str) or not raw_path:
        raise Refused("workspace path or owner identity is invalid")
    if type(unsafe_recurse) is not bool:
        raise Refused("unsafe-recurse authorization must be explicit")
    raw = pathlib.Path(raw_path).expanduser()
    if not raw.is_absolute():
        raw = pathlib.Path.cwd() / raw
    try:
        path = raw.resolve(strict=True)
        home_path = pathlib.Path(home).resolve(strict=True)
        repo_path = pathlib.Path(repository).resolve(strict=True)
        protected = tuple(pathlib.Path(item).resolve(strict=False) for item in protected_roots)
        nested_mounts = tuple(pathlib.Path(item).resolve(strict=False) for item in mountpoints)
    except OSError as error:
        raise Refused("workspace path or protected boundary cannot be resolved") from error
    if path == pathlib.Path("/") or path == home_path:
        raise Refused("filesystem root and the complete home directory cannot be shared")
    try:
        info = os.lstat(path)
    except OSError as error:
        raise Refused("workspace directory is unavailable") from error
    if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid != uid or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)):
        raise Refused("workspace must be an owner-controlled directory without group/world write")
    if any(_inside(path, boundary) or _inside(boundary, path) for boundary in protected):
        raise Refused("workspace overlaps protected installation or VM state")
    if any(_inside(mount, path) and mount != path for mount in nested_mounts):
        raise Refused("workspace contains a nested mount boundary")
    if _inside(path, repo_path):
        if not unsafe_recurse:
            raise Refused("sharing the Little Mester repository requires --unsafe-recurse")
    elif _inside(repo_path, path):
        raise Refused("workspace parent contains the Little Mester repository; choose a narrower directory")
    return Workspace(path, (info.st_dev, info.st_ino), uid, unsafe_recurse)


def verify_identity(workspace: Workspace) -> None:
    try:
        info = os.lstat(workspace.path)
    except OSError as error:
        raise Refused("workspace directory changed or disappeared after validation") from error
    if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid != workspace.uid
            or (info.st_dev, info.st_ino) != workspace.identity):
        raise Refused("workspace directory changed after validation")


def _payload(workspace: Workspace) -> dict:
    return {"version": 1, "path": str(workspace.path), "uid": workspace.uid,
            "device": workspace.identity[0], "inode": workspace.identity[1],
            "unsafe_recurse": workspace.unsafe_recurse}


def write_assignment(path: pathlib.Path, workspace: Workspace, *, uid: int,
                     file_uid: int | None = None, file_gid: int = -1,
                     mode: int = 0o600, replace: bool = False) -> None:
    """Atomically persist private owner assignment; never follow a target symlink."""
    path = pathlib.Path(path)
    verify_identity(workspace)
    try:
        parent = path.parent
        parent_info = os.lstat(parent)
        if (not stat.S_ISDIR(parent_info.st_mode) or stat.S_ISLNK(parent_info.st_mode)
                or parent_info.st_uid not in (0, uid)
                or parent_info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)):
            raise Refused("workspace assignment parent is not protected")
        exists = False
        try:
            old = os.lstat(path)
            exists = True
        except FileNotFoundError:
            old = None
        if exists and not replace:
            raise Refused("preserving pre-existing workspace assignment evidence")
        if exists and (not stat.S_ISREG(old.st_mode) or stat.S_ISLNK(old.st_mode)
                       or old.st_uid != 0 or stat.S_IMODE(old.st_mode) != mode
                       or old.st_nlink != 1):
            raise Refused("preserving unsafe pre-existing workspace assignment")
        temp = parent / f".{path.name}.{secrets.token_hex(12)}.tmp"
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
        try:
            payload = (json.dumps(_payload(workspace), sort_keys=True, separators=(",", ":")) + "\n").encode()
            view = memoryview(payload)
            while view:
                count = os.write(fd, view)
                if count <= 0:
                    raise Refused("workspace assignment write made no progress")
                view = view[count:]
            os.fchmod(fd, mode)
            os.fchown(fd, uid if file_uid is None else file_uid, file_gid)
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            if exists:
                os.replace(temp, path)
            else:
                os.link(temp, path, follow_symlinks=False)
                os.unlink(temp)
            dirfd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(dirfd)
            finally:
                os.close(dirfd)
        except BaseException:
            try:
                os.unlink(temp)
            except OSError:
                pass
            raise
    except OSError as error:
        raise Refused("could not safely persist workspace assignment") from error


def read_assignment(path: pathlib.Path, *, uid: int,
                    verify_path: bool = True) -> Workspace:
    path = pathlib.Path(path)
    try:
        info = os.lstat(path)
        root_owned_assignment = info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o640
        if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
                or (info.st_uid, stat.S_IMODE(info.st_mode)) not in ((uid, 0o600), (0, 0o640))
                or info.st_nlink != 1 or info.st_size > 4096):
            raise Refused("workspace assignment has unsafe owner, type, mode, or size")
        if root_owned_assignment:
            try:
                control_gid = grp.getgrnam("lm-vm-control").gr_gid
            except KeyError as error:
                raise Refused("workspace control group is unavailable") from error
            if info.st_gid != control_gid:
                raise Refused("root workspace assignment is not readable through the fixed control group")
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            opened = os.fstat(fd)
            if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                raise Refused("workspace assignment changed while opening")
            raw = os.read(fd, 4097)
        finally:
            os.close(fd)
        value = json.loads(raw)
    except Refused:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise Refused("workspace assignment is missing or malformed") from error
    if (not isinstance(value, dict)
            or set(value) != {"version", "path", "uid", "device", "inode", "unsafe_recurse"}
            or value["version"] != 1 or type(value["uid"]) is not int or value["uid"] != uid
            or type(value["device"]) is not int or type(value["inode"]) is not int
            or type(value["unsafe_recurse"]) is not bool
            or not isinstance(value["path"], str) or not pathlib.Path(value["path"]).is_absolute()):
        raise Refused("workspace assignment does not match the fixed schema")
    workspace = Workspace(pathlib.Path(value["path"]), (value["device"], value["inode"]),
                          uid, value["unsafe_recurse"])
    if verify_path:
        verify_identity(workspace)
    return workspace


def assignment_owner_uid(path: pathlib.Path = ASSIGNMENT) -> int:
    """Read only the owner field after validating the protected root file envelope."""
    path = pathlib.Path(path)
    try:
        info = os.lstat(path)
        control_gid = grp.getgrnam("lm-vm-control").gr_gid
        if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
                or info.st_uid != 0 or info.st_gid != control_gid
                or stat.S_IMODE(info.st_mode) != 0o640 or info.st_nlink != 1
                or info.st_size > 4096):
            raise Refused("root workspace assignment has unsafe metadata")
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            opened = os.fstat(fd)
            if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                raise Refused("root workspace assignment changed while opening")
            value = json.loads(os.read(fd, 4097))
        finally:
            os.close(fd)
    except Refused:
        raise
    except (OSError, KeyError, UnicodeError, json.JSONDecodeError) as error:
        raise Refused("root workspace assignment is unavailable or malformed") from error
    if (not isinstance(value, dict)
            or set(value) != {"version", "path", "uid", "device", "inode", "unsafe_recurse"}
            or type(value.get("uid")) is not int or value.get("uid") <= 0):
        raise Refused("root workspace assignment has an invalid owner identity")
    return value["uid"]


def _mountpoints() -> tuple[pathlib.Path, ...]:
    points = []
    try:
        lines = pathlib.Path("/proc/self/mountinfo").read_text(encoding="utf-8").splitlines()
    except OSError as error:
        raise Refused("host mount table is unavailable") from error
    for line in lines:
        fields = line.split()
        if len(fields) < 5:
            raise Refused("host mount table is malformed")
        encoded = fields[4]
        for sequence, character in (("\\040", " "), ("\\011", "\t"),
                                    ("\\012", "\n"), ("\\134", "\\")):
            encoded = encoded.replace(sequence, character)
        points.append(pathlib.Path(encoded))
    return tuple(points)


def reject_nested_mounts(mountpoints: tuple[pathlib.Path, ...], *,
                         share_root: pathlib.Path = SHARE_DIR) -> None:
    for point in mountpoints:
        if point != share_root and share_root in point.parents:
            raise Refused("workspace contains a nested mount boundary")


def _mount_context(path: pathlib.Path) -> dict:
    """Return bounded mount metadata for path without disclosing host paths."""
    try:
        lines = pathlib.Path("/proc/self/mountinfo").read_text(encoding="utf-8").splitlines()
    except OSError as error:
        return {"mountinfo": "unavailable", "errno": error.errno}
    best = None
    for line in lines:
        fields = line.split()
        if len(fields) < 10 or "-" not in fields:
            continue
        separator = fields.index("-")
        if separator + 2 >= len(fields):
            continue
        mountpoint = fields[4]
        for sequence, character in (("\\040", " "), ("\\011", "\t"),
                                    ("\\012", "\n"), ("\\134", "\\")):
            mountpoint = mountpoint.replace(sequence, character)
        point = pathlib.Path(mountpoint)
        if path == point or point in path.parents:
            if best is None or len(point.parts) > best[0]:
                best = (len(point.parts), {
                    "mount_id": int(fields[0]),
                    "is_exact_mountpoint": path == point,
                    "filesystem": fields[separator + 1],
                })
    return best[1] if best is not None else {"mountinfo": "no-covering-entry"}


def mount_id_for(path: pathlib.Path) -> int:
    """Return the most-specific host mount ID covering a validated workspace."""
    context = _mount_context(path)
    mount_id = context.get("mount_id")
    if type(mount_id) is not int or mount_id <= 0:
        raise Refused("workspace mount identity is unavailable")
    return mount_id


def open_directory_nofollow(path: pathlib.Path) -> tuple[int, os.stat_result]:
    """Open every component of one absolute directory without following links."""
    path = pathlib.Path(path)
    if (not path.is_absolute() or path == pathlib.Path("/")
            or ".." in path.parts or str(path) != os.path.normpath(str(path))):
        raise Refused("workspace path is not canonical and absolute")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(path.anchor, flags)
    try:
        for component in path.parts[1:]:
            child = os.open(component, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        info = os.fstat(fd)
        if not stat.S_ISDIR(info.st_mode):
            raise Refused("workspace path is not a directory")
        return fd, info
    except BaseException:
        os.close(fd)
        raise


def directory_identity_chain(path: pathlib.Path) -> tuple[tuple[int, int], ...]:
    """Return each opened directory identity from / to path, rejecting links."""
    path = pathlib.Path(path)
    if (not path.is_absolute() or path == pathlib.Path("/")
            or ".." in path.parts or str(path) != os.path.normpath(str(path))):
        raise Refused("workspace path is not canonical and absolute")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(path.anchor, flags)
    identities = []
    try:
        info = os.fstat(fd)
        identities.append((info.st_dev, info.st_ino))
        for component in path.parts[1:]:
            child = os.open(component, flags, dir_fd=fd)
            os.close(fd)
            fd = child
            info = os.fstat(fd)
            identities.append((info.st_dev, info.st_ino))
        return tuple(identities)
    finally:
        os.close(fd)


def _path_identity(path: pathlib.Path) -> dict:
    try:
        info = os.stat(path, follow_symlinks=False)
    except OSError as error:
        return {"state": "unavailable", "errno": error.errno,
                "error": errno.errorcode.get(error.errno, "UNKNOWN")}
    return {
        "state": "present",
        "kind": "directory" if stat.S_ISDIR(info.st_mode) else "other",
        "device": info.st_dev,
        "inode": info.st_ino,
        "uid": info.st_uid,
        "gid": info.st_gid,
        "mode": stat.S_IMODE(info.st_mode),
    }


def _source_visibility(path: pathlib.Path, source: dict, mount: dict) -> str:
    if source.get("state") == "present":
        return "visible"
    if source.get("error") in ("EACCES", "EPERM"):
        return "inaccessible"
    if (source.get("error") == "ENOENT" and str(path).startswith("/home/")
            and mount.get("filesystem") == "tmpfs"):
        return "hidden-by-ProtectHome-tmpfs"
    if source.get("error") == "ENOENT":
        try:
            os.stat(path.parent, follow_symlinks=False)
            return "missing-source"
        except PermissionError:
            return "inaccessible-parent"
        except FileNotFoundError:
            return "missing-parent"
        except OSError:
            return "inaccessible-parent"
    return "unavailable"


def _workspace_bind_diagnostic(workspace: Workspace, target: pathlib.Path,
                               dropin_matches: bool) -> dict:
    source = _path_identity(workspace.path)
    destination = _path_identity(target)
    source_mount = _mount_context(workspace.path)
    target_mount = _mount_context(target)
    expected = {"device": workspace.identity[0], "inode": workspace.identity[1]}
    source_matches = (source.get("state") == "present"
                      and (source.get("device"), source.get("inode")) == workspace.identity)
    target_matches = (destination.get("state") == "present"
                      and (destination.get("device"), destination.get("inode")) == workspace.identity)
    source_visibility = _source_visibility(workspace.path, source, source_mount)
    if not dropin_matches:
        diagnosis = "incorrect-bind-configuration"
    elif source["state"] == "present" and not source_matches:
        diagnosis = "approved-source-replaced"
    elif destination["state"] == "unavailable":
        diagnosis = "destination-inaccessible" if destination.get("error") in (
            "EACCES", "EPERM") else "destination-missing-or-bind-absent"
    elif not target_mount.get("is_exact_mountpoint"):
        diagnosis = "bind-absent-or-wrong-destination"
    elif not target_matches:
        diagnosis = "bind-target-identity-mismatch"
    else:
        diagnosis = "approved-bind-present"
    return {
        "event": "workspace_bind_identity",
        "diagnosis": diagnosis,
        "expected": expected,
        "source": source,
        "source_visibility": source_visibility,
        "source_matches_assignment": source_matches if source["state"] == "present" else None,
        "source_mount": source_mount,
        "destination": destination,
        "destination_matches_assignment": target_matches,
        "destination_mount": target_mount,
        "dropin_matches_assignment": dropin_matches,
    }


def _log_workspace_bind_diagnostic(workspace: Workspace, target: pathlib.Path,
                                   dropin_matches: bool) -> None:
    try:
        detail = _workspace_bind_diagnostic(workspace, target, dropin_matches)
        print("WORKSPACE_BIND_DIAGNOSTIC " + json.dumps(detail, sort_keys=True,
                                                        separators=(",", ":")),
              file=sys.stderr, flush=True)
    except (OSError, ValueError, TypeError):
        # Diagnostics must never change fail-closed startup behavior.
        print("WORKSPACE_BIND_DIAGNOSTIC {\"event\":\"unavailable\"}",
              file=sys.stderr, flush=True)


def _verify_bind_identity(workspace: Workspace, target: pathlib.Path,
                          dropin_matches: bool) -> None:
    source = _path_identity(workspace.path)
    destination = _path_identity(target)
    source_mount = _mount_context(workspace.path)
    target_mount = _mount_context(target)
    if source["state"] == "present" and (
            source.get("device"), source.get("inode")) != workspace.identity:
        _log_workspace_bind_diagnostic(workspace, target, dropin_matches)
        raise Refused("approved host workspace source changed after assignment")
    if (source["state"] != "present"
            and _source_visibility(workspace.path, source, source_mount)
            != "hidden-by-ProtectHome-tmpfs"):
        _log_workspace_bind_diagnostic(workspace, target, dropin_matches)
        raise Refused("approved host workspace source is missing or inaccessible at service startup")
    if (destination["state"] != "present" or destination.get("kind") != "directory"
            or (destination.get("device"), destination.get("inode")) != workspace.identity
            or not target_mount.get("is_exact_mountpoint") or not dropin_matches):
        _log_workspace_bind_diagnostic(workspace, target, dropin_matches)
        raise Refused("host workspace bind target differs from the approved source identity")
def _systemd_bind_path(path: pathlib.Path, destination: pathlib.Path = SHARE_DIR) -> str:
    raw = str(path)
    target = str(destination)
    if not raw.startswith("/") or not target.startswith("/"):
        raise Refused("workspace path must be absolute before generating systemd BindPaths")
    # BindPaths has its own colon/list parser after unit-file parsing. In the
    # supported systemd versions, backslash and quote escaping is not preserved
    # as a literal path in this field (and whole-item quotes duplicate fields).
    # Emit only a conservative alphabet that needs no parser escaping; reject
    # everything else before configure() publishes either file.
    safe = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/._-")
    if any(character not in safe for character in raw):
        raise Refused(
            "workspace path contains characters unsupported by systemd BindPaths; "
            "use only ASCII letters, digits, '/', '.', '_' or '-'")
    if any(character not in safe for character in target):
        raise Refused("workspace bind target contains unsupported systemd path characters")
    return f"[Service]\nBindPaths={raw}:{target}\n"


def effective_bind_paths_match(value: str, source: pathlib.Path | str,
                               destination: pathlib.Path | str) -> bool:
    """Accept exactly one effective recursive bind with the requested endpoints."""
    return value.split(":") == [str(source), str(destination), "rbind"]


def verify_host_assignment(uid: int) -> Workspace:
    """Validate assignment and generated systemd source before lifecycle actions."""
    workspace = read_assignment(ASSIGNMENT, uid=uid)
    try:
        actual = DROPIN.read_bytes()
    except OSError as error:
        raise Refused("workspace systemd bind configuration is unavailable") from error
    if actual != _systemd_bind_path(workspace.path).encode("utf-8"):
        raise Refused("workspace assignment and systemd bind configuration disagree")
    return workspace


def _atomic_root_file(path: pathlib.Path, payload: bytes, *, mode: int, group: int,
                      replace: bool) -> None:
    if os.geteuid() != 0:
        raise Refused("workspace configuration is root-only")
    try:
        parent = path.parent
        parent_info = os.lstat(parent)
        if (not stat.S_ISDIR(parent_info.st_mode) or stat.S_ISLNK(parent_info.st_mode)
                or parent_info.st_uid != 0 or parent_info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)):
            raise Refused("workspace configuration parent is not root-protected")
        try:
            old = os.lstat(path)
        except FileNotFoundError:
            old = None
        if old is not None:
            if (not replace or not stat.S_ISREG(old.st_mode) or stat.S_ISLNK(old.st_mode)
                    or old.st_uid != 0 or old.st_gid != group
                    or stat.S_IMODE(old.st_mode) != mode or old.st_nlink != 1):
                raise Refused("preserving pre-existing workspace configuration evidence")
        temp = parent / f".{path.name}.{secrets.token_hex(12)}.tmp"
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
        try:
            view = memoryview(payload)
            while view:
                count = os.write(fd, view)
                if count <= 0:
                    raise Refused("workspace configuration write made no progress")
                view = view[count:]
            os.fchmod(fd, mode)
            os.fchown(fd, 0, group)
            os.fsync(fd)
        finally:
            os.close(fd)
        if old is None:
            os.link(temp, path, follow_symlinks=False)
            os.unlink(temp)
        else:
            os.replace(temp, path)
        dirfd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(dirfd)
        finally:
            os.close(dirfd)
    except OSError as error:
        raise Refused("could not safely write root workspace configuration") from error


def _remove_root_file_if_unchanged(path: pathlib.Path, payload: bytes, *, mode: int,
                                   group: int) -> None:
    """Remove a newly published config file only if it is still our exact file."""
    dirfd = -1
    fd = -1
    try:
        dirfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        info = os.stat(path.name, dir_fd=dirfd, follow_symlinks=False)
        if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
                or info.st_uid != 0 or info.st_gid != group
                or stat.S_IMODE(info.st_mode) != mode or info.st_nlink != 1):
            raise Refused("preserving changed workspace configuration during rollback")
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dirfd)
        opened = os.fstat(fd)
        if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
            raise Refused("workspace configuration changed while rolling back")
        contents = bytearray()
        while len(contents) <= len(payload):
            chunk = os.read(fd, min(4096, len(payload) + 1 - len(contents)))
            if not chunk:
                break
            contents.extend(chunk)
        if bytes(contents) != payload:
            raise Refused("preserving changed workspace configuration during rollback")
        current = os.stat(path.name, dir_fd=dirfd, follow_symlinks=False)
        if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino):
            raise Refused("workspace configuration changed before rollback removal")
        os.unlink(path.name, dir_fd=dirfd)
        os.fsync(dirfd)
    except FileNotFoundError:
        return
    except OSError as error:
        raise Refused("could not safely roll back workspace configuration") from error
    finally:
        if fd >= 0:
            os.close(fd)
        if dirfd >= 0:
            os.close(dirfd)


def _restore_workspace_pair(assignment_path: pathlib.Path, dropin_path: pathlib.Path, *,
                            assignment: bytes, previous_assignment: bytes | None,
                            dropin: bytes, previous_dropin: bytes | None,
                            control_gid: int) -> None:
    """Restore only our published files, and only if both match known states."""
    def current_bytes(path: pathlib.Path) -> bytes | None:
        try:
            return path.read_bytes()
        except FileNotFoundError:
            return None
        except OSError as error:
            raise Refused("workspace configuration cannot be inspected during rollback") from error

    current_dropin = current_bytes(dropin_path)
    current_assignment = current_bytes(assignment_path)
    if (current_dropin not in (dropin, previous_dropin)
            or current_assignment not in (assignment, previous_assignment)):
        raise Refused(
                "workspace configuration changed during rollback; preserving both files for recovery")

    if current_dropin == dropin:
        if previous_dropin is None:
            _remove_root_file_if_unchanged(dropin_path, dropin, mode=0o644, group=0)
        else:
            _atomic_root_file(dropin_path, previous_dropin,
                              mode=0o644, group=0, replace=True)
    if current_assignment == assignment:
        if previous_assignment is None:
            _remove_root_file_if_unchanged(
                assignment_path, assignment, mode=0o640, group=control_gid)
        else:
            _atomic_root_file(assignment_path, previous_assignment,
                              mode=0o640, group=control_gid, replace=True)


def _default_unit_state(unit: str) -> dict[str, str]:
    if unit not in DEFAULT_UNITS:
        raise Refused("default workspace lifecycle unit is outside its fixed set")
    try:
        result = subprocess.run(
            ["/usr/bin/systemctl", "show", "--no-pager",
             "--property=LoadState", "--property=ActiveState", "--property=MainPID",
             "--property=ControlGroup", unit],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, timeout=10, check=False)
    except (OSError, subprocess.SubprocessError) as error:
        raise Refused("default workspace lifecycle state is unavailable") from error
    if result.returncode:
        raise Refused("default workspace lifecycle state query failed")
    values = {}
    for line in result.stdout.splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        if key in values:
            raise Refused("default workspace lifecycle state is ambiguous")
        values[key] = value
    if (values.get("LoadState") != "loaded"
            or values.get("ActiveState") not in ("active", "activating", "deactivating",
                                                  "failed", "inactive")
            or re.fullmatch(r"[0-9]{1,10}", values.get("MainPID", "")) is None):
        raise Refused("default workspace lifecycle state is malformed or unsupported")
    group = values.get("ControlGroup", "")
    if group:
        path = pathlib.PurePosixPath(group)
        if (not path.is_absolute() or ".." in path.parts or "//" in group
                or not path.is_relative_to(pathlib.PurePosixPath("/system.slice"))):
            raise Refused("default workspace service cgroup is outside the fixed system slice")
    return values


def _take_default_reassignment_lock(control_gid: int) -> int:
    try:
        fd = os.open(CODE_UPDATE_LOCK, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != control_gid
                or stat.S_IMODE(info.st_mode) != 0o660 or info.st_nlink != 1
                or info.st_size != 0):
            raise Refused("default workspace lifecycle lock has unsafe metadata")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise Refused("default workspace reassignment raced another VM lifecycle operation") from error
        if CODE_UPDATE_MARKER.exists() or CODE_UPDATE_MARKER.is_symlink():
            raise Refused("default workspace reassignment is blocked by an incomplete code update")
        return fd
    except BaseException:
        if "fd" in locals():
            os.close(fd)
        raise


def _require_empty_default_cgroup(raw_group: str, *, unit: str) -> None:
    if unit not in DEFAULT_UNITS:
        raise Refused("default workspace cgroup check is outside its fixed unit set")
    group = pathlib.PurePosixPath(raw_group)
    if (not group.is_absolute() or ".." in group.parts
            or not group.is_relative_to(pathlib.PurePosixPath("/system.slice"))):
        raise Refused("default workspace cgroup path is unsafe")
    path = CGROUP_ROOT / str(group).lstrip("/")
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return
    except OSError as error:
        raise Refused("default workspace cgroup is unavailable") from error
    if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
        raise Refused("default workspace cgroup path is not a real directory")
    if _cgroup_members(str(group)):
        raise Refused(f"default workspace cgroup still has processes: {unit}")


def _require_no_default_unit_jobs() -> None:
    try:
        result = subprocess.run(
            ["/usr/bin/systemctl", "list-jobs", "--no-legend", "--no-pager", "--plain"],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, timeout=10, check=False)
    except (OSError, subprocess.SubprocessError) as error:
        raise Refused("default workspace systemd job state is unavailable") from error
    if result.returncode:
        raise Refused("default workspace systemd job query failed")
    for line in result.stdout.splitlines():
        fields = line.split()
        if not fields or line.strip() == "No jobs running.":
            continue
        if len(fields) < 4 or not fields[0].isdecimal():
            raise Refused("default workspace systemd job output is malformed")
        if fields[1] in DEFAULT_UNITS:
            raise Refused("default workspace unit still has a pending systemd job")


def _revoke_default_workspace_access() -> int:
    """Stop all default consumers, then hold the lifecycle lock through publication."""
    before = {unit: _default_unit_state(unit) for unit in DEFAULT_UNITS}
    try:
        stopped = subprocess.run(
            ["/usr/bin/systemctl", "stop", *DEFAULT_UNITS],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, timeout=60, check=False)
    except (OSError, subprocess.SubprocessError) as error:
        raise Refused("default workspace consumers could not be stopped") from error
    if stopped.returncode:
        raise Refused("default workspace consumers could not be stopped")

    control_gid = grp.getgrnam("lm-vm-control").gr_gid
    lock_fd = _take_default_reassignment_lock(control_gid)
    try:
        after = {unit: _default_unit_state(unit) for unit in DEFAULT_UNITS}
        for unit in DEFAULT_UNITS:
            state = after[unit]
            if state["ActiveState"] not in ("inactive", "failed") or state["MainPID"] != "0":
                raise Refused(f"default workspace stop left a live consumer: {unit}")
            captured = {f"/system.slice/{unit}", before[unit].get("ControlGroup", ""),
                        state.get("ControlGroup", "")} - {""}
            for group in sorted(captured):
                _require_empty_default_cgroup(group, unit=unit)
        _require_no_default_unit_jobs()
        return lock_fd
    except BaseException:
        os.close(lock_fd)
        raise


def configure(raw_path: str, repository: pathlib.Path, *, owner_uid: int,
              unsafe_recurse: bool, reassign: bool) -> Workspace:
    if os.geteuid() != 0:
        raise Refused("workspace assignment requires the fixed root configurator")
    try:
        owner = pwd.getpwuid(owner_uid)
        control_gid = grp.getgrnam("lm-vm-control").gr_gid
    except KeyError as error:
        raise Refused("workspace owner or control group is unavailable") from error
    if owner_uid == 0:
        raise Refused("root cannot be the workspace owner")
    lock_path = pathlib.Path("/run/little-mester-vm-workspace-config.lock")
    lock_fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    lifecycle_lock_fd = None
    try:
        lock_info = os.fstat(lock_fd)
        if (not stat.S_ISREG(lock_info.st_mode) or lock_info.st_uid != 0
                or stat.S_IMODE(lock_info.st_mode) != 0o600 or lock_info.st_nlink != 1):
            raise Refused("workspace configuration lock has unsafe metadata")
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        home = pathlib.Path(owner.pw_dir)
        workspace = validate_workspace(
            raw_path, uid=owner_uid, home=home, repository=repository,
            protected_roots=(pathlib.Path("/etc/little-mester-vm"),
                             pathlib.Path("/var/lib/little-mester-vm"),
                             pathlib.Path("/opt/little-mester")),
            mountpoints=_mountpoints(), unsafe_recurse=unsafe_recurse)
        try:
            previous = read_assignment(ASSIGNMENT, uid=owner_uid,
                                       verify_path=not reassign)
        except Refused as error:
            if "missing or malformed" not in str(error):
                raise
            previous = None
        if previous is not None and previous != workspace and not reassign:
            raise Refused("workspace is already assigned; use explicit --reassign while the VM is stopped")
        if previous == workspace:
            for unit in DEFAULT_UNITS:
                state = subprocess.run(["/usr/bin/systemctl", "show", "--property=ActiveState",
                                        "--value", unit], stdin=subprocess.DEVNULL,
                                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                       text=True, check=False)
                if state.returncode or state.stdout.strip() not in ("inactive", "failed"):
                    raise Refused("workspace configuration can only be checked while fixed services are stopped")
            try:
                if DROPIN.read_bytes() != _systemd_bind_path(workspace.path).encode("utf-8"):
                    raise Refused("workspace assignment and systemd bind configuration disagree")
            except OSError as error:
                raise Refused("workspace systemd bind configuration is unavailable") from error
            return workspace
        rendered = _systemd_bind_path(workspace.path).encode("utf-8")
        assignment = (json.dumps(_payload(workspace), sort_keys=True, separators=(",", ":")) + "\n").encode()
        lifecycle_lock_fd = _revoke_default_workspace_access()
        previous_assignment_bytes = ASSIGNMENT.read_bytes() if previous is not None else None
        if previous is None:
            try:
                os.lstat(ASSIGNMENT)
            except FileNotFoundError:
                pass
            else:
                raise Refused("preserving pre-existing workspace assignment evidence")
        try:
            dropin_info = os.lstat(DROPIN)
        except FileNotFoundError:
            previous_dropin_bytes = None
        else:
            if (not stat.S_ISREG(dropin_info.st_mode) or stat.S_ISLNK(dropin_info.st_mode)
                    or dropin_info.st_uid != 0 or dropin_info.st_gid != 0
                    or stat.S_IMODE(dropin_info.st_mode) != 0o644 or dropin_info.st_nlink != 1):
                raise Refused("preserving pre-existing workspace drop-in with unsafe metadata")
            previous_dropin_bytes = DROPIN.read_bytes()
        reload_attempted = False
        try:
            _atomic_root_file(ASSIGNMENT, assignment, mode=0o640, group=control_gid,
                              replace=previous is not None)
            _atomic_root_file(DROPIN, rendered, mode=0o644, group=0, replace=reassign)
            reload_attempted = True
            subprocess.run(["/usr/bin/systemctl", "daemon-reload"], check=True,
                           stdin=subprocess.DEVNULL)
        except BaseException as primary_error:
            # The two files cannot be renamed as one filesystem transaction.
            # Inspect both before mutating either: a concurrent root writer
            # must not have its assignment paired with our rollback drop-in.
            try:
                _restore_workspace_pair(
                    ASSIGNMENT, DROPIN, assignment=assignment,
                    previous_assignment=previous_assignment_bytes,
                    dropin=rendered, previous_dropin=previous_dropin_bytes,
                    control_gid=control_gid)
                if reload_attempted:
                    subprocess.run(["/usr/bin/systemctl", "daemon-reload"], check=True,
                                   stdin=subprocess.DEVNULL)
            except BaseException as rollback_error:
                raise Refused(
                    "workspace configuration failed and rollback/reload also failed; "
                    "preserving both files for recovery"
                ) from rollback_error
            raise primary_error
        return workspace
    finally:
        try:
            if lifecycle_lock_fd is not None:
                os.close(lifecycle_lock_fd)
        finally:
            os.close(lock_fd)


def fix_socket_permissions() -> None:
    """Wait for and verify the owner-created socket; never mutate it as root."""
    deadline = time.monotonic() + 8
    while True:
        try:
            info = os.lstat(SOCKET)
            break
        except FileNotFoundError:
            if time.monotonic() >= deadline:
                raise Refused("virtiofsd did not create its socket before the startup deadline")
            time.sleep(0.05)
    try:
        assignment_uid = assignment_owner_uid()
        if os.geteuid() != assignment_uid:
            raise Refused("virtiofs socket readiness must run as the assigned workspace owner")
        read_assignment(ASSIGNMENT, uid=assignment_uid, verify_path=False)
        owner = pwd.getpwuid(assignment_uid)
        control_gid = grp.getgrnam("lm-vm-control").gr_gid
        directory = os.lstat(SOCKET_DIR)
    except (KeyError, OSError) as error:
        raise Refused("workspace runtime directory or socket is unavailable") from error
    if (not stat.S_ISDIR(directory.st_mode) or directory.st_uid != 0
            or directory.st_gid != control_gid or stat.S_IMODE(directory.st_mode) != 0o750
            or not stat.S_ISSOCK(info.st_mode) or info.st_uid != owner.pw_uid
            or info.st_gid != control_gid or stat.S_IMODE(info.st_mode) not in (0o660, 0o770)
            or info.st_nlink != 1):
        raise Refused("virtiofs socket has unsafe type, owner, or runtime directory")
    # Keep the endpoint directory root-controlled so the enrolled owner can
    # traverse it through the control group but cannot replace the listener.
    # The staged socket itself carries the assigned owner and control group.
    os.chmod(SOCKET, 0o660, follow_symlinks=False)
    directory = os.lstat(SOCKET_DIR)
    info = os.lstat(SOCKET)
    if (not stat.S_ISDIR(directory.st_mode) or directory.st_uid != 0
            or directory.st_gid != control_gid or stat.S_IMODE(directory.st_mode) != 0o750
            or not stat.S_ISSOCK(info.st_mode) or info.st_uid != owner.pw_uid
            or info.st_gid != control_gid or stat.S_IMODE(info.st_mode) != 0o660
            or info.st_nlink != 1):
        raise Refused("virtiofs socket permissions did not normalize safely")


def verify_service_socket() -> None:
    try:
        info = os.lstat(SOCKET)
        expected_gid = grp.getgrnam("lm-vm-control").gr_gid
        directory = os.lstat(SOCKET_DIR)
        owner_uid = assignment_owner_uid()
    except (OSError, KeyError) as error:
        raise Refused("workspace virtiofs socket is unavailable") from error
    read_assignment(ASSIGNMENT, uid=owner_uid, verify_path=False)
    if (not stat.S_ISDIR(directory.st_mode) or directory.st_uid != 0
            or directory.st_gid != expected_gid or stat.S_IMODE(directory.st_mode) != 0o750
            or not stat.S_ISSOCK(info.st_mode) or info.st_uid != 0 or info.st_gid != expected_gid
            or stat.S_IMODE(info.st_mode) != 0o660 or info.st_nlink != 1):
        raise Refused("workspace virtiofs socket has unsafe access metadata; "
                      + _socket_metadata(SOCKET_DIR, SOCKET))


def verify_profile_service_socket(socket_dir: pathlib.Path, socket_path: pathlib.Path,
                                  *, owner_uid: int, vm_gid: int) -> None:
    """Verify the profile workspace socket without reading another profile's state."""
    try:
        directory = os.lstat(socket_dir)
        info = os.lstat(socket_path)
        control_gid = grp.getgrnam("lm-vm-control").gr_gid
    except OSError as error:
        raise Refused("profile workspace virtiofs socket is unavailable") from error
    except KeyError as error:
        raise Refused("profile workspace control group is unavailable") from error
    if (not stat.S_ISDIR(directory.st_mode) or directory.st_uid != 0
            or directory.st_gid != control_gid or stat.S_IMODE(directory.st_mode) != 0o750
            or not stat.S_ISSOCK(info.st_mode) or info.st_uid != owner_uid
            or info.st_gid != vm_gid or stat.S_IMODE(info.st_mode) != 0o660
            or info.st_nlink != 1):
        raise Refused("profile workspace virtiofs socket has unsafe access metadata; "
                      + _socket_metadata(socket_dir, socket_path))


def verify_service_workspace() -> None:
    assignment_uid = assignment_owner_uid()
    workspace = read_assignment(ASSIGNMENT, uid=assignment_uid, verify_path=False)
    try:
        actual = DROPIN.read_bytes()
    except OSError as error:
        raise Refused("validated host workspace bind mount is unavailable") from error
    dropin_matches = actual == _systemd_bind_path(workspace.path).encode("utf-8")
    _verify_bind_identity(workspace, SHARE_DIR, dropin_matches)


def _path_metadata(path: pathlib.Path) -> str:
    """Return bounded lstat evidence useful when a service-owned socket is refused."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return f"{path.name}=absent"
    except OSError as error:
        return f"{path.name}=unavailable(errno={error.errno})"
    if stat.S_ISSOCK(info.st_mode):
        kind = "socket"
    elif stat.S_ISDIR(info.st_mode):
        kind = "directory"
    elif stat.S_ISREG(info.st_mode):
        kind = "regular"
    elif stat.S_ISLNK(info.st_mode):
        kind = "symlink"
    elif stat.S_ISCHR(info.st_mode):
        kind = "character-device"
    elif stat.S_ISBLK(info.st_mode):
        kind = "block-device"
    elif stat.S_ISFIFO(info.st_mode):
        kind = "fifo"
    else:
        kind = "unknown"
    return (f"{path.name}[type={kind},mode={stat.S_IMODE(info.st_mode):04o},"
            f"uid={info.st_uid},gid={info.st_gid},nlink={info.st_nlink},"
            f"device={info.st_dev},inode={info.st_ino}]")


def _socket_metadata(socket_dir: pathlib.Path, socket_path: pathlib.Path) -> str:
    return f"observed {_path_metadata(socket_dir)} {_path_metadata(socket_path)}"


def build_virtiofsd_argv() -> list[str]:
    """Use upstream confinement; /usr/bin is resolved after entering RUNTIME_ROOT."""
    return ["/usr/bin/virtiofsd", "--fd", str(LISTENER_FD),
            "--shared-dir", "/workspace", "--sandbox", "namespace",
            "--no-announce-submounts", "--inode-file-handles=never"]


def _build_diagnostic_chroot_argv() -> list[str]:
    """Legacy candidate-only command for the retired proc-mount diagnostic."""
    return ["/usr/bin/virtiofsd", "--fd", str(LISTENER_FD),
            "--shared-dir", "/workspace", "--sandbox", "chroot",
            "--no-announce-submounts", "--inode-file-handles=never"]


def _publish_listener(listener: socket.socket, path: pathlib.Path, *,
                      socket_uid: int, socket_gid: int) -> None:
    """Prepare metadata privately, then publish without replacing any evidence.

    Stage beneath the root-controlled runtime directory. Publication therefore
    stays on the same systemd mount, and the no-replace hardlink remains atomic.
    """
    socket_dir = path.parent
    control_gid = grp.getgrnam("lm-vm-control").gr_gid
    parent = os.lstat(socket_dir)
    if (not stat.S_ISDIR(parent.st_mode) or stat.S_ISLNK(parent.st_mode)
            or parent.st_uid != 0 or parent.st_gid != control_gid
            or stat.S_IMODE(parent.st_mode) != 0o750):
        raise Refused("workspace socket staging parent is not protected")
    with tempfile.TemporaryDirectory(prefix=".lm-vfs-", dir=socket_dir) as raw:
        staged = pathlib.Path(raw) / "socket"
        listener.bind(str(staged))
        info = os.lstat(staged)
        if not stat.S_ISSOCK(info.st_mode) or info.st_nlink != 1:
            raise Refused("workspace staged listener has unexpected identity")
        os.chown(staged, socket_uid, socket_gid, follow_symlinks=False)
        os.chmod(staged, 0o660, follow_symlinks=False)
        prepared = os.lstat(staged)
        if (not stat.S_ISSOCK(prepared.st_mode) or prepared.st_uid != socket_uid
                or prepared.st_gid != socket_gid or stat.S_IMODE(prepared.st_mode) != 0o660
                or prepared.st_nlink != 1):
            raise Refused("workspace staged listener metadata did not verify")
        listener.listen(1)
        # link is atomic, refuses an existing endpoint, and preserves the bound
        # inode. Cleanup touches only private staging, never the public path.
        os.link(staged, path, follow_symlinks=False)
        published = os.lstat(path)
        if ((published.st_dev, published.st_ino) != (prepared.st_dev, prepared.st_ino)
                or not stat.S_ISSOCK(published.st_mode) or published.st_uid != socket_uid
                or published.st_gid != socket_gid or stat.S_IMODE(published.st_mode) != 0o660
                or published.st_nlink != 2):
            raise Refused("published workspace listener identity or metadata changed")
        os.unlink(staged)
        published = os.lstat(path)
        if ((published.st_dev, published.st_ino) != (prepared.st_dev, prepared.st_ino)
                or not stat.S_ISSOCK(published.st_mode) or published.st_uid != socket_uid
                or published.st_gid != socket_gid or stat.S_IMODE(published.st_mode) != 0o660
                or published.st_nlink != 1):
            raise Refused("published workspace listener cleanup did not verify")


class _WorkspaceBootstrapFailure(Refused):
    """A fixed bootstrap-stage failure carrying only registered safe facts."""

    def __init__(self, message: str, *, stage: str, operation: str,
                 error_number: int | None = None):
        super().__init__(message)
        self.stage = stage
        self.operation = operation
        self.failure_errno = error_number


def _syscall(name: str, *args, bootstrap_step: str,
            operation: str | None = None) -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    if getattr(libc, name)(*args) != 0:
        error = ctypes.get_errno()
        label = operation or name
        normalized_errno, error_name = normalize_workspace_diagnostic_errno(error)
        error_text = str(normalized_errno) if normalized_errno is not None else "none"
        raise _WorkspaceBootstrapFailure(
            f"workspace bootstrap stage={bootstrap_step} syscall={label} failed "
            f"errno={error_text} ({error_name})", stage=bootstrap_step,
            operation=label, error_number=error)


def _mount(source: str | None, target: pathlib.Path, kind: str | None, flags: int,
           *, bootstrap_step: str) -> None:
    _syscall("mount", None if source is None else os.fsencode(source),
             os.fsencode(target), None if kind is None else kind.encode("ascii"),
             ctypes.c_ulong(flags), None, bootstrap_step=bootstrap_step)


def _unmount(target: pathlib.Path, flags: int, *, bootstrap_step: str) -> None:
    _syscall("umount2", os.fsencode(target), flags,
             bootstrap_step=bootstrap_step, operation="umount2(MNT_DETACH)")


_RESTRICTED_PROC_OPTIONS = frozenset(("ro", "nosuid", "nodev", "noexec"))
_CANDIDATE_PROC_CHILD = "pre-userns-proc"
_CANDIDATE_WORKSPACE_UNIT_RE = re.compile(
    r"little-mester-vm-profile-[0-9a-f]{12}-workspace-candidate\.service\Z")


def _proc_mount_records() -> list[ProcMountEvidence]:
    """Read mountinfo records needed to verify a path-identified restricted proc mount."""
    try:
        raw = pathlib.Path("/proc/self/mountinfo").read_bytes()
    except OSError as error:
        raise Refused("workspace proc mount identity is unavailable") from error
    if len(raw) > 1024 * 1024:
        raise Refused("workspace proc mount identity exceeds its fixed bound")
    records = []
    for line in raw.decode("ascii", "surrogateescape").splitlines():
        fields = line.split()
        try:
            separator = fields.index("-", 6)
        except (ValueError, IndexError):
            raise Refused("workspace proc mount identity is malformed") from None
        if len(fields) < 10 or separator + 3 >= len(fields):
            raise Refused("workspace proc mount identity is malformed")
        records.append(ProcMountEvidence(
            mount_id=fields[0], root=fields[3], mountpoint=fields[4],
            mount_options=frozenset(fields[5].split(",")),
            filesystem=fields[separator + 1], source=fields[separator + 2],
            optional_fields=frozenset(fields[6:separator]),
            super_options=frozenset(fields[separator + 3].split(",")),
            device=fields[2]))
    return records


def _proc_bind_signature(records: list[ProcMountEvidence], root: pathlib.Path
                         ) -> tuple[tuple[object, ...], ...]:
    """Describe a mount subtree without IDs or host-specific source paths."""
    raw_root = str(root)
    prefix = raw_root.rstrip("/") + "/"
    selected = []
    for record in records:
        if record.mountpoint == raw_root:
            relative = ""
        elif record.mountpoint.startswith(prefix):
            relative = record.mountpoint[len(raw_root):]
        else:
            continue
        selected.append((relative, record.device, record.root, record.mount_options,
                         record.filesystem, record.source, record.optional_fields,
                         record.super_options))
    return tuple(sorted(selected, key=repr))


def _verify_restricted_proc_view_bind(records: list[ProcMountEvidence] | None = None) -> None:
    """Require the pinned root's proc view to preserve the service proc topology."""
    records = _proc_mount_records() if records is None else records
    source = pathlib.Path("/proc")
    target = RUNTIME_PROC
    source_rows = [record for record in records
                   if record.mountpoint == str(source)
                   or record.mountpoint.startswith(str(source).rstrip("/") + "/")]
    target_rows = [record for record in records
                   if record.mountpoint == str(target)
                   or record.mountpoint.startswith(str(target).rstrip("/") + "/")]
    if (not source_rows or len([row for row in source_rows if row.mountpoint == str(source)]) != 1
            or not target_rows
            or len([row for row in target_rows if row.mountpoint == str(target)]) != 1):
        raise Refused("pinned runtime root proc view is missing or ambiguous")
    source_root = next(row for row in source_rows if row.mountpoint == str(source))
    if (source_root.filesystem != "proc" or source_root.source != "proc"
            or source_root.root != "/"
            or not frozenset(("nosuid", "nodev", "noexec")) <= source_root.mount_options):
        raise Refused("service proc source is not the expected restricted procfs")
    propagation = ("shared:", "master:", "propagate_from:")
    for record in (*source_rows, *target_rows):
        if any(value == "unbindable" or value.startswith(propagation)
               for value in record.optional_fields):
            raise Refused("pinned runtime root proc view has mount propagation")
    if _proc_bind_signature(records, source) != _proc_bind_signature(records, target):
        raise Refused("pinned runtime root proc view differs from the service proc topology")


def _pid_namespace_identity() -> tuple[int, int]:
    """Return the current PID namespace identity through procfs namespace links."""
    try:
        info = os.stat("/proc/self/ns/pid")
    except OSError as error:
        raise Refused("workspace PID namespace identity is unavailable") from error
    return info.st_dev, info.st_ino


def _require_restricted_proc_evidence(record: ProcMountEvidence) -> None:
    if (record.filesystem != "proc" or record.root != "/"
            or record.source != "proc"
            or not _RESTRICTED_PROC_OPTIONS <= record.mount_options):
        raise Refused("workspace proc mount is not the required restricted procfs")


def _verify_restricted_proc_mount(
        *, target: pathlib.Path | None = None, mount_id: str | None = None,
        identity: tuple[int, int] | None = None,
        records: list[ProcMountEvidence] | None = None) -> ProcMountEvidence:
    records = _proc_mount_records() if records is None else records
    matches = [record for record in records
               if ((target is None or record.mountpoint == str(target))
                   and (mount_id is None or record.mount_id == mount_id))]
    if len(matches) != 1:
        raise Refused("workspace proc mount identity is not unique")
    record = matches[0]
    _require_restricted_proc_evidence(record)
    if target is not None:
        try:
            info = os.stat(target)
        except OSError as error:
            raise Refused("workspace proc mount target is unavailable") from error
        if not stat.S_ISDIR(info.st_mode):
            raise Refused("workspace proc mount target is not a directory")
        if identity is not None and (info.st_dev, info.st_ino) != identity:
            raise Refused("workspace attached proc mount differs from its verified source")
    return record


def _candidate_staging_root_for_unit(unit: str,
                                     staging_root: pathlib.Path | None) -> pathlib.Path:
    if (not isinstance(unit, str) or _CANDIDATE_WORKSPACE_UNIT_RE.fullmatch(unit) is None
            or not isinstance(staging_root, pathlib.Path)):
        raise Refused("candidate workspace bootstrap requires its generated staging root")
    expected = pathlib.Path("/run") / (unit.removesuffix(".service") + "-staging")
    if staging_root != expected:
        raise Refused("candidate workspace staging root differs from its generated unit")
    return expected


def _candidate_paths(scratch: CandidateScratch
                     ) -> tuple[pathlib.Path, pathlib.Path, pathlib.Path, pathlib.Path]:
    """Rebuild candidate paths from the current namespace's root, not an old FD."""
    if (not isinstance(scratch, CandidateScratch)
            or pathlib.Path(scratch.staging_root) != scratch.staging_root
            or scratch.staging_root.parent != pathlib.Path("/run")
            or not scratch.child_name or "/" in scratch.child_name
            or scratch.child_name in (".", "..")
            or not scratch.child_name.startswith(".lm-proc-")):
        raise Refused("candidate workspace scratch path is malformed")
    root = pathlib.Path("/")
    staging = root / "run" / scratch.staging_root.name
    if staging != scratch.staging_root:
        raise Refused("candidate workspace staging path is not rooted below /run")
    child = staging / scratch.child_name
    return root, staging, child, child / _CANDIDATE_PROC_CHILD


def _candidate_mounts_at_or_below(records: list[ProcMountEvidence],
                                  scratch_path: pathlib.Path) -> list[ProcMountEvidence]:
    prefix = str(scratch_path).rstrip("/") + "/"
    return [record for record in records
            if record.mountpoint == str(scratch_path) or record.mountpoint.startswith(prefix)]


def _candidate_ancestry(scratch: CandidateScratch, *, mapped: bool,
                        proc_identity: tuple[int, int] | None = None,
                        proc_mounted: bool = False,
                        require_empty_runtime: bool = False
                        ) -> tuple[pathlib.Path, pathlib.Path, pathlib.Path,
                                   pathlib.Path, list[ProcMountEvidence]]:
    """Verify root, /run, generated RuntimeDirectory, child, and proc by path."""
    root, staging, child, proc_path = _candidate_paths(scratch)
    run_path = root / "run"
    expected = (
        (root, scratch.root_identity, "/"),
        (run_path, scratch.run_identity, "/run"),
        (staging, scratch.staging_identity, "candidate RuntimeDirectory"),
        (child, scratch.scratch_identity, "generated candidate scratch"),
    )
    infos = []
    for path, identity, label in expected:
        try:
            info = os.lstat(path)
        except OSError as error:
            raise Refused(f"workspace {label} ancestry is unavailable") from error
        if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
                or (info.st_dev, info.st_ino) != identity):
            raise Refused(f"workspace {label} ancestry identity changed")
        infos.append(info)

    root_info, run_info, staging_info, child_info = infos
    if (stat.S_IMODE(root_info.st_mode) & 0o022
            or stat.S_IMODE(run_info.st_mode) & 0o022
            or stat.S_IMODE(staging_info.st_mode) != 0o711
            or (not mapped and (root_info.st_uid != 0 or root_info.st_gid != 0
                                or run_info.st_uid != 0 or run_info.st_gid != 0
                                or staging_info.st_uid != 0 or staging_info.st_gid != 0))):
        raise Refused("workspace candidate staging ancestry metadata changed")
    expected_child_owner = (0, 0) if mapped else (scratch.service_uid, scratch.service_gid)
    if ((child_info.st_uid, child_info.st_gid) != expected_child_owner
            or stat.S_IMODE(child_info.st_mode) != 0o700):
        raise Refused("workspace generated scratch ownership or mode changed")

    try:
        proc_info = os.lstat(proc_path)
    except OSError as error:
        raise Refused("workspace candidate proc mountpoint is unavailable") from error
    if not stat.S_ISDIR(proc_info.st_mode) or stat.S_ISLNK(proc_info.st_mode):
        raise Refused("workspace candidate proc mountpoint is not a directory")
    observed_proc_identity = (proc_info.st_dev, proc_info.st_ino)
    if proc_identity is None and not proc_mounted:
        if (observed_proc_identity != scratch.proc_mountpoint_identity
                or (proc_info.st_uid, proc_info.st_gid) != expected_child_owner
                or stat.S_IMODE(proc_info.st_mode) != 0o700):
            raise Refused("workspace candidate proc mountpoint identity changed")
    elif proc_identity is not None and observed_proc_identity != proc_identity:
        raise Refused("workspace candidate proc source identity changed")

    records = _proc_mount_records()
    runtime_rows = [record for record in records if record.mountpoint == str(staging)]
    if len(runtime_rows) != 1:
        raise Refused("workspace candidate RuntimeDirectory mount is not unique")
    nested = _candidate_mounts_at_or_below(records, child)
    if proc_identity is None and not proc_mounted:
        if nested:
            raise Refused("workspace candidate scratch contains an unexpected mount")
        if os.listdir(staging) != [scratch.child_name]:
            raise Refused("workspace candidate RuntimeDirectory contains unexpected entries")
        if os.listdir(child) != [_CANDIDATE_PROC_CHILD] or os.listdir(proc_path):
            raise Refused("workspace generated candidate scratch is not empty")
    elif proc_mounted and proc_identity is None:
        if len(nested) != 1 or nested[0].mountpoint != str(proc_path):
            raise Refused("workspace candidate scratch mount topology changed")
        _verify_restricted_proc_mount(target=proc_path, records=records)
    else:
        if len(nested) != 1 or nested[0].mountpoint != str(proc_path):
            raise Refused("workspace candidate scratch mount topology changed")
        _verify_restricted_proc_mount(target=proc_path, identity=proc_identity,
                                      records=records)
    if require_empty_runtime and os.listdir(staging):
        raise Refused("workspace candidate RuntimeDirectory is not empty")
    return root, staging, child, proc_path, records


def _create_candidate_scratch(staging_root: pathlib.Path, *, unit: str,
                              service_uid: int, service_gid: int) -> CandidateScratch:
    """Create one generated service-owned child below the candidate-only runtime root."""
    staging = _candidate_staging_root_for_unit(unit, staging_root)
    try:
        root_info = os.lstat("/")
        run_info = os.lstat("/run")
        runtime_info = os.lstat(staging)
        if (not stat.S_ISDIR(root_info.st_mode) or root_info.st_uid != 0
                or root_info.st_gid != 0 or stat.S_IMODE(root_info.st_mode) & 0o022
                or not stat.S_ISDIR(run_info.st_mode) or run_info.st_uid != 0
                or run_info.st_gid != 0 or stat.S_IMODE(run_info.st_mode) & 0o022
                or not stat.S_ISDIR(runtime_info.st_mode) or stat.S_ISLNK(runtime_info.st_mode)
                or runtime_info.st_uid != 0 or runtime_info.st_gid != 0
                or stat.S_IMODE(runtime_info.st_mode) != 0o711):
            raise Refused("workspace candidate RuntimeDirectory is not root-owned traversal-only 0711")
        records = _proc_mount_records()
        if sum(record.mountpoint == str(staging) for record in records) != 1:
            raise Refused("workspace candidate RuntimeDirectory mount is not unique")
        if os.listdir(staging):
            raise Refused("workspace candidate RuntimeDirectory is not empty")
        raw_scratch = pathlib.Path(tempfile.mkdtemp(prefix=".lm-proc-", dir=staging))
        if raw_scratch.parent != staging or not raw_scratch.name.startswith(".lm-proc-"):
            raise Refused("workspace generated candidate scratch escaped its RuntimeDirectory")
        os.chown(raw_scratch, service_uid, service_gid, follow_symlinks=False)
        os.chmod(raw_scratch, 0o700, follow_symlinks=False)
        raw_proc = raw_scratch / _CANDIDATE_PROC_CHILD
        os.mkdir(raw_proc, mode=0o700)
        os.chown(raw_proc, service_uid, service_gid, follow_symlinks=False)
        os.chmod(raw_proc, 0o700, follow_symlinks=False)
        scratch_info = os.lstat(raw_scratch)
        proc_info = os.lstat(raw_proc)
        current_runtime = os.lstat(staging)
        current_root = os.lstat("/")
        current_run = os.lstat("/run")
        if ((current_root.st_dev, current_root.st_ino) != (root_info.st_dev, root_info.st_ino)
                or (current_run.st_dev, current_run.st_ino) != (run_info.st_dev, run_info.st_ino)
                or (current_runtime.st_dev, current_runtime.st_ino)
                != (runtime_info.st_dev, runtime_info.st_ino)
                or (not stat.S_ISDIR(scratch_info.st_mode)
                    or stat.S_ISLNK(scratch_info.st_mode)
                    or (scratch_info.st_uid, scratch_info.st_gid) != (service_uid, service_gid)
                    or stat.S_IMODE(scratch_info.st_mode) != 0o700
                    or not stat.S_ISDIR(proc_info.st_mode)
                    or stat.S_ISLNK(proc_info.st_mode)
                    or (proc_info.st_uid, proc_info.st_gid) != (service_uid, service_gid)
                    or stat.S_IMODE(proc_info.st_mode) != 0o700)
                or os.listdir(staging) != [raw_scratch.name]
                or os.listdir(raw_scratch) != [_CANDIDATE_PROC_CHILD]
                or os.listdir(raw_proc)):
            raise Refused("workspace generated candidate scratch metadata did not verify")
        return CandidateScratch(
            staging_root=staging, child_name=raw_scratch.name,
            root_identity=(root_info.st_dev, root_info.st_ino),
            run_identity=(run_info.st_dev, run_info.st_ino),
            staging_identity=(runtime_info.st_dev, runtime_info.st_ino),
            scratch_identity=(scratch_info.st_dev, scratch_info.st_ino),
            proc_mountpoint_identity=(proc_info.st_dev, proc_info.st_ino),
            service_uid=service_uid, service_gid=service_gid)
    except Refused:
        raise
    except OSError as error:
        raise Refused("workspace candidate generated scratch could not be prepared") from error


def _capture_candidate_proc_source(scratch: CandidateScratch) -> PreparedProcMount:
    """Capture source inode and PID namespace after the restricted proc mount."""
    try:
        _root, _staging, _child, proc_path, records = _candidate_ancestry(
            scratch, mapped=False, proc_mounted=True)
        _verify_restricted_proc_mount(target=proc_path, records=records)
        info = os.stat(proc_path)
        if not stat.S_ISDIR(info.st_mode):
            raise Refused("workspace candidate proc source is not a directory")
        return PreparedProcMount(
            scratch=scratch, source_identity=(info.st_dev, info.st_ino),
            pid_namespace_identity=_pid_namespace_identity())
    except Refused:
        raise
    except OSError as error:
        raise Refused("workspace candidate proc source identity is unavailable") from error


def _verify_candidate_proc_source(prepared: PreparedProcMount) -> ProcMountEvidence:
    """Re-resolve /run ancestry and source mountinfo in the current mount namespace."""
    if not isinstance(prepared, PreparedProcMount):
        raise Refused("workspace candidate proc source proof is malformed")
    try:
        _root, _staging, _child, proc_path, records = _candidate_ancestry(
            prepared.scratch, mapped=True, proc_identity=prepared.source_identity)
        if _pid_namespace_identity() != prepared.pid_namespace_identity:
            raise Refused("workspace candidate proc PID namespace identity changed")
        return _verify_restricted_proc_mount(
            target=proc_path, identity=prepared.source_identity, records=records)
    except Refused:
        raise
    except OSError as error:
        raise Refused("workspace candidate proc source could not be re-opened by path") from error


def _verify_empty_candidate_proc_target(target: pathlib.Path) -> tuple[int, int]:
    if target != RUNTIME_ROOT / "proc":
        raise Refused("workspace candidate proc target is outside the verified minimal root")
    try:
        info = os.lstat(target)
        records = _proc_mount_records()
    except OSError as error:
        raise Refused("workspace candidate proc target is unavailable") from error
    if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or stat.S_IMODE(info.st_mode) != 0o555
            or any(record.mountpoint == str(target) for record in records)):
        raise Refused("workspace candidate proc target changed before attachment")
    return info.st_dev, info.st_ino


def _cleanup_candidate_scratch(scratch: CandidateScratch) -> None:
    """Host-root cleanup of only the proven empty generated child after detach."""
    root, staging, child, proc_path = _candidate_paths(scratch)
    try:
        root_info = os.lstat(root)
        run_info = os.lstat(root / "run")
        staging_info = os.lstat(staging)
    except OSError as error:
        raise Refused("workspace candidate staging ancestry is unavailable during cleanup") from error
    if ((root_info.st_dev, root_info.st_ino) != scratch.root_identity
            or (run_info.st_dev, run_info.st_ino) != scratch.run_identity
            or (staging_info.st_dev, staging_info.st_ino) != scratch.staging_identity
            or not stat.S_ISDIR(root_info.st_mode) or not stat.S_ISDIR(run_info.st_mode)
            or not stat.S_ISDIR(staging_info.st_mode)
            or (root_info.st_uid, root_info.st_gid) != (0, 0)
            or (run_info.st_uid, run_info.st_gid) != (0, 0)
            or (staging_info.st_uid, staging_info.st_gid) != (0, 0)
            or stat.S_IMODE(root_info.st_mode) & 0o022
            or stat.S_IMODE(run_info.st_mode) & 0o022
            or stat.S_IMODE(staging_info.st_mode) != 0o711):
        raise Refused("workspace candidate staging ancestry changed during cleanup")
    if not os.path.lexists(child):
        if os.listdir(staging):
            raise Refused("workspace candidate RuntimeDirectory changed during cleanup")
        return
    _root, staging, child, proc_path, records = _candidate_ancestry(scratch, mapped=False)
    if _candidate_mounts_at_or_below(records, child):
        raise Refused("workspace candidate source mount is visible in the host namespace")
    try:
        proc_info = os.lstat(proc_path)
        child_info = os.lstat(child)
        if ((proc_info.st_dev, proc_info.st_ino) != scratch.proc_mountpoint_identity
                or (proc_info.st_uid, proc_info.st_gid)
                != (scratch.service_uid, scratch.service_gid)
                or stat.S_IMODE(proc_info.st_mode) != 0o700
                or os.listdir(proc_path)
                or (child_info.st_dev, child_info.st_ino) != scratch.scratch_identity
                or os.listdir(child) != [_CANDIDATE_PROC_CHILD]):
            raise Refused("workspace candidate scratch is not the verified empty generated child")
        os.rmdir(proc_path)
        if os.listdir(child):
            raise Refused("workspace candidate scratch changed before cleanup")
        current_child = os.lstat(child)
        if ((current_child.st_dev, current_child.st_ino) != scratch.scratch_identity
                or (current_child.st_uid, current_child.st_gid)
                != (scratch.service_uid, scratch.service_gid)
                or stat.S_IMODE(current_child.st_mode) != 0o700):
            raise Refused("workspace candidate scratch identity changed before cleanup")
        os.rmdir(child)
        if os.listdir(staging):
            raise Refused("workspace candidate RuntimeDirectory changed during cleanup")
    except FileNotFoundError:
        # Concurrent disappearance is harmless only if nothing was substituted
        # into the root-owned RuntimeDirectory.
        if os.path.lexists(child) or os.listdir(staging):
            raise Refused("workspace candidate scratch disappeared during cleanup")
    except Refused:
        raise
    except OSError as error:
        raise Refused("workspace candidate scratch cleanup could not be verified") from error


class BootstrapOperations:
    """Narrow Linux operations shared by the reviewed bootstrap recipes.

    This is deliberately not a syscall dispatcher: each method names one
    reviewed namespace, mount, identity, pivot, or handoff operation.
    """

    def create_user_namespace(self) -> None:
        _syscall("unshare", 0x10000000, bootstrap_step="unshare-user-namespace",
                 operation="unshare(CLONE_NEWUSER)")

    def create_production_mount_pid_network_namespaces(self) -> None:
        _syscall("unshare", 0x00020000 | 0x20000000 | 0x40000000,
                 bootstrap_step="unshare-mount-pid-network-namespaces",
                 operation="unshare(CLONE_NEWNS|CLONE_NEWPID|CLONE_NEWNET)")

    def create_candidate_pid_mount_namespaces(self) -> None:
        _syscall("unshare", 0x00020000 | 0x20000000,
                 bootstrap_step="unshare-pid-mount-namespaces",
                 operation="unshare(CLONE_NEWNS|CLONE_NEWPID)")

    def create_candidate_mount_network_namespaces(self) -> None:
        _syscall("unshare", 0x00020000 | 0x40000000,
                 bootstrap_step="unshare-mount-network-namespaces",
                 operation="unshare(CLONE_NEWNS|CLONE_NEWNET)")

    def create_native_mount_namespace(self) -> None:
        """Isolate root/proc/workspace preparation from the service mount tree."""
        _syscall("unshare", 0x00020000, bootstrap_step="unshare-native-mount-namespace",
                 operation="unshare(CLONE_NEWNS)")

    def restore_mapped_namespace_root_identity(self) -> None:
        os.setgroups([])
        os.setresgid(0, 0, 0)
        os.setresuid(0, 0, 0)

    def make_mount_tree_private(self) -> None:
        _mount(None, pathlib.Path("/"), None, 16384 | 262144,
               bootstrap_step="make-mount-tree-private")  # MS_REC|MS_PRIVATE

    def bind_native_runtime_root_readonly(self) -> None:
        """Pin the already-verified root in this private namespace, read-only."""
        for target in (RUNTIME_PROC, RUNTIME_WORKSPACE):
            try:
                info = os.lstat(target)
                entries = os.listdir(target) if stat.S_ISDIR(info.st_mode) else None
            except OSError as error:
                raise _WorkspaceBootstrapFailure(
                    "pinned runtime root mount target is unavailable",
                    stage="verify-pinned-runtime-root", operation="verify") from error
            if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
                    or entries):
                raise _WorkspaceBootstrapFailure(
                    "pinned runtime root mount target is not an empty directory",
                    stage="verify-pinned-runtime-root", operation="verify")
        _mount(str(RUNTIME_ROOT), RUNTIME_ROOT, None, 4096,
               bootstrap_step="bind-pinned-runtime-root")  # MS_BIND
        _mount(None, RUNTIME_ROOT, None, 4096 | 32 | 1,
               bootstrap_step="remount-pinned-runtime-root-readonly")  # MS_BIND|REMOUNT|RDONLY
        try:
            read_only = bool(os.statvfs(RUNTIME_ROOT).f_flag & os.ST_RDONLY)
        except OSError as error:
            raise _WorkspaceBootstrapFailure(
                "pinned runtime root mount flags are unavailable",
                stage="verify-pinned-runtime-root", operation="verify") from error
        if not read_only:
            raise _WorkspaceBootstrapFailure(
                "pinned runtime root is not read-only",
                stage="verify-pinned-runtime-root", operation="verify")

    def bind_restricted_proc_view(self) -> None:
        """Expose only the current service proc mount tree for upstream setup."""
        _mount("/proc", RUNTIME_PROC, None, 4096 | 16384,
               bootstrap_step="bind-restricted-proc-view")  # MS_BIND|MS_REC
        try:
            _verify_restricted_proc_view_bind()
        except Refused as error:
            raise _WorkspaceBootstrapFailure(
                "pinned runtime root proc view differs from the restricted service view",
                stage="verify-restricted-proc-view", operation="verify") from error

    def enter_native_runtime_root(self, *, device: int, inode: int) -> None:
        """Enter the pinned root while leaving namespace/pivot confinement upstream."""
        try:
            expected_root = os.stat(RUNTIME_ROOT)
        except OSError as error:
            raise _WorkspaceBootstrapFailure(
                "pinned runtime root identity is unavailable",
                stage="verify-pinned-runtime-root", operation="verify") from error
        _syscall("chroot", os.fsencode(RUNTIME_ROOT),
                 bootstrap_step="enter-pinned-runtime-root", operation="chroot")
        _syscall("chdir", b"/", bootstrap_step="runtime-root-chdir", operation="chdir")
        try:
            entered_root = os.stat("/")
            entered_workspace = os.stat("/workspace")
            os.stat("/proc/self/fd")
            os.stat("/proc/self/mountinfo")
        except OSError as error:
            raise _WorkspaceBootstrapFailure(
                "pinned runtime root, workspace, or proc view is unavailable after entry",
                stage="verify-pinned-runtime-root", operation="verify") from error
        if ((entered_root.st_dev, entered_root.st_ino)
                != (expected_root.st_dev, expected_root.st_ino)
                or (entered_workspace.st_dev, entered_workspace.st_ino) != (device, inode)):
            raise _WorkspaceBootstrapFailure(
                "pinned runtime root or assigned workspace identity changed during entry",
                stage="verify-pinned-runtime-root", operation="verify")

    def bind_minimal_root(self) -> None:
        _mount(str(RUNTIME_ROOT), RUNTIME_ROOT, None, 4096,
               bootstrap_step="bind-minimal-root")

    def mount_restricted_proc(self, target: pathlib.Path) -> None:
        _mount("proc", target, "proc", 1 | 2 | 4 | 8,
               bootstrap_step="mount-readonly-procfs")
        _verify_restricted_proc_mount(target=target)

    def verify_candidate_scratch(self, scratch: CandidateScratch) -> None:
        _candidate_ancestry(scratch, mapped=False)

    def capture_candidate_proc_source(self, scratch: CandidateScratch) -> PreparedProcMount:
        return _capture_candidate_proc_source(scratch)

    def verify_candidate_proc_source(self, prepared: PreparedProcMount) -> None:
        _verify_candidate_proc_source(prepared)

    def attach_prepared_proc(self, prepared_proc: PreparedProcMount,
                             target: pathlib.Path) -> None:
        _verify_candidate_proc_source(prepared_proc)
        _verify_empty_candidate_proc_target(target)
        _root, _staging, _child, source = _candidate_paths(prepared_proc.scratch)
        _mount(str(source), target, None, 4096,
               bootstrap_step="attach-prepared-proc")
        _verify_candidate_proc_source(prepared_proc)
        _verify_restricted_proc_mount(
            target=target, identity=prepared_proc.source_identity)
        if _pid_namespace_identity() != prepared_proc.pid_namespace_identity:
            raise Refused("workspace attached proc PID namespace identity changed")

    def verify_candidate_proc_before_pivot(self, prepared_proc: PreparedProcMount,
                                          target: pathlib.Path) -> None:
        """Recheck source and final proc while both are path-visible before pivot."""
        _verify_candidate_proc_source(prepared_proc)
        records = _proc_mount_records()
        _verify_restricted_proc_mount(
            target=target, identity=prepared_proc.source_identity, records=records)
        if _pid_namespace_identity() != prepared_proc.pid_namespace_identity:
            raise Refused("workspace candidate proc PID namespace identity changed before pivot")

    def verify_candidate_proc_after_pivot(self, prepared_proc: PreparedProcMount) -> None:
        """Verify the surviving proc mount after pivot detached the whole old root."""
        records = _proc_mount_records()
        if _candidate_mounts_at_or_below(records, prepared_proc.scratch.scratch_path):
            raise Refused("workspace candidate source proc mount survived old-root detach")
        _verify_restricted_proc_mount(
            target=pathlib.Path("/proc"), identity=prepared_proc.source_identity,
            records=records)
        if _pid_namespace_identity() != prepared_proc.pid_namespace_identity:
            raise Refused("workspace candidate proc PID namespace identity changed after pivot")

    def bind_verified_workspace(self, source: pathlib.Path, target: pathlib.Path,
                                *, device: int, inode: int) -> None:
        _mount(str(source), target, None, 4096,
               bootstrap_step="bind-assigned-workspace")
        mounted = os.stat(target)
        if (mounted.st_dev, mounted.st_ino) != (device, inode):
            raise Refused("workspace bind identity changed during namespace setup")

    def pivot_root_and_detach(self, *, number: int) -> None:
        old_root = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        new_root = -1
        try:
            new_root = os.open(RUNTIME_ROOT, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            os.fchdir(new_root)
            _syscall("syscall", number, b".", b".", bootstrap_step="pivot-root",
                     operation="pivot_root")
            os.fchdir(old_root)
            _mount(None, pathlib.Path("."), None, 16384 | 524288,
                   bootstrap_step="make-old-root-slave")  # MS_REC|MS_SLAVE
            _syscall("umount2", b".", 2, bootstrap_step="detach-old-root",
                     operation="umount2(MNT_DETACH)")
            os.fchdir(new_root)
        finally:
            try:
                if new_root >= 0:
                    os.close(new_root)
            finally:
                os.close(old_root)
        os.chdir("/")

    def prepare_descriptor_capability_handoff(
            self, *, lock_fds: tuple[int, ...], ready_fd: int, release_fd: int,
            deadline: float) -> None:
        for fd in lock_fds:
            os.set_inheritable(fd, True)
        _close_except({0, 1, 2, LISTENER_FD, ready_fd, release_fd, *lock_fds})
        _exec_capabilities()
        os.write(ready_fd, b"R\n")
        if _pipe_line(release_fd, deadline) != b"E\n":
            raise Refused("workspace exec release is malformed")
        os.close(release_fd)


def _production_namespace_recipe(operations: BootstrapOperations,
                                 await_parent_maps) -> None:
    """Userns/maps first, then its owned mount/PID/network namespaces."""
    operations.create_user_namespace()
    await_parent_maps()
    operations.restore_mapped_namespace_root_identity()
    operations.create_production_mount_pid_network_namespaces()
    operations.make_mount_tree_private()


def _candidate_parent_namespace_recipe(operations: BootstrapOperations) -> None:
    """Create the initial-userns-owned PID namespace before its PID1 fork."""
    operations.create_candidate_pid_mount_namespaces()
    operations.make_mount_tree_private()


def _candidate_pid1_namespace_recipe(operations: BootstrapOperations,
                                     await_parent_maps,
                                     scratch: CandidateScratch) -> PreparedProcMount:
    """Mount proc before userns, then re-resolve its generated path after unshare."""
    operations.verify_candidate_scratch(scratch)
    operations.mount_restricted_proc(scratch.proc_path)
    prepared_proc = operations.capture_candidate_proc_source(scratch)
    operations.create_user_namespace()
    await_parent_maps()
    operations.restore_mapped_namespace_root_identity()
    operations.create_candidate_mount_network_namespaces()
    operations.make_mount_tree_private()
    # No source descriptor crosses this transition. Verify the inherited mount
    # by its path from the new namespace root and its local mountinfo row.
    operations.verify_candidate_proc_source(prepared_proc)
    return prepared_proc


def _prepare_final_root(operations: BootstrapOperations, *, order: BootstrapOrder,
                        prepared_proc: PreparedProcMount | None) -> None:
    """Use one mapped-mount-namespace root setup for both reviewed recipes."""
    operations.bind_minimal_root()
    if order is BootstrapOrder.PRODUCTION:
        operations.mount_restricted_proc(RUNTIME_ROOT / "proc")
    elif prepared_proc is not None:
        operations.attach_prepared_proc(prepared_proc, RUNTIME_ROOT / "proc")
        operations.verify_candidate_proc_before_pivot(
            prepared_proc, RUNTIME_ROOT / "proc")
    else:
        raise Refused("candidate workspace bootstrap has no verified proc source")


def _write_and_verify_namespace_maps(proc: pathlib.Path,
                                     maps: WorkspaceIdentityMaps) -> None:
    """Parent-write and immediately read back the exact reviewed map payloads."""
    try:
        if (proc / "setgroups").read_text().strip() != "allow":
            raise Refused("workspace namespace must retain setgroups=allow")
        (proc / "uid_map").write_text(maps.uid_map, encoding="ascii")
        (proc / "gid_map").write_text(maps.gid_map, encoding="ascii")
        uid_map = (proc / "uid_map").read_text().split()
        gid_map = (proc / "gid_map").read_text().split()
    except Refused:
        raise
    except OSError as error:
        raise Refused("workspace namespace identity maps could not be written and read back") from error
    if uid_map != maps.uid_map.split() or gid_map != maps.gid_map.split():
        raise Refused("workspace namespace identity map readback differs from the exact assignment")


def _bounded_proc_text(path: pathlib.Path, limit: int) -> tuple[str | None, str | None]:
    """Read only a fixed procfs file with a strict byte bound for failure evidence."""
    try:
        with path.open("rb") as stream:
            payload = stream.read(limit + 1)
    except OSError as error:
        return None, errno.errorcode.get(error.errno, "UNAVAILABLE")
    if len(payload) > limit:
        return None, "OVERSIZED"
    return payload.decode("ascii", "replace"), None


def _bootstrap_kernel_release() -> dict[str, str]:
    """Return only a bounded, low-sensitivity kernel release identifier."""
    try:
        release = os.uname().release
    except (AttributeError, OSError, ValueError):
        return {"state": "unavailable", "reason": "read-failed"}
    if (not isinstance(release, str) or not 1 <= len(release) <= BOOTSTRAP_KERNEL_RELEASE_LIMIT
            or re.fullmatch(r"[A-Za-z0-9._+-]+", release) is None):
        return {"state": "unavailable", "reason": "invalid"}
    return {"state": "available", "value": release}


def _bootstrap_proc_mount_tree(mount_text: str | None,
                               mount_error: str | None) -> dict[str, object]:
    """Project only bounded mount metadata for /proc and its descendants."""
    if mount_error:
        reason = "oversized" if mount_error == "OVERSIZED" else "read-failed"
        return {"state": "unavailable", "reason": reason}
    if not isinstance(mount_text, str) or not mount_text:
        return {"state": "unavailable", "reason": "malformed"}

    fixed_locations = {
        "/proc": ("proc-root", 0),
        "/proc/sys": ("proc-sys", 1),
        "/proc/sysrq-trigger": ("proc-sysrq-trigger", 2),
        "/proc/irq": ("proc-irq", 3),
        "/proc/bus": ("proc-bus", 4),
        "/proc/fs": ("proc-fs", 5),
    }
    escape_re = re.compile(r"\\(040|011|012|134)")
    invalid_escape_re = re.compile(r"\\(?!040|011|012|134)")

    def unescape_mount_field(raw: str) -> str | None:
        if invalid_escape_re.search(raw):
            return None
        if "\\" not in raw:
            return raw
        return escape_re.sub(lambda match: {
            "040": " ", "011": "\t", "012": "\n", "134": "\\",
        }[match.group(1)], raw)

    def option_tokens(raw: str) -> list[str] | None:
        tokens = raw.split(",")
        # Option values and mount sources are opaque and never copied to output.
        # In particular, procfs may replace non-ASCII bytes while decoding; that
        # must not make an unrelated valid mount invalidate the /proc projection.
        if not tokens or any(not token for token in tokens):
            return None
        return tokens

    def parse_id(raw: str, *, nonzero: bool) -> str | None:
        if re.fullmatch(r"[0-9]{1,20}", raw) is None:
            return None
        number = int(raw)
        if number > 2**64 - 1 or (nonzero and number == 0):
            return None
        return str(number)

    entries: list[tuple[int, int, dict[str, object]]] = []
    seen_mount_ids: set[str] = set()
    matched = 0
    lines = mount_text.splitlines()
    if not lines:
        return {"state": "unavailable", "reason": "malformed"}

    for line_index, line in enumerate(lines):
        fields = line.split()
        if len(fields) < 10:
            return {"state": "unavailable", "reason": "malformed"}
        # Only the first delimiter after the six mandatory pre-separator fields
        # is structural. A mount source is opaque and may itself be exactly "-".
        try:
            separator = fields.index("-", 6)
        except ValueError:
            return {"state": "unavailable", "reason": "malformed"}
        if separator < 6 or separator + 4 != len(fields):
            return {"state": "unavailable", "reason": "malformed"}

        mount_id = parse_id(fields[0], nonzero=True)
        parent_mount_id = parse_id(fields[1], nonzero=False)
        device_match = re.fullmatch(r"([0-9]{1,20}):([0-9]{1,20})", fields[2])
        if (mount_id is None or parent_mount_id is None or device_match is None
                or any(int(component) > 2**64 - 1 for component in device_match.groups())
                or mount_id in seen_mount_ids):
            return {"state": "unavailable", "reason": "malformed"}
        seen_mount_ids.add(mount_id)

        root = unescape_mount_field(fields[3])
        mountpoint = unescape_mount_field(fields[4])
        if (root is None or mountpoint is None or not root.startswith("/")
                or not mountpoint.startswith("/")):
            return {"state": "unavailable", "reason": "malformed"}

        mount_options = option_tokens(fields[5])
        super_options = option_tokens(fields[separator + 3])
        filesystem = fields[separator + 1]
        source = fields[separator + 2]
        if mount_options is None or super_options is None or not filesystem or not source:
            return {"state": "unavailable", "reason": "malformed"}

        propagation: set[str] = set()
        for optional in fields[6:separator]:
            prefix, marker, value = optional.partition(":")
            if prefix in ("shared", "master", "propagate_from"):
                if (not marker or re.fullmatch(r"[0-9]{1,20}", value) is None
                        or int(value) > 2**64 - 1):
                    return {"state": "unavailable", "reason": "malformed"}
                propagation.add(prefix)
            elif optional == "unbindable":
                propagation.add("unbindable")

        location = fixed_locations.get(mountpoint)
        if location is None and not mountpoint.startswith("/proc/"):
            continue
        if location is None:
            location_name, priority = "other-proc-descendant", 6
        else:
            location_name, priority = location
        matched += 1
        if matched > BOOTSTRAP_PROC_TREE_MAX_MATCHED:
            return {"state": "unavailable", "reason": "oversized"}
        normalized_filesystem = (
            filesystem if filesystem in BOOTSTRAP_FILESYSTEMS else "unknown")
        entries.append((priority, line_index, {
            "mount_id": mount_id,
            "parent_mount_id": parent_mount_id,
            "device": ":".join(str(int(part)) for part in device_match.groups()),
            "location": location_name,
            "filesystem": normalized_filesystem,
            "root_is_slash": root == "/",
            "read_only": "ro" in mount_options,
            "nosuid": "nosuid" in mount_options,
            "nodev": "nodev" in mount_options,
            "noexec": "noexec" in mount_options,
            "super_read_only": "ro" in super_options,
            "propagation": sorted(propagation),
        }))

    entries.sort(key=lambda item: (item[0], item[1]))
    retained = [entry for _priority, _line, entry in entries[:BOOTSTRAP_PROC_TREE_ENTRIES]]
    omitted = matched - len(retained)

    def tree_value() -> dict[str, object]:
        return {
            "state": "available",
            "selection_complete": omitted == 0,
            "matched_entries": matched,
            "omitted_entries": omitted,
            "entries": retained,
        }

    tree = tree_value()
    while (retained and len(json.dumps(tree, separators=(",", ":"),
                                     ensure_ascii=True).encode("ascii"))
           > BOOTSTRAP_PROC_TREE_LIMIT):
        retained.pop()
        omitted = matched - len(retained)
        tree = tree_value()
    if len(json.dumps(tree, separators=(",", ":"), ensure_ascii=True).encode("ascii")) \
            > BOOTSTRAP_PROC_TREE_LIMIT:
        return {"state": "unavailable", "reason": "budget-exceeded"}
    return tree


def _bootstrap_failure_state() -> dict:
    """Return bounded namespace/security/mount evidence without host path disclosure."""
    state: dict[str, object] = {"namespaces": {}}
    namespace_ids = state["namespaces"]
    assert isinstance(namespace_ids, dict)
    for name in ("user", "mnt", "pid", "net"):
        try:
            target = os.readlink(pathlib.Path("/proc/self/ns") / name)
        except OSError as error:
            namespace_ids[name] = errno.errorcode.get(error.errno, "UNAVAILABLE")
            continue
        match = re.fullmatch(r"[a-z]+:\[([0-9]+)\]", target)
        namespace_ids[name] = match.group(1) if match else "unavailable"

    status_text, status_error = _bounded_proc_text(pathlib.Path("/proc/self/status"), 16 * 1024)
    if status_error:
        state["status"] = status_error
    else:
        selected = {"Uid", "Gid", "NSpid", "CapEff", "CapPrm", "CapBnd",
                    "CapInh", "CapAmb", "NoNewPrivs", "Seccomp"}
        observed = {}
        for line in (status_text or "").splitlines():
            key, separator, value = line.partition(":")
            if not separator or key not in selected:
                continue
            value = value.strip()
            if re.fullmatch(r"[0-9A-Fa-f \t]{1,128}", value):
                observed[key] = " ".join(value.split())
        state["status"] = observed

    for name in ("uid_map", "gid_map"):
        text, error = _bounded_proc_text(pathlib.Path("/proc/self") / name, 4096)
        if error:
            state[name] = error
            continue
        rows = (text or "").splitlines()
        normalized_rows = []
        valid_rows = True
        for row in rows:
            fields = row.split()
            if (len(fields) != 3
                    or any(re.fullmatch(r"[0-9]+", field) is None for field in fields)):
                valid_rows = False
                break
            normalized_rows.append(" ".join(fields))
        if not rows or len(rows) > 68 or not valid_rows:
            state[name] = "invalid"
        else:
            state[name] = normalized_rows
    setgroups, setgroups_error = _bounded_proc_text(pathlib.Path("/proc/self/setgroups"), 32)
    state["setgroups"] = (setgroups.strip() if setgroups_error is None
                           and setgroups and setgroups.strip() in ("allow", "deny")
                           else setgroups_error or "invalid")

    label, label_error = _bounded_proc_text(pathlib.Path("/proc/self/attr/current"), 256)
    if label_error:
        state["security_label"] = "unavailable"
    else:
        label_value = (label or "").strip()
        if re.fullmatch(r"unconfined(?:\s+\((?:enforce|complain)\))?", label_value):
            state["security_label"] = "unconfined"
        elif (label_value.endswith(" (enforce)")
              and label_value[:-len(" (enforce)")].strip()):
            state["security_label"] = "confined-enforce"
        elif (label_value.endswith(" (complain)")
              and label_value[:-len(" (complain)")].strip()):
            state["security_label"] = "confined-complain"
        else:
            state["security_label"] = "confined-unknown"

    mount_targets = (
        ("namespace_root", "/"),
        ("assigned_workspace", "/workspace"),
        ("profile_runtime", "/run/profile"),
        ("default_workspace_bind", str(SHARE_DIR)),
        ("default_socket_runtime", str(SOCKET_DIR)),
        ("minimal_root", str(RUNTIME_ROOT)),
        ("fresh_procfs_target", str(RUNTIME_ROOT / "proc")),
        ("workspace_bind_target", str(RUNTIME_ROOT / "workspace")),
    )
    targets = {path: label for label, path in mount_targets}
    mount_text, mount_error = _bounded_proc_text(
        pathlib.Path("/proc/self/mountinfo"), 256 * 1024)
    if mount_error:
        state["mounts"] = mount_error
    else:
        found: dict[str, list[dict[str, object]]] = {label: [] for label, _ in mount_targets}
        for line in (mount_text or "").splitlines():
            fields = line.split()
            if len(fields) < 10 or "-" not in fields:
                continue
            separator = fields.index("-")
            if separator + 1 >= len(fields) or fields[4] not in targets:
                continue
            label = targets[fields[4]]
            if len(found[label]) >= 2:
                continue
            filesystem = fields[separator + 1]
            filesystem = filesystem if filesystem in BOOTSTRAP_FILESYSTEMS else "unknown"
            options = set(fields[5].split(","))
            propagation = sorted({item.split(":", 1)[0] for item in fields[6:separator]
                                  if item.split(":", 1)[0] in
                                  ("shared", "master", "propagate_from", "unbindable")})
            found[label].append({
                "mount_id": fields[0] if fields[0].isdigit() else "unknown",
                "filesystem": filesystem,
                "read_only": "ro" in options,
                "propagation": propagation,
            })
        state["mounts"] = {
            label: entries if entries else "not-mounted"
            for label, entries in found.items()
        }

    # Keep this evidence on the existing failure-only path. If the legacy
    # namespace snapshot is already close to its aggregate cap, omit optional
    # additions rather than dropping or truncating existing evidence.
    state["kernel_release"] = _bootstrap_kernel_release()
    state["proc_mount_tree"] = _bootstrap_proc_mount_tree(mount_text, mount_error)
    encoded_length = len(json.dumps(state, separators=(",", ":")).encode("ascii", "replace"))
    if encoded_length > BOOTSTRAP_DIAGNOSTIC_LIMIT:
        state["proc_mount_tree"] = {"state": "unavailable", "reason": "budget-exceeded"}
        encoded_length = len(json.dumps(state, separators=(",", ":")).encode("ascii", "replace"))
    if encoded_length > BOOTSTRAP_DIAGNOSTIC_LIMIT:
        # Keep the topology field's explicit unavailable classification before
        # dropping the smaller, independently useful kernel release value.
        state.pop("kernel_release", None)
        encoded_length = len(json.dumps(state, separators=(",", ":")).encode("ascii", "replace"))
    if encoded_length > BOOTSTRAP_DIAGNOSTIC_LIMIT:
        state.pop("proc_mount_tree", None)
        encoded_length = len(json.dumps(state, separators=(",", ":")).encode("ascii", "replace"))
    if encoded_length > BOOTSTRAP_DIAGNOSTIC_LIMIT:
        return {"diagnostics": "bounded-state-exceeded"}
    return state


def _pipe_line(fd: int, deadline: float) -> bytes:
    data = bytearray()
    while len(data) < 64:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([fd], [], [], max(0, remaining))[0]:
            raise Refused("workspace namespace handoff timed out")
        block = os.read(fd, 1)
        if not block:
            raise Refused("workspace namespace handoff ended before completion")
        data.extend(block)
        if block == b"\n":
            return bytes(data)
    raise Refused("workspace namespace handoff message exceeds its bound")


def _close_except(keep: set[int]) -> None:
    """No directory, namespace, workspace, or bootstrap pipe FD survives exec."""
    # This enumeration must occur against our fresh PID-namespace procfs.
    for raw in os.listdir("/proc/self/fd"):
        fd = int(raw)
        if fd not in keep:
            try:
                os.close(fd)
            except OSError as error:
                if error.errno != errno.EBADF:
                    raise


def _exec_capabilities() -> None:
    """Drop mount/network/setup powers in the child userns before daemon exec."""
    last = int(pathlib.Path("/proc/sys/kernel/cap_last_cap").read_text().strip())
    if not 31 <= last <= 63:
        raise Refused("workspace capability ABI exceeds its fixed bound")
    for cap in range(last + 1):
        if cap not in EXEC_CAPS:
            _syscall("prctl", 24, cap, 0, 0, 0,
                     bootstrap_step="drop-capability-bounding-set")  # PR_CAPBSET_DROP
    class Header(ctypes.Structure):
        _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int)]
    class Data(ctypes.Structure):
        _fields_ = [("effective", ctypes.c_uint32), ("permitted", ctypes.c_uint32),
                    ("inheritable", ctypes.c_uint32)]
    mask = sum(1 << cap for cap in EXEC_CAPS)
    header = Header(0x20080522, 0)
    data = (Data * 2)(Data(mask & 0xffffffff, mask & 0xffffffff, 0),
                      Data(mask >> 32, mask >> 32, 0))
    _syscall("capset", ctypes.byref(header), ctypes.byref(data),
             bootstrap_step="set-exec-capabilities")
    _syscall("prctl", 38, 1, 0, 0, 0,
             bootstrap_step="set-no-new-privileges")  # PR_SET_NO_NEW_PRIVS


def _private_service_account(name: str, owner_uid: int) -> pwd.struct_passwd:
    try:
        user = pwd.getpwnam(name)
        group = grp.getgrnam(name)
        if (not 1 <= user.pw_uid < 1000 or not 1 <= user.pw_gid < 1000
                or user.pw_uid == owner_uid or group.gr_gid != user.pw_gid
                or pwd.getpwuid(user.pw_uid).pw_name != name
                or grp.getgrgid(user.pw_gid).gr_name != name
                or user.pw_dir != "/var/empty" or user.pw_shell != "/usr/sbin/nologin"
                or group.gr_mem or set(os.getgrouplist(name, user.pw_gid)) != {user.pw_gid}
                or [u.pw_name for u in pwd.getpwall() if u.pw_gid == user.pw_gid] != [name]
                or [u.pw_name for u in pwd.getpwall() if u.pw_uid == user.pw_uid] != [name]
                or any(name in g.gr_mem for g in grp.getgrall())):
            raise Refused("workspace service account is not private and dedicated")
    except (KeyError, OSError) as error:
        raise Refused("workspace service account is unavailable") from error
    return user


def _require_unused_service_uid(uid: int) -> None:
    entries = os.listdir("/proc")
    if len(entries) > 131072:
        raise Refused("workspace process inventory exceeds its fixed bound")
    for entry in entries:
        if not entry.isdecimal():
            continue
        try:
            status = (pathlib.Path("/proc") / entry / "status").read_text()
        except FileNotFoundError:
            continue  # a process exited during the bounded snapshot
        for line in status.splitlines():
            if line.startswith("Uid:") and uid in map(int, line.split()[1:]):
                raise Refused("workspace service identity already has a live process")


def _cgroup_members(raw_group: str, *, walk=None,
                    root_base: pathlib.Path = CGROUP_ROOT,
                    missing_ok: bool = False) -> set[int]:
    group = pathlib.PurePosixPath(raw_group)
    if not group.is_absolute() or group == pathlib.PurePosixPath("/") or ".." in group.parts:
        raise Refused("workspace bootstrap cgroup path is unsafe")
    root = pathlib.Path(root_base) / str(group).lstrip("/")
    count = 0
    members: set[int] = set()

    def refuse_walk_error(error: OSError) -> None:
        raise Refused("workspace bootstrap cgroup inventory could not be traversed") from error

    try:
        root_info = os.lstat(root)
    except FileNotFoundError:
        if missing_ok:
            return members
        raise Refused("workspace bootstrap cgroup is unavailable")
    except OSError as error:
        raise Refused("workspace bootstrap cgroup inventory could not be traversed") from error
    if stat.S_ISLNK(root_info.st_mode) or not stat.S_ISDIR(root_info.st_mode):
        raise Refused("workspace bootstrap cgroup tree is unsafe")
    root_text = os.path.abspath(os.fspath(root))
    discovered = {root_text}
    visited: set[str] = set()
    walker = os.walk if walk is None else walk
    for current, directories, _files in walker(
            root, followlinks=False, onerror=refuse_walk_error):
        current_text = os.path.abspath(os.fspath(current))
        if current_text not in discovered or current_text in visited:
            raise Refused("workspace bootstrap cgroup traversal visited an unexpected directory")
        visited.add(current_text)
        count += 1
        if count > 4096:
            raise Refused("workspace bootstrap cgroup tree is unsafe or exceeds its bound")
        for name in directories:
            child = pathlib.Path(current) / name
            try:
                child_info = os.lstat(child)
            except OSError as error:
                raise Refused("workspace bootstrap cgroup directory changed during inventory") from error
            if stat.S_ISLNK(child_info.st_mode) or not stat.S_ISDIR(child_info.st_mode):
                raise Refused("workspace bootstrap cgroup tree is unsafe")
            discovered.add(os.path.abspath(os.fspath(child)))
        fd = os.open(pathlib.Path(current) / "cgroup.procs", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            payload = os.read(fd, 1024 * 1024 + 1)
        finally:
            os.close(fd)
        if len(payload) > 1024 * 1024:
            raise Refused("workspace cgroup process inventory exceeds its fixed bound")
        try:
            parsed = {int(value) for value in payload.split()}
        except ValueError as error:
            raise Refused("workspace cgroup process inventory is malformed") from error
        if any(pid <= 0 for pid in parsed):
            raise Refused("workspace cgroup process inventory is malformed")
        members.update(parsed)
    if not count or discovered != visited:
        if not count:
            raise Refused("workspace bootstrap cgroup is unavailable")
        raise Refused("workspace bootstrap cgroup has unvisited directories")
    return members


def _cgroup_directory_identity(raw_group: str, *,
                               root_base: pathlib.Path = CGROUP_ROOT,
                               missing_ok: bool = False) -> tuple[int, int] | None:
    """Resolve one cgroup directory without following any path component."""
    group = pathlib.PurePosixPath(raw_group)
    if (not group.is_absolute() or group == pathlib.PurePosixPath("/")
            or ".." in group.parts or str(group) != raw_group):
        raise Refused("workspace bootstrap cgroup path is unsafe")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = -1
    try:
        fd = os.open(root_base, flags)
        if not stat.S_ISDIR(os.fstat(fd).st_mode):
            raise Refused("workspace bootstrap cgroup root is unsafe")
        for component in group.parts[1:]:
            try:
                child_fd = os.open(component, flags, dir_fd=fd)
            except FileNotFoundError:
                if missing_ok:
                    return None
                raise
            info = os.fstat(child_fd)
            if not stat.S_ISDIR(info.st_mode):
                os.close(child_fd)
                raise Refused("workspace bootstrap cgroup path is unsafe")
            os.close(fd)
            fd = child_fd
        info = os.fstat(fd)
        return info.st_dev, info.st_ino
    except Refused:
        raise
    except OSError as error:
        raise Refused("workspace bootstrap cgroup path is unavailable or unsafe") from error
    finally:
        if fd >= 0:
            os.close(fd)


def pid_namespace_owner_identity(path: pathlib.Path) -> tuple[int, int]:
    """Return the identity of the user namespace that owns one PID namespace."""
    pid_fd = -1
    owner_fd = -1
    try:
        pid_fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
        owner_fd = fcntl.ioctl(pid_fd, 0xB701)  # NS_GET_USERNS
        info = os.fstat(owner_fd)
        return info.st_dev, info.st_ino
    except OSError as error:
        raise Refused("workspace PID namespace owner identity is unavailable") from error
    finally:
        if owner_fd >= 0:
            os.close(owner_fd)
        if pid_fd >= 0:
            os.close(pid_fd)


def _require_bootstrap_only_cgroup() -> None:
    raw = pathlib.Path("/proc/self/cgroup").read_text().strip()
    if not raw.startswith("0::/") or "\n" in raw:
        raise Refused("workspace bootstrap requires a unified service cgroup")
    if _cgroup_members(raw[3:]) != {os.getpid()}:
        raise Refused("workspace bootstrap cgroup still contains old holders")


def _bootstrap_has_no_child_processes() -> bool:
    """Confirm a failed candidate's namespace children and descendants are gone."""
    try:
        raw = pathlib.Path("/proc/self/cgroup").read_text().strip()
        return (raw.startswith("0::/") and "\n" not in raw
                and _cgroup_members(raw[3:]) == {os.getpid()})
    except (OSError, Refused, ValueError):
        return False


def _verify_runtime_root() -> None:
    # The shared verifier is installed before owner enrollment is available.
    path = "/usr/lib/little-mester-vm/runtime-root.py"
    sys.dont_write_bytecode = True
    loader = importlib.machinery.SourceFileLoader("workspace_root_verifier", path)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    if spec is None or spec.loader is None:
        raise Refused("workspace runtime-root verifier is unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    try:
        module.verify()
    except (OSError, ValueError, RuntimeError) as error:
        raise Refused(str(error)) from error
    # Run the version probe with the same root-relative ELF interpreter and
    # library resolution as production. A host /usr/bin/virtiofsd is never
    # consulted, even when present.
    probe = (
        "import os,sys\n"
        "try:\n"
        " os.chroot(sys.argv[1])\n"
        " os.chdir('/')\n"
        " os.execve('/usr/bin/virtiofsd', ['/usr/bin/virtiofsd','--version'], "
        "{'PATH':'/usr/bin','LANG':'C','LC_ALL':'C'})\n"
        "except OSError:\n"
        " os._exit(126)\n"
    )
    try:
        result = subprocess.run(
            ["/usr/bin/python3", "-I", "-c", probe, str(RUNTIME_ROOT)],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, timeout=5, check=False,
            env={"PATH": "/usr/bin", "LANG": "C", "LC_ALL": "C"})
    except (OSError, subprocess.SubprocessError) as error:
        raise Refused("pinned-root virtiofsd version probe could not run") from error
    if result.returncode or result.stdout.strip() not in REVIEWED_VIRTIOFSD_VERSIONS:
        raise Refused("pinned runtime requires the reviewed virtiofsd 1.13.2 loader and interface")


def _notify_mainpid(pid: int, unit: str, deadline: float) -> None:
    address = os.environ.get("NOTIFY_SOCKET", "")
    if not address or address[0] not in ("/", "@"):
        raise Refused("workspace bootstrap requires its systemd notify socket")
    if address.startswith("@"):
        address = "\0" + address[1:]
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notify:
        notify.connect(address)
        notify.sendall(f"MAINPID={pid}\nREADY=1".encode("ascii"))
    # Do not exit until PID 1 acknowledges the replacement MainPID. This is a
    # finite barrier against systemd processing our SIGCHLD before the notify
    # datagram. It is not a supervisor or accept-loop readiness check.
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise Refused("workspace systemd MainPID acknowledgement timed out")
        result = subprocess.run(
            ["/usr/bin/systemctl", "show", "--property=MainPID", "--value", unit],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, timeout=min(2, remaining), check=False)
        if result.returncode == 0 and result.stdout.strip() == str(pid):
            return
        time.sleep(0.01)


def _exec_workspace_pid1(*, shared_dir: pathlib.Path, device: int, inode: int,
                         lock_fds: tuple[int, ...], ready_fd: int,
                         release_fd: int, deadline: float,
                         order: BootstrapOrder = BootstrapOrder.PRODUCTION,
                         prepared_proc: PreparedProcMount | None = None,
                         operations: BootstrapOperations | None = None) -> None:
    # sandbox=chroot retains a proc-directory FD outside /workspace. A plain
    # chroot here would let a compromised daemon walk its parents to the host
    # root. Use the pinned sandbox.rs setup_mounts() pivot_root(".", ".") /
    # detach pattern, but make the existing protected minimal root the mount-
    # namespace root before the daemon performs its own workspace chroot.
    numbers = {"x86_64": 155, "aarch64": 41}
    number = numbers.get(os.uname().machine)
    if number is None:
        raise Refused("workspace pivot_root syscall ABI is unsupported on this host")
    if not isinstance(order, BootstrapOrder):
        raise Refused("workspace bootstrap order is not an explicit reviewed recipe")
    operations = operations or BootstrapOperations()
    _prepare_final_root(
        operations, order=order, prepared_proc=prepared_proc)
    operations.bind_verified_workspace(
        shared_dir, RUNTIME_ROOT / "workspace", device=device, inode=inode)
    operations.pivot_root_and_detach(number=number)
    if order is BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE:
        if prepared_proc is None:
            raise Refused("candidate workspace bootstrap has no verified proc source")
        # pivot_root_and_detach() has returned only after old_root/new_root
        # descriptors were closed and the locked old-root subtree (including
        # the candidate source mount) was detached as one unit.
        operations.verify_candidate_proc_after_pivot(prepared_proc)
    operations.prepare_descriptor_capability_handoff(
        lock_fds=lock_fds, ready_fd=ready_fd, release_fd=release_fd, deadline=deadline)
    # ready_fd is CLOEXEC: EOF tells the host parent exec occurred.
    os.execve("/usr/bin/virtiofsd", _build_diagnostic_chroot_argv(),
              {"PATH": "/usr/bin", "LANG": "C", "LC_ALL": "C"})
    raise Refused("workspace daemon exec returned unexpectedly")


def _reap_namespace_intermediate(pid: int, deadline: float) -> int:
    """Consume the one-shot namespace intermediate and return its wait status.

    The caller clears its ownership as soon as this returns, before deciding
    whether the consumed child's status is acceptable. A timeout does not
    consume the child, so the caller must retain ownership for cleanup.
    """
    attempts = 0
    while attempts < 4096:
        attempts += 1
        try:
            waited, result = os.waitpid(pid, os.WNOHANG)
        except InterruptedError:
            if time.monotonic() >= deadline:
                raise Refused("workspace namespace intermediate exit timed out")
            continue
        except ChildProcessError as error:
            raise Refused("workspace namespace intermediate reap ownership was lost") from error
        except OSError as error:
            # Unexpected wait errors are not safely retryable. Enter the bounded
            # abort path while the host still owns the direct-child PID.
            raise Refused("workspace namespace intermediate wait failed") from error
        if waited:
            return result
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise Refused("workspace namespace intermediate exit timed out")
        time.sleep(min(0.01, remaining))
    raise Refused("workspace namespace intermediate wait exceeded its retry bound")


def _reap_aborted_namespace_intermediate(intermediate_pid: int) -> int | None:
    """Bound host abort cleanup without releasing an unreaped direct-child PID.

    The host closes the PID1 channel only after all numeric PID1 procfs and
    systemd operations have ended. EOF gives the intermediate a short chance
    to perform its own pidfd-based cleanup. If it remains alive, signal only
    after WNOHANG confirmed that this PID is still our unreaped direct child;
    that ownership pins the numeric PID until waitpid consumes it. Any wait or
    signal uncertainty fails closed and leaves scratch cleanup to the cgroup
    termination gate/systemd backstop.
    """
    if type(intermediate_pid) is not int or intermediate_pid <= 0:
        return None

    def wait_until(deadline: float) -> tuple[str, int | None]:
        observed_unreaped = False
        for _attempt in range(64):
            try:
                waited, result = os.waitpid(intermediate_pid, os.WNOHANG)
            except InterruptedError:
                continue
            except (ChildProcessError, OSError):
                return "uncertain", None
            if waited == intermediate_pid:
                return "reaped", result
            if waited != 0:
                return "uncertain", None
            observed_unreaped = True
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return "unreaped", None
            try:
                time.sleep(min(0.01, remaining))
            except (InterruptedError, OSError):
                # A failed delay must not turn this cleanup into a retry loop.
                return "unreaped", None
        return ("unreaped", None) if observed_unreaped else ("uncertain", None)

    try:
        deadline = time.monotonic() + 0.20
        state, status = wait_until(deadline)
        if state == "reaped":
            return status
        if state != "unreaped":
            return None

        # The prior WNOHANG result proves the child remains unreaped; no other
        # host waiter exists and SIGCHLD was reset to SIG_DFL before fork.
        for sig, grace in ((signal.SIGTERM, 0.20), (signal.SIGKILL, 0.50)):
            try:
                os.kill(intermediate_pid, sig)
            except OSError:
                return None
            state, status = wait_until(time.monotonic() + grace)
            if state == "reaped":
                return status
            if state != "unreaped":
                return None
    except (OSError, OverflowError, ValueError):
        return None
    return None


class _Pid1HandoffFailure(Refused):
    """A fixed-stage, errno-only failure from the private PID1 handoff."""

    def __init__(self, message: str, *, stage: str, cause: BaseException | None = None):
        super().__init__(message)
        self.stage = stage
        cause_errno = getattr(cause, "errno", None)
        self.failure_errno = (cause_errno if type(cause_errno) is int
                              and 0 <= cause_errno <= 0x7fffffff else None)
        self.reported = False


def _report_pid1_handoff_failure(error: BaseException, *, stage: str | None = None) -> None:
    """Emit a bounded diagnostic without forwarding OS text or peer-controlled data."""
    if isinstance(error, _Pid1HandoffFailure):
        if error.reported:
            return
        failure_stage = error.stage
        number = error.failure_errno
        error.reported = True
    else:
        failure_stage = stage or "cleanup"
        number = getattr(error, "errno", None)
        if type(number) is not int or not 0 <= number <= 0x7fffffff:
            number = None
    try:
        print(encode_workspace_diagnostic("pid1-handoff", failure_stage, number),
              file=sys.stderr, flush=True)
    except (OSError, TypeError, ValueError):
        # Diagnostics must never replace the original refusal.
        pass


def _report_workspace_bootstrap_failure(error: BaseException) -> None:
    """Emit only the central contract's registered bootstrap failure facts."""
    if isinstance(error, _WorkspaceBootstrapFailure):
        expected_operation = WORKSPACE_DIAGNOSTIC_BOOTSTRAP_OPERATIONS.get(error.stage)
        if expected_operation == error.operation:
            stage, number = error.stage, error.failure_errno
        else:
            stage, number = "bootstrap-refused", None
    else:
        stage, number = "bootstrap-refused", None
    message = encode_workspace_diagnostic("bootstrap", stage, number)
    if (isinstance(error, _WorkspaceBootstrapFailure)
            and stage == "mount-readonly-procfs"
            and error.operation == "mount"):
        try:
            child_state = _bootstrap_failure_state()
            if type(child_state) is dict:
                message = encode_workspace_diagnostic(
                    "bootstrap", stage, number, child_state=child_state)
        except BaseException:
            # Supplemental evidence must not replace the registered mount failure.
            pass
    try:
        print(message, file=sys.stderr, flush=True)
    except (OSError, TypeError, ValueError):
        # Diagnostics must not replace the fixed refusal.
        pass


def _open_pid_namespace_for_children() -> tuple[int, tuple[int, int]]:
    """Open and identify the namespace selected for the direct PID1 fork.

    Linux fork semantics place the direct child in this namespace. The host
    verifies the transferred kernel object independently; it never reopens a
    numeric child path. On success, ownership of the returned fd transfers to
    the caller.
    """
    fd = -1
    try:
        try:
            fd = os.open("/proc/self/ns/pid_for_children", os.O_RDONLY | os.O_CLOEXEC)
        except OSError as error:
            raise _Pid1HandoffFailure(
                "workspace expected PID namespace handle is unavailable",
                stage="namespace-open", cause=error) from error
        try:
            info = os.fstat(fd)
        except OSError as error:
            raise _Pid1HandoffFailure(
                "workspace expected PID namespace handle cannot be inspected",
                stage="namespace-fstat", cause=error) from error
        if type(info.st_dev) is not int or type(info.st_ino) is not int \
                or info.st_ino <= 0 or info.st_dev < 0 \
                or info.st_dev > 0xffffffffffffffff \
                or info.st_ino > 0xffffffffffffffff:
            raise _Pid1HandoffFailure(
                "workspace expected PID namespace identity is invalid",
                stage="namespace-identity")
        identity = (info.st_dev, info.st_ino)
        return fd, identity
    except BaseException as evidence_error:
        if isinstance(evidence_error, _Pid1HandoffFailure):
            _report_pid1_handoff_failure(evidence_error)
        if fd >= 0:
            try:
                os.close(fd)
            except OSError as cleanup_error:
                _report_pid1_handoff_failure(cleanup_error, stage="namespace-close")
        raise


def _send_pid1_pidfd_and_wait_for_ack(pid: int, channel: socket.socket,
                                      ready_writer: int, release_reader: int,
                                      continue_reader: int,
                                      continue_writer: int) -> None:
    """Transfer PID1's pidfd and namespace fd to the host before terminal release.

    The intermediate is the only non-PID1 process that inherited the readiness
    writer after the second fork. Close its writer and the unused release/continue
    readers before waiting so PID1 exec can produce readiness EOF. PID1 remains blocked
    on its continue pipe until this direct parent has pinned it and captured the
    post-fork pid_for_children identity. There is deliberately no timeout on the
    host release: the unreaped direct child keeps its numeric PID reserved until
    the host has finished every numeric PID operation and sends the terminal
    release. EOF, malformed release, and channel errors abort by killing and
    reaping this still-owned direct child.
    """
    pidfd = None
    namespace_fd = None
    released = False
    continue_open = True
    stage = "close-endpoints"
    try:
        endpoint_failure = None
        for fd in (ready_writer, release_reader, continue_reader):
            try:
                os.close(fd)
            except OSError as error:
                failure = _Pid1HandoffFailure(
                    "workspace PID1 intermediate endpoints could not be closed",
                    stage=stage, cause=error)
                if endpoint_failure is None:
                    endpoint_failure = failure
                else:
                    _report_pid1_handoff_failure(failure)
        if endpoint_failure is not None:
            raise endpoint_failure
        if type(pid) is not int or not 1 <= pid <= 0x7fffffff:
            raise _Pid1HandoffFailure(
                "workspace PID1 identity is outside its fixed bound", stage="identity")
        stage = "pidfd-open"
        try:
            pidfd = os.pidfd_open(pid, 0)
        except (AttributeError, OSError) as error:
            raise _Pid1HandoffFailure(
                "workspace PID1 could not be pinned by its direct parent",
                stage=stage, cause=error) from error
        stage = "namespace-identity"
        namespace_fd, expected_namespace_identity = _open_pid_namespace_for_children()
        if (type(expected_namespace_identity) is not tuple
                or len(expected_namespace_identity) != 2
                or any(type(value) is not int or not 0 <= value <= 0xffffffffffffffff
                       for value in expected_namespace_identity)
                or expected_namespace_identity[1] <= 0):
            raise _Pid1HandoffFailure(
                "workspace expected PID namespace identity is invalid",
                stage="namespace-identity")
        device, inode = expected_namespace_identity
        stage = "continue-pid1"
        try:
            continued = os.write(continue_writer, b"C\n")
        except OSError as error:
            raise _Pid1HandoffFailure(
                "workspace PID1 continue barrier could not be released",
                stage=stage, cause=error) from error
        if continued != 2:
            raise _Pid1HandoffFailure(
                "workspace PID1 continue barrier release was incomplete", stage=stage)
        try:
            continue_open = False
            os.close(continue_writer)
        except OSError as error:
            raise _Pid1HandoffFailure(
                "workspace PID1 continue barrier could not be closed",
                stage="continue-close", cause=error) from error
        stage = "record"
        try:
            payload = PID1_HANDOFF_RECORD.pack(
                PID1_HANDOFF_MAGIC, PID1_HANDOFF_VERSION, pid, device, inode)
            ancillary = [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                          struct.pack("ii", pidfd, namespace_fd))]
            stage = "send"
            sent = channel.sendmsg([payload], ancillary)
        except OSError as error:
            raise _Pid1HandoffFailure(
                "workspace PID1 pidfd transfer failed", stage=stage, cause=error) from error
        if sent != len(payload):
            raise _Pid1HandoffFailure(
                "workspace PID1 pidfd transfer was incomplete", stage="send")
        stage = "release"
        while True:
            try:
                acknowledgement = channel.recv(8)
                break
            except InterruptedError:
                continue
            except OSError as error:
                raise _Pid1HandoffFailure(
                    "workspace PID1 terminal release could not be received",
                    stage=stage, cause=error) from error
        if not acknowledgement:
            raise _Pid1HandoffFailure(
                "workspace PID1 host channel closed before terminal release",
                stage="release-eof")
        if acknowledgement != PID1_HANDOFF_ACK:
            raise _Pid1HandoffFailure(
                "workspace PID1 terminal release is malformed", stage="release-record")
        released = True
    except BaseException as original_error:
        diagnostic = (original_error if isinstance(original_error, _Pid1HandoffFailure) else
                      _Pid1HandoffFailure(
                          "workspace PID1 handoff failed", stage=stage, cause=original_error))
        _report_pid1_handoff_failure(diagnostic)
        if not released:
            if continue_open:
                continue_open = False
                try:
                    os.close(continue_writer)
                except OSError as cleanup_error:
                    _report_pid1_handoff_failure(cleanup_error, stage="continue-close")
            if pidfd is not None:
                try:
                    signal.pidfd_send_signal(pidfd, signal.SIGKILL)
                except (ProcessLookupError, AttributeError, OSError) as cleanup_error:
                    # Never fall back to a numeric PID1 signal. Keep the child
                    # unreaped while it observes host EOF or exits naturally.
                    _report_pid1_handoff_failure(cleanup_error, stage="abort-pidfd-signal")
            if type(pid) is int and 1 <= pid <= 0x7fffffff:
                try:
                    while True:
                        try:
                            waited, _status = os.waitpid(pid, 0)
                        except InterruptedError:
                            continue
                        except ChildProcessError as error:
                            raise _Pid1HandoffFailure(
                                "workspace PID1 direct-child reap ownership was lost",
                                stage="abort-reap", cause=error) from error
                        except OSError:
                            time.sleep(0.01)
                            continue
                        if waited == pid:
                            break
                except BaseException as cleanup_error:
                    _report_pid1_handoff_failure(cleanup_error, stage="abort-reap")
        if pidfd is not None:
            try:
                os.close(pidfd)
            except OSError as cleanup_error:
                _report_pid1_handoff_failure(cleanup_error, stage="pidfd-close")
        if namespace_fd is not None:
            try:
                os.close(namespace_fd)
            except OSError as cleanup_error:
                _report_pid1_handoff_failure(cleanup_error, stage="namespace-close")
        raise
    close_failure = None
    for owned_fd, close_stage, refusal in (
            (pidfd, "pidfd-close", "workspace PID1 pidfd could not be closed"),
            (namespace_fd, "namespace-close",
             "workspace PID1 namespace handle could not be closed")):
        if owned_fd is None:
            continue
        try:
            os.close(owned_fd)
        except OSError as error:
            failure = _Pid1HandoffFailure(refusal, stage=close_stage, cause=error)
            if close_failure is None:
                close_failure = failure
            else:
                _report_pid1_handoff_failure(failure)
    if close_failure is not None:
        _report_pid1_handoff_failure(close_failure)
        raise close_failure


def _forget_pipe_endpoint(pipes: list[int], fd: int) -> None:
    """Remove one transferred/closed descriptor from this process's cleanup set."""
    try:
        pipes.remove(fd)
    except ValueError as error:
        raise RuntimeError("workspace pipe endpoint ownership was already transferred") from error


def _fork_pid1_and_handoff(channel: socket.socket, ready_writer: int,
                           release_reader: int, continue_reader: int,
                           continue_writer: int, deadline: float,
                           pipes: list[int]) -> int:
    """Fork PID1 with split continue-pipe ownership across the second fork."""
    pid = os.fork()
    if pid:
        # The intermediate is the only parent-side owner of these endpoints.
        # The sender closes the reader before waiting, and the writer only after
        # continue or abort. Remove both from generic cleanup before transferring
        # ownership so an error cannot cause a second close.
        _forget_pipe_endpoint(pipes, continue_reader)
        _forget_pipe_endpoint(pipes, continue_writer)
        _send_pid1_pidfd_and_wait_for_ack(
            pid, channel, ready_writer, release_reader,
            continue_reader, continue_writer)
    else:
        # PID1 must not retain a writer: after its parent writes continue and
        # closes its writer, the pipe must deliver EOF rather than remain open.
        _forget_pipe_endpoint(pipes, continue_writer)
        os.close(continue_writer)
        # _await_pid1_continue owns and closes this reader on every outcome.
        _forget_pipe_endpoint(pipes, continue_reader)
        _await_pid1_continue(continue_reader, deadline)
    return pid


def _await_pid1_continue(reader: int, deadline: float) -> None:
    """Keep PID1 stopped at the fork boundary until its parent records evidence."""
    try:
        response = _pipe_line(reader, deadline)
    finally:
        try:
            os.close(reader)
        except OSError:
            pass
    if response != b"C\n":
        raise Refused("workspace PID1 continue barrier is malformed")


def _receive_pid1_pidfd(
        channel: socket.socket, deadline: float
        ) -> tuple[int, int, int, tuple[int, int]]:
    """Receive one fixed record and its ordered pidfd/PID-namespace descriptors."""
    remaining = deadline - time.monotonic()
    if remaining <= 0 or not select.select([channel], [], [], max(0, remaining))[0]:
        raise Refused("workspace PID1 pidfd transfer timed out")
    try:
        payload, ancillary, flags, _address = channel.recvmsg(
            PID1_HANDOFF_RECORD.size,
            socket.CMSG_SPACE(struct.calcsize("i") * PID1_HANDOFF_MAX_RIGHTS),
            socket.MSG_CMSG_CLOEXEC)
    except (AttributeError, OSError) as error:
        raise Refused("workspace PID1 pidfd transfer could not be received") from error

    received_fds: list[int] = []
    valid_rights_messages = 0
    malformed_control = bool(flags & (socket.MSG_CTRUNC | socket.MSG_TRUNC))
    for level, kind, data in ancillary:
        if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
            valid_rights_messages += 1
            item_size = struct.calcsize("i")
            complete_bytes = len(data) - (len(data) % item_size)
            received_fds.extend(
                struct.unpack_from("i", data, offset)[0]
                for offset in range(0, complete_bytes, item_size))
            if complete_bytes != len(data):
                malformed_control = True
        else:
            malformed_control = True

    def close_received() -> None:
        for fd in dict.fromkeys(received_fds):
            try:
                os.close(fd)
            except OSError:
                pass

    if not payload and not ancillary and not malformed_control:
        raise Refused("workspace PID1 peer closed before the handoff record")
    if (malformed_control or valid_rights_messages != 1 or len(received_fds) != 2
            or len(payload) != PID1_HANDOFF_RECORD.size):
        close_received()
        raise Refused("workspace PID1 pidfd transfer has truncated or unexpected ancillary data")
    try:
        magic, version, pid, device, inode = PID1_HANDOFF_RECORD.unpack(payload)
        if (magic != PID1_HANDOFF_MAGIC or version != PID1_HANDOFF_VERSION
                or not 1 <= pid <= 0x7fffffff or inode <= 0):
            raise Refused("workspace PID1 pidfd transfer record is malformed")
        if os.readlink(f"/proc/self/fd/{received_fds[0]}") != "anon_inode:[pidfd]":
            raise Refused("workspace PID1 transfer descriptor is not a pidfd")
        namespace_link = os.readlink(f"/proc/self/fd/{received_fds[1]}")
        if re.fullmatch(r"pid:\[[0-9]{1,20}\]", namespace_link) is None:
            raise Refused("workspace PID1 transfer descriptor is not a PID namespace")
    except (OSError, struct.error) as error:
        close_received()
        raise Refused("workspace PID1 pidfd transfer descriptor is invalid") from error
    except Refused:
        close_received()
        raise
    return pid, received_fds[0], received_fds[1], (device, inode)


def _pidfd_info_reported_pid(pidfd: int) -> int:
    """Read the pidfd's bounded kernel association from this process's fdinfo."""
    info_fd = -1
    try:
        info_fd = os.open(
            f"/proc/self/fdinfo/{pidfd}",
            os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0))
        contents = os.read(info_fd, PID1_HANDOFF_FDINFO_LIMIT + 1)
        if len(contents) > PID1_HANDOFF_FDINFO_LIMIT:
            raise Refused("workspace PID1 pidfd information exceeds its fixed bound")
        try:
            lines = contents.decode("ascii").splitlines()
        except UnicodeDecodeError as error:
            raise Refused("workspace PID1 pidfd information is malformed") from error
        pid_fields = [line.partition(":")[2].strip()
                      for line in lines if line.startswith("Pid:")]
        if len(pid_fields) != 1 or re.fullmatch(r"[0-9]{1,10}", pid_fields[0]) is None:
            raise Refused("workspace PID1 pidfd association is unavailable")
        reported_pid = int(pid_fields[0])
        if not 1 <= reported_pid <= 0x7fffffff:
            raise Refused("workspace PID1 pidfd association is invalid")
        return reported_pid
    except Refused:
        raise
    except OSError as error:
        raise Refused("workspace PID1 pidfd association cannot be verified") from error
    finally:
        if info_fd >= 0:
            try:
                os.close(info_fd)
            except OSError as error:
                raise Refused("workspace PID1 pidfd information cannot be closed") from error


def _verify_received_pid1(pid: int, pidfd: int, namespace_fd: int,
                          namespace_identity: tuple[int, int]) -> None:
    """Verify liveness, kernel PID association, and the transferred namespace fd."""
    if select.select([pidfd], [], [], 0)[0]:
        raise Refused("workspace PID1 exited before its transferred pidfd was received")
    if _pidfd_info_reported_pid(pidfd) != pid:
        raise Refused("workspace PID1 pidfd is associated with a different reported PID")
    if (type(namespace_identity) is not tuple or len(namespace_identity) != 2
            or any(type(value) is not int or not 0 <= value <= 0xffffffffffffffff
                   for value in namespace_identity)
            or namespace_identity[1] <= 0):
        raise Refused("workspace PID1 namespace record is invalid")
    try:
        namespace_info = os.fstat(namespace_fd)
        namespace_link = os.readlink(f"/proc/self/fd/{namespace_fd}")
    except OSError as error:
        raise Refused("workspace PID1 namespace descriptor cannot be inspected") from error
    if (namespace_info.st_dev, namespace_info.st_ino) != namespace_identity:
        raise Refused("workspace PID1 namespace descriptor differs from its record")
    if namespace_link != f"pid:[{namespace_identity[1]}]":
        raise Refused("workspace PID1 namespace descriptor is not the recorded PID namespace")
    try:
        namespace_type = fcntl.ioctl(namespace_fd, NS_GET_NSTYPE)
    except OSError as error:
        if error.errno != errno.ENOTTY:
            raise Refused("workspace PID1 namespace type cannot be verified") from error
    else:
        if type(namespace_type) is not int or namespace_type != PID_NAMESPACE_NSTYPE:
            raise Refused("workspace PID1 namespace descriptor has the wrong namespace type")


def _ack_pid1_pidfd_transfer(channel: socket.socket) -> None:
    try:
        sent = channel.send(PID1_HANDOFF_ACK)
    except OSError as error:
        raise Refused("workspace PID1 pidfd transfer acknowledgement failed") from error
    if sent != len(PID1_HANDOFF_ACK):
        raise Refused("workspace PID1 pidfd transfer acknowledgement was incomplete")


def _bootstrap_workspace_custom_diagnostic(
                        *, shared_dir: pathlib.Path, socket_dir: pathlib.Path,
                        owner_uid: int, socket_uid: int, socket_gid: int, service_name: str,
                        device: int, inode: int, lock_fds: tuple[int, ...], unit: str,
                        order: BootstrapOrder = BootstrapOrder.PRODUCTION,
                        candidate_staging_root: pathlib.Path | None = None) -> None:
    """Finite root setup; only the mapped daemon remains in the unit cgroup.

    The caller holds the lifecycle/code leases and verifies its exact unit and
    protected assignment. Listener metadata retains the existing owner/VM
    access contract; the daemon never opens its host socket directory.
    """
    if os.geteuid() != 0 or os.getuid() != 0:
        raise Refused("workspace bootstrap must run as host root")
    if not isinstance(order, BootstrapOrder):
        try:
            order = BootstrapOrder(order)
        except (TypeError, ValueError) as error:
            raise Refused("workspace bootstrap order is not an explicit reviewed recipe") from error
    if order is BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE:
        candidate_staging_root = _candidate_staging_root_for_unit(
            unit, candidate_staging_root)
    elif candidate_staging_root is not None:
        raise Refused("production workspace bootstrap cannot receive candidate staging")
    if (pathlib.Path("/proc/self/uid_map").read_text().split() != ["0", "0", "4294967295"]
            or pathlib.Path("/proc/self/gid_map").read_text().split() != ["0", "0", "4294967295"]):
        raise Refused("workspace bootstrap must begin in the host identity namespace")
    if not os.environ.get("NOTIFY_SOCKET", "").startswith(("/", "@")):
        raise Refused("workspace bootstrap requires its systemd notify socket")
    if re.fullmatch(r"[a-zA-Z0-9_.@-]+\.service", unit) is None:
        raise Refused("workspace bootstrap unit identity is invalid")
    if (type(lock_fds) is not tuple or not lock_fds or len(lock_fds) > 3
            or len(set(lock_fds)) != len(lock_fds)
            or any(type(fd) is not int or fd < 3 or fd == LISTENER_FD for fd in lock_fds)):
        raise Refused("workspace bootstrap lifecycle descriptor allowlist is invalid")
    for fd in lock_fds:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1:
            raise Refused("workspace lifecycle descriptor is not a protected regular lock")
    owner = pwd.getpwuid(owner_uid)
    service = _private_service_account(service_name, owner_uid)
    _require_unused_service_uid(service.pw_uid)
    _require_bootstrap_only_cgroup()
    maps = workspace_identity_maps(
        service_uid=service.pw_uid, service_gid=service.pw_gid,
        owner_uid=owner_uid, owner_gid=owner.pw_gid,
        supplementary_gids=os.getgrouplist(owner.pw_name, owner.pw_gid))
    verify_profile_share(shared_dir, device=device, inode=inode)
    _verify_runtime_root()
    directory = os.lstat(socket_dir)
    control_gid = grp.getgrnam("lm-vm-control").gr_gid
    if (not stat.S_ISDIR(directory.st_mode) or stat.S_ISLNK(directory.st_mode)
            or directory.st_uid != 0 or directory.st_gid != control_gid
            or stat.S_IMODE(directory.st_mode) != 0o750):
        raise Refused("workspace listener directory differs from its protected identity")
    path = socket_dir / "virtiofs.sock"
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    pipes: list[int] = []
    pid_host_channel: socket.socket | None = None
    pid_child_channel: socket.socket | None = None
    child = None
    pidfd = None
    pid_namespace_fd = None
    daemon_pid: int | None = None
    pid_namespace_identity: tuple[int, int] | None = None
    handed_off = False
    owns_listener_fd = False
    candidate_scratch: CandidateScratch | None = None
    fork_succeeded = False
    intermediate_reaped = False
    candidate_pid1_exited = False
    candidate_cleanup_attempted = False
    host_sigchld = None
    deadline = time.monotonic() + 12.0
    try:
        # Never unlink here: the locked caller must prove old holders dead and
        # remove only its validated stale endpoint before this bootstrap.
        _publish_listener(listener, path, socket_uid=socket_uid, socket_gid=socket_gid)
        # A fixed FD makes the production argv independently verifiable.
        try:
            os.fstat(LISTENER_FD)
        except OSError as error:
            if error.errno != errno.EBADF:
                raise
        else:
            raise Refused("workspace fixed listener descriptor is already occupied")
        os.dup2(listener.fileno(), LISTENER_FD, inheritable=True)
        owns_listener_fd = True
        listener.close()
        ready_r, ready_w = os.pipe2(os.O_CLOEXEC)
        pipes.extend((ready_r, ready_w))
        release_r, release_w = os.pipe2(os.O_CLOEXEC)
        pipes.extend((release_r, release_w))
        continue_r, continue_w = os.pipe2(os.O_CLOEXEC)
        pipes.extend((continue_r, continue_w))
        pid_host_channel, pid_child_channel = socket.socketpair(
            socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC)
        if order is BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE:
            assert candidate_staging_root is not None
            candidate_scratch = _create_candidate_scratch(
                candidate_staging_root, unit=unit,
                service_uid=service.pw_uid, service_gid=service.pw_gid)
        operations = BootstrapOperations()
        # The host must retain wait ownership of its direct intermediate; an
        # inherited SIG_IGN would auto-reap it and make numeric cleanup unsafe.
        host_sigchld = signal.getsignal(signal.SIGCHLD)
        signal.signal(signal.SIGCHLD, signal.SIG_DFL)
        child = os.fork()
        fork_succeeded = True
        if child == 0:
            try:
                if pid_host_channel is not None:
                    pid_host_channel.close()
                prepared_proc: PreparedProcMount | None = None
                child_owned_fds = (ready_r, release_w)
                for fd in child_owned_fds:
                    os.close(fd)
                def await_parent_maps() -> None:
                    os.write(ready_w, b"U\n")
                    if _pipe_line(release_r, deadline) != b"M\n":
                        raise Refused("workspace map release is malformed")

                if order is BootstrapOrder.PRODUCTION:
                    _production_namespace_recipe(operations, await_parent_maps)
                elif order is BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE:
                    _candidate_parent_namespace_recipe(operations)
                else:
                    raise Refused("workspace PID namespace recipe is not reviewed")
                previous_sigchld = signal.getsignal(signal.SIGCHLD)
                # PID1 must remain an unreaped direct child until its pidfd has
                # been transferred and the host explicitly releases us.
                signal.signal(signal.SIGCHLD, signal.SIG_DFL)
                if pid_child_channel is None:
                    raise Refused("workspace PID1 pidfd transfer channel is unavailable")
                pid1 = _fork_pid1_and_handoff(
                    pid_child_channel, ready_w, release_r, continue_r,
                    continue_w, deadline, pipes)
                if pid1:
                    os._exit(0)
                if pid_child_channel is not None:
                    pid_child_channel.close()
                signal.signal(signal.SIGCHLD, previous_sigchld)
                if order is BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE:
                    assert candidate_scratch is not None
                    prepared_proc = _candidate_pid1_namespace_recipe(
                        operations, await_parent_maps, candidate_scratch)
                _exec_workspace_pid1(
                    shared_dir=shared_dir, device=device, inode=inode,
                    lock_fds=lock_fds, ready_fd=ready_w,
                    release_fd=release_r, deadline=deadline,
                    order=order, prepared_proc=prepared_proc,
                    operations=operations)
            except BaseException as error:
                if isinstance(error, _Pid1HandoffFailure):
                    _report_pid1_handoff_failure(error)
                else:
                    _report_workspace_bootstrap_failure(error)
                os._exit(1)
        if pid_child_channel is not None:
            pid_child_channel.close()
            pid_child_channel = None
        for fd in (ready_w, release_r, continue_r, continue_w):
            _forget_pipe_endpoint(pipes, fd)
            os.close(fd)
        if order is BootstrapOrder.PRODUCTION:
            if _pipe_line(ready_r, deadline) != b"U\n":
                raise Refused("workspace user namespace handshake is malformed")
            map_pid = child
        else:
            if pid_host_channel is None:
                raise Refused("workspace PID1 pidfd transfer channel is unavailable")
            daemon_pid, pidfd, pid_namespace_fd, pid_namespace_identity = \
                _receive_pid1_pidfd(pid_host_channel, deadline)
            _verify_received_pid1(
                daemon_pid, pidfd, pid_namespace_fd, pid_namespace_identity)
            map_pid = daemon_pid
            if _pipe_line(ready_r, deadline) != b"U\n":
                raise Refused("workspace user namespace handshake is malformed")
        proc = pathlib.Path("/proc") / str(map_pid)
        _write_and_verify_namespace_maps(proc, maps)
        os.write(release_w, b"M\n")
        if order is BootstrapOrder.PRODUCTION:
            if pid_host_channel is None:
                raise Refused("workspace PID1 pidfd transfer channel is unavailable")
            daemon_pid, pidfd, pid_namespace_fd, pid_namespace_identity = \
                _receive_pid1_pidfd(pid_host_channel, deadline)
            _verify_received_pid1(
                daemon_pid, pidfd, pid_namespace_fd, pid_namespace_identity)
        if _pipe_line(ready_r, deadline) != b"R\n":
            raise Refused("workspace PID1 readiness handshake is malformed")
        assert daemon_pid is not None
        proc = pathlib.Path("/proc") / str(daemon_pid)
        status = dict(line.split(":", 1) for line in (proc / "status").read_text().splitlines()
                      if ":" in line)
        if (status.get("NSpid", "").split()[-1:] != ["1"]
                or status.get("Uid", "").split() != [str(service.pw_uid)] * 4
                or (proc / "uid_map").read_text().split() != maps.uid_map.split()
                or (proc / "gid_map").read_text().split() != maps.gid_map.split()
                or (proc / "cgroup").read_bytes() != pathlib.Path("/proc/self/cgroup").read_bytes()):
            raise Refused("workspace handoff did not identify the mapped PID1 in this cgroup")
        if pidfd is None:
            raise Refused("workspace PID1 lost its pinned process identity")
        assert pid_namespace_fd is not None
        _verify_received_pid1(
            daemon_pid, pidfd, pid_namespace_fd, pid_namespace_identity)
        if candidate_scratch is not None:
            # R means PID1 detached the whole old-root subtree, verified the
            # surviving proc mount, and completed final-root setup. This host-
            # root process owns the staging RuntimeDirectory; validate and
            # remove only the generated empty child before E.
            candidate_cleanup_attempted = True
            _cleanup_candidate_scratch(candidate_scratch)
        os.write(release_w, b"E\n")
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([ready_r], [], [], max(0, remaining))[0]:
            raise Refused("workspace daemon exec timed out")
        if os.read(ready_r, 1):
            raise Refused("workspace daemon exec handshake is malformed")
        if select.select([pidfd], [], [], 0)[0]:
            raise Refused("workspace PID1 exited before its notify handoff")
        _notify_mainpid(daemon_pid, unit, deadline)
        if pid_host_channel is None:
            raise Refused("workspace PID1 pidfd transfer channel is unavailable")
        _ack_pid1_pidfd_transfer(pid_host_channel)
        if child is not None and child > 0:
            intermediate_status = _reap_namespace_intermediate(child, deadline)
            child = None
            intermediate_reaped = True
            if intermediate_status != 0:
                raise Refused("workspace namespace intermediate did not exit cleanly")
        handed_off = True
    finally:
        listener.close()
        for fd in pipes:
            os.close(fd)
        if owns_listener_fd:
            os.close(LISTENER_FD)
        descriptor_close_failed = False
        if pidfd is not None:
            if not handed_off:
                try:
                    signal.pidfd_send_signal(pidfd, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                except (AttributeError, OSError):
                    # Continue to the terminal channel abort; the intermediate
                    # retains/reaps its direct child without a numeric PID1
                    # fallback.
                    pass
                if order is BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE:
                    try:
                        candidate_pid1_exited = bool(
                            select.select([pidfd], [], [], 2.0)[0])
                    except OSError:
                        candidate_pid1_exited = False
            try:
                os.close(pidfd)
            except OSError:
                descriptor_close_failed = True
        if pid_namespace_fd is not None:
            try:
                os.close(pid_namespace_fd)
            except OSError:
                descriptor_close_failed = True
        # Closing this host endpoint is the terminal abort signal. It must
        # happen only after procfs/MainPID operations (and any pidfd-only
        # cleanup) have stopped, so the intermediate's child cannot be reaped
        # while a host operation could still use its numeric PID.
        if pid_host_channel is not None:
            pid_host_channel.close()
        if pid_child_channel is not None:
            pid_child_channel.close()
        if child is not None and child > 0:
            # The channel close above asks the intermediate to terminate and
            # reap PID1. Keep this host return bounded if that process is
            # stopped, hung, or blocked in its own child wait. The host may use
            # only this still-owned direct child's numeric PID here.
            try:
                intermediate_status = _reap_aborted_namespace_intermediate(child)
            except BaseException:
                intermediate_status = None
            if intermediate_status is not None:
                intermediate_reaped = True
                child = None
        if host_sigchld is not None:
            signal.signal(signal.SIGCHLD, host_sigchld)
        if candidate_scratch is not None and not candidate_cleanup_attempted:
            children_gone = not fork_succeeded
            if fork_succeeded:
                children_gone = (intermediate_reaped
                                 and _bootstrap_has_no_child_processes()
                                 and (pidfd is None or candidate_pid1_exited))
            if children_gone:
                _cleanup_candidate_scratch(candidate_scratch)
        if descriptor_close_failed:
            raise Refused("workspace transferred descriptor cleanup failed")


def _unshare_identity_user_namespace() -> None:
    """Create only the user namespace whose exact maps the host parent writes."""
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.unshare(ctypes.c_int(0x10000000)) != 0:  # CLONE_NEWUSER
        error = ctypes.get_errno()
        raise OSError(error, "unshare(CLONE_NEWUSER) failed")


def _verify_native_adapter_process(pid: int, *, service: pwd.struct_passwd,
                                   maps: WorkspaceIdentityMaps,
                                   lock_fds: tuple[int, ...],
                                   device: int, inode: int) -> None:
    """Verify the exec'd upstream parent before transferring systemd MainPID."""
    proc = pathlib.Path("/proc") / str(pid)
    try:
        argv = [os.fsdecode(arg) for arg in (proc / "cmdline").read_bytes().split(b"\0") if arg]
        status = dict(line.split(":", 1) for line in (proc / "status").read_text().splitlines()
                      if ":" in line)
        environment = (proc / "environ").read_bytes()
        cgroup = (proc / "cgroup").read_bytes()
        uid_map = (proc / "uid_map").read_text().split()
        gid_map = (proc / "gid_map").read_text().split()
        setgroups = (proc / "setgroups").read_text().strip()
        user_namespace = os.stat(proc / "ns/user")
        listener_info = os.stat(proc / "fd" / str(LISTENER_FD))
        process_root = os.stat(proc / "root")
        process_workspace = os.stat(proc / "root" / "workspace")
        process_executable = os.stat(proc / "exe")
        inherited_locks = [os.stat(proc / "fd" / str(fd)) for fd in lock_fds]
        expected_root = os.stat(RUNTIME_ROOT)
        expected_executable = os.stat(RUNTIME_VIRTIOFSD)
    except OSError as error:
        raise Refused("native virtiofsd identity process is unavailable after exec") from error
    current_cgroup = pathlib.Path("/proc/self/cgroup").read_bytes()
    expected_listener = os.fstat(LISTENER_FD)
    expected_locks = [os.fstat(fd) for fd in lock_fds]
    if (argv != build_virtiofsd_argv()
            or status.get("Uid", "").split() != [str(service.pw_uid)] * 4
            or status.get("Gid", "").split() != [str(service.pw_gid)] * 4
            or status.get("Groups", "").split()
            or b"NOTIFY_SOCKET=" in environment
            or uid_map != maps.uid_map.split() or gid_map != maps.gid_map.split()
            or setgroups != "allow" or cgroup != current_cgroup
            or user_namespace.st_ino == os.stat("/proc/self/ns/user").st_ino
            or (listener_info.st_dev, listener_info.st_ino)
            != (expected_listener.st_dev, expected_listener.st_ino)
            or (process_root.st_dev, process_root.st_ino)
            != (expected_root.st_dev, expected_root.st_ino)
            or (process_workspace.st_dev, process_workspace.st_ino) != (device, inode)
            or (process_executable.st_dev, process_executable.st_ino)
            != (expected_executable.st_dev, expected_executable.st_ino)
            or any((actual.st_dev, actual.st_ino) != (expected.st_dev, expected.st_ino)
                   for actual, expected in zip(inherited_locks, expected_locks))):
        raise Refused(
            "native virtiofsd did not inherit the pinned root, workspace, mapped identity, and lifecycle")


def _abort_native_adapter_child(pid: int) -> None:
    """Bound cleanup of the direct, still-unreaped adapter child."""
    result = _reap_aborted_namespace_intermediate(pid)
    if result is None:
        raise Refused("native virtiofsd adapter child could not be reaped safely")


def _prepare_native_runtime_root(*, shared_dir: pathlib.Path, device: int, inode: int,
                                 operations: BootstrapOperations | None = None) -> None:
    """Prepare root-relative runtime paths without replacing upstream sandboxing."""
    operations = operations or BootstrapOperations()
    operations.create_native_mount_namespace()
    operations.make_mount_tree_private()
    operations.bind_native_runtime_root_readonly()
    # Upstream 1.13.2 opens /proc/self before mounting its own procfs, so expose
    # only the service's inherited proc mount tree, including its read-only
    # systemd masks. The namespace sandbox then installs its own procfs.
    operations.bind_restricted_proc_view()
    operations.bind_verified_workspace(
        shared_dir, RUNTIME_WORKSPACE, device=device, inode=inode)
    # No pivot_root or custom PID1 path here: the native daemon remains solely
    # responsible for its --sandbox namespace pivot and post-exec confinement.
    operations.enter_native_runtime_root(device=device, inode=inode)


def _exec_native_virtiofsd(*, shared_dir: pathlib.Path, device: int, inode: int,
                          lock_fds: tuple[int, ...], exec_fd: int) -> None:
    """Enter the verified root, retain only approved FDs, then exec its daemon."""
    _prepare_native_runtime_root(shared_dir=shared_dir, device=device, inode=inode)
    for fd in lock_fds:
        os.set_inheritable(fd, True)
    _close_except({0, 1, 2, LISTENER_FD, exec_fd, *lock_fds})
    argv = build_virtiofsd_argv()
    os.execve(argv[0], argv, {"PATH": "/usr/bin", "LANG": "C", "LC_ALL": "C"})


def _bootstrap_workspace_native(*, shared_dir: pathlib.Path, socket_dir: pathlib.Path,
                                owner_uid: int, socket_uid: int, socket_gid: int,
                                service_name: str, device: int, inode: int,
                                lock_fds: tuple[int, ...], unit: str) -> None:
    """Parent-write the identity map, then let upstream own namespace confinement."""
    if os.geteuid() != 0 or os.getuid() != 0:
        raise Refused("workspace identity adapter must run as host root")
    if (pathlib.Path("/proc/self/uid_map").read_text().split()
            != ["0", "0", "4294967295"]
            or pathlib.Path("/proc/self/gid_map").read_text().split()
            != ["0", "0", "4294967295"]):
        raise Refused("workspace identity adapter must begin in the host identity namespace")
    if not os.environ.get("NOTIFY_SOCKET", "").startswith(("/", "@")):
        raise Refused("workspace identity adapter requires its systemd notify socket")
    if re.fullmatch(r"[a-zA-Z0-9_.@-]+\.service", unit) is None:
        raise Refused("workspace identity adapter unit identity is invalid")
    if (type(lock_fds) is not tuple or not lock_fds or len(lock_fds) > 3
            or len(set(lock_fds)) != len(lock_fds)
            or any(type(fd) is not int or fd < 3 or fd == LISTENER_FD for fd in lock_fds)):
        raise Refused("workspace lifecycle descriptor allowlist is invalid")
    for fd in lock_fds:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1:
            raise Refused("workspace lifecycle descriptor is not a protected regular lock")

    owner = pwd.getpwuid(owner_uid)
    service = _private_service_account(service_name, owner_uid)
    _require_unused_service_uid(service.pw_uid)
    _require_bootstrap_only_cgroup()
    maps = workspace_identity_maps(
        service_uid=service.pw_uid, service_gid=service.pw_gid,
        owner_uid=owner_uid, owner_gid=owner.pw_gid,
        supplementary_gids=os.getgrouplist(owner.pw_name, owner.pw_gid))
    verify_profile_share(shared_dir, device=device, inode=inode)
    _verify_runtime_root()

    try:
        directory = os.lstat(socket_dir)
        control_gid = grp.getgrnam("lm-vm-control").gr_gid
    except (OSError, KeyError) as error:
        raise Refused("workspace listener directory identity is unavailable") from error
    if (not stat.S_ISDIR(directory.st_mode) or stat.S_ISLNK(directory.st_mode)
            or directory.st_uid != 0 or directory.st_gid != control_gid
            or stat.S_IMODE(directory.st_mode) != 0o750):
        raise Refused("workspace listener directory differs from its protected identity")

    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    pipes: list[int] = []
    owns_listener_fd = False
    child: int | None = None
    handed_off = False
    previous_sigchld = None
    deadline = time.monotonic() + 12.0
    try:
        path = socket_dir / "virtiofs.sock"
        _publish_listener(listener, path, socket_uid=socket_uid, socket_gid=socket_gid)
        try:
            os.fstat(LISTENER_FD)
        except OSError as error:
            if error.errno != errno.EBADF:
                raise
        else:
            raise Refused("workspace fixed listener descriptor is already occupied")
        os.dup2(listener.fileno(), LISTENER_FD, inheritable=True)
        owns_listener_fd = True
        listener.close()

        ready_r, ready_w = os.pipe2(os.O_CLOEXEC)
        release_r, release_w = os.pipe2(os.O_CLOEXEC)
        exec_r, exec_w = os.pipe2(os.O_CLOEXEC)
        pipes.extend((ready_r, ready_w, release_r, release_w, exec_r, exec_w))
        previous_sigchld = signal.getsignal(signal.SIGCHLD)
        signal.signal(signal.SIGCHLD, signal.SIG_DFL)
        child = os.fork()
        if child == 0:
            try:
                for fd in (ready_r, release_w, exec_r):
                    os.close(fd)
                try:
                    os.setgroups([])
                    _unshare_identity_user_namespace()
                except BaseException:
                    os.write(ready_w, b"X\n")
                    os._exit(127)
                os.write(ready_w, b"U\n")
                os.close(ready_w)
                if _pipe_line(release_r, deadline) != b"M\n":
                    os.write(exec_w, b"E")
                    os._exit(127)
                os.close(release_r)
                if ((pathlib.Path("/proc/self/uid_map").read_text().split()
                     != maps.uid_map.split())
                        or (pathlib.Path("/proc/self/gid_map").read_text().split()
                            != maps.gid_map.split())
                        or pathlib.Path("/proc/self/setgroups").read_text().strip() != "allow"):
                    os.write(exec_w, b"E")
                    os._exit(127)
                os.setresgid(0, 0, 0)
                os.setresuid(0, 0, 0)
                if (os.geteuid() != 0 or os.getegid() != 0 or os.getgroups()
                        or not os.get_inheritable(LISTENER_FD)):
                    os.write(exec_w, b"E")
                    os._exit(127)
                _exec_native_virtiofsd(
                    shared_dir=shared_dir, device=device, inode=inode,
                    lock_fds=lock_fds, exec_fd=exec_w)
            except BaseException as error:
                _report_workspace_bootstrap_failure(error)
                try:
                    os.write(exec_w, b"E")
                except OSError:
                    pass
                os._exit(127)

        for fd in (ready_w, release_r, exec_w):
            os.close(fd)
            pipes.remove(fd)
        if _pipe_line(ready_r, deadline) != b"U\n":
            raise Refused("workspace identity user namespace could not be created")
        _write_and_verify_namespace_maps(pathlib.Path("/proc") / str(child), maps)
        os.write(release_w, b"M\n")
        os.close(release_w)
        pipes.remove(release_w)
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([exec_r], [], [], remaining)[0]:
            raise Refused("native virtiofsd exec exceeded its fixed startup deadline")
        if os.read(exec_r, 1):
            raise Refused("native virtiofsd failed before completing exec")
        _verify_native_adapter_process(
            child, service=service, maps=maps, lock_fds=lock_fds,
            device=device, inode=inode)
        _notify_mainpid(child, unit, deadline)
        handed_off = True
    finally:
        listener.close()
        for fd in pipes:
            try:
                os.close(fd)
            except OSError:
                pass
        if owns_listener_fd:
            try:
                os.close(LISTENER_FD)
            except OSError:
                pass
        if child is not None and not handed_off:
            _abort_native_adapter_child(child)
        if previous_sigchld is not None:
            signal.signal(signal.SIGCHLD, previous_sigchld)


def bootstrap_workspace(*, shared_dir: pathlib.Path, socket_dir: pathlib.Path,
                        owner_uid: int, socket_uid: int, socket_gid: int,
                        service_name: str, device: int, inode: int,
                        lock_fds: tuple[int, ...], unit: str,
                        order: BootstrapOrder = BootstrapOrder.PRODUCTION,
                        candidate_staging_root: pathlib.Path | None = None) -> None:
    """Use native virtiofsd for production; keep the old recipe diagnostic-only."""
    if not isinstance(order, BootstrapOrder):
        try:
            order = BootstrapOrder(order)
        except (TypeError, ValueError) as error:
            raise Refused("workspace bootstrap order is invalid") from error
    if order is BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE:
        return _bootstrap_workspace_custom_diagnostic(
            shared_dir=shared_dir, socket_dir=socket_dir, owner_uid=owner_uid,
            socket_uid=socket_uid, socket_gid=socket_gid, service_name=service_name,
            device=device, inode=inode, lock_fds=lock_fds, unit=unit,
            order=order, candidate_staging_root=candidate_staging_root)
    if candidate_staging_root is not None:
        raise Refused("native workspace adapter cannot receive diagnostic staging")
    return _bootstrap_workspace_native(
        shared_dir=shared_dir, socket_dir=socket_dir, owner_uid=owner_uid,
        socket_uid=socket_uid, socket_gid=socket_gid, service_name=service_name,
        device=device, inode=inode, lock_fds=lock_fds, unit=unit)


def _accept_loop_log(unit: str, invocation_id: str, pid: int) -> bool:
    if re.fullmatch(r"[0-9a-f]{32}", invocation_id) is None:
        raise Refused("workspace invocation identity is unavailable")
    logs = subprocess.run(
        ["/usr/bin/journalctl", "--no-pager", "--output=json", "--lines=128", "--unit", unit],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, timeout=3, check=False)
    if logs.returncode or len(logs.stdout) > 1024 * 1024:
        raise Refused("workspace readiness log is unavailable or oversized")
    for line in logs.stdout.splitlines():
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        if (isinstance(entry, dict) and entry.get("_PID") == str(pid)
                and entry.get("_SYSTEMD_INVOCATION_ID") == invocation_id
                and isinstance(entry.get("MESSAGE"), str)
                and "Waiting for vhost-user socket connection" in entry["MESSAGE"]):
            return True
    return False


def workspace_unit_group_matches(unit: str, group: str) -> bool:
    """Apply the installed group contract for the singleton or a generated profile unit."""
    if unit == "little-mester-vm-workspace.service":
        return group == "lm-vm-control"
    if re.fullmatch(r"little-mester-vm-profile-[0-9a-f]{12}-workspace\.service", unit):
        return group in ("", "root", "0")
    if re.fullmatch(
            r"little-mester-vm-profile-[0-9a-f]{12}-workspace-candidate\.service", unit):
        return group in ("", "root", "0")
    return False


def _proc_parent_pid(proc: pathlib.Path) -> int:
    try:
        raw = (proc / "stat").read_text()
        end = raw.rfind(")")
        fields = raw[end + 1:].split() if end >= 0 else []
        if len(fields) < 2 or not fields[1].isdecimal():
            raise ValueError
        return int(fields[1])
    except (OSError, ValueError) as error:
        raise Refused("native virtiofsd process ancestry is unavailable") from error


def _native_workspace_ready(*, unit: str, service_name: str, owner_uid: int,
                            device: int, inode: int) -> None:
    """Prove upstream's confined worker and promote it to the systemd MainPID."""
    if os.geteuid() != 0 or re.fullmatch(r"[a-zA-Z0-9_.@-]+\.service", unit) is None:
        raise Refused("workspace readiness requires its fixed root service entrypoint")
    owner = pwd.getpwuid(owner_uid)
    service = _private_service_account(service_name, owner_uid)
    maps = workspace_identity_maps(
        service_uid=service.pw_uid, service_gid=service.pw_gid,
        owner_uid=owner_uid, owner_gid=owner.pw_gid,
        supplementary_gids=os.getgrouplist(owner.pw_name, owner.pw_gid))
    properties = (
        "Type", "NotifyAccess", "ActiveState", "SubState", "MainPID", "ControlGroup",
        "InvocationID", "User", "Group", "SupplementaryGroups", "PrivateUsers",
        "NoNewPrivileges", "CapabilityBoundingSet", "AmbientCapabilities")
    result = subprocess.run(
        ["/usr/bin/systemctl", "show", "--no-pager",
         *(f"--property={key}" for key in properties), unit],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, timeout=5, check=False)
    state = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
    if (result.returncode or state.get("Type") != "notify" or state.get("NotifyAccess") != "all"
            or (state.get("ActiveState"), state.get("SubState")) not in
            (("active", "running"), ("activating", "start-post"))
            or state.get("User", "") not in ("", "root", "0")
            or not workspace_unit_group_matches(unit, state.get("Group", ""))
            or state.get("SupplementaryGroups", "").split()
            or state.get("PrivateUsers") not in ("no", "false")
            or state.get("NoNewPrivileges") != "yes"
            or state.get("AmbientCapabilities", "")
            or set(state.get("CapabilityBoundingSet", "").upper().split())
            != set(BOOTSTRAP_CAP_NAMES.split())
            or re.fullmatch(r"[1-9][0-9]{0,9}", state.get("MainPID", "")) is None
            or re.fullmatch(r"[0-9a-f]{32}", state.get("InvocationID", "")) is None
            or not state.get("ControlGroup", "").startswith("/")):
        raise Refused("workspace unit has unsafe notify, identity, or privilege state")

    main_pid = int(state["MainPID"])
    control_group = state["ControlGroup"]
    expected_cgroup = f"0::{control_group}"
    expected_argv = build_virtiofsd_argv()
    try:
        expected_runtime_root = os.stat(RUNTIME_ROOT)
        expected_executable = os.stat(RUNTIME_VIRTIOFSD)
    except OSError as error:
        raise Refused("workspace pinned runtime root identity is unavailable") from error
    expected_caps = sum(1 << cap for cap in DAEMON_CAPS)
    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline:
        try:
            members = _cgroup_members(control_group)
            workers = []
            for pid in members:
                proc = pathlib.Path("/proc") / str(pid)
                argv = [os.fsdecode(arg) for arg in (proc / "cmdline").read_bytes().split(b"\0") if arg]
                if argv != expected_argv:
                    continue
                status = dict(line.split(":", 1)
                              for line in (proc / "status").read_text().splitlines()
                              if ":" in line)
                environment = (proc / "environ").read_bytes()
                root = os.stat(proc / "root")
                executable = os.stat(proc / "exe")
                if ((root.st_dev, root.st_ino) != (device, inode)
                        or (executable.st_dev, executable.st_ino)
                        != (expected_executable.st_dev, expected_executable.st_ino)
                        or status.get("NSpid", "").split()[-1:] != ["1"]
                        or status.get("Uid", "").split() != [str(service.pw_uid)] * 4
                        or status.get("Gid", "").split() != [str(service.pw_gid)] * 4
                        or b"NOTIFY_SOCKET=" in environment
                        or status.get("Groups", "").split()
                        or status.get("NoNewPrivs", "").strip() != "1"
                        or status.get("Seccomp", "").strip() != "2"
                        or any(int(status[key].strip(), 16) != expected_caps
                               for key in ("CapEff", "CapPrm"))
                        or any(int(status[key].strip(), 16) != 0
                               for key in ("CapInh", "CapAmb"))
                        or int(status["CapBnd"].strip(), 16) & ~expected_caps
                        or (proc / "uid_map").read_text().split() != maps.uid_map.split()
                        or (proc / "gid_map").read_text().split() != maps.gid_map.split()
                        or (proc / "setgroups").read_text().strip() != "allow"
                        or (proc / "cgroup").read_text().strip() != expected_cgroup
                        or not all(os.stat(proc / "ns" / ns).st_ino
                                    != os.stat(pathlib.Path("/proc/self/ns") / ns).st_ino
                                    for ns in ("user", "mnt", "pid", "net"))):
                    continue
                pid_owner = pid_namespace_owner_identity(proc / "ns/pid")
                userns = os.stat(proc / "ns/user")
                if pid_owner != (userns.st_dev, userns.st_ino):
                    continue
                if not _accept_loop_log(unit, state["InvocationID"], pid):
                    continue
                workers.append(pid)

            if len(workers) == 1:
                worker_pid = workers[0]
                worker_proc = pathlib.Path("/proc") / str(worker_pid)
                parent_pid = _proc_parent_pid(worker_proc)
                parent_proc = pathlib.Path("/proc") / str(parent_pid)
                parent_argv = [os.fsdecode(arg) for arg in
                               (parent_proc / "cmdline").read_bytes().split(b"\0") if arg]
                parent_status = dict(line.split(":", 1)
                                     for line in (parent_proc / "status").read_text().splitlines()
                                     if ":" in line)
                parent_env = (parent_proc / "environ").read_bytes()
                parent_root = os.stat(parent_proc / "root")
                parent_workspace = os.stat(parent_proc / "root" / "workspace")
                parent_executable = os.stat(parent_proc / "exe")
                parent_userns = os.stat(parent_proc / "ns/user")
                if (parent_argv != expected_argv
                        or parent_status.get("Uid", "").split() != [str(service.pw_uid)] * 4
                        or parent_status.get("Gid", "").split() != [str(service.pw_gid)] * 4
                        or parent_status.get("Groups", "").split()
                        or b"NOTIFY_SOCKET=" in parent_env
                        or (parent_proc / "uid_map").read_text().split() != maps.uid_map.split()
                        or (parent_proc / "gid_map").read_text().split() != maps.gid_map.split()
                        or (parent_proc / "setgroups").read_text().strip() != "allow"
                        or (parent_proc / "cgroup").read_text().strip() != expected_cgroup
                        or (parent_userns.st_dev, parent_userns.st_ino)
                        != (userns.st_dev, userns.st_ino)
                        or (parent_root.st_dev, parent_root.st_ino)
                        != (expected_runtime_root.st_dev, expected_runtime_root.st_ino)
                        or (parent_workspace.st_dev, parent_workspace.st_ino) != (device, inode)
                        or (parent_executable.st_dev, parent_executable.st_ino)
                        != (expected_executable.st_dev, expected_executable.st_ino)
                        or parent_pid not in members
                        or not members <= {parent_pid, worker_pid, os.getpid()}
                        or main_pid not in (parent_pid, worker_pid)):
                    raise Refused("native virtiofsd parent/worker lifecycle differs from policy")
                if main_pid != worker_pid:
                    if ((state["ActiveState"], state["SubState"]) != ("activating", "start-post")
                            or not os.environ.get("NOTIFY_SOCKET")):
                        raise Refused("confined virtiofsd worker is not the active systemd MainPID")
                    _notify_mainpid(worker_pid, unit, time.monotonic() + 3.0)
                return
        except Refused:
            raise
        except (OSError, ValueError, KeyError, TypeError, IndexError, subprocess.SubprocessError):
            pass
        time.sleep(0.05)
    raise Refused("workspace daemon did not prove confinement or native accept-loop readiness")


def workspace_ready(*, unit: str, service_name: str, owner_uid: int,
                    device: int, inode: int,
                    order: BootstrapOrder = BootstrapOrder.PRODUCTION) -> None:
    """Independently prove post-exec confinement and the actual accept loop.

    Never connect-probe the single-client listener. READY from the finite
    bootstrap is only a MainPID handoff, not daemon readiness evidence.
    """
    if os.geteuid() != 0 or re.fullmatch(r"[a-zA-Z0-9_.@-]+\.service", unit) is None:
        raise Refused("workspace readiness requires its fixed root service entrypoint")
    if not isinstance(order, BootstrapOrder):
        try:
            order = BootstrapOrder(order)
        except (TypeError, ValueError) as error:
            raise Refused("workspace readiness order is not a reviewed recipe") from error
    if order is BootstrapOrder.PRODUCTION:
        return _native_workspace_ready(
            unit=unit, service_name=service_name, owner_uid=owner_uid,
            device=device, inode=inode)
    owner = pwd.getpwuid(owner_uid)
    service = _private_service_account(service_name, owner_uid)
    maps = workspace_identity_maps(
        service_uid=service.pw_uid, service_gid=service.pw_gid,
        owner_uid=owner_uid, owner_gid=owner.pw_gid,
        supplementary_gids=os.getgrouplist(owner.pw_name, owner.pw_gid))
    properties = ("Type", "NotifyAccess", "ActiveState", "SubState", "MainPID", "ControlGroup",
                  "InvocationID", "User", "Group", "SupplementaryGroups", "PrivateUsers", "NoNewPrivileges",
                  "CapabilityBoundingSet", "AmbientCapabilities")
    result = subprocess.run(
        ["/usr/bin/systemctl", "show", "--no-pager",
         *(f"--property={key}" for key in properties), unit],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, timeout=5, check=False)
    state = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
    if (result.returncode or state.get("Type") != "notify" or state.get("NotifyAccess") != "all"
            or (state.get("ActiveState"), state.get("SubState")) not in
            (("active", "running"), ("activating", "start-post"))
            or state.get("User", "") not in ("", "root", "0")
            or not workspace_unit_group_matches(unit, state.get("Group", ""))
            or state.get("SupplementaryGroups", "").split()
            or state.get("PrivateUsers") not in ("no", "false")
            or state.get("NoNewPrivileges") != "yes"
            or state.get("AmbientCapabilities", "")
            or set(state.get("CapabilityBoundingSet", "").upper().split())
            != set(BOOTSTRAP_CAP_NAMES.split())
            or re.fullmatch(r"[1-9][0-9]{0,9}", state.get("MainPID", "")) is None
            or re.fullmatch(r"[0-9a-f]{32}", state.get("InvocationID", "")) is None):
        raise Refused("workspace unit has unsafe notify, identity, or privilege state")
    pid = int(state["MainPID"])
    proc = pathlib.Path("/proc") / str(pid)
    expected_caps = sum(1 << cap for cap in DAEMON_CAPS)
    expected_argv = _build_diagnostic_chroot_argv()
    deadline = time.monotonic() + 8.0
    while True:
        try:
            argv = [os.fsdecode(arg) for arg in (proc / "cmdline").read_bytes().split(b"\0") if arg]
            environment = (proc / "environ").read_bytes()
            status = dict(line.split(":", 1) for line in (proc / "status").read_text().splitlines()
                          if ":" in line)
            root = os.stat(proc / "root")
            namespaces = all(os.stat(proc / "ns" / ns).st_ino
                             != os.stat(pathlib.Path("/proc/self/ns") / ns).st_ino
                             for ns in ("user", "mnt", "pid", "net"))
            if (argv == expected_argv and (root.st_dev, root.st_ino) == (device, inode)
                    and namespaces and status.get("NSpid", "").split()[-1:] == ["1"]
                    and status.get("Uid", "").split() == [str(service.pw_uid)] * 4
                    and status.get("Gid", "").split() == [str(service.pw_gid)] * 4
                    and b"NOTIFY_SOCKET=" not in environment
                    and not status.get("Groups", "").split()
                    and status.get("NoNewPrivs", "").strip() == "1"
                    and status.get("Seccomp", "").strip() == "2"
                    and all(int(status[key].strip(), 16) == expected_caps
                            for key in ("CapEff", "CapPrm"))
                    and all(int(status[key].strip(), 16) == 0 for key in ("CapInh", "CapAmb"))
                    and int(status["CapBnd"].strip(), 16) & ~expected_caps == 0
                    and (proc / "uid_map").read_text().split() == maps.uid_map.split()
                    and (proc / "gid_map").read_text().split() == maps.gid_map.split()
                    and (proc / "setgroups").read_text().strip() == "allow"
                    and (proc / "cgroup").read_text().strip() == "0::" + state["ControlGroup"]
                    and _cgroup_members(state["ControlGroup"]) <= {pid, os.getpid()}):
                pid_owner = pid_namespace_owner_identity(proc / "ns" / "pid")
                owner_userns_path = (proc / "ns" / "user"
                                     if order is BootstrapOrder.PRODUCTION
                                     else pathlib.Path("/proc/self/ns/user"))
                owner_userns = os.stat(owner_userns_path)
                if pid_owner != (owner_userns.st_dev, owner_userns.st_ino):
                    raise Refused(
                        "workspace PID namespace owner differs from its selected recipe")
                if _accept_loop_log(unit, state["InvocationID"], pid):
                    return
        except (OSError, ValueError, KeyError, TypeError):
            pass  # bounded retries while the pinned daemon completes its chroot
        if time.monotonic() >= deadline:
            raise Refused("workspace daemon did not prove confinement and accept-loop readiness")
        time.sleep(0.05)


def verify_profile_share(shared_dir: pathlib.Path, *, device: int, inode: int) -> None:
    """Require the exact assigned directory to be mounted at the virtiofs export."""
    if type(device) is not int or device <= 0 or type(inode) is not int or inode <= 0:
        raise Refused("profile workspace identity is malformed")
    try:
        info = os.lstat(shared_dir)
    except OSError as error:
        raise Refused("profile workspace bind is unavailable") from error
    mount = _mount_context(shared_dir)
    if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or (info.st_dev, info.st_ino) != (device, inode)
            or not mount.get("is_exact_mountpoint")):
        raise Refused("profile workspace bind differs from its protected assignment")
    reject_nested_mounts(_mountpoints(), share_root=shared_dir)


def fix_profile_socket_permissions(socket_dir: pathlib.Path, socket_path: pathlib.Path,
                                    *, uid: int, gid: int, timeout: float = 8.0) -> None:
    """Normalize the daemon socket after its caller has proven accept-loop readiness.

    virtiofsd creates a mode-0700 socket when --socket-group is omitted. The
    profile caller first verifies the live process and invocation-bound ready
    log, then this function normalizes that owned socket to its required 0660
    connect mode. The default-instance socket contract remains separate.
    """
    if os.geteuid() != uid or os.getegid() != gid:
        raise Refused("profile socket readiness must run as its workspace identity")
    deadline = time.monotonic() + timeout
    while True:
        try:
            directory = os.lstat(socket_dir)
            info = os.lstat(socket_path)
            control_gid = grp.getgrnam("lm-vm-control").gr_gid
            break
        except FileNotFoundError:
            if time.monotonic() >= deadline:
                raise Refused(
                    "profile virtiofs socket is unavailable; "
                    + _socket_metadata(socket_dir, socket_path))
            time.sleep(0.05)
        except OSError as error:
            raise Refused("profile virtiofs socket is unavailable; "
                          + _socket_metadata(socket_dir, socket_path)) from error
        except KeyError as error:
            raise Refused("profile workspace control group is unavailable") from error
    if (not stat.S_ISDIR(directory.st_mode) or directory.st_uid != 0
            or directory.st_gid != control_gid or stat.S_IMODE(directory.st_mode) != 0o750
            or not stat.S_ISSOCK(info.st_mode) or info.st_uid != uid
            or info.st_gid != gid or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) not in (0o660, 0o770, 0o700)):
        raise Refused("profile virtiofs socket has unsafe type or ownership; "
                      + _socket_metadata(socket_dir, socket_path))
    directory_identity = (directory.st_dev, directory.st_ino)
    socket_identity = (info.st_dev, info.st_ino)
    os.chmod(socket_path, 0o660)
    directory = os.lstat(socket_dir)
    info = os.lstat(socket_path)
    if ((directory.st_dev, directory.st_ino) != directory_identity
            or not stat.S_ISDIR(directory.st_mode) or directory.st_uid != 0
            or directory.st_gid != control_gid or stat.S_IMODE(directory.st_mode) != 0o750
            or (info.st_dev, info.st_ino) != socket_identity
            or not stat.S_ISSOCK(info.st_mode) or info.st_uid != uid or info.st_gid != gid
            or stat.S_IMODE(info.st_mode) != 0o660 or info.st_nlink != 1):
        raise Refused("profile virtiofs socket permissions did not normalize safely; "
                      + _socket_metadata(socket_dir, socket_path))


def _protect_default_socket_directory(socket_dir: pathlib.Path, *, owner_uid: int,
                                      control_gid: int) -> None:
    """Migrate the old owner-writable endpoint directory in place, preserving entries."""
    wanted = (0, control_gid, 0o750)
    legacy = (owner_uid, control_gid, 0o750)
    root_default = (0, 0, 0o750)
    try:
        before = os.lstat(socket_dir)
        if (not stat.S_ISDIR(before.st_mode) or stat.S_ISLNK(before.st_mode)
                or (before.st_uid, before.st_gid, stat.S_IMODE(before.st_mode))
                not in {wanted, legacy, root_default}):
            raise Refused("default workspace runtime directory has unsafe metadata")
        directory_fd = os.open(
            socket_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as error:
        raise Refused("default workspace runtime directory is unavailable") from error
    try:
        opened = os.fstat(directory_fd)
        observed = (opened.st_uid, opened.st_gid, stat.S_IMODE(opened.st_mode))
        accepted = {wanted, legacy, root_default}
        if ((opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino)
                or not stat.S_ISDIR(opened.st_mode) or observed not in accepted):
            raise Refused("default workspace runtime directory changed during migration")
        if observed != wanted:
            os.fchown(directory_fd, *wanted[:2])
            os.fchmod(directory_fd, wanted[2])
        verified = os.fstat(directory_fd)
        current = os.lstat(socket_dir)
        if ((verified.st_dev, verified.st_ino) != (before.st_dev, before.st_ino)
                or (current.st_dev, current.st_ino) != (before.st_dev, before.st_ino)
                or not stat.S_ISDIR(verified.st_mode) or stat.S_ISLNK(current.st_mode)
                or (verified.st_uid, verified.st_gid, stat.S_IMODE(verified.st_mode)) != wanted
                or (current.st_uid, current.st_gid, stat.S_IMODE(current.st_mode)) != wanted):
            raise Refused("default workspace runtime directory migration did not verify")
    except OSError as error:
        raise Refused("default workspace runtime directory migration failed") from error
    finally:
        os.close(directory_fd)


def serve_default(*, lock_fd: int) -> None:
    assignment_uid = assignment_owner_uid()
    workspace = read_assignment(ASSIGNMENT, uid=assignment_uid, verify_path=False)
    mount_text = _systemd_bind_path(workspace.path).encode()
    try:
        actual = DROPIN.read_bytes()
    except OSError as error:
        raise Refused("systemd workspace bind configuration is unavailable") from error
    dropin_matches = actual == mount_text
    _verify_bind_identity(workspace, SHARE_DIR, dropin_matches)
    reject_nested_mounts(_mountpoints())
    control_gid = grp.getgrnam("lm-vm-control").gr_gid
    _protect_default_socket_directory(
        SOCKET_DIR, owner_uid=assignment_uid, control_gid=control_gid)
    bootstrap_workspace(
        shared_dir=SHARE_DIR, socket_dir=SOCKET_DIR,
        owner_uid=assignment_uid, socket_uid=0, socket_gid=control_gid,
        service_name="lm-vm-workspace", device=workspace.identity[0],
        inode=workspace.identity[1], lock_fds=(lock_fd,), unit="little-mester-vm-workspace.service")


def main() -> int:
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="action", required=True)
    check = commands.add_parser("check")
    check.add_argument("--dir", required=True)
    check.add_argument("--repository", required=True)
    check.add_argument("--home", default=str(pathlib.Path.home()))
    check.add_argument("--unsafe-recurse", action="store_true")
    commands.add_parser("configure")
    commands.add_parser("serve-check")
    commands.add_parser("default-ready")
    commands.add_parser("socket-permissions")
    commands.add_parser("verify")
    socket_fix = commands.add_parser("profile-socket-permissions")
    socket_fix.add_argument("--socket-dir", required=True)
    socket_fix.add_argument("--uid", type=int, required=True)
    socket_fix.add_argument("--gid", type=int, required=True)
    args = parser.parse_args()
    try:
        if args.action == "check":
            workspace = validate_workspace(args.dir, uid=os.getuid(),
                home=pathlib.Path(args.home), repository=pathlib.Path(args.repository),
                protected_roots=(pathlib.Path("/etc/little-mester-vm"),
                                 pathlib.Path("/var/lib/little-mester-vm")),
                mountpoints=(), unsafe_recurse=args.unsafe_recurse)
            print(json.dumps(_payload(workspace), sort_keys=True))
            return 0
        if args.action == "configure":
            request = json.load(sys.stdin)
            if (not isinstance(request, dict)
                    or set(request) != {"dir", "repository", "owner_uid", "unsafe_recurse", "reassign"}
                    or not isinstance(request["dir"], str)
                    or not isinstance(request["repository"], str)
                    or type(request["owner_uid"]) is not int
                    or type(request["unsafe_recurse"]) is not bool
                    or type(request["reassign"]) is not bool):
                raise Refused("workspace configuration request does not match the fixed schema")
            if os.environ.get("SUDO_UID") != str(request["owner_uid"]):
                raise Refused("workspace configurator caller identity does not match sudo owner")
            workspace = configure(request["dir"], pathlib.Path(request["repository"]),
                owner_uid=request["owner_uid"], unsafe_recurse=request["unsafe_recurse"],
                reassign=request["reassign"])
            print(str(workspace.path))
            return 0
        if args.action == "serve-check":
            verify_service_workspace()
            return 0
        if args.action == "default-ready":
            owner_uid = assignment_owner_uid()
            assigned = read_assignment(ASSIGNMENT, uid=owner_uid, verify_path=False)
            workspace_ready(unit="little-mester-vm-workspace.service",
                            service_name="lm-vm-workspace", owner_uid=owner_uid,
                            device=assigned.identity[0], inode=assigned.identity[1])
            verify_service_socket()
            return 0
        if args.action == "socket-permissions":
            fix_socket_permissions()
            return 0
        if args.action == "verify":
            verify_service_socket()
            return 0
        if args.action == "profile-socket-permissions":
            socket_dir = pathlib.Path(args.socket_dir)
            fix_profile_socket_permissions(
                socket_dir, socket_dir / "virtiofs.sock", uid=args.uid, gid=args.gid)
            return 0
    except (OSError, Refused, ValueError, subprocess.SubprocessError) as error:
        print(f"REFUSED: {error}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())

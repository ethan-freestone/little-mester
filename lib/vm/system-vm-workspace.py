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
from collections.abc import Callable, Iterable
from dataclasses import dataclass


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
PROC_ROOT = pathlib.Path("/proc")
PROC_SELF_UNIX = pathlib.Path("/proc/self/net/unix")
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
AT_EMPTY_PATH = 0x1000
BTRFS_IOCTL_MAGIC = 0x94
BTRFS_IOC_FS_INFO = (2 << 30) | (1024 << 16) | (BTRFS_IOCTL_MAGIC << 8) | 31


class _BtrfsFsInfo(ctypes.Structure):
    _fields_ = [
        ("max_id", ctypes.c_uint64),
        ("num_devices", ctypes.c_uint64),
        ("fsid", ctypes.c_uint8 * 16),
        ("nodesize", ctypes.c_uint32),
        ("sectorsize", ctypes.c_uint32),
        ("clone_alignment", ctypes.c_uint32),
        ("csum_type", ctypes.c_uint16),
        ("csum_size", ctypes.c_uint16),
        ("flags", ctypes.c_uint64),
        ("generation", ctypes.c_uint64),
        ("metadata_uuid", ctypes.c_uint8 * 16),
        ("reserved", ctypes.c_uint8 * 944),
    ]


class _BtrfsTimespec(ctypes.Structure):
    _fields_ = [("sec", ctypes.c_uint64), ("nsec", ctypes.c_uint32)]


class _BtrfsSubvolumeInfo(ctypes.Structure):
    _fields_ = [
        ("treeid", ctypes.c_uint64),
        ("name", ctypes.c_char * 256),
        ("parent_id", ctypes.c_uint64),
        ("dirid", ctypes.c_uint64),
        ("generation", ctypes.c_uint64),
        ("flags", ctypes.c_uint64),
        ("uuid", ctypes.c_uint8 * 16),
        ("parent_uuid", ctypes.c_uint8 * 16),
        ("received_uuid", ctypes.c_uint8 * 16),
        ("ctransid", ctypes.c_uint64),
        ("otransid", ctypes.c_uint64),
        ("stransid", ctypes.c_uint64),
        ("rtransid", ctypes.c_uint64),
        ("ctime", _BtrfsTimespec),
        ("otime", _BtrfsTimespec),
        ("stime", _BtrfsTimespec),
        ("rtime", _BtrfsTimespec),
        ("reserved", ctypes.c_uint64 * 8),
    ]


BTRFS_IOC_GET_SUBVOL_INFO = (
    (2 << 30) | (ctypes.sizeof(_BtrfsSubvolumeInfo) << 16)
    | (BTRFS_IOCTL_MAGIC << 8) | 60)


class _FileSystemUuid(ctypes.Structure):
    _fields_ = [("length", ctypes.c_uint8), ("uuid", ctypes.c_uint8 * 16)]


FS_IOC_GETFSUUID = (2 << 30) | (ctypes.sizeof(_FileSystemUuid) << 16) | (0x15 << 8)
EXT4_IOC_GETFSUUID = (2 << 30) | (8 << 16) | (ord("f") << 8) | 44
MAX_FILE_HANDLE_BYTES = 128


class _NativeFileHandle(ctypes.Structure):
    _fields_ = [
        ("handle_bytes", ctypes.c_uint),
        ("handle_type", ctypes.c_int),
        ("handle", ctypes.c_uint8 * MAX_FILE_HANDLE_BYTES),
    ]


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
WORKSPACE_DIAGNOSTIC_ARGV_TOKEN_MAX = 128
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
WORKSPACE_DIAGNOSTIC_ADAPTER_STAGES = frozenset((
    "read-cmdline", "read-status", "read-environment", "read-cgroup",
    "read-uid-map", "read-gid-map", "read-setgroups", "read-user-namespace",
    "read-executable", "read-parent-executable", "read-lock-descriptors",
    "read-runtime-executable",
    "read-parent-cgroup", "read-parent-lock-descriptors", "read-parent-user-namespace",
    "argv", "uid", "gid", "supplementary-groups", "notify-socket",
    "uid-map", "gid-map", "setgroups", "cgroup", "user-namespace",
    "executable", "lock-descriptors", "startup-deadline", "unknown",
))
WORKSPACE_DIAGNOSTIC_BOOTSTRAP_OPERATIONS = {
    "unshare-user-namespace": "unshare(CLONE_NEWUSER)",
    "unshare-pid-mount-namespaces": "unshare(CLONE_NEWNS|CLONE_NEWPID)",
    "unshare-mount-network-namespaces": "unshare(CLONE_NEWNS|CLONE_NEWNET)",
    "unshare-mount-pid-network-namespaces":
        "unshare(CLONE_NEWNS|CLONE_NEWPID|CLONE_NEWNET)",
    "unshare-native-mount-namespace": "unshare(CLONE_NEWNS)",
    "unshare-pre-userns-mount-namespace": "unshare(CLONE_NEWNS)",
    "make-mount-tree-private": "mount",
    "bind-minimal-root": "mount",
    "bind-pinned-runtime-root": "mount",
    "mount-readonly-procfs": "mount",
    "attach-prepared-proc": "mount",
    "bind-restricted-proc-view": "mount",
    "verify-restricted-proc-view": "verify",
    "bind-assigned-workspace": "mount",
    "enter-pinned-runtime-root": "chroot",
    "runtime-root-chdir": "chdir",
    # Keep the aggregate label decodable for records emitted by older installs.
    "verify-pinned-runtime-root": "verify",
    "verify-runtime-proc-target": "verify",
    "verify-runtime-workspace-target": "verify",
    "verify-runtime-root-readonly": "verify",
    "verify-runtime-root-identity": "verify",
    "verify-entered-root": "verify",
    "verify-entered-workspace": "verify",
    "verify-entered-proc-fd": "verify",
    "verify-entered-proc-mountinfo": "verify",
    "verify-entered-root-identity": "verify",
    "verify-entered-workspace-identity": "verify",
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


def _normalize_workspace_argv_difference(value: object) -> dict[str, object] | None:
    """Validate the bounded first-token difference from an argv refusal."""
    fields = {
        "index", "expected_count", "observed_count", "expected", "observed",
        "observed_truncated",
    }
    if type(value) is not dict or set(value) != fields:
        return None
    index = value.get("index")
    expected_count = value.get("expected_count")
    observed_count = value.get("observed_count")
    expected = value.get("expected")
    observed = value.get("observed")
    observed_truncated = value.get("observed_truncated")
    if (type(index) is not int or type(expected_count) is not int
            or type(observed_count) is not int or type(observed_truncated) is not bool
            or not 0 <= expected_count <= 2**31 - 1
            or not 0 <= observed_count <= 2**31 - 1
            or not 0 <= index <= min(expected_count, observed_count)
            or index >= max(expected_count, observed_count, 1)):
        return None
    if ((expected is not None and (type(expected) is not str
                                   or len(expected) > WORKSPACE_DIAGNOSTIC_ARGV_TOKEN_MAX))
            or (observed is not None and (type(observed) is not str
                                          or len(observed) > WORKSPACE_DIAGNOSTIC_ARGV_TOKEN_MAX))
            or (expected is None) != (index >= expected_count)
            or (observed is None) != (index >= observed_count)
            or expected == observed
            or (observed_truncated and (
                observed is None or len(observed) != WORKSPACE_DIAGNOSTIC_ARGV_TOKEN_MAX))):
        return None
    return {
        "index": index,
        "expected_count": expected_count,
        "observed_count": observed_count,
        "expected": expected,
        "observed": observed,
        "observed_truncated": observed_truncated,
    }


def encode_workspace_diagnostic(kind: str, stage: str,
                                error_number: object = None, *,
                                child_state: dict | None = None,
                                argv_difference: dict | None = None) -> str:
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
    elif kind == "adapter-verification":
        if stage not in WORKSPACE_DIAGNOSTIC_ADAPTER_STAGES:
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
    if argv_difference is not None:
        if kind != "adapter-verification" or stage != "argv":
            raise ValueError("argv difference is not valid for this workspace diagnostic")
        normalized_difference = _normalize_workspace_argv_difference(argv_difference)
        if normalized_difference is None:
            raise ValueError("workspace argv difference is malformed")
        record["argv_difference"] = normalized_difference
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
        elif kind == "adapter-verification":
            allowed = WORKSPACE_DIAGNOSTIC_ADAPTER_STAGES
            expected = {"version", "kind", "stage", "errno", "error"}
            operation = None
        elif kind == "bootstrap":
            allowed = frozenset(WORKSPACE_DIAGNOSTIC_BOOTSTRAP_OPERATIONS)
            expected = {"version", "kind", "stage", "errno", "error", "syscall"}
            operation = WORKSPACE_DIAGNOSTIC_BOOTSTRAP_OPERATIONS.get(stage)
        else:
            return None, True
        fields = _workspace_diagnostic_errno_fields(value.get("errno"), value.get("error"))
        has_child_state = "child_state" in value
        has_argv_difference = "argv_difference" in value
        expected_keys = expected
        if has_child_state:
            if kind != "bootstrap" or stage != "mount-readonly-procfs":
                return None, True
            expected_keys = expected | {"child_state"}
        if has_argv_difference:
            if kind != "adapter-verification" or stage != "argv":
                return None, True
            expected_keys = expected_keys | {"argv_difference"}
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
        argv_difference = None
        if has_argv_difference:
            argv_difference = _normalize_workspace_argv_difference(
                value.get("argv_difference"))
            if argv_difference is None:
                return None, True
        result: dict[str, object] = {
            "kind": kind, "stage": stage, "errno": fields[0], "error": fields[1],
        }
        if operation is not None:
            result["syscall"] = operation
        if has_child_state:
            result["child_state"] = _workspace_diagnostic_without_nspid(child_state)
        if has_argv_difference:
            result["argv_difference"] = argv_difference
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
    if kind in {"namespace-lookup", "bootstrap", "adapter-verification"}:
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
# Shared daemon-version compatibility is owned by the signed runtime-root API.
# Keep the selected daemon options/capabilities here; do not duplicate its API list.
DAEMON_CAPS = frozenset((0, 1, 3, 4, 6, 7, 27, 31))
# The adapter pre-creates only the identity user namespace; native virtiofsd
# owns its remaining namespace, proc, pivot, seccomp, and capability setup.
# Needed only until the daemon's chroot/capng initialization has completed.
EXEC_CAPS = DAEMON_CAPS | {8, 18}  # SETPCAP, SYS_CHROOT
BOOTSTRAP_CAP_NAMES = (
    "CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER CAP_FSETID CAP_SETGID CAP_SETUID "
    "CAP_SETPCAP CAP_SYS_CHROOT CAP_SYS_ADMIN CAP_MKNOD CAP_SETFCAP")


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


def _ioctl_structure(fd: int, request: int, structure: type[ctypes.Structure]):
    raw = bytearray(ctypes.sizeof(structure))
    fcntl.ioctl(fd, request, raw, True)
    return structure.from_buffer_copy(raw)


def _filesystem_uuid(fd: int) -> tuple[bytes, bytes | None]:
    """Return the native filesystem UUID and, on Btrfs, containing subvolume UUID."""
    try:
        btrfs = _ioctl_structure(fd, BTRFS_IOC_FS_INFO, _BtrfsFsInfo)
    except OSError as error:
        if error.errno != errno.ENOTTY:
            raise Refused("native Btrfs filesystem identity is unavailable") from error
    else:
        subvolume = _ioctl_structure(fd, BTRFS_IOC_GET_SUBVOL_INFO, _BtrfsSubvolumeInfo)
        fs_uuid = bytes(btrfs.fsid)
        subvolume_uuid = bytes(subvolume.uuid)
        if (not any(fs_uuid) or not any(subvolume_uuid)
                or type(subvolume.treeid) is not int or subvolume.treeid <= 0):
            raise Refused("native Btrfs filesystem or subvolume identity is malformed")
        return fs_uuid, subvolume_uuid

    try:
        raw = bytearray(ctypes.sizeof(_FileSystemUuid))
        fcntl.ioctl(fd, FS_IOC_GETFSUUID, raw, True)
        value = _FileSystemUuid.from_buffer_copy(raw)
        if not 8 <= value.length <= len(value.uuid):
            raise Refused("native filesystem UUID has an unsupported length")
        return bytes(value.uuid[:value.length]), None
    except OSError as generic_error:
        if generic_error.errno != errno.ENOTTY:
            raise Refused("native filesystem UUID is unavailable") from generic_error

    # Linux 6.8 and earlier expose ext4's UUID ioctl before the generic
    # FS_IOC_GETFSUUID interface. Keep this native compatibility path so the
    # record does not depend on the running kernel's ioctl generation.
    legacy = bytearray(24)
    struct.pack_into("=II", legacy, 0, 16, 0)
    try:
        fcntl.ioctl(fd, EXT4_IOC_GETFSUUID, legacy, True)
    except OSError as error:
        raise Refused("filesystem has no supported durable UUID interface") from error
    length, _flags = struct.unpack_from("=II", legacy)
    if length != 16:
        raise Refused("native ext4 filesystem UUID has an unsupported length")
    return bytes(legacy[8:24]), None


def _native_directory_identity(fd: int) -> tuple[dict[str, str | int | None], int]:
    """Identify an opened directory with filesystem-native, remount-stable data.

    The returned mount ID is intentionally live-only. Callers compare it with
    the current mount table to close races, but never persist it.
    """
    try:
        info = os.fstat(fd)
    except OSError as error:
        raise Refused("workspace directory descriptor is unavailable") from error
    if not stat.S_ISDIR(info.st_mode):
        raise Refused("workspace native identity requires an opened directory")
    fs_uuid, subvolume_uuid = _filesystem_uuid(fd)

    handle = _NativeFileHandle()
    handle.handle_bytes = MAX_FILE_HANDLE_BYTES
    mount_id = ctypes.c_int()
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        name_to_handle_at = libc.name_to_handle_at
        name_to_handle_at.argtypes = (
            ctypes.c_int, ctypes.c_char_p, ctypes.POINTER(_NativeFileHandle),
            ctypes.POINTER(ctypes.c_int), ctypes.c_int)
        name_to_handle_at.restype = ctypes.c_int
    except (AttributeError, OSError) as error:
        raise Refused("native directory file handles are unavailable") from error
    if name_to_handle_at(fd, ctypes.c_char_p(b""), ctypes.byref(handle),
                         ctypes.byref(mount_id), AT_EMPTY_PATH) != 0:
        number = ctypes.get_errno()
        raise Refused(
            "filesystem does not provide a native directory file handle "
            f"(errno={number})")
    if (not 1 <= handle.handle_bytes <= MAX_FILE_HANDLE_BYTES
            or handle.handle_type <= 0 or mount_id.value <= 0):
        raise Refused("native directory file handle is malformed")
    return ({
        "filesystem_uuid": fs_uuid.hex(),
        "subvolume_uuid": None if subvolume_uuid is None else subvolume_uuid.hex(),
        "handle_type": handle.handle_type,
        "handle": bytes(handle.handle[:handle.handle_bytes]).hex(),
    }, mount_id.value)


def inspect_workspace_identity(path: pathlib.Path) -> dict:
    """Capture durable identity and current live IDs from one race-checked path.

    Filesystem UUID, the Btrfs containing-subvolume UUID when applicable, and
    the opaque native file handle are persistent assignment identity. Device,
    inode, and mount ID are returned only as current-session observations for
    bind/race checks.
    """
    path = pathlib.Path(path)
    fd = -1
    reopened_fd = -1
    try:
        fd, opened = open_directory_nofollow(path)
        identity, handle_mount_id = _native_directory_identity(fd)
        mount_id = mount_id_for(path)
        final = os.fstat(fd)
        current = os.stat(path, follow_symlinks=False)
        reopened_fd, reopened = open_directory_nofollow(path)
        reopened_identity, reopened_handle_mount_id = _native_directory_identity(reopened_fd)
        reopened_final = os.fstat(reopened_fd)
        reopened_mount_id = mount_id_for(path)
        current_again = os.stat(path, follow_symlinks=False)
        expected = (opened.st_dev, opened.st_ino)
        if (not stat.S_ISDIR(current.st_mode) or not stat.S_ISDIR(reopened.st_mode)
                or not stat.S_ISDIR(reopened_final.st_mode)
                or any((item.st_dev, item.st_ino) != expected
                       for item in (final, current, reopened, reopened_final, current_again))
                or identity != reopened_identity
                or handle_mount_id != mount_id
                or reopened_handle_mount_id != reopened_mount_id
                or mount_id != reopened_mount_id):
            raise Refused("workspace identity or mount changed while it was inspected")
        return {
            "identity": identity,
            "device": final.st_dev,
            "inode": final.st_ino,
            "mount_id": mount_id,
            "info": final,
        }
    except OSError as error:
        raise Refused("workspace native identity inspection failed") from error
    finally:
        if reopened_fd >= 0:
            os.close(reopened_fd)
        if fd >= 0:
            os.close(fd)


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


def effective_bind_paths_match(
        value: str,
        expected: Iterable[tuple[pathlib.Path | str, pathlib.Path | str]]) -> bool:
    """Match a complete effective BindPaths list without losing bind semantics.

    systemd serializes default recursive binds as SOURCE:DESTINATION:rbind,
    while the equivalent unit-file spelling omits the default option.  Accept
    those two spellings only; all other options (including norbind and unknown
    flags), optional sources, missing endpoints, duplicate items, and extra
    paths are rejected. ``expected`` is an iterable of source/destination
    pairs. Read-only policy is intentionally represented by the separate
    systemd BindReadOnlyPaths property; callers must compare that property independently.
    """
    if isinstance(expected, (str, bytes)):
        return False
    try:
        expected_pairs = [(str(source), str(target)) for source, target in expected]
    except (TypeError, ValueError):
        return False
    if (not isinstance(value, str) or not expected_pairs
            or len(set(expected_pairs)) != len(expected_pairs)):
        return False

    observed = []
    for item in value.split():
        fields = item.split(":")
        if len(fields) == 2:
            source, target = fields
            options = ("rbind",)  # systemd's default for BindPaths/BindReadOnlyPaths
        elif len(fields) == 3:
            source, target, raw_options = fields
            options = tuple(raw_options.split(","))
        else:
            return False
        if (not source.startswith("/") or source.startswith("-")
                or not target.startswith("/")
                or not target or not source or options != ("rbind",)):
            return False
        observed.append((source, target))

    return (len(observed) == len(set(observed))
            and set(observed) == set(expected_pairs))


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
        predicate = ("profile workspace virtiofs socket path traversal is denied"
                     if error.errno == errno.EACCES else
                     "profile workspace virtiofs socket path inspection failed")
        raise Refused(f"{predicate} (errno={error.errno})") from error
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
    """Use upstream confinement and coherent uncached workspace I/O.

    /usr/bin is resolved after entering RUNTIME_ROOT. The explicit
    ``--inode-file-handles=never`` setting overrides the 1.15.0 default and the
    ``--cache=never`` policy disables regular-file page caching, metadata/entry
    TTLs, readdir-plus and directory caching for this externally writable share.
    """
    return ["/usr/bin/virtiofsd", "--fd", str(LISTENER_FD),
            "--shared-dir", "/workspace", "--sandbox", "namespace",
            "--no-announce-submounts", "--inode-file-handles=never",
            "--cache=never"]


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


def _verify_restricted_proc_view_bind(records: list[ProcMountEvidence] | None = None) -> None:
    """Require one nonrecursive proc bind with the service root's mount identity."""
    records = _proc_mount_records() if records is None else records
    source = pathlib.Path("/proc")
    target = RUNTIME_PROC
    source_rows = [record for record in records
                   if record.mountpoint == str(source)
                   or record.mountpoint.startswith(str(source).rstrip("/") + "/")]
    target_rows = [record for record in records
                   if record.mountpoint == str(target)
                   or record.mountpoint.startswith(str(target).rstrip("/") + "/")]
    source_roots = [row for row in source_rows if row.mountpoint == str(source)]
    target_roots = [row for row in target_rows if row.mountpoint == str(target)]
    if len(source_roots) != 1 or len(target_roots) != 1 or len(target_rows) != 1:
        raise Refused("pinned runtime root proc view is missing or ambiguous")
    source_root, target_root = source_roots[0], target_roots[0]
    if (source_root.filesystem != "proc" or source_root.source != "proc"
            or source_root.root != "/"
            or not frozenset(("nosuid", "nodev", "noexec")) <= source_root.mount_options):
        raise Refused("service proc source is not the expected restricted procfs")
    propagation = ("shared:", "master:", "propagate_from:")
    if any(value == "unbindable" or value.startswith(propagation)
           for value in target_root.optional_fields):
        raise Refused("pinned runtime root proc view has mount propagation")
    source_identity = (source_root.device, source_root.root, source_root.mount_options,
                       source_root.filesystem, source_root.source, source_root.super_options)
    target_identity = (target_root.device, target_root.root, target_root.mount_options,
                       target_root.filesystem, target_root.source, target_root.super_options)
    if target_identity != source_identity:
        raise Refused("pinned runtime root proc mount identity differs from the service proc root")


class BootstrapOperations:
    """Small, reviewed filesystem operations for the native adapter."""

    def create_pre_userns_mount_namespace(self) -> None:
        """Isolate proc preparation before the mapped-userns privilege boundary."""
        _syscall("unshare", 0x00020000,
                 bootstrap_step="unshare-pre-userns-mount-namespace",
                 operation="unshare(CLONE_NEWNS)")

    def create_native_mount_namespace(self) -> None:
        """Isolate root/proc/workspace preparation from the service mount tree."""
        _syscall("unshare", 0x00020000, bootstrap_step="unshare-native-mount-namespace",
                 operation="unshare(CLONE_NEWNS)")

    def make_mount_tree_private(self) -> None:
        _mount(None, pathlib.Path("/"), None, 16384 | 262144,
               bootstrap_step="make-mount-tree-private")  # MS_REC|MS_PRIVATE

    def verify_native_runtime_root_readonly(self) -> None:
        """Verify the initial empty targets and systemd read-only root pre-map."""
        for target, stage in (
                (RUNTIME_PROC, "verify-runtime-proc-target"),
                (RUNTIME_WORKSPACE, "verify-runtime-workspace-target")):
            try:
                info = os.lstat(target)
                entries = os.listdir(target) if stat.S_ISDIR(info.st_mode) else None
            except OSError as error:
                raise _WorkspaceBootstrapFailure(
                    "pinned runtime root mount target is unavailable",
                    stage=stage, operation="verify", error_number=error.errno) from error
            if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
                    or entries):
                raise _WorkspaceBootstrapFailure(
                    "pinned runtime root mount target is not an empty directory",
                    stage=stage, operation="verify")
        try:
            read_only = bool(os.statvfs(RUNTIME_ROOT).f_flag & os.ST_RDONLY)
        except OSError as error:
            raise _WorkspaceBootstrapFailure(
                "pinned runtime root mount flags are unavailable",
                stage="verify-runtime-root-readonly", operation="verify",
                error_number=error.errno) from error
        if not read_only:
            raise _WorkspaceBootstrapFailure(
                "pinned runtime root is not read-only",
                stage="verify-runtime-root-readonly", operation="verify")

    def verify_mapped_runtime_root(self) -> None:
        """Recheck the read-only root and prepared proc bind in the mapped namespace."""
        try:
            read_only = bool(os.statvfs(RUNTIME_ROOT).f_flag & os.ST_RDONLY)
        except OSError as error:
            raise _WorkspaceBootstrapFailure(
                "pinned runtime root mount flags are unavailable",
                stage="verify-runtime-root-readonly", operation="verify",
                error_number=error.errno) from error
        if not read_only:
            raise _WorkspaceBootstrapFailure(
                "pinned runtime root is not read-only",
                stage="verify-runtime-root-readonly", operation="verify")
        try:
            _verify_restricted_proc_view_bind()
        except Refused as error:
            raise _WorkspaceBootstrapFailure(
                "prepared pinned runtime proc view is not a root-only proc bind",
                stage="verify-restricted-proc-view", operation="verify") from error
        try:
            info = os.lstat(RUNTIME_WORKSPACE)
            entries = os.listdir(RUNTIME_WORKSPACE) if stat.S_ISDIR(info.st_mode) else None
        except OSError as error:
            raise _WorkspaceBootstrapFailure(
                "pinned runtime workspace target is unavailable",
                stage="verify-runtime-workspace-target", operation="verify",
                error_number=error.errno) from error
        if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode) or entries):
            raise _WorkspaceBootstrapFailure(
                "pinned runtime workspace target is not an empty directory",
                stage="verify-runtime-workspace-target", operation="verify")

    def bind_restricted_proc_view(self) -> None:
        """Prepare only the service proc root before entering the mapped userns."""
        _mount("/proc", RUNTIME_PROC, None, 4096,
               bootstrap_step="bind-restricted-proc-view")  # MS_BIND, deliberately not MS_REC
        try:
            _verify_restricted_proc_view_bind()
        except Refused as error:
            raise _WorkspaceBootstrapFailure(
                "pinned runtime root proc view is not a root-only proc bind",
                stage="verify-restricted-proc-view", operation="verify") from error

    def bind_verified_workspace(self, source: pathlib.Path, target: pathlib.Path,
                                *, device: int, inode: int) -> None:
        _mount(str(source), target, None, 4096,
               bootstrap_step="bind-assigned-workspace")
        mounted = os.stat(target)
        if (mounted.st_dev, mounted.st_ino) != (device, inode):
            raise Refused("workspace bind identity changed during namespace setup")

    def enter_native_runtime_root(self, *, device: int, inode: int) -> None:
        """Enter the pinned root while leaving namespace/pivot confinement upstream."""
        try:
            expected_root = os.stat(RUNTIME_ROOT)
        except OSError as error:
            raise _WorkspaceBootstrapFailure(
                "pinned runtime root identity is unavailable",
                stage="verify-runtime-root-identity", operation="verify",
                error_number=error.errno) from error
        _syscall("chroot", os.fsencode(RUNTIME_ROOT),
                 bootstrap_step="enter-pinned-runtime-root", operation="chroot")
        _syscall("chdir", b"/", bootstrap_step="runtime-root-chdir", operation="chdir")
        try:
            entered_root = os.stat("/")
        except OSError as error:
            raise _WorkspaceBootstrapFailure(
                "pinned runtime root is unavailable after entry",
                stage="verify-entered-root", operation="verify",
                error_number=error.errno) from error
        try:
            entered_workspace = os.stat("/workspace")
        except OSError as error:
            raise _WorkspaceBootstrapFailure(
                "assigned workspace is unavailable after runtime-root entry",
                stage="verify-entered-workspace", operation="verify",
                error_number=error.errno) from error
        try:
            os.stat("/proc/self/fd")
        except OSError as error:
            raise _WorkspaceBootstrapFailure(
                "pinned runtime proc file-descriptor view is unavailable after entry",
                stage="verify-entered-proc-fd", operation="verify",
                error_number=error.errno) from error
        try:
            os.stat("/proc/self/mountinfo")
        except OSError as error:
            raise _WorkspaceBootstrapFailure(
                "pinned runtime proc mount view is unavailable after entry",
                stage="verify-entered-proc-mountinfo", operation="verify",
                error_number=error.errno) from error
        if ((entered_root.st_dev, entered_root.st_ino)
                != (expected_root.st_dev, expected_root.st_ino)):
            raise _WorkspaceBootstrapFailure(
                "pinned runtime root identity changed during entry",
                stage="verify-entered-root-identity", operation="verify")
        if (entered_workspace.st_dev, entered_workspace.st_ino) != (device, inode):
            raise _WorkspaceBootstrapFailure(
                "assigned workspace identity changed during runtime-root entry",
                stage="verify-entered-workspace-identity", operation="verify")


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


def _verify_runtime_root() -> None:
    # The shared verifier is installed before owner enrollment is available.
    path = "/usr/lib/little-mester-vm/runtime-root.py"
    sys.dont_write_bytecode = True
    try:
        loader = importlib.machinery.SourceFileLoader("workspace_root_verifier", path)
        spec = importlib.util.spec_from_loader(loader.name, loader)
        if spec is None or spec.loader is None:
            raise RuntimeError("workspace runtime-root verifier is unavailable")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        module.verify_runtime()
    except (ImportError, OSError, SyntaxError, ValueError, RuntimeError,
            subprocess.SubprocessError) as error:
        raise Refused(
            f"shared virtiofs runtime root is invalid: {error}; "
            "run ./lab vm control update") from error


def _report_workspace_bootstrap_failure(error: BaseException) -> None:
    """Emit only registered bootstrap failure facts, never exception text."""
    if isinstance(error, _WorkspaceBootstrapFailure):
        expected = WORKSPACE_DIAGNOSTIC_BOOTSTRAP_OPERATIONS.get(error.stage)
        if expected == error.operation:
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
            pass
    try:
        print(message, file=sys.stderr, flush=True)
    except (OSError, TypeError, ValueError):
        pass


def _reap_aborted_native_adapter_child(child_pid: int) -> int | None:
    """Bound cleanup while the host still owns the unreaped direct-child PID."""
    if type(child_pid) is not int or child_pid <= 0:
        return None

    def wait_until(deadline: float) -> tuple[str, int | None]:
        observed_unreaped = False
        for _attempt in range(64):
            try:
                waited, result = os.waitpid(child_pid, os.WNOHANG)
            except InterruptedError:
                continue
            except (ChildProcessError, OSError):
                return "uncertain", None
            if waited == child_pid:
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
                return "unreaped", None
        return ("unreaped", None) if observed_unreaped else ("uncertain", None)

    try:
        state, status = wait_until(time.monotonic() + 0.20)
        if state == "reaped":
            return status
        if state != "unreaped":
            return None
        # A fresh WNOHANG result pins the numeric PID to our unreaped child.
        for sig, grace in ((signal.SIGTERM, 0.20), (signal.SIGKILL, 0.50)):
            try:
                os.kill(child_pid, sig)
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


def _notify_mainpid(pid: int, unit: str, deadline: float) -> None:
    if time.monotonic() >= deadline:
        raise Refused("workspace systemd MainPID acknowledgement timed out")
    address = os.environ.get("NOTIFY_SOCKET", "")
    if not address or address[0] not in ("/", "@"):
        raise Refused("workspace bootstrap requires its systemd notify socket")
    if address.startswith("@"):
        address = "\0" + address[1:]
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notify:
        notify.connect(address)
        if time.monotonic() >= deadline:
            raise Refused("workspace systemd MainPID acknowledgement timed out")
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


def _unshare_identity_user_namespace() -> None:
    """Create only the user namespace whose exact maps the host parent writes."""
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.unshare(ctypes.c_int(0x10000000)) != 0:  # CLONE_NEWUSER
        error = ctypes.get_errno()
        raise OSError(error, "unshare(CLONE_NEWUSER) failed")


def _initialize_identity_namespace_child(ready_fd: int) -> bool:
    """Prepare proc, then announce userns creation only after that succeeds."""
    try:
        _prepare_proc_before_identity_namespace()
        os.setgroups([])
        _unshare_identity_user_namespace()
    except BaseException as error:
        _report_workspace_bootstrap_failure(error)
        os.write(ready_fd, b"X\n")
        return False
    os.write(ready_fd, b"U\n")
    return True


def _parent_map_identity_namespace_child(ready_fd: int, child_pid: int,
                                         deadline: float,
                                         maps: WorkspaceIdentityMaps) -> None:
    """Write maps only after the child confirms pre-map setup and userns entry."""
    if _pipe_line(ready_fd, deadline) != b"U\n":
        raise Refused("workspace identity user namespace could not be created")
    _write_and_verify_namespace_maps(pathlib.Path("/proc") / str(child_pid), maps)


def _native_adapter_argv_difference(expected: list[str],
                                    observed: list[str]) -> dict[str, object]:
    """Return only the first differing argument, with a fixed token bound."""
    for index in range(max(len(expected), len(observed))):
        expected_token = expected[index] if index < len(expected) else None
        observed_token = observed[index] if index < len(observed) else None
        if expected_token == observed_token:
            continue
        truncated = (observed_token is not None
                     and len(observed_token) > WORKSPACE_DIAGNOSTIC_ARGV_TOKEN_MAX)
        if truncated:
            observed_token = observed_token[:WORKSPACE_DIAGNOSTIC_ARGV_TOKEN_MAX]
        return {
            "index": index,
            "expected_count": len(expected),
            "observed_count": len(observed),
            "expected": expected_token,
            "observed": observed_token,
            "observed_truncated": truncated,
        }
    raise ValueError("argv difference requested for equal vectors")


def _report_native_adapter_verification_failure(
        stage: str, error_number: int | None = None, *,
        argv_difference: dict | None = None) -> None:
    """Emit the fixed first failed adapter check and optional bounded argv detail."""
    try:
        print(encode_workspace_diagnostic(
            "adapter-verification", stage, error_number,
            argv_difference=argv_difference), file=sys.stderr, flush=True)
    except (OSError, TypeError, ValueError):
        pass


def _wait_native_adapter_observation(deadline: float) -> bool:
    """Wait briefly only after procfs reports incomplete exec evidence."""
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return False
    time.sleep(min(0.01, remaining))
    return time.monotonic() < deadline


def _verify_native_adapter_process(pid: int, *, service: pwd.struct_passwd,
                                   maps: WorkspaceIdentityMaps,
                                   lock_fds: tuple[int, ...],
                                   deadline: float) -> None:
    """Verify complete exec identity before transferring systemd MainPID.

    virtiofsd 1.13.2 may close its listener in the native parent during setup;
    exact listener identity is proved at the stopped pre-release gate instead.

    Linux closes CLOEXEC descriptors in begin_new_exec() before exec_mmap()
    switches the process to its new mm. ELF initializes the argv/environment
    bounds later in create_elf_tables(), so the close-on-exec pipe can become
    readable while /proc still exposes the inherited image or empty startup
    evidence. Only those observable incomplete states are retried.
    """
    proc = PROC_ROOT / str(pid)

    def snapshot(stage: str, read: Callable[[], object]) -> object:
        try:
            return read()
        except OSError as error:
            _report_native_adapter_verification_failure(stage, error.errno)
            raise Refused(
                "native virtiofsd identity process is unavailable after exec") from error

    def refuse(stage: str, *, argv_difference: dict | None = None) -> None:
        _report_native_adapter_verification_failure(stage, argv_difference=argv_difference)
        raise Refused(
            "native virtiofsd did not inherit the expected daemon identity, namespace, and lifecycle")

    expected_argv = build_virtiofsd_argv()
    parent_executable = snapshot(
        "read-parent-executable", lambda: os.stat(PROC_ROOT / "self" / "exe"))
    parent_executable_identity = (parent_executable.st_dev, parent_executable.st_ino)
    expected_image_observed = False

    while True:
        if time.monotonic() >= deadline:
            refuse("startup-deadline")
        expected_executable = snapshot(
            "read-runtime-executable", lambda: os.stat(RUNTIME_VIRTIOFSD))
        expected_executable_identity = (expected_executable.st_dev, expected_executable.st_ino)
        process_executable = snapshot("read-executable", lambda: os.stat(proc / "exe"))
        process_executable_identity = (process_executable.st_dev, process_executable.st_ino)

        # CLOEXEC runs before exec_mmap(). Until the new mm is installed, this
        # child still exposes the parent's executable and argv/environment.
        if (process_executable_identity == parent_executable_identity
                and process_executable_identity != expected_executable_identity):
            if expected_image_observed or not _wait_native_adapter_observation(deadline):
                refuse("executable")
            continue
        if process_executable_identity == expected_executable_identity:
            expected_image_observed = True

        raw_cmdline = snapshot("read-cmdline", lambda: (proc / "cmdline").read_bytes())
        if not raw_cmdline:
            # A raw empty read is different from a NUL-only vector that merely
            # parses to []. The latter is a real, invalid argument vector.
            if process_executable_identity != expected_executable_identity:
                refuse("argv", argv_difference=_native_adapter_argv_difference(
                    expected_argv, []))
            if _wait_native_adapter_observation(deadline):
                continue
            refuse("argv", argv_difference=_native_adapter_argv_difference(
                expected_argv, []))
        raw_arguments = raw_cmdline.split(b"\0")
        if raw_arguments[-1] == b"":
            raw_arguments.pop()
        argv = [os.fsdecode(arg) for arg in raw_arguments]
        if argv != expected_argv:
            refuse("argv", argv_difference=_native_adapter_argv_difference(
                expected_argv, argv))

        status = snapshot("read-status", lambda: dict(
            line.split(":", 1) for line in (proc / "status").read_text().splitlines()
            if ":" in line))
        environment = snapshot("read-environment", lambda: (proc / "environ").read_bytes())
        environment_complete = bool(environment)
        if not environment_complete and process_executable_identity == expected_executable_identity:
            # create_elf_tables() publishes argv bounds before all env strings
            # are copied, so environ can briefly be empty after cmdline is valid.
            if _wait_native_adapter_observation(deadline):
                continue

        cgroup = snapshot("read-cgroup", lambda: (proc / "cgroup").read_bytes())
        uid_map = snapshot("read-uid-map", lambda: (proc / "uid_map").read_text().split())
        gid_map = snapshot("read-gid-map", lambda: (proc / "gid_map").read_text().split())
        setgroups = snapshot("read-setgroups", lambda: (proc / "setgroups").read_text().strip())
        user_namespace = snapshot("read-user-namespace", lambda: os.stat(proc / "ns/user"))
        inherited_locks = snapshot("read-lock-descriptors", lambda: [
            os.stat(proc / "fd" / str(fd)) for fd in lock_fds])
        current_cgroup = snapshot(
            "read-parent-cgroup", lambda: pathlib.Path("/proc/self/cgroup").read_bytes())
        expected_locks = snapshot("read-parent-lock-descriptors", lambda: [
            os.fstat(fd) for fd in lock_fds])
        parent_user_namespace = snapshot(
            "read-parent-user-namespace", lambda: os.stat("/proc/self/ns/user"))
        break

    if status.get("Uid", "").split() != [str(service.pw_uid)] * 4:
        refuse("uid")
    if status.get("Gid", "").split() != [str(service.pw_gid)] * 4:
        refuse("gid")
    if status.get("Groups", "").split():
        refuse("supplementary-groups")
    if not environment_complete:
        refuse("notify-socket")
    if b"NOTIFY_SOCKET=" in environment:
        refuse("notify-socket")
    if uid_map != maps.uid_map.split():
        refuse("uid-map")
    if gid_map != maps.gid_map.split():
        refuse("gid-map")
    if setgroups != "allow":
        refuse("setgroups")
    if cgroup != current_cgroup:
        refuse("cgroup")
    if user_namespace.st_ino == parent_user_namespace.st_ino:
        refuse("user-namespace")
    if process_executable_identity != expected_executable_identity:
        refuse("executable")
    if any((actual.st_dev, actual.st_ino) != (expected.st_dev, expected.st_ino)
           for actual, expected in zip(inherited_locks, expected_locks)):
        refuse("lock-descriptors")
    final_executable = snapshot("read-executable", lambda: os.stat(proc / "exe"))
    if ((final_executable.st_dev, final_executable.st_ino)
            != process_executable_identity):
        refuse("executable")
    if time.monotonic() >= deadline:
        refuse("startup-deadline")


def _verify_native_adapter_listener(pid: int, *,
                                    expected_identity: tuple[int, int]) -> None:
    """Verify the exact listener while the mapped child is stopped at release."""
    try:
        actual = os.stat(PROC_ROOT / str(pid) / "fd" / str(LISTENER_FD))
    except OSError as error:
        raise Refused("native virtiofsd child listener is unavailable before release") from error
    if (not stat.S_ISSOCK(actual.st_mode)
            or (actual.st_dev, actual.st_ino) != expected_identity):
        raise Refused("native virtiofsd child listener identity changed before release")


def _abort_native_adapter_child(pid: int) -> None:
    """Bound cleanup of the direct, still-unreaped adapter child."""
    result = _reap_aborted_native_adapter_child(pid)
    if result is None:
        raise Refused("native virtiofsd adapter child could not be reaped safely")


def _prepare_native_runtime_root(*, shared_dir: pathlib.Path, device: int, inode: int,
                                 operations: BootstrapOperations | None = None) -> None:
    """Finish mapped-userns setup without replacing upstream sandboxing."""
    operations = operations or BootstrapOperations()
    operations.create_native_mount_namespace()
    operations.make_mount_tree_private()
    # A nonrecursive service-proc bind was prepared in an earlier private mount
    # namespace, before the mapped-userns boundary. Verify that it remains a
    # single root mount here; upstream 1.13.2 replaces it with its own procfs.
    operations.verify_mapped_runtime_root()
    operations.bind_verified_workspace(
        shared_dir, RUNTIME_WORKSPACE, device=device, inode=inode)
    # No pivot_root or custom PID1 path here: the native daemon remains solely
    # responsible for its --sandbox namespace pivot and post-exec confinement.
    operations.enter_native_runtime_root(device=device, inode=inode)


def _prepare_proc_before_identity_namespace(
        operations: BootstrapOperations | None = None) -> None:
    """Prepare an isolated, nonrecursive proc root before userns mapping."""
    operations = operations or BootstrapOperations()
    operations.create_pre_userns_mount_namespace()
    operations.make_mount_tree_private()
    operations.verify_native_runtime_root_readonly()
    operations.bind_restricted_proc_view()


def _exec_native_virtiofsd(*, shared_dir: pathlib.Path, device: int, inode: int,
                           lock_fds: tuple[int, ...], exec_fd: int,
                           listener_identity: tuple[int, int]) -> None:
    """Enter the verified root, retain only approved FDs, then exec its daemon."""
    _prepare_native_runtime_root(shared_dir=shared_dir, device=device, inode=inode)
    for fd in lock_fds:
        os.set_inheritable(fd, True)
    _close_except({0, 1, 2, LISTENER_FD, exec_fd, *lock_fds})
    argv = build_virtiofsd_argv()
    listener_info = os.fstat(LISTENER_FD)
    if (not os.get_inheritable(LISTENER_FD)
            or (listener_info.st_dev, listener_info.st_ino) != listener_identity):
        raise Refused("native virtiofsd listener descriptor changed before exec")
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
        listener_info = os.fstat(LISTENER_FD)
        listener_identity = (listener_info.st_dev, listener_info.st_ino)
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
                if not _initialize_identity_namespace_child(ready_w):
                    os._exit(127)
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
                if os.geteuid() != 0 or os.getegid() != 0 or os.getgroups():
                    os.write(exec_w, b"E")
                    os._exit(127)
                _exec_native_virtiofsd(
                    shared_dir=shared_dir, device=device, inode=inode,
                    lock_fds=lock_fds, exec_fd=exec_w,
                    listener_identity=listener_identity)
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
        _parent_map_identity_namespace_child(ready_r, child, deadline, maps)
        _verify_native_adapter_listener(
            child, expected_identity=listener_identity)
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
            deadline=deadline)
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
                        lock_fds: tuple[int, ...], unit: str) -> None:
    """Run the fixed native virtiofsd adapter; no alternate bootstrap recipe exists."""
    return _bootstrap_workspace_native(
        shared_dir=shared_dir, socket_dir=socket_dir, owner_uid=owner_uid,
        socket_uid=socket_uid, socket_gid=socket_gid, service_name=service_name,
        device=device, inode=inode, lock_fds=lock_fds, unit=unit)


def _accept_loop_log(unit: str, invocation_id: str, pid: int) -> bool:
    outcome, error_class = _accept_loop_log_result(unit, invocation_id, pid)
    if outcome == "invalid-invocation":
        raise Refused("workspace invocation identity is unavailable")
    if outcome in ("unavailable", "retryable-unavailable"):
        raise Refused(f"workspace readiness log is unavailable or oversized ({error_class})")
    return outcome == "matched"


def _accept_loop_log_result(unit: str, invocation_id: str, pid: int) -> tuple[str, str]:
    if re.fullmatch(r"[0-9a-f]{32}", invocation_id) is None:
        return "invalid-invocation", "none"
    try:
        logs = subprocess.run(
            ["/usr/bin/journalctl", "--no-pager", "--output=json", "--lines=128", "--unit", unit],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, timeout=3, check=False)
    except subprocess.TimeoutExpired:
        return "retryable-unavailable", "timeout"
    except (OSError, subprocess.SubprocessError) as error:
        return "retryable-unavailable", _workspace_readiness_errno_class(error)
    if logs.returncode or len(logs.stdout) > 1024 * 1024:
        return "unavailable", "command"
    current_invocation_other_pid = False
    stale_invocation_marker = False
    for line in logs.stdout.splitlines():
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        if (not isinstance(entry, dict) or not isinstance(entry.get("MESSAGE"), str)
                or "Waiting for vhost-user socket connection" not in entry["MESSAGE"]):
            continue
        record_invocation = entry.get("_SYSTEMD_INVOCATION_ID")
        if record_invocation == invocation_id:
            record_pid = entry.get("_PID")
            if record_pid == str(pid):
                return "matched", "none"
            if (isinstance(record_pid, str)
                    and re.fullmatch(r"[1-9][0-9]{0,9}", record_pid)):
                current_invocation_other_pid = True
        elif (isinstance(record_invocation, str)
              and re.fullmatch(r"[0-9a-f]{32}", record_invocation)):
            stale_invocation_marker = True
    if current_invocation_other_pid:
        return "worker-pid-mismatch", "none"
    if stale_invocation_marker:
        return "stale-invocation", "none"
    return "marker-absent", "none"


WORKSPACE_READINESS_ROLES = frozenset(("unit", "worker", "parent", "journal"))
WORKSPACE_READINESS_PREDICATES = frozenset((
    "unit-properties", "type", "notify-access", "active-substate", "unit-user",
    "unit-group", "runtime-identity", "supplementary-groups", "private-users",
    "private-network", "no-new-privileges",
    "ambient-capabilities", "capability-bounding-set", "main-pid", "invocation-id",
    "control-group", "cgroup-inventory", "process-absent", "candidate-absent",
    "process-snapshot", "root-identity", "executable-identity", "nspid", "uid", "gid",
    "listener-fd", "notify-socket", "groups", "no-new-privileges-status", "seccomp",
    "effective-capabilities", "permitted-capabilities", "inheritable-capabilities",
    "ambient-capabilities-status", "bounding-capabilities", "uid-map", "gid-map",
    "setgroups", "cgroup-membership", "user-namespace", "mount-namespace",
    "pid-namespace", "network-namespace", "pid-namespace-owner",
    "journal-pid-invocation", "worker-count", "parent-process", "parent-uid",
    "parent-gid", "parent-groups", "parent-notify-socket", "parent-uid-map",
    "parent-gid-map", "parent-setgroups", "parent-cgroup-membership",
    "parent-user-namespace", "parent-root-identity",
    "parent-executable-identity", "ancestry",
))
WORKSPACE_READINESS_STATES = frozenset((
    "mismatch", "unavailable", "absent", "missing", "ambiguous", "invalid",
    "worker-pid-mismatch", "marker-absent", "stale-invocation",
))
WORKSPACE_READINESS_ERRNO_CLASSES = frozenset((
    "none", "permission", "process-gone", "io", "timeout", "command",
    "malformed", "other", "unavailable",
))


def _workspace_readiness_errno_class(error: BaseException | None) -> str:
    if isinstance(error, OSError):
        if error.errno in (errno.EACCES, errno.EPERM):
            return "permission"
        if error.errno in (errno.ENOENT, errno.ESRCH):
            return "process-gone"
        if error.errno == errno.EIO:
            return "io"
        return "other"
    if isinstance(error, subprocess.TimeoutExpired):
        return "timeout"
    if isinstance(error, subprocess.SubprocessError):
        return "command"
    if isinstance(error, (ValueError, KeyError, TypeError, IndexError)):
        return "malformed"
    return "unavailable" if error is not None else "none"


def _proc_stat_fields(proc: pathlib.Path) -> list[str]:
    """Parse the state/parent fields from one proc stat record."""
    raw = (proc / "stat").read_text()
    end = raw.rfind(")")
    fields = raw[end + 1:].split() if end >= 0 else []
    if len(fields) < 2 or len(fields[0]) != 1 or not fields[1].isdecimal():
        raise ValueError("malformed proc stat")
    return fields


def _workspace_proc_errno_class(proc: pathlib.Path, error: BaseException) -> str:
    """Only call ENOENT/ESRCH process-gone when the proc task is actually absent."""
    if (not isinstance(error, OSError)
            or error.errno not in (errno.ENOENT, errno.ESRCH)):
        return _workspace_readiness_errno_class(error)
    try:
        fields = _proc_stat_fields(proc)
    except OSError as stat_error:
        if stat_error.errno in (errno.ENOENT, errno.ESRCH):
            return "process-gone"
        return _workspace_readiness_errno_class(stat_error)
    except ValueError:
        return "malformed"
    if fields[0] in ("Z", "X", "x"):
        return "process-gone"
    return "other"


def _workspace_readiness_evidence(role: str, predicate: str, *, state: str,
                                  error: BaseException | None = None,
                                  errno_class: str | None = None,
                                  remaining: int = 0) -> str:
    """Render fixed readiness facts without process values, paths, or journal text."""
    if role not in WORKSPACE_READINESS_ROLES:
        role = "worker"
    if predicate not in WORKSPACE_READINESS_PREDICATES:
        predicate = "process-snapshot"
    if state not in WORKSPACE_READINESS_STATES:
        state = "unavailable"
    if errno_class not in WORKSPACE_READINESS_ERRNO_CLASSES:
        errno_class = _workspace_readiness_errno_class(error)
    remaining = remaining if type(remaining) is int and 0 <= remaining <= 64 else 0
    return (f"workspace readiness evidence role={role} predicate={predicate} state={state} "
            f"errno_class={errno_class} remaining_predicates_unchecked={remaining}")


def _workspace_readiness_refusal(message: str, role: str, predicate: str, *,
                                 state: str = "mismatch",
                                 error: BaseException | None = None,
                                 errno_class: str | None = None,
                                 remaining: int = 0) -> Refused:
    evidence = _workspace_readiness_evidence(
        role, predicate, state=state, error=error,
        errno_class=errno_class, remaining=remaining)
    return Refused(f"{message}; {evidence}")


def _first_readiness_failure(checks: tuple[tuple[str, Callable[[], bool]], ...], *,
                             classify_error: Callable[[BaseException], str] | None = None
                             ) -> tuple[str, str, str, int] | None:
    """Evaluate the existing ordered checks lazily and retain their fail-closed result."""
    for index, (name, check) in enumerate(checks):
        try:
            passed = check()
        except (OSError, ValueError, KeyError, TypeError, IndexError) as error:
            error_class = (_workspace_readiness_errno_class(error) if classify_error is None
                           else classify_error(error))
            return (name, "unavailable", error_class,
                    len(checks) - index - 1)
        if not passed:
            return (name, "mismatch", "none", len(checks) - index - 1)
    return None


def workspace_unit_group_matches(unit: str, group: str) -> bool:
    """Apply the installed group contract for the singleton or a generated profile unit."""
    if unit == "little-mester-vm-workspace.service":
        return group == "lm-vm-control"
    if re.fullmatch(r"little-mester-vm-profile-[0-9a-f]{12}-workspace\.service", unit):
        return group in ("", "root", "0")
    return False


def _proc_parent_pid(proc: pathlib.Path) -> int:
    try:
        return int(_proc_stat_fields(proc)[1])
    except (OSError, ValueError) as error:
        raise Refused("native virtiofsd process ancestry is unavailable") from error


def _native_listener_fd_matches(proc: pathlib.Path) -> bool:
    """Match the worker socket inode to one LISTEN stream in our net namespace."""
    listener = os.stat(proc / "fd" / str(LISTENER_FD))
    if not stat.S_ISSOCK(listener.st_mode):
        return False
    try:
        rows = PROC_SELF_UNIX.read_text(encoding="ascii").splitlines()
    except OSError as error:
        raise Refused("native virtiofs listener table is unavailable") from error
    inode_matches = 0
    listen_matches = 0
    for row in rows[1:]:
        fields = row.split()
        if len(fields) < 7:
            continue
        try:
            flags = int(fields[3], 16)
            socket_type = int(fields[4], 16)
            state = int(fields[5], 16)
            inode = int(fields[6], 10)
        except ValueError:
            continue
        if inode != listener.st_ino:
            continue
        inode_matches += 1
        if (socket_type == socket.SOCK_STREAM and state == 1
                and flags & 0x00010000):
            listen_matches += 1
    return inode_matches == 1 and listen_matches == 1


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
        "PrivateNetwork",
        "NoNewPrivileges", "CapabilityBoundingSet", "AmbientCapabilities")
    try:
        result = subprocess.run(
            ["/usr/bin/systemctl", "show", "--no-pager",
             *(f"--property={key}" for key in properties), unit],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, timeout=5, check=False)
    except (OSError, subprocess.SubprocessError) as error:
        raise _workspace_readiness_refusal(
            "workspace unit properties are unavailable", "unit", "unit-properties",
            state="unavailable", error=error) from error
    if result.returncode:
        raise _workspace_readiness_refusal(
            "workspace unit properties are unavailable", "unit", "unit-properties",
            state="unavailable", errno_class="command")
    state = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
    unit_checks = (
        ("type", lambda: state.get("Type") == "notify"),
        ("notify-access", lambda: state.get("NotifyAccess") == "all"),
        ("active-substate", lambda: (state.get("ActiveState"), state.get("SubState")) in
         (("active", "running"), ("activating", "start-post"))),
        ("unit-user", lambda: state.get("User", "") in ("", "root", "0")),
        ("unit-group", lambda: workspace_unit_group_matches(unit, state.get("Group", ""))),
        ("supplementary-groups", lambda: not state.get("SupplementaryGroups", "").split()),
        ("private-users", lambda: state.get("PrivateUsers") in ("no", "false")),
        ("private-network", lambda: state.get("PrivateNetwork") in ("no", "false")),
        ("no-new-privileges", lambda: state.get("NoNewPrivileges") == "yes"),
        ("ambient-capabilities", lambda: not state.get("AmbientCapabilities", "")),
        ("capability-bounding-set", lambda: set(
            state.get("CapabilityBoundingSet", "").upper().split())
            == set(BOOTSTRAP_CAP_NAMES.split())),
        ("main-pid", lambda: re.fullmatch(
            r"[1-9][0-9]{0,9}", state.get("MainPID", "")) is not None),
        ("invocation-id", lambda: re.fullmatch(
            r"[0-9a-f]{32}", state.get("InvocationID", "")) is not None),
        ("control-group", lambda: state.get("ControlGroup", "").startswith("/")),
    )
    failure = _first_readiness_failure(unit_checks)
    if failure is not None:
        predicate, failure_state, error_class, remaining = failure
        raise _workspace_readiness_refusal(
            "workspace unit has unsafe notify, identity, or privilege state", "unit",
            predicate, state=failure_state, errno_class=error_class, remaining=remaining)

    main_pid = int(state["MainPID"])
    control_group = state["ControlGroup"]
    expected_cgroup = f"0::{control_group}"
    expected_argv = build_virtiofsd_argv()
    try:
        expected_executable = os.stat(RUNTIME_VIRTIOFSD)
    except OSError as error:
        raise _workspace_readiness_refusal(
            "workspace pinned runtime root identity is unavailable", "worker",
            "runtime-identity", state="unavailable", error=error) from error
    expected_caps = sum(1 << cap for cap in DAEMON_CAPS)
    deadline = time.monotonic() + 8.0
    last_scan_evidence = _workspace_readiness_evidence(
        "worker", "candidate-absent", state="absent")
    scan_evidence = last_scan_evidence
    scan_evidence_priority = 0

    # Rank only observations from this scan: deeper worker/journal evidence
    # outranks unrelated candidate mismatches; ambiguity and incomplete scans
    # are handled explicitly below. This never changes readiness acceptance.
    def note_scan(evidence: str, priority: int) -> None:
        nonlocal scan_evidence, scan_evidence_priority
        if priority >= scan_evidence_priority:
            scan_evidence = evidence
            scan_evidence_priority = priority

    while time.monotonic() < deadline:
        scan_evidence = last_scan_evidence
        scan_evidence_priority = 0
        scan_incomplete = False
        try:
            try:
                members = _cgroup_members(control_group)
            except Refused as error:
                raise _workspace_readiness_refusal(
                    "workspace cgroup inventory is unavailable", "worker",
                    "cgroup-inventory", state="unavailable",
                    error=error.__cause__ or error) from error
            workers = []
            if not members:
                scan_evidence = _workspace_readiness_evidence(
                    "worker", "process-absent", state="absent")
            else:
                scan_evidence = _workspace_readiness_evidence(
                    "worker", "candidate-absent", state="absent")
            for pid in members:
                proc = PROC_ROOT / str(pid)
                try:
                    argv = [os.fsdecode(arg) for arg in
                            (proc / "cmdline").read_bytes().split(b"\0") if arg]
                except (OSError, ValueError, KeyError, TypeError, IndexError) as error:
                    scan_incomplete = True
                    note_scan(_workspace_readiness_evidence(
                        "worker", "process-snapshot", state="unavailable", error=error,
                        errno_class=_workspace_proc_errno_class(proc, error)), 40)
                    continue
                if argv != expected_argv:
                    continue
                try:
                    status = dict(line.split(":", 1)
                                  for line in (proc / "status").read_text().splitlines()
                                  if ":" in line)
                    environment = (proc / "environ").read_bytes()
                    root = os.stat(proc / "root")
                    executable = os.stat(proc / "exe")
                except (OSError, ValueError, KeyError, TypeError, IndexError) as error:
                    scan_incomplete = True
                    note_scan(_workspace_readiness_evidence(
                        "worker", "process-snapshot", state="unavailable", error=error,
                        errno_class=_workspace_proc_errno_class(proc, error)), 40)
                    continue

                worker_checks = (
                    ("root-identity", lambda: (root.st_dev, root.st_ino) == (device, inode)),
                    ("executable-identity", lambda: (executable.st_dev, executable.st_ino)
                     == (expected_executable.st_dev, expected_executable.st_ino)),
                    ("nspid", lambda: status.get("NSpid", "").split()[-1:] == ["1"]),
                    ("listener-fd", lambda: _native_listener_fd_matches(proc)),
                    ("uid", lambda: status.get("Uid", "").split()
                     == [str(service.pw_uid)] * 4),
                    ("gid", lambda: status.get("Gid", "").split()
                     == [str(service.pw_gid)] * 4),
                    ("notify-socket", lambda: b"NOTIFY_SOCKET=" not in environment),
                    ("groups", lambda: not status.get("Groups", "").split()),
                    ("no-new-privileges-status", lambda: status.get("NoNewPrivs", "").strip()
                     == "1"),
                    ("seccomp", lambda: status.get("Seccomp", "").strip() == "2"),
                    ("effective-capabilities", lambda: int(status["CapEff"].strip(), 16)
                     == expected_caps),
                    ("permitted-capabilities", lambda: int(status["CapPrm"].strip(), 16)
                     == expected_caps),
                    ("inheritable-capabilities", lambda: int(status["CapInh"].strip(), 16)
                     == 0),
                    ("ambient-capabilities-status", lambda: int(status["CapAmb"].strip(), 16)
                     == 0),
                    ("bounding-capabilities", lambda: int(status["CapBnd"].strip(), 16)
                     & ~expected_caps == 0),
                    ("uid-map", lambda: (proc / "uid_map").read_text().split()
                     == maps.uid_map.split()),
                    ("gid-map", lambda: (proc / "gid_map").read_text().split()
                     == maps.gid_map.split()),
                    ("setgroups", lambda: (proc / "setgroups").read_text().strip() == "allow"),
                    ("cgroup-membership", lambda: (proc / "cgroup").read_text().strip()
                     == expected_cgroup),
                    ("user-namespace", lambda: os.stat(proc / "ns/user").st_ino
                     != os.stat(PROC_ROOT / "self/ns/user").st_ino),
                    ("mount-namespace", lambda: os.stat(proc / "ns/mnt").st_ino
                     != os.stat(PROC_ROOT / "self/ns/mnt").st_ino),
                    ("pid-namespace", lambda: os.stat(proc / "ns/pid").st_ino
                     != os.stat(PROC_ROOT / "self/ns/pid").st_ino),
                    ("network-namespace", lambda: os.stat(proc / "ns/net").st_ino
                     != os.stat(PROC_ROOT / "self/ns/net").st_ino),
                )
                failure = _first_readiness_failure(
                    worker_checks,
                    classify_error=lambda error: _workspace_proc_errno_class(proc, error))
                if failure is not None:
                    predicate, failure_state, error_class, remaining = failure
                    note_scan(_workspace_readiness_evidence(
                        "worker", predicate, state=failure_state,
                        errno_class=error_class, remaining=remaining), 10)
                    if failure_state == "unavailable":
                        scan_incomplete = True
                    continue

                try:
                    pid_owner = pid_namespace_owner_identity(proc / "ns/pid")
                    userns = os.stat(proc / "ns/user")
                except Refused as error:
                    raise _workspace_readiness_refusal(
                        "workspace PID namespace owner identity is unavailable", "worker",
                        "pid-namespace-owner", state="unavailable",
                        error=error.__cause__ or error) from error
                except (OSError, ValueError, KeyError, TypeError, IndexError) as error:
                    scan_incomplete = True
                    note_scan(_workspace_readiness_evidence(
                        "worker", "pid-namespace-owner", state="unavailable", error=error), 20)
                    continue
                if pid_owner != (userns.st_dev, userns.st_ino):
                    note_scan(_workspace_readiness_evidence(
                        "worker", "pid-namespace-owner", state="mismatch"), 20)
                    continue

                journal_state, journal_error = _accept_loop_log_result(
                    unit, state["InvocationID"], pid)
                if journal_state in ("invalid-invocation", "unavailable"):
                    raise _workspace_readiness_refusal(
                        "workspace readiness log is unavailable", "journal",
                        "journal-pid-invocation",
                        state="invalid" if journal_state == "invalid-invocation" else "unavailable",
                        errno_class=journal_error)
                if journal_state == "retryable-unavailable":
                    scan_incomplete = True
                    note_scan(_workspace_readiness_evidence(
                        "journal", "journal-pid-invocation", state="unavailable",
                        errno_class=journal_error), 40)
                    continue
                if journal_state != "matched":
                    note_scan(_workspace_readiness_evidence(
                        "journal", "journal-pid-invocation", state=journal_state), 30)
                    continue
                workers.append(pid)

            if len(workers) > 1:
                scan_evidence = _workspace_readiness_evidence(
                    "worker", "worker-count", state="ambiguous")
                last_scan_evidence = scan_evidence
                time.sleep(0.05)
                continue
            if scan_incomplete:
                last_scan_evidence = scan_evidence
                time.sleep(0.05)
                continue
            if len(workers) == 1:
                worker_pid = workers[0]
                worker_proc = PROC_ROOT / str(worker_pid)
                try:
                    parent_pid = _proc_parent_pid(worker_proc)
                except Refused as error:
                    cause = error.__cause__ or error
                    raise _workspace_readiness_refusal(
                        "native virtiofsd process ancestry is unavailable", "parent",
                        "parent-process", state="unavailable",
                        error=cause,
                        errno_class=_workspace_proc_errno_class(worker_proc, cause)) from error
                parent_proc = PROC_ROOT / str(parent_pid)
                try:
                    parent_argv = [os.fsdecode(arg) for arg in
                                   (parent_proc / "cmdline").read_bytes().split(b"\0") if arg]
                    parent_status = dict(line.split(":", 1)
                                         for line in (parent_proc / "status").read_text().splitlines()
                                         if ":" in line)
                    parent_env = (parent_proc / "environ").read_bytes()
                    parent_root = os.stat(parent_proc / "root")
                    parent_executable = os.stat(parent_proc / "exe")
                    parent_userns = os.stat(parent_proc / "ns/user")
                except (OSError, ValueError, KeyError, TypeError, IndexError) as error:
                    last_scan_evidence = _workspace_readiness_evidence(
                        "parent", "parent-process", state="unavailable", error=error,
                        errno_class=_workspace_proc_errno_class(parent_proc, error))
                    time.sleep(0.05)
                    continue
                parent_checks = (
                    ("parent-process", lambda: parent_argv == expected_argv),
                    ("parent-uid", lambda: parent_status.get("Uid", "").split()
                     == [str(service.pw_uid)] * 4),
                    ("parent-gid", lambda: parent_status.get("Gid", "").split()
                     == [str(service.pw_gid)] * 4),
                    ("parent-groups", lambda: not parent_status.get("Groups", "").split()),
                    ("parent-notify-socket", lambda: b"NOTIFY_SOCKET=" not in parent_env),
                    ("parent-uid-map", lambda: (parent_proc / "uid_map").read_text().split()
                     == maps.uid_map.split()),
                    ("parent-gid-map", lambda: (parent_proc / "gid_map").read_text().split()
                     == maps.gid_map.split()),
                    ("parent-setgroups", lambda: (parent_proc / "setgroups").read_text().strip()
                     == "allow"),
                    ("parent-cgroup-membership", lambda: (parent_proc / "cgroup").read_text().strip()
                     == expected_cgroup),
                    ("parent-user-namespace", lambda: (parent_userns.st_dev, parent_userns.st_ino)
                     == (userns.st_dev, userns.st_ino)),
                    ("parent-root-identity", lambda: (parent_root.st_dev, parent_root.st_ino)
                     == (device, inode)),
                    ("parent-executable-identity", lambda: (parent_executable.st_dev,
                     parent_executable.st_ino) == (expected_executable.st_dev,
                     expected_executable.st_ino)),
                    ("ancestry", lambda: parent_pid in members
                     and members <= {parent_pid, worker_pid, os.getpid()}),
                    ("main-pid", lambda: main_pid in (parent_pid, worker_pid)),
                )
                failure = _first_readiness_failure(
                    parent_checks,
                    classify_error=lambda error: _workspace_proc_errno_class(
                        parent_proc, error))
                if failure is not None:
                    predicate, failure_state, error_class, remaining = failure
                    if failure_state == "unavailable":
                        last_scan_evidence = _workspace_readiness_evidence(
                            "parent", predicate, state=failure_state,
                            errno_class=error_class, remaining=remaining)
                        time.sleep(0.05)
                        continue
                    raise _workspace_readiness_refusal(
                        "native virtiofsd parent/worker lifecycle differs from policy", "parent",
                        predicate, state=failure_state, errno_class=error_class,
                        remaining=remaining)
                if main_pid != worker_pid:
                    handoff_checks = (
                        ("active-substate", lambda: (state["ActiveState"], state["SubState"])
                         == ("activating", "start-post")),
                        ("notify-socket", lambda: bool(os.environ.get("NOTIFY_SOCKET"))),
                    )
                    failure = _first_readiness_failure(handoff_checks)
                    if failure is not None:
                        predicate, failure_state, error_class, remaining = failure
                        raise _workspace_readiness_refusal(
                            "confined virtiofsd worker is not the active systemd MainPID",
                            "parent", predicate, state=failure_state,
                            errno_class=error_class, remaining=remaining)
                    _notify_mainpid(worker_pid, unit, time.monotonic() + 3.0)
                return
            last_scan_evidence = scan_evidence
        except Refused:
            raise
        except (OSError, ValueError, KeyError, TypeError, IndexError,
                subprocess.SubprocessError) as error:
            last_scan_evidence = _workspace_readiness_evidence(
                "worker", "process-snapshot", state="unavailable", error=error)
        time.sleep(0.05)
    raise Refused("workspace daemon did not prove confinement or native accept-loop readiness; "
                  + last_scan_evidence)


def workspace_ready(*, unit: str, service_name: str, owner_uid: int,
                    device: int, inode: int) -> None:
    """Independently prove post-exec confinement and the actual accept loop.

    Never connect-probe the single-client listener. READY from the finite
    bootstrap is only a MainPID handoff, not daemon readiness evidence.
    """
    if os.geteuid() != 0 or re.fullmatch(r"[a-zA-Z0-9_.@-]+\.service", unit) is None:
        raise Refused("workspace readiness requires its fixed root service entrypoint")
    return _native_workspace_ready(
        unit=unit, service_name=service_name, owner_uid=owner_uid,
        device=device, inode=inode)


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
            predicate = ("profile virtiofs socket path traversal is denied"
                         if error.errno == errno.EACCES else
                         "profile virtiofs socket path inspection failed")
            raise Refused(f"{predicate} (errno={error.errno}); "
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

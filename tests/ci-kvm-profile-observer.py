#!/usr/bin/env python3
"""Fixed, data-driven observer for hosted named-profile process evidence.

This module is installed as a root-owned, non-writable file before privileged
execution. Its request is bounded JSON data; it never accepts source or a
callback to execute.
"""

from __future__ import annotations

import ctypes
import errno
import fcntl
import json
import os
import pathlib
import stat
import sys
from collections.abc import Iterable, Mapping

MAX_REQUEST_BYTES = 64 * 1024
MAX_RESPONSE_BYTES = 256 * 1024
MAX_PROC_FDS = 512
MAX_CGROUP_PROCESSES = 128
MAX_PROC_STATUS_BYTES = 16 * 1024
MAX_PROC_CMDLINE_BYTES = 16 * 1024
MAX_PROC_LIMITS_BYTES = 16 * 1024
MAX_PROC_FDINFO_BYTES = 4096
MAX_CGROUP_PROCS_BYTES = 4096
MAX_PID_NAMESPACE_DEPTH = 64
MAX_PROC_CANDIDATE_REPORTS = MAX_PROC_FDS
MAX_PROC_ACCEPTED_VIEWS = 4
PROC_SUPER_MAGIC = 0x9FA0
PROC_UNAVAILABLE = frozenset((
    errno.EACCES, errno.EPERM, errno.ENOENT, errno.ENOTDIR, errno.EROFS,
    errno.ELOOP, errno.ENXIO, errno.EBADF, errno.ESPIPE,
))
PROFILE_PROC_WRITE_CONTROLS = (
    "sys/kernel/hostname", "sys/kernel/core_pattern", "sysrq-trigger",
    "irq/default_smp_affinity",
)


NS_GET_USERNS = 0xB701


class ObserverError(RuntimeError):
    """The fixed observer could not establish a required process fact."""


class ProcClassifiedError(ObserverError):
    """A proc observation failure with a fixed, machine-readable reason code."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


class ProcObservationUnavailable(ProcClassifiedError):
    """A genuine procfs access failure or process-exit race."""

    def __init__(self, code: str, *, diagnostic: dict[str, object] | None = None):
        self.diagnostic = diagnostic
        super().__init__(code)


class ProcEvidenceInvalid(ProcClassifiedError):
    """Malformed, oversized, or inconsistent proc evidence."""


class ProcPredicateRejected(ProcClassifiedError):
    """A descriptor was observed but did not satisfy a qualification predicate."""


class ProcSecurityViolation(ProcClassifiedError):
    """A proc-related security property was observed to be violated."""


PROC_OBSERVATION_STATUSES = frozenset((
    "accepted", "unavailable", "rejected", "violation", "ambiguous", "invalid",
))

PROC_CANDIDATE_REASON_OUTCOMES = {
    "qualified": "accepted",
    "procfs_type_mismatch": "rejected",
    "fd_listing_empty": "rejected",
    "fd_listing_duplicate": "invalid",
    "fd_listing_invalid": "invalid",
    "fd_listing_bound_exceeded": "invalid",
    "fd_listing_unavailable": "unavailable",
    "descriptor_not_self_member": "rejected",
    "fd_entry_not_magic_link": "rejected",
    "descriptor_not_directory": "rejected",
    "target_proc_view_not_procfs": "rejected",
    "procfs_type_unavailable": "unavailable",
    "fd_listing_unavailable": "unavailable",
    "fd_entry_stat_unavailable": "unavailable",
    "table_owner_unavailable": "unavailable",
    "pid_namespace_unavailable": "unavailable",
    "process_status_unavailable": "unavailable",
    "target_identity_unavailable": "unavailable",
    "target_proc_view_unavailable": "unavailable",
    "fdinfo_unavailable": "unavailable",
    "descriptor_open_unavailable": "unavailable",
    "target_tgid_namespace_mismatch": "violation",
    "table_owner_target_mismatch": "violation",
    "retained_descriptor_not_opath": "violation",
    "process_identity_invalid": "invalid",
    "process_status_oversized": "invalid",
    "pid_namespace_type_invalid": "invalid",
    "target_identity_invalid": "invalid",
    "target_proc_view_ambiguous": "invalid",
    "fdinfo_invalid": "invalid",
    "candidate_assessment_invalid": "invalid",
}

PROC_LISTING_REASON_OUTCOMES = {
    "process_fd_listing_unavailable": "unavailable",
    "process_fd_listing_empty": "rejected",
    "process_fd_listing_invalid": "invalid",
    "process_fd_listing_duplicate": "invalid",
    "process_fd_listing_bound_exceeded": "invalid",
    "native_proc_fd_listing_unavailable": "unavailable",
    "native_proc_fd_listing_empty": "rejected",
    "native_proc_fd_listing_invalid": "invalid",
    "native_proc_fd_listing_duplicate": "invalid",
    "native_proc_fd_listing_bound_exceeded": "invalid",
    "observer_fd_listing_unavailable": "unavailable",
    "observer_fd_listing_empty": "rejected",
    "observer_fd_listing_invalid": "invalid",
    "observer_fd_listing_duplicate": "invalid",
    "observer_fd_listing_bound_exceeded": "invalid",
}

PROC_PROCESS_PROBE_REASON_OUTCOMES = {
    "qualified": "accepted",
    "native_proc_fd_listing_unavailable": "unavailable",
    "native_proc_fd_listing_empty": "rejected",
    "native_proc_fd_listing_invalid": "invalid",
    "native_proc_fd_listing_duplicate": "invalid",
    "native_proc_fd_listing_bound_exceeded": "invalid",
    "proc_confinement_observation_invalid": "invalid",
    "proc_write_probe_invalid": "invalid",
    "peer_visibility_probe_invalid": "invalid",
    "peer_signal_probe_invalid": "invalid",
    "peer_signal_target_unavailable": "unavailable",
    "proc_parent_probe_invalid": "invalid",
    "peer_process_status_visible": "violation",
    "peer_signal_permitted": "violation",
    "proc_parent_escape_exposed": "violation",
    "proc_write_control_permitted": "violation",
    "protected_witness_exposed": "violation",
}

PROC_GENUINE_OBSERVATION_UNAVAILABLE_REASONS = frozenset((
    "process_fd_listing_unavailable", "fd_listing_unavailable",
    "fd_entry_stat_unavailable", "table_owner_unavailable",
    "pid_namespace_unavailable", "process_status_unavailable",
    "target_identity_unavailable", "target_proc_view_unavailable",
    "fdinfo_unavailable", "descriptor_open_unavailable",
    "procfs_type_unavailable", "native_proc_fd_listing_unavailable",
    "observer_fd_listing_unavailable", "peer_signal_target_unavailable",
))

PROC_PID_NAMESPACE_LOOKUP_CONTEXTS = {
    "direct-observer-check": "direct-observer-directory",
    "retained-fd-table-owner": "fd-table-owner-process-directory",
    "target-process-identity": "target-process-directory",
    "target-in-retained-proc-view": "retained-proc-view-candidate-directory",
}
PROC_PID_NAMESPACE_DIAGNOSTIC_FIELDS = frozenset((
    "operation", "path", "errno", "caller", "target_pid",
    "lookup_pid", "descriptor", "dirfd", "dirfd_role", "observer_pid",
    "observer_uid", "observer_gid", "observer_cap_sys_ptrace", "dirfd_stat",
    "dirfd_fs_magic", "dirfd_mount_id",
))


def _identity(value: object, label: str) -> tuple[int, int]:
    if (not isinstance(value, list) or len(value) != 2
            or any(type(part) is not int or not 0 < part < 2**63 for part in value)):
        raise ObserverError(f"invalid {label} identity")
    return value[0], value[1]


def _pid(value: object, label: str) -> int:
    if type(value) is not int or not 1 < value < 2**31:
        raise ObserverError(f"invalid {label} PID")
    return value


def _is_procfs(fd: int) -> bool:
    return _filesystem_magic(fd) == PROC_SUPER_MAGIC


def _filesystem_magic(fd: int) -> int:
    libc = ctypes.CDLL(None, use_errno=True)
    libc.fstatfs.argtypes = (ctypes.c_int, ctypes.c_void_p)
    libc.fstatfs.restype = ctypes.c_int
    info = ctypes.create_string_buffer(256)
    if libc.fstatfs(fd, ctypes.byref(info)) != 0:
        number = ctypes.get_errno() or errno.EIO
        raise OSError(number, os.strerror(number))
    return ctypes.c_long.from_buffer(info).value


def _filesystem_id(function_name: str) -> int | None:
    """Read the current fsuid/fsgid without changing credentials."""
    try:
        function = getattr(ctypes.CDLL(None, use_errno=True), function_name)
        function.argtypes = (ctypes.c_uint,)
        function.restype = ctypes.c_int
        # An invalid all-ones ID is rejected by the kernel; the syscall return
        # value is the prior filesystem ID and credentials remain unchanged.
        return int(function(ctypes.c_uint(0xFFFFFFFF))) & 0xFFFFFFFF
    except (AttributeError, OSError, TypeError, ValueError):
        return None


def _observer_cap_sys_ptrace() -> bool | None:
    try:
        status = _bounded_read("/proc/self/status", MAX_PROC_STATUS_BYTES)
        matches = [line.partition(b":")[2].strip() for line in status.splitlines()
                   if line.startswith(b"CapEff:")]
        if len(matches) != 1 or not matches[0] or len(matches[0]) > 16:
            return None
        return bool(int(matches[0], 16) & (1 << 19))
    except (OSError, ObserverError, ValueError):
        return None


def _observer_lookup_context(process_fd: int) -> dict[str, object]:
    """Return fixed, non-path context for a failed proc namespace readlink."""
    # UID/GID arrays have the fixed order real, effective, filesystem; dirfd_stat
    # is [st_dev, st_ino, st_mode]. Compact arrays keep full candidate reports
    # below the observer's fixed response bound even when many descriptors fail.
    context: dict[str, object] = {
        "observer_pid": None,
        "observer_uid": None, "observer_gid": None,
        "observer_cap_sys_ptrace": None, "dirfd_stat": None,
        "dirfd_fs_magic": None, "dirfd_mount_id": None,
    }
    try:
        context["observer_pid"] = os.getpid()
        real_uid, effective_uid, _saved_uid = os.getresuid()
        real_gid, effective_gid, _saved_gid = os.getresgid()
        context.update({
            "observer_uid": [real_uid, effective_uid, _filesystem_id("setfsuid")],
            "observer_gid": [real_gid, effective_gid, _filesystem_id("setfsgid")],
            "observer_cap_sys_ptrace": _observer_cap_sys_ptrace(),
        })
    except (OSError, AttributeError):
        pass
    try:
        info = os.fstat(process_fd)
        context["dirfd_stat"] = [info.st_dev, info.st_ino, info.st_mode]
    except OSError:
        pass
    try:
        context["dirfd_fs_magic"] = _filesystem_magic(process_fd)
    except OSError:
        pass
    try:
        raw = _bounded_read(
            pathlib.Path("/proc/self/fdinfo") / str(process_fd), MAX_PROC_FDINFO_BYTES)
        mount_ids = [line.partition(b":")[2].strip() for line in raw.splitlines()
                     if line.startswith(b"mnt_id:")]
        if (len(mount_ids) == 1 and mount_ids[0].isascii()
                and mount_ids[0].isdigit() and len(mount_ids[0]) <= 10):
            mount_id = int(mount_ids[0])
            if 0 < mount_id < 2**31:
                context["dirfd_mount_id"] = mount_id
    except (OSError, ObserverError, ValueError):
        pass
    return context


def procfs_fd_directory_from_descriptor(path: os.PathLike[str] | str) -> int | None:
    """Open a descriptor target only when its filesystem is actually procfs."""
    try:
        root_fd = os.open(os.fspath(path), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        if _is_procfs(root_fd):
            return root_fd
    except BaseException:
        os.close(root_fd)
        raise
    os.close(root_fd)
    return None


def procfs_fd_directories_from_descriptors(
        paths: Iterable[os.PathLike[str] | str]) -> list[tuple[str, int]]:
    roots: list[tuple[str, int]] = []
    try:
        for index, path in enumerate(paths):
            if index >= MAX_PROC_FDS:
                raise ObserverError("proc descriptor scan exceeds its fixed entry bound")
            root_fd = procfs_fd_directory_from_descriptor(path)
            if root_fd is not None:
                roots.append((os.fspath(path), root_fd))
    except BaseException:
        for _path, root_fd in roots:
            os.close(root_fd)
        raise
    return roots


def _bounded_read(path: os.PathLike[str] | str, limit: int) -> bytes:
    """Read a procfs pseudo-file without trusting its reported size."""
    fd = os.open(os.fspath(path), os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        return _bounded_read_fd(fd, limit)
    finally:
        os.close(fd)


def _bounded_read_fd(fd: int, limit: int) -> bytes:
    """Read an already-open pseudo-file without trusting its reported size."""
    data = bytearray()
    while len(data) <= limit:
        block = os.read(fd, min(4096, limit + 1 - len(data)))
        if not block:
            break
        data.extend(block)
    if len(data) > limit:
        raise ObserverError("proc metadata exceeds its fixed read bound")
    return bytes(data)


def _status_group_ids(raw: bytes, label: str) -> tuple[int, tuple[int, ...]]:
    fields: dict[bytes, list[bytes]] = {}
    for line in raw.splitlines():
        key, separator, value = line.partition(b":")
        if separator and key in (b"Tgid", b"NStgid"):
            if key in fields:
                raise ProcEvidenceInvalid("process_identity_invalid")
            fields[key] = value.split()
    try:
        tgid_values = fields[b"Tgid"]
        if len(tgid_values) != 1:
            raise ValueError("Tgid must contain exactly one value")
        tgid_bytes = tgid_values[0]
        group_id_bytes = fields.get(b"NStgid", [tgid_bytes])
        if not tgid_bytes.isdigit() or any(not value.isdigit()
                                           for value in group_id_bytes):
            raise ValueError("process group IDs must be decimal")
        tgid = int(tgid_bytes)
        group_ids = tuple(int(value) for value in group_id_bytes)
    except (KeyError, IndexError, ValueError) as error:
        raise ProcEvidenceInvalid("process_identity_invalid") from error
    if (not 0 < tgid < 2**31 or not group_ids
            or len(group_ids) > MAX_PID_NAMESPACE_DEPTH
            or group_ids[0] != tgid
            or any(not 0 < number < 2**31 for number in group_ids)):
        raise ProcEvidenceInvalid("process_identity_invalid")
    return tgid, group_ids


def _pid_namespace_identity(
        process_fd: int, *, caller: str = "direct-observer-check",
        target_pid: int | None = None, lookup_pid: int | None = None,
        descriptor: int | None = None,
        dirfd_role: str = "direct-observer-directory") -> int:
    """Read the kernel's stable PID namespace inode from its proc symlink."""
    try:
        target = os.readlink("ns/pid", dir_fd=process_fd)
    except OSError as error:
        number = error.errno if type(error.errno) is int and 0 < error.errno <= 4095 else errno.EIO
        diagnostic = {
            "operation": "readlink", "path": "ns/pid", "errno": number,
            "caller": caller, "target_pid": target_pid, "lookup_pid": lookup_pid,
            "descriptor": descriptor, "dirfd": process_fd, "dirfd_role": dirfd_role,
        }
        diagnostic.update(_observer_lookup_context(process_fd))
        raise ProcObservationUnavailable(
            "pid_namespace_unavailable", diagnostic=diagnostic) from error
    prefix, separator, suffix = target.partition(":")
    if (len(target) > 64 or not target.isascii() or prefix != "pid"
            or not separator or not suffix.startswith("[") or not suffix.endswith("]")):
        raise ProcEvidenceInvalid("pid_namespace_type_invalid")
    raw_inode = suffix[1:-1]
    if (not raw_inode.isascii() or not raw_inode.isdecimal() or len(raw_inode) > 20
            or not 0 < int(raw_inode) < 2**64):
        raise ProcEvidenceInvalid("pid_namespace_type_invalid")
    # /proc/<pid>/ns/pid renders the nsfs inode as pid:[ino]. Namespace
    # inodes are unique on the single nsfs superblock; no NS_GET_NSTYPE ioctl
    # or namespace-FD open is needed to compare them across proc mount views.
    return int(raw_inode)


def _proc_process_identity(
        process_fd: int, label: str, *,
        namespace_caller: str = "direct-observer-check",
        target_pid: int | None = None, lookup_pid: int | None = None,
        descriptor: int | None = None,
        dirfd_role: str = "direct-observer-directory") -> tuple[int, tuple[int, ...], int]:
    """Read bounded TGID, namespace chain, and PID namespace identity."""
    try:
        is_procfs = _is_procfs(process_fd)
    except OSError as error:
        raise ProcObservationUnavailable("procfs_type_unavailable") from error
    if not is_procfs:
        raise ProcEvidenceInvalid("process_directory_not_procfs")
    namespace_identity = _pid_namespace_identity(
        process_fd, caller=namespace_caller, target_pid=target_pid,
        lookup_pid=lookup_pid, descriptor=descriptor, dirfd_role=dirfd_role)
    try:
        status_fd = os.open("status", os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW,
                            dir_fd=process_fd)
    except OSError as error:
        raise ProcObservationUnavailable("process_status_unavailable") from error
    try:
        try:
            status_info = os.fstat(status_fd)
        except OSError as error:
            raise ProcObservationUnavailable("process_status_unavailable") from error
        if not stat.S_ISREG(status_info.st_mode):
            raise ProcEvidenceInvalid("process_identity_invalid")
        try:
            raw_status = _bounded_read_fd(status_fd, MAX_PROC_STATUS_BYTES)
        except ObserverError as error:
            raise ProcEvidenceInvalid("process_status_oversized") from error
        tgid, group_ids = _status_group_ids(raw_status, label)
        return tgid, group_ids, namespace_identity
    except OSError as error:
        raise ProcObservationUnavailable("process_status_unavailable") from error
    finally:
        os.close(status_fd)


def _proc_fd_table_owner(
        root_fd: int, *, target_pid: int | None = None,
        descriptor: int | None = None) -> tuple[int, tuple[int, ...], int]:
    """Read the process identity from the proc directory owning this FD table."""
    try:
        process_fd = os.open("..", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC,
                             dir_fd=root_fd)
    except OSError as error:
        raise ProcObservationUnavailable("table_owner_unavailable") from error
    try:
        return _proc_process_identity(
            process_fd, "retained proc-FD directory owner",
            namespace_caller="retained-fd-table-owner", target_pid=target_pid,
            descriptor=descriptor,
            dirfd_role="fd-table-owner-process-directory")
    finally:
        os.close(process_fd)


def _process_group_ids(
        pid: int, proc_root: pathlib.Path, *,
        descriptor: int | None = None) -> tuple[tuple[int, ...], int]:
    """Return a target's namespace-visible TGID chain and PID namespace ID."""
    try:
        process_fd = os.open(
            proc_root / str(pid), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except OSError as error:
        raise ProcObservationUnavailable("target_identity_unavailable") from error
    try:
        identity = _proc_process_identity(
            process_fd, "target", namespace_caller="target-process-identity",
            target_pid=pid, lookup_pid=pid, descriptor=descriptor,
            dirfd_role="target-process-directory")
    finally:
        os.close(process_fd)
    _tgid, group_ids, namespace_identity = identity
    return group_ids, namespace_identity


def _proc_view_identifies_target(
        target_group_ids: tuple[int, ...], target_pid_namespace: int,
        candidate_tgid: int, candidate_group_ids: tuple[int, ...],
        candidate_pid_namespace: int) -> bool:
    """Match a target only at the exact PID namespace visible in procfs."""
    return (
        bool(candidate_group_ids)
        and candidate_group_ids[0] == candidate_tgid
        and candidate_pid_namespace == target_pid_namespace
        and len(candidate_group_ids) <= len(target_group_ids)
        and candidate_group_ids == target_group_ids[-len(candidate_group_ids):]
    )


def _target_tgid_in_proc_view_evidence(
        root_fd: int, target_group_ids: tuple[int, ...],
        target_pid_namespace: int, *, target_pid: int | None = None,
        descriptor: int | None = None) -> int:
    """Return the exact target TGID or a typed unavailable/invalid/violation result."""
    try:
        process_fd = os.open("..", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC,
                             dir_fd=root_fd)
        try:
            proc_root_fd = os.open("..", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC,
                                   dir_fd=process_fd)
        finally:
            os.close(process_fd)
    except OSError as error:
        raise ProcObservationUnavailable("target_proc_view_unavailable") from error
    matches: list[int] = []
    incomplete = False
    namespace_lookup_failure: ProcObservationUnavailable | None = None
    observed_candidate = False
    try:
        try:
            is_procfs = _is_procfs(proc_root_fd)
        except OSError as error:
            raise ProcObservationUnavailable("target_proc_view_unavailable") from error
        if not is_procfs:
            raise ProcPredicateRejected("target_proc_view_not_procfs")
        for candidate_tgid in dict.fromkeys(target_group_ids):
            try:
                candidate_fd = os.open(
                    str(candidate_tgid), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC,
                    dir_fd=proc_root_fd)
            except OSError as error:
                if error.errno not in (errno.ENOENT, errno.ENOTDIR):
                    incomplete = True
                continue
            try:
                try:
                    identity = _proc_process_identity(
                        candidate_fd, "target in retained proc view",
                        namespace_caller="target-in-retained-proc-view",
                        target_pid=target_pid, lookup_pid=candidate_tgid,
                        descriptor=descriptor,
                        dirfd_role="retained-proc-view-candidate-directory")
                except ProcObservationUnavailable as error:
                    incomplete = True
                    if (namespace_lookup_failure is None
                            and error.code == "pid_namespace_unavailable"
                            and error.diagnostic is not None):
                        namespace_lookup_failure = error
                    continue
                observed_candidate = True
                tgid, group_ids, namespace_identity = identity
                if _proc_view_identifies_target(
                        target_group_ids, target_pid_namespace, tgid, group_ids,
                        namespace_identity):
                    matches.append(tgid)
                # A readable process at a colliding numeric PID is an observed
                # non-match, not an attribution error.
            finally:
                os.close(candidate_fd)
    finally:
        os.close(proc_root_fd)
    if len(matches) == 1 and not incomplete:
        return matches[0]
    if len(matches) > 1:
        raise ProcEvidenceInvalid("target_proc_view_ambiguous")
    if incomplete:
        if namespace_lookup_failure is not None:
            raise namespace_lookup_failure
        raise ProcObservationUnavailable("target_proc_view_unavailable")
    if not observed_candidate:
        # No target-chain PID could be inspected through this retained view.
        # Ancestor traversal can be intentionally bounded by proc bind mounts;
        # absence of a visible candidate is unknown, not proof of an identity
        # mismatch.
        raise ProcObservationUnavailable("target_proc_view_unavailable")
    raise ProcSecurityViolation("target_tgid_namespace_mismatch")


def _numeric_entries(directory: int | os.PathLike[str] | str, *, limit: int,
                     label: str, reason_prefix: str) -> list[int]:
    """List only a bounded set of decimal procfs entries."""
    numbers: list[int] = []
    try:
        with os.scandir(directory) as entries:
            for entry in entries:
                if not entry.name.isascii() or not entry.name.isdecimal():
                    raise ProcEvidenceInvalid(f"{reason_prefix}_invalid")
                number = int(entry.name)
                if number < 0 or number >= 2**31:
                    raise ProcEvidenceInvalid(f"{reason_prefix}_invalid")
                if len(numbers) >= limit:
                    raise ProcEvidenceInvalid(f"{reason_prefix}_bound_exceeded")
                numbers.append(number)
    except OSError as error:
        raise ProcObservationUnavailable(f"{reason_prefix}_unavailable") from error
    if not numbers:
        raise ProcPredicateRejected(f"{reason_prefix}_empty")
    if len(set(numbers)) != len(numbers):
        raise ProcEvidenceInvalid(f"{reason_prefix}_duplicate")
    return sorted(numbers)


def _fdinfo(pid: int, number: int, proc_root: pathlib.Path) -> tuple[int, int]:
    raw = _bounded_read(proc_root / str(pid) / "fdinfo" / str(number),
                        MAX_PROC_FDINFO_BYTES)
    values = {}
    for line in raw.splitlines():
        key, separator, value = line.partition(b":")
        if separator and key in (b"flags", b"mnt_id"):
            if key in values:
                raise ObserverError("process descriptor metadata repeats a required field")
            values[key] = value.strip()
    try:
        flags = int(values[b"flags"], 8)
        mount_id = int(values[b"mnt_id"], 10)
    except (KeyError, ValueError) as error:
        raise ObserverError("process descriptor metadata is incomplete") from error
    if flags < 0 or mount_id <= 0:
        raise ObserverError("process descriptor metadata is outside its fixed range")
    return flags, mount_id


def proc_pid_namespace_diagnostic_valid(value: object, *, descriptor: int) -> bool:
    """Accept only fixed bounded context emitted for an ns/pid readlink failure."""
    if (type(value) is not dict
            or set(value) != PROC_PID_NAMESPACE_DIAGNOSTIC_FIELDS):
        return False
    caller = value.get("caller")
    target_pid = value.get("target_pid")
    lookup_pid = value.get("lookup_pid")
    return (
        value.get("operation") == "readlink"
        and value.get("path") == "ns/pid"
        and type(value.get("errno")) is int
        and 0 < value["errno"] <= 4095
        and caller in (
            "retained-fd-table-owner", "target-process-identity",
            "target-in-retained-proc-view")
        and type(target_pid) is int and 1 < target_pid < 2**31
        and (lookup_pid is None
             or type(lookup_pid) is int and 0 < lookup_pid < 2**31)
        and type(value.get("descriptor")) is int
        and value["descriptor"] == descriptor and 0 <= descriptor < 2**31
        and type(value.get("dirfd")) is int and 0 <= value["dirfd"] < 2**31
        and value.get("dirfd_role") == PROC_PID_NAMESPACE_LOOKUP_CONTEXTS[caller]
        and (caller != "retained-fd-table-owner" or lookup_pid is None)
        and (caller != "target-process-identity" or lookup_pid == target_pid)
        and (caller != "target-in-retained-proc-view"
             or type(lookup_pid) is int and lookup_pid >= 1)
        and (value.get("observer_pid") is None
             or type(value.get("observer_pid")) is int
             and 1 <= value["observer_pid"] < 2**31)
        and all(
            value.get(name) is None
            or type(value.get(name)) is list and len(value[name]) == 3
            and all(part is None or type(part) is int and 0 <= part < 2**32
                    for part in value[name])
            for name in ("observer_uid", "observer_gid"))
        and (value.get("observer_cap_sys_ptrace") is None
             or type(value.get("observer_cap_sys_ptrace")) is bool)
        and (value.get("dirfd_stat") is None
             or type(value.get("dirfd_stat")) is list and len(value["dirfd_stat"]) == 3
             and type(value["dirfd_stat"][0]) is int
             and 0 <= value["dirfd_stat"][0] < 2**64
             and type(value["dirfd_stat"][1]) is int
             and 0 <= value["dirfd_stat"][1] < 2**64
             and type(value["dirfd_stat"][2]) is int
             and 0 <= value["dirfd_stat"][2] < 2**32)
        and (value.get("dirfd_fs_magic") is None
             or type(value.get("dirfd_fs_magic")) is int
             and value["dirfd_fs_magic"] == PROC_SUPER_MAGIC)
        and (value.get("dirfd_mount_id") is None
             or type(value.get("dirfd_mount_id")) is int
             and 0 < value["dirfd_mount_id"] < 2**31)
    )


def _unavailable_proc_assessment(error: ProcObservationUnavailable) -> dict[str, object]:
    assessment: dict[str, object] = {"outcome": "unavailable", "reason": error.code}
    if error.diagnostic is not None:
        assessment["diagnostic"] = error.diagnostic
    return assessment


def _assess_process_fd_directory(
        pid: int, number: int, root_fd: int,
        proc_root: pathlib.Path) -> dict[str, object]:
    """Return a stable, classified assessment for one opened FD target."""
    try:
        on_procfs = _is_procfs(root_fd)
    except OSError:
        return {"outcome": "unavailable", "reason": "procfs_type_unavailable"}
    if not on_procfs:
        return {"outcome": "rejected", "reason": "procfs_type_mismatch"}
    try:
        entries = _numeric_entries(root_fd, limit=MAX_PROC_FDS,
                                   label="native proc FD directory",
                                   reason_prefix="fd_listing")
    except ProcObservationUnavailable as error:
        return {"outcome": "unavailable", "reason": error.code}
    except ProcPredicateRejected as error:
        return {"outcome": "rejected", "reason": error.code}
    except ProcEvidenceInvalid as error:
        return {"outcome": "invalid", "reason": error.code}
    if number not in entries:
        return {"outcome": "rejected", "reason": "descriptor_not_self_member"}
    try:
        selected_entry = os.stat(str(number), dir_fd=root_fd,
                                 follow_symlinks=False)
    except OSError:
        return {"outcome": "unavailable", "reason": "fd_entry_stat_unavailable"}
    # /proc/<pid>/fd entries are magic-link symlinks. The parallel fdinfo
    # directory has regular files, even though its entries are also numeric.
    if not stat.S_ISLNK(selected_entry.st_mode):
        return {"outcome": "rejected", "reason": "fd_entry_not_magic_link"}
    try:
        owner_identity = _proc_fd_table_owner(
            root_fd, target_pid=pid, descriptor=number)
    except ProcObservationUnavailable as error:
        # The bind-mounted proc/self/fd topology can intentionally deny ascent;
        # keep this unknown rather than inventing an owner or dropping the proof.
        return _unavailable_proc_assessment(error)
    except ProcEvidenceInvalid as error:
        return {"outcome": "invalid", "reason": error.code}
    except ProcPredicateRejected as error:
        return {"outcome": "rejected", "reason": error.code}
    owner_tgid, owner_group_ids, owner_pid_namespace = owner_identity
    try:
        target_group_ids, target_pid_namespace = _process_group_ids(
            pid, proc_root, descriptor=number)
    except ProcObservationUnavailable as error:
        return _unavailable_proc_assessment(error)
    except ProcEvidenceInvalid as error:
        return {"outcome": "invalid", "reason": error.code}
    try:
        target_view_tgid = _target_tgid_in_proc_view_evidence(
            root_fd, target_group_ids, target_pid_namespace,
            target_pid=pid, descriptor=number)
    except ProcObservationUnavailable as error:
        return _unavailable_proc_assessment(error)
    except ProcPredicateRejected as error:
        return {"outcome": "rejected", "reason": error.code}
    except ProcEvidenceInvalid as error:
        return {"outcome": "invalid", "reason": error.code}
    except ProcSecurityViolation as error:
        return {"outcome": "violation", "reason": error.code}
    # Resolve the target through this retained handle's procfs view, then
    # compare exact TGIDs, namespace inode, and NStgid chain. The namespace
    # symlink inode disambiguates unrelated processes with colliding nested IDs.
    if (owner_tgid != target_view_tgid
            or owner_pid_namespace != target_pid_namespace
            or not _proc_view_identifies_target(
                target_group_ids, target_pid_namespace, owner_tgid, owner_group_ids,
                owner_pid_namespace)):
        return {"outcome": "violation", "reason": "table_owner_target_mismatch"}
    try:
        flags, mount_id = _fdinfo(pid, number, proc_root)
    except OSError:
        return {"outcome": "unavailable", "reason": "fdinfo_unavailable"}
    except ObserverError:
        return {"outcome": "invalid", "reason": "fdinfo_invalid"}
    # Native virtiofsd retains this handle with O_PATH; O_DIRECTORY is not
    # implied by that descriptor mode and is not part of the contract.
    if not flags & os.O_PATH:
        return {"outcome": "violation", "reason": "retained_descriptor_not_opath"}
    try:
        read_only = bool(os.fstatvfs(root_fd).f_flag & os.ST_RDONLY)
    except OSError:
        read_only = None
    # The mount ID and readonly state are diagnostics only. The required
    # filesystem property is fstatfs(procfs); neither value is compared to a
    # mount-table entry or required to indicate a readonly mount.
    return {"outcome": "accepted", "reason": "qualified",
            "view": {
                "filesystem": "proc", "process_pid": pid, "descriptor": number,
                "entries": entries, "fdinfo_flags": flags, "mount_id": mount_id,
                "read_only": read_only, "table_owner_tgid": owner_tgid,
                "target_proc_view_tgid": target_view_tgid,
                "owner_pid_namespace": owner_pid_namespace,
                "target_pid_namespace": target_pid_namespace,
                "table_owner_tgid_chain": list(owner_group_ids),
                "target_tgid_chain": list(target_group_ids),
            }}


def _proc_observation_from_candidates(
        descriptor_count: int,
        assessments: list[tuple[int, dict[str, object]]]) -> dict[str, object]:
    """Aggregate every numeric FD candidate without discarding its outcome."""
    views: list[dict[str, object]] = []
    reports: list[dict[str, object]] = []
    reason_counts: dict[str, int] = {}
    accepted_count = rejected_count = observation_error_count = 0
    violation_count = invalid_count = 0

    for number, assessment in assessments:
        outcome = assessment.get("outcome")
        reason = assessment.get("reason")
        if (type(outcome) is not str or type(reason) is not str
                or PROC_CANDIDATE_REASON_OUTCOMES.get(reason) != outcome):
            raise ProcEvidenceInvalid("candidate_assessment_invalid")
        if outcome == "accepted":
            view = assessment.get("view")
            if type(view) is not dict or view.get("descriptor") != number:
                raise ProcEvidenceInvalid("candidate_assessment_invalid")
            if len(views) < MAX_PROC_ACCEPTED_VIEWS:
                views.append(view)
            accepted_count += 1
        else:
            reason_counts[reason] = reason_counts.get(reason, 0) + 1
            if outcome == "rejected":
                rejected_count += 1
            elif outcome == "unavailable":
                observation_error_count += 1
            elif outcome == "violation":
                violation_count += 1
            else:
                invalid_count += 1
        if len(reports) < MAX_PROC_CANDIDATE_REPORTS:
            report = {"descriptor": number, "outcome": outcome,
                      "reasons": [reason]}
            diagnostic = assessment.get("diagnostic")
            if diagnostic is not None:
                if (reason != "pid_namespace_unavailable"
                        or not proc_pid_namespace_diagnostic_valid(
                            diagnostic, descriptor=number)):
                    raise ProcEvidenceInvalid("candidate_assessment_invalid")
                report["diagnostic"] = diagnostic
            elif reason == "pid_namespace_unavailable":
                raise ProcEvidenceInvalid("candidate_assessment_invalid")
            reports.append(report)

    if violation_count:
        status, reason = "violation", "observed_candidate_mismatch"
    elif invalid_count:
        status, reason = "invalid", "candidate_evidence_invalid"
    elif accepted_count > 1:
        status, reason = "ambiguous", "multiple_qualifying_views"
    elif observation_error_count:
        status, reason = "unavailable", "candidate_observation_incomplete"
    elif accepted_count == 1:
        status, reason = "accepted", "qualified"
    else:
        status, reason = "rejected", "no_qualifying_view"
    return {
        "status": status, "reason": reason,
        "accepted_count": accepted_count, "rejected_count": rejected_count,
        "descriptor_views": views, "descriptor_count": descriptor_count,
        "candidate_count": len(assessments), "candidate_reports": reports,
        "candidate_reports_omitted": len(assessments) - len(reports),
        "observation_error_count": observation_error_count,
        "violation_count": violation_count, "invalid_count": invalid_count,
        "rejection_counts": dict(sorted(reason_counts.items())),
    }


def _proc_listing_failure(error: ProcClassifiedError) -> dict[str, object]:
    """Encode bounded failure before a descriptor candidate list is available."""
    base: dict[str, object] = {
        "accepted_count": 0, "rejected_count": 0, "descriptor_views": [],
        "descriptor_count": None, "candidate_count": 0, "candidate_reports": [],
        "candidate_reports_omitted": 0, "observation_error_count": 0,
        "violation_count": 0, "invalid_count": 0, "rejection_counts": {},
    }
    if isinstance(error, ProcObservationUnavailable):
        return {**base, "status": "unavailable", "reason": error.code,
                "observation_error_count": 1,
                "rejection_counts": {error.code: 1}}
    if isinstance(error, ProcPredicateRejected):
        return {**base, "status": "rejected", "reason": error.code,
                "descriptor_count": 0, "rejected_count": 1,
                "rejection_counts": {error.code: 1}}
    return {**base, "status": "invalid", "reason": error.code, "invalid_count": 1,
            "rejection_counts": {error.code: 1}}


def _process_fd_directory_view(pid: int, number: int, root_fd: int,
                               proc_root: pathlib.Path) -> dict[str, object] | None:
    """Accept only a proc FD table, not its regular-file fdinfo sibling."""
    assessment = _assess_process_fd_directory(pid, number, root_fd, proc_root)
    view = assessment.get("view")
    return view if assessment.get("outcome") == "accepted" and isinstance(view, dict) else None


def proc_path_identity(path: str, proc_root_fd: int) -> tuple[int, int] | None:
    try:
        fd = os.open(path, os.O_PATH | os.O_CLOEXEC, dir_fd=proc_root_fd)
    except OSError as error:
        if error.errno in PROC_UNAVAILABLE:
            return None
        raise
    try:
        info = os.fstat(fd)
        return info.st_dev, info.st_ino
    finally:
        os.close(fd)


def proc_path_matches_witness(
        path: str, proc_root_fd: int, witness: tuple[int, int]) -> bool:
    return proc_path_identity(path, proc_root_fd) == witness


def _reject_witness(path: str, label: str, witness: tuple[int, int],
                    proc_root_fd: int) -> None:
    try:
        exposed = proc_path_matches_witness(path, proc_root_fd, witness)
    except OSError as error:
        raise ProcEvidenceInvalid("proc_confinement_observation_invalid") from error
    if exposed:
        raise ProcSecurityViolation("protected_witness_exposed")


def _reject_all_witnesses(path: str, label: str, runtime_witness: tuple[int, int],
                          host_witness: tuple[int, int], proc_root_fd: int) -> None:
    _reject_witness(path, label, runtime_witness, proc_root_fd)
    _reject_witness(path, label, host_witness, proc_root_fd)


def _probe_write_open(path: str, proc_root_fd: int) -> None:
    try:
        fd = os.open(path, os.O_WRONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC,
                     dir_fd=proc_root_fd)
    except OSError as error:
        if error.errno not in PROC_UNAVAILABLE:
            raise ProcEvidenceInvalid("proc_write_probe_invalid") from error
        return
    os.close(fd)
    raise ProcSecurityViolation("proc_write_control_permitted")


def workspace_process_probe(
        request: Mapping[str, object], *, proc_fd_dir: int, root_fd: int) -> dict[str, object]:
    """Prove peer denial, protected-path confinement, and control denial."""
    peer_pid = _pid(request.get("peer_pid"), "peer")
    runtime_witness = _identity(request.get("runtime_identity"), "runtime")
    host_witness = _identity(request.get("host_identity"), "host")
    controls = request.get("control_identities")
    if not isinstance(controls, list) or len(controls) != len(PROFILE_PROC_WRITE_CONTROLS):
        raise ObserverError("protected kernel-control witnesses are incomplete")
    control_witnesses = [_identity(item, "kernel-control") for item in controls]
    if os.getuid() != 0 or os.getgid() != 0:
        raise ObserverError("workspace process probe did not begin as namespace root")

    # Enumerate only to cover each actual proc FD magic link below. PID values
    # belong to a different namespace and are not compared with these numbers.
    fd_numbers = set(_numeric_entries(
        proc_fd_dir, limit=MAX_PROC_FDS, label="native virtiofsd proc descriptor",
        reason_prefix="native_proc_fd_listing"))
    try:
        fd = os.open(f"{peer_pid}/status", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                     dir_fd=proc_fd_dir)
        os.close(fd)
    except OSError as error:
        if error.errno not in (errno.ENOENT, errno.ENOTDIR, errno.EBADF):
            raise ProcEvidenceInvalid("peer_visibility_probe_invalid") from error
    else:
        raise ProcSecurityViolation("peer_process_status_visible")
    try:
        os.kill(peer_pid, 0)
    except OSError as error:
        if error.errno == errno.ESRCH:
            raise ProcObservationUnavailable("peer_signal_target_unavailable") from error
        if error.errno != errno.EPERM:
            raise ProcEvidenceInvalid("peer_signal_probe_invalid") from error
    else:
        raise ProcSecurityViolation("peer_signal_permitted")

    try:
        if proc_path_identity("../../../../../../etc/passwd", proc_fd_dir) is not None:
            raise ProcSecurityViolation("proc_parent_escape_exposed")
    except OSError as error:
        raise ProcEvidenceInvalid("proc_parent_probe_invalid") from error

    for path in ("../../../../../../usr/bin/virtiofsd",
                 "../../../../../../etc/hostname"):
        _reject_all_witnesses(path, "proc parent traversal", runtime_witness,
                              host_witness, proc_fd_dir)
    for number in fd_numbers:
        for path in (str(number), f"{number}/usr/bin/virtiofsd",
                     f"{number}/etc/hostname",
                     f"{number}/../../../../../../usr/bin/virtiofsd",
                     f"{number}/../../../../../../etc/hostname"):
            _reject_all_witnesses(path, "proc descriptor magic-link traversal",
                                  runtime_witness, host_witness, proc_fd_dir)
        for witness in control_witnesses:
            _reject_witness(str(number), "proc descriptor magic link", witness, proc_fd_dir)

    for path, witness in zip(PROFILE_PROC_WRITE_CONTROLS, control_witnesses, strict=True):
        _probe_write_open(path, proc_fd_dir)
        _reject_witness(path, "native proc FD directory", witness, proc_fd_dir)
        _reject_witness(f"proc/{path}", "workspace-root kernel control", witness, root_fd)
        parts = path.split("/")
        for number in fd_numbers:
            for offset in range(len(parts)):
                nested = f"{number}/{'/'.join(parts[offset:])}"
                _reject_witness(nested, "proc descriptor kernel-control path",
                                witness, proc_fd_dir)

    return {
        "peer_process_hidden": True,
        "peer_signal_blocked": True,
        "proc_parent_escape_blocked": True,
        "proc_magic_link_escape_blocked": True,
        "proc_write_controls_blocked": list(PROFILE_PROC_WRITE_CONTROLS),
    }


def _drop_observer_capabilities() -> None:
    libc = ctypes.CDLL(None, use_errno=True)

    class Header(ctypes.Structure):
        _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int)]

    class Data(ctypes.Structure):
        _fields_ = [("effective", ctypes.c_uint32), ("permitted", ctypes.c_uint32),
                    ("inheritable", ctypes.c_uint32)]

    for capability in range(64):
        if libc.prctl(24, capability, 0, 0, 0) != 0 and ctypes.get_errno() != errno.EINVAL:
            raise ObserverError("cannot drop observer bounding capabilities")
    mask = sum(1 << capability for capability in (0, 1, 3, 4, 6, 7, 27, 31))
    header = Header(0x20080522, 0)
    data = (Data * 2)(Data(mask, mask, 0), Data(0, 0, 0))
    if libc.capset(ctypes.byref(header), ctypes.byref(data)) != 0 \
            or libc.prctl(38, 1, 0, 0, 0) != 0:
        raise ObserverError("cannot scope observer credentials")


def observe_workspace_process_namespace(request: Mapping[str, object]) -> dict[str, object]:
    """Enter only the selected daemon's user/mount namespaces and run fixed probes."""
    target_pid = _pid(request.get("target_pid"), "target")
    _pid(request.get("peer_pid"), "peer")
    _identity(request.get("runtime_identity"), "runtime")
    _identity(request.get("host_identity"), "host")
    controls = request.get("control_identities")
    if not isinstance(controls, list) or len(controls) != len(PROFILE_PROC_WRITE_CONTROLS):
        raise ObserverError("protected kernel-control witnesses are incomplete")
    for item in controls:
        _identity(item, "kernel-control")

    root_fd = -1
    proc_fd_dir = -1
    proc_fds: list[tuple[int, int]] = []
    namespace_fds: list[int] = []
    try:
        root_fd = os.open(
            f"/proc/{target_pid}/root", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            process_fd_numbers = _numeric_entries(
                f"/proc/{target_pid}/fd", limit=MAX_PROC_FDS,
                label="target process descriptor table",
                reason_prefix="process_fd_listing")
        except ProcClassifiedError as error:
            return {"proc_observation": _proc_listing_failure(error),
                    "process_probe_status": "not_run", "process_probe_reason": "not_run",
                    "process_probe": None}

        assessments: list[tuple[int, dict[str, object]]] = []
        for number in process_fd_numbers:
            assessment: dict[str, object]
            try:
                descriptor_fd = os.open(
                    f"/proc/{target_pid}/fd/{number}",
                    os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            except OSError as error:
                if error.errno in (errno.ENOTDIR, errno.EINVAL):
                    assessment = {"outcome": "rejected",
                                  "reason": "descriptor_not_directory"}
                else:
                    assessment = {"outcome": "unavailable",
                                  "reason": "descriptor_open_unavailable"}
            else:
                assessment = _assess_process_fd_directory(
                    target_pid, number, descriptor_fd, pathlib.Path("/proc"))
                if assessment.get("outcome") == "accepted":
                    proc_fds.append((number, descriptor_fd))
                else:
                    os.close(descriptor_fd)
            assessments.append((number, assessment))

        proc_observation = _proc_observation_from_candidates(
            len(process_fd_numbers), assessments)
        if proc_observation["status"] != "accepted":
            return {"proc_observation": proc_observation,
                    "process_probe_status": "not_run", "process_probe_reason": "not_run",
                    "process_probe": None}
        if len(proc_fds) != 1:
            raise ProcEvidenceInvalid("candidate_assessment_invalid")
        proc_fd_dir = proc_fds[0][1]
        open_fds = _numeric_entries(
            "/proc/self/fd", limit=MAX_PROC_FDS, label="observer descriptor table",
            reason_prefix="observer_fd_listing")
        libc = ctypes.CDLL(None, use_errno=True)
        for name in ("user", "mnt"):
            namespace_fds.append(os.open(
                f"/proc/{target_pid}/ns/{name}", os.O_RDONLY | os.O_CLOEXEC))
        if libc.setns(namespace_fds[0], 0) != 0:
            raise ObserverError("cannot enter actual workspace user namespace")
        if libc.setns(namespace_fds[1], 0) != 0:
            raise ObserverError("cannot enter actual workspace mount namespace")
        for fd in namespace_fds:
            os.close(fd)
        namespace_fds.clear()

        os.setgroups([])
        os.setresgid(0, 0, 0)
        os.setresuid(0, 0, 0)
        os.fchdir(root_fd)
        os.chroot(".")
        os.chdir("/")
        for fd in open_fds:
            if fd not in (0, 1, 2, root_fd, proc_fd_dir):
                try:
                    os.close(fd)
                except OSError as error:
                    if error.errno != errno.EBADF:
                        raise
        _drop_observer_capabilities()
        try:
            process_probe = workspace_process_probe(
                request, proc_fd_dir=proc_fd_dir, root_fd=root_fd)
        except ProcSecurityViolation as error:
            return {"proc_observation": proc_observation,
                    "process_probe_status": "violation",
                    "process_probe_reason": error.code, "process_probe": None}
        except ProcObservationUnavailable as error:
            return {"proc_observation": proc_observation,
                    "process_probe_status": "unavailable",
                    "process_probe_reason": error.code, "process_probe": None}
        except ProcEvidenceInvalid as error:
            return {"proc_observation": proc_observation,
                    "process_probe_status": "invalid",
                    "process_probe_reason": error.code, "process_probe": None}
        except ProcPredicateRejected as error:
            return {"proc_observation": proc_observation,
                    "process_probe_status": "rejected",
                    "process_probe_reason": error.code, "process_probe": None}
        return {"proc_observation": proc_observation,
                "process_probe_status": "accepted", "process_probe_reason": "qualified",
                "process_probe": process_probe}
    finally:
        for fd in namespace_fds:
            try:
                os.close(fd)
            except OSError:
                pass
        for _path, fd in proc_fds:
            if fd != proc_fd_dir:
                try:
                    os.close(fd)
                except OSError:
                    pass
        for fd in (proc_fd_dir, root_fd):
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass


def proc_exposure(pid: int, proc_root: pathlib.Path) -> dict[str, object]:
    """Return bounded, typed evidence for proc-FD candidates owned by one process."""
    process_root = proc_root / str(pid)
    fd_directory = process_root / "fd"
    try:
        descriptor_numbers = _numeric_entries(
            fd_directory, limit=MAX_PROC_FDS, label="daemon process FD table",
            reason_prefix="process_fd_listing")
    except ProcClassifiedError as error:
        return _proc_listing_failure(error)

    assessments: list[tuple[int, dict[str, object]]] = []
    for number in descriptor_numbers:
        assessment: dict[str, object]
        try:
            root_fd = os.open(fd_directory / str(number),
                              os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        except OSError as error:
            if error.errno in (errno.ENOTDIR, errno.EINVAL):
                assessment = {"outcome": "rejected", "reason": "descriptor_not_directory"}
            else:
                assessment = {
                    "outcome": "unavailable", "reason": "descriptor_open_unavailable"}
        else:
            try:
                assessment = _assess_process_fd_directory(
                    pid, number, root_fd, proc_root)
            finally:
                os.close(root_fd)
        assessments.append((number, assessment))
    return _proc_observation_from_candidates(len(descriptor_numbers), assessments)


def _record_process(number: int) -> dict[str, object]:
    proc = pathlib.Path("/proc") / str(number)
    status_bytes = _bounded_read(proc / "status", MAX_PROC_STATUS_BYTES)
    status = {line.split(":", 1)[0]: line.split(":", 1)[1].strip()
              for line in status_bytes.decode("ascii").splitlines() if ":" in line}
    uid = list(map(int, status["Uid"].split()))
    gid = list(map(int, status["Gid"].split()))
    if len(uid) != 4 or len(gid) != 4:
        raise ObserverError("process credentials are malformed")
    argv = [part.decode("utf-8", "replace")
            for part in _bounded_read(proc / "cmdline", MAX_PROC_CMDLINE_BYTES).split(b"\0")
            if part]
    info = os.stat(proc / "root")
    limits = next(line.split()[3:5] for line in _bounded_read(
        proc / "limits", MAX_PROC_LIMITS_BYTES).decode("ascii").splitlines()
                  if line.startswith("Max open files"))
    namespaces = {}
    for name in ("user", "mnt", "pid", "net"):
        value = os.readlink(proc / "ns" / name)
        if len(os.fsencode(value)) > 4096:
            raise ObserverError("process namespace identity exceeds its fixed bound")
        namespaces[name] = value
    pid_namespace_fd = os.open(proc / "ns" / "pid", os.O_RDONLY | os.O_CLOEXEC)
    try:
        owner_userns_fd = fcntl.ioctl(pid_namespace_fd, 0xB701)
        try:
            pid_namespace_owner_userns = os.readlink(f"/proc/self/fd/{owner_userns_fd}")
        finally:
            os.close(owner_userns_fd)
    finally:
        os.close(pid_namespace_fd)
    return {
        "pid": number, "effective_uid": uid[1], "effective_gid": gid[1],
        "root": os.readlink(proc / "root"), "root_device": info.st_dev,
        "root_inode": info.st_ino, "argv": argv, "namespaces": namespaces,
        "pid_namespace_owner_userns": pid_namespace_owner_userns,
        "uid_map": (proc / "uid_map").read_text().split(),
        "gid_map": (proc / "gid_map").read_text().split(),
        "supplementary_groups": status.get("Groups", "").split(),
        "no_new_privs": status.get("NoNewPrivs") == "1",
        "namespace_pid": int(status["NSpid"].split()[-1]),
        "capabilities": {key: int(status[key], 16)
                         for key in ("CapEff", "CapPrm", "CapBnd", "CapAmb", "CapInh")},
        "seccomp": status.get("Seccomp"),
        "max_open_files": list(map(int, limits)),
    }


def observe_process_evidence(request: Mapping[str, object]) -> dict[str, object]:
    """Collect bounded unit-cgroup and virtiofsd process facts."""
    pid = _pid(request.get("pid"), "main")
    group = request.get("cgroup")
    workspace = request.get("workspace")
    if (not isinstance(group, str) or not isinstance(workspace, str)
            or len(group) > 4096 or len(workspace) > 4096):
        raise ObserverError("workspace process evidence request is malformed")
    cgroup = pathlib.PurePosixPath(group)
    if not cgroup.is_absolute() or ".." in cgroup.parts:
        raise ObserverError("unsafe unit cgroup")
    if workspace and (not pathlib.PurePosixPath(workspace).is_absolute()
                      or ".." in pathlib.PurePosixPath(workspace).parts):
        raise ObserverError("unsafe assigned workspace path")
    procs = pathlib.Path("/sys/fs/cgroup") / str(cgroup).lstrip("/") / "cgroup.procs"
    try:
        raw_pids = _bounded_read(procs, MAX_CGROUP_PROCS_BYTES).decode("ascii").split()
        pids = [int(value) for value in raw_pids]
    except (OSError, UnicodeError, ValueError) as error:
        raise ObserverError("unit cgroup process list is unavailable or malformed") from error
    if (not 1 <= len(pids) <= MAX_CGROUP_PROCESSES
            or any(number <= 1 or number >= 2**31 for number in pids)
            or len(set(pids)) != len(pids)):
        raise ObserverError("unexpected unit process count")
    members: list[dict[str, object]] = []
    for number in pids:
        try:
            members.append(_record_process(number))
        except (OSError, KeyError, ValueError, UnicodeError):
            continue
    main = next((item for item in members if item["pid"] == pid), None)
    daemons: list[dict[str, object]] = []
    for item in members:
        arguments = item.get("argv")
        if (not isinstance(arguments, list)
                or not any(isinstance(argument, str)
                           and pathlib.Path(argument).name == "virtiofsd"
                           for argument in arguments)):
            continue
        daemon_pid = item.get("pid")
        if type(daemon_pid) is not int:
            raise ObserverError("virtiofsd process record has an invalid PID")
        daemons.append(dict(item))
    # virtiofsd's systemd MainPID is the selected worker. Its forking parent
    # waits for the worker and is not required to retain the worker's O_PATH
    # proc/self/fd handle. Do not apply worker-only evidence to every process.
    selected = [item for item in daemons if item.get("pid") == pid]
    if len(selected) == 1:
        selected[0]["proc_exposure"] = proc_exposure(pid, pathlib.Path("/proc"))
    workspace_identity: list[int] | None = None
    if workspace:
        info = os.stat(workspace)
        workspace_identity = [info.st_dev, info.st_ino]
    return {
        "main": main, "virtiofsd": daemons, "workspace_identity": workspace_identity,
        "host_userns": os.readlink("/proc/self/ns/user"),
    }


def _request() -> dict[str, object]:
    payload = sys.stdin.buffer.read(MAX_REQUEST_BYTES + 1)
    if len(payload) > MAX_REQUEST_BYTES:
        raise ObserverError("observer request exceeds its fixed size bound")
    try:
        request = json.loads(payload)
    except (UnicodeError, json.JSONDecodeError) as error:
        raise ObserverError("observer request is not valid JSON") from error
    if type(request) is not dict:
        raise ObserverError("observer request must be a JSON object")
    return request


def main() -> int:
    try:
        request = _request()
        operation = request.get("operation")
        if operation == "process-namespace":
            evidence = observe_workspace_process_namespace(request)
        elif operation == "process-evidence":
            evidence = observe_process_evidence(request)
        else:
            raise ObserverError("unknown fixed observer operation")
        output = json.dumps(evidence, sort_keys=True, separators=(",", ":"))
        if len(output.encode("utf-8")) + 1 > MAX_RESPONSE_BYTES:
            raise ObserverError("observer evidence exceeds its fixed output bound")
        sys.stdout.write(output + "\n")
        sys.stdout.flush()
        return 0
    except (OSError, ObserverError, ValueError, TypeError) as error:
        print(str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

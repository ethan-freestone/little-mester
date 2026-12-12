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
PROC_SUPER_MAGIC = 0x9FA0
PROC_UNAVAILABLE = frozenset((
    errno.EACCES, errno.EPERM, errno.ENOENT, errno.ENOTDIR, errno.EROFS,
    errno.ELOOP, errno.ENXIO, errno.EBADF, errno.ESPIPE,
))
PROFILE_PROC_WRITE_CONTROLS = (
    "sys/kernel/hostname", "sys/kernel/core_pattern", "sysrq-trigger",
    "irq/default_smp_affinity",
)
NS_GET_NSTYPE = 0xB703
CLONE_NEWPID = 0x20000000


class ObserverError(RuntimeError):
    """The fixed observer could not establish a required process fact."""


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
    libc = ctypes.CDLL(None, use_errno=True)
    libc.fstatfs.argtypes = (ctypes.c_int, ctypes.c_void_p)
    libc.fstatfs.restype = ctypes.c_int
    info = ctypes.create_string_buffer(256)
    return (libc.fstatfs(fd, ctypes.byref(info)) == 0
            and ctypes.c_long.from_buffer(info).value == PROC_SUPER_MAGIC)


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
                raise ObserverError(f"{label} process group metadata is repeated")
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
        raise ObserverError(f"{label} process group metadata is incomplete") from error
    if (not 0 < tgid < 2**31 or not group_ids
            or len(group_ids) > MAX_PID_NAMESPACE_DEPTH
            or group_ids[0] != tgid
            or any(not 0 < number < 2**31 for number in group_ids)):
        raise ObserverError(f"{label} process group metadata is outside its fixed range")
    return tgid, group_ids


def _pid_namespace_identity(process_fd: int) -> tuple[int, int] | None:
    """Return nsfs identity for the PID namespace attached to a proc process."""
    try:
        namespace_fd = os.open("ns/pid", os.O_RDONLY | os.O_CLOEXEC,
                               dir_fd=process_fd)
    except OSError:
        return None
    try:
        if fcntl.ioctl(namespace_fd, NS_GET_NSTYPE) != CLONE_NEWPID:
            return None
        info = os.fstat(namespace_fd)
        if info.st_ino <= 0:
            return None
        # Namespace descriptors are nsfs objects; this is not a procfs
        # directory-inode comparison and is stable across proc mount views.
        return info.st_dev, info.st_ino
    except OSError:
        return None
    finally:
        os.close(namespace_fd)


def _proc_process_identity(
        process_fd: int, label: str) -> tuple[int, tuple[int, ...], tuple[int, int]] | None:
    """Read bounded process-group and PID-namespace facts from a proc directory."""
    if not _is_procfs(process_fd):
        return None
    namespace_identity = _pid_namespace_identity(process_fd)
    if namespace_identity is None:
        return None
    try:
        status_fd = os.open("status", os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW,
                            dir_fd=process_fd)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(status_fd).st_mode):
            return None
        tgid, group_ids = _status_group_ids(
            _bounded_read_fd(status_fd, MAX_PROC_STATUS_BYTES), label)
        return tgid, group_ids, namespace_identity
    except (OSError, ObserverError):
        return None
    finally:
        os.close(status_fd)


def _proc_fd_table_owner(
        root_fd: int) -> tuple[int, tuple[int, ...], tuple[int, int]] | None:
    """Read the process identity from the proc directory owning this FD table."""
    try:
        process_fd = os.open("..", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC,
                             dir_fd=root_fd)
        try:
            return _proc_process_identity(process_fd, "retained proc-FD directory owner")
        finally:
            os.close(process_fd)
    except OSError:
        return None


def _process_group_ids(
        pid: int, proc_root: pathlib.Path) -> tuple[tuple[int, ...], tuple[int, int]]:
    """Return a target's TGID chain and PID namespace identity."""
    process_fd = os.open(proc_root / str(pid), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        identity = _proc_process_identity(process_fd, "target")
        if identity is None:
            raise ObserverError("target process directory is not on procfs")
    finally:
        os.close(process_fd)
    _tgid, group_ids, namespace_identity = identity
    return group_ids, namespace_identity


def _proc_view_identifies_target(
        target_group_ids: tuple[int, ...], target_pid_namespace: tuple[int, int],
        candidate_tgid: int, candidate_group_ids: tuple[int, ...],
        candidate_pid_namespace: tuple[int, int]) -> bool:
    """Match a target only at the PID-namespace level visible in this procfs."""
    return (
        bool(candidate_group_ids)
        and candidate_group_ids[0] == candidate_tgid
        and candidate_pid_namespace == target_pid_namespace
        and len(candidate_group_ids) <= len(target_group_ids)
        and candidate_group_ids == target_group_ids[-len(candidate_group_ids):]
    )


def _target_tgid_in_proc_view(
        root_fd: int, target_group_ids: tuple[int, ...],
        target_pid_namespace: tuple[int, int]) -> int | None:
    """Locate the target through the retained handle's own procfs PID view."""
    try:
        process_fd = os.open("..", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC,
                             dir_fd=root_fd)
        try:
            proc_root_fd = os.open("..", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC,
                                   dir_fd=process_fd)
        finally:
            os.close(process_fd)
    except OSError:
        return None
    matches = []
    try:
        if not _is_procfs(proc_root_fd):
            return None
        for candidate_tgid in target_group_ids:
            try:
                candidate_fd = os.open(
                    str(candidate_tgid), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC,
                    dir_fd=proc_root_fd)
            except OSError:
                continue
            try:
                identity = _proc_process_identity(candidate_fd, "target in retained proc view")
                if identity is None:
                    continue
                tgid, group_ids, namespace_identity = identity
                if _proc_view_identifies_target(
                        target_group_ids, target_pid_namespace, tgid, group_ids,
                        namespace_identity):
                    matches.append(tgid)
            finally:
                os.close(candidate_fd)
    finally:
        os.close(proc_root_fd)
    if len(matches) != 1:
        return None
    return matches[0]


def _numeric_entries(directory: int | os.PathLike[str] | str, *, limit: int,
                     label: str) -> list[int]:
    """List only a bounded set of decimal procfs entries."""
    numbers: list[int] = []
    try:
        with os.scandir(directory) as entries:
            for entry in entries:
                if len(numbers) >= limit or not entry.name.isdecimal():
                    raise ObserverError(f"{label} entries are invalid or exceed their fixed bound")
                number = int(entry.name)
                if number < 0 or number >= 2**31:
                    raise ObserverError(f"{label} contains an invalid numeric entry")
                numbers.append(number)
    except OSError as error:
        raise ObserverError(f"{label} could not be listed") from error
    if not numbers:
        raise ObserverError(f"{label} is empty")
    if len(set(numbers)) != len(numbers):
        raise ObserverError(f"{label} contains duplicate numeric entries")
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


def _process_fd_directory_view(pid: int, number: int, root_fd: int,
                               proc_root: pathlib.Path) -> dict[str, object] | None:
    """Accept only a proc FD table, not its regular-file fdinfo sibling."""
    if not _is_procfs(root_fd):
        return None
    try:
        entries = _numeric_entries(root_fd, limit=MAX_PROC_FDS,
                                   label="native proc FD directory")
    except ObserverError:
        return None
    if number not in entries:
        return None
    try:
        selected_entry = os.stat(str(number), dir_fd=root_fd,
                                 follow_symlinks=False)
    except OSError:
        return None
    # /proc/<pid>/fd entries are magic-link symlinks. The parallel fdinfo
    # directory has regular files, even though its entries are also numeric.
    if not stat.S_ISLNK(selected_entry.st_mode):
        return None
    owner_identity = _proc_fd_table_owner(root_fd)
    if owner_identity is None:
        return None
    owner_tgid, _owner_group_ids, owner_pid_namespace = owner_identity
    try:
        target_group_ids, target_pid_namespace = _process_group_ids(pid, proc_root)
        target_view_tgid = _target_tgid_in_proc_view(
            root_fd, target_group_ids, target_pid_namespace)
    except (OSError, ObserverError):
        return None
    # Resolve the target through this retained handle's procfs view, then
    # compare exact TGIDs there. Namespace identities are nsfs objects, not
    # proc-directory inode comparisons; the ordered NStgid chain prevents an
    # outer PID from colliding numerically with a nested PID.
    if (target_view_tgid is None
            or owner_tgid != target_view_tgid
            or owner_pid_namespace != target_pid_namespace):
        return None
    try:
        flags, mount_id = _fdinfo(pid, number, proc_root)
    except (OSError, ObserverError):
        return None
    # Native virtiofsd retains this handle with O_PATH; O_DIRECTORY is not
    # implied by that descriptor mode and is not part of the contract.
    if not flags & os.O_PATH:
        return None
    try:
        read_only = bool(os.fstatvfs(root_fd).f_flag & os.ST_RDONLY)
    except OSError:
        read_only = None
    # The fdinfo mount ID is retained as diagnostic metadata; fstatfs above is
    # the filesystem check and the selected proc-FD entry proves table membership.
    return {
        "filesystem": "proc", "process_pid": pid, "descriptor": number,
        "entries": entries, "fdinfo_flags": flags, "mount_id": mount_id,
        "read_only": read_only, "table_owner_tgid": owner_tgid,
        "target_proc_view_tgid": target_view_tgid,
        "owner_pid_namespace": list(owner_pid_namespace),
        "target_pid_namespace": list(target_pid_namespace),
    }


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
        raise ObserverError(f"{label} confinement probe failed unexpectedly") from error
    if exposed:
        raise ObserverError(f"{label} exposes a protected filesystem witness")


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
            raise ObserverError("proc write-control probe failed unexpectedly") from error
        return
    os.close(fd)
    raise ObserverError("native proc FD directory permits write-open of a kernel control")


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

    fd_numbers = set(_numeric_entries(
        proc_fd_dir, limit=MAX_PROC_FDS, label="native virtiofsd proc descriptor"))
    if peer_pid in fd_numbers:
        raise ObserverError("peer host PID unexpectedly appears in the native FD directory")
    try:
        fd = os.open(f"{peer_pid}/status", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                     dir_fd=proc_fd_dir)
        os.close(fd)
    except OSError as error:
        if error.errno not in (errno.ENOENT, errno.ENOTDIR, errno.EBADF):
            raise ObserverError("peer process visibility probe failed unexpectedly") from error
    else:
        raise ObserverError("native proc FD directory exposes a peer process status path")
    try:
        os.kill(peer_pid, 0)
    except OSError as error:
        if error.errno != errno.EPERM:
            raise ObserverError("peer process signal denial was not proved by EPERM") from error
    else:
        raise ObserverError("workspace service can signal another profile process")

    try:
        if proc_path_identity("../../../../../../etc/passwd", proc_fd_dir) is not None:
            raise ObserverError("proc parent traversal unexpectedly exposed a host path")
    except OSError as error:
        raise ObserverError("proc parent traversal probe failed unexpectedly") from error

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
    proc_fds: list[tuple[str, int]] = []
    namespace_fds: list[int] = []
    try:
        root_fd = os.open(
            f"/proc/{target_pid}/root", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
        process_fd_numbers = _numeric_entries(
            f"/proc/{target_pid}/fd", limit=MAX_PROC_FDS,
            label="target process descriptor table")
        proc_fds = procfs_fd_directories_from_descriptors(
            f"/proc/{target_pid}/fd/{number}" for number in process_fd_numbers)
        qualifying = []
        for descriptor_path, descriptor_fd in list(proc_fds):
            number = int(pathlib.Path(descriptor_path).name)
            if _process_fd_directory_view(
                    target_pid, number, descriptor_fd, pathlib.Path("/proc")) is not None:
                qualifying.append((descriptor_path, descriptor_fd))
            else:
                os.close(descriptor_fd)
                proc_fds.remove((descriptor_path, descriptor_fd))
        if len(qualifying) != 1:
            raise ObserverError(
                "actual workspace native proc-FD directory is unavailable or ambiguous")
        proc_fd_dir = qualifying[0][1]
        open_fds = _numeric_entries(
            "/proc/self/fd", limit=MAX_PROC_FDS, label="observer descriptor table")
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
        return workspace_process_probe(request, proc_fd_dir=proc_fd_dir, root_fd=root_fd)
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
    """Observe the daemon's live proc FD-directory handle using procfs semantics."""
    process_root = proc_root / str(pid)
    fd_directory = process_root / "fd"
    descriptor_numbers = _numeric_entries(
        fd_directory, limit=MAX_PROC_FDS, label="daemon process FD table")
    roots = procfs_fd_directories_from_descriptors(
        fd_directory / str(number) for number in descriptor_numbers)
    views: list[dict[str, object]] = []
    try:
        for descriptor_path, root_fd in roots:
            number = int(pathlib.Path(descriptor_path).name)
            view = _process_fd_directory_view(pid, number, root_fd, proc_root)
            if view is not None:
                views.append(view)
    finally:
        for _descriptor_path, root_fd in roots:
            try:
                os.close(root_fd)
            except OSError:
                pass
    if len(views) != 1:
        raise ObserverError("native proc FD-directory descriptor is unavailable or ambiguous")
    return {"descriptor_views": views}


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
        daemon = dict(item)
        daemon["proc_exposure"] = proc_exposure(daemon_pid, pathlib.Path("/proc"))
        daemons.append(daemon)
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

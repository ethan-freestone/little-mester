#!/usr/bin/env python3
"""Fixed data-only helper for disposable systemd unit diagnostics."""

from __future__ import annotations

import fcntl
import errno
import hashlib
import grp
import json
import os
import pathlib
import pwd
import shlex
import stat
import sys
import time
from collections.abc import Mapping
from typing import Any

SYSTEMD_ROOT = pathlib.Path("/run/systemd/system")
DIAGNOSTIC_PARENT = pathlib.Path("/etc/little-mester-vm")
MAX_REQUEST_BYTES = 1024 * 1024


def path_metadata(target: str) -> list[dict[str, object]]:
    """Return bounded metadata only; never open or read the target contents."""
    path = pathlib.PurePosixPath(target)
    if not path.is_absolute() or ".." in path.parts or str(path) != target:
        raise ValueError("diagnostic target must be an absolute normalized path")
    current = "/"
    root_info = os.lstat(current)
    rows: list[dict[str, object]] = [{
        "path": current, "type": stat.filemode(root_info.st_mode),
        "uid": root_info.st_uid, "gid": root_info.st_gid,
        "mode": format(stat.S_IMODE(root_info.st_mode), "04o"),
        "nlink": root_info.st_nlink,
    }]
    for component in target.split("/")[1:]:
        current = os.path.join(current, component)
        try:
            info = os.lstat(current)
        except OSError as error:
            rows.append({"path": current, "unavailable": type(error).__name__})
            break
        rows.append({
            "path": current, "type": stat.filemode(info.st_mode),
            "uid": info.st_uid, "gid": info.st_gid,
            "mode": format(stat.S_IMODE(info.st_mode), "04o"),
            "nlink": info.st_nlink,
        })
        if current != target and not stat.S_ISDIR(info.st_mode):
            break
    return rows


def protected_path_lstat(target: str) -> dict[str, int] | None:
    try:
        info = os.lstat(target)
    except FileNotFoundError:
        return None
    return {
        "mode": info.st_mode, "uid": info.st_uid, "gid": info.st_gid,
        "nlink": info.st_nlink, "size": info.st_size,
        "device": info.st_dev, "inode": info.st_ino,
    }


def protected_file_bytes(target: str, limit: int) -> bytes:
    if type(limit) is not int or not 0 < limit <= 4 * 1024 * 1024:
        raise ValueError("protected-file read bound is invalid")
    fd = os.open(target, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > limit):
            raise ValueError("protected file is not a bounded regular file")
        data = bytearray()
        while True:
            block = os.read(fd, min(65536, limit + 1 - len(data)))
            if not block:
                break
            data.extend(block)
            if len(data) > limit:
                raise ValueError("protected file exceeds its read bound")
        return bytes(data)
    finally:
        os.close(fd)


def protected_file_identities(targets: list[str], limit: int) -> dict[str, dict[str, int | str]]:
    """Read and hash a bounded batch of protected regular files in one helper call."""
    if (type(targets) is not list or not 1 <= len(targets) <= 64
            or any(not isinstance(target, str) for target in targets)
            or len(set(targets)) != len(targets)
            or type(limit) is not int or not 0 < limit <= 1024 * 1024):
        raise ValueError("protected file identity request is malformed")
    result: dict[str, dict[str, int | str]] = {}
    for target in targets:
        fd = os.open(target, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            before = os.fstat(fd)
            if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                    or before.st_size > limit):
                raise ValueError("protected identity target is not a bounded regular file")
            digest = hashlib.sha256()
            size = 0
            while block := os.read(fd, min(65536, limit + 1 - size)):
                size += len(block)
                if size > limit:
                    raise ValueError("protected identity target exceeds its read bound")
                digest.update(block)
            after = os.fstat(fd)
            current = os.stat(target, follow_symlinks=False)
            stable = lambda info: (
                info.st_dev, info.st_ino, info.st_uid, info.st_gid,
                stat.S_IMODE(info.st_mode), info.st_nlink, info.st_size)
            if (stable(before) != stable(after) or stable(after) != stable(current)
                    or size != before.st_size):
                raise ValueError("protected identity target changed while being read")
            result[target] = {
                "device": before.st_dev, "inode": before.st_ino,
                "uid": before.st_uid, "gid": before.st_gid,
                "mode": stat.S_IMODE(before.st_mode), "nlink": before.st_nlink,
                "size": size, "sha256": digest.hexdigest(),
            }
        finally:
            os.close(fd)
    return result


def write_systemd_units(
        payload: Mapping[str, object], *, root: pathlib.Path = SYSTEMD_ROOT) -> None:
    """Install only validated disposable unit names and drop-in paths."""
    units = payload.get("units")
    dropins = payload.get("dropins")
    if (not isinstance(units, dict) or not isinstance(dropins, dict)
            or any(not isinstance(name, str) or not isinstance(text, str)
                   for name, text in (*units.items(), *dropins.items()))):
        raise ValueError("disposable unit payload is malformed")
    if not root.is_dir():
        raise RuntimeError("system unit directory unavailable")
    created: list[tuple[pathlib.Path, bytes]] = []
    created_dirs: list[pathlib.Path] = []
    try:
        for name, text in units.items():
            if not name.startswith("lm-vm-workspace-repro-") or "/" in name:
                raise ValueError("invalid disposable unit name")
            path = root / name
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
            content = text.encode()
            created.append((path, content))
            try:
                view = memoryview(content)
                while view:
                    written = os.write(fd, view)
                    if written <= 0:
                        raise OSError("unit file write made no progress")
                    view = view[written:]
                os.fsync(fd)
            finally:
                os.close(fd)
        for relative, text in dropins.items():
            parts = pathlib.PurePosixPath(relative).parts
            if (len(parts) != 2 or not parts[0].startswith("lm-vm-workspace-repro-")
                    or not parts[0].endswith(".service.d")
                    or not (parts[1] == "20-workspace.conf"
                            or parts[1].startswith("30-") and parts[1].endswith(".conf"))):
                raise ValueError("invalid disposable unit drop-in path")
            directory = root / parts[0]
            if directory not in created_dirs:
                directory.mkdir(mode=0o755)
                created_dirs.append(directory)
            path = directory / parts[1]
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
            content = text.encode()
            created.append((path, content))
            try:
                view = memoryview(content)
                while view:
                    written = os.write(fd, view)
                    if written <= 0:
                        raise OSError("drop-in write made no progress")
                    view = view[written:]
                os.fsync(fd)
            finally:
                os.close(fd)
    except BaseException:
        for path, expected in reversed(created):
            try:
                info = os.lstat(path)
                if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
                    continue
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
                try:
                    actual = os.read(fd, len(expected) + 1)
                finally:
                    os.close(fd)
                if actual == expected:
                    path.unlink()
            except OSError:
                pass
        for directory in reversed(created_dirs):
            try:
                directory.rmdir()
            except OSError:
                pass
        raise


def _unit_file_inventory(payload: Mapping[str, object], root: pathlib.Path
                         ) -> tuple[list[tuple[pathlib.Path, bytes]],
                                    dict[pathlib.Path, set[str]]]:
    units, dropins = payload.get("units"), payload.get("dropins")
    if (not isinstance(units, dict) or not isinstance(dropins, dict)
            or any(not isinstance(name, str) or not isinstance(text, str)
                   for name, text in (*units.items(), *dropins.items()))):
        raise ValueError("disposable unit cleanup payload is malformed")
    files: list[tuple[pathlib.Path, bytes]] = []
    directories: dict[pathlib.Path, set[str]] = {}
    for name, text in units.items():
        if not name.startswith("lm-vm-workspace-repro-") or "/" in name:
            raise ValueError("invalid disposable unit name")
        files.append((root / name, text.encode()))
    for relative, text in dropins.items():
        parts = pathlib.PurePosixPath(relative).parts
        if (len(parts) != 2 or not parts[0].startswith("lm-vm-workspace-repro-")
                or not parts[0].endswith(".service.d")
                or not (parts[1] == "20-workspace.conf"
                        or parts[1].startswith("30-") and parts[1].endswith(".conf"))):
            raise ValueError("invalid disposable unit drop-in path")
        path = root / parts[0] / parts[1]
        files.append((path, text.encode()))
        directories.setdefault(path.parent, set()).add(path.name)
    return files, directories


def remove_systemd_units(payload: Mapping[str, object], *, root: pathlib.Path = SYSTEMD_ROOT) -> None:
    """Preflight exact unit/drop-in bytes and metadata before removing any fixture evidence."""
    files, directories = _unit_file_inventory(payload, root)
    for path, expected in files:
        info = os.lstat(path)
        if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
                or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o644):
            raise RuntimeError("preserving changed disposable unit evidence")
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            actual = os.read(fd, len(expected) + 1)
        finally:
            os.close(fd)
        if actual != expected:
            raise RuntimeError("preserving changed disposable unit evidence")
    for directory, expected_names in directories.items():
        info = os.lstat(directory)
        if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
                or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o755):
            raise RuntimeError("preserving changed disposable unit drop-in directory")
        if set(os.listdir(directory)) != expected_names:
            raise RuntimeError("preserving unexpected disposable unit drop-in evidence")
    for path, _expected in files:
        os.unlink(path)
    for directory in directories:
        directory.rmdir()


def runtime_directory_cleanup(root: pathlib.Path, expected: Mapping[str, object], *,
                              remove: bool = True) -> None:
    """Check the full exact runtime-directory inventory before optional removal."""
    if not isinstance(root, pathlib.Path) or not root.is_absolute():
        raise ValueError("runtime cleanup root must be absolute")
    if not isinstance(expected, Mapping):
        raise ValueError("runtime cleanup identities are malformed")
    paths: list[pathlib.Path] = []
    for name, identity in expected.items():
        if (not isinstance(name, str) or pathlib.PurePosixPath(name).name != name
                or name in ("", ".", "..") or not isinstance(identity, Mapping)
                or set(identity) != {"device", "inode", "uid", "gid", "mode"}
                or any(type(identity[key]) is not int for key in identity)):
            raise ValueError("runtime cleanup identities must be exact direct-child metadata")
        path = root / name
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            continue
        actual = {"device": info.st_dev, "inode": info.st_ino, "uid": info.st_uid,
                  "gid": info.st_gid, "mode": stat.S_IMODE(info.st_mode)}
        if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode) or actual != identity:
            raise RuntimeError("preserving changed or foreign runtime directory identity mismatch")
        if any(path.iterdir()):
            raise RuntimeError("preserving non-empty runtime directory")
        paths.append(path)
    if not remove:
        return
    for path in paths:
        info = os.lstat(path)
        expected_identity = expected[path.name]
        actual = {"device": info.st_dev, "inode": info.st_ino, "uid": info.st_uid,
                  "gid": info.st_gid, "mode": stat.S_IMODE(info.st_mode)}
        if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode) or actual != expected_identity:
            raise RuntimeError("preserving changed or foreign runtime directory identity mismatch")
        if any(path.iterdir()):
            raise RuntimeError("preserving non-empty runtime directory")
        path.rmdir()


def diagnostic_runtime_root_fixture(
        action: str, *, root: pathlib.Path, expected_uid: int, expected_gid: int,
        protected_ancestry: tuple[pathlib.Path, ...],
        expected: Mapping[str, object] | None = None) -> dict[str, object]:
    """Create/remove only the exact protected runtime-root fixture and its owned parent."""
    if (action not in ("prepare", "cleanup") or not root.is_absolute()
            or root == root.parent or type(expected_uid) is not int or expected_uid < 0
            or type(expected_gid) is not int or expected_gid < 0
            or type(protected_ancestry) is not tuple or not protected_ancestry
            or any(not path.is_absolute() or path not in root.parents for path in protected_ancestry)
            or len(set(protected_ancestry)) != len(protected_ancestry)):
        raise ValueError("invalid diagnostic runtime-root fixture parameters")

    def identity(info: os.stat_result) -> dict[str, int]:
        return {"device": info.st_dev, "inode": info.st_ino, "uid": info.st_uid,
                "gid": info.st_gid, "mode": stat.S_IMODE(info.st_mode)}

    def protected(path: pathlib.Path, info: os.stat_result, mode: int | None = None) -> bool:
        return (stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode)
                and info.st_uid == expected_uid and info.st_gid == expected_gid
                and not info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
                and (mode is None or stat.S_IMODE(info.st_mode) == mode))

    parent = root.parent
    if action == "prepare":
        for path in protected_ancestry:
            if not protected(path, os.lstat(path)):
                raise RuntimeError("runtime-root parent ancestry is not protected")
        try:
            os.lstat(root)
        except FileNotFoundError:
            pass
        else:
            raise RuntimeError("runtime-root fixture source was not absent at entry")
        parent_created = False
        parent_identity = None
        root_created = False
        root_identity = None
        try:
            try:
                parent_info = os.lstat(parent)
            except FileNotFoundError:
                os.mkdir(parent, 0o755)
                parent_created = True
                parent_info = os.lstat(parent)
                parent_identity = {"device": parent_info.st_dev, "inode": parent_info.st_ino}
                os.chown(parent, expected_uid, expected_gid)
                os.chmod(parent, 0o755)
                parent_info = os.lstat(parent)
            if not protected(parent, parent_info):
                raise RuntimeError("runtime-root fixture parent is not protected")
            try:
                os.lstat(root)
            except FileNotFoundError:
                pass
            else:
                raise RuntimeError("runtime-root fixture source appeared during setup")
            os.mkdir(root, 0o700)
            root_created = True
            root_info = os.lstat(root)
            root_identity = {"device": root_info.st_dev, "inode": root_info.st_ino}
            os.chown(root, expected_uid, expected_gid)
            os.chmod(root, 0o555)
            root_info = os.lstat(root)
            if not protected(root, root_info, 0o555):
                raise RuntimeError("runtime-root BindReadOnlyPaths prerequisite is not protected")
            return {"root_created": True, "parent_created": parent_created,
                    "root": identity(root_info), "parent": identity(parent_info)}
        except BaseException:
            if root_created:
                try:
                    current = os.lstat(root)
                    if (root_identity == {"device": current.st_dev, "inode": current.st_ino}
                            and protected(root, current) and not any(root.iterdir())):
                        root.rmdir()
                except OSError:
                    pass
            if parent_created:
                try:
                    current = os.lstat(parent)
                    if (parent_identity == {"device": current.st_dev, "inode": current.st_ino}
                            and protected(parent, current) and not any(parent.iterdir())):
                        parent.rmdir()
                except OSError:
                    pass
            raise

    if (not isinstance(expected, Mapping)
            or set(expected) != {"root_created", "parent_created", "root", "parent"}
            or type(expected["root_created"]) is not bool
            or type(expected["parent_created"]) is not bool):
        raise ValueError("runtime-root fixture cleanup identity is malformed")
    if expected["root_created"]:
        current = os.lstat(root)
        if (not protected(root, current, 0o555) or identity(current) != expected["root"]
                or any(root.iterdir())):
            raise RuntimeError("preserving changed or non-empty fixture-owned runtime root")
        root.rmdir()
    if expected["parent_created"]:
        current = os.lstat(parent)
        if (not protected(parent, current, 0o755) or identity(current) != expected["parent"]
                or any(parent.iterdir())):
            raise RuntimeError("preserving changed or non-empty fixture-owned runtime parent")
        parent.rmdir()
    return {}


def _mountpoints() -> set[str]:
    result = set()
    for line in pathlib.Path("/proc/self/mountinfo").read_text().splitlines():
        fields = line.split()
        if len(fields) > 4:
            point = fields[4]
            for sequence, character in ((r"\040", " "), (r"\011", "\t"),
                                        (r"\012", "\n"), (r"\134", "\\")):
                point = point.replace(sequence, character)
            result.add(point)
    return result


def workspace_bind_probe(destination: pathlib.Path, home: pathlib.Path,
                         source: pathlib.Path, uid: int, gid: int) -> int:
    target_info = os.stat(destination, follow_symlinks=False)
    try:
        os.stat(home)
        home_hidden = False
    except OSError as error:
        home_hidden = error.errno in (errno.EACCES, errno.EPERM, errno.ENOENT)
    identity = {"uid": os.getuid(), "euid": os.geteuid(), "gid": os.getgid(),
                "egid": os.getegid(), "groups": os.getgroups()}
    evidence = {
        "source": {"path": str(source)},
        "target": {"device": target_info.st_dev, "inode": target_info.st_ino,
                   "uid": target_info.st_uid, "gid": target_info.st_gid},
        "exact_destination_mountpoint": str(destination) in _mountpoints(),
        "unrelated_home_hidden": home_hidden,
        "service_identity_matches": identity["uid"] == uid and identity["euid"] == uid
        and identity["gid"] == gid and identity["egid"] == gid,
    }
    print("WORKSPACE_FILE_BIND_PROBE " + json.dumps(
        {"identity": identity, "evidence": evidence}, sort_keys=True), flush=True)
    valid = evidence["exact_destination_mountpoint"] and evidence["service_identity_matches"]
    if not valid:
        return 43
    time.sleep(90)
    return 0


def workspace_bind_reproduction_probe(
        target: pathlib.Path, marker_name: str, source_device: int, source_inode: int,
        marker: str, home: pathlib.Path, uid: int, gid: int) -> int:
    identity = {"uid": os.getuid(), "euid": os.geteuid(), "gid": os.getgid(),
                "egid": os.getegid(), "groups": os.getgroups()}
    try:
        os.stat(home)
        home_hidden = False
    except OSError as error:
        home_hidden = error.errno in (errno.EACCES, errno.EPERM, errno.ENOENT)
    target_info = os.stat(target, follow_symlinks=False)
    item = target / marker_name
    exact = str(target) in _mountpoints()
    evidence = {
        "device": target_info.st_dev, "inode": target_info.st_ino,
        "uid": target_info.st_uid, "gid": target_info.st_gid,
        "mode": target_info.st_mode & 0o777, "exact_mountpoint": exact,
        "marker_matches": item.read_bytes() == marker.encode(),
        "unrelated_home_hidden": home_hidden,
        "identity_matches": identity["uid"] == uid and identity["euid"] == uid
        and identity["gid"] == gid and identity["egid"] == gid,
    }
    print("WORKSPACE_BIND_REPRO_IDENTITY " + json.dumps(identity, sort_keys=True), flush=True)
    print("WORKSPACE_BIND_REPRO_TARGET " + json.dumps(evidence, sort_keys=True), flush=True)
    time.sleep(1.5)
    valid = ((target_info.st_dev, target_info.st_ino) == (source_device, source_inode)
             and exact and evidence["marker_matches"] and home_hidden
             and evidence["identity_matches"])
    return 0 if valid else 43


def _facts(info: os.stat_result) -> dict[str, int]:
    return {
        "device": info.st_dev, "inode": info.st_ino, "uid": info.st_uid,
        "gid": info.st_gid, "mode": stat.S_IMODE(info.st_mode),
    }


def _validate_parent(info: os.stat_result, *, owner_uid: int, group_gid: int) -> None:
    if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid != owner_uid or info.st_gid != group_gid
            or stat.S_IMODE(info.st_mode) != 0o750):
        raise RuntimeError("diagnostic lock fixture parent identity or metadata changed")


def _validate_lock(info: os.stat_result, *, owner_uid: int, group_gid: int) -> None:
    if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid != owner_uid or info.st_gid != group_gid
            or stat.S_IMODE(info.st_mode) != 0o660 or info.st_nlink != 1
            or info.st_size != 0):
        raise RuntimeError("diagnostic lock fixture file is unsafe or changed")


def diagnostic_lock_fixture(
        action: str, *, parent: pathlib.Path, group_gid: int, owner_uid: int,
        expected: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Create or remove one exact empty lock fixture with identity-safe rollback."""
    if (action not in ("create", "cleanup") or not parent.is_absolute()
            or ".." in parent.parts):
        raise ValueError("invalid diagnostic lock fixture request")
    name = "code-update.lock"
    if action == "create":
        if parent.exists() or parent.is_symlink():
            raise RuntimeError("preserving pre-existing diagnostic lock fixture path")
        os.mkdir(parent, 0o750)
        parent_created = os.lstat(parent)
        lock_created = False
        lock_identity: os.stat_result | None = None
        try:
            os.chown(parent, owner_uid, group_gid, follow_symlinks=False)
            os.chmod(parent, 0o750, follow_symlinks=False)
            parent_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                parent_info = os.fstat(parent_fd)
                _validate_parent(parent_info, owner_uid=owner_uid, group_gid=group_gid)
                lock_fd = os.open(
                    name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                    0o660, dir_fd=parent_fd)
                lock_created = True
                try:
                    lock_identity = os.fstat(lock_fd)
                    os.fchown(lock_fd, owner_uid, group_gid)
                    os.fchmod(lock_fd, 0o660)
                    lock_info = os.fstat(lock_fd)
                    _validate_lock(lock_info, owner_uid=owner_uid, group_gid=group_gid)
                    return {"parent": _facts(parent_info), "lock": _facts(lock_info)}
                finally:
                    os.close(lock_fd)
            finally:
                os.close(parent_fd)
        except BaseException:
            try:
                current_parent = os.lstat(parent)
                created_facts = _facts(parent_created)
                configured_facts = {
                    **created_facts, "uid": owner_uid, "gid": group_gid, "mode": 0o750,
                }
                if (stat.S_ISDIR(current_parent.st_mode) and not stat.S_ISLNK(current_parent.st_mode)
                        and (current_parent.st_dev, current_parent.st_ino)
                        == (parent_created.st_dev, parent_created.st_ino)
                        and _facts(current_parent) in (created_facts, configured_facts)):
                    fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                    try:
                        if lock_created and lock_identity is not None:
                            try:
                                current = os.stat(name, dir_fd=fd, follow_symlinks=False)
                                if ((current.st_dev, current.st_ino)
                                        == (lock_identity.st_dev, lock_identity.st_ino)
                                        and stat.S_ISREG(current.st_mode) and current.st_nlink == 1
                                        and current.st_size == 0 and current.st_uid == owner_uid
                                        and current.st_gid == group_gid
                                        and stat.S_IMODE(current.st_mode) == 0o660):
                                    os.unlink(name, dir_fd=fd)
                            except FileNotFoundError:
                                pass
                    finally:
                        os.close(fd)
                    if not any(parent.iterdir()):
                        os.rmdir(parent)
            except OSError:
                pass
            raise

    if not isinstance(expected, Mapping) or set(expected) != {"parent", "lock"}:
        raise ValueError("diagnostic lock fixture identity record is malformed")
    parent_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        parent_info = os.fstat(parent_fd)
        _validate_parent(parent_info, owner_uid=owner_uid, group_gid=group_gid)
        if _facts(parent_info) != expected["parent"]:
            raise RuntimeError("diagnostic lock fixture parent identity mismatch")
        if os.listdir(parent_fd) != [name]:
            raise RuntimeError("preserving unexpected diagnostic lock fixture contents")
        lock_fd = os.open(name, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent_fd)
        try:
            lock_info = os.fstat(lock_fd)
            _validate_lock(lock_info, owner_uid=owner_uid, group_gid=group_gid)
            if _facts(lock_info) != expected["lock"]:
                raise RuntimeError("diagnostic lock fixture file identity mismatch")
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise RuntimeError("diagnostic code-update lock is still held") from error
            current = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
            if _facts(current) != expected["lock"]:
                raise RuntimeError("diagnostic lock fixture changed before unlink")
            os.unlink(name, dir_fd=parent_fd)
        finally:
            os.close(lock_fd)
        if os.listdir(parent_fd):
            raise RuntimeError("preserving unexpected diagnostic lock fixture contents")
    finally:
        os.close(parent_fd)
    current_parent = os.lstat(parent)
    if _facts(current_parent) != expected["parent"]:
        raise RuntimeError("diagnostic lock fixture parent changed before removal")
    os.rmdir(parent)
    return {}


def _read_request() -> dict[str, object]:
    payload = sys.stdin.buffer.read(MAX_REQUEST_BYTES + 1)
    if len(payload) > MAX_REQUEST_BYTES:
        raise ValueError("system-unit helper request exceeds its bound")
    request = json.loads(payload)
    if type(request) is not dict:
        raise ValueError("system-unit helper request must be an object")
    return request


def main(arguments: list[str]) -> int:
    try:
        if arguments and arguments[0] == "workspace-bind-probe" and len(arguments) == 6:
            _operation, destination, home, source, uid, gid = arguments
            return workspace_bind_probe(
                pathlib.Path(destination), pathlib.Path(home), pathlib.Path(source),
                int(uid), int(gid))
        if arguments and arguments[0] == "workspace-bind-reproduction" and len(arguments) == 9:
            (_operation, target, marker_name, device, inode, marker, home, uid, gid) = arguments
            return workspace_bind_reproduction_probe(
                pathlib.Path(target), marker_name, int(device), int(inode), marker,
                pathlib.Path(home), int(uid), int(gid))
        request = _read_request()
        if arguments == ["path-metadata"]:
            target = request.get("path")
            if not isinstance(target, str):
                raise ValueError("path metadata request is malformed")
            result: object = path_metadata(target)
        elif arguments == ["path-lstat"]:
            target = request.get("path")
            if not isinstance(target, str):
                raise ValueError("protected path request is malformed")
            result = protected_path_lstat(target)
            if result is None:
                return 3
        elif arguments == ["paths-lstat"]:
            targets = request.get("paths")
            if (type(targets) is not list or not 1 <= len(targets) <= 64
                    or any(not isinstance(target, str) for target in targets)
                    or len(set(targets)) != len(targets)):
                raise ValueError("protected paths request is malformed")
            result = {target: protected_path_lstat(target) for target in targets}
        elif arguments == ["protected-read"]:
            target, limit = request.get("path"), request.get("limit")
            if not isinstance(target, str) or type(limit) is not int:
                raise ValueError("protected read request is malformed")
            sys.stdout.buffer.write(protected_file_bytes(target, limit))
            return 0
        elif arguments == ["protected-identities"]:
            targets, limit = request.get("paths"), request.get("limit")
            result = protected_file_identities(targets, limit)
        elif arguments == ["write-units"]:
            write_systemd_units(request)
            result = {"status": "installed"}
        elif arguments == ["remove-units"]:
            remove_systemd_units(request)
            result = {"status": "removed"}
        elif arguments == ["runtime-cleanup"]:
            root, expected, remove = (request.get("root"), request.get("expected"),
                                      request.get("remove"))
            if (not isinstance(root, str) or not isinstance(expected, dict)
                    or type(remove) is not bool):
                raise ValueError("runtime cleanup request is malformed")
            runtime_directory_cleanup(pathlib.Path(root), expected, remove=remove)
            result = {"status": "removed" if remove else "verified"}
        elif arguments == ["runtime-root-fixture"]:
            action, root = request.get("action"), request.get("root")
            uid, gid, ancestry = (request.get("expected_uid"), request.get("expected_gid"),
                                  request.get("protected_ancestry"))
            expected = request.get("expected")
            if (not isinstance(action, str) or not isinstance(root, str)
                    or type(uid) is not int or type(gid) is not int
                    or not isinstance(ancestry, list)
                    or any(not isinstance(path, str) for path in ancestry)):
                raise ValueError("runtime-root fixture request is malformed")
            result = diagnostic_runtime_root_fixture(
                action, root=pathlib.Path(root), expected_uid=uid, expected_gid=gid,
                protected_ancestry=tuple(pathlib.Path(path) for path in ancestry),
                expected=expected if isinstance(expected, dict) else None)
        elif arguments == ["lock-fixture"]:
            action = request.get("action")
            expected = request.get("expected")
            group_gid = grp.getgrnam("lm-vm-control").gr_gid
            result = diagnostic_lock_fixture(
                action, parent=DIAGNOSTIC_PARENT, group_gid=group_gid,
                owner_uid=0, expected=expected if isinstance(expected, dict) else None)
        else:
            raise ValueError("unknown fixed system-unit helper operation")
        if result:
            print(json.dumps(result, sort_keys=True, separators=(",", ":")))
        return 0
    except (OSError, RuntimeError, ValueError, TypeError) as error:
        print(str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

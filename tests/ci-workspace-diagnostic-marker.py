#!/usr/bin/env python3
"""Create/remove the owner marker for the protected manual workspace diagnostic."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import pwd
import re
import stat
import sys
import time

PROFILE = "ci-profile"
PURPOSE = "workspace-proc-mount-mechanism-reproducer"
MARKER_NAME = "disposable-host-marker.json"
VM_NAME_RE = re.compile(r"[A-Za-z0-9_.-]{1,80}\Z")
OUTPUT_KEYS = ("device", "inode", "sha256", "expires_unix")


class Refused(RuntimeError):
    """Fail closed when manual workflow marker state is not exact."""


def _require_opt_in(vm_name: str) -> int:
    if (os.geteuid() == 0 or os.getuid() != os.geteuid()
            or os.environ.get("GITHUB_EVENT_NAME") != "workflow_dispatch"
            or os.environ.get("GITHUB_REF") != "refs/heads/main"
            or os.environ.get("LM_WORKSPACE_DIAGNOSTIC_AUTHORIZED") != "yes"
            or VM_NAME_RE.fullmatch(vm_name) is None):
        raise Refused("manual diagnostic marker authorization or VM name is invalid")
    return os.getuid()


def _owner_home(owner_uid: int) -> pathlib.Path:
    try:
        home = pathlib.Path(pwd.getpwuid(owner_uid).pw_dir)
    except (KeyError, OSError) as error:
        raise Refused("profile owner home is unavailable") from error
    if not home.is_absolute() or ".." in home.parts:
        raise Refused("profile owner home is not canonical")
    return home


def _check_directory(path: pathlib.Path, owner_uid: int, *, create: bool = False,
                     exact_private: bool = False) -> None:
    if create:
        try:
            path.mkdir(mode=0o700)
        except FileExistsError:
            pass
    try:
        info = os.lstat(path)
    except OSError as error:
        raise Refused("owner marker directory is unavailable") from error
    sticky_root = info.st_uid == 0 and bool(info.st_mode & stat.S_ISVTX)
    writable_by_others = bool(info.st_mode & (stat.S_IWGRP | stat.S_IWOTH))
    if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid not in (0, owner_uid)
            or writable_by_others and not sticky_root
            or exact_private and (info.st_uid != owner_uid
                                 or stat.S_IMODE(info.st_mode) != 0o700)):
        raise Refused("owner marker directory identity or permissions are unsafe")


def _open_marker_directory(owner_uid: int, *, create: bool) -> int:
    home = _owner_home(owner_uid)
    cursor = pathlib.Path(home.anchor)
    for part in home.relative_to(cursor).parts:
        cursor /= part
        _check_directory(cursor, owner_uid)
    config = home / ".config"
    marker_parent = config / "little-mester-vm"
    _check_directory(config, owner_uid, create=create)
    _check_directory(marker_parent, owner_uid, create=create, exact_private=True)
    try:
        return os.open(marker_parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                       | os.O_CLOEXEC)
    except OSError as error:
        raise Refused("owner marker directory cannot be opened safely") from error


def _write_all(fd: int, payload: bytes) -> None:
    view = memoryview(payload)
    while view:
        count = os.write(fd, view)
        if count <= 0:
            raise Refused("owner marker write made no progress")
        view = view[count:]


def _marker_bytes(vm_name: str, expires_unix: int) -> bytes:
    return (json.dumps({
        "schema": 1,
        "vm_name": vm_name,
        "profile": PROFILE,
        "purpose": PURPOSE,
        "expires_unix": expires_unix,
    }, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def _remove_exact(parent_fd: int, *, device: int, inode: int,
                  expected_digest: str, expected_expiry: int,
                  vm_name: str, owner_uid: int) -> None:
    try:
        fd = os.open(MARKER_NAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                     dir_fd=parent_fd)
    except OSError as error:
        raise Refused("owner marker is unavailable for exact cleanup") from error
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner_uid
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                or (info.st_dev, info.st_ino) != (device, inode)
                or info.st_size <= 0 or info.st_size > 4096):
            raise Refused("owner marker identity is not the created file")
        chunks = bytearray()
        while block := os.read(fd, min(1024, 4097 - len(chunks))):
            chunks.extend(block)
            if len(chunks) > 4096:
                raise Refused("owner marker exceeds its fixed size")
        payload = bytes(chunks)
    finally:
        os.close(fd)
    if hashlib.sha256(payload).hexdigest() != expected_digest:
        raise Refused("owner marker digest changed before cleanup")
    try:
        marker = json.loads(payload, object_pairs_hook=_reject_duplicate_pairs)
    except (UnicodeError, json.JSONDecodeError, Refused) as error:
        raise Refused("owner marker is malformed during cleanup") from error
    if (type(marker) is not dict
            or set(marker) != {"schema", "vm_name", "profile", "purpose", "expires_unix"}
            or marker != {"schema": 1, "vm_name": vm_name, "profile": PROFILE,
                          "purpose": PURPOSE, "expires_unix": expected_expiry}):
        raise Refused("owner marker fields changed before cleanup")
    try:
        current = os.stat(MARKER_NAME, dir_fd=parent_fd, follow_symlinks=False)
    except OSError as error:
        raise Refused("owner marker disappeared before cleanup") from error
    if (not stat.S_ISREG(current.st_mode) or current.st_uid != owner_uid
            or stat.S_IMODE(current.st_mode) != 0o600 or current.st_nlink != 1
            or (current.st_dev, current.st_ino) != (device, inode)):
        raise Refused("owner marker changed before cleanup")
    os.unlink(MARKER_NAME, dir_fd=parent_fd)
    os.fsync(parent_fd)


def _reject_duplicate_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise Refused("duplicate owner marker fields")
        result[key] = value
    return result


def _append_github_outputs(values: dict[str, object], owner_uid: int) -> None:
    path = pathlib.Path(os.environ.get("GITHUB_OUTPUT", ""))
    if not path.is_absolute():
        raise Refused("GitHub step output path is unavailable")
    try:
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as error:
        raise Refused("GitHub step output file cannot be opened safely") from error
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner_uid
                or info.st_nlink != 1):
            raise Refused("GitHub step output file has unsafe metadata")
        payload = "".join(f"{key}={values[key]}\n" for key in OUTPUT_KEYS).encode("ascii")
        _write_all(fd, payload)
        os.fsync(fd)
    finally:
        os.close(fd)


def create(vm_name: str) -> dict[str, object]:
    owner_uid = _require_opt_in(vm_name)
    parent_fd = _open_marker_directory(owner_uid, create=True)
    fd = -1
    identity = None
    try:
        expires_unix = int(time.time()) + 4 * 60 * 60
        payload = _marker_bytes(vm_name, expires_unix)
        fd = os.open(MARKER_NAME, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                     | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=parent_fd)
        info = os.fstat(fd)
        identity = (info.st_dev, info.st_ino)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner_uid
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            raise Refused("new owner marker has unsafe metadata")
        _write_all(fd, payload)
        os.fsync(fd)
        current = os.stat(MARKER_NAME, dir_fd=parent_fd, follow_symlinks=False)
        if ((current.st_dev, current.st_ino) != identity
                or current.st_uid != owner_uid or stat.S_IMODE(current.st_mode) != 0o600
                or current.st_nlink != 1 or current.st_size != len(payload)):
            raise Refused("owner marker changed while being written")
        result = {
            "device": info.st_dev,
            "inode": info.st_ino,
            "sha256": hashlib.sha256(payload).hexdigest(),
            "expires_unix": expires_unix,
        }
        try:
            _append_github_outputs(result, owner_uid)
        except BaseException:
            _remove_exact(parent_fd, device=info.st_dev, inode=info.st_ino,
                          expected_digest=result["sha256"],
                          expected_expiry=expires_unix, vm_name=vm_name,
                          owner_uid=owner_uid)
            raise
        return result
    except FileExistsError as error:
        raise Refused("an existing owner marker is preserved") from error
    except BaseException:
        if fd >= 0 and identity is not None:
            try:
                current = os.stat(MARKER_NAME, dir_fd=parent_fd, follow_symlinks=False)
                if (current.st_dev, current.st_ino) == identity:
                    os.unlink(MARKER_NAME, dir_fd=parent_fd)
                    os.fsync(parent_fd)
            except OSError:
                pass
        raise
    finally:
        if fd >= 0:
            os.close(fd)
        os.close(parent_fd)


def remove(vm_name: str, *, device: int, inode: int, digest: str,
           expires_unix: int) -> None:
    owner_uid = _require_opt_in(vm_name)
    if (type(device) is not int or device < 0 or type(inode) is not int or inode <= 0
            or type(expires_unix) is not int or expires_unix <= 0
            or re.fullmatch(r"[0-9a-f]{64}", digest) is None):
        raise Refused("owner marker cleanup identity is malformed")
    parent_fd = _open_marker_directory(owner_uid, create=False)
    try:
        _remove_exact(parent_fd, device=device, inode=inode,
                      expected_digest=digest, expected_expiry=expires_unix,
                      vm_name=vm_name, owner_uid=owner_uid)
    finally:
        os.close(parent_fd)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="operation", required=True)
    create_parser = subparsers.add_parser("create")
    create_parser.add_argument("vm_name")
    remove_parser = subparsers.add_parser("remove")
    remove_parser.add_argument("vm_name")
    remove_parser.add_argument("device", type=int)
    remove_parser.add_argument("inode", type=int)
    remove_parser.add_argument("sha256")
    remove_parser.add_argument("expires_unix", type=int)
    args = parser.parse_args(argv)
    try:
        if args.operation == "create":
            create(args.vm_name)
        else:
            remove(args.vm_name, device=args.device, inode=args.inode,
                   digest=args.sha256, expires_unix=args.expires_unix)
        return 0
    except (OSError, Refused, ValueError) as error:
        print(f"workspace diagnostic marker {args.operation} failed: {error}",
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

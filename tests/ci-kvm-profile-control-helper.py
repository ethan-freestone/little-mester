#!/usr/bin/env python3
"""Fixed data-only helper for protected profile-qualification host reads."""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import stat
import sys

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


def _read_request() -> dict[str, object]:
    payload = sys.stdin.buffer.read(MAX_REQUEST_BYTES + 1)
    if len(payload) > MAX_REQUEST_BYTES:
        raise ValueError("profile-control helper request exceeds its bound")
    request = json.loads(payload)
    if type(request) is not dict:
        raise ValueError("profile-control helper request must be an object")
    return request


def main(arguments: list[str]) -> int:
    try:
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
        else:
            raise ValueError("unknown fixed profile-control helper operation")
        if result:
            print(json.dumps(result, sort_keys=True, separators=(",", ":")))
        return 0
    except (OSError, RuntimeError, ValueError, TypeError) as error:
        print(str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

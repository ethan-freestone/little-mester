#!/usr/bin/python3
"""Static setup/cleanup fixture for named-profile interactive shell readiness."""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import pathlib
import re
import select
import signal
import stat
import subprocess
import sys
import time

TOKEN_RE = re.compile(r"[a-f0-9]{32}\Z")
MAX_SIZE = 65536
NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
CLOEXEC = getattr(os, "O_CLOEXEC", 0)
lease_break_requested = False


def lease_break(_signum: int, _frame) -> None:
    global lease_break_requested
    lease_break_requested = True


def target_paths(token: str) -> tuple[pathlib.Path, pathlib.Path, pathlib.Path, bytes]:
    home = pathlib.Path(os.path.expanduser("~"))
    target = home / ".bashrc"
    backup = home / (".bashrc.lm-profile-" + token + ".bak")
    metadata = home / (".bashrc.lm-profile-" + token + ".meta")
    marker = (b"\n# little-mester ephemeral interactive readiness\n"
              b"case $- in *i*) printf '\\n%s\\n' 'LM_PROFILE_SHELL_READY_"
              + token.encode("ascii") + b"' ;; esac\n")
    return target, backup, metadata, marker


def ensure_regular_owner_file(info: os.stat_result) -> None:
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
            or info.st_nlink != 1 or info.st_size > MAX_SIZE):
        raise RuntimeError("unsafe or oversized shell init file")


def read_fd(fd: int, size: int) -> bytes:
    chunks = bytearray()
    offset = 0
    while offset < size:
        block = os.pread(fd, min(8192, size - offset), offset)
        if not block:
            break
        chunks.extend(block)
        offset += len(block)
    if offset != size:
        raise RuntimeError("shell init file changed while being read")
    return bytes(chunks)


def read_private(path: pathlib.Path, limit: int = MAX_SIZE) -> tuple[bytes, os.stat_result]:
    fd = os.open(path, os.O_RDONLY | NOFOLLOW | CLOEXEC)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                or info.st_size > limit):
            raise RuntimeError("private shell-init recovery file has unsafe metadata")
        return read_fd(fd, info.st_size), info
    finally:
        os.close(fd)


def write_private(path: pathlib.Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | NOFOLLOW | CLOEXEC, 0o600)
    try:
        view = memoryview(data)
        while view:
            count = os.write(fd, view)
            if count <= 0:
                raise RuntimeError("private shell-init write made no progress")
            view = view[count:]
        os.fchmod(fd, 0o600)
        os.fsync(fd)
    finally:
        os.close(fd)


def write_private_json(path: pathlib.Path, value: dict[str, object]) -> None:
    payload = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")
    write_private(path, payload)


def path_is_same_file(target: pathlib.Path, info: os.stat_result) -> bool:
    try:
        current = os.stat(target, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return (stat.S_ISREG(current.st_mode)
            and (current.st_dev, current.st_ino) == (info.st_dev, info.st_ino))


def sync_home(home: pathlib.Path) -> None:
    fd = os.open(home, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def acquire_write_lease(fd: int) -> object:
    global lease_break_requested
    previous_handler = signal.getsignal(signal.SIGIO)
    signal.signal(signal.SIGIO, lease_break)
    lease_break_requested = False
    try:
        fcntl.fcntl(fd, fcntl.F_SETOWN, os.getpid())
        fcntl.fcntl(fd, fcntl.F_SETLEASE, fcntl.F_WRLCK)
    except OSError as error:
        signal.signal(signal.SIGIO, previous_handler)
        raise RuntimeError(
            "kernel write lease unavailable; refusing an unsafe shell-init edit") from error
    return previous_handler


def release_write_lease(fd: int, previous_handler: object) -> None:
    try:
        fcntl.fcntl(fd, fcntl.F_SETLEASE, fcntl.F_UNLCK)
    finally:
        signal.signal(signal.SIGIO, previous_handler)


def ensure_write_lease(fd: int) -> None:
    if (lease_break_requested
            or fcntl.fcntl(fd, fcntl.F_GETLEASE) != fcntl.F_WRLCK):
        raise RuntimeError(
            "concurrent shell-init writer requested access; retaining recovery data")


def setup(token: str) -> None:
    target, backup, metadata_path, marker = target_paths(token)
    home = target.parent
    if any(os.path.lexists(path) for path in (backup, metadata_path)):
        raise RuntimeError("shell init fixture token already has state")
    try:
        fd = os.open(target, os.O_RDWR | NOFOLLOW | CLOEXEC)
    except FileNotFoundError as error:
        raise RuntimeError(
            "refusing to create a missing .bashrc; readiness requires an existing owner-writable file") from error

    previous_handler = None
    try:
        previous_handler = acquire_write_lease(fd)
        info = os.fstat(fd)
        ensure_regular_owner_file(info)
        if not info.st_mode & 0o200:
            raise RuntimeError(".bashrc must be owner-writable")
        original = read_fd(fd, info.st_size)
        write_private(backup, original)
        write_private_json(metadata_path, {
            "kind": "existing", "dev": info.st_dev, "ino": info.st_ino,
            "size": info.st_size, "uid": info.st_uid, "gid": info.st_gid,
            "mode": stat.S_IMODE(info.st_mode), "atime_ns": info.st_atime_ns,
            "mtime_ns": info.st_mtime_ns,
        })
        current = os.fstat(fd)
        identity = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
                    info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode))
        latest_identity = (current.st_dev, current.st_ino, current.st_size,
                           current.st_mtime_ns, current.st_uid, current.st_gid,
                           stat.S_IMODE(current.st_mode))
        if latest_identity != identity or not path_is_same_file(target, info):
            raise RuntimeError(".bashrc changed during readiness fixture setup")
        ensure_write_lease(fd)
        os.lseek(fd, 0, os.SEEK_END)
        view = memoryview(marker)
        while view:
            count = os.write(fd, view)
            if count <= 0:
                raise RuntimeError("shell init marker append made no progress")
            view = view[count:]
        os.fsync(fd)
        if not path_is_same_file(target, info):
            raise RuntimeError(".bashrc inode changed during marker append")
    finally:
        if previous_handler is not None:
            release_write_lease(fd, previous_handler)
        os.close(fd)
    sync_home(home)


def test_append_writer(target: pathlib.Path, encoded: str) -> int:
    """Static data-only child used by the exact write-lease contention test."""
    try:
        payload = bytes.fromhex(encoded)
    except ValueError:
        return 2
    if not payload or len(payload) > MAX_SIZE:
        return 2
    os.write(1, b"attempting\n")
    fd = os.open(target, os.O_WRONLY | os.O_APPEND | NOFOLLOW | CLOEXEC)
    try:
        view = memoryview(payload)
        while view:
            count = os.write(fd, view)
            if count <= 0:
                return 3
            view = view[count:]
        os.fsync(fd)
    finally:
        os.close(fd)
    return 0


def start_test_append_writer(target: pathlib.Path, encoded: str) -> subprocess.Popen:
    return subprocess.Popen(
        ["/usr/bin/python3", "-I", str(pathlib.Path(__file__).resolve()),
         "--test-append", str(target), encoded],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        close_fds=True, start_new_session=True)


def wait_for_test_lease_break(writer: subprocess.Popen) -> None:
    if writer.stdout is None or writer.stdout.readline() != b"attempting\n":
        raise RuntimeError("concurrent writer did not start")
    deadline = time.monotonic() + 3
    while not lease_break_requested:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError("writer did not contend on the active lease")
        try:
            select.select([], [], [], remaining)
        except InterruptedError:
            pass
    if writer.poll() is not None:
        raise RuntimeError("contending writer was not blocked by the lease")


def cleanup(token: str, test_contention_hex: str | None = None) -> None:
    target, backup, metadata_path, marker = target_paths(token)
    home = target.parent
    writer = None
    if os.path.lexists(metadata_path):
        metadata_bytes, _ = read_private(metadata_path, 4096)
        metadata = json.loads(metadata_bytes.decode("ascii"))
        required = {"kind", "dev", "ino", "size", "uid", "gid", "mode",
                    "atime_ns", "mtime_ns"}
        numeric = ("dev", "ino", "size", "uid", "gid", "mode", "atime_ns", "mtime_ns")
        if (not isinstance(metadata, dict) or metadata.get("kind") != "existing"
                or set(metadata) != required
                or any(type(metadata[key]) is not int for key in numeric)):
            raise RuntimeError(
                "shell-init recovery metadata is malformed; retaining recovery data")
        original, _ = read_private(backup)
        if len(original) != metadata["size"]:
            raise RuntimeError(
                "shell-init recovery backup size differs; retaining recovery data")
        fd = os.open(target, os.O_RDWR | NOFOLLOW | CLOEXEC)
        previous_handler = None
        try:
            previous_handler = acquire_write_lease(fd)
            info = os.fstat(fd)
            expected = (metadata["dev"], metadata["ino"], metadata["uid"],
                        metadata["gid"], metadata["mode"], 1)
            actual = (info.st_dev, info.st_ino, info.st_uid, info.st_gid,
                      stat.S_IMODE(info.st_mode), info.st_nlink)
            if actual != expected or not path_is_same_file(target, info):
                raise RuntimeError(
                    ".bashrc inode or metadata changed; retaining recovery data")
            if info.st_size < metadata["size"] or info.st_size > metadata["size"] + len(marker):
                raise RuntimeError(
                    ".bashrc size changed unexpectedly; retaining recovery data")
            current = read_fd(fd, info.st_size)
            suffix = current[metadata["size"]:]
            if current[:metadata["size"]] != original or suffix != marker[:len(suffix)]:
                raise RuntimeError(".bashrc content changed; refusing to truncate it")
            latest = os.fstat(fd)
            latest_data = read_fd(fd, latest.st_size)
            latest_identity = (latest.st_dev, latest.st_ino, latest.st_size,
                               latest.st_uid, latest.st_gid,
                               stat.S_IMODE(latest.st_mode), latest.st_nlink)
            expected_latest = (metadata["dev"], metadata["ino"], info.st_size,
                               metadata["uid"], metadata["gid"], metadata["mode"], 1)
            if (latest_identity != expected_latest or latest_data != current):
                raise RuntimeError(
                    ".bashrc changed during fixture cleanup; retaining recovery data")
            ensure_write_lease(fd)
            if test_contention_hex is not None:
                writer = start_test_append_writer(target, test_contention_hex)
                wait_for_test_lease_break(writer)
            os.ftruncate(fd, metadata["size"])
            os.fsync(fd)
            if read_fd(fd, metadata["size"]) != original:
                raise RuntimeError(
                    ".bashrc restoration did not verify; retaining recovery data")
            os.utime(fd, ns=(metadata["atime_ns"], metadata["mtime_ns"]))
            os.fsync(fd)
            restored = os.fstat(fd)
            restored_identity = (restored.st_dev, restored.st_ino, restored.st_uid,
                                 restored.st_gid, stat.S_IMODE(restored.st_mode),
                                 restored.st_atime_ns, restored.st_mtime_ns)
            expected_restored = (metadata["dev"], metadata["ino"], metadata["uid"],
                                 metadata["gid"], metadata["mode"], metadata["atime_ns"],
                                 metadata["mtime_ns"])
            if (restored.st_size != metadata["size"]
                    or restored_identity != expected_restored
                    or not path_is_same_file(target, restored)):
                raise RuntimeError(
                    ".bashrc metadata restoration did not verify; retaining recovery data")
        finally:
            if previous_handler is not None:
                release_write_lease(fd, previous_handler)
            os.close(fd)

        if writer is not None:
            _stdout, stderr = writer.communicate(timeout=5)
            if writer.returncode != 0:
                raise RuntimeError(
                    "concurrent writer failed: " + stderr.decode("utf-8", "replace"))
            if target.read_bytes() != original + bytes.fromhex(test_contention_hex):
                raise RuntimeError(
                    "concurrent edit was not preserved after lease release")
    elif os.path.lexists(backup):
        raise RuntimeError("shell-init backup has no metadata; retaining recovery data")
    elif test_contention_hex is not None:
        raise RuntimeError("test contention requires an active shell-init recovery state")

    for path in (backup, metadata_path):
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
    sync_home(home)


def main(arguments: list[str]) -> int:
    if len(arguments) == 3 and arguments[0] == "--test-append":
        return test_append_writer(pathlib.Path(arguments[1]), arguments[2])

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--token", required=True)
    parser.add_argument("--operation", required=True, choices=("setup", "cleanup"))
    parser.add_argument("--test-contention-hex", help=argparse.SUPPRESS)
    options = parser.parse_args(arguments)
    if TOKEN_RE.fullmatch(options.token) is None:
        parser.error("--token must be exactly 32 lowercase hexadecimal characters")
    if options.test_contention_hex is not None:
        if options.operation != "cleanup":
            parser.error("test contention is supported only for cleanup")
        try:
            payload = bytes.fromhex(options.test_contention_hex)
        except ValueError:
            parser.error("test contention data must be hexadecimal")
        if not payload or len(payload) > MAX_SIZE:
            parser.error("test contention data is outside its fixed size bound")
    if options.operation == "setup":
        setup(options.token)
    else:
        cleanup(options.token, options.test_contention_hex)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except (OSError, RuntimeError, ValueError, json.JSONDecodeError) as error:
        print(f"profile shell readiness fixture: {error}", file=sys.stderr)
        raise SystemExit(1)

#!/usr/bin/python3
"""Static remote commands for local OpenSSH noninteractive exec regression."""

from __future__ import annotations

import json
import errno
import os
import pathlib
import re
import signal
import stat
import subprocess
import sys
import time


RECORD_FIELDS = frozenset({"pid", "ppid", "pgid", "sid", "starttime"})
RECORD_LIMIT = 1024


def checked_record_path(value: str) -> pathlib.Path:
    path = pathlib.Path(value)
    if (not path.is_absolute() or len(value.encode("utf-8", errors="strict")) > 4096
            or any(character in value for character in ("\0", "\r", "\n"))
            or any(part in (".", "..") for part in path.parts)
            or re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", path.name) is None):
        raise ValueError("timeout fixture record path is invalid")
    return path


def process_identity(pid: int) -> dict[str, int | str] | None:
    try:
        fields = pathlib.Path(f"/proc/{pid}/stat").read_text(
            encoding="ascii").rsplit(")", 1)[1].strip().split()
        return {"pid": pid, "state": fields[0], "ppid": int(fields[1]),
                "pgid": int(fields[2]), "sid": int(fields[3]),
                "starttime": int(fields[19])}
    except FileNotFoundError:
        return None
    except OSError as error:
        if error.errno in (errno.ENOENT, errno.ESRCH):
            return None
        raise
    except (IndexError, ValueError) as error:
        raise RuntimeError("timeout fixture process identity is malformed") from error


def process_is_active(record: dict[str, int], current: dict[str, int | str] | None) -> bool:
    return (current is not None and current["starttime"] == record["starttime"]
            and current["pgid"] == record["pgid"] and current["sid"] == record["sid"]
            and current["state"] != "Z")


def save_process_record(path: pathlib.Path) -> None:
    current = process_identity(os.getpid())
    if current is None:
        raise RuntimeError("timeout fixture process identity is unavailable")
    payload = json.dumps({key: int(current[key]) for key in RECORD_FIELDS},
                         sort_keys=True, separators=(",", ":")).encode("ascii")
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        os.fchmod(descriptor, 0o600)
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                or len(payload) > RECORD_LIMIT):
            raise RuntimeError("timeout fixture record metadata is unsafe")
        view = memoryview(payload)
        while view:
            count = os.write(descriptor, view)
            if count <= 0:
                raise OSError("timeout fixture record write made no progress")
            view = view[count:]
    finally:
        os.close(descriptor)


def stop_setup_child(child: subprocess.Popen | None) -> None:
    """Boundedly stop and reap a child when timeout-fixture setup does not finish."""
    if child is None or child.poll() is not None:
        return
    try:
        child.terminate()
    except ProcessLookupError:
        pass
    try:
        child.wait(timeout=0.25)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        child.kill()
    except ProcessLookupError:
        pass
    try:
        child.wait(timeout=1.0)
    except subprocess.TimeoutExpired as error:
        raise RuntimeError("timeout fixture setup child could not be reaped") from error


def read_process_record(path: pathlib.Path) -> tuple[dict[str, int] | None,
                                                       tuple[int, int] | None, str | None]:
    try:
        before = os.lstat(path)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.getuid()
                or stat.S_IMODE(before.st_mode) != 0o600 or before.st_nlink != 1
                or before.st_size > RECORD_LIMIT):
            return None, None, "unsafe-metadata"
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            opened = os.fstat(descriptor)
            if ((opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino)
                    or not stat.S_ISREG(opened.st_mode) or opened.st_uid != os.getuid()
                    or stat.S_IMODE(opened.st_mode) != 0o600 or opened.st_nlink != 1
                    or opened.st_size > RECORD_LIMIT):
                return None, None, "changed-metadata"
            raw = os.read(descriptor, RECORD_LIMIT + 1)
        finally:
            os.close(descriptor)
        record = json.loads(raw)
    except FileNotFoundError:
        return None, None, "missing"
    except (OSError, UnicodeError, json.JSONDecodeError):
        return None, None, "unreadable"
    if (len(raw) != before.st_size or len(raw) > RECORD_LIMIT
            or type(record) is not dict or set(record) != RECORD_FIELDS
            or any(type(record.get(key)) is not int for key in RECORD_FIELDS)
            or record["pid"] <= 1 or record["ppid"] <= 0 or record["pgid"] <= 1
            or record["sid"] <= 1 or record["starttime"] <= 0):
        return None, None, "invalid-identity"
    return record, (before.st_dev, before.st_ino), None


def kill_verified_process(record: dict[str, int]) -> str:
    """Kill only the exact recorded process via pidfd; never signal a reused PID/PGID."""
    current = process_identity(record["pid"])
    if not process_is_active(record, current):
        return "not-active"
    if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
        return "pidfd-unavailable"
    try:
        pidfd = os.pidfd_open(record["pid"], 0)
    except (ProcessLookupError, OSError):
        return "identity-changed"
    try:
        current = process_identity(record["pid"])
        if not process_is_active(record, current):
            return "identity-changed"
        signal.pidfd_send_signal(pidfd, signal.SIGKILL)
        return "signaled"
    except (ProcessLookupError, OSError):
        return "identity-changed"
    finally:
        os.close(pidfd)


def inspect_timeout_records(base: pathlib.Path) -> int:
    paths = (base, pathlib.Path(str(base) + ".child"))
    records = []
    inodes = []
    errors = []
    for path in paths:
        record, inode, error = read_process_record(path)
        records.append(record)
        inodes.append(inode)
        if error is not None:
            errors.append(f"{path.name}:{error}")
    if (all(records) and len({record["pid"] for record in records}) != len(records)):
        errors.append("duplicate-pid")

    deadline = time.monotonic() + 4.0
    while (time.monotonic() < deadline and all(records)
           and any(process_is_active(record, process_identity(record["pid"]))
                   for record in records)):
        time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))
    before = [process_identity(record["pid"]) if record else None for record in records]
    cleanup_signals = []
    for record, current in zip(records, before):
        if record is None or not process_is_active(record, current):
            continue
        result = kill_verified_process(record)
        if result == "signaled":
            cleanup_signals.append(record["pid"])
        elif result == "pidfd-unavailable":
            errors.append("identity-safe-cleanup-unavailable")
        elif result == "identity-changed":
            errors.append("process-identity-changed-before-cleanup")

    cleanup_deadline = time.monotonic() + 1.0
    after = [process_identity(record["pid"]) if record else None for record in records]
    while (time.monotonic() < cleanup_deadline
           and any(process_is_active(record, current)
                   for record, current in zip(records, after) if record)):
        time.sleep(min(0.02, max(0.0, cleanup_deadline - time.monotonic())))
        after = [process_identity(record["pid"]) if record else None for record in records]
    if any(process_is_active(record, current)
           for record, current in zip(records, after) if record):
        errors.append("recorded-process-survived-bounded-cleanup")

    anchors_removed = False
    if all(records) and not errors:
        try:
            for path, inode in zip(paths, inodes):
                current = os.lstat(path)
                if ((current.st_dev, current.st_ino) != inode
                        or not stat.S_ISREG(current.st_mode)
                        or current.st_uid != os.getuid()
                        or stat.S_IMODE(current.st_mode) != 0o600
                        or current.st_nlink != 1):
                    raise RuntimeError("timeout fixture recovery anchor changed")
            for path in paths:
                path.unlink()
            anchors_removed = True
        except (OSError, RuntimeError):
            errors.append("recovery-anchor-cleanup-failed")

    output = {
        "records": records, "before": before, "after": after,
        "cleanup_signals": cleanup_signals,
        "record_errors": errors, "anchors_removed": anchors_removed,
    }
    os.write(1, json.dumps(output, separators=(",", ":")).encode("ascii") + b"\n")
    return 0


def main(arguments: list[str]) -> int:
    if arguments and arguments[0] == "argv":
        payload = json.dumps(arguments[1:], ensure_ascii=False,
                             separators=(",", ":")).encode("utf-8")
        os.write(1, payload)
        return 0
    if arguments == ["stdin"]:
        payload = sys.stdin.buffer.read()
        os.write(1, payload)
        os.write(2, b"guest-stderr\n")
        return 7
    if arguments == ["tty"]:
        value = " ".join(f"{name}={os.isatty(fd)}"
                         for name, fd in (("stdin", 0), ("stdout", 1), ("stderr", 2)))
        os.write(1, (value + "\n").encode("ascii"))
        return 0
    if arguments == ["first"]:
        os.write(1, b"delayed-shell-command-start\n")
        return 0
    if arguments == ["second"]:
        os.write(1, b"second-multiline-line\n")
        return 0
    if arguments == ["bulk"]:
        os.write(1, b"0" * 7999 + b"1")
        return 0
    if arguments == ["nonzero"]:
        os.write(1, b"nonzero-guest-output\n")
        return 7
    if len(arguments) == 2 and arguments[0] == "hang":
        marker = pathlib.Path(arguments[1])
        descriptor = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(descriptor)
        os.write(1, b"timeout-command-started\n")
        time.sleep(30)
        return 0
    if len(arguments) == 2 and arguments[0] == "timeout-resistant":
        marker = checked_record_path(arguments[1])
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        save_process_record(marker)
        while True:
            time.sleep(1)
    if len(arguments) == 2 and arguments[0] == "timeout-parent-exits":
        marker = checked_record_path(arguments[1])
        child_marker = pathlib.Path(str(marker) + ".child")
        # Publish the parent recovery anchor before launching anything that can
        # outlive setup. In particular, O_EXCL failure must not orphan a child.
        save_process_record(marker)
        child = None
        setup_complete = False
        try:
            child = subprocess.Popen(
                [sys.executable, "-I", __file__, "timeout-resistant", str(child_marker)],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, close_fds=True)
            child_deadline = time.monotonic() + 2.0
            while not child_marker.exists() and time.monotonic() < child_deadline:
                time.sleep(0.01)
            if not child_marker.exists():
                return 81
            signal.signal(signal.SIGTERM, lambda _signum, _frame: sys.exit(0))
            print("guest-timeout-started", flush=True)
            setup_complete = True
            while True:
                time.sleep(1)
        finally:
            if not setup_complete:
                stop_setup_child(child)
    if len(arguments) == 2 and arguments[0] == "inspect-timeout":
        return inspect_timeout_records(checked_record_path(arguments[1]))
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

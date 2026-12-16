#!/usr/bin/python3
"""Static remote commands for local OpenSSH noninteractive exec regression."""

from __future__ import annotations

import json
import os
import pathlib
import signal
import subprocess
import sys
import time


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
        marker = pathlib.Path(arguments[1])
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        fields = pathlib.Path("/proc/self/stat").read_text().rsplit(") ", 1)[1].split()
        record = json.dumps({
            "pid": os.getpid(), "ppid": os.getppid(), "pgid": os.getpgrp(),
            "sid": os.getsid(0), "starttime": int(fields[19]),
        }).encode()
        descriptor = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            view = memoryview(record)
            while view:
                count = os.write(descriptor, view)
                if count <= 0:
                    raise OSError("timeout process record write made no progress")
                view = view[count:]
        finally:
            os.close(descriptor)
        while True:
            time.sleep(1)
    if len(arguments) == 2 and arguments[0] == "timeout-parent-exits":
        marker = pathlib.Path(arguments[1])
        child_marker = pathlib.Path(str(marker) + ".child")
        subprocess.Popen(
            [sys.executable, "-I", __file__, "timeout-resistant", str(child_marker)],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, close_fds=True)
        fields = pathlib.Path("/proc/self/stat").read_text().rsplit(") ", 1)[1].split()
        record = json.dumps({
            "pid": os.getpid(), "ppid": os.getppid(), "pgid": os.getpgrp(),
            "sid": os.getsid(0), "starttime": int(fields[19]),
        }).encode()
        descriptor = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            view = memoryview(record)
            while view:
                count = os.write(descriptor, view)
                if count <= 0:
                    raise OSError("timeout process record write made no progress")
                view = view[count:]
        finally:
            os.close(descriptor)
        signal.signal(signal.SIGTERM, lambda _signum, _frame: sys.exit(0))
        print("guest-timeout-started", flush=True)
        while True:
            time.sleep(1)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

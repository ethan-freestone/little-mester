#!/usr/bin/python3
"""Static PTY child that exceeds the shared TUI output budget and then hangs."""

from __future__ import annotations

import os
import pathlib
import signal
import sys
import time


def main(arguments: list[str]) -> int:
    if len(arguments) != 1:
        return 2
    pid_path = pathlib.Path(arguments[0])
    if not pid_path.is_absolute() or any(part in (".", "..") for part in pid_path.parts):
        return 2

    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    descriptor = os.open(
        pid_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
    try:
        os.write(descriptor, str(os.getpid()).encode("ascii"))
    finally:
        os.close(descriptor)

    chunk = b"x" * 4096
    for _ in range(80):
        view = memoryview(chunk)
        while view:
            count = os.write(1, view)
            if count <= 0:
                raise OSError("PTY output fixture made no progress")
            view = view[count:]
    while True:
        time.sleep(1)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

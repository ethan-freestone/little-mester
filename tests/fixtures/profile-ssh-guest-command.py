#!/usr/bin/python3
"""Static remote commands for the local OpenSSH PTY adapter regression."""

from __future__ import annotations

import os
import pathlib
import sys
import time


def main(arguments: list[str]) -> int:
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
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

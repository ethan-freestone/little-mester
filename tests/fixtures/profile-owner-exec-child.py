#!/usr/bin/python3
"""Static child behavior for owner exec pipe and cancellation tests."""

from __future__ import annotations

import argparse
import os
import pathlib
import subprocess
import sys
import time


def read_request_header() -> bytes:
    line = bytearray()
    while len(line) <= 12 * 1024:
        byte = os.read(0, 1)
        if not byte or byte == b"\n":
            return bytes(line) + (b"\n" if byte == b"\n" else b"")
        line.extend(byte)
    raise RuntimeError("owner exec request header exceeded its fixed bound")


def main(arguments: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="operation", required=True)
    copy = subparsers.add_parser("copy-input")
    copy.add_argument("destination", type=pathlib.Path)
    copy.add_argument("byte_count", type=int)
    capture = subparsers.add_parser("capture-header")
    capture.add_argument("destination", type=pathlib.Path)
    spawn = subparsers.add_parser("spawn-descendant")
    spawn.add_argument("pid_file", type=pathlib.Path)
    exit_parser = subparsers.add_parser("exit")
    exit_parser.add_argument("status", type=int)
    exit_parser.add_argument("--delay", type=float, default=0.0)
    pause = subparsers.add_parser("sleep")
    pause.add_argument("seconds", type=float)
    options = parser.parse_args(arguments)

    header = read_request_header()
    if options.operation == "capture-header":
        options.destination.write_bytes(header)
        return 0
    if options.operation == "spawn-descendant":
        child = subprocess.Popen(
            ["/bin/sleep", "30"], stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        options.pid_file.write_text(f"{child.pid}\n", encoding="ascii")
        return 0
    if options.operation == "copy-input":
        if not 0 <= options.byte_count <= 65536:
            return 2
        payload = bytearray()
        while len(payload) < options.byte_count:
            chunk = os.read(0, options.byte_count - len(payload))
            if not chunk:
                return 3
            payload.extend(chunk)
        options.destination.write_bytes(payload)
        return 0
    if options.operation == "exit":
        if not 0 <= options.status <= 255 or not 0 <= options.delay <= 10:
            return 2
        if options.delay:
            time.sleep(options.delay)
        return options.status
    if not 0 < options.seconds <= 60:
        return 2
    time.sleep(options.seconds)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except (OSError, RuntimeError, ValueError) as error:
        print(f"owner exec test child: {error}", file=sys.stderr)
        raise SystemExit(1)

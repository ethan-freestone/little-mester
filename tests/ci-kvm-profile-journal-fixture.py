#!/usr/bin/env python3
"""Emit fixed test data for real bounded journal-collector subprocess tests."""

from __future__ import annotations

import argparse
import pathlib
import sys
import time


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("stdout_file", type=pathlib.Path)
    parser.add_argument("stderr_file", type=pathlib.Path)
    parser.add_argument("exit_code", type=int)
    parser.add_argument("sleep_seconds", type=float)
    arguments = parser.parse_args()
    if not 0 <= arguments.exit_code <= 255 or arguments.sleep_seconds < 0:
        return 2

    sys.stdout.buffer.write(arguments.stdout_file.read_bytes())
    sys.stdout.buffer.flush()
    sys.stderr.buffer.write(arguments.stderr_file.read_bytes())
    sys.stderr.buffer.flush()
    if arguments.sleep_seconds:
        time.sleep(arguments.sleep_seconds)
    return arguments.exit_code


if __name__ == "__main__":
    raise SystemExit(main())

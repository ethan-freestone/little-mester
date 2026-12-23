#!/usr/bin/python3
"""Static child for owner exec process-group cancellation integration tests."""

from __future__ import annotations

import argparse
import os
import pathlib
import signal
import sys
import time


def terminate(_signum: int, _frame) -> None:
    raise SystemExit(0)


def main(arguments: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("credential", type=pathlib.Path)
    parser.add_argument("ready", type=pathlib.Path)
    parser.add_argument("cleaned", type=pathlib.Path)
    options = parser.parse_args(arguments)
    signal.signal(signal.SIGTERM, terminate)
    options.credential.write_text("sentinel", encoding="ascii")
    options.ready.write_text(str(os.getpid()), encoding="ascii")
    try:
        while True:
            time.sleep(1)
    finally:
        time.sleep(0.35)
        options.credential.unlink()
        options.cleaned.write_text("finally-ran", encoding="ascii")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

#!/usr/bin/python3
"""Static sudo stand-in for owner exec process-group cancellation tests."""

from __future__ import annotations

import os
import pathlib
import signal
import subprocess
import sys
import time

def terminate(_signum: int, _frame) -> None:
    raise SystemExit(0)


def main() -> int:
    required = (
        "PROFILE_OWNER_EXEC_TEST_CHILD_PATH",
        "PROFILE_OWNER_EXEC_TEST_CREDENTIAL",
        "PROFILE_OWNER_EXEC_TEST_READY",
        "PROFILE_OWNER_EXEC_TEST_CLEANED",
        "PROFILE_OWNER_EXEC_TEST_LEADER_PID",
    )
    if any(not os.environ.get(name) for name in required):
        return 2
    signal.signal(signal.SIGTERM, terminate)
    subprocess.Popen(
        [sys.executable, "-I", os.environ[required[0]], os.environ[required[1]],
         os.environ[required[2]], os.environ[required[3]]],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, close_fds=True)
    pathlib.Path(os.environ[required[4]]).write_text(str(os.getpid()), encoding="ascii")
    while True:
        time.sleep(1)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SystemExit:
        raise
    except OSError as error:
        print(f"owner exec test sudo stand-in: {error}", file=sys.stderr)
        raise SystemExit(1)

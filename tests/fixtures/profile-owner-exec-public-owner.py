#!/usr/bin/python3
"""Static owner route fixture that sends SIGTERM during helper acquisition."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import os
import pathlib
import signal
import subprocess
import sys
import time

def main(arguments: list[str]) -> int:
    if arguments == ["--prepare-dependencies", "production"]:
        print("controlled prerequisite preflight: PASS")
        return 0
    sudo = os.environ.get("PROFILE_OWNER_EXEC_TEST_SUDO")
    ready = os.environ.get("PROFILE_OWNER_EXEC_TEST_READY")
    owner_path = os.environ.get("PROFILE_OWNER_EXEC_TEST_OWNER_PATH")
    if not sudo or not ready or not owner_path:
        print("owner exec test fixture configuration is incomplete", file=sys.stderr)
        return 2
    loader = importlib.machinery.SourceFileLoader(
        "profile_owner_exec_under_test", owner_path)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    owner = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = owner
    spec.loader.exec_module(owner)
    owner.SUDO = sudo
    original_clean_env = owner.clean_env

    def test_clean_env():
        environment = original_clean_env()
        for key in (
                "PROFILE_OWNER_EXEC_TEST_CHILD_PATH",
                "PROFILE_OWNER_EXEC_TEST_CLEANED",
                "PROFILE_OWNER_EXEC_TEST_CREDENTIAL",
                "PROFILE_OWNER_EXEC_TEST_LEADER_PID",
                "PROFILE_OWNER_EXEC_TEST_READY"):
            value = os.environ.get(key)
            if value:
                environment[key] = value
        return environment

    owner.clean_env = test_clean_env
    real_popen = owner.subprocess.Popen

    def race_popen(argv, **kwargs):
        process = real_popen(argv, **kwargs)
        if argv[0] == owner.SUDO:
            deadline = time.monotonic() + 3
            while not os.path.exists(ready) and time.monotonic() < deadline:
                time.sleep(0.01)
            if not os.path.exists(ready):
                raise RuntimeError("static child fixture did not stage before Popen returned")
            os.kill(os.getpid(), signal.SIGTERM)
        return process

    owner.subprocess.Popen = race_popen
    previous_handlers = {
        watched: signal.getsignal(watched)
        for watched in owner.OWNER_PROFILE_EXEC_CANCELLATION_SIGNALS
    }
    result = owner.main(arguments)
    if any(signal.getsignal(watched) is not handler
           for watched, handler in previous_handlers.items()):
        print("owner cancellation handlers were not restored", file=sys.stderr)
        return 90
    return result


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except (OSError, RuntimeError, ValueError) as error:
        print(f"owner exec public-route fixture: {error}", file=sys.stderr)
        raise SystemExit(1)

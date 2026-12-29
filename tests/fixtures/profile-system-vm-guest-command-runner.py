#!/usr/bin/python3
"""Static runner for the local OpenSSH guest-command cancellation test."""

from __future__ import annotations

import argparse
import importlib.util
import os
import pathlib
import pwd
import stat
import sys


def checked_timeout_binary(value: str) -> pathlib.Path:
    path = pathlib.Path(value)
    if (not path.is_absolute() or path.name != "timeout"
            or len(value.encode("utf-8", errors="strict")) > 4096
            or any(character in value for character in ("\0", "\r", "\n"))
            or any(part in (".", "..") for part in path.parts)):
        raise ValueError("GNU timeout fixture binary path is invalid")
    try:
        info = os.lstat(path)
    except OSError as error:
        raise RuntimeError("GNU timeout fixture binary is unavailable") from error
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
            or info.st_nlink != 1 or not 0 < info.st_size <= 8 * 1024 * 1024
            or stat.S_IMODE(info.st_mode) & 0o222
            or not os.access(path, os.X_OK)):
        raise RuntimeError("GNU timeout fixture binary has unsafe metadata")
    return path


def main(arguments: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("system_vm", type=pathlib.Path)
    parser.add_argument("guest_fixture", type=pathlib.Path)
    parser.add_argument("record", type=pathlib.Path)
    parser.add_argument("port", type=int)
    parser.add_argument("identity", type=pathlib.Path)
    parser.add_argument("known_hosts", type=pathlib.Path)
    parser.add_argument("runtime", type=pathlib.Path)
    parser.add_argument("timeout_binary")
    options = parser.parse_args(arguments)
    timeout_binary = checked_timeout_binary(options.timeout_binary)
    spec = importlib.util.spec_from_file_location("cancel_system_vm", options.system_vm)
    if spec is None or spec.loader is None:
        raise RuntimeError("shared system VM SSH runner is unavailable")
    vm = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = vm
    spec.loader.exec_module(vm)
    vm.GUEST_TIMEOUT_BINARY = str(timeout_binary)
    original_guest_ssh_argv = vm.guest_ssh_argv

    def local_fixture_ssh_argv(**kwargs):
        argv = original_guest_ssh_argv(**kwargs)
        argv[-1] = f"{pwd.getpwuid(os.getuid()).pw_name}@127.0.0.1"
        return argv

    vm.guest_ssh_argv = local_fixture_ssh_argv
    return vm.run_guest_command(
        ["/usr/bin/python3", "-I", str(options.guest_fixture),
         "timeout-resistant", str(options.record)],
        timeout_seconds=2, ssh_port=options.port,
        identity_file=options.identity, known_hosts=options.known_hosts,
        expected_identity_uid=os.getuid(), runtime_directory=options.runtime,
        expected_runtime_uid=os.getuid())


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except (OSError, RuntimeError, ValueError) as error:
        print(f"system VM guest command runner: {error}", file=sys.stderr)
        raise SystemExit(1)

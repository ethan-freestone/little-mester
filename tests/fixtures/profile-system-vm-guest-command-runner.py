#!/usr/bin/python3
"""Static runner for the local OpenSSH guest-command cancellation test."""

from __future__ import annotations

import argparse
import importlib.util
import os
import pathlib
import sys


def main(arguments: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("system_vm", type=pathlib.Path)
    parser.add_argument("guest_fixture", type=pathlib.Path)
    parser.add_argument("record", type=pathlib.Path)
    parser.add_argument("port", type=int)
    parser.add_argument("identity", type=pathlib.Path)
    parser.add_argument("known_hosts", type=pathlib.Path)
    parser.add_argument("runtime", type=pathlib.Path)
    options = parser.parse_args(arguments)
    spec = importlib.util.spec_from_file_location("cancel_system_vm", options.system_vm)
    if spec is None or spec.loader is None:
        raise RuntimeError("shared system VM SSH runner is unavailable")
    vm = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = vm
    spec.loader.exec_module(vm)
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

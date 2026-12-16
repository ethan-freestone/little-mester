#!/usr/bin/python3
"""Local sudo/TTY boundary driver for the pinned interactive SSH regression."""

from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import pwd
import subprocess
import sys


ROOT = pathlib.Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "profile_interactive_test_system_vm", ROOT / "lib/vm/system-vm.py")
if spec is None or spec.loader is None:
    raise SystemExit("shared system VM runtime unavailable")
vm = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = vm
spec.loader.exec_module(vm)


def process_identity(pid: int) -> dict[str, int]:
    fields = pathlib.Path(f"/proc/{pid}/stat").read_text(
        encoding="ascii").rsplit(")", 1)[1].strip().split()
    return {"pid": pid, "ppid": int(fields[1]), "pgid": int(fields[2]),
            "sid": int(fields[3]), "starttime": int(fields[19])}


def main(arguments: list[str]) -> int:
    if len(arguments) != 8:
        return 64
    username, uid_text, gid_text, port_text, key_text, hosts_text, runtime_text, record_text = arguments
    request_line = sys.stdin.buffer.readline(12 * 1024 + 1)
    try:
        request = json.loads(request_line)
    except (UnicodeError, json.JSONDecodeError):
        return 65
    if (len(request_line) > 12 * 1024 or request_line != request_line.rstrip(b"\n") + b"\n"
            or request != {"schema_version": 1, "operation": "ssh", "name": "local-test"}
            or sys.stdin.buffer.read(1)):
        return 66

    account = pwd.getpwnam(username)
    uid, gid = int(uid_text), int(gid_text)
    if (account.pw_uid != uid or account.pw_gid != gid
            or os.geteuid() not in (0, uid)):
        return 67
    terminal_fd = os.open("/dev/tty", os.O_RDWR | os.O_CLOEXEC)
    driver_group = os.getpgrp()
    driver_session = os.getsid(0)
    foreground_group = os.tcgetpgrp(terminal_fd)

    if os.geteuid() == 0 and uid != 0:
        os.setgroups(os.getgrouplist(username, gid))
        os.setgid(gid)
        os.setuid(uid)
    os.write(1, b"PROFILE_TEST_REQUEST_CONSUMED\n")

    original_argv = vm.guest_ssh_argv

    def local_ssh_argv(**kwargs):
        argv = original_argv(**kwargs)
        argv[-1] = f"{username}@127.0.0.1"
        return argv

    vm.guest_ssh_argv = local_ssh_argv
    real_popen = subprocess.Popen

    def record_ssh_popen(*args, **kwargs):
        process = real_popen(*args, **kwargs)
        if args and args[0] and args[0][0] == "/usr/bin/ssh":
            identity = process_identity(process.pid)
            identity.update({"driver_pgid": driver_group,
                             "driver_sid": driver_session,
                             "tty_foreground_pgid": foreground_group})
            payload = json.dumps(identity, sort_keys=True).encode("ascii")
            fd = os.open(record_text, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.write(fd, payload)
            finally:
                os.close(fd)
        return process

    vm.subprocess.Popen = record_ssh_popen
    try:
        return vm.run_interactive_guest_ssh(
            "exec /bin/bash --noprofile --norc -i", terminal_fd=terminal_fd,
            ssh_port=int(port_text), identity_file=pathlib.Path(key_text),
            known_hosts=pathlib.Path(hosts_text), expected_identity_uid=uid,
            runtime_directory=pathlib.Path(runtime_text), expected_runtime_uid=uid)
    finally:
        os.close(terminal_fd)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

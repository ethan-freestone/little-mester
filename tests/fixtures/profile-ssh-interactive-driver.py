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


FIXTURE_CONFIG = None
ROOT = (pathlib.Path(FIXTURE_CONFIG["repo_root"])
        if isinstance(FIXTURE_CONFIG, dict) and isinstance(
            FIXTURE_CONFIG.get("repo_root"), str)
        else pathlib.Path(__file__).resolve().parents[2])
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
    if (arguments != ["interactive", "ssh", "local-test"]
            or not isinstance(FIXTURE_CONFIG, dict)
            or set(FIXTURE_CONFIG) != {
                "username", "uid", "gid", "port", "identity", "known_hosts",
                "runtime", "record", "repo_root"}):
        return 64
    username = FIXTURE_CONFIG["username"]
    uid, gid = FIXTURE_CONFIG["uid"], FIXTURE_CONFIG["gid"]
    port = FIXTURE_CONFIG["port"]
    key = pathlib.Path(FIXTURE_CONFIG["identity"])
    hosts = pathlib.Path(FIXTURE_CONFIG["known_hosts"])
    runtime = pathlib.Path(FIXTURE_CONFIG["runtime"])
    record_path = pathlib.Path(FIXTURE_CONFIG["record"])
    account = pwd.getpwnam(username)
    if (account.pw_uid != uid or account.pw_gid != gid
            or os.geteuid() not in (0, uid)):
        return 67
    if not all(os.isatty(fd) for fd in (0, 1, 2)):
        return 68
    identities = []
    for fd in (0, 1, 2):
        info = os.fstat(fd)
        identities.append((info.st_dev, info.st_ino, info.st_rdev))
    if len(set(identities)) != 1:
        return 69
    driver_group = os.getpgrp()
    driver_session = os.getsid(0)
    foreground_group = os.tcgetpgrp(0)
    if foreground_group != driver_group:
        return 70

    if os.geteuid() == 0 and uid != 0:
        os.setgroups(os.getgrouplist(username, gid))
        os.setgid(gid)
        os.setuid(uid)
    os.write(1, b"PROFILE_TEST_TERMINAL_VERIFIED\n")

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
            fd = os.open(record_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.write(fd, payload)
            finally:
                os.close(fd)
        return process

    vm.subprocess.Popen = record_ssh_popen
    return vm.run_interactive_guest_ssh(
        "exec /bin/bash --noprofile --norc -i", terminal_fd=0,
        ssh_port=port, identity_file=key,
        known_hosts=hosts, expected_identity_uid=uid,
        runtime_directory=runtime, expected_runtime_uid=uid,
        on_exec_started=lambda: os.write(1, b"PROFILE_TEST_SSH_STARTED\n"))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

#!/usr/bin/python3 -I
"""Static local surrogate for the named-profile SSH request handoff."""

from __future__ import annotations

import json
import os
import pathlib
import re
import socket
import subprocess
import sys
import time


MAX_REQUEST_BYTES = 4096
PROFILE_NAME_RE = re.compile(r"[a-z][a-z0-9-]{0,31}\Z")
TERM_RE = re.compile(r"[A-Za-z0-9_.+-]{1,64}\Z")


def load_config(path: pathlib.Path) -> dict[str, object]:
    raw = path.read_bytes()
    if len(raw) > MAX_REQUEST_BYTES:
        raise RuntimeError("fixture config exceeds its fixed bound")
    value = json.loads(raw)
    if (type(value) is not dict
            or set(value) != {"schema_version", "profile_name", "request",
                              "ssh_argv", "handoff_socket"}
            or value.get("schema_version") != 1):
        raise RuntimeError("fixture config has an invalid schema")
    profile_name = value.get("profile_name")
    request = value.get("request")
    ssh_argv = value.get("ssh_argv")
    handoff_socket = value.get("handoff_socket")
    if (not isinstance(profile_name, str)
            or PROFILE_NAME_RE.fullmatch(profile_name) is None
            or request != {"schema_version": 1, "operation": "ssh",
                           "name": profile_name}
            or not isinstance(ssh_argv, list) or not ssh_argv
            or any(not isinstance(argument, str) or "\0" in argument
                   for argument in ssh_argv)
            or ssh_argv[0] != "/usr/bin/ssh"
            or not isinstance(handoff_socket, str)
            or not handoff_socket.startswith("/")
            or "\0" in handoff_socket):
        raise RuntimeError("fixture config contains invalid request or argv data")
    return value


def request_bytes(config: dict[str, object]) -> bytes:
    request = config["request"]
    assert isinstance(request, dict)
    return (json.dumps(request, sort_keys=True, separators=(",", ":"))
            + "\n").encode("ascii")


def receive_exact(peer: socket.socket, length: int, deadline: float) -> bytes:
    data = bytearray()
    while len(data) < length:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("local PTY handoff frame timed out")
        peer.settimeout(remaining)
        chunk = peer.recv(length - len(data))
        if not chunk:
            raise RuntimeError("local PTY handoff frame was truncated")
        data.extend(chunk)
    return bytes(data)


def receive_frame(peer: socket.socket) -> bytes:
    deadline = time.monotonic() + 5
    (length,) = receive_exact(peer, 1, deadline)
    if not 0 < length <= 32:
        raise RuntimeError("local PTY handoff frame length is invalid")
    return receive_exact(peer, length, deadline)


def run_lab(arguments: list[str]) -> int:
    if len(arguments) != 4 or arguments[:3] != ["vm", "profile", "ssh"]:
        return 90
    script = pathlib.Path(__file__).resolve()
    config_path = script.with_name("profile-ssh-fixture.json")
    config = load_config(config_path)
    if arguments[3] != config["profile_name"]:
        return 91
    result = subprocess.run(
        [sys.executable, "-I", str(script), "session", str(config_path)],
        input=request_bytes(config), check=False)
    return result.returncode


def run_session(config_path: pathlib.Path) -> int:
    config = load_config(config_path)
    expected_request = request_bytes(config)
    request = sys.stdin.buffer.read(MAX_REQUEST_BYTES + 1)
    if request != expected_request:
        return 92

    tty = os.open("/dev/tty", os.O_RDWR | os.O_CLOEXEC)
    try:
        for target in (0, 1, 2):
            os.dup2(tty, target, inheritable=True)
    finally:
        if tty > 2:
            os.close(tty)
    if not all(os.isatty(fd) for fd in (0, 1, 2)):
        return 93

    term = os.environ.get("TERM", "")
    os.environ.clear()
    os.environ.update({"PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                       "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"})
    if TERM_RE.fullmatch(term):
        os.environ["TERM"] = term

    handoff_socket = config["handoff_socket"]
    ssh_argv = config["ssh_argv"]
    assert isinstance(handoff_socket, str) and isinstance(ssh_argv, list)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as gate:
        gate.settimeout(5)
        gate.connect(handoff_socket)
        gate.sendall(b"\x05READY")
        if receive_frame(gate) != b"RELEASE":
            return 94
    os.execv(ssh_argv[0], ssh_argv)
    return 95


def main() -> int:
    if len(sys.argv) == 3 and sys.argv[1] == "session":
        return run_session(pathlib.Path(sys.argv[2]))
    return run_lab(sys.argv[1:])


if __name__ == "__main__":
    raise SystemExit(main())

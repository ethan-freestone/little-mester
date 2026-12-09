#!/usr/bin/env python3
"""Guest-side cloud-init readiness gate shared by transient KVM stages."""

from __future__ import annotations

import json
import os
import re
import selectors
import subprocess
import sys
import time

MAX_STATUS_OUTPUT = 8192
STATUS_COMMAND_TIMEOUT_SECONDS = 3
FATAL_SSH_DIAGNOSTIC = re.compile(
    r"Host key verification failed|REMOTE HOST IDENTIFICATION HAS CHANGED|"
    r"Permission denied|Too many authentication failures|no mutual signature|"
    r"no matching .* found", re.IGNORECASE)
RETRYABLE_SSH_TRANSPORT = re.compile(
    r"Connection refused|Connection timed out|Operation timed out|"
    r"Connection reset by peer|Connection closed by|No route to host|"
    r"Network is unreachable|kex_exchange_identification.*(reset|closed)", re.IGNORECASE)


def _reject_duplicate_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate status key")
        result[key] = value
    return result


def _reject_json_constant(_value):
    raise ValueError("invalid status value")


def classify_status(return_code: int | None, stdout: bytes) -> str:
    """Match production cloud-init success/running predicates without leaking output."""
    if type(return_code) is not int or return_code not in (0, 1, 2):
        return "CLOUD_INIT_FAILED"
    if return_code in (1, 2):
        return "CLOUD_INIT_FAILED"
    if not isinstance(stdout, bytes) or not stdout or len(stdout) > MAX_STATUS_OUTPUT:
        return "CLOUD_INIT_FAILED"
    try:
        document = json.loads(
            stdout.decode("utf-8"), object_pairs_hook=_reject_duplicate_pairs,
            parse_constant=_reject_json_constant)
    except (UnicodeError, json.JSONDecodeError, ValueError, TypeError, RecursionError):
        return "CLOUD_INIT_FAILED"
    if not isinstance(document, dict):
        return "CLOUD_INIT_FAILED"
    status = document.get("status")
    extended = document.get("extended_status")
    errors = document.get("errors")
    recoverable_errors = document.get("recoverable_errors")
    if (not isinstance(status, str) or not isinstance(extended, str)
            or type(errors) is not list or type(recoverable_errors) is not dict):
        return "CLOUD_INIT_FAILED"
    if errors or recoverable_errors:
        return "CLOUD_INIT_FAILED"
    if status in ("error", "disabled") or extended.startswith(("error", "degraded")):
        return "CLOUD_INIT_FAILED"
    if status in ("not started", "running"):
        return "CLOUD_INIT_RUNNING" if extended == status else "CLOUD_INIT_FAILED"
    if status == "done" and extended == "done":
        return "CLOUD_INIT_DONE"
    return "CLOUD_INIT_FAILED"


def classify_probe_result(return_code: int, output: bytes) -> str:
    """Classify one bounded SSH readiness attempt using fixed states only."""
    if (type(return_code) is not int or not isinstance(output, bytes)
            or len(output) > MAX_STATUS_OUTPUT):
        return "FAIL"
    text = output.decode("utf-8", "replace")
    lines = text.splitlines()
    markers = [line for line in lines if line.startswith("CLOUD_INIT_")]
    allowed = {"CLOUD_INIT_DONE", "CLOUD_INIT_RUNNING", "CLOUD_INIT_FAILED"}
    if (len(markers) > 1 or any(marker not in allowed for marker in markers)):
        return "FAIL"
    marker = markers[0] if markers else None
    if return_code == 255 and FATAL_SSH_DIAGNOSTIC.search(text):
        return "FAIL"
    if marker == "CLOUD_INIT_FAILED":
        return "CLOUD_INIT_FAILED" if return_code == 42 else "FAIL"
    if marker == "CLOUD_INIT_RUNNING":
        return "RETRY_RUNNING" if return_code == 10 else "FAIL"
    if return_code == 255 and RETRYABLE_SSH_TRANSPORT.search(text):
        return "RETRY_SSH_TRANSPORT"
    if marker == "CLOUD_INIT_DONE":
        return "RETRY_READINESS" if return_code in (1, 3) else "FAIL"
    return "FAIL"


def _read_status_command() -> tuple[int | None, bytes]:
    """Read only the bounded output of the fixed status process."""
    try:
        process = subprocess.Popen(
            ["/usr/bin/cloud-init", "status", "--format=json"],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            bufsize=0)
    except OSError:
        return None, b""
    if process.stdout is None:
        process.kill()
        try:
            process.wait(timeout=1)
        except (OSError, subprocess.SubprocessError):
            pass
        return None, b""

    output = bytearray()
    deadline = time.monotonic() + STATUS_COMMAND_TIMEOUT_SECONDS
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not selector.select(remaining):
                    raise TimeoutError("status command timed out")
                block = os.read(process.stdout.fileno(),
                                min(4096, MAX_STATUS_OUTPUT + 1 - len(output)))
                if not block:
                    selector.unregister(process.stdout)
                    break
                output.extend(block)
                if len(output) > MAX_STATUS_OUTPUT:
                    raise ValueError("status output exceeded its bound")
        return process.wait(timeout=max(0.0, deadline - time.monotonic())), bytes(output)
    except (OSError, subprocess.SubprocessError, TimeoutError, ValueError):
        try:
            process.kill()
        except OSError:
            pass
        try:
            process.wait(timeout=1)
        except (OSError, subprocess.SubprocessError):
            pass
        return None, b""
    finally:
        try:
            process.stdout.close()
        except OSError:
            pass


def _classify_probe_cli(arguments: list[str]) -> int:
    if len(arguments) != 3 or arguments[0] != "--classify-probe":
        return 2
    try:
        return_code = int(arguments[1], 10)
        with open(arguments[2], "rb") as stream:
            output = stream.read(MAX_STATUS_OUTPUT + 1)
    except (OSError, ValueError):
        return_code, output = -1, b""
    print(classify_probe_result(return_code, output))
    return 0


def main(arguments: list[str] | None = None) -> int:
    """Run only the fixed guest status command and return a fixed readiness code."""
    arguments = sys.argv[1:] if arguments is None else arguments
    if arguments:
        return _classify_probe_cli(arguments)
    return_code, stdout = _read_status_command()
    state = classify_status(return_code, stdout)
    print(state)
    if state == "CLOUD_INIT_DONE":
        return 0
    if state == "CLOUD_INIT_RUNNING":
        return 10
    return 42


if __name__ == "__main__":
    raise SystemExit(main())

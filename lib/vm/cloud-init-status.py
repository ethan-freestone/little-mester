"""Strict shared classifier for machine-readable cloud-init readiness."""

from __future__ import annotations

import json
import os
import select
import subprocess
import sys
import time


MAX_STATUS_OUTPUT = 8192
PARENT_READY_TIMEOUT_SECONDS = 5.0


class _DuplicateStatusKey(ValueError):
    """Raised when cloud-init status JSON repeats a key."""


class _InvalidStatusConstant(ValueError):
    """Raised when JSON contains a non-standard numeric constant."""


def _reject_duplicate_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateStatusKey
        result[key] = value
    return result


def _reject_json_constant(_value):
    raise _InvalidStatusConstant


def classify_document(return_code: int, document: object) -> str:
    """Classify a parsed status object using the shared clean-completion rules."""
    if type(return_code) is not int or return_code not in (0, 1, 2):
        return "INCONCLUSIVE"
    if return_code in (1, 2):
        return "ERROR"
    if type(document) is not dict:
        return "INCONCLUSIVE"

    status = document.get("status")
    extended = document.get("extended_status")
    errors = document.get("errors")
    recoverable_errors = document.get("recoverable_errors")
    if (type(status) is not str or type(extended) is not str
            or type(errors) is not list or type(recoverable_errors) is not dict):
        return "INCONCLUSIVE"
    if errors or recoverable_errors:
        return "ERROR"
    if (status in ("error", "disabled")
            or extended == "disabled"
            or extended.startswith(("error", "degraded"))):
        return "ERROR"
    if status in ("not started", "running"):
        return "RUNNING" if extended == status else "INCONCLUSIVE"
    if status == "done":
        return "DONE" if extended == "done" else "INCONCLUSIVE"
    return "INCONCLUSIVE"


def classify_status(return_code: int, stdout: bytes) -> str:
    """Return DONE, RUNNING, ERROR, or INCONCLUSIVE without exposing output."""
    if type(return_code) is not int or return_code not in (0, 1, 2):
        return "INCONCLUSIVE"
    if return_code in (1, 2):
        return "ERROR"
    if type(stdout) is not bytes or not stdout or len(stdout) > MAX_STATUS_OUTPUT:
        return "INCONCLUSIVE"
    try:
        document = json.loads(
            stdout.decode("utf-8"), object_pairs_hook=_reject_duplicate_pairs,
            parse_constant=_reject_json_constant)
    except (UnicodeError, json.JSONDecodeError, ValueError, TypeError, RecursionError):
        return "INCONCLUSIVE"
    return classify_document(return_code, document)


def _read_status(wait_for_completion: bool) -> str:
    """Read only the bounded output of the fixed guest cloud-init command."""
    if type(wait_for_completion) is not bool:
        return "INCONCLUSIVE"
    process = None
    output = bytearray()
    return_code = None
    failed = False
    deadline = (None if wait_for_completion
                else time.monotonic() + PARENT_READY_TIMEOUT_SECONDS)
    try:
        command = ["/usr/bin/cloud-init", "status"]
        if wait_for_completion:
            command.append("--wait")
        command.append("--format=json")
        process = subprocess.Popen(
            command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, close_fds=True, bufsize=0)
        if process.stdout is None:
            failed = True
        else:
            while True:
                remaining = None if deadline is None else deadline - time.monotonic()
                if remaining is not None and remaining <= 0:
                    failed = True
                    break
                readable, _writable, _exceptional = select.select(
                    [process.stdout.fileno()], [], [], remaining)
                if not readable:
                    failed = True
                    break
                chunk = os.read(
                    process.stdout.fileno(), min(4096, MAX_STATUS_OUTPUT + 1 - len(output)))
                if not chunk:
                    break
                output.extend(chunk)
                if len(output) > MAX_STATUS_OUTPUT:
                    failed = True
                    break
            try:
                wait_timeout = (None if deadline is None
                                else max(0.01, deadline - time.monotonic()))
                return_code = process.wait(timeout=wait_timeout)
            except subprocess.TimeoutExpired:
                failed = True
    except (OSError, ValueError, subprocess.SubprocessError):
        failed = True
    finally:
        if process is not None and process.poll() is None:
            try:
                process.kill()
            except OSError:
                pass
            try:
                process.wait(timeout=1)
            except subprocess.SubprocessError:
                pass
        if process is not None and process.stdout is not None:
            process.stdout.close()
    return "INCONCLUSIVE" if failed else classify_status(return_code, bytes(output))


def main(arguments: list[str] | None = None) -> int:
    """Run one of the two fixed readiness modes used by the parent and host launcher."""
    arguments = sys.argv[1:] if arguments is None else arguments
    if arguments == ["parent-ready"]:
        return 0 if _read_status(False) == "DONE" else 41
    if arguments == ["wait"]:
        state = _read_status(True)
        label, return_code = {
            "DONE": ("CLOUD_INIT_DONE", 0),
            "RUNNING": ("CLOUD_INIT_RUNNING", 10),
        }.get(state, ("CLOUD_INIT_FAILED", 41))
        print(label)
        return return_code
    return 64


if __name__ == "__main__":
    raise SystemExit(main())

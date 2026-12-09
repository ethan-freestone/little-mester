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
MAX_EXIT_CODE = 65535

COMMAND_CLASSES = frozenset({
    "COMPLETE", "SPAWN_ERROR", "STDOUT_UNAVAILABLE", "TIMEOUT",
    "OUTPUT_READ_ERROR", "WAIT_ERROR", "OUTPUT_OVERSIZED",
})
OUTPUT_CLASSES = frozenset({"UNAVAILABLE", "EMPTY", "PARTIAL", "BOUNDED", "OVERSIZED"})
PARSE_CLASSES = frozenset({
    "NOT_ATTEMPTED", "OBJECT", "INVALID_UTF8", "INVALID_JSON",
    "DUPLICATE_KEYS", "INVALID_CONSTANT", "RECURSION_LIMIT", "NON_OBJECT",
})
STATUS_CLASSES = frozenset({
    "UNAVAILABLE", "MISSING", "INVALID", "NOT_STARTED", "RUNNING", "DONE",
    "ERROR", "DISABLED", "OTHER",
})
EXTENDED_STATUS_CLASSES = frozenset({
    "UNAVAILABLE", "MISSING", "INVALID", "NOT_STARTED", "RUNNING", "DONE",
    "ERROR", "DISABLED", "DEGRADED", "OTHER",
})
ERRORS_CLASSES = frozenset({"UNAVAILABLE", "MISSING", "INVALID", "EMPTY", "NONEMPTY"})
PREDICATES = (
    "STATUS_COMMAND_SPAWN_FAILED",
    "STATUS_COMMAND_STDOUT_UNAVAILABLE",
    "STATUS_COMMAND_TIMEOUT",
    "STATUS_COMMAND_OUTPUT_READ_FAILED",
    "STATUS_COMMAND_WAIT_FAILED",
    "STATUS_COMMAND_OUTPUT_OVERSIZED",
    "STATUS_EXIT_UNAVAILABLE",
    "STATUS_EXIT_NONZERO",
    "STATUS_OUTPUT_UNAVAILABLE",
    "STATUS_OUTPUT_EMPTY",
    "STATUS_OUTPUT_OVERSIZED",
    "STATUS_JSON_INVALID_UTF8",
    "STATUS_JSON_INVALID",
    "STATUS_JSON_DUPLICATE_KEYS",
    "STATUS_JSON_INVALID_CONSTANT",
    "STATUS_JSON_RECURSION_LIMIT",
    "STATUS_JSON_NOT_OBJECT",
    "FIELD_STATUS_MISSING",
    "FIELD_STATUS_INVALID",
    "FIELD_EXTENDED_STATUS_MISSING",
    "FIELD_EXTENDED_STATUS_INVALID",
    "FIELD_ERRORS_MISSING",
    "FIELD_ERRORS_INVALID",
    "ERRORS_NONEMPTY",
    "FIELD_RECOVERABLE_ERRORS_MISSING",
    "FIELD_RECOVERABLE_ERRORS_INVALID",
    "RECOVERABLE_ERRORS_NONEMPTY",
    "STATUS_ERROR",
    "STATUS_DISABLED",
    "STATUS_UNRECOGNIZED",
    "EXTENDED_STATUS_ERROR",
    "EXTENDED_STATUS_DISABLED",
    "EXTENDED_STATUS_DEGRADED",
    "EXTENDED_STATUS_UNRECOGNIZED",
    "INCOHERENT_RUNNING",
    "INCOHERENT_STATUS_PAIR",
    "NOT_CLEAN_DONE",
)
FATAL_SSH_DIAGNOSTIC = re.compile(
    r"Host key verification failed|REMOTE HOST IDENTIFICATION HAS CHANGED|"
    r"Permission denied|Too many authentication failures|no mutual signature|"
    r"no matching .* found", re.IGNORECASE)
RETRYABLE_SSH_TRANSPORT = re.compile(
    r"Connection refused|Connection timed out|Operation timed out|"
    r"Connection reset by peer|Connection closed by|No route to host|"
    r"Network is unreachable|kex_exchange_identification.*(reset|closed)", re.IGNORECASE)


class DuplicateStatusKey(ValueError):
    """Raised when cloud-init status JSON repeats a key."""


class InvalidStatusConstant(ValueError):
    """Raised for JavaScript constants that are not valid JSON."""


def _reject_duplicate_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise DuplicateStatusKey
        result[key] = value
    return result


def _reject_json_constant(_value):
    raise InvalidStatusConstant


def _status_class(value, *, present: bool) -> str:
    if not present:
        return "MISSING"
    if type(value) is not str:
        return "INVALID"
    return {
        "not started": "NOT_STARTED",
        "running": "RUNNING",
        "done": "DONE",
        "error": "ERROR",
        "disabled": "DISABLED",
    }.get(value, "OTHER")


def _extended_status_class(value, *, present: bool) -> str:
    if not present:
        return "MISSING"
    if type(value) is not str:
        return "INVALID"
    exact = {
        "not started": "NOT_STARTED",
        "running": "RUNNING",
        "done": "DONE",
        "disabled": "DISABLED",
    }
    if value in exact:
        return exact[value]
    if value.startswith("error"):
        return "ERROR"
    if value.startswith("degraded"):
        return "DEGRADED"
    return "OTHER"


def _errors_class(value, *, present: bool, expected_type: type) -> str:
    if not present:
        return "MISSING"
    if type(value) is not expected_type:
        return "INVALID"
    return "EMPTY" if not value else "NONEMPTY"


def _parse_status_json(stdout: bytes) -> tuple[str, dict | None]:
    if not stdout:
        return "NOT_ATTEMPTED", None
    try:
        text = stdout.decode("utf-8")
    except UnicodeError:
        return "INVALID_UTF8", None
    try:
        document = json.loads(
            text, object_pairs_hook=_reject_duplicate_pairs,
            parse_constant=_reject_json_constant)
    except DuplicateStatusKey:
        return "DUPLICATE_KEYS", None
    except InvalidStatusConstant:
        return "INVALID_CONSTANT", None
    except RecursionError:
        return "RECURSION_LIMIT", None
    except (json.JSONDecodeError, ValueError, TypeError):
        return "INVALID_JSON", None
    if type(document) is not dict:
        return "NON_OBJECT", None
    return "OBJECT", document


def _exit_code_class(return_code: int | None) -> str:
    if type(return_code) is not int:
        return "UNAVAILABLE"
    if abs(return_code) > MAX_EXIT_CODE:
        return "OUT_OF_RANGE"
    return "NUMERIC"


def _format_exit_code(return_code: int | None) -> str:
    kind = _exit_code_class(return_code)
    if kind == "NUMERIC":
        # Exact built-in ints in the OS exit-code range only; no exception text
        # or custom object formatting can enter the guest diagnostic protocol.
        return str(return_code)
    return {"UNAVAILABLE": "none", "OUT_OF_RANGE": "out-of-range"}[kind]


def assess_status(return_code: int | None, stdout: bytes,
                  command_class: str = "COMPLETE") -> dict[str, str]:
    """Classify all observed status gates into a safe, fixed-enum record."""
    if type(command_class) is not str or command_class not in COMMAND_CLASSES:
        command_class = "WAIT_ERROR"
    output_is_bytes = isinstance(stdout, bytes)
    output_size = len(stdout) if output_is_bytes else 0
    if command_class == "OUTPUT_OVERSIZED" or output_size > MAX_STATUS_OUTPUT:
        output_class = "OVERSIZED"
    elif not output_is_bytes or command_class in ("SPAWN_ERROR", "STDOUT_UNAVAILABLE"):
        output_class = "UNAVAILABLE"
    elif command_class != "COMPLETE":
        output_class = "PARTIAL" if stdout else "UNAVAILABLE"
    elif not stdout:
        output_class = "EMPTY"
    else:
        output_class = "BOUNDED"

    parse_class, document = ("NOT_ATTEMPTED", None)
    if output_class in ("PARTIAL", "BOUNDED"):
        parse_class, document = _parse_status_json(stdout)

    status_class = "UNAVAILABLE"
    extended_class = "UNAVAILABLE"
    errors_class = "UNAVAILABLE"
    recoverable_errors_class = "UNAVAILABLE"
    if document is not None:
        status_class = _status_class(document.get("status"), present="status" in document)
        extended_class = _extended_status_class(
            document.get("extended_status"), present="extended_status" in document)
        errors_class = _errors_class(
            document.get("errors"), present="errors" in document, expected_type=list)
        recoverable_errors_class = _errors_class(
            document.get("recoverable_errors"), present="recoverable_errors" in document,
            expected_type=dict)

    failures: list[str] = []

    def failed(predicate: str) -> None:
        if predicate not in failures:
            failures.append(predicate)

    command_failure = {
        "SPAWN_ERROR": "STATUS_COMMAND_SPAWN_FAILED",
        "STDOUT_UNAVAILABLE": "STATUS_COMMAND_STDOUT_UNAVAILABLE",
        "TIMEOUT": "STATUS_COMMAND_TIMEOUT",
        "OUTPUT_READ_ERROR": "STATUS_COMMAND_OUTPUT_READ_FAILED",
        "WAIT_ERROR": "STATUS_COMMAND_WAIT_FAILED",
        "OUTPUT_OVERSIZED": "STATUS_COMMAND_OUTPUT_OVERSIZED",
    }.get(command_class)
    if command_failure:
        failed(command_failure)

    exit_kind = _exit_code_class(return_code)
    if exit_kind != "NUMERIC":
        failed("STATUS_EXIT_UNAVAILABLE")
    elif return_code != 0:
        failed("STATUS_EXIT_NONZERO")

    if output_class == "UNAVAILABLE":
        failed("STATUS_OUTPUT_UNAVAILABLE")
    elif output_class == "EMPTY":
        failed("STATUS_OUTPUT_EMPTY")
    elif output_class == "OVERSIZED":
        failed("STATUS_OUTPUT_OVERSIZED")

    parse_failure = {
        "INVALID_UTF8": "STATUS_JSON_INVALID_UTF8",
        "INVALID_JSON": "STATUS_JSON_INVALID",
        "DUPLICATE_KEYS": "STATUS_JSON_DUPLICATE_KEYS",
        "INVALID_CONSTANT": "STATUS_JSON_INVALID_CONSTANT",
        "RECURSION_LIMIT": "STATUS_JSON_RECURSION_LIMIT",
        "NON_OBJECT": "STATUS_JSON_NOT_OBJECT",
    }.get(parse_class)
    if parse_failure:
        failed(parse_failure)

    coherent_running = False
    clean_done_payload = False
    if document is not None:
        if status_class == "MISSING":
            failed("FIELD_STATUS_MISSING")
        elif status_class == "INVALID":
            failed("FIELD_STATUS_INVALID")
        elif status_class == "ERROR":
            failed("STATUS_ERROR")
        elif status_class == "DISABLED":
            failed("STATUS_DISABLED")
        elif status_class == "OTHER":
            failed("STATUS_UNRECOGNIZED")

        if extended_class == "MISSING":
            failed("FIELD_EXTENDED_STATUS_MISSING")
        elif extended_class == "INVALID":
            failed("FIELD_EXTENDED_STATUS_INVALID")
        elif extended_class == "ERROR":
            failed("EXTENDED_STATUS_ERROR")
        elif extended_class == "DISABLED":
            failed("EXTENDED_STATUS_DISABLED")
        elif extended_class == "DEGRADED":
            failed("EXTENDED_STATUS_DEGRADED")
        elif extended_class == "OTHER":
            failed("EXTENDED_STATUS_UNRECOGNIZED")

        if errors_class == "MISSING":
            failed("FIELD_ERRORS_MISSING")
        elif errors_class == "INVALID":
            failed("FIELD_ERRORS_INVALID")
        elif errors_class == "NONEMPTY":
            failed("ERRORS_NONEMPTY")

        if recoverable_errors_class == "MISSING":
            failed("FIELD_RECOVERABLE_ERRORS_MISSING")
        elif recoverable_errors_class == "INVALID":
            failed("FIELD_RECOVERABLE_ERRORS_INVALID")
        elif recoverable_errors_class == "NONEMPTY":
            failed("RECOVERABLE_ERRORS_NONEMPTY")

        status_pair_known = (
            status_class in {"NOT_STARTED", "RUNNING", "DONE", "ERROR", "DISABLED"}
            and extended_class in {
                "NOT_STARTED", "RUNNING", "DONE", "ERROR", "DISABLED", "DEGRADED"})
        if status_pair_known and status_class != extended_class:
            failed("INCOHERENT_STATUS_PAIR")
        if status_class in {"NOT_STARTED", "RUNNING"}:
            coherent_running = extended_class == status_class
            if not coherent_running:
                failed("INCOHERENT_RUNNING")

        clean_done_payload = (
            status_class == "DONE" and extended_class == "DONE"
            and errors_class == "EMPTY" and recoverable_errors_class == "EMPTY")
    if not clean_done_payload and not coherent_running:
        failed("NOT_CLEAN_DONE")

    command_ok = command_class == "COMPLETE" and exit_kind == "NUMERIC" and return_code == 0
    if command_ok and output_class == "BOUNDED" and parse_class == "OBJECT":
        if clean_done_payload and not failures:
            result = "DONE"
        elif coherent_running and not failures:
            result = "RUNNING"
        else:
            result = "FAILED"
    else:
        result = "FAILED"

    pending = "NOT_CLEAN_DONE" if coherent_running else "NONE"
    return {
        "status_exit_code": _format_exit_code(return_code),
        "command": command_class,
        "output": output_class,
        "parse": parse_class,
        "status": status_class,
        "extended_status": extended_class,
        "errors": errors_class,
        "recoverable_errors": recoverable_errors_class,
        "result": result,
        "pending": pending,
        "failed": ",".join(failures) if failures else "NONE",
    }


def _format_status_diagnostic(assessment: dict[str, str]) -> str:
    fields = (
        "status_exit_code", "command", "output", "parse", "status", "extended_status",
        "errors", "recoverable_errors", "result", "pending", "failed",
    )
    return "CLOUD_INIT_DIAG " + " ".join(
        f"{name}={assessment[name]}" for name in fields)


def classify_status(return_code: int | None, stdout: bytes) -> str:
    """Return the fixed result used by the guest readiness command."""
    return assess_status(return_code, stdout)["result"]


def _read_status_command() -> tuple[int | None, bytes, str]:
    """Read only the bounded output of the fixed status process."""
    try:
        process = subprocess.Popen(
            ["/usr/bin/cloud-init", "status", "--format=json"],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            bufsize=0)
    except (OSError, ValueError):
        return None, b"", "SPAWN_ERROR"
    if process.stdout is None:
        try:
            process.kill()
        except OSError:
            pass
        try:
            process.wait(timeout=1)
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
        return None, b"", "STDOUT_UNAVAILABLE"

    output = bytearray()
    deadline = time.monotonic() + STATUS_COMMAND_TIMEOUT_SECONDS
    failure_class = None
    return_code = None
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not selector.select(remaining):
                    failure_class = "TIMEOUT"
                    break
                block = os.read(process.stdout.fileno(),
                                min(4096, MAX_STATUS_OUTPUT + 1 - len(output)))
                if not block:
                    selector.unregister(process.stdout)
                    break
                output.extend(block)
                if len(output) > MAX_STATUS_OUTPUT:
                    failure_class = "OUTPUT_OVERSIZED"
                    break
        if failure_class is None:
            try:
                return_code = process.wait(timeout=max(0.0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                failure_class = "TIMEOUT"
            except (OSError, ValueError, subprocess.SubprocessError):
                failure_class = "WAIT_ERROR"
        if failure_class is None:
            return return_code, bytes(output), "COMPLETE"
    except (OSError, ValueError, subprocess.SubprocessError):
        failure_class = "OUTPUT_READ_ERROR"
    finally:
        if failure_class is not None:
            try:
                process.kill()
            except OSError:
                pass
            try:
                process.wait(timeout=1)
            except (OSError, ValueError, subprocess.SubprocessError):
                pass
        try:
            process.stdout.close()
        except (OSError, ValueError):
            pass
    return None, bytes(output), failure_class or "WAIT_ERROR"


def _status_diagnostic_is_safe(line: str) -> bool:
    if not line.startswith("CLOUD_INIT_DIAG "):
        return False
    fields = (
        "status_exit_code", "command", "output", "parse", "status", "extended_status",
        "errors", "recoverable_errors", "result", "pending", "failed",
    )
    parts = line.split()
    if len(parts) != len(fields) + 1 or parts[0] != "CLOUD_INIT_DIAG":
        return False
    values = {}
    for expected, part in zip(fields, parts[1:]):
        key, separator, value = part.partition("=")
        if not separator or key != expected or not value:
            return False
        values[key] = value
    exit_code = values["status_exit_code"]
    if exit_code not in {"none", "out-of-range"}:
        if not re.fullmatch(r"-?(?:0|[1-9][0-9]{0,4})", exit_code):
            return False
        if abs(int(exit_code)) > MAX_EXIT_CODE:
            return False
    if values["command"] not in COMMAND_CLASSES:
        return False
    if values["output"] not in OUTPUT_CLASSES or values["parse"] not in PARSE_CLASSES:
        return False
    if values["status"] not in STATUS_CLASSES:
        return False
    if values["extended_status"] not in EXTENDED_STATUS_CLASSES:
        return False
    if (values["errors"] not in ERRORS_CLASSES
            or values["recoverable_errors"] not in ERRORS_CLASSES):
        return False
    if values["result"] not in {"DONE", "RUNNING", "FAILED"}:
        return False
    if values["pending"] not in {"NONE", "NOT_CLEAN_DONE"}:
        return False
    failed_values = values["failed"].split(",")
    if values["failed"] == "NONE":
        return True
    return (all(value in PREDICATES for value in failed_values)
            and len(set(failed_values)) == len(failed_values))


def _readiness_diagnostic_is_safe(line: str) -> bool:
    prefix = "CLOUD_INIT_READINESS "
    if not line.startswith(prefix):
        return False
    parts = line.split()
    if len(parts) != 5 or parts[0] != "CLOUD_INIT_READINESS":
        return False
    expected = ("ssh", "boot_finished", "ready_marker", "failed")
    values = {}
    for key, part in zip(expected, parts[1:]):
        actual_key, separator, value = part.partition("=")
        if not separator or actual_key != key or not value:
            return False
        values[key] = value
    if values["ssh"] not in {"ACTIVE", "INACTIVE"}:
        return False
    if values["boot_finished"] not in {"PRESENT", "MISSING"}:
        return False
    if values["ready_marker"] not in {"READY", "MISSING"}:
        return False
    expected_failures = []
    if values["ssh"] == "INACTIVE":
        expected_failures.append("SSH_SERVICE_INACTIVE")
    if values["boot_finished"] == "MISSING":
        expected_failures.append("BOOT_FINISHED_MISSING")
    if values["ready_marker"] == "MISSING":
        expected_failures.append("READY_MARKER_MISSING")
    return bool(expected_failures) and values["failed"] == ",".join(expected_failures)


def classify_probe_result(return_code: int, output: bytes) -> str:
    """Classify one bounded SSH readiness attempt using fixed states only."""
    if (type(return_code) is not int or not isinstance(output, bytes)
            or len(output) > MAX_STATUS_OUTPUT):
        return "FAIL"
    text = output.decode("utf-8", "replace")
    lines = text.splitlines()
    states = {"CLOUD_INIT_DONE", "CLOUD_INIT_RUNNING", "CLOUD_INIT_FAILED"}
    state_lines = [line for line in lines if line in states]
    diagnostic_lines = [line for line in lines if line.startswith("CLOUD_INIT_DIAG")]
    readiness_lines = [line for line in lines if line.startswith("CLOUD_INIT_READINESS")]
    protocol_lines = [line for line in lines if line.startswith("CLOUD_INIT_")]
    if (len(state_lines) > 1 or len(diagnostic_lines) > 1 or len(readiness_lines) > 1
            or any(line not in states and not line.startswith("CLOUD_INIT_DIAG ")
                   and not line.startswith("CLOUD_INIT_READINESS ") for line in protocol_lines)):
        return "FAIL"
    if diagnostic_lines and not _status_diagnostic_is_safe(diagnostic_lines[0]):
        return "FAIL"
    if readiness_lines and not _readiness_diagnostic_is_safe(readiness_lines[0]):
        return "FAIL"
    marker = state_lines[0] if state_lines else None
    diagnostic_result = None
    if diagnostic_lines:
        diagnostic_result = dict(
            part.split("=", 1) for part in diagnostic_lines[0].split()[1:])
    if return_code == 255 and FATAL_SSH_DIAGNOSTIC.search(text):
        return "FAIL"
    if marker == "CLOUD_INIT_FAILED":
        if (return_code == 42 and diagnostic_result is not None
                and diagnostic_result.get("result") == "FAILED"
                and diagnostic_result.get("failed") != "NONE"):
            return "CLOUD_INIT_FAILED"
        return "FAIL"
    if marker == "CLOUD_INIT_RUNNING":
        if (return_code == 10 and diagnostic_result is not None
                and diagnostic_result.get("result") == "RUNNING"
                and diagnostic_result.get("command") == "COMPLETE"
                and diagnostic_result.get("status_exit_code") == "0"
                and diagnostic_result.get("output") == "BOUNDED"
                and diagnostic_result.get("parse") == "OBJECT"
                and diagnostic_result.get("status") in {"NOT_STARTED", "RUNNING"}
                and diagnostic_result.get("extended_status") == diagnostic_result.get("status")
                and diagnostic_result.get("errors") == "EMPTY"
                and diagnostic_result.get("recoverable_errors") == "EMPTY"
                and diagnostic_result.get("failed") == "NONE"
                and diagnostic_result.get("pending") == "NOT_CLEAN_DONE"):
            return "RETRY_RUNNING"
        return "FAIL"
    if marker == "CLOUD_INIT_DONE":
        if (return_code == 3 and len(readiness_lines) == 1
                and diagnostic_result is None):
            return "RETRY_READINESS"
        return "FAIL"
    if return_code == 255 and RETRYABLE_SSH_TRANSPORT.search(text):
        return "RETRY_SSH_TRANSPORT"
    return "FAIL"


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
    return_code, stdout, command_class = _read_status_command()
    assessment = assess_status(return_code, stdout, command_class)
    print(f"CLOUD_INIT_{assessment['result']}")
    if assessment["result"] != "DONE":
        print(_format_status_diagnostic(assessment))
    if assessment["result"] == "DONE":
        return 0
    if assessment["result"] == "RUNNING":
        return 10
    return 42


if __name__ == "__main__":
    raise SystemExit(main())

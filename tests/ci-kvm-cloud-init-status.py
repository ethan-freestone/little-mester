#!/usr/bin/env python3
"""Guest-side cloud-init readiness gate shared by transient KVM stages."""

from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import re
import selectors
import subprocess
import sys
import time

_SHARED_POLICY = globals().get("CLOUD_INIT_STATUS_POLICY")
if _SHARED_POLICY is None:
    _HELPER_PATH = pathlib.Path(__file__).resolve()
    if _HELPER_PATH == pathlib.Path(
            "/usr/local/libexec/lm-ci-kvm-cloud-init-status.py"):
        _SHARED_POLICY_PATH = pathlib.Path(
            "/usr/local/libexec/mester-vm-cloud-init-status.py")
    else:
        _SHARED_POLICY_PATH = (_HELPER_PATH.parents[1]
                               / "lib/vm/cloud-init-status.py")
    _SHARED_POLICY_SPEC = importlib.util.spec_from_file_location(
        "ci_kvm_cloud_init_status_policy", _SHARED_POLICY_PATH)
    if _SHARED_POLICY_SPEC is None or _SHARED_POLICY_SPEC.loader is None:
        raise RuntimeError("shared cloud-init status policy is unavailable")
    _SHARED_POLICY = importlib.util.module_from_spec(_SHARED_POLICY_SPEC)
    _SHARED_POLICY_SPEC.loader.exec_module(_SHARED_POLICY)

MAX_STATUS_OUTPUT = _SHARED_POLICY.MAX_STATUS_OUTPUT
STATUS_COMMAND_TIMEOUT_SECONDS = 3
MAX_EXIT_CODE = 65535
MAX_CLOUD_INIT_MESSAGE_RECORDS = 8
MAX_CLOUD_INIT_MESSAGE_LINE_BYTES = 640
MAX_CLOUD_INIT_MESSAGE_TEXT_BYTES = 256
CLOUD_INIT_MESSAGE_PREFIX = "CLOUD_INIT_MESSAGE "
CLOUD_INIT_MESSAGES_TRUNCATED_LINE = (
    'CLOUD_INIT_MESSAGES_TRUNCATED {"truncated":true}')
CLOUD_INIT_MESSAGE_STAGES = frozenset((
    "init-local", "init", "modules-config", "modules-final", "unattributed"))
CLOUD_INIT_MESSAGE_KINDS = frozenset(("errors", "recoverable_errors"))
CLOUD_INIT_MESSAGE_SEVERITIES = frozenset((
    "unavailable", "critical", "error", "warning", "info", "debug", "other"))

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
_CLOUD_INIT_ANSI = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\))")
_CLOUD_INIT_UNSAFE_CONTROLS = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_CLOUD_INIT_PRIVATE_KEY = re.compile(
    r"-----BEGIN [^-\r\n]*PRIVATE KEY-----.*?"
    r"(?:-----END [^-\r\n]*PRIVATE KEY-----|\Z)", re.IGNORECASE | re.DOTALL)
_CLOUD_INIT_URL_CREDENTIALS = re.compile(r"(https?://)[^/@\s]+@", re.IGNORECASE)
_CLOUD_INIT_BEARER = re.compile(r"(?i)\bBearer\s+[^\s,;]+")
_CLOUD_INIT_KNOWN_TOKEN = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9_]{10,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"sk-[A-Za-z0-9_-]{20,})\b")
_CLOUD_INIT_SSH_KEY = re.compile(
    r"\b(?:ssh-(?:ed25519|rsa|ecdsa-[A-Za-z0-9-]+)|ecdsa-sha2-[A-Za-z0-9-]+|"
    r"sk-ssh-ed25519@openssh\.com)\s+[A-Za-z0-9+/]{32,}={0,2}"
    r"(?:\s+[^\s,;]+)?")
_CLOUD_INIT_SECRET_HEAD = (
    r"(\b(?:[a-z0-9_-]*[_-])?(?:credential|credentials|token|access[_-]?token|"
    r"refresh[_-]?token|password|passwd|secret|auth|authorization|api[_-]?key|"
    r"private[_-]?key|ssh[_-]?key|host[_-]?key|identity)\b(?:\\?[\"'])?\s*[=:]\s*)")
_CLOUD_INIT_SECRET_QUOTED = re.compile(
    _CLOUD_INIT_SECRET_HEAD
    + r"(?P<quote>\\?[\"'])(?:\\.|(?!(?P=quote)|\\).)*?(?P=quote)",
    re.IGNORECASE | re.DOTALL)
_CLOUD_INIT_SECRET_UNCLOSED = re.compile(
    _CLOUD_INIT_SECRET_HEAD
    + r"(?P<quote>\\?[\"'])(?:\\.|(?!(?P=quote)|\\).)*(?:\\)?\Z",
    re.IGNORECASE | re.DOTALL)
_CLOUD_INIT_SECRET_UNQUOTED = re.compile(
    _CLOUD_INIT_SECRET_HEAD + r"[^\s,;]+", re.IGNORECASE)
_CLOUD_INIT_SENSITIVE_PATH = re.compile(
    r"(?<![A-Za-z0-9])(?:/home/[^/\s\"'<>]+(?:/[^\s\"'<>]*)?|"
    r"/root(?:/[^\s\"'<>]*)?|/workspace(?:/[^\s\"'<>]*)?|"
    r"/tmp(?:/[^\s\"'<>]*)?|/var/tmp(?:/[^\s\"'<>]*)?)")
_CLOUD_INIT_CONFIG_PAYLOAD = re.compile(
    r"(?im)^\s*(?:#cloud-(?:config|boothook)\b|cloud[- ]init user[- ]data\s*:|"
    r"(?:users|groups|runcmd|bootcmd|write_files|ssh_authorized_keys|"
    r"cloud_init_modules|cloud_final_modules)\s*:)"
)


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


def _sanitize_cloud_init_message(value: object) -> str | None:
    """Keep bounded failure wording while removing common guest secrets and paths."""
    if type(value) is not str:
        return None
    stripped = value.lstrip()
    json_array = (stripped.startswith("[") and len(stripped) > 1
                  and stripped[1] in " \t\r\n{[\"'")
    if (stripped.startswith("{") or json_array
            or _CLOUD_INIT_CONFIG_PAYLOAD.search(value)):
        return None
    text = value.encode("utf-8", "replace").decode("utf-8")
    text = _CLOUD_INIT_ANSI.sub("", text)
    text = _CLOUD_INIT_UNSAFE_CONTROLS.sub(" ", text)
    text = _CLOUD_INIT_PRIVATE_KEY.sub("[REDACTED PRIVATE KEY]", text)
    text = _CLOUD_INIT_SSH_KEY.sub("[REDACTED SSH KEY]", text)
    text = _CLOUD_INIT_URL_CREDENTIALS.sub(r"\1[REDACTED]@", text)
    text = _CLOUD_INIT_BEARER.sub("Bearer [REDACTED]", text)
    text = _CLOUD_INIT_KNOWN_TOKEN.sub("[REDACTED TOKEN]", text)
    text = _CLOUD_INIT_SECRET_QUOTED.sub(r"\1[REDACTED]", text)
    text = _CLOUD_INIT_SECRET_UNCLOSED.sub(r"\1[REDACTED]", text)
    text = _CLOUD_INIT_SECRET_UNQUOTED.sub(r"\1[REDACTED]", text)
    text = _CLOUD_INIT_SENSITIVE_PATH.sub("[REDACTED PATH]", text)
    text = re.sub(r"\s+", " ", text).strip()
    encoded = text.encode("utf-8", "replace")
    if len(encoded) > MAX_CLOUD_INIT_MESSAGE_TEXT_BYTES:
        suffix = "…[truncated]"
        suffix_bytes = suffix.encode("utf-8")
        prefix = encoded[:MAX_CLOUD_INIT_MESSAGE_TEXT_BYTES - len(suffix_bytes)]
        text = prefix.decode("utf-8", "ignore") + suffix
    return text or None


def _cloud_init_severity(value: object, *, kind: str) -> str:
    if kind == "errors":
        return "unavailable"
    if type(value) is not str:
        return "other"
    normalized = value.strip().lower()
    return normalized if normalized in CLOUD_INIT_MESSAGE_SEVERITIES else "other"


def _cloud_init_message_records(document: dict | None) -> list[dict[str, str]]:
    """Project stage and aggregate status messages without guessing attribution."""
    if type(document) is not dict:
        return []
    records: list[dict[str, str]] = []
    seen: set[tuple[str, str, str, str]] = set()

    def append(stage: str, kind: str, severity: str, raw_message: object) -> None:
        if stage not in CLOUD_INIT_MESSAGE_STAGES or kind not in CLOUD_INIT_MESSAGE_KINDS:
            return
        if severity not in CLOUD_INIT_MESSAGE_SEVERITIES:
            return
        message = _sanitize_cloud_init_message(raw_message)
        if not message:
            return
        key = (stage, kind, severity, message)
        if key in seen:
            return
        seen.add(key)
        records.append({
            "stage": stage, "kind": kind, "severity": severity, "message": message,
        })

    def collect(stage: str, data: object) -> None:
        if type(data) is not dict:
            return
        errors = data.get("errors")
        if type(errors) is list:
            for message in errors:
                append(stage, "errors", "unavailable", message)
        recoverable = data.get("recoverable_errors")
        if type(recoverable) is dict:
            for severity, messages in recoverable.items():
                if type(messages) is list:
                    category = _cloud_init_severity(severity, kind="recoverable_errors")
                    for message in messages:
                        append(stage, "recoverable_errors", category, message)

    stage_names = ("init-local", "init", "modules-config", "modules-final")
    for stage in stage_names:
        collect(stage, document.get(stage))
    stage_attributed = {
        (record["kind"], record["severity"], record["message"])
        for record in records
    }

    aggregate: list[tuple[str, str, object]] = []
    errors = document.get("errors")
    if type(errors) is list:
        aggregate.extend(("errors", "unavailable", message) for message in errors)
    recoverable = document.get("recoverable_errors")
    if type(recoverable) is dict:
        for severity, messages in recoverable.items():
            if type(messages) is list:
                category = _cloud_init_severity(severity, kind="recoverable_errors")
                aggregate.extend(("recoverable_errors", category, message)
                                 for message in messages)
    for kind, severity, raw_message in aggregate:
        message = _sanitize_cloud_init_message(raw_message)
        if message and (kind, severity, message) not in stage_attributed:
            append("unattributed", kind, severity, message)
    return records


def _format_cloud_init_message_record(record: dict[str, str]) -> str:
    message = record["message"]
    while True:
        payload = json.dumps(record, ensure_ascii=True, separators=(",", ":"))
        line = CLOUD_INIT_MESSAGE_PREFIX + payload
        if len(line.encode("ascii")) <= MAX_CLOUD_INIT_MESSAGE_LINE_BYTES:
            return line
        if not message:
            return line
        message = message[:-1]
        record = record | {"message": message}


def _format_cloud_init_message_lines(document: dict | None, *, budget: int
                                     ) -> list[str]:
    """Emit at most eight safe message records plus a fixed truncation marker."""
    if type(budget) is not int or budget <= 0:
        return []
    records = _cloud_init_message_records(document)
    selected = records[:MAX_CLOUD_INIT_MESSAGE_RECORDS]
    truncated = len(records) > len(selected)
    lines = [_format_cloud_init_message_record(record) for record in selected]

    def cost(values: list[str]) -> int:
        return sum(len(line.encode("ascii")) + 1 for line in values)

    while lines and cost(lines) + (len(CLOUD_INIT_MESSAGES_TRUNCATED_LINE) + 1
                                    if truncated else 0) > budget:
        lines.pop()
        truncated = True
    if truncated and len(CLOUD_INIT_MESSAGES_TRUNCATED_LINE) + 1 <= budget - cost(lines):
        lines.append(CLOUD_INIT_MESSAGES_TRUNCATED_LINE)
    return lines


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


def _assess_status_details(return_code: int | None, stdout: bytes,
                           command_class: str = "COMPLETE"
                           ) -> tuple[dict[str, str], dict | None]:
    """Classify status once and retain its parsed object only for safe projection."""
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

    if command_class != "COMPLETE" or output_class != "BOUNDED" or parse_class != "OBJECT":
        result = "FAILED"
    else:
        shared_result = _SHARED_POLICY.classify_document(return_code, document)
        result = {"DONE": "DONE", "RUNNING": "RUNNING"}.get(shared_result, "FAILED")

    pending = "NOT_CLEAN_DONE" if coherent_running else "NONE"
    assessment = {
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
    return assessment, document


def assess_status(return_code: int | None, stdout: bytes,
                  command_class: str = "COMPLETE") -> dict[str, str]:
    """Classify all observed status gates into a safe, fixed-enum record."""
    assessment, _document = _assess_status_details(return_code, stdout, command_class)
    return assessment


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


def _status_message_diagnostic_is_safe(line: str) -> dict[str, str] | None:
    """Strictly validate one diagnostic-only message record, never a gate input."""
    if (not line.startswith(CLOUD_INIT_MESSAGE_PREFIX)
            or len(line.encode("utf-8", "replace")) > MAX_CLOUD_INIT_MESSAGE_LINE_BYTES):
        return None
    try:
        value = json.loads(
            line[len(CLOUD_INIT_MESSAGE_PREFIX):],
            object_pairs_hook=_reject_duplicate_pairs,
            parse_constant=_reject_json_constant)
    except (DuplicateStatusKey, InvalidStatusConstant, json.JSONDecodeError,
            ValueError, TypeError, RecursionError):
        return None
    if type(value) is not dict or set(value) != {"stage", "kind", "severity", "message"}:
        return None
    if (type(value["stage"]) is not str
            or value["stage"] not in CLOUD_INIT_MESSAGE_STAGES
            or type(value["kind"]) is not str
            or value["kind"] not in CLOUD_INIT_MESSAGE_KINDS
            or type(value["severity"]) is not str
            or value["severity"] not in CLOUD_INIT_MESSAGE_SEVERITIES
            or (value["kind"] == "errors" and value["severity"] != "unavailable")
            or type(value["message"]) is not str or not value["message"]):
        return None
    try:
        message_bytes = value["message"].encode("utf-8", "strict")
    except UnicodeError:
        return None
    if (len(message_bytes) > MAX_CLOUD_INIT_MESSAGE_TEXT_BYTES
            or _CLOUD_INIT_UNSAFE_CONTROLS.search(value["message"])):
        return None
    return value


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
    message_lines = [line for line in lines if line.startswith(CLOUD_INIT_MESSAGE_PREFIX)]
    truncation_lines = [line for line in lines
                        if line.startswith("CLOUD_INIT_MESSAGES_TRUNCATED")]
    protocol_lines = [line for line in lines if line.startswith("CLOUD_INIT_")]
    if (len(state_lines) > 1 or len(diagnostic_lines) > 1 or len(readiness_lines) > 1
            or len(message_lines) > MAX_CLOUD_INIT_MESSAGE_RECORDS
            or len(truncation_lines) > 1
            or any(line not in states and not line.startswith("CLOUD_INIT_DIAG ")
                   and not line.startswith("CLOUD_INIT_READINESS ")
                   and not line.startswith(CLOUD_INIT_MESSAGE_PREFIX)
                   and line != CLOUD_INIT_MESSAGES_TRUNCATED_LINE for line in protocol_lines)):
        return "FAIL"
    if diagnostic_lines and not _status_diagnostic_is_safe(diagnostic_lines[0]):
        return "FAIL"
    if readiness_lines and not _readiness_diagnostic_is_safe(readiness_lines[0]):
        return "FAIL"
    message_records = [_status_message_diagnostic_is_safe(line) for line in message_lines]
    if any(record is None for record in message_records):
        return "FAIL"
    record_keys = [tuple(record[key] for key in ("stage", "kind", "severity", "message"))
                   for record in message_records if record is not None]
    if (len(record_keys) != len(set(record_keys))
            or any(line != CLOUD_INIT_MESSAGES_TRUNCATED_LINE for line in truncation_lines)):
        return "FAIL"
    marker = state_lines[0] if state_lines else None
    diagnostic_result = None
    if diagnostic_lines:
        diagnostic_result = dict(
            part.split("=", 1) for part in diagnostic_lines[0].split()[1:])
    if return_code == 255 and FATAL_SSH_DIAGNOSTIC.search(text):
        return "FAIL"
    if (message_lines or truncation_lines) and (
            marker != "CLOUD_INIT_FAILED" or return_code != 42
            or diagnostic_result is None or diagnostic_result.get("result") != "FAILED"):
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
    assessment, document = _assess_status_details(return_code, stdout, command_class)
    output_lines = [f"CLOUD_INIT_{assessment['result']}"]
    if assessment["result"] != "DONE":
        output_lines.append(_format_status_diagnostic(assessment))
        if assessment["result"] == "FAILED":
            base_size = len(("\n".join(output_lines) + "\n").encode("utf-8"))
            output_lines.extend(_format_cloud_init_message_lines(
                document, budget=MAX_STATUS_OUTPUT - base_size))
    output = "\n".join(output_lines) + "\n"
    if len(output.encode("utf-8")) > MAX_STATUS_OUTPUT:
        # The fixed-enum gate always fits; message projection is diagnostic only.
        output = "\n".join(output_lines[:2]) + "\n"
    sys.stdout.write(output)
    if assessment["result"] == "DONE":
        return 0
    if assessment["result"] == "RUNNING":
        return 10
    return 42


if __name__ == "__main__":
    raise SystemExit(main())

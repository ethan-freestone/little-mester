"""Strict shared classifier for machine-readable cloud-init readiness."""

from __future__ import annotations

import json


MAX_STATUS_OUTPUT = 8192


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

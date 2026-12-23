#!/usr/bin/env python3
"""Supported GNU coreutils timeout identity shared by acceptance lanes."""

from __future__ import annotations

import re
import pathlib
import shlex


VERSION_OUTPUT_LIMIT = 4096
VERSION_LINE_RE = re.compile(
    rb"timeout \(GNU coreutils\) (?P<version>[0-9]+\.[0-9]+(?:\.[0-9]+)?)\Z")
PACKAGE_VERSION_RE = re.compile(rb"[0-9][A-Za-z0-9.+:~_-]{0,63}\Z")
FIXTURE_MODES = frozenset(("timeout-parent-exits", "timeout-resistant", "inspect-timeout"))
FIXTURE_READY_LINE = b"guest-timeout-started\n"
FIXTURE_STATUS_RE = re.compile(rb"LM_PROFILE_TIMEOUT_STATUS=(?P<status>0|[1-9][0-9]{0,2})\Z")


def parse_version(output: bytes) -> str | None:
    """Validate the bounded GNU identity/version line, not incidental banner wording."""
    if not isinstance(output, bytes) or not output or len(output) > VERSION_OUTPUT_LIMIT:
        return None
    first_line = output.split(b"\n", 1)[0]
    if first_line.endswith(b"\r"):
        first_line = first_line[:-1]
    match = VERSION_LINE_RE.fullmatch(first_line)
    if match is None:
        return None
    return match.group("version").decode("ascii")


def valid_package_version(value: bytes) -> bool:
    """Accept one bounded Debian package-version token for sanitized evidence."""
    return isinstance(value, bytes) and PACKAGE_VERSION_RE.fullmatch(value) is not None


def _fixture_path(value: str | pathlib.Path, label: str) -> str:
    try:
        text = str(value)
        path = pathlib.PurePosixPath(text)
    except (TypeError, ValueError) as error:
        raise ValueError(f"GNU timeout {label} path is invalid") from error
    if (not path.is_absolute() or len(text.encode("utf-8", errors="strict")) > 4096
            or any(part in (".", "..") for part in path.parts)
            or any(character in text for character in ("\0", "\r", "\n"))):
        raise ValueError(f"GNU timeout {label} path is invalid")
    return text


def behavior_fixture_argv(fixture_path: str | pathlib.Path, mode: str,
                          record_path: str | pathlib.Path) -> tuple[str, ...]:
    """Build argv for the checked-in static fixture in either SSH execution context."""
    if mode not in FIXTURE_MODES:
        raise ValueError("GNU timeout fixture mode is invalid")
    fixture = _fixture_path(fixture_path, "fixture")
    record = _fixture_path(record_path, "record")
    return ("/usr/bin/python3", "-I", fixture, mode, record)


def timeout_status_command(fixture_path: str | pathlib.Path,
                           record_path: str | pathlib.Path, *,
                           timeout_binary: str | pathlib.Path,
                           timeout_seconds: int = 1) -> str:
    """Build the real GNU timeout fixture command and its exact two-line status output."""
    if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 60:
        raise ValueError("GNU timeout fixture deadline is invalid")
    fixture_argv = behavior_fixture_argv(
        fixture_path, "timeout-parent-exits", record_path)
    binary = _fixture_path(timeout_binary, "binary")
    invocation = shlex.join((
        binary, "--signal=KILL", f"{timeout_seconds}s", *fixture_argv))
    # The fixture already terminates its readiness line. Do not add a blank line
    # before the status record: consumers validate exactly these two lines.
    return ("set +e; " + invocation
            + "; timeout_status=$?; printf 'LM_PROFILE_TIMEOUT_STATUS=%s\\n' \"$timeout_status\"")


def parse_timeout_status_output(output: bytes) -> int | None:
    """Parse exactly the readiness and GNU timeout status lines from a real fixture run."""
    if not isinstance(output, bytes) or len(output) > 4096:
        return None
    lines = output.splitlines()
    if len(lines) != 2 or lines[0] != FIXTURE_READY_LINE[:-1]:
        return None
    match = FIXTURE_STATUS_RE.fullmatch(lines[1])
    if match is None:
        return None
    return int(match.group("status"))

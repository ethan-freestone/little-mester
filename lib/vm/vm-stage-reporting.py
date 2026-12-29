#!/usr/bin/env python3
"""Small shared, secret-free VM lifecycle stage reporter."""

from __future__ import annotations

import argparse
import contextlib
import datetime
import enum
import json
import math
import os
import re
import selectors
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Mapping


@enum.unique
class Stage(str, enum.Enum):
    """Authoritative stage references shared by Python, shell, and the CLI."""

    INITIAL_VM_START_READINESS = "initial_vm_start_readiness"
    ACCEPTANCE_CHECKS = "acceptance_checks"
    CLEAN_VM_SHUTDOWN = "clean_vm_shutdown"
    SAME_DISK_RESTART_READINESS = "same_disk_restart_readiness"
    FORCED_STOP_RECOVERY = "forced_stop_recovery"
    FINAL_CLEANUP = "final_cleanup"
    CANDIDATE_INSTALL = "candidate_install"
    FRESH_PROVISIONING = "fresh_provisioning"
    IMAGE_DOWNLOAD_CHECKSUM = "image_download_checksum"
    IMAGE_CONVERSION_RESIZE = "image_conversion_resize"
    CLOUD_SEED_GENERATION = "cloud_seed_generation"
    GUEST_READINESS_SSH = "guest_readiness_ssh"
    NETWORK_BOUNDARIES = "network_boundaries"
    PERSISTENCE_FIXTURE = "persistence_fixture"
    HOST_METRICS_TRANSPORT = "host_metrics_transport"
    DIRECT_EGRESS_BLOCKED = "direct_egress_blocked"
    WORKSPACE_IMMEDIATE_COHERENCE = "workspace_immediate_coherence"
    OPENCODE_TUI = "opencode_tui"
    PROFILE_VM_START_READINESS = "profile_vm_start_readiness"
    PROFILE_VM_START_HANDOFF = "profile_vm_start_handoff"
    PROFILE_CANDIDATE_INSTALL = "profile_candidate_install"
    PROFILE_PREFLIGHT = "profile_preflight"
    PROFILE_HOST_ENROLLMENT = "profile_host_enrollment"
    PROFILE_CONTROL_INSTALL = "profile_control_install"
    PROFILE_SIGNATURE = "profile_signature"
    PROFILE_INSTALL = "profile_install"
    PROFILE_STATUS = "profile_status"
    PROFILE_INTERACTIVE_SSH = "profile_interactive_ssh"
    PROFILE_TUI = "profile_tui"
    PROFILE_GRACEFUL_SHUTDOWN = "profile_graceful_shutdown"
    PROFILE_FINAL_CLEANUP = "profile_final_cleanup"
    PROFILE_WORKSPACE_UNIT_ONLY_START = "profile_workspace_unit_only_start"
    PROFILE_WORKSPACE_UNIT_ONLY_DOWN = "profile_workspace_unit_only_down"
    PROFILE_WORKSPACE_PROC_SECURITY = "profile_workspace_proc_security"
    PROFILE_WORKSPACE_SERVICES = "profile_workspace_services"
    PROFILE_FUNCTIONAL_ACCEPTANCE = "profile_functional_acceptance"
    PROFILE_FORCED_PROCESS_STOP = "profile_forced_process_stop"
    PROFILE_FORCED_STOP_RECOVERY_CLEANUP = "profile_forced_stop_recovery_cleanup"
    PROFILE_FORCED_STOP_RECOVERY_RESTART = "profile_forced_stop_recovery_restart"
    TRANSIENT_PREPARE = "transient_prepare"
    TRANSIENT_BOOT = "transient_boot"
    TRANSIENT_CONFIG_SERVICE = "transient_config_service"
    TRANSIENT_RESTRICTED_REBOOT_PERSISTENCE = "transient_restricted_reboot_persistence"
    TRANSIENT_SYNTHETIC_OAUTH = "transient_synthetic_oauth"
    TRANSIENT_CLEANUP = "transient_cleanup"
    VALIDATION_BATS = "validation_bats"
    VALIDATION_PYTHON_TESTS = "validation_python_tests"
    VALIDATION_NODE_TICKETS = "validation_node_tickets"
    VALIDATION_HYGIENE = "validation_hygiene"


def stage_from_reference(reference: str) -> Stage:
    """Resolve a source-level enum member name used by non-Python consumers."""
    if type(reference) is not str:
        raise ValueError("stage reference is not registered")
    try:
        return Stage[reference]
    except KeyError as error:
        raise ValueError("stage reference is not registered") from error

_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_ANSI_ESCAPE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\))")
_PRIVATE_KEY_BLOCK = re.compile(
    r"-----BEGIN [^-\r\n]*PRIVATE KEY-----.*?(?:-----END [^-\r\n]*PRIVATE KEY-----|\Z)",
    re.IGNORECASE | re.DOTALL,
)
_URL_CREDENTIALS = re.compile(r"(https?://)[^/@\s]+@", re.IGNORECASE)
_BEARER_CREDENTIAL = re.compile(r"(?i)\bBearer\s+[^\s,;]+")
_GITHUB_TOKEN = re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{10,}\b")
_GITHUB_FINE_GRAINED_TOKEN = re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")
_SECRET_ASSIGNMENT = re.compile(
    r"(?im)\b(password|passwd|token|secret|authorization|api[_-]?key|private[_-]?key|"
    r"ssh[_-]?key|host[_-]?key|identity)"
    r"\b(\s*[=:]\s*)(?:\"(?:\\.|[^\"\\])*\"|"
    r"'(?:\\.|[^'\\])*'|[^\r\n,;]*)", re.DOTALL)
_SENSITIVE_OUTPUT_FIELD = re.compile(
    r"(?i)^\s*(?:auth|authorization|password|passwd|token|secret|credential|api[_-]?key|"
    r"private[_-]?key|ssh[_-]?key|host[_-]?key|identity)\s*[:=]")
_SSH_AUTH_FAILURE = re.compile(
    r"(?i)^\s*permission denied\s+\((?:publickey|password|keyboard-interactive|"
    r"gssapi-with-mic|hostbased|none)(?:,[a-z0-9-]+)*\)\.?\s*$")
_PRIVATE_PROTOCOL_MARKER = re.compile(r"(?i)\bKVM_PERSISTENCE_CREATE_AUTHENTICATED\b")
_OTHER_TOKEN = re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")
_SSH_PUBLIC_KEY = re.compile(
    r"(?m)\bssh-(?:ed25519|rsa|ecdsa-[A-Za-z0-9-]+)\s+"
    r"[A-Za-z0-9+/]{32,}={0,2}(?:\s+[^\r\n]+)?"
)
_REDACT_LIMIT = 24 * 1024
TERMINAL_PROGRESS_REFRESH_SECONDS = 0.25
_TERMINAL_SPINNER = ("|", "/", "-", "\\")


def sanitize_output(value: bytes | str | None, *, limit: int = _REDACT_LIMIT) -> str:
    """Return bounded diagnostic text with credential-bearing lines removed/redacted."""
    if type(limit) is not int or not 0 < limit <= _REDACT_LIMIT:
        raise ValueError("diagnostic output limit is invalid")
    if not value:
        return ""
    text = value.decode("utf-8", "replace") if isinstance(value, bytes) else value
    text = text.encode("utf-8", "replace").decode("utf-8")
    text = _ANSI_ESCAPE.sub("", text)
    text = _CONTROL_CHARS.sub("", text)
    text = _PRIVATE_KEY_BLOCK.sub("[REDACTED PRIVATE KEY BLOCK]", text)
    text = _SSH_PUBLIC_KEY.sub("[REDACTED SSH KEY]", text)
    text = _URL_CREDENTIALS.sub(r"\1[REDACTED]@", text)
    text = _BEARER_CREDENTIAL.sub("Bearer [REDACTED]", text)
    text = _GITHUB_TOKEN.sub("[REDACTED TOKEN]", text)
    text = _GITHUB_FINE_GRAINED_TOKEN.sub("[REDACTED TOKEN]", text)
    text = _OTHER_TOKEN.sub("[REDACTED TOKEN]", text)
    text = _SECRET_ASSIGNMENT.sub(r"\1\2[REDACTED]", text)
    lines = []
    for line in text.splitlines():
        stripped = line.strip()
        if (stripped and not _SENSITIVE_OUTPUT_FIELD.match(stripped)
                and not _SSH_AUTH_FAILURE.match(stripped)
                and not _PRIVATE_PROTOCOL_MARKER.search(stripped)):
            lines.append(stripped)
    joined = "\n".join(lines)
    encoded = joined.encode("utf-8", "replace")
    if len(encoded) <= limit:
        return joined
    marker = "…[truncated]"
    marker_bytes = marker.encode("utf-8")
    if limit < len(marker_bytes):
        return marker_bytes[:limit].decode("utf-8", "ignore")
    prefix = encoded[:limit - len(marker_bytes)].decode("utf-8", "ignore")
    return prefix + marker


class StageTimer:
    """Emit bounded, secret-free, flushed stage timing records."""

    def __init__(self, stream=None, *, wall_clock=None, monotonic=None,
                 interactive: bool | None = None):
        self.stream = sys.stdout if stream is None else stream
        self.wall_clock = (wall_clock if wall_clock is not None else
                           lambda: datetime.datetime.now(datetime.timezone.utc))
        self.monotonic = time.monotonic if monotonic is None else monotonic
        if interactive is not None and type(interactive) is not bool:
            raise ValueError("interactive stage reporting mode is invalid")
        if interactive is None:
            try:
                interactive = bool(
                    self.stream is sys.stderr and self.stream.isatty()
                    and os.environ.get("TERM", "").lower() not in ("", "dumb"))
            except (AttributeError, OSError, ValueError):
                interactive = False
        self.interactive = interactive
        self._terminal_progress_active = False
        self._terminal_spinner_index = 0
        self._terminal_states: dict[tuple[Stage, str], object] = {}
        self._terminal_elapsed_ms: dict[Stage, int] = {}
        self._terminal_progress_times: dict[Stage, float] = {}

    @contextlib.contextmanager
    def timed_stage(self, label: Stage):
        started = self.start_stage(label)
        try:
            yield
        except BaseException:
            try:
                self.end_stage(label, started, "FAIL")
            except BaseException:
                pass
            raise
        else:
            self.end_stage(label, started, "PASS")

    def start_stage(self, label: Stage) -> float:
        self._require_label(label)
        self._terminal_elapsed_ms.pop(label, None)
        self._terminal_progress_times.pop(label, None)
        for state_key in tuple(self._terminal_states):
            if state_key[0] is label:
                del self._terminal_states[state_key]
        started = self.monotonic()
        self._emit("START", label, self.wall_clock())
        return started

    def end_stage(self, label: Stage, started: float, outcome: str) -> None:
        self._require_label(label)
        if outcome not in ("PASS", "FAIL"):
            raise ValueError("stage outcome is not allowlisted")
        now = self.monotonic()
        elapsed_ms = max(0, round((now - started) * 1000))
        if self.interactive:
            sampled_elapsed = self._terminal_elapsed_ms.pop(label, 0)
            sampled_at = self._terminal_progress_times.pop(label, None)
            if sampled_at is not None:
                sampled_elapsed += max(0, round((now - sampled_at) * 1000))
            elapsed_ms = max(elapsed_ms, sampled_elapsed)
        self._emit("END", label, self.wall_clock(), elapsed_ms=elapsed_ms, outcome=outcome)

    def progress(self, label: Stage, *, elapsed_ms: int, **fields: object) -> None:
        self._require_label(label)
        if type(elapsed_ms) is not int or elapsed_ms < 0:
            raise ValueError("progress elapsed time is invalid")
        safe_fields: dict[str, object] = {"elapsed_ms": elapsed_ms}
        for key, value in fields.items():
            if not re.fullmatch(r"[a-z][a-z0-9_]{0,31}", key):
                raise ValueError("progress field name is invalid")
            if type(value) is str:
                safe_fields[key] = sanitize_output(value, limit=200) or "[redacted]"
            elif type(value) is float:
                if not math.isfinite(value):
                    raise ValueError("progress values must be finite")
                safe_fields[key] = value
            elif type(value) in (bool, int) or value is None:
                safe_fields[key] = value
            else:
                raise ValueError("progress fields must be scalar")
        if self.interactive:
            reported_elapsed = safe_fields.get("startup_elapsed_ms", elapsed_ms)
            if type(reported_elapsed) is int and reported_elapsed >= 0:
                self._terminal_elapsed_ms[label] = reported_elapsed
                self._terminal_progress_times[label] = self.monotonic()
            self._terminal_progress(label, elapsed_ms, safe_fields)
            return
        self._emit("PROGRESS", label, self.wall_clock(), **safe_fields)

    @staticmethod
    def _elapsed_text(elapsed_ms: int) -> str:
        seconds = elapsed_ms // 1000
        minutes, seconds = divmod(seconds, 60)
        hours, minutes = divmod(minutes, 60)
        if hours:
            return f"{hours}h {minutes}m {seconds}s"
        if minutes:
            return f"{minutes}m {seconds}s"
        return f"{seconds}s"

    @staticmethod
    def _display_stage_name(label: Stage) -> str:
        return ("VM startup/readiness" if label is Stage.PROFILE_VM_START_READINESS
                else label.value.replace("_", " "))

    def _terminal_progress(self, label: Stage, elapsed_ms: int,
                           fields: Mapping[str, object]) -> None:
        stage_name = self._display_stage_name(label)
        waiting_for = fields.get("waiting_for")
        operation = fields.get("operation")
        if type(waiting_for) is str and waiting_for:
            description = f"waiting for {waiting_for}"
        elif type(operation) is str and operation:
            description = operation.replace("_", " ")
        else:
            description = stage_name
        total_elapsed_ms = fields.get("startup_elapsed_ms")
        display_elapsed_ms = (total_elapsed_ms
                              if type(total_elapsed_ms) is int and total_elapsed_ms >= 0
                              else elapsed_ms)
        transitions = []
        for key, value in fields.items():
            if key != "state" and not key.endswith("_state"):
                continue
            state_key = (label, key)
            if state_key not in self._terminal_states:
                transition = f"{key.replace('_', ' ')}: {value}"
            elif self._terminal_states[state_key] != value:
                transition = (f"{key.replace('_', ' ')}: "
                              f"{self._terminal_states[state_key]} -> {value}")
            else:
                transition = None
            self._terminal_states[state_key] = value
            if transition is not None:
                transitions.append(transition)
        try:
            width = os.get_terminal_size(self.stream.fileno()).columns
        except (AttributeError, OSError, ValueError):
            width = 80
        max_chars = max(1, width - 1)
        spinner = _TERMINAL_SPINNER[self._terminal_spinner_index]
        self._terminal_spinner_index = (self._terminal_spinner_index + 1) % len(_TERMINAL_SPINNER)
        elapsed = self._elapsed_text(display_elapsed_ms)
        prefix, suffix = f"{spinner} ", f" | elapsed {elapsed}"
        if len(prefix) + len(suffix) >= max_chars:
            suffix = f" {elapsed}"
        description_width = max_chars - len(prefix) - len(suffix)
        if description_width < 0:
            line = (spinner + suffix)[-max_chars:]
        else:
            if len(description) > description_width:
                description = (description[:max(0, description_width - 3)] + "..."
                               if description_width >= 4 else description[:description_width])
            line = prefix + description + suffix
        if transitions:
            if self._terminal_progress_active:
                self.stream.write("\r\x1b[2K")
                self._terminal_progress_active = False
            for transition in transitions:
                state_line = (f"{stage_name}: {transition}"
                              if max_chars >= len(stage_name) + len(transition) + 2
                              else transition)
                self.stream.write(state_line[:max_chars] + "\n")
        self.stream.write("\r\x1b[2K" + line)
        self.stream.flush()
        self._terminal_progress_active = True

    @staticmethod
    def _require_label(label: Stage) -> None:
        if not isinstance(label, Stage):
            raise ValueError("stage label is not allowlisted")

    def _emit(self, event: str, label: Stage, timestamp: datetime.datetime, **extra) -> None:
        if timestamp.tzinfo is None or timestamp.utcoffset() is None:
            raise ValueError("stage clock must return a timezone-aware timestamp")
        if self.interactive:
            if event == "START":
                text = f"{self._display_stage_name(label)}: started"
            else:
                if self._terminal_progress_active:
                    self.stream.write("\r\x1b[2K\n")
                    self._terminal_progress_active = False
                elapsed_ms = extra.get("elapsed_ms")
                elapsed = (self._elapsed_text(elapsed_ms)
                           if type(elapsed_ms) is int and elapsed_ms >= 0 else "unknown time")
                text = (f"{self._display_stage_name(label)}: "
                        f"{str(extra.get('outcome', 'finished')).lower()} after {elapsed}")
            self.stream.write(text + "\n")
            self.stream.flush()
            return
        timestamp = timestamp.astimezone(datetime.timezone.utc)
        record = {"event": event, "label": label.value,
                  "timestamp": timestamp.isoformat().replace("+00:00", "Z"), **extra}
        self.stream.write("system_vm_stage=" + json.dumps(record, separators=(",", ":")) + "\n")
        self.stream.flush()


def terminal_stage_outcomes(records: Mapping[str, Mapping[str, object]],
                            order: tuple[str, ...], *,
                            dependencies: Mapping[str, tuple[str, ...]] | None = None,
                            not_applicable: Mapping[str, str] | None = None
                            ) -> list[dict[str, object]]:
    """Resolve concise terminal outcomes without turning blocked work into failures.

    Only records for work actually attempted contribute to the failure list.
    Missing outcomes are N/A only when explicitly excluded for the lane. All
    other missing stages remain NOT RUN, with blocking prerequisite outcomes named.
    """
    allowed = {"PASS", "FAIL", "NOT RUN"}
    dependencies = {} if dependencies is None else dependencies
    not_applicable = {} if not_applicable is None else not_applicable
    keys = set(order)
    positions = {key: index for index, key in enumerate(order)}
    if (len(keys) != len(order)
            or set(records) - keys
            or set(dependencies) - keys
            or set(not_applicable) - keys
            or any(type(reason) is not str for reason in not_applicable.values())
            or any(dependency not in keys or positions[dependency] >= positions[key]
                   for key, requirements in dependencies.items()
                   for dependency in requirements)):
        raise ValueError("stage outcome dependency graph is invalid")
    resolved: dict[str, dict[str, object]] = {}
    for key in order:
        record = records.get(key)
        if record is not None:
            status = record.get("status")
            reason = record.get("reason")
            duration = record.get("duration_ms")
            if (status not in allowed or type(reason) is not str
                    or (duration is not None and (type(duration) is not int or duration < 0))):
                raise ValueError("stage outcome record is invalid")
            resolved[key] = {**record, "stage": key}
            continue
        if key in not_applicable:
            status, reason = "N/A", not_applicable[key]
        else:
            blocked = [dependency for dependency in dependencies.get(key, ())
                       if dependency in resolved
                       and resolved[dependency].get("status") != "PASS"]
            if blocked:
                status = "NOT RUN"
                reason = "prerequisite did not pass: " + ", ".join(
                    f"{dependency} ({resolved[dependency]['status']})" for dependency in blocked)
            else:
                status, reason = "NOT RUN", "stage not reached"
        resolved[key] = {
            "stage": key, "status": status,
            "reason": sanitize_output(str(reason), limit=200) or "[no detail]",
            "duration_ms": None,
        }
    return [resolved[key] for key in order]


def emit_stage_outcome_summary(prefix: str,
                              records: Mapping[str, Mapping[str, object]],
                              order: tuple[str, ...], *,
                              dependencies: Mapping[str, tuple[str, ...]] | None = None,
                              not_applicable: Mapping[str, str] | None = None,
                              stream=None) -> tuple[list[dict[str, object]], list[str]]:
    """Emit one bounded, secret-free summary and return outcomes/failures."""
    if not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", prefix):
        raise ValueError("stage summary prefix is invalid")
    outcomes = terminal_stage_outcomes(
        records, order, dependencies=dependencies, not_applicable=not_applicable)
    failures = [str(item["stage"]) for item in outcomes
                if item["status"] == "FAIL"]
    outcome = ("FAIL" if failures else
               "NOT RUN" if any(item["status"] == "NOT RUN" for item in outcomes) else "PASS")
    payload = {"schema": 1, "outcome": outcome,
               "attempted_failures": failures, "stages": outcomes}
    target = sys.stdout if stream is None else stream
    target.write(prefix + "=" + json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n")
    target.flush()
    return outcomes, failures


class _LineRedactor:
    """Bound line buffering and suppress multiline private-key material while streaming."""

    def __init__(self, stream, *, max_line_bytes: int = 8192):
        self.stream = stream
        self.max_line_bytes = max_line_bytes
        self.pending = bytearray()
        self.discard_long_line = False
        self.private_key = False
        self.secret_quote: str | None = None

    def feed(self, chunk: bytes, *, final: bool = False) -> None:
        for byte in chunk:
            if byte == 10:
                self._line(bytes(self.pending), newline=True)
                self.pending.clear()
                self.discard_long_line = False
            elif not self.discard_long_line:
                self.pending.append(byte)
                if len(self.pending) > self.max_line_bytes:
                    self.pending.clear()
                    self.discard_long_line = True
        if final:
            if self.pending and not self.discard_long_line:
                self._line(bytes(self.pending), newline=False)
            self.pending.clear()
            if self.discard_long_line:
                self.stream.write("[overlong output line omitted]\n")
                self.stream.flush()

    def _line(self, raw: bytes, *, newline: bool) -> None:
        if self.discard_long_line:
            self.stream.write("[overlong output line omitted]\n")
            self.stream.flush()
            return
        line = raw.decode("utf-8", "replace")
        if self.private_key:
            if "-----END " in line and "PRIVATE KEY-----" in line:
                self.private_key = False
            return
        if "-----BEGIN " in line and "PRIVATE KEY-----" in line:
            self.private_key = not ("-----END " in line and "PRIVATE KEY-----" in line)
            self.stream.write("[REDACTED PRIVATE KEY BLOCK]\n")
            self.stream.flush()
            return
        if self.secret_quote is not None:
            if self.secret_quote in line:
                self.secret_quote = None
            return
        secret_start = re.search(
            r"(?i)\b(?:password|passwd|token|secret|authorization|api[_-]?key|"
            r"private[_-]?key|ssh[_-]?key|host[_-]?key|identity)\b\s*[=:]\s*([\"'])",
            line)
        if secret_start is not None and line.count(secret_start.group(1)) < 2:
            self.secret_quote = secret_start.group(1)
            return
        rendered = sanitize_output(line, limit=self.max_line_bytes)
        if rendered:
            self.stream.write(rendered + ("\n" if newline else ""))
            self.stream.flush()

    def finish(self) -> None:
        self.feed(b"", final=True)


def run_process(argv: list[str], *, timeout: float, capture: bool = True,
                stream: bool = False, output_limit: int = 256 * 1024,
                stream_limit: int = 256 * 1024,
                kill_on_output_limit: bool = False, merge_stderr: bool = False,
                input_data: bytes | None = None,
                stdout_stream=None, stderr_stream=None, env: dict[str, str] | None = None,
                reporter: StageTimer | None = None, stage: Stage | None = None,
                operation: str | None = None, progress_interval: float = 0,
                kill_after: float = 0, new_session: bool = True,
                 preserve_stdout: bool = False,
                 preserve_capture_prefix: bool = False,
                 elapsed_offset_seconds: float = 0,
                 progress: Callable[[float], Mapping[str, object] | None] | None = None,
                 ) -> subprocess.CompletedProcess:
    """Run a child with live, redacted output and bounded capture when requested."""
    if (not isinstance(argv, list) or not argv or any(type(arg) is not str for arg in argv)
            or type(timeout) not in (int, float) or not math.isfinite(timeout) or timeout <= 0
            or type(output_limit) is not int or not 0 < output_limit <= 2 * 1024 * 1024
            or type(stream_limit) is not int or not 0 < stream_limit <= 2 * 1024 * 1024
            or type(kill_after) not in (int, float) or not math.isfinite(kill_after)
            or not 0 <= kill_after <= 5
            or type(progress_interval) not in (int, float)
            or not math.isfinite(progress_interval)
            or progress_interval < 0 or progress_interval > 3600
            or type(elapsed_offset_seconds) not in (int, float)
            or not math.isfinite(elapsed_offset_seconds)
            or elapsed_offset_seconds < 0 or elapsed_offset_seconds > 86400
            or type(preserve_stdout) is not bool
             or type(preserve_capture_prefix) is not bool
             or (progress is not None and not callable(progress))
             or (input_data is not None
                and (type(input_data) is not bytes or len(input_data) > 4096))
            or (preserve_stdout and (merge_stderr or not stream))):
        raise ValueError("subprocess bounds or argv are invalid")
    if stage is not None and not isinstance(stage, Stage):
        raise ValueError("stage reference is not registered")
    if progress_interval and (reporter is None or stage is None):
        raise ValueError("progress requires a shared reporter and allowlisted stage")
    out_target = (sys.stdout.buffer if preserve_stdout and stdout_stream is None
                  else sys.stdout if stdout_stream is None else stdout_stream)
    err_target = sys.stderr if stderr_stream is None else stderr_stream
    if not capture and not stream:
        # Non-capturing calls are visible by default; never silently discard
        # child output when the caller has not requested capture.
        stream = True
    started = time.monotonic()
    interactive_progress = bool(
        progress_interval and getattr(reporter, "interactive", False))
    next_terminal_refresh = started if interactive_progress else None
    saved_handlers = {}

    def restore_signal_handlers() -> None:
        for signum, handler in saved_handlers.items():
            signal.signal(signum, handler)
        saved_handlers.clear()

    if threading.current_thread() is threading.main_thread():
        def interrupt(signum, _frame):
            raise SystemExit(128 + signum)

        for signum in (signal.SIGINT, signal.SIGTERM):
            saved_handlers[signum] = signal.getsignal(signum)
            signal.signal(signum, interrupt)
    try:
        process = subprocess.Popen(
            argv, stdin=subprocess.DEVNULL if input_data is None else subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT if merge_stderr else subprocess.PIPE,
            env=env, start_new_session=new_session)
    except OSError:
        restore_signal_handlers()
        raise
    if input_data is not None:
        try:
            assert process.stdin is not None
            process.stdin.write(input_data)
            process.stdin.close()
        except BaseException:
            try:
                if new_session:
                    os.killpg(process.pid, signal.SIGKILL)
                else:
                    process.kill()
                process.wait(timeout=2)
            except (OSError, subprocess.TimeoutExpired):
                pass
            if process.stdin is not None:
                process.stdin.close()
            restore_signal_handlers()
            raise
    assert process.stdout is not None
    output_buffers = {"stdout": bytearray(), "stderr": bytearray()}
    output_truncated = {"stdout": False, "stderr": False}
    stream_bytes = 0
    stream_truncated = False
    stream_finished = False
    timed_out = False
    kill_deadline = None
    selector = selectors.DefaultSelector()
    redactors = {}
    streams = [(process.stdout, "stdout", out_target)]
    if not merge_stderr:
        assert process.stderr is not None
        streams.append((process.stderr, "stderr", err_target))
    deadline = started + timeout
    next_progress = (started + progress_interval
                     if progress_interval and not interactive_progress else None)
    exceeded_output_limit = False

    def terminate_group(signum: int = signal.SIGKILL) -> None:
        try:
            if new_session:
                os.killpg(process.pid, signum)
            else:
                os.kill(process.pid, signum)
        except ProcessLookupError:
            pass

    try:
        for pipe, name, target in streams:
            os.set_blocking(pipe.fileno(), False)
            selector.register(pipe, selectors.EVENT_READ, name)
            redactors[name] = (
                _LineRedactor(target) if stream and not (preserve_stdout and name == "stdout")
                else None)
    except BaseException:
        terminate_group()
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            pass
        selector.close()
        for pipe, _name, _target in streams:
            try:
                pipe.close()
            except OSError:
                pass
        if process.stdin is not None:
            try:
                process.stdin.close()
            except OSError:
                pass
        restore_signal_handlers()
        raise

    def remember(name: str, chunk: bytes) -> None:
        nonlocal exceeded_output_limit
        if not capture and not kill_on_output_limit:
            return
        buffer = output_buffers[name]
        buffer.extend(chunk)
        if len(buffer) > output_limit:
            output_truncated[name] = True
            if preserve_capture_prefix:
                del buffer[output_limit:]
            else:
                del buffer[:-output_limit]
            if kill_on_output_limit:
                exceeded_output_limit = True
                terminate_group()

    try:
        while selector.get_map() or process.poll() is None:
            now = time.monotonic()
            if not timed_out and now >= deadline:
                timed_out = True
                if kill_after:
                    terminate_group(signal.SIGTERM)
                    kill_deadline = now + kill_after
                else:
                    terminate_group()
            if kill_deadline is not None and now >= kill_deadline:
                terminate_group()
                kill_deadline = None
            if timed_out and kill_deadline is None and process.poll() is None:
                # The timeout escalation was already sent. Keep draining the
                # pipes until the bounded post-kill settle completes.
                terminate_group()
            wait_for = 0.25
            if not timed_out:
                wait_for = min(wait_for, max(0, deadline - now))
            elif kill_deadline is not None:
                wait_for = min(wait_for, max(0, kill_deadline - now))
            if next_progress is not None:
                wait_for = min(wait_for, max(0, next_progress - now))
            if next_terminal_refresh is not None:
                wait_for = min(wait_for, max(0, next_terminal_refresh - now))
            events = selector.select(wait_for) if selector.get_map() else ()
            for key, _mask in events:
                try:
                    chunk = os.read(key.fd, 65536)
                except BlockingIOError:
                    continue
                if not chunk:
                    selector.unregister(key.fileobj)
                    if redactors[key.data] is not None and not stream_finished:
                        redactors[key.data].finish()
                    key.fileobj.close()
                    continue
                remember(key.data, chunk)
                if stream:
                    target = out_target if key.data == "stdout" else err_target
                    available = max(0, stream_limit - stream_bytes)
                    portion = chunk[:available]
                    if portion:
                        if preserve_stdout and key.data == "stdout":
                            target.write(portion)
                            target.flush()
                        else:
                            redactors[key.data].feed(portion)
                        stream_bytes += len(portion)
                    if len(portion) < len(chunk) and not stream_truncated:
                        stream_truncated = True
                        output_truncated[key.data] = True
                        for redactor in redactors.values():
                            if redactor is not None:
                                redactor.finish()
                        stream_finished = True
                        if preserve_stdout:
                            out_target.write(b"\n[bounded-log: output truncated]\n")
                        else:
                            target.write("[streamed output truncated at fixed bound]\n")
                        target.flush()
            now = time.monotonic()
            if (next_progress is not None and now >= next_progress
                    and process.poll() is None):
                elapsed_seconds = max(0.0, now - started)
                fields: dict[str, object] = {"operation": operation or "subprocess"}
                if progress is not None:
                    fields.update(progress(elapsed_seconds) or {})
                now = time.monotonic()
                elapsed_seconds = max(0.0, now - started)
                if elapsed_offset_seconds:
                    fields["startup_elapsed_ms"] = max(
                        0, round((elapsed_offset_seconds + elapsed_seconds) * 1000))
                if not interactive_progress:
                    reporter.progress(
                        stage,
                        elapsed_ms=max(0, round(elapsed_seconds * 1000)),
                        **fields,
                    )
                # Schedule the next observation from callback completion, not
                # from the terminal redraw that preceded it.
                now = time.monotonic()
                next_progress = now + progress_interval
            if (interactive_progress and next_terminal_refresh is not None
                    and now >= next_terminal_refresh and process.poll() is None):
                elapsed_seconds = max(0.0, now - started)
                fields = {"operation": operation or "subprocess"}
                if progress is not None:
                    fields.update(progress(elapsed_seconds) or {})
                now = time.monotonic()
                elapsed_seconds = max(0.0, now - started)
                elapsed = max(0, round(elapsed_seconds * 1000))
                if elapsed_offset_seconds:
                    fields["startup_elapsed_ms"] = max(
                        0, round((elapsed_offset_seconds + elapsed_seconds) * 1000))
                reporter.progress(stage, elapsed_ms=elapsed, **fields)
                next_terminal_refresh = now + TERMINAL_PROGRESS_REFRESH_SECONDS
        try:
            returncode = process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            terminate_group()
            returncode = process.wait(timeout=2)
    except BaseException:
        terminate_group()
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            pass
        raise
    finally:
        selector.close()
        for pipe, _name, _target in streams:
            try:
                pipe.close()
            except OSError:
                pass
        restore_signal_handlers()

    stdout = bytes(output_buffers["stdout"]) if capture and not merge_stderr else None
    stderr = bytes(output_buffers["stderr"]) if capture and not merge_stderr else None
    if merge_stderr and capture:
        stdout = bytes(output_buffers["stdout"])
    result = subprocess.CompletedProcess(argv, returncode, stdout, stderr)
    result.output_truncated = stream_truncated or any(output_truncated.values())
    if timed_out or time.monotonic() >= deadline:
        raise subprocess.TimeoutExpired(argv, timeout, output=stdout, stderr=stderr)
    if exceeded_output_limit:
        result.output_truncated = True
    return result


def _reporter_cli(argv: list[str]) -> int:
    if argv and argv[0] == "run":
        parser = argparse.ArgumentParser(add_help=False)
        parser.add_argument("--timeout", type=float, required=True)
        parser.add_argument("--output-limit", type=int, default=256 * 1024)
        parser.add_argument("--stream-limit", type=int, default=256 * 1024)
        parser.add_argument("--kill-on-output-limit", action="store_true")
        parser.add_argument("--merge-stderr", action="store_true")
        parser.add_argument("--stage")
        parser.add_argument("--stage-token", type=float)
        parser.add_argument("--progress-interval", type=float, default=0)
        parser.add_argument("--operation", default="subprocess")
        parser.add_argument("--kill-after", type=float, default=0)
        parser.add_argument("--inherit-process-group", action="store_true")
        parser.add_argument("--preserve-stdout", action="store_true")
        try:
            separator = argv.index("--")
            options = parser.parse_args(argv[1:separator])
            command = argv[separator + 1:]
            if not command:
                raise ValueError("command is missing")
            reporter = StageTimer(stream=sys.stderr)
            if (options.progress_interval > 0
                    and (options.stage is None or options.stage_token is None)):
                raise ValueError("progress requires a stage label and timer token")
            stage = (None if options.stage is None
                     else stage_from_reference(options.stage))
            if options.stage_token is not None and not math.isfinite(options.stage_token):
                raise ValueError("stage timer token is invalid")
            result = run_process(
                command, timeout=options.timeout, capture=False, stream=True,
                output_limit=options.output_limit, stream_limit=options.stream_limit,
                kill_on_output_limit=options.kill_on_output_limit,
                merge_stderr=options.merge_stderr, reporter=reporter,
                stage=stage, operation=options.operation,
                progress_interval=options.progress_interval,
                kill_after=options.kill_after,
                new_session=not options.inherit_process_group,
                preserve_stdout=options.preserve_stdout,
                stdout_stream=sys.stdout.buffer if options.preserve_stdout else None)
            if result.output_truncated:
                print("shared subprocess output exceeded its fixed bound", file=sys.stderr)
                return 125
            return result.returncode if result.returncode >= 0 else 128 - result.returncode
        except subprocess.TimeoutExpired as error:
            print(f"{parser.prog or 'subprocess'} timed out after {error.timeout}s", file=sys.stderr)
            return 124
        except SystemExit as error:
            if type(error.code) is int:
                return error.code
            if error.code is None:
                return 0
            return 2
        except (IndexError, ValueError):
            return 2
    if argv and argv[0] == "sanitize":
        try:
            limit = int(argv[1]) if len(argv) == 2 else 8192
            if not 0 < limit <= 24 * 1024:
                raise ValueError
            raw = sys.stdin.buffer.read(limit + 1)
            if len(raw) > limit:
                raw = raw[:limit]
            sys.stdout.write(sanitize_output(raw, limit=limit) + "\n")
            return 0
        except (ValueError, OSError):
            return 2
    if not argv or argv[0] not in ("begin", "progress", "end"):
        print("usage: vm-stage-reporting.py {begin|progress|end|sanitize} STAGE_REF [TOKEN] [key=value ...]",
              file=sys.stderr)
        return 2
    action, *args = argv
    if not args:
        return 2
    timer = StageTimer(stream=sys.stderr)
    try:
        stage = stage_from_reference(args.pop(0))
        if action == "begin":
            token = timer.start_stage(stage)
            print(f"{token:.9f}")
            return 0
        if not args:
            return 2
        started = float(args.pop(0))
        if action == "end":
            if len(args) != 1 or args[0] not in ("PASS", "FAIL"):
                return 2
            timer.end_stage(stage, started, args[0])
            return 0
        fields = {}
        for item in args:
            key, separator, value = item.partition("=")
            if not separator:
                return 2
            fields[key] = value
        timer.progress(stage, elapsed_ms=max(0, round((time.monotonic() - started) * 1000)),
                       **fields)
        return 0
    except (TypeError, ValueError) as error:
        print(f"stage report refused: {type(error).__name__}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(_reporter_cli(sys.argv[1:]))

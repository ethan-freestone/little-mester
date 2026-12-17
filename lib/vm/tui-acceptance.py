#!/usr/bin/env python3
"""Shared bounded OpenCode TUI acceptance for singleton and named profiles."""

from __future__ import annotations

import errno
import importlib.util
import os
import pathlib
import select
import signal
import time


OUTPUT_LIMIT = 256 * 1024
READINESS_MARKER = b"Ask anything"
EXIT_DIALOG_MARKER = b"Close Little Mester?"
_STAGE_REPORTING_SPEC = importlib.util.spec_from_file_location(
    "tui_acceptance_stage_reporting", pathlib.Path(__file__).with_name("vm-stage-reporting.py"))
if _STAGE_REPORTING_SPEC is None or _STAGE_REPORTING_SPEC.loader is None:
    raise RuntimeError("shared VM stage reporter is unavailable")
_STAGE_REPORTING = importlib.util.module_from_spec(_STAGE_REPORTING_SPEC)
_STAGE_REPORTING_SPEC.loader.exec_module(_STAGE_REPORTING)
Stage = _STAGE_REPORTING.Stage


class TuiAcceptanceError(RuntimeError):
    """A bounded TUI behavior did not meet its acceptance contract."""


class _OutputBudget:
    """Count and retain bounded terminal output in separate interaction phases."""

    def __init__(self, limit: int = OUTPUT_LIMIT):
        self.limit = limit
        self.bytes_seen = 0
        self.pre_interrupt = bytearray()
        self.post_interrupt = bytearray()

    def write(self, value: bytes) -> None:
        # pexpect uses this logger only for the final EOF wait, after Ctrl+C.
        self.capture(value, after_interrupt=True)

    def capture(self, value: bytes, *, after_interrupt: bool) -> None:
        self.bytes_seen += len(value)
        if self.bytes_seen > self.limit:
            raise TuiAcceptanceError("OpenCode TUI exceeded its bounded terminal output")
        buffer = self.post_interrupt if after_interrupt else self.pre_interrupt
        buffer.extend(value)

    def flush(self) -> None:
        pass


def _read_pty(fd: int) -> bytes | None:
    try:
        value = os.read(fd, 4096)
    except OSError as error:
        if error.errno == errno.EIO:
            return None
        raise
    return value or None


def _wait_for_output(child, marker: bytes, *, deadline: float, phase: str,
                     started: float, reporter, stage: Stage | None,
                     output: _OutputBudget, after_interrupt: bool,
                     progress_interval: float) -> None:
    buffer = output.post_interrupt if after_interrupt else output.pre_interrupt
    fd = child.fileno()
    next_progress = time.monotonic() + progress_interval
    while marker not in buffer:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TuiAcceptanceError(f"OpenCode TUI did not reach {phase} before its deadline")
        try:
            ready, _, _ = select.select([fd], [], [], min(1.0, remaining))
        except InterruptedError:
            continue
        if ready:
            value = _read_pty(fd)
            if value is None:
                raise TuiAcceptanceError(
                    f"OpenCode TUI exited before reaching {phase}")
            output.capture(value, after_interrupt=after_interrupt)
            continue
        now = time.monotonic()
        if reporter is not None and stage is not None and now >= next_progress:
            reporter.progress(
                stage, phase=phase,
                elapsed_ms=max(0, round((now - started) * 1000)),
                bytes_received=output.bytes_seen)
            next_progress = now + progress_interval


def _drain_pre_interrupt_output(child, output: _OutputBudget) -> None:
    """Move all currently readable pre-cancellation bytes into the pre-buffer."""
    fd = child.fileno()
    while True:
        try:
            ready, _, _ = select.select([fd], [], [], 0)
        except InterruptedError:
            continue
        if not ready:
            return
        value = _read_pty(fd)
        if value is None:
            raise TuiAcceptanceError(
                "OpenCode TUI exited before Ctrl+C was sent")
        output.capture(value, after_interrupt=False)


def _wait_for_child_exit(child, *, timeout: float) -> None:
    """Kill the PTY session within a fixed bound while retaining its PID anchor."""
    pid = child.pid
    try:
        # pexpect/ptyprocess creates a session whose process-group leader is pid.
        # Keep the unreaped leader as an identity anchor until the group is dead.
        if os.getpgid(pid) != pid:
            raise TuiAcceptanceError("OpenCode TUI process-group identity changed")
        os.killpg(pid, signal.SIGTERM)
    except ProcessLookupError:
        child.close(force=False)
        return
    except OSError as error:
        raise TuiAcceptanceError("OpenCode TUI cleanup could not signal its process group") from error

    try:
        os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    except ChildProcessError:
        child.close(force=False)
        raise TuiAcceptanceError("OpenCode TUI cleanup lost its process identity") from None

    deadline = time.monotonic() + min(timeout, 1.0)
    while time.monotonic() < deadline:
        try:
            status = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        except ChildProcessError:
            child.close(force=False)
            raise TuiAcceptanceError("OpenCode TUI cleanup lost its process identity") from None
        if status is not None and status.si_pid == pid:
            break
        time.sleep(min(0.02, max(0.0, deadline - time.monotonic())))

    try:
        # The direct child remains unreaped, so the PGID cannot be recycled.
        os.killpg(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except OSError as error:
        raise TuiAcceptanceError("OpenCode TUI cleanup could not kill its process group") from error

    reap_deadline = time.monotonic() + min(timeout, 1.0)
    while time.monotonic() < reap_deadline:
        try:
            status = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        except ChildProcessError:
            child.close(force=False)
            raise TuiAcceptanceError("OpenCode TUI cleanup lost its process identity") from None
        if status is not None and status.si_pid == pid:
            child.close(force=False)
            return
        time.sleep(min(0.02, max(0.0, reap_deadline - time.monotonic())))
    raise TuiAcceptanceError("OpenCode TUI process group did not stop within its cleanup bound")


def qualify_tui(argv: list[str], env: dict[str, str], *,
                readiness_timeout: float = 90,
                dialog_timeout: float = 10,
                completion_timeout: float = 20,
                cleanup_timeout: float = 2,
                reporter=None, stage=None,
                progress_interval: float = 10) -> dict[str, int]:
    """Wait for the actual prompt, cancel without submitting input, and close cleanly."""
    if (not isinstance(argv, list) or not argv or not all(
            isinstance(argument, str) and argument and "\0" not in argument
            for argument in argv)
            or not isinstance(env, dict)
            or any(not isinstance(key, str) or not isinstance(value, str)
                   or "\0" in key or "\0" in value for key, value in env.items())):
        raise ValueError("OpenCode TUI launch context is invalid")
    for value in (readiness_timeout, dialog_timeout, completion_timeout, cleanup_timeout,
                  progress_interval):
        if type(value) not in (int, float) or value <= 0:
            raise ValueError("OpenCode TUI timeout is invalid")

    try:
        import pexpect
    except ImportError as error:
        raise TuiAcceptanceError("python3-pexpect is required for OpenCode TUI acceptance") from error

    output = _OutputBudget()
    try:
        child = pexpect.spawn(
            argv[0], argv[1:], env=env, encoding=None,
            timeout=min(1.0, readiness_timeout), dimensions=(32, 100),
            maxread=4096)
    except OSError as error:
        raise TuiAcceptanceError("OpenCode TUI could not be started") from error
    child.logfile_read = output
    started = time.monotonic()
    primary_error = None
    try:
        _wait_for_output(
            child, READINESS_MARKER, deadline=started + readiness_timeout,
            phase="the Ask anything prompt", started=started, reporter=reporter,
            stage=stage, output=output, after_interrupt=False,
            progress_interval=progress_interval)

        # Keep all bytes observed before cancellation in their own buffer. Drain
        # anything else already readable before sending Ctrl+C, then accept the
        # dialog only from bytes read into the distinct post-interrupt buffer.
        _drain_pre_interrupt_output(child, output)
        child.sendcontrol("c")
        _wait_for_output(
            child, EXIT_DIALOG_MARKER,
            deadline=time.monotonic() + dialog_timeout,
            phase="the unique exit-confirmation dialog", reporter=reporter,
            started=started, stage=stage, output=output, after_interrupt=True,
            progress_interval=progress_interval)
        child.send(b"q")
        try:
            child.expect(pexpect.EOF, timeout=completion_timeout)
        except pexpect.TIMEOUT as error:
            raise TuiAcceptanceError("OpenCode TUI did not complete after confirmation") from error
        child.close()
        if child.exitstatus != 0 or child.signalstatus is not None:
            raise TuiAcceptanceError("OpenCode TUI did not close cleanly")
        return {"elapsed_ms": max(0, round((time.monotonic() - started) * 1000)),
                "bytes_received": output.bytes_seen}
    except BaseException as error:
        primary_error = error
        raise
    finally:
        if not child.closed:
            try:
                _wait_for_child_exit(child, timeout=cleanup_timeout)
            except BaseException as cleanup_error:
                if primary_error is None:
                    raise
                if hasattr(primary_error, "add_note"):
                    primary_error.add_note(
                        f"OpenCode TUI cleanup failed ({type(cleanup_error).__name__})")

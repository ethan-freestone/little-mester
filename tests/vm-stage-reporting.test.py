#!/usr/bin/env python3
"""Offline contracts for the shared CI stage reporter and its consumers."""

from __future__ import annotations

import importlib.util
import io
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock


ROOT = pathlib.Path(__file__).resolve().parent.parent
CHECKER_PATH = ROOT / "scripts/check-stage-contract.py"
SPEC = importlib.util.spec_from_file_location("check_stage_contract", CHECKER_PATH)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("shared stage contract checker is unavailable")
CHECKER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECKER)
REPORTING_PATH = ROOT / "lib/vm/vm-stage-reporting.py"
REPORTING_SPEC = importlib.util.spec_from_file_location("vm_stage_reporting", REPORTING_PATH)
if REPORTING_SPEC is None or REPORTING_SPEC.loader is None:
    raise RuntimeError("shared stage reporter is unavailable")
STAGE_REPORTING = importlib.util.module_from_spec(REPORTING_SPEC)
REPORTING_SPEC.loader.exec_module(STAGE_REPORTING)


class StageReferenceContractTests(unittest.TestCase):
    def test_all_python_and_shell_ci_harness_references_are_registered(self):
        self.assertEqual(CHECKER.check_repository(ROOT), [])

    def test_shared_cli_resolves_enum_member_names_and_rejects_unknown_names(self):
        registered = subprocess.run(
            [sys.executable, "-I", str(ROOT / "lib/vm/vm-stage-reporting.py"),
             "begin", "GUEST_READINESS_SSH"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False)
        self.assertEqual(registered.returncode, 0, registered.stderr)
        self.assertRegex(registered.stdout, r"\A[0-9]+\.[0-9]{9}\n\Z")
        self.assertIn('"label":"guest_readiness_ssh"', registered.stderr)

        progress = subprocess.run(
            [sys.executable, "-I", str(ROOT / "lib/vm/vm-stage-reporting.py"),
             "run", "--timeout", "2", "--stage", "GUEST_READINESS_SSH",
             "--stage-token", "0", "--progress-interval", "0.01", "--",
             sys.executable, "-c", "import time; time.sleep(0.05)"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False)
        self.assertEqual(progress.returncode, 0, progress.stderr)
        self.assertIn('"event":"PROGRESS","label":"guest_readiness_ssh"', progress.stderr)

        invalid = subprocess.run(
            [sys.executable, "-I", str(ROOT / "lib/vm/vm-stage-reporting.py"),
             "begin", "NOT_REGISTERED"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False)
        self.assertEqual(invalid.returncode, 2)
        self.assertEqual(invalid.stdout, "")
        self.assertEqual(invalid.stderr, "stage report refused: ValueError\n")

    def test_invalid_python_and_shell_stage_references_fail_validation(self):
        with tempfile.TemporaryDirectory(prefix="lm-stage-contract-") as temporary:
            root = pathlib.Path(temporary)
            (root / "lib/vm").mkdir(parents=True)
            (root / "tests").mkdir()
            (root / "lib/vm/vm-stage-reporting.py").write_text(
                "from enum import Enum\n"
                "class Stage(str, Enum):\n"
                "    KNOWN = 'known'\n",
                encoding="utf-8")
            (root / "tests/ci-contract.py").write_text(
                "def run(timer):\n"
                "    with timer.timed_stage(Stage.NOT_REGISTERED):\n"
                "        pass\n"
                "    with timer.timed_stage('known'):\n"
                "        pass\n",
                encoding="utf-8")
            (root / "tests/ci-contract.sh").write_text(
                "stage_refs=(KNOWN NOT_REGISTERED)\n"
                "stage_report_ref=not_registered\n",
                encoding="utf-8")

            result = subprocess.run(
                [sys.executable, "-I", str(CHECKER_PATH), "--root", str(root)],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, check=False)

        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("Stage.NOT_REGISTERED is not registered", result.stdout)
        self.assertIn("must use a registered Stage member", result.stdout)
        self.assertIn("invalid stage reference not_registered", result.stdout)

    def test_unrelated_stage_keywords_are_not_stage_reporting(self):
        source = """
class _Pid1HandoffFailure(Exception):
    def __init__(self, message, *, stage):
        pass

def _report_pid1_handoff_failure(error, *, stage=None):
    pass

def helper(*, stage):
    pass

def handoff(error, diagnostic_stage):
    _Pid1HandoffFailure("refused", stage="namespace-open")
    _report_pid1_handoff_failure(error, stage=diagnostic_stage)
    helper(stage=Stage.NOT_REGISTERED)
"""
        diagnostics = CHECKER.validate_python_source(
            pathlib.Path("synthetic.py"), source, {"KNOWN"})

        self.assertEqual(diagnostics, [])

    def test_stage_keyword_contract_is_scoped_to_reporting_apis(self):
        invalid_calls = (
            "run_process(command, stage='not-a-stage')",
            "STAGE_REPORTING.run_process(command, stage='not-a-stage')",
            "run(command, stage=untyped_value)",
            "SINGLETON_CI.run(command, stage=Stage.NOT_REGISTERED)",
            "invoke_lab(command, stage='not-a-stage')",
            "lab.invoke_lab(command, stage='not-a-stage')",
        )
        for call in invalid_calls:
            with self.subTest(call=call):
                diagnostics = CHECKER.validate_python_source(
                    pathlib.Path("synthetic.py"), call, {"KNOWN"})
                self.assertTrue(diagnostics)
                self.assertTrue(any("invalid stage argument" in item
                                    for item in diagnostics), diagnostics)
                expected_reason = (
                    "Stage.NOT_REGISTERED is not registered"
                    if "Stage.NOT_REGISTERED" in call
                    else "must use a registered Stage member")
                self.assertTrue(any(expected_reason in item for item in diagnostics),
                                diagnostics)

        invalid_member = CHECKER.validate_python_source(
            pathlib.Path("synthetic.py"),
            "run_process(command, stage=Stage.NOT_REGISTERED)", {"KNOWN"})
        self.assertTrue(any("Stage.NOT_REGISTERED is not registered" in item
                            for item in invalid_member), invalid_member)

    def test_valid_stage_keywords_and_existing_positional_contracts(self):
        valid_source = """
def run(argv, *, stage: Stage | None = None):
    pass

def wrapper(chosen: Stage, enabled):
    run([], stage=chosen)
    run([], stage=Stage.KNOWN if enabled else None)
    run_process([], stage=Stage.KNOWN)
    STAGE_REPORTING.run_process([], stage=None)
    SINGLETON_CI.run([], stage=Stage.KNOWN)
    invoke_lab([], stage=Stage.KNOWN if enabled else None)
"""
        self.assertEqual(CHECKER.validate_python_source(
            pathlib.Path("synthetic.py"), valid_source, {"KNOWN"}), [])

        invalid_positional = """
timer.timed_stage(Stage.NOT_REGISTERED)
timer.progress('not-a-stage')
timed_run('not-a-stage')
_timed_ci_stage('not-a-stage')
"""
        diagnostics = CHECKER.validate_python_source(
            pathlib.Path("synthetic.py"), invalid_positional, {"KNOWN"})
        rendered = "\n".join(diagnostics)
        for description in ("timed_stage argument", "progress argument",
                            "timed_run argument", "_timed_ci_stage argument"):
            with self.subTest(description=description):
                self.assertIn(f"invalid {description}", rendered)
        self.assertIn("Stage.NOT_REGISTERED is not registered", rendered)
        self.assertIn("must use a registered Stage member", rendered)


class ProcessInputTests(unittest.TestCase):
    def test_run_process_delivers_the_maximum_bounded_stdin_payload(self):
        payload = bytes(range(256)) * 16
        result = STAGE_REPORTING.run_process(
            ["/usr/bin/cat"], timeout=2, input_data=payload, output_limit=len(payload))

        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, payload)
        self.assertEqual(result.stderr, b"")

    def test_run_process_rejects_oversized_stdin_before_spawning_child(self):
        with mock.patch.object(STAGE_REPORTING.subprocess, "Popen") as popen:
            with self.assertRaisesRegex(ValueError, "subprocess bounds or argv are invalid"):
                STAGE_REPORTING.run_process(
                    ["/usr/bin/true"], timeout=2, input_data=b"x" * 4097)

        popen.assert_not_called()

    def test_interactive_stage_progress_uses_spinner_elapsed_and_state_transitions(self):
        class TerminalBuffer(io.StringIO):
            def isatty(self):
                return True

            def fileno(self):
                return 91

        class RecordingTimer(STAGE_REPORTING.StageTimer):
            def __init__(self, stream):
                super().__init__(stream=stream, interactive=True)
                self.samples = []

            def progress(self, label, *, elapsed_ms, **fields):
                self.samples.append((elapsed_ms, fields.copy()))
                super().progress(label, elapsed_ms=elapsed_ms, **fields)

        terminal = TerminalBuffer()
        timer = RecordingTimer(terminal)
        with (
            mock.patch.dict(os.environ, {"TERM": "xterm-256color"}),
            mock.patch.object(STAGE_REPORTING.os, "get_terminal_size",
                              return_value=os.terminal_size((140, 24))),
            mock.patch.object(STAGE_REPORTING, "TERMINAL_PROGRESS_REFRESH_SECONDS", 0.01),
        ):
            self.assertTrue(timer.interactive)
            started = timer.start_stage(STAGE_REPORTING.Stage.PROFILE_VM_START_READINESS)
            result = STAGE_REPORTING.run_process(
                [sys.executable, "-c", "import time; time.sleep(0.07)"],
                timeout=2, capture=True, reporter=timer,
                stage=STAGE_REPORTING.Stage.PROFILE_VM_START_READINESS,
                progress_interval=0.03,
                operation="strict_guest_readiness",
                progress=lambda _elapsed: {
                    "waiting_for": "strict host-key-pinned SSH readiness",
                    "unit_state": "activating" if len(timer.samples) < 2 else "active",
                },
            )
            timer.end_stage(STAGE_REPORTING.Stage.PROFILE_VM_START_READINESS,
                            started, "PASS")

        self.assertEqual(result.returncode, 0)
        self.assertGreaterEqual(len(timer.samples), 3)
        self.assertEqual(
            [sample[0] for sample in timer.samples],
            sorted(sample[0] for sample in timer.samples),
        )
        output = terminal.getvalue()
        self.assertIn("strict host-key-pinned SSH readiness", output)
        self.assertIn("elapsed", output)
        self.assertIn("unit state: activating", output)
        self.assertIn("unit state: activating -> active", output)
        self.assertRegex(output, r"[|/\\-]")
        self.assertNotIn("typical", output)
        self.assertNotIn("next check", output)
        self.assertNotIn("countdown", output)
        self.assertNotIn("system_vm_stage=", output)

    def test_noninteractive_progress_remains_structured_without_terminal_callback(self):
        output = io.StringIO()
        state_checks = []
        timer = STAGE_REPORTING.StageTimer(stream=output)
        self.assertFalse(timer.interactive)
        self.assertEqual(STAGE_REPORTING.TERMINAL_PROGRESS_REFRESH_SECONDS, 0.25)
        started = timer.start_stage(STAGE_REPORTING.Stage.PROFILE_VM_START_READINESS)
        with mock.patch.object(STAGE_REPORTING, "TERMINAL_PROGRESS_REFRESH_SECONDS", 0.25):
            result = STAGE_REPORTING.run_process(
                [sys.executable, "-c", "import time; time.sleep(0.06)"],
                timeout=2, capture=True, reporter=timer,
                stage=STAGE_REPORTING.Stage.PROFILE_VM_START_READINESS,
                progress_interval=0.02,
                elapsed_offset_seconds=60,
                progress=lambda elapsed: (
                    state_checks.append(elapsed)
                    or {"waiting_for": "strict guest SSH readiness", "unit_state": "activating"}),
            )
        timer.end_stage(STAGE_REPORTING.Stage.PROFILE_VM_START_READINESS, started, "PASS")

        self.assertEqual(result.returncode, 0)
        self.assertGreaterEqual(len(state_checks), 2)
        self.assertIn('"event":"PROGRESS","label":"profile_vm_start_readiness"',
                      output.getvalue())
        self.assertIn('"unit_state":"activating"', output.getvalue())
        progress_records = [
            json.loads(line.removeprefix("system_vm_stage="))
            for line in output.getvalue().splitlines()
            if line.startswith("system_vm_stage=")
            and '"event":"PROGRESS"' in line
        ]
        self.assertTrue(progress_records)
        self.assertTrue(all(record["startup_elapsed_ms"] >= 60_000
                            for record in progress_records))
        self.assertNotIn("progress report in", output.getvalue())

    def test_interactive_spinner_tracks_live_state_and_total_elapsed(self):
        class TerminalBuffer(io.StringIO):
            def isatty(self):
                return True

            def fileno(self):
                return 91

        terminal = TerminalBuffer()
        timer = STAGE_REPORTING.StageTimer(stream=terminal, interactive=True)
        checks = []
        with (
            mock.patch.dict(os.environ, {"TERM": "xterm-256color"}),
            mock.patch.object(STAGE_REPORTING.os, "get_terminal_size",
                              return_value=os.terminal_size((120, 24))),
            mock.patch.object(STAGE_REPORTING, "TERMINAL_PROGRESS_REFRESH_SECONDS", 0.01),
        ):
            result = STAGE_REPORTING.run_process(
                [sys.executable, "-c", "import time; time.sleep(0.08)"],
                timeout=2, capture=True, reporter=timer,
                stage=STAGE_REPORTING.Stage.PROFILE_VM_START_READINESS,
                progress_interval=0.03,
                elapsed_offset_seconds=145,
                progress=lambda elapsed: (
                    checks.append(elapsed)
                    or {"waiting_for": "strict guest SSH readiness (systemd "
                        + ("starting" if len(checks) < 2 else "active") + ")",
                        "unit_state": "starting" if len(checks) < 2 else "active"}),
            )

        self.assertEqual(result.returncode, 0)
        self.assertGreaterEqual(len(checks), 2)
        rendered = terminal.getvalue()
        self.assertIn("systemd starting", rendered)
        self.assertIn("systemd active", rendered)
        self.assertIn("unit state: starting -> active", rendered)
        self.assertIn("elapsed 2m 25s", rendered)
        self.assertNotIn("Ariadne", rendered)
        self.assertNotIn("next check", rendered)

    def test_narrow_terminal_progress_stays_on_one_bounded_line(self):
        class TerminalBuffer(io.StringIO):
            def fileno(self):
                return 91

        for width in (24, 60):
            with self.subTest(width=width):
                terminal = TerminalBuffer()
                timer = STAGE_REPORTING.StageTimer(stream=terminal, interactive=True)
                with mock.patch.object(
                        STAGE_REPORTING.os, "get_terminal_size",
                        return_value=os.terminal_size((width, 24))):
                    timer.progress(
                        STAGE_REPORTING.Stage.PROFILE_VM_START_READINESS,
                        elapsed_ms=84_000,
                        waiting_for="strict host-key-pinned SSH readiness",
                        unit_state="activating",
                    )

                rendered = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", terminal.getvalue())
                rows = [row for row in re.split(r"[\r\n]+", rendered) if row]
                normalized = " ".join(rendered.split())
                self.assertTrue(rows)
                self.assertTrue(all(len(row) <= width - 1 for row in rows))
                self.assertIn("elapsed 1m 24s", normalized)
                self.assertIn("unit state: activating", normalized)

    def test_progress_completion_clears_spinner_and_reports_elapsed_outcome(self):
        class TerminalBuffer(io.StringIO):
            def fileno(self):
                return 91

        terminal = TerminalBuffer()
        timer = STAGE_REPORTING.StageTimer(stream=terminal, interactive=True)
        with mock.patch.object(
                STAGE_REPORTING.os, "get_terminal_size",
                return_value=os.terminal_size((30, 24))):
            started = timer.start_stage(STAGE_REPORTING.Stage.PROFILE_VM_START_READINESS)
            timer.progress(
                STAGE_REPORTING.Stage.PROFILE_VM_START_READINESS,
                elapsed_ms=150_000,
                waiting_for="strict guest SSH readiness (systemd activating)",
                unit_state="activating",
            )
            timer.end_stage(STAGE_REPORTING.Stage.PROFILE_VM_START_READINESS, started, "PASS")

        self.assertIn("\x1b[", terminal.getvalue())
        self.assertIn("pass after 2m 30s", terminal.getvalue())

    def test_final_elapsed_advances_from_the_last_cumulative_progress_sample(self):
        class Clock:
            now = 0.0

            def __call__(self):
                return self.now

        clock = Clock()
        terminal = io.StringIO()
        timer = STAGE_REPORTING.StageTimer(
            stream=terminal, monotonic=clock, interactive=True)
        label = STAGE_REPORTING.Stage.PROFILE_VM_START_READINESS
        started = timer.start_stage(label)
        clock.now = 20.0
        timer.progress(
            label, elapsed_ms=20_000, startup_elapsed_ms=145_000,
            waiting_for="strict guest SSH readiness", unit_state="activating")
        clock.now = 30.0
        timer.end_stage(label, started, "PASS")

        self.assertIn("pass after 2m 35s", terminal.getvalue())

    def test_cumulative_elapsed_includes_time_spent_in_state_probe_callback(self):
        class TerminalBuffer(io.StringIO):
            def fileno(self):
                return 91

        terminal = TerminalBuffer()
        timer = STAGE_REPORTING.StageTimer(stream=terminal, interactive=True)
        label = STAGE_REPORTING.Stage.PROFILE_VM_START_READINESS
        started = timer.start_stage(label)
        probes = []

        def slow_probe(elapsed):
            probes.append(elapsed)
            time.sleep(1.05)
            return {"waiting_for": "strict guest SSH readiness", "unit_state": "activating"}

        with (
            mock.patch.object(
                STAGE_REPORTING.os, "get_terminal_size",
                return_value=os.terminal_size((80, 24))),
            mock.patch.object(
                STAGE_REPORTING, "TERMINAL_PROGRESS_REFRESH_SECONDS", 0.01),
        ):
            result = STAGE_REPORTING.run_process(
                [sys.executable, "-c", "import time; time.sleep(0.1)"],
                timeout=3, capture=True, reporter=timer, stage=label,
                progress_interval=0.01, elapsed_offset_seconds=100,
                progress=slow_probe)
        timer.end_stage(label, started, "PASS")

        self.assertEqual(result.returncode, 0)
        self.assertEqual(len(probes), 1)
        self.assertIn("pass after 1m 41s", terminal.getvalue())

    def test_interrupted_terminal_progress_clears_spinner_and_reports_failure(self):
        class TerminalBuffer(io.StringIO):
            def fileno(self):
                return 91

        terminal = TerminalBuffer()
        timer = STAGE_REPORTING.StageTimer(stream=terminal, interactive=True)
        checks = []

        def interrupt_after_progress(_elapsed):
            checks.append(True)
            if len(checks) > 1:
                raise KeyboardInterrupt
            return {"waiting_for": "a bounded child operation", "unit_state": "running"}

        with (
            mock.patch.object(STAGE_REPORTING, "TERMINAL_PROGRESS_REFRESH_SECONDS", 0.01),
            mock.patch.object(STAGE_REPORTING.os, "get_terminal_size",
                              return_value=os.terminal_size((80, 24))),
            self.assertRaises(KeyboardInterrupt),
        ):
            with timer.timed_stage(STAGE_REPORTING.Stage.PROFILE_VM_START_READINESS):
                STAGE_REPORTING.run_process(
                    [sys.executable, "-c", "import time; time.sleep(5)"],
                    timeout=10, reporter=timer,
                    stage=STAGE_REPORTING.Stage.PROFILE_VM_START_READINESS,
                    progress_interval=5, progress=interrupt_after_progress)

        self.assertEqual(len(checks), 2)
        self.assertTrue(terminal.getvalue().endswith(
            "VM startup/readiness: fail after 0s\n"))


if __name__ == "__main__":
    unittest.main()

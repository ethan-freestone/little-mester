#!/usr/bin/env python3
"""Offline contracts for the shared CI stage reporter and its consumers."""

from __future__ import annotations

import importlib.util
import pathlib
import subprocess
import sys
import tempfile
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


if __name__ == "__main__":
    unittest.main()

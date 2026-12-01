#!/usr/bin/env python3
"""Offline contracts for the shared CI stage reporter and its consumers."""

from __future__ import annotations

import importlib.util
import pathlib
import subprocess
import sys
import tempfile
import unittest


ROOT = pathlib.Path(__file__).resolve().parent.parent
CHECKER_PATH = ROOT / "scripts/check-stage-contract.py"
SPEC = importlib.util.spec_from_file_location("check_stage_contract", CHECKER_PATH)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("shared stage contract checker is unavailable")
CHECKER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECKER)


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


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Regression tests for validate's nested hygiene and parallel worker statuses."""

from __future__ import annotations

import os
import pathlib
import subprocess
import tempfile
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]
VALIDATE = ROOT / "scripts/validate"


class ValidateStatusTests(unittest.TestCase):
    def run_parallel(self, mode: str, plan: str) -> subprocess.CompletedProcess[str]:
        environment = os.environ.copy()
        environment["VALIDATE_TEST_PLAN"] = plan
        result = subprocess.run(
            [str(VALIDATE), "__test_all", *mode.split()], cwd=ROOT, env=environment,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False,
            timeout=30)
        return result

    def test_hygiene_worker_propagates_shellcheck_failure(self):
        with tempfile.TemporaryDirectory(prefix="validate-worker-shellcheck-") as temporary:
            fake_shellcheck = pathlib.Path(temporary) / "shellcheck"
            fake_shellcheck.write_text(
                "#!/usr/bin/env bash\nprintf 'injected shellcheck failure\\n' >&2\nexit 23\n",
                encoding="utf-8")
            fake_shellcheck.chmod(0o755)
            environment = os.environ.copy()
            environment["PATH"] = f"{temporary}:{environment['PATH']}"
            result = subprocess.run(
                [str(VALIDATE), "__worker", "hygiene"], cwd=ROOT, env=environment,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False,
                timeout=10)

        self.assertEqual(result.returncode, 23, result.stdout)
        self.assertIn("injected shellcheck failure", result.stdout)
        self.assertNotIn("Python compile, Ruff", result.stdout)
        self.assertNotIn("GitHub Actions workflow validation", result.stdout)

    def test_serial_worker_failure_is_the_final_command_status(self):
        result = self.run_parallel(
            "--serial",
            "bats:0:0.01,python-tests:7:0.01,node-tickets:0:0.01,hygiene:0:0.01")

        self.assertEqual(result.returncode, 7, result.stdout)
        self.assertIn("validate: group=bats result=PASS", result.stdout)
        self.assertIn("validate: group=python-tests result=FAIL status=7", result.stdout)
        self.assertIn("validate: all checks FAIL status=7", result.stdout)
        self.assertNotIn("validate: START group=node-tickets", result.stdout)

    def test_two_workers_keep_failure_after_successful_workers_finish_first(self):
        result = self.run_parallel(
            "--jobs 2",
            "bats:0:0.01,python-tests:19:0.80,node-tickets:0:0.01,hygiene:0:0.01")

        self.assertEqual(result.returncode, 19, result.stdout)
        self.assertIn("validate: group=bats result=PASS", result.stdout)
        self.assertIn("validate: group=node-tickets result=PASS", result.stdout)
        self.assertIn("validate: group=python-tests result=FAIL status=19", result.stdout)
        self.assertIn("validate: all checks FAIL status=19", result.stdout)

    def test_three_workers_keep_failure_after_all_other_workers_succeed(self):
        result = self.run_parallel(
            "--jobs 3",
            "bats:0:0.01,python-tests:31:1.50,node-tickets:0:0.02,hygiene:0:0.01")

        self.assertEqual(result.returncode, 31, result.stdout)
        self.assertIn("validate: group=bats result=PASS", result.stdout)
        self.assertIn("validate: group=node-tickets result=PASS", result.stdout)
        self.assertIn("validate: group=hygiene result=PASS", result.stdout)
        self.assertIn("validate: group=python-tests result=FAIL status=31", result.stdout)
        self.assertIn("validate: all checks FAIL status=31", result.stdout)

    def test_three_workers_keep_first_failure_when_other_workers_are_cancelled(self):
        result = self.run_parallel(
            "--jobs 3",
            "bats:0:0.20,python-tests:43:0.01,node-tickets:0:0.20,hygiene:0:0.01")

        self.assertEqual(result.returncode, 43, result.stdout)
        self.assertIn("validate: group=python-tests result=FAIL status=43", result.stdout)
        self.assertIn("validate: all checks FAIL status=43", result.stdout)
        self.assertNotIn("validate: all checks PASS", result.stdout)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Test bounded diagnostics for failures before named-profile startup."""

from __future__ import annotations

import importlib.util
import os
import pathlib
import stat
import sys
import tempfile
import unittest
from unittest import mock


ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "ci_kvm_profile_diagnostics", ROOT / "tests/ci-kvm-profile.py")
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("could not load hosted profile qualification")
PROFILE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = PROFILE
SPEC.loader.exec_module(PROFILE)


class EarlyProfileDiagnosticTests(unittest.TestCase):
    def test_prestart_failure_writes_minimal_private_bounded_artifact(self):
        with tempfile.TemporaryDirectory(prefix="lm-profile-diagnostics-") as temp:
            failure = RuntimeError("candidate is missing lib/vm/vm-stage-reporting.py")
            with (mock.patch.dict(os.environ, {"RUNNER_TEMP": temp}),
                  mock.patch.object(PROFILE, "PROFILE_STARTED", False),
                  mock.patch.object(PROFILE.SINGLETON_CI, "bounded_diagnostic_command",
                                    side_effect=AssertionError("prestart probes must be skipped"))):
                PROFILE.report_profile_startup_diagnostics(failure)

            artifact = pathlib.Path(temp) / PROFILE.PROFILE_DIAGNOSTIC_NAME
            payload = artifact.read_bytes()
            self.assertLessEqual(len(payload), PROFILE.PROFILE_DIAGNOSTIC_LIMIT)
            self.assertEqual(stat.S_IMODE(artifact.stat().st_mode), 0o600)
            text = payload.decode()
            self.assertIn("profile_started=false", text)
            self.assertIn("failure_type=RuntimeError", text)
            self.assertIn("vm-stage-reporting.py", text)
            self.assertIn("profile_startup_evidence=not-applicable-profile-not-started", text)
            self.assertNotIn("profile-unit-status", text)


if __name__ == "__main__":
    unittest.main()

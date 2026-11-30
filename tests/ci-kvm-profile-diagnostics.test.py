#!/usr/bin/env python3
"""Test bounded diagnostics for failures before named-profile startup."""

from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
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


class ProfileCleanupTests(unittest.TestCase):
    @staticmethod
    def instance():
        return SimpleNamespace(
            vm_unit="profile.service", proxy_unit="profile-proxy.service",
            workspace_unit="profile-workspace.service", metrics_unit="profile-metrics.service",
            workspace_socket=pathlib.Path("/run/profile/virtiofs.sock"),
            qmp_socket=pathlib.Path("/run/profile/qmp.sock"),
            proxy_port_file=pathlib.Path("/run/profile/proxy/port"))

    def test_missing_units_do_not_hide_residual_runtime_evidence(self):
        instance = self.instance()
        with (mock.patch.object(PROFILE.CONTROL, "_instance", return_value=instance),
              mock.patch.object(
                  PROFILE.SINGLETON_CI, "protected_path_lstat",
                  side_effect=lambda path: ({"mode": stat.S_IFSOCK | 0o600}
                                            if pathlib.Path(path) == instance.workspace_socket
                                            else None))):
            with self.assertRaisesRegex(RuntimeError, "runtime evidence remains"):
                PROFILE.cleanup_profile(os.getuid(), "a" * 40)

    def test_nonzero_profile_down_is_a_cleanup_failure(self):
        instance = self.instance()
        root = pathlib.Path("/etc/systemd/system")

        def path_info(path):
            if pathlib.Path(path).parent == root:
                return {"mode": stat.S_IFREG | 0o644, "uid": 0, "gid": 0, "nlink": 1}
            return None

        with (mock.patch.object(PROFILE.CONTROL, "_instance", return_value=instance),
              mock.patch.object(PROFILE.SINGLETON_CI, "protected_path_lstat",
                                side_effect=path_info),
              mock.patch.object(
                  PROFILE, "run",
                  return_value=subprocess.CompletedProcess([], 7)) as run):
            with self.assertRaisesRegex(RuntimeError, "profile down returned 7"):
                PROFILE.cleanup_profile(os.getuid(), "a" * 40)
        run.assert_called_once()

    def test_proc_exposure_qualification_is_a_transient_systemd_probe(self):
        expected = pathlib.Path("/proc/sys/fs/nr_open").read_text().strip()
        output = json.dumps({
            "file_max_hidden": True, "nr_open": expected, "read_only": True}) + "\n"
        with mock.patch.object(
                PROFILE.subprocess, "run",
                return_value=subprocess.CompletedProcess([], 0, output, "")) as run:
            PROFILE.verify_profile_proc_exposure()
        argv = run.call_args.args[0]
        self.assertIn("/usr/bin/systemd-run", argv)
        self.assertIn("--property=TemporaryFileSystem=/proc/sys/fs:ro", argv)
        self.assertIn("--property=BindReadOnlyPaths=/proc/sys/fs/nr_open:/dev/nr_open "
                      "/dev/nr_open:/proc/sys/fs/nr_open", argv)
        script = argv[argv.index("-c") + 1]
        compile(script, "profile-proc-exposure-probe", "exec")

    def test_workspace_process_observation_script_compiles(self):
        unit = ("ActiveState=active\nMainPID=123\n"
                "ControlGroup=/system.slice/profile-workspace.service\n")
        process = json.dumps({"main": {}, "virtiofsd": [], "workspace_identity": None}) + "\n"
        with mock.patch.object(
                PROFILE.SINGLETON_CI, "bounded_diagnostic_command",
                side_effect=[(0, unit, False), (0, process, False)]) as command:
            PROFILE.profile_workspace_process_evidence(
                SimpleNamespace(workspace_unit="profile-workspace.service"), "/tmp")
        script_argv = command.call_args_list[1].args[0]
        script = script_argv[script_argv.index("-c") + 1]
        compile(script, "profile-workspace-process-observation", "exec")


if __name__ == "__main__":
    unittest.main()

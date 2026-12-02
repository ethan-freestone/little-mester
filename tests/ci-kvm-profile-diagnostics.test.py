#!/usr/bin/env python3
"""Test bounded diagnostics for failures before named-profile startup."""

from __future__ import annotations

import contextlib
import importlib.util
import io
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
    def test_workspace_unit_only_preparation_starts_python_with_bytecode_disabled(self):
        instance = SimpleNamespace(name="ci-profile", owner_uid=1000)
        with mock.patch.object(PROFILE, "run") as run:
            PROFILE.prepare_profile_workspace_for_unit_only(
                instance, pathlib.Path("/workspace"), ROOT)
        argv = run.call_args.args[0]
        self.assertIn("-B", argv)
        self.assertLess(argv.index("-B"), argv.index("-I"))
        self.assertEqual(argv[argv.index("-c") + 1].splitlines()[0],
                         "import importlib.machinery,importlib.util,pathlib,sys")

    def test_workspace_prestart_diagnostic_rechecks_host_visible_runtime(self):
        sha = "a" * 40
        lines = []
        failure = PROFILE.OWNER_ACCEPTANCE.GateError(
            "BLOCKED", "installation directory inventory differs: "
            "path='/srv/runtime/lib/vm/__pycache__' observed[uid=0 gid=0 mode=0755]")
        with (mock.patch.object(
                PROFILE, "PROFILE_QUALIFICATION_PHASE",
                PROFILE.Stage.PROFILE_WORKSPACE_UNIT_ONLY_START.value),
              mock.patch.dict(os.environ, {"GITHUB_SHA": sha}),
              mock.patch.object(PROFILE.STAGE_REPORTING, "run_process",
                                return_value=subprocess.CompletedProcess(
                                    [], 1, b"", f"{failure}\n".encode())) as run):
            PROFILE.append_profile_runtime_host_recheck(lines)
        self.assertEqual(len(lines), 1)
        self.assertIn("profile_runtime_host_recheck=FAIL", lines[0])
        self.assertIn("lib/vm/__pycache__", lines[0])
        self.assertIn("uid=0 gid=0 mode=0755", lines[0])
        self.assertEqual(run.call_args.kwargs["timeout"], 15)
        self.assertEqual(run.call_args.kwargs["output_limit"], 8192)

        lines.clear()
        with (mock.patch.object(
                PROFILE, "PROFILE_QUALIFICATION_PHASE",
                PROFILE.Stage.PROFILE_WORKSPACE_UNIT_ONLY_START.value),
              mock.patch.dict(os.environ, {"GITHUB_SHA": sha}),
              mock.patch.object(PROFILE.STAGE_REPORTING, "run_process",
                                return_value=subprocess.CompletedProcess(
                                    [], 0, f"/srv/runtime/{sha}\n".encode(), b""))):
            PROFILE.append_profile_runtime_host_recheck(lines)
        self.assertEqual(lines, [
            f"profile_runtime_host_recheck=PASS sha={sha} path=/srv/runtime/{sha}"])

        lines.clear()
        with (mock.patch.object(
                PROFILE, "PROFILE_QUALIFICATION_PHASE",
                PROFILE.Stage.PROFILE_WORKSPACE_UNIT_ONLY_START.value),
              mock.patch.dict(os.environ, {"GITHUB_SHA": sha}),
              mock.patch.object(PROFILE.STAGE_REPORTING, "run_process",
                                side_effect=subprocess.TimeoutExpired([], 15))):
            PROFILE.append_profile_runtime_host_recheck(lines)
        self.assertEqual(lines, [
            "profile_runtime_host_recheck=unavailable error=TimeoutExpired"])

    def test_run_retains_command_exit_and_separate_captured_streams(self):
        completed = subprocess.CompletedProcess(
            ["/usr/bin/example"], 19, b"stdout evidence\n", b"stderr evidence\n")
        completed.output_truncated = False
        with mock.patch.object(PROFILE.STAGE_REPORTING, "run_process",
                               return_value=completed) as run_process:
            result = PROFILE.run(["/usr/bin/example", "argument"], check=False,
                                 capture_diagnostics=True)
        self.assertEqual(result.stdout, "stdout evidence\n")
        self.assertEqual(result.stderr, "stderr evidence\n")
        self.assertEqual(PROFILE.PROFILE_LAST_COMMAND, ["/usr/bin/example", "argument"])
        self.assertEqual(PROFILE.PROFILE_LAST_COMMAND_RESULT, {
            "returncode": 19, "stdout": "stdout evidence\n",
            "stderr": "stderr evidence\n", "truncated": False,
        })
        self.assertTrue(run_process.call_args.kwargs["capture"])
        self.assertTrue(run_process.call_args.kwargs["stream"])

    def test_prestart_failure_writes_private_bounded_actionable_artifact(self):
        with tempfile.TemporaryDirectory(prefix="lm-profile-diagnostics-") as temp:
            failure = RuntimeError("candidate is missing lib/vm/vm-stage-reporting.py")
            def captured(argv, **_kwargs):
                return subprocess.CompletedProcess(argv, 0, "host-diagnostic\n", "")

            with (mock.patch.dict(os.environ, {"RUNNER_TEMP": temp}),
                  mock.patch.object(PROFILE, "PROFILE_STARTED", False),
                  mock.patch.object(PROFILE, "PROFILE_QUALIFICATION_PHASE", "profile_host_enrollment"),
                  mock.patch.object(PROFILE, "PROFILE_LAST_COMMAND",
                                    ["/usr/bin/sudo", "-n", "/usr/bin/system-vm-install"]),
                  mock.patch.object(PROFILE, "PROFILE_LAST_COMMAND_STAGE", "profile_host_enrollment"),
                  mock.patch.object(PROFILE, "PROFILE_LAST_COMMAND_RESULT", {
                      "returncode": 7, "stdout": "installer stdout\n",
                      "stderr": "installer stderr\n", "truncated": False}),
                  mock.patch.object(PROFILE, "PROFILE_JOURNAL_CURSOR", None),
                  mock.patch.object(PROFILE.STAGE_REPORTING, "run_process",
                                    side_effect=captured) as run,
                  mock.patch.object(PROFILE.SINGLETON_CI, "bounded_diagnostic_command",
                                    side_effect=AssertionError("prestart uses captured diagnostics"))):
                PROFILE.report_profile_startup_diagnostics(failure)

            artifact = pathlib.Path(temp) / PROFILE.PROFILE_DIAGNOSTIC_NAME
            payload = artifact.read_bytes()
            self.assertLessEqual(len(payload), PROFILE.PROFILE_DIAGNOSTIC_LIMIT)
            self.assertEqual(stat.S_IMODE(artifact.stat().st_mode), 0o600)
            text = payload.decode()
            self.assertIn("profile_started=false", text)
            self.assertIn("failure_type=RuntimeError", text)
            self.assertIn("vm-stage-reporting.py", text)
            self.assertIn("profile_startup_evidence=profile-not-started", text)
            self.assertIn("qualification_phase=profile_host_enrollment", text)
            self.assertIn("apparmor-unprivileged-userns-policy", text)
            self.assertIn("installer stdout", text)
            self.assertIn("installer stderr", text)
            self.assertIn("system-journal-since-profile-qualification", text)
            self.assertNotIn("profile-unit-status", text)
            self.assertEqual(run.call_count, 5)

    def test_failed_workspace_diagnostics_keep_structured_journal_refusal_and_process_fields(self):
        instance = SimpleNamespace(
            name="ci-profile", vm_unit="profile.service",
            proxy_unit="profile-proxy.service", workspace_unit="profile-workspace.service",
            metrics_unit="profile-metrics.service", ssh_port=22223, proxy_port=41234,
            metrics_socket=pathlib.Path("/run/profile/metrics.sock"))
        refusal = {
            "__REALTIME_TIMESTAMP": "1764693088329000000",
            "_PID": "4164",
            "_COMM": "python3",
            "_SYSTEMD_UNIT": instance.workspace_unit,
            "_SYSTEMD_INVOCATION_ID": "b" * 32,
            "MESSAGE": "REFUSED: profile workspace unit has unsafe identity or privilege state",
        }
        daemon_error = {
            "__REALTIME_TIMESTAMP": "1764693088328000000",
            "_PID": "4161",
            "_COMM": "virtiofsd",
            "_SYSTEMD_UNIT": instance.workspace_unit,
            "_SYSTEMD_INVOCATION_ID": "b" * 32,
            "MESSAGE": "virtiofsd namespace setup failed: mount operation not permitted",
        }

        def capture(argv):
            if "--output=json" in argv:
                return 0, json.dumps(daemon_error) + "\n" + json.dumps(refusal) + "\n", False
            return 0, "", False

        output = io.StringIO()
        with tempfile.TemporaryDirectory(prefix="profile-structured-journal-") as temporary, \
                contextlib.redirect_stdout(output), \
                mock.patch.dict(os.environ, {
                    "GITHUB_SHA": "a" * 40, "RUNNER_TEMP": temporary}), \
                mock.patch.object(PROFILE, "PROFILE_STARTED", True), \
                mock.patch.object(PROFILE, "append_profile_runtime_host_recheck"), \
                mock.patch.object(PROFILE, "append_last_command_diagnostics"), \
                mock.patch.object(PROFILE.CONTROL, "_instance", return_value=instance), \
                mock.patch.object(PROFILE.SINGLETON_CI, "bounded_diagnostic_command",
                                  side_effect=capture) as commands, \
                mock.patch.object(PROFILE, "profile_workspace_process_evidence", return_value={}), \
                mock.patch.object(PROFILE, "profile_workspace_socket_evidence", return_value={}):
            PROFILE.report_profile_startup_diagnostics(RuntimeError("workspace start failed"))

        text = output.getvalue()
        structured = next(call.args[0] for call in commands.call_args_list
                          if "--output=json" in call.args[0])
        self.assertEqual(structured[structured.index("-u") + 1], instance.vm_unit)
        self.assertIn("--output=json", structured)
        self.assertIn("profile-journal-structured", text)
        self.assertIn("_PID", text)
        self.assertIn("_SYSTEMD_INVOCATION_ID", text)
        self.assertIn("virtiofsd namespace setup failed: mount operation not permitted", text)
        self.assertIn("REFUSED: profile workspace unit has unsafe identity", text)


class ProfileCleanupTests(unittest.TestCase):
    @staticmethod
    def instance():
        return SimpleNamespace(
            vm_unit="profile.service", proxy_unit="profile-proxy.service",
            workspace_unit="profile-workspace.service", metrics_unit="profile-metrics.service",
            workspace_socket=pathlib.Path("/run/profile/virtiofs.sock"),
            metrics_socket=pathlib.Path("/run/profile/metrics.sock"),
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

    def test_profile_proc_exposure_is_qualified_by_actual_workspace_process(self):
        source = pathlib.Path(PROFILE.__file__).read_text()
        self.assertNotIn("verify_profile_proc_exposure", source)
        self.assertIn("proc_exposure", source)
        self.assertIn("profile_workspace_process_evidence", source)
        self.assertIn("timed_run(Stage.PROFILE_WORKSPACE_UNIT_ONLY_START", source)
        self.assertEqual(
            PROFILE.Stage.PROFILE_WORKSPACE_UNIT_ONLY_START.value,
            "profile_workspace_unit_only_start")
        self.assertIn("profile_workspace_socket_evidence", source)

    def test_workspace_proc_assertion_requires_only_read_only_nr_open(self):
        expected = pathlib.Path("/proc/sys/fs/nr_open").read_text().strip()
        evidence = {
            "fs_visible": True,
            "fs_entries": ["nr_open"], "nr_open": expected,
            "nr_open_read_only": True,
            "mount_read_only": {
                "/proc/sys/fs": True,
                "/proc/sys/fs/nr_open": True,
            },
        }
        PROFILE.verify_profile_workspace_proc_exposure(evidence)
        writable_mount = dict(evidence, mount_read_only={
            "/proc/sys/fs": True, "/proc/sys/fs/nr_open": False,
        })
        with self.assertRaisesRegex(RuntimeError, "mount topology is not read-only"):
            PROFILE.verify_profile_workspace_proc_exposure(writable_mount)
        writable_file = dict(evidence, nr_open_read_only=False)
        with self.assertRaisesRegex(RuntimeError, "only read-only nr_open"):
            PROFILE.verify_profile_workspace_proc_exposure(writable_file)
        overexposed = dict(evidence, fs_entries=["file-max", "nr_open"])
        with self.assertRaisesRegex(RuntimeError, "only read-only nr_open"):
            PROFILE.verify_profile_workspace_proc_exposure(overexposed)
        inaccessible = {
            "fs_visible": False,
            "fs_entries": None, "nr_open": None,
            "nr_open_read_only": None,
            "mount_read_only": evidence["mount_read_only"],
        }
        PROFILE.verify_profile_workspace_proc_exposure(inaccessible)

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

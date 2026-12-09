#!/usr/bin/env python3
"""Test bounded diagnostics for failures before/during named-profile startup."""

from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import pathlib
import shlex
import shutil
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
CHECKER_SPEC = importlib.util.spec_from_file_location(
    "workspace_diagnostic_contract_checker",
    ROOT / "scripts/check-workspace-diagnostic-contract.py")
if CHECKER_SPEC is None or CHECKER_SPEC.loader is None:
    raise RuntimeError("could not load workspace diagnostic contract checker")
WORKSPACE_CHECKER = importlib.util.module_from_spec(CHECKER_SPEC)
sys.modules[CHECKER_SPEC.name] = WORKSPACE_CHECKER
CHECKER_SPEC.loader.exec_module(WORKSPACE_CHECKER)


class WorkspaceDiagnosticContractTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="lm-workspace-diagnostic-contract-")
        self.addCleanup(self.temporary.cleanup)
        self.root = pathlib.Path(self.temporary.name)
        for directory in ("lib/vm", "tests", "scripts", "tools"):
            (self.root / directory).mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / "lib/vm/system-vm-workspace.py",
                     self.root / "lib/vm/system-vm-workspace.py")
        shutil.copy2(ROOT / "tests/ci-kvm-profile.py",
                     self.root / "tests/ci-kvm-profile.py")

    def test_unrelated_diagnostic_is_accepted_but_raw_contract_bypass_is_rejected(self):
        unrelated = self.root / "lib/vm/unrelated-diagnostic.py"
        unrelated.write_text(
            'def report():\n    print("unrelated_diagnostic stage=example")\n',
            encoding="utf-8")
        self.assertEqual(WORKSPACE_CHECKER.check_repository(self.root), [])

        unrelated.write_text(
            'def report(stage):\n'
            '    print(f"workspace_diagnostic_v1 {stage}")\n',
            encoding="utf-8")
        diagnostics = WORKSPACE_CHECKER.check_repository(self.root)
        self.assertTrue(any(
            "raw workspace diagnostic prefix bypasses the contract" in item
            for item in diagnostics), diagnostics)

        unrelated.write_text(
            "WORKSPACE_DIAGNOSTIC_HANDOFF_STAGES = frozenset()\n", encoding="utf-8")
        diagnostics = WORKSPACE_CHECKER.check_repository(self.root)
        self.assertTrue(any("duplicate workspace diagnostic registry" in item
                            for item in diagnostics), diagnostics)

        unrelated.write_text(
            "import re\n"
            "WORKSPACE_DIAGNOSTIC_MESSAGE_RE = re.compile(r'workspace_diagnostic_v1 ')\n",
            encoding="utf-8")
        diagnostics = WORKSPACE_CHECKER.check_repository(self.root)
        self.assertTrue(any("duplicate workspace diagnostic parser regex" in item
                            for item in diagnostics), diagnostics)

    def test_contract_module_raw_emitter_is_rejected_and_parser_receiver_is_not_fixed(self):
        contract = self.root / "lib/vm/system-vm-workspace.py"
        original_contract = contract.read_text(encoding="utf-8")
        contract.write_text(
            original_contract
            + '\n\ndef _review_added_raw_emitter():\n'
              '    print(WORKSPACE_DIAGNOSTIC_PREFIX + "{}")\n',
            encoding="utf-8")
        diagnostics = WORKSPACE_CHECKER.check_repository(self.root)
        self.assertTrue(any(
            "raw workspace diagnostic prefix bypasses the contract" in item
            for item in diagnostics), diagnostics)
        contract.write_text(original_contract, encoding="utf-8")

        contract.write_text(
            original_contract + "\nWORKSPACE_DIAGNOSTIC_HANDOFF_STAGES = frozenset()\n",
            encoding="utf-8")
        diagnostics = WORKSPACE_CHECKER.check_repository(self.root)
        self.assertTrue(any("duplicate workspace diagnostic registry" in item
                            for item in diagnostics), diagnostics)
        contract.write_text(original_contract, encoding="utf-8")

        parser = self.root / "tests/ci-kvm-profile.py"
        original_parser = parser.read_text(encoding="utf-8")
        parser.write_text(original_parser.replace(
            "WORKSPACE_POLICY.decode_workspace_diagnostic(message)",
            "renamed_codec.decode_workspace_diagnostic(message)"), encoding="utf-8")
        self.assertEqual(WORKSPACE_CHECKER.check_repository(self.root), [])

        parser.write_text(original_parser.replace(
            "WORKSPACE_POLICY.decode_workspace_diagnostic(message)",
            "WORKSPACE_POLICY.decode(message)"), encoding="utf-8")
        diagnostics = WORKSPACE_CHECKER.check_repository(self.root)
        self.assertTrue(any(
            "journal record parser must call the shared diagnostic decoder" in item
            for item in diagnostics), diagnostics)

    def test_checker_tracks_prefix_and_emitter_aliases_in_contract_module(self):
        contract = self.root / "lib/vm/system-vm-workspace.py"
        original = contract.read_text(encoding="utf-8")
        bypasses = (
            (
                "module prefix alias visible in a producer",
                ("\nRAW_PREFIX = WORKSPACE_DIAGNOSTIC_PREFIX\n"
                 "def _review_added_raw_emitter():\n"
                 "    print(RAW_PREFIX + '{}')\n"),
            ),
            (
                "module-attribute prefix alias",
                ("\nimport codec as codec_alias\n"
                 "def _review_added_raw_emitter():\n"
                 "    print(codec_alias.WORKSPACE_DIAGNOSTIC_PREFIX + '{}')\n"),
            ),
            (
                "aliased print emitter",
                ("\ndef _review_added_raw_emitter():\n"
                 "    raw_prefix = WORKSPACE_DIAGNOSTIC_PREFIX\n"
                 "    emit = print\n"
                 "    emit(raw_prefix + '{}')\n"),
            ),
        )
        for label, bypass in bypasses:
            with self.subTest(bypass=label):
                contract.write_text(original + bypass, encoding="utf-8")
                diagnostics = WORKSPACE_CHECKER.check_repository(self.root)
                self.assertTrue(any(
                    "raw workspace diagnostic prefix bypasses the contract" in item
                    for item in diagnostics), diagnostics)
        contract.write_text(original, encoding="utf-8")
        self.assertEqual(WORKSPACE_CHECKER.check_repository(self.root), [])


class WorkspaceRuntimeProvenanceTests(unittest.TestCase):
    def test_runtime_checkpoint_reports_exact_candidate_source_and_module_digest(self):
        candidate_sha = "a" * 40
        source_sha = "b" * 40
        with tempfile.TemporaryDirectory(prefix="lm-workspace-runtime-provenance-") as raw:
            runtime = pathlib.Path(raw) / candidate_sha
            module = runtime / "lib/vm/system-vm-workspace.py"
            module.parent.mkdir(parents=True)
            module.write_bytes(b"verified installed workspace implementation\n")
            expected_digest = hashlib.sha256(module.read_bytes()).hexdigest()
            output = io.StringIO()
            with (mock.patch.object(PROFILE.OWNER_ACCEPTANCE, "verify_install",
                                    return_value=runtime) as verify,
                  mock.patch.dict(os.environ, {
                      "LM_CI_SOURCE_HEAD_SHA": source_sha,
                  }),
                  contextlib.redirect_stdout(output)):
                result = PROFILE.verify_profile_runtime_checkpoint(
                    "before-workspace-unit-start", candidate_sha)

        self.assertEqual(result, runtime)
        verify.assert_called_once_with(PROFILE.REPO, candidate_sha, PROFILE.CI_INSTALL_PREFIX)
        rendered = output.getvalue()
        self.assertIn(
            f"profile_runtime_tree=PASS checkpoint=before-workspace-unit-start "
            f"candidate_sha={candidate_sha} source_head_sha={source_sha}", rendered)
        self.assertIn(
            f"profile_workspace_module=PASS candidate_sha={candidate_sha} "
            f"source_head_sha={source_sha} runtime_sha={candidate_sha} "
            f"path={module} sha256={expected_digest}", rendered)
        self.assertIn('workspace_unit_exec_argv=["/usr/bin/python3","-B","-I",'
                      f'"{PROFILE.CONTROL_HELPER}","service","workspace","ci-profile"]',
                      rendered)

    def test_diagnostic_prepare_assigns_profile_and_proves_all_services_stopped(self):
        sha = "c" * 40
        workspace = pathlib.Path("/tmp/diagnostic-workspace")
        instance = SimpleNamespace(name="ci-profile", owner_uid=1000)
        mapping = {"state": "ready", "transaction": None,
                   "workspace": {"path": str(workspace)}}
        assigned = SimpleNamespace(
            name="ci-profile", workspace_path=workspace, vm_unit="vm.service",
            proxy_unit="proxy.service", workspace_unit="workspace.service",
            metrics_unit="metrics.service")
        units = (assigned.vm_unit, assigned.proxy_unit,
                 assigned.workspace_unit, assigned.metrics_unit)
        output = io.StringIO()
        with (
            mock.patch.object(PROFILE, "prepare_profile_workspace_for_unit_only") as prepare,
            mock.patch.object(PROFILE, "load_qualification_instance",
                              return_value=(mapping, assigned)),
            mock.patch.object(PROFILE, "verify_profile_runtime_checkpoint") as checkpoint,
            mock.patch.object(PROFILE.CONTROL, "_profile_unit_names", return_value=units),
            mock.patch.object(PROFILE.CONTROL, "_unit_has_pending_job", return_value=False),
            mock.patch.object(PROFILE.SINGLETON_CI, "service_state",
                              return_value={"ActiveState": "inactive", "MainPID": "0"}) as state,
            contextlib.redirect_stdout(output),
        ):
            PROFILE.prepare_workspace_diagnostic_profile(instance, workspace, sha)

        prepare.assert_called_once_with(instance, workspace, PROFILE.REPO)
        checkpoint.assert_called_once_with("before-workspace-unit-start", sha)
        self.assertEqual(state.call_args_list, [mock.call(unit) for unit in units])
        self.assertIn("workspace_diagnostic_profile=READY", output.getvalue())
        self.assertIn("production_workspace_started=false qemu_started=false", output.getvalue())

    def test_diagnostic_prepare_cli_mode_never_dispatches_normal_qualification(self):
        sha = "d" * 40
        with (mock.patch.object(PROFILE.sys, "argv", [str(PROFILE.REPO / "tests/ci-kvm-profile.py"),
                                                        "--workspace-diagnostic-prepare-only"]),
              mock.patch.dict(os.environ, {"GITHUB_SHA": sha}),
              mock.patch.object(PROFILE, "qualification") as qualify):
            self.assertEqual(PROFILE.main(), 0)
        qualify.assert_called_once_with(
            service_only=True, candidate_order_only=False, diagnostic_prepare_only=True)

    def test_diagnostic_prepare_only_requires_the_workspace_service_setup_mode(self):
        self.assertEqual(PROFILE._enrolled_qualification_mode(
            service_only=True, candidate_order_only=False, diagnostic_prepare_only=True),
            ["--enrolled-workspace-diagnostic-prepare-only"])
        with self.assertRaises(ValueError):
            PROFILE._enrolled_qualification_mode(
                service_only=False, candidate_order_only=False, diagnostic_prepare_only=True)


class EarlyProfileDiagnosticTests(unittest.TestCase):
    WORKSPACE_UNIT = "little-mester-vm-profile-0123456789ab-workspace.service"
    INVOCATION_ID = "b" * 32

    @staticmethod
    def workspace_child_state():
        return {
            "namespaces": {
                "user": "4026532444", "mnt": "4026532445",
                "pid": "4026532446", "net": "4026532447",
            },
            "status": {
                "Uid": "0 0 0 0", "Gid": "0 0 0 0", "NSpid": "4164 1",
                "CapEff": "00000000a80425fb", "CapPrm": "00000000a80425fb",
                "CapBnd": "00000000a80425fb", "NoNewPrivs": "0", "Seccomp": "2",
            },
            "uid_map": ["0 1000 1"],
            "gid_map": ["0 1000 1"],
            "setgroups": "deny",
            "security_label": "unconfined",
            "kernel_release": {"state": "available", "value": "6.8.0-fixture"},
            "proc_mount_tree": {
                "state": "available",
                "selection_complete": True,
                "matched_entries": 2,
                "omitted_entries": 0,
                "entries": [
                    {
                        "mount_id": "80", "parent_mount_id": "67", "device": "0:42",
                        "location": "proc-root", "filesystem": "proc",
                        "root_is_slash": True, "read_only": False, "nosuid": True,
                        "nodev": True, "noexec": True, "super_read_only": False,
                        "propagation": [],
                    },
                    {
                        "mount_id": "81", "parent_mount_id": "80", "device": "0:42",
                        "location": "proc-sys", "filesystem": "proc",
                        "root_is_slash": False, "read_only": True, "nosuid": True,
                        "nodev": True, "noexec": True, "super_read_only": False,
                        "propagation": ["master"],
                    },
                ],
            },
            "mounts": {
                "namespace_root": [{
                    "mount_id": "40", "filesystem": "ext4", "read_only": False,
                    "propagation": ["shared"],
                }],
                "minimal_root": [{
                    "mount_id": "41", "filesystem": "tmpfs", "read_only": False,
                    "propagation": [],
                }],
                "assigned_workspace": [{
                    "mount_id": "42", "filesystem": "virtiofs", "read_only": False,
                    "propagation": [],
                }],
                "profile_runtime": "not-mounted",
                "default_workspace_bind": "not-mounted",
                "default_socket_runtime": "not-mounted",
                "fresh_procfs_target": "not-mounted",
                "workspace_bind_target": "not-mounted",
            },
        }

    @classmethod
    def workspace_failure_record(cls):
        message = (
            "workspace namespace child refused: workspace bootstrap "
            "stage=mount-readonly-procfs syscall=mount failed errno=1 (EPERM); "
            "child_state=" + json.dumps(cls.workspace_child_state(), separators=(",", ":")))
        return {
            "_SYSTEMD_UNIT": cls.WORKSPACE_UNIT,
            "_SYSTEMD_INVOCATION_ID": cls.INVOCATION_ID,
            "MESSAGE": message,
        }

    @classmethod
    def current_workspace_failure_record(cls, child_state=None):
        diagnostic = {
            "version": PROFILE.WORKSPACE_POLICY.WORKSPACE_DIAGNOSTIC_VERSION,
            "kind": "bootstrap", "stage": "mount-readonly-procfs",
            "errno": 1, "error": "EPERM", "syscall": "mount",
            "child_state": (cls.workspace_child_state()
                            if child_state is None else child_state),
        }
        message = (PROFILE.WORKSPACE_POLICY.WORKSPACE_DIAGNOSTIC_PREFIX
                   + json.dumps(diagnostic, separators=(",", ":")))
        return {
            "_SYSTEMD_UNIT": cls.WORKSPACE_UNIT,
            "_SYSTEMD_INVOCATION_ID": cls.INVOCATION_ID,
            "MESSAGE": message,
        }

    @classmethod
    def workspace_journal_output(cls):
        failure = cls.workspace_failure_record()
        decoys = [
            {
                "_SYSTEMD_UNIT": cls.WORKSPACE_UNIT,
                "_SYSTEMD_INVOCATION_ID": cls.INVOCATION_ID,
                "MESSAGE": (
                    'REFUSED profile="/sensitive/profile" name="/sensitive/path" '
                    'comm="private-command" path="/private/unit/source"'),
                "profile": "/sensitive/profile", "name": "/sensitive/path",
                "comm": "private-command", "unit_file": "/private/unit/source",
            },
            {
                "_SYSTEMD_UNIT": "unrelated-private-unit.service",
                "MESSAGE": "workspace namespace child refused: /private/exception/path",
                "_EXE": "/private/command/source",
            },
        ]
        return "\n".join(json.dumps(record) for record in (failure, *decoys)) + "\n"

    @staticmethod
    def profile_instance():
        prefix = "little-mester-vm-profile-0123456789ab"
        return SimpleNamespace(
            name="ci-profile", vm_unit=prefix + ".service",
            proxy_unit=prefix + "-proxy.service",
            workspace_unit=prefix + "-workspace.service",
            metrics_unit=prefix + "-metrics.service", ssh_port=22223, proxy_port=41234,
            metrics_socket=pathlib.Path("/run/profile/metrics.sock"))

    @classmethod
    def systemd_properties_output(cls, instance):
        return (
            f"Id={instance.vm_unit}\nInvocationID={'a' * 32}\n"
            f"Id={instance.workspace_unit}\nInvocationID={cls.INVOCATION_ID}\n"
            "ActiveState=failed\nProtectKernelTunables=yes\n")

    @staticmethod
    def hostile_journal_output(argv):
        if "-k" in argv:
            message = (
                'audit: type=1400 audit(1.2:3): apparmor="DENIED" '
                'operation="unshare" class="namespace" denied_mask="rw" '
                'profile="/sensitive/profile" name="/sensitive/path" '
                'comm="private-command" path="/private/host/path" '
                'command="/usr/bin/private-command" pid=123 errno=1')
            return 0, json.dumps({"MESSAGE": message}) + "\n", False
        if "-u" in argv:
            return 0, EarlyProfileDiagnosticTests.workspace_journal_output(), False
        # A global short-iso or JSON journal dump would return arbitrary messages.
        return 0, (
            '2026-12-04T12:00:00Z host kernel: profile="/sensitive/profile" '
            'name="/sensitive/path" comm="private-command" '
            'path="/private/host/path" command="/usr/bin/private-command"\n'), False

    def assert_private_journal_values_absent(self, text):
        for private_value in (
                "/sensitive/profile", "/sensitive/path", "private-command",
                "/private/host/path", "/usr/bin/private-command",
                "/private/unit/source", "/private/command/source",
                "/private/exception/path", "unrelated-private-unit.service",
                "profile=", "name=", "comm="):
            self.assertNotIn(private_value, text)

    def test_embedded_namespace_probe_compiles_and_rejects_input_before_host_access(self):
        source = PROFILE._PROFILE_NAMESPACE_PROBE
        compile(source, "<profile-namespace-probe>", "exec")
        result = subprocess.run(
            [sys.executable, "-I", "-c", source, "0", "1000", "1000", "{}"],
            capture_output=True, text=True, timeout=5)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("invalid fixed profile namespace probe input", result.stderr)
        self.assertNotIn("SyntaxError", result.stderr)

    def test_workspace_unit_only_preparation_starts_python_with_bytecode_disabled(self):
        instance = SimpleNamespace(name="ci-profile", owner_uid=1000)
        with mock.patch.object(PROFILE, "run") as run:
            PROFILE.prepare_profile_workspace_for_unit_only(
                instance, pathlib.Path("/workspace"), ROOT)
        argv = run.call_args.args[0]
        self.assertIn("-B", argv)
        self.assertLess(argv.index("-B"), argv.index("-I"))
        self.assertEqual(argv[argv.index("-c") + 1].splitlines()[0],
                         "import contextlib,importlib.machinery,importlib.util,os,pathlib,sys")
        preparation = argv[argv.index("-c") + 1]
        self.assertNotIn("systemctl start", preparation)
        self.assertNotIn("qemu-system", preparation)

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
        self.assertGreater(run.call_args.kwargs["timeout"], 0)
        self.assertLessEqual(run.call_args.kwargs["timeout"], 60)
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
                if any("journalctl" in str(arg) for arg in argv):
                    return subprocess.CompletedProcess(
                        argv, *self.hostile_journal_output(argv)[:2])
                return subprocess.CompletedProcess(argv, 0, "host-diagnostic\n", "")

            output = io.StringIO()
            with (mock.patch.dict(os.environ, {"RUNNER_TEMP": temp}),
                  contextlib.redirect_stdout(output),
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
                                    side_effect=self.hostile_journal_output) as bounded):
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
            self.assertIn("state=omitted reason=raw-system-journal-disabled", text)
            self.assertIn("kernel-apparmor-audit-since-profile-qualification", text)
            self.assertIn("state=unavailable reason=no-qualification-cursor", text)
            self.assertNotIn("profile-unit-status", text)
            self.assert_private_journal_values_absent(text)
            self.assert_private_journal_values_absent(output.getvalue())
            self.assertEqual(run.call_count, 4)
            self.assertFalse(any(
                any("journalctl" in str(arg) for arg in call.args[0])
                for call in run.call_args_list))
            bounded.assert_not_called()

    def test_prestart_failure_with_cursor_emits_only_safe_kernel_summary(self):
        with tempfile.TemporaryDirectory(prefix="lm-profile-diagnostics-cursor-") as temp:
            output = io.StringIO()

            def captured(argv, **_kwargs):
                if any("journalctl" in str(arg) for arg in argv):
                    return subprocess.CompletedProcess(
                        argv, *self.hostile_journal_output(argv)[:2])
                return subprocess.CompletedProcess(argv, 0, "host-diagnostic\n", "")

            with (mock.patch.dict(os.environ, {"RUNNER_TEMP": temp}),
                  contextlib.redirect_stdout(output),
                  mock.patch.object(PROFILE, "PROFILE_STARTED", False),
                  mock.patch.object(PROFILE, "PROFILE_QUALIFICATION_PHASE", "profile_install"),
                  mock.patch.object(PROFILE, "PROFILE_LAST_COMMAND", None),
                  mock.patch.object(PROFILE, "PROFILE_JOURNAL_CURSOR", "cursor-test"),
                  mock.patch.object(PROFILE.STAGE_REPORTING, "run_process",
                                    side_effect=captured) as run,
                  mock.patch.object(PROFILE.SINGLETON_CI, "bounded_diagnostic_command",
                                    side_effect=self.hostile_journal_output) as bounded):
                PROFILE.report_profile_startup_diagnostics(RuntimeError("profile install failed"))

                artifact = pathlib.Path(temp) / PROFILE.PROFILE_DIAGNOSTIC_NAME
                text = artifact.read_text(encoding="utf-8")
            self.assertIn("state=omitted reason=raw-system-journal-disabled", text)
            self.assertIn("event=apparmor-denied", text)
            self.assertIn("operation=unshare", text)
            self.assert_private_journal_values_absent(text)
            self.assert_private_journal_values_absent(output.getvalue())
            self.assertEqual(run.call_count, 4)
            self.assertFalse(any(
                any("journalctl" in str(arg) for arg in call.args[0])
                for call in run.call_args_list))
            journal_calls = [call.args[0] for call in bounded.call_args_list
                             if any("journalctl" in str(arg) for arg in call.args[0])]
            self.assertEqual(len(journal_calls), 1)
            self.assertIn("-k", journal_calls[0])
            self.assertIn("--after-cursor=cursor-test", journal_calls[0])

    def test_failed_workspace_diagnostics_omit_raw_journals_and_keep_properties(self):
        instance = self.profile_instance()
        commands_seen = []

        def capture(argv):
            commands_seen.append(argv)
            if any("journalctl" in str(arg) for arg in argv):
                return self.hostile_journal_output(argv)
            if len(argv) > 1 and argv[1] == "status":
                return 0, self.hostile_journal_output(argv)[1], False
            if any(str(arg).startswith("--property=") for arg in argv):
                return 0, self.systemd_properties_output(instance), False
            return 0, "", False

        def capture_workspace_journal(argv, **kwargs):
            completed = subprocess.CompletedProcess(
                argv, 0, self.workspace_journal_output().encode(), b"")
            completed.output_truncated = False
            workspace_journal_calls.append((argv, kwargs))
            return completed

        workspace_journal_calls = []
        output = io.StringIO()
        with tempfile.TemporaryDirectory(prefix="profile-structured-journal-") as temporary, \
                contextlib.redirect_stdout(output), \
                mock.patch.dict(os.environ, {
                    "GITHUB_SHA": "a" * 40, "RUNNER_TEMP": temporary}), \
                mock.patch.object(PROFILE, "PROFILE_STARTED", True), \
                mock.patch.object(PROFILE, "PROFILE_JOURNAL_CURSOR", "cursor-test"), \
                mock.patch.object(PROFILE, "append_profile_runtime_host_recheck"), \
                mock.patch.object(PROFILE, "append_last_command_diagnostics"), \
                mock.patch.object(PROFILE.CONTROL, "_instance", return_value=instance), \
                mock.patch.object(PROFILE.SINGLETON_CI, "bounded_diagnostic_command",
                                  side_effect=capture) as commands, \
                mock.patch.object(PROFILE.STAGE_REPORTING, "run_process",
                                  side_effect=capture_workspace_journal), \
                mock.patch.object(PROFILE, "profile_workspace_process_evidence", return_value={}), \
                 mock.patch.object(PROFILE, "profile_workspace_socket_evidence", return_value={}):
            PROFILE.report_profile_startup_diagnostics(RuntimeError("workspace start failed"))
            artifact = pathlib.Path(temporary) / PROFILE.PROFILE_DIAGNOSTIC_NAME
            artifact_text = artifact.read_text(encoding="utf-8")

        text = output.getvalue()
        self.assertIn("profile-unit-properties", text)
        self.assertIn("ActiveState=failed", text)
        self.assertIn("ProtectKernelTunables=yes", text)
        self.assertNotIn("profile-journal-and-serial", text)
        self.assertNotIn("profile-journal-structured", text)
        self.assertNotIn("profile-unit-status", text)
        self.assertIn("state=omitted reason=raw-system-journal-disabled", text)
        self.assertIn("state=omitted reason=raw-system-journal-disabled", artifact_text)
        self.assertIn("profile-workspace-bootstrap-diagnostic", text)
        self.assertIn("stage=mount-readonly-procfs syscall=mount errno=1 (EPERM)", text)
        self.assertIn("stage=mount-readonly-procfs syscall=mount errno=1 (EPERM)", artifact_text)
        for diagnostic_text in (text, artifact_text):
            self.assertEqual(
                diagnostic_text.count("stage=mount-readonly-procfs syscall=mount errno=1 (EPERM)"),
                1)
            self.assertLess(
                diagnostic_text.index("stage=mount-readonly-procfs syscall=mount errno=1 (EPERM)"),
                diagnostic_text.index("--- profile-unit-properties"))
            self.assertIn('"uid_map":["0 1000 1"]', diagnostic_text)
            self.assertIn('"gid_map":["0 1000 1"]', diagnostic_text)
            self.assertIn('"user":"4026532444"', diagnostic_text)
            self.assertIn('"mnt":"4026532445"', diagnostic_text)
            self.assertIn('"pid":"4026532446"', diagnostic_text)
            self.assertIn('"net":"4026532447"', diagnostic_text)
            self.assertIn('"security_label":"unconfined"', diagnostic_text)
            self.assertIn('"kernel_release":{"state":"available",'
                          '"value":"6.8.0-fixture"}', diagnostic_text)
            self.assertIn('"location":"proc-root"', diagnostic_text)
            self.assertIn('"location":"proc-sys"', diagnostic_text)
            self.assertIn('"parent_mount_id":"80"', diagnostic_text)
            self.assertIn('"super_read_only":false', diagnostic_text)
            self.assertIn('"fresh_procfs_target":"not-mounted"', diagnostic_text)
            self.assertIn('"minimal_root":[{"filesystem":"tmpfs","mount_id":"41",'
                          '"propagation":[],"read_only":false}]', diagnostic_text)
            self.assertIn('"assigned_workspace":[{"filesystem":"virtiofs",'
                          '"mount_id":"42","propagation":[],"read_only":false}]',
                          diagnostic_text)
            self.assertIn('"CapEff":"00000000a80425fb"', diagnostic_text)
        self.assertIn("diagnostic_only=repeat-hosted-KVM-qualification-before-any-sandbox-policy-change", text)
        self.assertIn("event=apparmor-denied", text)
        self.assertIn("event=apparmor-denied", artifact_text)
        self.assertIn("operation=unshare", text)
        self.assert_private_journal_values_absent(text)
        self.assert_private_journal_values_absent(artifact_text)
        self.assert_private_journal_values_absent(output.getvalue())
        for diagnostic_text in (text, artifact_text):
            self.assertNotIn("workspace namespace child refused:", diagnostic_text)
            self.assertNotIn('"MESSAGE"', diagnostic_text)
            self.assertNotIn("_SYSTEMD_UNIT", diagnostic_text)
        kernel_journal_calls = [call.args[0] for call in commands.call_args_list
                                if any("journalctl" in str(arg) for arg in call.args[0])]
        self.assertEqual(len(kernel_journal_calls), 1)
        kernel = kernel_journal_calls[0]
        self.assertIn("--after-cursor=cursor-test", kernel)
        self.assertIn("--output=json", kernel)
        self.assertIn("-k", kernel)
        self.assertEqual(len(workspace_journal_calls), 1)
        workspace_argv, workspace_kwargs = workspace_journal_calls[0]
        self.assertEqual(workspace_argv[:4], [
            "/usr/bin/sudo", "-n", "/usr/bin/journalctl", "--no-pager"])
        self.assertIn("--after-cursor=cursor-test", workspace_argv)
        self.assertNotIn("--grep", " ".join(workspace_argv))
        bounded_lines = [index for index, value in enumerate(workspace_argv) if value == "-n"]
        self.assertEqual(workspace_argv[bounded_lines[-1] + 1],
                         str(PROFILE.WORKSPACE_JOURNAL_LIMIT))
        self.assertEqual(workspace_argv[workspace_argv.index("-u") + 1],
                         instance.workspace_unit)
        self.assertFalse(any(arg.startswith("_SYSTEMD_INVOCATION_ID=")
                             for arg in workspace_argv))
        self.assertIn("--output=json", workspace_argv)
        self.assertGreater(workspace_kwargs["timeout"], 0)
        self.assertLessEqual(workspace_kwargs["timeout"], 60)
        self.assertEqual(workspace_kwargs["output_limit"], 64 * 1024)
        self.assertTrue(workspace_kwargs["kill_on_output_limit"])
        self.assertFalse(workspace_kwargs["stream"])
        self.assertTrue(workspace_kwargs["capture"])
        self.assertTrue(workspace_kwargs["merge_stderr"])
        properties = next(call.args[0] for call in commands.call_args_list
                          if any(str(arg).startswith("--property=") for arg in call.args[0]))
        requested = next(arg for arg in properties if str(arg).startswith("--property="))
        self.assertIn("InvocationID", requested)
        self.assertNotIn(self.INVOCATION_ID, text)
        self.assertNotIn("cursor-test", text)
        self.assertNotIn(self.WORKSPACE_UNIT, text)
        self.assertNotIn("_SYSTEMD_INVOCATION_ID", text)
        for name in ("ProtectKernelTunables", "ProtectKernelModules",
                     "ProtectControlGroups", "RestrictSUIDSGID", "LockPersonality"):
            self.assertIn(name, requested)

    def test_poststart_failure_without_cursor_never_queries_any_journal(self):
        instance = self.profile_instance()
        output = io.StringIO()
        bounded_commands = []

        def capture(argv):
            bounded_commands.append(argv)
            if any(str(arg).startswith("--property=") for arg in argv):
                return 0, self.systemd_properties_output(instance), False
            return 0, "", False

        def direct_command(argv, **_kwargs):
            raise AssertionError("journal command must not run without a cursor")

        with tempfile.TemporaryDirectory(prefix="profile-no-cursor-") as temporary, \
                contextlib.redirect_stdout(output), \
                mock.patch.dict(os.environ, {
                    "GITHUB_SHA": "a" * 40, "RUNNER_TEMP": temporary}), \
                mock.patch.object(PROFILE, "PROFILE_STARTED", True), \
                mock.patch.object(PROFILE, "PROFILE_JOURNAL_CURSOR", None), \
                mock.patch.object(PROFILE, "append_profile_runtime_host_recheck"), \
                mock.patch.object(PROFILE, "append_last_command_diagnostics"), \
                mock.patch.object(PROFILE.CONTROL, "_instance", return_value=instance), \
                mock.patch.object(PROFILE.SINGLETON_CI, "bounded_diagnostic_command",
                                  side_effect=capture), \
                mock.patch.object(PROFILE.STAGE_REPORTING, "run_process",
                                  side_effect=direct_command), \
                mock.patch.object(PROFILE, "profile_workspace_process_evidence", return_value={}), \
                mock.patch.object(PROFILE, "profile_workspace_socket_evidence", return_value={}):
            PROFILE.report_profile_startup_diagnostics(RuntimeError("workspace start failed"))
            artifact = pathlib.Path(temporary) / PROFILE.PROFILE_DIAGNOSTIC_NAME
            artifact_text = artifact.read_text(encoding="utf-8")

        for text in (output.getvalue(), artifact_text):
            self.assertIn("profile-workspace-bootstrap-diagnostic", text)
            self.assertIn("state=unavailable reason=no-qualification-cursor", text)
            self.assertIn("state=unavailable reason=no-qualification-cursor", text)
            self.assertNotIn("mount-readonly-procfs", text)
            self.assert_private_journal_values_absent(text)
        self.assertFalse(any("journalctl" in arg for argv in bounded_commands for arg in argv))

    def test_poststart_failure_without_invocation_id_uses_unit_cursor_fallback(self):
        instance = self.profile_instance()
        properties = f"Id={instance.workspace_unit}\nActiveState=failed\n"
        workspace_journal_calls = []
        output = io.StringIO()

        def capture(argv):
            if any(str(arg).startswith("--property=") for arg in argv):
                return 0, properties, False
            if any("journalctl" in str(arg) for arg in argv):
                return self.hostile_journal_output(argv)
            return 0, "", False

        def capture_workspace_journal(argv, **kwargs):
            completed = subprocess.CompletedProcess(
                argv, 0, self.workspace_journal_output().encode(), b"")
            completed.output_truncated = False
            workspace_journal_calls.append((argv, kwargs))
            return completed

        with tempfile.TemporaryDirectory(prefix="profile-no-invocation-") as temporary, \
                contextlib.redirect_stdout(output), \
                mock.patch.dict(os.environ, {
                    "GITHUB_SHA": "a" * 40, "RUNNER_TEMP": temporary}), \
                mock.patch.object(PROFILE, "PROFILE_STARTED", True), \
                mock.patch.object(PROFILE, "PROFILE_JOURNAL_CURSOR", "cursor-test"), \
                mock.patch.object(PROFILE, "append_profile_runtime_host_recheck"), \
                mock.patch.object(PROFILE, "append_last_command_diagnostics"), \
                mock.patch.object(PROFILE.CONTROL, "_instance", return_value=instance), \
                mock.patch.object(PROFILE.SINGLETON_CI, "bounded_diagnostic_command",
                                  side_effect=capture), \
                mock.patch.object(PROFILE.STAGE_REPORTING, "run_process",
                                  side_effect=capture_workspace_journal), \
                mock.patch.object(PROFILE, "profile_workspace_process_evidence", return_value={}), \
                mock.patch.object(PROFILE, "profile_workspace_socket_evidence", return_value={}):
            PROFILE.report_profile_startup_diagnostics(RuntimeError("workspace start failed"))
            artifact = pathlib.Path(temporary) / PROFILE.PROFILE_DIAGNOSTIC_NAME
            artifact_text = artifact.read_text(encoding="utf-8")

        for text in (output.getvalue(), artifact_text):
            self.assertIn("scope=unit-after-cursor", text)
            self.assertIn("stage=mount-readonly-procfs syscall=mount errno=1 (EPERM)", text)
            self.assertIn("diagnostic_only=repeat-hosted-KVM-qualification-before-any-sandbox-policy-change",
                          text)
            self.assertNotIn(self.INVOCATION_ID, text)
            self.assert_private_journal_values_absent(text)
        self.assertEqual(len(workspace_journal_calls), 1)
        argv = workspace_journal_calls[0][0]
        self.assertIn("--after-cursor=cursor-test", argv)
        self.assertEqual(argv[argv.index("-u") + 1], instance.workspace_unit)
        self.assertFalse(any(arg.startswith("_SYSTEMD_INVOCATION_ID=") for arg in argv))

    def test_workspace_journal_falls_back_to_generated_unit_and_cursor_without_invocation(self):
        with mock.patch.object(PROFILE, "PROFILE_JOURNAL_CURSOR", "cursor-test"):
            command = PROFILE.workspace_unit_journal_diagnostic_command(self.WORKSPACE_UNIT, None)
        self.assertIsNotNone(command)
        self.assertIn("--after-cursor=cursor-test", command)
        self.assertNotIn("--grep", " ".join(command))
        bounded_lines = [index for index, value in enumerate(command) if value == "-n"]
        self.assertEqual(command[bounded_lines[-1] + 1],
                         str(PROFILE.WORKSPACE_JOURNAL_LIMIT))
        self.assertEqual(command[command.index("-u") + 1], self.WORKSPACE_UNIT)
        self.assertNotIn("_SYSTEMD_INVOCATION_ID", " ".join(command))
        summary = PROFILE.summarize_workspace_unit_journal_output(
            json.dumps(self.workspace_failure_record()), self.WORKSPACE_UNIT, None)
        self.assertIn("scope=unit-after-cursor", summary)
        self.assertIn("stage=mount-readonly-procfs", summary)

    def test_workspace_journal_includes_scoped_sanitized_startup_messages(self):
        records = [
            {"_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
             "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
             "MESSAGE": "Failed at step EXEC spawning /usr/bin/virtiofsd: No such file or directory"},
            {"UNIT": self.WORKSPACE_UNIT,
             "MESSAGE": "workspace helper refused: token=secret-value"},
            {"_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
             "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
             "MESSAGE": ("Failed to start Little Mester workspace export for profile "
                         "confidential-client at workspaces/private/client")},
            {"_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
             "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
             "MESSAGE": "Main process exited, code=exited, status=1/CONFIDENTIAL_CLIENT"},
            {"_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
             "_SYSTEMD_INVOCATION_ID": "c" * 32,
             "MESSAGE": "ignore stale invocation message"},
            {"_SYSTEMD_UNIT": "foreign.service", "MESSAGE": "ignore foreign message"},
        ]
        summary = PROFILE.summarize_workspace_unit_journal_output(
            "\n".join(json.dumps(record) for record in records),
            self.WORKSPACE_UNIT, self.INVOCATION_ID)

        self.assertIn("Failed at step EXEC", summary)
        self.assertIn("/usr/bin/virtiofsd", summary)
        self.assertIn("workspace helper reported a refusal.", summary)
        self.assertIn("systemd reported workspace service start failure.", summary)
        self.assertIn("Main process exited, code=exited, status=1", summary)
        self.assertNotIn("secret-value", summary)
        self.assertNotIn("confidential-client", summary)
        self.assertNotIn("CONFIDENTIAL_CLIENT", summary)
        self.assertNotIn("workspaces/private/client", summary)
        self.assertNotIn("ignore stale invocation", summary)
        self.assertNotIn("ignore foreign message", summary)

    def test_workspace_diagnostic_contract_reports_hosted_root_and_causal_release(self):
        namespace_failure = {
            "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
            "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
            "MESSAGE": (
                "workspace_pid_namespace_lookup_failure stage=namespace-open "
                "errno=13 errno_name=EACCES"),
        }
        release_eof = {
            "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
            "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
            "MESSAGE": (
                "workspace_pid1_handoff_failure stage=release-eof "
                "errno=none errno_name=none"),
        }
        expected = (
            "state=available scope=unit-after-cursor records=2 malformed=0 ignored=0\n"
            "diagnostic_only=repeat-hosted-KVM-qualification-before-any-sandbox-policy-change\n"
            "failure[1] kind=namespace-lookup stage=namespace-open errno=13 (EACCES)\n"
            "failure[2] kind=pid1-handoff stage=release-eof errno=none (none) "
            "relation=downstream")

        forward = PROFILE.summarize_workspace_unit_journal_output(
            "\n".join(json.dumps(record) for record in
                     (namespace_failure, release_eof)),
            self.WORKSPACE_UNIT, self.INVOCATION_ID)
        reversed_order = PROFILE.summarize_workspace_unit_journal_output(
            "\n".join(json.dumps(record) for record in
                     (release_eof, namespace_failure)),
            self.WORKSPACE_UNIT, self.INVOCATION_ID)
        self.assertEqual(forward, expected)
        self.assertEqual(reversed_order, expected)

    def test_standalone_release_eof_is_cause_unknown_and_unrelated_records_are_ignored(self):
        release_eof = {
            "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
            "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
            "MESSAGE": (
                "workspace_pid1_handoff_failure stage=release-eof "
                "errno=none errno_name=none"),
        }
        standalone = PROFILE.summarize_workspace_unit_journal_output(
            json.dumps(release_eof), self.WORKSPACE_UNIT, self.INVOCATION_ID)
        self.assertIn("stage=release-eof errno=none (none) relation=cause-unknown", standalone)

        unrelated = {
            "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
            "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
            "MESSAGE": "ordinary service progress, not a workspace diagnostic",
        }
        wrong_unit = {
            "_SYSTEMD_UNIT": "unrelated.service",
            "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
            "MESSAGE": release_eof["MESSAGE"],
        }
        summary = PROFILE.summarize_workspace_unit_journal_output(
            "\n".join(json.dumps(record) for record in (unrelated, wrong_unit)),
            self.WORKSPACE_UNIT, self.INVOCATION_ID)
        self.assertIn("records=0 malformed=0 ignored=2", summary)
        self.assertNotIn("malformed=1", summary)

    def test_primary_sorts_ahead_of_cleanup_under_render_cap(self):
        records = [{
            "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
            "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
            "MESSAGE": (
                "workspace_pid1_handoff_failure stage=release-eof "
                "errno=none errno_name=none"),
        } for _ in range(PROFILE.WORKSPACE_JOURNAL_MAX_FAILURES)]
        records.append({
            "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
            "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
            "MESSAGE": (
                "workspace_pid_namespace_lookup_failure stage=namespace-open "
                "errno=13 errno_name=EACCES"),
        })
        summary = PROFILE.summarize_workspace_unit_journal_output(
            "\n".join(json.dumps(record) for record in records),
            self.WORKSPACE_UNIT, self.INVOCATION_ID)
        self.assertIn("failure[1] kind=namespace-lookup stage=namespace-open errno=13 (EACCES)",
                      summary)
        self.assertIn("additional_failures_omitted=1", summary)

    def test_truncated_chronological_prefix_preserves_complete_primary(self):
        primary = self.workspace_failure_record()
        partial_json = '{"_SYSTEMD_UNIT":"' + self.WORKSPACE_UNIT + '","MESSAGE":"secret'
        summary = PROFILE.summarize_workspace_unit_journal_output(
            json.dumps(primary) + "\n" + partial_json,
            self.WORKSPACE_UNIT, self.INVOCATION_ID, truncated=True)

        self.assertIn("state=partial", summary)
        self.assertIn("partial_reason=output-truncated", summary)
        self.assertIn("stage=mount-readonly-procfs", summary)
        self.assertNotIn("secret", summary)
        self.assertNotIn("_SYSTEMD_UNIT", summary)
        self.assertIn("omitted_records=1", summary)

    def test_primary_in_prefix_survives_more_than_record_cap_of_trailing_chatter(self):
        records = [self.workspace_failure_record()]
        records.extend({
            "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
            "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
            "MESSAGE": "ordinary trailing service chatter",
        } for _ in range(PROFILE.WORKSPACE_JOURNAL_LIMIT + 5))
        summary = PROFILE.summarize_workspace_unit_journal_output(
            "\n".join(json.dumps(record) for record in records),
            self.WORKSPACE_UNIT, self.INVOCATION_ID)

        self.assertIn("state=partial", summary)
        self.assertIn("partial_reason=record-count-exceeded", summary)
        self.assertIn("omitted_records=6", summary)
        self.assertIn("stage=mount-readonly-procfs", summary)

    def test_byte_and_record_caps_keep_earliest_primary_and_mark_partial(self):
        primary = self.workspace_failure_record()
        huge_tail = "\n".join(
            json.dumps({
                "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
                "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
                "MESSAGE": "x" * 7000,
            }) for _ in range(10))
        byte_capped = PROFILE.summarize_workspace_unit_journal_output(
            json.dumps(primary) + "\n" + huge_tail,
            self.WORKSPACE_UNIT, self.INVOCATION_ID)
        self.assertIn("state=partial", byte_capped)
        self.assertIn("partial_reason=output-oversized", byte_capped)
        self.assertIn("stage=mount-readonly-procfs", byte_capped)

        records = [primary] + [{
            "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
            "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
            "MESSAGE": "ordinary trailing service chatter",
        } for _ in range(PROFILE.WORKSPACE_JOURNAL_LIMIT + 5)]
        record_capped = PROFILE.summarize_workspace_unit_journal_output(
            "\n".join(json.dumps(record) for record in records),
            self.WORKSPACE_UNIT, self.INVOCATION_ID)
        self.assertIn("state=partial", record_capped)
        self.assertIn("partial_reason=record-count-exceeded", record_capped)
        self.assertIn("omitted_records=6", record_capped)
        self.assertIn("stage=mount-readonly-procfs", record_capped)

    def test_nonzero_journal_result_reports_captured_records_only_as_partial(self):
        record = self.workspace_failure_record()
        summary = PROFILE.summarize_workspace_unit_journal_output(
            json.dumps(record), self.WORKSPACE_UNIT, self.INVOCATION_ID, returncode=1)
        self.assertIn("state=partial", summary)
        self.assertIn("partial_reason=journal-command-failed", summary)
        self.assertIn("stage=mount-readonly-procfs", summary)
        self.assertEqual(PROFILE.summarize_workspace_unit_journal_output(
            "permission denied", self.WORKSPACE_UNIT, self.INVOCATION_ID, returncode=1),
            "state=unavailable reason=journal-command-failed")

    def test_real_journal_acquisition_keeps_primary_at_output_cap(self):
        primary = {
            "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
            "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
            "MESSAGE": (
                "workspace_pid_namespace_lookup_failure stage=namespace-open "
                "errno=13 errno_name=EACCES"),
        }
        cleanup = {
            "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
            "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
            "MESSAGE": (
                "workspace_pid1_handoff_failure stage=release-eof "
                "errno=none errno_name=none"),
        }
        primary_line = json.dumps(primary, separators=(",", ":")) + "\n"
        cleanup_line = json.dumps(cleanup, separators=(",", ":")) + "\n"
        script = (
            "import sys; "
            f"sys.stdout.write({primary_line!r}); "
            f"sys.stdout.write({cleanup_line!r} * 2000); "
            "sys.stdout.flush()")
        with mock.patch.object(
                PROFILE, "workspace_unit_journal_diagnostic_command",
                return_value=[sys.executable, "-c", script]):
            summary = PROFILE.workspace_unit_journal_diagnostic_summary(
                self.WORKSPACE_UNIT, self.INVOCATION_ID)

        self.assertIn("state=partial", summary)
        self.assertIn("partial_reason=output-truncated", summary)
        self.assertIn(
            "failure[1] kind=namespace-lookup stage=namespace-open errno=13 (EACCES)",
            summary)
        self.assertIn("stage=release-eof errno=none (none) relation=downstream", summary)

    def test_journal_timeout_summarizes_captured_primary_as_partial(self):
        primary = {
            "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
            "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
            "MESSAGE": (
                "workspace_pid_namespace_lookup_failure stage=namespace-open "
                "errno=13 errno_name=EACCES"),
        }
        line = json.dumps(primary, separators=(",", ":")) + "\n"
        script = (
            "import sys,time; "
            f"sys.stdout.write({line!r}); "
            "sys.stdout.flush(); time.sleep(30)")
        with (mock.patch.object(
                  PROFILE, "workspace_unit_journal_diagnostic_command",
                  return_value=[sys.executable, "-c", script]),
              mock.patch.object(PROFILE, "WORKSPACE_JOURNAL_TIMEOUT", 1)):
            summary = PROFILE.workspace_unit_journal_diagnostic_summary(
                self.WORKSPACE_UNIT, self.INVOCATION_ID)

        self.assertIn("state=partial", summary)
        self.assertIn("partial_reason=output-truncated+journal-command-timeout", summary)
        self.assertIn(
            "failure[1] kind=namespace-lookup stage=namespace-open errno=13 (EACCES)",
            summary)
        self.assertNotIn("workspace_pid_namespace_lookup_failure", summary)

    def test_candidate_failure_journal_reports_stage_and_errno(self):
        candidate_unit = (
            "little-mester-vm-profile-0123456789ab-workspace-candidate.service")
        record = {
            "_SYSTEMD_UNIT": candidate_unit,
            "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
            "MESSAGE": (
                "workspace namespace child refused: workspace bootstrap "
                "stage=unshare-pid-mount-namespaces "
                "syscall=unshare(CLONE_NEWNS|CLONE_NEWPID) failed errno=1 (EPERM); "
                "child_state=" + json.dumps(self.workspace_child_state(), separators=(",", ":"))),
        }
        summary = PROFILE.summarize_workspace_unit_journal_output(
            json.dumps(record), candidate_unit, self.INVOCATION_ID)
        self.assertIn(
            "failure[1] kind=bootstrap stage=unshare-pid-mount-namespaces "
            "syscall=unshare(CLONE_NEWNS|CLONE_NEWPID) errno=1 (EPERM)", summary)
        self.assertNotIn("PASS", summary)

    def test_qualification_diagnostics_select_each_snapshot_unit_and_phase(self):
        candidate_unit = (
            "little-mester-vm-profile-0123456789ab-workspace-candidate.service")
        snapshots = [
            {"label": "production", "phase": "profile_workspace_unit_only_start",
             "unit": self.WORKSPACE_UNIT},
            {"label": "candidate", "phase": "profile_workspace_candidate_order_start",
             "unit": candidate_unit},
        ]
        commands = []
        journals = []

        def capture(argv):
            commands.append(argv)
            unit = argv[-1]
            return 0, f"Id={unit}\nInvocationID={self.INVOCATION_ID}\nActiveState=failed\n", False

        def journal(unit, invocation_id):
            journals.append((unit, invocation_id))
            return f"selected-unit={unit} selected-invocation={invocation_id}"

        lines = []
        with (mock.patch.object(PROFILE.SINGLETON_CI, "bounded_diagnostic_command",
                                side_effect=capture),
              mock.patch.object(PROFILE, "workspace_unit_journal_diagnostic_summary",
                                side_effect=journal)):
            PROFILE.append_qualification_failure_unit_diagnostics(
                lines, snapshots, "Id,InvocationID,ActiveState")

        self.assertEqual([command[-1] for command in commands],
                         [self.WORKSPACE_UNIT, candidate_unit])
        self.assertEqual(journals, [
            (self.WORKSPACE_UNIT, self.INVOCATION_ID),
            (candidate_unit, self.INVOCATION_ID),
        ])
        rendered = "\n".join(lines)
        self.assertIn(f"phase=profile_workspace_unit_only_start unit={self.WORKSPACE_UNIT}", rendered)
        self.assertIn(f"phase=profile_workspace_candidate_order_start unit={candidate_unit}", rendered)
        self.assertNotIn("InvocationID=", rendered)

    def test_candidate_order_mode_survives_owner_context_dispatch(self):
        self.assertEqual(
            PROFILE._enrolled_qualification_mode(
                service_only=True, candidate_order_only=True),
            ["--enrolled-workspace-order-candidate-only"])
        self.assertEqual(
            PROFILE._enrolled_qualification_mode(
                service_only=True, candidate_order_only=False),
            ["--enrolled-workspace-services"])
        self.assertEqual(
            PROFILE._enrolled_qualification_mode(
                service_only=False, candidate_order_only=False),
            ["--enrolled-profile"])
        with self.assertRaisesRegex(ValueError, "requires service-only mode"):
            PROFILE._enrolled_qualification_mode(
                service_only=False, candidate_order_only=True)

    def test_candidate_order_cli_modes_reach_the_matching_qualification_entrypoint(self):
        with (mock.patch.dict(os.environ, {"GITHUB_SHA": "a" * 40}),
              mock.patch.object(PROFILE.sys, "argv", [
                  str(ROOT / "tests/ci-kvm-profile.py"), "--workspace-order-candidate-only"]),
              mock.patch.object(PROFILE, "qualification") as qualification):
            self.assertEqual(PROFILE.main(), 0)
        self.assertTrue(qualification.called)
        self.assertEqual(qualification.call_args.kwargs,
                         {"service_only": True, "candidate_order_only": True,
                          "diagnostic_prepare_only": False})

        with (mock.patch.dict(os.environ, {"GITHUB_SHA": "a" * 40}),
              mock.patch.object(PROFILE.sys, "argv", [
                  str(ROOT / "tests/ci-kvm-profile.py"),
                  "--enrolled-workspace-order-candidate-only"]),
              mock.patch.object(PROFILE, "qualification_enrolled") as qualification):
            self.assertEqual(PROFILE.main(), 0)
        self.assertTrue(qualification.called)
        self.assertEqual(qualification.call_args.kwargs,
                         {"service_only": True, "candidate_order_only": True,
                          "diagnostic_prepare_only": False})

    def test_workspace_journal_parser_bounds_and_skips_malformed_records_safely(self):
        oversized = json.dumps({
            "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
            "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
            "MESSAGE": "x" * PROFILE.WORKSPACE_JOURNAL_MAX_RECORD_BYTES,
        })
        malformed_message = self.workspace_failure_record()
        malformed_message["MESSAGE"] = malformed_message["MESSAGE"].replace(
            "syscall=mount", "syscall=private-operation")
        invalid_errno = self.workspace_failure_record()
        invalid_errno["MESSAGE"] = invalid_errno["MESSAGE"].replace(
            "errno=1 (EPERM)", "errno=2 (EPERM)")
        bad_state = self.workspace_failure_record()
        bad_state["MESSAGE"] = bad_state["MESSAGE"].replace(
            '"user":"4026532444"', '"user":"/sensitive/path"')
        payload = "\n".join((
            json.dumps(self.workspace_failure_record()),
            json.dumps(malformed_message), json.dumps(invalid_errno),
            json.dumps(bad_state), oversized,
        ))
        summary = PROFILE.summarize_workspace_unit_journal_output(
            payload, self.WORKSPACE_UNIT, self.INVOCATION_ID)
        self.assertIn("records=2 malformed=3 ignored=1", summary)
        self.assertIn("stage=mount-readonly-procfs", summary)
        self.assertIn('"diagnostics":"unavailable"', summary)
        self.assertNotIn("4164", summary)
        self.assertNotIn('"NSpid"', summary)
        self.assertNotIn("/sensitive/path", summary)
        self.assertNotIn("private-operation", summary)
        oversized_summary = PROFILE.summarize_workspace_unit_journal_output(
            "x" * (PROFILE.WORKSPACE_JOURNAL_MAX_BYTES + 1),
            self.WORKSPACE_UNIT, self.INVOCATION_ID)
        self.assertIn("state=partial", oversized_summary)
        self.assertIn("partial_reason=output-oversized", oversized_summary)
        too_many = "\n".join("{}" for _ in range(PROFILE.WORKSPACE_JOURNAL_LIMIT + 1))
        too_many_summary = PROFILE.summarize_workspace_unit_journal_output(
            too_many, self.WORKSPACE_UNIT, self.INVOCATION_ID)
        self.assertIn("state=partial", too_many_summary)
        self.assertIn("partial_reason=record-count-exceeded", too_many_summary)
        self.assertIn("omitted_records=1", too_many_summary)

    def test_workspace_journal_accepts_legacy_child_state_without_new_evidence(self):
        legacy = self.workspace_child_state()
        legacy.pop("kernel_release")
        legacy.pop("proc_mount_tree")
        record = self.workspace_failure_record()
        record["MESSAGE"] = record["MESSAGE"].split("child_state=", 1)[0] + (
            "child_state=" + json.dumps(legacy, separators=(",", ":")))

        summary = PROFILE.summarize_workspace_unit_journal_output(
            json.dumps(record), self.WORKSPACE_UNIT, self.INVOCATION_ID)

        self.assertIn("records=1 malformed=0", summary)
        self.assertIn("stage=mount-readonly-procfs syscall=mount errno=1 (EPERM)", summary)
        self.assertNotIn("kernel_release", summary)
        self.assertNotIn("proc_mount_tree", summary)
        self.assertNotIn("NSpid", summary)

    def test_current_workspace_diagnostic_normalizes_state_without_nspid(self):
        summary = PROFILE.summarize_workspace_unit_journal_output(
            json.dumps(self.current_workspace_failure_record()),
            self.WORKSPACE_UNIT, self.INVOCATION_ID)

        self.assertIn("records=1 malformed=0", summary)
        self.assertIn(
            "failure[1] kind=bootstrap stage=mount-readonly-procfs "
            "syscall=mount errno=1 (EPERM)", summary)
        self.assertIn('"uid_map":["0 1000 1"]', summary)
        self.assertNotIn("NSpid", summary)
        self.assertNotIn("4164", summary)

    def test_workspace_journal_rejects_unsafe_extensions_without_losing_original_failure(self):
        invalid_child_states = []
        invalid_kernel = self.workspace_child_state()
        invalid_kernel["kernel_release"] = {
            "state": "available", "value": "6.8 /private/kernel-build"}
        invalid_child_states.append(invalid_kernel)

        inconsistent_tree = self.workspace_child_state()
        inconsistent_tree["proc_mount_tree"]["matched_entries"] += 1
        invalid_child_states.append(inconsistent_tree)

        unknown_tree_field = self.workspace_child_state()
        unknown_tree_field["proc_mount_tree"]["entries"][0]["source"] = "/private/source"
        invalid_child_states.append(unknown_tree_field)

        boolean_count = self.workspace_child_state()
        boolean_count["proc_mount_tree"]["entries"] = \
            boolean_count["proc_mount_tree"]["entries"][:1]
        boolean_count["proc_mount_tree"]["matched_entries"] = True
        invalid_child_states.append(boolean_count)

        non_boolean_flag = self.workspace_child_state()
        non_boolean_flag["proc_mount_tree"]["entries"][0]["read_only"] = 1
        invalid_child_states.append(non_boolean_flag)

        unknown_location = self.workspace_child_state()
        unknown_location["proc_mount_tree"]["entries"][0]["location"] = "private-location"
        invalid_child_states.append(unknown_location)

        duplicate_mount_id = self.workspace_child_state()
        duplicate_mount_id["proc_mount_tree"]["entries"][1]["mount_id"] = \
            duplicate_mount_id["proc_mount_tree"]["entries"][0]["mount_id"]
        invalid_child_states.append(duplicate_mount_id)

        inconsistent_completeness = self.workspace_child_state()
        inconsistent_completeness["proc_mount_tree"]["selection_complete"] = False
        invalid_child_states.append(inconsistent_completeness)

        for child_state in invalid_child_states:
            record = self.workspace_failure_record()
            record["MESSAGE"] = record["MESSAGE"].split("child_state=", 1)[0] + (
                "child_state=" + json.dumps(child_state, separators=(",", ":")))
            summary = PROFILE.summarize_workspace_unit_journal_output(
                json.dumps(record), self.WORKSPACE_UNIT, self.INVOCATION_ID)
            self.assertIn("records=1 malformed=1", summary)
            self.assertIn("stage=mount-readonly-procfs syscall=mount errno=1 (EPERM)", summary)
            self.assertIn('child_state={"diagnostics":"unavailable"}', summary)
            self.assertNotIn("/private", summary)

        duplicate_child = self.workspace_child_state()
        duplicate_json = json.dumps(duplicate_child, separators=(",", ":"))
        duplicate_json = duplicate_json[:-1] + ',"kernel_release":{"state":"available",'
        duplicate_json += '"value":"duplicate"}}'
        record = self.workspace_failure_record()
        record["MESSAGE"] = record["MESSAGE"].split("child_state=", 1)[0] + (
            "child_state=" + duplicate_json)
        summary = PROFILE.summarize_workspace_unit_journal_output(
            json.dumps(record), self.WORKSPACE_UNIT, self.INVOCATION_ID)
        self.assertIn("records=1 malformed=1", summary)
        self.assertIn("stage=mount-readonly-procfs syscall=mount errno=1 (EPERM)", summary)
        self.assertIn('child_state={"diagnostics":"unavailable"}', summary)
        self.assertNotIn("duplicate", summary)

    def test_kernel_release_schema_enforces_valid_boundary_values(self):
        self.assertEqual(PROFILE._workspace_kernel_release({
            "state": "available", "value": "x" * 128,
        }), {"state": "available", "value": "x" * 128})
        self.assertIsNone(PROFILE._workspace_kernel_release({
            "state": "available", "value": "x" * 129,
        }))
        self.assertEqual(PROFILE._workspace_kernel_release({
            "state": "unavailable", "reason": "read-failed",
        }), {"state": "unavailable", "reason": "read-failed"})
        self.assertIsNone(PROFILE._workspace_kernel_release({
            "state": "unavailable", "reason": "/private/error",
        }))

    def test_workspace_journal_child_state_enforces_proc_tree_byte_and_shape_limits(self):
        child_state = self.workspace_child_state()
        template = child_state["proc_mount_tree"]["entries"][0]
        entries = []
        for index in range(PROFILE.WORKSPACE_PROC_TREE_MAX_ENTRIES):
            entry = dict(template)
            entry["mount_id"] = str(10000000000000000000 + index)
            entry["parent_mount_id"] = "18446744073709551615"
            entry["device"] = "18446744073709551615:18446744073709551615"
            entries.append(entry)
        tree = {
            "state": "available", "selection_complete": True,
            "matched_entries": len(entries), "omitted_entries": 0, "entries": entries,
        }
        self.assertGreater(
            len(json.dumps(tree, separators=(",", ":")).encode("ascii")),
            PROFILE.WORKSPACE_PROC_TREE_MAX_BYTES)
        child_state["proc_mount_tree"] = tree
        self.assertIsNone(PROFILE.normalize_workspace_child_state(child_state))

        record = self.workspace_failure_record()
        record["MESSAGE"] = record["MESSAGE"].split("child_state=", 1)[0] + (
            "child_state=" + json.dumps(child_state, separators=(",", ":")))
        summary = PROFILE.summarize_workspace_unit_journal_output(
            json.dumps(record), self.WORKSPACE_UNIT, self.INVOCATION_ID)
        self.assertIn("stage=mount-readonly-procfs syscall=mount errno=1 (EPERM)", summary)
        self.assertIn('child_state={"diagnostics":"unavailable"}', summary)

    def test_workspace_journal_child_state_enforces_aggregate_bound_without_extensions(self):
        child_state = self.workspace_child_state()
        child_state["uid_map"] = [
            f"{4000000000 + index} {3000000000 + index} 1" for index in range(60)]
        child_state["gid_map"] = list(child_state["uid_map"])

        legacy = dict(child_state)
        legacy.pop("kernel_release")
        legacy.pop("proc_mount_tree")
        self.assertIsNotNone(PROFILE.normalize_workspace_child_state(legacy))
        self.assertIsNone(PROFILE.normalize_workspace_child_state(child_state))

    def test_workspace_journal_normalizes_unrecognized_filesystem_names(self):
        child_state = self.workspace_child_state()
        child_state["mounts"]["namespace_root"][0]["filesystem"] = "private-command"
        record = self.workspace_failure_record()
        record["MESSAGE"] = record["MESSAGE"].split("child_state=", 1)[0] + (
            "child_state=" + json.dumps(child_state, separators=(",", ":")))

        summary = PROFILE.summarize_workspace_unit_journal_output(
            json.dumps(record), self.WORKSPACE_UNIT, self.INVOCATION_ID)

        self.assertIn('"filesystem":"unknown"', summary)
        self.assertNotIn("private-command", summary)

    def test_workspace_journal_capture_permission_error_is_fixed_and_bounded(self):
        with mock.patch.object(PROFILE, "PROFILE_JOURNAL_CURSOR", "cursor-test"), \
                mock.patch.object(PROFILE.STAGE_REPORTING, "run_process",
                                  side_effect=PermissionError("/sensitive/journal/path")) as run:
            summary = PROFILE.workspace_unit_journal_diagnostic_summary(
                self.WORKSPACE_UNIT, self.INVOCATION_ID)
        self.assertEqual(summary, "state=unavailable reason=journal-command-unavailable")
        self.assertNotIn("/sensitive/journal/path", summary)
        self.assertGreater(run.call_args.kwargs["timeout"], 0)
        self.assertLessEqual(run.call_args.kwargs["timeout"], 60)
        self.assertEqual(run.call_args.kwargs["output_limit"], 64 * 1024)

    def test_kernel_journal_probe_is_bounded_and_requires_qualification_cursor(self):
        with mock.patch.object(PROFILE, "PROFILE_JOURNAL_CURSOR", "cursor-value"):
            command = PROFILE.kernel_journal_diagnostic_command()
        self.assertEqual(command[:4], [
            "/usr/bin/sudo", "-n", "/usr/bin/journalctl", "--no-pager"])
        self.assertIn("--after-cursor=cursor-value", command)
        self.assertIn("-k", command)
        self.assertEqual(command[command.index("-n", 4) + 1], "80")
        self.assertIn("--output=json", command)

        with (mock.patch.object(PROFILE, "PROFILE_JOURNAL_CURSOR", None),
              mock.patch.object(PROFILE.SINGLETON_CI, "bounded_diagnostic_command") as run):
            command = PROFILE.kernel_journal_diagnostic_command()
            self.assertIsNone(command)
            self.assertEqual(PROFILE.kernel_journal_diagnostic_summary(),
                             "state=unavailable reason=no-qualification-cursor")
            run.assert_not_called()

    def test_kernel_journal_summary_redacts_untrusted_audit_fields(self):
        message = (
            'audit: type=1400 audit(1.2:3): apparmor="DENIED" '
            'operation="mount" class="file" requested_mask="rw" denied_mask="rw" '
            'profile="/sensitive/profile" name="/sensitive/path" '
            'comm="private-command" pid=4242 uid=1000 errno=-13')
        payload = json.dumps({
            "MESSAGE": message,
            "_PID": "7777",
            "_COMM": "host-command",
            "_SYSTEMD_UNIT": "unrelated-host-unit.service",
            "HOSTNAME": "private-host",
        }) + "\n"
        with mock.patch.object(PROFILE, "PROFILE_JOURNAL_CURSOR", "cursor-value"), \
                mock.patch.object(PROFILE.SINGLETON_CI, "bounded_diagnostic_command",
                                  return_value=(0, payload, False)) as run:
            summary = PROFILE.kernel_journal_diagnostic_summary()

        self.assertEqual(summary, (
            "state=available records=1 malformed=0\n"
            "event=apparmor-denied class=file denied_mask=rw errno=-13 operation=mount "
            "pid=4242 requested_mask=rw uid=1000"))
        for private_value in (
                "/sensitive/profile", "/sensitive/path", "private-command",
                "host-command", "unrelated-host-unit.service", "private-host",
                "profile=", "name=", "comm=", "_PID", "_SYSTEMD_UNIT"):
            self.assertNotIn(private_value, summary)
        argv = run.call_args.args[0]
        self.assertIn("--after-cursor=cursor-value", argv)
        self.assertIn("--output=json", argv)

    def test_kernel_journal_summary_handles_truncated_oversized_and_unreadable_input(self):
        secret = json.dumps({"MESSAGE": 'audit: name="/sensitive/path"'})
        self.assertEqual(PROFILE.summarize_kernel_journal_output(
            secret, truncated=True), "state=unavailable reason=output-truncated")
        self.assertEqual(PROFILE.summarize_kernel_journal_output(
            "x" * (PROFILE.KERNEL_JOURNAL_MAX_BYTES + 1)),
            "state=unavailable reason=output-oversized")
        oversized_record = json.dumps({"MESSAGE": "audit: type=1400 " + "x" * 9000})
        self.assertEqual(PROFILE.summarize_kernel_journal_output(oversized_record),
                         "state=available records=0 malformed=1")

        with mock.patch.object(PROFILE, "PROFILE_JOURNAL_CURSOR", "cursor-value"), \
                mock.patch.object(PROFILE.SINGLETON_CI, "bounded_diagnostic_command",
                                  return_value=(1, "permission denied /sensitive/path", False)):
            denied = PROFILE.kernel_journal_diagnostic_summary()
        self.assertEqual(denied, "state=unavailable reason=journal-command-failed")
        self.assertNotIn("/sensitive/path", denied)

        with mock.patch.object(PROFILE, "PROFILE_JOURNAL_CURSOR", "cursor-value"), \
                mock.patch.object(PROFILE.SINGLETON_CI, "bounded_diagnostic_command",
                                  side_effect=PermissionError("/sensitive/path")):
            unavailable = PROFILE.kernel_journal_diagnostic_summary()
        self.assertEqual(unavailable,
                         "state=unavailable reason=journal-command-unavailable")
        self.assertNotIn("/sensitive/path", unavailable)


class PublicProfileWorkspaceReassignmentTests(unittest.TestCase):
    def test_export_absence_probe_is_bounded_to_a_safe_workspace_leaf(self):
        command = PROFILE.profile_workspace_export_absence_command(
            ".profile-a-only-marker")
        argv = shlex.split(command)
        self.assertEqual(argv[:2], ["python3", "-I"])
        self.assertEqual(argv[2], "-c")
        source = argv[3]
        compile(source, "workspace-export-absence", "exec")
        self.assertIn("'/workspace/.profile-a-only-marker'", source)
        self.assertIn("FileNotFoundError", source)
        self.assertIn("old workspace export is visible", source)
        for unsafe in ("../outside", "/etc/passwd", "a/b", ""):
            with self.subTest(unsafe=unsafe), self.assertRaises(RuntimeError):
                PROFILE.profile_workspace_export_absence_command(unsafe)

    def test_public_reassignment_checks_old_export_disk_and_live_peer(self):
        sha = "a" * 40
        with tempfile.TemporaryDirectory(prefix="lm-profile-public-switch-test-") as raw:
            root = pathlib.Path(raw)
            workspace_a = root / "workspace-a"
            workspace_b = root / "workspace-b"
            denied = root / "workspace-denied"
            for path in (workspace_a, workspace_b, denied):
                path.mkdir(mode=0o700)
            old_token = "workspace-a-token"
            (workspace_a / ".profile-host-fixture").write_text(old_token, encoding="ascii")
            primary = SimpleNamespace(
                name="ci-profile", owner_uid=1000, runtime_sha=sha,
                vm_unit="ci-profile.service", proxy_unit="ci-profile-proxy.service",
                workspace_unit="ci-profile-workspace.service",
                metrics_unit="ci-profile-metrics.service", workspace_path=workspace_a)
            peer = SimpleNamespace(
                name="ci-profile-peer", owner_uid=1000, runtime_sha=sha,
                vm_unit="ci-profile-peer.service", proxy_unit="ci-profile-peer-proxy.service",
                workspace_unit="ci-profile-peer-workspace.service",
                metrics_unit="ci-profile-peer-metrics.service", workspace_path=root / "peer")
            states = {unit: {"ActiveState": "active", "MainPID": str(100 + index)}
                      for index, unit in enumerate((
                          primary.vm_unit, primary.proxy_unit, primary.workspace_unit,
                          primary.metrics_unit, peer.vm_unit, peer.proxy_unit,
                          peer.workspace_unit, peer.metrics_unit))}
            assigned = {"path": workspace_a}

            def switch_command(argv, **_kwargs):
                operation = argv[3]
                name = argv[4]
                if name == primary.name and operation == "up" and "--dir" in argv:
                    requested = pathlib.Path(argv[argv.index("--dir") + 1])
                    if requested == denied:
                        return subprocess.CompletedProcess(argv, 3, "", "active refusal")
                    assigned["path"] = requested
                if name == primary.name:
                    active = operation == "up"
                    for unit in (primary.vm_unit, primary.proxy_unit,
                                 primary.workspace_unit, primary.metrics_unit):
                        states[unit] = ({"ActiveState": "active", "MainPID": "999"}
                                        if active else
                                        {"ActiveState": "inactive", "MainPID": "0"})
                return subprocess.CompletedProcess(argv, 0, "", "")

            def load_instance(name, owner_uid, runtime_sha):
                current = primary if name == primary.name else peer
                loaded = SimpleNamespace(**vars(current))
                if name == primary.name:
                    loaded.workspace_path = assigned["path"]
                return ({"workspace": {"path": str(loaded.workspace_path)},
                         "runtime": {"sha": runtime_sha}}, loaded)

            def write_workspace_fixture(instance, workspace, expected):
                host_input = workspace / ".profile-host-fixture"
                host_input.write_text(expected, encoding="ascii")
                guest_output = workspace / ".profile-guest-fixture"
                guest_output.write_text("guest-workspace-" + expected, encoding="ascii")
                return guest_output

            with (mock.patch.object(PROFILE, "run", side_effect=switch_command) as run,
                  mock.patch.object(PROFILE, "load_qualification_instance",
                                    side_effect=load_instance),
                  mock.patch.object(PROFILE.SINGLETON_CI, "service_state",
                                    side_effect=lambda unit: dict(states[unit])),
                  mock.patch.object(PROFILE, "verify_profile_workspace_service",
                                    return_value={"unit": {"ActiveState": "active"}}),
                  mock.patch.object(PROFILE, "verify_profile_workspace",
                                    side_effect=write_workspace_fixture),
                  mock.patch.object(PROFILE, "verify_profile_workspace_readback") as readback,
                  mock.patch.object(PROFILE, "profile_guest_ssh", return_value=b"") as guest_ssh,
                  mock.patch.object(
                      PROFILE.SYSTEM_ACCEPTANCE, "_guest_persistence_marker_command",
                      side_effect=lambda operation, *_args:
                      f"{operation} persistent guest disk marker")):
                result = PROFILE.qualify_public_workspace_reassignment(
                    primary, peer, workspace_a, workspace_b, denied, old_token,
                    "disk-marker", "disk-value", {"PATH": "/usr/bin"})

            self.assertEqual(result.workspace_path, workspace_b)
            self.assertEqual((workspace_a / ".profile-host-fixture").read_text(), old_token)
            self.assertEqual((workspace_b / ".profile-host-fixture").read_text(),
                             "workspace-b-token")
            self.assertEqual(readback.call_count, 1)
            guest_commands = [call.args[1] for call in guest_ssh.call_args_list]
            self.assertIn("verify persistent guest disk marker", guest_commands)
            self.assertEqual(guest_commands.count("verify persistent guest disk marker"), 2)
            self.assertEqual(guest_commands.count("remove persistent guest disk marker"), 1)
            commands = [call.args[0] for call in run.call_args_list]
            self.assertEqual(len(commands), 5)
            self.assertEqual(commands[0][3:5], ["up", "ci-profile"])
            self.assertIn(str(denied), commands[0])
            self.assertEqual(commands[1][3:5], ["down", "ci-profile"])
            self.assertEqual(commands[2][3:5], ["up", "ci-profile"])
            self.assertIn("--reassign", commands[2])
            self.assertIn(str(workspace_b), commands[2])
            self.assertEqual(commands[3][3:5], ["down", "ci-profile"])
            self.assertEqual(commands[4][3:5], ["up", "ci-profile"])
            self.assertNotIn("--dir", commands[4])


class ProfileOnlyHostPreparationTests(unittest.TestCase):
    def test_host_prerequisite_check_allows_state_parent_but_no_singleton_identity(self):
        gid = 998
        state_parent = pathlib.Path("/var/lib/little-mester-vm")
        observed = []
        state = {"mode": stat.S_IFDIR | 0o751, "uid": 0, "gid": gid,
                 "nlink": 2, "size": 0, "device": 1, "inode": 2}

        def lstat(path):
            path = pathlib.Path(path)
            observed.append(path)
            return state if path == state_parent else None

        with (mock.patch.object(PROFILE.SINGLETON_CI, "protected_path_lstat",
                                side_effect=lstat),
              mock.patch.object(PROFILE.grp, "getgrnam",
                                return_value=SimpleNamespace(gr_gid=gid)),
              mock.patch.object(PROFILE.pwd, "getpwnam", side_effect=KeyError("absent"))):
            PROFILE.verify_profile_host_preparation()

        self.assertIn(state_parent, observed)
        self.assertIn(pathlib.Path("/var/lib/little-mester-vm/disk.qcow2"), observed)
        self.assertIn(pathlib.Path("/etc/systemd/system/little-mester-vm.service"), observed)

    def test_host_prerequisite_check_rejects_unexpected_singleton_user_or_parent(self):
        state_parent = pathlib.Path("/var/lib/little-mester-vm")
        info = {"mode": stat.S_IFDIR | 0o750, "uid": 0, "gid": 998,
                "nlink": 2, "size": 0, "device": 1, "inode": 2}
        with (mock.patch.object(PROFILE.SINGLETON_CI, "protected_path_lstat",
                                return_value=info),
              mock.patch.object(PROFILE.grp, "getgrnam",
                                return_value=SimpleNamespace(gr_gid=998)),
              mock.patch.object(PROFILE.pwd, "getpwnam", side_effect=KeyError("absent")),
              self.assertRaisesRegex(RuntimeError, "state parent")):
            PROFILE.verify_profile_host_preparation()

        info["mode"] = stat.S_IFDIR | 0o751
        with (mock.patch.object(PROFILE.SINGLETON_CI, "protected_path_lstat",
                                side_effect=lambda path: ({"mode": stat.S_IFDIR | 0o751,
                                    "uid": 0, "gid": 998, "nlink": 2, "size": 0,
                                    "device": 1, "inode": 2}
                                    if pathlib.Path(path) == state_parent else None)),
              mock.patch.object(PROFILE.grp, "getgrnam",
                                return_value=SimpleNamespace(gr_gid=998)),
              mock.patch.object(PROFILE.pwd, "getpwnam",
                                return_value=SimpleNamespace(pw_name="lm-vm")),
              self.assertRaisesRegex(RuntimeError, "singleton service account")):
            PROFILE.verify_profile_host_preparation()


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

    def test_workspace_proc_assertion_requires_one_read_only_pid1_descriptor_view(self):
        evidence = {
            "descriptor_views": [{"pids": [1], "read_only": True}],
        }
        self.assertIs(PROFILE.verify_profile_workspace_proc_exposure(evidence), evidence)
        for views in (None, [],
                      [{"pids": [1], "read_only": True}] * 2,
                      [{"pids": [1, 2], "read_only": True}],
                      [{"pids": [], "read_only": True}],
                      [{"pids": [1], "read_only": False}],
                      [{"pids": [1]}]):
            with self.subTest(descriptor_views=views):
                with self.assertRaisesRegex(
                        RuntimeError, "reveals other processes or is writable"):
                    PROFILE.verify_profile_workspace_proc_exposure(
                        {"descriptor_views": views})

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

    def test_candidate_and_production_pid_namespace_owner_models_are_not_equated(self):
        production = {
            "namespaces": {"user": "user:[mapped]"},
            "pid_namespace_owner_userns": "user:[mapped]",
        }
        candidate = {
            "namespaces": {"user": "user:[mapped]"},
            "pid_namespace_owner_userns": "user:[initial]",
        }
        PROFILE.verify_workspace_pid_namespace_owner(
            production, "user:[initial]", PROFILE.WORKSPACE_POLICY.BootstrapOrder.PRODUCTION)
        PROFILE.verify_workspace_pid_namespace_owner(
            candidate, "user:[initial]",
            PROFILE.WORKSPACE_POLICY.BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE)
        with self.assertRaisesRegex(RuntimeError, "PID namespace owner"):
            PROFILE.verify_workspace_pid_namespace_owner(
                candidate, "user:[initial]",
                PROFILE.WORKSPACE_POLICY.BootstrapOrder.PRODUCTION)
        with self.assertRaisesRegex(RuntimeError, "PID namespace owner"):
            PROFILE.verify_workspace_pid_namespace_owner(
                production, "user:[initial]",
                PROFILE.WORKSPACE_POLICY.BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE)

    def test_hosted_security_check_uses_independent_daemon_capability_contract(self):
        expected = frozenset((0, 1, 3, 4, 6, 7, 27, 31))
        self.assertEqual(PROFILE.EXPECTED_DAEMON_CAPS, expected)
        self.assertEqual(PROFILE.WORKSPACE_POLICY.DAEMON_CAPS, expected)
        self.assertEqual(sum(1 << capability for capability in expected), 0x880000DB)

    def test_production_baseline_report_does_not_predict_candidate_outcome(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            PROFILE.report_workspace_order_production_baseline(
                succeeded=False, error=RuntimeError("injected production failure"))
        result = output.getvalue()
        self.assertIn("workspace_order_production=FAIL", result)
        self.assertNotIn("workspace_order_candidate=", result)

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            PROFILE.report_workspace_order_production_baseline(succeeded=True)
        self.assertIn("workspace_order_production=PASS", output.getvalue())

    def test_candidate_attempt_runs_after_production_failure_and_job_still_fails(self):
        output = io.StringIO()
        candidate_attempt = mock.Mock(side_effect=lambda: print(
            "workspace_order_candidate=PASS pid_namespace_owner=initial-userns "
            "production_equivalence=false", flush=True))
        with (contextlib.redirect_stdout(output),
              self.assertRaisesRegex(RuntimeError, "production=RuntimeError")):
            PROFILE.run_workspace_order_attempts(
                production_attempt=mock.Mock(side_effect=RuntimeError("production refused")),
                candidate_attempt=candidate_attempt)

        candidate_attempt.assert_called_once_with()
        result = output.getvalue()
        self.assertIn("workspace_order_production=FAIL", result)
        self.assertIn("workspace_order_candidate=PASS", result)
        self.assertIn("production_equivalence=false", result)

    def test_candidate_failure_does_not_overwrite_production_pass_evidence(self):
        output = io.StringIO()
        candidate_attempt = mock.Mock(side_effect=RuntimeError("candidate refused"))
        with (contextlib.redirect_stdout(output),
              self.assertRaisesRegex(RuntimeError, "candidate=RuntimeError")):
            PROFILE.run_workspace_order_attempts(
                production_attempt=mock.Mock(), candidate_attempt=candidate_attempt)

        candidate_attempt.assert_called_once_with()
        self.assertIn("workspace_order_production=PASS", output.getvalue())


class CandidateWorkspaceCleanupTests(unittest.TestCase):
    def setUp(self):
        self.name = "ci-profile"
        prefix = "little-mester-vm-profile-0123456789ab"
        self.unit = prefix + "-workspace-candidate.service"
        self.base_instance = SimpleNamespace(
            kind="profile", name=self.name, owner_uid=1000, runtime_sha="a" * 40,
            workspace_unit=prefix + "-workspace.service")
        self.mapped_instance = SimpleNamespace(
            kind="profile", name=self.name, owner_uid=1000, runtime_sha="a" * 40,
            workspace_unit=prefix + "-workspace.service", workspace_path="/workspace/assigned",
            workspace_device=8, workspace_inode=19)
        self.mapping_path = PROFILE.CONTROL.MAPPING_ROOT / self.name / "profile.json"
        self.unit_path = pathlib.Path("/etc/systemd/system") / self.unit
        self.stage_path = self.unit_path.with_name(
            PROFILE._candidate_unit_stage_name(self.unit))
        self.unit_info = {
            "mode": stat.S_IFREG | 0o644, "uid": 0, "gid": 0, "nlink": 1,
            "size": 100, "device": 1, "inode": 2,
        }
        self.mapping_info = self.unit_info | {
            "mode": stat.S_IFREG | 0o600, "inode": 3,
        }
        self.mapping = {"name": self.name, "owner_uid": 1000,
                        "runtime": {"sha": "a" * 40},
                        "workspace": {"path": "/workspace/assigned"}}
        self.expected = b"rendered candidate unit"
        self.receipt_path = self.unit_path.with_name(
            PROFILE._candidate_unit_receipt_name(self.unit))
        self.owner_record = {
            "version": 2, "unit": self.unit,
            "device": 1, "inode": 2,
            "sha256": PROFILE.hashlib.sha256(self.expected).hexdigest(),
        }
        self.receipt_bytes = (json.dumps(
            self.owner_record, sort_keys=True, separators=(",", ":")) + "\n").encode()
        self.receipt_info = self.unit_info | {
            "mode": stat.S_IFREG | 0o600, "inode": 4, "size": len(self.receipt_bytes),
        }
        self.stage_info = self.unit_info | {
            "mode": stat.S_IFDIR | 0o700, "inode": 5, "nlink": 2, "size": 4096,
        }
        PROFILE.CANDIDATE_UNIT_OWNERS.pop(self.unit, None)

    def test_marker_only_cleanup_retries_reload_before_mapping_or_unit_cleanup(self):
        stage_info = self.stage_info
        expected_calls = []

        def path_info(path):
            path = pathlib.Path(path)
            if path in (self.unit_path, self.receipt_path):
                return None
            if path == self.stage_path:
                return stage_info
            self.fail(f"marker-only recovery must not inspect unrelated path: {path}")

        def run(argv, **kwargs):
            self.assertEqual(kwargs.get("diagnostic_stage"),
                             "profile_workspace_candidate_unit_reload_recovery")
            self.assertEqual(argv[-1], "recover")
            expected_calls.append(argv)
            return subprocess.CompletedProcess(argv, 0, "RECOVERED\n", "")

        with (mock.patch.object(PROFILE.CONTROL, "candidate_workspace_unit",
                                return_value=self.unit),
              mock.patch.object(PROFILE.SINGLETON_CI, "protected_path_lstat",
                                side_effect=path_info),
              mock.patch.object(PROFILE.SINGLETON_CI, "service_state") as service_state,
              mock.patch.object(PROFILE, "run", side_effect=run)):
            PROFILE.cleanup_candidate_workspace_unit(self.base_instance)

        self.assertEqual(len(expected_calls), 1)
        service_state.assert_not_called()
        self.assertNotIn(self.unit, PROFILE.CANDIDATE_UNIT_OWNERS)

    def test_interrupted_candidate_cleanup_recovers_assignment_then_stops_and_removes(self):
        events = []

        class Core:
            Refused = ValueError

            def instance_from_mapping(_self, mapping, **options):
                self.assertEqual(mapping, self.mapping)
                self.assertEqual(options, {
                    "expected_name": self.name, "expected_owner_uid": 1000,
                    "require_ready": True,
                })
                return self.mapped_instance

        def path_info(path):
            if pathlib.Path(path) == self.unit_path:
                return self.unit_info
            if pathlib.Path(path) == self.receipt_path:
                return self.receipt_info
            if pathlib.Path(path) == self.stage_path:
                return None
            if pathlib.Path(path) == self.mapping_path:
                return self.mapping_info
            self.fail(f"unexpected protected path: {path}")

        def file_bytes(path, *, limit):
            self.assertGreater(limit, 0)
            if pathlib.Path(path) == self.mapping_path:
                return json.dumps(self.mapping).encode()
            if pathlib.Path(path) == self.unit_path:
                return self.expected
            if pathlib.Path(path) == self.receipt_path:
                return self.receipt_bytes
            self.fail(f"unexpected protected file: {path}")

        def run(argv, **kwargs):
            event = ("stop" if "stop" in argv else
                     kwargs.get("diagnostic_stage", "unknown"))
            events.append(event)
            if event == "profile_workspace_candidate_cgroup_identity_capture":
                return subprocess.CompletedProcess(argv, 0, '{"identity":null}', "")
            return subprocess.CompletedProcess(argv, 0, "", "")

        with (mock.patch.object(PROFILE.SINGLETON_CI, "protected_path_lstat",
                                side_effect=path_info),
              mock.patch.object(PROFILE.SINGLETON_CI, "protected_file_bytes",
                                side_effect=file_bytes),
              mock.patch.object(PROFILE.SINGLETON_CI, "service_state", return_value={
                  "ActiveState": "inactive", "MainPID": "0", "ControlGroup": ""}),
              mock.patch.object(PROFILE.CONTROL, "_core", return_value=Core()),
              mock.patch.object(PROFILE.CONTROL, "_expected_candidate_workspace_unit_text",
                                side_effect=lambda instance: self.expected
                                if instance is self.mapped_instance else self.fail(
                                    "candidate renderer did not receive recovered assignment")),
              mock.patch.object(PROFILE, "run", side_effect=run)):
            PROFILE.cleanup_candidate_workspace_unit(self.base_instance)

        self.assertLess(events.index("stop"),
                        events.index("profile_workspace_candidate_cgroup_cleanup"))
        self.assertLess(events.index("profile_workspace_candidate_cgroup_cleanup"),
                        events.index("profile_workspace_candidate_unit_remove"))

    def test_cleanup_discovers_stage_without_final_unit_receipt_or_memory_owner(self):
        events = []

        class Core:
            Refused = ValueError

            def instance_from_mapping(_self, _mapping, **_options):
                return self.mapped_instance

        def path_info(path):
            path = pathlib.Path(path)
            if path in (self.unit_path, self.receipt_path):
                return None
            if path == self.stage_path:
                return self.stage_info
            if path == self.mapping_path:
                return self.mapping_info
            self.fail(f"unexpected protected path: {path}")

        def file_bytes(path, *, limit):
            self.assertGreater(limit, 0)
            if pathlib.Path(path) == self.mapping_path:
                return json.dumps(self.mapping).encode()
            self.fail(f"unexpected protected file: {path}")

        def run(argv, **kwargs):
            stage = kwargs.get("diagnostic_stage")
            events.append(stage)
            if stage == "profile_workspace_candidate_cgroup_identity_capture":
                return subprocess.CompletedProcess(argv, 0, '{"identity":null}', "")
            if stage == "profile_workspace_candidate_unit_remove":
                owner = json.loads(PROFILE.base64.b64decode(argv[-3]))
                self.assertEqual(owner, {})
                self.assertEqual(argv[-2:], ["-1", "-1"])
            return subprocess.CompletedProcess(argv, 0, "", "")

        with (mock.patch.object(PROFILE.SINGLETON_CI, "protected_path_lstat",
                                side_effect=path_info),
              mock.patch.object(PROFILE.SINGLETON_CI, "protected_file_bytes",
                                side_effect=file_bytes),
              mock.patch.object(PROFILE.SINGLETON_CI, "service_state", return_value={
                  "LoadState": "not-found", "ActiveState": "inactive", "MainPID": "0"}),
              mock.patch.object(PROFILE.CONTROL, "_core", return_value=Core()),
              mock.patch.object(PROFILE.CONTROL, "_expected_candidate_workspace_unit_text",
                                return_value=self.expected),
              mock.patch.object(PROFILE, "run", side_effect=run)):
            PROFILE.cleanup_candidate_workspace_unit(self.base_instance)

        self.assertIn("profile_workspace_candidate_unit_remove", events)
        self.assertNotIn("profile_workspace_candidate_cleanup", events)

    def test_retry_removes_unit_already_missing_but_retains_exact_final_receipt(self):
        events = []

        class Core:
            Refused = ValueError

            def instance_from_mapping(_self, _mapping, **_options):
                return self.mapped_instance

        def path_info(path):
            path = pathlib.Path(path)
            if path == self.unit_path:
                return None
            if path == self.receipt_path:
                return self.receipt_info
            if path == self.stage_path:
                return None
            if path == self.mapping_path:
                return self.mapping_info
            self.fail(f"unexpected protected path: {path}")

        def file_bytes(path, *, limit):
            self.assertGreater(limit, 0)
            if pathlib.Path(path) == self.receipt_path:
                return self.receipt_bytes
            if pathlib.Path(path) == self.mapping_path:
                return json.dumps(self.mapping).encode()
            self.fail(f"unexpected protected file: {path}")

        def run(argv, **kwargs):
            stage = kwargs.get("diagnostic_stage", "unknown")
            events.append(stage)
            if stage == "profile_workspace_candidate_cgroup_identity_capture":
                return subprocess.CompletedProcess(argv, 0, '{"identity":null}', "")
            return subprocess.CompletedProcess(argv, 0, "", "")

        with (mock.patch.object(PROFILE.SINGLETON_CI, "protected_path_lstat",
                                side_effect=path_info),
              mock.patch.object(PROFILE.SINGLETON_CI, "protected_file_bytes",
                                side_effect=file_bytes),
              mock.patch.object(PROFILE.SINGLETON_CI, "service_state", return_value={
                  "LoadState": "not-found", "ActiveState": "inactive", "MainPID": "0"}),
              mock.patch.object(PROFILE.CONTROL, "_core", return_value=Core()),
              mock.patch.object(PROFILE.CONTROL, "_expected_candidate_workspace_unit_text",
                                return_value=self.expected),
              mock.patch.object(PROFILE, "run", side_effect=run)):
            PROFILE.cleanup_candidate_workspace_unit(self.base_instance)

        self.assertNotIn("profile_workspace_candidate_cleanup", events)
        self.assertLess(events.index("profile_workspace_candidate_cgroup_identity_capture"),
                        events.index("profile_workspace_candidate_unit_remove"))

    def test_stop_clears_controlgroup_but_cleanup_checks_captured_location(self):
        class Core:
            Refused = ValueError

            def instance_from_mapping(_self, _mapping, **_options):
                return self.mapped_instance

        def path_info(path):
            if pathlib.Path(path) == self.unit_path:
                return self.unit_info
            if pathlib.Path(path) == self.receipt_path:
                return self.receipt_info
            if pathlib.Path(path) == self.stage_path:
                return None
            if pathlib.Path(path) == self.mapping_path:
                return self.mapping_info
            self.fail(f"unexpected protected path: {path}")

        def file_bytes(path, *, limit):
            self.assertGreater(limit, 0)
            if pathlib.Path(path) == self.mapping_path:
                return json.dumps(self.mapping).encode()
            if pathlib.Path(path) == self.unit_path:
                return self.expected
            if pathlib.Path(path) == self.receipt_path:
                return self.receipt_bytes
            self.fail(f"unexpected protected file: {path}")

        for remaining_members in ("", "987\n"):
            with self.subTest(remaining_members=remaining_members), tempfile.TemporaryDirectory(
                    prefix="candidate-cgroup-stop-") as temporary:
                events = []
                cgroup_root = pathlib.Path(temporary) / "system.slice" / self.unit
                cgroup_root.mkdir(parents=True)
                cgroup_procs = cgroup_root / "cgroup.procs"
                cgroup_procs.write_text("456\n")

                def run(argv, **kwargs):
                    stage = kwargs.get("diagnostic_stage", "unknown")
                    if (any(str(arg).endswith("/systemctl") for arg in argv)
                            and "--property=ControlGroup" in argv):
                        events.append("capture-ControlGroup-before-stop")
                        return subprocess.CompletedProcess(
                            argv, 0, f"/system.slice/{self.unit}\n", "")
                    if "stop" in argv:
                        events.append("stop-clears-ControlGroup")
                        cgroup_procs.write_text(remaining_members)
                        return subprocess.CompletedProcess(argv, 0, "", "")
                    if stage in (
                            "profile_workspace_candidate_cgroup_identity_capture",
                            "profile_workspace_candidate_cgroup_cleanup"):
                        events.append("capture-cgroup-identity" if stage.endswith("capture")
                                      else "verify-captured-cgroup")
                        source = argv[argv.index("-c") + 1]
                        namespace = {"__name__": "embedded_candidate_cgroup_test"}
                        exec(compile(source, "embedded-candidate-cgroup-check", "exec"), namespace)
                        module_path, mode, raw_group, captured = argv[-4:]
                        result = namespace["check_candidate_cgroup"](
                            raw_group, module_path=module_path, mode=mode,
                            expected=json.loads(captured), root_base=pathlib.Path(temporary))
                        output = (json.dumps(result, sort_keys=True, separators=(",", ":"))
                                  if mode == "capture" else "")
                        return subprocess.CompletedProcess(argv, 0, output, "")
                    events.append(stage)
                    return subprocess.CompletedProcess(argv, 0, "", "")

                def state(_unit):
                    events.append("post-stop-state")
                    return {"ActiveState": "inactive", "MainPID": "0", "ControlGroup": ""}

                with (mock.patch.object(PROFILE.SINGLETON_CI, "protected_path_lstat",
                                        side_effect=path_info),
                      mock.patch.object(PROFILE.SINGLETON_CI, "protected_file_bytes",
                                        side_effect=file_bytes),
                      mock.patch.object(PROFILE.SINGLETON_CI, "service_state", side_effect=state),
                      mock.patch.object(PROFILE.CONTROL, "_core", return_value=Core()),
                      mock.patch.object(PROFILE.CONTROL,
                                        "_expected_candidate_workspace_unit_text",
                                        return_value=self.expected),
                      mock.patch.object(PROFILE, "run", side_effect=run)):
                    if remaining_members:
                        with self.assertRaisesRegex(SystemExit, "still has processes"):
                            PROFILE.cleanup_candidate_workspace_unit(self.base_instance)
                    else:
                        PROFILE.cleanup_candidate_workspace_unit(self.base_instance)

                self.assertEqual(events.count("capture-ControlGroup-before-stop"), 1)
                self.assertLess(events.index("capture-ControlGroup-before-stop"),
                                events.index("stop-clears-ControlGroup"))
                self.assertLess(events.index("stop-clears-ControlGroup"),
                                events.index("post-stop-state"))
                self.assertLess(events.index("post-stop-state"),
                                events.index("verify-captured-cgroup"))
                if remaining_members:
                    self.assertNotIn("profile_workspace_candidate_unit_remove", events)
                else:
                    self.assertLess(events.index("verify-captured-cgroup"),
                                    events.index("profile_workspace_candidate_unit_remove"))

    def test_candidate_qualifier_captures_before_first_stop_and_preserves_replaced_unit(self):
        class Core:
            Refused = ValueError

            def instance_from_mapping(_self, _mapping, **_options):
                return self.mapped_instance

        events = []

        def path_info(path):
            if pathlib.Path(path) == self.unit_path:
                return self.unit_info
            if pathlib.Path(path) == self.receipt_path:
                return self.receipt_info
            if pathlib.Path(path) == self.stage_path:
                return None
            if pathlib.Path(path) == self.mapping_path:
                return self.mapping_info
            self.fail(f"unexpected protected path: {path}")

        def file_bytes(path, *, limit):
            self.assertGreater(limit, 0)
            if pathlib.Path(path) == self.mapping_path:
                return json.dumps(self.mapping).encode()
            if pathlib.Path(path) == self.unit_path:
                return self.expected
            if pathlib.Path(path) == self.receipt_path:
                return self.receipt_bytes
            self.fail(f"unexpected protected file: {path}")

        with tempfile.TemporaryDirectory(prefix="candidate-cgroup-replacement-") as temporary:
            cgroup_root = pathlib.Path(temporary) / "system.slice" / self.unit
            cgroup_root.mkdir(parents=True)
            (cgroup_root / "cgroup.procs").write_text("")
            retired = cgroup_root.with_name(cgroup_root.name + ".retired")

            def run(argv, **kwargs):
                stage = kwargs.get("diagnostic_stage", "unknown")
                if "start" in argv and self.unit in argv:
                    events.append("candidate-start")
                    raise RuntimeError("injected candidate start failure")
                if "stop" in argv:
                    if argv[-1] == self.base_instance.workspace_unit:
                        events.append("production-stop")
                    elif argv[-1] == self.unit:
                        events.append("candidate-first-stop")
                        os.rename(cgroup_root, retired)
                        cgroup_root.mkdir()
                        (cgroup_root / "cgroup.procs").write_text("")
                    return subprocess.CompletedProcess(argv, 0, "", "")
                if (any(str(arg).endswith("/systemctl") for arg in argv)
                        and "--property=ControlGroup" in argv):
                    return subprocess.CompletedProcess(
                        argv, 0, f"/system.slice/{self.unit}\n", "")
                if stage in (
                        "profile_workspace_candidate_cgroup_identity_capture",
                        "profile_workspace_candidate_cgroup_cleanup"):
                    source = argv[argv.index("-c") + 1]
                    namespace = {"__name__": "candidate_cgroup_caller_test"}
                    exec(compile(source, "embedded-candidate-cgroup-check", "exec"), namespace)
                    module_path, mode, raw_group, captured = argv[-4:]
                    if mode == "capture":
                        events.append("candidate-cgroup-identity-captured")
                    else:
                        events.append("candidate-cgroup-identity-verified")
                    result = namespace["check_candidate_cgroup"](
                        raw_group, module_path=module_path, mode=mode,
                        expected=json.loads(captured),
                        root_base=pathlib.Path(temporary))
                    output = (json.dumps(result, sort_keys=True, separators=(",", ":"))
                              if mode == "capture" else "")
                    return subprocess.CompletedProcess(argv, 0, output, "")
                if stage == "profile_workspace_candidate_unit_remove":
                    events.append("candidate-unit-remove")
                return subprocess.CompletedProcess(argv, 0, "", "")

            def prepare(*_args, **_kwargs):
                events.append("prepare-workspace")

            with (mock.patch.object(PROFILE, "assert_absent"),
                  mock.patch.object(PROFILE.CONTROL, "candidate_workspace_unit",
                                    return_value=self.unit),
                  mock.patch.object(PROFILE.CONTROL,
                                    "_expected_candidate_workspace_unit_text",
                                    return_value=self.expected),
                  mock.patch.object(PROFILE.SINGLETON_CI, "protected_path_lstat",
                                    side_effect=path_info),
                  mock.patch.object(PROFILE.SINGLETON_CI, "protected_file_bytes",
                                    side_effect=file_bytes),
                  mock.patch.object(PROFILE.SINGLETON_CI, "service_state", return_value={
                      "ActiveState": "inactive", "MainPID": "0", "ControlGroup": ""}),
                  mock.patch.object(PROFILE.CONTROL, "_core", return_value=Core()),
                  mock.patch.object(PROFILE, "_prepare_candidate_order_isolation",
                                    side_effect=lambda *_args:
                                    events.append("safe-isolation-proven")),
                  mock.patch.object(PROFILE, "_require_workspace_assignment_snapshot"),
                  mock.patch.object(PROFILE, "_require_qemu_stopped"),
                  mock.patch.object(PROFILE, "install_candidate_workspace_unit",
                                    side_effect=lambda _instance:
                                    events.append("candidate-unit-install") or self.unit),
                  mock.patch.object(PROFILE, "prepare_profile_workspace_for_unit_only",
                                    side_effect=prepare),
                  mock.patch.object(PROFILE, "run", side_effect=run),
                  mock.patch.object(PROFILE, "PROFILE_QUALIFICATION_PHASE", "test"),
                  contextlib.redirect_stdout(io.StringIO())):
                with self.assertRaisesRegex(SystemExit, "cgroup identity changed"):
                    PROFILE.qualify_candidate_workspace_order(
                        self.base_instance, 1000, pathlib.Path("/tmp/workspace"), "a" * 40,
                        assignment_snapshot=("assignment", (1, 2)))

        self.assertIn("safe-isolation-proven", events)
        self.assertLess(events.index("candidate-cgroup-identity-captured"),
                        events.index("candidate-first-stop"))
        self.assertIn("candidate-cgroup-identity-verified", events)
        self.assertNotIn("candidate-unit-remove", events)

    def test_embedded_cgroup_cleanup_walk_errors_block_candidate_unit_removal(self):
        class Core:
            Refused = ValueError

            def instance_from_mapping(_self, _mapping, **_options):
                return self.mapped_instance

        def path_info(path):
            if pathlib.Path(path) == self.unit_path:
                return self.unit_info
            if pathlib.Path(path) == self.receipt_path:
                return self.receipt_info
            if pathlib.Path(path) == self.stage_path:
                return None
            if pathlib.Path(path) == self.mapping_path:
                return self.mapping_info
            self.fail(f"unexpected protected path: {path}")

        def file_bytes(path, *, limit):
            self.assertGreater(limit, 0)
            if pathlib.Path(path) == self.mapping_path:
                return json.dumps(self.mapping).encode()
            if pathlib.Path(path) == self.unit_path:
                return self.expected
            if pathlib.Path(path) == self.receipt_path:
                return self.receipt_bytes
            self.fail(f"unexpected protected file: {path}")

        for failure_location in ("root", "descendant"):
            with self.subTest(failure_location=failure_location), tempfile.TemporaryDirectory(
                    prefix="candidate-cgroup-walk-") as temporary:
                events = []
                cgroup_root = pathlib.Path(temporary) / "system.slice" / self.unit
                descendant = cgroup_root / "nested"
                descendant.mkdir(parents=True)
                (cgroup_root / "cgroup.procs").write_text("")
                (descendant / "cgroup.procs").write_text("")

                def run(argv, **kwargs):
                    stage = kwargs.get("diagnostic_stage", "unknown")
                    if (any(str(arg).endswith("/systemctl") for arg in argv)
                            and "--property=ControlGroup" in argv):
                        events.append(stage)
                        return subprocess.CompletedProcess(
                            argv, 0, f"/system.slice/{self.unit}\n", "")
                    if "stop" in argv:
                        events.append("stop")
                        return subprocess.CompletedProcess(argv, 0, "", "")
                    events.append(stage)
                    if stage not in (
                            "profile_workspace_candidate_cgroup_identity_capture",
                            "profile_workspace_candidate_cgroup_cleanup"):
                        return subprocess.CompletedProcess(argv, 0, "", "")
                    source = argv[argv.index("-c") + 1]
                    namespace = {"__name__": "embedded_candidate_cgroup_test"}
                    exec(compile(source, "embedded-candidate-cgroup-check", "exec"), namespace)

                    def walk(root, *, followlinks, onerror):
                        self.assertFalse(followlinks)
                        self.assertEqual(pathlib.Path(root), cgroup_root)
                        if failure_location == "root":
                            onerror(PermissionError("injected root traversal failure"))
                            yield from ()
                        else:
                            yield str(cgroup_root), ["nested"], []
                            onerror(PermissionError("injected descendant traversal failure"))
                            yield from ()

                    module_path, mode, raw_group, captured = argv[-4:]
                    result = namespace["check_candidate_cgroup"](
                        raw_group, module_path=module_path, mode=mode,
                        expected=json.loads(captured),
                        root_base=pathlib.Path(temporary),
                        walk=walk if mode == "verify" else None)
                    output = (json.dumps(result, sort_keys=True, separators=(",", ":"))
                              if mode == "capture" else "")
                    return subprocess.CompletedProcess(argv, 0, output, "")

                with (mock.patch.object(PROFILE.SINGLETON_CI, "protected_path_lstat",
                                        side_effect=path_info),
                      mock.patch.object(PROFILE.SINGLETON_CI, "protected_file_bytes",
                                        side_effect=file_bytes),
                      mock.patch.object(PROFILE.SINGLETON_CI, "service_state", return_value={
                          "ActiveState": "inactive", "MainPID": "0",
                          "ControlGroup": "/system.slice/example.service"}),
                      mock.patch.object(PROFILE.CONTROL, "_core", return_value=Core()),
                      mock.patch.object(PROFILE.CONTROL,
                                        "_expected_candidate_workspace_unit_text",
                                        return_value=self.expected),
                      mock.patch.object(PROFILE, "run", side_effect=run)):
                    with self.assertRaisesRegex(SystemExit, "could not be traversed"):
                        PROFILE.cleanup_candidate_workspace_unit(self.base_instance)

                self.assertEqual(events, [
                    "profile_workspace_candidate_cgroup_capture",
                    "profile_workspace_candidate_cgroup_identity_capture",
                    "stop", "profile_workspace_candidate_cgroup_cleanup"])
                self.assertNotIn("profile_workspace_candidate_unit_remove", events)

    def test_missing_mapping_preserves_candidate_without_stop_or_render(self):
        path_info = mock.Mock(side_effect=(self.unit_info, self.receipt_info, None, None))

        def file_bytes(path, *, limit):
            self.assertGreater(limit, 0)
            if pathlib.Path(path) == self.receipt_path:
                return self.receipt_bytes
            self.fail(f"unexpected protected file: {path}")

        with (mock.patch.object(PROFILE.SINGLETON_CI, "protected_path_lstat", path_info),
              mock.patch.object(PROFILE.SINGLETON_CI, "protected_file_bytes",
                                side_effect=file_bytes),
              mock.patch.object(PROFILE, "run") as run,
              mock.patch.object(PROFILE.CONTROL,
                                "_expected_candidate_workspace_unit_text") as render,
              self.assertRaisesRegex(
                  RuntimeError, "protected mapping is unavailable")):
            PROFILE.cleanup_candidate_workspace_unit(self.base_instance)
        run.assert_not_called()
        render.assert_not_called()

    def test_mapping_without_workspace_assignment_is_not_used_for_cleanup_rendering(self):
        class Core:
            Refused = ValueError

            def instance_from_mapping(_self, _mapping, **_options):
                return SimpleNamespace(
                    workspace_path=None, workspace_device=None, workspace_inode=None)

        def file_bytes(path, *, limit):
            self.assertGreater(limit, 0)
            if pathlib.Path(path) == self.receipt_path:
                return self.receipt_bytes
            return json.dumps(self.mapping).encode()

        with (mock.patch.object(PROFILE.SINGLETON_CI, "protected_path_lstat",
                                side_effect=(self.unit_info, self.receipt_info, None,
                                             self.mapping_info)),
              mock.patch.object(PROFILE.SINGLETON_CI, "protected_file_bytes",
                                side_effect=file_bytes),
              mock.patch.object(PROFILE.CONTROL, "_core", return_value=Core()),
              mock.patch.object(PROFILE, "run") as run,
              mock.patch.object(PROFILE.CONTROL,
                                "_expected_candidate_workspace_unit_text") as render,
              self.assertRaisesRegex(RuntimeError, "assignment is unavailable")):
            PROFILE.cleanup_candidate_workspace_unit(self.base_instance)
        run.assert_not_called()
        render.assert_not_called()


class CandidateWorkspaceInstallTransactionTests(unittest.TestCase):
    UNIT = "little-mester-vm-profile-0123456789ab-workspace-candidate.service"
    PAYLOAD = b"[Unit]\nDescription=atomic test workspace unit\n"

    @staticmethod
    def helpers(source, name):
        namespace = {"__name__": name}
        exec(compile(source, name, "exec"), namespace)
        return namespace

    def install(self, directory, *, payload=None, failure_hook=None, write_chunk=None):
        namespace = self.helpers(PROFILE._CANDIDATE_UNIT_INSTALLER,
                                 "candidate_unit_installer_test")
        path = pathlib.Path(directory) / self.UNIT
        kwargs = {"owner_uid": os.getuid(), "owner_gid": os.getgid(),
                  "failure_hook": failure_hook}
        if write_chunk is None:
            return namespace["install_candidate_unit"](
                path, self.PAYLOAD if payload is None else payload, **kwargs)
        original_write = PROFILE.os.write

        def chunked_write(fd, value):
            return original_write(fd, value[:write_chunk])

        with mock.patch.object(PROFILE.os, "write", side_effect=chunked_write):
            return namespace["install_candidate_unit"](
                path, self.PAYLOAD if payload is None else payload, **kwargs)

    def remove(self, path, payload, owner):
        namespace = self.helpers(PROFILE._CANDIDATE_UNIT_REMOVER,
                                 "candidate_unit_remover_test")
        owner = owner or {}
        receipt_identity = ((owner["receipt_device"], owner["receipt_inode"])
                            if owner else None)
        with mock.patch.object(PROFILE.subprocess, "run", return_value=subprocess.CompletedProcess(
                [], 0, "", "")):
            namespace["remove_candidate_unit"](
                path, payload, owner, receipt_identity,
                owner_uid=os.getuid(), owner_gid=os.getgid(),
                receipt_uid=os.getuid(), receipt_gid=os.getgid())

    def crash_install(self, path, payload, boundary):
        source = PROFILE._CANDIDATE_UNIT_INSTALLER
        runner = (
            "import base64,os,sys\n"
            f"source={source!r}\n"
            "namespace={'__name__':'candidate_unit_crash_installer'}\n"
            "exec(compile(source,'candidate-unit-crash-installer','exec'),namespace)\n"
            "def stop(stage):\n"
            " if stage==sys.argv[5]: os._exit(86)\n"
            "namespace['install_candidate_unit'](sys.argv[1],"
            "base64.b64decode(sys.argv[2],validate=True),"
            "owner_uid=int(sys.argv[3]),owner_gid=int(sys.argv[4]),failure_hook=stop)\n"
        )
        return subprocess.run(
            [sys.executable, "-c", runner, str(path),
             PROFILE.base64.b64encode(payload).decode("ascii"),
             str(os.getuid()), str(os.getgid()), boundary],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=8, check=False)

    def recover_in_new_process(self, path, payload):
        receipt = path.with_name(PROFILE._candidate_unit_receipt_name(self.UNIT))
        owner = {}
        receipt_identity = None
        if receipt.exists():
            owner = PROFILE._parse_candidate_unit_owner(receipt.read_bytes(), unit=self.UNIT)
            info = receipt.stat()
            receipt_identity = (info.st_dev, info.st_ino)
            owner = owner | {"receipt_device": info.st_dev, "receipt_inode": info.st_ino}
        source = PROFILE._CANDIDATE_UNIT_REMOVER
        runner = (
            "import base64,subprocess,sys\n"
            f"source={source!r}\n"
            "namespace={'__name__':'candidate_unit_crash_recovery'}\n"
            "exec(compile(source,'candidate-unit-crash-recovery','exec'),namespace)\n"
            "namespace['subprocess'].run=lambda argv,**kwargs: "
            "subprocess.CompletedProcess(argv,0,'','')\n"
            "namespace['remove_candidate_unit'](sys.argv[1],"
            "base64.b64decode(sys.argv[2],validate=True),"
            "__import__('json').loads(sys.argv[3]),"
            "None if sys.argv[4]=='-' else tuple(map(int,sys.argv[4].split(','))),"
            "owner_uid=int(sys.argv[5]),owner_gid=int(sys.argv[6]),"
            "receipt_uid=int(sys.argv[5]),receipt_gid=int(sys.argv[6]))\n"
        )
        identity_arg = ("-" if receipt_identity is None else
                        f"{receipt_identity[0]},{receipt_identity[1]}")
        return subprocess.run(
            [sys.executable, "-c", runner, str(path),
             PROFILE.base64.b64encode(payload).decode("ascii"),
             json.dumps(owner, sort_keys=True, separators=(",", ":")), identity_arg,
             str(os.getuid()), str(os.getgid())],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=8, check=False)

    def run_remove_with_reload_outcome(self, path, payload, owner, outcome):
        receipt_identity = (owner["receipt_device"], owner["receipt_inode"])
        runner = (
            "import base64,json,os,subprocess,sys\n"
            f"source={PROFILE._CANDIDATE_UNIT_REMOVER!r}\n"
            "namespace={'__name__':'candidate_unit_reload_failure'}\n"
            "exec(compile(source,'candidate-unit-reload-failure','exec'),namespace)\n"
            "mode=sys.argv[7]\n"
            "def injected(argv,**kwargs):\n"
            " if mode=='interrupt': os._exit(86)\n"
            " raise subprocess.CalledProcessError(1,argv)\n"
            "namespace['subprocess'].run=injected\n"
            "namespace['remove_candidate_unit'](sys.argv[1],"
            "base64.b64decode(sys.argv[2],validate=True),json.loads(sys.argv[3]),"
            "tuple(map(int,sys.argv[4].split(','))),owner_uid=int(sys.argv[5]),"
            "owner_gid=int(sys.argv[6]),receipt_uid=int(sys.argv[5]),"
            "receipt_gid=int(sys.argv[6]))\n"
        )
        return subprocess.run(
            [sys.executable, "-c", runner, str(path),
             PROFILE.base64.b64encode(payload).decode("ascii"),
             json.dumps(owner, sort_keys=True, separators=(",", ":")),
             f"{receipt_identity[0]},{receipt_identity[1]}",
             str(os.getuid()), str(os.getgid()), outcome],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=8, check=False)

    def recover_reload_in_new_process(self, path):
        runner = (
            "import json,subprocess,sys\n"
            f"source={PROFILE._CANDIDATE_UNIT_REMOVER!r}\n"
            "namespace={'__name__':'candidate_unit_reload_retry'}\n"
            "exec(compile(source,'candidate-unit-reload-retry','exec'),namespace)\n"
            "calls=[]\n"
            "def reload(argv,**kwargs):\n"
            " calls.append(argv)\n"
            " return subprocess.CompletedProcess(argv,0,'','')\n"
            "namespace['subprocess'].run=reload\n"
            "recovered=namespace['recover_reload_marker'](sys.argv[1],"
            "owner_uid=int(sys.argv[2]),owner_gid=int(sys.argv[3]))\n"
            "print(json.dumps({'recovered':recovered,'calls':calls},sort_keys=True))\n"
        )
        return subprocess.run(
            [sys.executable, "-c", runner, str(path), str(os.getuid()), str(os.getgid())],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=8, check=False)

    def run_remover_entrypoint(self, path, payload, owner, *, action=None,
                               fail_reload=False):
        """Execute the exact embedded source as __main__, stubbing only systemctl."""
        runner = r'''import json,os,subprocess,sys
calls=[]
def intercepted(argv,**kwargs):
 calls.append({"argv":argv,"check":kwargs.get("check")})
 if os.environ.get("CANDIDATE_TEST_RELOAD_FAIL")=="1":
  raise subprocess.CalledProcessError(1,argv)
 return subprocess.CompletedProcess(argv,0,"","\n")
subprocess.run=intercepted
''' + PROFILE._CANDIDATE_UNIT_REMOVER + r'''
print("ENTRYPOINT_CALLS="+json.dumps(calls,sort_keys=True,separators=(",",":")))
'''
        arguments = [
            str(path), PROFILE.base64.b64encode(payload).decode("ascii"),
            PROFILE.base64.b64encode(json.dumps(
                owner, sort_keys=True, separators=(",", ":")).encode("ascii")).decode("ascii"),
            str(owner["receipt_device"]), str(owner["receipt_inode"]),
        ]
        if action is not None:
            arguments.append(action)
        environment = os.environ.copy()
        environment["CANDIDATE_TEST_RELOAD_FAIL"] = "1" if fail_reload else "0"
        return subprocess.run(
            [sys.executable, "-I", "-c", runner, *arguments], env=environment,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=8, check=False)

    @staticmethod
    def entrypoint_calls(result):
        lines = result.stdout.decode("utf-8", "replace").splitlines()
        record = next(line for line in lines if line.startswith("ENTRYPOINT_CALLS="))
        return json.loads(record.removeprefix("ENTRYPOINT_CALLS="))

    def test_actual_remover_entrypoint_reloads_and_retries_marker_only_state(self):
        with tempfile.TemporaryDirectory(prefix="candidate-unit-entrypoint-") as directory:
            path = pathlib.Path(directory) / self.UNIT
            owner = self.install(path.parent)
            payload = self.PAYLOAD
            removed = self.run_remover_entrypoint(path, payload, owner)
            self.assertEqual(removed.returncode, 0, removed.stderr.decode("utf-8", "replace"))
            self.assertEqual(self.entrypoint_calls(removed)[0]["argv"],
                             ["/usr/bin/systemctl", "daemon-reload"])
            self.assertFalse(path.exists())
            self.assertFalse(path.with_name(PROFILE._candidate_unit_receipt_name(self.UNIT)).exists())
            self.assertFalse(path.with_name(PROFILE._candidate_unit_stage_name(self.UNIT)).exists())

        with tempfile.TemporaryDirectory(prefix="candidate-unit-entrypoint-retry-") as directory:
            path = pathlib.Path(directory) / self.UNIT
            owner = self.install(path.parent)
            failed_reload = self.run_remover_entrypoint(
                path, self.PAYLOAD, owner, fail_reload=True)
            self.assertNotEqual(failed_reload.returncode, 0)
            self.assertFalse(path.exists())
            self.assertFalse(path.with_name(PROFILE._candidate_unit_receipt_name(self.UNIT)).exists())
            stage = path.with_name(PROFILE._candidate_unit_stage_name(self.UNIT))
            self.assertEqual(sorted(item.name for item in stage.iterdir()), ["reload.required"])

            recovered = self.run_remover_entrypoint(
                path, self.PAYLOAD, owner, action="recover")
            self.assertEqual(recovered.returncode, 0, recovered.stderr.decode("utf-8", "replace"))
            self.assertIn(b"RECOVERED\n", recovered.stdout)
            self.assertEqual(self.entrypoint_calls(recovered)[0]["argv"],
                             ["/usr/bin/systemctl", "daemon-reload"])
            self.assertFalse(stage.exists())

    def test_abrupt_interruption_at_every_publication_boundary_is_recovered_next_run(self):
        boundaries = (
            "stage-created", "unit-temp-created", "unit-write-after-write",
            "unit-temp-fsynced", "unit-final-linked", "receipt-temp-created",
            "receipt-write-after-write", "receipt-temp-fsynced", "receipt-final-linked",
            "stage-cleanup", "stage-cleanup-after-unit-temp",
            "stage-cleanup-after-receipt-temp", "stage-removed",
        )
        payload = b"u" * 8192
        for boundary in boundaries:
            with self.subTest(boundary=boundary), tempfile.TemporaryDirectory(
                    prefix="candidate-unit-crash-") as directory:
                path = pathlib.Path(directory) / self.UNIT
                unrelated = pathlib.Path(directory) / "unrelated"
                unrelated.write_bytes(b"keep")
                crashed = self.crash_install(path, payload, boundary)
                self.assertEqual(crashed.returncode, 86, crashed.stderr.decode("utf-8", "replace"))
                stage = path.with_name(PROFILE._candidate_unit_stage_name(self.UNIT))
                self.assertTrue(stage.exists() or path.exists(), boundary)
                recovered = self.recover_in_new_process(path, payload)
                self.assertEqual(recovered.returncode, 0,
                                 recovered.stderr.decode("utf-8", "replace"))
                self.assertFalse(path.exists(), boundary)
                self.assertFalse(path.with_name(
                    PROFILE._candidate_unit_receipt_name(self.UNIT)).exists(), boundary)
                self.assertFalse(stage.exists(), boundary)
                self.assertEqual(unrelated.read_bytes(), b"keep")

    def test_recovery_refuses_unknown_stage_entries_without_removing_known_artifacts(self):
        with tempfile.TemporaryDirectory(prefix="candidate-unit-unknown-stage-") as directory:
            path = pathlib.Path(directory) / self.UNIT
            payload = b"u" * 8192
            crashed = self.crash_install(path, payload, "unit-final-linked")
            self.assertEqual(crashed.returncode, 86)
            stage = path.with_name(PROFILE._candidate_unit_stage_name(self.UNIT))
            unknown = stage / "unrecognized"
            unknown.write_bytes(b"keep")

            refused = self.recover_in_new_process(path, payload)
            self.assertNotEqual(refused.returncode, 0)
            self.assertTrue(path.exists())
            self.assertTrue(stage.exists())
            self.assertEqual(unknown.read_bytes(), b"keep")
            self.assertEqual(path.read_bytes(), payload)

            unknown.unlink()
            recovered = self.recover_in_new_process(path, payload)
            self.assertEqual(recovered.returncode, 0,
                             recovered.stderr.decode("utf-8", "replace"))
            self.assertFalse(path.exists())
            self.assertFalse(stage.exists())

    def test_recovery_preserves_changed_partial_unit_and_receipt_temps(self):
        for boundary, artifact in (
                ("unit-write-after-write", "unit.tmp"),
                ("receipt-write-after-write", "receipt.")):
            with self.subTest(boundary=boundary), tempfile.TemporaryDirectory(
                    prefix="candidate-unit-changed-temp-") as directory:
                path = pathlib.Path(directory) / self.UNIT
                payload = b"u" * 8192
                crashed = self.crash_install(path, payload, boundary)
                self.assertEqual(crashed.returncode, 86)
                stage = path.with_name(PROFILE._candidate_unit_stage_name(self.UNIT))
                target = stage / artifact if artifact == "unit.tmp" else next(
                    stage.glob("receipt.*.tmp"))
                changed = bytearray(target.read_bytes())
                changed[0] = ord("X")
                target.write_bytes(changed)

                refused = self.recover_in_new_process(path, payload)
                self.assertNotEqual(refused.returncode, 0)
                self.assertEqual(target.read_bytes(), bytes(changed))
                self.assertTrue(stage.exists())
                if boundary == "receipt-write-after-write":
                    self.assertEqual(path.read_bytes(), payload)
                else:
                    self.assertFalse(path.exists())

    def test_preexisting_final_is_never_replaced_or_removed(self):
        with tempfile.TemporaryDirectory(prefix="candidate-unit-no-replace-") as directory:
            path = pathlib.Path(directory) / self.UNIT
            path.write_bytes(b"unrelated existing unit")
            original = path.stat()
            with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(FileExistsError):
                self.install(directory)
            current = path.stat()
            self.assertEqual(path.read_bytes(), b"unrelated existing unit")
            self.assertEqual((current.st_dev, current.st_ino),
                             (original.st_dev, original.st_ino))
            self.assertEqual(list(pathlib.Path(directory).iterdir()), [path])

    def test_preexisting_receipt_is_never_replaced_or_removed(self):
        with tempfile.TemporaryDirectory(prefix="candidate-unit-receipt-no-replace-") as directory:
            path = pathlib.Path(directory) / self.UNIT
            receipt = path.with_name(PROFILE._candidate_unit_receipt_name(self.UNIT))
            receipt.write_bytes(b"unrelated receipt")
            original = receipt.stat()
            with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(FileExistsError):
                self.install(directory)
            current = receipt.stat()
            self.assertEqual(receipt.read_bytes(), b"unrelated receipt")
            self.assertEqual((current.st_dev, current.st_ino),
                             (original.st_dev, original.st_ino))
            self.assertFalse(path.exists())
            self.assertFalse(path.with_name(
                PROFILE._candidate_unit_stage_name(self.UNIT)).exists())

    def test_successful_publish_is_complete_and_cleanup_uses_recorded_inode(self):
        with tempfile.TemporaryDirectory(prefix="candidate-unit-publish-") as directory:
            path = pathlib.Path(directory) / self.UNIT
            with contextlib.redirect_stdout(io.StringIO()):
                owner = self.install(directory)
            info = path.stat()
            receipt = path.with_name(PROFILE._candidate_unit_receipt_name(self.UNIT))
            self.assertEqual(path.read_bytes(), self.PAYLOAD)
            self.assertEqual(stat.S_IMODE(info.st_mode), 0o644)
            self.assertEqual((info.st_dev, info.st_ino), (owner["device"], owner["inode"]))
            self.assertEqual(info.st_nlink, 1)
            self.assertTrue(receipt.is_file())

            self.remove(path, self.PAYLOAD, owner)
            self.assertFalse(path.exists())
            self.assertFalse(receipt.exists())
            self.assertFalse(path.with_name(
                PROFILE._candidate_unit_stage_name(self.UNIT)).exists())

    def test_interruption_immediately_before_daemon_reload_recovers_in_fresh_process(self):
        with tempfile.TemporaryDirectory(prefix="candidate-unit-reload-interrupt-") as directory:
            path = pathlib.Path(directory) / self.UNIT
            owner = self.install(directory)
            stage = path.with_name(PROFILE._candidate_unit_stage_name(self.UNIT))
            receipt = path.with_name(PROFILE._candidate_unit_receipt_name(self.UNIT))

            interrupted = self.run_remove_with_reload_outcome(
                path, self.PAYLOAD, owner, "interrupt")
            self.assertEqual(interrupted.returncode, 86, interrupted.stderr)
            self.assertFalse(path.exists())
            self.assertFalse(receipt.exists())
            self.assertEqual({entry.name for entry in stage.iterdir()}, {"reload.required"})

            recovered = self.recover_reload_in_new_process(path)
            self.assertEqual(recovered.returncode, 0, recovered.stderr.decode("utf-8", "replace"))
            result = json.loads(recovered.stdout)
            self.assertTrue(result["recovered"])
            self.assertEqual(result["calls"], [["/usr/bin/systemctl", "daemon-reload"]])
            self.assertFalse(stage.exists())

    def test_daemon_reload_failure_keeps_marker_until_fresh_retry_succeeds(self):
        with tempfile.TemporaryDirectory(prefix="candidate-unit-reload-failure-") as directory:
            path = pathlib.Path(directory) / self.UNIT
            owner = self.install(directory)
            stage = path.with_name(PROFILE._candidate_unit_stage_name(self.UNIT))

            failed = self.run_remove_with_reload_outcome(
                path, self.PAYLOAD, owner, "failure")
            self.assertNotEqual(failed.returncode, 0)
            self.assertFalse(path.exists())
            self.assertTrue(stage.is_dir())
            self.assertEqual({entry.name for entry in stage.iterdir()}, {"reload.required"})

            recovered = self.recover_reload_in_new_process(path)
            self.assertEqual(recovered.returncode, 0, recovered.stderr.decode("utf-8", "replace"))
            self.assertTrue(json.loads(recovered.stdout)["recovered"])
            self.assertFalse(stage.exists())

    def test_untrusted_reload_marker_cannot_trigger_retry_or_other_artifact_deletion(self):
        with tempfile.TemporaryDirectory(prefix="candidate-unit-untrusted-marker-") as directory:
            path = pathlib.Path(directory) / self.UNIT
            owner = self.install(directory)
            receipt = path.with_name(PROFILE._candidate_unit_receipt_name(self.UNIT))
            stage = path.with_name(PROFILE._candidate_unit_stage_name(self.UNIT))
            stage.mkdir(mode=0o700)
            marker = stage / "reload.required"
            marker.write_text('{"action":"delete","unit":"foreign"}\n')
            marker.chmod(0o600)
            original = marker.read_bytes()

            with self.assertRaisesRegex(SystemExit, "reload marker"):
                self.remove(path, self.PAYLOAD, owner)
            self.assertEqual(path.read_bytes(), self.PAYLOAD)
            self.assertTrue(receipt.is_file())
            self.assertEqual(marker.read_bytes(), original)

            recovered = self.recover_reload_in_new_process(path)
            self.assertNotEqual(recovered.returncode, 0)
            self.assertTrue(stage.exists())
            self.assertTrue(path.exists())
            self.assertTrue(receipt.exists())
            self.assertEqual(marker.read_bytes(), original)

    def test_shared_inode_validation_accepts_exact_temporary_link_and_rejects_changed_bytes(self):
        with tempfile.TemporaryDirectory(prefix="candidate-unit-shared-link-") as directory:
            path = pathlib.Path(directory) / self.UNIT
            with contextlib.redirect_stdout(io.StringIO()):
                owner = self.install(directory)
            temporary_link = path.with_name(".candidate-unit-test-extra-link")
            os.link(path, temporary_link)

            def verify():
                namespace = {"__name__": "candidate_unit_verify_test"}
                argv = ["-c", str(path), PROFILE.base64.b64encode(self.PAYLOAD).decode("ascii"),
                        str(owner["device"]), str(owner["inode"]),
                        str(os.getuid()), str(os.getgid())]
                with mock.patch.object(PROFILE.sys, "argv", argv):
                    exec(compile(PROFILE._CANDIDATE_UNIT_VERIFY,
                                 "candidate-unit-verify-test", "exec"), namespace)

            verify()
            path.write_bytes(b"X" * len(self.PAYLOAD))
            with self.assertRaisesRegex(SystemExit, "changed candidate unit contents"):
                verify()

    def test_cleanup_refuses_same_inode_with_changed_final_bytes(self):
        with tempfile.TemporaryDirectory(prefix="candidate-unit-changed-") as directory:
            path = pathlib.Path(directory) / self.UNIT
            with contextlib.redirect_stdout(io.StringIO()):
                owner = self.install(directory)
            path.write_bytes(b"X" * len(self.PAYLOAD))
            with self.assertRaisesRegex(SystemExit, "changed candidate unit contents"):
                self.remove(path, self.PAYLOAD, owner)
            self.assertEqual(path.read_bytes(), b"X" * len(self.PAYLOAD))
            self.assertTrue(path.with_name(PROFILE._candidate_unit_receipt_name(self.UNIT)).exists())


class CandidateWorkspaceOrderAttemptTests(unittest.TestCase):
    def setUp(self):
        self.unit = "little-mester-vm-profile-0123456789ab-workspace-candidate.service"
        self.instance = SimpleNamespace(
            name="ci-profile", runtime_sha="a" * 40,
            workspace_unit="little-mester-vm-profile-0123456789ab-workspace.service",
            vm_unit="little-mester-vm-profile-0123456789ab-vm.service",
            workspace_socket=pathlib.Path("/run/profile/virtiofs.sock"))
        self.workspace = pathlib.Path("/tmp/candidate-order-workspace")
        self.assignment = ("{\"path\":\"/tmp/candidate-order-workspace\"}", (4, 9))

    def test_candidate_isolation_captures_cgroup_before_stop_and_checks_after(self):
        events = []

        def run(argv, **_kwargs):
            if "stop" in argv:
                events.append("production-stop")
            return subprocess.CompletedProcess(argv, 0, "", "")

        def state(unit):
            events.append("state:" + unit)
            return {"ActiveState": "inactive", "MainPID": "0"}

        with (mock.patch.object(PROFILE, "_require_qemu_stopped",
                                side_effect=lambda _instance: events.append("qemu-stopped")),
              mock.patch.object(PROFILE, "_require_workspace_assignment_snapshot",
                                side_effect=lambda *_args: events.append("assignment-intact")),
              mock.patch.object(PROFILE, "_capture_workspace_unit_cgroup",
                                side_effect=lambda _unit, **_kwargs:
                                events.append("cgroup-captured") or
                                ("/system.slice/workspace.service", {"identity": [1, 2]})),
              mock.patch.object(PROFILE, "_verify_workspace_unit_cgroup",
                                side_effect=lambda *_args, **_kwargs:
                                events.append("cgroup-verified")),
              mock.patch.object(PROFILE, "prepare_profile_workspace_for_unit_only",
                                side_effect=lambda *_args: events.append("holders-verified")),
              mock.patch.object(PROFILE.SINGLETON_CI, "service_state", side_effect=state),
              mock.patch.object(PROFILE.SINGLETON_CI, "protected_path_lstat",
                                side_effect=lambda _path: events.append("socket-absent") or None),
              mock.patch.object(PROFILE, "run", side_effect=run),
              mock.patch.object(PROFILE, "PROFILE_QUALIFICATION_PHASE", "test")):
            PROFILE._prepare_candidate_order_isolation(
                self.instance, self.workspace, self.assignment)

        self.assertLess(events.index("cgroup-captured"), events.index("production-stop"))
        self.assertLess(events.index("production-stop"), events.index("cgroup-verified"))
        self.assertLess(events.index("cgroup-verified"), events.index("holders-verified"))
        self.assertLess(events.index("holders-verified"), events.index("socket-absent"))
        self.assertGreaterEqual(events.count("qemu-stopped"), 3)

    def test_failed_isolation_prerequisite_marks_candidate_not_exercised(self):
        output = io.StringIO()
        install = mock.Mock()
        with (mock.patch.object(PROFILE.CONTROL, "candidate_workspace_unit",
                                return_value=self.unit),
              mock.patch.object(PROFILE, "assert_absent"),
              mock.patch.object(PROFILE, "_prepare_candidate_order_isolation",
                                side_effect=RuntimeError("cgroup still has descendants")),
              mock.patch.object(PROFILE, "install_candidate_workspace_unit", install),
              contextlib.redirect_stdout(output),
              self.assertRaisesRegex(RuntimeError, "not exercised")):
            PROFILE.qualify_candidate_workspace_order(
                self.instance, 1000, self.workspace, "a" * 40,
                assignment_snapshot=self.assignment)

        install.assert_not_called()
        self.assertIn("workspace_order_candidate=NOT_EXERCISED", output.getvalue())
        self.assertIn("reason=isolation-prerequisites-failed", output.getvalue())

    def test_production_isolation_failure_snapshot_targets_production_unit(self):
        install = mock.Mock()
        with (mock.patch.object(PROFILE.CONTROL, "candidate_workspace_unit",
                                return_value=self.unit),
              mock.patch.object(PROFILE, "assert_absent"),
              mock.patch.object(PROFILE, "_require_qemu_stopped"),
              mock.patch.object(PROFILE, "_require_workspace_assignment_snapshot"),
              mock.patch.object(PROFILE, "_capture_workspace_unit_cgroup",
                                side_effect=RuntimeError("injected production cgroup failure")),
              mock.patch.object(PROFILE, "install_candidate_workspace_unit", install),
              self.assertRaisesRegex(RuntimeError, "not exercised") as raised):
            PROFILE.qualify_candidate_workspace_order(
                self.instance, 1000, self.workspace, "a" * 40,
                assignment_snapshot=self.assignment)

        install.assert_not_called()
        snapshots = PROFILE._qualification_failure_snapshots(raised.exception)
        self.assertEqual(len(snapshots), 1)
        self.assertEqual(snapshots[0]["label"], "candidate")
        self.assertEqual(snapshots[0]["unit"], self.instance.workspace_unit)
        self.assertIn("production", snapshots[0]["phase"])

    def test_candidate_start_interruption_is_snapshotted_and_cleanup_is_attempted(self):
        cleanup = mock.Mock()
        cancellation = KeyboardInterrupt("injected candidate start interruption")
        with (mock.patch.object(PROFILE.CONTROL, "candidate_workspace_unit",
                                return_value=self.unit),
              mock.patch.object(PROFILE, "assert_absent"),
              mock.patch.object(PROFILE, "_prepare_candidate_order_isolation"),
              mock.patch.object(PROFILE, "install_candidate_workspace_unit",
                                return_value=self.unit),
              mock.patch.object(PROFILE, "run", side_effect=cancellation),
              mock.patch.object(PROFILE, "cleanup_candidate_workspace_unit", cleanup),
              mock.patch.object(PROFILE, "prepare_profile_workspace_for_unit_only"),
              mock.patch.object(PROFILE, "_require_workspace_assignment_snapshot"),
              mock.patch.object(PROFILE, "_require_qemu_stopped"),
              mock.patch.object(PROFILE.SINGLETON_CI, "service_state", return_value={
                  "ActiveState": "inactive", "MainPID": "0"}),
              mock.patch.object(PROFILE.SINGLETON_CI, "protected_path_lstat", return_value=None),
              self.assertRaises(KeyboardInterrupt) as raised):
            PROFILE.run_workspace_order_attempts(
                production_attempt=mock.Mock(),
                candidate_attempt=lambda: PROFILE.qualify_candidate_workspace_order(
                    self.instance, 1000, self.workspace, "a" * 40,
                    assignment_snapshot=self.assignment))

        self.assertIs(raised.exception, cancellation)
        cleanup.assert_called_once_with(self.instance)
        snapshots = PROFILE._qualification_failure_snapshots(raised.exception)
        self.assertEqual(len(snapshots), 1)
        self.assertEqual(snapshots[0]["failure_type"], "KeyboardInterrupt")
        self.assertEqual(snapshots[0]["unit"], self.unit)
        self.assertEqual(snapshots[0]["phase"], "profile_workspace_candidate_order_start")
        with tempfile.TemporaryDirectory(prefix="profile-candidate-interruption-artifact-") as temporary:
            with (mock.patch.dict(os.environ, {
                    "GITHUB_SHA": "a" * 40, "RUNNER_TEMP": temporary}),
                  mock.patch.object(PROFILE, "PROFILE_STARTED", False),
                  mock.patch.object(PROFILE, "append_profile_runtime_host_recheck"),
                  mock.patch.object(PROFILE, "append_pre_profile_diagnostics")):
                PROFILE.report_profile_startup_diagnostics(raised.exception)
            artifact = pathlib.Path(temporary) / PROFILE.PROFILE_DIAGNOSTIC_NAME
            contents = artifact.read_text(encoding="utf-8")
        self.assertIn("failure_type=KeyboardInterrupt", contents)
        self.assertIn(f"failure_unit_selected={self.unit}", contents)
        self.assertIn("failure_phase_selected=profile_workspace_candidate_order_start", contents)

    def test_cleanup_interruption_preserves_production_and_candidate_failure_snapshots(self):
        cleanup_interruption = KeyboardInterrupt("injected cleanup interruption")
        cleanup = mock.Mock(side_effect=cleanup_interruption)
        with (mock.patch.object(PROFILE.CONTROL, "candidate_workspace_unit",
                                return_value=self.unit),
              mock.patch.object(PROFILE, "assert_absent"),
              mock.patch.object(PROFILE, "_prepare_candidate_order_isolation"),
              mock.patch.object(PROFILE, "install_candidate_workspace_unit",
                                return_value=self.unit),
              mock.patch.object(PROFILE, "run", side_effect=RuntimeError(
                  "injected candidate start failure")),
              mock.patch.object(PROFILE, "cleanup_candidate_workspace_unit", cleanup),
              mock.patch.object(PROFILE, "PROFILE_QUALIFICATION_PHASE", "test"),
              self.assertRaises(KeyboardInterrupt) as raised):
            PROFILE.run_workspace_order_attempts(
                production_attempt=mock.Mock(side_effect=RuntimeError(
                    "injected production failure")),
                candidate_attempt=lambda: PROFILE.qualify_candidate_workspace_order(
                    self.instance, 1000, self.workspace, "a" * 40,
                    assignment_snapshot=self.assignment))

        self.assertIs(raised.exception, cleanup_interruption)
        cleanup.assert_called_once_with(self.instance)
        snapshots = PROFILE._qualification_failure_snapshots(raised.exception)
        self.assertEqual([snapshot["label"] for snapshot in snapshots],
                         ["production", "candidate", "cleanup"])
        self.assertIn("injected production failure", snapshots[0]["failure_message"])
        self.assertIn("injected candidate start failure", snapshots[1]["failure_message"])
        self.assertEqual(snapshots[2]["failure_type"], "KeyboardInterrupt")

    def test_production_interruption_cleans_up_without_starting_candidate(self):
        production_unit = self.instance.workspace_unit
        cancellation = KeyboardInterrupt("injected production interruption")
        candidate = mock.Mock()
        cleanup_failure = RuntimeError("injected bounded cleanup failure")

        def production_attempt():
            PROFILE.begin_profile_qualification_attempt(
                production_unit, "profile_workspace_unit_only_start")
            raise cancellation

        def cleanup_attempt():
            PROFILE.begin_profile_qualification_attempt(
                production_unit, "profile_workspace_production_interruption_cleanup")
            raise cleanup_failure

        with self.assertRaises(KeyboardInterrupt) as raised:
            PROFILE.run_workspace_order_attempts(
                production_attempt, candidate, production_cleanup=cleanup_attempt)

        self.assertIs(raised.exception, cancellation)
        candidate.assert_not_called()
        snapshots = PROFILE._qualification_failure_snapshots(raised.exception)
        self.assertEqual([snapshot["label"] for snapshot in snapshots],
                         ["production", "cleanup"])
        self.assertEqual([snapshot["unit"] for snapshot in snapshots],
                         [production_unit, production_unit])
        self.assertEqual(snapshots[0]["failure_type"], "KeyboardInterrupt")
        self.assertIn("bounded cleanup failure", snapshots[1]["failure_message"])

    def test_partial_candidate_install_is_under_unconditional_cleanup_ownership(self):
        output = io.StringIO()
        install = mock.Mock(side_effect=RuntimeError("installer failed after publish"))
        cleanup = mock.Mock()
        with (mock.patch.object(PROFILE.CONTROL, "candidate_workspace_unit",
                                return_value=self.unit),
              mock.patch.object(PROFILE, "assert_absent"),
              mock.patch.object(PROFILE, "_prepare_candidate_order_isolation"),
              mock.patch.object(PROFILE, "install_candidate_workspace_unit", install),
              mock.patch.object(PROFILE, "cleanup_candidate_workspace_unit", cleanup),
              mock.patch.object(PROFILE, "prepare_profile_workspace_for_unit_only"),
              mock.patch.object(PROFILE, "_require_workspace_assignment_snapshot"),
              mock.patch.object(PROFILE, "_require_qemu_stopped"),
              mock.patch.object(PROFILE.SINGLETON_CI, "service_state", return_value={
                  "ActiveState": "inactive", "MainPID": "0"}),
              mock.patch.object(PROFILE.SINGLETON_CI, "protected_path_lstat", return_value=None),
              mock.patch.object(PROFILE, "PROFILE_QUALIFICATION_PHASE", "test"),
              contextlib.redirect_stdout(output),
              self.assertRaisesRegex(RuntimeError, "candidate=RuntimeError")):
            PROFILE.qualify_candidate_workspace_order(
                self.instance, 1000, self.workspace, "a" * 40,
                assignment_snapshot=self.assignment)

        install.assert_called_once_with(self.instance)
        cleanup.assert_called_once_with(self.instance)
        self.assertIn("workspace_order_candidate=FAIL", output.getvalue())
        self.assertIn("workspace_order_candidate_cleanup=PASS", output.getvalue())

    def test_candidate_cleanup_failure_keeps_verification_separate_and_withholds_pass(self):
        output = io.StringIO()
        evidence = {"unit": {"ActiveState": "active"}, "process": {"pid": 123}}
        cleanup = mock.Mock(side_effect=RuntimeError("candidate cgroup did not empty"))
        with (mock.patch.object(PROFILE.CONTROL, "candidate_workspace_unit",
                                return_value=self.unit),
              mock.patch.object(PROFILE, "assert_absent"),
              mock.patch.object(PROFILE, "_prepare_candidate_order_isolation"),
              mock.patch.object(PROFILE, "install_candidate_workspace_unit",
                                return_value=self.unit),
              mock.patch.object(PROFILE, "cleanup_candidate_workspace_unit", cleanup),
              mock.patch.object(PROFILE, "run", return_value=subprocess.CompletedProcess(
                  [], 0, "", "")),
              mock.patch.object(PROFILE, "verify_profile_workspace_service",
                                return_value=evidence),
              mock.patch.object(PROFILE, "_require_workspace_assignment_snapshot"),
              mock.patch.object(PROFILE, "_require_qemu_stopped"),
              mock.patch.object(PROFILE.SINGLETON_CI, "service_state", return_value={
                  "ActiveState": "inactive", "MainPID": "0"}),
              mock.patch.object(PROFILE, "PROFILE_QUALIFICATION_PHASE", "test"),
              contextlib.redirect_stdout(output),
              self.assertRaisesRegex(RuntimeError, "cleanup=RuntimeError")):
            PROFILE.qualify_candidate_workspace_order(
                self.instance, 1000, self.workspace, "a" * 40,
                assignment_snapshot=self.assignment)

        result = output.getvalue()
        self.assertIn("workspace_order_candidate_verification=PASS", result)
        self.assertIn("workspace_order_candidate_cleanup=FAIL", result)
        self.assertNotIn("workspace_order_candidate=PASS", result)

    def test_candidate_and_cleanup_errors_are_reported_separately_without_pass(self):
        output = io.StringIO()
        cleanup = mock.Mock(side_effect=RuntimeError("cleanup refused"))
        with (mock.patch.object(PROFILE.CONTROL, "candidate_workspace_unit",
                                return_value=self.unit),
              mock.patch.object(PROFILE, "assert_absent"),
              mock.patch.object(PROFILE, "_prepare_candidate_order_isolation"),
              mock.patch.object(PROFILE, "install_candidate_workspace_unit",
                                return_value=self.unit),
              mock.patch.object(PROFILE, "cleanup_candidate_workspace_unit", cleanup),
              mock.patch.object(PROFILE, "run", return_value=subprocess.CompletedProcess(
                  [], 0, "", "")),
              mock.patch.object(PROFILE, "verify_profile_workspace_service",
                                side_effect=RuntimeError("candidate verification refused")),
              mock.patch.object(PROFILE, "prepare_profile_workspace_for_unit_only"),
              mock.patch.object(PROFILE, "_require_workspace_assignment_snapshot"),
              mock.patch.object(PROFILE, "_require_qemu_stopped"),
              mock.patch.object(PROFILE.SINGLETON_CI, "service_state", return_value={
                  "ActiveState": "inactive", "MainPID": "0"}),
              mock.patch.object(PROFILE.SINGLETON_CI, "protected_path_lstat", return_value=None),
              mock.patch.object(PROFILE, "PROFILE_QUALIFICATION_PHASE", "test"),
              contextlib.redirect_stdout(output),
              self.assertRaisesRegex(RuntimeError,
                                     "candidate=RuntimeError:.*cleanup=RuntimeError")):
            PROFILE.qualify_candidate_workspace_order(
                self.instance, 1000, self.workspace, "a" * 40,
                assignment_snapshot=self.assignment)

        result = output.getvalue()
        self.assertIn("workspace_order_candidate=FAIL", result)
        self.assertIn("candidate verification refused", result)
        self.assertIn("workspace_order_candidate_cleanup=FAIL", result)
        self.assertIn("cleanup refused", result)
        self.assertNotIn("workspace_order_candidate=PASS", result)

    def test_failure_artifact_keeps_production_and_candidate_attempts_after_cleanup(self):
        production_unit = self.instance.workspace_unit
        artifact_output = io.StringIO()

        def stage_process(argv, **_kwargs):
            unit = argv[-1]
            if "start" in argv and unit == production_unit:
                result = subprocess.CompletedProcess(
                    argv, 11, "production captured stdout", "production captured stderr")
            elif "start" in argv and unit == self.unit:
                result = subprocess.CompletedProcess(
                    argv, 22, "candidate captured stdout", "candidate captured stderr")
            else:
                result = subprocess.CompletedProcess(argv, 0, "cleanup completed", "")
            result.output_truncated = False
            return result

        def production_attempt():
            PROFILE.begin_profile_qualification_attempt(
                production_unit, PROFILE.Stage.PROFILE_WORKSPACE_UNIT_ONLY_START.value)
            PROFILE.run(["/usr/bin/sudo", "-n", "/usr/bin/systemctl", "start",
                         production_unit], check=True, capture_diagnostics=True,
                        diagnostic_stage=PROFILE.Stage.PROFILE_WORKSPACE_UNIT_ONLY_START.value)

        def successful_cleanup(_instance):
            PROFILE.run(["/usr/bin/sudo", "-n", "/usr/bin/systemctl", "stop", self.unit],
                        check=False, capture_diagnostics=True,
                        diagnostic_stage="profile_workspace_candidate_order_cleanup")

        def successful_prepare(*_args, **_kwargs):
            PROFILE.run(["/usr/bin/systemctl", "show", "--no-pager", production_unit],
                        check=False, capture_diagnostics=True,
                        diagnostic_stage="profile_workspace_unit_only_prepare")

        with tempfile.TemporaryDirectory(prefix="profile-attempt-failure-artifact-") as temporary:
            environment = {"GITHUB_SHA": "a" * 40, "RUNNER_TEMP": temporary}
            patchers = (
                mock.patch.dict(os.environ, environment),
                mock.patch.object(PROFILE, "PROFILE_STARTED", False),
                mock.patch.object(PROFILE, "PROFILE_JOURNAL_CURSOR", None),
                mock.patch.object(PROFILE, "PROFILE_LAST_COMMAND", None),
                mock.patch.object(PROFILE, "PROFILE_LAST_COMMAND_STAGE", None),
                mock.patch.object(PROFILE, "PROFILE_LAST_COMMAND_RESULT", None),
                mock.patch.object(PROFILE.STAGE_REPORTING, "run_process",
                                  side_effect=stage_process),
                mock.patch.object(PROFILE.CONTROL, "candidate_workspace_unit",
                                  return_value=self.unit),
                mock.patch.object(PROFILE, "assert_absent"),
                mock.patch.object(PROFILE, "_prepare_candidate_order_isolation"),
                mock.patch.object(PROFILE, "install_candidate_workspace_unit",
                                  return_value=self.unit),
                mock.patch.object(PROFILE, "cleanup_candidate_workspace_unit",
                                  side_effect=successful_cleanup),
                mock.patch.object(PROFILE, "prepare_profile_workspace_for_unit_only",
                                  side_effect=successful_prepare),
                mock.patch.object(PROFILE, "_require_workspace_assignment_snapshot"),
                mock.patch.object(PROFILE, "_require_qemu_stopped"),
                mock.patch.object(PROFILE.SINGLETON_CI, "service_state", return_value={
                    "ActiveState": "inactive", "MainPID": "0"}),
                mock.patch.object(PROFILE.SINGLETON_CI, "protected_path_lstat",
                                  return_value=None),
                mock.patch.object(PROFILE, "append_profile_runtime_host_recheck"),
                mock.patch.object(PROFILE, "append_pre_profile_diagnostics"),
                contextlib.redirect_stdout(artifact_output),
            )
            with contextlib.ExitStack() as stack:
                for patcher in patchers:
                    stack.enter_context(patcher)
                with self.assertRaisesRegex(RuntimeError, "production=.*candidate=") as raised:
                    PROFILE.run_workspace_order_attempts(
                        production_attempt=production_attempt,
                        candidate_attempt=lambda: PROFILE.qualify_candidate_workspace_order(
                            self.instance, 1000, self.workspace, "a" * 40,
                            assignment_snapshot=self.assignment))
                PROFILE.report_profile_startup_diagnostics(raised.exception)
                artifact = pathlib.Path(temporary) / PROFILE.PROFILE_DIAGNOSTIC_NAME
                contents = artifact.read_text(encoding="utf-8")

        self.assertIn(f"failure_unit_selected={production_unit}", contents)
        self.assertIn(f"failure_unit_selected={self.unit}", contents)
        self.assertIn("failure_command_stage=profile_workspace_unit_only_start", contents)
        self.assertIn("failure_command_stage=profile_workspace_candidate_order_start", contents)
        self.assertIn(json.dumps(["/usr/bin/sudo", "-n", "/usr/bin/systemctl", "start",
                                  production_unit], separators=(",", ":")), contents)
        self.assertIn(json.dumps(["/usr/bin/sudo", "-n", "/usr/bin/systemctl", "start",
                                  self.unit], separators=(",", ":")), contents)
        self.assertIn('failure_command_result={"returncode":11,"truncated":false}', contents)
        self.assertIn('failure_command_result={"returncode":22,"truncated":false}', contents)
        self.assertIn("production captured stdout", contents)
        self.assertIn("production captured stderr", contents)
        self.assertIn("candidate captured stdout", contents)
        self.assertIn("candidate captured stderr", contents)
        self.assertIn("workspace_order_candidate_cleanup=PASS", contents)
        self.assertIn("candidate_cleanup_result=PASS", contents)
        self.assertIn("qualification_phase=profile_workspace_candidate_order_start", contents)
        self.assertIn("profile_workspace_unit_only_prepare", contents)
        self.assertIn("cleanup completed", contents)


if __name__ == "__main__":
    unittest.main()

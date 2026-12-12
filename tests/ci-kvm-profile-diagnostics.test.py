#!/usr/bin/env python3
"""Test bounded diagnostics for failures before/during named-profile startup."""

from __future__ import annotations

import ast
import contextlib
import errno
import hashlib
import importlib.util
import inspect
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
OBSERVER_SPEC = importlib.util.spec_from_file_location(
    "ci_kvm_profile_observer_tests", ROOT / "tests/ci-kvm-profile-observer.py")
if OBSERVER_SPEC is None or OBSERVER_SPEC.loader is None:
    raise RuntimeError("could not load the checked-in fixed profile observer")
OBSERVER = importlib.util.module_from_spec(OBSERVER_SPEC)
sys.modules[OBSERVER_SPEC.name] = OBSERVER
OBSERVER_SPEC.loader.exec_module(OBSERVER)
CHECKER_SPEC = importlib.util.spec_from_file_location(
    "workspace_diagnostic_contract_checker",
    ROOT / "scripts/check-workspace-diagnostic-contract.py")
if CHECKER_SPEC is None or CHECKER_SPEC.loader is None:
    raise RuntimeError("could not load workspace diagnostic contract checker")
WORKSPACE_CHECKER = importlib.util.module_from_spec(CHECKER_SPEC)
sys.modules[CHECKER_SPEC.name] = WORKSPACE_CHECKER
CHECKER_SPEC.loader.exec_module(WORKSPACE_CHECKER)


class ProfileObserverPidNamespaceTests(unittest.TestCase):
    def test_status_group_ids_accept_namespace_pid_one_and_reject_invalid_chains(self):
        self.assertEqual(OBSERVER._status_group_ids(
            b"Name:\tvirtiofsd\nTgid:\t420\nNStgid:\t420 1\n", "host view"),
            (420, (420, 1)))
        self.assertEqual(OBSERVER._status_group_ids(
            b"Tgid:\t1\nNStgid:\t1\n", "nested view"),
            (1, (1,)))

        for value in (1, 0, -1, True, 2**31):
            with self.subTest(host_request_pid=value), self.assertRaises(
                    OBSERVER.ObserverError):
                OBSERVER._pid(value, "target")
        self.assertEqual(OBSERVER._pid(420, "target"), 420)

        malformed = (
            b"Tgid:\t1 2\nNStgid:\t1\n",
            b"Tgid:\t0\nNStgid:\t0\n",
            b"Tgid:\t-1\nNStgid:\t-1\n",
            b"Tgid:\t1\nNStgid:\t1 0\n",
            b"Tgid:\t1\nNStgid:\t2 1\n",
            b"Tgid:\t1\nNStgid:\t1 +2\n",
            b"Tgid:\t1\nTgid:\t1\nNStgid:\t1\n",
            b"Tgid:\t1\nNStgid:\t" + b" ".join(
                str(number).encode() for number in range(1, OBSERVER.MAX_PID_NAMESPACE_DEPTH + 2)),
        )
        for raw in malformed:
            with self.subTest(status=raw), self.assertRaises(OBSERVER.ObserverError):
                OBSERVER._status_group_ids(raw, "proc view")

    def test_parsed_nested_tgid_chains_match_each_proc_view_suffix(self):
        target_namespace = (4, 4026532999)
        target_tgid, target_group_ids = OBSERVER._status_group_ids(
            b"Tgid:\t420\nNStgid:\t420 17 1\n", "host proc view")
        self.assertEqual(target_tgid, 420)

        for raw in (
                b"Tgid:\t420\nNStgid:\t420 17 1\n",
                b"Tgid:\t17\nNStgid:\t17 1\n",
                b"Tgid:\t1\nNStgid:\t1\n"):
            with self.subTest(proc_status=raw):
                view_tgid, view_group_ids = OBSERVER._status_group_ids(raw, "candidate view")
                self.assertTrue(OBSERVER._proc_view_identifies_target(
                    target_group_ids, target_namespace, view_tgid, view_group_ids,
                    target_namespace))

        collision_tgid, collision_group_ids = OBSERVER._status_group_ids(
            b"Tgid:\t17\nNStgid:\t17\n", "unrelated ancestor process")
        self.assertFalse(OBSERVER._proc_view_identifies_target(
            target_group_ids, target_namespace, collision_tgid, collision_group_ids,
            (4, 4026531836)))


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


class WorkspaceMainDaemonSelectionTests(unittest.TestCase):
    workspace_identity = [2049, 8532031]

    @staticmethod
    def daemon(pid, *, root=(2049, 8532031), namespace_pid=1):
        return {"pid": pid, "root_device": root[0], "root_inode": root[1],
                "namespace_pid": namespace_pid}

    def test_selects_acknowledged_mainpid_independent_of_process_order(self):
        parent = self.daemon(4205, namespace_pid=4205)
        worker = self.daemon(4209)
        unit = {"MainPID": "4209"}
        for daemons in ([parent, worker], [worker, parent]):
            with self.subTest(order=[item["pid"] for item in daemons]):
                selected = PROFILE.select_profile_workspace_daemon(
                    unit, {"main": worker, "virtiofsd": daemons},
                    self.workspace_identity)
                self.assertIs(selected, worker)

    def test_rejects_non_daemon_mainpid_wrong_workspace_and_non_pid1(self):
        worker = self.daemon(4209)
        cases = (
            ({"MainPID": "4261"},
             {"main": self.daemon(4261), "virtiofsd": [worker]},
             self.workspace_identity, "MainPID is not exactly one"),
            ({"MainPID": "4209"}, {"main": worker, "virtiofsd": [worker]},
             [2049, 999], "root differs"),
            ({"MainPID": "4209"},
             {"main": self.daemon(4209, namespace_pid=4209),
              "virtiofsd": [self.daemon(4209, namespace_pid=4209)]},
             self.workspace_identity, "not namespace PID 1"),
        )
        for unit, processes, identity, reason in cases:
            with self.subTest(reason=reason), self.assertRaisesRegex(RuntimeError, reason):
                PROFILE.select_profile_workspace_daemon(unit, processes, identity)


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
            "ExecStart={ path=/usr/bin/python3 ; argv[]=/usr/bin/python3 -B -I ; "
            "code=exited ; status=1/FAILURE }\n"
            "ExecStartPost={ path=/usr/libexec/profile-control ; argv[]=profile-control "
            "service workspace-socket-ready ; code=exited ; status=2/FAILURE }\n"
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
                                  side_effect=capture_workspace_journal) as run_process, \
                mock.patch.object(PROFILE, "profile_workspace_process_evidence", return_value={}), \
                 mock.patch.object(PROFILE, "profile_workspace_socket_evidence", return_value={}):
            PROFILE.report_profile_startup_diagnostics(RuntimeError("workspace start failed"))
            artifact = pathlib.Path(temporary) / PROFILE.PROFILE_DIAGNOSTIC_NAME
            artifact_text = artifact.read_text(encoding="utf-8")

        text = output.getvalue()
        self.assertIn("profile-unit-properties", text)
        self.assertIn("ActiveState=failed", text)
        self.assertIn("ProtectKernelTunables=yes", text)
        self.assertIn("workspace_exec_start_outcome=state=available commands=1 "
                      "outcome[1]=code=exited status=1", text)
        self.assertIn("workspace_exec_start_post_outcome=state=available commands=1 "
                      "outcome[1]=code=exited status=2", text)
        self.assertNotIn("ExecStart={", text)
        self.assertNotIn("argv[]=", text)
        self.assertNotIn("profile-journal-and-serial", text)
        self.assertNotIn("profile-journal-structured", text)
        self.assertNotIn("profile-unit-status", text)
        self.assertIn("state=omitted reason=raw-system-journal-disabled", text)
        self.assertIn("state=omitted reason=raw-system-journal-disabled", artifact_text)
        self.assertIn("profile-workspace-service-journal", text)
        self.assertIn("stage=mount-readonly-procfs syscall=mount errno=1 (EPERM)", text)
        self.assertIn("stage=mount-readonly-procfs syscall=mount errno=1 (EPERM)", artifact_text)
        for diagnostic_text in (text, artifact_text):
            self.assertIn("workspace_exec_start_outcome=state=available commands=1 "
                          "outcome[1]=code=exited status=1", diagnostic_text)
            self.assertIn("workspace_exec_start_post_outcome=state=available commands=1 "
                          "outcome[1]=code=exited status=2", diagnostic_text)
            self.assertNotIn("ExecStart={", diagnostic_text)
            self.assertNotIn("argv[]=", diagnostic_text)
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
        self.assertIn(f"_SYSTEMD_INVOCATION_ID={self.INVOCATION_ID}", workspace_argv)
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
            self.assertIn("profile-workspace-service-journal", text)
            self.assertIn("state=unavailable reason=no-qualification-cursor", text)
            self.assertIn("state=unavailable reason=no-qualification-cursor", text)
            self.assertNotIn("mount-readonly-procfs", text)
            self.assert_private_journal_values_absent(text)
        self.assertFalse(any("journalctl" in arg for argv in bounded_commands for arg in argv))

    def test_poststart_failure_without_invocation_id_never_queries_broader_journal(self):
        instance = self.profile_instance()
        properties = f"Id={instance.workspace_unit}\nActiveState=failed\n"
        output = io.StringIO()

        def capture(argv):
            if any(str(arg).startswith("--property=") for arg in argv):
                return 0, properties, False
            if any("journalctl" in str(arg) for arg in argv):
                return self.hostile_journal_output(argv)
            return 0, "", False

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
                mock.patch.object(PROFILE.STAGE_REPORTING, "run_process") as run_process, \
                mock.patch.object(PROFILE, "profile_workspace_process_evidence", return_value={}), \
                mock.patch.object(PROFILE, "profile_workspace_socket_evidence", return_value={}):
            PROFILE.report_profile_startup_diagnostics(RuntimeError("workspace start failed"))
            artifact = pathlib.Path(temporary) / PROFILE.PROFILE_DIAGNOSTIC_NAME
            artifact_text = artifact.read_text(encoding="utf-8")

        for text in (output.getvalue(), artifact_text):
            self.assertIn("state=unavailable reason=no-invocation-id", text)
            self.assertNotIn("stage=mount-readonly-procfs syscall=mount errno=1 (EPERM)", text)
            self.assertNotIn(self.INVOCATION_ID, text)
            self.assert_private_journal_values_absent(text)
        self.assertFalse(any(
            any("journalctl" in str(argument) for argument in call.args[0])
            for call in run_process.call_args_list))

    def test_workspace_journal_requires_unit_invocation_and_cursor(self):
        with mock.patch.object(PROFILE, "PROFILE_JOURNAL_CURSOR", "cursor-test"):
            command = PROFILE.workspace_unit_journal_diagnostic_command(self.WORKSPACE_UNIT, None)
        self.assertIsNone(command)
        with mock.patch.object(PROFILE, "PROFILE_JOURNAL_CURSOR", "cursor-test"):
            command = PROFILE.workspace_unit_journal_diagnostic_command(
                self.WORKSPACE_UNIT, self.INVOCATION_ID)
        self.assertIsNotNone(command)
        self.assertIn("--after-cursor=cursor-test", command)
        self.assertEqual(command[command.index("-u") + 1], self.WORKSPACE_UNIT)
        self.assertIn(f"_SYSTEMD_INVOCATION_ID={self.INVOCATION_ID}", command)
        self.assertIn("--output=json", command)
        bounded_lines = [index for index, value in enumerate(command) if value == "-n"]
        self.assertEqual(command[bounded_lines[-1] + 1],
                         str(PROFILE.WORKSPACE_JOURNAL_LIMIT))
        summary = PROFILE.summarize_workspace_unit_journal_output(
            json.dumps(self.workspace_failure_record()), self.WORKSPACE_UNIT, None)
        self.assertEqual(summary, "state=unavailable reason=no-invocation-id")

    def test_workspace_journal_includes_scoped_sanitized_startup_messages(self):
        records = [
            {"_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
             "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
             "MESSAGE": "Failed at step EXEC spawning /usr/bin/virtiofsd: No such file or directory"},
            {"_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
             "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
             "MESSAGE": "workspace helper refused: token=secret-value"},
            {"_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
             "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
             "MESSAGE": ("Failed to start Little Mester workspace export for profile "
                         "confidential-client at workspaces/private/client")},
            {"_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
             "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
             "MESSAGE": "Main process exited, code=exited, status=1/CONFIDENTIAL_CLIENT"},
            {"_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
             "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
             "MESSAGE": ("REFUSED: workspace daemon did not prove confinement; "
                         "workspace readiness evidence role=worker "
                         "predicate=root-identity state=mismatch errno_class=none "
                         "remaining_predicates_unchecked=21")},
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
        self.assertIn("workspace helper refused:", summary)
        self.assertIn("Failed to start Little Mester workspace export", summary)
        self.assertIn("[REDACTED PATH]", summary)
        self.assertIn("Main process exited, code=exited, status=1", summary)
        self.assertIn("workspace readiness evidence role=worker predicate=root-identity "
                      "state=mismatch errno_class=none", summary)
        self.assertNotIn("secret-value", summary)
        self.assertNotIn("confidential-client", summary)
        self.assertNotIn("CONFIDENTIAL_CLIENT", summary)
        self.assertNotIn("workspaces/private/client", summary)
        self.assertNotIn("ignore stale invocation", summary)
        self.assertNotIn("ignore foreign message", summary)

    def test_human_service_journal_preserves_errors_and_redacts_credentials_and_paths(self):
        records = [
            {
                "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
                "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
                "_COMM": "virtiofsd", "SYSLOG_IDENTIFIER": "virtiofsd",
                "_EXE": "/usr/lib/little-mester-vm/virtiofs-root/usr/bin/virtiofsd",
                "PRIORITY": "3",
                "MESSAGE": "virtiofsd: failed to open /mnt/workspaces/client: "
                           "Permission denied; token=DAEMON_CANARY",
            },
            {
                "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
                "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
                "PRIORITY": "3",
                "MESSAGE": ("workspace helper refused: bootstrap failed for "
                            "https://user:URL_PASSWORD_CANARY@example.test/profiles/client "
                            "password=BOOTSTRAP_PASSWORD_CANARY"),
            },
            {
                "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
                "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
                "PRIORITY": "4",
                "MESSAGE": ("REFUSED: workspace daemon readiness failed for "
                            "/tmp/lm-profile-workspace-canary"),
            },
            {
                "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
                "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
                "PRIORITY": "3",
                "MESSAGE": ("private key rejected:\n"
                            "-----BEGIN OPENSSH PRIVATE KEY-----\n"
                            "PRIVATE_KEY_CANARY\n"
                            "-----END OPENSSH PRIVATE KEY-----"),
            },
            {
                "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
                "_SYSTEMD_INVOCATION_ID": "c" * 32,
                "MESSAGE": "stale invocation SECRET_CANARY",
            },
            {
                "_SYSTEMD_UNIT": "foreign.service",
                "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
                "MESSAGE": "foreign unit SECRET_CANARY",
            },
            {
                "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
                "MESSAGE": "missing invocation SECRET_CANARY",
            },
        ]
        summary = PROFILE.summarize_workspace_unit_journal_output(
            "\n".join(json.dumps(record) for record in records),
            self.WORKSPACE_UNIT, self.INVOCATION_ID)

        self.assertIn("virtiofsd: failed to open [REDACTED PATH] Permission denied", summary)
        self.assertIn("workspace helper refused: bootstrap failed", summary)
        self.assertIn("[REDACTED URL]", summary)
        self.assertIn("REFUSED: workspace daemon readiness failed", summary)
        self.assertIn("private key rejected", summary)
        for canary in (
                "DAEMON_CANARY", "URL_PASSWORD_CANARY", "BOOTSTRAP_PASSWORD_CANARY",
                "PRIVATE_KEY_CANARY", "SECRET_CANARY", "user:URL_PASSWORD_CANARY",
                "/mnt/workspaces/client", "/profiles/client",
                "/tmp/lm-profile-workspace-canary"):
            self.assertNotIn(canary, summary)
        self.assertNotIn(self.INVOCATION_ID, summary)
        self.assertNotIn("foreign unit", summary)
        self.assertNotIn("stale invocation", summary)
        self.assertNotIn("missing invocation", summary)
        self.assertNotIn("BEGIN OPENSSH PRIVATE KEY", summary)
        self.assertLessEqual(summary.count("journal_message["), PROFILE.WORKSPACE_JOURNAL_MAX_MESSAGES)

    def test_bounded_journal_redacts_complete_punctuated_unicode_paths_and_inline_credentials(self):
        messages = (
            "failed to open /mnt/workspaces/customer=PATH_CANARY: Permission denied",
            "failed to map /mnt/workspaces/customer@PATH_CANARY: Permission denied",
            "failed to inspect /mnt/workspaces/客户CANARY: Permission denied",
            "inline credential=CREDENTIAL_CANARY was refused",
            ('quoted path="/mnt/workspaces/customer@QUOTED_PATH_CANARY" '
             'credential="QUOTED_CREDENTIAL_CANARY" was refused'),
            "rejected relative workspaces/客户=RELATIVE_PATH_CANARY, please retry",
        )
        records = [
            {"_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
             "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
             "MESSAGE": message}
            for message in messages
        ]
        summary = PROFILE.summarize_workspace_unit_journal_output(
            "\n".join(json.dumps(record) for record in records),
            self.WORKSPACE_UNIT, self.INVOCATION_ID)

        for canary in (
                "PATH_CANARY", "customer=", "customer@", "客户CANARY",
                "CREDENTIAL_CANARY", "QUOTED_PATH_CANARY", "QUOTED_CREDENTIAL_CANARY",
                "RELATIVE_PATH_CANARY"):
            self.assertNotIn(canary, summary)
        self.assertEqual(summary.count("Permission denied"), 3)
        self.assertIn("inline [REDACTED] was refused", summary)
        self.assertIn("quoted [REDACTED] [REDACTED] was refused", summary)
        self.assertIn("rejected relative [REDACTED PATH] please retry", summary)
        rendered_messages = [line.partition("=")[2] for line in summary.splitlines()
                             if line.startswith("journal_message[")]
        self.assertLessEqual(len(rendered_messages), PROFILE.WORKSPACE_JOURNAL_MAX_MESSAGES)
        self.assertTrue(all(len(message.encode("utf-8"))
                            <= PROFILE.WORKSPACE_JOURNAL_MAX_MESSAGE_BYTES
                            for message in rendered_messages))
        self.assertLessEqual(len(summary.encode("utf-8")), PROFILE.WORKSPACE_JOURNAL_MAX_BYTES)

    def test_bounded_journal_redacts_quoted_absolute_paths_with_spaces_and_unmatched_quotes(self):
        messages = (
            ("FileNotFoundError: [Errno 2] No such file or directory: "
             "'/mnt/workspaces/Customer PRIVATE_PATH_CANARY'"),
            ('Permission denied opening "/mnt/workspaces/Customer DOUBLE_QUOTE_PATH_CANARY"'),
            r"cannot open '/mnt/workspaces/Customer\' ESCAPED_SINGLE_PATH_CANARY' (Permission denied)",
            'cannot open "/mnt/workspaces/客户 UNICODE_SUFFIX_CANARY" (Permission denied)',
            ("FileNotFoundError: [Errno 2] No such file or directory: "
             "'/mnt/workspaces/Customer UNMATCHED_PATH_CANARY"),
            ("Failed at step EXEC spawning '/usr/bin/virtiofsd': "
             "No such file or directory"),
        )
        records = [
            {"_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
             "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
             "MESSAGE": message}
            for message in messages
        ]
        summary = PROFILE.summarize_workspace_unit_journal_output(
            "\n".join(json.dumps(record) for record in records),
            self.WORKSPACE_UNIT, self.INVOCATION_ID)

        for canary in (
                "PRIVATE_PATH_CANARY", "DOUBLE_QUOTE_PATH_CANARY",
                "ESCAPED_SINGLE_PATH_CANARY", "UNICODE_SUFFIX_CANARY",
                "UNMATCHED_PATH_CANARY"):
            self.assertNotIn(canary, summary)
        self.assertIn("FileNotFoundError: [Errno 2] No such file or directory", summary)
        self.assertIn("Permission denied opening \"[REDACTED PATH]\"", summary)
        self.assertIn("cannot open '[REDACTED PATH]' (Permission denied)", summary)
        self.assertIn("cannot open \"[REDACTED PATH]\" (Permission denied)", summary)
        self.assertIn("Failed at step EXEC spawning '/usr/bin/virtiofsd':", summary)
        self.assertLessEqual(summary.count("journal_message["), PROFILE.WORKSPACE_JOURNAL_MAX_MESSAGES)

    def test_bounded_journal_redacts_escaped_double_quote_inside_absolute_path(self):
        record = {
            "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
            "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
            "MESSAGE": r'cannot open "/mnt/workspaces/Customer\" ESCAPED_DOUBLE_PATH_CANARY" '
                       '(Permission denied)',
        }
        summary = PROFILE.summarize_workspace_unit_journal_output(
            json.dumps(record), self.WORKSPACE_UNIT, self.INVOCATION_ID)

        self.assertNotIn("ESCAPED_DOUBLE_PATH_CANARY", summary)
        self.assertIn("cannot open \"[REDACTED PATH]\" (Permission denied)", summary)

    def test_escaped_quotes_in_sensitive_field_values_are_redacted_in_bounded_summary(self):
        messages = (
            r'cannot open path="/mnt/workspaces/Customer\" PRIVATE_PATH_CANARY" '
            '(Permission denied)',
            r'cannot use credential="Customer\" CREDENTIAL_CANARY" (Permission denied)',
            'cannot retry credential="CREDENTIAL_\nMULTILINE_CANARY" (Permission denied)',
        )
        records = [
            {"_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
             "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
             "MESSAGE": message}
            for message in messages
        ]
        summary = PROFILE.summarize_workspace_unit_journal_output(
            "\n".join(json.dumps(record) for record in records),
            self.WORKSPACE_UNIT, self.INVOCATION_ID)

        for canary in ("PRIVATE_PATH_CANARY", "CREDENTIAL_CANARY", "MULTILINE_CANARY"):
            self.assertNotIn(canary, summary)
        self.assertIn("cannot open [REDACTED] (Permission denied)", summary)
        self.assertIn("cannot use [REDACTED] (Permission denied)", summary)
        self.assertIn("cannot retry [REDACTED] (Permission denied)", summary)
        self.assertEqual(summary.count("Permission denied"), 3)

    def test_escaped_quoted_token_and_password_assignments_are_redacted_in_summary(self):
        cases = (
            (r'cannot use token="Customer\" TOKEN_CANARY" (Permission denied)',
             "TOKEN_CANARY", "cannot use [REDACTED] (Permission denied)"),
            (r'cannot retry password="Customer\" PASSWORD_CANARY" (Permission denied)',
             "PASSWORD_CANARY", "cannot retry [REDACTED] (Permission denied)"),
        )
        for message, canary, useful_error in cases:
            with self.subTest(canary=canary):
                record = {
                    "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
                    "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
                    "MESSAGE": message,
                }
                summary = PROFILE.summarize_workspace_unit_journal_output(
                    json.dumps(record), self.WORKSPACE_UNIT, self.INVOCATION_ID)

                self.assertNotIn(canary, summary)
                self.assertIn(useful_error, summary)

    def test_workspace_exec_start_outcomes_are_independent_and_unit_scoped(self):
        instance = self.profile_instance()
        properties = (
            f"Id={instance.vm_unit}\nInvocationID={'a' * 32}\n"
            "ExecStart={ path=/private/vm/command ; code=exited ; status=99 }\n"
            f"Id={instance.workspace_unit}\nInvocationID={self.INVOCATION_ID}\n"
            "ExecStart={ path=/private/daemon ; argv[]=/private/daemon --secret=value ; "
            "code=exited ; status=1/FAILURE }\n"
            "ExecStartPost={ path=/private/readiness ; argv[]=/private/readiness ; "
            "code=exited ; status=2/FAILURE }\n"
            "Id=little-mester-vm-profile-ffffffffffff-workspace.service\n"
            f"InvocationID={'c' * 32}\n"
            "ExecStart={ path=/private/other ; code=killed ; status=9/SIGKILL }\n")

        summaries = PROFILE.workspace_unit_exec_outcome_summaries(
            properties, instance.workspace_unit, self.INVOCATION_ID)

        self.assertEqual(summaries, [
            "workspace_exec_start_outcome=state=available commands=1 "
            "outcome[1]=code=exited status=1",
            "workspace_exec_start_post_outcome=state=available commands=1 "
            "outcome[1]=code=exited status=2",
        ])
        self.assertNotIn("/private", "\n".join(summaries))
        self.assertNotIn("secret", "\n".join(summaries))

        multiple = properties.replace(
            "status=1/FAILURE }\nExecStartPost=",
            "status=1/FAILURE } ; { path=/private/second ; code=killed ; "
            "status=9/SIGKILL }\nExecStartPost=")
        multiple_summaries = PROFILE.workspace_unit_exec_outcome_summaries(
            multiple, instance.workspace_unit, self.INVOCATION_ID)
        self.assertIn("commands=2 outcome[1]=code=exited status=1 "
                      "outcome[2]=code=killed status=9", multiple_summaries[0])

        wrong_invocation = PROFILE.workspace_unit_exec_outcome_summaries(
            properties, instance.workspace_unit, "d" * 32)
        self.assertTrue(all("state=unavailable reason=invocation-mismatch" in line
                            for line in wrong_invocation))

    def test_workspace_exec_outcomes_report_missing_and_malformed_properties_safely(self):
        missing = PROFILE.workspace_unit_exec_outcome_summaries(
            f"Id={self.WORKSPACE_UNIT}\nInvocationID={self.INVOCATION_ID}\n",
            self.WORKSPACE_UNIT, self.INVOCATION_ID)
        self.assertTrue(all("state=unavailable reason=property-missing" in line
                            for line in missing))

        malformed = PROFILE.workspace_unit_exec_outcome_summaries(
            f"Id={self.WORKSPACE_UNIT}\nInvocationID={self.INVOCATION_ID}\n"
            "ExecStart={ path=/private/daemon ; code=private-code ; status=secret }\n"
            "ExecStartPost={ path=/private/ready ; code=exited ; status=999 }\n",
            self.WORKSPACE_UNIT, self.INVOCATION_ID)
        self.assertTrue(all("state=unavailable reason=malformed-properties" in line
                            for line in malformed))
        self.assertNotIn("private", "\n".join(malformed))
        self.assertNotIn("secret", "\n".join(malformed))

        unavailable = PROFILE.workspace_unit_exec_outcome_summaries(
            "", self.WORKSPACE_UNIT, None, returncode=None)
        self.assertTrue(all("state=unavailable reason=property-query-unavailable" in line
                            for line in unavailable))

        unscoped = PROFILE.workspace_unit_exec_outcome_summaries(
            f"Id={self.WORKSPACE_UNIT}\n"
            "ExecStart={ path=/private/daemon ; code=exited ; status=1 }\n"
            "ExecStartPost={ path=/private/ready ; code=exited ; status=2 }\n",
            self.WORKSPACE_UNIT, None)
        self.assertEqual(unscoped, [
            "workspace_exec_start_outcome=state=available commands=1 "
            "outcome[1]=code=exited status=1",
            "workspace_exec_start_post_outcome=state=available commands=1 "
            "outcome[1]=code=exited status=2",
        ])

    def test_named_profile_qualification_uses_shared_full_bind_comparator(self):
        instance = self.profile_instance()
        instance.workspace_runtime = pathlib.Path(
            "/run/little-mester-vm-profiles/ci-profile/workspace")
        workspace = pathlib.Path("/tmp/ci-profile-workspace")
        runtime_directory = instance.workspace_unit.removesuffix(".service") + "-staging"
        read_write_paths = {
            "/workspace", "/run/profile", f"/run/{runtime_directory}",
            str(PROFILE.CONTROL.CODE_LOCK), str(PROFILE.CONTROL.CONTROL_LOCK_ROOT),
        }
        unit = {
            "User": "root", "Group": "root", "Type": "notify", "NotifyAccess": "all",
            "SupplementaryGroups": "", "ProtectKernelTunables": "yes",
            "ProtectKernelModules": "yes", "ProtectControlGroups": "yes",
            "ProtectHome": "yes", "ProtectSystem": "strict",
            "BindReadOnlyPaths": (
                f"{PROFILE.CONTROL.PROFILE_VIRTIOFS_ROOT}:"
                f"{PROFILE.CONTROL.PROFILE_VIRTIOFS_ROOT}:rbind"),
            "NoNewPrivileges": "yes", "RestrictSUIDSGID": "yes",
            "LockPersonality": "yes", "RestrictAddressFamilies": "AF_UNIX",
            "DevicePolicy": "closed", "DeviceAllow": "/dev/null r", "UMask": "0007",
            "PrivateUsers": "no", "PrivateNetwork": "no",
            "CapabilityBoundingSet": " ".join(PROFILE.EXPECTED_BOOTSTRAP_CAPS),
            "AmbientCapabilities": "",
            "ExecStart": "profile-control service workspace ci-profile",
            "ExecStartPost": "profile-control service workspace-socket-ready ci-profile",
            "BindPaths": (f"{workspace}:/workspace:rbind "
                          f"{instance.workspace_runtime}:/run/profile:rbind"),
            "RuntimeDirectory": runtime_directory, "RuntimeDirectoryMode": "0700",
            "ReadWritePaths": " ".join(sorted(read_write_paths)),
        }
        with (mock.patch.object(
                  PROFILE, "profile_workspace_process_evidence",
                  return_value={"unit": unit, "process": {}}),
              mock.patch.object(
                  PROFILE.WORKSPACE_POLICY, "effective_bind_paths_match",
                  wraps=PROFILE.WORKSPACE_POLICY.effective_bind_paths_match) as matcher):
            with self.assertRaisesRegex(RuntimeError, "assigned workspace identity"):
                PROFILE.verify_profile_workspace_service(instance, os.getuid(), workspace)

        self.assertEqual(matcher.call_count, 2)
        self.assertEqual(
            matcher.call_args_list[0].args[1],
            [(PROFILE.CONTROL.PROFILE_VIRTIOFS_ROOT,
              PROFILE.CONTROL.PROFILE_VIRTIOFS_ROOT)])
        self.assertEqual(set(matcher.call_args_list[1].args[1]), {
            (workspace, pathlib.Path("/workspace")),
            (instance.workspace_runtime, pathlib.Path("/run/profile")),
        })

    def test_profile_readiness_refusal_survives_without_bootstrap_record(self):
        record = {
            "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
            "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
            "MESSAGE": ("REFUSED: workspace daemon did not prove confinement or native "
                        "accept-loop readiness for /private/workspace as private-user"),
        }
        summary = PROFILE.summarize_workspace_unit_journal_output(
            json.dumps(record), self.WORKSPACE_UNIT, self.INVOCATION_ID)

        self.assertIn("records=0 malformed=0 ignored=1", summary)
        self.assertIn("REFUSED: workspace daemon did not prove confinement", summary)
        self.assertNotIn("failure[1]", summary)
        self.assertNotIn("/private", summary)
        self.assertIn("[REDACTED PATH]", summary)

    def test_scoped_daemon_error_is_classified_and_human_reason_survives_sanitization(self):
        record = {
            "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
            "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
            "_COMM": "virtiofsd",
            "SYSLOG_IDENTIFIER": "virtiofsd",
            "_EXE": "/private/runtime/usr/bin/virtiofsd",
            "PRIORITY": "3",
            "_EXIT_STATUS": "2",
            "MESSAGE": ("virtiofsd: failed to open /private/workspace/secret: "
                        "Permission denied"),
        }
        summary = PROFILE.summarize_workspace_unit_journal_output(
            json.dumps(record), self.WORKSPACE_UNIT, self.INVOCATION_ID)

        self.assertIn("daemon_error daemon=virtiofsd class=permission priority=3 status=2",
                      summary)
        self.assertNotIn("/private", summary)
        self.assertNotIn("secret", summary)
        self.assertIn("Permission denied", summary)
        self.assertIn("failed to open [REDACTED PATH]", summary)
        self.assertNotIn('"MESSAGE"', summary)

    def test_unknown_daemon_error_is_unclassified_and_wrong_scope_is_excluded(self):
        daemon_identity = {
            "_COMM": "virtiofsd", "SYSLOG_IDENTIFIER": "virtiofsd",
            "_EXE": "/private/runtime/usr/bin/virtiofsd", "PRIORITY": 3,
        }
        unknown = {
            **daemon_identity,
            "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
            "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
            "MESSAGE": "new daemon failure involving /private/credential",
        }
        wrong_unit = {
            **daemon_identity,
            "_SYSTEMD_UNIT": "unrelated.service",
            "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
            "MESSAGE": "permission denied at /private/wrong-unit",
        }
        wrong_invocation = {
            **daemon_identity,
            "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
            "_SYSTEMD_INVOCATION_ID": "c" * 32,
            "MESSAGE": "permission denied at /private/stale-invocation",
        }
        summary = PROFILE.summarize_workspace_unit_journal_output(
            "\n".join(json.dumps(record)
                     for record in (unknown, wrong_unit, wrong_invocation)),
            self.WORKSPACE_UNIT, self.INVOCATION_ID)

        self.assertIn("daemon_error daemon=virtiofsd class=unclassified priority=3", summary)
        self.assertEqual(summary.count("daemon_error"), 1)
        for private_value in ("/private", "wrong-unit", "stale-invocation", "credential"):
            self.assertNotIn(private_value, summary)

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

    def test_qualification_diagnostics_select_the_production_snapshot_unit(self):
        snapshots = [{
            "label": "production", "phase": "profile_workspace_unit_only_start",
            "unit": self.WORKSPACE_UNIT,
        }]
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

        self.assertEqual([command[-1] for command in commands], [self.WORKSPACE_UNIT])
        self.assertEqual(journals, [(self.WORKSPACE_UNIT, self.INVOCATION_ID)])
        rendered = "\n".join(lines)
        self.assertIn(f"phase=profile_workspace_unit_only_start unit={self.WORKSPACE_UNIT}", rendered)
        self.assertNotIn("InvocationID=", rendered)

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


class ProfileWorkspaceSocketMetadataTests(unittest.TestCase):
    OWNER_UID = 1234
    VM_GID = 2345
    CONTROL_GID = 3456

    def metadata(self):
        return {
            "directory": {
                "type": "directory", "uid": 0, "gid": self.CONTROL_GID,
                "permissions": "0750",
            },
            "socket": {
                "type": "socket", "uid": self.OWNER_UID, "gid": self.VM_GID,
                "permissions": "0660",
            },
        }

    def verify(self, metadata):
        PROFILE.verify_profile_workspace_socket_metadata(
            metadata, owner_uid=self.OWNER_UID, vm_gid=self.VM_GID,
            control_gid=self.CONTROL_GID)

    def test_accepts_root_controlled_directory_and_assigned_socket(self):
        self.verify(self.metadata())

    def test_rejects_wrong_and_legacy_directory_or_socket_metadata(self):
        cases = (
            ("directory type", "directory", "type", "symlink"),
            ("directory owner", "directory", "uid", self.OWNER_UID),
            ("directory group", "directory", "gid", self.VM_GID),
            ("legacy directory mode", "directory", "permissions", "2710"),
            ("directory mode", "directory", "permissions", "0700"),
            ("socket type", "socket", "type", "regular"),
            ("socket owner", "socket", "uid", 0),
            ("socket group", "socket", "gid", self.CONTROL_GID),
            ("socket mode", "socket", "permissions", "0666"),
        )
        for label, object_name, field, wrong_value in cases:
            with self.subTest(metadata=label):
                evidence = self.metadata()
                evidence[object_name][field] = wrong_value
                with self.assertRaisesRegex(
                        RuntimeError, f"workspace {object_name} metadata differs"):
                    self.verify(evidence)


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

    def test_workspace_proc_assertion_requires_the_live_self_member_fd_directory(self):
        view = {
            "filesystem": "proc", "process_pid": 123, "descriptor": 64,
            # Numeric ordering matters: lexicographic ordering puts 10 before 2.
            "entries": [0, 1, 2, 10, 64],
            "fdinfo_flags": os.O_PATH | os.O_CLOEXEC,
            "table_owner_tgid": 123, "target_proc_view_tgid": 123,
            "owner_pid_namespace": [4, 4026531836],
            "target_pid_namespace": [4, 4026531836],
            "read_only": False, "mount_id": 901,
        }
        evidence = {"descriptor_views": [view]}
        self.assertIs(PROFILE.verify_profile_workspace_proc_exposure(
            evidence, pid=123), evidence)
        invalid_views = (
            None, [], [view, view],
            [{**view, "entries": [0, 1, 2]}],
            [{**view, "entries": [0, 1, 2, 64, 64]}],
            [{**view, "entries": [64, 2, 1, 0]}],
            [{**view, "entries": [0, 1, 10, 2, 64]}],
            [{**view, "entries": list(range(513))}],
            [{**view, "filesystem": "tmpfs"}],
            [{**view, "process_pid": 124}],
            [{**view, "fdinfo_flags": 0}],
            # O_DIRECTORY does not prove that the retained descriptor is the
            # upstream O_PATH handle.
            [{**view, "fdinfo_flags": os.O_DIRECTORY | os.O_CLOEXEC}],
            [{**view, "table_owner_tgid": 124}],
            [{**view, "target_proc_view_tgid": 124}],
            [{**view, "target_proc_view_tgid": True}],
            [{**view, "target_pid_namespace": [4, 4026531837]}],
            [{**view, "mount_id": None}],
            [{**view, "entries": [0, 1, "64"]}],
            [{**view, "read_only": None}],
            # A plausible PID-root listing does not contain the retained FD.
            [{**view, "entries": [1, 2, 3]}],
        )
        for views in invalid_views:
            with self.subTest(descriptor_views=views):
                with self.assertRaisesRegex(
                        RuntimeError, "not a bounded self-member FD directory"):
                    PROFILE.verify_profile_workspace_proc_exposure(
                        {"descriptor_views": views}, pid=123)
        transient_fd_scan = {
            "descriptor_views": [{**view, "process_descriptors": [0, 1, 2]}],
        }
        self.assertIs(PROFILE.verify_profile_workspace_proc_exposure(
            transient_fd_scan, pid=123), transient_fd_scan)
        with self.assertRaisesRegex(RuntimeError, "not a bounded self-member FD directory"):
            PROFILE.verify_profile_workspace_proc_exposure(
                evidence, pid=124)

    def test_proc_view_identity_rejects_outer_pid_colliding_with_nested_tgid(self):
        observer = PROFILE.PROFILE_OBSERVER
        target_group_ids = (420, 7)
        target_pid_namespace = (4, 4026532999)

        self.assertTrue(observer._proc_view_identifies_target(
            target_group_ids, target_pid_namespace, 420, (420, 7),
            target_pid_namespace))
        self.assertTrue(observer._proc_view_identifies_target(
            target_group_ids, target_pid_namespace, 7, (7,), target_pid_namespace))

        # In the ancestor proc view, an unrelated process may have TGID 7,
        # numerically matching the target's nested namespace TGID. Its active
        # PID namespace identity and ordered NStgid chain do not identify the
        # target process at that view.
        self.assertFalse(observer._proc_view_identifies_target(
            target_group_ids, target_pid_namespace, 7, (7,), (4, 4026531836)))
        self.assertFalse(observer._proc_view_identifies_target(
            target_group_ids, target_pid_namespace, 7, (7, 8),
            target_pid_namespace))

    def test_native_proc_fd_directory_discovery_uses_the_retained_descriptor(self):
        observer = PROFILE.PROFILE_OBSERVER
        proc_descriptor = os.open(
            "/proc/self/fd", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            proc_descriptor_path = f"/proc/self/fd/{proc_descriptor}"
            with tempfile.TemporaryDirectory(prefix="workspace-procfs-fd-") as directory:
                directory_fd = os.open(
                    directory, os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
                try:
                    paths = (proc_descriptor_path,
                             f"/proc/self/fd/{directory_fd}",
                             "/proc/self/fd/invalid")
                    roots = observer.procfs_fd_directories_from_descriptors(paths)
                    self.assertEqual(len(roots), 1)
                    target_path, root_fd = roots[0]
                    self.assertEqual(target_path, proc_descriptor_path)
                    self.assertTrue(observer._is_procfs(root_fd))
                    self.assertTrue(all(name.isdecimal() for name in os.listdir(root_fd)))
                    self.assertIs(type(bool(
                        os.fstatvfs(root_fd).f_flag & os.ST_RDONLY)), bool)
                    for _target_path, root_fd in roots:
                        os.close(root_fd)
                    ambiguous = observer.procfs_fd_directories_from_descriptors(
                        (proc_descriptor_path, proc_descriptor_path))
                    self.assertEqual(len(ambiguous), 2)
                    for _target_path, root_fd in ambiguous:
                        os.close(root_fd)
                finally:
                    os.close(directory_fd)
        finally:
            os.close(proc_descriptor)
        status_fd = os.open("/proc/self/status", os.O_RDONLY | os.O_CLOEXEC)
        try:
            self.assertIsNone(observer.procfs_fd_directory_from_descriptor(
                f"/proc/self/fd/{status_fd}"))
        finally:
            os.close(status_fd)

        proc_root = os.open("/proc", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        fd_directory = os.open(
            "/proc/self/fd", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            root_entries = set(os.listdir(proc_root))
            fd_entries = set(os.listdir(fd_directory))
            self.assertNotEqual(root_entries, fd_entries)
            self.assertTrue(all(name.isdecimal() for name in fd_entries))
        finally:
            os.close(proc_root)
            os.close(fd_directory)

    def test_proc_witness_probe_detects_runtime_and_host_root_magic_links_safely(self):
        observer = PROFILE.PROFILE_OBSERVER
        with tempfile.TemporaryDirectory(prefix="workspace-proc-witness-") as temporary:
            root = pathlib.Path(temporary)
            proc_root = root / "proc"
            host_root = root / "host"
            runtime_root = root / "runtime"
            hostname = host_root / "etc/hostname"
            runtime_binary = runtime_root / "usr/bin/virtiofsd"
            hostname.parent.mkdir(parents=True)
            runtime_binary.parent.mkdir(parents=True)
            (proc_root / "1/fd").mkdir(parents=True)
            hostname.write_text("host-root-witness\n", encoding="ascii")
            runtime_binary.write_text("runtime-root-witness\n", encoding="ascii")
            (proc_root / "1/root").symlink_to("../../host", target_is_directory=True)
            (proc_root / "1/cwd").symlink_to("../../runtime", target_is_directory=True)
            (proc_root / "1/fd/7").symlink_to("../../../host", target_is_directory=True)
            (proc_root / "1/fd/8").symlink_to("../../../host/etc/hostname")
            host_identity = (hostname.stat().st_dev, hostname.stat().st_ino)
            runtime_identity = (runtime_binary.stat().st_dev, runtime_binary.stat().st_ino)
            proc_fd = os.open(proc_root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                matches = observer.proc_path_matches_witness
                self.assertTrue(matches("1/root/etc/hostname", proc_fd, host_identity))
                self.assertTrue(matches("1/cwd/usr/bin/virtiofsd", proc_fd, runtime_identity))
                self.assertTrue(matches("1/fd/7/etc/hostname", proc_fd, host_identity))
                self.assertTrue(matches("1/fd/8", proc_fd, host_identity))
                self.assertFalse(matches("1/root/etc/hostname", proc_fd, runtime_identity))
                self.assertFalse(matches("1/cwd/usr/bin/virtiofsd", proc_fd, host_identity))
                self.assertIsNone(observer.proc_path_identity("1/fd/99/etc/hostname", proc_fd))
            finally:
                os.close(proc_fd)
        observer_source = pathlib.Path(observer.__file__).read_text()
        self.assertIn("os.O_PATH", observer_source)
        self.assertNotIn("os.O_RDONLY | os.O_CLOEXEC, dir_fd=proc_root_fd", observer_source)

    def test_native_fd_directory_behavior_probe_checks_witnesses_controls_and_signal(self):
        with tempfile.TemporaryDirectory(prefix="workspace-native-fd-probe-") as temporary:
            root = pathlib.Path(temporary) / "root"
            proc_fd = root / "proc-fd"
            assigned = root / "assigned"
            proc_fd.mkdir(parents=True)
            (root / "proc").mkdir()
            assigned.mkdir()
            (assigned / "marker").write_text("assigned\n", encoding="ascii")
            (proc_fd / "1").symlink_to(assigned, target_is_directory=True)
            (proc_fd / "64").symlink_to(proc_fd, target_is_directory=True)

            host_witness = pathlib.Path(temporary) / "host-hostname"
            runtime_witness = pathlib.Path(temporary) / "runtime-virtiofsd"
            control_witnesses = []
            host_witness.write_text("host witness\n", encoding="ascii")
            runtime_witness.write_text("runtime witness\n", encoding="ascii")
            for number in range(4):
                path = pathlib.Path(temporary) / f"kernel-control-{number}"
                path.write_text(f"control {number}\n", encoding="ascii")
                control_witnesses.append(path)

            proc_fd_handle = os.open(
                proc_fd, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            root_handle = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            self.addCleanup(os.close, proc_fd_handle)
            self.addCleanup(os.close, root_handle)

            identities = lambda path: [path.stat().st_dev, path.stat().st_ino]
            request = {
                "peer_pid": 999999,
                "runtime_identity": identities(runtime_witness),
                "host_identity": identities(host_witness),
                "control_identities": [identities(path) for path in control_witnesses],
            }

            native_open = os.open

            def detached_proc_open(path, flags, mode=0o777, *, dir_fd=None):
                if (dir_fd == proc_fd_handle
                        and ".." in os.fspath(path).split("/")):
                    raise FileNotFoundError(errno.ENOENT, "detached proc view boundary")
                return native_open(path, flags, mode, dir_fd=dir_fd)

            def denied_signal(_pid, _signal):
                raise PermissionError(errno.EPERM, "denied")

            def run_probe():
                with (mock.patch.object(PROFILE.PROFILE_OBSERVER.os, "open",
                                        side_effect=detached_proc_open),
                      mock.patch.object(PROFILE.PROFILE_OBSERVER.os, "getuid", return_value=0),
                      mock.patch.object(PROFILE.PROFILE_OBSERVER.os, "getgid", return_value=0),
                      mock.patch.object(PROFILE.PROFILE_OBSERVER.os, "kill",
                                        side_effect=denied_signal)):
                    return PROFILE.PROFILE_OBSERVER.workspace_process_probe(
                        request, proc_fd_dir=proc_fd_handle, root_fd=root_handle)

            evidence = run_probe()
            self.assertTrue(evidence["peer_process_hidden"])
            self.assertTrue(evidence["peer_signal_blocked"])
            self.assertTrue(evidence["proc_parent_escape_blocked"])
            self.assertTrue(evidence["proc_magic_link_escape_blocked"])
            self.assertEqual(evidence["proc_write_controls_blocked"],
                             list(PROFILE.PROFILE_PROC_WRITE_CONTROLS))

            (proc_fd / "7").symlink_to(host_witness)
            with self.assertRaisesRegex(RuntimeError, "exposes a protected filesystem witness"):
                run_probe()
            (proc_fd / "7").unlink()

            (proc_fd / "8").symlink_to(control_witnesses[0])
            with self.assertRaisesRegex(RuntimeError, "exposes a protected filesystem witness"):
                run_probe()
            (proc_fd / "8").unlink()

            kernel_directory = pathlib.Path(temporary) / "kernel-directory"
            kernel_directory.mkdir()
            os.link(control_witnesses[0], kernel_directory / "hostname")
            (proc_fd / "9").symlink_to(kernel_directory, target_is_directory=True)
            with self.assertRaisesRegex(RuntimeError, "exposes a protected filesystem witness"):
                run_probe()
            (proc_fd / "9").unlink()

            proc_root_directory = pathlib.Path(temporary) / "proc-root"
            proc_sys_kernel = proc_root_directory / "sys" / "kernel"
            proc_sys_kernel.mkdir(parents=True)
            os.link(control_witnesses[0], proc_sys_kernel / "hostname")
            (proc_fd / "10").symlink_to(proc_root_directory, target_is_directory=True)
            with self.assertRaisesRegex(RuntimeError, "exposes a protected filesystem witness"):
                run_probe()

    def test_native_proc_descriptor_observation_uses_fdinfo_not_proc_mount_spelling(self):
        source = pathlib.Path(PROFILE.PROFILE_OBSERVER.__file__).read_text()
        self.assertIn("fstatfs", source)
        self.assertIn("PROC_SUPER_MAGIC = 0x9FA0", source)
        self.assertIn("procfs_fd_directories_from_descriptors", source)
        self.assertIn("_process_fd_directory_view", source)
        self.assertIn("_fdinfo", source)
        self.assertIn('("user", "mnt")', source)
        self.assertIn("proc_parent_escape_blocked", source)
        self.assertNotIn("descriptor_target_kind", source)
        self.assertNotIn("_mount_ids", source)

    def test_fixed_observer_runs_as_a_regular_data_driven_script(self):
        payload = json.dumps({"operation": "not-an-operation"}).encode("utf-8")
        result = subprocess.run(
            [sys.executable, "-I", str(PROFILE.PROFILE_OBSERVER_SOURCE)],
            input=payload, capture_output=True, timeout=5, check=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"unknown fixed observer operation", result.stderr)
        self.assertNotIn(b"SyntaxError", result.stderr)

    def test_profile_observer_uses_the_requested_twenty_second_runner_deadline(self):
        request = {"operation": "process-evidence", "pid": 123}
        observer_path = pathlib.Path("/run/lm-ci-profile-observer-test.py")
        with (mock.patch.object(
                PROFILE, "_installed_profile_observer",
                return_value=contextlib.nullcontext(observer_path)),
              mock.patch.object(
                  PROFILE.SINGLETON_CI, "bounded_diagnostic_command",
                  return_value=(0, "{}\n", False)) as run):
            self.assertEqual(PROFILE._invoke_profile_observer(request), "{}\n")
        run.assert_called_once()
        self.assertEqual(run.call_args.kwargs["timeout"], 20)
        self.assertEqual(json.loads(run.call_args.kwargs["input_data"]), request)
        self.assertEqual(run.call_args.args[0][-1], str(observer_path))

    def test_workspace_process_observation_uses_fixed_observer_and_structured_data(self):
        unit = ("ActiveState=active\nMainPID=123\n"
                "ControlGroup=/system.slice/profile-workspace.service\n")
        process = json.dumps({"main": {}, "virtiofsd": [], "workspace_identity": None}) + "\n"
        with (mock.patch.object(
                PROFILE.SINGLETON_CI, "bounded_diagnostic_command",
                return_value=(0, unit, False)) as command,
              mock.patch.object(PROFILE, "_invoke_profile_observer", return_value=process)
              as observer):
            PROFILE.profile_workspace_process_evidence(
                SimpleNamespace(workspace_unit="profile-workspace.service"), "/tmp")
        command.assert_called_once()
        request = observer.call_args.args[0]
        self.assertEqual(request, {
            "operation": "process-evidence", "pid": 123,
            "cgroup": "/system.slice/profile-workspace.service", "workspace": "/tmp",
        })

    def test_workspace_proc_exposure_requires_actual_opath_fd_table_handle(self):
        observer = PROFILE.PROFILE_OBSERVER
        pid = os.getpid()
        retained_fd = os.open("/proc/self/fd", os.O_PATH | os.O_CLOEXEC)
        fdinfo_fd = os.open("/proc/self/fdinfo", os.O_PATH | os.O_CLOEXEC)
        self.addCleanup(os.close, retained_fd)
        self.addCleanup(os.close, fdinfo_fd)

        retained_path = f"/proc/self/fd/{retained_fd}"
        root_fd = observer.procfs_fd_directory_from_descriptor(retained_path)
        self.assertIsNotNone(root_fd)
        self.addCleanup(os.close, root_fd)
        self.assertTrue(observer._is_procfs(root_fd))
        view = observer._process_fd_directory_view(
            pid, retained_fd, root_fd, pathlib.Path("/proc"))
        self.assertIsNotNone(view)
        self.assertEqual(view["descriptor"], retained_fd)
        self.assertEqual(view["process_pid"], pid)
        self.assertIn(retained_fd, view["entries"])
        self.assertTrue(view["fdinfo_flags"] & os.O_PATH)
        self.assertFalse(view["fdinfo_flags"] & os.O_DIRECTORY)
        self.assertIs(type(view["mount_id"]), int)
        self.assertGreater(view["mount_id"], 0)
        self.assertEqual(observer._fdinfo(pid, retained_fd, pathlib.Path("/proc")),
                         (view["fdinfo_flags"], view["mount_id"]))
        self.assertIs(type(view["read_only"]), bool)
        evidence = observer.proc_exposure(pid, pathlib.Path("/proc"))
        self.assertEqual(len(evidence["descriptor_views"]), 1)
        self.assertEqual(evidence["descriptor_views"][0]["descriptor"], retained_fd)

        fdinfo_root_fd = observer.procfs_fd_directory_from_descriptor(
            f"/proc/self/fd/{fdinfo_fd}")
        self.assertIsNotNone(fdinfo_root_fd)
        try:
            # fdinfo children are regular metadata files, not FD-table magic links.
            self.assertTrue(stat.S_ISREG(os.stat(
                str(fdinfo_fd), dir_fd=fdinfo_root_fd,
                follow_symlinks=False).st_mode))
            self.assertIsNone(observer._process_fd_directory_view(
                pid, fdinfo_fd, fdinfo_root_fd, pathlib.Path("/proc")))
        finally:
            os.close(fdinfo_root_fd)

        child = subprocess.Popen(["/usr/bin/sleep", "30"], close_fds=True)
        try:
            # A parent's real handle cannot be attributed to a different PID;
            # that process has no retained /proc/self/fd handle of its own.
            self.assertIsNone(observer._process_fd_directory_view(
                child.pid, retained_fd, root_fd, pathlib.Path("/proc")))
            with self.assertRaisesRegex(
                    observer.ObserverError,
                    "native proc FD-directory descriptor is unavailable or ambiguous"):
                observer.proc_exposure(child.pid, pathlib.Path("/proc"))
        finally:
            child.terminate()
            child.wait(timeout=5)

        inherited = subprocess.Popen(
            ["/usr/bin/sleep", "30"], close_fds=True, pass_fds=(retained_fd,))
        try:
            # The child has the same numeric descriptor, but its handle still
            # names the parent's proc FD table. Verify ownership independently
            # through the process status reached from the handle's own parent.
            inherited_root_fd = observer.procfs_fd_directory_from_descriptor(
                f"/proc/{inherited.pid}/fd/{retained_fd}")
            self.assertIsNotNone(inherited_root_fd)
            try:
                self.assertIn(str(retained_fd), os.listdir(f"/proc/{inherited.pid}/fd"))
                self.assertIsNone(observer._process_fd_directory_view(
                    inherited.pid, retained_fd, inherited_root_fd,
                    pathlib.Path("/proc")))
                with self.assertRaisesRegex(
                        observer.ObserverError,
                        "native proc FD-directory descriptor is unavailable or ambiguous"):
                    observer.proc_exposure(inherited.pid, pathlib.Path("/proc"))
            finally:
                os.close(inherited_root_fd)
        finally:
            inherited.terminate()
            inherited.wait(timeout=5)

    def test_hosted_security_check_uses_independent_daemon_capability_contract(self):
        expected = frozenset((0, 1, 3, 4, 6, 7, 27, 31))
        self.assertEqual(PROFILE.EXPECTED_DAEMON_CAPS, expected)
        self.assertEqual(PROFILE.WORKSPACE_POLICY.DAEMON_CAPS, expected)
        self.assertEqual(sum(1 << capability for capability in expected), 0x880000DB)


class FixedGuestCommandSourceTests(unittest.TestCase):
    def _compile_command(self, command: str, label: str) -> str:
        argv = shlex.split(command)
        self.assertGreaterEqual(len(argv), 4)
        self.assertEqual(argv[:3], ["python3", "-I", "-c"])
        compile(argv[3], f"<{label}>", "exec")
        return argv[3]

    def test_workspace_fixture_guest_commands_are_valid_fixed_python(self):
        expected = "A1B2C3D4E5F6"
        with tempfile.TemporaryDirectory(prefix="profile-command-source-") as temporary:
            workspace = pathlib.Path(temporary)
            instance = SimpleNamespace(owner_uid=os.getuid())
            captured = []

            def capture_workspace_write(_instance, command):
                captured.append(command)
                guest_output = workspace / ".profile-guest-fixture"
                guest_output.write_text("guest-workspace-" + expected, encoding="ascii")
                guest_output.chmod(0o600)

            with (mock.patch.object(PROFILE, "profile_guest_ssh",
                                    side_effect=capture_workspace_write),
                  mock.patch.object(PROFILE, "verify_profile_workspace_secondary_gid")):
                PROFILE.verify_profile_workspace(instance, workspace, expected)
            self.assertEqual(len(captured), 1)
            self._compile_command(captured.pop(), "workspace-fixture-write")

            self._compile_command(PROFILE.profile_workspace_export_absence_command("safe-file"),
                                  "workspace-export-absence")
            with self.assertRaises(RuntimeError):
                PROFILE.profile_workspace_export_absence_command("../unsafe")

            source = PROFILE.profile_workspace_secondary_gid_script(expected, 1001)
            compile(source, "<workspace-secondary-gid-write>", "exec")

            with (mock.patch.object(PROFILE, "profile_workspace_secondary_gid",
                                    return_value=(1002, 1001)),
                  mock.patch.object(PROFILE, "profile_guest_ssh",
                                    side_effect=lambda _instance, command: captured.append(command))):
                PROFILE.verify_profile_workspace_secondary_gid_readback(instance, expected)
            self._compile_command(captured.pop(), "workspace-secondary-gid-readback")

            path = workspace / ".profile-guest-fixture"
            path.write_text("guest-workspace-" + expected, encoding="ascii")
            with (mock.patch.object(PROFILE, "profile_guest_ssh",
                                    side_effect=lambda _instance, command: captured.append(command)),
                  mock.patch.object(PROFILE, "verify_profile_workspace_secondary_gid_readback")):
                PROFILE.verify_profile_workspace_readback(instance, path, expected)
            self._compile_command(captured.pop(), "workspace-fixture-readback")

    def test_profile_metrics_commands_are_fixed_and_syntactically_valid(self):
        commands = []
        responses = iter((
            json.dumps({"run_id": "a" * 32, "sequence": 1}).encode(),
            b"[{}]",
        ))
        with mock.patch.object(
                PROFILE, "profile_guest_ssh",
                side_effect=lambda _instance, command: (commands.append(command),
                                                        next(responses))[1]):
            self.assertEqual(PROFILE.profile_metrics_identity(SimpleNamespace()),
                             ("a" * 32, 1))
            self.assertEqual(PROFILE.profile_metrics_history(SimpleNamespace()), [{}])

        self.assertEqual(len(commands), 2)
        for index, command in enumerate(commands):
            source = self._compile_command(command, f"profile-metrics-{index}")
            self.assertIn("timeout=3", source)

    def test_privileged_workspace_preparation_source_is_static_and_compiles(self):
        function_source = inspect.getsource(PROFILE.prepare_profile_workspace_for_unit_only)
        function = ast.parse(function_source).body[0]
        script_assignment = next(
            node for node in ast.walk(function)
            if isinstance(node, ast.Assign)
            and any(isinstance(target, ast.Name) and target.id == "script"
                    for target in node.targets))
        script = ast.literal_eval(script_assignment.value)
        compile(script, "<profile-workspace-unit-only-preparation>", "exec")
        self.assertIn("control._prepare_profile_workspace(", script)
        self.assertIn('sys.argv[6] not in ("true","false")', script)

if __name__ == "__main__":
    unittest.main()

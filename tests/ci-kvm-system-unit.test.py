#!/usr/bin/env python3
"""Static and isolated checks for retired singleton routes and namespace diagnostics."""

from __future__ import annotations

import ast
import base64
import contextlib
import errno
import hashlib
import importlib.util
import io
import json
import os
import pathlib
import re
import shlex
import stat
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import unittest
from types import SimpleNamespace
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
VERSION_SPEC = importlib.util.spec_from_file_location(
    "ci_system_unit_opencode_version", ROOT / "lib/vm/opencode-version.py")
opencode_version = importlib.util.module_from_spec(VERSION_SPEC)
VERSION_SPEC.loader.exec_module(opencode_version)
SCRIPT = ROOT / "tests/ci-kvm-system-unit.py"
SPEC = importlib.util.spec_from_file_location("ci_kvm_system_unit", SCRIPT)
unit = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(unit)
PROBE_SCRIPT = ROOT / "tests/ci-kvm-shared-launch-probe.py"
PROBE_SPEC = importlib.util.spec_from_file_location("ci_kvm_shared_launch_probe", PROBE_SCRIPT)
probe = importlib.util.module_from_spec(PROBE_SPEC)
assert PROBE_SPEC.loader is not None
PROBE_SPEC.loader.exec_module(probe)
SYSTEM_ACCEPTANCE_PATH = ROOT / "lib/vm/system-acceptance.py"
SYSTEM_ACCEPTANCE_SPEC = importlib.util.spec_from_file_location(
    "vm_system_acceptance", SYSTEM_ACCEPTANCE_PATH)
system_acceptance = importlib.util.module_from_spec(SYSTEM_ACCEPTANCE_SPEC)
assert SYSTEM_ACCEPTANCE_SPEC.loader is not None
SYSTEM_ACCEPTANCE_SPEC.loader.exec_module(system_acceptance)
PROFILE_CI_PATH = ROOT / "tests/ci-kvm-profile.py"
PROFILE_CI_SPEC = importlib.util.spec_from_file_location("ci_kvm_profile", PROFILE_CI_PATH)
profile_ci = importlib.util.module_from_spec(PROFILE_CI_SPEC)
assert PROFILE_CI_SPEC.loader is not None
PROFILE_CI_SPEC.loader.exec_module(profile_ci)
CI_CLOUD_INIT_STATUS_PATH = ROOT / "tests/ci-kvm-cloud-init-status.py"
CI_CLOUD_INIT_STATUS_SPEC = importlib.util.spec_from_file_location(
    "ci_kvm_cloud_init_status", CI_CLOUD_INIT_STATUS_PATH)
ci_cloud_init_status = importlib.util.module_from_spec(CI_CLOUD_INIT_STATUS_SPEC)
assert CI_CLOUD_INIT_STATUS_SPEC.loader is not None
CI_CLOUD_INIT_STATUS_SPEC.loader.exec_module(ci_cloud_init_status)
SYSTEM_VM_PATH = ROOT / "lib/vm/system-vm.py"
SYSTEM_VM_SPEC = importlib.util.spec_from_file_location("ci_test_system_vm", SYSTEM_VM_PATH)
system_vm = importlib.util.module_from_spec(SYSTEM_VM_SPEC)
assert SYSTEM_VM_SPEC.loader is not None
SYSTEM_VM_SPEC.loader.exec_module(system_vm)
CI_KVM_READINESS_PATH = ROOT / "tests/ci-kvm-readiness.py"
CI_KVM_READINESS_SPEC = importlib.util.spec_from_file_location(
    "ci_kvm_readiness", CI_KVM_READINESS_PATH)
ci_kvm_readiness = importlib.util.module_from_spec(CI_KVM_READINESS_SPEC)
assert CI_KVM_READINESS_SPEC.loader is not None
CI_KVM_READINESS_SPEC.loader.exec_module(ci_kvm_readiness)


def workflow_job(workflow: str, name: str) -> str:
    """Extract one top-level Actions job by its YAML job-key boundaries."""
    matches = list(re.finditer(r"^  ([A-Za-z0-9_-]+):\s*$", workflow, re.MULTILINE))
    for index, match in enumerate(matches):
        if match.group(1) == name:
            end = matches[index + 1].start() if index + 1 < len(matches) else len(workflow)
            return workflow[match.end():end]
    raise AssertionError(f"workflow job not found: {name}")


class HostedSystemUnitTests(unittest.TestCase):
    DIAGNOSTIC_GROUP = "lm-vm-control"
    GROUPADD_ARGV = ["/usr/bin/sudo", "-n", "/usr/sbin/groupadd",
                     "--system", DIAGNOSTIC_GROUP]

    def test_profile_control_install_stage_ends_after_its_own_checkpoint(self):
        source = (ROOT / "tests/ci-kvm-profile.py").read_text(encoding="utf-8")
        module = ast.parse(source)
        qualification = next(
            node for node in module.body
            if isinstance(node, ast.FunctionDef) and node.name == "qualification_enrolled")
        control_stage = next(
            node for node in qualification.body
            if isinstance(node, (ast.With, ast.AsyncWith))
            and any(isinstance(item.context_expr, ast.Call)
                    and isinstance(item.context_expr.func, ast.Name)
                    and item.context_expr.func.id == "profile_acceptance_stage"
                    and item.context_expr.args
                    and isinstance(item.context_expr.args[0], ast.Constant)
                    and item.context_expr.args[0].value == "profile_control_install"
                    for item in node.items))
        final_statement = control_stage.body[-1]
        self.assertIsInstance(final_statement, ast.Expr)
        self.assertIsInstance(final_statement.value, ast.Call)
        self.assertIsInstance(final_statement.value.func, ast.Name)
        self.assertEqual(final_statement.value.func.id, "verify_profile_runtime_checkpoint")
        stage_index = qualification.body.index(control_stage)
        following_statement = qualification.body[stage_index + 1]
        self.assertIsInstance(following_statement, ast.Assign)
        self.assertTrue(any(isinstance(target, ast.Name) and target.id == "env"
                            for target in following_statement.targets))

    def test_private_metrics_failure_metadata_script_is_bounded_path_only_evidence(self):
        with tempfile.TemporaryDirectory(prefix="metrics-path-diagnostic-") as temporary:
            path = pathlib.Path(temporary) / "metrics.sock"
            path.write_text("not socket contents", encoding="ascii")
            path.chmod(0o644)
            records = unit.SYSTEM_UNIT_HELPER.path_metadata(str(path))
            expected_paths = ["/"]
            current = pathlib.Path("/")
            for component in path.parts[1:]:
                current /= component
                expected_paths.append(str(current))
            self.assertEqual([row["path"] for row in records], expected_paths)
            self.assertEqual(records[-1], {
                "path": str(path), "type": "-rw-r--r--", "uid": os.getuid(),
                "gid": os.getgid(), "mode": "0644", "nlink": 1,
            })
            self.assertNotIn("not socket contents", json.dumps(records))
        self.assertEqual(unit.METRICS_SOCKET_PATH,
                         "/run/little-mester-vm-metrics/metrics.sock")
        source = pathlib.Path(unit.__file__).read_text(encoding="utf-8")
        self.assertIn("RuntimeDirectory,RuntimeDirectoryMode,ReadWritePaths", source)
        self.assertIn("production ExecStartPost remains the socket gate", source)

    @staticmethod
    def _group(name="lm-vm-control", gid=987):
        return SimpleNamespace(gr_name=name, gr_gid=gid)

    def test_diagnostic_control_group_creation_is_validated_and_fixed(self):
        created = self._group()
        lookups = []

        def by_name(name):
            lookups.append(("name", name))
            if len(lookups) == 1:
                raise KeyError(name)
            return created

        with mock.patch.object(unit.grp, "getgrnam", side_effect=by_name), \
                mock.patch.object(unit.grp, "getgrgid", return_value=created) as by_gid, \
                mock.patch.object(unit.subprocess, "run", return_value=SimpleNamespace(
                    returncode=0, stdout="", stderr="")) as process, \
                mock.patch.object(unit.os, "setgroups") as setgroups, \
                mock.patch.object(unit.os, "setgid") as setgid, \
                mock.patch.object(unit.os, "setuid") as setuid:
            unit._ensure_diagnostic_control_group()

        argv = process.call_args.args[0]
        self.assertEqual(argv, self.GROUPADD_ARGV)
        self.assertEqual(lookups, [("name", self.DIAGNOSTIC_GROUP)] * 2)
        by_gid.assert_called_once_with(created.gr_gid)
        setgroups.assert_not_called()
        setgid.assert_not_called()
        setuid.assert_not_called()

    def test_diagnostic_control_group_existing_valid_group_needs_no_mutation(self):
        existing = self._group()
        with mock.patch.object(unit.grp, "getgrnam", return_value=existing), \
                mock.patch.object(unit.grp, "getgrgid", return_value=existing), \
                mock.patch.object(unit.subprocess, "run") as process:
            unit._ensure_diagnostic_control_group()
        process.assert_not_called()

    def test_diagnostic_control_group_rejects_root_gid_and_reverse_name_mismatch(self):
        for group, reverse, message in (
                (self._group(gid=0), self._group(gid=0), "unsafe.*gid"),
                (self._group(), self._group(name="different-group"), "name.*mismatch")):
            with self.subTest(group=group, reverse=reverse), \
                    mock.patch.object(unit.grp, "getgrnam", return_value=group), \
                    mock.patch.object(unit.grp, "getgrgid", return_value=reverse), \
                    mock.patch.object(unit.subprocess, "run") as process, \
                    self.assertRaisesRegex(RuntimeError, message):
                unit._ensure_diagnostic_control_group()
            process.assert_not_called()

    def test_diagnostic_control_group_fails_closed_on_creation_or_nss_failure(self):
        # A failed groupadd is acceptable only when the subsequent NSS read
        # proves that a coherent, non-root group now exists.
        coherent = self._group()
        scenarios = (
            ("groupadd failure", [KeyError(self.DIAGNOSTIC_GROUP), coherent], coherent,
             1, False),
            ("failed NSS reread", [KeyError(self.DIAGNOSTIC_GROUP),
                                    KeyError(self.DIAGNOSTIC_GROUP)], None, 0, True),
            ("groupadd failed without concurrent creation",
             [KeyError(self.DIAGNOSTIC_GROUP), KeyError(self.DIAGNOSTIC_GROUP)], None,
             1, True),
        )
        for label, names, reverse, returncode, should_fail in scenarios:
            with self.subTest(label=label):
                with mock.patch.object(unit.grp, "getgrnam", side_effect=names), \
                        mock.patch.object(unit.grp, "getgrgid", return_value=reverse), \
                        mock.patch.object(unit.subprocess, "run", return_value=SimpleNamespace(
                            returncode=returncode, stdout="", stderr="groupadd failed")) as process:
                    if should_fail:
                        with self.assertRaises(RuntimeError):
                            unit._ensure_diagnostic_control_group()
                    else:
                        unit._ensure_diagnostic_control_group()
                self.assertEqual(process.call_args.args[0], self.GROUPADD_ARGV)

    def test_diagnostic_control_group_fails_closed_on_unavailable_groupadd_or_sudo(self):
        # A missing trusted executable and a failed noninteractive sudo call
        # must both fail closed. The only attempted privileged command remains
        # the exact fixed groupadd argv; no user/group membership tools run.
        failures = (
            ("groupadd unavailable", FileNotFoundError("groupadd unavailable")),
            ("sudo failure", subprocess.CompletedProcess(
                self.GROUPADD_ARGV, 1, "", "sudo denied")),
        )
        for label, failure in failures:
            with self.subTest(failure=label), \
                    mock.patch.object(unit.grp, "getgrnam",
                                      side_effect=KeyError(self.DIAGNOSTIC_GROUP)), \
                    mock.patch.object(
                        unit.subprocess, "run",
                        side_effect=failure if isinstance(failure, BaseException) else None,
                        return_value=None if isinstance(failure, BaseException) else failure,
                    ) as process, \
                    self.assertRaises(RuntimeError):
                unit._ensure_diagnostic_control_group()
            self.assertLessEqual(process.call_count, 1)
            if process.called:
                self.assertEqual(process.call_args.args[0], self.GROUPADD_ARGV)

    def test_diagnostic_control_group_rejects_unsafe_groupadd_before_privileged_call(self):
        with mock.patch.object(unit.grp, "getgrnam",
                               side_effect=KeyError(self.DIAGNOSTIC_GROUP)), \
                mock.patch.object(unit, "_validate_diagnostic_groupadd",
                                  side_effect=RuntimeError("unsafe executable")) as validate, \
                mock.patch.object(unit.subprocess, "run") as process, \
                self.assertRaisesRegex(RuntimeError, "unsafe executable"):
            unit._ensure_diagnostic_control_group()
        validate.assert_called_once_with()
        process.assert_not_called()

    def test_standalone_diagnostics_cli_runs_real_dispatch_and_cleans_workspace(self):
        group = self._group()
        with tempfile.TemporaryDirectory() as temp:
            workspace = pathlib.Path(temp) / "diagnostics"
            group_lookups = []

            def by_name(name):
                group_lookups.append(name)
                if len(group_lookups) == 1:
                    raise KeyError(name)
                return group

            with mock.patch.object(unit.sys, "argv", [str(SCRIPT), "--namespace-diagnostics"]), \
                    mock.patch.object(unit, "hosted_runner_guard"), \
                    mock.patch.object(unit, "production_host_preflight"), \
                     mock.patch.object(unit, "disposable_workspace_path", return_value=workspace), \
                     mock.patch.object(unit, "run_workspace_bind_reproductions") as reproduce, \
                     mock.patch.object(unit, "_run_diagnostic_lock_fixture",
                                       side_effect=[{"parent": {}, "lock": {}}, {}]) as lock_fixture, \
                     mock.patch.object(unit.grp, "getgrnam", side_effect=by_name), \
                    mock.patch.object(unit.grp, "getgrgid", return_value=group), \
                    mock.patch.object(unit.subprocess, "run", return_value=SimpleNamespace(
                        returncode=0, stdout="", stderr="")) as process, \
                    mock.patch("sys.stdout", io.StringIO()):
                self.assertEqual(unit.main(), 0)
            reproduce.assert_called_once_with(workspace)
            self.assertEqual(lock_fixture.call_args_list, [
                mock.call("create"),
                mock.call("cleanup", expected={"parent": {}, "lock": {}}),
            ])
            self.assertEqual(group_lookups, [self.DIAGNOSTIC_GROUP] * 2)
            self.assertEqual(process.call_args.args[0], self.GROUPADD_ARGV)
            self.assertFalse(workspace.exists())

    def test_group_setup_failure_unwinds_real_diagnostics_workspace(self):
        with tempfile.TemporaryDirectory() as temp:
            workspace = pathlib.Path(temp) / "diagnostics"
            with mock.patch.object(unit.sys, "argv", [str(SCRIPT), "--namespace-diagnostics"]), \
                    mock.patch.object(unit, "hosted_runner_guard"), \
                    mock.patch.object(unit, "production_host_preflight"), \
                    mock.patch.object(unit, "disposable_workspace_path", return_value=workspace), \
                    mock.patch.object(unit, "run_workspace_bind_reproductions") as reproduce, \
                    mock.patch.object(unit.grp, "getgrnam",
                                      side_effect=KeyError(self.DIAGNOSTIC_GROUP)), \
                    mock.patch.object(unit.subprocess, "run", side_effect=OSError("unsafe")), \
                    mock.patch("sys.stderr", io.StringIO()), \
                    self.assertRaises(RuntimeError):
                unit.main()
            reproduce.assert_not_called()
            self.assertFalse(workspace.exists())

    def test_retired_default_and_cleanup_routes_do_not_enter_host_or_mutate(self):
        for args in ([], ["--cleanup"]):
            with self.subTest(args=args), \
                    mock.patch.object(unit, "_ensure_diagnostic_control_group") as ensure, \
                    mock.patch.object(unit, "hosted_kvm_guard") as guard, \
                    mock.patch.object(unit, "run") as run, \
                    mock.patch.object(unit.sys, "argv", [str(SCRIPT), *args]), \
                    mock.patch("sys.stderr", io.StringIO()):
                self.assertEqual(unit.main(), 2)
                ensure.assert_not_called()
                guard.assert_not_called()
                run.assert_not_called()

    def test_hosted_runner_provenance_guard_does_not_require_kvm(self):
        sha = "a" * 40
        environment = {
            "GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted",
            "RUNNER_OS": "Linux", "RUNNER_ARCH": "X64",
            "GITHUB_WORKSPACE": str(ROOT), "GITHUB_SHA": sha,
        }
        original_is_char_device = pathlib.Path.is_char_device

        def reject_kvm_probe(path):
            if path == pathlib.Path("/dev/kvm"):
                raise AssertionError("provenance guard probed KVM capability")
            return original_is_char_device(path)

        with mock.patch.dict(os.environ, environment, clear=True), \
                mock.patch.object(unit, "run", return_value=SimpleNamespace(stdout=sha + "\n")) as run, \
                mock.patch.object(pathlib.Path, "is_char_device", reject_kvm_probe), \
                mock.patch.object(unit.os, "access", side_effect=AssertionError("KVM access probe")):
            unit.hosted_runner_guard()
        run.assert_called_once_with(["git", "-C", str(ROOT), "rev-parse", "HEAD"])

    def test_hosted_kvm_guard_keeps_capability_check_after_runner_provenance(self):
        with mock.patch.object(unit, "hosted_runner_guard") as provenance, \
                mock.patch.object(pathlib.Path, "is_char_device", return_value=False), \
                mock.patch.object(unit.os, "access") as access, \
                self.assertRaisesRegex(RuntimeError, "hosted KVM device is unavailable"):
            unit.hosted_kvm_guard()
        provenance.assert_called_once_with()
        access.assert_not_called()

    def test_namespace_diagnostics_uses_provenance_guard_not_kvm_guard(self):
        with tempfile.TemporaryDirectory() as temp:
            workspace = pathlib.Path(temp) / "diagnostics"
            lock_fixture = {
                "parent": {"device": 1, "inode": 2, "uid": 0, "gid": 3, "mode": 0o750},
                "lock": {"device": 1, "inode": 4, "uid": 0, "gid": 3, "mode": 0o660},
            }
            with mock.patch.object(unit, "hosted_runner_guard") as provenance, \
                    mock.patch.object(unit, "hosted_kvm_guard",
                                      side_effect=AssertionError("diagnostics required KVM")) as kvm, \
                    mock.patch.object(unit, "production_host_preflight"), \
                    mock.patch.object(unit, "disposable_workspace_path", return_value=workspace), \
                    mock.patch.object(unit, "_ensure_diagnostic_control_group") as ensure_group, \
                    mock.patch.object(unit, "_run_diagnostic_lock_fixture",
                                      side_effect=[lock_fixture, {}]) as lock_fixture_run, \
                    mock.patch.object(unit, "run_workspace_bind_reproductions") as reproductions:
                self.assertEqual(unit.namespace_diagnostics_only(), 0)
            provenance.assert_called_once_with()
            kvm.assert_not_called()
            ensure_group.assert_called_once_with()
            self.assertEqual(lock_fixture_run.call_args_list, [
                mock.call("create"),
                mock.call("cleanup", expected=lock_fixture),
            ])
            reproductions.assert_called_once_with(workspace)

    def test_namespace_diagnostics_preserves_a_preexisting_workspace_before_fixture_setup(self):
        with tempfile.TemporaryDirectory() as temp:
            workspace = pathlib.Path(temp) / "diagnostics"
            workspace.mkdir(mode=0o700)
            sentinel = workspace / "owner-data"
            sentinel.write_text("preserve", encoding="ascii")
            with mock.patch.object(unit, "hosted_runner_guard"), \
                    mock.patch.object(unit, "production_host_preflight"), \
                    mock.patch.object(unit, "disposable_workspace_path", return_value=workspace), \
                    mock.patch.object(unit, "_ensure_diagnostic_control_group") as ensure_group, \
                    mock.patch.object(unit, "_run_diagnostic_lock_fixture") as lock_fixture, \
                    self.assertRaisesRegex(
                        RuntimeError, "preserving pre-existing namespace-diagnostic workspace"):
                unit.namespace_diagnostics_only()

            ensure_group.assert_not_called()
            lock_fixture.assert_not_called()
            self.assertEqual(sentinel.read_text(encoding="ascii"), "preserve")

    def test_fixed_singleton_lifecycle_entrypoints_are_retired(self):
        stderr = io.StringIO()
        for args in ([], ["--cleanup"], ["--system-acceptance", "a" * 40],
                     ["--guest-workspace-boundary"]):
            with self.subTest(args=args), \
                    mock.patch.object(unit.sys, "argv", [str(SCRIPT), *args]), \
                    mock.patch.object(unit, "hosted_kvm_guard") as guard, \
                    mock.patch.object(unit, "run") as run, \
                    mock.patch("sys.stderr", stderr):
                self.assertEqual(unit.main(), 2)
                guard.assert_not_called()
                run.assert_not_called()
        self.assertIn("fixed-singleton lifecycle qualification is retired",
                      stderr.getvalue())

    def test_workflow_qualifies_named_profiles_without_fixed_singleton_kvm_lane(self):
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        self.assertIn("name: TypeScript build and tests", workflow_job(workflow, "node"))
        self.assertIn("name: CLI and TUI tests", workflow_job(workflow, "bats"))
        self.assertIn("name: VM unit and contract tests", workflow_job(workflow, "vm-unit-contract"))
        transient = workflow_job(workflow, "transient-qemu-integration")
        diagnostics = workflow_job(workflow, "systemd-namespace-diagnostics")
        workspace_services = workflow_job(workflow, "vm-workspace-services")
        profile = workflow_job(workflow, "vm-profile-integration")
        singleton_harness_mentions = [
            line.strip() for line in workflow.splitlines()
            if re.search(r"(?<![A-Za-z0-9_.-])(?:tests/)?ci-kvm-system-unit\.py\b", line)
        ]
        self.assertEqual(singleton_harness_mentions, [
            "run: python3 tests/ci-kvm-system-unit.py --bootstrap-profile-control",
            "run: python3 tests/ci-kvm-system-unit.py --namespace-diagnostics",
        ])
        self.assertIn("name: VM guest integration tests", transient)
        self.assertIn("name: VM profile integration tests", profile)
        self.assertIn("timeout-minutes: 75", workspace_services)
        self.assertIn("timeout-minutes: 20", workspace_services)
        self.assertIn("timeout-minutes: 120", profile)
        self.assertIn("timeout-minutes: 20", profile)
        self.assertIn("timeout-minutes: 40", profile)
        self.assertNotIn("production-systemd-vm-acceptance", workflow)
        self.assertNotIn("tests/ci-kvm-system-unit.py", transient)
        self.assertIn("name: VM namespace diagnostics", diagnostics)
        self.assertIn("runs-on: ubuntu-26.04", diagnostics)
        self.assertIn("--namespace-diagnostics", diagnostics)
        self.assertIn("tests/ci-kvm-system-unit.py", diagnostics)
        self.assertNotIn("/dev/kvm", diagnostics)
        self.assertNotIn("accel=kvm", diagnostics)
        self.assertIn("tests/ci-kvm-profile.py", profile)
        self.assertIn("tests/ci-kvm-profile.py --cleanup", profile)
        self.assertNotIn("needs: profile-sudo-policy", profile)
        self.assertNotIn("profile-sudo-policy:", workflow)
        self.assertNotIn("--trust-preflight", profile)
        self.assertNotIn("Require authenticated profile-control trust before host setup", profile)
        self.assertIn("Run named-profile qualification with disposable host-local development trust",
                      profile)
        self.assertIn("Report ordinary runner user-namespace policy without changing it", profile)
        self.assertNotIn("kernel.apparmor_restrict_unprivileged_userns=0", profile)
        self.assertNotIn("sysctl -w", profile)
        self.assertNotIn("steps.apparmor_userns", profile)
        self.assertLess(profile.index("Report ordinary runner user-namespace policy"),
                        profile.index("run: python3 tests/ci-kvm-profile.py\n"))
        profile_harness = (ROOT / "tests/ci-kvm-profile.py").read_text()
        qualification_source = profile_harness[
            profile_harness.index("def qualification(*,"):
            profile_harness.index("def _enrolled_qualification_mode(")]
        enrolled_source = profile_harness[
            profile_harness.index("def qualification_enrolled("):
            profile_harness.index("def main() -> int:")]
        self.assertIn("run_public_cli_approved", qualification_source)
        self.assertIn('["bootstrap"]', qualification_source)
        self.assertIn("qualify_public_profile_control_teardown", profile_harness)
        self.assertNotIn("load_ci_trust", profile_harness)
        self.assertNotIn("install_pinned_candidate", enrolled_source)
        self.assertIn("profile_control_signature=PASS", profile_harness)
        self.assertNotIn("create_test_signed_bundle", profile_harness)
        self.assertNotIn("LM_VM_PROFILE_CI_SIGNING_PRIVATE_KEY", profile)
        self.assertNotIn("LM_VM_PROFILE_CI_TRUST_PUBLIC_KEY", profile)
        self.assertNotIn("LM_VM_PROFILE_CI_TRUST_FINGERPRINT", profile)
        self.assertEqual(transient.count("if: always()"), 1)
        self.assertNotIn("needs:", transient + diagnostics)
        self.assertIn("steps.host_dependencies.outcome == 'success'", profile)
        self.assertIn("LM_CI_SOURCE_HEAD_SHA", profile)
        self.assertIn("pr_merge_commit_second_parent", profile)
        self.assertIn("types: [opened, synchronize, reopened]", workflow)
        self.assertNotIn("workflow_dispatch:", workflow)
        self.assertNotIn("labeled", workflow)
        self.assertNotIn("diagnostic-only", workflow)
        triggers = workflow.split("\npermissions:", 1)[0]
        self.assertIn("  push:\n    branches: [main]", triggers)
        pull_request = triggers.split("  pull_request:\n", 1)[1]
        self.assertIn("types: [opened, synchronize, reopened]", pull_request)
        self.assertNotIn("branches:", pull_request)
        workflow_dir = ROOT / ".github/workflows"
        push_workflows = sorted(
            path.name for path in workflow_dir.glob("*.yml")
            if re.search(r"(?m)^  push:\s*$", path.read_text()))
        self.assertEqual(push_workflows, ["ci.yml"])
        job_names = re.findall(r"(?m)^    name: (.+)$", workflow)
        self.assertEqual(len(job_names), len(set(job_names)))
        self.assertIn("name: Code quality", workflow_job(workflow, "hygiene"))
        self.assertIn("name: Ticket system validation", workflow_job(workflow, "ticket-store"))
        self.assertIn("--namespace-diagnostics", diagnostics)
        self.assertEqual(unit.CI_INSTALL_PREFIX, pathlib.Path("/opt/little-mester"))
        self.assertEqual(unit.CI_INSTALL_PARENT, unit.CI_INSTALL_PREFIX / "v3")
        self.assertIn("cancel-in-progress: true", workflow)
        self.assertNotIn("concurrency:", transient)
        self.assertNotIn("concurrency:", diagnostics)
        self.assertNotIn("concurrency:", profile)

    def test_default_recovery_primitive_shares_cleanup_and_gates_marker_by_scenario(self):
        root = pathlib.Path("/pinned")
        recovered_runtime_artifacts = (
            pathlib.Path("/run/little-mester-vm/qmp.sock"),
            pathlib.Path("/run/little-mester-vm-metrics/metrics.sock"),
            pathlib.Path("/run/little-mester-vm-workspace/virtiofs.sock"),
            pathlib.Path("/run/lm-vm-proxy/port"),
        )
        cleanup_artifacts = (
            *recovered_runtime_artifacts,
            pathlib.Path("/run/little-mester-vm-workspace/virtiofs.sock.pid"),
        )
        scenarios = [
            ("sigstop-fallback", "exit-code", "failed", "exit-code", None),
            ("sigkill-recovery", None, "inactive", "signal",
             (".lm-system-accept-sigkill-" + "a" * 32,
              "sigkill-recovery-" + "b" * 64)),
            ("sigkill-recovery", None, "inactive", "exit-code",
             (".lm-system-accept-sigkill-" + "c" * 32,
              "sigkill-recovery-" + "d" * 64)),
        ]
        for scenario, expected_result, active_state, result, marker in scenarios:
            with self.subTest(scenario=scenario):
                events = []
                qmp_stop = (
                    "{ path=/usr/bin/python3 ; argv[]=/usr/bin/python3 -I "
                    "/usr/lib/little-mester-vm/system-vm.py qmp-stop $MAINPID ; "
                    "ignore_errors=no ; code=exited ; status=2 }")
                stopped = {"ActiveState": active_state, "MainPID": "0",
                           "Result": result}
                if scenario == "sigkill-recovery":
                    stopped.update({"ExecMainCode": "2", "ExecMainStatus": "9",
                                    "ControlPID": "0",
                                    "ExecStop": qmp_stop})
                recovered = {"ActiveState": "active", "MainPID": "222"}
                unit_states = [stopped, stopped, recovered]

                def service_state(unit_name):
                    events.append(("state", unit_name))
                    if unit_name == unit.UNIT:
                        return unit_states.pop(0)
                    return {"ActiveState": "inactive", "MainPID": "0"}

                def invoke_lab(_root, operation, _timeout, **_kwargs):
                    events.append(("lab", operation))
                    return subprocess.CompletedProcess(["lab", operation],
                                                       1 if operation == "down" else 0)

                poller = mock.Mock()
                poller.poll.return_value = [(91, unit.select.POLLIN)]
                with (mock.patch.object(unit, "service_state", side_effect=service_state),
                      mock.patch.object(unit, "invoke_lab", side_effect=invoke_lab),
                      mock.patch.object(unit, "fixed_disk_identity", return_value=(7, 11)),
                      mock.patch.object(unit, "system_qemu_pids",
                                        side_effect=[[], [222]]) as qemu_pids,
                      mock.patch.object(unit.select, "poll", return_value=poller),
                      mock.patch.object(unit, "_require_protected_paths_absent",
                                        side_effect=lambda paths, reason:
                                        events.append(("artifacts-absent", tuple(paths)))),
                      mock.patch.object(unit, "_require_protected_paths_present",
                                        side_effect=lambda paths, reason:
                                        events.append(("artifacts-present", tuple(paths)))),
                      mock.patch.object(unit, "invoke_sigkill_guest_marker",
                                        side_effect=lambda action, _name, _value:
                                        events.append(("marker", action))) as guest_marker,
                      mock.patch.object(unit, "run") as run,
                      contextlib.redirect_stdout(io.StringIO())):
                    unit.assert_default_systemd_recovery_cleanup(
                        root, scenario=scenario, expected_result=expected_result,
                        pid=111, pidfd=91, disk_before=(7, 11),
                        durable_disk_marker=marker)

                lab_operations = [event[1] for event in events if event[0] == "lab"]
                self.assertEqual(lab_operations, ["down", "up"])
                first_state = next(i for i, event in enumerate(events) if event[0] == "state")
                down = next(i for i, event in enumerate(events)
                            if event == ("lab", "down"))
                if scenario == "sigstop-fallback":
                    self.assertLess(down, first_state)
                    guest_marker.assert_not_called()
                else:
                    self.assertLess(first_state, down)
                    guest_marker.assert_has_calls([
                        mock.call("verify", *marker), mock.call("remove", *marker)])
                self.assertEqual(
                    [event for event in events if event[0].startswith("artifacts-")],
                    [("artifacts-absent", cleanup_artifacts),
                     ("artifacts-present", recovered_runtime_artifacts)])
                self.assertEqual(qemu_pids.call_count, 2)
                run.assert_called_once_with(
                    ["/usr/bin/sudo", "-n", "/usr/bin/systemctl", "reset-failed",
                     unit.UNIT], timeout=5)
                poller.poll.assert_called_once_with(1000)
                self.assertEqual(unit_states, [])

    def test_default_recovery_primitive_rejects_crossed_result_and_marker_contract(self):
        root = pathlib.Path("/pinned")
        with mock.patch.object(unit, "invoke_lab") as invoke_lab:
            with self.assertRaisesRegex(RuntimeError, "Result=exit-code"):
                unit.assert_default_systemd_recovery_cleanup(
                    root, scenario="sigstop-fallback", expected_result="signal",
                    pid=111, pidfd=91, disk_before=(7, 11))
            with self.assertRaisesRegex(RuntimeError, "durable disk marker data"):
                unit.assert_default_systemd_recovery_cleanup(
                    root, scenario="sigkill-recovery", expected_result="signal",
                    pid=111, pidfd=91, disk_before=(7, 11))
        invoke_lab.assert_not_called()

        with (mock.patch.object(unit, "invoke_lab", return_value=subprocess.CompletedProcess(
                    ["lab", "down"], 0)),
              mock.patch.object(unit, "service_state", return_value={
                  "ActiveState": "failed", "MainPID": "0", "Result": "signal"}),
              mock.patch.object(unit.select, "poll") as poll):
            with self.assertRaisesRegex(RuntimeError, "systemd result differs from exit-code"):
                unit.assert_default_systemd_recovery_cleanup(
                    root, scenario="sigstop-fallback", expected_result="exit-code",
                    pid=111, pidfd=91, disk_before=(7, 11))
            poll.assert_not_called()

    def test_sigkill_result_accepts_only_signal_or_explained_qmp_exit_code(self):
        command = (
            "{ path=/usr/bin/python3 ; argv[]=/usr/bin/python3 -I "
            "/usr/lib/little-mester-vm/system-vm.py qmp-stop $MAINPID ; "
            "ignore_errors=no ; code=exited ; status=2 }")
        base = {"ExecMainCode": "2", "ExecMainStatus": "9", "ControlPID": "0",
                "ExecStop": command}
        unit._require_default_sigkill_systemd_evidence({**base, "Result": "signal"})
        unit._require_default_sigkill_systemd_evidence({**base, "Result": "exit-code"})
        successful_qmp = command.replace("status=2", "status=0")
        unit._require_default_sigkill_systemd_evidence(
            {**base, "ExecStop": successful_qmp, "Result": "signal"})

        not_invoked = command.replace(
            "code=exited ; status=2",
            "start_time=[not set] ; stop_time=[not set] ; pid=0 ; code=(null) ; status=0")
        self.assertEqual(unit._require_default_sigkill_systemd_evidence(
            {**base, "ExecStop": not_invoked, "Result": "signal"}), "not-invoked")
        systemd_unset = command.replace(
            "code=exited ; status=2",
            "start_time=n/a ; stop_time=n/a ; pid=0 ; code=(null) ; status=0/0")
        self.assertEqual(unit._require_default_sigkill_systemd_evidence(
            {**base, "ExecStop": systemd_unset, "Result": "signal"}), "not-invoked")
        exact_hosted_not_invoked = (
            "{ path=/usr/bin/python3 ; argv[]=/usr/bin/python3 -I "
            "/usr/lib/little-mester-vm/system-vm.py qmp-stop $MAINPID ; "
            "ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; "
            "code=(null) ; status=0/0 }")
        self.assertEqual(unit._require_default_sigkill_systemd_evidence(
            {**base, "ExecStop": exact_hosted_not_invoked, "Result": "signal"}),
            "not-invoked")

        for invalid in (
                {**base, "Result": "signal", "ControlPID": "112"},
                {**base, "Result": "signal", "ControlPID": ""},
                {**base, "Result": "signal", "ExecStop": command.replace(
                    " ; code=exited ; status=2", "")},
                {**base, "Result": "exit-code", "ExecStop": command.replace("status=2", "status=1")},
                {**base, "Result": "exit-code", "ExecMainStatus": "15"},
                {**base, "Result": "exit-code", "ExecMainCode": "1"},
                {**base, "Result": "timeout"},
                {**base, "Result": "exit-code", "ExecStop": not_invoked},
                {**base, "Result": "exit-code", "ExecStop": systemd_unset},
                {**base, "Result": "exit-code", "ExecStop": exact_hosted_not_invoked},
                {**base, "Result": "signal", "ExecStop": command.replace("status=2", "status=7")},
                {**base, "Result": "signal", "ExecStop": command.replace(
                    "qmp-stop $MAINPID", "unexpected $MAINPID")},
        ):
            with self.subTest(invalid=invalid), self.assertRaises(RuntimeError):
                unit._require_default_sigkill_systemd_evidence(invalid)

    def test_fault_injection_wrappers_keep_signal_and_result_contracts_separate(self):
        root = pathlib.Path("/pinned")
        opened = ({"TimeoutStopUSec": "25s"}, 111, (7, 11), 91)
        unit_text = "\n".join((
            "ExecStop=/usr/bin/python3 -I /usr/lib/little-mester-vm/system-vm.py qmp-stop $MAINPID",
            "TimeoutStopSec=25s", "KillMode=control-group", "SendSIGKILL=yes",
        ))
        events = []
        with (mock.patch.object(unit, "_open_fixed_qemu_target", return_value=opened),
              mock.patch.object(unit, "_require_fixed_qemu_target_identity",
                                side_effect=lambda pid, pidfd:
                                events.append(("guard", pid, pidfd))),
              mock.patch.object(unit.pathlib.Path, "read_text", return_value=unit_text),
              mock.patch.object(unit, "run", side_effect=lambda *args, **kwargs:
                                events.append(("signal", args[0]))),
              mock.patch.object(unit, "assert_default_systemd_recovery_cleanup",
                                side_effect=lambda *args, **kwargs:
                                events.append(("recovery", kwargs))),
              mock.patch.object(unit, "invoke_sigkill_guest_marker",
                                side_effect=lambda action, marker, value:
                                events.append(("marker", action, marker, value))),
              mock.patch.object(unit.secrets, "token_hex",
                                side_effect=["a" * 32, "b" * 64]),
              mock.patch.object(unit.os, "close") as close,
              contextlib.redirect_stdout(io.StringIO())):
            unit.force_systemd_fallback(root)
            sigstop_signal = next(event[1] for event in events if event[0] == "signal")
            sigstop_recovery = next(event[1] for event in events if event[0] == "recovery")
            self.assertIn("--signal=SIGSTOP", sigstop_signal)
            self.assertEqual(sigstop_recovery["scenario"], "sigstop-fallback")
            self.assertEqual(sigstop_recovery["expected_result"], "exit-code")
            self.assertIsNone(sigstop_recovery.get("durable_disk_marker"))
            self.assertFalse(any(event[0] == "marker" for event in events))

            events.clear()
            unit.force_systemd_sigkill_recovery(root)
            sigkill_signal = next(event[1] for event in events if event[0] == "signal")
            sigkill_recovery = next(event[1] for event in events if event[0] == "recovery")
            marker_create = next(event for event in events if event[0] == "marker")
            self.assertIn("--signal=SIGKILL", sigkill_signal)
            self.assertEqual(sigkill_recovery["scenario"], "sigkill-recovery")
            self.assertIsNone(sigkill_recovery.get("expected_result"))
            self.assertEqual(sigkill_recovery["durable_disk_marker"],
                             (marker_create[2], marker_create[3]))
            self.assertEqual([event[1] for event in events if event[0] == "marker"],
                             ["create"])
            self.assertLess(events.index(marker_create), next(
                i for i, event in enumerate(events) if event[0] == "signal"))
            self.assertLess(next(i for i, event in enumerate(events) if event[0] == "guard"),
                            next(i for i, event in enumerate(events) if event[0] == "signal"))
            self.assertEqual(close.call_count, 2)

    def test_retired_default_lane_does_not_dispatch_fault_or_lifecycle_operations(self):
        tree = ast.parse(SCRIPT.read_text(encoding="utf-8"))
        main = next(node for node in tree.body
                    if isinstance(node, ast.FunctionDef) and node.name == "main")
        calls = sorted(
            ((node.lineno, node.func.id) for node in ast.walk(main)
             if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)),
            key=lambda item: item[0])
        names = {name for _, name in calls}
        self.assertNotIn("force_systemd_fallback", names)
        self.assertNotIn("force_systemd_sigkill_recovery", names)
        self.assertNotIn("invoke_lab", names)
        self.assertNotIn("invoke_verified_cleanup", names)

    def test_fixed_qemu_pidfd_guard_refuses_changed_mainpid_before_proc_inspection(self):
        pid = os.getpid()
        pidfd = os.pidfd_open(pid, 0)
        try:
            with (mock.patch.object(unit, "service_state", return_value={
                    "ActiveState": "active", "MainPID": str(pid + 1)}),
                  mock.patch.object(unit.select, "poll") as poll):
                with self.assertRaisesRegex(RuntimeError, "MainPID changed after pidfd open"):
                    unit._require_fixed_qemu_target_identity(pid, pidfd)
            poll.assert_not_called()
        finally:
            os.close(pidfd)

    def test_protected_artifact_absence_does_not_hide_child_under_inaccessible_parent(self):
        with tempfile.TemporaryDirectory(prefix="protected-child-absence-") as raw:
            parent = pathlib.Path(raw) / "service-owned"
            parent.mkdir()
            artifact = parent / "qmp.sock"
            artifact.write_text("present", encoding="ascii")
            parent.chmod(0)

            def root_lstat(path):
                self.assertEqual(path, artifact)
                parent.chmod(0o700)
                try:
                    info = os.lstat(path)
                finally:
                    parent.chmod(0)
                return {"mode": info.st_mode, "device": info.st_dev, "inode": info.st_ino}

            try:
                with (mock.patch.object(unit, "protected_path_lstat",
                                        side_effect=root_lstat) as protected_lstat,
                      mock.patch.object(pathlib.Path, "exists", return_value=False) as exists,
                      mock.patch.object(pathlib.Path, "is_symlink", return_value=False) as is_symlink):
                    with self.assertRaisesRegex(RuntimeError, "stale service artifact"):
                        unit._require_protected_paths_absent((artifact,),
                                                             "stale service artifact")
                protected_lstat.assert_called_once_with(artifact)
                exists.assert_not_called()
                is_symlink.assert_not_called()
            finally:
                parent.chmod(0o700)

    def test_fixed_singleton_guest_marker_cli_route_is_retired(self):
        source = SCRIPT.read_text()
        main = source[source.index("def main() -> int:"):]
        self.assertNotIn("--guest-persistence-marker", main)
        with mock.patch.object(unit.sys, "argv", [
                str(SCRIPT), "--guest-persistence-marker", "verify",
                ".lm-system-accept-sigkill-" + "a" * 32,
                "sigkill-recovery-" + "b" * 64]), \
                mock.patch.object(unit, "run") as run, \
                mock.patch("sys.stderr", io.StringIO()):
            self.assertEqual(unit.main(), 2)
        run.assert_not_called()

    def test_retired_procfs_and_candidate_order_experiments_are_absent(self):
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        harness = (ROOT / "tests/ci-kvm-profile.py").read_text()
        self.assertNotIn("workspace-proc-mount", workflow)
        self.assertNotIn("proc-mount-abc", workflow)
        self.assertNotIn("workspace-order-candidate", workflow)
        self.assertNotIn("workspace-order-candidate-only", harness)
        self.assertNotIn("workspace-candidate", harness)
        for relative in (
                ".github/workflows/workspace-proc-mount-diagnostic.yml",
                "tools/diagnostics/workspace-proc-mount-repro.py",
                "tests/ci-workspace-proc-mount-abc.py",
                "tests/ci-workspace-diagnostic-marker.py",
                "tests/ci-workspace-diagnostic-marker.test.py",
                "tests/vm-workspace-namespace-feasibility-probe.py",
                "tests/vm-workspace-proc-mount-repro.test.py"):
            self.assertFalse((ROOT / relative).exists(), relative)

    def test_boot_readiness_has_nested_bounds_and_unchanged_strict_predicates(self):
        stage = (ROOT / "tests/ci-kvm-stage.sh").read_text()
        boot = stage.split('if [[ "$requested_stage" == boot ]]; then', 1)[1].split(
            'if [[ "$requested_stage" == "restricted-reboot-persistence" ]]; then', 1
        )[0]
        helper = CI_CLOUD_INIT_STATUS_PATH.read_text()
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        self.assertIn("stage_start boot 960", boot)
        self.assertIn("readiness_deadline=$((qemu_started + 900))", boot)
        self.assertIn("readiness within 900s", boot)
        self.assertIn("readiness_deadline > qemu_deadline", boot)
        self.assertIn("remaining <= 5", boot)
        self.assertIn("attempt_timeout=8", boot)
        self.assertIn("--classify-probe", boot)
        self.assertIn("--overall-seconds 2400", stage)
        self.assertNotIn("qemu_deadline=$((qemu_started + 300))", boot)
        self.assertIn("name: Provision transient cloud-init guest and prove SSH readiness\n        timeout-minutes: 18", workflow)
        for predicate in (
            "Cloud-init v\\..* finished at", "pin_guest_host_key_from_serial",
            "$guest_cloud_init_status_command; guest_cloud_init_rc=\\$?",
            "systemctl is-active --quiet ssh.service 2>/dev/null",
            "/var/lib/cloud/instance/boot-finished",
            '/var/tmp/lm-kvm-trial-ready',
            "CLOUD_INIT_READINESS ssh=%s boot_finished=%s ready_marker=%s failed=%s",
            "guest_cloud_init_rc",
            "exit 3; fi",
            'ci_kvm_readiness_probe_path "$tmp" boot',
        ):
            self.assertIn(predicate, boot)
        self.assertIn('["/usr/bin/cloud-init", "status", "--format=json"]', helper)
        self.assertIn("STATUS_COMMAND_TIMEOUT_SECONDS = 3", helper)
        self.assertIn('"CLOUD_INIT_RUNNING"', helper)
        self.assertIn('"CLOUD_INIT_FAILED"', helper)
        self.assertIn('document.get("recoverable_errors")', helper)
        self.assertIn('extended_status', helper)
        policy_source = (ROOT / "lib/vm/cloud-init-status.py").read_text()
        production_source = (ROOT / "lib/vm/system-vm.py").read_text()
        self.assertIn("_SHARED_POLICY.classify_document(return_code, document)", helper)
        self.assertIn("CLOUD_INIT_STATUS_POLICY.classify_status(return_code, stdout)",
                      production_source)
        self.assertIn("def classify_status(return_code: int, stdout: bytes)", policy_source)
        self.assertIn('output_lines.append(_format_status_diagnostic(assessment))', helper)
        self.assertIn('if assessment["result"] != "DONE"', helper)
        self.assertNotIn("cloud-init status --long", stage)
        self.assertIn(
            '$guest_cloud_init_status_command >/dev/null 2>&1 || exit 41; $guest_asset_checks',
            stage)
        builder_body = stage.split(
            "build_guest_cloud_init_status_command() {", 1)[1].split("\n}\n", 1)[0]
        builder_script = (
            f"repo_root={shlex.quote(str(ROOT))}; "
            "fail() { printf '%s\\n' \"$*\" >&2; exit 1; }; "
            "build_guest_cloud_init_status_command() {" + builder_body + "\n}; "
            "build_guest_cloud_init_status_command")
        remote_command = subprocess.run(
            ["bash", "-c", builder_script], check=False, capture_output=True,
            text=True, timeout=5).stdout.strip()
        self.assertEqual(
            remote_command,
            "/usr/bin/python3 -I /usr/local/libexec/lm-ci-kvm-cloud-init-status.py")
        self.assertNotIn("base64", builder_body)
        self.assertNotIn("exec(", builder_body)
        self.assertIn("lm-ci-kvm-cloud-init-status.py", stage)
        guest_status_source = CI_CLOUD_INIT_STATUS_PATH.read_text()
        self.assertIn("/usr/local/libexec/mester-vm-cloud-init-status.py", guest_status_source)
        self.assertIn('"owner": "root:root", "permissions": "0755"', stage)
        syntax = subprocess.run(["bash", "-n", "-c", remote_command], check=False,
                                capture_output=True, text=True, timeout=5)
        self.assertEqual(syntax.returncode, 0, syntax.stderr)
        readiness_assignment = boot.split("guest_readiness_command=", 1)[1].split(
            "\nwhile ", 1)[0]
        readiness_builder = (
            "guest_cloud_init_status_command='echo CLOUD_INIT_DONE'; guest_readiness_command="
            + readiness_assignment + "; printf '%s' \"$guest_readiness_command\"")
        guest_command = subprocess.run(
            ["bash", "-c", readiness_builder], check=False,
            capture_output=True, text=True, timeout=5)
        self.assertEqual(guest_command.returncode, 0, guest_command.stderr)
        guest_syntax = subprocess.run(
            ["bash", "-n", "-c", guest_command.stdout], check=False,
            capture_output=True, text=True, timeout=5)
        self.assertEqual(guest_syntax.returncode, 0, guest_syntax.stderr)
        with tempfile.TemporaryDirectory() as temporary:
            temporary_path = pathlib.Path(temporary)
            boot_finished = temporary_path / "boot-finished"
            ready_marker = temporary_path / "ready-marker"
            isolated_command = guest_command.stdout.replace(
                "/var/lib/cloud/instance/boot-finished", str(boot_finished)).replace(
                "/var/tmp/lm-kvm-trial-ready", str(ready_marker))
            pending = subprocess.run(
                ["bash", "-c", "systemctl() { return 1; };\n" + isolated_command],
                check=False, capture_output=True, text=True, timeout=5)
            self.assertEqual(pending.returncode, 3)
            self.assertEqual(pending.stdout,
                             "CLOUD_INIT_DONE\nCLOUD_INIT_READINESS ssh=INACTIVE "
                             "boot_finished=MISSING ready_marker=MISSING failed="
                             "SSH_SERVICE_INACTIVE,BOOT_FINISHED_MISSING,READY_MARKER_MISSING\n")
            boot_finished.touch()
            ready_marker.write_text("ready\n", encoding="ascii")
            ready = subprocess.run(
                ["bash", "-c", "systemctl() { return 0; };\n" + isolated_command],
                check=False, capture_output=True, text=True, timeout=5)
            self.assertEqual((ready.returncode, ready.stdout), (0, "CLOUD_INIT_DONE\n"))

    def test_restricted_reboot_builds_cloud_init_readiness_in_a_fresh_shell(self):
        stage = (ROOT / "tests/ci-kvm-stage.sh").read_text(encoding="utf-8")
        builder_body = stage.split(
            "build_guest_cloud_init_status_command() {", 1)[1].split("\n}\n", 1)[0]
        restart_body = stage.split(
            "build_restricted_restart_readiness_command() {", 1)[1].split("\n}\n", 1)[0]
        restricted_stage = stage.split(
            'if [[ "$requested_stage" == restricted-reboot-persistence ]]; then',
            1)[1].split('if [[ "$requested_stage" == "synthetic-oauth" ]]; then', 1)[0]
        self.assertIn(
            'restart_readiness_command="$(build_restricted_restart_readiness_command '
            '"$guest_boot_id")"', restricted_stage)

        script = (
            f"repo_root={shlex.quote(str(ROOT))}; "
            "fail() { printf '%s\\n' \"$*\" >&2; exit 1; }; "
            f"source {shlex.quote(str(ROOT / 'tests/ci-kvm-contract.sh'))}; "
            "build_guest_cloud_init_status_command() {" + builder_body + "\n}; "
            "build_restricted_restart_readiness_command() {" + restart_body + "\n}; "
            "build_restricted_restart_readiness_command "
            "00000000-0000-0000-0000-000000000000"
        )
        environment = os.environ.copy()
        environment.pop("guest_cloud_init_status_command", None)
        generated = subprocess.run(
            ["bash", "-u", "-c", script], cwd=ROOT, env=environment,
            capture_output=True, text=True, timeout=10, check=False)
        self.assertEqual(generated.returncode, 0, generated.stderr[:1000])
        self.assertTrue(
            "KVM_RESTART_REMOTE_READY" in generated.stdout
            and "cloud_init_result=$(/usr/bin/python3 -I "
            "/usr/local/libexec/lm-ci-kvm-cloud-init-status.py 2>/dev/null)" in generated.stdout
            and "eval" not in generated.stdout,
            "fresh-shell restart command omitted generated cloud-init readiness")
        guest_syntax = subprocess.run(
            ["bash", "-n", "-c", generated.stdout], capture_output=True,
            text=True, timeout=5, check=False)
        self.assertEqual(guest_syntax.returncode, 0, guest_syntax.stderr[:1000])

    def test_shared_cloud_init_status_policy_drives_ci_and_live_vm(self):
        def payload(status, *, extended=None, errors=None, recoverable=None):
            return {
                "status": status,
                "extended_status": status if extended is None else extended,
                "errors": [] if errors is None else errors,
                "recoverable_errors": {} if recoverable is None else recoverable,
            }

        cases = (
            (0, json.dumps(payload("done")).encode(), "DONE"),
            (0, json.dumps(payload("running")).encode(), "RUNNING"),
            (2, json.dumps(payload("done")).encode(), "ERROR"),
            (0, json.dumps(payload("done", errors=["private"])).encode(), "ERROR"),
            (0, json.dumps(payload("done", extended="degraded done")).encode(), "ERROR"),
            (0, json.dumps(payload("running", extended="done")).encode(), "INCONCLUSIVE"),
            (0, b'{"status":"done","status":"running"}', "INCONCLUSIVE"),
            (0, b'{"status":"done","extended_status":"done","errors":[],'
             b'"recoverable_errors":{},"extra":NaN}', "INCONCLUSIVE"),
        )
        live_policy = system_vm.CLOUD_INIT_STATUS_POLICY
        ci_policy = ci_cloud_init_status._SHARED_POLICY
        for return_code, stdout, expected in cases:
            with self.subTest(expected=expected, stdout=stdout[:48]):
                self.assertEqual(live_policy.classify_status(return_code, stdout), expected)
                self.assertEqual(ci_policy.classify_status(return_code, stdout), expected)
                self.assertEqual(system_vm._cloud_init_status_state(return_code, stdout), expected)
                expected_ci = {"DONE": "DONE", "RUNNING": "RUNNING"}.get(
                    expected, "FAILED")
                self.assertEqual(
                    ci_cloud_init_status.assess_status(return_code, stdout)["result"],
                    expected_ci)

    def test_transient_cloud_init_status_requires_clean_done_and_retries_only_coherent_running(self):
        def payload(status, *, extended=None, errors=None, recoverable=None):
            return {
                "status": status,
                "extended_status": status if extended is None else extended,
                "errors": [] if errors is None else errors,
                "recoverable_errors": {} if recoverable is None else recoverable,
            }

        cases = (
            (0, payload("done"), "DONE", "NONE"),
            (0, payload("running"), "RUNNING", "NONE"),
            (0, payload("not started"), "RUNNING", "NONE"),
            (2, payload("done"), "FAILED", "STATUS_EXIT_NONZERO"),
            (0, payload("done", errors=["SENSITIVE_ERROR_TEXT"]),
             "FAILED", "ERRORS_NONEMPTY"),
            (0, payload("done", recoverable={"WARNING": ["private text"]}),
             "FAILED", "RECOVERABLE_ERRORS_NONEMPTY"),
            (0, payload("running", extended="done"), "FAILED", "INCOHERENT_RUNNING"),
            (0, payload("error"), "FAILED", "STATUS_ERROR"),
            (0, payload("disabled"), "FAILED", "STATUS_DISABLED"),
            (0, payload("done", extended="error - private details"),
             "FAILED", "EXTENDED_STATUS_ERROR"),
            (0, payload("disabled", extended="disabled"),
             "FAILED", "EXTENDED_STATUS_DISABLED"),
            (0, payload("done", extended="degraded done"),
             "FAILED", "EXTENDED_STATUS_DEGRADED"),
            (0, payload("unknown"), "FAILED", "STATUS_UNRECOGNIZED"),
            (0, payload("done", extended="unknown"), "FAILED",
             "EXTENDED_STATUS_UNRECOGNIZED"),
        )
        for return_code, document, expected, failure in cases:
            with self.subTest(status=document.get("status"), failure=failure):
                assessment = ci_cloud_init_status.assess_status(
                    return_code, json.dumps(document).encode())
                self.assertEqual(assessment["result"], expected)
                if failure != "NONE":
                    self.assertIn(failure, assessment["failed"].split(","))
        self.assertEqual(
            ci_cloud_init_status.assess_status(0, json.dumps(payload("error")).encode())["status"],
            "ERROR")
        self.assertEqual(
            ci_cloud_init_status.assess_status(
                0, json.dumps(payload("done", extended="degraded done")).encode())[
                    "extended_status"],
            "DEGRADED")

        malformed_cases = (
            (b"", "EMPTY", "NOT_ATTEMPTED", "STATUS_OUTPUT_EMPTY"),
            (b"not-json", "BOUNDED", "INVALID_JSON", "STATUS_JSON_INVALID"),
            (b"\xff", "BOUNDED", "INVALID_UTF8", "STATUS_JSON_INVALID_UTF8"),
            (b"[]", "BOUNDED", "NON_OBJECT", "STATUS_JSON_NOT_OBJECT"),
            (b'{"status":"running","status":"done"}', "BOUNDED", "DUPLICATE_KEYS",
             "STATUS_JSON_DUPLICATE_KEYS"),
            (b'{"status":NaN}', "BOUNDED", "INVALID_CONSTANT", "STATUS_JSON_INVALID_CONSTANT"),
            (b"x" * (ci_cloud_init_status.MAX_STATUS_OUTPUT + 1), "OVERSIZED",
             "NOT_ATTEMPTED", "STATUS_OUTPUT_OVERSIZED"),
        )
        for stdout, output_class, parse_class, failure in malformed_cases:
            with self.subTest(output_class=output_class, parse_class=parse_class):
                assessment = ci_cloud_init_status.assess_status(0, stdout)
                self.assertEqual((assessment["output"], assessment["parse"]),
                                 (output_class, parse_class))
                self.assertEqual(assessment["result"], "FAILED")
                self.assertIn(failure, assessment["failed"].split(","))
                self.assertIn("NOT_CLEAN_DONE", assessment["failed"].split(","))

        with mock.patch.object(ci_cloud_init_status.json, "loads",
                               side_effect=RecursionError):
            recursive = ci_cloud_init_status.assess_status(0, b"[]")
        self.assertEqual(recursive["parse"], "RECURSION_LIMIT")
        self.assertIn("STATUS_JSON_RECURSION_LIMIT", recursive["failed"].split(","))

        field_cases = (
            ({"extended_status": "done", "errors": [], "recoverable_errors": {}},
             "FIELD_STATUS_MISSING"),
            ({"status": 5, "extended_status": "done", "errors": [],
              "recoverable_errors": {}}, "FIELD_STATUS_INVALID"),
            ({"status": "done", "errors": [], "recoverable_errors": {}},
             "FIELD_EXTENDED_STATUS_MISSING"),
            ({"status": "done", "extended_status": False, "errors": [],
              "recoverable_errors": {}}, "FIELD_EXTENDED_STATUS_INVALID"),
            ({"status": "done", "extended_status": "done", "recoverable_errors": {}},
             "FIELD_ERRORS_MISSING"),
            ({"status": "done", "extended_status": "done", "errors": "private",
              "recoverable_errors": {}}, "FIELD_ERRORS_INVALID"),
            ({"status": "done", "extended_status": "done", "errors": []},
             "FIELD_RECOVERABLE_ERRORS_MISSING"),
            ({"status": "done", "extended_status": "done", "errors": [],
              "recoverable_errors": []}, "FIELD_RECOVERABLE_ERRORS_INVALID"),
        )
        for document, failure in field_cases:
            with self.subTest(field=failure):
                assessment = ci_cloud_init_status.assess_status(
                    0, json.dumps(document).encode())
                self.assertEqual(assessment["result"], "FAILED")
                self.assertIn(failure, assessment["failed"].split(","))
                self.assertIn("NOT_CLEAN_DONE", assessment["failed"].split(","))

        sensitive = json.dumps(payload("done", errors=["SENSITIVE_ERROR_TEXT"])).encode()
        diagnostic = ci_cloud_init_status._format_status_diagnostic(
            ci_cloud_init_status.assess_status(7, sensitive))
        self.assertIn("status_exit_code=7", diagnostic)
        self.assertNotIn("SENSITIVE_ERROR_TEXT", diagnostic)
        self.assertNotIn("private", diagnostic)
        self.assertRegex(diagnostic, r"^CLOUD_INIT_DIAG (?:[a-z_]+=[A-Z0-9_,.-]+ ?)+$")

        for value, expected in ((7, "7"), (-9, "-9"), (None, "none"),
                                (True, "none"), (10**100, "out-of-range")):
            with self.subTest(exit_code=value):
                self.assertEqual(ci_cloud_init_status._format_exit_code(value), expected)

        class SecretExitCode:
            def __str__(self):
                raise AssertionError("must not format arbitrary objects")

        self.assertEqual(ci_cloud_init_status._format_exit_code(SecretExitCode()), "none")

        for return_code, document, expected_code, expected_output in (
                (0, payload("done"), 0, "CLOUD_INIT_DONE\n"),
                (0, payload("running"), 10, "CLOUD_INIT_RUNNING\n"),
                (2, payload("done"), 42, "CLOUD_INIT_FAILED\n")):
            output = io.StringIO()
            with self.subTest(main_code=expected_code), \
                    contextlib.redirect_stdout(output), \
                    mock.patch.object(ci_cloud_init_status, "_read_status_command",
                                      return_value=(return_code, json.dumps(document).encode(),
                                                    "COMPLETE")):
                self.assertEqual(ci_cloud_init_status.main([]), expected_code)
            self.assertTrue(output.getvalue().startswith(expected_output))
            if expected_code == 0:
                self.assertEqual(output.getvalue(), expected_output)
            else:
                self.assertIn("CLOUD_INIT_DIAG ", output.getvalue())
                self.assertNotIn('{"status"', output.getvalue())

    def test_transient_cloud_init_status_command_failures_are_bounded_and_classified(self):
        with mock.patch.object(ci_cloud_init_status.subprocess, "Popen",
                               side_effect=OSError("sensitive spawn detail")) as process:
            self.assertEqual(ci_cloud_init_status._read_status_command(),
                             (None, b"", "SPAWN_ERROR"))
        process.assert_called_once_with(
            ["/usr/bin/cloud-init", "status", "--format=json"],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            bufsize=0)
        spawn_assessment = ci_cloud_init_status.assess_status(None, b"", "SPAWN_ERROR")
        self.assertIn("STATUS_COMMAND_SPAWN_FAILED", spawn_assessment["failed"].split(","))
        self.assertEqual(spawn_assessment["status_exit_code"], "none")
        spawn_output = io.StringIO()
        with mock.patch.object(ci_cloud_init_status.subprocess, "Popen",
                               side_effect=OSError("sensitive spawn detail")), \
                contextlib.redirect_stdout(spawn_output):
            self.assertEqual(ci_cloud_init_status.main([]), 42)
        self.assertIn("command=SPAWN_ERROR", spawn_output.getvalue())
        self.assertNotIn("sensitive spawn detail", spawn_output.getvalue())

        class StdoutUnavailableProcess:
            stdout = None

            def __init__(self):
                self.killed = False

            def kill(self):
                self.killed = True

            def wait(self, timeout=None):
                return -9

        unavailable = StdoutUnavailableProcess()
        with mock.patch.object(ci_cloud_init_status.subprocess, "Popen",
                               return_value=unavailable):
            self.assertEqual(ci_cloud_init_status._read_status_command(),
                             (None, b"", "STDOUT_UNAVAILABLE"))
        self.assertTrue(unavailable.killed)
        unavailable_assessment = ci_cloud_init_status.assess_status(
            None, b"", "STDOUT_UNAVAILABLE")
        self.assertIn("STATUS_COMMAND_STDOUT_UNAVAILABLE",
                      unavailable_assessment["failed"].split(","))

        real_popen = subprocess.Popen

        def launch_sleep(*_args, **kwargs):
            return real_popen([sys.executable, "-c", "import time; time.sleep(10)"],
                              stdin=kwargs["stdin"], stdout=kwargs["stdout"],
                              stderr=kwargs["stderr"], bufsize=kwargs["bufsize"])

        with mock.patch.object(ci_cloud_init_status, "STATUS_COMMAND_TIMEOUT_SECONDS", 0.01), \
                mock.patch.object(ci_cloud_init_status.subprocess, "Popen",
                                  side_effect=launch_sleep):
            return_code, output, command_class = ci_cloud_init_status._read_status_command()
        self.assertEqual((return_code, output, command_class), (None, b"", "TIMEOUT"))
        timeout_assessment = ci_cloud_init_status.assess_status(
            return_code, output, command_class)
        self.assertIn("STATUS_COMMAND_TIMEOUT", timeout_assessment["failed"].split(","))
        self.assertIn("STATUS_EXIT_UNAVAILABLE", timeout_assessment["failed"].split(","))

        partial_document = b'{"status":"running","extended_status":"running",'
        partial_document += b'"errors":[],"recoverable_errors":{}}'

        def launch_partial(*_args, **kwargs):
            source = (
                "import sys,time; sys.stdout.buffer.write(%r); sys.stdout.flush(); "
                "time.sleep(10)" % partial_document)
            return real_popen([sys.executable, "-c", source], stdin=kwargs["stdin"],
                              stdout=kwargs["stdout"], stderr=kwargs["stderr"],
                              bufsize=kwargs["bufsize"])

        with mock.patch.object(ci_cloud_init_status, "STATUS_COMMAND_TIMEOUT_SECONDS", 0.5), \
                mock.patch.object(ci_cloud_init_status.subprocess, "Popen",
                                  side_effect=launch_partial):
            return_code, output, command_class = ci_cloud_init_status._read_status_command()
        self.assertEqual((return_code, output, command_class),
                         (None, partial_document, "TIMEOUT"))
        partial = ci_cloud_init_status.assess_status(return_code, output, command_class)
        self.assertEqual((partial["output"], partial["parse"], partial["status"]),
                         ("PARTIAL", "OBJECT", "RUNNING"))
        self.assertIn("STATUS_COMMAND_TIMEOUT", partial["failed"].split(","))

        class FailedSelector:
            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def register(self, *_args):
                return None

            def select(self, *_args):
                raise OSError("sensitive read detail")

        class FakeOutput:
            def fileno(self):
                return 123

            def close(self):
                return None

        read_error_process = SimpleNamespace(
            stdout=FakeOutput(), kill=mock.Mock(), wait=mock.Mock(return_value=-9))
        with mock.patch.object(ci_cloud_init_status.subprocess, "Popen",
                               return_value=read_error_process), \
                mock.patch.object(ci_cloud_init_status.selectors, "DefaultSelector",
                                  return_value=FailedSelector()):
            return_code, output, command_class = ci_cloud_init_status._read_status_command()
        self.assertEqual((return_code, output, command_class),
                         (None, b"", "OUTPUT_READ_ERROR"))
        read_assessment = ci_cloud_init_status.assess_status(
            return_code, output, command_class)
        self.assertIn("STATUS_COMMAND_OUTPUT_READ_FAILED", read_assessment["failed"].split(","))

        read_fd, write_fd = os.pipe()
        os.close(write_fd)
        wait_error_process = SimpleNamespace(
            stdout=os.fdopen(read_fd, "rb", buffering=0), kill=mock.Mock(),
            wait=mock.Mock(side_effect=[OSError("sensitive wait detail"), -9]))
        with mock.patch.object(ci_cloud_init_status.subprocess, "Popen",
                               return_value=wait_error_process):
            return_code, output, command_class = ci_cloud_init_status._read_status_command()
        self.assertEqual((return_code, output, command_class), (None, b"", "WAIT_ERROR"))
        wait_assessment = ci_cloud_init_status.assess_status(
            return_code, output, command_class)
        self.assertIn("STATUS_COMMAND_WAIT_FAILED", wait_assessment["failed"].split(","))

        def launch_oversized(*_args, **kwargs):
            source = "import sys; sys.stdout.buffer.write(b'x' * %d)" % (
                ci_cloud_init_status.MAX_STATUS_OUTPUT + 1)
            return real_popen([sys.executable, "-c", source], stdin=kwargs["stdin"],
                              stdout=kwargs["stdout"], stderr=kwargs["stderr"],
                              bufsize=kwargs["bufsize"])

        with mock.patch.object(ci_cloud_init_status.subprocess, "Popen",
                               side_effect=launch_oversized):
            return_code, output, command_class = ci_cloud_init_status._read_status_command()
        self.assertIsNone(return_code)
        self.assertEqual(len(output), ci_cloud_init_status.MAX_STATUS_OUTPUT + 1)
        self.assertEqual(command_class, "OUTPUT_OVERSIZED")
        oversized = ci_cloud_init_status.assess_status(return_code, output, command_class)
        self.assertEqual(oversized["output"], "OVERSIZED")
        self.assertIn("STATUS_OUTPUT_OVERSIZED", oversized["failed"].split(","))

    def test_transient_boot_retries_only_explicit_running_or_transport_results(self):
        failed = ci_cloud_init_status._format_status_diagnostic(
            ci_cloud_init_status.assess_status(
                1, b'{"status":"error","extended_status":"error details",'
                b'"errors":["must-not-leak"],"recoverable_errors":{}}'))
        running = ci_cloud_init_status._format_status_diagnostic(
            ci_cloud_init_status.assess_status(
                0, b'{"status":"running","extended_status":"running",'
                b'"errors":[],"recoverable_errors":{}}'))
        readiness = (b"CLOUD_INIT_READINESS ssh=INACTIVE boot_finished=MISSING "
                     b"ready_marker=MISSING failed=SSH_SERVICE_INACTIVE,"
                     b"BOOT_FINISHED_MISSING,READY_MARKER_MISSING\n")
        cases = (
            (10, f"CLOUD_INIT_RUNNING\n{running}\n".encode(), "RETRY_RUNNING"),
            (42, f"CLOUD_INIT_FAILED\n{failed}\n".encode(), "CLOUD_INIT_FAILED"),
            (3, b"CLOUD_INIT_DONE\n" + readiness, "RETRY_READINESS"),
            (255, b"ssh: connect: Connection refused\n", "RETRY_SSH_TRANSPORT"),
            (255, b"ssh: connect: Connection reset by peer\n", "RETRY_SSH_TRANSPORT"),
            (255, b"Permission denied (publickey).\n", "FAIL"),
            (255, b"Host key verification failed.\n"
             b"Connection closed by 127.0.0.1 port 2222\n", "FAIL"),
            (255, b"Permission denied (publickey).\n"
             b"Connection reset by peer\n", "FAIL"),
            (255, b"Too many authentication failures\n"
             b"Connection closed by 127.0.0.1 port 2222\n", "FAIL"),
            (124, b"", "FAIL"),
            (1, b"CLOUD_INIT_DONE\n", "FAIL"),
            (10, b"", "FAIL"),
            (0, b"CLOUD_INIT_DONE\n", "FAIL"),
            (3, b"CLOUD_INIT_DONE\n", "FAIL"),
            (42, b"CLOUD_INIT_DONE\n", "FAIL"),
            (10, b"CLOUD_INIT_RUNNING\nCLOUD_INIT_DONE\n", "FAIL"),
            (1, b"CLOUD_INIT_DONE\n" * 1000, "FAIL"),
            (42, b"CLOUD_INIT_FAILED\n", "FAIL"),
            (42, f"CLOUD_INIT_FAILED\n{failed}\n".encode() + readiness,
             "CLOUD_INIT_FAILED"),
            (10, f"CLOUD_INIT_RUNNING\n{running}\n".encode() + readiness,
             "RETRY_RUNNING"),
            (3, b"CLOUD_INIT_DONE\nCLOUD_INIT_READINESS ssh=INACTIVE boot_finished=PRESENT "
             b"ready_marker=READY failed=SSH_SERVICE_INACTIVE\n", "RETRY_READINESS"),
            (3, b"CLOUD_INIT_DONE\nCLOUD_INIT_READINESS ssh=ACTIVE boot_finished=MISSING "
             b"ready_marker=READY failed=BOOT_FINISHED_MISSING\n", "RETRY_READINESS"),
            (3, b"CLOUD_INIT_DONE\nCLOUD_INIT_READINESS ssh=ACTIVE boot_finished=PRESENT "
             b"ready_marker=MISSING failed=READY_MARKER_MISSING\n", "RETRY_READINESS"),
            (3, b"CLOUD_INIT_DONE\nCLOUD_INIT_READINESS ssh=ACTIVE boot_finished=PRESENT "
             b"ready_marker=READY failed=NONE\n", "FAIL"),
        )
        for return_code, output, expected in cases:
            with self.subTest(return_code=return_code, output=output[:32]):
                self.assertEqual(
                    ci_cloud_init_status.classify_probe_result(return_code, output), expected)

        with tempfile.TemporaryDirectory() as temporary:
            probe_log = pathlib.Path(temporary) / "ssh-probe.log"
            probe_log.write_bytes(f"CLOUD_INIT_FAILED\n{failed}\n".encode())
            propagated = subprocess.run(
                [sys.executable, "-I", str(CI_CLOUD_INIT_STATUS_PATH),
                 "--classify-probe", "42", str(probe_log)],
                check=False, capture_output=True, text=True, timeout=5)
            self.assertEqual((propagated.returncode, propagated.stdout),
                             (0, "CLOUD_INIT_FAILED\n"))
            self.assertNotIn("must-not-leak", probe_log.read_text())

        stage = (ROOT / "tests/ci-kvm-stage.sh").read_text()
        self.assertIn('"$guest_readiness_command" "$attempt_timeout" "$active_readiness_file"',
                      stage)
        self.assertIn('--classify-probe "$last_ssh_rc" "$active_readiness_file"', stage)
        self.assertIn("RETRY_RUNNING) last_ssh_rc=cloud-init-running", stage)
        self.assertIn("RETRY_SSH_TRANSPORT) last_ssh_rc=ssh-transport-unavailable", stage)

    def test_restart_probe_uses_current_stage_file_and_classifies_route_markers(self):
        operations = ROOT / "tests/ci-kvm-stage-operations.sh"
        stage = (ROOT / "tests/ci-kvm-stage.sh").read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as temporary:
            run_dir = pathlib.Path(temporary)
            initial = run_dir / "readiness.log"
            restart = run_dir / "restart-readiness.raw"
            initial.write_text("CLOUD_INIT_DONE\n", encoding="utf-8")
            restart.write_text(
                "ssh: connect to host 127.0.0.1 port 42001: Connection refused\n",
                encoding="utf-8")
            selected = subprocess.run(
                ["bash", "-c",
                 'source "$1"; ci_kvm_readiness_probe_path "$2" '
                 'restricted-reboot-persistence',
                 "probe-source-test", str(operations), str(run_dir)],
                check=False, capture_output=True, text=True, timeout=5)
            self.assertEqual(selected.returncode, 0, selected.stderr)
            self.assertEqual(selected.stdout.strip(), str(restart))
            classification = ci_kvm_readiness.classify(255, restart.read_bytes())
            self.assertEqual(classification, "transport-or-forwarding")
            self.assertNotIn("CLOUD_INIT_DONE", restart.read_text(encoding="utf-8"))

            fail_body = stage.split("fail() {\n", 1)[1].split("\n}\n", 1)[0]
            serial_log = run_dir / "serial.log"
            serial_log.write_text("CLOUD_INIT_DONE\n", encoding="utf-8")
            reporting_helper = ROOT / "lib/vm/vm-stage-reporting.py"
            failure_script = (
                "set +e\n"
                f"tmp={str(run_dir)!r}\n"
                "requested_stage=restricted-reboot-persistence\n"
                "stage_name=restricted-reboot-persistence\n"
                f"active_readiness_file={str(restart)!r}\n"
                f"serial_log={str(serial_log)!r}\n"
                "restart_serial_offset=0\nlast_ssh_rc=255\n"
                "last_ssh_class=transport-or-forwarding\n"
                f"reporting_helper={str(reporting_helper)!r}\n"
                "fail() {\n" + fail_body + "\n}\n"
                "fail 'synthetic restricted readiness failure'\n")
            failed_report = subprocess.run(
                ["bash", "-c", failure_script], check=False,
                capture_output=True, text=True, timeout=5)
            self.assertEqual(failed_report.returncode, 1)
            self.assertIn("source=restart-readiness.raw", failed_report.stderr)
            self.assertIn("exit=255 class=transport-or-forwarding", failed_report.stderr)
            self.assertNotIn("CLOUD_INIT_DONE",
                             failed_report.stdout + failed_report.stderr)

        address_marker = (
            b"KVM_RESTART_REMOTE_AUTHENTICATED\n"
            b"KVM_RESTART_REMOTE_CHECK=ipv4-address-missing\n")
        self.assertEqual(ci_kvm_readiness.classify(49, address_marker),
                         "remote-ipv4-address-missing")

        unknown_route_marker = (
            b"KVM_RESTART_REMOTE_AUTHENTICATED\n"
            b"KVM_RESTART_REMOTE_CHECK=ipv4-default-route-missing\n")
        self.assertEqual(ci_kvm_readiness.classify(50, unknown_route_marker),
                         "remote-command-failed")

        self.assertIn('"$active_readiness_file"', stage)
        self.assertIn("source=restart-readiness.raw", stage)

    def test_qemu_forwarding_evidence_is_owner_scoped_and_not_guest_readiness(self):
        qemu_pid = 3210
        port = 42001
        owned = ("LISTEN 0 1 127.0.0.1:42001 0.0.0.0:* "
                 'users:(("qemu-system-x86_64",pid=3210,fd=12))\n').encode()
        other = ("LISTEN 0 1 127.0.0.1:42001 0.0.0.0:* "
                 'users:(("other-process",pid=4321,fd=7))\n').encode()
        unknown = b"LISTEN 0 1 127.0.0.1:42001 0.0.0.0:*\n"
        self.assertEqual(ci_kvm_readiness.classify_forward_listener(
            0, owned, qemu_pid=qemu_pid, port=port), "forward-present-owned")
        self.assertEqual(ci_kvm_readiness.classify_forward_listener(
            0, other, qemu_pid=qemu_pid, port=port), "forward-present-other-owner")
        self.assertEqual(ci_kvm_readiness.classify_forward_listener(
            0, unknown, qemu_pid=qemu_pid, port=port), "forward-present-owner-unknown")
        for address in ("0.0.0.0", "192.0.2.18", "127.0.0.2"):
            wrong_address = (
                f"LISTEN 0 1 {address}:{port} 0.0.0.0:* "
                f'users:(("qemu-system-x86_64",pid={qemu_pid},fd=12))\n').encode()
            with self.subTest(address_class="wrong-address"):
                self.assertEqual(ci_kvm_readiness.classify_forward_listener(
                    0, wrong_address, qemu_pid=qemu_pid, port=port),
                    "forward-present-wrong-address")
        huge_pid = ("LISTEN 0 1 127.0.0.1:42001 0.0.0.0:* "
                    'users:(("qemu-system-x86_64",pid=' + "9" * 1000 + ",fd=12))\n").encode()
        self.assertEqual(ci_kvm_readiness.classify_forward_listener(
            0, huge_pid, qemu_pid=qemu_pid, port=port), "forward-present-owner-unknown")
        classified = subprocess.run(
            [sys.executable, "-I", str(CI_KVM_READINESS_PATH),
             "--classify-forward-listener", "--qemu-pid", str(qemu_pid), "--port", str(port)],
            input=huge_pid, capture_output=True, check=False, timeout=5,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
        self.assertEqual(classified.returncode, 0)
        self.assertEqual(classified.stdout, b"forward-present-owner-unknown\n")
        self.assertEqual(classified.stderr, b"")
        self.assertEqual(ci_kvm_readiness.classify_forward_listener(
            0, b"LISTEN 0 1 127.0.0.1:42001 0.0.0.0:* users:((\"x\",pid=2147483648,fd=1))\n",
            qemu_pid=qemu_pid, port=port), "forward-present-owner-unknown")
        self.assertEqual(ci_kvm_readiness.classify_forward_listener(
            0, b"", qemu_pid=qemu_pid, port=port), "forward-absent")
        self.assertEqual(ci_kvm_readiness.classify_forward_listener(
            124, b"", qemu_pid=qemu_pid, port=port), "forward-diagnostic-unavailable")
        self.assertEqual(ci_kvm_readiness.classify_forward_listener(
            0, owned, qemu_pid=qemu_pid, port=0), "forward-diagnostic-invalid")
        self.assertEqual(ci_kvm_readiness.classify(255, b"Connection refused\n"),
                         "transport-or-forwarding")

    def test_guest_reboot_observer_emits_only_bounded_fixed_state_tokens(self):
        script = ROOT / "tests/ci-kvm-reboot-network-sample.sh"
        service = (ROOT / "tests/ci-kvm-reboot-network-sample.service").read_text(
            encoding="utf-8")
        stage = (ROOT / "tests/ci-kvm-stage.sh").read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as temporary:
            fake_bin = pathlib.Path(temporary) / "bin"
            fake_bin.mkdir()
            commands = {
                "ip": "#!/bin/sh\ncase \"$*\" in *route*) "
                      "printf 'default via 198.51.100.7 dev private-iface\\n';; "
                      "*) printf '2: private-iface inet 203.0.113.44/24 scope global\\n';; esac\n",
                "systemctl": "#!/bin/sh\nprintf 'active\\n'\n",
                "ss": "#!/bin/sh\nprintf 'LISTEN 0 1 0.0.0.0:22 0.0.0.0:*\\n'\n",
                "sleep": "#!/bin/sh\nexit 0\n",
            }
            for name, contents in commands.items():
                path = fake_bin / name
                path.write_text(contents, encoding="utf-8")
                path.chmod(0o755)
            environment = {"PATH": f"{fake_bin}:/usr/bin:/bin", "LC_ALL": "C"}
            result = subprocess.run(
                ["bash", str(script)], check=False, capture_output=True, text=True,
                timeout=5, env=environment)

        self.assertEqual(result.returncode, 0, result.stderr)
        lines = result.stdout.splitlines()
        self.assertEqual(len(lines), 3)
        for label, line in zip(("early", "middle", "late"), lines):
            self.assertRegex(
                line,
                rf"^KVM_GUEST_REBOOT_SAMPLE sample={label} ipv4_address=present "
                r"ipv4_default_route=present networkd=active "
                r"networkd_wait_online=active cloud_init_network=active "
                r"user_sessions=active nologin_file=(present|absent) "
                r"ssh_service=active ssh_socket=active "
                r"ssh_listener=present$")
        for canary in ("private-iface", "198.51.100.7", "203.0.113.44", "0.0.0.0:22"):
            self.assertNotIn(canary, result.stdout)
        self.assertIn("Type=exec", service)
        self.assertNotIn("Type=oneshot", service)
        self.assertIn("TimeoutStartSec=50s", service)
        self.assertIn("RuntimeMaxSec=50s", service)
        self.assertIn("After=systemd-networkd.service", service)
        self.assertNotIn("network-online.target", service)
        self.assertIn("systemd-user-sessions.service", script.read_text(encoding="utf-8"))
        self.assertIn("cloud-init-network.service", script.read_text(encoding="utf-8"))
        self.assertIn("/run/nologin", script.read_text(encoding="utf-8"))
        self.assertIn("reboot_sample.read_bytes()", stage)
        self.assertIn("reboot_observer_setup_status=daemon-reload-failed", stage)
        self.assertIn("reboot_observer_setup_status=enable-failed", stage)
        self.assertIn("KVM_GUEST_REBOOT_OBSERVER_SETUP status=%s", stage)
        self.assertIn("capture_reboot_observer_setup_status", stage)
        self.assertIn("restart_serial_offset=0", stage)
        self.assertNotIn('restart_serial_offset="$(wc -c <"$serial_log")"', stage)
        self.assertNotIn("systemctl daemon-reload >/dev/null 2>&1 || true", stage)
        reboot_flow = stage.split("# Reboot the same writable overlay", 1)[1].split(
            "ready=0", 1)[0]
        self.assertLess(
            reboot_flow.index("capture_reboot_observer_setup_status\n"),
            reboot_flow.index("stop_owned_qemu"))
        self.assertLess(
            reboot_flow.index("capture_qemu_identity"),
            reboot_flow.index("restart_serial_offset=0"))

        setup_body = stage.split("reboot_observer_setup_status=ready\n", 1)[1].split(
            "printf ready > /var/tmp/lm-kvm-trial-ready", 1)[0]
        with tempfile.TemporaryDirectory() as temporary:
            fake_bin = pathlib.Path(temporary) / "bin"
            fake_bin.mkdir()
            script = "set -e\nreboot_observer_setup_status=ready\n" + setup_body
            for mode, expected_status in (
                    ("reload-failed", "daemon-reload-failed"),
                    ("enable-failed", "enable-failed")):
                fake_systemctl = fake_bin / "systemctl"
                if mode == "reload-failed":
                    fake_systemctl.write_text(
                        "#!/bin/sh\n[ \"$*\" != daemon-reload ]\n", encoding="utf-8")
                else:
                    fake_systemctl.write_text(
                        "#!/bin/sh\n[ \"$*\" = daemon-reload ]\n", encoding="utf-8")
                fake_systemctl.chmod(0o755)
                with self.subTest(setup_failure=mode):
                    result = subprocess.run(
                        ["bash", "-c", script], check=False, capture_output=True,
                        text=True, timeout=5,
                        env={"PATH": f"{fake_bin}:/usr/bin:/bin", "LC_ALL": "C"})
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(
                    f"KVM_GUEST_REBOOT_OBSERVER_SETUP status={expected_status}", result.stdout)

    def test_host_reboot_observer_caches_setup_before_restart_and_reads_only_fresh_serial(self):
        stage = (ROOT / "tests/ci-kvm-stage.sh").read_text(encoding="utf-8")
        report_function = stage.split("report_reboot_observer_evidence() {\n", 1)[1].split(
            "\n}\n", 1)[0]
        capture_function = stage.split("capture_reboot_observer_setup_status() {\n", 1)[1].split(
            "\n}\n", 1)[0]
        with tempfile.TemporaryDirectory() as temporary:
            serial_log = pathlib.Path(temporary) / "serial.log"
            restart_fixture = pathlib.Path(temporary) / "restart-serial.log"
            stale = (
                "KVM_GUEST_REBOOT_SAMPLE sample=early ipv4_address=present "
                "ipv4_default_route=present networkd=active networkd_wait_online=active "
                "cloud_init_network=active user_sessions=active nologin_file=absent "
                "ssh_service=active ssh_socket=active ssh_listener=present\n")
            serial_log.write_text(
                stale + "KVM_GUEST_REBOOT_OBSERVER_SETUP status=enable-failed\n",
                encoding="utf-8")
            restart_fixture.write_text(
                "KVM_GUEST_REBOOT_SAMPLE sample=middle ipv4_address=missing "
                "ipv4_default_route=present networkd=active networkd_wait_online=inactive "
                "cloud_init_network=inactive user_sessions=inactive nologin_file=present "
                "ssh_service=active ssh_socket=active ssh_listener=missing\n",
                encoding="utf-8")
            script = (
                "set -u\n"
                f"serial_log={str(serial_log)!r}\n"
                f"repo_root={str(ROOT)!r}\n"
                "capture_reboot_observer_setup_status() {\n" + capture_function + "\n}\n"
                "report_reboot_observer_evidence() {\n" + report_function + "\n}\n"
                "capture_reboot_observer_setup_status\n"
                f"cat {str(restart_fixture)!r} >\"$serial_log\"\n"
                "restart_serial_offset=0\n"
                "report_reboot_observer_evidence\n")
            result = subprocess.run(
                ["bash", "-c", script], check=False, capture_output=True, text=True,
                timeout=5, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("KVM_GUEST_REBOOT_OBSERVER_SETUP status=enable-failed", result.stdout)
        self.assertIn("sample=middle ipv4_address=missing ipv4_default_route=present", result.stdout)
        self.assertIn("KVM_GUEST_REBOOT_SAMPLE state=partial count=1", result.stdout)
        self.assertNotIn("sample=early", result.stdout)
        self.assertNotIn("stale", result.stdout)

        with tempfile.TemporaryDirectory() as temporary:
            serial_log = pathlib.Path(temporary) / "serial.log"
            serial_log.write_text("KVM_GUEST_REBOOT_SAMPLE sample=early\n", encoding="utf-8")
            script = (
                "set -u\n"
                f"serial_log={str(serial_log)!r}\n"
                f"repo_root={str(ROOT)!r}\n"
                "reboot_observer_setup_status=ready\n"
                "report_reboot_observer_evidence() {\n" + report_function + "\n}\n"
                "report_reboot_observer_evidence\n")
            result = subprocess.run(
                ["bash", "-c", script], check=False, capture_output=True, text=True,
                timeout=5, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("KVM_GUEST_REBOOT_OBSERVER_SETUP status=ready", result.stdout)
        self.assertIn("KVM_GUEST_REBOOT_SAMPLE state=not-started", result.stdout)
        self.assertNotIn("sample=early", result.stdout)

    def test_reboot_serial_parser_bounds_window_records_and_honors_offset(self):
        valid = (
            b"KVM_GUEST_REBOOT_SAMPLE sample=late ipv4_address=present "
            b"ipv4_default_route=present networkd=active networkd_wait_online=active "
            b"cloud_init_network=active user_sessions=active nologin_file=absent "
            b"ssh_service=active ssh_socket=active ssh_listener=present\n")
        stale = (
            b"KVM_GUEST_REBOOT_SAMPLE sample=early ipv4_address=present "
            b"ipv4_default_route=present networkd=active networkd_wait_online=active "
            b"cloud_init_network=active user_sessions=active nologin_file=absent "
            b"ssh_service=active ssh_socket=active ssh_listener=present\n")
        with tempfile.TemporaryDirectory() as temporary:
            serial_log = pathlib.Path(temporary) / "serial.log"
            prefix = b"x" * (ci_kvm_readiness.MAX_REBOOT_SERIAL_WINDOW + 5) + stale
            serial_log.write_bytes(prefix + valid)
            report = ci_kvm_readiness.report_reboot_observer(
                serial_log, str(len(prefix)), "ready")
            self.assertIn(valid.decode().strip(), report)
            self.assertNotIn(stale.decode().strip(), report)
            self.assertNotIn("overflow", "\n".join(report))

            serial_log.write_bytes(prefix + b"z" * (ci_kvm_readiness.MAX_REBOOT_SERIAL_WINDOW + 1))
            report = ci_kvm_readiness.report_reboot_observer(
                serial_log, str(len(prefix)), "ready")
            self.assertEqual(report[-1], "KVM_GUEST_REBOOT_SAMPLE state=overflow")
            self.assertLess(len("\n".join(report)), 200)

            missing = pathlib.Path(temporary) / "missing-serial.log"
            report = ci_kvm_readiness.report_reboot_observer(missing, "0", "ready")
            self.assertEqual(report[-1], "KVM_GUEST_REBOOT_SAMPLE state=unavailable")
            self.assertNotIn(str(missing), "\n".join(report))

            serial_log.write_bytes(prefix + b"z" * (ci_kvm_readiness.MAX_REBOOT_SERIAL_RECORD + 1))
            report = ci_kvm_readiness.report_reboot_observer(
                serial_log, str(len(prefix)), "ready")
            self.assertEqual(report[-1], "KVM_GUEST_REBOOT_SAMPLE state=overflow")
            self.assertLess(len("\n".join(report)), 200)

    def test_cloud_init_failure_messages_are_bounded_redacted_and_stage_attributed(self):
        ssh_key = "A" * 48
        document = {
            "status": "error",
            "extended_status": "error",
            "errors": [
                "apt stage failed with safe failure wording",
                "aggregate-only error: safe aggregate wording",
                r'credential=\"credential-canary phrase\" token="token-canary" '
                r'password=pass-canary secret=secret-canary auth=\"auth-canary\"',
                'credential="prefix\\"embedded secret-tail-canary"',
                'credential="unclosed secret-unclosed-canary',
                'credential="prefix suffix-trailing-backslash-canary' + "\\",
                "fetch https://url-user:url-pass@example.invalid/path failed with "
                "Bearer bearer-canary",
                "-----BEGIN OPENSSH PRIVATE KEY-----\nprivate-key-canary-body\n"
                "-----END OPENSSH PRIVATE KEY-----",
                f"authorized ssh-rsa {ssh_key} ssh-key-canary-comment",
                "write failed at /home/guest-home-canary/workspace/config, "
                "/workspace/workspace-canary/build, /tmp/tmp-canary, /var/tmp/var-tmp-canary",
                "#cloud-config\nusers:\n  - name: config-user-canary\n"
                "    password: config-password-canary",
                '{"users":[{"name":"json-config-user-canary"}]}',
            ],
            "recoverable_errors": {"WARNING": ["recoverable warning retained"]},
            "init-local": {
                "errors": ["apt stage failed with safe failure wording"],
            },
            "modules-final": {
                "recoverable_errors": {"WARNING": ["recoverable warning retained"]},
            },
        }
        status_bytes = json.dumps(document).encode("utf-8")
        output = io.StringIO()
        original_loads = ci_cloud_init_status.json.loads
        loads = mock.Mock(wraps=original_loads)
        with (mock.patch.object(ci_cloud_init_status, "_read_status_command",
                                return_value=(0, status_bytes, "COMPLETE")) as read_status,
              mock.patch.object(ci_cloud_init_status.json, "loads", loads),
              contextlib.redirect_stdout(output)):
            self.assertEqual(ci_cloud_init_status.main([]), 42)
            self.assertEqual(loads.call_count, 1)
        read_status.assert_called_once_with()

        guest_output = output.getvalue()
        self.assertLessEqual(len(guest_output.encode("utf-8")),
                             ci_cloud_init_status.MAX_STATUS_OUTPUT)
        self.assertLessEqual(len(guest_output.splitlines()), 12)
        self.assertIn("safe failure wording", guest_output)
        self.assertIn("safe aggregate wording", guest_output)
        self.assertIn("recoverable warning retained", guest_output)
        records = [ci_cloud_init_status._status_message_diagnostic_is_safe(line)
                   for line in guest_output.splitlines()
                   if line.startswith(ci_cloud_init_status.CLOUD_INIT_MESSAGE_PREFIX)]
        self.assertEqual(len(records), 8)
        self.assertTrue(all(record is not None for record in records))
        safe_error = next(record for record in records
                          if record is not None and record["message"].startswith(
                              "apt stage failed"))
        self.assertEqual((safe_error["stage"], safe_error["kind"], safe_error["severity"]),
                         ("init-local", "errors", "unavailable"))
        aggregate = next(record for record in records
                         if record is not None and record["message"].startswith(
                             "aggregate-only error"))
        self.assertEqual(aggregate["stage"], "unattributed")
        recoverable = next(record for record in records
                           if record is not None and record["message"].startswith(
                               "recoverable warning"))
        self.assertEqual((recoverable["stage"], recoverable["kind"], recoverable["severity"]),
                         ("modules-final", "recoverable_errors", "warning"))

        canaries = (
            "credential-canary", "token-canary", "pass-canary", "secret-canary",
            "auth-canary", "secret-tail-canary", "secret-unclosed-canary",
            "suffix-trailing-backslash-canary",
            "url-user", "url-pass", "bearer-canary",
            "private-key-canary-body", ssh_key, "ssh-key-canary-comment",
            "guest-home-canary", "workspace-canary", "tmp-canary", "var-tmp-canary",
            "config-user-canary", "config-password-canary", "json-config-user-canary",
        )
        for canary in canaries:
            with self.subTest(canary=canary):
                self.assertNotIn(canary, guest_output)

        self.assertEqual(ci_cloud_init_status.classify_probe_result(
            42, guest_output.encode("utf-8")), "CLOUD_INIT_FAILED")
        literal_marker_text = ci_cloud_init_status.CLOUD_INIT_MESSAGE_PREFIX + json.dumps({
            "stage": "init", "kind": "errors", "severity": "unavailable",
            "message": "the message mentions CLOUD_INIT_DONE but is not a protocol line",
        })
        without_last_record = [
            line for line in guest_output.splitlines()
            if not line.startswith(ci_cloud_init_status.CLOUD_INIT_MESSAGE_PREFIX)
        ]
        without_last_record.append(literal_marker_text)
        self.assertEqual(ci_cloud_init_status.classify_probe_result(
            42, ("\n".join(without_last_record) + "\n").encode("utf-8")),
            "CLOUD_INIT_FAILED")
        host_projection = unit.STAGE_REPORTING.sanitize_output(guest_output, limit=8192)
        self.assertIn("safe failure wording", host_projection)
        for canary in canaries:
            self.assertNotIn(canary, host_projection)
        escaped_credential = 'credential="prefix\\"embedded secret-tail-canary"'
        self.assertNotIn("secret-tail-canary",
                         unit.STAGE_REPORTING.sanitize_output(escaped_credential))
        embedded_credential = (
            'setup failed password="prefix\\"embedded secret-tail-canary"; retrying')
        host_safe = unit.STAGE_REPORTING.sanitize_output(embedded_credential)
        self.assertNotIn("secret-tail-canary", host_safe)
        self.assertIn("retrying", host_safe)
        trailing_backslash_credential = (
            'setup failed password="prefix suffix-trailing-backslash-canary' + "\\")
        trailing_backslash_safe = unit.STAGE_REPORTING.sanitize_output(
            trailing_backslash_credential)
        self.assertNotIn("suffix-trailing-backslash-canary", trailing_backslash_safe)

        for escaped, canary in (
                ('credential="prefix\\"odd-escape-canary"', "odd-escape-canary"),
                ('credential="prefix\\\\" after even-escape-suffix', None)):
            with self.subTest(escaped=escaped):
                safe = ci_cloud_init_status._sanitize_cloud_init_message(escaped)
                self.assertIsNotNone(safe)
                if canary is not None:
                    self.assertNotIn(canary, safe)
                else:
                    self.assertIn("even-escape-suffix", safe)
        combined_escaped_unclosed = (
            'failure credential="prefix\\"embedded escaped-tail-canary"; '
            'token="unterminated unclosed-tail-canary')
        combined_safe = ci_cloud_init_status._sanitize_cloud_init_message(
            combined_escaped_unclosed)
        self.assertIsNotNone(combined_safe)
        self.assertNotIn("escaped-tail-canary", combined_safe)
        self.assertNotIn("unclosed-tail-canary", combined_safe)

        running = {
            "status": "running", "extended_status": "running",
            "errors": [], "recoverable_errors": {},
            "init": {"errors": ["stage-only diagnostic must not emit while running"]},
        }
        running_output = io.StringIO()
        with (mock.patch.object(ci_cloud_init_status, "_read_status_command",
                                return_value=(0, json.dumps(running).encode(), "COMPLETE")),
              contextlib.redirect_stdout(running_output)):
            self.assertEqual(ci_cloud_init_status.main([]), 10)
        self.assertIn("CLOUD_INIT_RUNNING\n", running_output.getvalue())
        self.assertNotIn(ci_cloud_init_status.CLOUD_INIT_MESSAGE_PREFIX,
                         running_output.getvalue())

        many = {
            "status": "error", "extended_status": "error", "errors": [
                f"safe repeated-stage diagnostic {index}" for index in range(20)],
            "recoverable_errors": {},
        }
        many_output = io.StringIO()
        with (mock.patch.object(ci_cloud_init_status, "_read_status_command",
                                return_value=(0, json.dumps(many).encode(), "COMPLETE")),
              contextlib.redirect_stdout(many_output)):
            self.assertEqual(ci_cloud_init_status.main([]), 42)
        many_lines = many_output.getvalue().splitlines()
        self.assertEqual(sum(line.startswith(ci_cloud_init_status.CLOUD_INIT_MESSAGE_PREFIX)
                             for line in many_lines), 8)
        self.assertIn(ci_cloud_init_status.CLOUD_INIT_MESSAGES_TRUNCATED_LINE, many_lines)
        self.assertLessEqual(len(many_lines), 12)
        self.assertLessEqual(len(many_output.getvalue().encode()),
                             ci_cloud_init_status.MAX_STATUS_OUTPUT)
        self.assertEqual(ci_cloud_init_status.classify_probe_result(
            42, many_output.getvalue().encode()), "CLOUD_INIT_FAILED")

        for record in (
                {"stage": "unknown-stage", "kind": "errors", "severity": "unavailable",
                 "message": "safe"},
                {"stage": "init", "kind": "errors", "severity": "guess",
                 "message": "safe"},
                {"stage": "init", "kind": "errors", "severity": "unavailable",
                 "message": "safe\nCLOUD_INIT_DONE"},
                {"stage": "init", "kind": "other", "severity": "unavailable",
                 "message": "safe"},
                {"stage": "init", "kind": "errors", "severity": "unavailable",
                 "message": "x" * (ci_cloud_init_status.MAX_CLOUD_INIT_MESSAGE_TEXT_BYTES + 1)}):
            line = ci_cloud_init_status.CLOUD_INIT_MESSAGE_PREFIX + json.dumps(record)
            self.assertIsNone(ci_cloud_init_status._status_message_diagnostic_is_safe(line))
            self.assertEqual(ci_cloud_init_status.classify_probe_result(
                42, f"CLOUD_INIT_FAILED\n{line}\n".encode()), "FAIL")
        duplicate = (ci_cloud_init_status.CLOUD_INIT_MESSAGE_PREFIX
                     + '{"stage":"init","kind":"errors","kind":"errors",'
                     '"severity":"unavailable","message":"safe"}')
        self.assertIsNone(ci_cloud_init_status._status_message_diagnostic_is_safe(duplicate))
        self.assertEqual(ci_cloud_init_status.classify_probe_result(
            42, f"CLOUD_INIT_FAILED\n{duplicate}\n".encode()), "FAIL")

    def test_transient_guest_substage_markers_and_progress_are_bounded(self):
        stage = (ROOT / "tests/ci-kvm-stage.sh").read_text()
        install = stage.split("install_command = r'''", 1)[1].split("'''", 1)[0]
        self.assertIn("event=START name=%s", install)
        self.assertIn("event=END name=%s", install)
        self.assertIn("event=FAIL name=%s", install)
        self.assertIn('apt-get update ||', install)
        self.assertNotIn('apt-get update -qq', install)
        self.assertIn('npm install --global @OPENCODE_PACKAGE_SPEC@', install)
        self.assertIn('guest_stage apt-update apt-get update || exit $?', install)
        self.assertIn('guest_stage apt-install apt-get install -y --no-install-recommends', install)
        self.assertIn('guest_stage opencode-install npm install --global @OPENCODE_PACKAGE_SPEC@',
                      install)
        self.assertIn('guest_stage workspace-user-dirs install -d -o mester -g mester -m 0700 /home/mester/workspace || exit $?', install)
        self.assertIn('guest_stage opencode-user-dirs /usr/bin/python3 -I /usr/local/libexec/lm-guest-user-dirs.py prepare-opencode 1000 || exit $?', install)
        self.assertIn("printf 'KVM_GUEST_PROVISION_FAIL stage=%s exit=%s\\n' \"$stage\" \"$rc\"", install)
        self.assertNotIn('storage_report apt-update-failed', install)
        self.assertNotIn('storage_report apt-install-failed', install)
        self.assertNotIn('storage_report opencode-install-failed', install)
        self.assertIn('next_progress=$((now + 15))', stage)
        self.assertIn('next_serial_tail=$((now + 30))', stage)
        self.assertIn('KVM_PROGRESS phase=%s', stage)
        start = install.index('event=START name=%s')
        end = install.index('event=END name=%s')
        fail = install.index('event=FAIL name=%s')
        self.assertLess(start, end)
        self.assertLess(start, fail)
        self.assertIn('if (( rc != 0 )); then', install)
        self.assertLess(install.index('if (( rc != 0 )); then'), end)
        function = install[install.index('guest_stage() {'):
                           install.index('\nstorage_report before-packages')]
        failed = subprocess.run(
            ["bash", "-c", 'set -Eeuo pipefail\n'
             'storage_report() { printf "storage %s\\n" "$1"; }\n'
             + function + '\ncurrent_provision_stage=""\n'
             'guest_stage simulated-failure false || exit $?'],
            check=False, capture_output=True, text=True, timeout=5,
        )
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn('event=START name=simulated-failure', failed.stdout)
        self.assertIn('event=FAIL name=simulated-failure', failed.stderr)
        self.assertNotIn('event=END name=simulated-failure', failed.stdout)
        self.assertEqual(failed.stderr.count('event=FAIL name=simulated-failure'), 1)
        self.assertEqual(failed.stderr.count('KVM_GUEST_PROVISION_FAIL stage=simulated-failure'), 1)
        self.assertEqual(failed.stdout.count('storage simulated-failure-failed'), 1)

    def test_preflight_refuses_existing_fixed_path_account_group_and_install(self):
        sha = "a" * 40
        with tempfile.TemporaryDirectory() as temp:
            base = pathlib.Path(temp)
            install_parent = base / "v3"
            with mock.patch.dict(os.environ, {"GITHUB_SHA": sha}):
                with self.assertRaisesRegex(RuntimeError, "pre-existing fixed system VM path"):
                    (base / "collision").touch()
                    unit.fixed_name_preflight(paths=(str(base / "collision"),), users=(), groups=(),
                                              install_parent=install_parent)
                with mock.patch.object(unit.pwd, "getpwnam", side_effect=KeyError), \
                     mock.patch.object(unit.grp, "getgrnam", side_effect=KeyError):
                    (install_parent / sha).mkdir(parents=True)
                    with self.assertRaisesRegex(RuntimeError, "pre-existing pinned install"):
                        unit.fixed_name_preflight(paths=(), users=(), groups=(),
                                                  install_parent=install_parent)

    def test_default_install_preflight_uses_the_selected_ci_prefix(self):
        sha = "f" * 40
        with tempfile.TemporaryDirectory() as temporary, mock.patch.dict(os.environ, {
                "GITHUB_SHA": sha, "RUNNER_TEMP": temporary,
                "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1",
        }), mock.patch.object(unit, "CI_INSTALL_PREFIX", pathlib.Path(temporary) / "ci-prefix"), \
                mock.patch.object(unit, "CI_INSTALL_PARENT", pathlib.Path(temporary) / "ci-prefix/v3"):
            target = unit.CI_INSTALL_PARENT / sha
            target.mkdir(parents=True)
            with self.assertRaisesRegex(RuntimeError, "preserving pre-existing pinned install"):
                unit.fixed_name_preflight(paths=(), users=(), groups=())

    def test_preflight_preserves_preexisting_fixed_service_identity(self):
        with tempfile.TemporaryDirectory() as temp, mock.patch.dict(
                os.environ, {"GITHUB_SHA": "b" * 40}), \
                mock.patch.object(unit.pwd, "getpwnam", return_value=object()), \
                mock.patch.object(unit.grp, "getgrnam", side_effect=KeyError), \
                self.assertRaisesRegex(RuntimeError, "pre-existing fixed system VM user"):
            unit.fixed_name_preflight(paths=(), users=("lm-vm",), groups=(),
                                      install_parent=pathlib.Path(temp))

    def test_sudoers_preflight_uses_root_lstat_and_absence_is_the_only_allow(self):
        dest = unit.PROTECTED_PREFLIGHT_PATH
        with tempfile.TemporaryDirectory() as temp, mock.patch.dict(os.environ, {
                "GITHUB_SHA": "c" * 40, "RUNNER_TEMP": temp,
                "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1",
        }), mock.patch.object(unit, "_run_system_unit_helper", return_value=SimpleNamespace(
                returncode=3, stdout="", stderr="")) as run:
            unit.fixed_name_preflight(paths=(dest,), users=(), groups=(),
                                      install_parent=pathlib.Path(temp) / "v3")
        run.assert_called_once_with("path-lstat", {"path": dest}, timeout=10)

        # lstat succeeds for any directory entry, including a symlink; status 0
        # must always preserve it rather than treating it as absent.
        present = {"mode": stat.S_IFREG | 0o644, "uid": 0, "gid": 0,
                   "nlink": 1, "size": 1, "device": 1, "inode": 1}
        for code, stdout, message in (
                (0, json.dumps(present), "pre-existing fixed system VM path"),
                (2, "", "unable to safely inspect fixed system VM path"),
                (127, "", "unable to safely inspect fixed system VM path")):
            with tempfile.TemporaryDirectory() as temp, mock.patch.dict(os.environ, {
                    "GITHUB_SHA": "c" * 40, "RUNNER_TEMP": temp,
                    "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1",
            }), mock.patch.object(unit, "_run_system_unit_helper", return_value=SimpleNamespace(
                    returncode=code, stdout=stdout, stderr="")), \
                    self.assertRaisesRegex(RuntimeError, message):
                unit.fixed_name_preflight(paths=(dest,), users=(), groups=(),
                                          install_parent=pathlib.Path(temp) / "v3")

    def test_preflight_other_paths_still_use_unprivileged_path_checks(self):
        original_exists = pathlib.Path.exists
        original_is_symlink = pathlib.Path.is_symlink
        with tempfile.TemporaryDirectory() as temp, mock.patch.dict(os.environ, {
                "GITHUB_SHA": "d" * 40, "RUNNER_TEMP": temp,
                "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1",
        }), mock.patch.object(pathlib.Path, "exists", autospec=True,
                              side_effect=original_exists) as exists, \
                mock.patch.object(pathlib.Path, "is_symlink", autospec=True,
                                  side_effect=original_is_symlink) as is_symlink, \
                mock.patch.object(unit.subprocess, "run") as run:
            ordinary = pathlib.Path(temp) / "ordinary"
            unit.fixed_name_preflight(paths=(str(ordinary),),
                                      users=(), groups=(),
                                      install_parent=pathlib.Path(temp) / "v3")
            run.assert_not_called()
            exists.assert_any_call(ordinary)
            is_symlink.assert_any_call(ordinary)

    def test_shared_protected_path_helpers_use_bounded_fixed_root_probes(self):
        path = pathlib.Path("/etc/sudoers.d/protected-test")
        second = pathlib.Path("/run/little-mester-vm-profile/test")
        metadata = {"mode": stat.S_IFREG | 0o440, "uid": 0, "gid": 0,
                    "nlink": 1, "size": 7, "device": 1, "inode": 2}
        with mock.patch.object(unit, "_run_system_unit_helper", return_value=SimpleNamespace(
                returncode=0, stdout=json.dumps(metadata).encode(), stderr=b"")) as run:
            self.assertEqual(unit.protected_path_lstat(path), metadata)
        run.assert_called_once_with("path-lstat", {"path": str(path)}, timeout=10)

        batch = {str(path): metadata, str(second): None}
        with mock.patch.object(unit, "_run_system_unit_helper", return_value=SimpleNamespace(
                returncode=0, stdout=json.dumps(batch).encode(), stderr=b"")) as run:
            self.assertEqual(unit.protected_paths_lstat([path, second]), batch)
        run.assert_called_once_with(
            "paths-lstat", {"paths": [str(path), str(second)]}, timeout=10)
        with mock.patch.object(unit, "_run_system_unit_helper", return_value=SimpleNamespace(
                returncode=0, stdout=b"{}", stderr=b"")):
            with self.assertRaisesRegex(RuntimeError, "unsupported path set"):
                unit.protected_paths_lstat([path])
        with self.assertRaisesRegex(RuntimeError, "duplicated"):
            unit.protected_paths_lstat([path, path])
        with self.assertRaisesRegex(RuntimeError, "oversized"):
            unit.protected_paths_lstat([path] * 65)

        with mock.patch.object(unit, "_run_system_unit_helper", return_value=SimpleNamespace(
                returncode=0, stdout=b"raw\x00bytes", stderr=b"")) as run:
            self.assertEqual(unit.protected_file_bytes(path, limit=32), b"raw\x00bytes")
        run.assert_called_once_with(
            "protected-read", {"path": str(path), "limit": 32}, timeout=10)
        with mock.patch.object(unit, "_run_system_unit_helper", return_value=SimpleNamespace(
                returncode=0, stdout=b"receipt", stderr=b"")) as run:
            self.assertEqual(unit.protected_file_bytes(path, limit=4 * 1024 * 1024),
                             b"receipt")
        run.assert_called_once_with(
            "protected-read", {"path": str(path), "limit": 4 * 1024 * 1024}, timeout=10)
        identities = {
            str(path): {
                "device": 1, "inode": 2, "uid": 0, "gid": 0, "mode": 0o644,
                "nlink": 1, "size": 7,
                "sha256": hashlib.sha256(b"receipt").hexdigest(),
            },
        }
        with mock.patch.object(unit, "_run_system_unit_helper", return_value=SimpleNamespace(
                returncode=0, stdout=json.dumps(identities).encode(), stderr=b"")) as run:
            self.assertEqual(
                unit.protected_file_identities([path], limit=32), identities)
        run.assert_called_once_with(
            "protected-identities", {"paths": [str(path)], "limit": 32}, timeout=10)
        with mock.patch.object(unit, "_run_system_unit_helper", return_value=SimpleNamespace(
                returncode=0, stdout=json.dumps({}).encode(), stderr=b"")):
            with self.assertRaisesRegex(RuntimeError, "unsupported path set"):
                unit.protected_file_identities([path])
        with self.assertRaises(RuntimeError):
            unit.protected_file_bytes(path, limit=4 * 1024 * 1024 + 1)
        with tempfile.TemporaryDirectory(prefix="protected-identities-") as temporary:
            root = pathlib.Path(temporary)
            first, second = root / "first.unit", root / "second.unit"
            first.write_bytes(b"[Unit]\n")
            second.write_bytes(b"[Service]\n")
            first.chmod(0o644)
            second.chmod(0o644)
            actual = unit.SYSTEM_UNIT_HELPER.protected_file_identities(
                [str(first), str(second)], limit=64)
            self.assertEqual(actual[str(first)]["sha256"],
                             hashlib.sha256(first.read_bytes()).hexdigest())
            self.assertEqual(actual[str(second)]["sha256"],
                             hashlib.sha256(second.read_bytes()).hexdigest())
            self.assertEqual(actual[str(first)]["mode"], 0o644)
        helper_source = pathlib.Path(unit.SYSTEM_UNIT_HELPER.__file__).read_text()
        self.assertIn("os.O_NOFOLLOW", helper_source)
        self.assertIn("os.O_NONBLOCK", helper_source)
        self.assertIn("os.O_EXCL", helper_source)
        self.assertIn("info.st_nlink != 1", helper_source)

        with mock.patch.object(unit, "_run_system_unit_helper", return_value=SimpleNamespace(
                returncode=3, stdout=b"", stderr=b"")):
            self.assertIsNone(unit.protected_path_lstat(path))
        with mock.patch.object(unit, "_run_system_unit_helper", return_value=SimpleNamespace(
                returncode=1, stdout=b"", stderr=b"protected read refused")), \
                self.assertRaisesRegex(RuntimeError, "privileged bounded read failed"):
            unit.protected_file_bytes(path, limit=32)

    def test_system_unit_helper_setup_and_operation_share_one_timeout_budget(self):
        clock = [0.0]
        helper_path = pathlib.Path("/run/lm-ci-system-unit-helper.test.py")
        calls = []

        def helper_path_with_delay(*, deadline):
            self.assertEqual(deadline, 10.0)
            clock[0] = 8.0
            return helper_path

        def run(argv, **kwargs):
            calls.append((argv, kwargs))
            return subprocess.CompletedProcess(argv, 0, b"{}", b"")

        with (mock.patch.object(unit.time, "monotonic", side_effect=lambda: clock[0]),
              mock.patch.object(unit, "_system_unit_helper_path",
                                side_effect=helper_path_with_delay) as prepare,
              mock.patch.object(unit.subprocess, "run", side_effect=run)):
            result = unit._run_system_unit_helper(
                "protected-identities", {"paths": ["/etc/example"], "limit": 32},
                timeout=10)

        self.assertEqual(result.returncode, 0)
        prepare.assert_called_once_with(deadline=10.0)
        self.assertEqual(calls[0][1]["timeout"], 2.0)
        self.assertIn(str(helper_path), calls[0][0])

    def test_system_unit_helper_recomputes_budget_after_request_serialization(self):
        clock = [0.0]
        helper_path = pathlib.Path("/run/lm-ci-system-unit-helper.test.py")
        calls = []
        original_dumps = json.dumps

        def serialize(*args, **kwargs):
            payload = original_dumps(*args, **kwargs)
            clock[0] = 9.5
            return payload

        with (mock.patch.object(unit.time, "monotonic", side_effect=lambda: clock[0]),
              mock.patch.object(unit, "_system_unit_helper_path", return_value=helper_path),
              mock.patch.object(unit.json, "dumps", side_effect=serialize),
              mock.patch.object(
                  unit.subprocess, "run",
                  side_effect=lambda argv, **kwargs:
                  calls.append((argv, kwargs)) or subprocess.CompletedProcess(
                      argv, 0, b"{}", b""))):
            unit._run_system_unit_helper(
                "protected-identities", {"paths": ["/etc/example"]}, timeout=10)
        self.assertEqual(calls[0][1]["timeout"], 0.5)

    def test_failed_helper_install_cleanup_uses_only_the_original_deadline(self):
        with tempfile.TemporaryDirectory(prefix="system-unit-helper-budget-") as temporary:
            source = pathlib.Path(temporary) / "helper.py"
            source.write_bytes(b"helper source\n")
            source.chmod(0o644)
            clock = [0.0]
            calls = []
            real_lstat = os.lstat

            def run(argv, **kwargs):
                calls.append((argv, kwargs))
                if "/usr/bin/install" in argv:
                    clock[0] += 2.0
                elif "/usr/bin/stat" in argv:
                    clock[0] += 2.0
                    return subprocess.CompletedProcess(
                        argv, 0, "0:0:555:1:regular file\n", "")
                return subprocess.CompletedProcess(argv, 0, "", "")

            run_info = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)
            original_installed = unit._SYSTEM_UNIT_HELPER_INSTALLED
            try:
                unit._SYSTEM_UNIT_HELPER_INSTALLED = None
                with (mock.patch.object(unit, "_SYSTEM_UNIT_HELPER_SOURCE", source),
                      mock.patch.object(unit.os, "lstat",
                                        side_effect=lambda path:
                                        run_info if str(path) == "/run"
                                        else real_lstat(path)),
                      mock.patch.object(unit.time, "monotonic",
                                        side_effect=lambda: clock[0]),
                      mock.patch.object(unit.subprocess, "run", side_effect=run),
                      mock.patch.object(unit.atexit, "register"),
                      self.assertRaises(subprocess.TimeoutExpired)):
                    unit._system_unit_helper_path(deadline=5.0)
            finally:
                unit._SYSTEM_UNIT_HELPER_INSTALLED = original_installed
        self.assertEqual([argv[2] for argv, _kwargs in calls], [
            "/usr/bin/install", "/usr/bin/stat", "/usr/bin/unlink"])
        self.assertEqual(calls[-1][1]["timeout"], 1.0)
        self.assertLessEqual(calls[-1][1]["timeout"], 5.0 - clock[0])

    def test_failed_or_timed_out_install_attempt_still_gets_bounded_unlink(self):
        with tempfile.TemporaryDirectory(prefix="system-unit-helper-install-failure-") as temporary:
            source = pathlib.Path(temporary) / "helper.py"
            source.write_bytes(b"helper source\n")
            source.chmod(0o644)
            run_info = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)
            real_lstat = os.lstat
            original_installed = unit._SYSTEM_UNIT_HELPER_INSTALLED
            try:
                for mode in ("nonzero", "timeout"):
                    clock = [0.0]
                    calls = []

                    def run(argv, **kwargs):
                        calls.append((argv, kwargs))
                        if argv[2] == "/usr/bin/install":
                            clock[0] = 9.0
                            if mode == "timeout":
                                raise subprocess.TimeoutExpired(argv, kwargs["timeout"])
                            return subprocess.CompletedProcess(argv, 1, b"", b"failed")
                        return subprocess.CompletedProcess(argv, 0, b"", b"")

                    unit._SYSTEM_UNIT_HELPER_INSTALLED = None
                    with (self.subTest(mode=mode),
                          mock.patch.object(unit, "_SYSTEM_UNIT_HELPER_SOURCE", source),
                          mock.patch.object(unit.os, "lstat",
                                            side_effect=lambda path:
                                            run_info if str(path) == "/run"
                                            else real_lstat(path)),
                          mock.patch.object(unit.time, "monotonic",
                                            side_effect=lambda: clock[0]),
                          mock.patch.object(unit.subprocess, "run", side_effect=run),
                          self.assertRaises((RuntimeError, subprocess.TimeoutExpired))):
                        unit._system_unit_helper_path(deadline=10.0)
                    self.assertEqual([argv[2] for argv, _kwargs in calls], [
                        "/usr/bin/install", "/usr/bin/unlink"])
                    self.assertEqual(calls[0][1]["timeout"], 9.0)
                    self.assertEqual(calls[1][1]["timeout"], 1.0)
            finally:
                unit._SYSTEM_UNIT_HELPER_INSTALLED = original_installed

    def test_profile_control_install_reuses_exact_asset_and_sudoers_verification(self):
        sha = "e" * 40
        assets = unit.PROFILE_CONTROL_INSTALL_ASSETS
        singleton_assets = unit.PINNED_INSTALL_ASSETS
        self.assertEqual(
            assets["/usr/libexec/little-mester-vm/profile-control-core.py"],
            ("lib/vm/profile-control-core.py", 0o644))
        self.assertNotIn("/usr/lib/little-mester-vm/profile-control-core.py", assets)
        self.assertEqual(
            singleton_assets["/usr/lib/little-mester-vm/profile-control-core.py"],
            ("lib/vm/profile-control-core.py", 0o644))
        payloads = {destination: f"pinned:{source}".encode()
                    for destination, (source, _mode) in assets.items()}

        def inspect(path):
            mode = assets[str(path)][1]
            return {"mode": stat.S_IFREG | mode, "uid": 0, "gid": 0,
                    "nlink": 1, "size": len(payloads[str(path)]),
                    "device": 1, "inode": 2}

        with mock.patch.object(unit, "protected_path_lstat", side_effect=inspect) as lstat, \
                mock.patch.object(unit, "protected_file_bytes",
                                  side_effect=lambda path, *, limit: payloads[str(path)]) as read, \
                mock.patch.object(unit, "git_object_bytes",
                                  side_effect=lambda _sha, source: f"pinned:{source}".encode()) as git, \
                mock.patch.object(unit, "verify_sudoers_file") as sudoers:
            unit.verify_profile_control_assets(sha)
        self.assertEqual(lstat.call_count, len(assets))
        self.assertEqual(read.call_count, len(assets))
        self.assertEqual(git.call_count, len(assets))
        sudoers.assert_called_once_with("/etc/sudoers.d/little-mester-vm-profile-control")

    def test_candidate_install_command_is_shared_and_timeout_is_parameterized(self):
        sha = "f" * 40
        expected = [str(unit.REPO / "tools/vm-owner-acceptance"), "--install", "--sha", sha,
                    "--prefix", str(unit.CI_INSTALL_PREFIX), "--repo", str(unit.REPO)]
        completed = SimpleNamespace(returncode=0)
        runner = mock.Mock(return_value=completed)
        self.assertIs(unit.install_pinned_candidate(sha, timeout=180,
                                                   command_runner=runner), completed)
        runner.assert_called_once_with(expected, timeout=180)
        with self.assertRaisesRegex(RuntimeError, "full exact commit SHA"):
            unit.install_pinned_candidate("not-a-sha", command_runner=runner)

    def test_workspace_services_install_uses_preflight_scope_without_kvm(self):
        sha = "e" * 40
        expected = [str(unit.REPO / "tools/vm-owner-acceptance"), "--install", "--sha", sha,
                    "--prefix", str(unit.CI_INSTALL_PREFIX), "--repo", str(unit.REPO),
                    "--workspace-services-only"]
        runner = mock.Mock(return_value=SimpleNamespace(returncode=0))
        unit.install_pinned_candidate(sha, workspace_services_only=True,
                                      command_runner=runner)
        runner.assert_called_once_with(expected, timeout=120)

    def test_sudoers_bytes_use_only_the_fixed_read_only_sudo_cat(self):
        payload = (b"%lm-vm-control ALL=(root) NOPASSWD: /usr/bin/systemctl stop "
                   b"little-mester-vm.service little-mester-vm-proxy.service "
                   b"little-mester-vm-workspace.service little-mester-vm-metrics.service\n")
        with mock.patch.object(unit.subprocess, "run", return_value=SimpleNamespace(
                returncode=0, stdout=payload)) as run:
            self.assertEqual(unit.installed_asset_bytes("/etc/sudoers.d/little-mester-vm"),
                             payload)
        run.assert_called_once_with([
            "/usr/bin/sudo", "-n", "/usr/bin/cat", "--", "/etc/sudoers.d/little-mester-vm"],
            stdin=unit.subprocess.DEVNULL, capture_output=True, check=False)
        with tempfile.TemporaryDirectory() as temp, mock.patch.object(unit, "run") as run:
            ordinary = pathlib.Path(temp) / "unit.service"
            ordinary.write_bytes(b"[Service]\n")
            self.assertEqual(unit.installed_asset_bytes(str(ordinary)), b"[Service]\n")
            run.assert_not_called()

    def test_proxy_unit_is_required_and_installed_bytes_and_metadata_must_match(self):
        proxy_dest = "/etc/systemd/system/little-mester-vm-proxy.service"
        self.assertEqual(unit.PINNED_INSTALL_ASSETS.get(proxy_dest),
                         ("systemd/little-mester-vm-proxy.service", 0o644))
        with tempfile.TemporaryDirectory() as temp:
            destination = pathlib.Path(temp) / "installed-proxy.service"
            payload = b"[Unit]\nDescription=pinned proxy\n"
            destination.write_bytes(payload)
            root_info = SimpleNamespace(st_mode=0o100644, st_uid=0)
            expected = {str(destination): ("systemd/little-mester-vm-proxy.service", 0o644)}
            with mock.patch.dict(unit.PINNED_INSTALL_ASSETS, expected, clear=True), \
                 mock.patch.dict(os.environ, {"GITHUB_SHA": "a" * 40}), \
                 mock.patch.object(unit.os, "lstat", return_value=root_info), \
                 mock.patch.object(unit, "installed_asset_bytes", return_value=payload), \
                 mock.patch.object(unit, "git_object_bytes", return_value=payload) as git_bytes, \
                 mock.patch.object(unit, "run") as run:
                unit.verify_installed_files()
                git_bytes.assert_called_once_with("a" * 40, "systemd/little-mester-vm-proxy.service")
                run.assert_called_once_with([
                    "/usr/bin/sudo", "-n", "/usr/sbin/visudo", "-cf",
                    "/etc/sudoers.d/little-mester-vm"])
                destination.write_bytes(b"[Unit]\nDescription=changed proxy\n")
                with mock.patch.object(unit, "installed_asset_bytes", return_value=destination.read_bytes()):
                    git_bytes.reset_mock()
                    git_bytes.return_value = payload
                    with self.assertRaisesRegex(RuntimeError, "installed production asset bytes differ"):
                        unit.verify_installed_files()
                with mock.patch.object(unit.os, "lstat",
                                       return_value=SimpleNamespace(st_mode=0o100600, st_uid=0)), \
                     self.assertRaisesRegex(RuntimeError, "installed production asset metadata mismatch"):
                    unit.verify_installed_files()

    def test_sudoers_compare_to_git_object_without_reading_candidate_file(self):
        dest = "/etc/sudoers.d/little-mester-vm"
        payload = b"%lm-vm-control ALL=(root) NOPASSWD: /usr/bin/systemctl stop\xff\n"
        with tempfile.TemporaryDirectory() as temp:
            candidate = pathlib.Path(temp) / "sudoers/little-mester-vm"
            candidate.parent.mkdir(parents=True)
            candidate.write_bytes(b"mutable candidate bytes")
            original_read_bytes = pathlib.Path.read_bytes

            def guarded_read_bytes(path):
                if path == candidate:
                    raise PermissionError("candidate sudoers is unreadable")
                return original_read_bytes(path)

            with mock.patch.dict(unit.PINNED_INSTALL_ASSETS, {
                    dest: ("sudoers/little-mester-vm", 0o440)}, clear=True), \
                 mock.patch.dict(os.environ, {"GITHUB_SHA": "b" * 40}), \
                 mock.patch.object(unit.subprocess, "run", return_value=SimpleNamespace(
                     returncode=0, stdout=b"8120:0\n")) as metadata_run, \
                 mock.patch.object(pathlib.Path, "read_bytes", guarded_read_bytes), \
                 mock.patch.object(unit, "installed_asset_bytes", return_value=payload) as installed_bytes, \
                 mock.patch.object(unit, "git_object_bytes", return_value=payload) as git_bytes, \
                 mock.patch.object(unit, "run"):
                unit.verify_installed_files()
            metadata_run.assert_called_once_with([
                "/usr/bin/sudo", "-n", "/usr/bin/stat", "--format=%f:%u", "--", dest],
                stdin=unit.subprocess.DEVNULL, capture_output=True, check=False)
            installed_bytes.assert_called_once_with(dest)
            git_bytes.assert_called_once_with("b" * 40, "sudoers/little-mester-vm")

    def test_sudoers_privileged_metadata_parsing_and_policy_refusal(self):
        dest = "/etc/sudoers.d/little-mester-vm"
        command = ["/usr/bin/sudo", "-n", "/usr/bin/stat", "--format=%f:%u", "--", dest]
        with mock.patch.object(unit.subprocess, "run", return_value=SimpleNamespace(
                returncode=0, stdout=b"8120:0\n")) as run:
            self.assertEqual(unit.installed_asset_metadata(dest), (0o100440, 0))
        run.assert_called_once_with(command, stdin=unit.subprocess.DEVNULL,
                                    capture_output=True, check=False)

        for metadata in (b"8180:0\n", b"8120:1\n"):
            with mock.patch.dict(unit.PINNED_INSTALL_ASSETS, {
                    dest: ("sudoers/little-mester-vm", 0o440)}, clear=True), \
                 mock.patch.dict(os.environ, {"GITHUB_SHA": "c" * 40}), \
                 mock.patch.object(unit.subprocess, "run", return_value=SimpleNamespace(
                     returncode=0, stdout=metadata)), \
                 self.assertRaisesRegex(RuntimeError, "installed production asset metadata mismatch"):
                unit.verify_installed_files()

        for malformed in (b"8120:0", b"8120:x\n", b"not-metadata\n"):
            with mock.patch.object(unit.subprocess, "run", return_value=SimpleNamespace(
                    returncode=0, stdout=malformed)), \
                 self.assertRaisesRegex(RuntimeError, "invalid privileged installed asset metadata"):
                unit.installed_asset_metadata(dest)

    def test_fixed_acceptance_does_not_retain_a_host_ssh_or_root_service_route(self):
        source = (ROOT / "lib/vm/system-acceptance.py").read_text()
        self.assertIn("fixed-singleton acceptance is retired", source)
        self.assertNotIn('pathlib.Path("/etc/little-mester-vm/control_ed25519")', source)
        self.assertNotIn('pathlib.Path("/etc/little-mester-vm/known_hosts")', source)
        self.assertFalse(hasattr(system_acceptance, "_guest_ssh"))

    def test_fixed_system_acceptance_refuses_without_starting_or_stopping_services(self):
        source = SCRIPT.read_text()
        self.assertNotIn("--system-acceptance", source)
        self.assertNotIn("--system-vm", source)
        with self.assertRaisesRegex(
                system_acceptance.AcceptanceError, "fixed-singleton acceptance is retired"):
            system_acceptance.accept(pathlib.Path("/unused"))
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        self.assertNotIn("production-systemd-vm-acceptance", workflow)
        self.assertIn("vm-profile-integration:", workflow)

    def test_git_object_fetch_uses_exact_sha_path_and_raw_bytes(self):
        sha = "c" * 40
        payload = b"\xff\x00raw\n"
        completed = SimpleNamespace(returncode=0, stdout=payload, stderr=b"")
        with mock.patch.object(unit.subprocess, "run", return_value=completed) as run:
            self.assertEqual(unit.git_object_bytes(sha, "sudoers/little-mester-vm"), payload)
        run.assert_called_once_with([
            "/usr/bin/git", "-C", str(unit.REPO), "show",
            f"{sha}:sudoers/little-mester-vm"], stdin=unit.subprocess.DEVNULL,
            capture_output=True, check=False)
        run.reset_mock()
        with self.assertRaisesRegex(RuntimeError, "full exact commit SHA"):
            unit.git_object_bytes("not-a-sha", "sudoers/little-mester-vm")
        with self.assertRaisesRegex(RuntimeError, "untrusted pinned source path"):
            unit.git_object_bytes(sha, "../mutable-candidate")
        run.assert_not_called()

    def test_system_manager_starting_state_is_not_a_preflight_gate(self):
        completed = SimpleNamespace(returncode=0, stdout=b"257\n")
        with mock.patch.object(probe.shutil, "which", return_value="/usr/bin/tool"), \
             mock.patch.object(probe.subprocess, "run", side_effect=[completed,
                                                                         SimpleNamespace(returncode=0)]) as run:
            available, reasons = probe.systemd_preflight()
        self.assertTrue(available)
        self.assertEqual(reasons, [])
        self.assertEqual(run.call_args_list[0].args[0],
                         ["systemctl", "show", "--property=Version", "--value"])

        with mock.patch.object(unit.pathlib.Path, "is_file", return_value=True), \
             mock.patch.object(unit.subprocess, "run", side_effect=[
                 SimpleNamespace(returncode=0, stdout="257\n"),
                  SimpleNamespace(returncode=0)]):
            unit.production_host_preflight()

    def test_nonresponsive_system_manager_rejects_before_install(self):
        with mock.patch.object(unit, "production_host_preflight") as preflight, \
             mock.patch.object(unit, "run") as run, \
             mock.patch.object(unit.sys, "argv", [str(SCRIPT)]):
            self.assertEqual(unit.main(), 2)
        preflight.assert_not_called()
        run.assert_not_called()

    def test_shared_probe_separates_system_manager_and_noninteractive_sudo_failures(self):
        def completed(code, output=b""):
            return SimpleNamespace(returncode=code, stdout=output)

        with mock.patch.object(probe.shutil, "which", return_value="/usr/bin/tool"), \
             mock.patch.object(probe.subprocess, "run", side_effect=[completed(1, b""),
                                                                         completed(0)]) as run:
            available, reasons = probe.systemd_preflight()
        self.assertFalse(available)
        self.assertEqual(reasons, ["system-manager(scope=system,reason=command-failed,exit=1)"])
        self.assertEqual(run.call_args_list[0].args[0],
                         ["systemctl", "show", "--property=Version", "--value"])
        self.assertNotIn("--user", run.call_args_list[0].args[0])

        with mock.patch.object(probe.shutil, "which", return_value="/usr/bin/tool"), \
             mock.patch.object(probe.subprocess, "run", side_effect=[completed(0, b"257\n"),
                                                                         completed(1)]):
            available, reasons = probe.systemd_preflight()
        self.assertFalse(available)
        self.assertEqual(reasons, ["sudo(mode=noninteractive,exit=1)"])

    def test_shared_probe_reports_timeout_separately(self):
        with mock.patch.object(probe.shutil, "which", return_value="/usr/bin/tool"), \
                 mock.patch.object(probe.subprocess, "run", side_effect=[
                  __import__("subprocess").TimeoutExpired("systemctl", 2),
                  SimpleNamespace(returncode=0, stdout=b"")]):
            available, reasons = probe.systemd_preflight()
        self.assertFalse(available)
        self.assertEqual(reasons, ["system-manager(scope=system,reason=timeout)"])

    def test_shared_probe_rejects_empty_manager_version(self):
        with mock.patch.object(probe.shutil, "which", return_value="/usr/bin/tool"), \
             mock.patch.object(probe.subprocess, "run", side_effect=[
                 SimpleNamespace(returncode=0, stdout=b""),
                 SimpleNamespace(returncode=0)]):
            available, reasons = probe.systemd_preflight()
        self.assertFalse(available)
        self.assertEqual(reasons, ["system-manager(scope=system,reason=empty-version)"])

    def test_fixed_units_must_be_loaded_before_start(self):
        with mock.patch.object(unit, "service_state", side_effect=[
                {"LoadState": "loaded"}, {"LoadState": "loaded"},
                {"LoadState": "loaded"}, {"LoadState": "not-found"}]) as state, \
                self.assertRaisesRegex(RuntimeError, "not all loaded"):
            unit.require_fixed_units_loaded()
        self.assertEqual(state.call_args_list, [mock.call(unit.UNIT), mock.call(unit.PROXY_UNIT),
                                                mock.call(unit.WORKSPACE_UNIT),
                                                mock.call(unit.METRICS_UNIT)])

    def test_cleanup_requires_this_attempts_durable_start_marker(self):
        with tempfile.TemporaryDirectory() as temp, mock.patch.dict(os.environ, {
                "RUNNER_TEMP": temp, "GITHUB_RUN_ID": "12345", "GITHUB_RUN_ATTEMPT": "2",
                "GITHUB_SHA": "c" * 40,
        }):
            self.assertFalse(unit.has_valid_start_marker("c" * 40))
            path = unit.write_start_marker("c" * 40)
            self.assertTrue(unit.has_valid_start_marker("c" * 40))
            with self.assertRaisesRegex(RuntimeError, "mismatched production-unit start evidence"):
                unit.has_valid_start_marker("d" * 40)
            self.assertTrue(path.exists())

    def test_cleanup_performs_no_lifecycle_operation_when_start_was_never_attempted(self):
        with tempfile.TemporaryDirectory() as temp, mock.patch.dict(os.environ, {
                "RUNNER_TEMP": temp, "GITHUB_RUN_ID": "12345", "GITHUB_RUN_ATTEMPT": "2",
                "GITHUB_SHA": "e" * 40,
        }), mock.patch.object(unit, "hosted_kvm_guard"), \
                mock.patch.object(unit, "invoke_lab") as invoke, \
                mock.patch.object(unit, "invoke_verified_cleanup") as verified:
            self.assertEqual(unit.cleanup_only(), 0)
            invoke.assert_not_called()
            verified.assert_not_called()

    def test_verified_cleanup_stops_only_the_disposable_fixed_unit(self):
        with mock.patch.object(unit, "invoke_lab") as invoke:
            unit.invoke_verified_cleanup("a" * 40)
        invoke.assert_called_once_with(
            unit.CI_INSTALL_PARENT / ("a" * 40), "down", 90)

    def test_ci_does_not_retain_private_fixed_singleton_acceptance_dispatch(self):
        source = SCRIPT.read_text()
        self.assertFalse(hasattr(unit, "invoke_shared_acceptance"))
        self.assertNotIn("--system-acceptance", source)
        self.assertNotIn("invoke_shared_acceptance(", source)

    def test_retired_default_acceptance_does_not_configure_or_start_fixed_service(self):
        source = SCRIPT.read_text()
        main = source[source.index("def main()") :]
        self.assertNotIn("configure_disposable_workspace(", main)
        self.assertNotIn("invoke_lab(", main)
        self.assertNotIn("systemctl", main)

    def test_fixed_workspace_exec_start_post_check_is_not_a_default_acceptance_route(self):
        source = SCRIPT.read_text()
        main = source[source.index("def main()") :]
        self.assertNotIn("verify_workspace_startup_post()", main)
        self.assertNotIn("invoke_shared_acceptance(", main)

    def test_workspace_service_preserves_home_isolation_while_allowing_explicit_bind(self):
        unit = (ROOT / "systemd/little-mester-vm-workspace.service").read_text()
        self.assertIn("ProtectHome=tmpfs", unit)
        self.assertIn("ProtectSystem=strict", unit)
        self.assertIn("BindReadOnlyPaths=/usr/lib/little-mester-vm/virtiofs-root", unit)
        self.assertIn(
            "RuntimeDirectory=little-mester-vm-workspace little-mester-vm-workspace-share "
            "little-mester-vm-workspace-staging", unit)
        self.assertIn("TimeoutStartSec=45s", unit)
        self.assertNotIn("ProtectHome=yes", unit)
        helper = (ROOT / "lib/vm/system-vm-workspace.py").read_text()
        self.assertIn('"destination_mount": target_mount', helper)
        self.assertIn('"dropin_matches_assignment": dropin_matches', helper)
        self.assertIn("WORKSPACE_BIND_DIAGNOSTIC ", helper)
        self.assertIn("approved host workspace source changed after assignment", helper)

    def test_hosted_ci_runs_namespace_diagnostics_separately_from_production(self):
        source = SCRIPT.read_text()
        repro = source[source.index("def _bind_repro_case"):
                       source.index("def remove_disposable_workspace")]
        main = source[source.index("def main()") :]
        self.assertIn("/usr/bin/systemd-run", repro)
        self.assertIn("RuntimeDirectoryPreserve=no", repro)
        self.assertIn("_run_transient_bind_case(", repro)
        self.assertIn("_report_transient_bind_unit(unit_name)", source)
        self.assertIn('"workspace_bind_transient_unit_effective=PASS"', source)
        self.assertIn("/run/little-mester-vm-workspace-share", repro)
        self.assertIn('(workspace, "home", "yes", True)', repro)
        self.assertIn('(workspace, "home", "tmpfs", True)', repro)
        self.assertIn('(outside, "outside-home", "yes", True)', repro)
        self.assertIn('(outside, "outside-home", "tmpfs", True)', repro)
        self.assertIn("WORKSPACE_BIND_REPRO_TARGET", repro)
        helper_source = pathlib.Path(unit.SYSTEM_UNIT_HELPER.__file__).read_text()
        self.assertIn("WORKSPACE_BIND_REPRO_IDENTITY", helper_source)
        self.assertIn("unrelated_home_hidden", helper_source)
        self.assertIn("identity_matches", helper_source)
        self.assertIn("_require_runner_directory(source, source_stat)", repro)
        self.assertIn("controller_euid", repro)
        self.assertIn("tempfile.mkdtemp(", source)
        self.assertIn('temp_parent = pathlib.Path("/var/tmp")', source)
        self.assertIn("workspace_bind_checkpoint=", source)
        self.assertIn("workspace_bind_exception=", source)
        self.assertIn('"RuntimeDirectory,RuntimeDirectoryMode,RuntimeDirectoryPreserve,"', source)
        self.assertIn('("Type=notify\\nNotifyAccess=all\\nPrivateNetwork=no\\nGroup=lm-vm-control",', source)
        self.assertIn('"BindPaths,ReadWritePaths,ProtectHome,ProtectSystem,PrivateTmp,"', source)
        self.assertNotIn('outside = runtime / f"lm-vm-bind-control-', source)
        self.assertIn("stat.S_IMODE(info.st_mode) == 0o700", source)
        self.assertIn("workspace_effective_systemd=", source)
        bind_case = source[source.index("def _bind_repro_case"):
                           source.index("def run_workspace_bind_reproductions")]
        self.assertIn('"workspace-bind-reproduction"', bind_case)
        self.assertIn("_system_unit_helper_path()", bind_case)
        self.assertIn("workspace_bind_reproduction_probe",
                      pathlib.Path(unit.SYSTEM_UNIT_HELPER.__file__).read_text())
        self.assertIn('if sys.argv[1:] == ["--namespace-diagnostics"]:', source)
        diagnostics_entry = source[source.index("def namespace_diagnostics_only"):
                                   source.index("def main()")]
        self.assertIn("run_workspace_bind_reproductions(workspace)", diagnostics_entry)
        self.assertNotIn("run_workspace_bind_reproductions", main)
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        diagnostic_job = workflow_job(workflow, "systemd-namespace-diagnostics")
        profile_job = workflow_job(workflow, "vm-profile-integration")
        self.assertIn("--namespace-diagnostics", diagnostic_job)
        self.assertIn("tests/ci-kvm-profile.py", profile_job)
        self.assertNotIn("production-systemd-vm-acceptance", workflow)
        matrix = source[source.index("def run_workspace_bind_reproductions"):
                        source.index("def run_production_dependency_reproduction")]
        self.assertIn("run_production_dependency_reproduction(workspace)", matrix)
        self.assertIn("_prepare_diagnostic_runtime_root_fixture()", matrix)
        self.assertIn("_cleanup_diagnostic_runtime_root_fixture(runtime_root_fixture)", matrix)
        self.assertIn("invalid namespace fixture: protected runtime-root prerequisite unavailable", source)
        self.assertIn("effective read-only runtime-root bind differs from the protected fixture", source)
        self.assertIn('"ProtectSystem,ProtectControlGroups,ReadWritePaths,BindPaths,BindReadOnlyPaths,PartOf,"', source)

    def test_namespace_runtime_root_fixture_is_protected_and_identity_safe(self):
        helper = unit.SYSTEM_UNIT_HELPER
        production = unit._runtime_root_fixture_request("prepare")
        self.assertEqual(production["root"], "/usr/lib/little-mester-vm/virtiofs-root")
        self.assertEqual(production["expected_uid"], 0)
        self.assertEqual(production["expected_gid"], 0)
        self.assertEqual(production["protected_ancestry"], ["/", "/usr", "/usr/lib"])
        self.assertNotIn("python3 -I -c", SCRIPT.read_text())

        with tempfile.TemporaryDirectory(prefix="runtime-root-fixture-contract-") as temporary:
            protected_parent = pathlib.Path(temporary)
            root = protected_parent / "fixture-parent" / "virtiofs-root"
            ancestry = (protected_parent,)
            parameters = {"root": root, "expected_uid": os.getuid(),
                          "expected_gid": os.getgid(), "protected_ancestry": ancestry}
            self.assertFalse(root.exists())
            self.assertFalse(root.parent.exists())
            fixture = helper.diagnostic_runtime_root_fixture("prepare", **parameters)
            self.assertTrue(fixture["root_created"])
            self.assertTrue(fixture["parent_created"])
            root_info = os.lstat(root)
            parent_info = os.lstat(root.parent)
            self.assertTrue(stat.S_ISDIR(root_info.st_mode))
            self.assertFalse(stat.S_ISLNK(root_info.st_mode))
            self.assertEqual((root_info.st_uid, root_info.st_gid, stat.S_IMODE(root_info.st_mode)),
                             (os.getuid(), os.getgid(), 0o555))
            self.assertEqual((parent_info.st_uid, parent_info.st_gid,
                              stat.S_IMODE(parent_info.st_mode)),
                             (os.getuid(), os.getgid(), 0o755))
            self.assertEqual(fixture["root"]["inode"], root_info.st_ino)
            self.assertEqual(fixture["parent"]["inode"], parent_info.st_ino)

            original_root = root.with_name("virtiofs-root-original")
            root.rename(original_root)
            root.mkdir(mode=0o555)
            os.chown(root, os.getuid(), os.getgid())
            root.chmod(0o555)
            with self.assertRaisesRegex(RuntimeError, "preserving changed or non-empty fixture-owned runtime root"):
                helper.diagnostic_runtime_root_fixture(
                    "cleanup", **parameters, expected=fixture)
            self.assertTrue(root.is_dir())
            self.assertTrue(original_root.is_dir())
            root.rmdir()
            original_root.rename(root)

            root.chmod(0o755)
            with self.assertRaisesRegex(RuntimeError, "preserving changed or non-empty fixture-owned runtime root"):
                helper.diagnostic_runtime_root_fixture(
                    "cleanup", **parameters, expected=fixture)
            root.chmod(0o555)

            root.chmod(0o755)
            unexpected = root / "preserve-me"
            unexpected.write_text("fixture-owned test sentinel", encoding="utf-8")
            root.chmod(0o555)
            with self.assertRaisesRegex(RuntimeError, "preserving changed or non-empty fixture-owned runtime root"):
                helper.diagnostic_runtime_root_fixture(
                    "cleanup", **parameters, expected=fixture)
            self.assertTrue(unexpected.is_file())
            self.assertTrue(root.parent.is_dir())

            root.chmod(0o755)
            unexpected.unlink()
            root.chmod(0o555)
            helper.diagnostic_runtime_root_fixture("cleanup", **parameters, expected=fixture)
            self.assertFalse(root.exists())
            self.assertFalse(root.parent.exists())

        with self.assertRaisesRegex(ValueError, "invalid diagnostic runtime-root fixture parameters"):
            helper.diagnostic_runtime_root_fixture(
                "other", root=pathlib.Path("/tmp/root"), expected_uid=0, expected_gid=0,
                protected_ancestry=(pathlib.Path("/"),))

    def test_production_dependency_reproduction_uses_exact_bind_and_sandbox_before_vm_start(self):
        source = SCRIPT.read_text()
        template = (ROOT / "systemd/little-mester-vm-workspace.service").read_text()
        config = source[source.index("def production_workspace_reproduction_config"):
                        source.index("def run_production_dependency_reproduction")]
        repro = config + source[source.index("def run_production_dependency_reproduction"):
                                source.index("def remove_disposable_workspace")]
        self.assertIn('systemd/little-mester-vm-workspace.service', repro)
        self.assertIn('ExecStart={workspace_bind_probe_exec(workspace, destination)}', repro)
        self.assertIn("WORKSPACE_FILE_BIND_PROBE", repro)
        self.assertIn("exact_destination_mountpoint", repro)
        self.assertIn("unrelated_home_hidden", repro)
        self.assertIn('ExecStartPost=/usr/bin/true', repro)
        for directive in (
            "Type=notify",
            "RuntimeDirectory=little-mester-vm-workspace little-mester-vm-workspace-share "
            "little-mester-vm-workspace-staging",
            "TimeoutStartSec=45s",
            "ExecStartPost=", "NoExecPaths=/", "ExecPaths=/usr/bin /usr/lib",
            "PrivateTmp=yes", "ProtectHome=tmpfs", "ProtectSystem=strict",
            "ProtectControlGroups=yes",
            "BindReadOnlyPaths=/usr/lib/little-mester-vm/virtiofs-root",
            "ReadWritePaths=/run/little-mester-vm-workspace-share",
            "PartOf=little-mester-vm.service", "Before=little-mester-vm.service",
        ):
            self.assertIn(directive, template)
        for directive in ("systemctl", "daemon-reload"):
            self.assertIn(directive, repro)
        helper_source = pathlib.Path(unit.SYSTEM_UNIT_HELPER.__file__).read_text()
        for directive in ("O_EXCL", "O_NOFOLLOW"):
            self.assertIn(directive, helper_source)
        function = source[source.index("def run_production_dependency_reproduction"):
                          source.index("def remove_disposable_workspace")]
        self.assertIn('_run_system_unit_helper("remove-units", payload, timeout=10)', function)
        self.assertIn("def remove_systemd_units", helper_source)
        self.assertIn("preserving changed disposable unit evidence", helper_source)
        helper_tree = ast.parse(pathlib.Path(unit.SYSTEM_UNIT_HELPER.__file__).read_text())
        writer_function = next(node for node in helper_tree.body
                               if isinstance(node, ast.FunctionDef)
                               and node.name == "write_systemd_units")
        compile(ast.Module(body=[writer_function], type_ignores=[]), "<writer>", "exec")
        for directive in ("PartOf={vm_unit}", "Before={vm_unit}", "Requires={proxy_unit}",
                          "BindsTo={proxy_unit}", "After={proxy_unit}"):
            self.assertIn(directive, repro)
        self.assertIn("workspace_dropin", repro)
        self.assertIn("production_workspace_reproduction_config", repro)
        self.assertIn('"/usr/bin/systemctl", "cat"', repro)
        self.assertIn("merged_workspace_dropin_matches", repro)

    def test_system_acceptance_reads_workspace_unit_contract_from_candidate(self):
        template = (ROOT / "systemd/little-mester-vm-workspace.service").read_text()
        self.assertEqual(system_acceptance._unit_directive_value(template, "RuntimeDirectory"),
                         "little-mester-vm-workspace little-mester-vm-workspace-share "
                         "little-mester-vm-workspace-staging")
        self.assertEqual(system_acceptance._unit_directive_value(template, "TimeoutStartSec"),
                         "45s")
        self.assertEqual(shlex.split(system_acceptance._unit_directive_value(
            template, "ExecStartPost"))[-1], "default-ready")
        with self.assertRaisesRegex(system_acceptance.AcceptanceError, "no unique RuntimeDirectory"):
            system_acceptance._unit_directive_value(
                template + "RuntimeDirectory=foreign\n", "RuntimeDirectory")

    def test_namespace_classifier_requires_explicit_226_or_healthy_active_service(self):
        classify = unit.classify_namespace_reproduction
        self.assertEqual(classify({"Result": "resources"}, "", start_exit=1),
                         "INCONCLUSIVE")
        # systemctl show represents CLD_EXITED as the numeric enum value 1.
        self.assertEqual(classify({"ExecMainCode": "1", "ExecMainStatus": "226"}, "",
                                  start_exit=1), "INCONCLUSIVE")
        self.assertEqual(classify({}, "Main process exited, code=exited, status=226/NAMESPACE",
                                  start_exit=1), "REPRODUCED_226_NAMESPACE")
        self.assertEqual(classify({}, "Failed to set up mount namespacing", start_exit=1),
                         "INCONCLUSIVE")
        self.assertEqual(classify({"ExecMainCode": "1", "ExecMainStatus": "1",
                                   "ActiveState": "failed", "SubState": "failed"}, "",
                                  start_exit=1), "INCONCLUSIVE")
        self.assertEqual(classify({"ExecMainCode": "2", "ExecMainStatus": "2",
                                   "ActiveState": "failed", "SubState": "failed"}, "",
                                  start_exit=1), "INCONCLUSIVE")
        healthy_sleep = {"ActiveState": "active", "SubState": "running", "MainPID": "4242"}
        self.assertEqual(classify(healthy_sleep, "", start_exit=0,
                                  merged_dropin_matches=True),
                         "NOT_REPRODUCED")
        self.assertEqual(classify(healthy_sleep, "", start_exit=0), "INCONCLUSIVE")
        self.assertEqual(classify(healthy_sleep, "", start_exit=1,
                                  merged_dropin_matches=True), "INCONCLUSIVE")

    def test_hosted_bind_matrix_accepts_quoted_bind_and_cleans_after_assertion_failures(self):
        source = SCRIPT.read_text()
        reproduction = source[source.index("def run_production_dependency_reproduction"):
                              source.index("def remove_disposable_workspace")]
        self.assertIn('standalone = run_case("dropin-standalone"', reproduction)
        self.assertIn('standalone["_classification"] == "QUOTED_BIND_EQUIVALENT"', reproduction)
        self.assertIn('standalone["_raw_classification"] == "NOT_REPRODUCED"', reproduction)
        self.assertIn('and standalone["_probe_valid"]', reproduction)
        self.assertIn("verify_stopped(start_unit)", reproduction)
        self.assertIn("verify_runtime_baseline()", reproduction)
        self.assertIn("require(effective_matches", reproduction)
        self.assertIn('workspace_bind_reproduction_cleanup=ATTEMPTING exact_identity_safe=true',
                      reproduction)
        self.assertIn("capture_runtime_directories()", reproduction)
        self.assertIn("finalize_disposable_units(", reproduction)
        self.assertIn("finalize_disposable_units_after_runtime_capture(", reproduction)
        self.assertIn('workspace_bind_reproduction_cleanup=PASS units_stopped=true', reproduction)
        self.assertNotIn("cleanup_authorized", reproduction)

    def test_reset_failed_reproduces_hosted_16_unit_inspect_reset_after_sequence(self):
        names = tuple(f"lm-vm-workspace-repro-unit-{index}.service" for index in range(16))
        failed = set(names[:3])
        calls, emitted = [], []
        states = {name: iter((
            "LoadState=loaded\nActiveState={}\nSubState={}\nMainPID=0\n".format(
                "failed" if name in failed else "inactive",
                "failed" if name in failed else "dead"),
            "LoadState={}\nActiveState=inactive\nSubState=dead\nMainPID=0\n".format(
                "not-found" if name in names[3:12] else "loaded"))) for name in names}

        def command_runner(argv, **kwargs):
            calls.append(argv)
            if "show" in argv:
                return subprocess.CompletedProcess(argv, 0, next(states[argv[-1]]), "")
            self.assertEqual(argv[:5], ["/usr/bin/sudo", "-n", "/usr/bin/systemctl",
                                        "reset-failed", argv[4]])
            self.assertEqual(argv[4], names[len([item for item in calls
                                                if "reset-failed" in item]) - 1])
            return subprocess.CompletedProcess(argv, 0, "", "")

        evidence = unit.reset_failed_with_diagnostics(
            names, phase="final-cleanup", command_runner=command_runner, emit=emitted.append)
        self.assertEqual([item["unit"] for item in evidence["reset"]["commands"]], list(names[:3]))
        self.assertEqual(len([call for call in calls if "reset-failed" in call]), 3)
        self.assertTrue(all(evidence["before"][name]["state"]["LoadState"] == "loaded"
                            for name in names))
        self.assertTrue(all(evidence["after"][name]["state"]["ActiveState"] == "inactive"
                            and evidence["after"][name]["state"]["SubState"] == "dead"
                            and evidence["after"][name]["state"]["MainPID"] == "0"
                            for name in names))
        self.assertEqual(evidence["after"][names[4]]["state"]["LoadState"], "not-found")
        self.assertEqual(evidence["reset"]["returncode"], 0)
        self.assertEqual(emitted[0], "systemd_reset_attempt=" + json.dumps(
            evidence, sort_keys=True, separators=(",", ":")))
        self.assertIn("euid", evidence["controller"])
        self.assertIn("egid", evidence["controller"])

    def test_reset_failed_accepts_exact_gc_error_when_show_reloads_inactive_unit(self):
        name = "lm-vm-workspace-repro-gc.service"
        outputs = iter(("LoadState=loaded\nActiveState=failed\nSubState=failed\nMainPID=0\n",
                        "LoadState=loaded\nActiveState=inactive\nSubState=dead\nMainPID=0\n"))
        calls = []

        def command_runner(argv, **kwargs):
            calls.append(argv)
            if "show" in argv:
                return subprocess.CompletedProcess(argv, 0, next(outputs), "")
            return subprocess.CompletedProcess(argv, 5, "", f"Unit {name} not loaded.\n")

        evidence = unit.reset_failed_with_diagnostics(
            (name,), phase="final-cleanup", command_runner=command_runner,
            emit=lambda _line: None)
        self.assertEqual(evidence["reset"]["gc_races_accepted"], [name])
        self.assertEqual(evidence["reset"]["returncode"], 0)
        self.assertEqual(len([argv for argv in calls if "reset-failed" in argv]), 1)

    def test_reset_failed_rejects_gc_error_without_exact_unit_identity(self):
        name = "lm-vm-workspace-repro-unattributed.service"
        outputs = iter(("LoadState=loaded\nActiveState=failed\nSubState=failed\nMainPID=0\n",
                        "LoadState=not-found\nActiveState=inactive\nSubState=dead\nMainPID=0\n"))

        def command_runner(argv, **kwargs):
            if "show" in argv:
                return subprocess.CompletedProcess(argv, 0, next(outputs), "")
            return subprocess.CompletedProcess(argv, 5, "", "Unit not loaded.\n")

        with self.assertRaisesRegex(RuntimeError, "reset-failed or post-state validation failed"):
            unit.reset_failed_with_diagnostics(
                (name,), phase="final-cleanup", command_runner=command_runner,
                emit=lambda _line: None)

    def test_reset_failed_rejects_duplicate_required_state_properties(self):
        name = "lm-vm-workspace-repro-duplicate.service"
        outputs = iter(("LoadState=loaded\nActiveState=failed\nSubState=failed\nMainPID=0\n",
                        "LoadState=loaded\nLoadState=not-found\nActiveState=inactive\n"
                        "SubState=dead\nMainPID=0\n"))

        def command_runner(argv, **kwargs):
            if "show" in argv:
                return subprocess.CompletedProcess(argv, 0, next(outputs), "")
            return subprocess.CompletedProcess(argv, 0, "", "")

        with self.assertRaisesRegex(RuntimeError, "duplicate systemd state property"):
            unit.reset_failed_with_diagnostics(
                (name,), phase="final-cleanup", command_runner=command_runner,
                emit=lambda _line: None)

    def test_reset_failed_does_not_match_truncated_non_gc_error_suffix(self):
        name = "lm-vm-workspace-repro-long-error.service"
        outputs = iter(("LoadState=loaded\nActiveState=failed\nSubState=failed\nMainPID=0\n",
                        "LoadState=not-found\nActiveState=inactive\nSubState=dead\nMainPID=0\n"))

        def command_runner(argv, **kwargs):
            if "show" in argv:
                return subprocess.CompletedProcess(argv, 0, next(outputs), "")
            stderr = ("authorization failure; "
                      * (unit.DIAGNOSTIC_OUTPUT_LIMIT // 24)) + f"Unit {name} not loaded."
            return subprocess.CompletedProcess(argv, 5, "", stderr)

        with self.assertRaisesRegex(RuntimeError, "reset-failed or post-state validation failed"):
            unit.reset_failed_with_diagnostics(
                (name,), phase="final-cleanup", command_runner=command_runner,
                emit=lambda _line: None)

    def test_reset_failed_does_not_hide_authorization_error_with_safe_after_state(self):
        name = "lm-vm-workspace-repro-auth.service"
        outputs = iter(("LoadState=loaded\nActiveState=failed\nSubState=failed\nMainPID=0\n",
                        "LoadState=not-found\nActiveState=inactive\nSubState=dead\nMainPID=0\n"))
        emitted = []

        def command_runner(argv, **kwargs):
            if "show" in argv:
                return subprocess.CompletedProcess(argv, 0, next(outputs), "")
            return subprocess.CompletedProcess(argv, 1, "", "authorization failure")

        with self.assertRaisesRegex(RuntimeError, "reset-failed or post-state validation failed"):
            unit.reset_failed_with_diagnostics(
                (name,), phase="final-cleanup", command_runner=command_runner,
                emit=emitted.append)
        result = json.loads(emitted[0].removeprefix("systemd_reset_attempt="))
        self.assertEqual(result["reset"]["commands"][0]["stderr"], "authorization failure")
        self.assertEqual(result["after"][name]["state"]["ActiveState"], "inactive")

    def test_reset_failed_success_must_still_leave_unit_inactive_dead_without_pid(self):
        name = "lm-vm-workspace-repro-still-failed.service"
        outputs = iter(("LoadState=loaded\nActiveState=failed\nSubState=failed\nMainPID=0\n",
                        "LoadState=loaded\nActiveState=failed\nSubState=failed\nMainPID=0\n"))

        def command_runner(argv, **kwargs):
            if "show" in argv:
                return subprocess.CompletedProcess(argv, 0, next(outputs), "")
            return subprocess.CompletedProcess(argv, 0, "", "")

        with self.assertRaisesRegex(RuntimeError, "post-state validation failed"):
            unit.reset_failed_with_diagnostics(
                (name,), phase="final-cleanup", command_runner=command_runner,
                emit=lambda _line: None)

    def test_reset_failed_does_nothing_when_no_unit_is_failed(self):
        name = "lm-vm-workspace-repro-inactive.service"
        outputs = iter(("LoadState=loaded\nActiveState=inactive\nSubState=dead\nMainPID=0\n",
                        "LoadState=not-found\nActiveState=inactive\nSubState=dead\nMainPID=0\n"))
        calls = []

        def command_runner(argv, **kwargs):
            calls.append(argv)
            self.assertIn("show", argv)
            return subprocess.CompletedProcess(argv, 0, next(outputs), "")

        evidence = unit.reset_failed_with_diagnostics(
            (name,), phase="final-cleanup", command_runner=command_runner,
            emit=lambda _line: None)
        self.assertEqual(evidence["reset"]["commands"], [])
        self.assertFalse(any("reset-failed" in argv for argv in calls))

    def test_reset_failed_refuses_names_outside_disposable_scope(self):
        with self.assertRaisesRegex(RuntimeError, "outside uniquely named disposable"):
            unit.reset_failed_with_diagnostics(
                ("little-mester-vm.service",), phase="final-cleanup",
                command_runner=lambda *_args, **_kwargs: self.fail("must not inspect production units"),
                emit=lambda _line: None)

    def test_reset_failed_rejects_ambiguous_unloaded_disposable_before_reset(self):
        name = "lm-vm-workspace-repro-masked.service"
        output = "LoadState=masked\nActiveState=inactive\nSubState=dead\nMainPID=0\n"

        def command_runner(argv, **kwargs):
            return subprocess.CompletedProcess(argv, 0, output, "")

        with self.assertRaisesRegex(RuntimeError, "unexpected pre-reset disposable unit state"):
            unit.reset_failed_with_diagnostics(
                (name,), phase="final-cleanup", command_runner=command_runner,
                emit=lambda _line: None)

    def test_namespace_matrix_avoids_redundant_and_per_variant_intermediate_resets(self):
        source = SCRIPT.read_text()
        reproduction = source[source.index("def run_production_dependency_reproduction"):
                              source.index("def remove_disposable_workspace")]
        run_case = reproduction[reproduction.index("def run_case"):
                                reproduction.index("# The graph uses a separate")]
        self.assertNotIn("reset_failed_and_verify(", run_case)
        self.assertIn('standalone["_classification"] == "QUOTED_BIND_EQUIVALENT"',
                      reproduction)
        self.assertIn('standalone["_raw_classification"] == "NOT_REPRODUCED"',
                      reproduction)
        self.assertNotIn("reset-failed", run_case)
        self.assertIn("graph_workspace_unit =", reproduction)
        self.assertIn("reset_failed_with_diagnostics(names, phase=\"final-cleanup\")", reproduction)
        self.assertIn("systemd_reset_attempt=", SCRIPT.read_text())

    def test_journal_cursor_and_current_attempt_classification(self):
        cursor = "s=abc123;i=4;b=boot"
        self.assertEqual(unit.parse_journal_cursor(f"-- cursor: {cursor}\n", 0), cursor)
        for output, code in (("", 0), (f"-- cursor: {cursor}\n", 1),
                             ("-- cursor: malformed space\n", 0)):
            with self.assertRaisesRegex(RuntimeError, "journal cursor"):
                unit.parse_journal_cursor(output, code)
        stale_226 = {"ExecMainCode": "1", "ExecMainStatus": "226",
                     "ActiveState": "failed", "SubState": "failed"}
        self.assertEqual(unit.classify_namespace_reproduction(
            stale_226, "", start_exit=1, merged_dropin_matches=True), "INCONCLUSIVE")
        self.assertEqual(unit.classify_namespace_reproduction(
            stale_226, "new entry: status=226/NAMESPACE", start_exit=1,
            merged_dropin_matches=True), "REPRODUCED_226_NAMESPACE")
        execution_failure = unit.classify_namespace_reproduction(
            {"ActiveState": "failed", "SubState": "failed", "MainPID": "0"},
            "new entry: ExecPaths execution denied", start_exit=1,
            merged_dropin_matches=True)
        self.assertEqual(execution_failure, "INCONCLUSIVE")
        self.assertIn("EXECUTION_FAILURE", unit.classify_namespace_diagnostic(
            execution_failure, "new entry: ExecPaths execution denied"))

    def test_effective_configuration_comparison_allows_only_declared_delta(self):
        baseline = {"ProtectHome": "tmpfs", "PrivateTmp": "yes", "BindPaths": "/a:/b",
                    "FragmentPath": "/run/a.service", "DropInPaths": "/run/a.d/20.conf"}
        self.assertEqual(unit.compare_effective_configuration(
            baseline, dict(baseline, PrivateTmp="no"), allowed_setting="PrivateTmp"), {})
        self.assertTrue(unit.compare_effective_configuration(
            baseline, dict(baseline, ProtectHome="no"), allowed_setting="PrivateTmp"))
        self.assertEqual(unit.compare_effective_configuration(
            baseline, dict(baseline, FragmentPath="/run/b.service", DropInPaths="",
                           BindPaths="/a:/b"), allow_bind_fragment_placement=True), {})
        self.assertTrue(unit.compare_effective_configuration(
            baseline, dict(baseline, BindPaths="/wrong:/b"),
            allow_bind_fragment_placement=True))

    def test_bind_semantic_comparison_rejects_equal_but_duplicated_malformed_values(self):
        self.assertTrue(unit.bind_paths_semantically_match("/source:/target:rbind",
                                                           "/source", "/target"))
        self.assertFalse(unit.bind_paths_semantically_match(
            "/source:/target:/source:/target:rbind", "/source", "/target"))
        malformed = {"BindPaths": "/source:/target:/source:/target:rbind",
                     "ProtectHome": "tmpfs"}
        mismatches = unit.compare_effective_configuration(
            malformed, dict(malformed), expected_bind=("/source", "/target"))
        self.assertEqual(mismatches["BindPaths"]["baseline_semantic_match"], False)
        self.assertEqual(mismatches["BindPaths"]["candidate_semantic_match"], False)
        self.assertEqual(mismatches["BindPaths"]["baseline"], malformed["BindPaths"])
        self.assertEqual(mismatches["BindPaths"]["candidate"], malformed["BindPaths"])
        self.assertEqual(unit.compare_effective_configuration(
            malformed, dict(malformed, BindPaths="/source:/target:rbind"),
            allowed_setting="BindPaths", expected_bind=("/source", "/target")), {})
        self.assertTrue(unit.compare_effective_configuration(
            malformed, dict(malformed, BindPaths="/source:/target:/source:/target:rbind"),
            allowed_setting="BindPaths", expected_bind=("/source", "/target")))

    def test_production_bind_baseline_keeps_quoted_negative_and_sandbox_delta_separate(self):
        baseline = {"ProtectHome": "tmpfs", "PrivateTmp": "yes",
                    "BindPaths": "/source:/target:rbind"}
        quoted = dict(baseline, BindPaths="/source:/target:/source:/target:rbind")
        self.assertEqual(set(unit.compare_effective_configuration(
            baseline, quoted, allowed_setting="BindPaths",
            expected_bind=("/source", "/target"))), {"BindPaths"})
        sandbox_delta = dict(baseline, PrivateTmp="no")
        self.assertEqual(unit.compare_effective_configuration(
            baseline, sandbox_delta, allowed_setting="PrivateTmp",
            expected_bind=("/source", "/target")), {})

    def test_quoted_bind_equivalence_requires_healthy_mount_and_exact_configuration(self):
        classify = unit.expected_quoted_bind_equivalent_control
        expected = dict(merged_configuration_matches=True,
                        raw_classification="NOT_REPRODUCED", start_exit=0, probe_valid=True)
        self.assertTrue(classify({}, **expected))
        self.assertFalse(classify({"BindPaths": {"candidate_semantic_match": False}}, **expected))
        self.assertFalse(classify({}, **{**expected, "merged_configuration_matches": False}))
        self.assertFalse(classify({}, **{**expected, "raw_classification": "INCONCLUSIVE"}))
        self.assertFalse(classify({}, **{**expected, "start_exit": 1}))
        self.assertFalse(classify({}, **{**expected, "probe_valid": False}))

    def test_hosted_bind_quote_matrix_proves_unquoted_and_quoted_equivalence(self):
        source = SCRIPT.read_text()
        reproduction = source[source.index("def run_production_dependency_reproduction"):
                              source.index("def remove_disposable_workspace")]
        unquoted = reproduction.index('run_case("bind-unquoted"')
        quoted = reproduction.index('run_case("dropin-standalone"')
        reverse = reproduction.index('run_case("bind-quoted-reverse"')
        self.assertLess(unquoted, quoted)
        self.assertLess(quoted, reverse)
        self.assertIn("Establish the baseline from the exact writer-produced configuration", reproduction)
        self.assertIn('unquoted["_raw_classification"] == "NOT_REPRODUCED"', reproduction)
        self.assertIn('and unquoted["_probe_valid"]', reproduction)
        self.assertIn('"QUOTED_BIND_EQUIVALENT"', reproduction)
        self.assertIn('quoted_reverse["_raw_classification"] == "NOT_REPRODUCED"', reproduction)
        self.assertIn('"quoted_spellings_are_semantically_equivalent"', reproduction)
        self.assertIn("WORKSPACE_MODULE._systemd_bind_path(workspace)", source)
        self.assertIn("legacy_quoted_dropin = f'[Service]", reproduction)
        self.assertIn('unquoted_dropin = workspace_dropin', reproduction)
        self.assertIn('EXPECTED_203_EXEC_NOEXEC_PATHS_REMAINS', reproduction)

    def test_dependency_exec_expectation_is_derived_from_generated_probe_command(self):
        template = (ROOT / "systemd/little-mester-vm-workspace.service").read_text()
        with mock.patch.object(unit, "_system_unit_helper_path",
                               return_value=pathlib.Path("/run/helper.py")):
            generated, _dropin = unit.production_workspace_reproduction_config(
                template, user="ci-owner", group="ci-group", vm_unit="sample-vm.service",
                workspace=pathlib.Path("/tmp/ci-workspace"),
                destination="/run/little-mester-vm-workspace-share")
        self.assertEqual(unit.unit_executable_from_text(generated, "ExecStart"),
                         "/usr/bin/python3")
        self.assertEqual(unit.unit_executable_from_text(generated, "ExecStartPost"),
                         "/usr/bin/true")
        self.assertIn("NoNewPrivileges=yes", generated)
        reproduction = SCRIPT.read_text()[SCRIPT.read_text().index(
            "def run_production_dependency_reproduction"):]
        self.assertIn("unit_executable_from_text(workspace_text, key)", reproduction)
        self.assertNotIn('("ExecStart", "/usr/bin/sleep")', reproduction)

    def test_generated_namespace_probe_uses_checked_in_helper_and_reports_behavior(self):
        helper_path = pathlib.Path("/run/lm-ci-system-unit-probe.test.py")
        with mock.patch.object(unit, "_system_unit_helper_path", return_value=helper_path):
            command = unit.workspace_bind_probe_exec(
                pathlib.Path("/var/tmp/source workspace"),
                "/run/little-mester-vm-workspace-share")
        argv = shlex.split(command)
        self.assertEqual(argv[:4], ["/usr/bin/python3", "-I", str(helper_path),
                                    "workspace-bind-probe"])
        self.assertEqual(argv[4], "/run/little-mester-vm-workspace-share")
        self.assertNotIn("-c", argv)
        helper = unit.SYSTEM_UNIT_HELPER
        destination = pathlib.Path("/run/little-mester-vm-workspace-share")
        home = pathlib.Path("/home/ci-owner")
        source = pathlib.Path("/var/tmp/source workspace")
        target_info = SimpleNamespace(st_dev=8, st_ino=42, st_uid=os.getuid(), st_gid=os.getgid())
        output = io.StringIO()
        def fake_stat(path, **_kwargs):
            if pathlib.Path(path) == destination:
                return target_info
            raise OSError(errno.EACCES, "hidden")

        with (mock.patch.object(helper.os, "stat", side_effect=fake_stat),
              mock.patch.object(helper, "_mountpoints", return_value={str(destination)}),
              mock.patch.object(helper.os, "getuid", return_value=os.getuid()),
              mock.patch.object(helper.os, "geteuid", return_value=os.getuid()),
              mock.patch.object(helper.os, "getgid", return_value=os.getgid()),
              mock.patch.object(helper.os, "getegid", return_value=os.getgid()),
              mock.patch.object(helper.os, "getgroups", return_value=[]),
              mock.patch.object(helper.time, "sleep"),
              contextlib.redirect_stdout(output)):
            result = helper.workspace_bind_probe(
                destination, home, source, os.getuid(), os.getgid())
        self.assertEqual(result, 0)
        self.assertIn("WORKSPACE_FILE_BIND_PROBE ", output.getvalue())
        evidence = json.loads(output.getvalue().split("WORKSPACE_FILE_BIND_PROBE ", 1)[1])
        self.assertEqual(evidence["evidence"]["source"]["path"], str(source))
        self.assertTrue(evidence["evidence"]["exact_destination_mountpoint"])
        self.assertTrue(evidence["evidence"]["unrelated_home_hidden"])
        self.assertTrue(evidence["evidence"]["service_identity_matches"])
        self.assertNotIn("expected_group", json.dumps(evidence))
        self.assertEqual(evidence["identity"]["groups"], [])

    def test_security_sensitive_command_builders_dispatch_checked_in_helpers(self):
        sources = {
            "parent state": (ROOT / "lib/vm/parent-state.py").read_text(),
            "workspace gate": (ROOT / "lib/vm/system-vm-workspace.py").read_text(),
            "system-unit probe": SCRIPT.read_text(),
        }
        for label, source in sources.items():
            with self.subTest(source=label):
                self.assertNotRegex(source, r"python3(?:\s+-[A-Za-z]+)*\s+-c(?:\s|$)")
                self.assertNotIn("exec(base64.b64decode", source)
        stage = (ROOT / "tests/ci-kvm-stage.sh").read_text()
        self.assertNotIn("exec(compile(base64.b64decode", stage)
        self.assertNotIn("build_guest_cloud_init_status_command() {\n  local checker_payload", stage)
        self.assertIn(
            '"/usr/local/libexec/lm-ci-kvm-cloud-init-status.py"', stage)
        self.assertIn("module.verify_runtime()", sources["workspace gate"])
        root_verifier = (ROOT / "lib/vm/runtime-root.py").read_text()
        self.assertIn("os.chroot(root)", root_verifier)
        self.assertIn('["/usr/bin/virtiofsd", "--version"]', root_verifier)

    def test_installed_workspace_unit_marker_contract_matches_current_template(self):
        template = (ROOT / "systemd/little-mester-vm-workspace.service").read_bytes()
        owner = unit.pwd.getpwuid(os.getuid())
        with mock.patch.object(unit, "git_object_bytes", return_value=template):
            rendered = unit.expected_installed_bytes(
                "a" * 40, "systemd/little-mester-vm-workspace.service")
        self.assertEqual(template.count(b"@LM_VM_OWNER@"), 1)
        self.assertEqual(template.count(b"@LM_VM_OWNER_GROUP@"), 0)
        self.assertNotIn(b"@LM_VM_OWNER@", rendered)
        self.assertEqual(rendered,
                         template.replace(b"@LM_VM_OWNER@", owner.pw_name.encode("ascii")))

    def test_namespace_probe_mount_identity_uses_prestart_host_source_snapshot(self):
        with tempfile.TemporaryDirectory() as temporary:
            source_path = pathlib.Path(temporary) / "source"
            source_path.mkdir()
            source = unit._host_path_evidence(source_path)
            source["lstat"]["device"] = 8
            source["lstat"]["inode"] = 42
        probe = {"identity": {}, "evidence": {
            "target": {"device": 8, "inode": 42},
            "exact_destination_mountpoint": True,
            "unrelated_home_hidden": True,
            "service_identity_matches": True,
        }}
        enriched, valid = unit.validate_workspace_bind_probe(probe, source)
        self.assertTrue(valid)
        self.assertTrue(enriched["host_comparison"]["target_matches_prestart_source"])
        changed = {**probe, "evidence": {**probe["evidence"],
                                          "target": {"device": 8, "inode": 43}}}
        _evidence, valid = unit.validate_workspace_bind_probe(changed, source)
        self.assertFalse(valid)

    def test_namespace_probe_accepts_expected_home_visibility_for_protect_home_variant(self):
        source = {"lstat": {"kind": "directory", "device": 8, "inode": 42}}
        probe = {"evidence": {"target": {"device": 8, "inode": 42},
                              "exact_destination_mountpoint": True,
                              "unrelated_home_hidden": False,
                              "service_identity_matches": True}}
        _evidence, valid = unit.validate_workspace_bind_probe(
            probe, source, expected_home_hidden=False)
        self.assertTrue(valid)
        _evidence, valid = unit.validate_workspace_bind_probe(probe, source)
        self.assertFalse(valid, "quoted controls must still require unrelated-home isolation")

    def test_namespace_probe_collection_waits_for_record_and_stops_at_known_failure_or_deadline(self):
        now = [0.0]
        journals = iter((
            subprocess.CompletedProcess([], 0, "", ""),
            subprocess.CompletedProcess([], 0, "WORKSPACE_FILE_BIND_PROBE {}\n", ""),
        ))
        result, status = unit.wait_for_workspace_bind_probe(
            lambda: next(journals), lambda: {"ActiveState": "active", "MainPID": "10"},
            timeout=1.0, interval=0.1, clock=lambda: now[0],
            sleep=lambda duration: now.__setitem__(0, now[0] + duration))
        self.assertEqual(status, "PROBE_OBSERVED")
        self.assertIn("WORKSPACE_FILE_BIND_PROBE", result.stdout)

        result, status = unit.wait_for_workspace_bind_probe(
            lambda: subprocess.CompletedProcess([], 0, "226/NAMESPACE", ""),
            lambda: {"ActiveState": "failed", "MainPID": "0"})
        self.assertEqual(status, "NAMESPACE_FAILURE_BEFORE_PROBE")

        now[0] = 0.0
        result, status = unit.wait_for_workspace_bind_probe(
            lambda: subprocess.CompletedProcess([], 0, "", ""),
            lambda: {"ActiveState": "active", "MainPID": "10"},
            timeout=0.25, interval=0.1, clock=lambda: now[0],
            sleep=lambda duration: now.__setitem__(0, now[0] + duration))
        self.assertEqual(status, "PROBE_DEADLINE_EXPIRED")

        result, status = unit.wait_for_workspace_bind_probe(
            lambda: subprocess.CompletedProcess([], 0, "", ""),
            lambda: {"ActiveState": "failed", "MainPID": "0"})
        self.assertEqual(status, "UNIT_STOPPED_BEFORE_PROBE")
        result, status = unit.wait_for_workspace_bind_probe(
            lambda: subprocess.CompletedProcess([], 1, "", "journal unavailable"),
            lambda: self.fail("state must not be queried when journal fails"))
        self.assertEqual(status, "JOURNAL_UNAVAILABLE")

    def test_effective_comparison_treats_dependency_lists_as_sets_and_limits_private_tmp_delta(self):
        # v255 unit_add_exec_dependencies adds tmp.mount and tmpfiles edges;
        # RequiresMountsFor(/var/tmp) additionally walks each real mount prefix.
        topology = unit.private_tmp_mount_topology({"/", "/tmp", "/var", "/var/tmp"})
        self.assertEqual(topology, {
            "/tmp": ("-.mount", "tmp.mount"),
            "/var/tmp": ("-.mount", "var.mount", "var-tmp.mount"),
        })
        self.assertEqual(json.dumps(topology, sort_keys=True, separators=(",", ":")),
                         '{"/tmp":["-.mount","tmp.mount"],'
                         '"/var/tmp":["-.mount","var.mount","var-tmp.mount"]}')
        baseline = {
            "PrivateTmp": "yes", "RequiresMountsFor": "/var/tmp",
            "Requires": "network.target -.mount var.mount var-tmp.mount",
            "After": "network.target -.mount tmp.mount var.mount var-tmp.mount systemd-tmpfiles-setup.service",
            "Before": "shutdown.target", "Wants": "tmp.mount a.service",
            "BindsTo": "a.service", "PartOf": "parent.service",
            "Conflicts": "conflict.service", "Requisite": "required.service",
        }
        reordered = dict(baseline, Requires="network.target -.mount var.mount var-tmp.mount",
                         After="systemd-tmpfiles-setup.service tmp.mount network.target -.mount var.mount var-tmp.mount",
                         Before="shutdown.target another.target",
                         Wants="a.service tmp.mount", BindsTo="z.service a.service",
                         PartOf="parent-b.service parent-a.service",
                         Conflicts="other-conflict.service conflict.service",
                         Requisite="second-required.service required.service",
                         RequiresMountsFor="/var/tmp")
        baseline["Before"] = "another.target shutdown.target"
        baseline["BindsTo"] = "a.service z.service"
        baseline["PartOf"] = "parent-a.service parent-b.service"
        baseline["Conflicts"] = "conflict.service other-conflict.service"
        baseline["Requisite"] = "required.service second-required.service"
        self.assertEqual(unit.compare_effective_configuration(baseline, reordered), {})
        private_tmp_no = dict(baseline, PrivateTmp="no", RequiresMountsFor="",
                              Requires="network.target", Wants="a.service",
                              After="network.target")
        self.assertEqual(unit.compare_effective_configuration(
            baseline, private_tmp_no, allowed_setting="PrivateTmp",
            mount_topology=topology), {})

        # v257 uses WantsMountsFor; every actual ancestor for those paths can
        # produce Wants/After edges. There is no Requires exception in this profile.
        v257_baseline = {
            "PrivateTmp": "yes", "WantsMountsFor": "/tmp /var/tmp",
            "Requires": "network.target",
            "After": "network.target tmp.mount var.mount var-tmp.mount systemd-tmpfiles-setup.service",
            "Wants": "a.service tmp.mount var.mount var-tmp.mount",
        }
        v257_candidate = dict(v257_baseline, PrivateTmp="no", WantsMountsFor="",
                              After="network.target", Wants="a.service")
        self.assertEqual(unit.compare_effective_configuration(
            v257_baseline, v257_candidate, allowed_setting="PrivateTmp",
            mount_topology=topology), {})
        missing_var_tmp_dependency = dict(v257_baseline, WantsMountsFor="/tmp")
        rejected_var_tmp_removal = dict(missing_var_tmp_dependency, PrivateTmp="no",
                                        After="network.target", Wants="a.service",
                                        WantsMountsFor="")
        self.assertIn("After", unit.compare_effective_configuration(
            missing_var_tmp_dependency, rejected_var_tmp_removal,
            allowed_setting="PrivateTmp", mount_topology=topology))
        self.assertIn("Wants", unit.compare_effective_configuration(
            missing_var_tmp_dependency, rejected_var_tmp_removal,
            allowed_setting="PrivateTmp", mount_topology=topology))

        self.assertEqual(unit.private_tmp_mount_topology({"/", "/tmp"}), {
            "/tmp": ("-.mount", "tmp.mount"), "/var/tmp": ("-.mount",)})
        self.assertEqual(unit.private_tmp_mount_topology({"/", "/tmp", "/var", "/var/tmp"}), topology)
        unexpected = (
            dict(private_tmp_no, Requires="rogue.service"),
            dict(private_tmp_no, BindsTo=""),
            dict(private_tmp_no, PartOf=""),
            dict(private_tmp_no, Wants=""),
            dict(private_tmp_no, After="network.target rogue.service"),
            dict(private_tmp_no, RequiresMountsFor="/tmp"),
            dict(private_tmp_no, RequiresMountsFor="/other"),
            dict(private_tmp_no, WantsMountsFor="/other"),
            # var-tmp.mount is not an unconditional v255 Wants edge.
            dict(private_tmp_no, Wants="a.service var-tmp.mount"),
        )
        for candidate in unexpected:
            with self.subTest(candidate=candidate):
                mismatches = unit.compare_effective_configuration(
                    baseline, candidate, allowed_setting="PrivateTmp")
                self.assertTrue(mismatches)
                self.assertEqual(json.loads(json.dumps(mismatches)), mismatches)

        unrelated_baseline = dict(baseline, RequiresMountsFor="/var/tmp /srv/unrelated")
        unrelated_mount_removal = dict(unrelated_baseline, PrivateTmp="no",
                                       RequiresMountsFor="/var/tmp",
                                       After="network.target", Wants="a.service",
                                       Requires="network.target")
        self.assertIn("RequiresMountsFor", unit.compare_effective_configuration(
            unrelated_baseline, unrelated_mount_removal,
            allowed_setting="PrivateTmp", mount_topology=topology))

        unknown_topology = unit.compare_effective_configuration(
            v257_baseline, v257_candidate, allowed_setting="PrivateTmp",
            mount_topology=None)
        self.assertTrue({"After", "Wants"} & set(unknown_topology),
                        "unknown runtime topology must remain unsupported/inconclusive")

        unknown_profile = {"PrivateTmp": "yes", "After": "tmp.mount rogue.service",
                           "Wants": "tmp.mount", "RequiresMountsFor": "/other"}
        unknown_profile_candidate = dict(unknown_profile, PrivateTmp="no", After="",
                                         Wants="", RequiresMountsFor="")
        self.assertTrue(unit.compare_effective_configuration(
            unknown_profile, unknown_profile_candidate, allowed_setting="PrivateTmp",
            mount_topology=topology), "unknown systemd profile must fail closed")

        wrong_v257_requires = dict(v257_baseline, Requires="network.target var.mount")
        self.assertIn("Requires", unit.compare_effective_configuration(
            v257_baseline, wrong_v257_requires, allowed_setting="PrivateTmp",
            mount_topology=topology))

        for property_name in ("Requires", "BindsTo", "PartOf", "Requisite", "Conflicts"):
            with self.subTest(forbidden_mount_unit_property=property_name):
                before = {"PrivateTmp": "yes", property_name: "tmp.mount app.service"}
                after = {"PrivateTmp": "no", property_name: "app.service"}
                self.assertIn(property_name, unit.compare_effective_configuration(
                    before, after, allowed_setting="PrivateTmp"))

        no_private_tmp_transition = dict(private_tmp_no, PrivateTmp="yes")
        self.assertIn("Wants", unit.compare_effective_configuration(
            baseline, no_private_tmp_transition, allowed_setting="PrivateTmp"))

    def test_runner_shaped_private_tmp_profiles_allow_unrelated_runtime_requirements(self):
        runtime_paths = (
            "/run/little-mester-vm-workspace "+
            "/run/little-mester-vm-workspace-share"
        )
        topology = unit.private_tmp_mount_topology({"/", "/tmp", "/var", "/var/tmp"})
        # systemctl show includes both path properties even when one is empty.
        # Keep the other dependency properties representative of the full runner
        # query, including unrelated runtime mount requirements.
        v255 = {
            "PrivateTmp": "yes", "RequiresMountsFor": f"/var/tmp {runtime_paths}",
            "WantsMountsFor": "", "Requires": "network.target -.mount var.mount var-tmp.mount",
            "Wants": "tmp.mount app.service",
            "After": "network.target -.mount tmp.mount var.mount var-tmp.mount systemd-tmpfiles-setup.service",
            "Before": "shutdown.target", "BindsTo": "app.service",
            "PartOf": "parent.service", "Conflicts": "conflict.service",
            "Requisite": "required.service",
        }
        v255_without_private_tmp = dict(
            v255, PrivateTmp="no", RequiresMountsFor=runtime_paths,
            Requires="network.target", Wants="app.service", After="network.target")
        self.assertEqual(unit.private_tmp_systemd_profile(v255), "v255")
        self.assertEqual(unit.compare_effective_configuration(
            v255, v255_without_private_tmp, allowed_setting="PrivateTmp",
            mount_topology=topology), {})

        v257 = {
            "PrivateTmp": "yes", "RequiresMountsFor": runtime_paths,
            "WantsMountsFor": "/tmp /var/tmp", "Requires": "network.target",
            "Wants": "app.service tmp.mount var.mount var-tmp.mount",
            "After": "network.target tmp.mount var.mount var-tmp.mount systemd-tmpfiles-setup.service",
            "Before": "shutdown.target", "BindsTo": "app.service",
            "PartOf": "parent.service", "Conflicts": "conflict.service",
            "Requisite": "required.service",
        }
        v257_without_private_tmp = dict(
            v257, PrivateTmp="no", WantsMountsFor="", Wants="app.service",
            After="network.target")
        self.assertEqual(unit.private_tmp_systemd_profile(v257), "v257")
        self.assertEqual(unit.compare_effective_configuration(
            v257, v257_without_private_tmp, allowed_setting="PrivateTmp",
            mount_topology=topology), {})

    def test_private_tmp_profile_detection_rejects_mixed_or_ambiguous_paths(self):
        ambiguous = (
            # Partial WantsMountsFor sets are neither supported upstream shape.
            {"RequiresMountsFor": "/var/tmp", "WantsMountsFor": "/tmp"},
            {"RequiresMountsFor": "", "WantsMountsFor": "/var/tmp"},
            # A private-tmp path in both properties mixes v255 and v257 semantics.
            {"RequiresMountsFor": "/var/tmp /run/little-mester-vm-workspace",
             "WantsMountsFor": "/tmp /var/tmp"},
        )
        for profile in ambiguous:
            with self.subTest(profile=profile):
                self.assertIsNone(unit.private_tmp_systemd_profile(profile))
                baseline = dict(profile, PrivateTmp="yes", After="tmp.mount rogue.service",
                                Wants="tmp.mount rogue.service")
                candidate = dict(baseline, PrivateTmp="no", After="", Wants="")
                self.assertTrue(unit.compare_effective_configuration(
                    baseline, candidate, allowed_setting="PrivateTmp",
                    mount_topology={"/tmp": ("-.mount", "tmp.mount"),
                                    "/var/tmp": ("-.mount", "var.mount", "var-tmp.mount")}))

    def test_effective_configuration_mismatches_are_json_serializable(self):
        mismatch = unit.compare_effective_configuration(
            {"After": "a.service b.service"}, {"After": "a.service c.service"})
        self.assertEqual(json.loads(json.dumps(mismatch)), {
            "After": {"baseline": ["a.service", "b.service"],
                      "candidate": ["a.service", "c.service"]},
        })

    def test_exec_configuration_normalization_discards_only_dynamic_metadata(self):
        before = ("{ path=/usr/bin/sleep ; argv[]=/usr/bin/sleep 90 ; ignore_errors=no ; "
                  "start_time=[Mon 2026-11-02 10:00:00 UTC] ; stop_time=n/a ; pid=123 ; "
                  "code=(null) ; status=0 }")
        after = ("{ path=/usr/bin/sleep ; argv[]=/usr/bin/sleep 90 ; ignore_errors=no ; "
                 "start_time=[Sat 2026-11-21 13:17:42 UTC] ; stop_time=n/a ; pid=987 ; "
                 "code=exited ; status=0 }")
        self.assertEqual(unit.normalize_systemd_exec(before), unit.normalize_systemd_exec(after))
        changed = after.replace("argv[]=/usr/bin/sleep 90", "argv[]=/usr/bin/sleep 91")
        self.assertNotEqual(unit.normalize_systemd_exec(before), unit.normalize_systemd_exec(changed))
        changed = after.replace("ignore_errors=no", "ignore_errors=yes")
        self.assertNotEqual(unit.normalize_systemd_exec(before), unit.normalize_systemd_exec(changed))

    def test_preserved_runtime_lifecycle_captures_healthy_identity_before_stop_and_restarts(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = tuple(pathlib.Path(temporary) / f"runtime-{index}" for index in range(3))
            for path in paths:
                path.mkdir(mode=0o700)
            events = []

            def stop():
                events.append("stop")

            def restart():
                events.append("start")
                return True

            result = unit.run_preserved_runtime_lifecycle(
                paths, first_start_healthy=True, stop=stop, restart=restart)
            self.assertEqual(events, ["stop", "start", "stop"])
            self.assertEqual(result, "EXERCISED")
            events.clear()
            self.assertEqual(unit.run_preserved_runtime_lifecycle(
                paths, first_start_healthy=False, stop=stop, restart=restart),
                "NOT_EXERCISED")
            self.assertEqual(events, [])

    def test_preserved_runtime_lifecycle_rejects_identity_replacement_during_stop_or_restart(self):
        for replace_during in ("stop", "restart"):
            with self.subTest(replace_during=replace_during), tempfile.TemporaryDirectory() as temporary:
                path = pathlib.Path(temporary) / "runtime"
                path.mkdir(mode=0o700)

                def replace():
                    replacement = pathlib.Path(temporary) / "replacement"
                    replacement.mkdir(mode=0o700)
                    path.rmdir()
                    replacement.rename(path)

                def stop():
                    if replace_during == "stop":
                        replace()

                def restart():
                    if replace_during == "restart":
                        replace()
                    return True

                with self.assertRaisesRegex(RuntimeError, "identity"):
                    unit.run_preserved_runtime_lifecycle(
                        (path,), first_start_healthy=True, stop=stop, restart=restart)

    def test_preserved_runtime_lifecycle_checks_the_third_workspace_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = tuple(pathlib.Path(temporary) / f"runtime-{index}" for index in range(3))
            for path in paths:
                path.mkdir(mode=0o700)

            def replace_third():
                replacement = pathlib.Path(temporary) / "replacement"
                replacement.mkdir(mode=0o700)
                paths[2].rmdir()
                replacement.rename(paths[2])

            with self.assertRaisesRegex(RuntimeError, "identity"):
                unit.run_preserved_runtime_lifecycle(
                    paths, first_start_healthy=True, stop=replace_third,
                    restart=lambda: True)

    def test_preserved_restart_uses_a_fresh_distinct_journal_cursor(self):
        cursors = iter(("first-cursor", "restart-cursor"))
        started = []

        def attempt(previous=None):
            return unit.run_fresh_cursor_attempt(
                lambda: next(cursors), lambda: started.append("start") or True,
                previous_cursor=previous)

        first_cursor, first_result = attempt()
        restart_cursor, restart_result = attempt(first_cursor)
        self.assertTrue(first_result and restart_result)
        self.assertNotEqual(first_cursor, restart_cursor)
        self.assertEqual(started, ["start", "start"])
        with self.assertRaisesRegex(RuntimeError, "fresh journal cursor"):
            unit.run_fresh_cursor_attempt(lambda: first_cursor, lambda: started.append("bad"),
                                          previous_cursor=first_cursor)
        self.assertEqual(started, ["start", "start"])

    def test_parent_graph_captures_paths_before_cursor_and_start(self):
        events = []
        paths, cursor, result = unit.run_attempt_with_path_snapshot(
            lambda: events.append("paths") or {"runtime": "before"},
            lambda: events.append("cursor") or "fresh-cursor",
            lambda: events.append("start") or "started")
        self.assertEqual(paths, {"runtime": "before"})
        self.assertEqual((cursor, result), ("fresh-cursor", "started"))
        self.assertEqual(events, ["paths", "cursor", "start"])

        module = ast.parse(SCRIPT.read_text())
        reproduction = next(node for node in module.body
                            if isinstance(node, ast.FunctionDef)
                            and node.name == "run_production_dependency_reproduction")
        graph_attempts = [node for node in ast.walk(reproduction)
                          if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                          and node.func.id == "run_attempt_with_path_snapshot"]
        self.assertEqual(len(graph_attempts), 1)
        graph_snapshot_assignment = next(node for node in ast.walk(reproduction)
                                         if isinstance(node, ast.Assign)
                                         and any(isinstance(target, ast.Tuple)
                                                 and any(isinstance(item, ast.Name)
                                                         and item.id == "graph_prestart"
                                                         for item in target.elts)
                                                 for target in node.targets))
        self.assertIs(graph_snapshot_assignment.value, graph_attempts[0])

    def test_runner_wires_real_attempt_and_final_cleanup_helpers(self):
        module = ast.parse(SCRIPT.read_text())
        reproduction = next(node for node in module.body
                            if isinstance(node, ast.FunctionDef)
                            and node.name == "run_production_dependency_reproduction")
        run_case = next(node for node in ast.walk(reproduction)
                        if isinstance(node, ast.FunctionDef) and node.name == "run_case")
        attempt_calls = [node for node in ast.walk(run_case)
                         if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                         and node.func.id == "run_fresh_cursor_attempt"]
        self.assertEqual(len(attempt_calls), 1)
        self.assertTrue(any(isinstance(node, ast.Name) and node.id == "preserve_cursor"
                            for node in ast.walk(attempt_calls[0])))
        finalizers = [node for node in ast.walk(reproduction)
                      if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                      and node.func.id == "finalize_disposable_units"]
        self.assertEqual(len(finalizers), 1)

        cursors = iter(("first", "restart"))
        started = []
        first, _ = unit.run_fresh_cursor_attempt(
            lambda: next(cursors), lambda: started.append("first"), previous_cursor=None)
        restart, _ = unit.run_fresh_cursor_attempt(
            lambda: next(cursors), lambda: started.append("restart"), previous_cursor=first)
        self.assertNotEqual(first, restart)
        self.assertEqual(started, ["first", "restart"])
        with self.assertRaisesRegex(RuntimeError, "identity"):
            with tempfile.TemporaryDirectory() as temporary:
                path = pathlib.Path(temporary) / "runtime"
                path.mkdir()

                def replace_identity():
                    replacement = pathlib.Path(temporary) / "replacement"
                    replacement.mkdir()
                    path.rmdir()
                    replacement.rename(path)

                unit.run_preserved_runtime_lifecycle(
                    (path,), first_start_healthy=True, stop=replace_identity,
                    restart=lambda: True)

    def test_final_cleanup_stops_cleans_runtime_resets_then_removes_evidence_and_reloads(self):
        events = []
        units = ("one.service", "two.service")
        unit.finalize_disposable_units(
            units=units,
            stop_units=lambda names: events.append(("stop", names)),
            verify_stopped=lambda name: events.append(("verify", name)),
            reset_failed=lambda names: events.append(("reset", names)),
            runtime_cleanup=lambda: events.append(("runtime",)),
            evidence_cleanup=lambda: events.append(("evidence",)),
            daemon_reload=lambda: events.append(("reload",)))
        self.assertEqual(events, [
            ("stop", units), ("verify", units[0]), ("verify", units[1]),
            ("runtime",), ("reset", units),
            ("verify", units[0]), ("verify", units[1]),
            ("evidence",), ("reload",),
        ])

    def test_runtime_capture_failure_during_primary_failure_stops_but_preserves_evidence(self):
        events = []
        units = ("one.service", "two.service")

        def finalize():
            events.append(("destructive-finalize",))

        with self.assertRaisesRegex(RuntimeError, "primary assertion failure"):
            try:
                raise RuntimeError("primary assertion failure")
            finally:
                primary = sys.exc_info()[1]
                result = unit.finalize_disposable_units_after_runtime_capture(
                    units=units,
                    stop_units=lambda names: events.append(("stop", names)),
                    verify_stopped=lambda name: events.append(("verify", name)),
                    finalize=finalize,
                    capture_error=RuntimeError("unexpected runtime directory identity"),
                    active_error=primary,
                    emit=events.append)
                self.assertEqual(result, "EVIDENCE_PRESERVED")

        self.assertEqual(events, [
            ("stop", units), ("verify", units[0]), ("verify", units[1]),
            ("workspace_bind_reproduction_cleanup=PARTIAL units_stopped=true "
             "runtime_cleanup=SKIPPED evidence_removed=false"),
        ])
        self.assertNotIn(("destructive-finalize",), events)

    def test_runtime_capture_failure_without_primary_error_is_reported_after_safe_stop(self):
        events = []
        with self.assertRaisesRegex(RuntimeError, "runtime identity capture failed"):
            unit.finalize_disposable_units_after_runtime_capture(
                units=("one.service",),
                stop_units=lambda names: events.append(("stop", names)),
                verify_stopped=lambda name: events.append(("verify", name)),
                finalize=lambda: events.append(("destructive-finalize",)),
                capture_error=RuntimeError("runtime identity capture failed"),
                active_error=None,
                emit=events.append)
        self.assertEqual(events, [
            ("stop", ("one.service",)), ("verify", "one.service"),
            ("workspace_bind_reproduction_cleanup=PARTIAL units_stopped=true "
             "runtime_cleanup=SKIPPED evidence_removed=false"),
        ])
        self.assertNotIn(("destructive-finalize",), events)

    def test_final_reset_failure_keeps_unit_evidence_but_cleans_stopped_runtime_paths(self):
        events = []

        def reset_failed(names):
            events.append(("reset", names))
            raise RuntimeError("reset diagnostics failure")

        with self.assertRaisesRegex(RuntimeError, "reset diagnostics failure"):
            unit.finalize_disposable_units(
                units=("failed.service",),
                stop_units=lambda names: events.append(("stop", names)),
                verify_stopped=lambda name: events.append(("verify", name)),
                reset_failed=reset_failed,
                runtime_cleanup=lambda: events.append(("runtime-cleanup",)),
                evidence_cleanup=lambda: events.append(("evidence-cleanup",)),
                daemon_reload=lambda: events.append(("daemon-reload",)))
        self.assertEqual(events, [
            ("stop", ("failed.service",)),
            ("verify", "failed.service"),
            ("runtime-cleanup",),
            ("reset", ("failed.service",)),
        ])

    def test_final_unit_name_helper_covers_every_file_and_runner_wires_complete_tuple(self):
        variants = {"private-tmp": "repro-private-tmp.service",
                    "protect-home": "repro-protect-home.service"}
        quote_units = ("repro-unquoted.service", "repro-quoted-reverse.service")
        expected = ("repro-workspace.service", "repro-graph-workspace.service",
                    "repro-fragment.service",
                    "repro-proxy.service", "repro-metrics.service", "repro-vm.service",
                    *quote_units, *variants.values())
        names = unit.disposable_final_unit_names(
            "repro-workspace.service", "repro-fragment.service", "repro-graph-workspace.service",
            "repro-proxy.service", "repro-metrics.service", "repro-vm.service",
            quote_units, variants)
        self.assertEqual(names, expected)
        self.assertEqual(len(names), len(set(names)))
        observed = []
        unit.finalize_disposable_units(
            units=names,
            stop_units=lambda selected: observed.append(("stop", selected)),
            verify_stopped=lambda selected: observed.append(("verify", selected)),
            reset_failed=lambda selected: observed.append(("reset", selected)),
            runtime_cleanup=lambda: observed.append(("runtime",)),
            evidence_cleanup=lambda: observed.append(("evidence",)),
            daemon_reload=lambda: observed.append(("reload",)))
        self.assertEqual(observed[0], ("stop", expected))
        self.assertEqual(observed[1:1 + len(expected)],
                         [("verify", name) for name in expected])
        runtime_index = 1 + len(expected)
        self.assertEqual(observed[runtime_index], ("runtime",))
        reset_index = runtime_index + 1
        self.assertEqual(observed[reset_index], ("reset", expected))
        self.assertEqual(observed[reset_index + 1:reset_index + 1 + len(expected)],
                         [("verify", name) for name in expected])

        module = ast.parse(SCRIPT.read_text())
        reproduction = next(node for node in module.body
                            if isinstance(node, ast.FunctionDef)
                            and node.name == "run_production_dependency_reproduction")
        assignment = next(node for node in ast.walk(reproduction)
                          if isinstance(node, ast.Assign)
                          and any(isinstance(target, ast.Name)
                                  and target.id == "final_unit_names" for target in node.targets))
        self.assertEqual(assignment.value.func.id, "disposable_final_unit_names")
        finalizer = next(node for node in ast.walk(reproduction)
                         if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                         and node.func.id == "finalize_disposable_units")
        unit_arg = next(keyword.value for keyword in finalizer.keywords if keyword.arg == "units")
        self.assertIsInstance(unit_arg, ast.Name)
        self.assertEqual(unit_arg.id, "final_unit_names")
        # Every entry in the writer's files payload is represented by the helper's
        # production call inputs; variants are added as a complete values tuple.
        self.assertIn("*tuple(variant_units.values())", ast.get_source_segment(
            SCRIPT.read_text(), next(node for node in ast.walk(module)
                                     if isinstance(node, ast.FunctionDef)
                                     and node.name == "disposable_final_unit_names")))

    def test_final_cleanup_runtime_failure_skips_evidence_removal_callback(self):
        events = []

        def failing_runtime_cleanup():
            events.append("runtime")
            raise RuntimeError("runtime cleanup failed")

        with self.assertRaisesRegex(RuntimeError, "runtime cleanup failed"):
            unit.finalize_disposable_units(
                units=("variant.service",), stop_units=lambda names: events.append("stop"),
                verify_stopped=lambda name: events.append(("verify", name)),
                reset_failed=lambda names: events.append("reset"),
                runtime_cleanup=failing_runtime_cleanup,
                evidence_cleanup=lambda: events.append("evidence"),
                daemon_reload=lambda: events.append("reload"))
        self.assertIn("runtime", events)
        self.assertNotIn("evidence", events)
        self.assertNotIn("reload", events)

    def test_final_cleanup_failures_leave_unit_and_dropin_evidence_untouched(self):
        for failing_stage in ("preflight", "destructive"):
            with self.subTest(failing_stage=failing_stage), tempfile.TemporaryDirectory() as temporary:
                root = pathlib.Path(temporary)
                artifact = root / "unit.service"
                artifact.write_text("unit evidence")
                dropin = root / "unit.service.d"
                dropin.mkdir()
                (dropin / "20-test.conf").write_text("drop-in evidence")
                events = []

                def runtime_cleanup():
                    events.append("runtime-preflight")
                    if failing_stage == "preflight":
                        raise RuntimeError("runtime preflight failed")
                    events.append("runtime-destructive")
                    raise RuntimeError("runtime destructive cleanup failed")

                def evidence_cleanup():
                    events.append("evidence")
                    artifact.unlink()

                with self.assertRaisesRegex(RuntimeError, "runtime"):
                    unit.finalize_disposable_units(
                        units=("unit.service",), stop_units=lambda names: events.append("stop"),
                        verify_stopped=lambda name: events.append("verify"),
                        reset_failed=lambda names: events.append("reset"),
                        runtime_cleanup=runtime_cleanup, evidence_cleanup=evidence_cleanup,
                        daemon_reload=lambda: events.append("reload"))
                self.assertNotIn("evidence", events)
                self.assertNotIn("reload", events)
                self.assertEqual(artifact.read_text(), "unit evidence")
                self.assertEqual((dropin / "20-test.conf").read_text(), "drop-in evidence")

    def test_runtime_cleanup_preflight_failure_preserves_unit_and_dropin_artifacts(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            artifact = root / "unit.service"
            artifact.write_text("unit evidence")
            dropin = root / "unit.service.d"
            dropin.mkdir()
            (dropin / "20-test.conf").write_text("drop-in evidence")
            runtime = root / "runtime"
            runtime.mkdir()
            expected = {str(runtime): unit.runtime_directory_identity(os.lstat(runtime))}
            (runtime / "unexpected").touch()
            evidence_removed = []

            with self.assertRaisesRegex(RuntimeError, "non-empty"):
                unit.cleanup_runtime_before_evidence(
                    lambda: unit.remove_runtime_directories(expected),
                    lambda: evidence_removed.append(artifact.unlink()))
            self.assertEqual(evidence_removed, [])
            self.assertEqual(artifact.read_text(), "unit evidence")
            self.assertEqual((dropin / "20-test.conf").read_text(), "drop-in evidence")

            (runtime / "unexpected").unlink()
            replacement = root / "replacement"
            replacement.mkdir()
            runtime.rmdir()
            replacement.rename(runtime)
            with self.assertRaisesRegex(RuntimeError, "identity"):
                unit.cleanup_runtime_before_evidence(
                    lambda: unit.remove_runtime_directories(expected),
                    lambda: evidence_removed.append(artifact.unlink()))
            self.assertEqual(evidence_removed, [])
            self.assertEqual(artifact.read_text(), "unit evidence")
            self.assertEqual((dropin / "20-test.conf").read_text(), "drop-in evidence")
            self.assertTrue(runtime.is_dir())

    def test_retained_runtime_cleanup_requires_exact_inode_and_preflights_all(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            first, second = root / "first", root / "second"
            first.mkdir(mode=0o700)
            second.mkdir(mode=0o700)
            expected = {str(path): unit.runtime_directory_identity(os.lstat(path))
                        for path in (first, second)}
            (first / "payload").touch()
            with self.assertRaisesRegex(RuntimeError, "non-empty"):
                unit.remove_runtime_directories(expected)
            self.assertTrue(second.is_dir(), "cleanup must preflight all paths before deletion")
            (first / "payload").unlink()
            replacement = root / "replacement"
            replacement.mkdir(mode=0o700)
            first.rmdir()
            replacement.rename(first)
            with self.assertRaisesRegex(RuntimeError, "identity"):
                unit.remove_runtime_directories({str(first): expected[str(first)]})
            self.assertTrue(first.is_dir(), "replacement inode must not be removed")
            first.rmdir()
            unit.remove_runtime_directories({str(second): expected[str(second)]})
            self.assertFalse(second.exists())

    def test_protected_privileged_writer_rolls_back_owned_files_and_directories(self):
        helper = unit.SYSTEM_UNIT_HELPER
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            payload = {
                "units": {
                    "lm-vm-workspace-repro-test.service": "unit content",
                },
                "dropins": {
                    "lm-vm-workspace-repro-test.service.d/20-workspace.conf": "drop-in",
                },
            }
            failure = OSError("injected drop-in create failure")
            original_open = os.open

            def fail_dropin_open(path, *args, **kwargs):
                if str(path).endswith("20-workspace.conf"):
                    raise failure
                return original_open(path, *args, **kwargs)

            with mock.patch.object(helper.os, "open", side_effect=fail_dropin_open):
                with self.assertRaises(OSError) as raised:
                    helper.write_systemd_units(payload, root=root)
            self.assertIs(raised.exception, failure)
            self.assertEqual(list(root.iterdir()), [])

    def test_production_shaped_dependency_reproduction_uses_unit_dropin(self):
        template = (ROOT / "systemd/little-mester-vm-workspace.service").read_text()
        helper_path = pathlib.Path("/run/lm-ci-system-unit-probe.test.py")
        with mock.patch.object(unit, "_system_unit_helper_path", return_value=helper_path):
            unit_text, dropin_text = unit.production_workspace_reproduction_config(
                template, user="ci-owner", group="ci-group", vm_unit="sample-vm.service",
                workspace=pathlib.Path("/tmp/ci-workspace"),
                destination="/run/little-mester-vm-workspace-share")
        match = re.search(r"^ExecStart=(.*)$", unit_text, re.MULTILINE)
        self.assertIsNotNone(match)
        argv = shlex.split(match.group(1))
        self.assertEqual(argv[:4], ["/usr/bin/python3", "-I",
                                    str(helper_path),
                                    "workspace-bind-probe"])
        self.assertNotIn("-c", argv)
        self.assertNotIn("BindPaths=", unit_text)
        self.assertEqual(dropin_text, unit.WORKSPACE_MODULE._systemd_bind_path(
            pathlib.Path("/tmp/ci-workspace")))
        self.assertIn("BindPaths=", dropin_text)
        merged = ("# /run/systemd/system/sample-vm-workspace.service\n" + unit_text
                  + "# /run/systemd/system/sample-vm-workspace.service.d/20-workspace.conf\n"
                  + dropin_text)
        self.assertTrue(unit.merged_workspace_dropin_matches(merged, 0, dropin_text))
        self.assertFalse(unit.merged_workspace_dropin_matches(merged, 1, dropin_text))
        self.assertFalse(unit.merged_workspace_dropin_matches(unit_text, 0, dropin_text))

    def test_hosted_workspace_matrix_compares_standalone_graph_and_bind_placement(self):
        template = (ROOT / "systemd/little-mester-vm-workspace.service").read_text()
        with mock.patch.object(unit, "_system_unit_helper_path",
                               return_value=pathlib.Path("/run/lm-ci-system-unit-probe.test.py")):
            base, dropin = unit.production_workspace_reproduction_config(
                template, user="ci-owner", group="ci-group", vm_unit="sample-vm.service",
                workspace=pathlib.Path("/tmp/ci-workspace"),
                destination="/run/little-mester-vm-workspace-share")
        directive = 'BindPaths=/tmp/ci-workspace:/run/little-mester-vm-workspace-share\n'
        fragment = unit.production_workspace_fragment_config(base, directive)
        self.assertEqual(dropin, unit.WORKSPACE_MODULE._systemd_bind_path(
            pathlib.Path("/tmp/ci-workspace")))
        self.assertEqual(directive, dropin.replace("[Service]\n", "", 1))
        self.assertEqual(fragment.replace(directive, "", 1), base)
        self.assertNotIn("BindPaths=", base)
        self.assertIn(directive, fragment)

        source = SCRIPT.read_text()
        reproduction = source[source.index("def run_production_dependency_reproduction"):
                              source.index("def remove_disposable_workspace")]
        self.assertIn('"dropin-standalone"', reproduction)
        self.assertIn('"dropin-parent-graph"', reproduction)
        self.assertIn('"fragment-standalone"', reproduction)
        self.assertIn('"start_unit": vm_unit', reproduction)
        self.assertIn('"host_before_start": prestart', reproduction)
        self.assertIn('"host_before_start": graph_prestart', reproduction)
        self.assertIn('_host_path_evidence(pathlib.Path(destination))', reproduction)
        self.assertIn('"/usr/bin/systemctl", "show", "--no-pager"', reproduction)
        self.assertIn('"/usr/bin/systemctl", "cat", "--no-pager"', reproduction)
        self.assertIn("journal_cursor_command()", reproduction)
        self.assertIn("journal_after_cursor_command(cursor, effective_unit)", reproduction)
        self.assertIn('"classification": classify_namespace_diagnostic(classification, diagnostic)',
                      reproduction)
        self.assertIn('"classification": graph_classification', reproduction)
        self.assertIn("journal_cursor_command()", reproduction)
        self.assertIn("journal_after_cursor_command(graph_cursor, graph_workspace_unit)", reproduction)

    def test_workspace_sandbox_variants_change_only_the_named_dropin_setting(self):
        template = (ROOT / "systemd/little-mester-vm-workspace.service").read_text()
        helper_path = pathlib.Path("/run/lm-ci-system-unit-probe.test.py")
        with mock.patch.object(unit, "_system_unit_helper_path", return_value=helper_path):
            base, bind_dropin = unit.production_workspace_reproduction_config(
                template, user="ci-owner", group="ci-group", vm_unit="sample-vm.service",
                workspace=pathlib.Path("/tmp/ci-workspace"),
                destination="/run/little-mester-vm-workspace-share")
        variants = unit.production_workspace_diagnostic_variants()
        expected = {
            "no-exec-paths": "NoExecPaths", "exec-paths": "ExecPaths",
            "protect-control-groups": "ProtectControlGroups", "protect-home": "ProtectHome",
            "protect-system": "ProtectSystem", "read-write-paths": "ReadWritePaths",
            "private-tmp": "PrivateTmp", "runtime-directory-preserve": "RuntimeDirectoryPreserve",
        }
        self.assertEqual(set(variants), set(expected))
        self.assertEqual(bind_dropin, '[Service]\nBindPaths=/tmp/ci-workspace:/run/little-mester-vm-workspace-share\n')
        self.assertNotIn("BindPaths=", base)
        for label, fragment in variants.items():
            directives = [line.split("=", 1)[0] for line in fragment.splitlines()
                          if line and not line.startswith("[")]
            self.assertEqual(directives, [expected[label]], label)
            self.assertNotIn("BindPaths=", fragment, label)
            # The variant is a separate drop-in layered onto the exact same unit and
            # production-shaped BindPaths drop-in, not an inline/template mutation.
            with mock.patch.object(unit, "_system_unit_helper_path",
                                   return_value=helper_path):
                self.assertEqual(base, unit.production_workspace_reproduction_config(
                    template, user="ci-owner", group="ci-group", vm_unit="sample-vm.service",
                    workspace=pathlib.Path("/tmp/ci-workspace"),
                    destination="/run/little-mester-vm-workspace-share")[0])
                self.assertEqual(bind_dropin, unit.production_workspace_reproduction_config(
                    template, user="ci-owner", group="ci-group", vm_unit="sample-vm.service",
                    workspace=pathlib.Path("/tmp/ci-workspace"),
                    destination="/run/little-mester-vm-workspace-share")[1])

        source = SCRIPT.read_text()
        reproduction = source[source.index("def run_production_dependency_reproduction"):
                              source.index("def remove_disposable_workspace")]
        self.assertIn('variant_units = {label: f"{prefix}-{label}.service"', reproduction)
        self.assertIn('f"{name}.d/30-{label}.conf"', reproduction)
        self.assertIn('[workspace_dropin, variant_dropins[label]]', reproduction)
        self.assertIn('"properties": state', reproduction)
        self.assertIn('"classification": classify_namespace_diagnostic(classification, diagnostic)',
                      reproduction)
        self.assertIn('"host_before_start": prestart', reproduction)
        self.assertIn('"host_after_start":', reproduction)

    def test_runtime_directory_lifetime_variant_records_and_cleans_preserved_paths(self):
        variants = unit.production_workspace_diagnostic_variants()
        self.assertEqual(variants["runtime-directory-preserve"],
                         "RuntimeDirectoryPreserve=yes\n")
        source = SCRIPT.read_text()
        reproduction = source[source.index("def run_production_dependency_reproduction"):
                              source.index("def remove_disposable_workspace")]
        self.assertIn('"runtime_directories_after_stop": after_stop', reproduction)
        self.assertIn('"RuntimeDirectoryPreserve=yes intentionally retains service runtime paths"',
                      reproduction)
        helper_source = pathlib.Path(unit.SYSTEM_UNIT_HELPER.__file__).read_text()
        self.assertIn("preserving changed or foreign runtime directory identity mismatch", helper_source)
        self.assertIn("preserving non-empty runtime directory", helper_source)
        self.assertIn('"lifetime_probe": "NOT_EXERCISED"', reproduction)
        self.assertIn('classification == "NOT_REPRODUCED"', reproduction)
        self.assertNotIn("reset_failed_and_verify((start_unit,))", reproduction)
        self.assertIn("workspace_runtime_paths = runtime_paths[:3]", reproduction)
        self.assertNotIn("runtime_paths[:2]", reproduction)

    def test_preserved_runtime_fixture_requires_expected_service_owner_group_and_mode(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = pathlib.Path(temporary) / "runtime"
            path.mkdir(mode=0o750)
            path.chmod(0o750)
            info = os.lstat(path)
            identity = unit.runtime_directory_identity(
                info, expected_uid=os.getuid(), expected_gid=os.getgid(), expected_mode=0o750)
            self.assertEqual(identity["uid"], os.getuid())
            self.assertEqual(identity["gid"], os.getgid())
            self.assertEqual(identity["mode"], 0o750)
            for expected in ({"expected_uid": os.getuid() + 1},
                             {"expected_gid": os.getgid() + 1},
                             {"expected_mode": 0o700}):
                with self.subTest(expected=expected), self.assertRaisesRegex(RuntimeError,
                                                                            "expected service"):
                    unit.runtime_directory_identity(info, **expected)

    def test_journal_cursor_is_global_then_attempt_slice_is_unit_filtered(self):
        self.assertEqual(unit.journal_cursor_command(), [
            "/usr/bin/sudo", "-n", "/usr/bin/journalctl", "--no-pager",
            "--show-cursor", "-n", "0",
        ])
        cursor = "s=global-cursor"
        self.assertEqual(unit.journal_after_cursor_command(cursor, "fresh.service"), [
            "/usr/bin/sudo", "-n", "/usr/bin/journalctl", "--no-pager",
            f"--after-cursor={cursor}", "-n", "40", "-u", "fresh.service",
        ])
        self.assertEqual(unit.journal_after_cursor_command(cursor), [
            "/usr/bin/sudo", "-n", "/usr/bin/journalctl", "--no-pager",
            f"--after-cursor={cursor}", "-n", "40",
        ])
        self.assertNotIn("-u", unit.journal_cursor_command())

    def test_protected_runtime_cleanup_preflights_before_deleting(self):
        helper = unit.SYSTEM_UNIT_HELPER

        def identity(path):
            info = os.lstat(path)
            return {"device": info.st_dev, "inode": info.st_ino, "uid": info.st_uid,
                    "gid": info.st_gid, "mode": stat.S_IMODE(info.st_mode)}

        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            valid = root / "a-valid"
            replacement = root / "z-replacement"
            valid.mkdir()
            replacement.mkdir()
            expected = {"a-valid": identity(valid), "z-replacement": identity(replacement)}
            helper.runtime_directory_cleanup(root, expected, remove=False)
            self.assertTrue(valid.is_dir(), "preflight must not remove runtime paths")
            replacement.rename(root / "z-original-inode")
            replacement.mkdir()
            with self.assertRaisesRegex(RuntimeError, "identity mismatch"):
                helper.runtime_directory_cleanup(root, expected)
            self.assertTrue(valid.is_dir(), "valid path was deleted before identity preflight completed")
            self.assertTrue(replacement.is_dir())

        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            valid = root / "a-valid"
            nonempty = root / "z-nonempty"
            valid.mkdir()
            nonempty.mkdir()
            (nonempty / "unexpected").write_text("preserve")
            expected = {"a-valid": identity(valid), "z-nonempty": identity(nonempty)}
            with self.assertRaisesRegex(RuntimeError, "non-empty runtime directory"):
                helper.runtime_directory_cleanup(root, expected)
            self.assertTrue(valid.is_dir(), "valid path was deleted before emptiness preflight completed")
            self.assertTrue((nonempty / "unexpected").is_file())
            (nonempty / "unexpected").unlink()
            helper.runtime_directory_cleanup(root, expected)
            self.assertFalse(valid.exists())
            self.assertFalse(nonempty.exists())

    def test_bind_reproduction_separates_controller_source_from_systemd_runtime_lifetime(self):
        source = SCRIPT.read_text()
        section = source[source.index("def run_workspace_bind_reproductions"):
                         source.index("def remove_disposable_workspace")]
        case = source[source.index("def _bind_repro_case"):
                      source.index("def run_workspace_bind_reproductions")]
        self.assertIn('temp_parent = pathlib.Path("/var/tmp")', section)
        self.assertIn("tempfile.mkdtemp(", section)
        self.assertIn('outside_created = os.lstat(outside)', section)
        self.assertIn('_require_runner_directory(outside, outside_identity)', section)
        self.assertIn('"--property=RuntimeDirectoryPreserve=no"', case)
        self.assertNotIn('"--collect"', case)
        self.assertIn('"stop-transient-systemd-unit"', case)
        self.assertIn('"verify-systemd-runtime-directory-cleanup"', case)
        self.assertIn("primary_error: BaseException | None = None", case)
        self.assertIn("if cleanup_errors and primary_error is None", case)
        self.assertIn('"before-case-{kind}-{protect}"', section)
        self.assertIn('"after-case-{kind}-{protect}"', section)
        self.assertIn("if primary_error is None:", section)
        self.assertIn('"remove-exact-harness-owned-control-source"', section)

    def test_fixed_singleton_acceptance_and_cleanup_helpers_are_not_dispatched(self):
        source = SCRIPT.read_text()
        main = source[source.index("def main() -> int:"):]
        for retired in (
                "--system-acceptance", "--system-vm", "--guest-persistence-marker",
                "invoke_shared_acceptance(", "invoke_verified_cleanup(",
                "invoke_lab(", "force_systemd_fallback(",
                "force_systemd_sigkill_recovery("):
            self.assertNotIn(retired, main)
        self.assertIn("fixed-singleton lifecycle qualification is retired", main)
        self.assertIn("--namespace-diagnostics", main)
        self.assertIn("--bootstrap-profile-control", main)
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        self.assertNotIn("production-systemd-vm-acceptance", workflow)
        self.assertIn("vm-profile-integration:", workflow)

    def test_fixed_disk_identity_uses_privileged_stat_for_only_fixed_regular_disk(self):
        command = ["/usr/bin/sudo", "-n", "/usr/bin/stat", "--format=%F:%d:%i", "--",
                   "/var/lib/little-mester-vm/disk.qcow2"]
        with mock.patch.object(unit.subprocess, "run", return_value=SimpleNamespace(
                returncode=0, stdout=b"regular file:2049:123456\n")) as run:
            self.assertEqual(unit.fixed_disk_identity(), (2049, 123456))
        run.assert_called_once_with(command, stdin=unit.subprocess.DEVNULL,
                                    stdout=unit.subprocess.PIPE,
                                    stderr=unit.subprocess.DEVNULL, timeout=5, check=False)

        for code, output in ((1, b""), (0, b"symbolic link:2049:123456\n"),
                             (0, b"regular file:not-a-device:123456\n")):
            with mock.patch.object(unit.subprocess, "run", return_value=SimpleNamespace(
                    returncode=code, stdout=output)), \
                    self.assertRaisesRegex(RuntimeError, "fixed production disk"):
                unit.fixed_disk_identity()

    def test_unit_stop_status_is_not_reported_as_overall_cleanup_success(self):
        stopped = {name: {"ActiveState": "inactive", "MainPID": "0"}
                   for name in (unit.UNIT, unit.PROXY_UNIT,
                                unit.WORKSPACE_UNIT, unit.METRICS_UNIT)}
        output = io.StringIO()
        with mock.patch.object(unit, "service_state", side_effect=lambda name: stopped[name]), \
                mock.patch("sys.stdout", output):
            unit.assert_stopped()
        self.assertIn("production_unit_stopped=PASS", output.getvalue())
        self.assertNotIn("production_unit_cleanup=PASS", output.getvalue())

    def test_retired_cleanup_cli_does_not_mutate_fixture_or_report_success(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp) / ("c" * 40)
            root.mkdir()
            stdout, stderr = io.StringIO(), io.StringIO()
            with mock.patch.dict(os.environ, {"GITHUB_SHA": "c" * 40}), \
                    mock.patch.object(unit, "CI_INSTALL_PARENT", pathlib.Path(temp)), \
                    mock.patch.object(unit, "invoke_verified_cleanup") as cleanup, \
                    mock.patch.object(unit, "remove_disposable_workspace") as remove_workspace, \
                    mock.patch.object(unit.sys, "argv", [str(SCRIPT), "--cleanup"]), \
                    mock.patch("sys.stdout", stdout), mock.patch("sys.stderr", stderr):
                self.assertEqual(unit.main(), 2)
            cleanup.assert_not_called()
            remove_workspace.assert_not_called()
            self.assertTrue(root.is_dir())
            self.assertNotIn("production_unit_cleanup=PASS", stdout.getvalue())
            self.assertNotIn("production_unit_cleanup=PASS", stderr.getvalue())

    def test_terminal_summary_marks_blocked_stages_and_unattempted_cleanup_not_run(self):
        output = io.StringIO()
        with (mock.patch.dict(unit.SYSTEM_UNIT_SUMMARY_STAGES, {}, clear=True),
              contextlib.redirect_stdout(output)):
            unit.record_system_unit_stage(
                "preflight", "FAIL", reason="injected preflight refusal", duration_ms=2)
            unit.record_system_unit_stage(
                "cleanup", "NOT RUN", reason="no production unit start was attempted")
            unit.emit_system_unit_terminal_summary()

        terminal = next(line for line in output.getvalue().splitlines()
                        if line.startswith("production_system_unit_summary="))
        payload = json.loads(terminal.split("=", 1)[1])
        statuses = {item["stage"]: item["status"] for item in payload["stages"]}
        self.assertEqual(payload["outcome"], "FAIL")
        self.assertEqual(payload["attempted_failures"], ["preflight"])
        self.assertEqual(statuses["candidate_install"], "NOT RUN")
        self.assertEqual(statuses["acceptance_checks"], "NOT RUN")
        self.assertEqual(statuses["cleanup"], "NOT RUN")
        stages = {item["stage"]: item for item in payload["stages"]}
        self.assertEqual(
            stages["candidate_install"]["reason"],
            "prerequisite did not pass: preflight (FAIL)")
        self.assertEqual(
            stages["acceptance_checks"]["reason"],
            "prerequisite did not pass: workspace_setup (NOT RUN)")

    def test_fixed_singleton_system_install_dispatch_is_retired(self):
        source = SCRIPT.read_text()
        tree = ast.parse(source)
        main = next(node for node in tree.body
                    if isinstance(node, ast.FunctionDef) and node.name == "main")
        names = {
            node.func.id for node in ast.walk(main)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
        }
        self.assertNotIn("verify_installed_files", names)
        self.assertNotIn("install_pinned_candidate", names)
        self.assertNotIn("invoke_lab", names)
        self.assertNotIn("invoke_verified_cleanup", names)

    def test_startup_diagnostic_sanitizer_redacts_multiline_credentials_and_keys(self):
        diagnostic = "\n".join((
            "REFUSED: profile workspace unit has unsafe identity or privilege state before QEMU",
            "PermissionError: [Errno 13] Permission denied while reading the profile map",
            "Authorization: Bearer bearer-secret-value",
            "KVM_PERSISTENCE_CREATE_AUTHENTICATED",
            'password="two words containing a secret"',
            "token='first line\nsecond secret line'",
            ("-----BEGIN OPENSSH PRIVATE KEY-----\nprivate-key-bytes\n"
             "-----END OPENSSH PRIVATE KEY-----"),
            "ssh-ed25519 " + "A" * 48 + " profile-host-key",
            "sk-" + "x" * 32,
        ))
        sanitized = unit.sanitize_diagnostic_output(diagnostic)
        for secret in ("bearer-secret-value", "two words containing a secret",
                       "second secret line", "private-key-bytes", "A" * 48,
                       "sk-" + "x" * 32):
            self.assertNotIn(secret, sanitized)
        self.assertNotIn("Authorization:", sanitized)
        self.assertNotIn("KVM_PERSISTENCE_CREATE_AUTHENTICATED", sanitized)
        self.assertIn("REFUSED: profile workspace unit has unsafe identity", sanitized)
        self.assertIn("PermissionError: [Errno 13] Permission denied", sanitized)
        self.assertIn("[REDACTED PRIVATE KEY BLOCK]", sanitized)
        multibyte = unit.sanitize_diagnostic_output("界" * 20_000)
        self.assertLessEqual(len(multibyte.encode("utf-8")), unit.DIAGNOSTIC_OUTPUT_LIMIT)
        self.assertLessEqual(
            len(unit.STAGE_REPORTING.sanitize_output("too much", limit=3).encode("utf-8")), 3)

    def test_shared_process_runner_streams_redacted_bounded_output(self):
        script = (
            "import sys; "
            "print('safe-before'); "
            "print('-----BEGIN OPENSSH PRIVATE KEY-----'); "
            "print('private-key-material'); "
            "print('-----END OPENSSH PRIVATE KEY-----'); "
            "print('password=very-secret-value'); "
            "print('private_key=\"multi-line-secret'); "
            "print('continuation-secret\"'); "
            "print('safe-after'); "
            "print('tail-' + 'x' * 300)"
        )
        streamed = io.StringIO()
        result = unit.STAGE_REPORTING.run_process(
            [sys.executable, "-c", script], timeout=5, capture=True, stream=True,
            output_limit=128, stream_limit=4096,
            stdout_stream=streamed, stderr_stream=streamed)
        rendered = streamed.getvalue()
        self.assertIn("safe-before", rendered)
        self.assertIn("safe-after", rendered)
        self.assertIn("[REDACTED PRIVATE KEY BLOCK]", rendered)
        for secret in ("private-key-material", "very-secret-value",
                       "multi-line-secret", "continuation-secret"):
            self.assertNotIn(secret, rendered)
        self.assertLessEqual(len(result.stdout), 128)
        self.assertTrue(result.output_truncated)

    def test_shared_progress_is_observable_before_subprocess_exits(self):
        progress_seen = threading.Event()

        class ProgressStream(io.StringIO):
            def flush(self):
                if '"event":"PROGRESS"' in self.getvalue():
                    progress_seen.set()
                super().flush()

        reporter_output = ProgressStream()
        child_output = io.StringIO()
        timer = unit.STAGE_REPORTING.StageTimer(stream=reporter_output)
        outcome = []

        def execute():
            outcome.append(unit.STAGE_REPORTING.run_process(
                [sys.executable, "-c",
                 "import time; print('child-is-running', flush=True); time.sleep(2)"],
                timeout=4, capture=False, stream=True, stdout_stream=child_output,
                stderr_stream=child_output, reporter=timer,
                stage=unit.Stage.GUEST_READINESS_SSH,
                operation="live_progress_regression", progress_interval=0.05))

        worker = threading.Thread(target=execute)
        worker.start()
        self.assertTrue(progress_seen.wait(1), "shared progress was not flushed while the child ran")
        self.assertTrue(worker.is_alive(), "subprocess exited before progress became observable")
        self.assertIn('"label":"guest_readiness_ssh"', reporter_output.getvalue())
        worker.join(4)
        self.assertFalse(worker.is_alive(), "shared subprocess runner did not reap the child")
        self.assertEqual(len(outcome), 1)
        self.assertIn("child-is-running", child_output.getvalue())

    def test_shared_runner_timeout_kills_and_reaps_child(self):
        started = time.monotonic()
        with self.assertRaises(subprocess.TimeoutExpired):
            unit.STAGE_REPORTING.run_process(
                [sys.executable, "-c", "import time; time.sleep(30)"],
                timeout=0.1, capture=True, kill_after=0.1)
        self.assertLess(time.monotonic() - started, 2)

    def test_profile_failure_artifact_is_bounded_redacted_and_uses_fixed_diagnostics(self):
        public_key = "ssh-ed25519 " + "A" * 48 + " profile-host-key"
        private_key = ("-----BEGIN OPENSSH PRIVATE KEY-----\n"
                       "private-profile-key-material\n"
                       "-----END OPENSSH PRIVATE KEY-----")
        sensitive = f"{public_key}\n{private_key}\ntoken=profile-secret-value"
        commands = []

        def diagnostic(argv):
            commands.append(list(argv))
            if "--property=MainPID" in argv:
                return 0, "4242\n", False
            return 0, sensitive, False

        instance = profile_ci.CONTROL._instance("ci-profile", os.getuid(), "a" * 40)
        with tempfile.TemporaryDirectory(prefix="lm-profile-diag-") as temporary:
            output = io.StringIO()
            with (mock.patch.dict(os.environ, {"GITHUB_SHA": "a" * 40,
                                                "RUNNER_TEMP": temporary}),
                  mock.patch.object(profile_ci.CONTROL, "_instance", return_value=instance),
                  mock.patch.object(profile_ci.SINGLETON_CI, "bounded_diagnostic_command",
                                    side_effect=diagnostic),
                  contextlib.redirect_stdout(output)):
                profile_ci.report_profile_startup_diagnostics()
            artifact = pathlib.Path(temporary) / profile_ci.PROFILE_DIAGNOSTIC_NAME
            payload = artifact.read_text(encoding="utf-8")
            self.assertLessEqual(artifact.stat().st_size, profile_ci.PROFILE_DIAGNOSTIC_LIMIT)
            self.assertEqual(stat.S_IMODE(artifact.stat().st_mode), 0o600)
            for secret in ("A" * 48, "private-profile-key-material", "profile-secret-value"):
                self.assertNotIn(secret, payload)
            self.assertIn("[REDACTED SSH KEY]", payload)
            self.assertIn("[REDACTED PRIVATE KEY BLOCK]", payload)
            self.assertIn("named_profile_failure_diagnostics=BEGIN", output.getvalue())
            self.assertTrue(commands)
            self.assertTrue(all("env" not in argv for argv in commands))
            self.assertIn("state=omitted reason=raw-system-journal-disabled", payload)
            self.assertIn("state=unavailable reason=no-qualification-cursor", payload)
            self.assertFalse(any("journalctl" in " ".join(argv) for argv in commands))
            self.assertTrue(any("qmp-status" in argv for argv in commands))

    def test_named_profile_command_adapter_streams_through_shared_runner(self):
        result = subprocess.CompletedProcess(["/usr/bin/true"], 0, None, None)
        result.output_truncated = False
        with mock.patch.object(profile_ci.SINGLETON_CI, "run", return_value=result) as shared_run:
            self.assertIs(profile_ci.run(["/usr/bin/true"], timeout=7), result)
        self.assertEqual(shared_run.call_args.kwargs["timeout"], 7)
        self.assertFalse(shared_run.call_args.kwargs["capture"])
        self.assertTrue(shared_run.call_args.kwargs["stream"])

    def test_startup_diagnostic_command_caps_captured_output(self):
        code, output, truncated = unit.bounded_diagnostic_command([
            "/usr/bin/python3", "-c", "import sys; sys.stdout.write('x' * 400000)",
        ])
        self.assertEqual(len(output.encode("utf-8")), unit.DIAGNOSTIC_CAPTURE_LIMIT)
        self.assertTrue(truncated)
        self.assertNotEqual(code, 0)

    def test_bounded_diagnostic_details_merge_parent_and_child_streams(self):
        child_script = (
            "import sys; print('child stdout marker', flush=True); "
            "print('child stderr marker', file=sys.stderr, flush=True)")
        parent_script = (
            "import subprocess,sys; "
            "print('parent stdout marker', flush=True); "
            "print('parent stderr marker', file=sys.stderr, flush=True); "
            f"child=subprocess.Popen([sys.executable, '-c', {child_script!r}]); "
            "raise SystemExit(child.wait())")
        result = unit.bounded_diagnostic_command_details(
            [sys.executable, "-c", parent_script], timeout=5)

        self.assertEqual(result["returncode"], 0)
        self.assertFalse(result["timed_out"])
        self.assertFalse(result["truncated"])
        for marker in ("parent stdout marker", "parent stderr marker",
                       "child stdout marker", "child stderr marker"):
            self.assertIn(marker, result["output"])
        self.assertLessEqual(len(result["output"].encode("utf-8")),
                             unit.DIAGNOSTIC_CAPTURE_LIMIT)

    def test_bounded_diagnostic_details_caps_combined_multi_process_output(self):
        child_script = (
            "import os; os.write(1, b'x' * 100000 + b'child-output-marker' + b'x' * 400000)")
        parent_script = (
            "import subprocess,sys; "
            f"child=subprocess.Popen([sys.executable, '-c', {child_script!r}]); "
            "raise SystemExit(child.wait())")
        result = unit.bounded_diagnostic_command_details(
            [sys.executable, "-c", parent_script], timeout=5)

        self.assertTrue(result["truncated"])
        self.assertFalse(result["timed_out"])
        self.assertNotEqual(result["returncode"], 0)
        self.assertLessEqual(len(result["output"].encode("utf-8")),
                             unit.DIAGNOSTIC_CAPTURE_LIMIT)
        self.assertTrue(result["output"])

    def test_bounded_diagnostic_timeout_preserves_merged_output_and_runner_parent(self):
        child_script = (
            "import sys,time; print('child-before-timeout', flush=True); "
            "print('child-stderr-before-timeout', file=sys.stderr, flush=True); time.sleep(30)")
        parent_script = (
            "import subprocess,sys,time; "
            "print('parent-before-timeout', flush=True); "
            "print('parent-stderr-before-timeout', file=sys.stderr, flush=True); "
            f"subprocess.Popen([sys.executable, '-c', {child_script!r}]); time.sleep(30)")
        runner_pid = os.getpid()
        started = time.monotonic()
        result = unit.bounded_diagnostic_command_details(
            [sys.executable, "-c", parent_script], timeout=0.3)
        elapsed = time.monotonic() - started

        self.assertIsNone(result["returncode"])
        self.assertTrue(result["timed_out"])
        self.assertTrue(result["truncated"])
        self.assertIn("parent-before-timeout", result["output"])
        self.assertIn("parent-stderr-before-timeout", result["output"])
        self.assertLess(elapsed, 3)
        self.assertEqual(os.getpid(), runner_pid)
        os.kill(runner_pid, 0)

    def test_diagnostic_lock_fixture_is_exclusive_and_identity_checked(self):
        helper = unit.SYSTEM_UNIT_HELPER
        with tempfile.TemporaryDirectory(prefix="diagnostic-lock-fixture-") as temporary:
            parent = pathlib.Path(temporary) / "little-mester-vm"
            identity = helper.diagnostic_lock_fixture(
                "create", parent=parent, group_gid=os.getgid(), owner_uid=os.getuid())
            lock = parent / "code-update.lock"
            self.assertEqual(identity["parent"]["inode"], parent.stat().st_ino)
            self.assertEqual(identity["lock"]["inode"], lock.stat().st_ino)
            self.assertEqual(stat.S_IMODE(parent.stat().st_mode), 0o750)
            self.assertEqual(stat.S_IMODE(lock.stat().st_mode), 0o660)
            self.assertEqual(lock.read_bytes(), b"")

            with self.assertRaisesRegex(RuntimeError, "pre-existing"):
                helper.diagnostic_lock_fixture(
                    "create", parent=parent, group_gid=os.getgid(), owner_uid=os.getuid())
            self.assertEqual(lock.stat().st_ino, identity["lock"]["inode"])

            helper.diagnostic_lock_fixture(
                "cleanup", parent=parent, group_gid=os.getgid(), owner_uid=os.getuid(),
                expected=identity)
            self.assertFalse(parent.exists())

    def test_diagnostic_lock_fixture_preserves_replaced_or_nonempty_paths(self):
        helper = unit.SYSTEM_UNIT_HELPER
        with tempfile.TemporaryDirectory(prefix="diagnostic-lock-preserve-") as temporary:
            parent = pathlib.Path(temporary) / "little-mester-vm"
            identity = helper.diagnostic_lock_fixture(
                "create", parent=parent, group_gid=os.getgid(), owner_uid=os.getuid())
            (parent / "unexpected").touch()
            with self.assertRaisesRegex(RuntimeError, "unexpected"):
                helper.diagnostic_lock_fixture(
                    "cleanup", parent=parent, group_gid=os.getgid(), owner_uid=os.getuid(),
                    expected=identity)
            self.assertTrue((parent / "code-update.lock").exists())
            self.assertTrue((parent / "unexpected").exists())

    def test_diagnostic_lock_fixture_refuses_symlink_collision_and_lock_replacement(self):
        helper = unit.SYSTEM_UNIT_HELPER
        with tempfile.TemporaryDirectory(prefix="diagnostic-lock-collision-") as temporary:
            root = pathlib.Path(temporary)
            parent = root / "little-mester-vm"
            target = root / "target"
            target.mkdir()
            parent.symlink_to(target, target_is_directory=True)
            with self.assertRaisesRegex(RuntimeError, "pre-existing"):
                helper.diagnostic_lock_fixture(
                    "create", parent=parent, group_gid=os.getgid(), owner_uid=os.getuid())
            self.assertTrue(parent.is_symlink())
            parent.unlink()

            identity = helper.diagnostic_lock_fixture(
                "create", parent=parent, group_gid=os.getgid(), owner_uid=os.getuid())
            lock = parent / "code-update.lock"
            replacement = root / "replacement"
            replacement.write_bytes(b"")
            os.chmod(replacement, 0o660)
            os.replace(replacement, lock)
            with self.assertRaisesRegex(RuntimeError, "identity mismatch"):
                helper.diagnostic_lock_fixture(
                    "cleanup", parent=parent, group_gid=os.getgid(), owner_uid=os.getuid(),
                    expected=identity)
            self.assertTrue(lock.exists())

    def test_diagnostic_lock_fixture_cleans_its_partial_setup_after_injected_failure(self):
        helper = unit.SYSTEM_UNIT_HELPER
        with tempfile.TemporaryDirectory(prefix="diagnostic-lock-partial-") as temporary:
            parent = pathlib.Path(temporary) / "little-mester-vm"
            with mock.patch.object(
                    helper.os, "chown",
                    side_effect=OSError("injected chown failure")), \
                    self.assertRaisesRegex(OSError, "injected chown failure"):
                helper.diagnostic_lock_fixture(
                    "create", parent=parent, group_gid=os.getgid(), owner_uid=os.getuid())
            self.assertFalse(parent.exists())

    def test_diagnostic_lock_fixture_cleanup_refuses_a_held_lock(self):
        import fcntl

        helper = unit.SYSTEM_UNIT_HELPER
        with tempfile.TemporaryDirectory(prefix="diagnostic-lock-held-") as temporary:
            parent = pathlib.Path(temporary) / "little-mester-vm"
            identity = helper.diagnostic_lock_fixture(
                "create", parent=parent, group_gid=os.getgid(), owner_uid=os.getuid())
            lock = parent / "code-update.lock"
            with lock.open("r+b") as held:
                fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with self.assertRaisesRegex(RuntimeError, "still held"):
                    helper.diagnostic_lock_fixture(
                        "cleanup", parent=parent, group_gid=os.getgid(),
                        owner_uid=os.getuid(), expected=identity)
                self.assertTrue(lock.exists())
                fcntl.flock(held, fcntl.LOCK_UN)
            helper.diagnostic_lock_fixture(
                "cleanup", parent=parent, group_gid=os.getgid(),
                owner_uid=os.getuid(), expected=identity)

    def test_workspace_candidate_rendering_requires_exact_owner_and_group_markers(self):
        template = (ROOT / "systemd/little-mester-vm-workspace.service").read_bytes()
        rendered = system_acceptance.render_workspace_unit_template(
            template, owner="fixture-owner", owner_group="fixture-group")
        self.assertEqual(rendered.count(b"fixture-owner"), 1)
        self.assertEqual(rendered.count(b"fixture-group"), 0)
        self.assertNotIn(b"@LM_VM_OWNER@", rendered)
        self.assertNotIn(b"@LM_VM_OWNER_GROUP@", rendered)
        for malformed in (template.replace(b"@LM_VM_OWNER@", b"", 1),
                          template + b"\n# @LM_VM_OWNER@\n",
                          template + b"\n# @LM_VM_OWNER_GROUP@\n"):
            with self.subTest(malformed=malformed[-32:]), \
                    self.assertRaises(system_acceptance.AcceptanceError):
                system_acceptance.render_workspace_unit_template(
                    malformed, owner="fixture-owner", owner_group="fixture-group")

    def test_protected_pty_fixture_lists_all_fixed_launcher_dependencies(self):
        path = ROOT / "tests/vm-parent-supervisor.test.py"
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source)
        test = next(node for node in ast.walk(tree)
                    if isinstance(node, ast.FunctionDef)
                    and node.name == "test_lab_vm_worker_uses_separate_script_fd_and_preserves_terminal_stdin")
        fixture_assignment = next(node for node in ast.walk(test)
                                  if isinstance(node, ast.Assign)
                                  and any(isinstance(target, ast.Name)
                                          and target.id == "fixture_files"
                                          for target in node.targets))
        fixture_value = fixture_assignment.value
        self.assertIsInstance(fixture_value, ast.List)
        self.assertEqual(ast.literal_eval(fixture_value.elts[0]), "lab-vm")
        self.assertEqual(len(fixture_value.elts), 2)
        dependency_expansion = fixture_value.elts[1]
        self.assertIsInstance(dependency_expansion, ast.Starred)
        self.assertEqual(
            ast.unparse(dependency_expansion.value),
            "executable_policy.HOST_INSTALLATION_DEPENDENCIES")

        policy_spec = importlib.util.spec_from_file_location(
            "ci_system_unit_executable_policy", ROOT / "lib/vm/executable-policy.py")
        policy = importlib.util.module_from_spec(policy_spec)
        self.assertIsNotNone(policy_spec.loader)
        policy_spec.loader.exec_module(policy)
        fixture_files = {"lab-vm", *policy.HOST_INSTALLATION_DEPENDENCIES}
        required = {
            "lib/vm/guest-compatibility.py", "lib/vm/code-update-transaction.py",
            "systemd/little-mester-vm.service.d/90-code-update-guard.conf",
            "systemd/little-mester-vm-proxy.service.d/90-code-update-guard.conf",
            "systemd/little-mester-vm-workspace.service.d/90-code-update-guard.conf",
            "systemd/little-mester-vm-metrics.service.d/90-code-update-guard.conf",
        }
        self.assertTrue(required.issubset(fixture_files), sorted(required - set(fixture_files)))


if __name__ == "__main__":
    unittest.main()

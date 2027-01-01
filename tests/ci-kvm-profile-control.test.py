#!/usr/bin/env python3
"""Static and isolated checks for profile-control bootstrap and shared CI helpers."""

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
SCRIPT = ROOT / "tests/ci-kvm-profile-control.py"
SPEC = importlib.util.spec_from_file_location("ci_kvm_profile_control", SCRIPT)
unit = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(unit)
PROFILE_CONTROL_HELPER_SPEC = importlib.util.spec_from_file_location(
    "ci_kvm_profile_control_helper",
    ROOT / "tests/ci-kvm-profile-control-helper.py")
PROFILE_CONTROL_HELPER = importlib.util.module_from_spec(PROFILE_CONTROL_HELPER_SPEC)
assert PROFILE_CONTROL_HELPER_SPEC.loader is not None
PROFILE_CONTROL_HELPER_SPEC.loader.exec_module(PROFILE_CONTROL_HELPER)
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


class HostedProfileControlTests(unittest.TestCase):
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


    def test_retired_default_and_cleanup_routes_do_not_enter_host_or_mutate(self):
        for args in ([], ["--cleanup"], ["--namespace-diagnostics"]):
            stderr = io.StringIO()
            with self.subTest(args=args), \
                    mock.patch.object(unit, "run") as run, \
                    mock.patch.object(unit.sys, "argv", [str(SCRIPT), *args]), \
                    contextlib.redirect_stderr(stderr):
                self.assertEqual(unit.main(), 2)
                run.assert_not_called()
            self.assertIn("only hosted profile-control bootstrap is supported",
                          stderr.getvalue())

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


    def test_retired_lifecycle_entrypoints_are_not_supported(self):
        for args in ([], ["--cleanup"], ["--system-acceptance", "a" * 40],
                     ["--guest-workspace-boundary"], ["--namespace-diagnostics"]):
            stderr = io.StringIO()
            with self.subTest(args=args), \
                    mock.patch.object(unit.sys, "argv", [str(SCRIPT), *args]), \
                    mock.patch.object(unit, "run") as run, \
                    contextlib.redirect_stderr(stderr):
                self.assertEqual(unit.main(), 2)
                run.assert_not_called()
            self.assertIn("only hosted profile-control bootstrap is supported",
                          stderr.getvalue())

    def test_profile_bootstrap_preflight_preserves_conflicting_runner_state(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            legacy = root / "legacy-unit"
            legacy.write_text("preserve", encoding="ascii")
            with mock.patch.dict(os.environ, {"GITHUB_SHA": "c" * 40}, clear=True):
                with self.assertRaisesRegex(RuntimeError, "pre-existing legacy VM path"):
                    unit.profile_bootstrap_preflight(
                        paths=(str(legacy),), users=(), groups=(),
                        install_parent=root / "install")
            self.assertEqual(legacy.read_text(encoding="ascii"), "preserve")

            with mock.patch.dict(os.environ, {"GITHUB_SHA": "c" * 40}, clear=True):
                unit.profile_bootstrap_preflight(
                    paths=(), users=(), groups=(), install_parent=root / "empty")

    def test_workflow_qualifies_named_profiles_without_fixed_singleton_kvm_lane(self):
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        self.assertIn("name: TypeScript build and tests", workflow_job(workflow, "node"))
        self.assertIn("name: CLI and TUI tests", workflow_job(workflow, "bats"))
        self.assertIn("name: VM unit and contract tests", workflow_job(workflow, "vm-unit-contract"))
        transient = workflow_job(workflow, "transient-qemu-integration")
        workspace_services = workflow_job(workflow, "vm-workspace-services")
        profile = workflow_job(workflow, "vm-profile-integration")
        profile_control_harness_mentions = [
            line.strip() for line in workflow.splitlines()
            if re.search(r"(?<![A-Za-z0-9_.-])(?:tests/)?ci-kvm-profile-control\.py\b", line)
        ]
        self.assertEqual(profile_control_harness_mentions, [
            "run: python3 tests/ci-kvm-profile-control.py --bootstrap-profile-control",
        ])
        self.assertIn("name: VM guest integration tests", transient)
        self.assertIn("name: VM profile integration tests", profile)
        self.assertIn("timeout-minutes: 75", workspace_services)
        self.assertIn("timeout-minutes: 20", workspace_services)
        self.assertIn("timeout-minutes: 120", profile)
        self.assertIn("timeout-minutes: 20", profile)
        self.assertIn("timeout-minutes: 40", profile)
        self.assertNotIn("production-systemd-vm-acceptance", workflow)
        self.assertNotIn("tests/ci-kvm-profile-control.py", transient)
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
        self.assertNotIn("needs:", transient)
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
        self.assertEqual(unit.CI_INSTALL_PARENT, pathlib.Path("/opt/little-mester/v3"))
        self.assertIn("cancel-in-progress: true", workflow)
        self.assertNotIn("concurrency:", transient)
        self.assertNotIn("concurrency:", profile)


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


    def test_shared_protected_path_helpers_use_bounded_fixed_root_probes(self):
        path = pathlib.Path("/etc/sudoers.d/protected-test")
        second = pathlib.Path("/run/little-mester-vm-profile/test")
        metadata = {"mode": stat.S_IFREG | 0o440, "uid": 0, "gid": 0,
                    "nlink": 1, "size": 7, "device": 1, "inode": 2}
        with mock.patch.object(unit, "_run_profile_control_helper", return_value=SimpleNamespace(
                returncode=0, stdout=json.dumps(metadata).encode(), stderr=b"")) as run:
            self.assertEqual(unit.protected_path_lstat(path), metadata)
        run.assert_called_once_with("path-lstat", {"path": str(path)}, timeout=10)

        batch = {str(path): metadata, str(second): None}
        with mock.patch.object(unit, "_run_profile_control_helper", return_value=SimpleNamespace(
                returncode=0, stdout=json.dumps(batch).encode(), stderr=b"")) as run:
            self.assertEqual(unit.protected_paths_lstat([path, second]), batch)
        run.assert_called_once_with(
            "paths-lstat", {"paths": [str(path), str(second)]}, timeout=10)
        with mock.patch.object(unit, "_run_profile_control_helper", return_value=SimpleNamespace(
                returncode=0, stdout=b"{}", stderr=b"")):
            with self.assertRaisesRegex(RuntimeError, "unsupported path set"):
                unit.protected_paths_lstat([path])
        with self.assertRaisesRegex(RuntimeError, "duplicated"):
            unit.protected_paths_lstat([path, path])
        with self.assertRaisesRegex(RuntimeError, "oversized"):
            unit.protected_paths_lstat([path] * 65)

        with mock.patch.object(unit, "_run_profile_control_helper", return_value=SimpleNamespace(
                returncode=0, stdout=b"raw\x00bytes", stderr=b"")) as run:
            self.assertEqual(unit.protected_file_bytes(path, limit=32), b"raw\x00bytes")
        run.assert_called_once_with(
            "protected-read", {"path": str(path), "limit": 32}, timeout=10)
        with mock.patch.object(unit, "_run_profile_control_helper", return_value=SimpleNamespace(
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
        with mock.patch.object(unit, "_run_profile_control_helper", return_value=SimpleNamespace(
                returncode=0, stdout=json.dumps(identities).encode(), stderr=b"")) as run:
            self.assertEqual(
                unit.protected_file_identities([path], limit=32), identities)
        run.assert_called_once_with(
            "protected-identities", {"paths": [str(path)], "limit": 32}, timeout=10)
        with mock.patch.object(unit, "_run_profile_control_helper", return_value=SimpleNamespace(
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
            actual = PROFILE_CONTROL_HELPER.protected_file_identities(
                [str(first), str(second)], limit=64)
            self.assertEqual(actual[str(first)]["sha256"],
                             hashlib.sha256(first.read_bytes()).hexdigest())
            self.assertEqual(actual[str(second)]["sha256"],
                             hashlib.sha256(second.read_bytes()).hexdigest())
            self.assertEqual(actual[str(first)]["mode"], 0o644)
        helper_source = pathlib.Path(PROFILE_CONTROL_HELPER.__file__).read_text()
        self.assertIn("os.O_NOFOLLOW", helper_source)
        self.assertIn("os.O_NONBLOCK", helper_source)
        self.assertIn("info.st_nlink != 1", helper_source)

        with mock.patch.object(unit, "_run_profile_control_helper", return_value=SimpleNamespace(
                returncode=3, stdout=b"", stderr=b"")):
            self.assertIsNone(unit.protected_path_lstat(path))
        with mock.patch.object(unit, "_run_profile_control_helper", return_value=SimpleNamespace(
                returncode=1, stdout=b"", stderr=b"protected read refused")), \
                self.assertRaisesRegex(RuntimeError, "privileged bounded read failed"):
            unit.protected_file_bytes(path, limit=32)

    def test_profile_helper_rejects_retired_privileged_mutation_operations(self):
        helper_source = pathlib.Path(PROFILE_CONTROL_HELPER.__file__).read_text()
        for forbidden in ("os.unlink", "os.mkdir", "os.chown", "os.chmod", "os.rmdir"):
            self.assertNotIn(forbidden, helper_source)
        retired_operations = (
            "write-units", "remove-units", "runtime-cleanup", "runtime-root-fixture",
            "lock-fixture", "workspace-bind-probe", "workspace-bind-reproduction",
        )
        for operation in retired_operations:
            with self.subTest(operation=operation), \
                    mock.patch.object(PROFILE_CONTROL_HELPER, "_read_request", return_value={}), \
                    contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(PROFILE_CONTROL_HELPER.main([operation]), 1)

    def test_profile_helper_setup_and_operation_share_one_timeout_budget(self):
        clock = [0.0]
        helper_path = pathlib.Path("/run/lm-ci-profile-control-helper.test.py")
        calls = []

        def helper_path_with_delay(*, deadline):
            self.assertEqual(deadline, 10.0)
            clock[0] = 8.0
            return helper_path

        def run(argv, **kwargs):
            calls.append((argv, kwargs))
            return subprocess.CompletedProcess(argv, 0, b"{}", b"")

        with (mock.patch.object(unit.time, "monotonic", side_effect=lambda: clock[0]),
              mock.patch.object(unit, "_profile_control_helper_path",
                                side_effect=helper_path_with_delay) as prepare,
              mock.patch.object(unit.subprocess, "run", side_effect=run)):
            result = unit._run_profile_control_helper(
                "protected-identities", {"paths": ["/etc/example"], "limit": 32},
                timeout=10)

        self.assertEqual(result.returncode, 0)
        prepare.assert_called_once_with(deadline=10.0)
        self.assertEqual(calls[0][1]["timeout"], 2.0)
        self.assertIn(str(helper_path), calls[0][0])

    def test_profile_helper_recomputes_budget_after_request_serialization(self):
        clock = [0.0]
        helper_path = pathlib.Path("/run/lm-ci-profile-control-helper.test.py")
        calls = []
        original_dumps = json.dumps

        def serialize(*args, **kwargs):
            payload = original_dumps(*args, **kwargs)
            clock[0] = 9.5
            return payload

        with (mock.patch.object(unit.time, "monotonic", side_effect=lambda: clock[0]),
              mock.patch.object(unit, "_profile_control_helper_path", return_value=helper_path),
              mock.patch.object(unit.json, "dumps", side_effect=serialize),
              mock.patch.object(
                  unit.subprocess, "run",
                  side_effect=lambda argv, **kwargs:
                  calls.append((argv, kwargs)) or subprocess.CompletedProcess(
                      argv, 0, b"{}", b""))):
            unit._run_profile_control_helper(
                "protected-identities", {"paths": ["/etc/example"]}, timeout=10)
        self.assertEqual(calls[0][1]["timeout"], 0.5)

    def test_failed_helper_install_cleanup_uses_only_the_original_deadline(self):
        with tempfile.TemporaryDirectory(prefix="profile-control-helper-budget-") as temporary:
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
            original_installed = unit._PROFILE_CONTROL_HELPER_INSTALLED
            try:
                unit._PROFILE_CONTROL_HELPER_INSTALLED = None
                with (mock.patch.object(unit, "_PROFILE_CONTROL_HELPER_SOURCE", source),
                      mock.patch.object(unit.os, "lstat",
                                        side_effect=lambda path:
                                        run_info if str(path) == "/run"
                                        else real_lstat(path)),
                      mock.patch.object(unit.time, "monotonic",
                                        side_effect=lambda: clock[0]),
                      mock.patch.object(unit.subprocess, "run", side_effect=run),
                      mock.patch.object(unit.atexit, "register"),
                      self.assertRaises(subprocess.TimeoutExpired)):
                    unit._profile_control_helper_path(deadline=5.0)
            finally:
                unit._PROFILE_CONTROL_HELPER_INSTALLED = original_installed
        self.assertEqual([argv[2] for argv, _kwargs in calls], [
            "/usr/bin/install", "/usr/bin/stat", "/usr/bin/unlink"])
        self.assertEqual(calls[-1][1]["timeout"], 1.0)
        self.assertLessEqual(calls[-1][1]["timeout"], 5.0 - clock[0])

    def test_failed_or_timed_out_install_attempt_still_gets_bounded_unlink(self):
        with tempfile.TemporaryDirectory(prefix="profile-control-helper-install-failure-") as temporary:
            source = pathlib.Path(temporary) / "helper.py"
            source.write_bytes(b"helper source\n")
            source.chmod(0o644)
            run_info = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)
            real_lstat = os.lstat
            original_installed = unit._PROFILE_CONTROL_HELPER_INSTALLED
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

                    unit._PROFILE_CONTROL_HELPER_INSTALLED = None
                    with (self.subTest(mode=mode),
                          mock.patch.object(unit, "_PROFILE_CONTROL_HELPER_SOURCE", source),
                          mock.patch.object(unit.os, "lstat",
                                            side_effect=lambda path:
                                            run_info if str(path) == "/run"
                                            else real_lstat(path)),
                          mock.patch.object(unit.time, "monotonic",
                                            side_effect=lambda: clock[0]),
                          mock.patch.object(unit.subprocess, "run", side_effect=run),
                          self.assertRaises((RuntimeError, subprocess.TimeoutExpired))):
                        unit._profile_control_helper_path(deadline=10.0)
                    self.assertEqual([argv[2] for argv, _kwargs in calls], [
                        "/usr/bin/install", "/usr/bin/unlink"])
                    self.assertEqual(calls[0][1]["timeout"], 9.0)
                    self.assertEqual(calls[1][1]["timeout"], 1.0)
            finally:
                unit._PROFILE_CONTROL_HELPER_INSTALLED = original_installed

    def test_profile_control_install_reuses_exact_asset_and_sudoers_verification(self):
        sha = "e" * 40
        assets = unit.PROFILE_CONTROL_INSTALL_ASSETS
        self.assertEqual(
            assets["/usr/libexec/little-mester-vm/profile-control-core.py"],
            ("lib/vm/profile-control-core.py", 0o644))
        self.assertNotIn("/usr/lib/little-mester-vm/profile-control-core.py", assets)
        self.assertNotIn("systemd/little-mester-vm.service",
                         unit.PINNED_SOURCE_PATHS)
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


    def test_git_object_fetch_uses_exact_sha_path_and_raw_bytes(self):
        sha = "c" * 40
        payload = b"\xff\x00raw\n"
        completed = SimpleNamespace(returncode=0, stdout=payload, stderr=b"")
        with mock.patch.object(unit.subprocess, "run", return_value=completed) as run:
            self.assertEqual(
                unit.git_object_bytes(sha, "lib/vm/profile-control-core.py"), payload)
        run.assert_called_once_with([
            "/usr/bin/git", "-C", str(unit.REPO), "show",
            f"{sha}:lib/vm/profile-control-core.py"], stdin=unit.subprocess.DEVNULL,
            capture_output=True, check=False)
        run.reset_mock()
        with self.assertRaisesRegex(RuntimeError, "full exact commit SHA"):
            unit.git_object_bytes("not-a-sha", "lib/vm/profile-control-core.py")
        with self.assertRaisesRegex(RuntimeError, "untrusted pinned source path"):
            unit.git_object_bytes(sha, "../mutable-candidate")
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


    def test_shared_ci_harness_does_not_expose_retired_acceptance_dispatch(self):
        source = SCRIPT.read_text()
        self.assertFalse(hasattr(unit, "invoke_shared_acceptance"))
        self.assertNotIn("--system-acceptance", source)
        self.assertNotIn("invoke_shared_acceptance(", source)


    def test_journal_cursor_parser_rejects_missing_or_malformed_cursor(self):
        cursor = "s=abc123;i=4;b=boot"
        self.assertEqual(unit.parse_journal_cursor(f"-- cursor: {cursor}\n", 0), cursor)
        for output, code in (("", 0), (f"-- cursor: {cursor}\n", 1),
                             ("-- cursor: malformed space\n", 0)):
            with self.assertRaisesRegex(RuntimeError, "journal cursor"):
                unit.parse_journal_cursor(output, code)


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

    def test_profile_failure_artifact_is_bounded_redacted_and_uses_profile_diagnostics(self):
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
                  mock.patch.object(profile_ci.PROFILE_CI, "bounded_diagnostic_command",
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
        with mock.patch.object(profile_ci.PROFILE_CI, "run", return_value=result) as shared_run:
            self.assertIs(profile_ci.run(["/usr/bin/true"], timeout=7), result)
        self.assertEqual(shared_run.call_args.kwargs["timeout"], 7)
        self.assertFalse(shared_run.call_args.kwargs["capture"])
        self.assertTrue(shared_run.call_args.kwargs["stream"])


if __name__ == "__main__":
    unittest.main()

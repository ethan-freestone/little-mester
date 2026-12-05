#!/usr/bin/env python3
"""Contracts for the bounded named-profile workspace sandbox probe."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import pathlib
import re
import socket
import stat
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock


ROOT = pathlib.Path(__file__).resolve().parents[1]
PROBE_PATH = ROOT / "tests/ci-workspace-sandbox-probe.py"
SPEC = importlib.util.spec_from_file_location("ci_workspace_sandbox_probe_tests", PROBE_PATH)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("could not load workspace sandbox probe")
probe = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(probe)


def workflow_job(workflow: str, name: str) -> str:
    matches = list(re.finditer(r"^  ([A-Za-z0-9_-]+):\s*$", workflow, re.MULTILINE))
    for index, match in enumerate(matches):
        if match.group(1) == name:
            end = matches[index + 1].start() if index + 1 < len(matches) else len(workflow)
            return workflow[match.end():end]
    raise AssertionError(f"workflow job not found: {name}")


class WorkspaceSandboxProbeTests(unittest.TestCase):
    def test_only_three_hypothesis_candidates_and_fixed_run_roles_are_accepted(self):
        self.assertEqual(tuple(probe.VARIANT_OVERRIDES), (
            "kernel-tunables-no", "kernel-modules-no", "kernel-tunables-modules-no"))
        self.assertEqual(probe.RUN_ROLES, {
            "kernel-tunables-no": ("baseline", "candidate", "baseline-after"),
            "kernel-modules-no": ("baseline", "candidate", "baseline-after"),
            "kernel-tunables-modules-no": ("baseline", "candidate", "baseline-after"),
        })
        for value in ("", "no", "baseline", "baseline-after", "kernel-tunables-no;anything"):
            with self.subTest(value=value), self.assertRaises(probe.ProbeError):
                probe.validate_variant(value)
        with self.assertRaises(probe.ProbeError):
            probe.validate_role("kernel-tunables-no", "unknown")

    def test_github_architecture_enum_matches_linux_uname_semantically(self):
        self.assertTrue(probe.runner_architecture_matches("X64", "x86_64"))
        self.assertTrue(probe.runner_architecture_matches("ARM64", "aarch64"))
        self.assertFalse(probe.runner_architecture_matches("X64", "aarch64"))
        self.assertFalse(probe.runner_architecture_matches("ARM64", "x86_64"))
        self.assertFalse(probe.runner_architecture_matches("x86_64", "x86_64"))

    def test_unit_names_are_fixed_and_workflow_attempt_scoped(self):
        candidate = probe.unit_name("12345", "2", "kernel-tunables-no", "baseline-after")
        pattern = (r"little-mester-vm-wsdiag-[1-9][0-9]{0,19}-[1-9][0-9]{0,5}-"
                   r"(?:kernel-tunables-no|kernel-modules-no|"
                   r"kernel-tunables-modules-no)-(?:baseline|candidate|baseline-after)\.service")
        self.assertRegex(candidate, pattern)
        self.assertTrue(candidate.endswith(".service"))
        self.assertNotEqual(candidate, probe.unit_name(
            "12346", "2", "kernel-tunables-no", "baseline-after"))
        self.assertNotEqual(candidate, probe.unit_name(
            "12345", "3", "kernel-tunables-no", "baseline-after"))
        self.assertNotEqual(candidate, probe.unit_name(
            "12345", "2", "kernel-modules-no", "baseline-after"))
        self.assertNotEqual(candidate, probe.unit_name(
            "12345", "2", "kernel-tunables-no", "candidate"))
        for run_id, attempt in (("0", "1"), ("1", "0"), ("../x", "1"), ("1", "1/2")):
            with self.subTest(run_id=run_id, attempt=attempt), self.assertRaises(probe.ProbeError):
                probe.unit_name(run_id, attempt, "kernel-tunables-no", "baseline")
        with self.assertRaises(probe.ProbeError):
            probe.unit_name("1", "1", "kernel-tunables-no", "unknown")

    def test_diagnostic_unit_only_changes_fixed_lifecycle_lines(self):
        production = (
            "[Unit]\nDescription=Production workspace\nAfter=network.target\n\n"
            "[Service]\nType=notify\nNotifyAccess=all\n"
            "ExecStart=/usr/bin/python3 -B -I /usr/libexec/profile-control workspace ci-profile\n"
            "ExecStartPost=/usr/bin/python3 -B -I /usr/libexec/profile-control ready ci-profile\n"
            "ProtectKernelTunables=yes\nProtectKernelModules=yes\nProtectSystem=strict\n"
            "BindPaths=/srv/workspace:/workspace\nReadWritePaths=/run/profile\n")
        command = ["/usr/bin/python3", "-B", "-I", "/run/probe.py", "--service"]
        rendered = probe.render_diagnostic_unit(production.encode("ascii"), command=command)
        text = rendered.decode("ascii")
        self.assertIn("Type=notify\nNotifyAccess=all\n", text)
        self.assertIn("ExecStart=/usr/bin/python3 -B -I /run/probe.py --service\n", text)
        self.assertNotIn("ExecStartPost=", text)
        self.assertIn("RemainAfterExit=yes\nStandardOutput=null\nStandardError=null\n", text)
        for line in ("ProtectKernelTunables=yes", "ProtectKernelModules=yes",
                     "ProtectSystem=strict", "BindPaths=/srv/workspace:/workspace",
                     "ReadWritePaths=/run/profile"):
            self.assertIn(line, text)
        with self.assertRaises(probe.ProbeError):
            probe.render_override("baseline")
        self.assertEqual(probe.render_override("kernel-tunables-no"),
                         b"[Service]\nProtectKernelTunables=no\n")
        self.assertEqual(probe.render_override("kernel-modules-no"),
                         b"[Service]\nProtectKernelModules=no\n")
        self.assertEqual(probe.render_override("kernel-tunables-modules-no"),
                         b"[Service]\nProtectKernelTunables=no\nProtectKernelModules=no\n")

    def test_effective_sandbox_comparison_hashes_paths_in_differences(self):
        original = {key: "yes" for key in probe.SANDBOX_PROPERTIES}
        original.update({key: "/private/runner/path:/workspace" for key in probe.PATH_PROPERTIES})
        observed = dict(original)
        observed["BindPaths"] = "/private/other/path:/workspace"
        result = probe.compare_sandbox(
            original, observed, "kernel-tunables-no", "baseline")
        self.assertFalse(result["matches"])
        difference = result["unexpected_differences"]["BindPaths"]
        self.assertEqual(set(difference["expected"]), {"entries", "sha256"})
        self.assertEqual(set(difference["observed"]), {"entries", "sha256"})
        self.assertNotIn("/private/runner/path", json.dumps(result))
        self.assertNotIn("/private/other/path", json.dumps(result))

    def test_experiment_workspace_owner_and_mapping_identity_are_validated(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = pathlib.Path(temporary) / "assigned"
            workspace.mkdir(mode=0o700)
            workspace.chmod(0o700)
            info = os.lstat(workspace)
            owner_uid = os.getuid()
            instance = SimpleNamespace(
                owner_uid=owner_uid, workspace_path=workspace,
                workspace_device=info.st_dev, workspace_inode=info.st_ino)
            mapping = {
                "owner_uid": owner_uid,
                "workspace": {"path": str(workspace), "device": info.st_dev,
                              "inode": info.st_ino, "mount_id": 1},
            }

            def reject_with(code, candidate_mapping=mapping, candidate_instance=instance,
                            *, view=None):
                with self.assertRaises(probe.ProbeError) as raised:
                    probe._verify_workspace_mapping_identity(
                        candidate_mapping, candidate_instance, owner_uid,
                        workspace_view=view)
                self.assertEqual(raised.exception.code, code)
                self.assertNotIn(str(workspace), str(raised.exception))

            # Production instances carry a pathlib.Path, while the loaded
            # mapping came from JSON and therefore carries a string.
            self.assertEqual(probe._verify_workspace_mapping_identity(
                mapping, instance, owner_uid), workspace)

            # The host workspace path is hidden by the diagnostic unit's
            # PrivateTmp namespace. Validate the fixed /workspace bind view
            # while requiring it to retain the mapping-recorded inode.
            service_view = pathlib.Path("/workspace")
            real_lstat = os.lstat
            real_scandir = os.scandir

            def lstat(path, *args, **kwargs):
                return real_lstat(workspace if pathlib.Path(path) == service_view else path,
                                  *args, **kwargs)

            def scandir(path):
                return real_scandir(workspace if pathlib.Path(path) == service_view else path)

            with mock.patch.object(probe.os, "lstat", side_effect=lstat), \
                    mock.patch.object(probe.os, "scandir", side_effect=scandir):
                self.assertEqual(probe._verify_workspace_mapping_identity(
                    mapping, instance, owner_uid, workspace_view=service_view), service_view)
            reject_with("workspace-service-view-invalid",
                        view=pathlib.Path(temporary) / "not-the-service-view")

            bad_path_type = dict(mapping, workspace=dict(
                mapping["workspace"], path=workspace))
            reject_with("workspace-path-invalid", bad_path_type)
            bad_path = dict(mapping, workspace=dict(
                mapping["workspace"], path=str(workspace.parent / "other")))
            reject_with("workspace-path-mismatch", bad_path)
            unnormalized_path = dict(mapping, workspace=dict(
                mapping["workspace"], path=str(workspace.parent / "unused" / ".." / "assigned")))
            reject_with("workspace-path-invalid", unnormalized_path)

            bad_device_record = dict(mapping, workspace=dict(
                mapping["workspace"], device=info.st_dev + 1))
            reject_with("workspace-record-mismatch", bad_device_record)
            bad_inode_record = dict(mapping, workspace=dict(
                mapping["workspace"], inode=info.st_ino + 1))
            reject_with("workspace-record-mismatch", bad_inode_record)
            for field, wrong_value in (("device", info.st_dev + 1),
                                       ("inode", info.st_ino + 1)):
                with self.subTest(filesystem_identity_field=field):
                    altered_record = dict(mapping["workspace"], **{field: wrong_value})
                    altered_mapping = dict(mapping, workspace=altered_record)
                    altered_instance = SimpleNamespace(
                        owner_uid=owner_uid, workspace_path=workspace,
                        workspace_device=altered_record["device"],
                        workspace_inode=altered_record["inode"])
                    reject_with("workspace-filesystem-identity-mismatch",
                                altered_mapping, altered_instance)

            altered_instance = SimpleNamespace(
                owner_uid=owner_uid + 1, workspace_path=workspace,
                workspace_device=info.st_dev, workspace_inode=info.st_ino)
            reject_with("workspace-owner-mismatch", candidate_instance=altered_instance)
            altered_owner = dict(mapping, owner_uid=owner_uid + 1)
            reject_with("workspace-owner-mismatch", altered_owner)

            symlink = pathlib.Path(temporary) / "workspace-link"
            symlink.symlink_to(workspace, target_is_directory=True)
            symlink_info = os.lstat(symlink)
            symlink_mapping = {
                "owner_uid": owner_uid,
                "workspace": {"path": str(symlink), "device": symlink_info.st_dev,
                              "inode": symlink_info.st_ino, "mount_id": 1},
            }
            symlink_instance = SimpleNamespace(
                owner_uid=owner_uid, workspace_path=symlink,
                workspace_device=symlink_info.st_dev, workspace_inode=symlink_info.st_ino)
            reject_with("workspace-directory-unsafe", symlink_mapping, symlink_instance)

            regular_file = pathlib.Path(temporary) / "not-a-directory"
            regular_file.touch()
            file_info = os.lstat(regular_file)
            file_mapping = {
                "owner_uid": owner_uid,
                "workspace": {"path": str(regular_file), "device": file_info.st_dev,
                              "inode": file_info.st_ino, "mount_id": 1},
            }
            file_instance = SimpleNamespace(
                owner_uid=owner_uid, workspace_path=regular_file,
                workspace_device=file_info.st_dev, workspace_inode=file_info.st_ino)
            reject_with("workspace-directory-unsafe", file_mapping, file_instance)

            workspace.chmod(0o755)
            reject_with("workspace-directory-mode-invalid")
            workspace.chmod(0o700)
            (workspace / "unrelated").touch()
            reject_with("workspace-directory-not-empty")

    def test_identity_syscall_and_mac_sandbox_properties_are_compared(self):
        self.assertTrue({"User", "Group", "SupplementaryGroups", "SystemCallFilter",
                         "SystemCallErrorNumber", "SystemCallArchitectures",
                         "AppArmorProfile"}.issubset(probe.SANDBOX_PROPERTIES))
        production = {key: "" for key in probe.SANDBOX_PROPERTIES}
        production.update({"User": "", "Group": "", "SupplementaryGroups": "",
                           "SystemCallFilter": "@system-service ~@privileged",
                           "SystemCallErrorNumber": "EPERM",
                           "AppArmorProfile": "/private/profile"})
        diagnostic = dict(production)
        diagnostic["SystemCallFilter"] = "@system-service"
        result = probe.compare_sandbox(
            production, diagnostic, "kernel-tunables-no", "baseline")
        self.assertFalse(result["matches"])
        self.assertIn("SystemCallFilter", result["unexpected_differences"])
        self.assertNotIn("/private/profile", json.dumps(result))

    def test_profile_mapping_runtime_and_unit_readiness_have_distinct_reasons(self):
        instance = SimpleNamespace(
            vm_unit="vm.service", proxy_unit="proxy.service",
            workspace_unit="workspace.service", metrics_unit="metrics.service")

        def control_for(mapping=None, failure=None):
            class Control:
                @staticmethod
                def _load_profile(*_args, **_kwargs):
                    if failure is not None:
                        raise failure
                    return None, mapping, instance
            return Control()

        def assert_readiness_code(control, expected_sha="a" * 40, systemd=None, code=""):
            with self.assertRaises(probe.ProbeError) as raised:
                with mock.patch.object(probe, "_systemctl", return_value=systemd):
                    probe._profile_paths_and_state(
                        control, owner_uid=os.getuid(), expected_sha=expected_sha)
            self.assertEqual(raised.exception.code, code)
            self.assertNotIn("workspace.service", str(raised.exception))

        assert_readiness_code(
            control_for(failure=RuntimeError("private mapping detail")),
            code="profile-mapping-unavailable")
        assert_readiness_code(
            control_for({"workspace": None, "runtime": {"sha": "a" * 40}}),
            code="profile-workspace-unavailable")
        assert_readiness_code(
            control_for({"workspace": {}, "runtime": {"sha": "b" * 40}}),
            code="runtime-sha-mismatch")

        class RuntimeVerificationFailure:
            @staticmethod
            def _load_profile(*_args, verify_runtime=True, **_kwargs):
                if verify_runtime:
                    raise RuntimeError("private runtime verification detail")
                return None, {"workspace": {}, "runtime": {"sha": "a" * 40}}, instance

        assert_readiness_code(
            RuntimeVerificationFailure(), code="profile-runtime-unavailable")
        assert_readiness_code(
            control_for({"workspace": {}, "runtime": {"sha": "a" * 40}}),
            systemd=SimpleNamespace(
                returncode=0, stdout="ActiveState=active\nMainPID=123\n"),
            code="production-units-active")
        assert_readiness_code(
            control_for({"workspace": {}, "runtime": {"sha": "a" * 40}}),
            systemd=SimpleNamespace(returncode=0, stdout="unexpected status\n"),
            code="production-unit-state-unavailable")

    def test_owner_lookup_and_control_module_loading_have_fixed_reasons(self):
        with mock.patch.object(probe.pwd, "getpwuid", side_effect=KeyError):
            with self.assertRaises(probe.ProbeError) as raised:
                probe._validated_profile_owner(os.getuid())
        self.assertEqual(raised.exception.code, "profile-owner-unavailable")

        with tempfile.TemporaryDirectory() as temporary:
            with mock.patch.object(probe.importlib.util,
                                   "spec_from_file_location", return_value=None):
                with self.assertRaises(probe.ProbeError) as raised:
                    probe._load_module(
                        "bounded-test-control", pathlib.Path(temporary) / "control.py")
        self.assertEqual(raised.exception.code, "control-module-load-failed")
        with self.assertRaises(probe.ProbeError) as raised:
            probe._workspace_staging_directory(
                SimpleNamespace(workspace_unit="invalid unit.service"))
        self.assertEqual(raised.exception.code, "profile-unit-invalid")

    def test_unit_provenance_allows_only_exact_generated_and_shared_defaults(self):
        unit = probe.unit_name("12345", "1", "kernel-tunables-no", "candidate")
        workspace_unit = "little-mester-vm-profile-0123456789ab-workspace.service"
        workspace_dropin = pathlib.Path("/etc/systemd/system") / f"{workspace_unit}.d/20-workspace.conf"
        diagnostic_named = {
            str(probe._workspace_dropin_path(unit)), str(probe._dropin_paths(unit)[1])}
        shared = "/etc/systemd/system/service.d/10-default.conf"
        provenance = {
            workspace_unit: (str(pathlib.Path("/etc/systemd/system") / workspace_unit),
                             (str(workspace_dropin), shared)),
            unit: (str(probe._unit_file_path(unit)),
                   tuple(sorted((*diagnostic_named, shared)))),
        }
        instance = SimpleNamespace(workspace_unit=workspace_unit,
                                   workspace_dropin=workspace_dropin)
        with mock.patch.object(probe, "_systemd_unit_provenance",
                               side_effect=lambda name: provenance[name]):
            matched = probe.compare_unit_provenance(
                instance, unit, override_bytes=b"[Service]\nProtectKernelTunables=no\n")
        self.assertTrue(matched["matches"])
        self.assertEqual(matched["shared_default_dropins"], 1)

        extra = "/etc/systemd/system/{}.d/90-unreviewed.conf".format(unit)
        provenance[unit] = (provenance[unit][0], (*provenance[unit][1], extra))
        with mock.patch.object(probe, "_systemd_unit_provenance",
                               side_effect=lambda name: provenance[name]):
            rejected = probe.compare_unit_provenance(
                instance, unit, override_bytes=b"[Service]\nProtectKernelTunables=no\n")
        self.assertFalse(rejected["matches"])

    def test_target_mount_is_called_then_event_written_then_child_exits(self):
        order = []
        events = []

        class FakePolicy:
            RUNTIME_ROOT = pathlib.Path("/minimal-root")

            @staticmethod
            def _mount(source, target, kind, flags, *, bootstrap_step):
                order.append(("mount", source, pathlib.Path(target), kind, flags, bootstrap_step))

        policy = FakePolicy()

        def child_state(_policy):
            order.append(("child-state",))
            return {"diagnostics": "bounded-before-mount"}

        def write_event(event):
            probe.validate_probe_event(event)
            events.append(event)
            order.append(("event",))

        def exit_child(code):
            order.append(("exit", code))

        intercepted = probe.make_mount_interceptor(
            policy, write_event=write_event, child_state=child_state, exit_child=exit_child)
        with self.assertRaisesRegex(RuntimeError, "exit function returned"):
            intercepted("proc", pathlib.Path("/minimal-root/proc"), "proc", 15,
                        bootstrap_step=probe.TARGET_STAGE)
        self.assertEqual([item[0] for item in order], ["child-state", "mount", "event", "exit"])
        self.assertTrue(events[0]["original_mount_returned"])
        self.assertEqual(events[0]["child_state_timing"], "before-original-mount")
        self.assertEqual(events[0]["child_state"], {"diagnostics": "bounded-before-mount"})

    def test_target_mount_call_shape_mismatch_is_not_reported_as_daemon_exec(self):
        events = []

        class FakePolicy:
            RUNTIME_ROOT = pathlib.Path("/minimal-root")

            @staticmethod
            def _mount(*_args, **_kwargs):
                raise AssertionError("mismatched mount must not reach the original")

        interceptor = probe.make_mount_interceptor(
            FakePolicy(), write_event=events.append,
            child_state=lambda _policy: self.fail("state must not be sampled"),
            exit_child=lambda _code: self.fail("mismatched call must not exit as success"))
        with self.assertRaisesRegex(RuntimeError, "call differed"):
            interceptor("proc", pathlib.Path("/minimal-root/proc"), "proc", 7,
                        bootstrap_step=probe.TARGET_STAGE)
        self.assertEqual(events[0]["event"], "harness-refused")
        self.assertEqual(events[0]["reason"], "target-mount-call-shape-mismatch")
        self.assertFalse(events[0]["original_mount_returned"])
        probe.validate_probe_event(events[0])

    def test_syscall_refusal_event_is_strictly_allowlisted(self):
        detail = probe.parse_mount_refusal(
            "workspace bootstrap stage=mount-readonly-procfs syscall=mount "
            "failed errno=1 (EPERM)")
        event = {
            "schema_version": probe.SCHEMA_VERSION, "event": "syscall-refused",
            **detail, "original_mount_returned": False,
            "child_state": {"diagnostics": "unavailable"},
            "child_state_timing": "after-syscall-refusal", "reason": None,
        }
        self.assertEqual(probe.validate_probe_event(event), event)
        event["stage"] = "private-host-path"
        with self.assertRaises(probe.ProbeError):
            probe.validate_probe_event(event)

    def test_exec_guards_allow_one_version_preflight_and_block_launch(self):
        events = []
        calls = []
        runtime_sha = "a" * 40
        runtime_root = pathlib.Path("/usr/lib/little-mester-vm/virtiofs-root")
        executable = str(runtime_root / "usr/bin/virtiofsd")
        deny_execve, guarded_popen, state = probe.make_exec_guards(
            runtime_sha, runtime_root=runtime_root, write_event=events.append,
            original_popen=lambda argv, *_args, **_kwargs: calls.append(argv) or "ok")
        safe_settings = {"stdin": probe.subprocess.DEVNULL, "stdout": probe.subprocess.PIPE,
                         "stderr": probe.subprocess.PIPE, "text": True}
        self.assertEqual(guarded_popen([executable, "--version"], **safe_settings), "ok")
        self.assertEqual(state["preflight_count"], 1)
        with self.assertRaisesRegex(RuntimeError, "preflight bound"):
            guarded_popen([executable, "--version"], **safe_settings)
        with self.assertRaisesRegex(RuntimeError, "execution guard"):
            guarded_popen(["/usr/bin/virtiofsd", "--fd", "3"], **safe_settings)
        with self.assertRaisesRegex(RuntimeError, "execution guard"):
            guarded_popen(["/usr/libexec/virtiofsd", "--version"], **safe_settings)
        with self.assertRaisesRegex(RuntimeError, "execution guard"):
            guarded_popen([executable, "--version", "--fd", "3"], **safe_settings)
        with self.assertRaisesRegex(RuntimeError, "execution guard"):
            guarded_popen([executable, "--version"], **{**safe_settings, "text": False})
        with self.assertRaisesRegex(RuntimeError, "execve guard"):
            deny_execve("/usr/bin/virtiofsd", ["virtiofsd"])
        self.assertEqual(calls, [[executable, "--version"]])
        self.assertTrue(state["exec_attempted"])
        self.assertEqual([event["event"] for event in events], [
            "exec-refused", "exec-refused", "exec-refused", "exec-refused", "exec-refused"])
        for event in events:
            probe.validate_probe_event(event)

    def test_service_main_notifies_real_callback_success_and_refusal_without_daemon_exec(self):
        class Refused(RuntimeError):
            pass

        class FakePolicy:
            __file__ = ""
            RUNTIME_ROOT = pathlib.Path("/usr/lib/little-mester-vm/virtiofs-root")

            def __init__(self, refusal):
                self.refusal = refusal

            def _syscall(self, _name, *_args, bootstrap_step, operation=None):
                if self.refusal:
                    raise Refused(
                        "workspace bootstrap stage=mount-readonly-procfs syscall=mount "
                        "failed errno=1 (EPERM)")

            def _mount(self, _source, _target, _kind, _flags, *, bootstrap_step):
                return self._syscall("mount", bootstrap_step=bootstrap_step)

            @staticmethod
            def _bootstrap_failure_state():
                return {"diagnostics": "bounded-test-state"}

        FakePolicy.Refused = Refused

        class DummyPopen:
            def __init__(self, argv, **_kwargs):
                self.args = argv
                self.returncode = 0
                self.argv = argv

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def communicate(self, _input=None, timeout=None):
                self.returncode = 0
                return "virtiofsd 1.10.1\n", ""

            def poll(self):
                return self.returncode

        for refusal in (False, True):
            with self.subTest(refusal=refusal), tempfile.TemporaryDirectory() as temporary:
                root = pathlib.Path(temporary)
                policy_path = root / "system-vm-workspace.py"
                policy_path.write_text("# test verified runtime policy\n", encoding="ascii")
                workspace = root / "workspace"
                workspace.mkdir(mode=0o700)
                info = os.lstat(workspace)
                real_lstat = os.lstat
                real_scandir = os.scandir

                def service_lstat(path, *args, **kwargs):
                    target = workspace if pathlib.Path(path) == pathlib.Path("/workspace") else path
                    return real_lstat(target, *args, **kwargs)

                def service_scandir(path):
                    target = workspace if pathlib.Path(path) == pathlib.Path("/workspace") else path
                    return real_scandir(target)

                owner_uid = os.getuid()
                runtime_sha = "a" * 40
                unit = probe.unit_name("123", "1", "kernel-tunables-no", "baseline")
                instance = SimpleNamespace(
                    owner_uid=owner_uid, workspace_path=str(workspace),
                    workspace_device=info.st_dev, workspace_inode=info.st_ino,
                    runtime_sha=runtime_sha)
                mapping = {
                    "owner_uid": owner_uid,
                    "workspace": {"path": str(workspace), "device": info.st_dev,
                                  "inode": info.st_ino, "mount_id": 1},
                    "runtime": {"sha": runtime_sha, "manifest_sha256": "b" * 64},
                }
                policy = FakePolicy(refusal)
                policy.__file__ = str(policy_path)

                class FakeControl:
                    PROFILE_VIRTIOFS_ROOT = pathlib.Path(
                        "/usr/lib/little-mester-vm/virtiofs-root")

                    @staticmethod
                    def _load_profile(*_args, **_kwargs):
                        return None, mapping, instance

                    @staticmethod
                    def _runtime_module_source(*_args, **_kwargs):
                        return policy_path, policy_path.read_bytes()

                    @staticmethod
                    def _verify_profile_virtiofs_root():
                        return None

                    @staticmethod
                    def _workspace_policy(_instance):
                        return policy

                    def _service_workspace(self, _name):
                        executable = str(policy.RUNTIME_ROOT / "usr/bin/virtiofsd")
                        result = probe.subprocess.run(
                            [executable, "--version"], stdin=probe.subprocess.DEVNULL,
                            stdout=probe.subprocess.PIPE, stderr=probe.subprocess.PIPE,
                            text=True, timeout=5, check=False)
                        if result.stdout.strip() != "virtiofsd 1.10.1":
                            raise AssertionError("production version preflight output changed")
                        selected = self._workspace_policy(instance)
                        selected._mount("proc", selected.RUNTIME_ROOT / "proc", "proc", 15,
                                        bootstrap_step=probe.TARGET_STAGE)

                control = FakeControl()
                args = SimpleNamespace(
                    helper_sha="c" * 64, run_id="123", attempt="1",
                    variant="kernel-tunables-no",
                    role="baseline", unit=unit,
                    result=probe._result_in_service_path(unit), owner_uid=owner_uid,
                    runner_environment="github-hosted", runner_label="ubuntu-24.04",
                    source_sha=runtime_sha, workflow_sha=runtime_sha,
                    merge_parent_sha="not-applicable", architecture="x86_64",
                    kernel_release="6.8.0", systemd_version="systemd 255")
                result_payloads = []
                notified = []
                with mock.patch.object(probe, "verify_self", return_value=policy_path), \
                        mock.patch.object(probe, "load_control", return_value=control), \
                         mock.patch.object(probe.os, "geteuid", return_value=0), \
                         mock.patch.object(probe.os, "getuid", return_value=0), \
                         mock.patch.object(probe.os, "lstat", side_effect=service_lstat), \
                         mock.patch.object(probe.os, "scandir", side_effect=service_scandir), \
                         mock.patch.object(probe.os, "_exit", side_effect=Refused), \
                        mock.patch.object(probe.os, "execve", side_effect=AssertionError("execve")), \
                        mock.patch.object(probe.subprocess, "Popen", DummyPopen), \
                        mock.patch.object(probe, "_write_result_to_runtime",
                                          side_effect=lambda _path, value: result_payloads.append(value)), \
                        mock.patch.object(probe, "_notify_ready", side_effect=lambda: notified.append(True)):
                    status = probe.service_main(args)
                self.assertEqual(status, 0, result_payloads)
                self.assertEqual(notified, [True])
                self.assertEqual(len(result_payloads), 1)
                mount = result_payloads[0]["mount"]
                self.assertEqual(mount["outcome"],
                                 "target-mount-refused" if refusal else "target-mount-succeeded")
                self.assertFalse(mount["daemon_exec_attempted"])
                self.assertEqual(mount["virtiofsd_version_preflight_count"], 1)

    def test_bounded_result_and_summary_contracts_reject_oversized_records(self):
        event = {
            "schema_version": probe.SCHEMA_VERSION, "event": "target-mount-succeeded",
            "stage": probe.TARGET_STAGE, "operation": "mount", "errno": None,
            "errno_name": None, "original_mount_returned": True,
            "child_state": {"diagnostics": "x" * probe.MAX_EVENT_BYTES},
            "child_state_timing": "before-original-mount", "reason": None,
        }
        with self.assertRaises(probe.ProbeError):
            probe.validate_probe_event(event)
        with tempfile.TemporaryDirectory() as temporary:
            target = pathlib.Path(temporary) / "too-large.json"
            with self.assertRaises(probe.ProbeError) as raised:
                probe._write_artifact(target, {"large": "x" * probe.MAX_RESULT_BYTES},
                                      owner_uid=os.getuid(), owner_gid=os.getgid())
            self.assertEqual(raised.exception.code, "artifact-write-failed")
            self.assertFalse(target.exists())

            valid = target.parent / "valid.json"
            probe._write_artifact(valid, {"bounded": True},
                                  owner_uid=os.getuid(), owner_gid=os.getgid())
            self.assertEqual(probe._read_bounded_artifact(
                valid, owner_uid=os.getuid(), owner_gid=os.getgid()),
                b'{"bounded":true}\n')
            linked = target.parent / "linked.json"
            linked.symlink_to(valid)
            with self.assertRaises(probe.ProbeError) as raised:
                probe._read_bounded_artifact(
                    linked, owner_uid=os.getuid(), owner_gid=os.getgid())
            self.assertEqual(raised.exception.code, "probe-result-invalid")

        sha = "a" * 40
        failure = {
            "schema_version": probe.SCHEMA_VERSION,
            "experiment": "workspace-sandbox-matrix", "variant_id": "kernel-tunables-no",
            "runner": {
                "runner_environment": "github-hosted", "runner_label": "ubuntu-24.04",
                "ubuntu_id": "ubuntu", "ubuntu_version": "24.04", "architecture": "x86_64",
                "kernel_release": "6.8.0", "systemd_version": "systemd_255",
            },
            "source_sha": sha, "workflow_sha": sha, "merge_parent_sha": "not-applicable",
            "runtime_sha": sha, "runs": [], "harness_errors": ["profile-setup-failed"],
            "interpretation": "inconclusive",
            "production_files_unchanged": None, "production_units_stopped": None,
            "production_sandbox_unchanged": None,
            "cleanup_verified": False,
            "final_cleanup_boundary": "ephemeral GitHub-hosted runner destruction",
        }
        self.assertEqual(probe._validate_summary_payload(failure), failure)
        with tempfile.TemporaryDirectory() as temporary:
            artifact = pathlib.Path(temporary) / "failure.json"
            probe._write_artifact(artifact, failure,
                                  owner_uid=os.getuid(), owner_gid=os.getgid())
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(probe.summary_main(
                    SimpleNamespace(summary_file=str(artifact))), 1)
            self.assertIn("production_files_unchanged=unverified", output.getvalue())
            self.assertIn("production_units_stopped=unverified", output.getvalue())
            self.assertIn("production_sandbox_unchanged=unverified", output.getvalue())
        failure["harness_errors"] = [
            "workspace-path-mismatch", "control-module-load-failed",
            "profile-owner-unavailable", "runtime-sha-mismatch", "production-units-active",
        ]
        self.assertEqual(probe._validate_summary_payload(failure), failure)
        failure["harness_errors"] = ["unexpected-ImportError"]
        self.assertEqual(probe._validate_summary_payload(failure), failure)
        failure["harness_errors"] = ["private-path-value"]
        with self.assertRaises(probe.ProbeError):
            probe._validate_summary_payload(failure)
        failure["harness_errors"] = ["x" * 100_000]
        with self.assertRaises(probe.ProbeError):
            probe._validate_summary_payload(failure)

    def test_cleanup_is_idempotent_and_only_unlinks_the_captured_socket(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            runtime = root / "systemd"
            runtime.mkdir()
            socket_path = root / "workspace.sock"
            instance = SimpleNamespace(workspace_socket=socket_path,
                                       owner_uid=os.getuid(), vm_gid=os.getgid(),
                                       workspace_unit=(
                                           "little-mester-vm-profile-0123456789ab-workspace.service"))
            unit = probe.unit_name("12345", "1", "kernel-tunables-no", "baseline")

            def systemctl(argv, **_kwargs):
                if argv[0] == "show":
                    return SimpleNamespace(returncode=0, stdout="LoadState=not-found\n", stderr="")
                if argv[0] == "list-jobs":
                    return SimpleNamespace(returncode=0, stdout="No jobs running.\n", stderr="")
                self.fail(f"unexpected cleanup command: {argv}")

            with mock.patch.object(probe, "SYSTEMD_RUNTIME", runtime), \
                    mock.patch.object(probe, "_workspace_staging_directory",
                                      return_value=root / "staging-runtime-dir"), \
                    mock.patch.object(probe, "_systemctl", side_effect=systemctl):
                result = probe.cleanup_one(
                    None, instance, unit=unit, unit_bytes=None,
                    workspace_dropin_bytes=None, override_bytes=None,
                    result_path=root / "absent-result.json", allow_partial=True)
                self.assertTrue(result["verified"])

                listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    listener.bind(str(socket_path))
                    os.chown(socket_path, os.getuid(), os.getgid())
                    os.chmod(socket_path, 0o660)
                    identity = probe._diagnostic_socket_snapshot(instance)
                    self.assertIsNotNone(identity)
                    cleaned = probe.cleanup_one(
                        None, instance, unit=unit, unit_bytes=None,
                        workspace_dropin_bytes=None, override_bytes=None,
                        result_path=root / "absent-result.json", allow_partial=True,
                        socket_identity=identity)
                    self.assertTrue(cleaned["workspace_socket_absent"])
                    self.assertFalse(socket_path.exists())
                    repeated = probe.cleanup_one(
                        None, instance, unit=unit, unit_bytes=None,
                        workspace_dropin_bytes=None, override_bytes=None,
                        result_path=root / "absent-result.json", allow_partial=True,
                        socket_identity=identity)
                    self.assertTrue(repeated["verified"])

                    listener.close()
                    unrelated = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    try:
                        unrelated.bind(str(socket_path))
                        os.chown(socket_path, os.getuid(), os.getgid())
                        os.chmod(socket_path, 0o660)
                        with self.assertRaises(probe.ProbeError) as raised:
                            probe.cleanup_one(
                                None, instance, unit=unit, unit_bytes=None,
                                workspace_dropin_bytes=None, override_bytes=None,
                                result_path=root / "absent-result.json", allow_partial=True)
                        self.assertEqual(raised.exception.code, "cleanup-failed")
                        self.assertTrue(stat.S_ISSOCK(os.lstat(socket_path).st_mode))
                    finally:
                        unrelated.close()
                finally:
                    listener.close()

    def test_cleanup_after_preflight_failure_removes_only_verified_attempt_residue(self):
        for scenario in ("clean", "foreign-unit", "foreign-socket", "metadata-unknown"):
            with self.subTest(scenario=scenario), \
                    tempfile.TemporaryDirectory() as temporary:
                root = pathlib.Path(temporary)
                workspace = root / "assigned-workspace"
                workspace.mkdir(mode=0o700)
                workspace_marker = workspace / "user-data"
                workspace_marker.write_text("preserve this workspace content", encoding="ascii")
                workspace.chmod(0o700)
                info = os.lstat(workspace)
                owner_uid = os.getuid()
                workspace_socket = root / "workspace.sock"
                instance = SimpleNamespace(
                    owner_uid=owner_uid, workspace_path=workspace,
                    workspace_device=info.st_dev, workspace_inode=info.st_ino,
                    workspace_socket=workspace_socket, workspace_runtime=root / "profile-runtime",
                    vm_gid=os.getgid(), workspace_unit="profile-workspace.service",
                    vm_unit="profile-vm.service", proxy_unit="profile-proxy.service",
                    metrics_unit="profile-metrics.service")
                mapping = {
                    "owner_uid": owner_uid,
                    "workspace": {"path": str(workspace), "device": info.st_dev,
                                  "inode": info.st_ino, "mount_id": 1},
                    "runtime": {"sha": "a" * 40},
                }
                variant = "kernel-tunables-no"
                run_id, attempt = "12345", "1"
                expected_unit = probe.unit_name(run_id, attempt, variant, "baseline")
                unit_bytes = b"[Service]\nExecStart=/bounded-diagnostic\n"
                runtime = root / "diagnostic-runtime"
                runtime.mkdir(mode=0o755)
                stage = runtime / f"{run_id}-{attempt}-{variant}"
                stage.mkdir(mode=0o755)
                systemd_runtime = root / "systemd"
                systemd_runtime.mkdir()
                unit_path = systemd_runtime / expected_unit
                unit_path.write_bytes(unit_bytes + b"# foreign\n" if scenario == "foreign-unit"
                                      else unit_bytes)
                unit_path.chmod(0o644)
                dropin_dir = systemd_runtime / f"{expected_unit}.d"
                dropin_dir.mkdir(mode=0o755)
                dropin_bytes = b"[Service]\nBindPaths=/exact/workspace:/workspace\n"
                workspace_dropin = dropin_dir / "20-workspace.conf"
                workspace_dropin.write_bytes(dropin_bytes)
                workspace_dropin.chmod(0o644)
                foreign_socket_listener = None
                if scenario == "foreign-socket":
                    foreign_socket_listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    foreign_socket_listener.bind(str(workspace_socket))
                    os.chmod(workspace_socket, 0o660)
                helper_path = pathlib.Path(probe.__file__).resolve()
                helper_sha = probe._sha256(helper_path.read_bytes())
                args = SimpleNamespace(
                    helper_sha=helper_sha, run_id=run_id, attempt=attempt,
                    variant=variant, owner_uid=owner_uid,
                    runner_environment="github-hosted", runner_label="ubuntu-24.04",
                    source_sha="a" * 40, workflow_sha="a" * 40,
                    merge_parent_sha="not-applicable", runner_temp=temporary)
                runner_context = {
                    "runner_environment": "github-hosted", "runner_label": "ubuntu-24.04",
                    "ubuntu_id": "ubuntu", "ubuntu_version": "24.04",
                    "architecture": "x86_64", "kernel_release": "test-kernel",
                    "systemd_version": "systemd_255", "source_sha": args.source_sha,
                    "workflow_sha": args.workflow_sha,
                    "merge_parent_sha": args.merge_parent_sha,
                }

                class Control:
                    @staticmethod
                    def _load_profile(*_args, **_kwargs):
                        return None, mapping, instance

                    @staticmethod
                    def _expected_workspace_dropin(_instance):
                        return dropin_bytes

                production_units = {
                    instance.vm_unit, instance.proxy_unit,
                    instance.workspace_unit, instance.metrics_unit,
                }
                systemctl_calls = []
                stopped_units = []
                metadata_calls = 0

                def capture_metadata(_args):
                    nonlocal metadata_calls
                    metadata_calls += 1
                    if scenario == "metadata-unknown" and metadata_calls > 1:
                        raise probe.ProbeError("systemd-unavailable")
                    return runner_context

                def systemctl(argv, **_kwargs):
                    systemctl_calls.append(argv)
                    if argv[0] == "show":
                        unit = argv[-1]
                        if unit in production_units:
                            return SimpleNamespace(
                                returncode=0,
                                stdout="ActiveState=active\nMainPID=42\n", stderr="")
                        if unit == expected_unit and "--property=SubState" in argv:
                            if expected_unit in stopped_units:
                                return SimpleNamespace(
                                    returncode=0,
                                    stdout=("LoadState=loaded\nActiveState=inactive\n"
                                            "SubState=dead\nMainPID=0\nControlGroup=\n"),
                                    stderr="")
                            return SimpleNamespace(
                                returncode=0,
                                stdout=("LoadState=loaded\nActiveState=active\n"
                                        "SubState=running\nMainPID=42\n"
                                        f"ControlGroup=/system.slice/{expected_unit}\n"),
                                stderr="")
                        return SimpleNamespace(
                            returncode=0, stdout="LoadState=not-found\n", stderr="")
                    if argv[0] == "stop":
                        stopped_units.append(argv[1])
                        return SimpleNamespace(returncode=0, stdout="", stderr="")
                    if argv[0] == "list-jobs":
                        return SimpleNamespace(
                            returncode=0, stdout="No jobs running.\n", stderr="")
                    if argv[0] == "daemon-reload":
                        return SimpleNamespace(returncode=0, stdout="", stderr="")
                    self.fail(f"unexpected cleanup command: {argv}")

                real_lstat = os.lstat
                real_unlink = os.unlink

                def lstat(path, *stat_args, **stat_kwargs):
                    result = real_lstat(path, *stat_args, **stat_kwargs)
                    if pathlib.Path(path) in (unit_path, dropin_dir, workspace_dropin):
                        return SimpleNamespace(
                            st_mode=result.st_mode, st_uid=0, st_gid=0,
                            st_nlink=result.st_nlink, st_size=result.st_size,
                            st_dev=result.st_dev, st_ino=result.st_ino)
                    if pathlib.Path(path) == runtime:
                        return SimpleNamespace(
                            st_mode=result.st_mode, st_uid=0, st_gid=0,
                            st_nlink=result.st_nlink, st_size=result.st_size,
                            st_dev=result.st_dev, st_ino=result.st_ino)
                    return result

                def unlink(path, *unlink_args, **unlink_kwargs):
                    if pathlib.Path(path) == helper_path:
                        return None
                    return real_unlink(path, *unlink_args, **unlink_kwargs)

                common_patches = (
                    mock.patch.object(probe, "verify_self", return_value=helper_path),
                    mock.patch.object(probe.os, "geteuid", return_value=0),
                    mock.patch.object(probe.os, "getuid", return_value=0),
                    mock.patch.object(probe, "load_control", return_value=Control()),
                    mock.patch.object(probe, "_capture_runner_metadata",
                                      side_effect=capture_metadata),
                    mock.patch.object(probe, "_render_unit", return_value=unit_bytes),
                    mock.patch.object(probe, "SYSTEMD_RUNTIME", systemd_runtime),
                    mock.patch.object(probe, "RUNTIME_ROOT", runtime),
                    mock.patch.object(probe, "_workspace_staging_directory",
                                      return_value=root / "staging-runtime-dir"),
                    mock.patch.object(probe, "_systemctl", side_effect=systemctl),
                    mock.patch.object(probe, "_cgroup_members", return_value=set()),
                    mock.patch.object(probe, "_lstat_regular",
                                      return_value=SimpleNamespace(st_nlink=1)),
                    mock.patch.object(probe.os, "lstat", side_effect=lstat),
                    mock.patch.object(probe.os, "unlink", side_effect=unlink),
                )
                with contextlib.ExitStack() as patches:
                    for patcher in common_patches:
                        patches.enter_context(patcher)
                    with self.assertRaises(probe.ProbeError) as raised:
                        probe._experiment_run(args)
                    self.assertEqual(raised.exception.code, "production-units-active")
                    with self.assertRaises(probe.ProbeError) as raised:
                        probe._verify_workspace_mapping_identity(mapping, instance, owner_uid)
                    self.assertEqual(raised.exception.code, "workspace-directory-not-empty")

                    # Cleanup has different admission needs: it retains strict
                    # identity checks but does not require an empty workspace or
                    # stop/check production units before stopping the exact diag.
                    systemctl_calls.clear()
                    if scenario == "metadata-unknown":
                        with self.assertRaises(probe.ProbeError) as raised:
                            probe.cleanup_main(args)
                        self.assertEqual(raised.exception.code, "systemd-unavailable")
                        cleanup_status = None
                    else:
                        cleanup_status = probe.cleanup_main(args)
                self.assertFalse(any(
                    call[0] == "stop" and call[1] in production_units
                    for call in systemctl_calls if call))
                self.assertTrue(set(stopped_units).issubset({expected_unit}))
                self.assertEqual(workspace_marker.read_text(encoding="ascii"),
                                 "preserve this workspace content")
                if scenario == "clean":
                    self.assertEqual(cleanup_status, 0)
                    self.assertEqual(stopped_units, [expected_unit])
                    self.assertFalse(unit_path.exists())
                    self.assertFalse(dropin_dir.exists())
                    self.assertFalse(stage.exists())
                    self.assertFalse(runtime.exists())
                elif scenario == "foreign-unit":
                    self.assertEqual(cleanup_status, 1)
                    self.assertEqual(stopped_units, [])
                    self.assertTrue(unit_path.exists())
                    self.assertTrue(dropin_dir.exists())
                    self.assertTrue(stage.exists())
                elif scenario == "foreign-socket":
                    self.assertEqual(cleanup_status, 1)
                    self.assertEqual(stopped_units, [expected_unit])
                    self.assertTrue(workspace_socket.exists())
                    self.assertTrue(stat.S_ISSOCK(os.lstat(workspace_socket).st_mode))
                    self.assertTrue(unit_path.exists())
                    self.assertTrue(dropin_dir.exists())
                    self.assertTrue(stage.exists())
                else:
                    self.assertIsNone(cleanup_status)
                    self.assertEqual(stopped_units, [])
                    self.assertTrue(unit_path.exists())
                    self.assertTrue(dropin_dir.exists())
                    self.assertTrue(stage.exists())
                if foreign_socket_listener is not None:
                    foreign_socket_listener.close()

    def test_cleanup_does_not_stop_a_loaded_unit_without_its_exact_fragment(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            runtime = root / "systemd"
            runtime.mkdir()
            instance = SimpleNamespace(
                workspace_socket=root / "workspace.sock", owner_uid=os.getuid(),
                vm_gid=os.getgid(),
                workspace_unit="little-mester-vm-profile-0123456789ab-workspace.service")
            calls = []

            def systemctl(argv, **_kwargs):
                calls.append(argv)
                if argv[0] == "show":
                    return SimpleNamespace(
                        returncode=0,
                        stdout="LoadState=loaded\nActiveState=active\nMainPID=42\n"
                               "ControlGroup=/system.slice/" +
                               f"{probe.unit_name('12345', '1', 'kernel-tunables-no', 'baseline')}\n",
                        stderr="")
                if argv[0] == "list-jobs":
                    return SimpleNamespace(returncode=0, stdout="No jobs running.\n", stderr="")
                self.fail(f"cleanup must not operate on an unowned loaded unit: {argv}")

            with mock.patch.object(probe, "SYSTEMD_RUNTIME", runtime), \
                    mock.patch.object(probe, "_workspace_staging_directory",
                                      return_value=root / "staging-runtime-dir"), \
                    mock.patch.object(probe, "_systemctl", side_effect=systemctl):
                with self.assertRaises(probe.ProbeError) as raised:
                    probe.cleanup_one(
                        None, instance,
                        unit=probe.unit_name("12345", "1", "kernel-tunables-no", "baseline"),
                        unit_bytes=None, workspace_dropin_bytes=None, override_bytes=None,
                        result_path=root / "absent-result.json", allow_partial=True)
                self.assertEqual(raised.exception.code, "unit-collision")
                self.assertEqual([call[0] for call in calls], ["show"])

    def test_interrupted_cleanup_stops_exact_unit_and_releases_or_retains_cgroup(self):
        cases = (("", False, False), ("/system.slice/{}", False, False),
                 ("", True, False), ("", False, True))
        for after_cgroup, unrelated_socket, already_exited in cases:
            with self.subTest(after_cgroup=after_cgroup, unrelated=unrelated_socket,
                              already_exited=already_exited), \
                    tempfile.TemporaryDirectory() as temporary:
                root = pathlib.Path(temporary)
                runtime = root / "systemd"
                runtime.mkdir()
                unit = probe.unit_name("12345", "1", "kernel-tunables-no", "baseline")
                unit_bytes = b"[Service]\nExecStart=/fixed/probe\n"
                dropin_bytes = b"[Service]\nBindPaths=/exact/workspace:/workspace\n"
                unit_path = runtime / unit
                unit_path.write_bytes(unit_bytes)
                unit_path.chmod(0o644)
                dropin_dir = runtime / f"{unit}.d"
                dropin_dir.mkdir(mode=0o755)
                dropin_path = dropin_dir / "20-workspace.conf"
                dropin_path.write_bytes(dropin_bytes)
                dropin_path.chmod(0o644)
                socket_path = root / "virtiofs.sock"
                instance = SimpleNamespace(
                    workspace_socket=socket_path, owner_uid=os.getuid(), vm_gid=os.getgid(),
                    workspace_unit="little-mester-vm-profile-0123456789ab-workspace.service")
                args = SimpleNamespace(
                    run_id="12345", attempt="1", variant="kernel-tunables-no")
                context = probe._socket_ownership_context(args, instance, "baseline", unit,
                                                         unit_bytes)
                state_path = root / "socket-baseline.json"
                state_path.write_text("protected pre-start socket reservation\n", encoding="ascii")
                state_path.chmod(0o600)
                listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    listener.bind(str(socket_path))
                    os.chmod(socket_path, 0o660)
                    identity = probe._diagnostic_socket_snapshot(instance)
                    state_value = dict(context,
                                       socket_identity=None if unrelated_socket else identity)
                    expected_cgroup = f"/system.slice/{unit}"
                    calls = []
                    show_count = 0

                    def systemctl(argv, **_kwargs):
                        nonlocal show_count
                        calls.append(argv)
                        if argv[0] == "show":
                            show_count += 1
                            if show_count == 1 and already_exited:
                                return SimpleNamespace(
                                    returncode=0,
                                    stdout="LoadState=loaded\nActiveState=active\nSubState=exited\n"
                                           "MainPID=0\nControlGroup=\n", stderr="")
                            if show_count == 1:
                                return SimpleNamespace(
                                    returncode=0,
                                    stdout="LoadState=loaded\nActiveState=active\nSubState=running\n"
                                           f"MainPID=42\nControlGroup={expected_cgroup}\n", stderr="")
                            if show_count == 2:
                                suffix = after_cgroup.format(unit)
                                return SimpleNamespace(
                                    returncode=0,
                                    stdout="LoadState=loaded\nActiveState=inactive\nSubState=dead\n"
                                           "MainPID=0\nControlGroup=" + suffix + "\n", stderr="")
                            return SimpleNamespace(returncode=0, stdout="LoadState=not-found\n", stderr="")
                        if argv[0] == "stop" or argv[0] == "daemon-reload":
                            return SimpleNamespace(returncode=0, stdout="", stderr="")
                        if argv[0] == "list-jobs":
                            return SimpleNamespace(returncode=0, stdout="No jobs running.\n", stderr="")
                        raise AssertionError(f"unexpected cleanup command: {argv}")

                    root_owned_paths = {unit_path, dropin_dir, dropin_path, state_path}
                    real_lstat = os.lstat
                    real_unlink = os.unlink
                    unit_removal_saw_retired_reservation = []

                    def lstat(path, *args, **kwargs):
                        info = real_lstat(path, *args, **kwargs)
                        if pathlib.Path(path) in root_owned_paths:
                            return SimpleNamespace(
                                st_mode=info.st_mode, st_uid=0, st_gid=0,
                                st_nlink=info.st_nlink, st_size=info.st_size,
                                st_dev=info.st_dev, st_ino=info.st_ino)
                        return info

                    def unlink(path, *args, **kwargs):
                        if pathlib.Path(path) == unit_path:
                            unit_removal_saw_retired_reservation.append(not state_path.exists())
                        return real_unlink(path, *args, **kwargs)

                    with mock.patch.object(probe, "SYSTEMD_RUNTIME", runtime), \
                            mock.patch.object(probe, "_workspace_staging_directory",
                                              return_value=root / "staging-runtime-dir"), \
                            mock.patch.object(probe, "_systemctl", side_effect=systemctl), \
                            mock.patch.object(probe, "_cgroup_members", return_value=set()) as cgroups, \
                            mock.patch.object(probe, "_read_socket_ownership",
                                              return_value=state_value), \
                            mock.patch.object(probe.os, "lstat", side_effect=lstat), \
                            mock.patch.object(probe.os, "unlink", side_effect=unlink):
                        if unrelated_socket:
                            with self.assertRaises(probe.ProbeError) as raised:
                                probe.cleanup_one(
                                    None, instance, unit=unit, unit_bytes=unit_bytes,
                                    workspace_dropin_bytes=dropin_bytes, override_bytes=None,
                                    result_path=root / "absent-result.json", allow_partial=True,
                                    socket_ownership_path=state_path,
                                    socket_ownership_context=context)
                            self.assertEqual(raised.exception.code, "cleanup-failed")
                            self.assertTrue(socket_path.exists())
                            self.assertTrue(state_path.exists())
                        else:
                            result = probe.cleanup_one(
                                None, instance, unit=unit, unit_bytes=unit_bytes,
                                workspace_dropin_bytes=dropin_bytes, override_bytes=None,
                                result_path=root / "absent-result.json", allow_partial=True,
                                socket_ownership_path=state_path,
                                socket_ownership_context=context)
                            self.assertTrue(result["verified"])
                            self.assertFalse(socket_path.exists())
                            self.assertFalse(state_path.exists())
                            self.assertEqual(unit_removal_saw_retired_reservation, [True])
                    self.assertIn(["stop", unit], calls)
                    self.assertIn(mock.call(expected_cgroup), cgroups.call_args_list)
                    self.assertTrue(any("--property=SubState" in call for call in calls
                                        if call[0] == "show"))
                finally:
                    listener.close()

    def test_interrupted_candidate_cleanup_orders_its_owned_socket_first(self):
        args = SimpleNamespace(run_id="12345", attempt="1", variant="kernel-tunables-no")
        socket_identity = {
            "device": 1, "inode": 42, "uid": 1000, "gid": 1001, "mode": 0o660, "nlink": 1,
        }
        instance = SimpleNamespace(
            workspace_socket=pathlib.Path("/run/profile/virtiofs.sock"),
            owner_uid=1000, vm_gid=1001)
        candidate_path = probe._socket_ownership_path(args, "candidate")

        def read_ownership(path, context):
            return dict(context, socket_identity=socket_identity) if path == candidate_path else None

        with mock.patch.object(probe, "_diagnostic_socket_snapshot", return_value=socket_identity), \
                mock.patch.object(probe, "_render_unit", side_effect=lambda *_args: b"unit"), \
                mock.patch.object(probe, "_read_socket_ownership", side_effect=read_ownership):
            self.assertEqual(probe._cleanup_role_order(
                None, instance, pathlib.Path("/run/probe.py"), args, {}),
                ["candidate", "baseline", "baseline-after"])

    def test_cleanup_refuses_different_cgroup_without_unlinking_socket(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            runtime = root / "systemd"
            runtime.mkdir()
            unit = probe.unit_name("12345", "1", "kernel-tunables-no", "baseline")
            unit_bytes = b"[Service]\nExecStart=/fixed/probe\n"
            unit_path = runtime / unit
            unit_path.write_bytes(unit_bytes)
            unit_path.chmod(0o644)
            instance = SimpleNamespace(
                workspace_socket=root / "virtiofs.sock", owner_uid=os.getuid(),
                vm_gid=os.getgid(),
                workspace_unit="little-mester-vm-profile-0123456789ab-workspace.service")
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                listener.bind(str(instance.workspace_socket))
                os.chmod(instance.workspace_socket, 0o660)
                calls = []

                def systemctl(argv, **_kwargs):
                    calls.append(argv)
                    return SimpleNamespace(
                        returncode=0,
                        stdout="LoadState=loaded\nActiveState=active\nMainPID=42\n"
                               "ControlGroup=/system.slice/unexpected.service\n", stderr="")

                real_lstat = os.lstat

                def lstat(path, *args, **kwargs):
                    info = real_lstat(path, *args, **kwargs)
                    if pathlib.Path(path) == unit_path:
                        return SimpleNamespace(
                            st_mode=info.st_mode, st_uid=0, st_gid=0,
                            st_nlink=info.st_nlink, st_size=info.st_size,
                            st_dev=info.st_dev, st_ino=info.st_ino)
                    return info

                with mock.patch.object(probe, "SYSTEMD_RUNTIME", runtime), \
                        mock.patch.object(probe, "_systemctl", side_effect=systemctl), \
                        mock.patch.object(probe, "_cgroup_members", return_value=set()), \
                        mock.patch.object(probe.os, "lstat", side_effect=lstat):
                    with self.assertRaises(probe.ProbeError) as raised:
                        probe.cleanup_one(
                            None, instance, unit=unit, unit_bytes=unit_bytes,
                            workspace_dropin_bytes=None, override_bytes=None,
                            result_path=root / "absent-result.json", allow_partial=True)
                self.assertEqual(raised.exception.code, "cleanup-failed")
                self.assertFalse(any(call[0] == "stop" for call in calls))
                self.assertTrue(stat.S_ISSOCK(os.lstat(instance.workspace_socket).st_mode))
            finally:
                listener.close()

    def test_profile_setup_failure_artifact_matches_the_current_summary_schema(self):
        payloads = []
        metadata = {
            "runner_environment": "github-hosted", "runner_label": "ubuntu-24.04",
            "ubuntu_id": "unavailable", "ubuntu_version": "unavailable",
            "architecture": "aarch64", "kernel_release": "6.8.0-test",
            "systemd_version": "systemd_255",
        }
        with tempfile.TemporaryDirectory() as temporary:
            args = SimpleNamespace(
                variant="kernel-tunables-no", run_id="12345", attempt="1",
                runner_temp=temporary, owner_uid=os.getuid(),
                runner_environment="github-hosted", runner_label="ubuntu-24.04",
                source_sha="a" * 40, workflow_sha="a" * 40,
                merge_parent_sha="not-applicable")
            artifact = pathlib.Path(temporary) / "failure.json"
            with mock.patch.object(probe, "_artifact_path", return_value=artifact), \
                    mock.patch.object(probe.pwd, "getpwuid", return_value=SimpleNamespace(
                        pw_uid=os.getuid(), pw_gid=os.getgid())), \
                    mock.patch.object(probe, "_best_effort_runner_metadata",
                                      return_value=metadata), \
                    mock.patch.object(probe, "_write_artifact",
                                      side_effect=lambda _path, value, **_kwargs:
                                      payloads.append(value)):
                probe._write_harness_failure_artifact(args, "profile-setup-failed")
        self.assertEqual(len(payloads), 1)
        self.assertEqual(payloads[0]["runner"], metadata)
        self.assertEqual(payloads[0]["runtime_sha"], "unavailable")
        self.assertIsNone(payloads[0]["production_files_unchanged"])
        self.assertIsNone(payloads[0]["production_units_stopped"])
        self.assertIsNone(payloads[0]["production_sandbox_unchanged"])
        self.assertEqual(probe._validate_summary_payload(payloads[0]), payloads[0])

    def test_failure_artifact_runner_metadata_is_best_effort_and_bounded(self):
        args = SimpleNamespace(runner_environment="hosted-unknown", runner_label="custom")
        with mock.patch.object(pathlib.Path, "read_text", return_value=(
                    'ID=ubuntu\nVERSION_ID="24.04"\nNAME="not collected"\n')), \
                mock.patch.object(probe.platform, "uname", return_value=SimpleNamespace(
                    machine="x86_64", release="6.8.0-test")), \
                mock.patch.object(probe, "_systemctl", return_value=SimpleNamespace(
                    returncode=0, stdout="systemd 255 (test build)\n")):
            metadata = probe._best_effort_runner_metadata(args)
        self.assertEqual(metadata, {
            "runner_environment": "unavailable", "runner_label": "unavailable",
            "ubuntu_id": "ubuntu", "ubuntu_version": "24.04",
            "architecture": "x86_64", "kernel_release": "6.8.0-test",
            "systemd_version": "systemd_255_(test_build)",
        })

        with mock.patch.object(probe, "_systemctl", side_effect=OSError):
            unavailable = probe._best_effort_runner_metadata(args)
        self.assertEqual(unavailable["systemd_version"], "unavailable")
        self.assertEqual(unavailable["runner_environment"], "unavailable")

    def test_service_cli_uses_the_same_variant_flag_as_the_unit_renderer(self):
        parser = probe._make_parser()
        args = parser.parse_args([
            "--service", "--helper-sha", "b" * 64, "--run-id", "1", "--attempt", "1",
            "--variant", "kernel-tunables-no", "--role", "baseline", "--unit",
            probe.unit_name("1", "1", "kernel-tunables-no", "baseline"), "--result",
            "/run/profile/.result.json", "--source-sha", "a" * 40, "--workflow-sha",
            "a" * 40, "--merge-parent-sha", "not-applicable", "--runner-environment",
            "github-hosted", "--runner-label", "ubuntu-24.04", "--architecture", "x86_64",
            "--kernel-release", "6.8.0", "--systemd-version", "systemd_255", "--owner-uid",
            str(os.getuid()),
        ])
        self.assertEqual(args.variant, "kernel-tunables-no")
        self.assertEqual(args.role, "baseline")

    def test_profile_harness_stages_the_verified_helper_without_starting_qemu(self):
        source = (ROOT / "tests/ci-kvm-profile.py").read_text(encoding="utf-8")
        staging = source[source.index("def run_workspace_sandbox_experiment"):
                         source.index("def cleanup_workspace_sandbox_probe")]
        helper_source = source[source.index("def workspace_sandbox_helper_source"):
                               source.index("def run_workspace_sandbox_experiment")]
        cleanup = source[source.index("def cleanup_workspace_sandbox_probe"):
                         source.index("def write_workspace_sandbox_failure_artifact")]
        qualification = source[source.index("def qualification_enrolled"):
                               source.index("def main()", source.index("def qualification_enrolled"))]
        self.assertIn("workspace_sandbox_helper_source()", staging)
        self.assertIn("hashlib.sha256(source_bytes).hexdigest()", helper_source)
        self.assertIn('"-m", "0555"', staging)
        self.assertIn('"--helper-sha", helper_sha', staging)
        self.assertIn('"/usr/bin/python3", "-B", "-I", str(helper_path)', staging)
        self.assertIn('"/usr/bin/sha256sum", str(helper_path)', staging)
        self.assertLess(staging.index('"/usr/bin/sha256sum"'),
                        staging.index('"--helper-sha", helper_sha'))
        self.assertIn('"/usr/bin/sha256sum", str(helper_path)', cleanup)
        self.assertIn('"/usr/bin/python3", "-B", "-I", str(helper_path)', cleanup)
        self.assertLess(cleanup.index('"/usr/bin/sha256sum"'),
                        cleanup.index('"--cleanup", *common'))
        self.assertIn("WORKSPACE_SANDBOX_PROBE.stage_root", staging)
        self.assertIn("PROFILE_STARTED = sandbox_variant is None", qualification)
        self.assertIn("run_workspace_sandbox_experiment(instance, sandbox_variant, owner_uid)",
                      qualification)
        self.assertLess(qualification.index("run_workspace_sandbox_experiment"),
                        qualification.index("Stage.PROFILE_WORKSPACE_UNIT_ONLY_START"))
        self.assertIn("write_workspace_sandbox_failure_artifact", source)
        self.assertIn('sandbox_variant, "profile-setup-failed"', source)
        self.assertIn("if not service_only:\n        assert_kvm()", source)
        self.assertNotIn("diagnostic_bootstrap", (ROOT / "tests/ci-workspace-sandbox-probe.py")
                         .read_text(encoding="utf-8"))

    def test_workflow_runs_only_the_bounded_three_candidate_ubuntu_matrix(self):
        workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        job = workflow_job(workflow, "vm-workspace-sandbox-diagnostic")
        self.assertIn("runs-on: ubuntu-24.04", job)
        self.assertIn("timeout-minutes: 60", job)
        matrix = re.search(r"matrix:\n\s+variant:\n((?:\s+- [a-z-]+\n)+)", job)
        self.assertIsNotNone(matrix)
        variants = tuple(re.findall(r"- ([a-z-]+)", matrix.group(1)))
        self.assertEqual(variants, tuple(probe.VARIANT_OVERRIDES))
        self.assertIn('test "$RUNNER_ENVIRONMENT" = github-hosted', job)
        self.assertIn('X64:x86_64|ARM64:aarch64', job)
        self.assertIn('"$RUNNER_ARCH:$(uname -m)"', job)
        self.assertIn('LM_CI_RUNNER_ENVIRONMENT=%s', job)
        self.assertIn("tests/ci-kvm-profile.py --workspace-sandbox-experiment", job)
        self.assertIn("if: always()", job)
        self.assertIn("--workspace-sandbox-cleanup", job)
        self.assertIn("id: workspace_sandbox_cleanup", job)
        self.assertIn("steps.workspace_sandbox_cleanup.outcome == 'success'", job)
        self.assertIn("tests/ci-kvm-profile.py --cleanup", job)
        self.assertIn("retention-days: 7", job)
        self.assertNotIn("/dev/kvm", job)
        self.assertNotIn("accel=kvm", job)
        self.assertNotIn("journalctl", job)
        self.assertNotIn("sysctl -w", job)
        self.assertNotIn("systemd-namespace-diagnostics", job)
        self.assertLess(job.index("--workspace-sandbox-experiment"),
                        job.index("--workspace-sandbox-cleanup"))


if __name__ == "__main__":
    unittest.main(verbosity=2)

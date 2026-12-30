import argparse
import contextlib
import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
import pathlib
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
ENTRY = ROOT / "tools/vm-owner-acceptance"
loader = importlib.machinery.SourceFileLoader("vm_owner_acceptance", str(ENTRY))
spec = importlib.util.spec_from_loader(loader.name, loader)
acceptance = importlib.util.module_from_spec(spec)
loader.exec_module(acceptance)
policy_path = ROOT / "lib/vm/executable-policy.py"
policy_loader = importlib.machinery.SourceFileLoader(
    "vm_owner_executable_policy", str(policy_path))
policy_spec = importlib.util.spec_from_loader(policy_loader.name, policy_loader)
executable_policy = importlib.util.module_from_spec(policy_spec)
policy_loader.exec_module(executable_policy)


class TTYBuffer(io.StringIO):
    def isatty(self):
        return True


class OwnerAcceptanceTests(unittest.TestCase):
    def test_blocked_install_report_emits_bounded_sanitized_reason(self):
        output = io.StringIO()
        data = {
            "mode": "install", "candidate_sha": "a" * 40,
            "evidence": {"report": "/run/private/report.json"},
            "gates": {"candidate": "PASS", "install": "BLOCKED"},
            "status": "BLOCKED",
            "notes": ["fixed helper refused runtime installation\n"
                      "Authorization: Bearer this-is-sensitive"],
        }
        with contextlib.redirect_stdout(output):
            acceptance.print_report(data)
        self.assertIn("install_failure_reason=fixed helper refused runtime installation",
                      output.getvalue())
        self.assertNotIn("this-is-sensitive", output.getvalue())

    def test_bounded_git_object_reader_stops_at_limit_plus_one(self):
        class TrackedOutput(io.BytesIO):
            def __init__(self, payload):
                super().__init__(payload)
                self.requested = []

            def read(self, size=-1):
                self.requested.append(size)
                return super().read(size)

        class FakeProcess:
            def __init__(self):
                self.stdout = TrackedOutput(b"too much output")
                self.terminated = False
                self.terminate = mock.Mock(side_effect=self.stop)
                self.wait = mock.Mock(return_value=0)

            def stop(self):
                self.terminated = True

            def poll(self):
                return 0 if self.terminated else None

        process = FakeProcess()
        with (mock.patch.object(acceptance, "protected_executable", return_value=acceptance.GIT),
              mock.patch.object(acceptance.subprocess, "Popen", return_value=process) as popen):
            with self.assertRaisesRegex(acceptance.GateError, "fixed output bound"):
                acceptance.git(ROOT, "cat-file", "blob", "a" * 40,
                               max_stdout_bytes=4)
        self.assertEqual(process.stdout.requested, [5])
        process.terminate.assert_called_once_with()
        self.assertEqual(popen.call_args.kwargs["stderr"], subprocess.DEVNULL)

    @staticmethod
    def verified_profile_target(name="docs", *, workspace=None, active=False):
        prefix = "little-mester-vm-profile-" + "a" * 12
        roles = ("vm", "proxy", "workspace", "metrics")
        units = {
            "vm": prefix + ".service",
            "proxy": prefix + "-proxy.service",
            "workspace": prefix + "-workspace.service",
            "metrics": prefix + "-metrics.service",
        }
        services = {}
        for role in roles:
            unit = units[role]
            services[role] = {
                "LoadState": "loaded", "ActiveState": "active" if active else "inactive",
                "MainPID": "1234" if active else "0", "Result": "success",
                "FragmentPath": "/etc/systemd/system/" + unit, "DropInPaths": "",
                "NeedDaemonReload": "no", "ControlGroup": "/system.slice/" + unit,
            }
        return {
            "schema_version": 1, "name": name, "owner_uid": os.getuid(),
            "runtime": {"sha": "1" * 40, "manifest_sha256": "2" * 64},
            "units": units, "services": services,
            "ports": {"ssh": 22223, "proxy": 22224, "metrics": 22225},
            "metrics_socket": f"/run/little-mester-vm-profiles/{name}/vm/metrics.sock",
            "metrics_user": "lmv-" + "a" * 12,
            "disk": {"device": 1, "inode": 99}, "workspace": workspace,
        }

    def test_profile_verify_uses_fixed_sudo_protocol_and_prints_target_runtime(self):
        target = self.verified_profile_target()
        result = subprocess.CompletedProcess(
            [], 0, json.dumps(target).encode("ascii"), b"")
        output = io.StringIO()
        with (mock.patch.object(acceptance.subprocess, "run", return_value=result) as run,
              contextlib.redirect_stdout(output)):
            self.assertEqual(acceptance.owner_profile("verify", "docs"), 0)
        self.assertEqual(run.call_args.args[0], [
            acceptance.SUDO, "-n", str(acceptance.PROFILE_CONTROL_ENTRY)])
        self.assertEqual(json.loads(run.call_args.kwargs["input"]), {
            "schema_version": 1, "operation": "verify", "name": "docs"})
        self.assertIn("Profile docs verification: PASS", output.getvalue())
        self.assertIn("Runtime: " + "1" * 40, output.getvalue())

    def test_profile_verify_rejects_helper_response_for_another_profile_or_unit_graph(self):
        target = self.verified_profile_target()
        target["name"] = "other"
        result = subprocess.CompletedProcess([], 0, json.dumps(target).encode(), b"")
        with mock.patch.object(acceptance.subprocess, "run", return_value=result):
            with self.assertRaisesRegex(acceptance.GateError, "identity is invalid"):
                acceptance.profile_verification_target("docs")

        target = self.verified_profile_target()
        target["units"]["metrics"] = target["units"]["proxy"]
        result = subprocess.CompletedProcess([], 0, json.dumps(target).encode(), b"")
        with mock.patch.object(acceptance.subprocess, "run", return_value=result):
            with self.assertRaisesRegex(acceptance.GateError, "unit names are invalid"):
                acceptance.profile_verification_target("docs")

        result = subprocess.CompletedProcess(
            [], 2, b"", b"REFUSED: profile unit is failed or transitioning (unit: failed)\n")
        with mock.patch.object(acceptance.subprocess, "run", return_value=result):
            with self.assertRaises(acceptance.GateError) as raised:
                acceptance.profile_verification_target("docs")
        self.assertEqual(raised.exception.category, "profile_state_unavailable")

    def test_profile_accept_requires_interactive_explicit_approval(self):
        target = self.verified_profile_target(workspace={
            "path": "/mnt/workspace", "device": 2, "inode": 3, "mount_id": 4,
            "owner_uid": os.getuid(), "owner_gid": os.getgid(),
        })
        with (mock.patch.object(acceptance, "profile_verification_target", return_value=target),
              mock.patch.object(acceptance.sys.stdin, "isatty", return_value=False)):
            with self.assertRaisesRegex(acceptance.GateError, "interactive typed approval"):
                acceptance.owner_profile_accept("docs")

    def test_profile_acceptance_requires_runtime_bound_typed_approval_and_records_target(self):
        target = self.verified_profile_target(workspace={
            "path": "/mnt/workspace", "device": 2, "inode": 3, "mount_id": 4,
            "owner_uid": os.getuid(), "owner_gid": os.getgid(),
        })
        with tempfile.TemporaryDirectory(prefix="profile-owner-acceptance-report-") as temporary:
            report_dir = pathlib.Path(temporary)
            observed = {}

            def accept_profile(received, **kwargs):
                observed["target"] = received
                observed["kwargs"] = kwargs
                for gate in (
                        "profile_verification", "preflight", "proxy_private_target_policy",
                        "guest_readiness_ssh",
                        "network_boundaries", "host_metrics_transport",
                        "workspace_immediate_coherence", "persistence_fixture",
                        "direct_egress_blocked", "opencode_tui", "same_disk_persistence",
                        "final_profile_state"):
                    kwargs["progress"](gate, evidence_marker="synthetic-test")
                return {"final_state": "RUNNING"}

            engine = SimpleNamespace(accept_profile=accept_profile)
            host_dependencies = SimpleNamespace(ensure=mock.Mock())
            output = io.StringIO()
            phrase = f"ACCEPT PROFILE docs {'1' * 40}"
            with (mock.patch.object(acceptance, "profile_verification_target", return_value=target),
                  mock.patch.object(acceptance.sys.stdin, "isatty", return_value=True),
                  mock.patch("builtins.input", return_value=phrase) as typed,
                  mock.patch.object(acceptance, "load_host_dependencies",
                                    return_value=host_dependencies),
                  mock.patch.object(acceptance.subprocess, "run",
                                    return_value=subprocess.CompletedProcess([], 0)),
                  mock.patch.object(acceptance, "load_profile_acceptance_module",
                                    return_value=engine) as load_engine,
                  mock.patch.object(acceptance, "new_report_dir", return_value=report_dir),
                  contextlib.redirect_stdout(output)):
                status = acceptance.owner_profile_accept("docs")

            self.assertEqual(status, 0)
            typed.assert_called_once_with(f"Type ACCEPT PROFILE docs {'1' * 40}: ")
            load_engine.assert_called_once_with(target)
            self.assertIs(observed["target"], target)
            self.assertEqual(observed["kwargs"]["tui_argv"], [
                str(acceptance.ROOT / "lab"), "vm", "--profile", "docs", "tui"])
            self.assertEqual(observed["kwargs"]["tui_env"]["TERM"], "xterm-256color")
            self.assertEqual(observed["kwargs"]["tui_env"]["HOME"], "/nonexistent")
            report = json.loads((report_dir / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "PASS")
            self.assertEqual(report["mode"], "profile_owner_accept")
            self.assertEqual(report["profile"]["runtime_sha"], "1" * 40)
            self.assertEqual(report["profile"]["disk_identity"], target["disk"])
            self.assertTrue(all(value == "PASS" for value in report["gates"].values()))
            self.assertIn("OVERALL: PASS", output.getvalue())

    def test_interactive_profile_uses_static_sudo_arguments_and_inherits_terminal(self):
        results = [
            subprocess.CompletedProcess([], 0, b"", b""),
            subprocess.CompletedProcess([], 130, b"", b""),
        ]
        with (mock.patch.dict(acceptance.os.environ, {"TERM": "xterm-256color"}),
              mock.patch.object(acceptance.subprocess, "run", side_effect=results) as run):
            self.assertEqual(acceptance.owner_profile("ssh", "dev"), 130)

        self.assertEqual(run.call_count, 2)  # fixed terminfo check, then sudo
        command, options = run.call_args_list[-1].args[0], run.call_args_list[-1].kwargs
        self.assertEqual(command, [
            acceptance.SUDO, "-n", str(acceptance.PROFILE_CONTROL_ENTRY),
            "interactive", "ssh", "dev"])
        self.assertNotIn("input", options)
        self.assertNotIn("stdin", options)
        self.assertEqual(options["env"]["TERM"], "xterm-256color")
        self.assertNotIn("SUDO_UID", options["env"])

    def test_profile_auth_runs_as_owner_with_changed_gid_while_helper_holds_lease(self):
        uid = os.getuid()
        with tempfile.TemporaryDirectory(prefix="owner-profile-auth-") as temporary:
            runtime_root = pathlib.Path(temporary)
            runtime = runtime_root / str(uid)
            run_name = "a-" + "1" * 24
            run_dir = runtime / run_name
            control_dir = runtime / f"lmv3-{run_name}"
            run_dir.mkdir(parents=True, mode=0o700)
            control_dir.mkdir(mode=0o700)
            for name in ("identity_file", "known_hosts"):
                path = run_dir / name
                path.write_bytes(b"profile-auth-fixture\n")
                path.chmod(0o600)

            handoff = {
                "schema_version": 1,
                "run_name": run_name,
                "ssh_port": 23456,
                "assets": {"verified-by-fixed-helper": True},
            }
            marker = {}

            class HelperPipe:
                def write(self, payload):
                    marker["payload"] = payload
                    return len(payload)

                def flush(self):
                    marker["flushed"] = True

                def close(self):
                    marker["closed"] = True

            class FakeHelperProcess:
                def __init__(self):
                    self.stdin = HelperPipe()
                    self.stdout = io.BytesIO(
                        (json.dumps(handoff, separators=(",", ":")) + "\n").encode())

                def wait(self):
                    marker["waited"] = True
                    return 0

            clean_calls = []

            def clean_env():
                clean_calls.append(True)
                return {"PATH": acceptance.FIXED_PATH, "HOME": "/home/owner"}

            bridge_observation = {}

            def bridge_main(argv):
                bridge_observation["argv"] = argv
                bridge_observation["uid"] = os.getuid()
                bridge_observation["euid"] = os.geteuid()
                bridge_observation["environment"] = dict(os.environ)
                return 130

            process = FakeHelperProcess()
            account_gid = os.stat(run_dir).st_gid
            owner_environment = {
                "TERM": "xterm-256color",
                "XDG_RUNTIME_DIR": str(runtime),
                "DBUS_SESSION_BUS_ADDRESS": f"unix:path={runtime / 'bus'}",
                "WAYLAND_DISPLAY": "wayland-0",
                "XDG_CURRENT_DESKTOP": "KDE",
                "XDG_SESSION_TYPE": "wayland",
                "OWNER_CONTEXT_MARKER": "preserved",
            }
            with (mock.patch.dict(acceptance.os.environ, owner_environment, clear=True),
                  mock.patch.object(acceptance, "PROFILE_AUTH_RUNTIME_ROOT", runtime_root),
                  mock.patch.object(acceptance.pwd, "getpwuid",
                                    return_value=SimpleNamespace(pw_gid=account_gid)),
                  mock.patch.object(acceptance.os, "getgid", return_value=account_gid + 1),
                  mock.patch.object(acceptance, "clean_env", side_effect=clean_env),
                  mock.patch.object(acceptance, "load_profile_auth_bridge",
                                    return_value=SimpleNamespace(main=bridge_main)) as load_bridge,
                  mock.patch.object(acceptance, "check_private_runtime_chain"),
                  mock.patch.object(acceptance, "check_private_directory"),
                  mock.patch.object(acceptance.subprocess, "Popen", return_value=process) as popen):
                self.assertEqual(acceptance.owner_profile("auth", "dev"), 130)

            self.assertEqual(clean_calls, [True])
            self.assertEqual(popen.call_args.args[0], [
                acceptance.SUDO, "-n", str(acceptance.PROFILE_CONTROL_ENTRY),
                "interactive", "auth", "dev"])
            self.assertEqual(popen.call_args.kwargs["stdin"], subprocess.PIPE)
            self.assertEqual(popen.call_args.kwargs["stdout"], subprocess.PIPE)
            self.assertNotIn("XDG_RUNTIME_DIR", popen.call_args.kwargs["env"])
            self.assertEqual(marker, {"payload": b"\x01", "flushed": True,
                                      "closed": True, "waited": True})
            load_bridge.assert_called_once_with(handoff["assets"])
            self.assertEqual(bridge_observation["uid"], uid)
            self.assertEqual(bridge_observation["euid"], uid)
            self.assertEqual(bridge_observation["environment"]["XDG_RUNTIME_DIR"], str(runtime))
            self.assertEqual(bridge_observation["environment"]["WAYLAND_DISPLAY"], "wayland-0")
            self.assertEqual(bridge_observation["environment"]["XDG_CURRENT_DESKTOP"], "KDE")
            self.assertEqual(bridge_observation["environment"]["OWNER_CONTEXT_MARKER"], "preserved")
            self.assertEqual(bridge_observation["environment"], owner_environment)
            argv = bridge_observation["argv"]
            self.assertEqual(argv[argv.index("--ssh-port") + 1], "23456")
            self.assertEqual(argv[argv.index("--identity-file") + 1],
                             str(run_dir / "identity_file"))
            self.assertEqual(argv[argv.index("--known-hosts") + 1],
                             str(run_dir / "known_hosts"))
            self.assertIn("--persistent-parent", argv)

    def test_profile_auth_bridge_load_requires_the_root_verified_asset_digest(self):
        with tempfile.TemporaryDirectory(prefix="owner-auth-assets-") as temporary:
            root = pathlib.Path(temporary)
            bridge_path = root / "browser-auth-session.py"
            callback_path = root / "callback-listener.py"
            bridge_source = b"def main(argv):\n    return 0\n"
            callback_source = b"CALLBACK_ASSET = True\n"
            bridge_path.write_bytes(bridge_source)
            callback_path.write_bytes(callback_source)
            bridge_path.chmod(0o644)
            callback_path.chmod(0o644)
            identities = {
                "browser-auth-session.py": {
                    "size": len(bridge_source),
                    "sha256": hashlib.sha256(bridge_source).hexdigest(),
                },
                "callback-listener.py": {
                    "size": len(callback_source),
                    "sha256": hashlib.sha256(callback_source).hexdigest(),
                },
            }
            actual_fstat = os.fstat

            def signed_fstat(fd):
                observed = actual_fstat(fd)
                return SimpleNamespace(
                    st_mode=observed.st_mode, st_uid=0, st_gid=0,
                    st_nlink=1, st_size=observed.st_size,
                    st_dev=observed.st_dev, st_ino=observed.st_ino,
                )

            with (mock.patch.object(acceptance, "PROFILE_AUTH_BRIDGE_PATH", bridge_path),
                  mock.patch.object(acceptance, "PROFILE_AUTH_CALLBACK_PATH", callback_path),
                  mock.patch.object(acceptance, "check_directory_chain"),
                  mock.patch.object(acceptance.os, "fstat", side_effect=signed_fstat)):
                bridge = acceptance.load_profile_auth_bridge(identities)
                self.assertEqual(bridge.main([]), 0)
                tampered = dict(identities)
                tampered["callback-listener.py"] = {
                    **identities["callback-listener.py"], "sha256": "0" * 64}
                with self.assertRaisesRegex(acceptance.GateError, "asset digest changed"):
                    acceptance.load_profile_auth_bridge(tampered)

    def test_protected_sudoers_bytes_are_read_only_and_still_available_for_integrity_check(self):
        expected = b"%lm-vm-control ALL=(root) NOPASSWD: fixed-command\n"
        path = pathlib.Path("/protected/install/sudoers/little-mester-vm")
        with (mock.patch.object(pathlib.Path, "read_bytes", side_effect=PermissionError),
              mock.patch.object(acceptance, "protected_executable",
                                side_effect=["/usr/bin/sudo", "/usr/bin/cat"]),
              mock.patch.object(acceptance.subprocess, "run",
                                return_value=SimpleNamespace(returncode=0, stdout=expected)) as run):
            observed = acceptance._read_install_bytes(ROOT, path, "sudoers/little-mester-vm")
        self.assertEqual(observed, expected)
        self.assertEqual(run.call_args.args[0], [
            "/usr/bin/sudo", "-n", "/usr/bin/cat", "--", str(path)])
        self.assertEqual(run.call_args.kwargs["stdin"], subprocess.DEVNULL)

    def test_unreadable_non_sudoers_install_never_uses_privileged_read(self):
        path = pathlib.Path("/protected/install/lib/vm/system-vm.py")
        with (mock.patch.object(pathlib.Path, "read_bytes", side_effect=PermissionError),
              mock.patch.object(acceptance.subprocess, "run") as run):
            with self.assertRaisesRegex(acceptance.GateError, "not readable"):
                acceptance._read_install_bytes(ROOT, path, "lib/vm/system-vm.py")
        run.assert_not_called()

    def test_failed_reset_then_provision_report_is_accepted_as_resume_provenance(self):
        with tempfile.TemporaryDirectory(prefix="owner-resume-origin-") as temporary:
            reports = pathlib.Path(temporary)
            os.chmod(reports, 0o700)
            attempt_id = "20261116T222130Z-" + "a" * 32
            attempt = reports / attempt_id
            attempt.mkdir(mode=0o700)
            report = {
                "candidate_sha": "1" * 40,
                "mode": "parent_accept",
                "attempt_id": attempt_id,
                "status": "FAIL",
                "gates": {"retirement": "PASS", "fresh_provision": "FAIL"},
                "evidence": {"retirement": {"status": "FACTORY_RESET"}},
                "notes": ["protected parent operation up failed (exit=2; reason=refused)"],
            }
            path = attempt / "report.json"
            path.write_text(json.dumps(report), encoding="utf-8")
            os.chmod(path, 0o600)
            with mock.patch.object(acceptance, "runtime_dir", return_value=reports):
                found = acceptance._replacement_provision_origin("1" * 40)
            self.assertEqual(found, {"attempt_id": attempt_id,
                                     "factory_reset_attempt_id": attempt_id,
                                     "disk_identity": None,
                                     "reconciled_attempt_ids": []})

    def test_interrupted_approved_first_start_is_resumable_without_failure_exit_record(self):
        with tempfile.TemporaryDirectory(prefix="owner-interrupted-origin-") as temporary:
            reports = pathlib.Path(temporary)
            os.chmod(reports, 0o700)
            attempt_id = "20261116T224000Z-" + "f" * 32
            attempt = reports / attempt_id
            attempt.mkdir(mode=0o700)
            content = {
                "candidate_sha": "5" * 40, "mode": "parent_accept",
                "attempt_id": attempt_id, "status": "BLOCKED",
                "gates": {"retirement": "PASS", "fresh_provision": "BLOCKED"},
                "evidence": {
                    "retirement": {"status": "FACTORY_RESET"},
                    "fresh_provision_approval": {
                        "owner_approved": True, "candidate_sha": "5" * 40,
                        "capacity_gib": 64, "from_status": "NOT_CREATED",
                    },
                },
                "notes": ["interrupted before acceptance completed"],
            }
            path = attempt / "report.json"
            path.write_text(json.dumps(content), encoding="utf-8")
            os.chmod(path, 0o600)
            with mock.patch.object(acceptance, "runtime_dir", return_value=reports):
                found = acceptance._replacement_provision_origin("5" * 40)
            self.assertEqual(found, {"attempt_id": attempt_id,
                                     "factory_reset_attempt_id": attempt_id,
                                     "disk_identity": None,
                                     "reconciled_attempt_ids": []})

    def test_reset_checkpoint_before_provision_approval_remains_a_valid_origin(self):
        with tempfile.TemporaryDirectory(prefix="owner-reset-interruption-") as temporary:
            reports = pathlib.Path(temporary)
            os.chmod(reports, 0o700)
            attempt_id = "20261116T225000Z-" + "1" * 32
            attempt = reports / attempt_id
            attempt.mkdir(mode=0o700)
            content = {
                "candidate_sha": "9" * 40, "mode": "parent_accept",
                "attempt_id": attempt_id, "status": "BLOCKED",
                "gates": {"retirement": "PASS", "fresh_provision": "BLOCKED"},
                "evidence": {"retirement": {"status": "FACTORY_RESET"}},
                "notes": [],
            }
            path = attempt / "report.json"
            path.write_text(json.dumps(content), encoding="utf-8")
            os.chmod(path, 0o600)
            with mock.patch.object(acceptance, "runtime_dir", return_value=reports):
                found = acceptance._replacement_provision_origin("9" * 40)
            self.assertEqual(found, {
                "attempt_id": attempt_id,
                "factory_reset_attempt_id": attempt_id,
                "disk_identity": None,
                "reconciled_attempt_ids": [],
            })

    def test_verified_reset_reconciles_older_conflicting_private_attempt_without_deleting_it(self):
        with tempfile.TemporaryDirectory(prefix="owner-reset-reconcile-") as temporary:
            reports = pathlib.Path(temporary)
            os.chmod(reports, 0o700)
            old_id = "20261117T080000Z-" + "a" * 32
            reset_id = "20261117T084000Z-" + "b" * 32
            old_dir = reports / old_id
            reset_dir = reports / reset_id
            old_dir.mkdir(mode=0o700)
            reset_dir.mkdir(mode=0o700)
            old_path = old_dir / "report.json"
            old_path.write_text(json.dumps({
                "candidate_sha": "1" * 40, "mode": "parent_accept",
                "attempt_id": old_id, "status": "BLOCKED",
                "gates": {"retirement": "PASS", "fresh_provision": "BLOCKED"},
                "evidence": {"provisioning_origin": {"corrupt_old_link": True}},
            }), encoding="utf-8")
            os.chmod(old_path, 0o600)
            reset_path = reset_dir / "report.json"
            reset_path.write_text(json.dumps({
                "candidate_sha": "2" * 40, "mode": "parent_accept",
                "attempt_id": reset_id, "status": "BLOCKED",
                "gates": {"retirement": "PASS", "fresh_provision": "BLOCKED"},
                "evidence": {"retirement": {"status": "FACTORY_RESET"}},
            }), encoding="utf-8")
            os.chmod(reset_path, 0o600)
            with (mock.patch.object(acceptance, "runtime_dir", return_value=reports),
                  mock.patch.object(acceptance, "git",
                                    return_value=subprocess.CompletedProcess([], 0, b"", b""))):
                found = acceptance._replacement_provision_origin("3" * 40, pathlib.Path("/repo"))
            self.assertEqual(found, {
                "attempt_id": reset_id,
                "factory_reset_attempt_id": reset_id,
                "disk_identity": None,
                "reconciled_attempt_ids": [old_id],
            })
            self.assertTrue(old_path.is_file(), "reconciliation must preserve older report files")

    def test_newer_unlinked_fresh_approval_cannot_be_ignored_after_verified_reset(self):
        with tempfile.TemporaryDirectory(prefix="owner-newer-unlinked-evidence-") as temporary:
            reports = pathlib.Path(temporary)
            os.chmod(reports, 0o700)
            reset_id = "20261117T084000Z-" + "c" * 32
            newer_id = "20261117T084100Z-" + "d" * 32
            for attempt_id, content in (
                (reset_id, {
                    "candidate_sha": "2" * 40, "mode": "parent_accept",
                    "attempt_id": reset_id, "status": "BLOCKED",
                    "gates": {"retirement": "PASS", "fresh_provision": "BLOCKED"},
                    "evidence": {"retirement": {"status": "FACTORY_RESET"}},
                }),
                (newer_id, {
                    "candidate_sha": "3" * 40, "mode": "parent_accept",
                    "attempt_id": newer_id, "status": "BLOCKED",
                    "gates": {"retirement": "PASS", "fresh_provision": "BLOCKED"},
                    "evidence": {"fresh_provision_approval": {
                        "owner_approved": True, "candidate_sha": "3" * 40,
                        "capacity_gib": 64, "factory_reset_attempt_id": reset_id,
                    }},
                }),
            ):
                directory = reports / attempt_id
                directory.mkdir(mode=0o700)
                path = directory / "report.json"
                path.write_text(json.dumps(content), encoding="utf-8")
                os.chmod(path, 0o600)
            with (mock.patch.object(acceptance, "runtime_dir", return_value=reports),
                  mock.patch.object(acceptance, "git",
                                    return_value=subprocess.CompletedProcess([], 0, b"", b""))):
                with self.assertRaisesRegex(acceptance.GateError, "inconsistent replacement identity") as caught:
                    acceptance._replacement_provision_origin("3" * 40, pathlib.Path("/repo"))
            self.assertEqual(caught.exception.category, "provenance_invalid_descendant")

    def test_sequential_not_created_provision_then_running_resume_uses_verified_reset_root(self):
        with tempfile.TemporaryDirectory(prefix="owner-sequential-reset-") as temporary:
            reports = pathlib.Path(temporary) / "reports"
            reports.mkdir(mode=0o700)
            old_id = "20261117T080000Z-" + "1" * 32
            reset_id = "20261117T084000Z-" + "2" * 32
            first_id = "20261117T084100Z-" + "3" * 32
            second_id = "20261117T084200Z-" + "4" * 32
            third_id = "20261117T084300Z-" + "5" * 32
            old_dir, reset_dir = reports / old_id, reports / reset_id
            old_dir.mkdir(mode=0o700)
            reset_dir.mkdir(mode=0o700)
            old_path = old_dir / "report.json"
            old_path.write_text(json.dumps({
                "candidate_sha": "1" * 40, "mode": "parent_accept",
                "attempt_id": old_id, "status": "BLOCKED",
                "gates": {"retirement": "PASS", "fresh_provision": "BLOCKED"},
                "evidence": {
                    "parent_identity": {"status": "STOPPED",
                                        "disk_identity": {"device": 55, "inode": 11441015}},
                    "provisioning_origin": {"bad_prior_link": True},
                },
            }), encoding="utf-8")
            os.chmod(old_path, 0o600)
            reset_path = reset_dir / "report.json"
            reset_path.write_text(json.dumps({
                "candidate_sha": "2" * 40, "mode": "parent_accept",
                "attempt_id": reset_id, "status": "BLOCKED",
                "gates": {"retirement": "PASS", "fresh_provision": "BLOCKED"},
                "evidence": {"retirement": {"status": "FACTORY_RESET"}},
            }), encoding="utf-8")
            os.chmod(reset_path, 0o600)

            disk = {"path": "disk.qcow2", "device": 55, "inode": 11441015,
                    "format": "qcow2", "provisioned": True,
                    "virtual_capacity_gib": 64, "file_bytes": 2048,
                    "host_allocated_bytes": 4096}
            running = {"status": "RUNNING", "parent_id": "default", "run_id": "b" * 32,
                       "supervisor_pid": 101, "qemu_pid": 202, "disk": disk}
            stopped = {"status": "STOPPED", "parent_id": "default", "run_id": "a" * 32,
                       "disk": disk}

            def run_attempt(attempt_id, initial_status, *, expect_up):
                report_dir = reports / attempt_id
                report_dir.mkdir(mode=0o700)
                data = acceptance.report_template("3" * 40, "parent_accept", report_dir)
                operations = []

                def parent_command(_root, *args, **_kwargs):
                    operations.append(args)
                    if args == ("status", "--json"):
                        status = (running if initial_status == "RUNNING" else
                                  stopped if initial_status == "STOPPED" else
                                  {"status": "NOT_CREATED", "parent_id": "default"})
                        return subprocess.CompletedProcess([], 0, json.dumps(status).encode(), b"")
                    if args and args[0] == "up":
                        return subprocess.CompletedProcess([], 0, b"RUNNING", b"")
                    self.fail(f"unexpected parent command: {args}")

                def parent_json(_root, *args, **_kwargs):
                    if args[0] == "term-check":
                        return None, {"status": "PASS", "terminfo_entry": True,
                                      "clear_capability": True, "clear_command": True}
                    if args == ("status", "--json"):
                        states = ([stopped, running, running] if initial_status == "STOPPED"
                                  else [running, running, running])
                        if not hasattr(parent_json, "statuses"):
                            parent_json.statuses = iter(states)
                        return None, next(parent_json.statuses)
                    self.fail(f"unexpected parent JSON operation: {args}")

                with contextlib.ExitStack() as stack:
                    stack.enter_context(mock.patch.object(acceptance.sys, "stdin", TTYBuffer()))
                    stack.enter_context(mock.patch.object(acceptance.sys, "stdout", TTYBuffer()))
                    stack.enter_context(mock.patch.dict(os.environ, {
                        "LM_VM_TERM_VALIDATED": "1", "TERM": "xterm-256color"}))
                    stack.enter_context(mock.patch.object(acceptance, "runtime_dir",
                                                          return_value=reports))
                    stack.enter_context(mock.patch.object(acceptance, "git",
                        return_value=subprocess.CompletedProcess([], 0, b"", b"")))
                    stack.enter_context(mock.patch.object(acceptance, "_parent_command",
                                                          side_effect=parent_command))
                    stack.enter_context(mock.patch.object(acceptance, "_parent_json",
                                                          side_effect=parent_json))
                    approval = stack.enter_context(mock.patch.object(acceptance, "_owner_approval"))
                    stack.enter_context(mock.patch.object(acceptance, "inspect_live_parent",
                        return_value={"m2_contract_compatible": False}))
                    with self.assertRaisesRegex(acceptance.GateError, "guest protected asset"):
                        acceptance.run_parent_acceptance(pathlib.Path("/protected/install"),
                            "openai/gpt-test", data, report_dir, pathlib.Path("/repo"))
                self.assertNotIn("retire", [op[0] for op in operations])
                self.assertNotIn("factory-reset", [op[0] for op in operations])
                if expect_up:
                    self.assertEqual([op[0] for op in operations], ["status", "up", "up"])
                    approval.assert_called_once()
                else:
                    self.assertEqual([op[0] for op in operations], ["status", "up"])
                    approval.assert_not_called()
                if initial_status == "STOPPED":
                    self.assertIn("--expected-disk-device", operations[1])
                    self.assertIn("55", operations[1])
                    self.assertIn("--expected-disk-inode", operations[1])
                    self.assertIn("11441015", operations[1])
                return data

            first = run_attempt(first_id, "NOT_CREATED", expect_up=True)
            self.assertEqual(first["evidence"]["provenance_reconciliation"], {
                "factory_reset_attempt_id": reset_id,
                "superseded_attempt_ids": [old_id],
                "prior_reports_preserved": True,
                "basis": "owner-approved reset completed and protected status is NOT_CREATED",
            })
            self.assertEqual(first["evidence"]["provisioning_origin"]["disk_identity"],
                             {"device": 55, "inode": 11441015})
            self.assertTrue(old_path.is_file())

            second = run_attempt(second_id, "STOPPED", expect_up=True)
            self.assertEqual(second["evidence"]["provisioning_origin"]["disk_identity"],
                             {"device": 55, "inode": 11441015})

            third = run_attempt(third_id, "RUNNING", expect_up=False)
            self.assertEqual(third["evidence"]["fresh_provision"]["status"], "RUNNING")
            self.assertEqual(third["evidence"]["provisioning_origin"]["disk_identity"],
                             {"device": 55, "inode": 11441015})

    def test_not_created_with_unverifiable_replacement_evidence_blocks_without_lifecycle_action(self):
        with tempfile.TemporaryDirectory(prefix="owner-orphaned-reset-") as temporary:
            reports = pathlib.Path(temporary) / "reports"
            reports.mkdir(mode=0o700)
            orphan_id = "20261117T070000Z-" + "6" * 32
            orphan_dir = reports / orphan_id
            orphan_dir.mkdir(mode=0o700)
            orphan_report = orphan_dir / "report.json"
            orphan_report.write_text(json.dumps({
                "candidate_sha": "1" * 40, "mode": "parent_accept",
                "attempt_id": orphan_id, "status": "BLOCKED",
                "gates": {"retirement": "PASS", "fresh_provision": "BLOCKED"},
                "evidence": {"provisioning_origin": {"unknown": True}},
            }), encoding="utf-8")
            os.chmod(orphan_report, 0o600)
            report_dir = reports / ("20261117T084900Z-" + "7" * 32)
            report_dir.mkdir(mode=0o700)
            data = acceptance.report_template("3" * 40, "parent_accept", report_dir)
            operations = []
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(acceptance.sys, "stdin", TTYBuffer()))
                stack.enter_context(mock.patch.object(acceptance.sys, "stdout", TTYBuffer()))
                stack.enter_context(mock.patch.dict(os.environ, {
                    "LM_VM_TERM_VALIDATED": "1", "TERM": "xterm-256color"}))
                stack.enter_context(mock.patch.object(acceptance, "runtime_dir",
                                                      return_value=reports))
                stack.enter_context(mock.patch.object(acceptance, "git",
                    return_value=subprocess.CompletedProcess([], 1, b"", b"")))
                stack.enter_context(mock.patch.object(acceptance, "_parent_command",
                    side_effect=lambda _root, *args, **_kwargs: (
                        operations.append(args) or subprocess.CompletedProcess(
                            [], 0, b'{"parent_id":"default","status":"NOT_CREATED"}', b""))))
                owner_approval = stack.enter_context(mock.patch.object(acceptance, "_owner_approval"))
                parent_ok = stack.enter_context(mock.patch.object(acceptance, "_parent_ok"))
                with self.assertRaisesRegex(acceptance.GateError, "provenance chain") as caught:
                    acceptance.run_parent_acceptance(pathlib.Path("/protected/install"),
                        "openai/gpt-test", data, report_dir, pathlib.Path("/repo"))
            self.assertEqual(caught.exception.category, "provenance_orphaned_evidence")
            self.assertEqual(operations, [("status", "--json")])
            owner_approval.assert_not_called()
            parent_ok.assert_not_called()

    def test_provenance_block_writes_fixed_failure_category_to_report(self):
        with tempfile.TemporaryDirectory(prefix="owner-provenance-category-") as temporary:
            reports = pathlib.Path(temporary) / "reports"
            reports.mkdir(mode=0o700)
            orphan_id = "20261117T070100Z-" + "9" * 32
            orphan_dir = reports / orphan_id
            orphan_dir.mkdir(mode=0o700)
            orphan = orphan_dir / "report.json"
            orphan.write_text(json.dumps({
                "candidate_sha": "a" * 40, "mode": "parent_accept",
                "attempt_id": orphan_id, "status": "BLOCKED",
                "gates": {"retirement": "PASS", "fresh_provision": "BLOCKED"},
                "evidence": {
                    "parent_identity": {"status": "STOPPED",
                                        "disk_identity": {"device": 55, "inode": 11441015}},
                    "provisioning_origin": {"bad_prior_link": True},
                },
            }), encoding="utf-8")
            os.chmod(orphan, 0o600)
            report_dir = reports / ("20261117T085100Z-" + "a" * 32)
            report_dir.mkdir(mode=0o700)
            output = TTYBuffer()
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(acceptance.sys, "stdin", TTYBuffer()))
                stack.enter_context(mock.patch.object(acceptance.sys, "stdout", output))
                stack.enter_context(mock.patch.dict(os.environ, {
                    "LM_VM_TERM_VALIDATED": "1", "TERM": "xterm-256color"}))
                stack.enter_context(mock.patch.object(acceptance, "runtime_dir",
                                                      return_value=reports))
                stack.enter_context(mock.patch.object(acceptance, "new_report_dir",
                                                      return_value=report_dir))
                stack.enter_context(mock.patch.object(acceptance, "candidate_commit"))
                stack.enter_context(mock.patch.object(acceptance, "verify_install",
                    return_value=pathlib.Path("/protected/install")))
                stack.enter_context(mock.patch.object(acceptance, "installed_preflight"))
                parent_command = stack.enter_context(mock.patch.object(acceptance, "_parent_command",
                    return_value=subprocess.CompletedProcess([], 0,
                        b'{"parent_id":"default","status":"NOT_CREATED"}', b"")))
                parent_ok = stack.enter_context(mock.patch.object(acceptance, "_parent_ok"))
                with contextlib.redirect_stderr(io.StringIO()):
                    result = acceptance.main([
                        "--parent-accept", "--milestone", "M2", "--sha", "a" * 40,
                        "--repo", str(ROOT), "--model", "openai/gpt-test",
                    ])
            self.assertEqual(result, 3)
            parent_command.assert_called_once_with(pathlib.Path("/protected/install"),
                                                   "status", "--json")
            parent_ok.assert_not_called()
            report = json.loads((report_dir / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(report["evidence"]["failure_category"],
                             "provenance_invalid_descendant")
            self.assertNotIn("bad_prior_link", json.dumps(report))

    def test_ambiguous_reset_then_not_created_provision_is_explicit_and_links_reset(self):
        with tempfile.TemporaryDirectory(prefix="owner-reset-fresh-transition-") as temporary:
            reports = pathlib.Path(temporary)
            report_dir = reports / ("20261117T085000Z-" + "8" * 32)
            report_dir.mkdir(mode=0o700)
            data = acceptance.report_template("a" * 40, "parent_accept", report_dir)
            initial = {"status": "AMBIGUOUS", "parent_id": "default"}
            after_reset = {"status": "NOT_CREATED", "parent_id": "default"}
            running = {"status": "RUNNING", "parent_id": "default", "run_id": "a" * 32,
                       "supervisor_pid": 101, "qemu_pid": 202,
                       "disk": {"path": "disk.qcow2", "device": 55, "inode": 11441015,
                                "format": "qcow2", "provisioned": True,
                                "virtual_capacity_gib": 64, "file_bytes": 2048,
                                "host_allocated_bytes": 4096}}
            statuses = iter((after_reset, running, running))
            commands = []

            def parent_command(_root, *args, **_kwargs):
                commands.append(args)
                if args == ("status", "--json"):
                    return subprocess.CompletedProcess([], 0, json.dumps(initial).encode(), b"")
                if args[0] == "up":
                    return subprocess.CompletedProcess([], 0, b"RUNNING", b"")
                self.fail(f"unexpected command: {args}")

            def parent_json(_root, *args, **_kwargs):
                if args == ("status", "--json"):
                    return None, next(statuses)
                self.fail(f"unexpected JSON command: {args}")

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(acceptance.sys, "stdin", TTYBuffer()))
                stack.enter_context(mock.patch.object(acceptance.sys, "stdout", TTYBuffer()))
                stack.enter_context(mock.patch.dict(os.environ, {
                    "LM_VM_TERM_VALIDATED": "1", "TERM": "xterm-256color"}))
                stack.enter_context(mock.patch.object(acceptance, "runtime_dir",
                                                      return_value=reports))
                stack.enter_context(mock.patch.object(acceptance, "_parent_command",
                                                      side_effect=parent_command))
                stack.enter_context(mock.patch.object(acceptance, "_parent_json",
                                                      side_effect=parent_json))
                owner_approval = stack.enter_context(mock.patch.object(acceptance, "_owner_approval"))
                parent_ok = stack.enter_context(mock.patch.object(acceptance, "_parent_ok"))
                stack.enter_context(mock.patch.object(acceptance, "inspect_live_parent",
                    return_value={"m2_contract_compatible": False}))
                with self.assertRaisesRegex(acceptance.GateError, "guest protected asset"):
                    acceptance.run_parent_acceptance(pathlib.Path("/protected/install"),
                        "openai/gpt-test", data, report_dir)
            parent_ok.assert_any_call(pathlib.Path("/protected/install"), "factory-reset",
                                     interactive=True, timeout=900)
            owner_approval.assert_called_once()
            self.assertEqual([args[0] for args in commands], ["status", "up"])
            self.assertEqual(data["evidence"]["retirement"]["status"], "FACTORY_RESET")
            self.assertEqual(data["evidence"]["provisioning_origin"]["prior_attempt_id"],
                             data["attempt_id"])
            self.assertEqual(data["evidence"]["provisioning_origin"]["factory_reset_attempt_id"],
                             data["attempt_id"])
            self.assertEqual(data["evidence"]["provisioning_origin"]["disk_identity"],
                             {"device": 55, "inode": 11441015})

    def test_reset_interruption_then_failed_provision_links_disk_to_reset_root(self):
        with tempfile.TemporaryDirectory(prefix="owner-reset-chain-") as temporary:
            reports = pathlib.Path(temporary)
            os.chmod(reports, 0o700)
            reset_id = "20261116T225100Z-" + "2" * 32
            attempt_id = "20261116T225200Z-" + "3" * 32
            reset_dir = reports / reset_id
            attempt_dir = reports / attempt_id
            reset_dir.mkdir(mode=0o700)
            attempt_dir.mkdir(mode=0o700)
            root = {
                "candidate_sha": "2" * 40, "mode": "parent_accept",
                "attempt_id": reset_id, "status": "IN_PROGRESS",
                "gates": {"retirement": "PASS"},
                "evidence": {"retirement": {"status": "FACTORY_RESET"}},
                "notes": [],
            }
            retry = {
                "candidate_sha": "3" * 40, "mode": "parent_accept",
                "attempt_id": attempt_id, "status": "FAIL",
                "gates": {"retirement": "PASS", "fresh_provision": "FAIL"},
                "evidence": {
                    "retirement": {"status": "NO_PRIOR_PARENT"},
                    "fresh_provision_approval": {
                        "owner_approved": True, "candidate_sha": "3" * 40,
                        "capacity_gib": 64, "from_status": "NOT_CREATED",
                        "factory_reset_attempt_id": reset_id,
                    },
                    "fresh_provision_failure": {
                        "operation": "parent up", "exit_status": 2,
                        "post_failure_disk_identity": {"device": 55, "inode": 11441015},
                    },
                    "provisioning_origin": {
                        "prior_attempt_id": reset_id,
                        "factory_reset_attempt_id": reset_id,
                        "candidate_sha": "3" * 40,
                        "disk_identity": {"device": 55, "inode": 11441015},
                        "owner_approved_fresh_provision": True,
                        "owner_confirmed_same_disk_resume": False,
                    },
                },
                "notes": [],
            }
            for directory, content in ((reset_dir, root), (attempt_dir, retry)):
                path = directory / "report.json"
                path.write_text(json.dumps(content), encoding="utf-8")
                os.chmod(path, 0o600)
            with (mock.patch.object(acceptance, "runtime_dir", return_value=reports),
                  mock.patch.object(acceptance, "git",
                                    return_value=subprocess.CompletedProcess([], 0, b"", b""))):
                found = acceptance._replacement_provision_origin("3" * 40, pathlib.Path("/repo"))
            self.assertEqual(found, {
                "attempt_id": attempt_id,
                "factory_reset_attempt_id": reset_id,
                "disk_identity": {"device": 55, "inode": 11441015},
                "reconciled_attempt_ids": [],
            })

    def test_successful_post_reset_provision_preserves_prior_link_for_running_resume(self):
        with tempfile.TemporaryDirectory(prefix="owner-reset-success-chain-") as temporary:
            reports = pathlib.Path(temporary)
            os.chmod(reports, 0o700)
            reset_id = "20261116T225300Z-" + "4" * 32
            pre_disk_id = "20261116T225400Z-" + "5" * 32
            success_id = "20261116T225500Z-" + "6" * 32
            contents = (
                (reset_id, {
                    "candidate_sha": "4" * 40, "mode": "parent_accept",
                    "attempt_id": reset_id, "status": "IN_PROGRESS",
                    "gates": {"retirement": "PASS"},
                    "evidence": {"retirement": {"status": "FACTORY_RESET"}},
                }),
                (pre_disk_id, {
                    "candidate_sha": "5" * 40, "mode": "parent_accept",
                    "attempt_id": pre_disk_id, "status": "IN_PROGRESS",
                    "gates": {"retirement": "PASS", "fresh_provision": "NOT_RUN"},
                    "evidence": {
                        "fresh_provision_approval": {
                            "owner_approved": True, "candidate_sha": "5" * 40,
                            "capacity_gib": 64, "factory_reset_attempt_id": reset_id,
                        },
                        "provisioning_origin": {
                            "prior_attempt_id": reset_id,
                            "factory_reset_attempt_id": reset_id,
                            "candidate_sha": "5" * 40, "disk_identity": None,
                            "owner_approved_fresh_provision": True,
                        },
                    },
                }),
                (success_id, {
                    "candidate_sha": "6" * 40, "mode": "parent_accept",
                    "attempt_id": success_id, "status": "PASS",
                    "gates": {"retirement": "PASS", "fresh_provision": "PASS"},
                    "evidence": {
                        "fresh_provision_approval": {
                            "owner_approved": True, "candidate_sha": "6" * 40,
                            "capacity_gib": 64, "factory_reset_attempt_id": reset_id,
                        },
                        "provisioning_origin": {
                            "prior_attempt_id": pre_disk_id,
                            "factory_reset_attempt_id": reset_id,
                            "candidate_sha": "6" * 40,
                            "disk_identity": {"device": 55, "inode": 11441015},
                            "owner_approved_fresh_provision": True,
                        },
                    },
                }),
            )
            for attempt_id, content in contents:
                directory = reports / attempt_id
                directory.mkdir(mode=0o700)
                path = directory / "report.json"
                path.write_text(json.dumps(content), encoding="utf-8")
                os.chmod(path, 0o600)
            with (mock.patch.object(acceptance, "runtime_dir", return_value=reports),
                  mock.patch.object(acceptance, "git",
                                    return_value=subprocess.CompletedProcess([], 0, b"", b""))):
                found = acceptance._replacement_provision_origin("6" * 40, pathlib.Path("/repo"))
            self.assertEqual(found, {
                "attempt_id": success_id,
                "factory_reset_attempt_id": reset_id,
                "disk_identity": {"device": 55, "inode": 11441015},
                "reconciled_attempt_ids": [],
            })

    def test_continued_resume_provenance_binds_exact_disk_and_supersedes_legacy_attempt(self):
        with tempfile.TemporaryDirectory(prefix="owner-resume-chain-") as temporary:
            reports = pathlib.Path(temporary)
            os.chmod(reports, 0o700)
            first_id = "20261116T222130Z-" + "a" * 32
            second_id = "20261116T223000Z-" + "b" * 32
            old = {
                "candidate_sha": "2" * 40, "mode": "parent_accept", "attempt_id": first_id,
                "status": "FAIL",
                "gates": {"retirement": "PASS", "fresh_provision": "FAIL"},
                "evidence": {"retirement": {"status": "FACTORY_RESET"}},
                "notes": ["protected parent operation up failed (exit=2; reason=refused)"],
            }
            retry = {
                "candidate_sha": "2" * 40, "mode": "parent_accept", "attempt_id": second_id,
                "status": "BLOCKED",
                "gates": {"retirement": "PASS", "fresh_provision": "BLOCKED"},
                "evidence": {
                    "provisioning_origin": {
                        "prior_attempt_id": first_id, "candidate_sha": "2" * 40,
                        "factory_reset_attempt_id": first_id,
                        "disk_identity": {"device": 55, "inode": 11441015},
                        "owner_confirmed_same_disk_resume": True,
                    },
                },
                "notes": [],
            }
            for name, content in ((first_id, old), (second_id, retry)):
                attempt = reports / name
                attempt.mkdir(mode=0o700)
                path = attempt / "report.json"
                path.write_text(json.dumps(content), encoding="utf-8")
                os.chmod(path, 0o600)
            with (mock.patch.object(acceptance, "runtime_dir", return_value=reports),
                  mock.patch.object(acceptance, "git",
                                    return_value=subprocess.CompletedProcess([], 0, b"", b""))):
                found = acceptance._replacement_provision_origin("3" * 40, pathlib.Path("/repo"))
            self.assertEqual(found, {
                "attempt_id": second_id,
                "factory_reset_attempt_id": first_id,
                "disk_identity": {"device": 55, "inode": 11441015},
                "reconciled_attempt_ids": [],
            })
            corrupt_id = "20261116T224000Z-" + "c" * 32
            corrupt_dir = reports / corrupt_id
            corrupt_dir.mkdir(mode=0o700)
            corrupt_path = corrupt_dir / "report.json"
            corrupt_path.write_text(json.dumps({
                "candidate_sha": "2" * 40, "mode": "parent_accept",
                "attempt_id": corrupt_id, "status": "BLOCKED",
                "gates": {"retirement": "PASS", "fresh_provision": "BLOCKED"},
                "evidence": {"provisioning_origin": {
                    "prior_attempt_id": second_id, "factory_reset_attempt_id": first_id,
                    "candidate_sha": "2" * 40,
                    "disk_identity": {"device": 55, "inode": 999},
                    "owner_confirmed_same_disk_resume": True,
                }},
            }), encoding="utf-8")
            os.chmod(corrupt_path, 0o600)
            with (mock.patch.object(acceptance, "runtime_dir", return_value=reports),
                  mock.patch.object(acceptance, "git",
                                    return_value=subprocess.CompletedProcess([], 0, b"", b""))):
                with self.assertRaisesRegex(acceptance.GateError, "inconsistent replacement identity"):
                    acceptance._replacement_provision_origin("3" * 40, pathlib.Path("/repo"))

    def test_parent_up_failure_categories_are_allowlisted_and_do_not_copy_stderr(self):
        cases = (
            (b"REFUSED: QEMU_PROCESS_EXITED_BEFORE_READINESS exit=1", "qemu_boot",
             "qemu_exited_before_readiness"),
            (b"GUEST_READINESS_DEADLINE_EXPIRED last=CLOUD_INIT_STATUS_FAILED attempts=4",
             "guest_readiness", "cloud_init_status_failed"),
            (b"GUEST_READINESS_DEADLINE_EXPIRED last=SSH_HOST_KEY_REJECTED",
             "ssh_readiness", "ssh_host_key_rejected"),
            (b"REFUSED: parent provisioning refused: secret-token-value",
             "provisioning", "provisioning_invariant_refused"),
            (b"REFUSED: startup_failure_stage=supervisor_exit; supervisor_exit_status=2; "
             b"orphan_recovery=refused; recovery_refusal_category=disk_holder_verification",
             "supervisor_exit", "orphan_recovery_holder_verification_refused"),
            (b"REFUSED: startup_failure_stage=supervisor_exit; supervisor_exit_status=2; "
             b"orphan_recovery=STOPPED; disk retained",
             "supervisor_exit", "supervisor_exited_orphan_recovered"),
        )
        for stderr, stage, reason in cases:
            with self.subTest(stage=stage, reason=reason):
                failure = acceptance._parent_up_failure(stderr, 2)
                self.assertEqual(failure["stage"], stage)
                self.assertEqual(failure["reason_category"], reason)
                self.assertEqual(failure["exit_status"], 2)
                self.assertNotIn("secret-token-value", json.dumps(failure))

    def test_m1_clean_preview_gate_rejects_ambiguous_none_action(self):
        acceptance._require_clean_stopped_previews(
            {"action": "none", "status": "STOPPED"},
            {"action": "none", "status": "STOPPED"},
        )
        for recovery, reconciliation in (
            ({"action": "none", "status": "AMBIGUOUS"}, {"action": "none", "status": "STOPPED"}),
            ({"action": "none", "status": "STOPPED"}, {"action": "none", "status": "AMBIGUOUS"}),
        ):
            with self.subTest(recovery=recovery, reconciliation=reconciliation):
                with self.assertRaisesRegex(acceptance.GateError, "ambiguous status"):
                    acceptance._require_clean_stopped_previews(recovery, reconciliation)

    def test_stopped_replacement_resumes_only_same_disk_with_expected_identity_guard(self):
        with tempfile.TemporaryDirectory(prefix="owner-stopped-resume-") as temporary:
            reports = pathlib.Path(temporary) / "reports"
            reports.mkdir(mode=0o700)
            report_dir = reports / ("20261116T230000Z-" + "e" * 32)
            report_dir.mkdir(mode=0o700)
            prior_id = "20261116T222130Z-" + "c" * 32
            prior_dir = reports / prior_id
            prior_dir.mkdir(mode=0o700)
            prior_path = prior_dir / "report.json"
            prior_path.write_text(json.dumps({
                "candidate_sha": "3" * 40, "mode": "parent_accept",
                "attempt_id": prior_id, "status": "FAIL",
                "gates": {"retirement": "PASS", "fresh_provision": "FAIL"},
                "evidence": {
                    "retirement": {"status": "FACTORY_RESET"},
                    "fresh_provision_failure": {
                        "operation": "parent up", "exit_status": 2,
                        "post_failure_disk_identity": {"device": 55, "inode": 11441015},
                    },
                },
                "notes": ["protected parent operation up failed (exit=2; reason=refused)"],
            }), encoding="utf-8")
            os.chmod(prior_path, 0o600)
            stopped = {
                "status": "STOPPED", "parent_id": "default", "run_id": "a" * 32,
                "disk": {"path": "disk.qcow2", "device": 55, "inode": 11441015, "format": "qcow2",
                         "provisioned": True, "virtual_capacity_gib": 64,
                         "file_bytes": 2048, "host_allocated_bytes": 4096},
            }
            running = {
                **stopped, "status": "RUNNING", "run_id": "b" * 32,
                "supervisor_pid": 101, "qemu_pid": 202,
            }
            statuses = iter((stopped, running, running))
            operations = []

            def parent_command(_root, *args, **_kwargs):
                operations.append(args)
                if args == ("status", "--json"):
                    return subprocess.CompletedProcess([], 0, json.dumps(stopped).encode(), b"")
                if args[0] == "up":
                    return subprocess.CompletedProcess([], 0, b"RUNNING", b"")
                self.fail(f"unexpected protected parent operation: {args}")

            def parent_json(_root, *args, **_kwargs):
                if args[0] == "term-check":
                    return None, {"status": "PASS", "terminfo_entry": True,
                                  "clear_capability": True, "clear_command": True}
                if args == ("status", "--json"):
                    return None, next(statuses)
                self.fail(f"unexpected JSON parent operation: {args}")

            data = acceptance.report_template("3" * 40, "parent_accept", report_dir)
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(acceptance.sys, "stdin", TTYBuffer()))
                stack.enter_context(mock.patch.object(acceptance.sys, "stdout", TTYBuffer()))
                stack.enter_context(mock.patch.dict(os.environ, {
                    "LM_VM_TERM_VALIDATED": "1", "TERM": "xterm-256color"}))
                stack.enter_context(mock.patch.object(acceptance, "runtime_dir",
                                                      return_value=reports))
                stack.enter_context(mock.patch.object(acceptance, "_parent_command",
                                                      side_effect=parent_command))
                stack.enter_context(mock.patch.object(acceptance, "_parent_json",
                                                      side_effect=parent_json))
                approval = stack.enter_context(mock.patch.object(acceptance, "_owner_approval"))
                stack.enter_context(mock.patch.object(acceptance, "inspect_live_parent",
                    return_value={"m2_contract_compatible": False}))
                with self.assertRaisesRegex(acceptance.GateError, "guest protected asset"):
                    acceptance.run_parent_acceptance(pathlib.Path("/protected/install"),
                        "openai/gpt-test", data, report_dir)

            self.assertEqual([op[0] for op in operations], ["status", "up", "up"])
            up_args = operations[1]
            self.assertIn("--expected-disk-device", up_args)
            self.assertIn("55", up_args)
            self.assertIn("--expected-disk-inode", up_args)
            self.assertIn("11441015", up_args)
            self.assertNotIn("retire", [op[0] for op in operations])
            self.assertIn("RESUME SAME DISK", approval.call_args.args[1])
            self.assertIn("55:11441015", approval.call_args.args[1])
            self.assertEqual(data["evidence"]["provisioning_origin"]["disk_identity"],
                             {"device": 55, "inode": 11441015})
            self.assertEqual(data["evidence"]["provisioning_origin"][
                "factory_reset_attempt_id"], "20261116T222130Z-" + "c" * 32)
            self.assertFalse(data["evidence"]["provisioning_origin"]["reset_or_retirement_repeated"])

    def test_stopped_parent_with_mismatched_recorded_disk_is_blocked_without_owner_action(self):
        with tempfile.TemporaryDirectory(prefix="owner-stopped-mismatch-") as temporary:
            report_dir = pathlib.Path(temporary)
            stopped = {
                "status": "STOPPED", "parent_id": "default", "run_id": "a" * 32,
                "disk": {"path": "disk.qcow2", "device": 55, "inode": 11441015, "format": "qcow2",
                         "provisioned": True, "virtual_capacity_gib": 64},
            }
            data = acceptance.report_template("4" * 40, "parent_accept", report_dir)
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(acceptance.sys, "stdin", TTYBuffer()))
                stack.enter_context(mock.patch.object(acceptance.sys, "stdout", TTYBuffer()))
                stack.enter_context(mock.patch.dict(os.environ, {
                    "LM_VM_TERM_VALIDATED": "1", "TERM": "xterm-256color"}))
                stack.enter_context(mock.patch.object(acceptance, "_parent_command",
                    return_value=subprocess.CompletedProcess([], 0, json.dumps(stopped).encode(), b"")))
                stack.enter_context(mock.patch.object(acceptance, "_replacement_provision_origin",
                    return_value={"attempt_id": "20261116T222130Z-" + "d" * 32,
                                  "factory_reset_attempt_id": "20261116T222130Z-" + "d" * 32,
                                  "disk_identity": {"device": 55, "inode": 999}}))
                owner_approval = stack.enter_context(mock.patch.object(acceptance, "_owner_approval"))
                parent_ok = stack.enter_context(mock.patch.object(acceptance, "_parent_ok"))
                with self.assertRaisesRegex(acceptance.GateError, "does not match"):
                    acceptance.run_parent_acceptance(pathlib.Path("/protected/install"),
                        "openai/gpt-test", data, report_dir)
            owner_approval.assert_not_called()
            parent_ok.assert_not_called()

    def test_running_disk_identity_mismatch_has_sanitized_report_category_and_no_lifecycle_action(self):
        with tempfile.TemporaryDirectory(prefix="owner-running-mismatch-") as temporary:
            report_dir = pathlib.Path(temporary)
            running = {
                "status": "RUNNING", "parent_id": "default", "run_id": "a" * 32,
                "supervisor_pid": 101, "qemu_pid": 202,
                "disk": {"path": "disk.qcow2", "device": 55, "inode": 999,
                         "format": "qcow2", "provisioned": True,
                         "virtual_capacity_gib": 64},
            }
            data = acceptance.report_template("a" * 40, "parent_accept", report_dir)
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(acceptance.sys, "stdin", TTYBuffer()))
                stack.enter_context(mock.patch.object(acceptance.sys, "stdout", TTYBuffer()))
                stack.enter_context(mock.patch.dict(os.environ, {
                    "LM_VM_TERM_VALIDATED": "1", "TERM": "xterm-256color"}))
                stack.enter_context(mock.patch.object(acceptance, "_parent_command",
                    return_value=subprocess.CompletedProcess([], 0,
                        json.dumps(running).encode(), b"")))
                stack.enter_context(mock.patch.object(acceptance, "_replacement_provision_origin",
                    return_value={"attempt_id": "20261117T070000Z-" + "e" * 32,
                                  "factory_reset_attempt_id": "20261117T060000Z-" + "f" * 32,
                                  "disk_identity": {"device": 55, "inode": 11441015}}))
                owner_approval = stack.enter_context(mock.patch.object(acceptance, "_owner_approval"))
                parent_ok = stack.enter_context(mock.patch.object(acceptance, "_parent_ok"))
                with self.assertRaisesRegex(acceptance.GateError, "RUNNING disk does not match") as caught:
                    acceptance.run_parent_acceptance(pathlib.Path("/protected/install"),
                        "openai/gpt-test", data, report_dir)
            self.assertEqual(caught.exception.category,
                             "provenance_running_disk_identity_mismatch")
            owner_approval.assert_not_called()
            parent_ok.assert_not_called()

    def test_stopped_disk_without_candidate_provenance_is_blocked_not_retired(self):
        with tempfile.TemporaryDirectory(prefix="owner-stopped-unproven-") as temporary:
            report_dir = pathlib.Path(temporary)
            stopped = {
                "status": "STOPPED", "parent_id": "default", "run_id": "a" * 32,
                "disk": {"path": "disk.qcow2", "device": 55, "inode": 11441015,
                         "format": "qcow2", "provisioned": True,
                         "virtual_capacity_gib": 64},
            }
            data = acceptance.report_template("8" * 40, "parent_accept", report_dir)
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(acceptance.sys, "stdin", TTYBuffer()))
                stack.enter_context(mock.patch.object(acceptance.sys, "stdout", TTYBuffer()))
                stack.enter_context(mock.patch.dict(os.environ, {
                    "LM_VM_TERM_VALIDATED": "1", "TERM": "xterm-256color"}))
                stack.enter_context(mock.patch.object(acceptance, "_parent_command",
                    return_value=subprocess.CompletedProcess([], 0, json.dumps(stopped).encode(), b"")))
                stack.enter_context(mock.patch.object(acceptance, "_replacement_provision_origin",
                                                      return_value=None))
                owner_approval = stack.enter_context(mock.patch.object(acceptance, "_owner_approval"))
                parent_ok = stack.enter_context(mock.patch.object(acceptance, "_parent_ok"))
                with self.assertRaisesRegex(acceptance.GateError, "no private reset-and-failed-start provenance"):
                    acceptance.run_parent_acceptance(pathlib.Path("/protected/install"),
                        "openai/gpt-test", data, report_dir)
            owner_approval.assert_not_called()
            parent_ok.assert_not_called()

    def test_starting_parent_is_never_retired_or_factory_reset_on_acceptance_resume(self):
        with tempfile.TemporaryDirectory(prefix="owner-starting-resume-") as temporary:
            report_dir = pathlib.Path(temporary)
            report_dir.mkdir(mode=0o700, exist_ok=True)
            starting = {"status": "STARTING", "parent_id": "default", "run_id": "a" * 32}
            data = acceptance.report_template("7" * 40, "parent_accept", report_dir)
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(acceptance.sys, "stdin", TTYBuffer()))
                stack.enter_context(mock.patch.object(acceptance.sys, "stdout", TTYBuffer()))
                stack.enter_context(mock.patch.dict(os.environ, {
                    "LM_VM_TERM_VALIDATED": "1", "TERM": "xterm-256color"}))
                stack.enter_context(mock.patch.object(acceptance, "_parent_command",
                    return_value=subprocess.CompletedProcess([], 0, json.dumps(starting).encode(), b"")))
                parent_json = stack.enter_context(mock.patch.object(acceptance, "_parent_json"))
                parent_ok = stack.enter_context(mock.patch.object(acceptance, "_parent_ok"))
                with self.assertRaisesRegex(acceptance.GateError, "still STARTING"):
                    acceptance.run_parent_acceptance(pathlib.Path("/protected/install"),
                        "openai/gpt-test", data, report_dir)
            parent_json.assert_not_called()
            parent_ok.assert_not_called()

    def test_failed_start_running_disk_is_reused_not_retired(self):
        with tempfile.TemporaryDirectory(prefix="owner-running-resume-") as temporary:
            reports = pathlib.Path(temporary) / "reports"
            reports.mkdir(mode=0o700)
            report_dir = reports / ("20261116T231000Z-" + "9" * 32)
            report_dir.mkdir(mode=0o700)
            prior_id = "20261116T224000Z-" + "8" * 32
            prior_dir = reports / prior_id
            prior_dir.mkdir(mode=0o700)
            prior_path = prior_dir / "report.json"
            prior_path.write_text(json.dumps({
                "candidate_sha": "6" * 40, "mode": "parent_accept",
                "attempt_id": prior_id, "status": "FAIL",
                "gates": {"retirement": "PASS", "fresh_provision": "FAIL"},
                "evidence": {
                    "retirement": {"status": "FACTORY_RESET"},
                    "fresh_provision_failure": {
                        "operation": "parent up", "exit_status": 2,
                        "post_failure_disk_identity": {"device": 55, "inode": 11441015},
                    },
                    "fresh_provision_approval": {
                        "owner_approved": True, "candidate_sha": "6" * 40,
                        "capacity_gib": 64, "from_status": "NOT_CREATED",
                    },
                },
                "notes": ["interrupted during first start"],
            }), encoding="utf-8")
            os.chmod(prior_path, 0o600)
            running = {
                "status": "RUNNING", "parent_id": "default", "run_id": "f" * 32,
                "supervisor_pid": 301, "qemu_pid": 302,
                "disk": {"path": "disk.qcow2", "device": 55, "inode": 11441015,
                         "format": "qcow2", "provisioned": True,
                         "virtual_capacity_gib": 64, "file_bytes": 2048,
                         "host_allocated_bytes": 4096},
            }
            operations = []

            def parent_command(_root, *args, **_kwargs):
                operations.append(args)
                if args == ("status", "--json"):
                    return subprocess.CompletedProcess([], 0, json.dumps(running).encode(), b"")
                if args[0] == "up":
                    return subprocess.CompletedProcess([], 0, b"RUNNING", b"")
                self.fail(f"unexpected protected parent operation: {args}")

            def parent_json(_root, *args, **_kwargs):
                if args[0] == "term-check":
                    return None, {"status": "PASS", "terminfo_entry": True,
                                  "clear_capability": True, "clear_command": True}
                if args == ("status", "--json"):
                    return None, running
                self.fail(f"unexpected JSON parent operation: {args}")

            data = acceptance.report_template("6" * 40, "parent_accept", report_dir)
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(acceptance.sys, "stdin", TTYBuffer()))
                stack.enter_context(mock.patch.object(acceptance.sys, "stdout", TTYBuffer()))
                stack.enter_context(mock.patch.dict(os.environ, {
                    "LM_VM_TERM_VALIDATED": "1", "TERM": "xterm-256color"}))
                stack.enter_context(mock.patch.object(acceptance, "runtime_dir",
                                                      return_value=reports))
                stack.enter_context(mock.patch.object(acceptance, "_parent_command",
                                                      side_effect=parent_command))
                stack.enter_context(mock.patch.object(acceptance, "_parent_json",
                                                      side_effect=parent_json))
                approval = stack.enter_context(mock.patch.object(acceptance, "_owner_approval"))
                stack.enter_context(mock.patch.object(acceptance, "inspect_live_parent",
                    return_value={"m2_contract_compatible": False}))
                with self.assertRaisesRegex(acceptance.GateError, "guest protected asset"):
                    acceptance.run_parent_acceptance(pathlib.Path("/protected/install"),
                        "openai/gpt-test", data, report_dir)

            self.assertEqual([op[0] for op in operations], ["status", "up"])
            self.assertNotIn("retire", [op[0] for op in operations])
            approval.assert_not_called()
            self.assertEqual(data["evidence"]["fresh_provision"]["status"], "RUNNING")
            self.assertEqual(data["evidence"]["retirement"]["status"],
                             "NO_RETIREMENT_ALREADY_RUNNING_REPLACEMENT")

    def test_missing_a4_behavioral_evidence_is_a_hard_gate(self):
        evidence = {
            "protected_update_disabled": True,
            "runtime_config_update_disabled": True,
            "protected_share_disabled": True,
            "runtime_config_sharing_disabled": True,
            "update_share_positive_control_accepted": True,
            "hostile_fixture_is_expected_negative_control": True,
            "share_command_absent_from_pinned_runtime": True,
            "runtime_opencode_version_supported": True,
            "runtime_autoupdate_disabled": True,
            "runtime_sharing_disabled": True,
            "runtime_telemetry_optout": True,
            "runtime_otel_sdk_disabled": True,
            "runtime_otel_exporters_disabled": True,
            "runtime_otlp_exporter_absent": True,
            "empty_user_data_before_probe": True,
            "selected_model_listed": True,
        }
        required = tuple(evidence)
        acceptance._require_probe(evidence, required, "#55 A4 behavior")
        for omitted in required:
            with self.subTest(omitted=omitted):
                incomplete = dict(evidence)
                incomplete.pop(omitted)
                with self.assertRaises(acceptance.GateError):
                    acceptance._require_probe(incomplete, required, "#55 A4 behavior")

    def test_live_guest_compatibility_uses_fixed_hashes_modes_version_and_identity(self):
        contract_spec = importlib.util.spec_from_file_location(
            "test_guest_contract", ROOT / "lib/vm/parent-session-contract.py")
        contract = importlib.util.module_from_spec(contract_spec)
        contract_spec.loader.exec_module(contract)
        protected = json.dumps(
            {"autoupdate": False, "share": "disabled", "permission": {"edit": "ask", "bash": "ask"}},
            separators=(",", ":"),
        ).encode()
        inventory = {
            path: {"type": "file", "uid": 0, "gid": 0,
                   "mode": "0755" if path in (
                       "/usr/local/bin/lm-opencode", "/usr/local/libexec/lm-opencode",
                       "/usr/local/libexec/lm-opencode-auth") else "0644", "sha256": digest}
            for path, digest in contract.ASSET_SHA256.items()
        }
        inventory["/etc/opencode/opencode.json"] = {
            "type": "file", "uid": 0, "gid": 0, "mode": "0644",
            "sha256": hashlib.sha256(protected).hexdigest(),
        }
        inventory.update({
            "/usr/local/bin/opencode": {
                "type": "symlink", "target": "../lib/node_modules/@opencode/cli/bin/opencode.exe",
                "uid": 0, "gid": 0, "mode": "0777",
            },
            "/usr/local/lib/node_modules/@opencode/cli/package.json": {
                "type": "file", "uid": 0, "gid": 0, "mode": "0644",
                "version": acceptance.OPENCODE_VERSION_POLICY.SUPPORTED_VERSION,
            },
            "/usr/local/lib/node_modules/@opencode/cli/bin/opencode.exe": {
                "type": "file", "uid": 0, "gid": 0, "mode": "0755", "sha256": "1" * 64,
            },
        })
        parent_status = {"status": "RUNNING", "run_id": "a" * 32,
                         "supervisor_pid": 1234,
                         "disk": {"path": "/private/disk.qcow2", "device": 1, "inode": 2}}
        completed = [
            subprocess.CompletedProcess([], 0, json.dumps(parent_status).encode(), b""),
            subprocess.CompletedProcess([], 0, json.dumps(inventory).encode(), b""),
            subprocess.CompletedProcess([], 0, json.dumps(parent_status).encode(), b""),
        ]
        with mock.patch.object(acceptance.subprocess, "run", side_effect=completed):
            result = acceptance.inspect_live_parent(ROOT)
        self.assertTrue(result["m2_contract_compatible"])
        self.assertEqual(result["parent_identity"]["disk"]["inode"], 2)
        self.assertIn("sha256", result["observed_guest_inventory"]["/usr/local/libexec/lm-opencode-auth"])

        inventory["/usr/local/libexec/lm-opencode-auth"]["sha256"] = "0" * 64
        completed[1] = subprocess.CompletedProcess([], 0, json.dumps(inventory).encode(), b"")
        with mock.patch.object(acceptance.subprocess, "run", side_effect=completed):
            result = acceptance.inspect_live_parent(ROOT)
        self.assertFalse(result["m2_contract_compatible"])

        malformed = [
            subprocess.CompletedProcess([], 0, b"[]", b""),
        ]
        with mock.patch.object(acceptance.subprocess, "run", side_effect=malformed):
            with self.assertRaisesRegex(acceptance.GateError, "invalid evidence shape"):
                acceptance.inspect_live_parent(ROOT)
        malformed_inventory = [
            subprocess.CompletedProcess([], 0, json.dumps(parent_status).encode(), b""),
            subprocess.CompletedProcess([], 0, b"[]", b""),
        ]
        with mock.patch.object(acceptance.subprocess, "run", side_effect=malformed_inventory):
            with self.assertRaisesRegex(acceptance.GateError, "invalid inventory shape"):
                acceptance.inspect_live_parent(ROOT)

    def test_installer_manifest_and_lab_vm_bootstrap_dependencies_stay_in_sync(self):
        source = (ROOT / "lab-vm").read_text(encoding="utf-8")
        self.assertEqual(
            set(acceptance.INSTALL_FILES) - {"lab-vm"},
            set(executable_policy.HOST_INSTALLATION_DEPENDENCIES))
        self.assertIn("validate-host-installation", source)
        self.assertIn("accept)", source)
        self.assertIn("--parent-accept", source)
        self.assertIn("--milestone M2", source)

    def test_lab_vm_routes_bootstrap_and_control_update_without_profile_or_sha_selectors(self):
        command = ROOT / "lab"
        bootstrap = subprocess.run(
            [str(command), "vm", "bootstrap", "--help"], check=False,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=acceptance.clean_env())
        self.assertEqual(bootstrap.returncode, 0, bootstrap.stderr.decode("utf-8", "replace"))
        self.assertIn(b"--migrate-trust", bootstrap.stdout)
        update = subprocess.run(
            [str(command), "vm", "control", "update", "--help"], check=False,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=acceptance.clean_env())
        self.assertEqual(update.returncode, 0, update.stderr.decode("utf-8", "replace"))
        self.assertIn(b"--recover", update.stdout)
        unbootstrap = subprocess.run(
            [str(command), "vm", "unbootstrap", "--help"], check=False,
            stdin=subprocess.DEVNULL, capture_output=True,
            env=acceptance.clean_env())
        self.assertEqual(unbootstrap.returncode, 0,
                         unbootstrap.stderr.decode("utf-8", "replace"))
        self.assertIn(b"--apply", unbootstrap.stdout)
        self.assertNotIn(b"--authorize", unbootstrap.stdout)
        for selector in (("--profile", "dev"), ("--sha", "a" * 40)):
            result = subprocess.run(
                [str(command), "vm", *selector, "bootstrap", "--help"], check=False,
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                env=acceptance.clean_env())
            self.assertEqual(result.returncode, 2)
            self.assertIn(b"not valid with bootstrap", result.stderr)

    def test_runtime_inventory_includes_generated_manifest_but_archive_does_not(self):
        generated = acceptance.GENERATED_INSTALL_FILES
        self.assertEqual(generated, {"manifest.json": 0o444})
        self.assertEqual(acceptance.INSTALL_RUNTIME_FILES,
                         {**acceptance.INSTALL_FILES, **generated})
        archive_manifest = json.loads(acceptance.installer_manifest())
        self.assertNotIn("manifest.json", archive_manifest["files"])
        self.assertNotIn("manifest.json", archive_manifest["directories"])

    @staticmethod
    def runtime_fixture(temporary, *, system_mode=0o755, system_uid=0):
        root = pathlib.Path(temporary)
        system_parent = root / "run" / "user"
        system_parent.mkdir(parents=True, mode=0o755)
        user_root = system_parent / str(os.getuid())
        user_root.mkdir(mode=0o700)
        os.chmod(user_root, 0o700)
        for directory in (root, root / "run", system_parent):
            os.chmod(directory, system_mode)
        runtime = user_root / "little-mester-vm-acceptance"

        real_lstat = os.lstat

        def fixture_lstat(path):
            path = pathlib.Path(path)
            info = real_lstat(path)
            if path == user_root or user_root in path.parents:
                return SimpleNamespace(st_mode=info.st_mode, st_uid=info.st_uid)
            return SimpleNamespace(
                st_mode=(info.st_mode & ~0o222) | stat.S_IXOTH,
                st_uid=system_uid,
            )

        return system_parent, user_root, runtime, fixture_lstat

    def test_directory_chain_accepts_owner_private_final_without_other_execute(self):
        with tempfile.TemporaryDirectory() as temporary:
            _, user_root, _, fixture_lstat = self.runtime_fixture(temporary)
            with mock.patch.object(acceptance.os, "lstat", side_effect=fixture_lstat):
                acceptance.check_directory_chain(user_root, os.getuid(), 0o700)

    def test_previous_nested_validation_rejects_owner_owned_parent_as_root_ancestor(self):
        with tempfile.TemporaryDirectory() as temporary:
            _, user_root, runtime, fixture_lstat = self.runtime_fixture(temporary)
            runtime.mkdir(mode=0o700)
            with mock.patch.object(acceptance.os, "lstat", side_effect=fixture_lstat):
                with self.assertRaisesRegex(acceptance.GateError, "owner does not match"):
                    acceptance.check_directory_chain(runtime, os.getuid(), 0o700)

    def test_protected_install_chain_accepts_root_owned_0755_final_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            final = root / "opt" / "little-mester" / "v3" / ("a" * 40)
            final.mkdir(parents=True, mode=0o755)
            for path in (root, root / "opt", root / "opt/little-mester", root / "opt/little-mester/v3", final):
                os.chmod(path, 0o755)
            real_lstat = os.lstat

            def root_lstat(path):
                info = real_lstat(path)
                mode = info.st_mode if pathlib.Path(path) == final else (info.st_mode & ~0o222) | stat.S_IXOTH
                return SimpleNamespace(
                    st_mode=mode,
                    st_uid=0,
                )

            with mock.patch.object(acceptance.os, "lstat", side_effect=root_lstat):
                acceptance.check_directory_chain(final, 0, 0o755)

    def test_protected_install_chain_rejects_unsafe_ancestry_and_final_mode(self):
        for reason in ("symlink", "non-directory", "group-writable", "world-writable", "wrong-owner", "no-traverse", "final-mode"):
            with self.subTest(reason=reason), tempfile.TemporaryDirectory() as temporary:
                root = pathlib.Path(temporary)
                final = root / "opt" / "little-mester" / "v3" / ("b" * 40)
                final.mkdir(parents=True, mode=0o755)
                paths = (root, root / "opt", root / "opt/little-mester", root / "opt/little-mester/v3", final)
                for path in paths:
                    os.chmod(path, 0o755)
                bad = paths[2]

                def unsafe_lstat(path):
                    path = pathlib.Path(path)
                    mode = stat.S_IFDIR | 0o755
                    uid = 0
                    if reason == "symlink" and path == bad:
                        mode = stat.S_IFLNK | 0o777
                    elif reason == "non-directory" and path == bad:
                        mode = stat.S_IFREG | 0o644
                    elif reason == "group-writable" and path == bad:
                        mode |= stat.S_IWGRP
                    elif reason == "world-writable" and path == bad:
                        mode |= stat.S_IWOTH
                    elif reason == "wrong-owner" and path == bad:
                        uid = os.getuid() + 1
                    elif reason == "no-traverse" and path == bad:
                        mode &= ~stat.S_IXOTH
                    elif reason == "final-mode" and path == final:
                        mode = stat.S_IFDIR | 0o751
                    return SimpleNamespace(st_mode=mode, st_uid=uid)

                with mock.patch.object(acceptance.os, "lstat", side_effect=unsafe_lstat):
                    expected = {
                        "symlink": "contains a symlink",
                        "non-directory": "not a directory",
                        "group-writable": "group-writable",
                        "world-writable": "world-writable",
                        "wrong-owner": "owner does not match",
                        "no-traverse": "not traversable",
                        "final-mode": "normalized mode",
                    }[reason]
                    with self.assertRaisesRegex(acceptance.GateError, expected):
                        acceptance.check_directory_chain(final, 0, 0o755)

    def test_install_prefix_defaults_and_accepts_only_normalized_absolute_paths(self):
        sha = "a" * 40
        self.assertEqual(acceptance.install_path(sha), acceptance.INSTALL_PARENT / sha)
        self.assertEqual(acceptance.install_path(sha, pathlib.Path("/usr/local/little-mester")),
                         pathlib.Path("/usr/local/little-mester/v3") / sha)
        self.assertEqual(acceptance.install_prefix("/srv/little-mester"),
                         pathlib.Path("/srv/little-mester"))
        for invalid in ("relative/prefix", "/", "/usr/local/../tmp", "/usr/local/./tmp"):
            with self.subTest(prefix=invalid), self.assertRaises(argparse.ArgumentTypeError):
                acceptance.install_prefix(invalid)

    def test_cli_install_uses_requested_prefix(self):
        sha = "a" * 40
        prefix = pathlib.Path("/srv/little-mester")
        with tempfile.TemporaryDirectory() as temporary:
            report_dir = pathlib.Path(temporary) / "attempt"
            report_dir.mkdir(mode=0o700)
            with (
                mock.patch.object(acceptance, "new_report_dir", return_value=report_dir),
                mock.patch.object(acceptance, "candidate_commit"),
                mock.patch.object(acceptance, "install_candidate",
                                  return_value=prefix / "v3" / sha) as install,
                mock.patch.object(acceptance, "installed_preflight"),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                result = acceptance.main([
                    "--install", "--sha", sha, "--prefix", str(prefix), "--repo", str(ROOT)])
            self.assertEqual(result, 0)
            install.assert_called_once_with(ROOT, sha, prefix)

    def test_workspace_services_install_requests_scoped_preflight(self):
        sha = "b" * 40
        root = pathlib.Path("/srv/little-mester-ci/v3") / sha
        with tempfile.TemporaryDirectory() as temporary:
            report_dir = pathlib.Path(temporary) / "attempt"
            report_dir.mkdir(mode=0o700)
            with (
                mock.patch.object(acceptance, "new_report_dir", return_value=report_dir),
                mock.patch.object(acceptance, "candidate_commit"),
                mock.patch.object(acceptance, "install_candidate", return_value=root),
                mock.patch.object(acceptance, "installed_preflight") as preflight,
                contextlib.redirect_stdout(io.StringIO()),
            ):
                result = acceptance.main([
                    "--install", "--workspace-services-only", "--sha", sha,
                    "--repo", str(ROOT)])
        self.assertEqual(result, 0)
        preflight.assert_called_once_with(root, None, workspace_services_only=True)

    def test_workspace_services_preflight_scope_is_only_valid_for_install(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            acceptance.main(["--preflight", "--workspace-services-only", "--sha", "c" * 40,
                             "--repo", str(ROOT)])

    def test_profile_install_cli_rejects_per_operation_prefix(self):
        sha = "a" * 40
        prefix = pathlib.Path("/srv/little-mester-ci")
        with mock.patch.object(acceptance, "owner_profile", return_value=0) as profile:
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                acceptance.main([
                    "--profile-operation", "install", "--profile-name", "ci-profile",
                    "--sha", sha, "--repo", str(ROOT), "--prefix", str(prefix)])
        profile.assert_not_called()

    def test_profile_update_cli_requires_and_forwards_explicit_sha(self):
        sha = "b" * 40
        with mock.patch.object(acceptance, "owner_profile", return_value=0) as profile:
            result = acceptance.main([
                "--profile-operation", "update", "--profile-name", "ci-profile",
                "--sha", sha, "--sha-explicit", "--repo", str(ROOT)])
        self.assertEqual(result, 0)
        profile.assert_called_once_with(
            "update", "ci-profile", repository=ROOT, sha=sha, prefix=None,
            workspace_dir=None, unsafe_recurse=False, reassign=False,
            sha_explicit=True)

    def test_profile_mcp_cli_requires_explicit_enablement_and_store(self):
        store = "/workspace/acceptance-tickets"
        with mock.patch.object(acceptance, "owner_profile", return_value=0) as profile:
            result = acceptance.main([
                "--profile-operation", "mcp", "--profile-name", "ci-profile",
                "--mcp-mode", "enabled", "--ticket-store", store])
        self.assertEqual(result, 0)
        profile.assert_called_once_with(
            "mcp", "ci-profile", repository=None, sha=None, prefix=None,
            workspace_dir=None, unsafe_recurse=False, reassign=False,
            mcp_enabled=True, ticket_store=store)

        with mock.patch.object(acceptance, "owner_profile", return_value=0) as profile:
            result = acceptance.main([
                "--profile-operation", "mcp", "--profile-name", "ci-profile",
                "--mcp-mode", "disabled"])
        self.assertEqual(result, 0)
        profile.assert_called_once_with(
            "mcp", "ci-profile", repository=None, sha=None, prefix=None,
            workspace_dir=None, unsafe_recurse=False, reassign=False,
            mcp_enabled=False, ticket_store=None)

    def test_profile_mcp_owner_request_is_explicit_and_disabled_has_no_store(self):
        store = "/workspace/acceptance-tickets"
        with mock.patch.object(acceptance.subprocess, "run", return_value=(
                subprocess.CompletedProcess([], 0, b"", b""))) as run:
            self.assertEqual(acceptance.owner_profile(
                "mcp", "ci-profile", mcp_enabled=True, ticket_store=store), 0)
        self.assertEqual(json.loads(run.call_args.kwargs["input"]), {
            "schema_version": 1, "operation": "mcp", "name": "ci-profile",
            "mcp_enabled": True, "ticket_store": store,
        })

        with mock.patch.object(acceptance.subprocess, "run", return_value=(
                subprocess.CompletedProcess([], 0, b"", b""))) as run:
            self.assertEqual(acceptance.owner_profile(
                "mcp", "ci-profile", mcp_enabled=False), 0)
        self.assertEqual(json.loads(run.call_args.kwargs["input"]), {
            "schema_version": 1, "operation": "mcp", "name": "ci-profile",
            "mcp_enabled": False,
        })

        with self.assertRaisesRegex(acceptance.GateError, "explicit ticket store"):
            acceptance.owner_profile("mcp", "ci-profile", mcp_enabled=True)

    def test_profile_exec_cli_passes_the_bounded_guest_argv_and_timeout(self):
        command = ["/usr/bin/printf", "-n", "literal-guest-argument", "--",
                   " leading and trailing ", "", "--profile-name", "other"]
        with mock.patch.object(acceptance, "owner_profile", return_value=0) as profile:
            result = acceptance.main([
                "--profile-operation", "exec", "--profile-name", "ci-profile",
                "--profile-command-timeout", "29", "--profile-command-argv", *command])
        self.assertEqual(result, 0)
        profile.assert_called_once_with(
            "exec", "ci-profile", repository=None, sha=None, prefix=None,
            workspace_dir=None, unsafe_recurse=False, reassign=False,
            guest_command=command, command_timeout_seconds=29)

    def test_existing_profile_install_reproves_its_recorded_sha_after_checkout_switch(self):
        pinned, checkout = "a" * 40, "b" * 40
        catalog = json.dumps({"profiles": [{
            "name": "ci-profile", "state": "unprovisioned", "runtime_sha": pinned,
            "workspace": "assigned", "services": None,
        }]}).encode()
        results = [
            subprocess.CompletedProcess([], 0, catalog, b""),
            subprocess.CompletedProcess([], 0, b"", b""),
        ]
        with (mock.patch.object(acceptance.subprocess, "run", side_effect=results) as run,
              mock.patch.object(acceptance, "candidate_commit") as candidate,
              mock.patch.object(acceptance, "install_candidate") as install,
              mock.patch.object(acceptance, "verify_install") as verify):
            self.assertEqual(acceptance.owner_profile(
                "install", "ci-profile", repository=ROOT, sha=checkout), 0)
        candidate.assert_not_called()
        install.assert_called_once_with(ROOT, pinned)
        verify.assert_not_called()
        self.assertEqual(run.call_count, 2)
        self.assertEqual(json.loads(run.call_args_list[0].kwargs["input"]), {
            "schema_version": 1, "operation": "profiles-list",
        })
        request = json.loads(run.call_args.kwargs["input"])
        self.assertEqual(request["runtime_sha"], pinned)

    def test_protected_catalog_refusal_includes_bounded_helper_stderr(self):
        stderr = b"REFUSED: could not safely inspect the named profile catalog\n"
        with mock.patch.object(acceptance.subprocess, "run", return_value=(
                subprocess.CompletedProcess([], 2, b"", stderr))):
            with self.assertRaisesRegex(
                    acceptance.GateError,
                    "helper refusal: REFUSED: could not safely inspect the named profile catalog"):
                acceptance._installed_profile_pin("ci-profile")

        oversized = b"x" * 1024
        with mock.patch.object(acceptance.subprocess, "run", return_value=(
                subprocess.CompletedProcess([], 2, b"", oversized))):
            with self.assertRaises(acceptance.GateError) as raised:
                acceptance._installed_profile_pin("ci-profile")
        self.assertLessEqual(len(str(raised.exception)), 600)

    def test_profiles_list_preserves_bounded_authorization_diagnostic(self):
        stderr = b"sudo: a password is required\n\x1b[31mignored-control\x1b[0m"
        with mock.patch.object(acceptance.subprocess, "run", return_value=(
                subprocess.CompletedProcess([], 1, b"", stderr))) as run:
            with self.assertRaisesRegex(
                    acceptance.GateError,
                    r"helper refusal: sudo: a password is required \[31mignored-control \[0m") as raised:
                acceptance.owner_profiles("list")
        self.assertNotIn("\x1b", str(raised.exception))
        command = run.call_args.args[0]
        self.assertEqual(command, [
            acceptance.SUDO, "-n", str(acceptance.PROFILE_CONTROL_ENTRY)])
        self.assertEqual(json.loads(run.call_args.kwargs["input"]), {
            "schema_version": 1, "operation": "profiles-list",
        })

        with mock.patch.object(acceptance.subprocess, "run", return_value=(
                subprocess.CompletedProcess([], 2, b"", b"x" * 2048))):
            with self.assertRaises(acceptance.GateError) as raised:
                acceptance.owner_profiles("list")
        self.assertLessEqual(len(str(raised.exception)), 600)

    def test_new_profile_install_routes_candidate_through_fixed_helper(self):
        with (mock.patch.object(acceptance, "_installed_profile_pin", return_value=None),
              mock.patch.object(acceptance, "candidate_runtime_commit") as candidate,
              mock.patch.object(acceptance, "install_candidate") as install,
              mock.patch.object(acceptance.subprocess, "run", return_value=(
                  subprocess.CompletedProcess([], 0, b"", b"")))):
            self.assertEqual(acceptance.owner_profile(
                "install", "ci-profile", repository=ROOT, sha="c" * 40), 0)
        candidate.assert_not_called()
        install.assert_called_once_with(ROOT, "c" * 40)

    def test_existing_runtime_update_routes_proof_through_fixed_helper(self):
        pinned, target_sha = "a" * 40, "b" * 40
        with tempfile.TemporaryDirectory(prefix="profile-artifact-test-") as temporary:
            artifact = pathlib.Path(temporary) / "artifact.tgz"
            artifact.write_bytes(b"verified stream")
            with (mock.patch.object(acceptance, "_installed_profile_pin", return_value=pinned),
                  mock.patch.object(acceptance, "install_candidate",
                                    return_value=pathlib.Path(temporary)) as install,
                  mock.patch.object(acceptance, "verify_install") as verify,
                  mock.patch.object(acceptance, "download_managed_component_artifacts",
                                    return_value=([artifact], pathlib.Path(temporary))),
                  mock.patch.object(acceptance, "send_profile_update_stream",
                                    return_value=0) as stream,
                  mock.patch.object(acceptance, "cleanup_managed_component_artifacts")):
                self.assertEqual(acceptance.owner_profile(
                    "update", "ci-profile", repository=ROOT, sha=target_sha,
                    sha_explicit=True), 0)
        install.assert_called_once_with(ROOT, target_sha)
        verify.assert_not_called()
        stream.assert_called_once()
        payload = json.loads(stream.call_args.args[0])
        self.assertEqual(payload["operation"], "update")
        self.assertEqual(payload["artifact_sizes"], [len(b"verified stream")])

    def test_profile_install_refuses_custom_runtime_prefix(self):
        sha = "d" * 40
        prefix = pathlib.Path("/srv/little-mester-ci")
        with self.assertRaisesRegex(acceptance.GateError, "location is controlled"):
            acceptance.owner_profile(
                "install", "ci-profile", repository=ROOT, sha=sha, prefix=prefix)

    def test_profile_up_cli_forwards_workspace_boundary_and_explicit_reassignment(self):
        with tempfile.TemporaryDirectory(prefix="profile-workspace-") as temporary:
            workspace = pathlib.Path(temporary)
            with mock.patch.object(acceptance, "owner_profile", return_value=0) as profile:
                result = acceptance.main([
                    "--profile-operation", "up", "--profile-name", "ci-profile",
                    "--profile-dir", str(workspace), "--profile-unsafe-recurse",
                    "--profile-reassign", "--repo", str(ROOT)])
            self.assertEqual(result, 0)
            profile.assert_called_once_with(
                "up", "ci-profile", repository=ROOT, sha=None, prefix=None,
                workspace_dir=str(workspace), unsafe_recurse=True, reassign=True)

    def test_profile_reset_cli_dispatches_without_checkout_or_runtime_options(self):
        with mock.patch.object(acceptance, "owner_profile", return_value=0) as profile:
            result = acceptance.main([
                "--profile-operation", "reset", "--profile-name", "ci-profile"])
        self.assertEqual(result, 0)
        profile.assert_called_once_with(
            "reset", "ci-profile", repository=None, sha=None, prefix=None,
            workspace_dir=None, unsafe_recurse=False, reassign=False)

    def test_profile_remove_cli_and_owner_dispatch_do_not_resolve_checkout_sha(self):
        with mock.patch.object(acceptance, "owner_profile", return_value=0) as profile:
            result = acceptance.main([
                "--profile-operation", "remove", "--profile-name", "ci-profile"])
        self.assertEqual(result, 0)
        profile.assert_called_once_with(
            "remove", "ci-profile", repository=None, sha=None, prefix=None,
            workspace_dir=None, unsafe_recurse=False, reassign=False)

        with mock.patch.object(acceptance.subprocess, "run", return_value=(
                subprocess.CompletedProcess([], 0, b"", b""))) as run:
            self.assertEqual(acceptance.owner_profile("remove", "ci-profile"), 0)
        request = json.loads(run.call_args.kwargs["input"])
        self.assertEqual(request, {
            "schema_version": 1, "operation": "remove", "name": "ci-profile"})

    def test_profile_up_cli_rejects_workspace_flags_without_workspace(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            acceptance.main([
                "--profile-operation", "up", "--profile-name", "ci-profile",
                "--profile-reassign"])

    def test_runtime_validator_accepts_protected_prefix_and_private_descendants(self):
        with tempfile.TemporaryDirectory() as temporary:
            system_parent, user_root, runtime, fixture_lstat = self.runtime_fixture(temporary)
            runtime.mkdir(mode=0o700)
            report_parent = runtime / "attempt-parent"
            report_parent.mkdir(mode=0o700)
            report_dir = report_parent / "attempt"
            report_dir.mkdir(mode=0o700)
            with mock.patch.object(acceptance, "RUNTIME_ROOT", runtime), \
                    mock.patch.object(acceptance.os, "lstat", side_effect=fixture_lstat):
                acceptance.check_private_runtime_chain(user_root, system_parent)
                acceptance.check_private_runtime_chain(runtime, system_parent)
                acceptance.check_private_runtime_chain(report_parent, system_parent)
                acceptance.check_private_runtime_chain(report_dir, system_parent)

    def test_runtime_validator_rejects_symlink_and_non_directory_system_components(self):
        for make_unsafe in ("symlink", "non-directory"):
            with self.subTest(make_unsafe=make_unsafe), tempfile.TemporaryDirectory() as temporary:
                system_parent, user_root, runtime, fixture_lstat = self.runtime_fixture(temporary)
                displaced = system_parent.with_name("user-original")
                system_parent.rename(displaced)
                if make_unsafe == "symlink":
                    system_parent.symlink_to(displaced)
                else:
                    system_parent.write_text("not a directory", encoding="ascii")
                with mock.patch.object(acceptance.os, "lstat", side_effect=fixture_lstat):
                    with self.assertRaises(acceptance.GateError):
                        acceptance.check_private_runtime_chain(user_root, system_parent)

    def test_runtime_validator_rejects_unsafe_system_ownership_and_permissions(self):
        for reason in ("group-writable", "world-writable", "wrong-owner", "no-traverse"):
            with self.subTest(reason=reason), tempfile.TemporaryDirectory() as temporary:
                system_parent, user_root, runtime, fixture_lstat = self.runtime_fixture(temporary)

                def unsafe_lstat(path):
                    info = fixture_lstat(path)
                    path = pathlib.Path(path)
                    if path == system_parent:
                        mode = info.st_mode
                        uid = info.st_uid
                        if reason == "group-writable":
                            mode |= stat.S_IWGRP
                        elif reason == "world-writable":
                            mode |= stat.S_IWOTH
                        elif reason == "wrong-owner":
                            uid = os.getuid()
                        else:
                            mode &= ~stat.S_IXOTH
                        return SimpleNamespace(st_mode=mode, st_uid=uid)
                    return info

                with mock.patch.object(acceptance.os, "lstat", side_effect=unsafe_lstat):
                    with self.assertRaises(acceptance.GateError):
                        acceptance.check_private_runtime_chain(user_root, system_parent)

    def test_runtime_validator_rejects_private_owner_mode_traversal_and_transition(self):
        for reason in (
            "wrong-owner", "group-writable", "world-writable", "wrong-mode", "no-traverse",
            "transition", "symlink", "child-group-writable", "child-world-writable",
            "child-wrong-mode", "child-no-traverse",
        ):
            with self.subTest(reason=reason), tempfile.TemporaryDirectory() as temporary:
                system_parent, user_root, runtime, fixture_lstat = self.runtime_fixture(temporary)
                runtime.mkdir(mode=0o700)
                child = runtime / "child"
                child.mkdir(mode=0o700)
                if reason == "group-writable":
                    os.chmod(runtime, 0o720)
                elif reason == "world-writable":
                    os.chmod(runtime, 0o702)
                elif reason == "wrong-mode":
                    os.chmod(runtime, 0o750)
                elif reason == "no-traverse":
                    os.chmod(runtime, 0o600)
                elif reason == "symlink":
                    child.rmdir()
                    child.symlink_to(user_root)
                elif reason == "child-group-writable":
                    os.chmod(child, 0o720)
                elif reason == "child-world-writable":
                    os.chmod(child, 0o702)
                elif reason == "child-wrong-mode":
                    os.chmod(child, 0o750)
                elif reason == "child-no-traverse":
                    os.chmod(child, 0o600)

                def unsafe_lstat(path):
                    info = fixture_lstat(path)
                    path = pathlib.Path(path)
                    if reason == "wrong-owner" and path == user_root:
                        return SimpleNamespace(st_mode=info.st_mode, st_uid=os.getuid() + 1)
                    if reason == "transition" and path == child:
                        return SimpleNamespace(st_mode=info.st_mode, st_uid=os.getuid() + 1)
                    return info

                with mock.patch.object(acceptance.os, "lstat", side_effect=unsafe_lstat):
                    with self.assertRaises(acceptance.GateError):
                        acceptance.check_private_runtime_chain(child, system_parent)

    def test_report_creation_and_preflight_use_validated_private_runtime_tree(self):
        with tempfile.TemporaryDirectory() as temporary:
            system_parent, _, runtime, fixture_lstat = self.runtime_fixture(temporary)
            install = pathlib.Path(temporary) / "protected-install"
            install.mkdir(mode=0o755)
            with mock.patch.object(acceptance, "RUNTIME_ROOT", runtime), \
                    mock.patch.object(acceptance.os, "lstat", side_effect=fixture_lstat), \
                    mock.patch.object(acceptance, "candidate_commit"), \
                    mock.patch.object(acceptance, "install_path", return_value=install), \
                    mock.patch.object(acceptance, "verify_install", return_value=install), \
                    mock.patch.object(acceptance, "installed_preflight"), \
                    contextlib.redirect_stdout(io.StringIO()):
                result = acceptance.main(["--preflight", "--sha", "a" * 40, "--repo", str(ROOT)])
            self.assertEqual(result, 0)
            attempts = list(runtime.iterdir())
            self.assertEqual(len(attempts), 1)
            report = attempts[0] / "report.json"
            self.assertEqual(stat.S_IMODE(os.lstat(report).st_mode), 0o600)
            payload = json.loads(report.read_text(encoding="utf-8"))
            self.assertEqual(payload["status"], "PASS")
            self.assertEqual(payload["gates"]["preflight"], "PASS")

    def test_early_runtime_gate_error_is_reported_without_traceback_or_fallback(self):
        with tempfile.TemporaryDirectory() as temporary:
            system_parent, _, runtime, fixture_lstat = self.runtime_fixture(temporary)
            errors = io.StringIO()
            output = io.StringIO()

            def unsafe_system_lstat(path):
                info = fixture_lstat(path)
                if pathlib.Path(path) == system_parent:
                    return SimpleNamespace(st_mode=info.st_mode | stat.S_IWGRP, st_uid=info.st_uid)
                return info

            with mock.patch.object(acceptance, "RUNTIME_ROOT", runtime), \
                mock.patch.object(acceptance.os, "lstat", side_effect=unsafe_system_lstat), \
                mock.patch.object(acceptance, "candidate_commit") as candidate, \
                contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
                result = acceptance.main(["--preflight", "--sha", "a" * 40, "--repo", str(ROOT)])
            self.assertEqual(result, 3)
            self.assertIn("BLOCKED: protected system directory", errors.getvalue())
            self.assertNotIn("Traceback", errors.getvalue())
            self.assertEqual(output.getvalue(), "")
            self.assertFalse(runtime.exists())
            candidate.assert_not_called()

    def test_initial_report_write_failure_is_controlled_and_stops_candidate_work(self):
        errors = io.StringIO()
        output = io.StringIO()
        with mock.patch.object(acceptance, "new_report_dir", return_value=pathlib.Path("/trusted/attempt")), \
                mock.patch.object(acceptance, "save_report", side_effect=OSError("disk unavailable")), \
                mock.patch.object(acceptance, "candidate_commit") as candidate, \
                contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            result = acceptance.main(["--preflight", "--sha", "a" * 40, "--repo", str(ROOT)])
        self.assertEqual(result, 1)
        self.assertIn("FAIL: runner initialization failed (OSError)", errors.getvalue())
        self.assertNotIn("Traceback", errors.getvalue())
        self.assertEqual(output.getvalue(), "")
        candidate.assert_not_called()

    def test_final_report_update_failure_does_not_print_pass(self):
        with tempfile.TemporaryDirectory() as temporary:
            install = pathlib.Path(temporary) / "install"
            install.mkdir()
            errors = io.StringIO()
            output = io.StringIO()
            with mock.patch.object(acceptance, "new_report_dir", return_value=pathlib.Path("/trusted/attempt")), \
                    mock.patch.object(acceptance, "save_report"), \
                    mock.patch.object(acceptance, "candidate_commit"), \
                    mock.patch.object(acceptance, "install_path", return_value=install), \
                    mock.patch.object(acceptance, "verify_install", return_value=install), \
                    mock.patch.object(acceptance, "installed_preflight") as preflight, \
                    mock.patch.object(acceptance.os, "open", side_effect=OSError("update unavailable")), \
                    contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
                result = acceptance.main(["--preflight", "--sha", "a" * 40, "--repo", str(ROOT)])
        self.assertEqual(result, 1)
        self.assertIn("FAIL: report update failed", errors.getvalue())
        self.assertIn("OVERALL: FAIL", output.getvalue())
        self.assertNotIn("OVERALL: PASS", output.getvalue())
        preflight.assert_called_once_with(install, None)

    def test_report_directory_allocation_refusal_is_a_gate_error(self):
        with tempfile.TemporaryDirectory() as temporary:
            parent = pathlib.Path(temporary)
            os.chmod(parent, 0o700)
            with mock.patch.object(acceptance.os, "mkdir", side_effect=PermissionError("denied")):
                with self.assertRaisesRegex(acceptance.GateError, "trusted report directory"):
                    acceptance.new_report_dir(parent)

    def test_unsafe_report_parent_is_refused_by_production_private_directory_check(self):
        for reason in ("symlink", "wrong-mode", "wrong-owner"):
            with self.subTest(reason=reason), tempfile.TemporaryDirectory() as temporary:
                root = pathlib.Path(temporary)
                parent = root / "reports"
                if reason == "symlink":
                    parent.symlink_to(root)
                else:
                    parent.mkdir(mode=0o700)
                    if reason == "wrong-mode":
                        os.chmod(parent, 0o750)
                real_lstat = os.lstat

                def wrong_owner_lstat(path):
                    info = real_lstat(path)
                    if pathlib.Path(path) == parent and reason == "wrong-owner":
                        return SimpleNamespace(st_mode=info.st_mode, st_uid=os.getuid() + 1)
                    return info

                with mock.patch.object(acceptance.os, "lstat", side_effect=wrong_owner_lstat):
                    with self.assertRaises(acceptance.GateError):
                        acceptance.new_report_dir(parent)

    def test_cli_requires_full_sha_and_rejects_multiple_operations(self):
        with self.assertRaises(SystemExit):
            acceptance.parser().parse_args(["--install", "--sha", "abc"])
        with self.assertRaises(SystemExit):
            acceptance.parser().parse_args(["--install", "--run", "--sha", "a" * 40])
        parsed = acceptance.parser().parse_args(["--sha", "a" * 40])
        debug = acceptance.parser().parse_args(["--run", "--sha", "a" * 40, "--debug"])
        self.assertTrue(debug.debug)
        self.assertFalse(any(getattr(parsed, name) for name in (
            "preflight", "install", "storage_proof", "run", "verify_cleanup", "all", "parent_accept"
        )))

    def test_parent_acceptance_has_simulated_complete_positive_pass_path(self):
        with tempfile.TemporaryDirectory(prefix="owner-m2-positive-") as temporary:
            report_dir = pathlib.Path(temporary)
            operations = []
            old = {"status": "RUNNING", "run_id": "a" * 32, "parent_id": "default",
                   "supervisor_pid": 101, "qemu_pid": 202,
                   "retired_bundle": "retired-" + "c" * 32,
                   "retired_disk_identity": {"device": 1, "inode": 11},
                    "disk": {"path": "disk.qcow2", "device": 1, "inode": 22, "format": "qcow2", "provisioned": True,
                            "virtual_capacity_gib": 64, "file_bytes": 4096,
                            "host_allocated_bytes": 4096}}
            after = {**old, "run_id": "b" * 32}
            status_results = iter((old, old, old, old, old,
                                   {**old, "status": "STOPPED"}, after, after))
            protections = {name: True for name in (
                "project_config_ignored", "protected_update_disabled", "runtime_config_update_disabled",
                "protected_share_disabled", "runtime_config_sharing_disabled",
                "update_share_positive_control_accepted",
                "hostile_fixture_is_expected_negative_control",
                "share_command_absent_from_pinned_runtime", "runtime_opencode_version_supported",
                "hostile_plugin_not_executed", "managed_service_process_unique",
                "runtime_project_config_disabled", "runtime_config_path_protected",
                "runtime_plugin_config_protected", "runtime_autoupdate_disabled",
                "runtime_sharing_disabled", "runtime_telemetry_optout", "runtime_error_reporting_off",
                "runtime_otel_sdk_disabled", "runtime_otel_exporters_disabled",
                "runtime_otlp_exporter_absent", "hostile_fixture_cleaned_after_probe")}
            protections["hostile_fixture_cleaned_after_probe"] = False
            post_protections = {**protections,
                                "hostile_fixture_is_expected_negative_control": False,
                                "hostile_fixture_cleaned_after_probe": True}
            protection_checks = iter((protections, post_protections))

            def parent_json(_root, *args, **_kwargs):
                operations.append(("json", args[0]))
                if args[0] == "term-check":
                    return None, {"status": "PASS", "terminfo_entry": True,
                                  "clear_capability": True, "clear_command": True}
                if args[0] == "status":
                    return None, next(status_results)
                if args[0] == "network-check":
                    return None, {"public_proxy": "PASS", "private_proxy": "BLOCKED", "direct_public": "BLOCKED"}
                if args[0] == "models-check":
                    return None, {"status": "OK", "model_list_command_succeeded": True,
                                  "selected_openai_model_listed": True, "empty_user_data_before_probe": True}
                if args[0] == "telemetry-check":
                    return None, {"status": "PASS", "both_runtime_invocations_succeeded": True,
                                  "positive_control_exported_to_loopback": True,
                                  "no_exporter_configured_control_exported_nothing": True}
                if args[0] == "auth-check":
                    return None, {"openai_credential_present": True}
                if args[0] == "protection-check":
                    return None, next(protection_checks)
                if args[0] in ("recover", "reconcile"):
                    return None, {"action": "none", "status": "STOPPED"}
                if args[0] == "inspect":
                    return None, {"service_loopback": True, "session_count": 1}
                self.fail(f"unexpected parent JSON operation: {args}")

            def parent_command(_root, *args, **_kwargs):
                operations.append(("command", args[0]))
                if args == ("status", "--json"):
                    return subprocess.CompletedProcess([], 0, json.dumps(next(status_results)).encode(), b"")
                blocked = args[:2] == ("recover", "--dry-run")
                return subprocess.CompletedProcess(
                    [], 2 if blocked else 0, b"",
                    b"REFUSED: live supervisor or lifecycle operation owns the parent lock" if blocked else b"")

            def wait_tui(_root, predicate, timeout=8.0):
                states = ({"service_loopback": True, "session_count": 1, "target_count": 1},)
                return next(state for state in states if predicate(state))

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(acceptance.sys, "stdin", TTYBuffer()))
                output = TTYBuffer()
                stack.enter_context(mock.patch.object(acceptance.sys, "stdout", output))
                stack.enter_context(mock.patch.dict(os.environ, {"LM_VM_TERM_VALIDATED": "1", "TERM": "xterm-256color"}))
                for target, name, kwargs in (
                    (acceptance, "new_report_dir", {"return_value": report_dir}),
                    (acceptance, "candidate_commit", {}),
                    (acceptance, "verify_install", {"return_value": pathlib.Path("/protected/install")}),
                    (acceptance, "installed_preflight", {}),
                    (acceptance, "inspect_live_parent", {"return_value": {
                        "m2_contract_compatible": True,
                        "guest_opencode_version":
                            acceptance.OPENCODE_VERSION_POLICY.EXPECTED_EXECUTABLE_OUTPUT,
                        "guest_assets": {"protected": "verified"}}}),
                    (acceptance, "_parent_json", {"side_effect": parent_json}),
                    (acceptance, "_parent_ok", {"side_effect": lambda _root, *args, **_kwargs: (
                        operations.append(("command", args[0])) or subprocess.CompletedProcess([], 0))}),
                    (acceptance, "_parent_command", {"side_effect": parent_command}),
                    (acceptance, "_replacement_provision_origin", {"return_value": {
                        "attempt_id": "20261116T220000Z-" + "4" * 32,
                        "factory_reset_attempt_id": "20261116T220000Z-" + "4" * 32,
                        "disk_identity": {"device": 1, "inode": 22}}}),
                    (acceptance, "_wait_tui", {"side_effect": wait_tui}),
                    (acceptance, "_probe_history", {"side_effect": (
                        {"first_response_persisted": True, "session_id_sha256": "d" * 64},
                        {"first_response_persisted": True, "second_response_persisted": True,
                         "same_session": True, "conversation_ordered": True,
                         "session_id_sha256": "d" * 64})}),
                ):
                    stack.enter_context(mock.patch.object(target, name, **kwargs))
                stack.enter_context(mock.patch("builtins.input", side_effect=(
                    "YES", "xterm test profile", "CLIPBOARD_UNCHANGED",
                    f"STOP-AND-RESTART parent=default run={'a' * 32} disk=1:22")))
                result = acceptance.main([
                    "--parent-accept", "--milestone", "M2", "--sha", "a" * 40,
                    "--repo", str(ROOT), "--model", "openai/gpt-test",
                ])
            report = json.loads((report_dir / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(result, 0, output.getvalue() + json.dumps(report, indent=2))
            self.assertEqual(report["status"], "PASS")
            self.assertTrue(all(value == "PASS" for value in report["gates"].values()))
            self.assertEqual(report["evidence"]["m1_revalidation"]["result"], "PASS")
            self.assertFalse(report["evidence"]["m1_revalidation"][
                "destructive_stale_boot_recovery_repeated"])
            self.assertIn("M2_OWNER_ACCEPTANCE_PASS", output.getvalue())
            names = [name for _kind, name in operations]
            self.assertGreater(names.index("term-check"), names.index("up"))
            serialized = json.dumps(report)
            self.assertNotIn("LM-CLIPBOARD-CANARY", serialized)
            self.assertNotIn("OAuth", serialized)

    def test_parent_acceptance_blocks_ambiguous_identity_without_lifecycle_actions(self):
        report_dir = pathlib.Path(tempfile.mkdtemp(prefix="owner-m2-ambiguous-"))
        try:
            status_reads = 0
            def parent_json(_root, *args, **_kwargs):
                nonlocal status_reads
                if args[0] == "term-check":
                    return None, {"status": "PASS", "terminfo_entry": True,
                                  "clear_capability": True, "clear_command": True}
                self.assertEqual(args, ("status", "--json"))
                status_reads += 1
                return None, {"status": "NOT_CREATED"}

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(acceptance.sys, "stdin", TTYBuffer()))
                output = TTYBuffer()
                stack.enter_context(mock.patch.object(acceptance.sys, "stdout", output))
                stack.enter_context(mock.patch.dict(os.environ, {"LM_VM_TERM_VALIDATED": "1", "TERM": "xterm-256color"}))
                for target, name, kwargs in (
                    (acceptance, "new_report_dir", {"return_value": report_dir}),
                    (acceptance, "candidate_commit", {}),
                    (acceptance, "verify_install", {"return_value": pathlib.Path("/protected/install")}),
                    (acceptance, "installed_preflight", {}),
                    (acceptance, "_parent_json", {"side_effect": parent_json}),
                    (acceptance, "_parent_command", {"return_value": subprocess.CompletedProcess(
                        [], 2, b'{"status":"AMBIGUOUS"}', b"")}),
                ):
                    stack.enter_context(mock.patch.object(target, name, **kwargs))
                parent_ok = stack.enter_context(mock.patch.object(acceptance, "_parent_ok"))
                approval = stack.enter_context(mock.patch.object(acceptance, "_owner_approval",
                    side_effect=acceptance.GateError("BLOCKED", "fresh provisioning not approved in test")))
                result = acceptance.main([
                    "--parent-accept", "--milestone", "M2", "--sha", "a" * 40,
                    "--repo", str(ROOT), "--model", "openai/gpt-test",
                ])
            self.assertEqual(result, 3)
            parent_ok.assert_called_once()
            self.assertEqual(parent_ok.call_args.args[1], "factory-reset")
            self.assertIn("factory-reset", approval.call_args.args[0])
            report = json.loads((report_dir / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "BLOCKED")
            self.assertIn("M2_OWNER_ACCEPTANCE_FAIL", output.getvalue())
        finally:
            import shutil
            shutil.rmtree(report_dir)

    def test_parent_acceptance_cancellation_is_reported_and_does_not_provision(self):
        with tempfile.TemporaryDirectory(prefix="owner-m2-cancel-") as temporary:
            report_dir = pathlib.Path(temporary)
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(acceptance.sys, "stdin", TTYBuffer()))
                output = TTYBuffer()
                stack.enter_context(mock.patch.object(acceptance.sys, "stdout", output))
                stack.enter_context(mock.patch.dict(os.environ, {"LM_VM_TERM_VALIDATED": "1", "TERM": "xterm-256color"}))
                for target, name, kwargs in (
                    (acceptance, "new_report_dir", {"return_value": report_dir}),
                    (acceptance, "candidate_commit", {}),
                    (acceptance, "verify_install", {"return_value": pathlib.Path("/protected/install")}),
                    (acceptance, "installed_preflight", {}),
                    (acceptance, "_parent_json", {"side_effect": lambda _root, *args, **_kwargs: (
                        (None, {"status": "PASS", "terminfo_entry": True,
                                "clear_capability": True, "clear_command": True})
                         if args[0] == "term-check" else
                        (None, {"status": "RETIRED", "retired_bundle": "retired-" + "c" * 32,
                                "retired_disk_identity": {"device": 1, "inode": 2}}))}),
                    (acceptance, "_parent_command", {"return_value": subprocess.CompletedProcess(
                        [], 0, b'{"status":"RETIRED"}', b"")}),
                ):
                    stack.enter_context(mock.patch.object(target, name, **kwargs))
                approve = stack.enter_context(mock.patch.object(acceptance, "_owner_approval",
                    side_effect=acceptance.GateError("BLOCKED", "owner approval cancelled")))
                parent_ok = stack.enter_context(mock.patch.object(acceptance, "_parent_ok"))
                result = acceptance.main([
                    "--parent-accept", "--milestone", "M2", "--sha", "a" * 40,
                    "--repo", str(ROOT), "--model", "openai/gpt-test",
                ])
            self.assertEqual(result, 3)
            approve.assert_called_once()
            parent_ok.assert_not_called()
            report = json.loads((report_dir / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "BLOCKED")
            self.assertEqual(report["gates"]["fresh_provision"], "BLOCKED")
            self.assertIn("M2_OWNER_ACCEPTANCE_FAIL", output.getvalue())

    def test_native_service_state_requires_guest_loopback(self):
        state = {"status": "OK", "service_loopback": True, "session_count": 1,
                 "target_count": 1}
        with mock.patch.object(acceptance, "_parent_json", return_value=(None, state)):
            self.assertEqual(acceptance._tui_state(ROOT), state)
        state["service_loopback"] = False
        with mock.patch.object(acceptance, "_parent_json", return_value=(None, state)):
            with self.assertRaisesRegex(acceptance.GateError, "not guest-loopback"):
                acceptance._tui_state(ROOT)

    def test_parent_acceptance_requires_explicit_source_repository(self):
        with self.assertRaises(SystemExit):
            acceptance.main([
                "--parent-accept", "--milestone", "M2", "--sha", "a" * 40,
            ])

    def test_changed_parent_asset_detection_is_full_sha_pinned_and_path_scoped(self):
        sha = "b" * 40
        expected = subprocess.CompletedProcess([], 0, b"lib/vm/guest-user-dirs.py\n", b"")
        with mock.patch.object(acceptance, "git", return_value=expected) as git:
            self.assertEqual(
                acceptance.changed_parent_guest_assets(ROOT, sha),
                ["lib/vm/guest-user-dirs.py"],
            )
        self.assertEqual(git.call_args.args[1:], (
            "diff", "--name-only", acceptance.M1_ACCEPTED_SHA, sha,
            "--", *acceptance.PARENT_GUEST_ASSETS,
        ))

        with (
            mock.patch.object(acceptance, "git", return_value=subprocess.CompletedProcess([], 0, b"lab-vm\n", b"")),
            self.assertRaises(acceptance.GateError),
        ):
            acceptance.changed_parent_guest_assets(ROOT, sha)

    def test_candidate_requires_exact_commit_and_matching_runner_bytes(self):
        with mock.patch.object(acceptance, "git") as git:
            with self.assertRaises(acceptance.GateError):
                acceptance.candidate_commit(ROOT, "not-a-full-sha")
            git.assert_not_called()

            sha = "a" * 40
            git.side_effect = [
                subprocess.CompletedProcess([], 0, (sha + "\n").encode(), b""),
                subprocess.CompletedProcess([], 0, ENTRY.read_bytes(), b""),
            ]
            acceptance.candidate_commit(ROOT, sha)
            self.assertEqual(git.call_count, 2)

    def test_git_object_reads_disable_replacements_and_lazy_fetch(self):
        completed = subprocess.CompletedProcess([], 0, b"object\n", b"")
        with (
            mock.patch.object(acceptance, "protected_executable", return_value=acceptance.GIT),
            mock.patch.object(acceptance.subprocess, "run", return_value=completed) as run,
        ):
            self.assertIs(acceptance.git(ROOT, "cat-file", "blob", "a" * 40), completed)
        environment = run.call_args.kwargs["env"]
        self.assertEqual(environment["GIT_NO_REPLACE_OBJECTS"], "1")
        self.assertEqual(environment["GIT_NO_LAZY_FETCH"], "1")
        self.assertEqual(environment["GIT_CONFIG_NOSYSTEM"], "1")
        self.assertEqual(environment["GIT_CONFIG_GLOBAL"], "/dev/null")

    def test_candidate_commit_ignores_repository_replace_refs(self):
        with tempfile.TemporaryDirectory(prefix="owner-acceptance-replace-ref-") as temporary:
            repo = pathlib.Path(temporary)
            env = {**os.environ, **acceptance.clean_env()}

            def git(*args):
                return subprocess.run(
                    [acceptance.GIT, "-C", str(repo), *args], env=env,
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE, check=True,
                ).stdout.decode("ascii").strip()

            git("init", "-q")
            git("config", "user.name", "Fixture")
            git("config", "user.email", "fixture@example.invalid")
            for name in acceptance.INSTALL_FILES:
                path = repo / name
                path.parent.mkdir(parents=True, exist_ok=True)
                if name == "tools/vm-owner-acceptance":
                    payload = ENTRY.read_bytes()
                elif name == "lib/vm/profile-control.py":
                    payload = (ROOT / name).read_bytes()
                elif name == "lib/vm/executable-policy.py":
                    payload = (ROOT / name).read_bytes()
                else:
                    payload = f"pinned:{name}\n".encode()
                path.write_bytes(payload)
                path.chmod(acceptance.INSTALL_FILES[name])
            runner_path = repo / "tools/vm-owner-acceptance"
            runner_path.parent.mkdir(parents=True, exist_ok=True)
            runner_path.write_bytes(ENTRY.read_bytes())
            git("add", "--all")
            git("commit", "-qm", "pinned candidate")
            pinned_sha = git("rev-parse", "HEAD")
            pinned_launcher = (repo / "lab-vm").read_bytes()

            (repo / "tools/vm-owner-acceptance").write_bytes(b"untrusted runner bytes\n")
            (repo / "lab-vm").write_bytes(b"untrusted launcher bytes\n")
            git("commit", "-qam", "replacement tree")
            replacement_sha = git("rev-parse", "HEAD")
            git("replace", pinned_sha, replacement_sha)

            # Model an entrypoint loaded from the replacement tree. A replace
            # ref must not make its bytes appear to belong to the pinned SHA.
            with mock.patch.object(acceptance, "protected_executable", side_effect=lambda _repo, path: path), \
                    mock.patch.object(acceptance, "ENTRY", repo / "tools/vm-owner-acceptance"):
                with self.assertRaises(acceptance.GateError):
                    acceptance.candidate_commit(repo, pinned_sha)

            archive = acceptance.runtime_archive_from_git(repo, pinned_sha)
            with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as pinned_archive:
                self.assertEqual(pinned_archive.extractfile("lab-vm").read(), pinned_launcher)

    def test_existing_installation_is_never_overwritten(self):
        sha = "a" * 40
        with tempfile.TemporaryDirectory() as temporary:
            target = pathlib.Path(temporary) / sha
            target.mkdir()
            marker = target / "preserve"
            marker.write_text("historical", encoding="utf-8")
            with mock.patch.object(acceptance, "INSTALL_PARENT", pathlib.Path(temporary)):
                with self.assertRaises(acceptance.GateError):
                    acceptance.install_candidate(ROOT, sha)
            self.assertEqual(marker.read_text(encoding="utf-8"), "historical")

    def test_candidate_install_uses_only_the_fixed_helper_and_transfers_runtime_data(self):
        sha = "a" * 40
        archive = b"opaque immutable runtime archive bytes"
        proof = b"exact Git commit proof"
        target = pathlib.Path("/opt/little-mester/v3") / sha
        with (
            mock.patch.object(acceptance, "candidate_runtime_commit",
                              return_value=acceptance.INSTALL_FILES),
            mock.patch.object(acceptance, "runtime_archive_from_git", return_value=archive),
            mock.patch.object(acceptance, "runtime_git_proof", return_value=proof),
            mock.patch.object(acceptance.subprocess, "run", return_value=(
                subprocess.CompletedProcess([], 0, b"installed\n", b""))) as run,
            mock.patch.object(acceptance, "verify_install", return_value=target) as verify,
        ):
            self.assertEqual(acceptance.install_candidate(ROOT, sha), target)
        command = run.call_args.args[0]
        self.assertEqual(command, [acceptance.SUDO, "-n", str(acceptance.PROFILE_CONTROL_ENTRY)])
        payload = run.call_args.kwargs["input"]
        header, stream = payload.split(b"\n", 1)
        self.assertEqual(json.loads(header), {
            "schema_version": 1, "operation": "runtime-install",
            "runtime_sha": sha, "proof_bytes": len(proof), "payload_bytes": len(archive),
        })
        self.assertEqual(stream, proof + archive)
        self.assertEqual(run.call_args.kwargs["env"], acceptance.clean_env())
        verify.assert_called_once_with(ROOT, sha, None, files=acceptance.INSTALL_FILES)

    def test_install_verifier_reports_exact_file_metadata_without_reading_contents(self):
        sha = "a" * 40
        with tempfile.TemporaryDirectory(prefix="install-metadata-diagnostic-") as temporary:
            root = pathlib.Path(temporary) / sha
            root.mkdir()
            (root / "lab-vm").write_bytes(b"candidate bytes are not included in diagnostics")
            info = SimpleNamespace(
                st_mode=stat.S_IFREG | 0o640, st_uid=1234, st_gid=2345, st_nlink=2)
            with (mock.patch.object(acceptance, "install_path", return_value=root),
                  mock.patch.object(acceptance, "check_directory_chain"),
                  mock.patch.object(acceptance.os, "lstat", return_value=info)):
                with self.assertRaises(acceptance.GateError) as refused:
                    acceptance.verify_install(ROOT, sha, files=acceptance.INSTALL_FILES)
        diagnostic = str(refused.exception)
        self.assertIn(f"path='{root / 'lab-vm'}'", diagnostic)
        self.assertIn("relative='lab-vm'", diagnostic)
        self.assertIn("observed[type=-rw-r----- uid=1234 gid=2345 mode=0640 nlink=2]", diagnostic)
        self.assertIn("expected[type=regular uid=0 gid=0 mode=0755 nlink=1]", diagnostic)
        self.assertNotIn("candidate bytes", diagnostic)

    def test_install_verifier_reports_exact_unexpected_directory_metadata(self):
        sha = "b" * 40
        payloads = {
            "lab-vm": b"pinned candidate bytes",
            "lib/vm/approved.py": b"approved installed helper",
        }
        files = {"lab-vm": 0o755, "lib/vm/approved.py": 0o644}
        with tempfile.TemporaryDirectory(prefix="install-directory-diagnostic-") as temporary:
            root = pathlib.Path(temporary) / sha
            root.mkdir()
            for relative, payload in payloads.items():
                installed_file = root / relative
                installed_file.parent.mkdir(parents=True, exist_ok=True)
                installed_file.parent.chmod(0o755)
                installed_file.write_bytes(payload)
                installed_file.chmod(files[relative])
            for directory in (root, root / "lib", root / "lib/vm"):
                directory.chmod(0o755)
            rows = [
                {"path": relative,
                 "git_mode": "100755" if files[relative] == 0o755 else "100644",
                 "sha256": hashlib.sha256(payload).hexdigest()}
                for relative, payload in sorted(payloads.items())
            ]
            manifest = {
                "schema_version": 1, "commit_sha": sha, "profile_runtime_api": 2,
                "control_helper_api_min": 3, "control_helper_api_max": 3, "files": rows,
            }
            manifest_path = root / "manifest.json"
            manifest_path.write_text(
                json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n",
                encoding="ascii")
            manifest_path.chmod(0o444)
            real_lstat = os.lstat

            def root_owned_lstat(path, *args, **kwargs):
                info = real_lstat(path, *args, **kwargs)
                path = pathlib.Path(path)
                if path == root or root in path.parents:
                    return SimpleNamespace(
                        st_mode=info.st_mode, st_uid=0, st_gid=0, st_nlink=info.st_nlink)
                return info

            lib_directory = root / "lib"
            lib_directory.chmod(0o755)
            vm_directory = lib_directory / "vm"
            vm_directory.chmod(0o755)
            extra = vm_directory / "__pycache__"
            extra.mkdir(mode=0o755)
            extra.chmod(0o755)
            cache_file = extra / "untracked.cpython-314.pyc"
            cache_file.write_bytes(b"generated bytecode fixture")
            cache_file.chmod(0o644)

            def git_bytes(_repo, *args, max_stdout_bytes=None):
                relative = args[-1].split(":", 1)[1]
                return SimpleNamespace(returncode=0, stdout=payloads[relative])

            with (mock.patch.object(acceptance, "install_path", return_value=root),
                  mock.patch.object(acceptance, "check_directory_chain"),
                  mock.patch.object(acceptance, "git", side_effect=git_bytes),
                  mock.patch.object(acceptance.os, "lstat", side_effect=root_owned_lstat)):
                with self.assertRaises(acceptance.GateError) as refused:
                    acceptance.verify_install(ROOT, sha, files=files)

        diagnostic = str(refused.exception)
        self.assertIn("path='" + str(root / "lib/vm/__pycache__") + "'", diagnostic)
        self.assertIn("relative='lib/vm/__pycache__'", diagnostic)
        self.assertIn("observed[type=drwxr-xr-x uid=0 gid=0 mode=0755 nlink=2]", diagnostic)
        self.assertIn("expected[absent from exact directory inventory]", diagnostic)
        self.assertNotIn("untracked.cpython-314.pyc", diagnostic)

    def test_runtime_archive_is_exact_for_an_available_non_head_commit(self):
        # Keep this regression independent of the checkout's own history (and
        # in particular of a shallow clone's parent availability). Commit a
        # complete representative runtime, then a distinct tip commit.
        with tempfile.TemporaryDirectory(prefix="owner-runtime-archive-history-") as temporary:
            repo = pathlib.Path(temporary) / "repo"
            repo.mkdir()
            env = acceptance.clean_env()
            subprocess.run([acceptance.GIT, "-C", str(repo), "init", "--quiet"],
                           check=True, stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
            for relative, mode in acceptance.INSTALL_FILES.items():
                destination = repo / relative
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes((ROOT / relative).read_bytes())
                destination.chmod(mode)

            def commit(message: str) -> str:
                subprocess.run([acceptance.GIT, "-C", str(repo), "add", "--all"],
                               check=True, stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
                subprocess.run([
                    acceptance.GIT, "-C", str(repo), "-c", "user.name=Archive Fixture",
                    "-c", "user.email=archive-fixture@example.invalid",
                    "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", message,
                ], check=True, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE, env=env)
                return subprocess.run(
                    [acceptance.GIT, "-C", str(repo), "rev-parse", "--verify", "HEAD^{commit}"],
                    check=True, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE, env=env).stdout.decode("ascii").strip()

            candidate_sha = commit("first complete runtime")
            tip_file = repo / "lab-vm"
            tip_file.write_bytes(tip_file.read_bytes() + b"\n# second history fixture commit\n")
            tip_file.chmod(acceptance.INSTALL_FILES["lab-vm"])
            head_sha = commit("second history fixture commit")
            self.assertNotEqual(candidate_sha, head_sha)
            self.assertEqual(acceptance.git(repo, "rev-list", "--count", "HEAD").stdout.strip(),
                             b"2")

            files = acceptance.candidate_runtime_commit(repo, candidate_sha)
            payload = acceptance.runtime_archive_from_git(repo, candidate_sha)
            with tarfile.open(fileobj=io.BytesIO(payload), mode="r:") as archive:
                members = {member.name.rstrip("/"): member for member in archive.getmembers()}
                expected = set(files) | acceptance._runtime_directories(files)
                self.assertEqual(set(members), expected)
                for relative in files:
                    extracted = archive.extractfile(members[relative])
                    self.assertIsNotNone(extracted)
                    committed = acceptance.git(repo, "show", f"{candidate_sha}:{relative}")
                    self.assertEqual(committed.returncode, 0, relative)
                    self.assertEqual(extracted.read(), committed.stdout, relative)
            self.assertNotIn(".github", members)
            self.assertNotIn("tests", members)

    def test_default_operation_is_read_only_preflight_and_reports_blocked_install(self):
        with tempfile.TemporaryDirectory() as temporary:
            parent = pathlib.Path(temporary)
            report_dir = parent / "attempt"
            report_dir.mkdir(mode=0o700)
            with (
                mock.patch.object(acceptance.pathlib.Path, "resolve", autospec=True,
                                  side_effect=lambda path, *a, **kw: pathlib.Path(path)),
                mock.patch.object(acceptance, "new_report_dir", return_value=report_dir),
                mock.patch.object(acceptance, "candidate_commit"),
                mock.patch.object(acceptance, "install_path", return_value=parent / "missing-install"),
                mock.patch.object(acceptance, "install_candidate") as install,
                mock.patch.object(acceptance, "installed_preflight") as preflight,
                contextlib.redirect_stdout(io.StringIO()),
            ):
                result = acceptance.main(["--sha", "a" * 40])
            install.assert_not_called()
            preflight.assert_not_called()
            self.assertEqual(result, 3)
            report = json.loads((report_dir / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "BLOCKED")
            self.assertEqual(report["gates"]["candidate"], "PASS")
            self.assertEqual(report["gates"]["preflight"], "BLOCKED")
            self.assertEqual(report["gates"]["install"], "NOT_RUN")
            self.assertEqual(report["gates"]["run"], "NOT_RUN")

    def test_each_report_directory_and_report_file_is_exclusive(self):
        with tempfile.TemporaryDirectory() as temporary:
            parent = pathlib.Path(temporary)
            first = acceptance.new_report_dir(parent)
            second = acceptance.new_report_dir(parent)
            self.assertNotEqual(first, second)
            self.assertEqual(stat.S_IMODE(os.lstat(first).st_mode), 0o700)
            data = acceptance.report_template("a" * 40, "preflight", first)
            acceptance.save_report(first, data)
            report = first / "report.json"
            self.assertEqual(stat.S_IMODE(os.lstat(report).st_mode), 0o600)
            self.assertEqual(json.loads(report.read_text())["status"], "IN_PROGRESS")
            with self.assertRaises(FileExistsError):
                acceptance.save_report(first, data)
            self.assertNotIn("authorization_url", report.read_text())

    def test_storage_proof_bounds_attempt_to_capacity_plus_one_and_cleans_only_own_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = pathlib.Path(temporary)
            os.chmod(workspace, 0o700)
            real_fdopen = os.fdopen

            class FullFilesystem:
                def __init__(self, stream):
                    self.stream = stream
                    self.written = 0
                    self.attempts = []

                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    self.stream.close()

                def write(self, data):
                    self.attempts.append(len(data))
                    if self.written + len(data) > 8:
                        raise OSError(28, "No space left on device")
                    count = self.stream.write(data)
                    self.written += count
                    return count

            writers = []
            anonymous_files = []

            def fdopen(*args, **kwargs):
                writer = FullFilesystem(real_fdopen(*args, **kwargs))
                writers.append(writer)
                return writer

            usage = SimpleNamespace(f_blocks=8, f_frsize=1)
            with (
                mock.patch.object(acceptance, "WORKSPACE_PROOF_BYTES", 8),
                mock.patch.object(acceptance, "open_anonymous_probe", side_effect=lambda directory: (
                    anonymous_files.append(tempfile.TemporaryFile(dir=directory))
                    or os.dup(anonymous_files[-1].fileno())
                )),
                mock.patch.object(acceptance, "mount_facts", return_value=(
                    "tmpfs", {"nosuid", "nodev", "noexec"},
                    {"mode=700", f"uid={os.getuid()}", f"gid={os.getgid()}", "size=8k"},
                )),
                mock.patch.object(acceptance.os, "statvfs", return_value=usage),
                mock.patch.object(acceptance.os, "fdopen", side_effect=fdopen),
                contextlib.redirect_stdout(io.StringIO()) as output,
            ):
                acceptance.storage_proof(str(workspace))

            self.assertEqual(output.getvalue(), "ENOSPC_CONFIRMED after 67108864 bytes; 67108865 bytes attempted at most\n")
            self.assertEqual(writers[0].written, 8)
            self.assertEqual(writers[0].attempts, [8, 1])
            self.assertEqual(list(workspace.iterdir()), [])
            for anonymous in anonymous_files:
                anonymous.close()

    def test_storage_proof_refuses_non_tmpfs_and_never_fills_it(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = pathlib.Path(temporary)
            os.chmod(workspace, 0o700)
            usage = SimpleNamespace(f_blocks=64 * 1024 * 1024, f_frsize=1)
            with (
                mock.patch.object(acceptance, "mount_facts", return_value=("ext4", set(), set())),
                mock.patch.object(acceptance.os, "statvfs", return_value=usage),
            ):
                with self.assertRaises(acceptance.GateError):
                    acceptance.storage_proof(str(workspace))
            self.assertEqual(list(workspace.iterdir()), [])

    def test_smoke_runs_without_tty_and_inherits_standard_streams(self):
        class NotTTY(io.StringIO):
            def isatty(self):
                return False

        sha = "b" * 40
        root = pathlib.Path("/protected/install")
        data = acceptance.report_template(sha, "run", pathlib.Path("/private/report"))
        state = pathlib.Path("/private/state")
        with (
            mock.patch.object(acceptance.sys, "stdin", NotTTY()),
            mock.patch.object(acceptance.sys, "stdout", NotTTY()),
            mock.patch.object(acceptance, "verify_workspace_mount", return_value=pathlib.Path("/workspace")),
            mock.patch.object(acceptance.pathlib.Path, "iterdir", return_value=iter(())),
            mock.patch.object(acceptance, "state_root", return_value=state),
            mock.patch.object(acceptance, "list_runs", return_value={"20261109T154005Z-" + "a" * 32}),
            mock.patch.object(acceptance, "inspect_cleanup", return_value={"status": "PASS"}),
            mock.patch.object(acceptance.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)) as run,
        ):
            acceptance.run_smoke(root, "/workspace", "openai/model", set(), data, debug=True)
        args, kwargs = run.call_args
        self.assertEqual(args[0], [str(root / "lab-vm"), "smoke", "--debug", "--workspace", "/workspace", "--model", "openai/model"])
        self.assertIsNone(kwargs["stdin"])
        self.assertIsNone(kwargs["stdout"])
        self.assertIsNone(kwargs["stderr"])
        self.assertEqual(data["gates"]["run"], "PASS")
        self.assertEqual(data["gates"]["cleanup"], "PASS")

    def test_clean_env_preserves_only_validated_owner_session_bus(self):
        uid = 12345
        runtime = pathlib.Path(f"/run/user/{uid}")
        bus = runtime / "bus"

        def fake_stat(path, *args, **kwargs):
            if path == runtime:
                return SimpleNamespace(st_uid=uid, st_mode=stat.S_IFDIR | 0o700)
            if path == bus:
                return SimpleNamespace(st_uid=uid, st_mode=stat.S_IFSOCK | 0o600)
            raise FileNotFoundError

        with mock.patch.object(acceptance.os, "getuid", return_value=uid), \
                mock.patch.object(pathlib.Path, "stat", fake_stat):
            env = acceptance.clean_env(desktop_session=True)
            ordinary_env = acceptance.clean_env()
        self.assertEqual(env["XDG_RUNTIME_DIR"], str(runtime))
        self.assertEqual(env["DBUS_SESSION_BUS_ADDRESS"], f"unix:path={bus}")
        self.assertNotIn("XDG_RUNTIME_DIR", ordinary_env)
        self.assertNotIn("DBUS_SESSION_BUS_ADDRESS", ordinary_env)
        self.assertNotIn("DISPLAY", env)
        self.assertNotIn("WAYLAND_DISPLAY", env)

    def test_clean_env_preserves_only_validated_x11_and_wayland_clipboard_endpoints(self):
        with tempfile.TemporaryDirectory() as directory:
            authority = pathlib.Path(directory) / "Xauthority"
            authority.write_bytes(b"private cookie material")
            authority.chmod(0o600)
            uid = os.getuid()
            with mock.patch.dict(os.environ, {
                    "DISPLAY": ":0", "WAYLAND_DISPLAY": "wayland-0",
                    "XAUTHORITY": str(authority), "XDG_SESSION_TYPE": "x11"}, clear=False):
                real_lstat = os.lstat

                def fake_lstat(path, *args, **kwargs):
                    if pathlib.Path(path) == pathlib.Path(f"/run/user/{uid}/wayland-0"):
                        return SimpleNamespace(st_mode=stat.S_IFSOCK | 0o600, st_uid=uid)
                    return real_lstat(path, *args, **kwargs)

                with mock.patch.object(acceptance.os, "lstat", fake_lstat):
                    env = acceptance.clean_env(desktop_session=True)
            self.assertEqual(env.get("DISPLAY"), ":0")
            self.assertEqual(env.get("WAYLAND_DISPLAY"), "wayland-0")
            self.assertEqual(env.get("XAUTHORITY"), str(authority))
            self.assertNotIn("XDG_SESSION_TYPE", env)
            self.assertEqual(authority.stat().st_uid, uid)

    def test_nonzero_smoke_is_blocked_and_never_claims_cleanup(self):
        class TTY(io.StringIO):
            def isatty(self):
                return True

        run_id = "20261109T154005Z-" + "c" * 32
        data = acceptance.report_template("c" * 40, "run", pathlib.Path("/private/report"))
        with (
            mock.patch.object(acceptance.sys, "stdin", TTY()),
            mock.patch.object(acceptance.sys, "stdout", TTY()),
            mock.patch.object(acceptance, "verify_workspace_mount", return_value=pathlib.Path("/workspace")),
            mock.patch.object(acceptance.pathlib.Path, "iterdir", return_value=iter(())),
            mock.patch.object(acceptance, "state_root", return_value=pathlib.Path("/private/state")),
            mock.patch.object(acceptance, "list_runs", return_value={run_id}),
            mock.patch.object(acceptance.subprocess, "run", return_value=subprocess.CompletedProcess([], 1)),
        ):
            with self.assertRaises(acceptance.GateError):
                acceptance.run_smoke(pathlib.Path("/protected/install"), "/workspace", "openai/model", set(), data)
        self.assertEqual(data["gates"]["run"], "BLOCKED")
        self.assertEqual(data["gates"]["cleanup"], "NOT_RUN")
        self.assertEqual(data["evidence"]["smoke_exit_code"], 1)

    def test_retained_stale_pid_is_never_authority_and_historical_files_are_not_removed(self):
        with tempfile.TemporaryDirectory() as temporary:
            run_id = "20261109T154005Z-" + "d" * 32
            run_dir = pathlib.Path(temporary) / run_id
            run_dir.mkdir(mode=0o700)
            for name in ("qemu.log", "virtiofsd.log", "proxy.log"):
                (run_dir / name).touch(mode=0o600)
            (run_dir / "virtiofs.socket-path").write_text("/run/user/1000/lmv3-test/virtiofs.sock\n", encoding="utf-8")
            os.chmod(run_dir / "virtiofs.socket-path", 0o600)
            child = subprocess.Popen(["/usr/bin/sleep", "30"])
            with mock.patch.object(acceptance, "state_root", return_value=pathlib.Path(temporary)), \
                     mock.patch.object(acceptance, "verify_user_directory_chain"), \
                     mock.patch.object(acceptance, "inspect_virtiofs_artifacts", return_value={
                         "socket_present": True, "pid_present": True, "runtime_directory": "present"
                     }):
                result = acceptance.inspect_cleanup("e" * 40, run_id, pathlib.Path("/protected/install"))
            self.assertEqual(result["status"], "PASS")
            self.assertTrue((run_dir / "virtiofs.socket-path").exists())
            self.assertTrue(any("PID artifact" in artifact for artifact in result["residual_artifacts"]))
            self.assertIsNone(child.poll())
            child.terminate()
            child.wait(timeout=5)

    def test_qemu_debug_stop_is_not_an_allowed_retained_acceptance_artifact(self):
        with tempfile.TemporaryDirectory() as temporary:
            run_id = "20261109T154005Z-" + "f" * 32
            run_dir = pathlib.Path(temporary) / run_id
            run_dir.mkdir(mode=0o700)
            for name in ("qemu.log", "virtiofsd.log", "proxy.log", "virtiofs.socket-path"):
                (run_dir / name).touch(mode=0o600)
            (run_dir / "qemu.debug-stop").touch(mode=0o600)
            with mock.patch.object(acceptance, "state_root", return_value=pathlib.Path(temporary)), \
                    mock.patch.object(acceptance, "verify_user_directory_chain"):
                with self.assertRaisesRegex(acceptance.GateError, "unexpected retained artifacts"):
                    acceptance.inspect_cleanup("a" * 40, run_id, pathlib.Path("/protected/install"))

    def test_live_socket_listener_blocks_readonly_cleanup_verification(self):
        with tempfile.TemporaryDirectory() as temporary:
            run_id = "20261109T154005Z-" + "e" * 32
            run_dir = pathlib.Path(temporary) / run_id
            run_dir.mkdir(mode=0o700)
            for name in ("qemu.log", "virtiofsd.log", "proxy.log"):
                (run_dir / name).touch(mode=0o600)
            (run_dir / "virtiofs.socket-path").touch(mode=0o600)
            with mock.patch.object(acceptance, "state_root", return_value=pathlib.Path(temporary)), \
                    mock.patch.object(acceptance, "verify_user_directory_chain"), \
                    mock.patch.object(acceptance, "inspect_virtiofs_artifacts", side_effect=acceptance.GateError("BLOCKED", "listener remains")):
                with self.assertRaises(acceptance.GateError):
                    acceptance.inspect_cleanup("f" * 40, run_id, pathlib.Path("/protected/install"))

    def test_early_startup_without_qemu_log_is_not_cleanup_acceptance(self):
        with tempfile.TemporaryDirectory() as temporary:
            run_id = "20261109T154005Z-" + "1" * 32
            run_dir = pathlib.Path(temporary) / run_id
            run_dir.mkdir(mode=0o700)
            for name in ("virtiofsd.log", "proxy.log", "virtiofs.socket-path"):
                (run_dir / name).touch(mode=0o600)
            with mock.patch.object(acceptance, "state_root", return_value=pathlib.Path(temporary)), \
                    mock.patch.object(acceptance, "verify_user_directory_chain"):
                with self.assertRaisesRegex(acceptance.GateError, "early startup failure"):
                    acceptance.inspect_cleanup("1" * 40, run_id, pathlib.Path("/protected/install"))

    def test_cleanup_report_requires_completed_run_and_cleanup_gates(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            report_dir = root / "report"
            report_dir.mkdir(mode=0o700)
            report = report_dir / "report.json"
            data = acceptance.report_template("2" * 40, "run", report_dir)
            data["evidence"]["vm_run_id"] = "20261109T154005Z-" + "2" * 32
            data["gates"]["run"] = "BLOCKED"
            data["gates"]["cleanup"] = "NOT_RUN"
            report.write_text(json.dumps(data), encoding="utf-8")
            os.chmod(report, 0o600)
            with mock.patch.object(acceptance, "runtime_dir", return_value=root):
                with self.assertRaisesRegex(acceptance.GateError, "early startup failure"):
                    acceptance.verify_cleanup_report("2" * 40, data["evidence"]["vm_run_id"])

    def test_successful_verify_cleanup_reports_overall_pass(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            report_dir = root / "report"
            run_id = "20261109T154005Z-" + "3" * 32

            def allocate_report_dir():
                report_dir.mkdir(mode=0o700)
                return report_dir

            with (
                mock.patch.object(acceptance, "new_report_dir", side_effect=allocate_report_dir),
                mock.patch.object(acceptance, "candidate_commit"),
                mock.patch.object(acceptance, "verify_cleanup_report"),
                mock.patch.object(acceptance, "verify_install", return_value=root / "install"),
                mock.patch.object(acceptance, "inspect_cleanup", return_value={"status": "PASS"}),
                contextlib.redirect_stdout(io.StringIO()) as output,
            ):
                result = acceptance.main([
                    "--verify-cleanup", "--sha", "3" * 40,
                    "--repo", str(ROOT), "--run-id", run_id,
                ])
            self.assertEqual(result, 0)
            self.assertIn("OVERALL: PASS", output.getvalue())
            final_report = json.loads((report_dir / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(final_report["status"], "PASS")
            self.assertEqual(final_report["gates"]["cleanup"], "PASS")

    def test_proc_unix_listener_path_preserves_repeated_spaces(self):
        import socket
        helper_loader = importlib.machinery.SourceFileLoader(
            "virtiofs_socket_helper", str(ROOT / "lib/vm/virtiofs-socket.py")
        )
        helper_spec = importlib.util.spec_from_loader(helper_loader.name, helper_loader)
        helper = importlib.util.module_from_spec(helper_spec)
        helper_loader.exec_module(helper)
        with tempfile.TemporaryDirectory(prefix="vm owner  ") as temporary:
            path = pathlib.Path(temporary) / "virtiofs  socket.sock"
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                listener.bind(str(path))
                self.assertTrue(helper._listener_present(str(path)))
            finally:
                listener.close()

    def test_cleanup_verification_blocks_unexpected_retained_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            run_id = "20261109T154005Z-" + "f" * 32
            run_dir = pathlib.Path(temporary) / run_id
            run_dir.mkdir(mode=0o700)
            for name in ("qemu.log", "virtiofsd.log", "proxy.log"):
                (run_dir / name).touch(mode=0o600)
            (run_dir / "virtiofs.socket-path").touch(mode=0o600)
            (run_dir / "oauth-url.txt").write_text("unexpected", encoding="utf-8")
            with mock.patch.object(acceptance, "state_root", return_value=pathlib.Path(temporary)), \
                    mock.patch.object(acceptance, "verify_user_directory_chain"):
                with self.assertRaises(acceptance.GateError):
                    acceptance.inspect_cleanup("a" * 40, run_id, pathlib.Path("/protected/install"))
            self.assertTrue((run_dir / "oauth-url.txt").exists())


if __name__ == "__main__":
    unittest.main()

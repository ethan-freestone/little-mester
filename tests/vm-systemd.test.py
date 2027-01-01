#!/usr/bin/env python3
"""Non-host policy, CLI and QMP protocol tests for the systemd VM slice."""

from __future__ import annotations

import base64
import contextlib
import datetime
import errno
import fcntl
import hashlib
import importlib.machinery
import importlib.util
import inspect
import io
import json
import os
import pathlib
import pwd
import pty
import re
import select
import shlex
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import termios
import textwrap
import time
import unittest
import uuid
from types import SimpleNamespace
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent


def load(name: str, path: pathlib.Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


vm = load("system_vm", ROOT / "lib/vm/system-vm.py")
owner = load("vm_owner_acceptance", ROOT / "tools/vm-owner-acceptance")
system_installer = load("vm_system_install", ROOT / "tools/vm-system-install")
contract = load("parent_session_contract", ROOT / "lib/vm/parent-session-contract.py")
gnu_timeout_fixture = load(
    "gnu_timeout_fixture", ROOT / "tests/fixtures/gnu-timeout-package.py")
gnu_timeout_contract = load(
    "gnu_timeout_contract", ROOT / "lib/vm/gnu-timeout-contract.py")
bootstrap = load("guest_bootstrap", ROOT / "lib/vm/guest-bootstrap.py")
acceptance = load("system_acceptance", ROOT / "lib/vm/system-acceptance.py")
host_metrics_contract = load(
    "host_metrics_contract", ROOT / "lib/vm/host-metrics-contract.py")


def cloud_init_result(status, *, return_code=0, extended_status=None,
                      errors=None, recoverable_errors=None):
    return return_code, json.dumps({
        "status": status,
        "extended_status": status if extended_status is None else extended_status,
        "errors": [] if errors is None else errors,
        "recoverable_errors": {} if recoverable_errors is None else recoverable_errors,
    }).encode()


TEST_PROFILE_SSH_OPTIONS = {
    "tty": False,
    "ssh_port": 22226,
    "identity_file": pathlib.Path("/run/user/1000/profile-key"),
    "known_hosts": pathlib.Path("/run/user/1000/profile-known-hosts"),
    "expected_identity_uid": os.getuid(),
    "runtime_directory": pathlib.Path("/run/user/1000/profile-runtime"),
    "expected_runtime_uid": os.getuid(),
}
TEST_PROFILE_COMMAND_OPTIONS = {
    key: value for key, value in TEST_PROFILE_SSH_OPTIONS.items() if key != "tty"
}


class SystemdPolicyTests(unittest.TestCase):
    def test_metrics_ready_requires_a_live_private_unix_endpoint(self):
        with tempfile.TemporaryDirectory(prefix="metrics-ready-") as temporary:
            path = pathlib.Path(temporary) / "metrics.sock"
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            listener.bind(str(path))
            listener.listen(1)
            instance = SimpleNamespace(
                vm_user="metrics-test", metrics_socket=path)
            service = SimpleNamespace(pw_uid=1234, pw_gid=1235)
            try:
                with (mock.patch.object(vm.pwd, "getpwnam", return_value=service),
                      mock.patch.object(vm.os, "geteuid", return_value=service.pw_uid),
                      mock.patch.object(vm.os, "getegid", return_value=service.pw_gid),
                      mock.patch.object(vm, "_validate_metrics_socket") as validate):
                    vm.metrics_ready(instance, timeout_seconds=1)
                validate.assert_called_once_with(
                    path, service_uid=service.pw_uid, service_gid=service.pw_gid)
            finally:
                listener.close()

    def test_metrics_ready_refuses_wrong_service_identity_or_socket_metadata(self):
        instance = SimpleNamespace(vm_user="metrics-test",
                                   metrics_socket=pathlib.Path("/missing/metrics.sock"))
        service = SimpleNamespace(pw_uid=1234, pw_gid=1235)
        with (mock.patch.object(vm.pwd, "getpwnam", return_value=service),
              mock.patch.object(vm.os, "geteuid", return_value=service.pw_uid + 1),
              mock.patch.object(vm.os, "getegid", return_value=service.pw_gid),
              self.assertRaisesRegex(vm.Refused, "must run as its service identity")):
            vm.metrics_ready(instance)
        with (mock.patch.object(vm.pwd, "getpwnam", return_value=service),
              mock.patch.object(vm.os, "geteuid", return_value=service.pw_uid),
              mock.patch.object(vm.os, "getegid", return_value=service.pw_gid),
              mock.patch.object(vm, "_validate_metrics_socket",
                                side_effect=vm.Refused("metrics socket identity is unsafe")),
              self.assertRaisesRegex(vm.Refused, "identity is unsafe")):
            vm.metrics_ready(instance)

    def test_metrics_readiness_refusal_retains_bounded_socket_metadata(self):
        path = pathlib.Path("/unused/private-metrics.sock")
        service = SimpleNamespace(pw_uid=os.geteuid(), pw_gid=os.getegid())
        unsafe = SimpleNamespace(st_mode=stat.S_IFSOCK | 0o700,
                                 st_uid=service.pw_uid, st_gid=service.pw_gid,
                                 st_nlink=1)
        with mock.patch.object(vm.os, "lstat", return_value=unsafe):
            with self.assertRaises(vm.Refused) as raised:
                vm._validate_metrics_socket(
                    path, service_uid=service.pw_uid, service_gid=service.pw_gid)
        self.assertIn("type=socket", str(raised.exception))
        self.assertIn(f"uid={service.pw_uid}", str(raised.exception))
        self.assertIn(f"gid={service.pw_gid}", str(raised.exception))
        self.assertIn("mode=0700 nlink=1", str(raised.exception))

        instance = SimpleNamespace(vm_user="metrics-test", metrics_socket=path)
        with (mock.patch.object(vm.pwd, "getpwnam", return_value=service),
              mock.patch.object(vm.time, "sleep"),
              self.assertRaisesRegex(vm.Refused, "type=missing.*nlink=-")):
            vm.metrics_ready(instance, timeout_seconds=0.01)

    def test_profile_metrics_ready_can_use_the_fixed_root_helper_for_private_metadata(self):
        owner = pwd.getpwuid(os.getuid())
        with tempfile.TemporaryDirectory(prefix="metrics-root-ready-") as temporary:
            path = pathlib.Path(temporary) / "metrics.sock"
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            listener.bind(str(path))
            listener.listen(1)
            os.chmod(path, 0o600)
            instance = SimpleNamespace(kind="profile", vm_user=owner.pw_name,
                                       metrics_socket=path)
            try:
                with mock.patch.object(vm.os, "geteuid", return_value=0), \
                     mock.patch.object(vm.pwd, "getpwnam", return_value=owner), \
                     mock.patch.object(vm, "_validate_metrics_socket") as validate:
                    vm.metrics_ready(instance, root_inspection=True)
                validate.assert_called_once_with(
                    path, service_uid=owner.pw_uid, service_gid=owner.pw_gid)
            finally:
                listener.close()

    def test_root_metrics_inspection_is_not_a_general_identity_bypass(self):
        owner = pwd.getpwuid(os.getuid())
        instance = SimpleNamespace(kind="untrusted", vm_user=owner.pw_name,
                                   metrics_socket=pathlib.Path("/unused/metrics.sock"))
        with (mock.patch.object(vm.os, "geteuid", return_value=0),
              mock.patch.object(vm.pwd, "getpwnam", return_value=owner),
              self.assertRaisesRegex(vm.Refused, "restricted to the profile readiness helper")):
            vm.metrics_ready(instance, root_inspection=True)
        profile = SimpleNamespace(kind="profile", vm_user=owner.pw_name,
                                  metrics_socket=pathlib.Path("/unused/metrics.sock"))
        with (mock.patch.object(vm.os, "geteuid", return_value=owner.pw_uid),
              mock.patch.object(vm.pwd, "getpwnam", return_value=owner),
              self.assertRaisesRegex(vm.Refused, "restricted to the profile readiness helper")):
            vm.metrics_ready(profile, root_inspection=True)


    def test_system_installer_discovers_root_from_protected_installed_location(self):
        for prefix in (pathlib.Path("/opt/little-mester"),
                       pathlib.Path("/srv/little-mester-ci")):
            with self.subTest(prefix=prefix):
                root = prefix / "v3" / ("a" * 40)
                entry = root / "tools/vm-system-install"

                def safe_lstat(path):
                    if pathlib.Path(path) == entry:
                        return type("Info", (), {
                            "st_mode": stat.S_IFREG | 0o755, "st_uid": 0,
                        })()
                    return type("Info", (), {
                        "st_mode": stat.S_IFDIR | 0o755, "st_uid": 0,
                    })()

                with mock.patch.object(system_installer, "__file__", str(entry)), \
                     mock.patch.object(system_installer.os, "lstat", side_effect=safe_lstat):
                    self.assertEqual(system_installer.source_root(), root)

    def test_system_installer_refuses_unsafe_alternate_prefix_ancestry(self):
        prefix = pathlib.Path("/srv/little-mester-ci")
        root = prefix / "v3" / ("b" * 40)
        entry = root / "tools/vm-system-install"

        def unsafe_lstat(path):
            path = pathlib.Path(path)
            if path == prefix:
                return type("Info", (), {
                    "st_mode": stat.S_IFDIR | 0o777, "st_uid": 0,
                })()
            if path == entry:
                return type("Info", (), {
                    "st_mode": stat.S_IFREG | 0o755, "st_uid": 0,
                })()
            return type("Info", (), {
                "st_mode": stat.S_IFDIR | 0o755, "st_uid": 0,
            })()

        with mock.patch.object(system_installer, "__file__", str(entry)), \
             mock.patch.object(system_installer.os, "lstat", side_effect=unsafe_lstat), \
             self.assertRaisesRegex(RuntimeError, "ancestry must be root-owned"):
            system_installer.source_root()


    def test_update_gate_verifies_effective_locked_execstart_and_guard(self):
        unit = "little-mester-vm.service"
        layout = system_installer._profile_control_layout(None)
        values = {
            "DropInPaths": (
                f"{layout.systemd_unit_directory}/{unit}.d/90-code-update-guard.conf"),
            "ExecStartPre": (
                "{ path=/usr/bin/flock ; argv[]=/usr/bin/flock --shared --nonblock "
                "/etc/little-mester-vm/code-update.lock /usr/bin/true ; "
                "ignore_errors=no ; start_time=[n/a] }"),
        }

        def show(command, **_kwargs):
            property_name = next(arg.split("=", 1)[1] for arg in command
                                 if arg.startswith("--property="))
            return subprocess.CompletedProcess(command, 0, stdout=values[property_name], stderr="")

        with mock.patch.object(system_installer.subprocess, "run", side_effect=show) as run, \
              mock.patch.object(system_installer, "_profile_control_guard_installed",
                                return_value=False), \
              mock.patch.object(system_installer, "_effective_maintenance_condition_state",
                                return_value="present") as condition:
            system_installer._verify_effective_unit_guard(
                unit, layout=layout, profile_guard_installed=False)
            condition.assert_called_once_with(unit, system_units=system_installer.SYSTEM_UNITS)
            self.assertFalse(any("ConditionPathExists" in argument
                                 for call in run.call_args_list for argument in call.args[0]))

            # The signed profile-exclusion drop-in appends its admission check
            # after the shared maintenance lock; both are collision barriers.
            guard_path = dict(layout.guard_targets)[unit]
            values["DropInPaths"] += f" {guard_path}"
            values["ExecStartPre"] += (
                " ; { path=/usr/bin/python3 ; argv[]=/usr/bin/python3 -I "
                "/usr/libexec/little-mester-vm/profile-control singleton-start-guard ; "
                "ignore_errors=no ; start_time=[n/a] }")
            system_installer._verify_effective_unit_guard(
                unit, layout=layout, profile_guard_installed=True)

            values["ExecStartPre"] = ""
            with self.assertRaisesRegex(RuntimeError, "effective start-lock command list"):
                system_installer._verify_effective_unit_guard(
                    unit, layout=layout, profile_guard_installed=True)

    def test_installer_uses_shared_system_acceptance_condition_primitive(self):
        unit = "little-mester-vm.service"
        shared = type("Shared", (), {
            "effective_maintenance_condition": mock.Mock(return_value="present")})()
        with mock.patch.object(system_installer, "_SYSTEM_ACCEPTANCE_MODULE", shared):
            self.assertEqual(system_installer._effective_maintenance_condition_state(unit),
                             "present")
        shared.effective_maintenance_condition.assert_called_once_with(unit)
        with mock.patch.object(system_installer, "_SYSTEM_ACCEPTANCE_MODULE", shared), \
             self.assertRaisesRegex(RuntimeError, "unknown fixed unit"):
            system_installer._effective_maintenance_condition_state("untrusted.service")

    def test_installer_loads_the_shared_condition_primitive_from_its_pinned_source_tree(self):
        with mock.patch.object(system_installer, "_SYSTEM_ACCEPTANCE_MODULE", None):
            shared = system_installer._system_acceptance_module()
        expected = ROOT / "lib/vm/system-acceptance.py"
        self.assertEqual(pathlib.Path(shared.__file__).resolve(), expected.resolve())
        self.assertTrue(callable(shared.effective_maintenance_condition))

    def test_signed_installer_entrypoint_prevents_bytecode_for_shared_acceptance_loader(self):
        with tempfile.TemporaryDirectory(prefix="vm-installer-bytecode-") as temporary:
            root = pathlib.Path(temporary) / "candidate"
            for relative in ("tools/vm-system-install", "lib/vm/system-acceptance.py",
                             "lib/vm/vm-stage-reporting.py", "lib/vm/tui-acceptance.py"):
                source = ROOT / relative
                destination = root / relative
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, destination)
                destination.chmod(stat.S_IMODE(source.stat().st_mode))

            probe = textwrap.dedent('''\
                import importlib.machinery, importlib.util, os, pathlib, sys, types

                root = pathlib.Path(sys.argv[1])
                entry = root / "tools/vm-system-install"
                loader = importlib.machinery.SourceFileLoader(
                    "vm_system_install_bytecode_probe", str(entry))
                # Importing the entrypoint as a fixture would otherwise cache
                # its own bytecode before its main() guard runs.
                loader.set_data = lambda *_args, **_kwargs: None
                spec = importlib.util.spec_from_loader(loader.name, loader)
                assert spec is not None
                namespace = importlib.util.module_from_spec(spec)
                sys.modules[loader.name] = namespace
                loader.exec_module(namespace)
                assert not sys.dont_write_bytecode, "-I unexpectedly disabled bytecode writes"
                namespace.source_root = lambda: root
                namespace.verify_source = lambda _root: None
                namespace.refuse = lambda _message: None
                namespace.pwd.getpwnam = lambda _name: types.SimpleNamespace(pw_uid=1)

                def exercise_signed_loader(*_args, **_kwargs):
                    namespace._system_acceptance_module()

                namespace.install_profile_control = exercise_signed_loader
                os.environ["SUDO_USER"] = "fixture-owner"
                sys.argv = [str(entry), "--install-profile-control", "--bundle", "/dev/null",
                            "--signature", "/dev/null"]
                assert namespace.main() == 0
                assert sys.dont_write_bytecode
                loaded = namespace._SYSTEM_ACCEPTANCE_MODULE
                assert pathlib.Path(loaded.__file__).resolve() == (
                    root / "lib/vm/system-acceptance.py").resolve()
                assert not list(root.rglob("*.pyc")), "pinned installer source gained bytecode"
            ''')
            result = subprocess.run(
                [sys.executable, "-I", "-c", probe, str(root)],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(any(root.rglob("__pycache__")))

    def test_direct_singleton_runtime_entrypoint_prevents_helper_bytecode(self):
        with tempfile.TemporaryDirectory(prefix="system-vm-bytecode-") as temporary:
            runtime = pathlib.Path(temporary) / "lib/vm"
            runtime.mkdir(parents=True)
            for name in ("system-vm.py", "vm-instance.py", "vm-stage-reporting.py",
                         "vm-code-lock.py", "cloud-init-status.py"):
                source = ROOT / "lib/vm" / name
                destination = runtime / name
                shutil.copyfile(source, destination)
                destination.chmod(stat.S_IMODE(source.stat().st_mode))
            result = subprocess.run(
                [sys.executable, "-I", str(runtime / "system-vm.py"), "--help"],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(any(runtime.rglob("__pycache__")))

    def test_workspace_services_host_preflight_does_not_require_kvm(self):
        script = textwrap.dedent(f"""\
            set -euo pipefail
            VM_HOST_SCRIPT_ROOT={shlex.quote(str(ROOT))}
            source "$VM_HOST_SCRIPT_ROOT/lib/vm/host-launcher.sh"
            vm_host_require_kvm() {{ printf 'KVM_CHECK_CALLED\\n'; return 1; }}
            vm_host_require_commands() {{ printf 'VM_COMMANDS_CHECK_CALLED\\n'; return 1; }}
            vm_host_require_workspace_commands() {{ printf 'WORKSPACE_COMMANDS_CHECKED\\n'; return 0; }}
            vm_host_preflight --workspace-services-only
        """)
        result = subprocess.run(["/usr/bin/bash", "-c", script],
                                stdin=subprocess.DEVNULL, capture_output=True, text=True,
                                check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("WORKSPACE_COMMANDS_CHECKED", result.stdout)
        self.assertIn("HOST_WORKSPACE_SERVICES_PREFLIGHT_PASS", result.stdout)
        self.assertNotIn("KVM_CHECK_CALLED", result.stdout)
        self.assertNotIn("VM_COMMANDS_CHECK_CALLED", result.stdout)

    def test_full_host_preflight_still_requires_kvm_before_vm_commands(self):
        script = textwrap.dedent(f"""\
            set -euo pipefail
            VM_HOST_SCRIPT_ROOT={shlex.quote(str(ROOT))}
            source "$VM_HOST_SCRIPT_ROOT/lib/vm/host-launcher.sh"
            vm_host_require_kvm() {{ printf 'KVM_CHECK_CALLED\\n'; return 1; }}
            vm_host_require_commands() {{ printf 'VM_COMMANDS_CHECK_CALLED\\n'; return 0; }}
            vm_host_preflight
        """)
        result = subprocess.run(["/usr/bin/bash", "-c", script],
                                stdin=subprocess.DEVNULL, capture_output=True, text=True,
                                check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("KVM_CHECK_CALLED", result.stdout)
        self.assertNotIn("VM_COMMANDS_CHECK_CALLED", result.stdout)


    def test_profile_control_bootstrap_accepts_only_the_pre_enrolled_trust_key(self):
        with tempfile.TemporaryDirectory(prefix="profile-control-substrate-") as temporary:
            config = pathlib.Path(temporary) / "config"
            config.mkdir(mode=0o750)
            lock = config / "code-update.lock"
            lock.write_bytes(b"")
            lock.chmod(0o660)
            trust_key = config / "profile-control-trust.pem"
            trust_key.write_bytes(b"pre-enrolled public key")
            trust_key.chmod(0o644)
            owner_record = config / "profile-control-owner.json"
            owner_record.write_text("signed transaction owner record", encoding="ascii")
            owner_record.chmod(0o600)
            control_gid = 4321
            directory_info = SimpleNamespace(
                st_mode=stat.S_IFDIR | 0o750, st_uid=0, st_gid=control_gid)
            key_info = SimpleNamespace(
                st_mode=stat.S_IFREG | 0o644, st_uid=0, st_gid=0, st_nlink=1)
            lock_info = SimpleNamespace(
                st_size=0, st_mode=stat.S_IFREG | 0o660, st_nlink=1,
                st_uid=0, st_gid=control_gid)
            real_lstat = os.lstat

            def lstat(path, *args, **kwargs):
                path = pathlib.Path(path)
                if path == config:
                    return directory_info
                if path == trust_key:
                    return key_info
                return real_lstat(path, *args, **kwargs)

            with (mock.patch.object(system_installer, "CODE_UPDATE_LOCK", lock),
                  mock.patch.object(system_installer, "PROFILE_CONTROL_TRUST_KEY", trust_key),
                  mock.patch.object(system_installer, "OWNER_RECORD", owner_record),
                  mock.patch.object(system_installer.os, "lstat", side_effect=lstat),
                  mock.patch.object(system_installer.os, "fstat", return_value=lock_info)):
                system_installer._ensure_profile_control_substrate(control_gid)

            unexpected = config / "foreign.conf"
            unexpected.write_text("preserve me")
            with (mock.patch.object(system_installer, "CODE_UPDATE_LOCK", lock),
                  mock.patch.object(system_installer, "PROFILE_CONTROL_TRUST_KEY", trust_key),
                  mock.patch.object(system_installer, "OWNER_RECORD", owner_record),
                  mock.patch.object(system_installer.os, "lstat", side_effect=lstat),
                  self.assertRaisesRegex(RuntimeError, "unexpected config substrate entries")):
                system_installer._ensure_profile_control_substrate(control_gid)


    def test_shared_qemu_launcher_drops_identity_before_preparation_for_both_instances(self):
        class ExecReached(Exception):
            pass

        current = pwd.getpwuid(os.geteuid())
        kvm_gid, control_gid = 5151, 5150
        profile = SimpleNamespace(kind="profile", vm_user=current.pw_name,
                                  vm_uid=current.pw_uid, vm_gid=current.pw_gid)
        for instance, groups, profile_artifacts in (
                (profile, [kvm_gid], {"disk": {"inode": 1}}),):
            with self.subTest(kind=instance.kind):
                events = []
                descriptor = 52

                def event(name):
                    return lambda *_args: events.append(name)

                def prepare(observed_instance, *, profile_artifacts=None):
                    self.assertIs(observed_instance, instance)
                    self.assertEqual(profile_artifacts, profile_artifacts_expected)
                    events.append("prepare")
                    return ["/usr/bin/qemu-system-x86_64"], (descriptor,)

                profile_artifacts_expected = profile_artifacts
                group_ids = {"kvm": kvm_gid, "lm-vm-control": control_gid}
                with (mock.patch.object(vm.os, "geteuid", return_value=0),
                      mock.patch.object(vm, "_validate_code_lock_fd") as validate_lock,
                      mock.patch.object(vm.pwd, "getpwnam", return_value=current),
                      mock.patch.object(vm.grp, "getgrnam", side_effect=lambda name:
                                        SimpleNamespace(gr_gid=group_ids[name])),
                      mock.patch.object(vm.os, "setgroups", side_effect=event("setgroups")) as setgroups,
                      mock.patch.object(vm.os, "setgid", side_effect=event("setgid")),
                      mock.patch.object(vm.os, "setuid", side_effect=event("setuid")),
                      mock.patch.object(vm, "_set_no_new_privs", side_effect=event("nnp")),
                      mock.patch.object(vm.os, "umask", side_effect=event("umask")) as umask,
                      mock.patch.object(vm, "prepare_qemu_launch", side_effect=prepare),
                      mock.patch.object(vm.os, "set_inheritable", side_effect=event("inherit")),
                      mock.patch.object(vm.os, "execv", side_effect=ExecReached),
                      mock.patch.object(vm.os, "close") as close,
                      mock.patch.dict(vm.os.environ, {}, clear=True),
                      self.assertRaises(ExecReached)):
                    vm.exec_qemu(instance, lock_fd=41, profile_artifacts=profile_artifacts)

                validate_lock.assert_called_once_with(41)
                setgroups.assert_called_once_with(groups)
                umask.assert_called_once_with(0o077)
                close.assert_called_once_with(descriptor)
                self.assertLess(events.index("setgroups"), events.index("setgid"))
                self.assertLess(events.index("setgid"), events.index("setuid"))
                self.assertLess(events.index("setuid"), events.index("nnp"))
                self.assertLess(events.index("nnp"), events.index("umask"))
                self.assertLess(events.index("umask"), events.index("prepare"))
                self.assertLess(events.index("prepare"), events.index("inherit"))

    def test_profile_qemu_provisioner_cache_is_sha_scoped_and_path_bound(self):
        sha_a, sha_b = "a" * 40, "b" * 40
        names = (f"profile_control_provision_runtime_{sha_a}",
                 f"profile_control_provision_runtime_{sha_b}")
        try:
            with tempfile.TemporaryDirectory(prefix="profile-provisioner-cache-") as temporary:
                root = pathlib.Path(temporary)
                paths = {}
                verified = {}
                for sha, marker, name in ((sha_a, "runtime-a", names[0]),
                                          (sha_b, "runtime-b", names[1])):
                    lib_vm = root / sha / "lib/vm"
                    lib_vm.mkdir(parents=True)
                    provision_path = lib_vm / "parent-provision.py"
                    provision_path.write_text("# provisioner fixture\n", encoding="ascii")
                    paths[sha] = lib_vm / "system-vm.py"
                    verified[name] = SimpleNamespace(
                        __file__=str(provision_path), __name__=name, TEST_RUNTIME=marker)
                    sys.modules[name] = verified[name]
                with mock.patch.object(vm, "__file__", str(paths[sha_a])):
                    first = vm._load_profile_provision(
                        SimpleNamespace(kind="profile", runtime_sha=sha_a))
                with mock.patch.object(vm, "__file__", str(paths[sha_b])):
                    second = vm._load_profile_provision(
                        SimpleNamespace(kind="profile", runtime_sha=sha_b))
                self.assertIs(first, verified[names[0]])
                self.assertIs(second, verified[names[1]])
                self.assertNotEqual(first.__name__, second.__name__)
                self.assertEqual(pathlib.Path(first.__file__),
                                 paths[sha_a].with_name("parent-provision.py"))
                self.assertEqual(pathlib.Path(second.__file__),
                                 paths[sha_b].with_name("parent-provision.py"))
                with mock.patch.object(vm, "__file__", str(paths[sha_a])):
                    with self.assertRaisesRegex(vm.Refused, "selected runtime SHA"):
                        vm._load_profile_provision(
                            SimpleNamespace(kind="profile", runtime_sha=sha_b))
                sys.modules.pop(names[0])
                with mock.patch.object(vm, "__file__", str(paths[sha_a])):
                    with self.assertRaisesRegex(vm.Refused, "verified selected-SHA lease"):
                        vm._load_profile_provision(
                            SimpleNamespace(kind="profile", runtime_sha=sha_a))
        finally:
            for name in names:
                sys.modules.pop(name, None)

    def test_shared_qemu_preparation_opens_multiple_instance_assets_as_service_user(self):
        service = pwd.getpwuid(os.geteuid())
        provision = load("system_vm_test_provision", ROOT / "lib/vm/parent-provision.py")
        opened_policy = []

        with tempfile.TemporaryDirectory(prefix="shared-qemu-launch-") as temporary:
            root = pathlib.Path(temporary)
            proxy_listeners = []
            metrics_sockets = []

            def listener_port():
                listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                listener.bind(("127.0.0.1", 0))
                listener.listen()
                proxy_listeners.append(listener)
                return listener.getsockname()[1]

            def runtime(root_dir, name):
                directory = root_dir / name / "qmp"
                directory.mkdir(parents=True, mode=0o700)
                directory.chmod(0o700)
                return directory

            def metrics_socket(path):
                listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                listener.bind(str(path))
                os.chmod(path, 0o600)
                metrics_sockets.append(listener)
                return path

            base_path = root / "approved-base.qcow2"
            base_path.write_bytes(b"fixture base bytes")
            base_path.chmod(0o444)
            profiles = []
            profile_disk_inodes = []
            for name, ssh_port, guest_local in (
                    ("profile-a", 22223, False), ("profile-b", 22226, False),
                    ("profile-local", 22229, True)):
                vm_dir = root / name / "vm"
                vm_dir.mkdir(parents=True, mode=0o700)
                vm_dir.chmod(0o700)
                profile_runtime = runtime(root, name)
                disk_path = vm_dir / "disk.qcow2"
                seed_path = vm_dir / "seed.iso"
                host_key = vm_dir / "ssh_host_ed25519_key"
                host_public = pathlib.Path(str(host_key) + ".pub")
                seed_path.write_bytes(f"seed-{name}".encode())
                host_key.write_bytes(b"private host key\n")
                host_public.write_bytes(b"ssh-ed25519 AAAATEST\n")
                seed_path.chmod(0o600)
                host_key.chmod(0o600)
                host_public.chmod(0o644)

                backing = str(base_path).encode("utf-8")
                backing_offset = 528
                header = struct.pack(
                    ">IIQI I Q I I Q Q I I Q Q Q Q I I",
                    provision.PROFILE_QCOW_MAGIC, 3, backing_offset, len(backing), 16,
                    provision.PROFILE_OVERLAY_SIZE, 0, 128, 196608, 65536, 1,
                    0, 0, 0, 0, 0, 4, provision.PROFILE_QCOW_HEADER_LENGTH)
                features = provision._profile_feature_table()
                extensions = (
                    struct.pack(">II", provision.PROFILE_QCOW_BACKING_FORMAT, 5)
                    + b"qcow2" + b"\0" * 3
                    + struct.pack(">II", provision.PROFILE_QCOW_FEATURE_TABLE, len(features))
                    + features + struct.pack(">II", 0, 0))
                self.assertEqual(len(extensions), backing_offset - 112)
                disk_fd = os.open(disk_path, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                  0o600)
                try:
                    os.ftruncate(disk_fd, 262144)
                    os.pwrite(disk_fd, header + b"\0" * 8, 0)
                    os.pwrite(disk_fd, extensions, 112)
                    os.pwrite(disk_fd, backing, backing_offset)
                    disk_info = os.fstat(disk_fd)
                finally:
                    os.close(disk_fd)
                profile_disk_inodes.append(disk_info.st_ino)
                artifacts = {
                    "disk": {"virtual_size": provision.PROFILE_OVERLAY_SIZE,
                             # Guest writes may grow the overlay after install;
                             # the stored allocation is not an immutable pin.
                             "allocated_bytes": max(1, disk_info.st_blocks * 256)},
                    "seed": {"sha256": hashlib.sha256(seed_path.read_bytes()).hexdigest()},
                    "host_private": {},
                    "host_public": {
                        "sha256": hashlib.sha256(host_public.read_bytes()).hexdigest()},
                }
                if name == "profile-b":
                    # Preserve a legacy schema-2 mapping whose persisted st_dev
                    # is stale after host reboot. Startup still checks each
                    # opened FD against its current path and retains real pins.
                    artifacts["disk"].update(
                        device=disk_info.st_dev + 1, inode=disk_info.st_ino)
                    artifacts["seed"].update(
                        device=seed_path.stat().st_dev + 1,
                        inode=seed_path.stat().st_ino)
                    artifacts["host_private"].update(
                        device=host_key.stat().st_dev + 1,
                        inode=host_key.stat().st_ino)
                    artifacts["host_public"].update(
                        device=host_public.stat().st_dev + 1,
                        inode=host_public.stat().st_ino)
                instance = SimpleNamespace(
                    kind="profile", name=f"little-mester-profile-{name}",
                    vm_user=service.pw_name, vm_uid=service.pw_uid, vm_gid=service.pw_gid,
                    disk=disk_path, seed=seed_path, base_path=base_path, host_key=host_key,
                    qmp_runtime=profile_runtime, ssh_port=ssh_port,
                    proxy_port=listener_port(), metrics_port=ssh_port + 2,
                    metrics_socket=metrics_socket(profile_runtime / "metrics.sock"),
                    cpus=2, memory_mib=4096,
                    workspace_path=(None if guest_local else pathlib.Path("/workspace")),
                    workspace_device=8, workspace_inode=19, workspace_mount_id=27,
                    workspace_socket=profile_runtime / "virtiofs.sock",
                    workspace_mode="guest-local" if guest_local else "host-assigned")
                instance.qmp_socket = profile_runtime / "qmp.sock"
                profiles.append((instance, artifacts))

            real_open_asset = vm._open_qemu_asset

            def open_as_current_uid(path, **kwargs):
                original_policy = (kwargs["uid"], kwargs["gid"], kwargs["mode"], kwargs["access"])
                opened_policy.append((path, original_policy))
                # Fixtures are created by the unprivileged test account. Keep
                # the production owner/mode checks but bind them to that actual
                # identity rather than requiring root-owned test files.
                if path == base_path:
                    kwargs["uid"] = service.pw_uid
                    kwargs["gid"] = service.pw_gid
                return real_open_asset(path, **kwargs)

            def verify_fixture_base(fd, *, expected_path):
                info = os.fstat(fd)
                self.assertTrue(stat.S_ISREG(info.st_mode))
                self.assertEqual(stat.S_IMODE(info.st_mode), 0o444)
                self.assertEqual(os.readlink(f"/proc/self/fd/{fd}"), expected_path)

            with (mock.patch.object(vm, "_verify_kvm_access"),
                  mock.patch.object(vm, "_verify_workspace_share"),
                  mock.patch.object(vm, "_open_qemu_asset", side_effect=open_as_current_uid),
                  mock.patch.object(vm, "_load_profile_provision", return_value=provision),
                  mock.patch.object(provision, "verify_approved_profile_base_fd",
                                    side_effect=verify_fixture_base)):
                for instance, pins in profiles:
                    with self.subTest(instance=instance.name):
                        argv, descriptors = vm.prepare_qemu_launch(
                            instance, profile_artifacts=pins)
                        try:
                            self.assertEqual(len(descriptors), 3)
                            self.assertTrue(all(os.get_inheritable(fd) for fd in descriptors))
                            for fd in descriptors:
                                self.assertTrue(stat.S_ISREG(os.fstat(fd).st_mode))
                            joined = " ".join(argv)
                            self.assertIn("filename=/dev/fdset/", joined)
                            self.assertIn(
                                f"hostfwd=tcp:127.0.0.1:{instance.ssh_port}-:22", joined)
                            self.assertNotIn(str(instance.disk), joined)
                            self.assertNotIn(str(instance.seed), joined)
                            self.assertIn("backing=profile-base-qcow2", joined)
                            self.assertNotIn(str(instance.base_path), joined)
                            if instance.workspace_mode == "guest-local":
                                self.assertIsNone(instance.workspace_path)
                                self.assertNotIn("virtiofs", joined)
                            else:
                                self.assertIn("virtiofs", joined)
                        finally:
                            for fd in descriptors:
                                os.close(fd)

            self.assertEqual(sum(path == base_path for path, _policy in opened_policy), 3)
            self.assertEqual(len(set(profile_disk_inodes)), 3,
                             "separate profiles must retain distinct overlay files")
            for instance, _pins in profiles:
                self.assertTrue(any(path == instance.disk and policy[3] == os.O_RDWR
                                    for path, policy in opened_policy),
                                "QEMU must keep opening writable profile disk descriptors")
            self.assertEqual(len(proxy_listeners), 3)
            for listener in proxy_listeners:
                listener.close()
            for listener in metrics_sockets:
                listener.close()

    def test_qemu_asset_open_rejects_changed_path_identity_and_symlink(self):
        uid, gid = os.geteuid(), os.getegid()
        with tempfile.TemporaryDirectory(prefix="qemu-asset-refusal-") as temporary:
            root = pathlib.Path(temporary)
            asset = root / "disk.qcow2"
            asset.write_bytes(b"disk")
            asset.chmod(0o600)
            info = asset.stat()
            changed_path_info = SimpleNamespace(
                st_dev=info.st_dev + 1, st_ino=info.st_ino)
            with (mock.patch.object(vm.os, "stat", return_value=changed_path_info),
                  self.assertRaisesRegex(vm.Refused, "metadata, access, or path is unsafe")):
                vm._open_qemu_asset(asset, uid=uid, gid=gid, mode=0o600,
                                    access=os.O_RDWR)
            alias = root / "alias.qcow2"
            alias.symlink_to(asset)
            with self.assertRaisesRegex(vm.Refused, "syscall=os.open.*errno=40:ELOOP"):
                vm._open_qemu_asset(alias, uid=uid, gid=gid, mode=0o600,
                                    access=os.O_RDWR)

    def test_qemu_asset_open_diagnostic_names_first_denied_path_component(self):
        uid, gid = os.geteuid(), os.getegid()
        with tempfile.TemporaryDirectory(prefix="qemu-asset-diagnostic-") as temporary:
            root = pathlib.Path(temporary)
            state = root / "little-mester-vm"
            profiles = state / "profiles"
            profile_vm = profiles / "ci-profile" / "vm"
            profile_vm.mkdir(parents=True)
            asset = profile_vm / "disk.qcow2"
            asset.write_bytes(b"disk")
            real_open = os.open

            def denied_open(path, flags, *args, **kwargs):
                candidate = pathlib.Path(path)
                if candidate == asset and not flags & getattr(os, "O_PATH", 0):
                    raise OSError(errno.EACCES, "permission denied", str(candidate))
                if candidate == profiles and flags & getattr(os, "O_PATH", 0):
                    raise OSError(errno.EACCES, "permission denied", str(candidate))
                return real_open(path, flags, *args, **kwargs)

            with (mock.patch.object(vm.os, "open", side_effect=denied_open),
                  self.assertRaises(vm.Refused) as caught):
                vm._open_qemu_asset(
                    asset, uid=uid, gid=gid, mode=0o600, access=os.O_RDWR)

            message = str(caught.exception)
            self.assertIn("syscall=os.open flags=O_RDWR|O_NOFOLLOW|O_CLOEXEC", message)
            self.assertIn("errno=13:EACCES", message)
            self.assertIn(f"first_failed_component={profiles} blocked_by={state}", message)
            self.assertIn(f"euid={uid} egid={gid}", message)
            self.assertIn("cap_eff=", message)
            self.assertIn("mount_ns=", message)


    def test_set_no_new_privs_uses_checked_prctl_call(self):
        libc = mock.Mock()
        libc.prctl.return_value = 0
        with mock.patch.object(vm.ctypes, "CDLL", return_value=libc):
            vm._set_no_new_privs()
        libc.prctl.assert_called_once_with(vm.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
        self.assertEqual(libc.prctl.argtypes, [
            vm.ctypes.c_int, vm.ctypes.c_ulong, vm.ctypes.c_ulong,
            vm.ctypes.c_ulong, vm.ctypes.c_ulong,
        ])
        self.assertIs(libc.prctl.restype, vm.ctypes.c_int)

        libc.prctl.reset_mock()
        libc.prctl.return_value = -1
        with mock.patch.object(vm.ctypes, "CDLL", return_value=libc), \
             mock.patch.object(vm.ctypes, "get_errno", return_value=1), \
             self.assertRaisesRegex(vm.Refused, "could not set no_new_privs"):
            vm._set_no_new_privs()


    def test_proxy_listener_probe_accepts_a_derived_profile_port(self):
        with mock.patch.object(vm.socket, "create_connection") as connect:
            self.assertEqual(vm.read_proxy_port(22224), 22224)
            connect.assert_called_once_with(("127.0.0.1", 22224), timeout=1)
        for invalid in (0, 1023, 65536, True):
            with self.subTest(port=invalid), self.assertRaises(vm.Refused):
                vm.read_proxy_port(invalid)

    def test_kvm_device_group_dac_is_checked_in_addition_to_deviceallow(self):
        device = type("Device", (), {"st_mode": stat.S_IFCHR | 0o660, "st_gid": 4242})()
        with mock.patch.object(vm.grp, "getgrnam", return_value=type("Group", (), {"gr_gid": 4242})()), \
             mock.patch.object(vm.os, "stat", return_value=device), \
             mock.patch.object(vm.os, "getgroups", return_value=[4242]), \
             mock.patch.object(vm.os, "access", return_value=True):
            vm._verify_kvm_access()
        no_group_rw = type("Device", (), {"st_mode": stat.S_IFCHR | 0o600, "st_gid": 4242})()
        with mock.patch.object(vm.grp, "getgrnam", return_value=type("Group", (), {"gr_gid": 4242})()), \
             mock.patch.object(vm.os, "stat", return_value=no_group_rw), \
             mock.patch.object(vm.os, "getgroups", return_value=[4242]), \
             mock.patch.object(vm.os, "access", return_value=True):
            with self.assertRaisesRegex(vm.Refused, "group-owned by kvm"):
                vm._verify_kvm_access()

    def test_service_kvm_gate_still_requires_its_own_group_and_effective_access(self):
        world_rw_device = type("Device", (), {"st_mode": stat.S_IFCHR | 0o666, "st_gid": 4242})()
        group = type("Group", (), {"gr_gid": 4242})()
        with mock.patch.object(vm.grp, "getgrnam", return_value=group), \
             mock.patch.object(vm.os, "stat", return_value=world_rw_device), \
             mock.patch.object(vm.os, "getgroups", return_value=[]), \
             mock.patch.object(vm.os, "access", return_value=True):
            with self.assertRaisesRegex(vm.Refused, "exact supplementary group"):
                vm._verify_kvm_access()
        with mock.patch.object(vm.grp, "getgrnam", return_value=group), \
             mock.patch.object(vm.os, "stat", return_value=world_rw_device), \
             mock.patch.object(vm.os, "getgroups", return_value=[4242]), \
             mock.patch.object(vm.os, "access", return_value=False) as access:
            with self.assertRaisesRegex(vm.Refused, "lacks DAC read/write access"):
                vm._verify_kvm_access()
        access.assert_called_once_with("/dev/kvm", vm.os.R_OK | vm.os.W_OK, effective_ids=True)


    def test_compatibility_check_precedes_readiness_and_normal_use_requires_active_unit(self):
        calls = []
        compatibility_context = []
        ssh_context = []
        status_results = [cloud_init_result("running"), cloud_init_result("done"), 0, 0]

        def ssh_side_effect(command, **kwargs):
            ssh_context.append(kwargs)
            if command == vm.CLOUD_INIT_STATUS_COMMAND:
                calls.append("cloud-init-running" if len(calls) == 0 else "cloud-init-done")
                return status_results.pop(0)
            if command == vm.GUEST_PROVISIONED_COMMAND:
                calls.append("provision-marker")
                return status_results.pop(0)
            calls.append("readiness")
            return status_results.pop(0)

        profile_ssh_options = {
            "ssh_port": 22226,
            "identity_file": pathlib.Path("/run/lm-profile/readiness/identity"),
            "known_hosts": pathlib.Path("/run/lm-profile/readiness/known_hosts"),
            "expected_identity_uid": os.getuid(),
            "runtime_directory": pathlib.Path("/run/lm-profile/readiness"),
            "expected_runtime_uid": os.getuid(),
        }
        with mock.patch.object(vm, "_guest_ssh", side_effect=ssh_side_effect) as guest_ssh, \
             mock.patch.object(vm.time, "sleep"), \
             mock.patch.object(vm, "_guest_workspace_mount") as workspace_mount, \
             mock.patch.object(vm, "_check_guest_compatibility",
                               side_effect=lambda **kwargs: (calls.append("compat"),
                                                             compatibility_context.append(kwargs))):
            # Exercise the real readiness orchestration while isolating transport.
            vm._ensure_guest_ready(
                guest_ssh_options=profile_ssh_options, workspace_path="/workspace",
                verify_workspace_mount=True, timeout_seconds=30)
            self.assertEqual(guest_ssh.call_count, 4)
            workspace_mount.assert_called_once()
            self.assertEqual(workspace_mount.call_args.kwargs["guest_ssh_options"],
                             profile_ssh_options)
            self.assertLessEqual(workspace_mount.call_args.kwargs["timeout"], 20)
        self.assertEqual(calls, ["cloud-init-running", "cloud-init-done", "provision-marker",
                                 "compat", "readiness"])
        self.assertEqual(set(compatibility_context[0]), {
            "cloud_init_ready_wait_ms", "workspace_path", "guest_ssh_options", "timeout"})
        self.assertIsInstance(compatibility_context[0]["cloud_init_ready_wait_ms"], int)
        self.assertGreaterEqual(compatibility_context[0]["cloud_init_ready_wait_ms"], 0)
        self.assertEqual(compatibility_context[0]["guest_ssh_options"], profile_ssh_options)
        self.assertEqual(compatibility_context[0]["workspace_path"], "/workspace")
        self.assertEqual(len(ssh_context), 4)
        self.assertTrue(all(
            {key: value for key, value in context.items()
             if key in profile_ssh_options} == profile_ssh_options
            for context in ssh_context))
        status_calls = [call for call in guest_ssh.call_args_list
                        if call.args[0] == vm.CLOUD_INIT_STATUS_COMMAND]
        self.assertEqual(len(status_calls), 2)
        for call in status_calls:
            self.assertEqual(call.kwargs["capture_limit"], vm.GUEST_COMPAT_MAX_OUTPUT)
            self.assertLessEqual(call.kwargs["timeout"], 15)
        self.assertIn("test ! -L /var/lib/mester-v3-provisioned", vm.GUEST_PROVISIONED_COMMAND)

    def test_profile_readiness_uses_shared_guest_ssh_without_singleton_account(self):
        with tempfile.TemporaryDirectory(prefix="lm-profile-shared-readiness-") as temporary:
            runtime = pathlib.Path(temporary) / "readiness"
            runtime.mkdir(mode=0o700)
            runtime.chmod(0o700)
            identity = runtime / "identity"
            known_hosts = runtime / "known_hosts"
            identity_payload = b"profile-only private key\n"
            known_hosts_payload = b"[127.0.0.1]:22226 ssh-ed25519 AQIDBA==\n"
            identity.write_bytes(identity_payload)
            known_hosts.write_bytes(known_hosts_payload)
            identity.chmod(0o600)
            known_hosts.chmod(0o600)
            owner_uid = os.getuid()
            options = {
                "tty": False,
                "ssh_port": 22226,
                "identity_file": identity,
                "known_hosts": known_hosts,
                "expected_identity_uid": owner_uid,
                "runtime_directory": runtime,
                "expected_runtime_uid": owner_uid,
            }

            checker = vm._guest_compatibility_module()
            expected = checker.expected_inventory("/workspace")
            guest_inventory = {
                path: item for path, item in expected.items()
                if item["kind"] not in ("mount", "disk-directory")
            }
            compatibility_response = json.dumps({
                "schema": 1, "inventory": guest_inventory,
                "mount": {"path": "/workspace", "fstype": "virtiofs",
                          "source": "workspace"},
            }, separators=(",", ":"), sort_keys=True).encode("ascii")
            commands = []
            staged_directories = []

            def transport(argv, **kwargs):
                staged_identity = pathlib.Path(argv[argv.index("-i") + 1])
                known_hosts_option = next(
                    value for value in argv if value.startswith("UserKnownHostsFile="))
                staged_known_hosts = pathlib.Path(known_hosts_option.split("=", 1)[1])
                staged_directories.append(staged_identity.parent)
                self.assertEqual(argv[argv.index("-p") + 1], "22226")
                self.assertEqual(staged_identity.parent.parent, runtime)
                self.assertEqual(staged_identity.read_bytes(), identity_payload)
                self.assertEqual(staged_known_hosts.read_bytes(), known_hosts_payload)
                for path in (staged_identity, staged_known_hosts):
                    info = path.stat()
                    self.assertEqual(
                        (info.st_uid, stat.S_IMODE(info.st_mode), info.st_nlink),
                        (owner_uid, 0o600, 1))
                command = argv[-1]
                commands.append(command)
                if command == vm.CLOUD_INIT_STATUS_COMMAND:
                    return cloud_init_result("done")
                if command == vm.GUEST_PROVISIONED_COMMAND:
                    return 0, b""
                if command.startswith("/usr/bin/python3 -I -c "):
                    return 0, compatibility_response
                return 0, b""

            with (mock.patch.object(vm.pwd, "getpwnam",
                                    side_effect=KeyError("unavailable-singleton-account")) as singleton_lookup,
                  mock.patch.object(vm, "_run_guest_ssh", side_effect=transport)):
                vm._ensure_guest_ready(
                    guest_ssh_options=options, workspace_path="/workspace",
                    timeout_seconds=30)
                singleton_lookup.assert_not_called()

                missing_runtime = runtime / "missing-profile-runtime"
                with self.assertRaisesRegex(vm.Refused, "runtime is unavailable"):
                    vm._guest_ssh(
                        "true", tty=False, timeout=1, ssh_port=22226,
                        identity_file=identity, known_hosts=known_hosts,
                        expected_identity_uid=owner_uid,
                        runtime_directory=missing_runtime,
                        expected_runtime_uid=owner_uid)
                singleton_lookup.assert_not_called()

            self.assertEqual(commands, [
                vm.CLOUD_INIT_STATUS_COMMAND,
                vm.GUEST_PROVISIONED_COMMAND,
                checker.build_inspection_command("/workspace"),
                contract.readiness_checks(workspace_path="/workspace"),
            ])
            self.assertEqual(len(staged_directories), 4)
            self.assertTrue(all(not path.exists() for path in staged_directories))
            self.assertEqual(set(runtime.iterdir()), {identity, known_hosts})


    def test_guest_command_uses_fixed_target_strict_ssh_options_and_safe_remote_argv(self):
        port = 22226
        identity = pathlib.Path("/run/user/1000/profile-key")
        known_hosts = pathlib.Path("/run/user/1000/profile-known-hosts")
        ssh = vm.guest_ssh_argv(
            ssh_port=port, identity_file=identity, known_hosts=known_hosts, tty=False)
        self.assertEqual(ssh[:5], ["/usr/bin/ssh", "-F", "/dev/null", "-T", "-p"])
        self.assertEqual(ssh[-2:], ["--", "mester@127.0.0.1"])
        self.assertNotIn("-tt", ssh)
        options = set(zip(ssh, ssh[1:]))
        for pair in (
                ("-o", "StrictHostKeyChecking=yes"),
                ("-o", f"UserKnownHostsFile={known_hosts}"),
                ("-o", "GlobalKnownHostsFile=/dev/null"),
                ("-o", "HostKeyAlgorithms=ssh-ed25519"),
                ("-o", "PubkeyAcceptedAlgorithms=ssh-ed25519"),
                ("-o", "ClearAllForwardings=yes"),
                ("-o", "ForwardAgent=no"),
                ("-o", "ForwardX11=no"),
                ("-o", "ProxyCommand=none"),
                ("-o", "ProxyJump=none")):
            self.assertIn(pair, options)
        guest_argv = ["-oProxyCommand=touch /tmp/host-marker",
                      "quote' ; $(touch /tmp/guest-marker)"]
        remote = vm.guest_command_shell_line(guest_argv, 45)
        self.assertEqual(shlex.split(remote), [
            "/usr/bin/timeout", "--signal=KILL", "45s", *guest_argv,
        ])
        full = [*ssh, remote]
        self.assertLess(full.index("mester@127.0.0.1"), len(full) - 1)
        self.assertEqual(full[-1], remote)
        self.assertEqual(full.count("-o"), ssh.count("-o"))
        self.assertEqual(
            shlex.split(vm.guest_command_shell_line(["'" * 4096], 45)),
            ["/usr/bin/timeout", "--signal=KILL", "45s", "'" * 4096])

    def test_guest_command_cancellation_during_ssh_popen_acquisition_cleans_group_and_credentials(self):
        previous_handlers = {
            watched: signal.getsignal(watched)
            for watched in vm.GUEST_COMMAND_CANCELLATION_SIGNALS
        }
        with tempfile.TemporaryDirectory(prefix="guest-exec-popen-race-") as raw:
            root = pathlib.Path(raw)
            identity, known_hosts = root / "identity", root / "known_hosts"
            for path in (identity, known_hosts):
                path.write_bytes(b"fixture credential\n")
                path.chmod(0o600)
            runtime = root / "runtime"
            runtime.mkdir(mode=0o700)
            runtime.chmod(0o700)
            real_popen = subprocess.Popen
            children = []

            def spawn(_argv, **kwargs):
                process = real_popen(
                    ["/bin/sleep", "30"],
                    **kwargs)
                children.append(process)
                # This runs after child creation but before the caller can
                # receive Popen's handle, deterministically exercising the gap.
                os.kill(os.getpid(), signal.SIGTERM)
                return process

            try:
                with mock.patch.object(vm.subprocess, "Popen", side_effect=spawn):
                    status = vm.run_guest_command(
                        ["true"], timeout_seconds=1, ssh_port=22226, identity_file=identity,
                        known_hosts=known_hosts, expected_identity_uid=os.getuid(),
                        runtime_directory=runtime, expected_runtime_uid=os.getuid())
                self.assertEqual(status, 128 + signal.SIGTERM)
                self.assertEqual(len(children), 1)
                self.assertIsNotNone(children[0].poll(), "cancelled SSH process must be reaped")
                with self.assertRaises(ProcessLookupError):
                    os.killpg(children[0].pid, 0)
                self.assertEqual(list(runtime.iterdir()), [],
                                 "cancellation during Popen must remove staged credentials")
                for watched, handler in previous_handlers.items():
                    self.assertIs(signal.getsignal(watched), handler)
            finally:
                for process in children:
                    if process.poll() is None:
                        vm._stop_guest_ssh_process(process)
                for watched, handler in previous_handlers.items():
                    signal.signal(watched, handler)

    def test_guest_command_signal_during_credential_staging_skips_ssh_and_cleans_files(self):
        previous_handlers = {
            watched: signal.getsignal(watched)
            for watched in vm.GUEST_COMMAND_CANCELLATION_SIGNALS
        }
        with tempfile.TemporaryDirectory(prefix="guest-exec-staging-signal-") as raw:
            root = pathlib.Path(raw)
            identity, known_hosts = root / "identity", root / "known_hosts"
            for path in (identity, known_hosts):
                path.write_bytes(b"fixture credential\n")
                path.chmod(0o600)
            runtime = root / "runtime"
            runtime.mkdir(mode=0o700)
            runtime.chmod(0o700)
            real_write = vm._write_guest_ssh_stage

            def write_and_signal(path, payload):
                real_write(path, payload)
                if pathlib.Path(path).name == "known_hosts":
                    os.kill(os.getpid(), signal.SIGTERM)

            try:
                with (mock.patch.object(vm, "_read_guest_ssh_asset",
                                        return_value=b"fixture credential\n"),
                      mock.patch.object(vm, "_write_guest_ssh_stage",
                                        side_effect=write_and_signal),
                      mock.patch.object(vm.subprocess, "Popen") as popen):
                    status = vm.run_guest_command(
                        ["true"], timeout_seconds=1, ssh_port=22226, identity_file=identity,
                        known_hosts=known_hosts, expected_identity_uid=os.getuid(),
                        runtime_directory=runtime, expected_runtime_uid=os.getuid())
                self.assertEqual(status, 128 + signal.SIGTERM)
                popen.assert_not_called()
                self.assertEqual(list(runtime.iterdir()), [],
                                 "staging cancellation must remove both credentials and directory")
                for watched, handler in previous_handlers.items():
                    self.assertIs(signal.getsignal(watched), handler)
            finally:
                for watched, handler in previous_handlers.items():
                    signal.signal(watched, handler)

    def test_guest_command_signal_at_ssh_group_stop_entry_still_reaps_and_restores(self):
        previous_handlers = {
            watched: signal.getsignal(watched)
            for watched in vm.GUEST_COMMAND_CANCELLATION_SIGNALS
        }
        replacement = lambda _signum, _frame: None
        with tempfile.TemporaryDirectory(prefix="guest-exec-stop-entry-") as raw:
            root = pathlib.Path(raw)
            identity, known_hosts = root / "identity", root / "known_hosts"
            for path in (identity, known_hosts):
                path.write_bytes(b"fixture credential\n")
                path.chmod(0o600)
            runtime = root / "runtime"
            runtime.mkdir(mode=0o700)
            real_popen = subprocess.Popen
            real_stop = vm._stop_guest_ssh_process
            children = []
            wait_signalled = False

            class ObservedProcess:
                def __init__(self, process):
                    self.process = process
                    self.pid = process.pid

                def poll(self):
                    return self.process.poll()

                def wait(self, timeout=None):
                    nonlocal wait_signalled
                    if not wait_signalled:
                        wait_signalled = True
                        os.kill(os.getpid(), signal.SIGTERM)
                    return self.process.wait(timeout=timeout)

            def spawn(_argv, **kwargs):
                process = real_popen(["/bin/sleep", "30"], **kwargs)
                children.append(process)
                return ObservedProcess(process)

            stop_entries = []

            def signal_at_stop_entry(process, **kwargs):
                stop_entries.append(process.pid)
                os.kill(os.getpid(), signal.SIGTERM)
                os.kill(os.getpid(), signal.SIGHUP)
                os.kill(os.getpid(), signal.SIGINT)
                return real_stop(process, **kwargs)

            try:
                for watched in previous_handlers:
                    signal.signal(watched, replacement)
                with (mock.patch.object(vm, "guest_ssh_argv", return_value=["ssh"]),
                      mock.patch.object(vm, "_read_guest_ssh_asset",
                                        return_value=b"fixture credential\n"),
                      mock.patch.object(vm.subprocess, "Popen", side_effect=spawn),
                      mock.patch.object(vm, "_stop_guest_ssh_process",
                                        side_effect=signal_at_stop_entry)):
                    status = vm.run_guest_command(
                        ["true"], timeout_seconds=5, ssh_port=22226, identity_file=identity,
                        known_hosts=known_hosts, expected_identity_uid=os.getuid(),
                        runtime_directory=runtime, expected_runtime_uid=os.getuid())
                self.assertTrue(wait_signalled, "the bounded SSH wait must be exercised")
                self.assertEqual(status, 128 + signal.SIGTERM)
                self.assertEqual(len(stop_entries), 1,
                                 "the process group must be stopped exactly once")
                self.assertEqual(list(runtime.iterdir()), [])
                self.assertEqual(len(children), 1)
                self.assertIsNotNone(children[0].poll(), "SSH child must be reaped")
                with self.assertRaises(ProcessLookupError):
                    os.killpg(children[0].pid, 0)
                for watched in previous_handlers:
                    self.assertIs(signal.getsignal(watched), replacement)
            finally:
                for process in children:
                    if process.poll() is None:
                        real_stop(process)
                for watched, handler in previous_handlers.items():
                    signal.signal(watched, handler)

    def test_guest_ssh_capture_selector_polls_cancellation_and_stops_process_group(self):
        watched = vm.GUEST_COMMAND_CANCELLATION_SIGNALS
        previous_handlers = {signum: signal.getsignal(signum) for signum in watched}
        cancellation = {"signum": None}

        def record_signal(signum, _frame):
            if cancellation["signum"] is None:
                cancellation["signum"] = signum

        real_popen = subprocess.Popen
        children = []

        def spawn(_argv, **kwargs):
            process = real_popen(["/bin/sleep", "30"], **kwargs)
            children.append(process)
            return process

        def select_and_signal(_selector, _timeout=None):
            os.kill(os.getpid(), signal.SIGTERM)
            return []

        try:
            for signum in watched:
                signal.signal(signum, record_signal)
            with (mock.patch.object(vm.subprocess, "Popen", side_effect=spawn),
                  mock.patch.object(vm.selectors.DefaultSelector, "select",
                                   side_effect=select_and_signal),
                  self.assertRaises(vm._GuestCommandCancelled)):
                vm._run_guest_ssh(
                    ["ssh"], tty=False, timeout=5, capture_limit=1024,
                    capture_stderr_limit=0,
                    cancellation_state=cancellation)
            self.assertEqual(cancellation["signum"], signal.SIGTERM)
            self.assertEqual(len(children), 1)
            self.assertIsNotNone(children[0].poll(), "captured SSH child must be reaped")
            with self.assertRaises(ProcessLookupError):
                os.killpg(children[0].pid, 0)
        finally:
            for signum, handler in previous_handlers.items():
                signal.signal(signum, handler)

    def test_guest_command_records_repeated_signals_across_ssh_and_credential_cleanup(self):
        for first_signal_point in (
                "credential-finalizer-entry", "before-identity-unlink",
                "between-credential-unlinks", "during-process-wait"):
            signal_during_wait = first_signal_point == "during-process-wait"
            with self.subTest(first_signal_point=first_signal_point):
                previous_handlers = {
                    watched: signal.getsignal(watched)
                    for watched in vm.GUEST_COMMAND_CANCELLATION_SIGNALS
                }
                with tempfile.TemporaryDirectory(prefix="guest-exec-cleanup-race-") as raw:
                    root = pathlib.Path(raw)
                    identity, known_hosts = root / "identity", root / "known_hosts"
                    for path in (identity, known_hosts):
                        path.write_bytes(b"fixture credential\n")
                        path.chmod(0o600)
                    runtime = root / "runtime"
                    runtime.mkdir(mode=0o700)
                    runtime.chmod(0o700)
                    real_popen = subprocess.Popen
                    real_unlink = os.unlink
                    real_lstat = os.lstat
                    children = []
                    cleanup_points = []
                    cleanup_files = []
                    wait_signal_sent = False
                    finalizer_signal_sent = False

                    class ObservedProcess:
                        def __init__(self, process):
                            self.process = process
                            self.pid = process.pid
                            self.stdout = process.stdout
                            self.stderr = process.stderr

                        def poll(self):
                            return self.process.poll()

                        def wait(self, timeout=None):
                            nonlocal wait_signal_sent
                            if signal_during_wait and not wait_signal_sent:
                                wait_signal_sent = True
                                os.kill(os.getpid(), signal.SIGTERM)
                            return self.process.wait(timeout=timeout)

                    def spawn(_argv, **kwargs):
                        process = real_popen(
                            ["/bin/sleep", "30"] if signal_during_wait else ["/bin/true"],
                            **kwargs)
                        children.append(process)
                        return ObservedProcess(process)

                    def unlink_with_signals(path, *args, **kwargs):
                        name = pathlib.Path(path).name
                        if name == "identity":
                            cleanup_points.append("before-identity-unlink")
                            cleanup_files.append(pathlib.Path(path))
                            if first_signal_point == "before-identity-unlink":
                                os.kill(os.getpid(), signal.SIGTERM)
                            if first_signal_point != "between-credential-unlinks":
                                os.kill(os.getpid(), signal.SIGHUP)
                                os.kill(os.getpid(), signal.SIGINT)
                        elif name == "known_hosts":
                            cleanup_points.append("between-credential-unlinks")
                            cleanup_files.append(pathlib.Path(path))
                            if first_signal_point == "between-credential-unlinks":
                                os.kill(os.getpid(), signal.SIGTERM)
                            os.kill(os.getpid(), signal.SIGHUP)
                            os.kill(os.getpid(), signal.SIGINT)
                            os.kill(os.getpid(), signal.SIGTERM)
                        return real_unlink(path, *args, **kwargs)

                    def lstat_with_signal(path, *args, **kwargs):
                        nonlocal finalizer_signal_sent
                        if (first_signal_point == "credential-finalizer-entry"
                                and pathlib.Path(path).name == "identity"
                                and not finalizer_signal_sent):
                            finalizer_signal_sent = True
                            cleanup_points.append("credential-finalizer-entry")
                            os.kill(os.getpid(), signal.SIGTERM)
                            os.kill(os.getpid(), signal.SIGHUP)
                        return real_lstat(path, *args, **kwargs)

                    try:
                        with (mock.patch.object(vm, "guest_ssh_argv", return_value=["ssh"]),
                              mock.patch.object(vm, "_read_guest_ssh_asset",
                                                return_value=b"fixture credential\n"),
                              mock.patch.object(vm.subprocess, "Popen", side_effect=spawn),
                              mock.patch.object(vm.os, "lstat", side_effect=lstat_with_signal),
                              mock.patch.object(vm.os, "unlink", side_effect=unlink_with_signals)):
                            status = vm.run_guest_command(
                                ["true"], timeout_seconds=5, ssh_port=22226, identity_file=identity,
                                known_hosts=known_hosts, expected_identity_uid=os.getuid(),
                                runtime_directory=runtime,
                                expected_runtime_uid=os.getuid())
                        self.assertEqual(status, 128 + signal.SIGTERM)
                        if first_signal_point == "credential-finalizer-entry":
                            self.assertEqual(cleanup_points[0], "credential-finalizer-entry")
                        self.assertEqual(cleanup_points, [
                            *( ["credential-finalizer-entry"]
                               if first_signal_point == "credential-finalizer-entry" else []),
                            "before-identity-unlink", "between-credential-unlinks"])
                        self.assertEqual({path.name for path in cleanup_files},
                                         {"identity", "known_hosts"})
                        self.assertEqual(len({path.parent for path in cleanup_files}), 1)
                        self.assertTrue(all(not path.exists() for path in cleanup_files))
                        self.assertFalse(cleanup_files[0].parent.exists(),
                                         "credential staging directory must be removed")
                        self.assertEqual(list(runtime.iterdir()), [],
                                         "signal must not interrupt either unlink or directory removal")
                        self.assertEqual(len(children), 1)
                        self.assertIsNotNone(children[0].poll(), "SSH child must be reaped")
                        with self.assertRaises(ProcessLookupError):
                            os.killpg(children[0].pid, 0)
                        for watched, handler in previous_handlers.items():
                            self.assertIs(signal.getsignal(watched), handler)
                    finally:
                        for process in children:
                            if process.poll() is None:
                                vm._stop_guest_ssh_process(process)
                        for watched, handler in previous_handlers.items():
                            signal.signal(watched, handler)

    def test_guest_command_remote_255_and_local_transport_timeout_remain_distinct(self):
        with mock.patch.object(vm, "_guest_ssh", return_value=255):
            self.assertEqual(vm.run_guest_command(
                ["true"], timeout_seconds=1, **TEST_PROFILE_COMMAND_OPTIONS), 255)
        with mock.patch.object(vm, "_guest_ssh",
                               side_effect=subprocess.TimeoutExpired(["ssh"], 9)):
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(vm.run_guest_command(
                    ["true"], timeout_seconds=1, **TEST_PROFILE_COMMAND_OPTIONS), 124)

    def test_guest_command_rejects_unsafe_argv_and_timeout(self):
        invalid_commands = (
            [], [""], ["", "argument"], ["echo", "a\x01b"], ["echo", "a\x7fb"],
            ["echo", "a\0b"], ["x"] * (vm.GUEST_COMMAND_ARGUMENT_LIMIT + 1),
            ["x" * (vm.GUEST_COMMAND_BYTES_LIMIT + 1)],
        )
        for command in invalid_commands:
            with self.subTest(command=command), self.assertRaises(vm.Refused):
                vm.guest_command_shell_line(command, 30)
        for timeout in (True, 0, -1, 3601, 1.5, "30"):
            with self.subTest(timeout=timeout), self.assertRaises(vm.Refused):
                vm.guest_command_shell_line(["true"], timeout)

    def test_guest_command_runner_forwards_raw_stdin_without_allocating_a_tty(self):
        process = mock.Mock()
        process.wait.return_value = 7
        with mock.patch.object(vm.subprocess, "Popen", return_value=process) as popen:
            self.assertEqual(vm._run_guest_ssh(
                ["/usr/bin/ssh", "-T", "--", "mester@127.0.0.1", "true"],
                tty=False, timeout=12, capture_limit=None, capture_stderr_limit=0,
                forward_stdin=True), 7)
        popen.assert_called_once()
        self.assertEqual(popen.call_args.args[0],
                         ["/usr/bin/ssh", "-T", "--", "mester@127.0.0.1", "true"])
        self.assertIsNone(popen.call_args.kwargs["stdin"])
        self.assertTrue(popen.call_args.kwargs["start_new_session"])
        process.wait.assert_called_once_with(timeout=12)
        with self.assertRaisesRegex(vm.Refused, "requires uncaptured noninteractive"):
            vm._run_guest_ssh(
                ["ssh"], tty=True, timeout=1, capture_limit=None,
                capture_stderr_limit=0, forward_stdin=True)

    def test_interactive_ssh_inherits_foreground_group_and_stops_only_its_child(self):
        process = mock.Mock()
        process.wait.return_value = 0
        with (mock.patch.object(vm.subprocess, "Popen", return_value=process) as popen,
              mock.patch.object(vm.os, "killpg") as killpg):
            self.assertEqual(vm._run_guest_ssh(
                ["/usr/bin/ssh", "-tt", "--", "mester@127.0.0.1", "true"],
                tty=True, timeout=12, capture_limit=None,
                capture_stderr_limit=0), 0)
        self.assertIsNone(popen.call_args.kwargs["stdin"])
        self.assertFalse(popen.call_args.kwargs["start_new_session"])
        process.wait.assert_called_once_with(timeout=12)
        killpg.assert_not_called()

        process = mock.Mock()
        process.poll.return_value = None
        process.wait.side_effect = [
            subprocess.TimeoutExpired(["ssh"], 1),
            subprocess.TimeoutExpired(["ssh"], 1),
        ]
        with (mock.patch.object(vm.subprocess, "Popen", return_value=process) as popen,
              mock.patch.object(vm.os, "killpg") as killpg,
              self.assertRaises(subprocess.TimeoutExpired)):
            vm._run_guest_ssh(
                ["/usr/bin/ssh", "-tt", "--", "mester@127.0.0.1", "true"],
                tty=True, timeout=1, capture_limit=None,
                capture_stderr_limit=0)
        self.assertFalse(popen.call_args.kwargs["start_new_session"])
        process.kill.assert_called_once_with()
        self.assertEqual([call.kwargs for call in process.wait.call_args_list], [
            {"timeout": 1}, {"timeout": 1},
        ])
        killpg.assert_not_called()


class ProfileGuestExecCliTests(unittest.TestCase):
    OWNER_EXEC_CHILD = ROOT / "tests/fixtures/profile-owner-exec-child.py"

    def invoke_lab(self, arguments: list[str]) -> tuple[subprocess.CompletedProcess[bytes], list[list[str]]]:
        with tempfile.TemporaryDirectory(prefix="lab-guest-exec-cli-") as raw:
            root = pathlib.Path(raw)
            shutil.copyfile(ROOT / "lab", root / "lab")
            (root / "lab").chmod(0o700)
            git_environment = os.environ.copy()
            for key in tuple(git_environment):
                if key.startswith("GIT_"):
                    git_environment.pop(key)
            git_environment.update({
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": "/dev/null",
            })
            subprocess.run(
                ["/usr/bin/git", "init", "--quiet", "--template=/dev/null", str(root)],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE, env=git_environment, check=True)
            subprocess.run(
                ["/usr/bin/git", "-C", str(root),
                 "-c", "user.name=vm-cli-test-fixture",
                 "-c", "user.email=vm-cli-test-fixture@example.invalid",
                 "-c", "commit.gpgsign=false", "commit", "--quiet", "--allow-empty",
                 "-m", "VM CLI test fixture"],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE, env=git_environment, check=True)
            fixture_sha = subprocess.check_output(
                ["/usr/bin/git", "-C", str(root), "rev-parse", "HEAD"],
                text=True, env=git_environment).strip()
            run_arguments = list(arguments)
            if "--sha" in run_arguments:
                sha_index = run_arguments.index("--sha")
                if sha_index + 1 >= len(run_arguments):
                    self.fail("fixture invocation omitted a value after --sha")
                run_arguments[sha_index + 1] = fixture_sha
            tools = root / "tools"
            tools.mkdir()
            capture = root / "calls.jsonl"
            stub = tools / "vm-owner-acceptance"
            shutil.copyfile(ROOT / "tests/fixtures/profile-owner-exec-cli.py", stub)
            stub.chmod(0o700)
            environment = git_environment.copy()
            environment["CAPTURE_PATH"] = str(capture)
            result = subprocess.run(
                [str(root / "lab"), *run_arguments], stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=environment,
                timeout=10, check=False)
            calls = ([json.loads(line) for line in capture.read_text().splitlines()]
                     if capture.exists() else [])
            return result, calls

    def test_default_and_named_public_exec_routes_keep_explicit_boundary_argv(self):
        command = ["/usr/bin/printf", "%s", "-oProxyCommand=not-an-ssh-option",
                   "--", " leading ", "", "quote' \"literal\"", "line one\nline two"]
        cases = (
            (["vm", "exec", "--timeout", "21", "--", *command], "default"),
            (["vm", "--profile", "docs", "exec", "--", *command], "docs"),
            (["vm", "profile", "exec", "dev", "--", *command], "dev"),
        )
        for arguments, profile in cases:
            with self.subTest(profile=profile):
                result, calls = self.invoke_lab(arguments)
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                self.assertEqual(calls[0], ["--prepare-dependencies", "production"])
                expected = ["--profile-operation", "exec", "--profile-name", profile,
                            "--profile-command-timeout", "21" if profile == "default" else "300",
                            "--profile-command-argv", *command]
                self.assertEqual(calls[1], expected)

    def test_public_exec_preserves_the_reported_rm_double_dash_boundary(self):
        command = ["rm", "--", "/workspace/.lm-profile1-probe.KAHmsgwt"]
        result, calls = self.invoke_lab(["vm", "--profile", "ariadne-test-1", "exec",
                                         "--", *command])
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual(calls[1][-len(command) - 1:],
                         ["--profile-command-argv", *command])

    def test_named_public_auth_routes_reach_the_owner_auth_operation(self):
        for arguments, profile in (
                (["vm", "--profile", "docs", "auth"], "docs"),
                (["vm", "profile", "auth", "dev"], "dev")):
            with self.subTest(arguments=arguments):
                result, calls = self.invoke_lab(arguments)
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                self.assertEqual(calls, [
                    ["--prepare-dependencies", "production"],
                    ["--profile-operation", "auth", "--profile-name", profile],
                ])

    def test_named_profile_update_uses_update_only_host_dependencies(self):
        result, calls = self.invoke_lab(
            ["vm", "--profile", "upgrade-test", "--sha", "fixture", "update"])
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertRegex(calls[1][5], r"^[0-9a-f]{40}$")
        self.assertEqual(calls[0], ["--prepare-dependencies", "profile-update"])
        self.assertEqual(calls[1][:7], [
            "--profile-operation", "update", "--profile-name", "upgrade-test",
            "--sha", calls[1][5], "--repo",
        ])

    def test_public_exec_keeps_preflight_diagnostics_off_guest_stdout(self):
        for arguments in (
                ["vm", "exec", "--", "true"],
                ["vm", "--profile", "docs", "exec", "--", "true"],
                ["vm", "profile", "exec", "dev", "--", "true"]):
            with self.subTest(arguments=arguments):
                result, calls = self.invoke_lab(arguments)
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                self.assertEqual(result.stdout, b"")
                self.assertIn(b"Host prerequisites (production): PASS", result.stderr)
                self.assertEqual(calls[0], ["--prepare-dependencies", "production"])
                self.assertEqual(calls[1][:3], [
                    "--profile-operation", "exec", "--profile-name"])

    def test_public_exec_requires_boundary_and_bounded_timeout(self):
        for arguments in (
                ["vm", "exec", "echo", "missing-boundary"],
                ["vm", "exec", "--timeout", "0", "--", "true"],
                ["vm", "exec", "--timeout", "3601", "--", "true"],
                ["vm", "exec", "--", "--profile", "other"]):
            with self.subTest(arguments=arguments):
                result, calls = self.invoke_lab(arguments)
                if arguments[-1] == "other":
                    # After the explicit boundary these are guest argv, not a
                    # profile selector or local ssh option.
                    self.assertEqual(result.returncode, 0, result.stderr.decode())
                    self.assertEqual(calls[1][-3:],
                                     ["--profile-command-argv", "--profile", "other"])
                else:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(calls, [])

    def run_owner_exec_with_child(self, child_arguments: list[str], *, input_bytes: bytes = b"",
                                  timeout: int = 19, cancel: bool = False,
                                  command: list[str] | None = None,
                                  signal_to_send: int | None = None,
                                  signal_at_spawn: int | None = None):
        input_fd, input_writer = os.pipe()
        if input_bytes:
            os.write(input_writer, input_bytes)
        real_popen = subprocess.Popen
        children = []

        def spawn(argv, **kwargs):
            self.assertEqual(argv, [owner.SUDO, "-n", str(owner.PROFILE_CONTROL_ENTRY)])
            process = real_popen(
                [sys.executable, "-I", str(self.OWNER_EXEC_CHILD), *child_arguments], **kwargs)
            children.append(process)
            if signal_at_spawn is not None:
                os.kill(os.getpid(), signal_at_spawn)
            return process

        source = SimpleNamespace(fileno=lambda: input_fd)
        try:
            with (mock.patch.object(owner.subprocess, "Popen", side_effect=spawn),
                  mock.patch.object(owner.sys, "stdin", source)):
                if cancel:
                    with mock.patch.object(owner.select, "select",
                                           side_effect=KeyboardInterrupt):
                        with self.assertRaises(KeyboardInterrupt):
                            owner.owner_profile(
                                "exec", "docs", guest_command=command or ["echo", "guest"],
                                command_timeout_seconds=timeout)
                    result = None
                elif signal_to_send is not None:
                    def deliver_signal(*_args):
                        os.kill(os.getpid(), signal_to_send)
                        return [], [], []

                    with mock.patch.object(owner.select, "select",
                                           side_effect=deliver_signal):
                        result = owner.owner_profile(
                            "exec", "docs", guest_command=command or ["echo", "guest"],
                            command_timeout_seconds=timeout)
                else:
                    result = owner.owner_profile(
                        "exec", "docs", guest_command=command or ["echo", "guest"],
                        command_timeout_seconds=timeout)
            self.assertEqual(len(children), 1)
            return result, children[0]
        finally:
            os.close(input_fd)
            os.close(input_writer)

    def test_owner_exec_forwards_small_input_without_eof_and_keeps_header_separate(self):
        raw_stdin = b"\x00\xff\n"
        with tempfile.TemporaryDirectory(prefix="owner-profile-exec-stdin-") as temporary:
            received = pathlib.Path(temporary) / "received"
            result, process = self.run_owner_exec_with_child(
                ["copy-input", str(received), str(len(raw_stdin))], input_bytes=raw_stdin)
            self.assertEqual(result, 0)
            self.assertIsNotNone(process.poll(), "the helper child must have exited")
            self.assertTrue(process.stdin.closed)
            self.assertEqual(received.read_bytes(), raw_stdin)

    def test_owner_exec_restores_prior_cancellation_signal_handlers(self):
        original_handlers = {
            watched: signal.getsignal(watched)
            for watched in owner.OWNER_PROFILE_EXEC_CANCELLATION_SIGNALS
        }
        replacement = lambda _signum, _frame: None
        try:
            for watched in original_handlers:
                signal.signal(watched, replacement)
            result, process = self.run_owner_exec_with_child(
                ["exit", "0"])
            self.assertEqual(result, 0)
            self.assertIsNotNone(process.poll())
            for watched in original_handlers:
                self.assertIs(signal.getsignal(watched), replacement)
        finally:
            for watched, handler in original_handlers.items():
                signal.signal(watched, handler)

    def test_owner_exec_hup_and_int_return_signal_status_and_restore_handlers(self):
        original_handlers = {
            watched: signal.getsignal(watched)
            for watched in owner.OWNER_PROFILE_EXEC_CANCELLATION_SIGNALS
        }
        replacement = lambda _signum, _frame: None
        try:
            for watched in original_handlers:
                signal.signal(watched, replacement)
            for watched in (signal.SIGHUP, signal.SIGINT):
                with self.subTest(signal=watched):
                    result, process = self.run_owner_exec_with_child(
                        ["sleep", "30"],
                        signal_to_send=watched)
                    self.assertEqual(result, 128 + watched)
                    self.assertIsNotNone(process.poll(), "signal cancellation must reap the helper")
                    for installed in original_handlers:
                        self.assertIs(signal.getsignal(installed), replacement)
        finally:
            for watched, handler in original_handlers.items():
                signal.signal(watched, handler)

    def test_owner_exec_sigterm_during_helper_spawn_stops_group_and_restores_handlers(self):
        original_handlers = {
            watched: signal.getsignal(watched)
            for watched in owner.OWNER_PROFILE_EXEC_CANCELLATION_SIGNALS
        }
        replacement = lambda _signum, _frame: None
        try:
            for watched in original_handlers:
                signal.signal(watched, replacement)
            result, process = self.run_owner_exec_with_child(
                ["sleep", "30"], signal_at_spawn=signal.SIGTERM)
            self.assertEqual(result, 128 + signal.SIGTERM)
            self.assertIsNotNone(process.poll(), "spawn-race helper must be reaped")
            self.assertTrue(process.stdin.closed, "spawn-race request pipe must be closed")
            self.assertFalse(self.process_group_is_running(process.pid),
                             "spawn-race helper process group must be gone")
            for watched in original_handlers:
                self.assertIs(signal.getsignal(watched), replacement)
        finally:
            for watched, handler in original_handlers.items():
                signal.signal(watched, handler)

    def test_owner_exec_sigterm_during_relay_unwind_stops_descendant_group(self):
        original_handlers = {
            watched: signal.getsignal(watched)
            for watched in owner.OWNER_PROFILE_EXEC_CANCELLATION_SIGNALS
        }
        replacement = lambda _signum, _frame: None
        real_close = owner._close_profile_exec_stdin
        signalled = False
        with tempfile.TemporaryDirectory(prefix="owner-exec-unwind-") as temporary:
            descendant_pid_file = pathlib.Path(temporary) / "descendant.pid"
            try:
                for watched in original_handlers:
                    signal.signal(watched, replacement)

                def close_during_unwind(process):
                    nonlocal signalled
                    if not signalled:
                        signalled = True
                        os.kill(os.getpid(), signal.SIGTERM)
                    real_close(process)

                with mock.patch.object(owner, "_close_profile_exec_stdin",
                                       side_effect=close_during_unwind):
                    result, process = self.run_owner_exec_with_child(
                        ["spawn-descendant", str(descendant_pid_file)])
                self.assertTrue(signalled, "signal must be delivered at relay cleanup entry")
                self.assertEqual(result, 128 + signal.SIGTERM)
                self.assertTrue(process.stdin.closed, "unwind must close helper stdin")
                self.assertIsNotNone(process.poll(), "unwind must reap the helper leader")
                descendant_pid = int(descendant_pid_file.read_text(encoding="ascii"))
                self.assertFalse(self.process_is_running(descendant_pid),
                                 "unwind must stop the helper's descendant")
                self.assertFalse(self.process_group_is_running(process.pid),
                                 "unwind must stop the complete helper process group")
                for watched in original_handlers:
                    self.assertIs(signal.getsignal(watched), replacement)
            finally:
                for watched, handler in original_handlers.items():
                    signal.signal(watched, handler)

    def test_owner_exec_observes_early_child_exit_with_idle_open_stdin(self):
        started = time.monotonic()
        result, process = self.run_owner_exec_with_child(
            ["exit", "23"])
        self.assertEqual(result, 23)
        self.assertLess(time.monotonic() - started, 2)
        self.assertIsNotNone(process.poll())
        self.assertTrue(process.stdin.closed)

    def test_owner_exec_observes_helper_timeout_with_idle_open_stdin(self):
        started = time.monotonic()
        result, process = self.run_owner_exec_with_child(["exit", "124", "--delay", "0.1"])
        self.assertEqual(result, 124)
        self.assertLess(time.monotonic() - started, 2)
        self.assertIsNotNone(process.poll())
        self.assertTrue(process.stdin.closed)

    def test_owner_exec_outer_deadline_reaps_local_helper_and_closes_pipe(self):
        input_fd, input_writer = os.pipe()
        process = subprocess.Popen(
            ["/bin/sleep", "30"],
            stdin=subprocess.PIPE, close_fds=True, start_new_session=True)
        try:
            process.stdin.write(b'{"operation":"exec"}\n')
            process.stdin.flush()
            result = owner._relay_profile_exec_stdin(
                process, input_fd, deadline=time.monotonic() + 0.15)
        finally:
            owner._close_profile_exec_stdin(process)
            if process.poll() is None:
                owner._stop_profile_exec_process(process)
            os.close(input_fd)
            os.close(input_writer)
        self.assertEqual(result, 124)
        self.assertIsNotNone(process.poll(), "outer timeout must reap the local helper")
        self.assertTrue(process.stdin.closed)

    def test_owner_exec_cancellation_closes_pipe_and_reaps_local_helper(self):
        result, process = self.run_owner_exec_with_child(
            ["sleep", "30"], cancel=True)
        self.assertIsNone(result)
        self.assertIsNotNone(process.poll(), "cancellation must reap the local helper")
        self.assertTrue(process.stdin.closed)

    @staticmethod
    def process_is_running(pid: int) -> bool:
        try:
            record = pathlib.Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
        except FileNotFoundError:
            return False
        state = record.rsplit(")", 1)[1].strip().split()[0]
        return state != "Z"

    @staticmethod
    def process_group_is_running(pgid: int) -> bool:
        for entry in pathlib.Path("/proc").iterdir():
            if not entry.name.isdecimal():
                continue
            try:
                fields = (entry / "stat").read_text(encoding="ascii").rsplit(")", 1)[1].split()
            except (FileNotFoundError, ProcessLookupError, PermissionError):
                continue
            if len(fields) > 2 and int(fields[2]) == pgid and fields[0] != "Z":
                return True
        return False

    def test_public_owner_exec_sigterm_cleans_helper_session_and_staged_credential(self):
        with tempfile.TemporaryDirectory(prefix="public-owner-exec-sigterm-") as temporary:
            root = pathlib.Path(temporary)
            lab_dir = root / "lab-root"
            tools_dir = lab_dir / "tools"
            tools_dir.mkdir(parents=True)
            shutil.copyfile(ROOT / "lab", lab_dir / "lab")
            (lab_dir / "lab").chmod(0o700)
            credential = root / "staged-credential"
            ready = root / "helper-ready"
            cleaned = root / "credential-cleaned"
            leader_pid_file = root / "sudo-leader.pid"
            substitute_sudo = root / "sudo-substitute"
            shutil.copyfile(
                ROOT / "tests/fixtures/profile-owner-exec-sigterm-sudo.py", substitute_sudo)
            substitute_sudo.chmod(0o700)
            owner_wrapper = tools_dir / "vm-owner-acceptance"
            shutil.copyfile(
                ROOT / "tests/fixtures/profile-owner-exec-public-owner.py", owner_wrapper)
            owner_wrapper.chmod(0o700)
            environment = os.environ.copy()
            environment.update({
                "PROFILE_OWNER_EXEC_TEST_CHILD_PATH": str(
                    ROOT / "tests/fixtures/profile-owner-exec-sigterm-child.py"),
                "PROFILE_OWNER_EXEC_TEST_CLEANED": str(cleaned),
                "PROFILE_OWNER_EXEC_TEST_CREDENTIAL": str(credential),
                "PROFILE_OWNER_EXEC_TEST_LEADER_PID": str(leader_pid_file),
                "PROFILE_OWNER_EXEC_TEST_OWNER_PATH": str(ROOT / "tools/vm-owner-acceptance"),
                "PROFILE_OWNER_EXEC_TEST_READY": str(ready),
                "PROFILE_OWNER_EXEC_TEST_SUDO": str(substitute_sudo),
            })
            public_route = subprocess.Popen(
                [str(lab_dir / "lab"), "vm", "profile", "exec", "docs", "--", "true"],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                close_fds=True, start_new_session=True, env=environment)
            leader_pid = None
            helper_pid = None
            try:
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    if public_route.poll() is not None:
                        stdout, stderr = public_route.communicate()
                        self.fail(
                            "public owner route exited before helper staging "
                            f"(status={public_route.returncode}, stdout={stdout!r}, stderr={stderr!r})")
                    if ready.exists() and leader_pid_file.exists():
                        helper_pid = int(ready.read_text(encoding="ascii"))
                        leader_pid = int(leader_pid_file.read_text(encoding="ascii"))
                        break
                    time.sleep(0.02)
                else:
                    self.fail("controlled helper did not stage its sentinel credential")

                self.assertEqual(credential.read_text(encoding="ascii"), "sentinel")
                # The checked-in owner fixture queues SIGTERM after helper
                # creation but before the owner receives the Popen handle.
                stdout, stderr = public_route.communicate(timeout=5)
                self.assertEqual(public_route.returncode, 128 + signal.SIGTERM,
                                 stderr.decode("utf-8", "replace"))
                self.assertTrue(cleaned.exists(), "helper credential cleanup finally must run")
                self.assertFalse(credential.exists(), "the staged sentinel credential must be removed")

                deadline = time.monotonic() + 2
                while time.monotonic() < deadline and (
                        self.process_is_running(leader_pid)
                        or self.process_is_running(helper_pid)):
                    time.sleep(0.02)
                self.assertFalse(self.process_is_running(leader_pid), "sudo substitute must be gone")
                self.assertFalse(self.process_is_running(helper_pid), "helper descendant must be gone")
                self.assertFalse(self.process_group_is_running(leader_pid),
                                 "the complete public owner helper process group must be gone")
            finally:
                if public_route.poll() is None:
                    public_route.send_signal(signal.SIGTERM)
                    try:
                        public_route.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        public_route.kill()
                        public_route.wait(timeout=2)
                if leader_pid is not None:
                    try:
                        os.killpg(leader_pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass

    def test_owner_exec_refuses_unsafe_arguments_before_sudo(self):
        for command in ([], ["echo", "line\x01break"], ["x\0y"], ["x" * 4097]):
            with self.subTest(command=command), \
                 mock.patch.object(owner.subprocess, "Popen") as popen, \
                 self.assertRaises(owner.GateError):
                owner.owner_profile("exec", "default", guest_command=command)
            popen.assert_not_called()

    def test_owner_exec_serialized_header_fits_the_helpers_12k_line_limit(self):
        with tempfile.TemporaryDirectory(prefix="owner-profile-exec-header-") as temporary:
            captured = pathlib.Path(temporary) / "header.jsonl"
            result, process = self.run_owner_exec_with_child(
                ["capture-header", str(captured)],
                input_bytes=b"raw stdin follows the header",
                command=["\n" * 4096])
            self.assertEqual(result, 0)
            self.assertIsNotNone(process.poll())
            line = captured.read_bytes()
            self.assertLessEqual(len(line), owner.OWNER_PROFILE_CONTROL_REQUEST_LIMIT)
            self.assertTrue(line.endswith(b"\n"))
            self.assertEqual(json.loads(line), {
                "schema_version": 1, "operation": "exec", "name": "docs",
                "guest_command": ["\n" * 4096], "command_timeout_seconds": 19,
            })

        with mock.patch.object(owner, "OWNER_PROFILE_CONTROL_REQUEST_LIMIT", 32), \
             mock.patch.object(owner.subprocess, "Popen") as popen, \
             self.assertRaisesRegex(owner.GateError, "12 KiB line bound"):
            owner.owner_profile("exec", "docs", guest_command=["\\" * 4096])
        popen.assert_not_called()

    def test_owner_exec_deadline_covers_a_full_request_pipe_before_reading_stdin(self):
        raw_stdin = b"caller bytes must remain unread"
        input_fd, input_writer = os.pipe()
        os.write(input_writer, raw_stdin)
        real_popen = subprocess.Popen
        children = []

        def spawn(argv, **kwargs):
            self.assertEqual(argv, [owner.SUDO, "-n", str(owner.PROFILE_CONTROL_ENTRY)])
            process = real_popen(["/bin/sleep", "30"], **kwargs)
            children.append(process)
            fcntl.fcntl(process.stdin.fileno(), fcntl.F_SETPIPE_SZ, 4096)
            return process

        source = SimpleNamespace(fileno=lambda: input_fd)
        started = time.monotonic()
        try:
            with (mock.patch.object(owner.subprocess, "Popen", side_effect=spawn),
                  mock.patch.object(owner.sys, "stdin", source),
                  mock.patch.object(owner, "OWNER_PROFILE_EXEC_OUTER_GRACE_SECONDS", 0.15)):
                result = owner.owner_profile(
                    "exec", "docs", guest_command=["\n" * 4096],
                    command_timeout_seconds=1)
            self.assertEqual(result, 124)
            self.assertGreaterEqual(time.monotonic() - started, 1.0)
            self.assertLess(time.monotonic() - started, 3.0)
            self.assertEqual(len(children), 1)
            self.assertIsNotNone(children[0].poll(), "deadline must terminate and reap the helper")
            self.assertTrue(children[0].stdin.closed)
            self.assertEqual(os.read(input_fd, len(raw_stdin)), raw_stdin,
                             "caller stdin must not be read before full request delivery")
        finally:
            for child in children:
                if child.poll() is None:
                    owner._stop_profile_exec_process(child)
            os.close(input_fd)
            os.close(input_writer)

    def test_cloud_init_status_classifier_requires_consistent_clean_completion(self):
        cases = (
            (cloud_init_result("not started"), "RUNNING"),
            (cloud_init_result("running"), "RUNNING"),
            (cloud_init_result("done"), "DONE"),
            (cloud_init_result("running", return_code=2,
                               extended_status="degraded running"), "ERROR"),
            (cloud_init_result("done", return_code=2,
                               extended_status="degraded done"), "ERROR"),
            (cloud_init_result("done", errors=["provisioning failed"]), "ERROR"),
            (cloud_init_result("done", recoverable_errors={"WARNING": ["degraded"]}), "ERROR"),
            (cloud_init_result("error", return_code=1,
                               extended_status="error - done"), "ERROR"),
            (cloud_init_result("disabled"), "ERROR"),
            (cloud_init_result("running", extended_status="done"), "INCONCLUSIVE"),
            ((0, b"not-json"), "INCONCLUSIVE"),
            ((0, b'{"status":"running","status":"done"}'), "INCONCLUSIVE"),
            ((0, b"x" * (vm.GUEST_COMPAT_MAX_OUTPUT + 1)), "INCONCLUSIVE"),
        )
        for result, expected in cases:
            with self.subTest(result=result[0]):
                self.assertEqual(vm._cloud_init_status_state(*result), expected)

    def test_running_cloud_init_never_reaches_compatibility_before_deadline(self):
        class Clock:
            now = 0.0

            def monotonic(self):
                return self.now

            def sleep(self, seconds):
                self.now += seconds

        clock = Clock()
        with mock.patch.object(vm, "SSH_READY_TIMEOUT", 2.5), \
             mock.patch.object(vm.time, "monotonic", side_effect=clock.monotonic), \
             mock.patch.object(vm.time, "sleep", side_effect=clock.sleep), \
             mock.patch.object(vm, "_guest_ssh", return_value=cloud_init_result("running")) as ssh, \
             mock.patch.object(vm, "_check_guest_compatibility") as compatibility_check:
            with self.assertRaisesRegex(vm.Refused, "GUEST_READINESS_DEADLINE_EXPIRED"):
                vm._ensure_guest_ready(
                    guest_ssh_options=TEST_PROFILE_SSH_OPTIONS,
                    workspace_path="/workspace", timeout_seconds=2.5)
        self.assertEqual(ssh.call_count, 2)
        compatibility_check.assert_not_called()

    def test_ssh_transport_recovery_stays_within_provisioning_gate(self):
        results = [(255, b""), vm.GuestSSHTimeout("bounded request timeout"),
                   cloud_init_result("running"), cloud_init_result("done"), 0]
        with mock.patch.object(vm, "_guest_ssh", side_effect=results) as ssh, \
             mock.patch.object(vm.time, "sleep"):
            vm._wait_for_guest_provisioning(
                deadline=time.monotonic() + 30,
                guest_ssh_options=TEST_PROFILE_SSH_OPTIONS)
        self.assertEqual(ssh.call_count, 5)
        self.assertEqual(ssh.call_args_list[-1].args[0], vm.GUEST_PROVISIONED_COMMAND)

    def test_status_response_overflow_fails_closed_without_compatibility(self):
        with mock.patch.object(vm, "_guest_ssh",
                               side_effect=vm.Refused("fixed guest compatibility response exceeded its bound")) as ssh, \
             mock.patch.object(vm, "_check_guest_compatibility") as compatibility_check:
            with self.assertRaisesRegex(vm.Refused, "response exceeded its bound"):
                vm._ensure_guest_ready(
                    guest_ssh_options=TEST_PROFILE_SSH_OPTIONS,
                    workspace_path="/workspace", timeout_seconds=30)
        ssh.assert_called_once_with(
            vm.CLOUD_INIT_STATUS_COMMAND, **TEST_PROFILE_SSH_OPTIONS,
            timeout=15.0, capture_limit=vm.GUEST_COMPAT_MAX_OUTPUT,
            capture_stderr_limit=8192)
        compatibility_check.assert_not_called()

    def test_cloud_init_error_and_missing_provision_marker_block_compatibility(self):
        cases = (
            ([cloud_init_result("done", return_code=2,
                                extended_status="degraded done")],
             "unsuccessful or degraded completion"),
            ([cloud_init_result("done"), 1], "completion marker is missing or unsafe"),
        )
        for results, error in cases:
            with self.subTest(error=error):
                calls = []

                def ssh_side_effect(command, **_kwargs):
                    calls.append(command)
                    return results.pop(0)

                with mock.patch.object(vm, "_guest_ssh", side_effect=ssh_side_effect), \
                     mock.patch.object(vm.time, "sleep"), \
                     mock.patch.object(vm, "_check_guest_compatibility") as compatibility_check:
                    with self.assertRaisesRegex(vm.Refused, error):
                        vm._ensure_guest_ready(
                            guest_ssh_options=TEST_PROFILE_SSH_OPTIONS,
                            workspace_path="/workspace", timeout_seconds=30)
                compatibility_check.assert_not_called()
                if error.startswith("unsuccessful"):
                    self.assertEqual(calls, [vm.CLOUD_INIT_STATUS_COMMAND])
                else:
                    self.assertEqual(calls, [vm.CLOUD_INIT_STATUS_COMMAND,
                                             vm.GUEST_PROVISIONED_COMMAND])

    def test_guest_compatibility_nonmatch_fails_startup_closed(self):
        checker = type("Checker", (), {
            "SYSTEM_WORKSPACE": "/workspace",
            "DEFAULT_WORKSPACE": "/home/mester/workspace",
            "build_inspection_command": staticmethod(lambda _workspace: "fixed inspect"),
            "expected_inventory": staticmethod(lambda: {"/workspace": {"kind": "mount"}}),
            "classify_inventory": staticmethod(lambda *_args, **_kwargs:
                                                ("INCONCLUSIVE", ("response-invalid",))),
            "format_failure_evidence": staticmethod(lambda *_args, **_kwargs:
                                                      "Guest compatibility evidence: bounded"),
        })()
        with mock.patch.object(vm, "_guest_compatibility_module", return_value=checker), \
             mock.patch.object(vm, "_guest_ssh", return_value=(0, b"{}")) as ssh:
            error_output = io.StringIO()
            with contextlib.redirect_stderr(error_output):
                with self.assertRaisesRegex(vm.Refused, "normal VM use is blocked"):
                    vm._check_guest_compatibility(
                        cloud_init_ready_wait_ms=17, workspace_path="/workspace",
                        guest_ssh_options=TEST_PROFILE_SSH_OPTIONS)
        ssh.assert_called_once()
        self.assertIn("Guest compatibility: INCONCLUSIVE", error_output.getvalue())
        self.assertIn("Guest compatibility evidence: bounded", error_output.getvalue())

    def test_compatibility_match_does_not_emit_failure_evidence(self):
        evidence = mock.Mock(return_value="Guest compatibility evidence: unexpected")
        checker = type("Checker", (), {
            "SYSTEM_WORKSPACE": "/workspace",
            "DEFAULT_WORKSPACE": "/home/mester/workspace",
            "build_inspection_command": staticmethod(lambda _workspace: "fixed inspect"),
            "expected_inventory": staticmethod(lambda: {"/workspace": {"kind": "mount"}}),
            "classify_inventory": staticmethod(lambda *_args, **_kwargs: ("MATCH", ())),
            "format_failure_evidence": evidence,
        })()
        with mock.patch.object(vm, "_guest_compatibility_module", return_value=checker), \
             mock.patch.object(vm, "_guest_ssh", return_value=(0, b"inventory")) as ssh:
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                vm._check_guest_compatibility(
                    workspace_path="/workspace",
                    guest_ssh_options=TEST_PROFILE_SSH_OPTIONS)
        self.assertEqual(stdout.getvalue(), "Guest compatibility: MATCH\n")
        self.assertEqual(stderr.getvalue(), "")
        evidence.assert_not_called()
        ssh.assert_called_once()

    def test_compatibility_failure_diagnostic_errors_do_not_bypass_refusal(self):
        checker = type("Checker", (), {
            "SYSTEM_WORKSPACE": "/workspace",
            "DEFAULT_WORKSPACE": "/home/mester/workspace",
            "build_inspection_command": staticmethod(lambda _workspace: "fixed inspect"),
            "expected_inventory": staticmethod(lambda: {"/workspace": {"kind": "mount"}}),
            "classify_inventory": staticmethod(lambda *_args, **_kwargs:
                                                ("MISMATCH", ("workspace-mount:mismatch",))),
            "format_failure_evidence": staticmethod(lambda *_args, **_kwargs:
                (_ for _ in ()).throw(RuntimeError("untrusted diagnostic detail"))),
        })()
        with mock.patch.object(vm, "_guest_compatibility_module", return_value=checker), \
             mock.patch.object(vm, "_guest_ssh", return_value=(0, b"{}")):
            error_output = io.StringIO()
            with contextlib.redirect_stderr(error_output):
                with self.assertRaisesRegex(vm.Refused, "normal VM use is blocked"):
                    vm._check_guest_compatibility(
                        workspace_path="/workspace",
                        guest_ssh_options=TEST_PROFILE_SSH_OPTIONS)
        self.assertIn("unavailable (diagnostic-error)", error_output.getvalue())
        self.assertNotIn("untrusted diagnostic detail", error_output.getvalue())


    def test_systemd_dbus_unit_object_path_parser_accepts_captured_output(self):
        output = 'o "/org/freedesktop/systemd1/unit/dbus_2eservice"'
        self.assertEqual(acceptance._parse_systemd_unit_object_path(output),
                         "/org/freedesktop/systemd1/unit/dbus_2eservice")
        self.assertEqual(acceptance._expected_systemd_unit_object_path("debug-shell.service"),
                         "/org/freedesktop/systemd1/unit/debug_2dshell_2eservice")
        with self.assertRaises(acceptance.AcceptanceError):
            acceptance._expected_systemd_unit_object_path("../debug-shell.service")
        for malformed in (
            "", 'o "not-an-object-path"',
            'o "/org/freedesktop/systemd1/unit/dbus_2eservice" extra',
            's "/org/freedesktop/systemd1/unit/dbus_2eservice"',
            'o /org/freedesktop/systemd1/unit/dbus_2eservice',
        ):
            with self.subTest(output=malformed), self.assertRaises(acceptance.AcceptanceError):
                acceptance._parse_systemd_unit_object_path(malformed)

    def test_effective_conditions_json_parser_accepts_captured_systemd_255_output(self):
        # Captured from busctl --system --json=short on systemd 255.4.
        output = (b'{"type":"a(sbbsi)","data":[["ConditionPathExists",false,true,'
                  b'"/etc/ssh/sshd_not_to_be_run",1]]}')
        parsed = acceptance._parse_effective_conditions_json(output)
        self.assertEqual(parsed, (("ConditionPathExists", False, True,
                                   "/etc/ssh/sshd_not_to_be_run", 1),))

    def test_effective_conditions_json_rejects_unsupported_or_malformed_data(self):
        malformed = [
            b'{"type":"a(sbbsi)","data":[]} trailing',
            b'{"type":"a(sbbsi)","data":[],"result":true}',
            b'{"type":"a(sbbsi)"}',
            b'{"type":"a(sbbsi)","data":[],"extra":0}',
            b'{"type":"a(sbbsi)","type":"a(sbbsi)","data":[]}',
            b'{"type":"a(ssbbi)","data":[]}',
            b'{"type":"a(sbbsi)","data":null}',
            b'{"type":"z","data":[]}',
            b'{"type":"a(sbbsi)","data":[[]]}',
            b'{"type":"a(sbbsi)","data":[["ConditionPathExists",false,true,"/marker"]]}',
            b'{"type":"a(sbbsi)","data":[["ConditionPathExists",false,true,"/marker",1,2]]}',
            b'{"type":"a(sbbsi)","data":[["ConditionPathExists",0,true,"/marker",1]]}',
            b'{"type":"a(sbbsi)","data":[["ConditionPathExists",false,true,"/marker",true]]}',
            b'{"type":"a(sbbsi)","data":[["ConditionPathExists",false,true,"/marker",2147483648]]}',
            b'{"type":"a(sbbsi)","data":[["ConditionPathExists",false,true,"/marker",-2147483649]]}',
            b'{"type":"a(sbbsi)","data":[["ConditionPathExists",false,true,"/marker",NaN]]}',
        ]
        for output in malformed:
            with self.subTest(output=output), self.assertRaises(acceptance.AcceptanceError):
                acceptance._parse_effective_conditions_json(output)
        with self.assertRaises(acceptance.AcceptanceError):
            acceptance._parse_effective_conditions_json(b" " * 65537)

        valid_record = ["other", False, True, "/unrelated", 1]
        exact_limit = json.dumps({"type": "a(sbbsi)", "data": [valid_record]},
                                 separators=(",", ":" )).encode()
        padded = exact_limit + b" " * (16384 - len(exact_limit))
        self.assertEqual(len(padded), 16384)
        self.assertEqual(len(acceptance._parse_effective_conditions_json(padded)), 1)
        with self.assertRaises(acceptance.AcceptanceError):
            acceptance._parse_effective_conditions_json(padded + b" ")

        records = [["other", False, True, f"/unrelated/{index}", 1] for index in range(128)]
        self.assertEqual(len(acceptance._parse_effective_conditions_json(
            json.dumps({"type": "a(sbbsi)", "data": records}).encode())), 128)

        records = [["other", False, True, f"/unrelated/{index}", 1] for index in range(129)]
        with self.assertRaises(acceptance.AcceptanceError):
            acceptance._parse_effective_conditions_json(
                json.dumps({"type": "a(sbbsi)", "data": records}).encode())

    def test_systemd_string_property_json_is_typed_bounded_and_unambiguous(self):
        self.assertEqual(acceptance._parse_systemd_string_property_json(
            b'{"type":"s","data":"loaded"}'), "loaded")
        malformed = (
            b'{"type":"s","data":"loaded"} trailing',
            b'{"type":"s","data":"loaded","extra":0}',
            b'{"type":"s","type":"s","data":"loaded"}',
            b'{"type":"u","data":"loaded"}',
            b'{"type":"s","data":1}',
            b'{"type":"s","data":null}',
            b'{"type":"s","data":NaN}',
            b'\xff',
            b" " * 4097,
        )
        for output in malformed:
            with self.subTest(output=output), self.assertRaises(acceptance.AcceptanceError):
                acceptance._parse_systemd_string_property_json(output)

    def test_maintenance_condition_state_requires_one_exact_negated_marker(self):
        marker = "/etc/little-mester-vm/code-update.in-progress"
        expected = ("ConditionPathExists", False, True, marker, 1)
        self.assertEqual(acceptance._maintenance_condition_state((expected,), marker), "present")
        self.assertEqual(acceptance._maintenance_condition_state(
            (("ConditionPathExists", False, True, marker, 0),), marker), "present")
        self.assertEqual(acceptance._maintenance_condition_state((), marker), "missing")

        wrong_marker_tuples = (
            ("ConditionFileNotEmpty", False, True, marker, 1),
            ("ConditionPathExists", True, True, marker, 1),
            ("ConditionPathExists", False, False, marker, 1),
        )
        for condition in wrong_marker_tuples:
            with self.subTest(condition=condition):
                self.assertEqual(acceptance._maintenance_condition_state((condition,), marker),
                                 "conflicting")

        for condition in (
            ("ConditionPathExists", False, True, "/etc/other-marker", 1),
            ("ConditionPathExists", False, True, f"!{marker}", 1),
        ):
            with self.subTest(condition=condition):
                self.assertEqual(acceptance._maintenance_condition_state((condition,), marker),
                                 "missing")

        for conditions in (
            (expected, expected),
            (expected, ("ConditionPathExists", False, False, marker, 0)),
        ):
            with self.subTest(conditions=conditions):
                self.assertEqual(acceptance._maintenance_condition_state(conditions, marker),
                                 "conflicting")

        unrelated = ("ConditionPathExists", False, False, "/etc/optional", 0)
        self.assertEqual(acceptance._maintenance_condition_state((unrelated, expected), marker),
                         "present")

    def test_effective_maintenance_condition_loads_then_checks_identity_state_and_policy(self):
        fixed_unit = "little-mester-vm.service"
        object_path = "/org/freedesktop/systemd1/unit/little_2dmester_2dvm_2eservice"
        marker = f"{acceptance.CONFIG}/code-update.in-progress"
        load_call = ["/usr/bin/busctl", "--system", "call", "org.freedesktop.systemd1",
                     "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager",
                     "LoadUnit", "s", fixed_unit]
        identity_call = ["/usr/bin/busctl", "--system", "--json=short", "get-property",
                         "org.freedesktop.systemd1", object_path,
                         "org.freedesktop.systemd1.Unit", "Id"]
        load_state_call = ["/usr/bin/busctl", "--system", "--json=short", "get-property",
                           "org.freedesktop.systemd1", object_path,
                           "org.freedesktop.systemd1.Unit", "LoadState"]
        conditions_call = ["/usr/bin/busctl", "--system", "--json=short", "get-property",
                           "org.freedesktop.systemd1", object_path,
                           "org.freedesktop.systemd1.Unit", "Conditions"]

        def string_reply(command, value):
            return subprocess.CompletedProcess(
                command, 0, json.dumps({"type": "s", "data": value}).encode(), b"")

        replies = [
            subprocess.CompletedProcess(load_call, 0,
                                        f'o "{object_path}"'.encode(), b""),
            string_reply(identity_call, fixed_unit),
            string_reply(load_state_call, "loaded"),
            subprocess.CompletedProcess(conditions_call, 0, json.dumps({
                "type": "a(sbbsi)", "data": [
                    ["ConditionPathExists", False, True, marker, 1],
                ]}).encode(), b""),
        ]
        with mock.patch.object(acceptance, "run", side_effect=replies) as run:
            self.assertEqual(acceptance.effective_maintenance_condition(fixed_unit), "present")
        self.assertEqual(run.call_args_list, [
            mock.call(load_call, operation="load effective systemd unit"),
            mock.call(identity_call, operation="read systemd unit Id"),
            mock.call(load_state_call, operation="read systemd unit LoadState"),
            mock.call(conditions_call, operation="read effective systemd Conditions"),
        ])

        for failed_call, expected_label in enumerate(
                ("lookup-failed", "unavailable", "unavailable", "unavailable")):
            with self.subTest(failed_call=failed_call):
                outcomes = list(replies)
                outcomes[failed_call] = acceptance.AcceptanceError("busctl failed")
                with mock.patch.object(acceptance, "run", side_effect=outcomes) as run:
                    self.assertEqual(acceptance.effective_maintenance_condition(fixed_unit),
                                     expected_label)
                self.assertEqual(run.call_count, failed_call + 1)

        for payload, label in ((b'{"type":"a(sbbsi)","data":[]}', "missing"),
                               (json.dumps({"type": "a(sbbsi)", "data": [
                                   ["ConditionPathExists", True, True, marker, 1],
                               ]}).encode(), "conflicting"),
                               (b'{bad json', "malformed/unsupported"),
                               (b'\xff', "malformed/unsupported"),
                               (b'{"type":"a(sbbsi)","data":null}', "malformed/unsupported")):
            with self.subTest(label=label):
                replies[3] = subprocess.CompletedProcess(conditions_call, 0, payload, b"")
                with mock.patch.object(acceptance, "run", side_effect=replies):
                    result = acceptance.effective_maintenance_condition(fixed_unit)
                self.assertEqual(result, label)

    def test_effective_maintenance_condition_rejects_wrong_path_identity_and_load_state(self):
        unit = system_installer.SYSTEM_UNITS[0]
        object_path = acceptance._expected_systemd_unit_object_path(unit)
        load = subprocess.CompletedProcess([], 0, f'o "{object_path}"'.encode(), b"")

        def string_reply(value):
            return subprocess.CompletedProcess([], 0, json.dumps(
                {"type": "s", "data": value}).encode(), b"")

        wrong_path = subprocess.CompletedProcess([], 0,
            b'o "/org/freedesktop/systemd1/unit/other_2eservice"', b"")
        with mock.patch.object(acceptance, "run", return_value=wrong_path) as run:
            self.assertEqual(acceptance.effective_maintenance_condition(unit),
                             "malformed/unsupported")
        run.assert_called_once()

        with mock.patch.object(acceptance, "run", side_effect=[load, string_reply("other.service")]) as run:
            self.assertEqual(acceptance.effective_maintenance_condition(unit), "identity-mismatch")
        self.assertEqual(run.call_count, 2)

        for state in ("not-found", "masked", "error"):
            with self.subTest(load_state=state), mock.patch.object(
                    acceptance, "run", side_effect=[load, string_reply(unit), string_reply(state)]) as run:
                self.assertEqual(acceptance.effective_maintenance_condition(unit),
                                 "load-state-mismatch")
            self.assertEqual(run.call_count, 3)

        malformed_identity = subprocess.CompletedProcess([], 0,
            b'{"type":"u","data":"little-mester-vm.service"}', b"")
        with mock.patch.object(acceptance, "run", side_effect=[load, malformed_identity]) as run:
            self.assertEqual(acceptance.effective_maintenance_condition(unit),
                             "malformed/unsupported")
        self.assertEqual(run.call_count, 2)

    @unittest.skipUnless(os.environ.get("LM_RUN_REAL_SYSTEMD_UNIT_TEST") == "1",
                         "opt-in: loads one installed unit definition without starting it")
    def test_live_unloaded_systemd_unit_loads_without_starting(self):
        unit = "debug-shell.service"
        unit_file = pathlib.Path("/usr/lib/systemd/system/debug-shell.service")
        if not unit_file.is_file():
            self.skipTest("debug-shell.service is not installed")

        get_unit = ["/usr/bin/busctl", "--system", "call", "org.freedesktop.systemd1",
                    "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager",
                    "GetUnit", "s", unit]
        before = subprocess.run(get_unit, stdin=subprocess.DEVNULL,
                                capture_output=True, check=False,
                                env={**os.environ, "LC_ALL": "C"})
        if before.returncode == 0:
            self.skipTest("debug-shell.service is already resident; unloaded precondition unavailable")
        self.assertIn(b"Unit debug-shell.service not loaded", before.stderr)

        result = acceptance.effective_maintenance_condition(unit)
        self.assertIn(result, {"present", "missing", "conflicting"})

        object_path = acceptance._expected_systemd_unit_object_path(unit)
        values = {}
        for property_name in ("Id", "LoadState", "ActiveState"):
            command = ["/usr/bin/busctl", "--system", "--json=short", "get-property",
                       "org.freedesktop.systemd1", object_path,
                       "org.freedesktop.systemd1.Unit", property_name]
            response = subprocess.run(command, stdin=subprocess.DEVNULL,
                                      capture_output=True, check=False,
                                      env={**os.environ, "LC_ALL": "C"})
            self.assertEqual(response.returncode, 0, response.stderr.decode("utf-8", "replace"))
            values[property_name] = acceptance._parse_systemd_string_property_json(response.stdout)
        self.assertEqual(values, {
            "Id": unit, "LoadState": "loaded", "ActiveState": "inactive",
        })

    def test_retired_system_and_parent_acceptance_modes_are_not_exposed(self):
        parser = owner.parser()
        for args in (
                ["--system-vm", "accept"],
                ["--system-vm", "workspace-accept"],
                ["--parent-accept", "--sha", "a" * 40]):
            with self.subTest(args=args), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    parser.parse_args(args)
        profile = parser.parse_args([
            "--profile-operation", "accept", "--profile-name", "default"])
        self.assertEqual(profile.profile_operation, "accept")
        self.assertEqual(profile.profile_name, "default")

    def test_acceptance_command_failure_has_bounded_sanitized_operation_diagnostic(self):
        result = subprocess.CompletedProcess(
            ["/fixed/command"], 17, b"", (
                b"safe failure detail\n"
                b"Permission denied (publickey).\n"
                b"https://alice:secret@example.com/repo\n"
                b"https://abc123456789@example.com/repo\n"
                b"Bearer ghp_1234567890abcdefghijklmnop\n"
                b"github_pat_abcdefghijklmnopqrstuvwxyz1234567890\n"
                b"-----BEGIN OPENSSH PRIVATE KEY-----\nprivate-key-material\n"
                b"-----END OPENSSH PRIVATE KEY-----\n"
                b"-----BEGIN OPENSSH PRIVATE KEY-----\nincomplete-private-key-material\n"
                b"ghp_1234567890abcdefghijklmnop\n" + b"x" * 5000))
        result.output_truncated = False
        with mock.patch.object(acceptance._STAGE_REPORTING, "run_process", return_value=result):
            with self.assertRaises(acceptance.AcceptanceError) as raised:
                acceptance.run(["/fixed/command"], operation="verify_persistence_marker_after_restart")
        message = str(raised.exception)
        self.assertIn("verify_persistence_marker_after_restart", message)
        self.assertIn("exit=17", message)
        self.assertIn("safe failure detail", message)
        self.assertNotIn("Permission denied", message)
        self.assertNotIn("alice:secret", message)
        self.assertNotIn("abc123456789", message)
        self.assertNotIn("ghp_1234567890", message)
        self.assertNotIn("github_pat_abcdefghijklmnopqrstuvwxyz", message)
        self.assertNotIn("private-key-material", message)
        self.assertNotIn("incomplete-private-key-material", message)
        self.assertLess(len(message), 1400)


    def test_guest_persistence_marker_script_uses_no_follow_dirfds_and_virtio_blk_topology(self):
        script = acceptance.GUEST_PERSISTENCE_MARKER_SCRIPT
        create = script.split('if action=="create":', 1)[1].split(
            'elif action in ("verify","remove"):', 1)[0]
        self.assertIn("os.fsync(marker_fd)", create)
        self.assertIn("os.fsync(state_fd)", create)
        for component in ('"home"', '"mester"', '".local"', '"state"'):
            self.assertIn(component, script)
        self.assertIn("os.open(component", script)
        self.assertIn("dir_fd=fds[-1]", script)
        self.assertIn("os.O_DIRECTORY|os.O_NOFOLLOW", script)
        self.assertIn("os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW", script)
        self.assertIn("os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK", script)
        self.assertIn("os.unlink(name,dir_fd=state_fd)", script)
        self.assertIn("mnt_id", script)
        self.assertIn("st_dev", script)
        self.assertIn("virtiofs", script)
        self.assertIn("virtio_blk", script)
        self.assertIn('SYSFS_ROOT = "/sys"', script)
        self.assertIn("/dev/block", script)
        self.assertNotIn("/dev/vda", script)
        self.assertNotIn("mkdir", script)
        self.assertNotRegex(script, r"\b(?:exec|eval)\s*\(")

    def test_system_acceptance_guest_probe_sources_are_fixed_and_syntax_checked(self):
        persistence_commands = tuple(
            acceptance._guest_persistence_marker_command(
                action, ".lm-system-accept-testnonce", "systemd-owner-testnonce")
            for action in ("create", "verify", "remove", "remove-if-present"))
        workspace_commands = (
            acceptance.guest_workspace_write_close_command(
                ".lm-workspace-guest-testnonce", "guest-no-sync-testnonce"),
            acceptance.guest_workspace_read_assert_command(
                ".lm-workspace-host-testnonce", "host-no-sync-testnonce"),
        )
        commands = (*persistence_commands, *workspace_commands,
                    acceptance.direct_egress_blocked_command())
        for index, command in enumerate(commands):
            with self.subTest(command=index):
                if index < len(persistence_commands):
                    self.assertLessEqual(len(command.encode("utf-8")), 3500)
                    guest_argv = ["/bin/bash", "-lc", command]
                    self.assertLessEqual(
                        sum(len(argument.encode("utf-8")) for argument in guest_argv),
                        vm.GUEST_COMMAND_BYTES_LIMIT)
                    bounded = vm.guest_command_shell_line(guest_argv, 45)
                    self.assertLessEqual(
                        len(bounded.encode("utf-8")), vm.GUEST_COMMAND_SHELL_BYTES_LIMIT)
                elif index < len(persistence_commands) + len(workspace_commands):
                    self.assertNotIn("os.fsync", command)
                    self.assertLessEqual(len(command.encode("utf-8")), 3500)
                    bounded = vm.guest_command_shell_line(["/bin/bash", "-lc", command], 45)
                    self.assertLessEqual(
                        len(bounded.encode("utf-8")), vm.GUEST_COMMAND_SHELL_BYTES_LIMIT)
                argv = shlex.split(command)
                if argv[:2] == ["python3", "-c"]:
                    source_index = 2
                elif argv[:3] == ["python3", "-I", "-c"]:
                    source_index = 3
                else:
                    self.fail(f"unexpected guest probe interpreter argv: {argv[:3]}")
                self.assertGreaterEqual(len(argv), source_index + 1)
                compile(argv[source_index], f"<fixed-system-acceptance-probe-{index}>", "exec")
                self.assertNotIn("base64", argv[source_index])

    def test_guest_persistence_marker_script_accepts_virtio_blk_and_uses_verified_dirfd(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = pathlib.Path(temporary)
            guest_root = base / "guest"
            sysfs_root = base / "sys"
            marker = ".lm-system-accept-testnonce"
            expected = "systemd-owner-acceptance-testnonce"
            (guest_root / "home/mester/.local/state").mkdir(parents=True, mode=0o700)
            (guest_root / "home").chmod(0o755)
            (guest_root / "home/mester").chmod(0o755)
            for path in (guest_root / "home/mester/.local", guest_root / "home/mester/.local/state"):
                path.chmod(0o700)
            whole_disk = sysfs_root / "devices/pci0000:00/virtio0/block/vdb"
            (whole_disk / "device").mkdir(parents=True)
            driver = sysfs_root / "bus/virtio/drivers/virtio_blk"
            driver.mkdir(parents=True)
            (whole_disk / "device/driver").symlink_to(driver)
            root_partition = whole_disk / "vdb1"
            root_partition.mkdir()
            (root_partition / "partition").write_text("1\n")
            device = os.stat(guest_root).st_dev
            dev_block = sysfs_root / "dev/block"
            dev_block.mkdir(parents=True)
            (dev_block / f"{os.major(device)}:{os.minor(device)}").symlink_to(root_partition)

            script = acceptance.GUEST_PERSISTENCE_MARKER_SCRIPT.replace(
                'ROOT_PATH = "/"', f"ROOT_PATH = {str(guest_root)!r}").replace(
                'SYSFS_ROOT = "/sys"', f"SYSFS_ROOT = {str(sysfs_root)!r}")

            def invoke(action):
                return subprocess.run(
                    ["python3", "-c", script, action, marker, expected],
                    text=True, capture_output=True, check=False)

            absent_cleanup = invoke("remove-if-present")
            self.assertEqual(absent_cleanup.returncode, 0, absent_cleanup.stderr)
            marker_path = guest_root / "home/mester/.local/state" / marker
            marker_path.write_bytes(expected.encode("ascii")[:9])
            marker_path.chmod(0o600)
            partial_cleanup = invoke("remove-if-present")
            self.assertEqual(partial_cleanup.returncode, 0, partial_cleanup.stderr)
            self.assertFalse(marker_path.exists())
            created = invoke("create")
            self.assertEqual(created.returncode, 0, created.stderr)
            marker_path = guest_root / "home/mester/.local/state" / marker
            self.assertEqual(marker_path.read_text(), expected)
            marker_path.write_text(expected + "-changed", encoding="ascii")
            changed = invoke("verify")
            self.assertNotEqual(changed.returncode, 0)
            self.assertIn("marker_content", changed.stderr)
            marker_path.write_text(expected, encoding="ascii")
            verified = invoke("verify")
            self.assertEqual(verified.returncode, 0, verified.stderr)
            removed = invoke("remove")
            self.assertEqual(removed.returncode, 0, removed.stderr)
            self.assertFalse(marker_path.exists())
            absent_cleanup = invoke("remove-if-present")
            self.assertEqual(absent_cleanup.returncode, 0, absent_cleanup.stderr)
            missing = invoke("verify")
            self.assertNotEqual(missing.returncode, 0)

    def test_guest_persistence_marker_refuses_symlink_at_every_path_component(self):
        components = ("home", "mester", ".local", "state")
        with tempfile.TemporaryDirectory() as temporary:
            base = pathlib.Path(temporary)
            sysfs_root = base / "sys"
            script_template = acceptance.GUEST_PERSISTENCE_MARKER_SCRIPT
            expected = "systemd-owner-acceptance-testnonce"
            marker = ".lm-system-accept-testnonce"
            for index, component in enumerate(components):
                guest_root = base / f"guest-{index}"
                target = base / f"outside-{index}"
                target.mkdir()
                parent = guest_root
                parent.mkdir()
                for prior in components[:index]:
                    parent = parent / prior
                    parent.mkdir(mode=0o700)
                (parent / component).symlink_to(target, target_is_directory=True)
                script = script_template.replace(
                    'ROOT_PATH = "/"', f"ROOT_PATH = {str(guest_root)!r}").replace(
                    'SYSFS_ROOT = "/sys"', f"SYSFS_ROOT = {str(sysfs_root)!r}")
                result = subprocess.run(
                    ["python3", "-c", script, "create", marker, expected],
                    text=True, capture_output=True, check=False)
                self.assertNotEqual(result.returncode, 0, component)
                self.assertFalse((target / marker).exists(), component)

    def test_guest_persistence_marker_fails_closed_for_non_virtio_blk_root(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = pathlib.Path(temporary)
            guest_root = base / "guest"
            sysfs_root = base / "sys"
            (guest_root / "home/mester/.local/state").mkdir(parents=True, mode=0o700)
            (guest_root / "home").chmod(0o755)
            (guest_root / "home/mester").chmod(0o755)
            for path in (guest_root / "home/mester/.local", guest_root / "home/mester/.local/state"):
                path.chmod(0o700)
            block = sysfs_root / "devices/pci0000:00/block/vdb"
            (block / "device").mkdir(parents=True)
            other_driver = sysfs_root / "bus/pci/drivers/other"
            other_driver.mkdir(parents=True)
            (block / "device/driver").symlink_to(other_driver)
            device = os.stat(guest_root).st_dev
            dev_block = sysfs_root / "dev/block"
            dev_block.mkdir(parents=True)
            (dev_block / f"{os.major(device)}:{os.minor(device)}").symlink_to(block)
            script = acceptance.GUEST_PERSISTENCE_MARKER_SCRIPT.replace(
                'ROOT_PATH = "/"', f"ROOT_PATH = {str(guest_root)!r}").replace(
                'SYSFS_ROOT = "/sys"', f"SYSFS_ROOT = {str(sysfs_root)!r}")
            result = subprocess.run(
                ["python3", "-c", script, "create", ".lm-system-accept-testnonce",
                 "systemd-owner-acceptance-testnonce"],
                text=True, capture_output=True, check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse((guest_root / "home/mester/.local/state/.lm-system-accept-testnonce").exists())


    def test_shared_guest_hostname_contract_enforces_dns_single_label_bounds(self):
        build = lambda name: bootstrap.build_foundation(
            name=name, uid=1000, ssh_key="ssh-ed25519 AAAA control",
            workspace="disk", helper="/usr/local/libexec/lm-guest-user-dirs.py")
        for hostname in ("a", "Z", "a-b", "a" * 63):
            with self.subTest(hostname=hostname):
                self.assertEqual(build(hostname)["hostname"], hostname)
                self.assertLessEqual(len(hostname.encode("ascii")), 63)
        for hostname in ("", "-a", "a-", "a" * 64, "bad_name", "bad.name",
                         "nonascii-ñ", "bad\nname"):
            with self.subTest(hostname=hostname), self.assertRaises(ValueError):
                build(hostname)

    def test_smoke_and_system_use_same_provisioning_builder_with_workspace_specific_adaptation(self):
        helper = "/usr/local/sbin/mester-v3-user-dirs.py"
        smoke_script = bootstrap.provision_script(1234, "virtiofs", helper)
        smoke_yaml = bootstrap.render_smoke_cloud_init(
            "smoke-v3", 1234,
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIE7zJmK1W1h3V4eA7qQKX8U4n9x0z8m1c2b3d4e5f6g7 test")
        system_script = bootstrap.provision_script(
            1000, "virtiofs", "/usr/local/libexec/lm-guest-user-dirs.py")
        package_json_normalization = (
            "python3 -I /usr/local/libexec/mester-vm-guest-bootstrap.py "
            "normalize-opencode-package-json")
        for provision in (smoke_script, system_script):
            with self.subTest(provision="shared npm install"):
                self.assertLess(
                    provision.index(f"npm install --global {bootstrap._opencode_version_policy().PACKAGE_SPEC}"),
                    provision.index(package_json_normalization))
        self.assertIn("guest-bootstrap.py\" smoke-cloud-init", (ROOT / "lib/vm/cloud-init.sh").read_text())
        self.assertIn("apt-get install -y docker-ce docker-ce-cli containerd.io", smoke_script)
        self.assertIn("apt-get install -y docker-ce docker-ce-cli containerd.io", system_script)
        self.assertIn("/workspace virtiofs", smoke_script)
        self.assertIn("workspace /workspace virtiofs", system_script)
        self.assertNotIn("/home/mester/workspace", system_script)
        guest_mount_source = inspect.getsource(vm._guest_workspace_mount)
        self.assertIn("mountpoint -q /workspace", guest_mount_source)
        self.assertNotIn("sudo -n", guest_mount_source)
        self.assertIn("export DOCKER_HOST=unix:///run/user/1234/docker.sock", smoke_yaml)
        self.assertIn("NO_PROXY=localhost,127.0.0.1,10.0.2.100", smoke_yaml)
        self.assertIn("disable_root: true", smoke_yaml)
        self.assertIn("docker-ce-rootless-extras", smoke_yaml)
        self.assertIn("nodejs libnode-dev build-essential", smoke_yaml)
        self.assertNotIn("apt-get install -y ca-certificates curl uidmap dbus-user-session slirp4netns fuse-overlayfs kmod iptables nodejs npm",
                         smoke_yaml)
        bootstrap_start = smoke_yaml.index(
            "  - path: /usr/local/libexec/mester-vm-guest-bootstrap.py\n")
        bootstrap_end = smoke_yaml.find("\n  - path:", bootstrap_start + 1)
        bootstrap_block = smoke_yaml[bootstrap_start:bootstrap_end]
        bootstrap_match = re.search(
            r"(?m)^    content: ([A-Za-z0-9+/=]+)$", bootstrap_block)
        self.assertIsNotNone(bootstrap_match)
        embedded_source = base64.b64decode(bootstrap_match.group(1)).decode("utf-8")
        self.assertIn('NPM_CHANNEL_URL = "https://registry.npmjs.org/npm/next-10"',
                      embedded_source)
        status_start = smoke_yaml.index(
            f"  - path: {bootstrap.CLOUD_INIT_STATUS_HELPER}\n")
        status_end = smoke_yaml.find("\n  - path:", status_start + 1)
        status_block = smoke_yaml[status_start:status_end]
        self.assertIn("owner: root:root", status_block)
        self.assertIn("permissions: '0644'", status_block)
        status_match = re.search(r"(?m)^    content: ([A-Za-z0-9+/=]+)$", status_block)
        self.assertIsNotNone(status_match)
        self.assertEqual(base64.b64decode(status_match.group(1), validate=True),
                         (ROOT / "lib/vm/cloud-init-status.py").read_bytes())
        generated = bootstrap.build_foundation(
            name="system-test", uid=1000, ssh_key="ssh-ed25519 AAAA test",
            workspace="disk", helper="/usr/local/libexec/lm-guest-user-dirs.py")
        self.assertEqual(
            base64.b64decode(next(item for item in generated["write_files"]
                                  if item["path"] == bootstrap.NPM_GUEST_HELPER)["content"]),
            (ROOT / "lib/vm/guest-bootstrap.py").read_bytes())

    def test_opencode_package_json_normalization_sets_0644_idempotently(self):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="vm-opencode-package-") as temporary:
            target = pathlib.Path(temporary) / "package.json"
            target.write_text(
                json.dumps({"version": bootstrap._opencode_version_policy().SUPPORTED_VERSION}) + "\n",
                encoding="utf-8")
            target.chmod(0o755)
            inspected = [
                mock.Mock(st_mode=stat.S_IFREG | 0o755, st_uid=0, st_gid=0),
                mock.Mock(st_mode=stat.S_IFREG | 0o644, st_uid=0, st_gid=0),
                mock.Mock(st_mode=stat.S_IFREG | 0o644, st_uid=0, st_gid=0),
                mock.Mock(st_mode=stat.S_IFREG | 0o644, st_uid=0, st_gid=0),
            ]
            with mock.patch.object(
                    bootstrap.os, "fstat", side_effect=inspected) as fstat:
                bootstrap.normalize_opencode_package_json(target)
                bootstrap.normalize_opencode_package_json(target)
            self.assertEqual(fstat.call_count, 4)
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o644)

    def test_opencode_package_json_normalization_refuses_invalid_targets_without_chmod(self):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="vm-opencode-package-") as temporary:
            root = pathlib.Path(temporary)
            target = root / "package.json"
            target.write_text(
                json.dumps({"version": bootstrap._opencode_version_policy().SUPPORTED_VERSION}) + "\n",
                encoding="utf-8")
            target.chmod(0o755)

            symlink = root / "package-link.json"
            symlink.symlink_to(target)
            with self.assertRaises(bootstrap.NpmBootstrapError):
                bootstrap.normalize_opencode_package_json(symlink)
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o755)

            directory = root / "package-directory"
            directory.mkdir(mode=0o755)
            directory.chmod(0o755)
            with self.assertRaises(bootstrap.NpmBootstrapError):
                bootstrap.normalize_opencode_package_json(directory)
            self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o755)

            for uid, gid in ((1000, 0), (0, 1000)):
                with self.subTest(uid=uid, gid=gid):
                    synthetic_info = mock.Mock(
                        st_mode=stat.S_IFREG | 0o755, st_uid=uid, st_gid=gid)
                    with mock.patch.object(
                            bootstrap.os, "fstat", return_value=synthetic_info):
                        with self.assertRaisesRegex(
                                bootstrap.NpmBootstrapError, "root:root"):
                            bootstrap.normalize_opencode_package_json(target)
                    self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o755)

    def test_npm_channel_metadata_and_sha512_are_strictly_validated(self):
        artifact = b"npm fixture artifact"
        integrity = "sha512-" + base64.b64encode(hashlib.sha512(artifact).digest()).decode("ascii")
        metadata = {
            "name": "npm",
            "version": "10.9.11",
            "engines": {"node": "^18.17.0 || >=20.5.0"},
            "dist": {
                "tarball": "https://registry.npmjs.org/npm/-/npm-10.9.11.tgz",
                "integrity": integrity,
                "unpackedSize": 123,
            },
        }
        resolved = bootstrap.validate_npm_metadata(metadata)
        self.assertEqual(resolved["version"], "10.9.11")
        self.assertEqual(resolved["node_range"], "^18.17.0 || >=20.5.0")
        bootstrap.verify_npm_integrity(artifact, integrity)
        with self.assertRaises(bootstrap.NpmBootstrapError):
            bootstrap.verify_npm_integrity(artifact + b"tampered", integrity)
        for update in (
            {"version": "11.0.0"},
            {"version": "10.9.11-rc.1"},
            {"dist": {**metadata["dist"], "tarball": "https://attacker.invalid/npm.tgz"}},
            {"dist": {**metadata["dist"], "integrity": "sha1-deadbeef"}},
            {"engines": {}},
        ):
            invalid = {**metadata, **update}
            with self.subTest(update=update), self.assertRaises(bootstrap.NpmBootstrapError):
                bootstrap.validate_npm_metadata(invalid)

    def test_npm_global_prefix_setup_preserves_other_and_user_configuration(self):
        with tempfile.TemporaryDirectory(prefix="lm-npm-global-config-") as temporary:
            root = pathlib.Path(temporary)
            config = root / "usr/etc/npmrc"
            bootstrap._ensure_global_prefix_config(config)
            self.assertEqual(config.read_text(), "prefix=/usr/local\n")

            config.write_text("cache=/tmp/npm-cache\n")
            bootstrap._ensure_global_prefix_config(config)
            self.assertEqual(config.read_text(),
                             "cache=/tmp/npm-cache\nprefix=/usr/local\n")

            custom = root / "custom.npmrc"
            custom.write_text("prefix=/custom/global\ncache=/tmp/npm-cache\n")
            custom.chmod(0o644)
            before = custom.read_bytes()
            bootstrap._ensure_global_prefix_config(custom)
            self.assertEqual(custom.read_bytes(), before)

            target = root / "target.npmrc"
            target.write_text("prefix=/usr/local\n")
            linked = root / "linked.npmrc"
            linked.symlink_to(target)
            with self.assertRaises(bootstrap.NpmBootstrapError):
                bootstrap._ensure_global_prefix_config(linked)

    def test_npm_policy_accepts_prefix_derived_globalconfig_and_rejects_bad_values(self):
        version = "10.9.11"
        node_range = "^18.17.0 || >=20.5.0"
        package_files = {
            "package/package.json": json.dumps({
                "name": "npm", "version": version,
                "engines": {"node": node_range},
                "bin": {"npm": "bin/npm-cli.js", "npx": "bin/npx-cli.js"},
            }).encode(),
            "package/bin/npm-cli.js": b"#!/usr/bin/env node\n",
            "package/bin/npx-cli.js": b"#!/usr/bin/env node\n",
            "package/node_modules/node-gyp/bin/node-gyp.js": b"#!/usr/bin/env node\n",
            "package/node_modules/semver/package.json": b'{"name":"semver","version":"7.6.3"}',
        }
        archive_bytes = io.BytesIO()
        with tarfile.open(fileobj=archive_bytes, mode="w:gz") as archive:
            for name, content in package_files.items():
                member = tarfile.TarInfo(name)
                member.size = len(content)
                member.mode = 0o755 if name.endswith(".js") else 0o644
                archive.addfile(member, io.BytesIO(content))
        artifact = archive_bytes.getvalue()
        integrity = "sha512-" + base64.b64encode(hashlib.sha512(artifact).digest()).decode("ascii")
        metadata = {
            "name": "npm", "version": version, "engines": {"node": node_range},
            "dist": {
                "tarball": f"https://registry.npmjs.org/npm/-/npm-{version}.tgz",
                "integrity": integrity,
                "unpackedSize": sum(map(len, package_files.values())),
            },
        }
        metadata_bytes = json.dumps(metadata).encode()

        class RegistryResponse(io.BytesIO):
            def __init__(self, body, url):
                super().__init__(body)
                self.url = url

            def geturl(self):
                return self.url

        cases = (
            ("expected", version, "/usr/local", "/usr/local/etc/npmrc", False),
            ("bad-version", "10.9.10", "/usr/local", "/usr/local/etc/npmrc", True),
            ("bad-prefix", version, "/opt/npm", "/usr/etc/npmrc", True),
            ("bad-globalconfig", version, "/usr/local", "/opt/etc/npmrc", True),
        )
        for label, actual_version, actual_prefix, confirmed_config, should_fail in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory(
                    prefix="lm-npm-policy-") as temporary:
                root = pathlib.Path(temporary)
                home = root / "home"
                home.mkdir()
                install_root = root / "usr/local/lib/node_modules"
                bin_dir = root / "usr/local/bin"
                selected_config = root / "usr/etc/npmrc"
                calls = {"globalconfig": 0}

                def registry_response(_opener, url, *, timeout, accept):
                    body = (metadata_bytes if url == bootstrap.NPM_CHANNEL_URL else artifact)
                    return RegistryResponse(body, url)

                def run_npm(_node, _cli, *arguments, env=None,
                            actual_version=actual_version, actual_prefix=actual_prefix,
                            selected_config=selected_config,
                            confirmed_config=confirmed_config, calls=calls):
                    if arguments == ("--version",):
                        return actual_version
                    if arguments == ("config", "get", "prefix"):
                        return actual_prefix
                    if arguments == ("config", "get", "globalconfig"):
                        calls["globalconfig"] += 1
                        return (str(selected_config) if calls["globalconfig"] == 1
                                else confirmed_config)
                    self.fail(f"unexpected npm query: {arguments!r}")

                path = f"{bin_dir}:/usr/bin:/bin"
                with mock.patch.dict(os.environ, {
                        "HOME": str(home), "PATH": path, "TOKEN": "do-not-log",
                }, clear=True), \
                        mock.patch.object(bootstrap, "_open_registry",
                                          side_effect=registry_response), \
                        mock.patch.object(bootstrap, "_node_version", return_value="18.19.1"), \
                        mock.patch.object(bootstrap, "_verify_node_engine"), \
                        mock.patch.object(bootstrap, "_run_npm", side_effect=run_npm), \
                        contextlib.redirect_stderr(io.StringIO()) as diagnostics:
                    if should_fail:
                        with self.assertRaisesRegex(
                                bootstrap.NpmBootstrapError,
                                "installed npm version or global prefix"):
                            bootstrap.install_npm(
                                install_root=str(install_root), bin_dir=str(bin_dir),
                                node="/usr/bin/node", opener=object())
                    else:
                        result = bootstrap.install_npm(
                            install_root=str(install_root), bin_dir=str(bin_dir),
                            node="/usr/bin/node", opener=object())
                        self.assertEqual(result["version"], version)
                        self.assertEqual(result["prefix"], "/usr/local")
                        self.assertEqual(result["globalconfig"], str(selected_config))

                if should_fail:
                    output = diagnostics.getvalue()
                    self.assertIn("npm bootstrap policy diagnostic:", output)
                    self.assertIn("expected_version='10.9.11'", output)
                    self.assertIn(f"observed_version='{actual_version}'", output)
                    self.assertIn("expected_prefix='/usr/local'", output)
                    self.assertIn(f"observed_prefix='{actual_prefix}'", output)
                    self.assertIn("npm_cli_realpath=", output)
                    self.assertIn("path_npm_realpath=", output)
                    self.assertNotIn("do-not-log", output)
                    self.assertLess(len(output), 4000)
                else:
                    self.assertEqual(diagnostics.getvalue(), "")
                    self.assertEqual(selected_config.read_text(), "prefix=/usr/local\n")

    def test_npm_tarball_extraction_refuses_paths_outside_package(self):
        with tempfile.TemporaryDirectory(prefix="lm-npm-tar-safety-") as temporary:
            root = pathlib.Path(temporary)
            archive_path = root / "unsafe.tgz"
            with tarfile.open(archive_path, "w:gz") as archive:
                entry = tarfile.TarInfo("package/../../outside")
                entry.size = 1
                archive.addfile(entry, io.BytesIO(b"x"))
            with self.assertRaises(bootstrap.NpmBootstrapError):
                bootstrap._safe_extract_npm(archive_path, root / "extract")
            self.assertFalse((root / "outside").exists())


    def test_native_qemu_qmp_socket_mode_tracks_umask_and_shared_validator(self):
        qemu = pathlib.Path("/usr/bin/qemu-system-x86_64")
        if not qemu.is_file():
            self.skipTest("native QEMU executable is unavailable")
        policy = vm.INSTANCE_POLICY
        with tempfile.TemporaryDirectory(prefix="native-qmp-umask-") as temporary:
            root = pathlib.Path(temporary)
            for mask, expected_mode, accepted in (
                    (0o022, 0o755, False), (0o077, 0o700, True)):
                with self.subTest(umask=oct(mask)):
                    path = root / f"qmp-{mask:o}.sock"
                    launch = (
                        "import os,sys; mask=int(sys.argv[1],8); qemu=sys.argv[2]; "
                        "path=sys.argv[3]; os.umask(mask); "
                        "os.execv(qemu,[qemu,'-nodefaults','-machine','none',"
                        "'-display','none','-S','-qmp',"
                        "'unix:'+path+',server=on,wait=off'])")
                    process = subprocess.Popen(
                        ["/usr/bin/python3", "-c", launch, f"{mask:o}", str(qemu), str(path)],
                        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL, close_fds=True, start_new_session=True)
                    try:
                        deadline = time.monotonic() + 5
                        while time.monotonic() < deadline and process.poll() is None:
                            if path.exists():
                                break
                            time.sleep(0.01)
                        self.assertIsNone(process.poll(), "native QEMU exited before creating QMP")
                        info = path.lstat()
                        self.assertTrue(stat.S_ISSOCK(info.st_mode))
                        self.assertEqual(stat.S_IMODE(info.st_mode), expected_mode)
                        self.assertEqual((info.st_uid, info.st_gid), (os.getuid(), os.getgid()))
                        if accepted:
                            policy.validate_qmp_socket(
                                path, uid=os.getuid(), gid=os.getgid())
                        else:
                            with self.assertRaises(policy.InvalidInstance):
                                policy.validate_qmp_socket(
                                    path, uid=os.getuid(), gid=os.getgid())
                    finally:
                        if process.poll() is None:
                            process.terminate()
                        try:
                            process.wait(timeout=2)
                        except subprocess.TimeoutExpired:
                            process.kill()
                            process.wait(timeout=2)

    def test_qmp_handshake_powerdown_and_pidfd_wait(self):
        with tempfile.TemporaryDirectory(prefix="lm-qmp-test-") as directory:
            path = pathlib.Path(directory) / "qmp.sock"
            transcript = pathlib.Path(directory) / "commands"
            server = textwrap.dedent("""
                import os, socket, sys
                path, transcript = sys.argv[1:]
                server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                server.bind(path); os.chmod(path, 0o600); server.listen(1)
                connection, _ = server.accept()
                connection.sendall(b'{"QMP":{"version":{},"capabilities":[]}}\\r\\n')
                with open(transcript, 'w') as output:
                    for _ in range(2):
                        line = connection.makefile('rb').readline()
                        output.write(line.decode()); output.flush()
                        connection.sendall(b'{"return":{}}\\r\\n')
                connection.close(); server.close()
            """)
            process = subprocess.Popen(["/usr/bin/python3", "-c", server, str(path), str(transcript)])
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline and not path.exists():
                time.sleep(0.01)
            try:
                vm.INSTANCE_POLICY.qmp_powerdown_and_wait(
                    process.pid, timeout_seconds=3,
                    qmp_runtime=path.parent, qmp_socket_path=path,
                    service_uid=os.getuid(), service_gid=os.getgid())
                self.assertEqual(process.wait(timeout=2), 0)
                self.assertEqual(transcript.read_text().splitlines(), [
                    '{"execute":"qmp_capabilities"}', '{"execute":"system_powerdown"}'])
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()

    def test_qmp_rejects_a_live_socket_from_the_wrong_process(self):
        with tempfile.TemporaryDirectory(prefix="lm-qmp-peer-") as directory:
            path = pathlib.Path(directory) / "qmp.sock"
            server = textwrap.dedent("""
                import os, socket, sys
                path = sys.argv[1]
                server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                server.bind(path); os.chmod(path, 0o600); server.listen(1)
                connection, _ = server.accept()
                try:
                    connection.sendall(b'{"QMP":{"version":{},"capabilities":[]}}\\r\\n')
                    connection.recv(1)
                except OSError:
                    pass
                connection.close(); server.close()
            """)
            process = subprocess.Popen(
                ["/usr/bin/python3", "-c", server, str(path)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline and not path.exists():
                time.sleep(0.01)
            try:
                with self.assertRaisesRegex(
                        vm.INSTANCE_POLICY.InvalidInstance,
                        "QMP peer differs from the exact QEMU PID"):
                    vm.INSTANCE_POLICY.qmp_query_status(
                        os.getpid(), qmp_runtime=path.parent, qmp_socket_path=path,
                        service_uid=os.getuid(), service_gid=os.getgid())
                self.assertEqual(process.wait(timeout=2), 0)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()

    def test_qmp_timeout_is_reported_for_systemd_cgroup_fallback(self):
        policy_source = (ROOT / "lib/vm/vm-instance.py").read_text()
        self.assertIn("systemd KILL fallback required", policy_source)
        self.assertIn("policy.qmp_powerdown_and_wait",
                      (ROOT / "lib/vm/profile-control.py").read_text())

    def test_qmp_powerdown_timeout_returns_failure_for_systemd_fallback(self):
        with tempfile.TemporaryDirectory(prefix="lm-qmp-timeout-") as directory:
            path = pathlib.Path(directory) / "qmp.sock"
            ready = pathlib.Path(directory) / "qmp.ready"
            server = textwrap.dedent("""
                import os, socket, sys, time
                path, ready = sys.argv[1:]
                server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                server.bind(path); os.chmod(path, 0o600); server.listen(1)
                open(ready, "w").close()
                connection, _ = server.accept()
                connection.sendall(b'{"QMP":{"version":{},"capabilities":[]}}\\r\\n')
                stream = connection.makefile('rb')
                for _ in range(2):
                    stream.readline()
                    connection.sendall(b'{"return":{}}\\r\\n')
                time.sleep(3)
            """)
            process = subprocess.Popen(
                ["/usr/bin/python3", "-c", server, str(path), str(ready)])
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline and not ready.exists():
                time.sleep(0.01)
            try:
                with self.assertRaisesRegex(
                        vm.INSTANCE_POLICY.InvalidInstance, "systemd KILL fallback required"):
                    vm.INSTANCE_POLICY.qmp_powerdown_and_wait(
                        process.pid, timeout_seconds=0.2,
                        qmp_runtime=path.parent, qmp_socket_path=path,
                        service_uid=os.getuid(), service_gid=os.getgid())
            finally:
                process.kill()
                process.wait()


class WorkspaceNoSyncVisibilityTests(unittest.TestCase):
    def test_shared_probe_requires_an_explicit_executor(self):
        with self.assertRaisesRegex(ValueError, "explicit guest executor"):
            acceptance.workspace_immediate_no_sync_probe(
                pathlib.Path("/not-created"), owner_uid=os.getuid(),
                owner_gid=os.getgid(), guest_exec=None)

    def test_shared_probe_observes_both_closed_writes_without_fsync_and_cleans_fixtures(self):
        with tempfile.TemporaryDirectory(prefix="workspace-no-sync-") as temporary:
            workspace = pathlib.Path(temporary)
            operations = []

            def run_guest_fixture(_context, command: str, *, operation: str):
                operations.append(operation)
                argv = shlex.split(command)
                self.assertEqual(argv[:3], ["python3", "-I", "-c"])
                source = argv[3]
                self.assertNotIn("os.fsync", source)
                match = re.search(r"path='/workspace/([^']+)'", source)
                self.assertIsNotNone(match)
                target = workspace / match.group(1)
                source = source.replace(match.group(0), f"path={str(target)!r}")
                source = source.replace("st.st_uid!=1000", f"st.st_uid!={os.getuid()}")
                source = source.replace("st.st_gid!=1000", f"st.st_gid!={os.getgid()}")
                result = subprocess.run(
                    [sys.executable, "-I", "-c", source], stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=3, check=False)
                self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))

            with (mock.patch.object(acceptance.os, "fsync",
                                    side_effect=AssertionError("no-sync probe called fsync"))):
                acceptance.workspace_immediate_no_sync_probe(
                    workspace, owner_uid=os.getuid(), owner_gid=os.getgid(),
                    guest_exec=run_guest_fixture)

            self.assertEqual(operations, [
                "verify_workspace_host_write_close_without_sync",
                "verify_workspace_guest_write_close_without_sync",
            ])
            self.assertEqual(list(workspace.iterdir()), [])


class HostAssignedWorkspaceLaunchTests(unittest.TestCase):
    def test_unassigned_profile_cannot_launch_with_only_stale_share_socket(self):
        service = pwd.getpwuid(os.geteuid())
        instance = SimpleNamespace(
            kind="profile", name="profile-unassigned", vm_user=service.pw_name,
            vm_uid=service.pw_uid, vm_gid=service.pw_gid,
            base_path=pathlib.Path("/run/profile-unassigned/base.qcow2"),
            qmp_runtime=pathlib.Path("/run/profile-unassigned/qmp"),
            workspace_mode="host-assigned", workspace_path=None,
            workspace_socket=pathlib.Path(
                "/run/profile-unassigned/workspace/virtiofs.sock"))
        with (mock.patch.object(vm, "_verify_kvm_access"),
              mock.patch.object(vm, "_validate_runtime_directory"),
              mock.patch.object(vm, "_verify_workspace_share") as verify_share,
              self.assertRaisesRegex(vm.Refused, "host-assigned profile workspace is not assigned")):
            vm.prepare_qemu_launch(instance, profile_artifacts={})
        verify_share.assert_not_called()


class LocalGuestCommandTimeoutTests(unittest.TestCase):
    """Exercise GNU timeout descendant cleanup through a real local sshd."""

    TIMEOUT_RECORD_FIELDS = frozenset({"pid", "ppid", "pgid", "sid", "starttime"})

    @classmethod
    def valid_timeout_record(cls, record: object) -> bool:
        return (type(record) is dict and set(record) == cls.TIMEOUT_RECORD_FIELDS
                and all(type(record.get(key)) is int for key in cls.TIMEOUT_RECORD_FIELDS)
                and record["pid"] > 1 and record["ppid"] > 0
                and record["pgid"] > 1 and record["sid"] > 1
                and record["starttime"] > 0)

    @classmethod
    def read_timeout_fixture_records(
            cls, paths: tuple[pathlib.Path, ...]) -> tuple[list[dict[str, int]], list[str]]:
        records = []
        errors = []
        for path in paths:
            try:
                info = os.lstat(path)
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                        or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                        or info.st_size > 1024):
                    errors.append(f"{path.name}:unsafe-metadata")
                    continue
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
                try:
                    opened = os.fstat(fd)
                    if ((opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino)
                            or not stat.S_ISREG(opened.st_mode)
                            or opened.st_uid != os.getuid()
                            or stat.S_IMODE(opened.st_mode) != 0o600
                            or opened.st_nlink != 1 or opened.st_size > 1024):
                        errors.append(f"{path.name}:changed-metadata")
                        continue
                    raw = os.read(fd, 1025)
                finally:
                    os.close(fd)
                if len(raw) != info.st_size or len(raw) > 1024:
                    errors.append(f"{path.name}:changed-or-oversized")
                    continue
                record = json.loads(raw)
            except FileNotFoundError:
                errors.append(f"{path.name}:missing")
                continue
            except (OSError, UnicodeError, json.JSONDecodeError):
                errors.append(f"{path.name}:partial-or-unreadable")
                continue
            if not cls.valid_timeout_record(record):
                errors.append(f"{path.name}:invalid-identity")
                continue
            records.append(record)
        if len({record["pid"] for record in records}) != len(records):
            errors.append("duplicate-pid")
            records = []
        return records, errors

    @classmethod
    def refresh_timeout_fixture_records(
            cls, paths: tuple[pathlib.Path, ...],
            previous: list[dict[str, int]]) -> tuple[list[dict[str, int]], list[str]]:
        current, errors = cls.read_timeout_fixture_records(paths)
        merged: dict[int, dict[str, int]] = {}
        conflicted = set()
        for record in (*previous, *current):
            if not cls.valid_timeout_record(record):
                errors.append("previous-record-invalid")
                continue
            pid = record["pid"]
            prior = merged.get(pid)
            if prior is not None and prior != record:
                conflicted.add(pid)
                errors.append("identity-changed")
            else:
                merged[pid] = record
        for pid in conflicted:
            merged.pop(pid, None)
        return list(merged.values()), errors

    @classmethod
    def cleanup_timeout_fixture_records(
            cls, paths: tuple[pathlib.Path, ...],
            previous: list[dict[str, int]]) -> tuple[list[dict[str, int]], list[str],
                                                       list[dict[str, int]]]:
        records, errors = cls.refresh_timeout_fixture_records(paths, previous)
        survivors = cls.stop_recorded_timeout_groups(records)
        return records, errors, survivors

    @staticmethod
    def process_identity(pid: int) -> dict[str, int | str] | None:
        if type(pid) is not int or pid < 1:
            return None
        try:
            fields = pathlib.Path(f"/proc/{pid}/stat").read_text(
                encoding="ascii").rsplit(")", 1)[1].strip().split()
            return {"pid": pid, "ppid": int(fields[1]), "state": fields[0],
                    "pgid": int(fields[2]), "sid": int(fields[3]),
                    "starttime": int(fields[19])}
        except (FileNotFoundError, ProcessLookupError, OSError, IndexError, ValueError):
            return None

    @classmethod
    def process_is_running(cls, record: dict[str, int]) -> bool:
        pid = record.get("pid")
        if not cls.valid_timeout_record(record):
            return False
        current = cls.process_identity(pid)
        if current is None:
            return False
        return (current["pid"] == pid
                and current["starttime"] == record.get("starttime")
                and current["pgid"] == record.get("pgid")
                and current["sid"] == record.get("sid")
                and current["state"] != "Z")

    @classmethod
    def stop_recorded_timeout_groups(
            cls, records: list[dict[str, int]]) -> list[dict[str, int]]:
        groups = {(record.get("pgid"), record.get("sid")) for record in records}
        for pgid, sid in groups:
            members = [record for record in records
                       if record.get("pgid") == pgid and record.get("sid") == sid]
            # Recovery never targets a reusable PGID. Open a pidfd only after
            # validating the recorded identity, recheck after open, then signal
            # that exact process (not its group).
            if (type(pgid) is not int or type(sid) is not int or pgid <= 1 or sid <= 1
                    or pgid == os.getpgrp()):
                continue
            for signum, wait_seconds in ((signal.SIGTERM, 0.5), (signal.SIGKILL, 0.5)):
                for record in members:
                    if not cls.process_is_running(record):
                        continue
                    if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
                        continue
                    try:
                        pidfd = os.pidfd_open(record["pid"], 0)
                    except (ProcessLookupError, OSError):
                        continue
                    try:
                        if cls.process_is_running(record):
                            try:
                                signal.pidfd_send_signal(pidfd, signum)
                            except (ProcessLookupError, OSError):
                                pass
                    finally:
                        os.close(pidfd)
                deadline = time.monotonic() + wait_seconds
                while (time.monotonic() < deadline
                       and any(cls.process_is_running(record) for record in members)):
                    time.sleep(0.02)
        return [record for record in records if cls.process_is_running(record)]

    @staticmethod
    def capture_stdout(path: pathlib.Path, operation):
        saved_stdout = os.dup(1)
        capture_fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.dup2(capture_fd, 1)
            return operation()
        finally:
            os.dup2(saved_stdout, 1)
            os.close(saved_stdout)
            os.close(capture_fd)

    def test_partial_record_refresh_in_exception_cleanup_kills_only_verified_group(self):
        with tempfile.TemporaryDirectory(prefix="timeout-fixture-refresh-") as temporary:
            root = pathlib.Path(temporary)
            process = subprocess.Popen(
                [sys.executable, "-c",
                 "import signal,time; signal.signal(signal.SIGTERM,signal.SIG_IGN); "
                 "print('READY',flush=True); time.sleep(30)"],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                text=True, close_fds=True, start_new_session=True)
            try:
                self.assertIsNotNone(process.stdout)
                ready, _, _ = select.select([process.stdout], [], [], 3)
                self.assertTrue(ready, "cleanup fixture did not become ready")
                self.assertEqual(process.stdout.readline().strip(), "READY")
                observed = self.process_identity(process.pid)
                self.assertIsNotNone(observed)
                record = {key: int(observed[key]) for key in self.TIMEOUT_RECORD_FIELDS}
                valid_path = root / "command.record"
                partial_path = root / "child.record"
                valid_path.write_text(json.dumps(record), encoding="ascii")
                valid_path.chmod(0o600)
                partial_path.write_bytes(b'{"pid":')
                partial_path.chmod(0o600)
                recovered, errors, survivors = [], [], []

                with self.assertRaisesRegex(RuntimeError, "injected caller failure"):
                    try:
                        raise RuntimeError("injected caller failure")
                    finally:
                        recovered, errors, survivors = self.cleanup_timeout_fixture_records(
                            (valid_path, partial_path), [])

                self.assertEqual(len(recovered), 1, errors)
                self.assertIn("child.record:partial-or-unreadable", errors)
                self.assertEqual(survivors, [])
                self.assertIsNotNone(process.poll(), "verified process group survived SIGKILL")
            finally:
                if process.poll() is None:
                    process.kill()
                process.wait(timeout=2)
                if process.stdout is not None:
                    process.stdout.close()

    def test_process_identity_mismatch_is_never_signaled_as_a_timeout_group(self):
        process = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            close_fds=True, start_new_session=True)
        try:
            observed = self.process_identity(process.pid)
            self.assertIsNotNone(observed)
            record = {key: int(observed[key]) for key in self.TIMEOUT_RECORD_FIELDS}
            record["starttime"] += 1
            self.assertEqual(self.stop_recorded_timeout_groups([record]), [])
            self.assertIsNone(process.poll(), "stale starttime identity must not signal a reused PID")
        finally:
            process.terminate()
            try:
                process.wait(timeout=1)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=1)

    def test_generated_gnu_timeout_fixture_and_status_output_have_exact_two_lines(self):
        with tempfile.TemporaryDirectory(prefix="timeout-status-output-") as temporary:
            root = pathlib.Path(temporary)
            records_directory = root / "records"
            records_directory.mkdir(mode=0o700)
            timeout_binary = gnu_timeout_fixture.extract_verified_timeout(
                root / "verified-gnu-coreutils")
            record_path = records_directory / "command-pids"
            record_paths = (record_path, pathlib.Path(str(record_path) + ".child"))
            records = []
            command = gnu_timeout_contract.timeout_status_command(
                ROOT / "tests/fixtures/profile-ssh-guest-command.py", record_path,
                timeout_binary=timeout_binary)
            for invalid_binary in (
                    "relative-timeout", str(root / ".." / "unsafe-timeout"),
                    str(root / "timeout\nunsafe")):
                with self.subTest(timeout_binary=invalid_binary), self.assertRaisesRegex(
                        ValueError, "binary path is invalid"):
                    gnu_timeout_contract.timeout_status_command(
                        ROOT / "tests/fixtures/profile-ssh-guest-command.py", record_path,
                        timeout_binary=invalid_binary)
            active_error = None
            try:
                started = time.monotonic()
                result = subprocess.run(
                    ["/bin/bash", "-lc", command], stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=8, check=False)
                elapsed = time.monotonic() - started
                self.assertEqual(result.returncode, 0,
                                 result.stderr.decode("utf-8", "replace"))
                self.assertEqual(
                    result.stdout, b"guest-timeout-started\nLM_PROFILE_TIMEOUT_STATUS=137\n")
                self.assertEqual(
                    gnu_timeout_contract.parse_timeout_status_output(result.stdout), 137)
                self.assertGreaterEqual(elapsed, 0.8)
                self.assertLess(elapsed, 5.0)

                records, errors = self.read_timeout_fixture_records(record_paths)
                self.assertEqual(len(records), 2, errors)
                self.assertEqual(errors, [])
                parent, descendant = records
                self.assertEqual(parent["pgid"], parent["ppid"])
                self.assertEqual(descendant["ppid"], parent["pid"])
                self.assertEqual(descendant["pgid"], parent["pgid"])
                self.assertEqual(descendant["sid"], parent["sid"])
                # GNU timeout signals its process group; allow the asynchronously
                # delivered SIGKILL to settle before asserting the procfs view.
                cleanup_deadline = time.monotonic() + 1.0
                while (time.monotonic() < cleanup_deadline
                       and any(self.process_is_running(record) for record in records)):
                    time.sleep(0.02)
                self.assertEqual([self.process_is_running(record) for record in records],
                                 [False, False])

                inspection = subprocess.run(
                    ["/usr/bin/python3", "-I",
                     str(ROOT / "tests/fixtures/profile-ssh-guest-command.py"),
                     "inspect-timeout", str(record_path)],
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE, timeout=6, check=False)
                self.assertEqual(inspection.returncode, 0,
                                 inspection.stderr.decode("utf-8", "replace"))
                evidence = json.loads(inspection.stdout)
                self.assertEqual(evidence["record_errors"], [])
                self.assertEqual(evidence["cleanup_signals"], [],
                                 "GNU timeout should kill its complete process group itself")
                self.assertTrue(evidence["anchors_removed"])
                self.assertEqual(list(records_directory.iterdir()), [])
            except BaseException as error:
                active_error = error
                raise
            finally:
                if record_path.exists() or pathlib.Path(str(record_path) + ".child").exists():
                    recovered, cleanup_errors, survivors = self.cleanup_timeout_fixture_records(
                        record_paths, records)
                    if cleanup_errors or survivors:
                        detail = (f"records={recovered!r} errors={cleanup_errors!r} "
                                  f"survivors={survivors!r}")
                        if active_error is not None and hasattr(active_error, "add_note"):
                            active_error.add_note("timeout fixture exception cleanup: " + detail)
                        else:
                            self.fail("timeout fixture exception cleanup failed: " + detail)

    def test_timeout_fixture_parent_record_failure_does_not_launch_an_untracked_child(self):
        with tempfile.TemporaryDirectory(prefix="timeout-fixture-setup-failure-") as temporary:
            root = pathlib.Path(temporary)
            timeout_binary = gnu_timeout_fixture.extract_verified_timeout(
                root / "verified-gnu-coreutils")
            fixture = ROOT / "tests/fixtures/profile-ssh-guest-command.py"
            record_path = root / "occupied-parent.record"
            child_record_path = pathlib.Path(str(record_path) + ".child")
            sentinel = subprocess.Popen(
                ["/usr/bin/python3", "-I", str(fixture),
                 "timeout-resistant", str(record_path)],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, close_fds=True, start_new_session=True)
            observed_records = []

            def fixture_children() -> list[dict[str, int]]:
                children = []
                fixture_bytes = os.fsencode(fixture)
                record_bytes = os.fsencode(child_record_path)
                for process_path in pathlib.Path("/proc").iterdir():
                    if not process_path.name.isdecimal():
                        continue
                    try:
                        command_line = (process_path / "cmdline").read_bytes()
                    except (FileNotFoundError, PermissionError, ProcessLookupError):
                        continue
                    if fixture_bytes not in command_line or record_bytes not in command_line:
                        continue
                    identity = self.process_identity(int(process_path.name))
                    if identity is not None:
                        children.append({
                            key: int(identity[key])
                            for key in self.TIMEOUT_RECORD_FIELDS
                        })
                return children

            try:
                ready_deadline = time.monotonic() + 3
                while time.monotonic() < ready_deadline and not record_path.exists():
                    if sentinel.poll() is not None:
                        self.fail("sentinel process exited before creating the occupied record")
                    time.sleep(0.01)
                sentinel_record, errors = self.read_timeout_fixture_records((record_path,))
                self.assertEqual(len(sentinel_record), 1, errors)
                original_record = record_path.read_bytes()

                result = subprocess.run(
                    [str(timeout_binary), "--signal=KILL", "3s",
                     "/usr/bin/python3", "-I", str(fixture),
                     "timeout-parent-exits", str(record_path)],
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE, timeout=5, check=False)
                self.assertEqual(result.returncode, 1,
                                 result.stderr.decode("utf-8", "replace"))
                self.assertIn(b"FileExistsError", result.stderr)

                scan_deadline = time.monotonic() + 0.25
                while time.monotonic() < scan_deadline:
                    observed_records = fixture_children()
                    if observed_records or child_record_path.exists():
                        break
                    time.sleep(0.01)
                self.assertFalse(child_record_path.exists(),
                                 "setup failure launched a child that published a record")
                self.assertEqual(observed_records, [],
                                 "setup failure left a timeout fixture child running")
                self.assertTrue(self.process_is_running(sentinel_record[0]),
                                "O_EXCL failure must not signal or kill the existing record owner")
                self.assertEqual(record_path.read_bytes(), original_record,
                                 "failed setup must preserve the pre-existing recovery anchor")
            finally:
                child_records, _child_errors = self.read_timeout_fixture_records(
                    (child_record_path,))
                cleanup_records = [*fixture_children(), *observed_records, *child_records]
                sentinel_records, _sentinel_errors = self.read_timeout_fixture_records(
                    (record_path,))
                cleanup_records.extend(sentinel_records)
                survivors = self.stop_recorded_timeout_groups(cleanup_records)
                if sentinel.poll() is None:
                    sentinel.kill()
                sentinel.wait(timeout=2)
                if survivors:
                    self.fail(f"timeout setup failure cleanup left fixture processes: {survivors!r}")

    def test_timeout_inspector_preserves_recovery_anchor_when_record_is_malformed(self):
        with tempfile.TemporaryDirectory(prefix="timeout-inspection-anchor-") as temporary:
            root = pathlib.Path(temporary)
            record_path = root / "command-pids"
            original = b'{"pid":'
            record_path.write_bytes(original)
            record_path.chmod(0o600)
            result = subprocess.run(
                ["/usr/bin/python3", "-I",
                 str(ROOT / "tests/fixtures/profile-ssh-guest-command.py"),
                 "inspect-timeout", str(record_path)],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, timeout=5, check=False)
            self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", "replace"))
            evidence = json.loads(result.stdout)
            self.assertIn("command-pids:unreadable", evidence["record_errors"])
            self.assertIn("command-pids.child:missing", evidence["record_errors"])
            self.assertFalse(evidence["anchors_removed"])
            self.assertEqual(record_path.read_bytes(), original,
                             "failed identity inspection must retain its recovery anchor")

    def test_remote_timeout_terminates_command_and_term_resistant_child(self):
        sshd = shutil.which("sshd")
        keygen = shutil.which("ssh-keygen")
        if not sshd or not keygen or not pathlib.Path("/usr/bin/ssh").is_file():
            self.fail("mandatory local OpenSSH server/client tools are unavailable")

        with tempfile.TemporaryDirectory(prefix="guest-timeout-sshd-") as temporary:
            root = pathlib.Path(temporary)
            source_timeout = gnu_timeout_fixture.extract_verified_timeout(
                root / "verified-gnu-coreutils")
            self.assertTrue(source_timeout.is_absolute(),
                            "the extracted GNU timeout fixture path must be absolute")
            source_info = source_timeout.stat()
            self.assertTrue(stat.S_ISREG(source_info.st_mode),
                            "the extracted GNU timeout fixture must be a regular executable")
            self.assertTrue(os.access(source_timeout, os.X_OK),
                            "the configured GNU timeout fixture is not executable")
            private_bin = root / "private-coreutils" / "bin"
            private_bin.mkdir(parents=True, mode=0o700)
            private_timeout = private_bin / "timeout"
            shutil.copyfile(source_timeout, private_timeout)
            private_timeout.chmod(0o555)
            source_version = subprocess.run(
                [str(source_timeout), "--version"], stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                timeout=5, check=False)
            self.assertEqual(source_version.returncode, 0, source_version.stderr)
            private_version = subprocess.run(
                [str(private_timeout), "--version"], stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                timeout=5, check=True).stdout
            source_timeout_version = gnu_timeout_contract.parse_version(source_version.stdout)
            private_timeout_version = gnu_timeout_contract.parse_version(private_version)
            self.assertIsNotNone(source_timeout_version,
                                 "pinned fixture must identify itself as GNU coreutils timeout")
            self.assertEqual(private_timeout_version, source_timeout_version,
                             "the copied fixture must retain its GNU timeout identity/version")
            client_key, host_key = root / "client", root / "host"
            for key in (client_key, host_key):
                subprocess.run(
                    [keygen, "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
                    check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    timeout=10)
            authorized_keys = root / "authorized_keys"
            authorized_keys.write_text(client_key.with_suffix(".pub").read_text())
            authorized_keys.chmod(0o600)
            with socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                port = listener.getsockname()[1]

            username = pwd.getpwuid(os.getuid()).pw_name
            guest_fixture = ROOT / "tests/fixtures/profile-ssh-guest-command.py"
            runtime = root / "runtime"
            runtime.mkdir(mode=0o700)
            identity_asset = root / "identity-source"
            known_hosts_asset = root / "known-hosts-source"
            known_hosts_host = host_key.with_suffix(".pub").read_text().split()
            known_hosts_asset.write_text(
                f"[127.0.0.1]:{port} {known_hosts_host[0]} {known_hosts_host[1]}\n")
            config = root / "sshd_config"
            config.write_text(
                f"Port {port}\nListenAddress 127.0.0.1\nHostKey {host_key}\n"
                f"PidFile {root / 'sshd.pid'}\nAuthorizedKeysFile {authorized_keys}\n"
                "StrictModes no\nUsePAM no\nPasswordAuthentication no\n"
                "KbdInteractiveAuthentication no\nPubkeyAuthentication yes\n"
                f"PermitRootLogin {'yes' if os.getuid() == 0 else 'no'}\n"
                f"AllowUsers {username}\nUseDNS no\nLogLevel QUIET\n")
            config.chmod(0o600)
            checked = subprocess.run(
                [sshd, "-t", "-f", str(config)], stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, timeout=5, check=False)
            if checked.returncode:
                self.fail("local sshd cannot validate the isolated timeout test configuration")
            server = subprocess.Popen(
                [sshd, "-D", "-e", "-f", str(config)], stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                close_fds=True, start_new_session=True)
            try:
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    if server.poll() is not None:
                        self.fail("local sshd exited during isolated timeout test startup")
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                            break
                    except OSError:
                        time.sleep(0.02)
                else:
                    self.fail("local sshd did not become ready for timeout test")

                original_ssh_argv = vm.guest_ssh_argv

                def ssh_argv_for_current_user(**kwargs):
                    argv = original_ssh_argv(**kwargs)
                    argv[-1] = f"{username}@127.0.0.1"
                    return argv

                def read_asset(path, **_kwargs):
                    if path == identity_asset:
                        return client_key.read_bytes()
                    if path == known_hosts_asset:
                        return known_hosts_asset.read_bytes()
                    self.fail(f"unexpected SSH credential asset: {path}")

                def run_guest(command, timeout):
                    with (mock.patch.object(vm, "GUEST_TIMEOUT_BINARY",
                                            str(private_timeout)),
                          mock.patch.object(vm, "guest_ssh_argv",
                                            side_effect=ssh_argv_for_current_user),
                          mock.patch.object(vm, "_read_guest_ssh_asset",
                                            side_effect=read_asset)):
                        return vm.run_guest_command(
                            command, timeout_seconds=timeout, ssh_port=port,
                            identity_file=identity_asset, known_hosts=known_hosts_asset,
                            expected_identity_uid=os.getuid(),
                            runtime_directory=runtime,
                            expected_runtime_uid=os.getuid())

                normal_output = root / "normal-output"
                normal_status = self.capture_stdout(
                    normal_output,
                    lambda: run_guest(
                        ["/bin/sh", "-c", "printf normal-output; exit 7"], 10))
                self.assertEqual(normal_status, 7)
                self.assertEqual(normal_output.read_bytes(), b"normal-output")
                self.assertEqual(list(runtime.iterdir()), [],
                                 "normal SSH execution must remove staged credentials")

                ordinary_124_output = root / "ordinary-124-output"
                ordinary_124_status = self.capture_stdout(
                    ordinary_124_output,
                    lambda: run_guest(["/bin/sh", "-c", "exit 124"], 10))
                self.assertEqual(ordinary_124_status, 124,
                                 "ordinary guest exit 124 must be preserved unchanged")
                self.assertEqual(ordinary_124_output.read_bytes(), b"")
                self.assertEqual(list(runtime.iterdir()), [])

                timeout_version_output = root / "timeout-version"
                timeout_version_status = self.capture_stdout(
                    timeout_version_output,
                    lambda: run_guest([str(private_timeout), "--version"], 10))
                timeout_version = timeout_version_output.read_bytes()
                self.assertEqual(timeout_version_status, 0)
                self.assertEqual(gnu_timeout_contract.parse_version(timeout_version),
                                 source_timeout_version)
                self.assertEqual(list(runtime.iterdir()), [])

                # Repeated real-OpenSSH runs distinguish a timeout by its
                # elapsed deadline, published command/child identities, and
                # eventual cleanup—not by 124 or 255 in isolation. Collect
                # cleanup and reaping evidence before asserting the status.
                for attempt in range(3):
                    attempt_pid_file = root / f"command-pids-{attempt}"
                    record_paths = (attempt_pid_file,
                                    pathlib.Path(str(attempt_pid_file) + ".child"))
                    timeout_output = root / f"timeout-output-{attempt}"
                    ssh_children = []
                    records = []
                    real_popen = subprocess.Popen

                    def capture_ssh_child(*args, _real_popen=real_popen,
                                          _ssh_children=ssh_children, **kwargs):
                        process = _real_popen(*args, **kwargs)
                        if args and args[0] and args[0][0] == "/usr/bin/ssh":
                            _ssh_children.append(process)
                        return process

                    timeout_argv = list(gnu_timeout_contract.behavior_fixture_argv(
                        guest_fixture, "timeout-parent-exits", attempt_pid_file))
                    with mock.patch.object(vm, "GUEST_TIMEOUT_BINARY",
                                           str(private_timeout)):
                        timeout_invocation = vm.guest_command_shell_line(timeout_argv, 1)
                    timeout_started = time.monotonic()
                    try:
                        with mock.patch.object(vm.subprocess, "Popen",
                                                side_effect=capture_ssh_child):
                            timeout_status = self.capture_stdout(
                                timeout_output,
                                lambda _argv=timeout_argv: run_guest(_argv, 1))
                        timeout_elapsed = time.monotonic() - timeout_started
                        timeout_bytes = timeout_output.read_bytes()
                        records, record_errors = self.read_timeout_fixture_records(record_paths)

                        running_before_wait = [
                            self.process_is_running(record) for record in records]
                        cleanup_deadline = time.monotonic() + 5
                        while (time.monotonic() < cleanup_deadline and len(records) == 2
                               and any(self.process_is_running(record) for record in records)):
                            time.sleep(0.02)
                        running_after_wait = [
                            self.process_is_running(record) for record in records]
                        ssh_reaped = [process.returncode is not None for process in ssh_children]
                        staged_credentials = list(runtime.iterdir())
                        evidence = (
                            f"attempt={attempt} status={timeout_status} "
                            f"elapsed={timeout_elapsed:.3f}s stdout={timeout_bytes!r} "
                            f"timeout_invocation={timeout_invocation!r} "
                            f"timeout_version={timeout_version!r} records={records!r} "
                            f"record_errors={record_errors!r} "
                            f"running_before_wait={running_before_wait!r} "
                            f"running_after_wait={running_after_wait!r} "
                            f"ssh_reaped={ssh_reaped!r} staged_credentials={staged_credentials!r}")
                        self.assertEqual(len(records), 2, evidence)
                        self.assertEqual(record_errors, [], evidence)
                        self.assertEqual(timeout_bytes, b"guest-timeout-started\n", evidence)
                        self.assertGreaterEqual(timeout_elapsed, 0.8, evidence)
                        self.assertLess(timeout_elapsed, 8.0, evidence)
                        self.assertTrue(all(self.valid_timeout_record(record) for record in records),
                            "fixture must publish bounded process identities; " + evidence)
                        command, descendant = records
                        self.assertEqual(command["pgid"], command["ppid"], evidence)
                        self.assertEqual(command["pgid"], descendant["pgid"], evidence)
                        self.assertEqual(command["sid"], descendant["sid"], evidence)
                        self.assertTrue(timeout_invocation.startswith(
                            f"{private_timeout} --signal=KILL 1s "), evidence)
                        self.assertEqual(running_after_wait, [False, False],
                                         "GNU timeout SIGKILL did not clean the shared process group; "
                                         + evidence)
                        self.assertEqual(ssh_reaped, [True],
                                         "local OpenSSH must be reaped before return; " + evidence)
                        self.assertEqual(staged_credentials, [],
                                         "timed-out SSH execution must remove staged credentials; "
                                         + evidence)
                        self.assertIn(timeout_status, (124, 255),
                                      "only GNU timeout's native status or the abrupt SSH transport "
                                      "status is valid after the deadline and cleanup evidence above; "
                                      + evidence)
                    finally:
                        records, refresh_errors, survivors = self.cleanup_timeout_fixture_records(
                            record_paths, records)
                        cleanup_detail = (
                            f"refreshed_records={records!r} refresh_errors={refresh_errors!r} "
                            f"survivors={survivors!r}")
                        active_error = sys.exc_info()[1]
                        if refresh_errors and active_error is not None \
                                and hasattr(active_error, "add_note"):
                            active_error.add_note("timeout fixture record refresh: " + cleanup_detail)
                        if survivors:
                            message = "bounded identity-checked timeout cleanup left live records; " + cleanup_detail
                            if active_error is not None and hasattr(active_error, "add_note"):
                                active_error.add_note(message)
                            else:
                                self.fail(message)
            finally:
                if server.poll() is None:
                    server.terminate()
                    try:
                        server.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        server.kill()
                        server.wait(timeout=2)


class LocalGuestSSHPTYResizeTests(unittest.TestCase):
    """Verify real TTY SSH forwards local PTY resizes through the shared runner."""

    @staticmethod
    def read_pty_until(master_fd: int, output: bytearray, marker: bytes,
                       timeout: float) -> bool:
        deadline = time.monotonic() + timeout
        while marker not in output and time.monotonic() < deadline:
            ready, _, _ = select.select([master_fd], [], [], min(0.1, deadline - time.monotonic()))
            if not ready:
                continue
            try:
                chunk = os.read(master_fd, 4096)
            except OSError as error:
                if error.errno == errno.EIO:
                    break
                raise
            if not chunk:
                break
            output.extend(chunk)
        return marker in output

    @staticmethod
    def pty_output_has_full_line(output: bytes | bytearray, marker: bytes) -> bool:
        return marker in re.split(rb"\r\n|\r|\n", bytes(output))

    @classmethod
    def read_pty_until_full_line(cls, master_fd: int, output: bytearray, marker: bytes,
                                 timeout: float) -> bool:
        deadline = time.monotonic() + timeout
        while (not cls.pty_output_has_full_line(output, marker)
               and time.monotonic() < deadline):
            ready, _, _ = select.select(
                [master_fd], [], [], min(0.1, max(0.0, deadline - time.monotonic())))
            if not ready:
                continue
            try:
                chunk = os.read(master_fd, 4096)
            except OSError as error:
                if error.errno == errno.EIO:
                    break
                raise
            if not chunk:
                break
            output.extend(chunk)
        return cls.pty_output_has_full_line(output, marker)

    def test_interactive_ssh_receives_pty_resize_and_remote_stty_updates(self):
        sshd = shutil.which("sshd")
        keygen = shutil.which("ssh-keygen")
        if not sshd or not keygen or not pathlib.Path("/usr/bin/ssh").is_file():
            self.fail("mandatory local OpenSSH server/client tools are unavailable")

        with tempfile.TemporaryDirectory(prefix="guest-tty-sshd-") as temporary:
            root = pathlib.Path(temporary)
            client_key, host_key = root / "client", root / "host"
            for key in (client_key, host_key):
                subprocess.run(
                    [keygen, "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
                    check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    timeout=10)
            authorized_keys = root / "authorized_keys"
            authorized_keys.write_text(client_key.with_suffix(".pub").read_text())
            authorized_keys.chmod(0o600)
            with socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                port = listener.getsockname()[1]

            username = pwd.getpwuid(os.getuid()).pw_name
            known_hosts = root / "known_hosts"
            host_key_fields = host_key.with_suffix(".pub").read_text().split()
            known_hosts.write_text(
                f"[127.0.0.1]:{port} {host_key_fields[0]} {host_key_fields[1]}\n")
            known_hosts.chmod(0o600)
            runtime = root / "runtime"
            runtime.mkdir(mode=0o700)
            runtime.chmod(0o700)
            config = root / "sshd_config"
            config.write_text(
                f"Port {port}\nListenAddress 127.0.0.1\nHostKey {host_key}\n"
                f"PidFile {root / 'sshd.pid'}\nAuthorizedKeysFile {authorized_keys}\n"
                "StrictModes no\nUsePAM no\nPasswordAuthentication no\n"
                "KbdInteractiveAuthentication no\nPubkeyAuthentication yes\n"
                f"PermitRootLogin {'yes' if os.getuid() == 0 else 'no'}\n"
                f"AllowUsers {username}\nAllowTcpForwarding no\n"
                "X11Forwarding no\nPermitTunnel no\nUseDNS no\nLogLevel QUIET\n")
            config.chmod(0o600)
            checked = subprocess.run(
                [sshd, "-t", "-f", str(config)], stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, timeout=5, check=False)
            if checked.returncode:
                self.fail("local sshd cannot validate the isolated TTY test configuration")

            server = subprocess.Popen(
                [sshd, "-D", "-e", "-f", str(config)], stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                close_fds=True, start_new_session=True)
            child = None
            master_fd = None
            child_reaped = False
            try:
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    if server.poll() is not None:
                        self.fail("local sshd exited during isolated TTY test startup")
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                            break
                    except OSError:
                        time.sleep(0.02)
                else:
                    self.fail("local sshd did not become ready for TTY test")

                command_script = (
                    "initial=$(stty size) || exit 90; "
                    "printf 'PTY_SIZE:%s\\n' \"$initial\"; "
                    "i=0; while [ \"$i\" -lt 200 ]; do "
                    "current=$(stty size) || exit 91; "
                    "if [ \"$current\" != \"$initial\" ]; then "
                    "printf 'PTY_SIZE:%s\\n' \"$current\"; exit 0; fi; "
                    "i=$((i + 1)); sleep 0.05; done; exit 92")
                command = shlex.join(["/bin/sh", "-c", command_script])
                child, master_fd = pty.fork()
                if child == 0:
                    try:
                        fcntl.ioctl(0, termios.TIOCSWINSZ,
                                    struct.pack("HHHH", 24, 80, 0, 0))
                        original_ssh_argv = vm.guest_ssh_argv

                        def ssh_argv_for_current_user(**kwargs):
                            argv = original_ssh_argv(**kwargs)
                            argv[-1] = f"{username}@127.0.0.1"
                            return argv

                        with mock.patch.object(
                                vm, "guest_ssh_argv", side_effect=ssh_argv_for_current_user):
                            status = vm._guest_ssh(
                                command, tty=True, terminal_fd=0, timeout=20, ssh_port=port,
                                identity_file=client_key, known_hosts=known_hosts,
                                expected_identity_uid=os.getuid(),
                                runtime_directory=runtime,
                                expected_runtime_uid=os.getuid())
                    except BaseException as error:
                        os.write(2, f"TTY SSH child failed: {type(error).__name__}: {error}\n".encode())
                        status = 1
                    os._exit(status if type(status) is int and 0 <= status <= 255 else 1)

                output = bytearray()
                initial_size = b"PTY_SIZE:24 80"
                resized_size = b"PTY_SIZE:40 100"
                self.assertTrue(
                    self.read_pty_until(master_fd, output, initial_size, 8),
                    f"remote command did not report initial PTY size; output={bytes(output)!r}")
                fcntl.ioctl(master_fd, termios.TIOCSWINSZ,
                            struct.pack("HHHH", 40, 100, 0, 0))
                self.assertTrue(
                    self.read_pty_until(master_fd, output, resized_size, 8),
                    f"remote TTY did not receive 40x100 resize; output={bytes(output)!r}")

                reap_deadline = time.monotonic() + 3
                while time.monotonic() < reap_deadline:
                    waited, status = os.waitpid(child, os.WNOHANG)
                    if waited == child:
                        child_reaped = True
                        break
                    time.sleep(0.02)
                self.assertTrue(child_reaped, "interactive SSH child did not exit after resize")
                self.assertTrue(os.WIFEXITED(status), f"PTY child status was {status}")
                self.assertEqual(os.WEXITSTATUS(status), 0, bytes(output).decode(errors="replace"))
                self.assertEqual(list(runtime.iterdir()), [],
                                 "interactive SSH must clean staged credentials")

                cancel_script = (
                    "import signal,sys,time\n"
                    "def interrupted(_signum, _frame):\n"
                    " print('PTY_CANCELLED', flush=True)\n"
                    " raise SystemExit(42)\n"
                    "signal.signal(signal.SIGINT, interrupted)\n"
                    "print('PTY_CANCEL_READY', flush=True)\n"
                    "while True: time.sleep(0.05)\n")
                cancel_command = shlex.join(["/usr/bin/python3", "-c", cancel_script])
                child, master_fd = pty.fork()
                child_reaped = False
                if child == 0:
                    try:
                        original_ssh_argv = vm.guest_ssh_argv

                        def ssh_argv_for_current_user(**kwargs):
                            argv = original_ssh_argv(**kwargs)
                            argv[-1] = f"{username}@127.0.0.1"
                            return argv

                        with mock.patch.object(
                                vm, "guest_ssh_argv", side_effect=ssh_argv_for_current_user):
                            status = vm._guest_ssh(
                                cancel_command, tty=True, terminal_fd=0, timeout=20,
                                ssh_port=port, identity_file=client_key,
                                known_hosts=known_hosts, expected_identity_uid=os.getuid(),
                                runtime_directory=runtime, expected_runtime_uid=os.getuid())
                    except BaseException as error:
                        os.write(2, f"TTY cancellation child failed: {type(error).__name__}: {error}\n".encode())
                        status = 1
                    os._exit(status if type(status) is int and 0 <= status <= 255 else 1)

                cancel_output = bytearray()
                self.assertTrue(self.read_pty_until_full_line(
                    master_fd, cancel_output, b"PTY_CANCEL_READY", 8),
                    f"interactive remote cancellation fixture did not start: {bytes(cancel_output)!r}")
                os.write(master_fd, b"\x03")
                self.assertTrue(self.read_pty_until(
                    master_fd, cancel_output, b"PTY_CANCELLED", 8),
                    f"Ctrl+C did not reach the remote interactive PTY: {bytes(cancel_output)!r}")
                reap_deadline = time.monotonic() + 3
                while time.monotonic() < reap_deadline:
                    waited, status = os.waitpid(child, os.WNOHANG)
                    if waited == child:
                        child_reaped = True
                        break
                    time.sleep(0.02)
                self.assertTrue(child_reaped, "interactive SSH did not exit after remote Ctrl+C")
                self.assertTrue(os.WIFEXITED(status), f"canceled PTY child status was {status}")
                self.assertEqual(os.WEXITSTATUS(status), 42,
                                 bytes(cancel_output).decode(errors="replace"))
                self.assertEqual(list(runtime.iterdir()), [],
                                 "canceled interactive SSH must clean staged credentials")
            finally:
                if child is not None and not child_reaped:
                    try:
                        children = [int(pid) for pid in pathlib.Path(
                            f"/proc/{child}/task/{child}/children").read_text().split()]
                    except (FileNotFoundError, ProcessLookupError):
                        children = []
                    for child_pid in children:
                        try:
                            os.kill(child_pid, signal.SIGTERM)
                        except ProcessLookupError:
                            pass
                    try:
                        os.killpg(child, signal.SIGTERM)
                    except ProcessLookupError:
                        pass
                    reap_deadline = time.monotonic() + 1
                    while time.monotonic() < reap_deadline:
                        waited, _status = os.waitpid(child, os.WNOHANG)
                        if waited == child:
                            child_reaped = True
                            break
                        time.sleep(0.02)
                    if not child_reaped:
                        for child_pid in children:
                            try:
                                os.kill(child_pid, signal.SIGKILL)
                            except ProcessLookupError:
                                pass
                        try:
                            os.killpg(child, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        os.waitpid(child, 0)
                if master_fd is not None:
                    os.close(master_fd)
                if server.poll() is None:
                    server.terminate()
                    try:
                        server.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        server.kill()
                        server.wait(timeout=2)


class LocalSudoInteractiveRouteTests(unittest.TestCase):
    """Exercise static sudo arguments and inherited terminal traffic through SSH."""

    @staticmethod
    def process_identity(pid: int) -> dict[str, int] | None:
        try:
            fields = pathlib.Path(f"/proc/{pid}/stat").read_text(
                encoding="ascii").rsplit(")", 1)[1].strip().split()
        except (FileNotFoundError, ProcessLookupError, OSError):
            return None
        return {"pid": pid, "pgid": int(fields[2]), "sid": int(fields[3]),
                "starttime": int(fields[19])}

    @classmethod
    def stop_recorded_ssh(cls, record_path: pathlib.Path) -> None:
        try:
            record = json.loads(record_path.read_text(encoding="ascii"))
        except (FileNotFoundError, OSError, json.JSONDecodeError):
            return
        pid = record.get("pid")
        if (type(pid) is not int or pid <= 1 or type(record.get("pgid")) is not int
                or record["pgid"] <= 1 or type(record.get("sid")) is not int
                or record["sid"] <= 1 or type(record.get("starttime")) is not int):
            return
        current = cls.process_identity(pid)
        if (current is None or current["starttime"] != record["starttime"]
                or current["pgid"] != record["pgid"] or current["sid"] != record["sid"]):
            return
        for signum, wait_seconds in ((signal.SIGTERM, 1.0), (signal.SIGKILL, 1.0)):
            current = cls.process_identity(pid)
            if (current is None or current["starttime"] != record["starttime"]
                    or current["pgid"] != record["pgid"]
                    or current["sid"] != record["sid"]):
                return
            try:
                os.kill(pid, signum)
            except ProcessLookupError:
                return
            deadline = time.monotonic() + wait_seconds
            while time.monotonic() < deadline:
                current = cls.process_identity(pid)
                if current is None or current["starttime"] != record.get("starttime"):
                    return
                time.sleep(0.02)

    def test_sudo_static_route_preserves_terminal_input_and_foreground_session_groups(self):
        sshd = shutil.which("sshd")
        keygen = shutil.which("ssh-keygen")
        sudo = pathlib.Path("/usr/bin/sudo")
        if not sshd or not keygen or not pathlib.Path("/usr/bin/ssh").is_file() or not sudo.is_file():
            self.fail("mandatory local OpenSSH and sudo tools are unavailable")
        permission = subprocess.run(
            [str(sudo), "-n", "/usr/bin/id", "-u"], capture_output=True,
            timeout=3, check=False)
        if permission.returncode:
            self.skipTest("sudo -n is unavailable for the local boundary fixture")

        with tempfile.TemporaryDirectory(prefix="profile-sudo-tty-sshd-") as temporary:
            root = pathlib.Path(temporary)
            client_key, host_key = root / "client", root / "host"
            for key in (client_key, host_key):
                subprocess.run(
                    [keygen, "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
                    check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    timeout=10)
            username = pwd.getpwuid(os.getuid()).pw_name
            owner = pwd.getpwuid(os.getuid())
            authorized_keys = root / "authorized_keys"
            authorized_keys.write_text(client_key.with_suffix(".pub").read_text())
            authorized_keys.chmod(0o600)
            with socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                port = listener.getsockname()[1]
            host_key_fields = host_key.with_suffix(".pub").read_text().split()
            known_hosts = root / "known_hosts"
            known_hosts.write_text(
                f"[127.0.0.1]:{port} {host_key_fields[0]} {host_key_fields[1]}\n")
            known_hosts.chmod(0o600)
            runtime = root / "runtime"
            runtime.mkdir(mode=0o700)
            runtime.chmod(0o700)
            config = root / "sshd_config"
            config.write_text(
                f"Port {port}\nListenAddress 127.0.0.1\nHostKey {host_key}\n"
                f"PidFile {root / 'sshd.pid'}\nAuthorizedKeysFile {authorized_keys}\n"
                "StrictModes no\nUsePAM no\nPasswordAuthentication no\n"
                "KbdInteractiveAuthentication no\nPubkeyAuthentication yes\n"
                f"PermitRootLogin {'yes' if os.getuid() == 0 else 'no'}\n"
                f"AllowUsers {username}\nAllowTcpForwarding no\nUseDNS no\nLogLevel QUIET\n")
            config.chmod(0o600)
            checked = subprocess.run(
                [sshd, "-t", "-f", str(config)], stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, timeout=5, check=False)
            if checked.returncode:
                self.fail("local sshd cannot validate the isolated sudo/TTY test configuration")
            server = subprocess.Popen(
                [sshd, "-D", "-e", "-f", str(config)], stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                close_fds=True, start_new_session=True)
            child = None
            master = None
            child_reaped = False
            record_path = root / "ssh-process.json"
            try:
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    if server.poll() is not None:
                        self.fail("local sshd exited during isolated sudo/TTY test startup")
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                            break
                    except OSError:
                        time.sleep(0.02)
                else:
                    self.fail("local sshd did not become ready for sudo/TTY test")

                fixture_source = (ROOT / "tests/fixtures/profile-ssh-interactive-driver.py").read_text(
                    encoding="utf-8")
                fixture_config = {
                    "username": username, "uid": owner.pw_uid, "gid": owner.pw_gid,
                    "port": port, "identity": str(client_key),
                    "known_hosts": str(known_hosts), "runtime": str(runtime),
                    "record": str(record_path), "repo_root": str(ROOT),
                }
                fixture = root / "profile-ssh-interactive-driver.py"
                rendered_fixture = fixture_source.replace(
                    "FIXTURE_CONFIG = None", f"FIXTURE_CONFIG = {fixture_config!r}")
                self.assertNotEqual(rendered_fixture, fixture_source,
                                    "local route fixture configuration placeholder drifted")
                fixture.write_text(rendered_fixture, encoding="utf-8")
                fixture.chmod(0o755)
                child, master = pty.fork()
                if child == 0:
                    os.execve(str(sudo), [str(sudo), "-n", sys.executable, "-I",
                                          str(fixture), "interactive", "ssh", "local-test"], {
                        "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                        "HOME": owner.pw_dir, "TERM": "xterm-256color", "LANG": "C.UTF-8",
                    })

                terminal = termios.tcgetattr(master)
                terminal[3] &= ~termios.ECHO
                termios.tcsetattr(master, termios.TCSANOW, terminal)
                output = bytearray()
                ready_marker = b"PROFILE_TEST_TERMINAL_VERIFIED"
                command_token = "LM_PROFILE_SUDO_TTY_" + uuid.uuid4().hex
                command_line = "printf '\\n%s\\n' " + shlex.quote(command_token)
                input_payload = (command_line + "\nexit\n").encode("ascii")
                self.assertTrue(
                    LocalGuestSSHPTYResizeTests.read_pty_until_full_line(
                        master, output, ready_marker, 8),
                    f"sudo helper did not verify inherited terminal stdio: {bytes(output)!r}")
                # There is deliberately no JSON request on sudo stdin. Queue
                # shell input on the inherited terminal while the helper stages
                # credentials, before its OpenSSH child starts.
                os.write(master, input_payload)
                self.assertTrue(
                    LocalGuestSSHPTYResizeTests.read_pty_until_full_line(
                        master, output, command_token.encode("ascii"), 12),
                    f"remote interactive shell did not execute queued TTY input: {bytes(output)!r}")
                self.assertIn(b"PROFILE_TEST_SSH_STARTED", output)
                self.assertNotIn(command_line.encode("ascii"), output,
                                 "interactive marker evidence must come from output, not echoed input")
                exit_deadline = time.monotonic() + 5
                status = None
                while time.monotonic() < exit_deadline:
                    waited, raw_status = os.waitpid(child, os.WNOHANG)
                    if waited == child:
                        child_reaped = True
                        status = raw_status
                        break
                    time.sleep(0.02)
                self.assertTrue(child_reaped, "sudo/SSH route did not exit after guest shell input")
                self.assertTrue(os.WIFEXITED(status), f"sudo/SSH route status was {status}")
                self.assertEqual(os.WEXITSTATUS(status), 0, bytes(output).decode(errors="replace"))
                process = json.loads(record_path.read_text(encoding="ascii"))
                # sudo's local monitor keeps the controlling TTY's foreground
                # group; the interactive SSH child must remain in the helper's
                # group and the same session, without starting a private session.
                self.assertEqual(process["tty_foreground_pgid"], process["driver_pgid"], process)
                self.assertEqual(process["pgid"], process["driver_pgid"], process)
                self.assertEqual(process["sid"], process["driver_sid"], process)
                self.assertEqual(list(runtime.iterdir()), [],
                                 "interactive SSH credentials were not removed")
            finally:
                self.stop_recorded_ssh(record_path)
                if child is not None and not child_reaped:
                    try:
                        os.killpg(child, signal.SIGTERM)
                    except ProcessLookupError:
                        pass
                    reap_deadline = time.monotonic() + 1
                    while time.monotonic() < reap_deadline:
                        try:
                            waited, _status = os.waitpid(child, os.WNOHANG)
                        except ChildProcessError:
                            child_reaped = True
                            break
                        if waited == child:
                            child_reaped = True
                            break
                        time.sleep(0.02)
                    if not child_reaped:
                        try:
                            os.killpg(child, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        kill_deadline = time.monotonic() + 1
                        while time.monotonic() < kill_deadline:
                            try:
                                waited, _status = os.waitpid(child, os.WNOHANG)
                            except ChildProcessError:
                                child_reaped = True
                                break
                            if waited == child:
                                child_reaped = True
                                break
                            time.sleep(0.02)
                if master is not None:
                    os.close(master)
                if server.poll() is None:
                    server.terminate()
                    try:
                        server.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        server.kill()
                        server.wait(timeout=2)


class TerminalStageOutcomeTests(unittest.TestCase):
    def test_blocked_stages_are_not_run_and_attempted_failures_remain_separate(self):
        reporting = acceptance._STAGE_REPORTING
        order = ("preflight", "candidate_install", "vm_start", "functional", "cleanup")
        dependencies = {
            "candidate_install": ("preflight",),
            "vm_start": ("candidate_install",),
            "functional": ("vm_start",),
        }
        records = {
            "preflight": {"status": "FAIL", "reason": "preflight refused",
                          "duration_ms": 2},
            "cleanup": {"status": "FAIL", "reason": "cleanup refused",
                         "duration_ms": 3},
        }
        output = io.StringIO()
        outcomes, failures = reporting.emit_stage_outcome_summary(
            "test_terminal_summary", records, order, dependencies=dependencies,
            stream=output)
        payload = json.loads(output.getvalue().split("=", 1)[1])
        statuses = {item["stage"]: item["status"] for item in outcomes}

        self.assertEqual(statuses, {
            "preflight": "FAIL", "candidate_install": "NOT RUN", "vm_start": "NOT RUN",
            "functional": "NOT RUN", "cleanup": "FAIL",
        })
        self.assertEqual(failures, ["preflight", "cleanup"])
        self.assertEqual(payload["outcome"], "FAIL")
        self.assertEqual(payload["attempted_failures"], ["preflight", "cleanup"])
        candidate = next(item for item in outcomes if item["stage"] == "candidate_install")
        self.assertEqual(candidate["reason"], "prerequisite did not pass: preflight (FAIL)")
        vm_start = next(item for item in outcomes if item["stage"] == "vm_start")
        self.assertEqual(
            vm_start["reason"], "prerequisite did not pass: candidate_install (NOT RUN)")
        functional = next(item for item in outcomes if item["stage"] == "functional")
        self.assertEqual(
            functional["reason"], "prerequisite did not pass: vm_start (NOT RUN)")

    def test_unreached_work_after_pass_is_not_run_and_lane_exclusions_are_na(self):
        reporting = acceptance._STAGE_REPORTING
        order = ("preflight", "candidate_install", "workspace_services", "profile_vm_start")
        records = {"preflight": {"status": "PASS", "reason": "ready",
                                  "duration_ms": 1}}
        output = io.StringIO()
        outcomes, failures = reporting.emit_stage_outcome_summary(
            "test_terminal_summary", records, order,
            dependencies={"candidate_install": ("preflight",),
                          "profile_vm_start": ("candidate_install",)},
            not_applicable={"workspace_services": "named-profile lane"}, stream=output)
        payload = json.loads(output.getvalue().split("=", 1)[1])

        self.assertEqual([item["status"] for item in outcomes],
                         ["PASS", "NOT RUN", "N/A", "NOT RUN"])
        self.assertEqual(failures, [])
        self.assertEqual(payload["outcome"], "NOT RUN")
        self.assertEqual(payload["attempted_failures"], [])
        self.assertEqual(
            outcomes[-1]["reason"], "prerequisite did not pass: candidate_install (NOT RUN)")

    def test_downstream_of_explicit_lane_exclusion_is_not_run(self):
        reporting = acceptance._STAGE_REPORTING
        order = ("preflight", "workspace_services", "profile_vm_start")
        output = io.StringIO()
        outcomes, failures = reporting.emit_stage_outcome_summary(
            "test_terminal_summary",
            {"preflight": {"status": "PASS", "reason": "ready", "duration_ms": 1}},
            order, dependencies={"profile_vm_start": ("workspace_services",)},
            not_applicable={"workspace_services": "named-profile lane"}, stream=output)
        payload = json.loads(output.getvalue().split("=", 1)[1])

        self.assertEqual([item["status"] for item in outcomes],
                         ["PASS", "N/A", "NOT RUN"])
        self.assertEqual(
            outcomes[-1]["reason"], "prerequisite did not pass: workspace_services (N/A)")
        self.assertEqual(failures, [])
        self.assertEqual(payload["outcome"], "NOT RUN")
        self.assertEqual(payload["attempted_failures"], [])

    def test_na_cannot_be_recorded_as_an_attempted_stage_outcome(self):
        with self.assertRaisesRegex(ValueError, "stage outcome record is invalid"):
            acceptance._STAGE_REPORTING.terminal_stage_outcomes(
                {"stage": {"status": "N/A", "reason": "not attempted",
                           "duration_ms": None}}, ("stage",))

    def test_dependency_graph_rejects_forward_edges(self):
        with self.assertRaisesRegex(ValueError, "dependency graph"):
            acceptance._STAGE_REPORTING.terminal_stage_outcomes(
                {}, ("first", "later"), dependencies={"first": ("later",)})


class StageTimerTests(unittest.TestCase):
    """Contract tests for the safe, allowlisted stage timer API.

    StageTimer(stream, wall_clock=..., monotonic=...) exposes a
    ``timed_stage(label)`` context manager and emits compact JSON records as
    ``system_vm_stage=<json>`` lines.
    """

    class FlushRecordingStream(io.StringIO):
        def __init__(self):
            super().__init__()
            self.flush_snapshots = []

        def flush(self):
            self.flush_snapshots.append(self.getvalue())
            super().flush()

    @staticmethod
    def fixed_wall_clock():
        values = iter((
            datetime.datetime(2026, 11, 21, 12, 0, 0, tzinfo=datetime.timezone.utc),
            datetime.datetime(2026, 11, 21, 12, 0, 1, 250000, tzinfo=datetime.timezone.utc),
            datetime.datetime(2026, 11, 21, 12, 0, 2, tzinfo=datetime.timezone.utc),
            datetime.datetime(2026, 11, 21, 12, 0, 2, 500000, tzinfo=datetime.timezone.utc),
        ))
        return lambda: next(values)

    @staticmethod
    def line(event, label, timestamp, **extra):
        record = {"event": event, "label": label, "timestamp": timestamp, **extra}
        return "system_vm_stage=" + json.dumps(record, separators=(",", ":")) + "\n"

    def test_allowlisted_records_are_exact_utc_paired_timed_and_flushed(self):
        output = self.FlushRecordingStream()
        timer = acceptance.StageTimer(
            output, wall_clock=self.fixed_wall_clock(), monotonic=iter((4.0, 4.125, 8.0, 8.010)).__next__)

        with timer.timed_stage(acceptance.Stage.GUEST_READINESS_SSH):
            pass
        with timer.timed_stage(acceptance.Stage.GUEST_READINESS_SSH):
            pass

        expected = (
            self.line("START", "guest_readiness_ssh", "2026-11-21T12:00:00Z")
            + self.line("END", "guest_readiness_ssh", "2026-11-21T12:00:01.250000Z",
                        elapsed_ms=125, outcome="PASS")
            + self.line("START", "guest_readiness_ssh", "2026-11-21T12:00:02Z")
            + self.line("END", "guest_readiness_ssh", "2026-11-21T12:00:02.500000Z",
                        elapsed_ms=10, outcome="PASS")
        )
        self.assertEqual(output.getvalue(), expected)
        expected_records = expected.splitlines(keepends=True)
        self.assertEqual(output.flush_snapshots, [
            "".join(expected_records[:count]) for count in range(1, len(expected_records) + 1)])
        records = [json.loads(line.partition("=")[2]) for line in output.getvalue().splitlines()]
        self.assertEqual([(row["event"], row["label"]) for row in records], [
            ("START", "guest_readiness_ssh"), ("END", "guest_readiness_ssh"),
            ("START", "guest_readiness_ssh"), ("END", "guest_readiness_ssh")])
        self.assertTrue(all(row["timestamp"].endswith("Z") for row in records))

    def test_failure_records_fail_and_reraises_original_baseexception(self):
        output = io.StringIO()
        failure = KeyboardInterrupt("secret command and exception detail")
        timer = acceptance.StageTimer(
            output,
            wall_clock=lambda: datetime.datetime(2026, 11, 21, tzinfo=datetime.timezone.utc),
            monotonic=iter((1.0, 3.5)).__next__)
        with self.assertRaises(KeyboardInterrupt) as raised:
            with timer.timed_stage(acceptance.Stage.NETWORK_BOUNDARIES):
                raise failure
        self.assertIs(raised.exception, failure)
        self.assertEqual(output.getvalue(),
                         self.line("START", "network_boundaries", "2026-11-21T00:00:00Z")
                         + self.line("END", "network_boundaries", "2026-11-21T00:00:00Z",
                                     elapsed_ms=2500, outcome="FAIL"))

    def test_invalid_label_is_rejected_before_any_output(self):
        output = io.StringIO()
        timer = acceptance.StageTimer(output, wall_clock=self.fixed_wall_clock(), monotonic=lambda: 0)
        with self.assertRaises(ValueError):
            with timer.timed_stage("run-command-with-secret-token"):
                self.fail("invalid stage must not enter")
        self.assertEqual(output.getvalue(), "")

    def test_default_clock_requests_utc_and_naive_injected_clock_is_rejected(self):
        output = io.StringIO()
        timestamp = datetime.datetime(2026, 11, 21, tzinfo=datetime.timezone.utc)
        with mock.patch.object(acceptance._STAGE_REPORTING.datetime, "datetime") as clock:
            clock.now.return_value = timestamp
            timer = acceptance.StageTimer(output, monotonic=iter((0.0, 0.0)).__next__)
            with timer.timed_stage(acceptance.Stage.NETWORK_BOUNDARIES):
                pass
            clock.now.assert_called_with(datetime.timezone.utc)

        output = io.StringIO()
        timer = acceptance.StageTimer(
            output, wall_clock=lambda: datetime.datetime(2026, 11, 21), monotonic=lambda: 0)
        with self.assertRaisesRegex(ValueError, "timezone-aware"):
            with timer.timed_stage(acceptance.Stage.NETWORK_BOUNDARIES):
                pass
        self.assertEqual(output.getvalue(), "")

    def test_records_never_include_command_exception_or_secret_values(self):
        output = io.StringIO()
        timer = acceptance.StageTimer(
            output,
            wall_clock=lambda: datetime.datetime(2026, 11, 21, tzinfo=datetime.timezone.utc),
            monotonic=iter((0.0, 0.001)).__next__)
        with self.assertRaisesRegex(RuntimeError, "command-secret-value"):
            with timer.timed_stage(acceptance.Stage.PERSISTENCE_FIXTURE):
                raise RuntimeError("command-secret-value ghp_1234567890abcdefghijklmnop")
        rendered = output.getvalue()
        self.assertIn('"outcome":"FAIL"', rendered)
        for forbidden in ("command-secret-value", "ghp_1234567890", "RuntimeError", "secret"):
            self.assertNotIn(forbidden, rendered)

    def test_progress_record_uses_registered_reference_and_safe_fields(self):
        output = io.StringIO()
        timer = acceptance.StageTimer(
            output,
            wall_clock=lambda: datetime.datetime(2026, 11, 21, tzinfo=datetime.timezone.utc),
            monotonic=lambda: 0)
        timer.progress(acceptance.Stage.NETWORK_BOUNDARIES, elapsed_ms=250,
                       phase="probing", operation="bounded-check")
        record = json.loads(output.getvalue().partition("=")[2])
        self.assertEqual(record["event"], "PROGRESS")
        self.assertEqual(record["label"], "network_boundaries")
        self.assertEqual(record["elapsed_ms"], 250)
        self.assertEqual(record["phase"], "probing")

    def test_shared_process_runner_preserves_completed_process_result_semantics(self):
        command = [sys.executable, "-c",
                   "import sys; print('captured-out'); print('captured-err', file=sys.stderr); sys.exit(7)"]
        result = acceptance._STAGE_REPORTING.run_process(
            command, timeout=5, capture=True, reporter=acceptance.StageTimer(io.StringIO()),
            stage=acceptance.Stage.CLEAN_VM_SHUTDOWN)
        self.assertIsInstance(result, subprocess.CompletedProcess)
        self.assertEqual(result.args, command)
        self.assertEqual(result.returncode, 7)
        self.assertEqual(result.stdout, b"captured-out\n")
        self.assertEqual(result.stderr, b"captured-err\n")
        self.assertFalse(result.output_truncated)


class HostMetricsAcceptanceTests(unittest.TestCase):
    @staticmethod
    def valid_payload():
        return {
            "source": "host", "run_id": "a" * 32, "sequence": 9,
            "timestamp": "2026-11-20T00:00:00.000Z",
            "cpu": None, "memory": None, "gpu": [],
            "availability": {
                "cpu": "unsupported", "memory": "permission_denied",
                "gpus": "no_device", "temperatures": "no_sensors",
            },
            "temperatures": None,
        }

    def execute_contract(self, payload=None, *, metrics_body=None, metrics_headers=None,
                         history=None, history_body=None, history_headers=None,
                         post_status=405):
        if payload is None:
            payload = self.valid_payload()
        if metrics_body is None:
            metrics_body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        if metrics_headers is None:
            metrics_headers = {
                "Cache-Control": "no-store",
                "Content-Length": str(len(metrics_body)),
            }
        if history is None:
            availability = payload.get("availability", {}) if isinstance(payload, dict) else {}
            history = [{
                "run_id": payload.get("run_id"), "sequence": payload.get("sequence"),
                "timestamp": payload.get("timestamp"), "gpu_util": None,
                "vram_pct": None, "gpu_temp": None, "availability": availability,
            }]
        if history_body is None:
            history_body = json.dumps(history, separators=(",", ":")).encode("utf-8")
        if history_headers is None:
            history_headers = {"Cache-Control": "no-store"}
        events = []
        self.last_events = events

        class GetResponse:
            def __init__(self, label, headers, body):
                self.label = label
                self.headers = headers
                self.body = body

            def read(self, limit=-1):
                events.append((self.label + "-read", limit))
                return self.body if limit < 0 else self.body[:limit]

            def close(self):
                events.append((self.label + "-close",))

        responses = {
            host_metrics_contract.METRICS_URL: GetResponse(
                "metrics", metrics_headers, metrics_body),
            host_metrics_contract.HISTORY_URL: GetResponse(
                "history", history_headers, history_body),
        }

        def urlopen(url, *, timeout):
            label = "metrics" if url == host_metrics_contract.METRICS_URL else "history"
            events.append((label + "-request", url, timeout))
            if url not in responses:
                raise AssertionError("unexpected host metrics GET endpoint")
            return responses[url]

        class PostResponse:
            status = post_status

        class Connection:
            def __init__(self, host, port, *, timeout):
                events.append(("post-connection", host, port, timeout))

            def request(self, method, target):
                events.append(("post-request", method, target))

            def getresponse(self):
                events.append(("post-response",))
                return PostResponse()

            def close(self):
                events.append(("post-close",))

        with (mock.patch.object(host_metrics_contract.urllib.request,
                                "urlopen", side_effect=urlopen),
              mock.patch.object(host_metrics_contract.http.client,
                                "HTTPConnection", Connection)):
            host_metrics_contract.verify_host_metrics_contract()
        return events

    def assert_rejected(self, payload=None, *, metrics_body=None, metrics_headers=None,
                        history=None, history_body=None, history_headers=None,
                        post_status=405, post_expected=False):
        with self.assertRaises(host_metrics_contract.HostMetricsContractError):
            self.execute_contract(
                payload, metrics_body=metrics_body, metrics_headers=metrics_headers,
                history=history, history_body=history_body,
                history_headers=history_headers, post_status=post_status)
        self.assertIn(("metrics-close",), self.last_events)
        self.assertEqual(("post-request", "POST", "/metrics") in self.last_events,
                         post_expected)
        if post_expected:
            self.assertIn(("post-close",), self.last_events)

    def test_production_guest_command_uses_the_installed_fixed_cli(self):
        command = acceptance.host_metrics_contract_command()
        self.assertEqual(command, "/usr/bin/python3 -I /usr/local/libexec/"
                                  "mester-vm-host-metrics-contract.py")
        self.assertEqual(shlex.split(command), [
            "/usr/bin/python3", "-I",
            "/usr/local/libexec/mester-vm-host-metrics-contract.py",
        ])

    def test_guest_bootstrap_installs_exact_read_only_metrics_contract_asset(self):
        user_data = bootstrap.build_foundation(
            name="metrics-test", uid=1000, ssh_key="ssh-ed25519 AAAA test",
            workspace="disk", helper="/usr/local/libexec/lm-guest-user-dirs.py")
        asset = next(item for item in user_data["write_files"]
                     if item["path"] == bootstrap.HOST_METRICS_CONTRACT_HELPER)
        self.assertEqual((asset["owner"], asset["permissions"]), ("root:root", "0555"))
        self.assertEqual(base64.b64decode(asset["content"], validate=True),
                         (ROOT / "lib/vm/host-metrics-contract.py").read_bytes())

    def test_valid_payload_checks_request_read_close_order_and_bounded_arguments(self):
        events = self.execute_contract()
        self.assertEqual(events, [
            ("metrics-request", host_metrics_contract.METRICS_URL, 3),
            ("metrics-read", 16_385), ("metrics-close",),
            ("history-request", host_metrics_contract.HISTORY_URL, 3),
            ("history-read", 32_769), ("history-close",),
            ("post-connection", "10.0.2.100", 19532, 3),
            ("post-request", "POST", "/metrics"), ("post-response",),
            ("post-close",),
        ])
        self.assertEqual(host_metrics_contract.METRICS_READ_LIMIT, 16_384)
        self.assertEqual(host_metrics_contract.HISTORY_READ_LIMIT, 32_768)
        self.assertEqual(host_metrics_contract.HISTORY_ROW_LIMIT, 60)
        self.assertEqual(host_metrics_contract.REQUEST_TIMEOUT_SECONDS, 3)

    def test_availability_statuses_and_unavailable_null_values_are_accepted(self):
        statuses = (
            "available", "unsupported", "no_device", "no_sensors", "timeout",
            "permission_denied", "collector_failed", "malformed",
        )
        categories = ("cpu", "memory", "gpus", "temperatures")
        for index, status in enumerate(statuses):
            with self.subTest(status=status):
                payload = self.valid_payload()
                payload["availability"][categories[index % len(categories)]] = status
                self.execute_contract(payload)

        payload = self.valid_payload()
        payload.update({"cpu": 0.5, "memory": 0.75, "gpu": [{"name": "gpu0"}],
                        "temperatures": {"cpu": 40}})
        payload["availability"] = {
            "cpu": "available", "memory": "available", "gpus": "available",
            "temperatures": "available",
        }
        self.execute_contract(payload)

    def test_exact_metrics_schema_rejects_legacy_missing_and_extra_fields(self):
        legacy = self.valid_payload()
        legacy.pop("run_id")
        legacy.pop("sequence")
        self.assert_rejected(legacy)
        for key in ("run_id", "sequence"):
            with self.subTest(missing=key):
                payload = self.valid_payload()
                del payload[key]
                self.assert_rejected(payload)
        payload = self.valid_payload()
        payload["unexpected"] = True
        self.assert_rejected(payload)

    def test_invalid_metrics_run_ids_and_sequences_are_rejected(self):
        for run_id in ("", None, 123, "a" * 31, "a" * 33,
                       "A" * 32, "g" * 32, "a" * 31 + "!"):
            with self.subTest(run_id=run_id):
                payload = self.valid_payload()
                payload["run_id"] = run_id
                self.assert_rejected(payload)
        for sequence in (True, None, "9", 9.0, 0, -1, 2**63):
            with self.subTest(sequence=sequence):
                payload = self.valid_payload()
                payload["sequence"] = sequence
                self.assert_rejected(payload)

    def test_response_size_source_gpu_and_availability_policy_are_enforced(self):
        body = json.dumps(self.valid_payload(), separators=(",", ":")).encode()
        oversized = body + b" " * (16_385 - len(body))
        self.assertEqual(len(oversized), 16_385)
        self.assert_rejected(self.valid_payload(), metrics_body=oversized)

        cases = []
        payload = self.valid_payload()
        payload["source"] = "guest"
        cases.append(("wrong source", payload))
        payload = self.valid_payload()
        payload["gpu"] = None
        cases.append(("non-list GPU", payload))
        payload = self.valid_payload()
        del payload["availability"]["gpus"]
        cases.append(("missing availability", payload))
        payload = self.valid_payload()
        payload["availability"]["extra"] = "available"
        cases.append(("extra availability", payload))
        payload = self.valid_payload()
        payload["availability"]["cpu"] = "unknown"
        cases.append(("unknown status", payload))
        payload = self.valid_payload()
        payload["availability"]["cpu"] = []
        cases.append(("non-string status", payload))
        payload = self.valid_payload()
        payload["cpu"] = 0.5
        cases.append(("unavailable CPU not null", payload))
        payload = self.valid_payload()
        payload["memory"] = 0.5
        cases.append(("unavailable memory not null", payload))
        payload = self.valid_payload()
        payload["temperatures"] = {}
        cases.append(("unavailable temperatures not null", payload))
        payload = self.valid_payload()
        payload["gpu"] = [{"name": "gpu0"}]
        cases.append(("unavailable GPUs not empty", payload))
        for label, invalid in cases:
            with self.subTest(case=label):
                self.assert_rejected(invalid)

    def test_metrics_cache_control_and_content_length_headers_are_required(self):
        body = json.dumps(self.valid_payload(), separators=(",", ":")).encode()
        invalid_headers = (
            {"Content-Length": str(len(body))},
            {"Cache-Control": "private", "Content-Length": str(len(body))},
            {"Cache-Control": "no-store"},
            {"Cache-Control": "no-store", "Content-Length": "not-a-length"},
            {"Cache-Control": "no-store", "Content-Length": str(len(body) + 1)},
        )
        for headers in invalid_headers:
            with self.subTest(headers=headers):
                self.assert_rejected(self.valid_payload(), metrics_headers=headers)

    def test_history_schema_run_identity_uniqueness_and_gpu_nulls_are_checked(self):
        payload = self.valid_payload()
        history = [{
            "run_id": payload["run_id"], "sequence": payload["sequence"],
            "timestamp": payload["timestamp"], "gpu_util": None,
            "vram_pct": None, "gpu_temp": None,
            "availability": payload["availability"],
        }]
        self.execute_contract(payload, history=history)

        invalid_cases = []
        invalid = json.loads(json.dumps(history))
        invalid[0]["unexpected"] = True
        invalid_cases.append(("extra field", invalid))
        invalid = json.loads(json.dumps(history))
        del invalid[0]["gpu_util"]
        invalid_cases.append(("missing field", invalid))
        invalid = json.loads(json.dumps(history))
        invalid[0]["run_id"] = "b" * 32
        invalid_cases.append(("foreign run", invalid))
        invalid = json.loads(json.dumps(history)) * 2
        invalid_cases.append(("duplicate sequence", invalid))
        invalid = json.loads(json.dumps(history))
        invalid[0]["availability"]["gpus"] = "no_device"
        invalid[0]["gpu_util"] = 4
        invalid_cases.append(("unavailable GPU value", invalid))
        invalid = json.loads(json.dumps(history))
        invalid[0]["sequence"] = True
        invalid_cases.append(("boolean sequence", invalid))
        for label, invalid_history in invalid_cases:
            with self.subTest(case=label):
                self.assert_rejected(payload, history=invalid_history)

        too_many_rows = json.loads(json.dumps(history)) * 61
        self.assert_rejected(payload, history=too_many_rows)
        body = json.dumps(history, separators=(",", ":")).encode()
        oversized = body + b" " * (32_769 - len(body))
        self.assertEqual(len(oversized), 32_769)
        self.assert_rejected(payload, history_body=oversized)
        self.assert_rejected(
            payload, history_headers={"Cache-Control": "private"})

    def test_post_must_be_rejected_with_405_and_connection_is_closed(self):
        self.assert_rejected(post_status=200, post_expected=True)
        self.assertIn(("post-response",), self.last_events)
        self.assertIn(("post-close",), self.last_events)


class SharedInstanceNetworkAcceptanceTests(unittest.TestCase):
    def test_profile_proxy_policy_checks_the_selected_runtime_module_without_bytecode(self):
        path = pathlib.Path("/opt/little-mester/v3/" + "a" * 40 + "/lib/vm/proxy.py")
        info = SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_uid=0, st_gid=0, st_nlink=1)
        module = SimpleNamespace()

        class Loader:
            def exec_module(self, loaded):
                loaded.host_networks = lambda: {"blocked": True}
                loaded._is_allowed_public_destination = lambda address, _blocked: address.is_global

        spec = SimpleNamespace(loader=Loader())
        previous = sys.dont_write_bytecode
        with (mock.patch.object(acceptance.os, "lstat", return_value=info),
              mock.patch.object(acceptance.importlib.util, "spec_from_file_location",
                                return_value=spec) as load_spec,
              mock.patch.object(acceptance.importlib.util, "module_from_spec", return_value=module)):
            acceptance._proxy_policy_checks(path)
        self.assertEqual(load_spec.call_args.args[1], path)
        self.assertIs(sys.dont_write_bytecode, previous)

        class UnsafeLoader:
            def exec_module(self, loaded):
                loaded.host_networks = lambda: set()
                loaded._is_allowed_public_destination = lambda address, _blocked: str(address) == "127.0.0.1"

        with (mock.patch.object(acceptance.os, "lstat", return_value=info),
              mock.patch.object(acceptance.importlib.util, "spec_from_file_location",
                                return_value=SimpleNamespace(loader=UnsafeLoader())),
              mock.patch.object(acceptance.importlib.util, "module_from_spec", return_value=module),
              self.assertRaisesRegex(acceptance.AcceptanceError, "private or link-local")):
            acceptance._proxy_policy_checks(path)

    def profile_target(self, workspace_path: pathlib.Path, *, active: bool) -> dict:
        prefix = "little-mester-vm-profile-" + "a" * 12
        units = {
            "vm": prefix + ".service",
            "proxy": prefix + "-proxy.service",
            "workspace": prefix + "-workspace.service",
            "metrics": prefix + "-metrics.service",
        }
        services = {}
        for role, unit in units.items():
            services[role] = {
                "LoadState": "loaded", "ActiveState": "active" if active else "inactive",
                "MainPID": "4242" if active else "0",
                "Result": "success", "FragmentPath": "/etc/systemd/system/" + unit,
                "DropInPaths": "", "NeedDaemonReload": "no",
                "ControlGroup": "/system.slice/" + unit,
            }
        return {
            "schema_version": 1, "name": "docs", "owner_uid": os.getuid(),
            "runtime": {"sha": "1" * 40, "manifest_sha256": "2" * 64},
            "units": units, "services": services,
            "ports": {"ssh": 22223, "proxy": 22224, "metrics": 22225},
            "metrics_socket": "/run/little-mester-vm-profiles/docs/vm/metrics.sock",
            "metrics_user": "lmv-" + "a" * 12,
            "disk": {"device": 9, "inode": 99},
            "workspace": {"path": str(workspace_path), "device": 10, "inode": 100,
                          "mount_id": 101, "owner_uid": os.getuid(),
                          "owner_gid": os.getgid()},
        }

    def test_profile_acceptance_reuses_shared_checks_and_tracks_explicit_target_context(self):
        with tempfile.TemporaryDirectory(prefix="profile-acceptance-workspace-") as temporary:
            state = {"target": self.profile_target(pathlib.Path(temporary), active=False)}
            lifecycle_calls = []
            guest_calls = []
            stages = []

            def verify_target():
                return json.loads(json.dumps(state["target"]))

            def lifecycle(operation):
                lifecycle_calls.append(operation)
                active = operation == "up"
                state["target"] = self.profile_target(pathlib.Path(temporary), active=active)

            def guest_exec(command, *, timeout, operation):
                guest_calls.append((command, timeout, operation))
                return 0

            with (mock.patch.object(acceptance, "_proxy_policy_checks") as proxy_policy,
                  mock.patch.object(acceptance, "_network_checks") as network_checks,
                  mock.patch.object(acceptance, "workspace_immediate_no_sync_probe") as workspace_probe,
                  mock.patch.object(acceptance, "host_metrics_contract_command",
                                    return_value="metrics-contract"),
                  mock.patch.object(acceptance, "direct_egress_blocked_command",
                                    return_value="egress-blocked"),
                  mock.patch.object(acceptance, "_guest_persistence_marker_command",
                                    side_effect=lambda action, marker, value:
                                    f"persistence-{action}-{marker}-{value}"),
                  mock.patch.object(acceptance._TUI_ACCEPTANCE, "qualify_tui",
                                    return_value={"elapsed_ms": 1, "bytes_received": 1}) as tui):
                result = acceptance.accept_profile(
                    state["target"], verify_target=verify_target, lifecycle=lifecycle,
                    guest_exec=guest_exec, tui_argv=["/repo/lab", "vm", "--profile", "docs", "tui"],
                    tui_env={"PATH": "/usr/bin", "TERM": "xterm-256color"},
                    progress=lambda stage, **_evidence: stages.append(stage))

        self.assertEqual(lifecycle_calls, ["up", "down", "up"])
        proxy_policy.assert_called_once_with(
            pathlib.Path(acceptance.__file__).with_name("proxy.py"))
        self.assertEqual(result["runtime_sha"], "1" * 40)
        self.assertEqual(result["disk_identity"], {"device": 9, "inode": 99})
        self.assertEqual(result["final_state"], "RUNNING")
        self.assertEqual(state["target"]["services"]["vm"]["ActiveState"], "active")
        self.assertEqual(network_checks.call_count, 2)
        self.assertEqual(network_checks.call_args.kwargs["ssh_port"], 22223)
        self.assertEqual(network_checks.call_args.kwargs["proxy_port"], 22224)
        self.assertEqual(network_checks.call_args.kwargs["metrics_port"], 22225)
        self.assertEqual(network_checks.call_args.kwargs["metrics_socket"],
                         "/run/little-mester-vm-profiles/docs/vm/metrics.sock")
        workspace_probe.assert_called_once()
        self.assertEqual(workspace_probe.call_args.kwargs["owner_uid"], os.getuid())
        self.assertEqual(workspace_probe.call_args.kwargs["owner_gid"], os.getgid())
        self.assertEqual(tui.call_args.args[0],
                         ["/repo/lab", "vm", "--profile", "docs", "tui"])
        self.assertIn("opencode_tui", stages)
        self.assertIn("same_disk_persistence", stages)
        self.assertEqual([item[2] for item in guest_calls], [
            "verify_strict_host_key_pinned_ssh", "verify_guest_host_metrics_contract",
            "create_guest_persistence_marker", "verify_direct_guest_egress_is_blocked",
            "verify_persistence_marker_after_restart", "remove_persistence_marker",
        ])

    def test_profile_acceptance_failure_restores_initial_stopped_state(self):
        with tempfile.TemporaryDirectory(prefix="profile-acceptance-workspace-") as temporary:
            state = {"target": self.profile_target(pathlib.Path(temporary), active=False)}
            lifecycle_calls = []
            stages = []

            def verify_target():
                return json.loads(json.dumps(state["target"]))

            def lifecycle(operation):
                lifecycle_calls.append(operation)
                state["target"] = self.profile_target(
                    pathlib.Path(temporary), active=operation == "up")

            def fail_guest_after_partial_start(*_args, **_kwargs):
                state["target"]["services"]["proxy"]["ActiveState"] = "inactive"
                state["target"]["services"]["proxy"]["MainPID"] = "0"
                return 23

            with (mock.patch.object(acceptance, "_proxy_policy_checks"),
                  self.assertRaisesRegex(acceptance.AcceptanceError, "guest operation failed")):
                acceptance.accept_profile(
                    state["target"], verify_target=verify_target, lifecycle=lifecycle,
                    guest_exec=fail_guest_after_partial_start,
                    tui_argv=["/repo/lab", "vm", "--profile", "docs", "tui"],
                    tui_env={"PATH": "/usr/bin", "TERM": "xterm-256color"},
                    progress=lambda stage, **_evidence: stages.append(stage))
        self.assertEqual(lifecycle_calls, ["up", "down"])
        self.assertEqual(state["target"]["services"]["vm"]["ActiveState"], "inactive")
        self.assertIn("restoration", stages)

    def test_profile_acceptance_stops_transitional_units_before_restoring_initial_state(self):
        with tempfile.TemporaryDirectory(prefix="profile-acceptance-workspace-") as temporary:
            state = {"target": self.profile_target(pathlib.Path(temporary), active=False)}
            lifecycle_calls = []

            def verify_target():
                states = [state["target"]["services"][role]["ActiveState"]
                          for role in ("vm", "proxy", "workspace", "metrics")]
                if "activating" in states or "deactivating" in states:
                    raise acceptance.ProfileStateUnavailable(
                        "fixed verifier refused failed/transitional profile units")
                return json.loads(json.dumps(state["target"]))

            def lifecycle(operation):
                lifecycle_calls.append(operation)
                state["target"] = self.profile_target(
                    pathlib.Path(temporary), active=operation == "up")

            def fail_during_guest_readiness(*_args, **_kwargs):
                state["target"]["services"]["proxy"]["ActiveState"] = "activating"
                state["target"]["services"]["proxy"]["MainPID"] = "4243"
                return 23

            with (mock.patch.object(acceptance, "_proxy_policy_checks"),
                  self.assertRaisesRegex(acceptance.AcceptanceError,
                                         "guest operation failed: verify_strict")):
                acceptance.accept_profile(
                    state["target"], verify_target=verify_target, lifecycle=lifecycle,
                    guest_exec=fail_during_guest_readiness,
                    tui_argv=["/repo/lab", "vm", "--profile", "docs", "tui"],
                    tui_env={"PATH": "/usr/bin", "TERM": "xterm-256color"})

        self.assertEqual(lifecycle_calls, ["up", "down"])
        self.assertEqual(state["target"]["services"]["vm"]["ActiveState"], "inactive")

    def test_profile_acceptance_attempts_lifecycle_restore_after_partial_marker_failure(self):
        with tempfile.TemporaryDirectory(prefix="profile-acceptance-workspace-") as temporary:
            state = {"target": self.profile_target(pathlib.Path(temporary), active=False)}
            lifecycle_calls = []
            guest_operations = []

            def verify_target():
                return json.loads(json.dumps(state["target"]))

            def lifecycle(operation):
                lifecycle_calls.append(operation)
                state["target"] = self.profile_target(
                    pathlib.Path(temporary), active=operation == "up")

            def guest_exec(command, *, timeout, operation):
                guest_operations.append(operation)
                return 1 if operation == "create_guest_persistence_marker" else 0

            with (mock.patch.object(acceptance, "_proxy_policy_checks"),
                  mock.patch.object(acceptance, "_network_checks"),
                  mock.patch.object(acceptance, "workspace_immediate_no_sync_probe"),
                  mock.patch.object(acceptance, "host_metrics_contract_command",
                                    return_value="metrics-contract"),
                  mock.patch.object(acceptance, "_guest_persistence_marker_command",
                                    side_effect=lambda action, marker, value:
                                    f"persistence-{action}-{marker}-{value}")):
                with self.assertRaisesRegex(
                        acceptance.AcceptanceError, "guest operation failed"):
                    acceptance.accept_profile(
                        state["target"], verify_target=verify_target, lifecycle=lifecycle,
                        guest_exec=guest_exec,
                        tui_argv=["/repo/lab", "vm", "--profile", "docs", "tui"],
                        tui_env={"PATH": "/usr/bin", "TERM": "xterm-256color"})
        self.assertEqual(lifecycle_calls, ["up", "down"])
        self.assertIn("remove_persistence_marker_after_failure", guest_operations)
        self.assertEqual(state["target"]["services"]["vm"]["ActiveState"], "inactive")

    def test_profile_network_check_uses_private_metrics_socket_and_loopback_ports(self):
        ports = {"ssh": 24321, "proxy": 34321, "metrics": 44321}
        metrics_socket = "/run/little-mester-vm-profiles/dev/vm/metrics.sock"
        command_line = (
            b"qemu\0-netdev\0user,id=net0,restrict=on,"
            b"hostfwd=tcp:127.0.0.1:24321-:22,"
            b"guestfwd=tcp:10.0.2.100:3128-cmd:socat - TCP:127.0.0.1:34321,"
            + f"guestfwd=tcp:10.0.2.100:19532-cmd:socat - UNIX-CONNECT:{metrics_socket}".encode()
            + b"\0")
        listener_listing = (b"LISTEN 0 10 127.0.0.1:24321 0.0.0.0:*\n"
                            b"LISTEN 0 10 127.0.0.1:34321 0.0.0.0:*\n")
        reader = mock.Mock(return_value={"ActiveState": "active", "MainPID": "4243",
                                        "Result": "success"})
        connection = mock.MagicMock()
        with (mock.patch.object(pathlib.Path, "read_bytes", autospec=True,
                                side_effect=lambda _path: command_line),
              mock.patch.object(acceptance.os, "lstat", side_effect=PermissionError) as lstat,
              mock.patch.object(acceptance.pwd, "getpwnam",
                                return_value=SimpleNamespace(pw_uid=991, pw_gid=991)),
              mock.patch.object(acceptance, "run", return_value=SimpleNamespace(
                   stdout=listener_listing)) as run,
              mock.patch.object(acceptance.socket, "create_connection",
                                return_value=connection) as connect):
            acceptance._network_checks(
                {"MainPID": "4242"}, ssh_port=ports["ssh"],
                proxy_port=ports["proxy"], metrics_port=ports["metrics"],
                metrics_socket=metrics_socket, metrics_user="lmv-test",
                metrics_unit="little-mester-vm-profile-a-metrics.service",
                proxy_unit="little-mester-vm-profile-a-proxy.service",
                state_reader=reader)
        self.assertEqual(reader.call_args_list, [
            mock.call("little-mester-vm-profile-a-proxy.service"),
            mock.call("little-mester-vm-profile-a-metrics.service"),
        ])
        lstat.assert_not_called()
        connect.assert_called_once_with(("127.0.0.1", ports["proxy"]), timeout=2)
        self.assertEqual(run.call_args_list,
                         [mock.call(["/usr/bin/ss", "-H", "-ltn"]),
                          mock.call(["/usr/bin/ss", "-H", "-ltn"])])

        missing_metrics = command_line.replace(
            f"guestfwd=tcp:10.0.2.100:19532-cmd:socat - UNIX-CONNECT:{metrics_socket}".encode(),
            b"")
        with (mock.patch.object(pathlib.Path, "read_bytes", autospec=True,
                                side_effect=lambda _path: missing_metrics),
              mock.patch.object(acceptance.pwd, "getpwnam",
                                return_value=SimpleNamespace(pw_uid=991, pw_gid=991)),
              mock.patch.object(acceptance, "run", return_value=SimpleNamespace(
                  stdout=listener_listing)),
              mock.patch.object(acceptance.socket, "create_connection",
                                return_value=connection),
              self.assertRaisesRegex(acceptance.AcceptanceError, "QEMU network restrictions")):
            acceptance._network_checks(
                {"MainPID": "4242"}, ssh_port=ports["ssh"], proxy_port=ports["proxy"],
                metrics_port=ports["metrics"], metrics_socket=metrics_socket,
                metrics_user="lmv-test",
                metrics_unit="little-mester-vm-profile-a-metrics.service",
                proxy_unit="little-mester-vm-profile-a-proxy.service",
                state_reader=reader)

    def test_metrics_acceptance_uses_successful_service_readiness_not_private_path_access(self):
        with (mock.patch.object(acceptance.os, "lstat", side_effect=PermissionError) as lstat,
              mock.patch.object(acceptance.pwd, "getpwnam", return_value=object()),
              mock.patch.object(acceptance, "run", return_value=SimpleNamespace(stdout=b"")) as run):
            acceptance._metrics_socket_check(
                "/run/little-mester-vm-metrics/metrics.sock",
                reserved_port=22225, service_user="lmv-test",
                service_unit="little-mester-vm-profile-a-metrics.service",
                state_reader=lambda _unit: {
                    "ActiveState": "active", "MainPID": "4243", "Result": "success"})
        lstat.assert_not_called()
        run.assert_called_once_with(["/usr/bin/ss", "-H", "-ltn"])

        with (mock.patch.object(acceptance.pwd, "getpwnam", return_value=object()),
              mock.patch.object(acceptance, "run") as run,
              self.assertRaisesRegex(acceptance.AcceptanceError, "readiness check has not passed")):
            acceptance._metrics_socket_check(
                "/run/little-mester-vm-metrics/metrics.sock",
                reserved_port=22225, service_user="lmv-test",
                service_unit="little-mester-vm-profile-a-metrics.service",
                state_reader=lambda _unit: {
                    "ActiveState": "active", "MainPID": "4243", "Result": "exit-code"})
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()

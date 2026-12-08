#!/usr/bin/env python3
"""Offline regressions for the disposable workspace proc-mount reproducer."""

from __future__ import annotations

import contextlib
import dataclasses
import errno
import importlib.machinery
import importlib.util
import io
import json
import os
import pathlib
import pwd
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent


def load(name: str, path: pathlib.Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"could not load {path.name}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


REPRO = load(
    "test_workspace_proc_mount_repro",
    ROOT / "tools/diagnostics/workspace-proc-mount-repro.py")
CONTROL = load("test_workspace_proc_mount_repro_control", ROOT / "lib/vm/profile-control.py")
WORKSPACE = load(
    "test_workspace_proc_mount_repro_workspace", ROOT / "lib/vm/system-vm-workspace.py")


def profile_fixture():
    instance = CONTROL._instance(
        "diag", 1000, "a" * 40, vm_uid=410, vm_gid=411, proxy_uid=412, proxy_gid=413,
        workspace_uid=414, workspace_gid=415, workspace_path="/home/owner/project",
        workspace_device=8, workspace_inode=90, workspace_mount_id=12)
    policy = SimpleNamespace(
        Refused=RuntimeError,
        BOOTSTRAP_CAP_NAMES=WORKSPACE.BOOTSTRAP_CAP_NAMES,
        build_virtiofsd_argv=WORKSPACE.build_virtiofsd_argv,
        _systemd_bind_path=WORKSPACE._systemd_bind_path)
    with mock.patch.object(CONTROL, "_workspace_policy", return_value=policy):
        production = CONTROL._expected_unit_text(instance, role="workspace")
        dropin = CONTROL._expected_workspace_dropin(instance)
    return instance, policy, production, dropin


def diagnostic_units(directory: pathlib.Path):
    instance, policy, production, dropin = profile_fixture()
    (directory / "units").mkdir(mode=0o700)
    units = REPRO.build_diagnostic_units(
        production, dropin, token="a" * 24, profile="diag", vm_name="vm-disposable",
        runner_path=pathlib.Path("/var/lib/little-mester-vm/diagnostics/worker.py"),
        run_dir=directory, instance=instance, control=CONTROL,
        manager_mountinfo_sha256=SYSTEMD_255_MANAGER_MOUNTINFO_SHA256,
        manager_mount_namespace=SYSTEMD_255_MANAGER_NAMESPACE)
    return instance, policy, production, dropin, units


class ProductionPrimitiveTests(unittest.TestCase):
    def test_pipe_reader_supports_parent_controlled_unbounded_wait(self):
        read_fd, write_fd = os.pipe2(os.O_CLOEXEC)
        try:
            REPRO._write_line(write_fd, b"X")
            os.close(write_fd)
            write_fd = -1
            self.assertEqual(REPRO._read_line(read_fd, None), b"X")
        finally:
            os.close(read_fd)
            if write_fd >= 0:
                os.close(write_fd)

    def test_pid1_reap_waits_for_evidence_release_and_abort_kills_exact_child(self):
        events = []
        with (mock.patch.object(REPRO, "_read_line",
                                side_effect=lambda *_args: events.append("release") or b"E"),
              mock.patch.object(REPRO, "_wait_direct_child",
                                side_effect=lambda *_args: events.append("reap") or 0)):
            self.assertTrue(REPRO._reap_after_parent_release(731, 90))
        self.assertEqual(events, ["release", "reap"])

        events = []
        with (mock.patch.object(REPRO, "_read_line",
                                side_effect=lambda *_args: events.append("abort") or b"A"),
              mock.patch.object(REPRO.os, "kill",
                                side_effect=lambda pid, _signal: events.append(("kill", pid))),
              mock.patch.object(REPRO, "_wait_direct_child",
                                side_effect=lambda *_args: events.append("reap") or 0)):
            self.assertFalse(REPRO._reap_after_parent_release(732, 91))
        self.assertEqual(events, ["abort", ("kill", 732), "reap"])

    def test_pid1_parent_release_eof_aborts_before_exact_child_reap(self):
        read_fd, write_fd = os.pipe2(os.O_CLOEXEC)
        os.close(write_fd)
        events = []
        try:
            with (mock.patch.object(REPRO.os, "kill",
                                    side_effect=lambda pid, _signal: events.append(("kill", pid))),
                  mock.patch.object(REPRO, "_wait_direct_child",
                                    side_effect=lambda *_args: events.append("reap") or 0)):
                self.assertFalse(REPRO._reap_after_parent_release(733, read_fd))
        finally:
            os.close(read_fd)
        self.assertEqual(events, [("kill", 733), "reap"])

    def test_namespace_evidence_uses_pid1_self_proc_and_transfers_raw_mountinfo(self):
        mountinfo = b"mountinfo row one\nmountinfo row two\n"
        status = b"".join(
            f"{field}: 1\n".encode("ascii") for field in REPRO.CAPABILITY_FIELDS
        ) + b"NoNewPrivs:\t1\nSeccomp:\t2\nSeccomp_filters:\t3\n"
        proc_data = {
            "uid_map": (b"0 414 1\n", None),
            "gid_map": (b"0 415 1\n", None),
            "status": (status, None),
            "attr/current": (b"unconfined\n", None),
            "mountinfo": (mountinfo, None),
        }
        proc_calls = []
        namespace_paths = []

        def read_proc(pid, name, limit):
            proc_calls.append((pid, name, limit))
            return proc_data[name]

        def readlink(path):
            namespace_paths.append(path)
            return f"{path.name}:[{len(namespace_paths)}]"

        workspace = SimpleNamespace(
            _bootstrap_proc_mount_tree=mock.Mock(
                return_value={"state": "unavailable", "reason": "malformed"}))
        with (mock.patch.object(REPRO, "_read_proc_file", side_effect=read_proc),
              mock.patch.object(REPRO.os, "readlink", side_effect=readlink)):
            evidence, raw_mountinfo = REPRO._capture_namespace_evidence(workspace)

        self.assertEqual({pid for pid, _name, _limit in proc_calls}, {"self"})
        self.assertEqual([pathlib.Path(path) for path in namespace_paths], [
            pathlib.Path("/proc/self/ns") / name for name in REPRO.NAMESPACE_NAMES])
        self.assertEqual(raw_mountinfo, mountinfo)
        self.assertEqual(evidence["uid_map"], [[0, 414, 1]])
        self.assertEqual(evidence["gid_map"], [[0, 415, 1]])
        self.assertEqual(evidence["security"]["capabilities"]["CapEff"],
                         "0000000000000001")
        self.assertEqual(evidence["security"]["seccomp_filters"], 3)
        self.assertEqual(evidence["security"]["security_label_class"], "unconfined")
        self.assertEqual(evidence["mountinfo"]["sha256"],
                         REPRO.hashlib.sha256(mountinfo).hexdigest())
        workspace._bootstrap_proc_mount_tree.assert_called_once_with(
            mountinfo.decode("ascii"), None)

    def test_namespace_evidence_packet_roundtrip_and_fixed_bounds(self):
        evidence = {"mountinfo": {"complete": True, "count": 1100}}
        mountinfo = b"row\n" * 1100
        self.assertGreater(len(mountinfo), REPRO.MAX_PIPE_LINE)
        read_fd, write_fd = os.pipe2(os.O_CLOEXEC)
        try:
            REPRO._write_namespace_evidence_packet(write_fd, evidence, mountinfo)
            os.close(write_fd)
            write_fd = -1
            received, received_mountinfo = REPRO._read_namespace_evidence_packet(
                read_fd, time.monotonic() + 2)
        finally:
            os.close(read_fd)
            if write_fd >= 0:
                os.close(write_fd)
        self.assertEqual(received, evidence)
        self.assertEqual(received_mountinfo, mountinfo)

        with self.assertRaises(REPRO.Refused):
            REPRO._write_namespace_evidence_packet(
                -1, {"oversized": "x" * REPRO.MAX_ATTEMPT_BYTES}, None)
        with self.assertRaises(REPRO.Refused):
            REPRO._write_namespace_evidence_packet(
                -1, {}, b"x" * (REPRO.MAX_MOUNTINFO_BYTES + 1))

        read_fd, write_fd = os.pipe2(os.O_CLOEXEC)
        try:
            metadata = b"{}"
            REPRO._write_all(write_fd, len(metadata).to_bytes(4, "big"))
            REPRO._write_all(write_fd, metadata)
            REPRO._write_all(
                write_fd, (REPRO.MAX_MOUNTINFO_BYTES + 1).to_bytes(8, "big"))
            os.close(write_fd)
            write_fd = -1
            with self.assertRaises(REPRO.Refused):
                REPRO._read_namespace_evidence_packet(read_fd, time.monotonic() + 2)
        finally:
            os.close(read_fd)
            if write_fd >= 0:
                os.close(write_fd)

    def test_production_recipe_and_final_root_keep_exact_operation_order(self):
        events = []

        class RecordingOperations:
            def create_user_namespace(self):
                events.append("userns")

            def restore_mapped_namespace_root_identity(self):
                events.append("restore-root")

            def create_production_mount_pid_network_namespaces(self):
                events.append("mount-pid-net")

            def make_mount_tree_private(self):
                events.append("private-mounts")

            def bind_minimal_root(self):
                events.append("bind-minimal-root")

            def mount_restricted_proc(self, target):
                events.append(("restricted-proc", target))

        operations = RecordingOperations()

        def await_maps():
            events.append("parent-map-handshake")

        WORKSPACE._production_namespace_recipe(operations, await_maps)
        WORKSPACE._prepare_final_root(
            operations, order=WORKSPACE.BootstrapOrder.PRODUCTION, prepared_proc=None)

        self.assertEqual(events, [
            "userns", "parent-map-handshake", "restore-root", "mount-pid-net",
            "private-mounts", "bind-minimal-root",
            ("restricted-proc", WORKSPACE.RUNTIME_ROOT / "proc"),
        ])

    def test_real_operation_mounts_restricted_proc_with_production_flag_set(self):
        calls = []
        with (mock.patch.object(WORKSPACE, "_mount", side_effect=lambda *args, **kwargs:
                                calls.append((args, kwargs))),
              mock.patch.object(WORKSPACE, "_verify_restricted_proc_mount")):
            WORKSPACE.BootstrapOperations().mount_restricted_proc(pathlib.Path("/tmp/proc"))
        self.assertEqual(len(calls), 1)
        args, kwargs = calls[0]
        self.assertEqual(args, ("proc", pathlib.Path("/tmp/proc"), "proc", 15))
        self.assertEqual(kwargs, {"bootstrap_step": "mount-readonly-procfs"})

    def test_pid1_helper_uses_production_order_and_preserves_mount_errno(self):
        order = object()
        calls = []

        class ProductionFailure(Exception):
            failure_errno = errno.EPERM
            stage = "mount-readonly-procfs"
            operation = "mount"

        workspace = SimpleNamespace(
            BootstrapOrder=SimpleNamespace(PRODUCTION=order),
            _prepare_final_root=mock.Mock(side_effect=lambda *args, **kwargs:
                                           calls.append((args, kwargs)) or
                                           (_ for _ in ()).throw(ProductionFailure())))
        operations = object()
        with mock.patch.object(REPRO.time, "time_ns", side_effect=(100, 200)):
            attempt = REPRO._attempt_final_root(workspace, operations)
        self.assertEqual(len(calls), 1)
        self.assertIs(calls[0][0][0], operations)
        self.assertIs(calls[0][1]["order"], order)
        self.assertIsNone(calls[0][1]["prepared_proc"])
        self.assertEqual(attempt["attempt_status"], "mount-failed")
        self.assertEqual(attempt["errno"], errno.EPERM)
        self.assertEqual(attempt["stage"], "mount-readonly-procfs")
        self.assertEqual(attempt["syscall"], "mount")
        self.assertEqual((attempt["started_unix_ns"], attempt["ended_unix_ns"]), (100, 200))

    def test_parent_map_handshake_targets_only_valid_direct_child_proc_path(self):
        maps = object()
        writer = mock.Mock()
        with mock.patch.object(REPRO, "_write_parent_maps",
                               wraps=REPRO._write_parent_maps):
            REPRO._write_parent_maps(SimpleNamespace(
                _write_and_verify_namespace_maps=writer), 731, maps)
        writer.assert_called_once_with(pathlib.Path("/proc/731"), maps)
        with self.assertRaises(REPRO.Refused):
            REPRO._write_parent_maps(SimpleNamespace(), 0, maps)

    def test_pidfd_signal_and_partial_runtime_install_cleanup_are_pinned(self):
        with mock.patch.object(REPRO.signal, "pidfd_send_signal") as send:
            REPRO._send_pidfd_signal(83, 9)
        send.assert_called_once_with(83, 9, None, 0)

        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            systemd_root = root / "run/systemd/system"
            systemd_root.mkdir(parents=True)
            run_dir = root / "evidence"
            (run_dir / "units").mkdir(parents=True)
            failure_points = (
                "unit-file", "dropin-directory", "dropin-file",
            )
            for index, failure_point in enumerate(failure_points):
                with (self.subTest(failure_point=failure_point),
                      mock.patch.object(REPRO, "SYSTEMD_UNIT_ROOT", systemd_root)):
                        _instance, _policy, production, dropin = profile_fixture()
                        units = REPRO.build_diagnostic_units(
                            production, dropin, token=f"{index + 1:024x}", profile="diag",
                            vm_name="vm-disposable", runner_path=run_dir / "worker.py",
                            run_dir=run_dir, instance=_instance, control=CONTROL,
                            manager_mountinfo_sha256=SYSTEMD_255_MANAGER_MOUNTINFO_SHA256,
                            manager_mount_namespace=SYSTEMD_255_MANAGER_NAMESPACE)
                        unit = units[0]
                        target = {
                            "unit-file": unit.unit_path,
                            "dropin-directory": unit.dropin_dir,
                            "dropin-file": unit.dropin_dir / "90-diagnostic-workspace.conf",
                        }[failure_point]
                        installed = []

                        def fail_after_create(path, _kind, fail_path=target):
                            if path == fail_path:
                                raise RuntimeError("injected after create")

                        with (mock.patch.object(REPRO, "_runtime_object_created",
                                                side_effect=fail_after_create),
                              self.assertRaises(RuntimeError)):
                            REPRO._install_private_unit(unit, run_dir, installed)
                        self.assertEqual(len(installed), 1)
                        self.assertTrue(any(item["path"] == target
                                            and item["status"] == "created"
                                            for item in installed[0]["objects"]))
                        with mock.patch.object(
                                REPRO, "_systemctl",
                                return_value=SimpleNamespace(returncode=0)):
                            REPRO._cleanup_unit_links(installed, manager_reloaded=False)
                        self.assertFalse(os.path.lexists(unit.unit_path))
                        self.assertFalse(os.path.lexists(unit.dropin_dir))

            with mock.patch.object(REPRO, "SYSTEMD_UNIT_ROOT", systemd_root):
                instance, _policy, production, dropin = profile_fixture()
                unit = REPRO.build_diagnostic_units(
                    production, dropin, token="f" * 24, profile="diag",
                    vm_name="vm-disposable", runner_path=run_dir / "worker.py",
                    run_dir=run_dir, instance=instance, control=CONTROL,
                    manager_mountinfo_sha256=SYSTEMD_255_MANAGER_MOUNTINFO_SHA256,
                    manager_mount_namespace=SYSTEMD_255_MANAGER_NAMESPACE)[0]
                installed = []
                REPRO._install_private_unit(unit, run_dir, installed)
                foreign = unit.unit_path.with_name(unit.unit_path.name + ".foreign")
                foreign.write_text("foreign replacement", encoding="ascii")
                os.replace(foreign, unit.unit_path)
                with self.assertRaises(REPRO.Refused):
                    REPRO._cleanup_unit_links(installed, manager_reloaded=False)
                self.assertEqual(unit.unit_path.read_text(encoding="ascii"),
                                 "foreign replacement")
                self.assertTrue((unit.dropin_dir / "90-diagnostic-workspace.conf").exists())


class UnitGenerationTests(unittest.TestCase):
    def test_generated_ab_units_preserve_production_text_and_dropin(self):
        with tempfile.TemporaryDirectory() as raw:
            _instance, _policy, _production, dropin, units = diagnostic_units(pathlib.Path(raw))
        a_unit, b_unit = units
        self.assertEqual(a_unit.dropin_bytes, dropin)
        self.assertEqual(b_unit.dropin_bytes, dropin)
        self.assertIn(b"ProtectKernelTunables=yes\n", a_unit.unit_bytes)
        self.assertIn(b"ProtectKernelTunables=no\n", b_unit.unit_bytes)
        self.assertEqual(REPRO._normalize_ab_unit(a_unit.unit_bytes),
                         REPRO._normalize_ab_unit(b_unit.unit_bytes))
        self.assertEqual(a_unit.unit_bytes.count(b"ExecStart="), 1)
        self.assertEqual(a_unit.unit_bytes.count(b"ExecStartPost="), 1)
        self.assertNotIn(b"service workspace ", a_unit.unit_bytes)
        self.assertNotIn(b"virtiofsd", a_unit.unit_bytes)
        self.assertNotIn(b"RuntimeMaxSec=", a_unit.unit_bytes)
        self.assertIn(b"TimeoutStartSec=30s\n", a_unit.unit_bytes)
        self.assertIn(b"TimeoutStopSec=5s\n", a_unit.unit_bytes)
        self.assertIn(SYSTEMD_255_MANAGER_MOUNTINFO_SHA256.encode(), a_unit.unit_bytes)
        self.assertIn(SYSTEMD_255_MANAGER_NAMESPACE.encode(), a_unit.unit_bytes)

    def test_ab_diff_validator_rejects_an_unexplained_hardening_change(self):
        with tempfile.TemporaryDirectory() as raw:
            _instance, _policy, _production, dropin, units = diagnostic_units(pathlib.Path(raw))
        a_unit, b_unit = units
        tampered = dataclasses.replace(
            b_unit, unit_bytes=b_unit.unit_bytes.replace(
                b"ProtectKernelModules=yes", b"ProtectKernelModules=no"))
        with self.assertRaises(REPRO.Refused):
            REPRO.validate_diagnostic_pair(dropin, a_unit, tampered)

    def test_unit_generation_refuses_ambiguous_production_directives(self):
        with tempfile.TemporaryDirectory() as raw:
            directory = pathlib.Path(raw)
            instance, _policy, production, dropin = profile_fixture()
            (directory / "units").mkdir(mode=0o700)
            altered = production + b"ProtectKernelTunables=yes\n"
            with self.assertRaises(REPRO.Refused):
                REPRO.build_diagnostic_units(
                    altered, dropin, token="b" * 24, profile="diag", vm_name="vm-disposable",
                    runner_path=directory / "worker.py", run_dir=directory,
                    instance=instance, control=CONTROL,
                    manager_mountinfo_sha256=SYSTEMD_255_MANAGER_MOUNTINFO_SHA256,
                    manager_mount_namespace=SYSTEMD_255_MANAGER_NAMESPACE)


# Source-derived fixture only (not captured from the test host). systemctl's
# v255 Exec* property printer is in src/systemctl/systemctl-show.c; Unit's
# dependency properties are mapped in src/core/dbus-unit.c.
SYSTEMD_255_MOUNTINFO = (
    b"36 25 0:32 / / rw,relatime - ext4 /dev/root rw\n"
    b"41 36 0:33 / /run rw,nosuid - tmpfs tmpfs rw\n"
    b"42 36 0:34 / /var rw,relatime - ext4 /dev/var rw\n"
    b"43 42 0:35 / /var/tmp rw,relatime - ext4 /dev/tmp rw\n"
    b"44 41 0:36 / /run/app\\040data rw,nosuid - tmpfs tmpfs rw\n"
)
SYSTEMD_255_MANAGER_NAMESPACE = "mnt:[4026531840]"
SYSTEMD_255_MANAGER_MOUNTINFO_SHA256 = REPRO.hashlib.sha256(
    SYSTEMD_255_MOUNTINFO).hexdigest()


def dependency_fixture(properties, instance, runtime_name, *, production, unit_source):
    expected = REPRO._expected_unit_dependencies(
        instance.vm_unit, runtime_name=runtime_name, production=production,
        unit_source=unit_source)
    properties.update({key: " ".join(sorted(value)) for key, value in expected.items()})
    possible_mount_units = REPRO._possible_mount_units_for_paths(
        expected["RequiresMountsFor"])
    for key in ("Requires", "After"):
        properties[key] = " ".join(sorted(
            REPRO._systemd_property_words(properties[key]) | possible_mount_units))


def property_fixture(unit, run_dir, production=None, instance=None):
    fixture_instance, _policy, production_unit, dropin = profile_fixture()
    instance = instance or fixture_instance

    def effective_command(payload, directive, *, extended=False):
        argv = REPRO._generated_argv(payload, directive)
        metadata = "flags=" if extended else "ignore_errors=no"
        return (f"{{ path={argv[0]} ; argv[]={' '.join(argv)} ; {metadata} ; "
                "start_time=[Tue 2026-12-08 10:15:30 UTC] ; "
                "stop_time=[Tue 2026-12-08 10:15:31 UTC] ; pid=321 ; "
                "code=exited ; status=0 }")

    values = {key: "" for key in REPRO.SYSTEMD_PROPERTIES}
    prod_directives = REPRO._unit_directives(production_unit)
    prod_runtime = prod_directives["RuntimeDirectory"][0]
    prod_name = instance.workspace_unit
    values.update({
        "Id": prod_name, "Names": prod_name, "Following": "",
        "Description": next(line.partition("=")[2]
                             for line in production_unit.decode("ascii").splitlines()
                             if line.startswith("Description=")),
        "FragmentPath": f"/etc/systemd/system/{prod_name}",
        "DropInPaths": str(instance.workspace_dropin),
        "NeedDaemonReload": "no", "LoadState": "loaded",
        "DefaultDependencies": "yes", "Transient": "no", "SliceOf": "",
        "Type": "notify", "NotifyAccess": "all",
        "ProtectKernelTunables": "yes", "RuntimeDirectory": prod_runtime,
        "RuntimeDirectoryMode": "0700",
        "ReadWritePaths": prod_directives["ReadWritePaths"][0],
        "RemainAfterExit": "no", "RuntimeMaxUSec": "infinity",
        "TimeoutStartUSec": "45s", "TimeoutStopUSec": "10s",
        "TimeoutAbortUSec": "10s", "SecureBits": "0",
        "ActiveState": "inactive", "SubState": "dead",
        "ControlGroup": f"/system.slice/{prod_name}",
        "DynamicUser": "no", "RootDirectoryStartOnly": "no", "PrivateDevices": "no",
        "PrivateNetwork": "no", "PrivateUsers": "no", "PrivateMounts": "no",
        "ProtectKernelLogs": "no", "ProtectHostname": "no", "ProtectClock": "no",
        "RestrictRealtime": "no", "MemoryDenyWriteExecute": "no", "ProcSubset": "all",
        "SystemCallFilter": "~", "SystemCallLog": "~", "RestrictFileSystems": "~",
        "RestrictNetworkInterfaces": "~", "RuntimeDirectoryPreserve": "no",
        "SetLoginEnvironment": "no", "RootEphemeral": "no", "PrivateIPC": "no",
        "MountAPIVFS": "no", "RemoveIPC": "no",
        "RestartMode": "normal", "ExitType": "main",
        "KillSignal": "SIGTERM", "RestartKillSignal": "SIGTERM",
        "FinalKillSignal": "SIGKILL", "SendSIGHUP": "no", "OOMPolicy": "stop",
        "KeyringMode": "private", "MountFlags": "shared", "StandardInput": "null",
        "StandardOutput": "journal", "StandardError": "inherit",
        "SystemCallErrorNumber": "kill", "RestrictNamespaces": "no", "ProtectProc": "default",
    })
    property_directives = {
        "NoNewPrivileges": "NoNewPrivileges", "CapabilityBoundingSet": "CapabilityBoundingSet",
        "PrivateTmp": "PrivateTmp", "ProtectHome": "ProtectHome",
        "ProtectSystem": "ProtectSystem", "ProtectKernelModules": "ProtectKernelModules",
        "ProtectControlGroups": "ProtectControlGroups", "RestrictSUIDSGID": "RestrictSUIDSGID",
        "LockPersonality": "LockPersonality", "RestrictAddressFamilies": "RestrictAddressFamilies",
        "DevicePolicy": "DevicePolicy", "DeviceAllow": "DeviceAllow", "UMask": "UMask",
        "Restart": "Restart", "KillMode": "KillMode", "SendSIGKILL": "SendSIGKILL",
        "TimeoutStartUSec": "TimeoutStartSec",
        "TimeoutStopUSec": "TimeoutStopSec",
    }
    for prop, directive in property_directives.items():
        values[prop] = prod_directives[directive][0]
    values["CapabilityBoundingSet"] = values["CapabilityBoundingSet"].lower()
    values["BindPaths"] = " ".join(
        f"{item}:rbind" for line in dropin.decode("ascii").splitlines()
        if line.startswith("BindPaths=")
        for item in line.partition("=")[2].split())
    for directive in ("ExecStart", "ExecStartPost"):
        values[directive] = effective_command(production_unit, directive)
        values[directive + "Ex"] = effective_command(
            production_unit, directive, extended=True)
    dependency_fixture(values, instance, prod_runtime, production=True,
                       unit_source=production_unit)

    observed = dict(values)
    unit_lines = unit.unit_bytes.decode("ascii").splitlines()
    observed.update({
        "Id": unit.unit_name,
        "Names": unit.unit_name,
        "Description": next(line.partition("=")[2] for line in unit_lines
                             if line.startswith("Description=")),
        "FragmentPath": str(unit.unit_path),
        "DropInPaths": str(unit.dropin_dir / "90-diagnostic-workspace.conf"),
        "NeedDaemonReload": "no", "LoadState": "loaded",
        "Type": "oneshot", "NotifyAccess": "none",
        "ExecStart": effective_command(unit.unit_bytes, "ExecStart"),
        "ExecStartEx": effective_command(unit.unit_bytes, "ExecStart", extended=True),
        "ExecStartPost": "", "ExecStartPostEx": "",
        "ProtectKernelTunables": "yes" if unit.variant == "A" else "no",
        "RuntimeDirectory": unit.runtime_name,
        "ReadWritePaths": values["ReadWritePaths"].replace(
            f"/run/{prod_runtime}", f"/run/{unit.runtime_name}", 1) + f" {run_dir}",
        "RemainAfterExit": "yes", "RuntimeMaxUSec": values["RuntimeMaxUSec"],
        "TimeoutStartUSec": "30s", "TimeoutStopUSec": "5s",
        "TimeoutAbortUSec": "5s",
        "ActiveState": "active", "SubState": "exited",
        "ControlGroup": f"/system.slice/{unit.unit_name}",
    })
    dependency_fixture(observed, instance, unit.runtime_name, production=False,
                       unit_source=unit.unit_bytes)
    return values, observed


class SystemdDependencyTests(unittest.TestCase):
    def test_manager_snapshot_capture_reads_pid1_mountinfo_before_and_after_identity(self):
        with tempfile.TemporaryDirectory() as raw:
            fixture_path = pathlib.Path(raw) / "pid1-mountinfo"
            fixture_path.write_bytes(SYSTEMD_255_MOUNTINFO)
            real_open = REPRO.os.open
            opened = []

            def open_fixture(path, flags):
                opened.append(path)
                self.assertEqual(path, "/proc/1/mountinfo")
                return real_open(fixture_path, flags)

            with (mock.patch.object(REPRO.os, "open", side_effect=open_fixture),
                  mock.patch.object(REPRO, "_manager_mount_namespace",
                                    side_effect=(SYSTEMD_255_MANAGER_NAMESPACE,
                                                 SYSTEMD_255_MANAGER_NAMESPACE))):
                snapshot = REPRO._capture_manager_mount_snapshot()

        self.assertEqual(opened, ["/proc/1/mountinfo"])
        self.assertEqual(snapshot.namespace, SYSTEMD_255_MANAGER_NAMESPACE)
        self.assertEqual(snapshot.mountinfo, SYSTEMD_255_MOUNTINFO)
        self.assertEqual(snapshot.sha256, SYSTEMD_255_MANAGER_MOUNTINFO_SHA256)
        self.assertEqual(snapshot.mountpoints,
                         REPRO._parse_mountinfo_mountpoints(SYSTEMD_255_MOUNTINFO))

    def test_manager_namespace_identity_is_pid1_not_the_worker_self_namespace(self):
        with mock.patch.object(REPRO.os, "readlink",
                               return_value=SYSTEMD_255_MANAGER_NAMESPACE) as readlink:
            self.assertEqual(REPRO._manager_mount_namespace(),
                             SYSTEMD_255_MANAGER_NAMESPACE)
        readlink.assert_called_once_with("/proc/1/ns/mnt")

    def test_mount_unit_path_encoding_is_independent_of_dependency_expectations(self):
        mountpoints = REPRO._parse_mountinfo_mountpoints(SYSTEMD_255_MOUNTINFO)
        self.assertEqual(mountpoints, frozenset({
            "/", "/run", "/var", "/var/tmp", "/run/app data",
        }))
        self.assertEqual(
            REPRO._mount_units_for_paths(
                frozenset({"/var/tmp/log", "/run/little-mester-vm-workspace-proc-repro-a"}),
                mountpoints),
            {"-.mount", "run.mount", "var.mount", "var-tmp.mount"},
        )
        self.assertEqual(REPRO._systemd_mount_unit("/"), "-.mount")
        self.assertEqual(REPRO._systemd_mount_unit("/var/tmp"), "var-tmp.mount")
        self.assertEqual(REPRO._systemd_mount_unit("/mnt/a-b"), r"mnt-a\x2db.mount")
        escaped_unit = REPRO._systemd_mount_unit("/run/a-b")
        self.assertEqual(REPRO._systemd_property_words(escaped_unit),
                         frozenset({escaped_unit}))

        _instance, _policy, unit_source, _dropin = profile_fixture()
        expected = REPRO._expected_unit_dependencies(
            "profile-vm.service", runtime_name="diagnostic-runtime",
            production=True, unit_source=unit_source)
        self.assertEqual(expected["RequiresMountsFor"], frozenset({
            "/var/tmp", "/run/diagnostic-runtime",
        }))
        self.assertEqual(expected["Requires"], frozenset({
            "sysinit.target", "system.slice",
        }))
        self.assertNotIn("var-tmp.mount", expected["Requires"])
        self.assertIn("var-tmp.mount", REPRO._possible_mount_units_for_paths(
            expected["RequiresMountsFor"]))
        self.assertEqual(expected["RequiredBy"], frozenset({"profile-vm.service"}))
        self.assertEqual(expected["BoundBy"], frozenset({"profile-vm.service"}))
        self.assertEqual(expected["SliceOf"], frozenset())

    def test_mount_dependency_candidates_are_source_independent_and_ab_vectors_match(self):
        with tempfile.TemporaryDirectory() as raw:
            directory = pathlib.Path(raw)
            instance, _policy, _production, _dropin, units = diagnostic_units(directory)
            production, observed_a = property_fixture(
                units[0], directory, instance=instance)
            _production_b, observed_b = property_fixture(
                units[1], directory, instance=instance)

        expected_a = REPRO._expected_unit_dependencies(
            instance.vm_unit, runtime_name=units[0].runtime_name,
            production=False, unit_source=units[0].unit_bytes)
        expected_b = REPRO._expected_unit_dependencies(
            instance.vm_unit, runtime_name=units[1].runtime_name,
            production=False, unit_source=units[1].unit_bytes)
        self.assertEqual(expected_a["Requires"], expected_b["Requires"])
        self.assertNotIn("var-tmp.mount", expected_a["Requires"])
        self.assertIn("var-tmp.mount", observed_a["Requires"].split())
        with mock.patch.object(REPRO, "_verify_loaded_file"):
            REPRO.validate_effective_properties(
                production, observed_a, unit=units[0], run_dir=directory)
            REPRO.validate_effective_properties(
                production, observed_b, unit=units[1], run_dir=directory)
        altered_b = dict(observed_b)
        altered_b["Requires"] = " ".join(
            item for item in altered_b["Requires"].split() if item != "var-tmp.mount")
        with self.assertRaises(REPRO.Refused):
            REPRO.compare_effective_ab(observed_a, altered_b)

    def test_start_helper_uses_ignore_dependencies_only_for_unique_oneshots(self):
        with tempfile.TemporaryDirectory() as raw:
            _instance, _policy, _production, _dropin, units = diagnostic_units(
                pathlib.Path(raw))
        unit = units[0]
        completed = SimpleNamespace(returncode=0)
        with mock.patch.object(REPRO, "_systemctl", return_value=completed) as systemctl:
            self.assertIs(REPRO._start_diagnostic_unit(unit), completed)
            systemctl.assert_called_once_with(
                ["--job-mode=ignore-dependencies", "start", unit.unit_name],
                timeout=REPRO.SYSTEMD_START_SECONDS)
            wrong_variant = dataclasses.replace(unit, variant="B")
            with self.assertRaises(REPRO.Refused):
                REPRO._start_diagnostic_unit(wrong_variant)
            systemctl.assert_called_once()

    def test_worker_manager_snapshot_rejects_changed_or_forged_identity(self):
        raw = SYSTEMD_255_MOUNTINFO
        expected_digest = REPRO.hashlib.sha256(raw).hexdigest()
        with (mock.patch.object(REPRO, "_read_private_file", return_value=raw),
              mock.patch.object(REPRO, "_manager_mount_namespace",
                                return_value=SYSTEMD_255_MANAGER_NAMESPACE) as namespace,
              mock.patch.object(REPRO, "_read_current_manager_mountinfo", return_value=raw)):
            snapshot = REPRO._load_manager_mount_snapshot(
                pathlib.Path("/run/evidence"), expected_sha256=expected_digest,
                expected_namespace=SYSTEMD_255_MANAGER_NAMESPACE)
        self.assertEqual(snapshot.mountinfo, raw)
        self.assertEqual(snapshot.mountpoints, REPRO._parse_mountinfo_mountpoints(raw))
        self.assertEqual(namespace.call_count, 2)

        with (mock.patch.object(REPRO, "_read_private_file", return_value=raw + b"changed"),
              mock.patch.object(REPRO, "_manager_mount_namespace",
                                return_value=SYSTEMD_255_MANAGER_NAMESPACE),
              self.assertRaises(REPRO.Refused)):
            REPRO._load_manager_mount_snapshot(
                pathlib.Path("/run/evidence"), expected_sha256=expected_digest,
                expected_namespace=SYSTEMD_255_MANAGER_NAMESPACE)

        with (mock.patch.object(REPRO, "_read_private_file", return_value=raw),
              mock.patch.object(REPRO, "_manager_mount_namespace",
                                return_value="mnt:[9]"),
              mock.patch.object(REPRO, "_read_current_manager_mountinfo", return_value=raw),
              self.assertRaises(REPRO.Refused)):
            REPRO._load_manager_mount_snapshot(
                pathlib.Path("/run/evidence"), expected_sha256=expected_digest,
                expected_namespace=SYSTEMD_255_MANAGER_NAMESPACE)

        with (mock.patch.object(REPRO, "_read_private_file", return_value=raw),
              mock.patch.object(REPRO, "_manager_mount_namespace",
                                return_value=SYSTEMD_255_MANAGER_NAMESPACE),
              mock.patch.object(REPRO, "_read_current_manager_mountinfo",
                                return_value=raw + b"changed\n"),
              self.assertRaises(REPRO.Refused)):
            REPRO._load_manager_mount_snapshot(
                pathlib.Path("/run/evidence"), expected_sha256=expected_digest,
                expected_namespace=SYSTEMD_255_MANAGER_NAMESPACE)

    def test_effective_service_slice_relation_is_not_slice_assignment(self):
        with tempfile.TemporaryDirectory() as raw:
            directory = pathlib.Path(raw)
            instance, _policy, _production, _dropin, units = diagnostic_units(directory)
            production, observed = property_fixture(units[0], directory, instance=instance)
        self.assertEqual(production["SliceOf"], "")
        self.assertEqual(observed["SliceOf"], "")
        altered = dict(observed)
        altered["SliceOf"] = "system.slice"
        with mock.patch.object(REPRO, "_verify_loaded_file"), self.assertRaises(REPRO.Refused):
            REPRO.validate_effective_properties(
                production, altered, unit=units[0], run_dir=directory)

    def test_mountinfo_and_mount_unit_path_parsers_fail_closed(self):
        for payload in (
            b"not mountinfo\n",
            b"1 0 0:1 / /bad\\777 rw - tmpfs tmpfs rw\n",
        ):
            with self.subTest(payload=payload), self.assertRaises(REPRO.Refused):
                REPRO._parse_mountinfo_mountpoints(payload)
        for path in ("relative", "/var/../tmp", "/var//tmp"):
            with self.subTest(path=path), self.assertRaises(REPRO.Refused):
                REPRO._systemd_mount_unit(path)

    def test_effective_unit_alias_and_default_dependency_identity_are_exact(self):
        with tempfile.TemporaryDirectory() as raw:
            directory = pathlib.Path(raw)
            instance, _policy, _production, _dropin, units = diagnostic_units(directory)
            production, observed = property_fixture(units[0], directory, instance=instance)
        with mock.patch.object(REPRO, "_verify_loaded_file"):
            REPRO.validate_effective_properties(
                production, observed, unit=units[0], run_dir=directory)
            for key, value in (("Names", units[0].unit_name + " unexpected.service"),
                               ("Following", "unexpected.service"),
                               ("DefaultDependencies", "no"),
                               ("Transient", "yes")):
                altered = dict(observed)
                altered[key] = value
                with self.subTest(property=key), self.assertRaises(REPRO.Refused):
                    REPRO.validate_effective_properties(
                        production, altered, unit=units[0], run_dir=directory)

    def test_effective_start_failure_trigger_relationship_is_refused(self):
        with tempfile.TemporaryDirectory() as raw:
            directory = pathlib.Path(raw)
            instance, _policy, _production, _dropin, units = diagnostic_units(directory)
            _production_properties, properties = property_fixture(
                units[0], directory, instance=instance)
        source = units[0].unit_bytes.replace(
            b"[Unit]\n", b"[Unit]\nOnFailure=recovery.target\n", 1)
        properties["OnFailure"] = "recovery.target"
        with self.assertRaises(REPRO.Refused):
            REPRO._validate_unit_dependencies(
                properties, vm_unit=instance.vm_unit,
                runtime_name=units[0].runtime_name, production=False,
                unit_source=source)


class DependencyPrerequisiteTests(unittest.TestCase):
    def test_only_exact_dependency_edges_are_gated_and_must_be_stable(self):
        properties = {key: "" for key in REPRO.UNIT_DEPENDENCY_PROPERTIES}
        properties.update({
            "Requires": "required.service",
            "Requisite": "requisite.service",
            "Wants": "wanted.service",
            "BindsTo": "bound.service",
            "Upholds": "upheld.service",
            "After": "required.service requisite.service wanted.service bound.service "
                     "upheld.service ordered.service",
            "Conflicts": "shutdown.target",
        })
        active_units = {
            "required.service", "requisite.service", "wanted.service", "bound.service",
            "upheld.service", "ordered.service",
        }
        states = {unit: "active" for unit in active_units}
        states["shutdown.target"] = "inactive"
        queried_jobs = []

        with (mock.patch.object(REPRO, "_diagnostic_systemd_state",
                                side_effect=lambda unit: states[unit]) as state,
              mock.patch.object(REPRO, "_diagnostic_has_pending_job",
                                side_effect=lambda unit: queried_jobs.append(unit) or False)):
            REPRO._assert_dependency_prerequisites(properties)

        exact_units = active_units | {"shutdown.target"}
        self.assertEqual({call.args[0] for call in state.call_args_list}, exact_units)
        self.assertEqual(set(queried_jobs), exact_units)
        self.assertNotIn("unrelated.service", exact_units)

        for changed_state, pending in (("inactive", set()), ("active", {"required.service"})):
            states["required.service"] = changed_state
            with (self.subTest(state=changed_state, pending=pending),
                  mock.patch.object(REPRO, "_diagnostic_systemd_state",
                                    side_effect=lambda unit: states[unit]),
                  mock.patch.object(REPRO, "_diagnostic_has_pending_job",
                                    side_effect=lambda unit, pending=pending: unit in pending),
                  self.assertRaises(REPRO.Refused)):
                REPRO._assert_dependency_prerequisites(properties)
            states["required.service"] = "active"

        for conflict_state, pending in (("active", set()), ("inactive", {"shutdown.target"})):
            states["shutdown.target"] = conflict_state
            with (self.subTest(conflict=conflict_state, pending=pending),
                  mock.patch.object(REPRO, "_diagnostic_systemd_state",
                                    side_effect=lambda unit: states[unit]),
                  mock.patch.object(REPRO, "_diagnostic_has_pending_job",
                                    side_effect=lambda unit, pending=pending: unit in pending),
                  self.assertRaises(REPRO.Refused)):
                REPRO._assert_dependency_prerequisites(properties)
            states["shutdown.target"] = "inactive"

    def test_selected_profile_units_must_be_inactive_and_job_free(self):
        control = SimpleNamespace(_profile_unit_names=lambda _instance: (
            "profile-vm.service", "profile-workspace.service"))
        states = {"profile-vm.service": "inactive", "profile-workspace.service": "inactive"}
        with (mock.patch.object(REPRO, "_diagnostic_systemd_state",
                                side_effect=lambda unit: states[unit]) as state,
              mock.patch.object(REPRO, "_diagnostic_has_pending_job", return_value=False)):
            REPRO._assert_profile_stopped(control, object())
        self.assertEqual([call.args[0] for call in state.call_args_list], list(states))

        states["profile-workspace.service"] = "active"
        with (mock.patch.object(REPRO, "_diagnostic_systemd_state",
                                side_effect=lambda unit: states[unit]),
              mock.patch.object(REPRO, "_diagnostic_has_pending_job", return_value=False),
              self.assertRaises(REPRO.Refused)):
            REPRO._assert_profile_stopped(control, object())

        states["profile-workspace.service"] = "inactive"
        with (mock.patch.object(REPRO, "_diagnostic_systemd_state",
                                side_effect=lambda unit: states[unit]),
              mock.patch.object(REPRO, "_diagnostic_has_pending_job",
                                side_effect=lambda unit: unit == "profile-workspace.service"),
              self.assertRaises(REPRO.Refused)):
            REPRO._assert_profile_stopped(control, object())


class EffectivePropertyTests(unittest.TestCase):
    def test_profile_state_and_job_queries_use_bounded_capture(self):
        calls = []

        def bounded(args, *, max_bytes, timeout):
            calls.append((args, max_bytes, timeout))
            output = b"inactive\n" if args[1] == "show" else b"1 profile.service start running\n"
            return SimpleNamespace(returncode=0, stdout=output)

        with mock.patch.object(REPRO, "_run_bounded_stdout", side_effect=bounded):
            self.assertEqual(REPRO._diagnostic_systemd_state("profile.service"), "inactive")
            self.assertTrue(REPRO._diagnostic_has_pending_job("profile.service"))
        self.assertEqual(calls[0][1:], (1024, 10))
        self.assertEqual(calls[1][1:], (REPRO.MAX_SYSTEMD_JOBS_BYTES, 10))

    def test_property_parser_requires_complete_unique_allowlisted_output(self):
        with self.assertRaises(REPRO.Refused):
            REPRO.parse_systemd_properties("Type=notify\nType=oneshot\n", ("Type",))
        with self.assertRaises(REPRO.Refused):
            REPRO.parse_systemd_properties("Type=notify\nExtra=x\n", ("Type",))
        self.assertEqual(REPRO.parse_systemd_properties(
            "Type=notify\nDescription=a=b\n", ("Type", "Description")),
            {"Type": "notify", "Description": "a=b"})
        with self.assertRaises(REPRO.Refused):
            REPRO.parse_systemd_properties("Type=[unprintable]\n", ("Type",))

    def test_five_complex_array_properties_are_excluded_and_source_checked(self):
        expected = {
            "RootImageOptions", "SetCredential", "SetCredentialEncrypted",
            "LoadCredential", "LoadCredentialEncrypted",
        }
        self.assertEqual(REPRO.UNPRINTABLE_SOURCE_DIRECTIVES, expected)
        self.assertFalse(expected.intersection(REPRO.SYSTEMD_PROPERTIES))
        with tempfile.TemporaryDirectory() as raw:
            _instance, _policy, production, dropin, units = diagnostic_units(
                pathlib.Path(raw))
        REPRO._assert_unprintable_source_directives_absent(
            production, dropin, units[0].unit_bytes, units[0].dropin_bytes)
        for directive in sorted(expected):
            with self.subTest(directive=directive), self.assertRaises(REPRO.Refused):
                REPRO._assert_unprintable_source_directives_absent(
                    f"[Service]\n{directive}=not-text-serializable\n".encode("ascii"))
            with self.subTest(requested_property=directive), self.assertRaises(REPRO.Refused):
                REPRO.parse_systemd_properties(
                    f"{directive}=[unprintable]\n", (directive,))

    def test_systemd_255_omits_empty_exec_hooks_and_serializes_runtime_exec_fields(self):
        # Exact systemctl show text shape from v255/src/systemctl/systemctl-show.c.
        command = (
            "{ path=/usr/bin/python3 ; argv[]=/usr/bin/python3 -B -I ; "
            "ignore_errors=no ; "
            "start_time=[Tue 2026-12-08 10:15:30 UTC] ; "
            "stop_time=[Tue 2026-12-08 10:15:31 UTC] ; pid=321 ; "
            "code=exited ; status=0 }")
        command_ex = (
            "{ path=/usr/bin/python3 ; argv[]=/usr/bin/python3 -B -I ; flags= ; "
            "start_time=[Tue 2026-12-08 10:15:30 UTC] ; "
            "stop_time=[Tue 2026-12-08 10:15:31 UTC] ; pid=321 ; "
            "code=exited ; status=0 }")
        parsed = REPRO.parse_systemd_properties(
            f"Type=oneshot\nSecureBits=0\nTimeoutStopUSec=10s\nTimeoutAbortUSec=10s\n"
            f"ExecStart={command}\nExecStartEx={command_ex}\n",
            ("Type", "SecureBits", "TimeoutStopUSec", "TimeoutAbortUSec",
             "EnvironmentFiles", "RuntimeDirectorySymlink", "ExecCondition",
             "ExecConditionEx", "ExecStartPre", "ExecStartPreEx", "ExecStart",
             "ExecStartEx", "ExecStartPost", "ExecStartPostEx"))
        self.assertEqual(parsed["ExecStart"], command)
        self.assertEqual(parsed["ExecStartEx"], command_ex)
        self.assertEqual(parsed["EnvironmentFiles"], "")
        self.assertEqual(parsed["RuntimeDirectorySymlink"], "")
        for hook in ("ExecCondition", "ExecConditionEx", "ExecStartPre", "ExecStartPreEx",
                     "ExecStartPost", "ExecStartPostEx"):
            self.assertEqual(parsed[hook], "")
        self.assertEqual(REPRO._effective_argv(parsed["ExecStart"]),
                         ("/usr/bin/python3", "/usr/bin/python3 -B -I"))
        self.assertEqual(REPRO._effective_argv_ex(parsed["ExecStartEx"]),
                         ("/usr/bin/python3", "/usr/bin/python3 -B -I"))

        # Incomplete/running commands use bracketed unavailable timestamps,
        # code=(null), and the serializer's trailing slash in status=0/.
        incomplete = (
            "{ path=/usr/bin/python3 ; argv[]=/usr/bin/python3 -B -I ; "
            "ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; "
            "code=(null) ; status=0/ }")
        incomplete_ex = (
            "{ path=/usr/bin/python3 ; argv[]=/usr/bin/python3 -B -I ; flags= ; "
            "start_time=[Tue 2026-12-08 10:15:30 UTC] ; stop_time=[n/a] ; pid=321 ; "
            "code=(null) ; status=0/ }")
        self.assertEqual(REPRO._effective_argv(incomplete),
                         ("/usr/bin/python3", "/usr/bin/python3 -B -I"))
        self.assertEqual(REPRO._effective_argv_ex(incomplete_ex),
                         ("/usr/bin/python3", "/usr/bin/python3 -B -I"))
        for malformed in (
            incomplete.replace("stop_time=[n/a]", "stop_time=n/a"),
            incomplete.replace("status=0/", "status=0"),
            command.replace("status=0 }", "status=0/ }"),
        ):
            with self.subTest(malformed=malformed), self.assertRaises(REPRO.Refused):
                REPRO._effective_argv(malformed)

        for bad in (
            command.replace("ignore_errors=no", "ignore_errors=yes"),
            command.replace("status=0 }", "status=0 ; extra=1 }"),
            command.replace("argv[]=/usr/bin/python3 -B -I", "argv[]=/usr/bin/other -B -I"),
        ):
            with self.subTest(bad=bad), self.assertRaises(REPRO.Refused):
                REPRO._effective_argv(bad)
        for bad_ex in (
            command_ex.replace("flags= ;", "flags=full-privileges ;"),
            command_ex.replace("flags= ;", "flags=ignore-failure ;"),
            command_ex.replace("flags= ;", "flags"),
            command_ex.replace("flags= ;", "flags=unknown; ;"),
            command_ex.replace("status=0 }", "status=0 ; extra=1 }"),
            command_ex.replace("argv[]=/usr/bin/python3 -B -I", "argv[]=/usr/bin/other -B -I"),
        ):
            with self.subTest(bad_ex=bad_ex), self.assertRaises(REPRO.Refused):
                REPRO._effective_argv_ex(bad_ex)

        with self.assertRaises(REPRO.Refused):
            REPRO.parse_systemd_properties("Type=oneshot\n", ("Type", "User"))
        with self.assertRaises(REPRO.Refused):
            REPRO.parse_systemd_properties(
                "Type=oneshot\nEnvironmentFiles=/etc/profile (ignore_errors=no)\n",
                ("Type", "EnvironmentFiles", "User"))
        with self.assertRaises(REPRO.Refused):
            REPRO._generated_argv(
                b"[Service]\nExecStart=+/usr/bin/python3 -B\n", "ExecStart")

    def test_systemd_255_captured_properties_include_defaults_restrictions_and_graph(self):
        captured = """Id=little-mester-vm-profile-0123456789ab-workspace.service
Names=little-mester-vm-profile-0123456789ab-workspace.service
Following=
DefaultDependencies=yes
Transient=no
SliceOf=
Requires=sysinit.target system.slice -.mount run.mount var.mount var-tmp.mount
Requisite=
Wants=tmp.mount
BindsTo=
PartOf=little-mester-vm-profile-0123456789ab-vm.service
Upholds=
RequiredBy=little-mester-vm-profile-0123456789ab-vm.service
RequisiteOf=
WantedBy=
BoundBy=little-mester-vm-profile-0123456789ab-vm.service
UpheldBy=
ConsistsOf=
Conflicts=shutdown.target
ConflictedBy=
Before=shutdown.target little-mester-vm-profile-0123456789ab-vm.service
After=basic.target sysinit.target system.slice -.mount run.mount tmp.mount var.mount var-tmp.mount systemd-tmpfiles-setup.service systemd-journald.socket
OnSuccess=
OnSuccessOf=
OnFailure=
OnFailureOf=
Triggers=
TriggeredBy=
PropagatesReloadTo=
ReloadPropagatedFrom=
PropagatesStopTo=
StopPropagatedFrom=
JoinsNamespaceOf=
RequiresMountsFor=/run/little-mester-vm-profile-0123456789ab-workspace-staging /var/tmp
Environment=
SecureBits=0
RestrictFileSystems=~
RestrictNetworkInterfaces=~
SystemCallFilter=~
SystemCallLog=~
TimeoutStopUSec=10s
TimeoutAbortUSec=10s
LogNamespace=
ExecStart={ path=/usr/bin/python3 ; argv[]=/usr/bin/python3 -B -I /usr/libexec/little-mester-vm/profile-control service workspace diag ; ignore_errors=no ; start_time=[Tue 2026-12-08 10:15:30 UTC] ; stop_time=[n/a] ; pid=321 ; code=(null) ; status=0/ }
ExecStartEx={ path=/usr/bin/python3 ; argv[]=/usr/bin/python3 -B -I /usr/libexec/little-mester-vm/profile-control service workspace diag ; flags= ; start_time=[Tue 2026-12-08 10:15:30 UTC] ; stop_time=[n/a] ; pid=321 ; code=(null) ; status=0/ }
"""
        expected = (
            "Id", "Names", "Following", "DefaultDependencies", "Transient", "SliceOf",
            "Requires", "Requisite", "Wants", "BindsTo", "PartOf", "Upholds", "RequiredBy",
            "RequisiteOf", "WantedBy", "BoundBy", "UpheldBy", "ConsistsOf", "Conflicts",
            "ConflictedBy", "Before", "After", "OnSuccess", "OnSuccessOf", "OnFailure",
            "OnFailureOf", "Triggers", "TriggeredBy", "PropagatesReloadTo",
            "ReloadPropagatedFrom", "PropagatesStopTo", "StopPropagatedFrom",
            "JoinsNamespaceOf", "RequiresMountsFor", "Environment", "EnvironmentFiles",
            "SocketBindAllow", "SocketBindDeny",
            "SecureBits", "RestrictFileSystems", "RestrictNetworkInterfaces", "SystemCallFilter",
            "SystemCallLog", "TimeoutStopUSec", "TimeoutAbortUSec", "LogNamespace",
            "RuntimeDirectorySymlink", "ExecStart", "ExecStartEx", "ExecStartPostEx",
        )
        properties = REPRO.parse_systemd_properties(captured, expected)
        self.assertEqual(properties["EnvironmentFiles"], "")
        self.assertEqual(properties["RuntimeDirectorySymlink"], "")
        self.assertEqual(properties["SocketBindAllow"], "")
        self.assertEqual(properties["SocketBindDeny"], "")
        self.assertEqual(properties["SecureBits"], "0")
        self.assertEqual(properties["TimeoutAbortUSec"], properties["TimeoutStopUSec"])
        self.assertEqual(properties["RestrictFileSystems"], "~")
        self.assertEqual(set(properties["Requires"].split()), {
            "sysinit.target", "system.slice", "-.mount", "run.mount", "var.mount",
            "var-tmp.mount",
        })
        self.assertEqual(REPRO._effective_argv_ex(properties["ExecStartEx"]),
                         ("/usr/bin/python3",
                          ("/usr/bin/python3 -B -I /usr/libexec/little-mester-vm/profile-control "
                           "service workspace diag")))

    def test_nonempty_socket_bind_arrays_parse_but_fail_production_policy(self):
        # v255's socket-bind printer emits each configured element as a property
        # value. Keep these expectations literal rather than deriving them from
        # the runner's omitted-empty defaults.
        socket_bind_fixture = (
            "SocketBindAllow=ipv4:tcp12345\n"
            "SocketBindDeny=ipv6:udp5353\n")
        parsed = REPRO.parse_systemd_properties(
            socket_bind_fixture, ("SocketBindAllow", "SocketBindDeny"))
        self.assertEqual(parsed, {
            "SocketBindAllow": "ipv4:tcp12345",
            "SocketBindDeny": "ipv6:udp5353",
        })

        with tempfile.TemporaryDirectory() as raw:
            directory = pathlib.Path(raw)
            instance, _policy, production_unit, dropin, units = diagnostic_units(directory)
            properties, _observed = property_fixture(
                units[0], directory, instance=instance)
        properties.update(parsed)
        with mock.patch.object(REPRO, "_verify_loaded_file"), self.assertRaisesRegex(
                REPRO.Refused, "execution or sandbox properties are unexplained"):
            REPRO.validate_production_effective_properties(
                properties, production_unit=production_unit, dropin=dropin, instance=instance)

    def test_private_evidence_json_has_a_larger_bound_than_pipe_packets(self):
        payload = json.dumps({"bounded": "x" * 5000}).encode("ascii")
        with self.assertRaises(REPRO.Refused):
            REPRO._parse_wrapper_json(payload)
        self.assertEqual(REPRO._parse_wrapper_json(
            payload, max_bytes=REPRO.MAX_ATTEMPT_BYTES)["bounded"], "x" * 5000)

    def test_effective_properties_refuse_unexplained_differences(self):
        with tempfile.TemporaryDirectory() as raw:
            directory = pathlib.Path(raw)
            instance, _policy, _production, _dropin, units = diagnostic_units(directory)
            production, observed = property_fixture(units[0], directory, instance=instance)
            with mock.patch.object(REPRO, "_verify_loaded_file"):
                REPRO.validate_effective_properties(production, observed,
                                                    unit=units[0], run_dir=directory)
                altered = dict(observed)
                altered["ExecStart"] += " --unapproved"
                with self.assertRaises(REPRO.Refused):
                    REPRO.validate_effective_properties(production, altered,
                                                        unit=units[0], run_dir=directory)
                altered = dict(observed)
                altered["Requires"] += " rogue.service"
                with self.assertRaises(REPRO.Refused):
                    REPRO.validate_effective_properties(production, altered,
                                                        unit=units[0], run_dir=directory)

    def test_production_effective_properties_are_anchored_to_generated_mount_shape(self):
        with tempfile.TemporaryDirectory() as raw:
            directory = pathlib.Path(raw)
            instance, _policy, production_unit, dropin, units = diagnostic_units(directory)
            values, _observed = property_fixture(
                units[0], directory, instance=instance)
        with mock.patch.object(REPRO, "_verify_loaded_file"):
            REPRO.validate_production_effective_properties(
                values, production_unit=production_unit, dropin=dropin, instance=instance)
            for key, unexpected in (
                ("ExecStart", values["ExecStart"] + " --unapproved"),
                ("BindPaths", values["BindPaths"] + " /unexpected:/unexpected"),
                ("FragmentPath", values["FragmentPath"] + ".foreign"),
                ("DropInPaths", values["DropInPaths"] + " /run/foreign.conf"),
            ):
                altered = dict(values)
                altered[key] = unexpected
                with self.subTest(property=key), self.assertRaises(REPRO.Refused):
                    REPRO.validate_production_effective_properties(
                        altered, production_unit=production_unit, dropin=dropin,
                        instance=instance)
            altered = dict(values)
            altered["ProtectSystem"] = "full"
            with self.assertRaises(REPRO.Refused):
                REPRO.validate_production_effective_properties(
                    altered, production_unit=production_unit, dropin=dropin, instance=instance)

    def test_systemd_255_production_defaults_and_timeout_inheritance_are_pinned(self):
        with tempfile.TemporaryDirectory() as raw:
            directory = pathlib.Path(raw)
            instance, _policy, production_unit, dropin, units = diagnostic_units(directory)
            values, _observed = property_fixture(units[0], directory, instance=instance)
        with mock.patch.object(REPRO, "_verify_loaded_file"):
            self.assertEqual(values["SecureBits"], "0")
            self.assertEqual(values["TimeoutAbortUSec"], values["TimeoutStopUSec"])
            self.assertEqual(values["SystemCallFilter"], "~")
            REPRO.validate_production_effective_properties(
                values, production_unit=production_unit, dropin=dropin, instance=instance)

            for key, value in (
                ("SecureBits", "1"),
                ("TimeoutAbortUSec", "11s"),
                ("RuntimeDirectoryPreserve", "restart"),
                ("ProtectProc", "invisible"),
                ("SystemCallFilter", "@system-service"),
            ):
                altered = dict(values)
                altered[key] = value
                with self.subTest(property=key), self.assertRaises(REPRO.Refused):
                    REPRO.validate_production_effective_properties(
                        altered, production_unit=production_unit, dropin=dropin,
                        instance=instance)

    def test_ab_effective_properties_allow_only_documented_substitutions(self):
        with tempfile.TemporaryDirectory() as raw:
            directory = pathlib.Path(raw)
            instance, _policy, _production, _dropin, units = diagnostic_units(directory)
            production, a = property_fixture(units[0], directory, instance=instance)
            _production_b, b = property_fixture(units[1], directory, instance=instance)
            with mock.patch.object(REPRO, "_verify_loaded_file"):
                REPRO.validate_effective_properties(
                    production, a, unit=units[0], run_dir=directory)
                REPRO.validate_effective_properties(
                    production, b, unit=units[1], run_dir=directory)
            REPRO.compare_effective_ab(a, b)
            altered = dict(b)
            altered["DevicePolicy"] = "definitely-unexpected"
            with self.assertRaises(REPRO.Refused):
                REPRO.compare_effective_ab(a, altered)

            for key, value in (("SecureBits", "1"), ("TimeoutAbortUSec", "10s")):
                altered = dict(b)
                altered[key] = value
                with self.subTest(property=key), self.assertRaises(REPRO.Refused):
                    REPRO.validate_effective_properties(
                        production, altered, unit=units[1], run_dir=directory)

    def test_diagnostic_start_refuses_unexpected_dependency_before_systemctl_start(self):
        with tempfile.TemporaryDirectory() as raw:
            directory = pathlib.Path(raw)
            instance, _policy, production_unit, dropin, units = diagnostic_units(directory)
            production, observed = property_fixture(
                units[0], directory, instance=instance)
            observed["After"] += " rogue.service"
            private_files = {
                "production-workspace.unit": production_unit,
                "production-workspace.dropin": dropin,
            }

            def read_private(path, *, max_bytes):
                del max_bytes
                return private_files[pathlib.Path(path).name]

            with (
                mock.patch.object(REPRO, "_assert_profile_stopped"),
                mock.patch.object(REPRO.os.path, "lexists", return_value=False),
                mock.patch.object(REPRO, "_read_private_file", side_effect=read_private),
                mock.patch.object(REPRO, "_capture_actual_production_unit",
                                  return_value=(production_unit, dropin)),
                mock.patch.object(REPRO, "_get_systemd_properties",
                                  side_effect=(production, observed)),
                mock.patch.object(REPRO, "_verify_loaded_file"),
                mock.patch.object(REPRO, "_systemctl") as systemctl,
                self.assertRaises(REPRO.Refused),
            ):
                REPRO._run_variant(
                    CONTROL, SimpleNamespace(), instance, units[0], production, directory,
                    "vm-disposable")
            systemctl.assert_not_called()

    def test_worker_refuses_unexpected_property_or_dependency_before_wrapper_attempt(self):
        with tempfile.TemporaryDirectory() as raw:
            directory = pathlib.Path(raw)
            instance, _policy, production_unit, dropin, units = diagnostic_units(directory)
            production_properties, _ = property_fixture(
                units[0], directory, instance=instance)
            workspace = SimpleNamespace()
            mapping = {"workspace": {}, "state": "ready", "owner_uid": os.getuid()}
            args = SimpleNamespace(
                profile="diag", vm_name="vm-disposable", run_token="a" * 24,
                evidence_dir=str(directory),
                manager_mountinfo_sha256=SYSTEMD_255_MANAGER_MOUNTINFO_SHA256,
                manager_mount_namespace=SYSTEMD_255_MANAGER_NAMESPACE)

            for mismatch in ("FragmentPath", "DropInPaths", "Requires", "ExecStartEx"):
                _unused, properties = property_fixture(
                    units[0], directory, instance=instance)
                properties["ActiveState"] = "activating"
                properties["SubState"] = "start"
                if mismatch in ("FragmentPath", "DropInPaths"):
                    properties[mismatch] = "/run/unexpected.service"
                elif mismatch == "Requires":
                    properties[mismatch] += " rogue.service"
                else:
                    properties[mismatch] = properties[mismatch].replace(
                        "flags= ;", "flags=full-privileges ;")
                code_fd = os.open(os.devnull, os.O_RDONLY)

                def read_private(path, *, max_bytes):
                    if pathlib.Path(path).name == "production-workspace.unit":
                        return production_unit
                    if pathlib.Path(path).name == "production-workspace.dropin":
                        return dropin
                    if pathlib.Path(path).name == "a-source.unit":
                        return units[0].unit_bytes
                    raise AssertionError(f"unexpected private read: {path} ({max_bytes})")

                REPRO._WORKER_CONTEXT = (CONTROL, mapping, instance, workspace)
                with (
                    mock.patch.object(REPRO, "_take_preimport_code_lease",
                                      return_value=code_fd),
                    mock.patch.object(REPRO, "_read_systemd_version",
                                      return_value=REPRO.SUPPORTED_SYSTEMD_VERSION),
                    mock.patch.object(REPRO, "_unit_worker_identity",
                                      return_value=("A", units[0].unit_name)),
                    mock.patch.object(REPRO, "_production_workspace_for_worker",
                                      return_value=workspace),
                    mock.patch.object(REPRO, "_assert_profile_stopped"),
                    mock.patch.object(REPRO, "_read_private_file", side_effect=read_private),
                    mock.patch.object(REPRO, "_load_manager_mount_snapshot"),
                    mock.patch.object(REPRO, "_capture_actual_production_unit",
                                      return_value=(production_unit, dropin)),
                    mock.patch.object(REPRO, "_get_systemd_properties",
                                      side_effect=(production_properties, properties)),
                    mock.patch.object(REPRO, "_verify_loaded_file"),
                    mock.patch.object(REPRO, "build_diagnostic_units",
                                      return_value=units),
                    mock.patch.object(REPRO, "_run_production_wrapper") as wrapper,
                    self.assertRaises(REPRO.Refused),
                ):
                    REPRO._unit_worker(args)
                wrapper.assert_not_called()
                self.assertIsNone(REPRO._WORKER_CONTEXT)


class EvidenceAndGuardTests(unittest.TestCase):
    def test_dynamic_imports_disable_bytecode_writes(self):
        self.assertTrue(REPRO.sys.dont_write_bytecode)

    def test_bounded_command_capture_stops_at_the_output_limit(self):
        completed = REPRO._run_bounded_stdout(
            [sys.executable, "-c", "print('ok')"], max_bytes=64, timeout=2)
        self.assertIsNotNone(completed)
        self.assertEqual(completed.stdout, b"ok\n")
        oversized = REPRO._run_bounded_stdout(
            [sys.executable, "-c", "print('x' * 10000)"], max_bytes=128, timeout=2)
        self.assertIsNone(oversized)

    def test_report_is_allowlisted_and_never_includes_raw_mount_or_unit_text(self):
        with tempfile.TemporaryDirectory() as raw:
            directory = pathlib.Path(raw)
            instance, _policy, _production, _dropin, units = diagnostic_units(directory)
            _production_properties, properties = property_fixture(
                units[0], directory, instance=instance)
            evidence = {
                "namespace_links": {name: f"{name}:[{index}]"
                                    for index, name in enumerate(REPRO.NAMESPACE_NAMES, 1)},
                "uid_map": [[0, 414, 1], [1000, 1000, 1]],
                "gid_map": [[0, 415, 1], [1000, 1000, 1]],
                "security": {
                    "capabilities": {field: "0000000000000000"
                                     for field in REPRO.CAPABILITY_FIELDS},
                    "no_new_privs": 1, "seccomp": 2, "seccomp_filters": 1,
                    "security_label_class": "unconfined",
                },
                "mountinfo": {
                    "complete": True, "count": 2, "sha256": "1" * 64,
                    "proc_tree_summary": {
                        "state": "available", "selection_complete": True,
                        "matched_entries": 0, "omitted_entries": 0, "entries": [],
                    },
                    "omissions": [],
                },
            }
            source = {
                "source_commit_sha": "2" * 40, "source_dirty": True,
                "diagnostic_sha256": "3" * 64, "profile_control_sha256": "4" * 64,
                "production_workspace_sha256": "5" * 64,
                "owner_marker_sha256": "6" * 64,
            }
            attempt = {"attempt_status": "mount-failed", "stage": "mount-readonly-procfs",
                       "syscall": "mount", "errno": errno.EPERM}
            with (mock.patch.object(REPRO, "_read_systemd_version", return_value="systemd 255"),
                  mock.patch.object(REPRO, "_read_kernel_version", return_value="6.8.0")):
                report = REPRO._public_report(
                    token="a" * 24, variant="A", profile="diag", runtime_sha="a" * 40,
                    unit=units[0], attempt=attempt, evidence=evidence, properties=properties,
                    source=source,
                    kernel_warning={
                        "classification": "no_matching_host_time_correlated_warning_observed",
                        "matched_records": 0,
                        "interpretation": REPRO.KERNEL_WARNING_INTERPRETATION,
                    },
                    classification="inconclusive")
            rendered = json.dumps(report, sort_keys=True)
            self.assertIn(REPRO.LABEL, rendered)
            self.assertIn("host-wide time-correlated observation only", rendered)
            self.assertIn("not attributed to the diagnostic child", rendered)
            self.assertIn("pid_for_children", rendered)
            self.assertIn("ProtectKernelTunables", rendered)
            self.assertNotIn("/home/owner/project", rendered)
            self.assertNotIn("--unit-worker", rendered)
            self.assertNotIn("proc-mountinfo.raw", rendered)

            tainted = dict(evidence)
            tainted["mountinfo"] = {**evidence["mountinfo"], "raw": "/secret/raw/mountinfo"}
            with (mock.patch.object(REPRO, "_read_systemd_version", return_value="systemd 255"),
                  mock.patch.object(REPRO, "_read_kernel_version", return_value="6.8.0"),
                  self.assertRaises(REPRO.Refused)):
                REPRO._public_report(
                    token="a" * 24, variant="A", profile="diag", runtime_sha="a" * 40,
                    unit=units[0], attempt=attempt, evidence=tainted, properties=properties,
                    source=source,
                    kernel_warning=REPRO._kernel_warning_unavailable(),
                    classification="inconclusive")

    def test_result_table_is_noncausal_and_unknown_is_inconclusive(self):
        def completed(status):
            return {
                "attempt": {"attempt_status": status},
                "properties": {key: "" for key in REPRO.SYSTEMD_PROPERTIES},
                "start_succeeded": True,
                "effective_properties_validated": True,
                "ab_comparison_succeeded": True,
            }

        cases = (
            (completed("mount-failed"), completed("mounted-and-verified"), "differential only"),
            (completed("mount-failed"), completed("mount-failed"), "setting insufficient"),
            (completed("mounted-and-verified"), completed("mounted-and-verified"),
             "non-reproduction"),
            (completed("other-failure"), completed("mounted-and-verified"), "inconclusive"),
        )
        for a, b, expected in cases:
            with self.subTest(expected=expected):
                self.assertEqual(REPRO._result_classification(a, b), expected)
        without_comparison = completed("mount-failed")
        without_comparison["ab_comparison_succeeded"] = False
        self.assertEqual(
            REPRO._result_classification(without_comparison, completed("mounted-and-verified")),
            "inconclusive")

        with tempfile.TemporaryDirectory() as raw:
            attempt_path = pathlib.Path(raw) / "b" / "attempt.json"
            attempt_path.parent.mkdir()
            attempt_path.write_text(json.dumps({
                "attempt": {"attempt_status": "mounted-and-verified"}, "evidence": {},
            }), encoding="ascii")
            failed_b = {
                "attempt": json.loads(attempt_path.read_text(encoding="ascii"))["attempt"],
                "properties": None,
                "start_succeeded": False,
                "effective_properties_validated": False,
                "ab_comparison_succeeded": False,
            }
            self.assertEqual(
                REPRO._result_classification(completed("mount-failed"), failed_b),
                "inconclusive")

    def test_sigterm_is_deferred_until_cleanup_and_lock_release(self):
        previous = REPRO._install_sigterm_guard()
        try:
            REPRO._record_sigterm(REPRO.signal.SIGTERM, None)
            with self.assertRaises(REPRO.Refused):
                REPRO._check_sigterm_requested()

            lock_fd = os.open(os.devnull, os.O_RDONLY)
            events = []

            def cleanup(*_args, **_kwargs):
                os.fstat(lock_fd)
                self.assertEqual(REPRO.signal.getsignal(REPRO.signal.SIGTERM),
                                 REPRO._record_sigterm)
                events.append("cleanup-start")
                REPRO._record_sigterm(REPRO.signal.SIGTERM, None)
                events.append("cleanup-finish")

            real_close = os.close

            def close(fd):
                events.append("lock-close")
                real_close(fd)

            with (mock.patch.object(REPRO, "_cleanup_unit_links", side_effect=cleanup),
                  mock.patch.object(REPRO.os, "close", side_effect=close),
                  self.assertRaises(REPRO.Refused)):
                REPRO._finish_orchestration(
                    installed=[{}], manager_reloaded=False, control=None, workspace=None,
                    lock_fds=(lock_fd,), previous_sigterm=previous,
                    sigterm_handler_installed=True)
            self.assertEqual(events, ["cleanup-start", "cleanup-finish", "lock-close"])
            self.assertEqual(REPRO.signal.getsignal(REPRO.signal.SIGTERM), previous)
        finally:
            REPRO.signal.signal(REPRO.signal.SIGTERM, previous)

    def test_cleanup_failure_holds_locks_through_active_and_unknown_states(self):
        previous = REPRO._install_sigterm_guard()
        lock_fd = os.open(os.devnull, os.O_RDONLY)
        unit_name = "little-mester-vm-workspace-proc-mount-repro-test-a.service"
        installed = [{"unit_name": unit_name, "start_attempted": True}]
        workspace = SimpleNamespace(_cgroup_members=mock.Mock(return_value=set()))
        states = iter(("active", "active", REPRO.Refused("state unavailable"), "inactive"))
        events = []
        real_close = os.close

        def state(_unit):
            events.append("state")
            value = next(states)
            if isinstance(value, BaseException):
                raise value
            return value

        def stop(*_args, **_kwargs):
            os.fstat(lock_fd)
            events.append("stop")
            if events.count("stop") == 1:
                REPRO._record_sigterm(REPRO.signal.SIGTERM, None)
            return SimpleNamespace(returncode=0)

        def fail_exact_cleanup(*_args, **_kwargs):
            os.fstat(lock_fd)
            self.assertEqual(REPRO.signal.getsignal(REPRO.signal.SIGTERM),
                             REPRO._record_sigterm)
            events.append("exact-cleanup-failed")
            raise REPRO.Refused("injected exact-file cleanup failure")

        def close(fd):
            if fd == lock_fd:
                events.append("lock-close")
            real_close(fd)

        try:
            with (mock.patch.object(REPRO, "_diagnostic_systemd_state", side_effect=state),
                  mock.patch.object(REPRO, "_diagnostic_has_pending_job", return_value=False),
                  mock.patch.object(REPRO, "_get_systemd_properties",
                                    return_value={"ControlGroup": "/system.slice/diag.service"}),
                  mock.patch.object(REPRO, "_systemctl", side_effect=stop),
                  mock.patch.object(REPRO, "_cleanup_unit_links",
                                    side_effect=fail_exact_cleanup),
                  mock.patch.object(REPRO.time, "sleep"),
                  mock.patch.object(REPRO.os, "close", side_effect=close)):
                error = REPRO._finish_orchestration(
                    installed=installed, manager_reloaded=True, control=None,
                    workspace=workspace, lock_fds=(lock_fd,),
                    previous_sigterm=previous, sigterm_handler_installed=True)
            self.assertIsInstance(error, REPRO.Refused)
            self.assertEqual(events[-2:], ["exact-cleanup-failed", "lock-close"])
            self.assertEqual(events.count("stop"), 3)
            self.assertEqual(events.count("state"), 4)
            self.assertEqual(workspace._cgroup_members.call_args.args,
                             ("/system.slice/diag.service",))
        finally:
            REPRO.signal.signal(REPRO.signal.SIGTERM, previous)

    def test_stop_failure_and_nonempty_cgroup_recovery_keep_locks_held(self):
        previous = REPRO._install_sigterm_guard()
        lock_fd = os.open(os.devnull, os.O_RDONLY)
        unit_name = "little-mester-vm-workspace-proc-mount-repro-test-a.service"
        installed = [{"unit_name": unit_name, "start_attempted": True}]
        states = iter(("active", "inactive", "inactive", "inactive"))
        cgroups = iter(({"worker-pid"}, set()))
        events = []
        real_close = os.close

        def state(_unit):
            os.fstat(lock_fd)
            value = next(states)
            events.append(f"state:{value}")
            return value

        def stop(*_args, **_kwargs):
            os.fstat(lock_fd)
            if events.count("stop-failed") == 0:
                events.append("stop-failed")
                raise REPRO.Refused("injected stop failure")
            events.append("stop-retry")
            return SimpleNamespace(returncode=0)

        def cgroup_members(_path, *, missing_ok):
            self.assertTrue(missing_ok)
            os.fstat(lock_fd)
            members = next(cgroups)
            events.append("cgroup-nonempty" if members else "cgroup-empty")
            return members

        def cleanup(*_args, **_kwargs):
            os.fstat(lock_fd)
            events.append("cleanup")

        def close(fd):
            if fd == lock_fd:
                events.append("lock-close")
            real_close(fd)

        workspace = SimpleNamespace(_cgroup_members=cgroup_members)
        try:
            with (mock.patch.object(REPRO, "_diagnostic_systemd_state", side_effect=state),
                  mock.patch.object(REPRO, "_diagnostic_has_pending_job", return_value=False),
                  mock.patch.object(REPRO, "_get_systemd_properties",
                                    return_value={"ControlGroup": "/system.slice/diag.service"}),
                  mock.patch.object(REPRO, "_systemctl", side_effect=stop) as systemctl,
                  mock.patch.object(REPRO, "_cleanup_unit_links", side_effect=cleanup),
                  mock.patch.object(REPRO.time, "sleep"),
                  mock.patch.object(REPRO.os, "close", side_effect=close)):
                result = REPRO._finish_orchestration(
                    installed=installed, manager_reloaded=True, control=None,
                    workspace=workspace, lock_fds=(lock_fd,),
                    previous_sigterm=previous, sigterm_handler_installed=True)
            self.assertIsNone(result)
            self.assertEqual(systemctl.call_count, 2)
            self.assertLess(events.index("stop-failed"), events.index("cgroup-nonempty"))
            self.assertLess(events.index("cgroup-nonempty"), events.index("stop-retry"))
            self.assertLess(events.index("cgroup-empty"), events.index("cleanup"))
            self.assertEqual(events[-2:], ["cleanup", "lock-close"])
        finally:
            REPRO.signal.signal(REPRO.signal.SIGTERM, previous)

    def test_default_and_partial_opt_in_never_enter_privileged_orchestration(self):
        output = io.StringIO()
        with (contextlib.redirect_stdout(output),
              mock.patch.object(REPRO, "_run_authorized") as run):
            status = REPRO.main([])
        self.assertEqual(status, 2)
        self.assertIn("NOT_RUN", output.getvalue())
        run.assert_not_called()

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            status = REPRO.main(["--run", "--profile", "diag"])
        self.assertEqual(status, 2)
        self.assertIn("REFUSED", output.getvalue())

    def test_owner_marker_is_profile_and_vm_bound_and_expiring(self):
        owner = pwd.getpwuid(os.getuid())
        with tempfile.TemporaryDirectory() as raw:
            home = pathlib.Path(raw)
            os.chmod(home, 0o700)
            marker_dir = home / ".config" / "little-mester-vm"
            marker_dir.mkdir(mode=0o700, parents=True)
            os.chmod(home / ".config", 0o700)
            expires = int(time.time()) + 3600
            marker = {
                "schema": 1, "vm_name": "vm-disposable", "profile": "diag",
                "purpose": REPRO.OWNER_MARKER_PURPOSE, "expires_unix": expires,
            }
            path = marker_dir / "disposable-host-marker.json"
            path.write_text(json.dumps(marker), encoding="ascii")
            os.chmod(path, 0o600)
            fake_owner = SimpleNamespace(pw_dir=str(home))
            with mock.patch.object(REPRO.pwd, "getpwuid", return_value=fake_owner):
                digest = REPRO._read_owner_marker(owner.pw_uid, "diag", "vm-disposable")
                self.assertEqual(len(digest), 64)
                with self.assertRaises(REPRO.Refused):
                    REPRO._read_owner_marker(owner.pw_uid, "other", "vm-disposable")


if __name__ == "__main__":
    unittest.main()

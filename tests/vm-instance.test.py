#!/usr/bin/env python3
"""Validated fixed and named VM instance descriptors."""

from __future__ import annotations

import importlib.util
import os
import pathlib
import socket
import stat
import subprocess
import sys
import tempfile
import unittest
from dataclasses import replace
from unittest import mock


ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("vm_instance", ROOT / "lib/vm/vm-instance.py")
instance_module = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
sys.modules[SPEC.name] = instance_module
SPEC.loader.exec_module(instance_module)


class InstanceDescriptorTests(unittest.TestCase):
    def profile(self, **changes):
        values = {
            "name": "dev", "owner_uid": 1000, "runtime_sha": "a" * 40,
            "vm_uid": 400, "vm_gid": 401, "proxy_uid": 402, "proxy_gid": 403,
            "base_source_sha256": "b" * 64,
            "base_manifest_sha256": "c" * 64, "ssh_port": 22223,
        }
        values.update(changes)
        return instance_module.Instance.profile(**values)

    def test_singleton_descriptor_preserves_existing_identity_paths_ports_and_resources(self):
        instance = instance_module.Instance.singleton()
        self.assertEqual(instance.kind, "singleton")
        self.assertEqual(instance.name, "little-mester-system-vm")
        self.assertEqual(instance.vm_user, "lm-vm")
        self.assertEqual(instance.proxy_user, "lm-vm-proxy")
        self.assertEqual(instance.workspace_user, "lm-vm-workspace")
        self.assertEqual(instance.state_root, pathlib.Path("/var/lib/little-mester-vm"))
        self.assertEqual(instance.config_root, pathlib.Path("/etc/little-mester-vm"))
        self.assertEqual(instance.disk, pathlib.Path("/var/lib/little-mester-vm/disk.qcow2"))
        self.assertEqual(instance.seed, pathlib.Path("/var/lib/little-mester-vm/seed.iso"))
        self.assertEqual(instance.control_key, pathlib.Path("/etc/little-mester-vm/control_ed25519"))
        self.assertEqual(instance.known_hosts, pathlib.Path("/etc/little-mester-vm/known_hosts"))
        self.assertEqual(instance.qmp_socket, pathlib.Path("/run/little-mester-vm/qmp.sock"))
        self.assertEqual(instance.proxy_port_file, pathlib.Path("/run/lm-vm-proxy/port"))
        self.assertEqual(instance.workspace_socket,
                         pathlib.Path("/run/little-mester-vm-workspace/virtiofs.sock"))
        self.assertEqual((instance.ssh_port, instance.proxy_port, instance.metrics_port),
                         (22222, 32128, 32129))
        self.assertEqual((instance.cpus, instance.memory_mib), (2, 4096))
        self.assertEqual(instance.base_path, None)

    def test_profile_paths_service_names_and_port_block_are_derived(self):
        instance = self.profile(workspace_path="/home/owner/project",
                                workspace_device=8, workspace_inode=123,
                                workspace_mount_id=456)
        self.assertEqual(instance.kind, "profile")
        self.assertEqual(instance.state_root, pathlib.Path("/var/lib/little-mester-vm/profiles/dev"))
        self.assertEqual(instance.config_root, pathlib.Path("/etc/little-mester-vm/profiles/dev"))
        self.assertEqual(instance.disk, instance.state_root / "vm/disk.qcow2")
        self.assertEqual(instance.seed, instance.state_root / "vm/seed.iso")
        self.assertEqual(instance.control_key, instance.state_root / "client/control_ed25519")
        self.assertEqual(instance.host_key, instance.state_root / "vm/ssh_host_ed25519_key")
        self.assertEqual(instance.known_hosts, instance.state_root / "client/known_hosts")
        self.assertEqual(instance.qmp_socket,
                         pathlib.Path("/run/little-mester-vm-profiles/dev/vm/qmp.sock"))
        self.assertEqual(instance.workspace_socket,
                         pathlib.Path("/run/little-mester-vm-profiles/dev/workspace/virtiofs.sock"))
        self.assertEqual((instance.ssh_port, instance.proxy_port, instance.metrics_port),
                         (22223, 22224, 22225))
        self.assertEqual(instance.base_path,
                         pathlib.Path("/var/lib/little-mester-vm/bases") / ("b" * 64) / "base.qcow2")
        self.assertTrue(instance.vm_user.startswith("lmv-"))
        self.assertTrue(instance.proxy_user.startswith("lmp-"))
        self.assertNotEqual(instance.vm_user, instance.proxy_user)
        self.assertEqual(len({instance.vm_unit, instance.proxy_unit,
                              instance.workspace_unit, instance.metrics_unit}), 4)
        self.assertEqual(instance.workspace_path, pathlib.Path("/home/owner/project"))

    def test_profile_assignment_path_does_not_require_persisted_live_mount_ids(self):
        instance = self.profile(workspace_path="/home/owner/project")
        self.assertEqual(instance.workspace_path, pathlib.Path("/home/owner/project"))
        self.assertIsNone(instance.workspace_device)
        self.assertIsNone(instance.workspace_inode)
        self.assertIsNone(instance.workspace_mount_id)
        with self.assertRaises(instance_module.InvalidInstance):
            self.profile(workspace_path="/home/owner/project", workspace_device=8)

    def test_profile_resources_and_accounts_are_independent_of_mapping_paths(self):
        first = self.profile()
        other = self.profile(name="test", owner_uid=1001, ssh_port=22226,
                             vm_uid=410, vm_gid=411, proxy_uid=412, proxy_gid=413)
        self.assertNotEqual(first.vm_user, other.vm_user)
        self.assertNotEqual(first.workspace_user, other.workspace_user)
        self.assertEqual(len({first.vm_user, first.proxy_user, first.workspace_user}), 3)
        self.assertNotEqual(first.vm_unit, other.vm_unit)
        self.assertNotEqual(first.disk, other.disk)
        self.assertEqual(first.runtime_sha, "a" * 40)
        self.assertEqual(first.cpus, 2)
        self.assertEqual(first.memory_mib, 4096)
        self.assertEqual(other.proxy_port, 22227)
        self.assertEqual(other.metrics_port, 22228)

    def test_profile_descriptor_refuses_malformed_or_unbounded_record_values(self):
        for changes in (
                {"name": "../dev"}, {"name": "system"}, {"name": "Upper"},
                {"runtime_sha": "a" * 39}, {"runtime_sha": "A" * 40},
                {"owner_uid": True}, {"owner_uid": 0}, {"owner_uid": 2**64},
                {"vm_uid": 1000}, {"proxy_uid": 400}, {"proxy_gid": 401},
                {"base_source_sha256": "../" + "b" * 61},
                {"base_manifest_sha256": "C" * 64},
                {"ssh_port": 22224}, {"ssh_port": 23221},
                {"cpus": 0}, {"cpus": True}, {"memory_mib": 65537},
                {"memory_mib": False}, {"workspace_path": "relative/path"},
                {"workspace_path": "/tmp/x\nExecStart=/bin/sh"}):
            with self.subTest(changes=changes), self.assertRaises(instance_module.InvalidInstance):
                self.profile(**changes)

    def test_qmp_socket_validator_requires_private_owned_single_link_socket(self):
        with tempfile.TemporaryDirectory(prefix="vm-instance-qmp-") as temporary:
            path = pathlib.Path(temporary) / "qmp.sock"
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                listener.bind(str(path))
                os.chmod(path, 0o700)
                info = instance_module.validate_qmp_socket(
                    path, uid=os.getuid(), gid=os.getgid())
                self.assertTrue(stat.S_ISSOCK(info.st_mode))
                self.assertEqual((info.st_uid, info.st_gid), (os.getuid(), os.getgid()))
                self.assertEqual(stat.S_IMODE(info.st_mode), 0o700)
                self.assertEqual(info.st_nlink, 1)

                with self.assertRaisesRegex(instance_module.InvalidInstance, "mode=0755"):
                    os.chmod(path, 0o755)
                    instance_module.validate_qmp_socket(
                        path, uid=os.getuid(), gid=os.getgid())
                os.chmod(path, 0o700)
                with self.assertRaisesRegex(instance_module.InvalidInstance, "gid="):
                    instance_module.validate_qmp_socket(
                        path, uid=os.getuid(), gid=os.getgid() + 1)
                link = pathlib.Path(temporary) / "qmp-link"
                link.symlink_to(path)
                with self.assertRaisesRegex(instance_module.InvalidInstance, "type=symlink"):
                    instance_module.validate_qmp_socket(
                        link, uid=os.getuid(), gid=os.getgid())
            finally:
                listener.close()

            regular = pathlib.Path(temporary) / "regular"
            regular.write_text("not a socket", encoding="ascii")
            with self.assertRaisesRegex(instance_module.InvalidInstance, "type=regular"):
                instance_module.validate_qmp_socket(
                    regular, uid=os.getuid(), gid=os.getgid())

    @staticmethod
    def _state(unit, *, load="loaded", active="inactive", pid="0", cgroup=None):
        if cgroup is None:
            cgroup = f"/system.slice/{unit}" if load == "loaded" else ""
        return (f"LoadState={load}\nActiveState={active}\nMainPID={pid}\n"
                f"ControlGroup={cgroup}\n")

    def test_systemd_graph_is_derived_from_canonical_instance_identity(self):
        singleton = instance_module.Instance.singleton()
        profile = self.profile()
        self.assertEqual(
            instance_module.systemd_unit_names(singleton),
            instance_module.SYSTEMD_SINGLETON_UNITS)
        self.assertEqual(
            instance_module.systemd_unit_names(profile),
            (profile.vm_unit, profile.proxy_unit, profile.workspace_unit, profile.metrics_unit))

        invalid = replace(profile, proxy_unit="little-mester-vm-profile-foreign-proxy.service")
        calls = []
        with mock.patch.object(
                instance_module.subprocess, "run",
                side_effect=lambda *args, **kwargs: calls.append(args)):
            with self.assertRaisesRegex(instance_module.InvalidInstance, "derived identity"):
                instance_module.stop_active_instance_services(invalid)
            with self.assertRaisesRegex(instance_module.InvalidInstance, "validated VM instance"):
                instance_module.stop_instance_services(
                    (profile.vm_unit, profile.proxy_unit,
                     profile.workspace_unit, profile.metrics_unit))
        self.assertEqual(calls, [])

    def test_shared_active_stop_waits_for_complete_graph_and_preserves_status(self):
        instance = self.profile()
        units = instance_module.systemd_unit_names(instance)
        states = {
            unit: self._state(
                unit, active="deactivating" if unit == units[1] else "inactive",
                pid="4321" if unit == units[1] else "0")
            for unit in units
        }
        events = []

        def systemctl(argv, **_kwargs):
            events.append(argv)
            if "list-jobs" in argv:
                return subprocess.CompletedProcess(argv, 0, "", "")
            if "show" in argv:
                return subprocess.CompletedProcess(argv, 0, states[argv[-1]], "")
            self.assertEqual(argv, ["/usr/bin/systemctl", "stop", *units])
            states.update({unit: self._state(unit) for unit in units})
            states[units[0]] = self._state(units[0], active="failed")
            return subprocess.CompletedProcess(argv, 7)

        with mock.patch.object(instance_module.subprocess, "run", side_effect=systemctl):
            self.assertEqual(
                instance_module.stop_active_instance_services(
                    instance, timeout=20).returncode, 7)
        stop_index = next(index for index, argv in enumerate(events) if "stop" in argv)
        self.assertGreater(stop_index, 0)
        self.assertEqual(events[stop_index - 1][1], "list-jobs")
        self.assertEqual(sum("show" in argv for argv in events), 2 * len(units))

    def test_shared_fixed_stop_is_idempotent_only_for_repeated_complete_absence(self):
        instance = instance_module.Instance.singleton()
        units = instance_module.systemd_unit_names(instance)
        calls = []

        def absent(argv, **_kwargs):
            calls.append(argv)
            if "list-jobs" in argv:
                return subprocess.CompletedProcess(argv, 0, "", "")
            if "show" in argv:
                return subprocess.CompletedProcess(
                    argv, 0, self._state(argv[-1], load="not-found"), "")
            self.fail("confirmed absence must not issue a stop transaction")

        with mock.patch.object(instance_module.subprocess, "run", side_effect=absent):
            self.assertEqual(instance_module.stop_instance_services(instance), 0)
        self.assertEqual(sum("show" in argv for argv in calls), 2 * len(units))
        self.assertEqual(sum("list-jobs" in argv for argv in calls), 2)

        def partial(argv, **_kwargs):
            if "show" in argv and argv[-1] == units[0]:
                return subprocess.CompletedProcess(argv, 0, self._state(units[0]), "")
            if "show" in argv:
                return subprocess.CompletedProcess(
                    argv, 0, self._state(argv[-1], load="not-found"), "")
            self.fail("partial absence must fail before job or stop side effects")

        with (mock.patch.object(instance_module.subprocess, "run", side_effect=partial),
              self.assertRaisesRegex(instance_module.InvalidInstance, "partial")):
            instance_module.stop_instance_services(instance)

    def test_shared_profile_active_stop_rejects_raced_absence_and_pending_jobs(self):
        instance = self.profile()
        units = instance_module.systemd_unit_names(instance)
        absent = self._state(units[0], load="not-found")
        calls = []

        def raced_absence(argv, **_kwargs):
            calls.append(argv)
            self.assertIn("show", argv)
            state = (absent if argv[-1] == units[0]
                     else self._state(argv[-1]))
            return subprocess.CompletedProcess(argv, 0, state, "")

        with (mock.patch.object(instance_module.subprocess, "run",
                                side_effect=raced_absence),
              self.assertRaisesRegex(instance_module.InvalidInstance, "partial")):
            instance_module.stop_active_instance_services(instance)
        self.assertFalse(any("stop" in argv or "list-jobs" in argv for argv in calls))

        def pending(argv, **_kwargs):
            if "list-jobs" in argv:
                return subprocess.CompletedProcess(
                    argv, 0, f"42 {units[2]} stop running\n", "")
            return subprocess.CompletedProcess(
                argv, 0, self._state(argv[-1], active="active", pid="123"), "")

        with (mock.patch.object(instance_module.subprocess, "run", side_effect=pending),
              self.assertRaisesRegex(instance_module.InvalidInstance, "pending systemd job")):
            instance_module.stop_active_instance_services(instance)

    def test_shared_profile_active_stop_returns_complete_absence_proof_before_jobs(self):
        instance = self.profile()
        units = instance_module.systemd_unit_names(instance)
        calls = []

        def absent(argv, **_kwargs):
            calls.append(argv)
            self.assertIn("show", argv)
            return subprocess.CompletedProcess(
                argv, 0, self._state(argv[-1], load="not-found"), "")

        with mock.patch.object(instance_module.subprocess, "run", side_effect=absent):
            with self.assertRaises(instance_module.SystemdGraphAbsent) as raised:
                instance_module.stop_active_instance_services(instance)
        self.assertEqual(set(raised.exception.states), set(units))
        self.assertTrue(all(state["LoadState"] == "not-found"
                            for state in raised.exception.states.values()))
        self.assertEqual(len(calls), len(units))

    def test_profile_stop_uses_one_absolute_deadline_for_preflight_jobs_and_stop(self):
        instance = self.profile()
        units = instance_module.systemd_unit_names(instance)
        clock = [100.0]
        show_counts = {unit: 0 for unit in units}
        calls = []

        def systemctl(argv, **kwargs):
            calls.append((argv, kwargs))
            clock[0] += 0.25
            if "show" in argv:
                unit = argv[-1]
                show_counts[unit] += 1
                state = self._state(
                    unit,
                    active="active" if show_counts[unit] == 1 else "inactive",
                    pid="123" if show_counts[unit] == 1 else "0")
                return subprocess.CompletedProcess(argv, 0, state, "")
            if "list-jobs" in argv:
                return subprocess.CompletedProcess(argv, 0, "", "")
            self.assertEqual(argv, ["/usr/bin/systemctl", "stop", *units])
            return subprocess.CompletedProcess(argv, 0)

        with (mock.patch.object(instance_module.time, "monotonic",
                                side_effect=lambda: clock[0]),
              mock.patch.object(instance_module.subprocess, "run", side_effect=systemctl)):
            result = instance_module.stop_active_instance_services(
                instance, timeout=60, deadline=106.0)

        self.assertEqual(result.deadline, 106.0)
        self.assertEqual(
            [kwargs["timeout"] for _argv, kwargs in calls],
            [6.0, 5.75, 5.5, 5.25, 5.0, 4.75, 4.5, 4.25, 4.0, 3.75])
        self.assertEqual(sum("stop" in argv for argv, _kwargs in calls), 1)

    def test_profile_stop_accepts_only_a_rechecked_fully_absent_post_stop_graph(self):
        instance = self.profile()
        units = instance_module.systemd_unit_names(instance)

        def run_graph(post_states):
            show_counts = {unit: 0 for unit in units}
            calls = []

            def systemctl(argv, **_kwargs):
                calls.append(argv)
                if "show" in argv:
                    unit = argv[-1]
                    show_counts[unit] += 1
                    if show_counts[unit] == 1:
                        payload = self._state(unit, active="active", pid="123")
                    else:
                        payload = post_states[unit]
                    return subprocess.CompletedProcess(argv, 0, payload, "")
                if "list-jobs" in argv:
                    return subprocess.CompletedProcess(argv, 0, "", "")
                self.assertEqual(argv, ["/usr/bin/systemctl", "stop", *units])
                return subprocess.CompletedProcess(argv, 0)

            with mock.patch.object(instance_module.subprocess, "run", side_effect=systemctl):
                return instance_module.stop_active_instance_services(instance), calls, show_counts

        absent = {unit: self._state(unit, load="not-found") for unit in units}
        result, calls, show_counts = run_graph(absent)
        self.assertTrue(all(state["LoadState"] == "not-found"
                            for state in result.states.values()))
        self.assertEqual(set(show_counts.values()), {3})
        self.assertEqual(sum("list-jobs" in argv for argv in calls), 3)
        self.assertEqual(sum("stop" in argv for argv in calls), 1)

        mixed = {
            unit: (self._state(unit, load="not-found")
                   if index == 0 else self._state(unit, active="inactive"))
            for index, unit in enumerate(units)
        }
        with self.assertRaisesRegex(instance_module.InvalidInstance, "mixed or ambiguous"):
            run_graph(mixed)

    def test_profile_stop_runs_pre_stop_proof_after_state_and_job_preflight(self):
        instance = self.profile()
        units = instance_module.systemd_unit_names(instance)
        events = []
        show_counts = {unit: 0 for unit in units}

        def systemctl(argv, **_kwargs):
            if "show" in argv:
                unit = argv[-1]
                show_counts[unit] += 1
                active = "active" if show_counts[unit] == 1 else "inactive"
                pid = "123" if active == "active" else "0"
                events.append("show")
                return subprocess.CompletedProcess(
                    argv, 0, self._state(unit, active=active, pid=pid), "")
            if "list-jobs" in argv:
                events.append("jobs")
                return subprocess.CompletedProcess(argv, 0, "", "")
            events.append("stop")
            return subprocess.CompletedProcess(argv, 0)

        def before_stop():
            events.append("effective-config-recheck")

        with mock.patch.object(instance_module.subprocess, "run", side_effect=systemctl):
            instance_module.stop_active_instance_services(
                instance, before_stop=before_stop)

        pre_stop = events.index("effective-config-recheck")
        stop = events.index("stop")
        self.assertLess(events.index("jobs"), pre_stop)
        self.assertGreater(events[pre_stop + 1:].count("jobs"), 0)
        self.assertLess(pre_stop, stop)

    def test_shared_stop_refuses_residual_service_after_successful_stop(self):
        instance = instance_module.Instance.singleton()
        units = instance_module.systemd_unit_names(instance)
        calls = 0

        def systemctl(argv, **_kwargs):
            nonlocal calls
            if "list-jobs" in argv:
                return subprocess.CompletedProcess(argv, 0, "", "")
            if "stop" in argv:
                return subprocess.CompletedProcess(argv, 0)
            calls += 1
            active = "active" if calls > len(units) and argv[-1] == units[0] else "inactive"
            pid = "4321" if active == "active" else "0"
            return subprocess.CompletedProcess(
                argv, 0, self._state(argv[-1], active=active, pid=pid), "")

        with (mock.patch.object(instance_module.subprocess, "run", side_effect=systemctl),
              self.assertRaisesRegex(instance_module.InvalidInstance, "did not stop")):
            instance_module.stop_instance_services(instance)


if __name__ == "__main__":
    unittest.main()

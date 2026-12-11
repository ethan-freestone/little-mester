#!/usr/bin/env python3
"""MOCK/static tests for the persistent-parent QEMU argv builder."""

import importlib.util
import os
import pathlib
import tempfile
import unittest


ROOT = pathlib.Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("parent_qemu", ROOT / "lib/vm/parent-qemu.py")
parent_qemu = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(parent_qemu)
POLICY_SPEC = importlib.util.spec_from_file_location(
    "parent_qemu_executable_policy", ROOT / "lib/vm/executable-policy.py")
executable_policy = importlib.util.module_from_spec(POLICY_SPEC)
POLICY_SPEC.loader.exec_module(executable_policy)


class ParentQemuArgvTests(unittest.TestCase):
    def open_profile_fds(self, root):
        files = (root / "overlay.qcow2", root / "base.qcow2", root / "seed.iso")
        for path in files:
            path.write_bytes(b"fd fixture")
        files[0].chmod(0o600)
        files[1].chmod(0o444)
        files[2].chmod(0o600)
        return (
            os.open(files[0], os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC),
            os.open(files[1], os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC),
            os.open(files[2], os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC),
        )

    def open_singleton_fds(self, root):
        disk = root / "disk.qcow2"
        seed = root / "seed.iso"
        disk.write_bytes(b"singleton disk")
        seed.write_bytes(b"singleton seed")
        disk.chmod(0o600)
        seed.chmod(0o640)
        return (os.open(disk, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC),
                os.open(seed, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC))

    def test_metrics_mode_is_fixed_at_each_trusted_launch_boundary(self):
        compose = (ROOT / "compose.yaml").read_text()
        agent = compose.split("\n  agent:\n", 1)[1].split("\n  # ───", 1)[0]
        metrics = compose.split("\n  metrics:\n", 1)[1].split("\n  # ───", 1)[0]
        self.assertIn("METRICS_MODE: docker", agent)
        self.assertNotIn("ports:", metrics)
        self.assertIn("networks: [internal]", metrics)

        contract = (ROOT / "lib/vm/parent-session-contract.py").read_text()
        runner = contract.split('OPENCODE_RUNNER = b"""', 1)[1].split('"""', 1)[0]
        self.assertIn("export METRICS_MODE=vm", runner)

        with tempfile.TemporaryDirectory(prefix="system-qemu-netdev-") as temporary:
            fds = self.open_singleton_fds(pathlib.Path(temporary))
            try:
                argv = parent_qemu.build_system_qemu_argv(
                    executable="/usr/bin/qemu-system-x86_64", disk_fd=fds[0],
                    seed_fd=fds[1], seed_mode=0o640, ssh_port=22222,
                    proxy_port=32128, qmp_socket="/run/little-mester-vm/qmp.sock",
                    vm_name="little-mester-system-vm",
                    virtiofs_socket="/run/little-mester-vm-workspace/virtiofs.sock")
            finally:
                for fd in fds:
                    os.close(fd)
        netdev = argv[argv.index("-netdev") + 1]
        self.assertIn("guestfwd=tcp:10.0.2.100:19532-cmd:socat - UNIX-CONNECT:/run/little-mester-vm-metrics/metrics.sock", netdev)
        self.assertIn("restrict=on", netdev)
        self.assertNotIn("hostfwd=tcp:0.0.0.0", netdev)

    def test_shared_network_builder_covers_parent_smoke_and_ci_modes(self):
        self.assertEqual(
            parent_qemu.build_user_netdev(ssh_port=22222, restricted=True, proxy_port=23456),
            "user,id=net0,hostfwd=tcp:127.0.0.1:22222-:22,"
            "guestfwd=tcp:10.0.2.100:3128-cmd:socat - TCP:127.0.0.1:23456,restrict=on")
        self.assertEqual(
            parent_qemu.build_user_netdev(ssh_port=22222, restricted=False),
            "user,id=net0,hostfwd=tcp:127.0.0.1:22222-:22")
        self.assertEqual(
            parent_qemu.build_user_netdev(ssh_port=22222, restricted=True),
            "user,id=net0,restrict=on,hostfwd=tcp:127.0.0.1:22222-:22")

    def test_shared_network_builder_rejects_malformed_policy_inputs(self):
        for kwargs in (
            {"ssh_port": 22, "restricted": False},
            {"ssh_port": 22222, "restricted": True, "proxy_port": 80},
            {"ssh_port": 22222, "restricted": True, "proxy_port": 23456.0},
            {"ssh_port": 22222, "restricted": 1},
            {"ssh_port": 22222, "restricted": False, "proxy_port": 23456},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                parent_qemu.build_user_netdev(**kwargs)

    def test_guestfwd_metrics_socket_path_is_canonical_and_qemu_safe(self):
        for path in ("relative.sock", "/", "/run/../tmp/metrics.sock",
                     "/run/metrics,socket", "/run/metrics socket", "/" + "x" * 101):
            with self.subTest(path=path), self.assertRaises(ValueError):
                parent_qemu.build_user_netdev(
                    ssh_port=22223, restricted=True, proxy_port=22224,
                    metrics=True, metrics_socket=path)

    def test_fixed_system_argv_uses_verified_disk_and_seed_fdsets(self):
        with tempfile.TemporaryDirectory(prefix="system-qemu-fd-") as temporary:
            fds = self.open_singleton_fds(pathlib.Path(temporary))
            fd_numbers = tuple(fds)
            try:
                argv = parent_qemu.build_system_qemu_argv(
                    executable="/usr/bin/qemu-system-x86_64", disk_fd=fds[0],
                    seed_fd=fds[1], seed_mode=0o640, ssh_port=22222,
                    proxy_port=32128, qmp_socket="/run/little-mester-vm/qmp.sock",
                    vm_name="little-mester-system-vm",
                    virtiofs_socket="/run/little-mester-vm-workspace/virtiofs.sock")
                self.assertTrue(all(os.get_inheritable(fd) for fd in fds))
            finally:
                for fd in fds:
                    os.close(fd)
        self.assertEqual(argv[0], "/usr/bin/qemu-system-x86_64")
        self.assertIn(f"fd={fd_numbers[0]},set=1,opaque=system-disk", " ".join(argv))
        self.assertIn(f"fd={fd_numbers[1]},set=2,opaque=system-seed", " ".join(argv))
        self.assertIn("filename=/dev/fdset/1,locking=on,auto-read-only=off", " ".join(argv))
        self.assertIn("file=/dev/fdset/2,format=raw,if=none,id=cloud,readonly=on", " ".join(argv))
        self.assertNotIn("/var/lib/little-mester-vm/disk.qcow2", " ".join(argv))
        self.assertIn("guestfwd=tcp:10.0.2.100:3128-cmd:socat - TCP:127.0.0.1:32128", " ".join(argv))
        self.assertIn("vhost-user-fs-pci,chardev=workspace,tag=workspace", " ".join(argv))
        self.assertEqual(argv[argv.index("-m") + 1], "4096")
        self.assertIn("size=4096M", " ".join(argv))
        self.assertIn("guestfwd=tcp:10.0.2.100:19532-cmd:socat - UNIX-CONNECT:/run/little-mester-vm-metrics/metrics.sock", " ".join(argv))
        with self.assertRaises(TypeError):
            parent_qemu.build_system_qemu_argv(
                executable="/usr/bin/qemu-system-x86_64", disk_path="/safe/disk.qcow2",
                seed_iso="/seed.iso", ssh_port=22222, proxy_port=32128,
                qmp_socket="/qmp.sock", vm_name="little-mester-system-vm")

    def test_profile_system_argv_uses_explicit_overlay_and_read_only_base_fdsets(self):
        with tempfile.TemporaryDirectory(prefix="profile-qemu-argv-") as temporary:
            fds = self.open_profile_fds(pathlib.Path(temporary))
            fd_numbers = tuple(fds)
            try:
                argv = parent_qemu.build_system_qemu_argv(
                    executable="/usr/bin/qemu-system-x86_64",
                    ssh_port=22223, proxy_port=22224,
                    qmp_socket="/run/little-mester-vm-profiles/dev/qmp.sock",
                    vm_name="little-mester-profile-dev",
                    virtiofs_socket="/run/little-mester-vm-profiles/dev/workspace/virtiofs.sock",
                    disk_fd=fds[0], base_fd=fds[1], seed_fd=fds[2], cpus=2,
                    seed_mode=0o600, memory_mib=4096, metrics_port=22225,
                    metrics_socket="/run/little-mester-vm-profiles/dev/vm/metrics.sock")
                self.assertTrue(all(os.get_inheritable(fd) for fd in fds))
            finally:
                for fd in fds:
                    os.close(fd)
        self.assertEqual(argv[argv.index("-add-fd") + 1],
                         f"fd={fd_numbers[1]},set=1,opaque=profile-base")
        second_add = argv.index("-add-fd", argv.index("-add-fd") + 1)
        self.assertEqual(argv[second_add + 1],
                         f"fd={fd_numbers[0]},set=2,opaque=profile-overlay")
        third_add = argv.index("-add-fd", second_add + 1)
        self.assertEqual(argv[third_add + 1],
                         f"fd={fd_numbers[2]},set=3,opaque=profile-seed")
        joined = " ".join(argv)
        self.assertIn("filename=/dev/fdset/1,read-only=on", joined)
        self.assertIn("filename=/dev/fdset/2,locking=on,auto-read-only=off", joined)
        self.assertIn("backing=profile-base-qcow2", joined)
        self.assertIn("drive=profile-overlay-qcow2", joined)
        self.assertIn("file=/dev/fdset/3,format=raw,if=none,id=cloud,readonly=on", joined)
        self.assertIn("UNIX-CONNECT:/run/little-mester-vm-profiles/dev/vm/metrics.sock", joined)
        self.assertNotIn("/var/lib/little-mester-vm/profiles/dev/vm/disk.qcow2", joined)
        self.assertEqual(argv[argv.index("-m") + 1], "4096")

    def test_profile_qemu_fd_graph_rejects_partial_or_unsafe_descriptors(self):
        base = {
            "executable": "/usr/bin/qemu-system-x86_64", "seed_mode": 0o600,
            "ssh_port": 22223, "proxy_port": 22224,
            "qmp_socket": "/run/profile/qmp.sock", "vm_name": "profile",
        }
        for overlay_fd, base_fd, seed_fd in (
                (7, None, 9), (None, 8, 9), (7, 7, 9), (2, 8, 9),
                (True, 8, 9), (7, 8, None)):
            with self.subTest(overlay_fd=overlay_fd, base_fd=base_fd), self.assertRaises(ValueError):
                parent_qemu.build_system_qemu_argv(
                    **base, disk_fd=overlay_fd, base_fd=base_fd, seed_fd=seed_fd)
        with tempfile.TemporaryDirectory(prefix="profile-qemu-fd-refusal-") as temporary:
            fds = self.open_profile_fds(pathlib.Path(temporary))
            try:
                with self.assertRaises(TypeError):
                    parent_qemu.build_system_qemu_argv(
                        **{**base, "disk_path": "/disk.qcow2"}, disk_fd=fds[0],
                        base_fd=fds[1], seed_fd=fds[2])
                with self.assertRaisesRegex(ValueError, "metrics port"):
                    parent_qemu.build_system_qemu_argv(
                        **base, virtiofs_socket="/workspace.sock", disk_fd=fds[0],
                        base_fd=fds[1], seed_fd=fds[2], metrics_port=80)
            finally:
                for fd in fds:
                    os.close(fd)

    def test_disk_is_fdset_backed_with_explicit_qcow2_and_writer_locking(self):
        argv = parent_qemu.build_qemu_argv(
            executable="/usr/bin/qemu-system-x86_64", seed_iso="/private/parent/seed.iso",
            ssh_port=22222, proxy_port=23456, qmp_socket="/private/parent/qmp.sock")
        self.assertEqual(argv[argv.index("-add-fd") + 1], "fd=3,set=1,opaque=parent-disk")
        file_node = argv[argv.index("-blockdev") + 1]
        self.assertIn("driver=file", file_node)
        self.assertIn("filename=/dev/fdset/1", file_node)
        self.assertIn("locking=on", file_node)
        self.assertIn("auto-read-only=off", file_node)
        qcow2_node = argv[argv.index("-blockdev", argv.index("-blockdev") + 1) + 1]
        self.assertIn("driver=qcow2", qcow2_node)
        self.assertIn("file=parent-file", qcow2_node)
        self.assertEqual(qcow2_node.split(",", 1)[0], "driver=qcow2")  # Explicit format node, not probing.
        self.assertEqual(argv[argv.index("-device") + 1], "virtio-blk-pci,drive=parent-qcow2")
        self.assertFalse(any("disk.qcow2" in arg for arg in argv))
        seed_drive = argv[argv.index("-drive") + 1]
        self.assertIn("format=raw", seed_drive)
        self.assertIn("readonly=on", seed_drive)
        self.assertEqual(argv[argv.index("-device", argv.index("-device") + 1) + 1], "virtio-scsi-pci,id=scsi0")
        self.assertIn("-device", argv)
        self.assertIn("scsi-cd,drive=cloud", argv)

    def test_guest_egress_and_ssh_are_loopback_forwarded_with_qemu_restrict(self):
        argv = parent_qemu.build_qemu_argv(
            executable="/usr/bin/qemu-system-x86_64", seed_iso="/private/parent/seed.iso",
            ssh_port=22222, proxy_port=23456, qmp_socket="/private/parent/qmp.sock")
        netdev = argv[argv.index("-netdev") + 1]
        self.assertIn("hostfwd=tcp:127.0.0.1:22222-:22", netdev)
        self.assertIn("guestfwd=tcp:10.0.2.100:3128-cmd:socat - TCP:127.0.0.1:23456", netdev)
        self.assertIn("restrict=on", netdev)
        self.assertNotIn("virtiofs", " ".join(argv))
        self.assertEqual(argv[argv.index("-display") + 1], "none")
        self.assertEqual(argv[argv.index("-serial") + 1], "stdio")
        self.assertEqual(argv[argv.index("-qmp") + 1],
                         "unix:/private/parent/qmp.sock,server=on,wait=off")

    def test_qemu_builder_is_a_protected_launcher_dependency(self):
        self.assertIn("lib/vm/parent-qemu.py",
                      executable_policy.HOST_INSTALLATION_DEPENDENCIES)
        self.assertEqual(os.lstat(ROOT / "lib/vm/parent-qemu.py").st_mode & 0o170000, 0o100000)

    def test_refuses_untrusted_executable_paths_seed_option_injection_and_invalid_ports(self):
        with self.assertRaises(ValueError):
            parent_qemu.build_qemu_argv(executable="qemu-system-x86_64", seed_iso="/seed.iso",
                                        ssh_port=22222, proxy_port=23456, qmp_socket="/qmp.sock")
        with self.assertRaises(ValueError):
            parent_qemu.build_qemu_argv(executable="/usr/bin/qemu-system-x86_64",
                                        seed_iso="/seed.iso,format=qcow2", ssh_port=22222, proxy_port=23456,
                                        qmp_socket="/qmp.sock")
        with self.assertRaises(ValueError):
            parent_qemu.build_qemu_argv(executable="/usr/bin/qemu-system-x86_64", seed_iso="/seed.iso",
                                        ssh_port=22, proxy_port=23456, qmp_socket="/qmp.sock")
        with self.assertRaises(ValueError):
            parent_qemu.build_qemu_argv(executable="/usr/bin/qemu-system-x86_64", seed_iso="/seed.iso",
                                        ssh_port=22222, proxy_port=23456, qmp_socket="/tmp/qmp.sock,server=on")


if __name__ == "__main__":
    unittest.main()

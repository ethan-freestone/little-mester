#!/usr/bin/env python3
"""Pure policy and argv regressions for the fixed system VM workspace export."""

import ast
import contextlib
import errno
import fcntl
import importlib.util
import io
import json
import os
import pathlib
import secrets
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from types import SimpleNamespace
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
EXPECTED_BOOTSTRAP_CAP_NAMES = (
    "CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER CAP_FSETID CAP_SETGID CAP_SETUID "
    "CAP_SETPCAP CAP_SYS_CHROOT CAP_SYS_ADMIN CAP_MKNOD CAP_SETFCAP")


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


class NativeReadinessFixture(SimpleNamespace):
    def __del__(self):
        listener = getattr(self, "listener", None)
        if listener is not None:
            listener.close()


workspace = load("system_vm_workspace", ROOT / "lib/vm/system-vm-workspace.py")
qemu = load("parent_qemu_workspace", ROOT / "lib/vm/parent-qemu.py")
HISTORICAL_SOURCES = load(
    "test_workspace_historical_source_fixtures", ROOT / "tests/historical-source-fixtures.py")


def workspace_diagnostics(output):
    records = []
    for line in output.splitlines():
        record, recognized = workspace.decode_workspace_diagnostic(line)
        if recognized and record is not None:
            records.append(record)
    return records


def native_readiness_fixture(root, *, worker_pids=(1234,), parent_pid=5678,
                             wrong_root_pids=(), omit_worker_stat=False):
    root = pathlib.Path(root)
    proc_root = root / "proc"
    runtime_root = root / "runtime"
    runtime_root.mkdir()
    executable = runtime_root / "virtiofsd"
    executable.touch()
    actual_workspace = root / "workspace"
    actual_workspace.mkdir()
    staging_dir = root / "staging"
    staging_dir.mkdir()
    staged_socket_path = staging_dir / "virtiofs.sock"
    socket_path = root / "virtiofs.sock"
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(str(staged_socket_path))
    listener.listen(1)
    listener_inode = os.fstat(listener.fileno()).st_ino
    os.link(staged_socket_path, socket_path)
    staged_socket_path.unlink()
    unix_table = (
        "Num RefCount Protocol Flags Type St Inode Path\n"
        f"0000000000000000: 00000002 00000000 00010000 0001 01 "
        f"{listener_inode + 1} {staged_socket_path}\n")
    wrong_root = root / "wrong-root"
    wrong_root.mkdir()
    self_ns = proc_root / "self/ns"
    self_ns.mkdir(parents=True)
    for namespace in ("user", "mnt", "pid", "net"):
        (self_ns / namespace).touch()

    expected_argv = ["virtiofsd", "--expected"]
    expected_caps = sum(1 << cap for cap in workspace.DAEMON_CAPS)
    worker_ns = {}
    for pid in worker_pids:
        proc = proc_root / str(pid)
        proc.mkdir(parents=True)
        (proc / "cmdline").write_bytes(b"\0".join(
            item.encode() for item in expected_argv) + b"\0")
        status = (
            "NSpid:\t1\nUid:\t901 901 901 901\nGid:\t902 902 902 902\n"
            "Groups:\t\nNoNewPrivs:\t1\nSeccomp:\t2\n"
            f"CapEff:\t{expected_caps:016x}\nCapPrm:\t{expected_caps:016x}\n"
            f"CapInh:\t{0:016x}\nCapAmb:\t{0:016x}\nCapBnd:\t{expected_caps:016x}\n")
        (proc / "status").write_text(status, encoding="utf-8")
        (proc / "environ").write_bytes(b"")
        (proc / "root").symlink_to(
            wrong_root if pid in wrong_root_pids else actual_workspace)
        (proc / "exe").symlink_to(executable)
        (proc / "uid_map").write_text("0 1000 1\n", encoding="ascii")
        (proc / "gid_map").write_text("0 1000 1\n", encoding="ascii")
        (proc / "setgroups").write_text("allow\n", encoding="ascii")
        (proc / "cgroup").write_text("0::/system.slice/test\n", encoding="ascii")
        ns = proc / "ns"
        ns.mkdir()
        for namespace in ("user", "mnt", "pid", "net"):
            (ns / namespace).touch()
        worker_ns[pid] = ns
        fd_dir = proc / "fd"
        fd_dir.mkdir()
        (fd_dir / str(workspace.LISTENER_FD)).symlink_to(
            f"/proc/self/fd/{listener.fileno()}")
        net_dir = proc / "net"
        net_dir.mkdir()
        (net_dir / "unix").write_text(unix_table, encoding="ascii")
        if not (omit_worker_stat and pid == worker_pids[0]):
            (proc / "stat").write_text(
                f"{pid} (virtiofsd) S {parent_pid} 1 1 0 0 0\n", encoding="ascii")

    parent = proc_root / str(parent_pid)
    parent.mkdir(parents=True)
    (parent / "cmdline").write_bytes(b"\0".join(
        item.encode() for item in expected_argv) + b"\0")
    (parent / "status").write_text(
        "Uid:\t901 901 901 901\nGid:\t902 902 902 902\nGroups:\t\n",
        encoding="utf-8")
    (parent / "environ").write_bytes(b"")
    # After virtiofsd's shared-namespace pivot the adapter parent's root is the
    # assigned export itself; it need not contain a nested /workspace path.
    (parent / "root").symlink_to(actual_workspace)
    (parent / "exe").symlink_to(executable)
    (parent / "uid_map").write_text("0 1000 1\n", encoding="ascii")
    (parent / "gid_map").write_text("0 1000 1\n", encoding="ascii")
    (parent / "setgroups").write_text("allow\n", encoding="ascii")
    (parent / "cgroup").write_text("0::/system.slice/test\n", encoding="ascii")
    parent_ns = parent / "ns"
    parent_ns.mkdir()
    (parent_ns / "user").symlink_to(worker_ns[worker_pids[0]] / "user")

    properties = "\n".join((
        "Type=notify", "NotifyAccess=all", "ActiveState=active", "SubState=running",
        f"MainPID={worker_pids[0]}", "ControlGroup=/system.slice/test",
        f"InvocationID={'a' * 32}", "User=", "Group=", "SupplementaryGroups=",
        "PrivateUsers=no", "PrivateNetwork=no", "NoNewPrivileges=yes",
        f"CapabilityBoundingSet={EXPECTED_BOOTSTRAP_CAP_NAMES}", "AmbientCapabilities="))
    return NativeReadinessFixture(
        proc_root=proc_root, runtime_root=runtime_root, executable=executable,
        actual_workspace=actual_workspace, wrong_root=wrong_root, parent_pid=parent_pid,
        socket_path=socket_path, staged_socket_path=staged_socket_path,
        listener=listener, listener_inode=listener_inode, worker_table=unix_table,
        worker_pids=worker_pids,
        expected_argv=expected_argv, properties=properties)


class WorkspaceIdentityMapTests(unittest.TestCase):
    def test_default_service_socket_requires_root_control_group_ownership(self):
        socket_dir = pathlib.Path("/run/little-mester-vm-workspace")
        socket_path = socket_dir / "virtiofs.sock"
        control_gid = 440
        directory = SimpleNamespace(st_mode=stat.S_IFDIR | 0o750, st_uid=0,
                                     st_gid=control_gid, st_nlink=1,
                                     st_dev=1, st_ino=2)
        endpoint = SimpleNamespace(st_mode=stat.S_IFSOCK | 0o660, st_uid=0,
                                   st_gid=control_gid, st_nlink=1,
                                   st_dev=1, st_ino=3)
        metadata = {socket_dir: directory, socket_path: endpoint}
        patches = (
            mock.patch.object(workspace, "SOCKET_DIR", socket_dir),
            mock.patch.object(workspace, "SOCKET", socket_path),
            mock.patch.object(workspace, "ASSIGNMENT", pathlib.Path("/assignment")),
            mock.patch.object(workspace, "assignment_owner_uid", return_value=1000),
            mock.patch.object(workspace, "read_assignment"),
            mock.patch.object(workspace.grp, "getgrnam",
                              return_value=SimpleNamespace(gr_gid=control_gid)),
            mock.patch.object(workspace.os, "lstat", side_effect=metadata.__getitem__),
        )
        with contextlib.ExitStack() as stack:
            for patcher in patches:
                stack.enter_context(patcher)
            workspace.verify_service_socket()
        metadata[socket_path] = SimpleNamespace(
            st_mode=stat.S_IFSOCK | 0o660, st_uid=1000, st_gid=control_gid,
            st_nlink=1, st_dev=1, st_ino=3)
        with contextlib.ExitStack() as stack:
            for patcher in patches:
                stack.enter_context(patcher)
            with self.assertRaisesRegex(workspace.Refused, "unsafe access metadata"):
                workspace.verify_service_socket()

    def test_3582061_pinned_policy_is_superseded_only_by_shared_control_adapter(self):
        pinned_source = HISTORICAL_SOURCES.load_source_fixture(
            "3582061d95434849395acdff9fc1a7b2af05937f")[
                "lib/vm/system-vm-workspace.py"][0].decode("utf-8")
        self.assertIn('REVIEWED_VIRTIOFSD_VERSIONS = frozenset(("virtiofsd 1.13.2",))',
                      pinned_source)
        self.assertNotIn("REVIEWED_VIRTIOFSD_VERSIONS",
                         (ROOT / "lib/vm/system-vm-workspace.py").read_text())
        verifier = ast.parse((ROOT / "lib/vm/runtime-root.py").read_text())
        policy = next(node for node in verifier.body if isinstance(node, ast.Assign)
                      and any(isinstance(target, ast.Name)
                              and target.id == "REVIEWED_VIRTIOFSD_VERSIONS"
                              for target in node.targets))
        self.assertEqual(set(ast.literal_eval(policy.value.args[0])),
                         {"virtiofsd 1.13.2", "virtiofsd 1.15.0"})

    def test_runtime_root_verification_does_not_require_owner_control_helper(self):
        verify_runtime = mock.Mock()
        loader = mock.Mock()
        spec = SimpleNamespace(loader=loader)
        with (mock.patch.object(workspace.importlib.machinery, "SourceFileLoader",
                                return_value=loader) as source_loader,
              mock.patch.object(workspace.importlib.util, "spec_from_loader", return_value=spec),
              mock.patch.object(workspace.importlib.util, "module_from_spec",
                                 return_value=SimpleNamespace(
                                     verify_runtime=verify_runtime))):
            workspace._verify_runtime_root()
            source_loader.assert_called_once_with(
                "workspace_root_verifier", "/usr/lib/little-mester-vm/runtime-root.py")
            verify_runtime.assert_called_once_with()

    def test_pinned_root_version_probe_never_depends_on_a_host_virtiofsd(self):
        loader = mock.Mock()
        spec = SimpleNamespace(loader=loader)
        verify_runtime = mock.Mock(return_value="virtiofsd 1.15.0")
        with (mock.patch.object(workspace.importlib.machinery, "SourceFileLoader",
                                 return_value=loader),
              mock.patch.object(workspace.importlib.util, "spec_from_loader", return_value=spec),
              mock.patch.object(workspace.importlib.util, "module_from_spec",
                                 return_value=SimpleNamespace(
                                     verify_runtime=verify_runtime))):
            workspace._verify_runtime_root()
        verify_runtime.assert_called_once_with()
        helper = (ROOT / "lib/vm/runtime-root.py").read_text()
        self.assertIn('os.chroot(root)', helper)
        self.assertIn('["/usr/bin/virtiofsd", "--version"]', helper)
        self.assertNotIn('python3", "-I", "-c"',
                         (ROOT / "lib/vm/system-vm-workspace.py").read_text())

    def test_runtime_root_probe_failures_recommend_explicit_control_update(self):
        loader = mock.Mock()
        spec = SimpleNamespace(loader=loader)
        verify_runtime = mock.Mock(side_effect=FileNotFoundError("loader unavailable"))
        with (mock.patch.object(workspace.importlib.machinery, "SourceFileLoader",
                                 return_value=loader),
              mock.patch.object(workspace.importlib.util, "spec_from_loader", return_value=spec),
              mock.patch.object(workspace.importlib.util, "module_from_spec",
                                 return_value=SimpleNamespace(
                                     verify_runtime=verify_runtime)),
              self.assertRaisesRegex(
                  workspace.Refused,
                  "shared virtiofs runtime root is invalid")):
            workspace._verify_runtime_root()

    def test_runtime_root_verification_refuses_unreviewed_or_failed_daemon_versions(self):
        loader = mock.Mock()
        spec = SimpleNamespace(loader=loader)
        probe = mock.Mock()
        with (mock.patch.object(workspace.importlib.machinery, "SourceFileLoader",
                                return_value=loader),
              mock.patch.object(workspace.importlib.util, "spec_from_loader", return_value=spec),
              mock.patch.object(workspace.importlib.util, "module_from_spec",
                                 return_value=SimpleNamespace(
                                     verify_runtime=probe))):
            for result in (RuntimeError("unreviewed daemon"),
                           RuntimeError("probe failed"),
                           subprocess.TimeoutExpired(["virtiofsd", "--version"], 5)):
                with self.subTest(result=result), self.assertRaisesRegex(
                        workspace.Refused, "shared virtiofs runtime root is invalid"):
                    probe.side_effect = result
                    workspace._verify_runtime_root()

    def test_invalid_runtime_manifest_prevents_pinned_root_execution_probe(self):
        loader = mock.Mock()
        spec = SimpleNamespace(loader=loader)
        verify_runtime = mock.Mock(side_effect=RuntimeError("bad root"))
        with (mock.patch.object(workspace.importlib.machinery, "SourceFileLoader",
                                 return_value=loader),
              mock.patch.object(workspace.importlib.util, "spec_from_loader", return_value=spec),
              mock.patch.object(workspace.importlib.util, "module_from_spec",
                                 return_value=SimpleNamespace(
                                     verify_runtime=verify_runtime)),
              self.assertRaisesRegex(workspace.Refused, "bad root")):
            workspace._verify_runtime_root()
        verify_runtime.assert_called_once_with()

    def test_listener_metadata_is_private_and_public_replacement_is_untouched(self):
        with tempfile.TemporaryDirectory() as raw:
            parent = pathlib.Path(raw)
            control_gid = os.getgid()
            target = parent / "public"
            target.write_text("replacement evidence")
            before = target.stat()
            listener = mock.Mock()
            def bind(path):
                pathlib.Path(path).touch()
            listener.bind.side_effect = bind
            real_lstat = os.lstat
            def lstat(path, *args, **kwargs):
                if pathlib.Path(path) == parent:
                    return SimpleNamespace(st_mode=stat.S_IFDIR | 0o750,
                                           st_uid=0, st_gid=control_gid)
                info = real_lstat(path, *args, **kwargs)
                if pathlib.Path(path).name == "socket":
                    # _publish_listener verifies both the staged metadata after
                    # normalization and the public inode before cleanup. The
                    # mocked bind/chown/chmod need to expose the normalized stat.
                    return SimpleNamespace(st_mode=stat.S_IFSOCK | 0o660,
                                           st_nlink=1, st_uid=os.getuid(),
                                           st_gid=control_gid, st_dev=1, st_ino=2)
                return info
            with mock.patch.object(workspace.grp, "getgrnam",
                                   return_value=SimpleNamespace(gr_gid=control_gid)), \
                    mock.patch.object(workspace.os, "lstat", side_effect=lstat), \
                    mock.patch.object(workspace.os, "chown") as chown, \
                    mock.patch.object(workspace.os, "chmod") as chmod:
                with self.assertRaises(FileExistsError):
                    workspace._publish_listener(listener, target,
                        socket_uid=os.getuid(), socket_gid=control_gid)
                self.assertNotEqual(pathlib.Path(chown.call_args.args[0]), target)
                self.assertNotEqual(pathlib.Path(chmod.call_args.args[0]), target)
            self.assertEqual(target.read_text(), "replacement evidence")
            self.assertEqual(target.stat().st_ino, before.st_ino)
            self.assertEqual(target.stat().st_mode, before.st_mode)

    def test_listener_stages_inside_the_protected_socket_mount_and_publishes_atomically(self):
        with tempfile.TemporaryDirectory(prefix="workspace-socket-mount-") as raw:
            parent = pathlib.Path(raw)
            target = parent / "virtiofs.sock"
            control_gid = os.getgid()
            actual_lstat = os.lstat

            def protected_socket_directory(path, *args, **kwargs):
                if pathlib.Path(path) == parent:
                    return SimpleNamespace(st_mode=stat.S_IFDIR | 0o750,
                                           st_uid=0, st_gid=control_gid)
                return actual_lstat(path, *args, **kwargs)

            with (mock.patch.object(workspace.grp, "getgrnam",
                                    return_value=SimpleNamespace(gr_gid=control_gid)),
                  mock.patch.object(workspace.os, "lstat",
                                    side_effect=protected_socket_directory)):
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                    workspace._publish_listener(
                        listener, target, socket_uid=os.getuid(), socket_gid=control_gid)
                    info = actual_lstat(target)
                    self.assertTrue(stat.S_ISSOCK(info.st_mode))
                    self.assertEqual((info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode),
                                      info.st_nlink),
                                     (os.getuid(), control_gid, 0o660, 1))
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                        client.connect(str(target))
                        accepted, _ = listener.accept()
                        accepted.close()
            self.assertEqual(list(parent.iterdir()), [target])

    def maps(self, **overrides):
        args = dict(service_uid=901, service_gid=902, owner_uid=1000, owner_gid=1000,
                    supplementary_gids=[1000, 44, 27, 44])
        return workspace.workspace_identity_maps(**(args | overrides))

    def test_exact_deterministic_singleton_maps(self):
        maps = self.maps()
        self.assertEqual(maps.uid_map, "0 901 1\n1000 1000 1\n")
        self.assertEqual(maps.gid_map, "0 902 1\n1000 1000 1\n1001 27 1\n1002 44 1\n")
        self.assertEqual(maps, self.maps(supplementary_gids=[44, 1000, 27]))
        for payload in (maps.uid_map, maps.gid_map):
            rows = [tuple(map(int, row.split())) for row in payload.splitlines()]
            self.assertTrue(all(count == 1 for _, _, count in rows))
            self.assertEqual(len(rows), len({inside for inside, _, _ in rows}))
            self.assertEqual(len(rows), len({outside for _, outside, _ in rows}))

    def test_primary_is_deduplicated_and_not_required_in_nss_list(self):
        self.assertEqual(self.maps(supplementary_gids=[]).gid_map,
                         "0 902 1\n1000 1000 1\n")
        self.assertEqual(self.maps(supplementary_gids=[1000, 1000]).gid_map,
                         self.maps(supplementary_gids=[]).gid_map)

    def test_service_identity_cannot_overlap_owner_or_owner_groups(self):
        for overrides in (dict(service_uid=1000), dict(owner_uid=901),
                          dict(owner_gid=902), dict(supplementary_gids=[902])):
            with self.subTest(overrides=overrides), self.assertRaises(workspace.Refused):
                self.maps(**overrides)

    def test_invalid_or_root_service_and_owner_uids_refused(self):
        for field in ("service_uid", "service_gid", "owner_uid"):
            for value in (0, -1, True, "1000", 2**32 - 1):
                with self.subTest(field=field, value=value), self.assertRaises(workspace.Refused):
                    self.maps(**{field: value})
        for field in ("service_uid", "service_gid"):
            with self.assertRaises(workspace.Refused):
                self.maps(**{field: 1001})

    def test_gid_snapshot_rejects_malformed_ids_and_unbounded_iterables(self):
        for gids in ([True], [-1], [2**32 - 1], ["27"], None, {27}, iter([27])):
            with self.subTest(gids=gids), self.assertRaises(workspace.Refused):
                self.maps(supplementary_gids=gids)
        for gid in (-1, True, 2**32 - 1):
            with self.assertRaises(workspace.Refused):
                self.maps(owner_gid=gid)

    def test_secondary_bound_is_exact_and_never_truncated(self):
        gids = list(range(100, 100 + workspace.MAX_OWNER_SUPPLEMENTARY_GROUPS))
        maps = self.maps(supplementary_gids=gids + [1000] + gids)
        self.assertEqual(len(maps.gid_map.splitlines()), 2 + len(gids))
        self.assertEqual(maps.gid_map.splitlines()[-1], f"1064 {gids[-1]} 1")
        with self.assertRaisesRegex(workspace.Refused, "fixed bound"):
            self.maps(supplementary_gids=gids + [800])
        with self.assertRaisesRegex(workspace.Refused, "malformed"):
            self.maps(supplementary_gids=[1000] * 65537)

    def test_parent_map_writer_checks_setgroups_and_exact_readback(self):
        maps = self.maps()
        observed = {
            "/proc/123/setgroups": "allow\n",
            "/proc/123/uid_map": maps.uid_map,
            "/proc/123/gid_map": maps.gid_map,
        }

        def read_text(path, *args, **kwargs):
            return observed[str(path)]

        with (mock.patch.object(pathlib.Path, "read_text", autospec=True,
                                side_effect=read_text),
              mock.patch.object(pathlib.Path, "write_text", autospec=True) as write_text):
            workspace._write_and_verify_namespace_maps(pathlib.Path("/proc/123"), maps)
        self.assertEqual(write_text.call_args_list, [
            mock.call(pathlib.Path("/proc/123/uid_map"), maps.uid_map, encoding="ascii"),
            mock.call(pathlib.Path("/proc/123/gid_map"), maps.gid_map, encoding="ascii"),
        ])

        observed["/proc/123/setgroups"] = "deny\n"
        with mock.patch.object(pathlib.Path, "read_text", autospec=True,
                               side_effect=read_text):
            with self.assertRaisesRegex(workspace.Refused, "setgroups=allow"):
                workspace._write_and_verify_namespace_maps(pathlib.Path("/proc/123"), maps)


class NativeVirtiofsAdapterTests(unittest.TestCase):
    def test_pre_release_listener_check_requires_the_exact_socket_identity(self):
        proc_fd = pathlib.Path("/proc/123/fd") / str(workspace.LISTENER_FD)
        expected = (7, 11)
        for mode, actual, accepted in (
                (stat.S_IFSOCK | 0o600, expected, True),
                (stat.S_IFSOCK | 0o600, (7, 12), False),
                (stat.S_IFREG | 0o600, expected, False)):
            info = SimpleNamespace(st_mode=mode, st_dev=actual[0], st_ino=actual[1])
            with self.subTest(mode=mode, actual=actual), mock.patch.object(
                    workspace.os, "stat", return_value=info) as stat_call:
                if accepted:
                    workspace._verify_native_adapter_listener(123, expected_identity=expected)
                else:
                    with self.assertRaises(workspace.Refused):
                        workspace._verify_native_adapter_listener(
                            123, expected_identity=expected)
            stat_call.assert_called_once_with(proc_fd)

    def test_production_native_start_writes_maps_then_exec_verifies_and_hands_off(self):
        def run_bootstrap(refuse_listener: bool, refuse_process: bool = False):
            owner = SimpleNamespace(pw_name="owner", pw_gid=1000)
            service = SimpleNamespace(pw_uid=901, pw_gid=902)
            maps = workspace.WorkspaceIdentityMaps(
                uid_map="0 901 1\n1000 1000 1\n",
                gid_map="0 902 1\n1000 1000 1\n1001 27 1\n")
            regular = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=0,
                                      st_nlink=1, st_dev=1, st_ino=2)
            listener_identity = SimpleNamespace(
                st_mode=stat.S_IFSOCK | 0o660, st_dev=7, st_ino=11)
            directory = SimpleNamespace(st_mode=stat.S_IFDIR | 0o750, st_uid=0, st_gid=55)
            listener = mock.Mock()
            listener.fileno.return_value = 9
            real_read_text = pathlib.Path.read_text
            fstat_listener_calls = 0
            events = []

            def read_text(path, *args, **kwargs):
                if str(path) in ("/proc/self/uid_map", "/proc/self/gid_map"):
                    return "0 0 4294967295\n"
                return real_read_text(path, *args, **kwargs)

            def fstat(fd):
                nonlocal fstat_listener_calls
                if fd == workspace.LISTENER_FD:
                    fstat_listener_calls += 1
                    if fstat_listener_calls == 1:
                        raise OSError(errno.EBADF, "listener fd is unused")
                    return listener_identity
                return regular

            def verify_listener(pid, *, expected_identity):
                events.append("listener-verified")
                self.assertEqual(pid, 123)
                self.assertEqual(expected_identity, (7, 11))
                if refuse_listener:
                    raise workspace.Refused("synthetic listener identity mismatch")

            def write(fd, payload):
                if payload == b"M\n":
                    events.append("release")
                return len(payload)

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.dict(workspace.os.environ,
                                                    {"NOTIFY_SOCKET": "/run/test-notify"}))
                stack.enter_context(mock.patch.object(workspace.os, "getuid", return_value=0))
                stack.enter_context(mock.patch.object(workspace.os, "geteuid", return_value=0))
                stack.enter_context(mock.patch.object(pathlib.Path, "read_text", autospec=True,
                                                      side_effect=read_text))
                stack.enter_context(mock.patch.object(workspace, "_private_service_account",
                                                      return_value=service))
                stack.enter_context(mock.patch.object(workspace, "_require_unused_service_uid"))
                stack.enter_context(mock.patch.object(workspace, "_require_bootstrap_only_cgroup"))
                stack.enter_context(mock.patch.object(workspace, "workspace_identity_maps",
                                                      return_value=maps))
                stack.enter_context(mock.patch.object(workspace.os, "getgrouplist",
                                                      return_value=[1000, 27]))
                stack.enter_context(mock.patch.object(workspace.pwd, "getpwuid", return_value=owner))
                stack.enter_context(mock.patch.object(workspace, "verify_profile_share"))
                stack.enter_context(mock.patch.object(workspace, "_verify_runtime_root"))
                prepare_proc = stack.enter_context(mock.patch.object(
                    workspace, "_prepare_proc_before_identity_namespace"))
                stack.enter_context(mock.patch.object(workspace.os, "lstat", return_value=directory))
                stack.enter_context(mock.patch.object(workspace.grp, "getgrnam",
                                                      return_value=SimpleNamespace(gr_gid=55)))
                stack.enter_context(mock.patch.object(workspace, "_publish_listener"))
                stack.enter_context(mock.patch.object(workspace.socket, "socket", return_value=listener))
                stack.enter_context(mock.patch.object(workspace.os, "fstat", side_effect=fstat))
                stack.enter_context(mock.patch.object(workspace.os, "dup2"))
                stack.enter_context(mock.patch.object(workspace.os, "pipe2",
                                                      side_effect=[(10, 11), (12, 13), (14, 15)]))
                stack.enter_context(mock.patch.object(workspace.signal, "getsignal",
                                                      return_value=workspace.signal.SIG_DFL))
                signal_change = stack.enter_context(mock.patch.object(workspace.signal, "signal"))
                stack.enter_context(mock.patch.object(workspace.os, "fork", return_value=123))
                stack.enter_context(mock.patch.object(workspace.os, "close"))
                stack.enter_context(mock.patch.object(workspace.os, "write", side_effect=write))
                stack.enter_context(mock.patch.object(workspace, "_pipe_line", return_value=b"U\n"))
                write_maps = stack.enter_context(
                    mock.patch.object(workspace, "_write_and_verify_namespace_maps"))
                stack.enter_context(mock.patch.object(workspace.select, "select",
                                                      return_value=([14], [], [])))
                stack.enter_context(mock.patch.object(workspace.os, "read", return_value=b""))
                verify = stack.enter_context(
                    mock.patch.object(workspace, "_verify_native_adapter_process"))
                if refuse_process:
                    verify.side_effect = workspace.Refused(
                        "native virtiofsd did not inherit the expected daemon identity, "
                        "namespace, and lifecycle")
                listener_check = stack.enter_context(mock.patch.object(
                    workspace, "_verify_native_adapter_listener", side_effect=verify_listener))
                notify = stack.enter_context(mock.patch.object(workspace, "_notify_mainpid"))
                abort = stack.enter_context(mock.patch.object(workspace, "_abort_native_adapter_child"))

                invocation = lambda: workspace._bootstrap_workspace_native(
                    shared_dir=pathlib.Path("/workspace"),
                    socket_dir=pathlib.Path("/run/profile"), owner_uid=1000,
                    socket_uid=1000, socket_gid=400, service_name="lmw-test",
                    device=8, inode=19, lock_fds=(3,), unit="test.service")
                if refuse_listener or refuse_process:
                    message = "listener identity mismatch" if refuse_listener else "did not inherit"
                    with self.assertRaisesRegex(workspace.Refused, message):
                        invocation()
                else:
                    invocation()

            write_maps.assert_called_once_with(pathlib.Path("/proc/123"), maps)
            prepare_proc.assert_not_called()
            listener_check.assert_called_once_with(123, expected_identity=(7, 11))
            if refuse_listener:
                self.assertEqual(events, ["listener-verified"])
                verify.assert_not_called()
                notify.assert_not_called()
                abort.assert_called_once_with(123)
            elif refuse_process:
                self.assertEqual(events, ["listener-verified", "release"])
                verify.assert_called_once_with(
                    123, service=service, maps=maps, lock_fds=(3,), deadline=mock.ANY)
                notify.assert_not_called()
                abort.assert_called_once_with(123)
            else:
                self.assertEqual(events, ["listener-verified", "release"])
                verify.assert_called_once_with(
                    123, service=service, maps=maps, lock_fds=(3,), deadline=mock.ANY)
                notify.assert_called_once()
                self.assertEqual(notify.call_args.args[:2], (123, "test.service"))
                self.assertIn(mock.call(workspace.signal.SIGCHLD, workspace.signal.SIG_DFL),
                              signal_change.call_args_list)

        run_bootstrap(refuse_listener=False)
        run_bootstrap(refuse_listener=True)
        run_bootstrap(refuse_listener=False, refuse_process=True)


class NativeAdapterProcessVerificationTests(unittest.TestCase):
    @staticmethod
    def _fixture(root: pathlib.Path):
        proc_root = root / "proc"
        pid = 123
        proc = proc_root / str(pid)
        proc.mkdir(parents=True)
        parent_proc = proc_root / "self"
        parent_proc.mkdir()
        (parent_proc / "exe").symlink_to("/proc/self/exe")
        expected_argv = workspace.build_virtiofsd_argv()
        runtime_executable = root / "runtime-virtiofsd"
        runtime_executable.write_bytes(b"signed-runtime-executable")
        alternate_executable = root / "other-executable"
        alternate_executable.write_bytes(b"other-executable")
        (proc / "cmdline").write_bytes(
            b"\0".join(value.encode() for value in expected_argv) + b"\0")
        (proc / "status").write_text(
            "Uid:\t901 901 901 901\nGid:\t902 902 902 902\nGroups:\t\n",
            encoding="ascii")
        (proc / "environ").write_bytes(b"PATH=/usr/bin\0LANG=C\0LC_ALL=C\0")
        (proc / "cgroup").write_bytes(pathlib.Path("/proc/self/cgroup").read_bytes())
        (proc / "uid_map").write_text("0 901 1\n1000 1000 1\n", encoding="ascii")
        (proc / "gid_map").write_text(
            "0 902 1\n1000 1000 1\n1001 27 1\n", encoding="ascii")
        (proc / "setgroups").write_text("allow\n", encoding="ascii")
        namespace = proc / "ns"
        namespace.mkdir()
        (namespace / "user").touch()
        (proc / "exe").symlink_to(runtime_executable)
        lock_path = root / "approved-lock"
        lock_fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
        fd_dir = proc / "fd"
        fd_dir.mkdir()
        (fd_dir / str(lock_fd)).symlink_to(lock_path)
        other_lock = root / "other-lock"
        other_lock.touch()
        return SimpleNamespace(
            pid=pid, proc_root=proc_root, proc=proc,
            runtime_executable=runtime_executable,
            alternate_executable=alternate_executable,
            lock_fd=lock_fd, lock_path=lock_path, other_lock=other_lock,
            expected_argv=expected_argv,
            service=SimpleNamespace(pw_uid=901, pw_gid=902),
            maps=SimpleNamespace(
                uid_map="0 901 1\n1000 1000 1\n",
                gid_map="0 902 1\n1000 1000 1\n1001 27 1\n"))

    def _invoke(self, fixture, *, failing_stage=None, read_error=None,
                observation_wait=None, change_executable_after_status=False):
        real_stat = os.stat
        real_read_bytes = pathlib.Path.read_bytes
        real_read_text = pathlib.Path.read_text
        real_fstat = os.fstat

        def patched_stat(path, *args, **kwargs):
            if os.fspath(path) == "/proc/self/ns/user":
                if failing_stage == "read-parent-user-namespace":
                    raise OSError(errno.EACCES, "private namespace canary")
                child_ns = real_stat(fixture.proc / "ns/user")
                return SimpleNamespace(
                    st_ino=child_ns.st_ino if failing_stage == "user-namespace" else -1)
            return real_stat(path, *args, **kwargs)

        def maybe_fail(path, method, real_method):
            target = {
                "read-cmdline": fixture.proc / "cmdline",
                "read-status": fixture.proc / "status",
                "read-environment": fixture.proc / "environ",
                "read-cgroup": fixture.proc / "cgroup",
                "read-uid-map": fixture.proc / "uid_map",
                "read-gid-map": fixture.proc / "gid_map",
                "read-setgroups": fixture.proc / "setgroups",
                "read-parent-cgroup": pathlib.Path("/proc/self/cgroup"),
            }.get(failing_stage)
            if (read_error is not None and target is not None and path == target
                    and method == read_error):
                raise OSError(errno.EACCES, "private proc canary")
            return real_method(path)

        def patched_read_bytes(path):
            return maybe_fail(path, "bytes", real_read_bytes)

        def patched_read_text(path, *args, **kwargs):
            result = maybe_fail(path, "text", lambda item: real_read_text(
                item, *args, **kwargs))
            if change_executable_after_status and path == fixture.proc / "status":
                (fixture.proc / "exe").unlink()
                (fixture.proc / "exe").symlink_to(fixture.alternate_executable)
            return result

        def patched_fstat(fd):
            if failing_stage == "read-parent-lock-descriptors" and fd == fixture.lock_fd:
                raise OSError(errno.EACCES, "private descriptor canary")
            return real_fstat(fd)

        output = io.StringIO()
        with (contextlib.ExitStack() as stack,
              contextlib.redirect_stderr(output)):
            stack.enter_context(mock.patch.object(workspace, "PROC_ROOT", fixture.proc_root))
            stack.enter_context(mock.patch.object(
                workspace, "RUNTIME_VIRTIOFSD", fixture.runtime_executable))
            stack.enter_context(mock.patch.object(workspace.os, "stat", side_effect=patched_stat))
            stack.enter_context(mock.patch.object(
                pathlib.Path, "read_bytes", autospec=True, side_effect=patched_read_bytes))
            stack.enter_context(mock.patch.object(
                pathlib.Path, "read_text", autospec=True, side_effect=patched_read_text))
            stack.enter_context(mock.patch.object(workspace.os, "fstat", side_effect=patched_fstat))
            if observation_wait is not None:
                stack.enter_context(mock.patch.object(
                    workspace, "_wait_native_adapter_observation", new=observation_wait))
            try:
                workspace._verify_native_adapter_process(
                    fixture.pid, service=fixture.service, maps=fixture.maps,
                    lock_fds=(fixture.lock_fd,),
                    deadline=workspace.time.monotonic() + 12.0)
            except workspace.Refused as error:
                return error, output.getvalue()
        return None, output.getvalue()

    def test_valid_native_adapter_process_still_passes_without_diagnostic(self):
        with tempfile.TemporaryDirectory() as raw:
            fixture = self._fixture(pathlib.Path(raw))
            try:
                error, output = self._invoke(fixture)
                self.assertIsNone(error)
                self.assertEqual(output, "")
            finally:
                os.close(fixture.lock_fd)

    def test_empty_cmdline_transitions_to_exact_argv_before_deadline(self):
        with tempfile.TemporaryDirectory() as raw:
            fixture = self._fixture(pathlib.Path(raw))
            try:
                (fixture.proc / "cmdline").write_bytes(b"")
                waits = []

                def complete_exec(deadline):
                    waits.append(deadline)
                    (fixture.proc / "cmdline").write_bytes(
                        b"\0".join(value.encode() for value in fixture.expected_argv) + b"\0")
                    return True

                error, output = self._invoke(fixture, observation_wait=complete_exec)
                self.assertIsNone(error)
                self.assertEqual(output, "")
                self.assertEqual(len(waits), 1)
            finally:
                os.close(fixture.lock_fd)

    def test_persistent_empty_cmdline_refuses_at_the_observation_deadline(self):
        with tempfile.TemporaryDirectory() as raw:
            fixture = self._fixture(pathlib.Path(raw))
            try:
                (fixture.proc / "cmdline").write_bytes(b"")
                waits = []

                def keep_incomplete(deadline):
                    waits.append(deadline)
                    return len(waits) < 3

                error, output = self._invoke(fixture, observation_wait=keep_incomplete)
                self.assertIsNotNone(error)
                self.assertEqual(len(waits), 3)
                records = workspace_diagnostics(output)
                self.assertEqual(len(records), 1)
                self.assertEqual(records[0]["stage"], "argv")
                self.assertEqual(records[0]["argv_difference"]["observed_count"], 0)
            finally:
                os.close(fixture.lock_fd)

    def test_nonempty_invalid_argv_is_not_retried(self):
        with tempfile.TemporaryDirectory() as raw:
            fixture = self._fixture(pathlib.Path(raw))
            try:
                (fixture.proc / "cmdline").write_bytes(b"/other/virtiofsd\0")
                wait = mock.Mock(return_value=True)
                error, output = self._invoke(fixture, observation_wait=wait)
                self.assertIsNotNone(error)
                wait.assert_not_called()
                self.assertEqual(workspace_diagnostics(output)[0]["stage"], "argv")
            finally:
                os.close(fixture.lock_fd)

    def test_nul_only_cmdline_is_invalid_not_an_empty_proc_observation(self):
        with tempfile.TemporaryDirectory() as raw:
            fixture = self._fixture(pathlib.Path(raw))
            try:
                (fixture.proc / "cmdline").write_bytes(b"\0")
                wait = mock.Mock(return_value=True)
                error, output = self._invoke(fixture, observation_wait=wait)
                self.assertIsNotNone(error)
                wait.assert_not_called()
                records = workspace_diagnostics(output)
                self.assertEqual(records[0]["stage"], "argv")
                self.assertEqual(records[0]["argv_difference"]["observed_count"], 1)
                self.assertEqual(records[0]["argv_difference"]["observed"], "")
            finally:
                os.close(fixture.lock_fd)

    def test_inherited_preexec_image_is_retried_until_exec_switches_image(self):
        with tempfile.TemporaryDirectory() as raw:
            fixture = self._fixture(pathlib.Path(raw))
            try:
                (fixture.proc / "exe").unlink()
                (fixture.proc / "exe").symlink_to("/proc/self/exe")
                (fixture.proc / "cmdline").write_bytes(b"old-adapter-command\0")
                waits = []

                def complete_exec(deadline):
                    waits.append(deadline)
                    (fixture.proc / "exe").unlink()
                    (fixture.proc / "exe").symlink_to(fixture.runtime_executable)
                    (fixture.proc / "cmdline").write_bytes(
                        b"\0".join(value.encode() for value in fixture.expected_argv) + b"\0")
                    return True

                error, output = self._invoke(fixture, observation_wait=complete_exec)
                self.assertIsNone(error)
                self.assertEqual(output, "")
                self.assertEqual(len(waits), 1)
            finally:
                os.close(fixture.lock_fd)

    def test_empty_environment_is_retried_until_notify_socket_absence_is_observable(self):
        with tempfile.TemporaryDirectory() as raw:
            fixture = self._fixture(pathlib.Path(raw))
            try:
                (fixture.proc / "environ").write_bytes(b"")
                waits = []

                def complete_environment(deadline):
                    waits.append(deadline)
                    (fixture.proc / "environ").write_bytes(
                        b"PATH=/usr/bin\0LANG=C\0LC_ALL=C\0")
                    return True

                error, output = self._invoke(fixture, observation_wait=complete_environment)
                self.assertIsNone(error)
                self.assertEqual(output, "")
                self.assertEqual(len(waits), 1)
            finally:
                os.close(fixture.lock_fd)

    def test_persistent_empty_environment_refuses_notify_socket_predicate(self):
        with tempfile.TemporaryDirectory() as raw:
            fixture = self._fixture(pathlib.Path(raw))
            try:
                (fixture.proc / "environ").write_bytes(b"")
                error, output = self._invoke(
                    fixture, observation_wait=lambda deadline: False)
                self.assertIsNotNone(error)
                records = workspace_diagnostics(output)
                self.assertEqual(len(records), 1)
                self.assertEqual(records[0]["stage"], "notify-socket")
            finally:
                os.close(fixture.lock_fd)

    def test_empty_environment_does_not_preempt_earlier_identity_predicates(self):
        with tempfile.TemporaryDirectory() as raw:
            fixture = self._fixture(pathlib.Path(raw))
            try:
                (fixture.proc / "environ").write_bytes(b"")
                (fixture.proc / "status").write_text(
                    "Uid:\t999 999 999 999\nGid:\t902 902 902 902\nGroups:\t\n",
                    encoding="ascii")
                error, output = self._invoke(
                    fixture, observation_wait=lambda deadline: False)
                self.assertIsNotNone(error)
                records = workspace_diagnostics(output)
                self.assertEqual(len(records), 1)
                self.assertEqual(records[0]["stage"], "uid")
            finally:
                os.close(fixture.lock_fd)

    def test_process_disappearance_during_observation_refuses_handoff(self):
        with tempfile.TemporaryDirectory() as raw:
            fixture = self._fixture(pathlib.Path(raw))
            try:
                (fixture.proc / "cmdline").write_bytes(b"")

                def terminate_child(deadline):
                    fixture.proc.rename(fixture.proc.with_name("exited"))
                    return True

                error, output = self._invoke(fixture, observation_wait=terminate_child)
                self.assertIsNotNone(error)
                records = workspace_diagnostics(output)
                self.assertEqual(len(records), 1)
                self.assertEqual((records[0]["stage"], records[0]["errno"]),
                                 ("read-executable", errno.ENOENT))
            finally:
                os.close(fixture.lock_fd)

    def test_expired_startup_deadline_never_sends_mainpid_or_ready(self):
        with (mock.patch.object(workspace.time, "monotonic", return_value=12.0),
              mock.patch.dict(workspace.os.environ,
                              {"NOTIFY_SOCKET": "/run/test-notify"}),
              mock.patch.object(workspace.socket, "socket") as notify_socket):
            with self.assertRaisesRegex(
                    workspace.Refused, "MainPID acknowledgement timed out"):
                workspace._notify_mainpid(123, "test.service", deadline=12.0)
        notify_socket.assert_not_called()

    def test_deadline_crossing_during_notify_connect_blocks_mainpid_send(self):
        notify_socket = mock.MagicMock()
        notify_socket.__enter__.return_value = notify_socket
        with (mock.patch.object(workspace.time, "monotonic", side_effect=(11.0, 12.0)),
              mock.patch.dict(workspace.os.environ,
                              {"NOTIFY_SOCKET": "/run/test-notify"}),
              mock.patch.object(workspace.socket, "socket", return_value=notify_socket)):
            with self.assertRaisesRegex(
                    workspace.Refused, "MainPID acknowledgement timed out"):
                workspace._notify_mainpid(123, "test.service", deadline=12.0)
        notify_socket.connect.assert_called_once_with("/run/test-notify")
        notify_socket.sendall.assert_not_called()

    def test_executable_identity_change_during_verification_refuses_handoff(self):
        with tempfile.TemporaryDirectory() as raw:
            fixture = self._fixture(pathlib.Path(raw))
            try:
                error, output = self._invoke(
                    fixture, change_executable_after_status=True)
                self.assertIsNotNone(error)
                records = workspace_diagnostics(output)
                self.assertEqual(len(records), 1)
                self.assertEqual((records[0]["stage"], records[0]["errno"]),
                                 ("executable", None))
            finally:
                os.close(fixture.lock_fd)

    def test_each_native_adapter_predicate_reports_only_its_first_failure(self):
        def mutate(stage, fixture):
            proc = fixture.proc
            if stage == "argv":
                (proc / "cmdline").write_bytes(b"/other/virtiofsd\0")
            elif stage == "uid":
                (proc / "status").write_text(
                    "Uid:\t999 999 999 999\nGid:\t902 902 902 902\nGroups:\t\n",
                    encoding="ascii")
            elif stage == "gid":
                (proc / "status").write_text(
                    "Uid:\t901 901 901 901\nGid:\t999 999 999 999\nGroups:\t\n",
                    encoding="ascii")
            elif stage == "supplementary-groups":
                (proc / "status").write_text(
                    "Uid:\t901 901 901 901\nGid:\t902 902 902 902\nGroups:\t27\n",
                    encoding="ascii")
            elif stage == "notify-socket":
                (proc / "environ").write_bytes(b"NOTIFY_SOCKET=/private/notify-canary\0")
            elif stage == "uid-map":
                (proc / "uid_map").write_text("0 999 1\n", encoding="ascii")
            elif stage == "gid-map":
                (proc / "gid_map").write_text("0 999 1\n", encoding="ascii")
            elif stage == "setgroups":
                (proc / "setgroups").write_text("deny\n", encoding="ascii")
            elif stage == "cgroup":
                (proc / "cgroup").write_bytes(b"0::/system.slice/other.service\n")
            elif stage == "user-namespace":
                (proc / "ns/user").unlink()
                (proc / "ns/user").symlink_to("/proc/self/ns/user")
            elif stage == "executable":
                (proc / "exe").unlink()
                (proc / "exe").symlink_to(fixture.alternate_executable)
            elif stage == "lock-descriptors":
                fd_link = proc / "fd" / str(fixture.lock_fd)
                fd_link.unlink()
                fd_link.symlink_to(fixture.other_lock)

        stages = (
            "argv", "uid", "gid", "supplementary-groups", "notify-socket",
            "uid-map", "gid-map", "setgroups", "cgroup", "user-namespace",
            "executable", "lock-descriptors")
        for expected in stages:
            with self.subTest(stage=expected), tempfile.TemporaryDirectory() as raw:
                fixture = self._fixture(pathlib.Path(raw))
                try:
                    mutate(expected, fixture)
                    error, output = self._invoke(fixture, failing_stage=expected)
                    self.assertIsNotNone(error)
                    self.assertIn("did not inherit the expected daemon identity", str(error))
                    records = workspace_diagnostics(output)
                    self.assertEqual(len(records), 1)
                    self.assertEqual((records[0]["kind"], records[0]["stage"],
                                      records[0]["errno"]),
                                     ("adapter-verification", expected, None))
                    self.assertNotIn("private/notify-canary", output)
                    self.assertNotIn("private proc canary", output)
                    self.assertNotIn("private descriptor canary", output)
                    self.assertNotIn("/private/", output)
                finally:
                    os.close(fixture.lock_fd)

    def test_argv_refusal_reports_only_the_bounded_first_argument_difference(self):
        with tempfile.TemporaryDirectory() as raw:
            fixture = self._fixture(pathlib.Path(raw))
            try:
                observed = list(fixture.expected_argv)
                mismatch_index = observed.index("--cache=never")
                observed[mismatch_index] = "--cache=always"
                (fixture.proc / "cmdline").write_bytes(
                    b"\0".join(value.encode() for value in observed) + b"\0")
                error, output = self._invoke(fixture)
                self.assertIsNotNone(error)
                records = workspace_diagnostics(output)
                self.assertEqual(len(records), 1)
                self.assertEqual(records[0]["stage"], "argv")
                self.assertEqual(records[0]["argv_difference"], {
                    "index": mismatch_index,
                    "expected_count": len(fixture.expected_argv),
                    "observed_count": len(observed),
                    "expected": "--cache=never",
                    "observed": "--cache=always",
                    "observed_truncated": False,
                })
                self.assertIn("--cache=never", output)
                self.assertIn("--cache=always", output)
            finally:
                os.close(fixture.lock_fd)

    def test_argv_difference_reports_missing_extra_and_truncated_tokens(self):
        expected = ["/usr/bin/virtiofsd", "--fd", "64"]
        self.assertEqual(workspace._native_adapter_argv_difference(
            expected, expected[:-1]), {
                "index": 2, "expected_count": 3, "observed_count": 2,
                "expected": "64", "observed": None, "observed_truncated": False,
            })
        self.assertEqual(workspace._native_adapter_argv_difference(
            expected, expected + ["unexpected"]), {
                "index": 3, "expected_count": 3, "observed_count": 4,
                "expected": None, "observed": "unexpected", "observed_truncated": False,
            })
        long_token = "x" * (workspace.WORKSPACE_DIAGNOSTIC_ARGV_TOKEN_MAX + 12)
        difference = workspace._native_adapter_argv_difference(expected, [long_token])
        self.assertEqual(difference["observed"], long_token[:
            workspace.WORKSPACE_DIAGNOSTIC_ARGV_TOKEN_MAX])
        self.assertTrue(difference["observed_truncated"])

    def test_multiple_native_adapter_failures_report_the_first_in_fixed_order(self):
        with tempfile.TemporaryDirectory() as raw:
            fixture = self._fixture(pathlib.Path(raw))
            try:
                (fixture.proc / "cmdline").write_bytes(b"/wrong\0")
                (fixture.proc / "status").write_text(
                    "Uid:\t999 999 999 999\nGid:\t902 902 902 902\nGroups:\t\n",
                    encoding="ascii")
                error, output = self._invoke(fixture)
                self.assertIsNotNone(error)
                records = workspace_diagnostics(output)
                self.assertEqual([record["stage"] for record in records], ["argv"])
            finally:
                os.close(fixture.lock_fd)

    def test_diagnostic_output_failure_does_not_allow_native_adapter_acceptance(self):
        with tempfile.TemporaryDirectory() as raw:
            fixture = self._fixture(pathlib.Path(raw))
            try:
                (fixture.proc / "cmdline").write_bytes(b"/wrong\0")
                with mock.patch("builtins.print", side_effect=OSError(errno.EIO, "canary")):
                    error, output = self._invoke(fixture)
                self.assertIsNotNone(error)
                self.assertIn("did not inherit the expected daemon identity", str(error))
                self.assertEqual(output, "")
            finally:
                os.close(fixture.lock_fd)

    def test_each_native_adapter_snapshot_failure_reports_a_fixed_stage_and_errno(self):
        read_failures = (
            ("read-cmdline", "bytes", "cmdline"),
            ("read-status", "text", "status"),
            ("read-environment", "bytes", "environ"),
            ("read-cgroup", "bytes", "cgroup"),
            ("read-uid-map", "text", "uid_map"),
            ("read-gid-map", "text", "gid_map"),
            ("read-setgroups", "text", "setgroups"),
            ("read-user-namespace", None, "ns/user"),
            ("read-executable", None, "exe"),
            ("read-parent-executable", None, "parent-executable"),
            ("read-lock-descriptors", None, "fd"),
            ("read-runtime-executable", None, "runtime"),
            ("read-parent-cgroup", "bytes", "parent-cgroup"),
            ("read-parent-lock-descriptors", None, "parent-lock"),
            ("read-parent-user-namespace", None, "parent-user-namespace"),
        )
        for expected, method, target in read_failures:
            with self.subTest(stage=expected), tempfile.TemporaryDirectory() as raw:
                fixture = self._fixture(pathlib.Path(raw))
                try:
                    if (method is None and target in {
                            "cmdline", "status", "environ", "cgroup", "uid_map",
                            "gid_map", "setgroups", "ns/user", "exe", "fd",
                            "parent-executable"}):
                        path = fixture.proc / target
                        if target == "parent-executable":
                            path = fixture.proc_root / "self" / "exe"
                        if target == "fd":
                            path = path / str(fixture.lock_fd)
                        path.unlink()
                    elif target == "runtime":
                        (fixture.proc / "exe").unlink()
                        (fixture.proc / "exe").symlink_to(fixture.alternate_executable)
                        fixture.runtime_executable.unlink()
                    error, output = self._invoke(
                        fixture, failing_stage=expected, read_error=method)
                    self.assertIsNotNone(error)
                    records = workspace_diagnostics(output)
                    self.assertEqual(len(records), 1)
                    self.assertEqual((records[0]["kind"], records[0]["stage"],
                                      records[0]["errno"]),
                                      ("adapter-verification", expected, errno.EACCES
                                       if (method is not None
                                           or (expected.startswith("read-parent-")
                                               and expected != "read-parent-executable"))
                                       else errno.ENOENT))
                    self.assertEqual(records[0]["error"],
                                     "EACCES" if records[0]["errno"] == errno.EACCES else "ENOENT")
                    self.assertNotIn("private proc canary", output)
                    self.assertNotIn("private namespace canary", output)
                    self.assertNotIn("private descriptor canary", output)
                    self.assertNotIn(str(fixture.pid), output)
                    self.assertNotIn(str(fixture.proc), output)
                finally:
                    os.close(fixture.lock_fd)


class WorkspaceUnitGroupPolicyTests(unittest.TestCase):
    @staticmethod
    def native_patches(layout, *, members, monotonic, journal,
                       patch_parent_pid=True, patch_command=True,
                       patch_journal=True):
        owner = SimpleNamespace(pw_name="owner", pw_gid=1000)
        service = SimpleNamespace(pw_uid=901, pw_gid=902)
        if isinstance(members, list):
            cgroup_patch = mock.patch.object(workspace, "_cgroup_members",
                                             side_effect=members)
        else:
            cgroup_patch = mock.patch.object(workspace, "_cgroup_members",
                                             return_value=members)
        if isinstance(journal, list):
            journal_patch = mock.patch.object(workspace, "_accept_loop_log_result",
                                              side_effect=journal)
        elif callable(journal):
            journal_patch = mock.patch.object(workspace, "_accept_loop_log_result",
                                              side_effect=journal)
        else:
            journal_patch = mock.patch.object(workspace, "_accept_loop_log_result",
                                              return_value=journal)

        def pid_owner_identity(pid_namespace):
            user_namespace = os.stat(pid_namespace.parent / "user")
            return user_namespace.st_dev, user_namespace.st_ino

        patches = [
            mock.patch.object(workspace.os, "geteuid", return_value=0),
            mock.patch.object(workspace.pwd, "getpwuid", return_value=owner),
            mock.patch.object(workspace, "_private_service_account", return_value=service),
            mock.patch.object(workspace.os, "getgrouplist", return_value=[1000]),
            mock.patch.object(workspace, "workspace_identity_maps", return_value=
                              SimpleNamespace(uid_map="0 1000 1", gid_map="0 1000 1")),
            mock.patch.object(workspace, "PROC_ROOT", layout.proc_root),
            mock.patch.object(workspace, "RUNTIME_ROOT", layout.runtime_root),
            mock.patch.object(workspace, "RUNTIME_VIRTIOFSD", layout.executable),
            mock.patch.object(workspace, "build_virtiofsd_argv",
                              return_value=layout.expected_argv),
            cgroup_patch,
            mock.patch.object(workspace, "pid_namespace_owner_identity",
                              side_effect=pid_owner_identity),
            mock.patch.object(workspace.time, "monotonic", side_effect=monotonic),
            mock.patch.object(workspace.time, "sleep"),
        ]
        if patch_command:
            patches.append(mock.patch.object(
                workspace.subprocess, "run", return_value=SimpleNamespace(
                    returncode=0, stdout=layout.properties, stderr="")))
        if patch_journal:
            patches.append(journal_patch)
        if patch_parent_pid:
            patches.append(mock.patch.object(workspace, "_proc_parent_pid",
                                              return_value=layout.parent_pid))
        return patches

    def test_default_bootstrap_requires_exact_control_group_but_profiles_remain_root(self):
        default_unit = "little-mester-vm-workspace.service"
        profile_unit = "little-mester-vm-profile-012345abcdef-workspace.service"
        self.assertTrue(workspace.workspace_unit_group_matches(
            default_unit, "lm-vm-control"))
        for group in ("", "root", "0", "lm-vm-workspace"):
            with self.subTest(default_group=group):
                self.assertFalse(workspace.workspace_unit_group_matches(default_unit, group))
        for group in ("", "root", "0"):
            with self.subTest(profile_group=group):
                self.assertTrue(workspace.workspace_unit_group_matches(profile_unit, group))
        self.assertFalse(workspace.workspace_unit_group_matches(
            profile_unit, "lm-vm-control"))
        self.assertFalse(workspace.workspace_unit_group_matches(
            "little-mester-profile-dev-workspace.service", ""))

    def test_readiness_enforces_group_contract_before_daemon_probe(self):
        owner = SimpleNamespace(pw_name="owner", pw_gid=1000)
        service = SimpleNamespace(pw_uid=901, pw_gid=902)
        invocation = "a" * 32
        cases = (
            ("lm-vm-control", "", "no",
             "workspace daemon did not prove confinement", None),
            ("root", "", "no",
             "workspace unit has unsafe notify, identity, or privilege state", None),
            ("lm-vm-control", "unexpected", "no",
             "workspace unit has unsafe notify, identity, or privilege state", None),
            ("lm-vm-control", "", "yes",
             "workspace unit has unsafe notify, identity, or privilege state",
             "private-network"),
        )
        for group, supplementary, private_network, message, predicate in cases:
            properties = "\n".join((
                "Type=notify", "NotifyAccess=all", "ActiveState=activating",
                "SubState=start-post", "MainPID=123456789", "ControlGroup=/system.slice/test",
                f"InvocationID={invocation}", "User=", f"Group={group}",
                f"SupplementaryGroups={supplementary}", "PrivateUsers=no",
                f"PrivateNetwork={private_network}",
                "NoNewPrivileges=yes",
                f"CapabilityBoundingSet={EXPECTED_BOOTSTRAP_CAP_NAMES}",
                "AmbientCapabilities="))

            real_stat = os.stat

            def stat_runtime_paths(path, *args, real_stat_fn=real_stat, **kwargs):
                if pathlib.Path(path) in (workspace.RUNTIME_ROOT, workspace.RUNTIME_VIRTIOFSD):
                    return SimpleNamespace(st_dev=1, st_ino=2)
                return real_stat_fn(path, *args, **kwargs)

            with self.subTest(group=group, supplementary=supplementary,
                              private_network=private_network):
                with (mock.patch.object(workspace.os, "geteuid", return_value=0),
                      mock.patch.object(workspace.pwd, "getpwuid", return_value=owner),
                      mock.patch.object(workspace, "_private_service_account", return_value=service),
                      mock.patch.object(workspace.os, "getgrouplist", return_value=[1000]),
                      mock.patch.object(workspace, "workspace_identity_maps"),
                      mock.patch.object(workspace.subprocess, "run", return_value=SimpleNamespace(
                           returncode=0, stdout=properties, stderr="")),
                      mock.patch.object(workspace.os, "stat", side_effect=stat_runtime_paths),
                      mock.patch.object(workspace.time, "monotonic", side_effect=[0.0, 9.0]),
                      self.assertRaisesRegex(workspace.Refused, message) as context):
                    workspace.workspace_ready(
                        unit="little-mester-vm-workspace.service",
                        service_name="lm-vm-workspace", owner_uid=1000, device=1, inode=2)
                if predicate is not None:
                    self.assertIn(f"predicate={predicate}", str(context.exception))

    def test_native_readiness_accepts_exact_listener_worker_and_parent(self):
        with tempfile.TemporaryDirectory(prefix="workspace-native-ready-") as raw:
            layout = native_readiness_fixture(raw)
            patches = self.native_patches(
                layout, members={*layout.worker_pids, layout.parent_pid},
                monotonic=[0.0, 0.1], journal=("matched", "none"))
            with contextlib.ExitStack() as stack:
                for patcher in patches:
                    stack.enter_context(patcher)
                workspace._native_workspace_ready(
                    unit="little-mester-vm-profile-012345abcdef-workspace.service",
                    service_name="profile-workspace", owner_uid=1000,
                    device=layout.actual_workspace.stat().st_dev,
                    inode=layout.actual_workspace.stat().st_ino)

    def test_listener_lookup_uses_live_fd_inode_and_bootstrap_proc_net_table(self):
        with tempfile.TemporaryDirectory(prefix="workspace-live-listener-") as raw:
            layout = native_readiness_fixture(raw)
            proc = layout.proc_root / str(layout.worker_pids[0])
            fd_inode = os.fstat(layout.listener.fileno()).st_ino
            self.assertEqual(fd_inode, layout.listener_inode)
            self.assertFalse(layout.staged_socket_path.exists())
            self.assertTrue(layout.socket_path.is_socket())
            self.assertNotEqual(os.stat(layout.socket_path).st_ino, fd_inode)
            worker_row = layout.worker_table.splitlines()[1].split()
            self.assertNotEqual(int(worker_row[6]), fd_inode)

            rows = workspace.PROC_SELF_UNIX.read_text(encoding="ascii").splitlines()
            matches = [row.split() for row in rows[1:]
                       if len(row.split()) >= 7 and row.split()[6] == str(fd_inode)]
            self.assertEqual(len(matches), 1)
            self.assertEqual(int(matches[0][3], 16) & 0x00010000, 0x00010000)
            self.assertEqual(int(matches[0][4], 16), socket.SOCK_STREAM)
            self.assertEqual(int(matches[0][5], 16), 1)
            self.assertNotEqual(" ".join(matches[0][7:]), str(layout.socket_path))
            self.assertTrue(workspace._native_listener_fd_matches(proc))

            table = pathlib.Path(raw) / "proc-self-unix"
            matching_row = next(row for row in rows[1:]
                                if len(row.split()) >= 7
                                and row.split()[6] == str(fd_inode))
            mutations = (
                ("wrong-inode", lambda fields: fields.__setitem__(
                    6, str(fd_inode + 987654321))),
                ("wrong-type", lambda fields: fields.__setitem__(4, "0002")),
                ("wrong-flags", lambda fields: fields.__setitem__(3, "00000000")),
                ("not-listening", lambda fields: fields.__setitem__(5, "00")),
            )
            for name, mutate in mutations:
                fields = matching_row.split()
                mutate(fields)
                table.write_text(rows[0] + "\n" + " ".join(fields) + "\n",
                                 encoding="ascii")
                with self.subTest(reason=name), mock.patch.object(
                        workspace, "PROC_SELF_UNIX", table):
                    self.assertFalse(workspace._native_listener_fd_matches(proc))

            duplicate = matching_row + "\n" + matching_row
            table.write_text(rows[0] + "\n" + duplicate + "\n", encoding="ascii")
            with mock.patch.object(workspace, "PROC_SELF_UNIX", table):
                self.assertFalse(workspace._native_listener_fd_matches(proc))

            regular_file = pathlib.Path(raw) / "not-a-socket"
            regular_file.touch()
            fd_link = proc / "fd" / str(workspace.LISTENER_FD)
            fd_link.unlink()
            fd_link.symlink_to(regular_file)
            with mock.patch.object(workspace, "PROC_SELF_UNIX", table):
                self.assertFalse(workspace._native_listener_fd_matches(proc))

    def test_native_readiness_refuses_identity_ancestry_pid_and_journal_mismatches(self):
        cases = (
            ("worker-root", "root-identity"),
            ("listener", "listener-fd"),
            ("parent-root", "parent-root-identity"),
            ("ancestry", "ancestry"),
            ("main-pid", "main-pid"),
            ("journal", "journal-pid-invocation"),
        )
        for mode, predicate in cases:
            with self.subTest(mode=mode), tempfile.TemporaryDirectory(
                    prefix="workspace-native-refusal-") as raw:
                layout = native_readiness_fixture(
                    raw, wrong_root_pids=(1234,) if mode == "worker-root" else ())
                members = {1234, layout.parent_pid}
                if mode in ("worker-root", "listener"):
                    members = {1234}
                journal = ("matched", "none")
                if mode == "listener":
                    wrong_listener = pathlib.Path(raw) / "wrong-listener.sock"
                    wrong_listener.touch()
                    (layout.proc_root / "1234/fd" / str(workspace.LISTENER_FD)).unlink()
                    (layout.proc_root / "1234/fd" / str(workspace.LISTENER_FD)).symlink_to(
                        wrong_listener)
                elif mode == "parent-root":
                    parent_root = layout.proc_root / str(layout.parent_pid) / "root"
                    parent_root.unlink()
                    parent_root.symlink_to(layout.wrong_root)
                elif mode == "ancestry":
                    members.remove(layout.parent_pid)
                elif mode == "main-pid":
                    layout.properties = layout.properties.replace("MainPID=1234", "MainPID=9876")
                elif mode == "journal":
                    journal = ("marker-absent", "none")

                patches = self.native_patches(
                    layout, members=members, monotonic=[0.0, 0.1, 9.0], journal=journal)
                with contextlib.ExitStack() as stack:
                    for patcher in patches:
                        stack.enter_context(patcher)
                    with self.assertRaises(workspace.Refused) as refused:
                        workspace._native_workspace_ready(
                            unit="little-mester-vm-profile-012345abcdef-workspace.service",
                             service_name="profile-workspace", owner_uid=1000,
                             device=layout.actual_workspace.stat().st_dev,
                             inode=layout.actual_workspace.stat().st_ino)
                self.assertIn(f"predicate={predicate}", str(refused.exception))
                self.assertNotIn(raw, str(refused.exception))

    def test_native_readiness_refuses_with_absence_or_first_failed_worker_predicate(self):
        owner = SimpleNamespace(pw_name="owner", pw_gid=1000)
        service = SimpleNamespace(pw_uid=901, pw_gid=902)
        invocation = "a" * 32
        properties = "\n".join((
            "Type=notify", "NotifyAccess=all", "ActiveState=activating",
            "SubState=start-post", "MainPID=123", "ControlGroup=/system.slice/test",
            f"InvocationID={invocation}", "User=", "Group=", "SupplementaryGroups=",
            "PrivateUsers=no", "PrivateNetwork=no", "NoNewPrivileges=yes",
            f"CapabilityBoundingSet={EXPECTED_BOOTSTRAP_CAP_NAMES}", "AmbientCapabilities="))
        expected_argv = ["virtiofsd", "--expected"]

        for mode, members, expected_predicate in (
                ("process-absent", set(), "process-absent"),
                ("candidate-absent", {1234}, "candidate-absent"),
                ("worker-root-mismatch", {1234}, "root-identity")):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as raw:
                root = pathlib.Path(raw)
                proc_root = root / "proc"
                proc = proc_root / "1234"
                runtime_root = root / "runtime"
                runtime_root.mkdir()
                executable = runtime_root / "virtiofsd"
                executable.touch()
                actual_workspace = root / "workspace"
                actual_workspace.mkdir()
                wrong_root = root / "wrong-root"
                wrong_root.mkdir()
                if members:
                    proc.mkdir(parents=True)
                    if mode == "candidate-absent":
                        (proc / "cmdline").write_bytes(b"not-the-daemon\0")
                    else:
                        (proc / "cmdline").write_bytes(b"virtiofsd\0--expected\0")
                        (proc / "status").write_text("", encoding="utf-8")
                        (proc / "environ").write_bytes(b"")
                        (proc / "root").symlink_to(wrong_root)
                        (proc / "exe").symlink_to(executable)

                workspace_identity = actual_workspace.stat()
                patches = (
                    mock.patch.object(workspace.os, "geteuid", return_value=0),
                    mock.patch.object(workspace.pwd, "getpwuid", return_value=owner),
                    mock.patch.object(workspace, "_private_service_account", return_value=service),
                    mock.patch.object(workspace.os, "getgrouplist", return_value=[1000]),
                    mock.patch.object(workspace, "workspace_identity_maps", return_value=
                                      SimpleNamespace(uid_map="0 1000 1", gid_map="0 1000 1")),
                    mock.patch.object(workspace.subprocess, "run", return_value=SimpleNamespace(
                        returncode=0, stdout=properties, stderr="")),
                    mock.patch.object(workspace, "PROC_ROOT", proc_root),
                    mock.patch.object(workspace, "RUNTIME_ROOT", runtime_root),
                    mock.patch.object(workspace, "RUNTIME_VIRTIOFSD", executable),
                    mock.patch.object(workspace, "build_virtiofsd_argv", return_value=expected_argv),
                    mock.patch.object(workspace, "_cgroup_members", return_value=members),
                    mock.patch.object(workspace.time, "monotonic", side_effect=[0.0, 0.1, 9.0]),
                    mock.patch.object(workspace.time, "sleep"),
                )
                with contextlib.ExitStack() as stack:
                    for patcher in patches:
                        stack.enter_context(patcher)
                    with self.assertRaises(workspace.Refused) as refused:
                        workspace.workspace_ready(
                            unit="little-mester-vm-profile-012345abcdef-workspace.service",
                            service_name="profile-workspace", owner_uid=1000,
                            device=workspace_identity.st_dev, inode=workspace_identity.st_ino)

                message = str(refused.exception)
                self.assertIn(f"role=worker predicate={expected_predicate}", message)
                self.assertIn("remaining_predicates_unchecked=", message)
                self.assertNotIn(raw, message)
                self.assertNotIn("virtiofsd", message)

    def test_accept_loop_journal_outcomes_require_exact_pid_invocation_and_marker(self):
        invocation = "a" * 32
        stale_invocation = "b" * 32
        message = "INFO virtiofsd: Waiting for vhost-user socket connection..."

        def journal_entry(record_invocation=invocation, pid="1234", record_message=message):
            return json.dumps({"_SYSTEMD_INVOCATION_ID": record_invocation,
                               "_PID": pid, "MESSAGE": record_message})

        cases = (
            ([journal_entry()], "matched", True),
            ([journal_entry(pid="4321")], "worker-pid-mismatch", False),
            ([journal_entry(record_invocation=stale_invocation)], "stale-invocation", False),
            ([], "marker-absent", False),
            ([journal_entry(record_message="startup began")], "marker-absent", False),
        )
        for lines, expected, accepted in cases:
            with self.subTest(expected=expected), mock.patch.object(
                    workspace.subprocess, "run", return_value=SimpleNamespace(
                        returncode=0, stdout="\n".join(lines), stderr="")):
                self.assertEqual(workspace._accept_loop_log_result(
                    "test.service", invocation, 1234), (expected, "none"))
            with self.subTest(wrapper=expected), mock.patch.object(
                    workspace.subprocess, "run", return_value=SimpleNamespace(
                        returncode=0, stdout="\n".join(lines), stderr="")):
                self.assertEqual(workspace._accept_loop_log(
                    "test.service", invocation, 1234), accepted)

    def test_unit_property_query_exception_has_fixed_evidence_and_remains_immediate(self):
        owner = SimpleNamespace(pw_name="owner", pw_gid=1000)
        service = SimpleNamespace(pw_uid=901, pw_gid=902)
        with (mock.patch.object(workspace.os, "geteuid", return_value=0),
              mock.patch.object(workspace.pwd, "getpwuid", return_value=owner),
              mock.patch.object(workspace, "_private_service_account", return_value=service),
              mock.patch.object(workspace.os, "getgrouplist", return_value=[1000]),
              mock.patch.object(workspace, "workspace_identity_maps"),
              mock.patch.object(workspace.subprocess, "run",
                                side_effect=subprocess.TimeoutExpired("systemctl", 5))):
            with self.assertRaises(workspace.Refused) as refused:
                workspace.workspace_ready(
                    unit="test.service", service_name="profile-workspace", owner_uid=1000,
                    device=1, inode=2)
        self.assertIn("role=unit predicate=unit-properties state=unavailable", str(refused.exception))
        self.assertIn("errno_class=timeout", str(refused.exception))
        self.assertNotIn("systemctl", str(refused.exception))

    def test_transient_parent_snapshot_error_retries_until_the_existing_success_path(self):
        with tempfile.TemporaryDirectory() as raw:
            layout = native_readiness_fixture(raw)
            parent_cmdline = layout.proc_root / str(layout.parent_pid) / "cmdline"
            real_read_bytes = pathlib.Path.read_bytes
            parent_reads = 0

            def read_parent_with_one_transient_error(path):
                nonlocal parent_reads
                if path == parent_cmdline:
                    parent_reads += 1
                    if parent_reads == 2:
                        raise OSError(errno.EACCES, "synthetic transient access error")
                return real_read_bytes(path)

            patches = self.native_patches(
                layout, members={*layout.worker_pids, layout.parent_pid},
                monotonic=[0.0, 0.1, 0.2],
                journal=("matched", "none"))
            patches.append(mock.patch.object(
                pathlib.Path, "read_bytes", new=read_parent_with_one_transient_error))
            with contextlib.ExitStack() as stack:
                for patcher in patches:
                    stack.enter_context(patcher)
                journal_mock = workspace._accept_loop_log_result
                workspace.workspace_ready(
                    unit="little-mester-vm-profile-012345abcdef-workspace.service",
                    service_name="profile-workspace", owner_uid=1000,
                    device=layout.actual_workspace.stat().st_dev,
                    inode=layout.actual_workspace.stat().st_ino,
                     )
            self.assertGreaterEqual(parent_reads, 4)
            self.assertEqual(journal_mock.call_count, 2)

    def test_persistent_parent_snapshot_error_reports_only_fixed_latest_evidence(self):
        with tempfile.TemporaryDirectory() as raw:
            layout = native_readiness_fixture(raw)
            parent_cmdline = layout.proc_root / str(layout.parent_pid) / "cmdline"
            real_read_bytes = pathlib.Path.read_bytes
            parent_reads = 0

            def fail_parent_snapshot_reads(path):
                nonlocal parent_reads
                if path == parent_cmdline:
                    parent_reads += 1
                    if parent_reads % 2 == 0:
                        raise OSError(errno.EACCES, "synthetic access failure")
                return real_read_bytes(path)

            patches = self.native_patches(
                layout, members={*layout.worker_pids, layout.parent_pid},
                monotonic=[0.0, 0.1, 0.2, 9.0], journal=("matched", "none"))
            patches.append(mock.patch.object(
                pathlib.Path, "read_bytes", new=fail_parent_snapshot_reads))
            with contextlib.ExitStack() as stack:
                for patcher in patches:
                    stack.enter_context(patcher)
                with self.assertRaises(workspace.Refused) as refused:
                    workspace.workspace_ready(
                        unit="little-mester-vm-profile-012345abcdef-workspace.service",
                        service_name="profile-workspace", owner_uid=1000,
                        device=layout.actual_workspace.stat().st_dev,
                        inode=layout.actual_workspace.stat().st_ino,
                         )
            message = str(refused.exception)
            self.assertIn("role=parent predicate=parent-process state=unavailable", message)
            self.assertIn("errno_class=permission", message)
            self.assertGreaterEqual(parent_reads, 4)
            self.assertNotIn(raw, message)

    def test_missing_proc_entry_is_not_classified_as_a_gone_process(self):
        with tempfile.TemporaryDirectory(prefix="workspace-proc-errno-") as raw:
            proc_root = pathlib.Path(raw)
            live_proc = proc_root / "1234"
            live_proc.mkdir()
            (live_proc / "stat").write_text(
                "1234 (virtiofsd) S 1 1 1 0 0 0\n", encoding="ascii")
            missing_entry = OSError(errno.ENOENT, "synthetic missing proc entry")
            missing_process = OSError(errno.ESRCH, "synthetic missing proc task")

            self.assertEqual(
                workspace._workspace_proc_errno_class(live_proc, missing_entry), "other")
            self.assertEqual(
                workspace._workspace_proc_errno_class(proc_root / "5678", missing_process),
                "process-gone")

            (live_proc / "stat").write_text(
                "1234 (virtiofsd) Z 1 1 1 0 0 0\n", encoding="ascii")
            self.assertEqual(
                workspace._workspace_proc_errno_class(live_proc, missing_process),
                "process-gone")

    def test_transient_journal_query_error_retries_until_the_exact_marker_matches(self):
        with tempfile.TemporaryDirectory() as raw:
            layout = native_readiness_fixture(raw)
            journal_queries = 0

            def run_query(argv, **kwargs):
                nonlocal journal_queries
                if argv[0] == "/usr/bin/systemctl":
                    return subprocess.CompletedProcess(argv, 0, layout.properties, "")
                if argv[0] == "/usr/bin/journalctl":
                    journal_queries += 1
                    if journal_queries == 1:
                        raise subprocess.TimeoutExpired(argv, kwargs["timeout"])
                    record = {
                        "_PID": "1234", "_SYSTEMD_INVOCATION_ID": "a" * 32,
                        "MESSAGE": "INFO virtiofsd: Waiting for vhost-user socket connection...",
                    }
                    return subprocess.CompletedProcess(argv, 0, json.dumps(record), "")
                raise AssertionError("unexpected readiness command")

            patches = self.native_patches(
                layout, members={*layout.worker_pids, layout.parent_pid},
                monotonic=[0.0, 0.1, 0.2], journal=[],
                patch_command=False, patch_journal=False)
            patches.append(mock.patch.object(workspace.subprocess, "run",
                                             side_effect=run_query))
            with contextlib.ExitStack() as stack:
                for patcher in patches:
                    stack.enter_context(patcher)
                workspace.workspace_ready(
                    unit="little-mester-vm-profile-012345abcdef-workspace.service",
                    service_name="profile-workspace", owner_uid=1000,
                    device=layout.actual_workspace.stat().st_dev,
                    inode=layout.actual_workspace.stat().st_ino,
                     )
            self.assertEqual(journal_queries, 2)

    def test_final_evidence_tracks_a_disappeared_candidate_not_its_old_failure(self):
        with tempfile.TemporaryDirectory() as raw:
            layout = native_readiness_fixture(raw, wrong_root_pids=(1234,))
            patches = self.native_patches(
                layout, members=[{1234}, set()], monotonic=[0.0, 0.1, 0.2, 9.0],
                journal=("matched", "none"))
            with contextlib.ExitStack() as stack:
                for patcher in patches:
                    stack.enter_context(patcher)
                with self.assertRaises(workspace.Refused) as refused:
                    workspace.workspace_ready(
                        unit="little-mester-vm-profile-012345abcdef-workspace.service",
                        service_name="profile-workspace", owner_uid=1000,
                        device=layout.actual_workspace.stat().st_dev,
                        inode=layout.actual_workspace.stat().st_ino,
                         )
            message = str(refused.exception)
            self.assertIn("role=worker predicate=process-absent state=absent", message)
            self.assertNotIn("predicate=root-identity", message)
            self.assertNotIn(raw, message)

    def test_final_evidence_reports_a_current_ambiguous_scan(self):
        with tempfile.TemporaryDirectory() as raw:
            layout = native_readiness_fixture(
                raw, worker_pids=(1234, 2345, 3456), wrong_root_pids=(1234,))
            patches = self.native_patches(
                layout, members=[{1234}, {2345, 3456, layout.parent_pid}],
                monotonic=[0.0, 0.1, 0.2, 9.0], journal=("matched", "none"))
            with contextlib.ExitStack() as stack:
                for patcher in patches:
                    stack.enter_context(patcher)
                with self.assertRaises(workspace.Refused) as refused:
                    workspace.workspace_ready(
                        unit="little-mester-vm-profile-012345abcdef-workspace.service",
                        service_name="profile-workspace", owner_uid=1000,
                        device=layout.actual_workspace.stat().st_dev,
                        inode=layout.actual_workspace.stat().st_ino,
                         )
            message = str(refused.exception)
            self.assertIn("role=worker predicate=worker-count state=ambiguous", message)
            self.assertNotIn("predicate=root-identity", message)
            self.assertNotIn(raw, message)

    def test_journal_absence_evidence_uses_journal_role(self):
        with tempfile.TemporaryDirectory() as raw:
            layout = native_readiness_fixture(raw)
            patches = self.native_patches(
                layout, members={*layout.worker_pids, layout.parent_pid},
                monotonic=[0.0, 0.1, 9.0], journal=("marker-absent", "none"))
            with contextlib.ExitStack() as stack:
                for patcher in patches:
                    stack.enter_context(patcher)
                with self.assertRaises(workspace.Refused) as refused:
                    workspace.workspace_ready(
                        unit="little-mester-vm-profile-012345abcdef-workspace.service",
                        service_name="profile-workspace", owner_uid=1000,
                        device=layout.actual_workspace.stat().st_dev,
                        inode=layout.actual_workspace.stat().st_ino,
                         )
            self.assertIn(
                "role=journal predicate=journal-pid-invocation state=marker-absent",
                str(refused.exception))

    def test_parent_stat_failure_has_safe_diagnostic_and_keeps_its_original_immediate_behavior(self):
        with tempfile.TemporaryDirectory() as raw:
            layout = native_readiness_fixture(raw, omit_worker_stat=True)
            patches = self.native_patches(
                layout, members={*layout.worker_pids, layout.parent_pid},
                monotonic=[0.0, 0.1], journal=("matched", "none"),
                patch_parent_pid=False)
            with contextlib.ExitStack() as stack:
                for patcher in patches:
                    stack.enter_context(patcher)
                with self.assertRaises(workspace.Refused) as refused:
                    workspace.workspace_ready(
                        unit="little-mester-vm-profile-012345abcdef-workspace.service",
                        service_name="profile-workspace", owner_uid=1000,
                        device=layout.actual_workspace.stat().st_dev,
                        inode=layout.actual_workspace.stat().st_ino,
                         )
            message = str(refused.exception)
            self.assertIn("role=parent predicate=parent-process state=unavailable", message)
            self.assertIn("errno_class=process-gone", message)
            self.assertNotIn(raw, message)

    def test_absent_parent_proc_task_is_reported_as_process_gone(self):
        with tempfile.TemporaryDirectory(prefix="workspace-absent-parent-") as raw:
            layout = native_readiness_fixture(raw, parent_pid=8765)
            parent_proc = layout.proc_root / str(layout.parent_pid)
            shutil.rmtree(parent_proc)
            patches = self.native_patches(
                layout, members=set(layout.worker_pids),
                monotonic=[0.0, 0.1, 9.0], journal=("matched", "none"))
            with contextlib.ExitStack() as stack:
                for patcher in patches:
                    stack.enter_context(patcher)
                with self.assertRaises(workspace.Refused) as refused:
                    workspace._native_workspace_ready(
                        unit="little-mester-vm-profile-012345abcdef-workspace.service",
                        service_name="profile-workspace", owner_uid=1000,
                        device=layout.actual_workspace.stat().st_dev,
                        inode=layout.actual_workspace.stat().st_ino,
                         )
            message = str(refused.exception)
            self.assertIn("role=parent predicate=parent-process state=unavailable", message)
            self.assertIn("errno_class=process-gone", message)
            self.assertNotIn(raw, message)


class WorkspaceAbortedNativeAdapterTests(unittest.TestCase):
    @staticmethod
    def fake_clock():
        current = [0.0]

        def monotonic():
            return current[0]

        def sleep(duration):
            current[0] += duration

        return current, monotonic, sleep

    def test_stopped_intermediate_escalates_only_while_unreaped_and_reaps(self):
        current, monotonic, sleep = self.fake_clock()
        signals = []

        def waitpid(pid, options):
            self.assertEqual((pid, options), (123, workspace.os.WNOHANG))
            if workspace.signal.SIGKILL in signals:
                return pid, 9
            return 0, 0

        def kill(pid, sig):
            self.assertEqual(pid, 123)
            signals.append(sig)

        with (mock.patch.object(workspace.os, "waitpid", side_effect=waitpid) as waits,
              mock.patch.object(workspace.os, "kill", side_effect=kill),
              mock.patch.object(workspace.time, "monotonic", side_effect=monotonic),
              mock.patch.object(workspace.time, "sleep", side_effect=sleep)):
            status = workspace._reap_aborted_native_adapter_child(123)

        self.assertEqual(status, 9)
        self.assertEqual(signals, [workspace.signal.SIGTERM, workspace.signal.SIGKILL])
        self.assertGreaterEqual(waits.call_count, 3)
        self.assertLessEqual(current[0], 0.91)

    def test_persistent_wait_error_fails_closed_without_numeric_signal(self):
        for error, expected_calls in (
                (OSError(errno.EIO, "injected persistent wait error"), 1),
                (InterruptedError(errno.EINTR, "injected persistent interruption"), 64)):
            with self.subTest(error=error):
                waits = mock.Mock(side_effect=error)
                with (mock.patch.object(workspace.os, "waitpid", waits),
                      mock.patch.object(workspace.os, "kill") as kill,
                      mock.patch.object(workspace.time, "monotonic", return_value=0.0)):
                    self.assertIsNone(workspace._reap_aborted_native_adapter_child(123))
                self.assertEqual(waits.call_count, expected_calls)
                waits.assert_called_with(123, workspace.os.WNOHANG)
                kill.assert_not_called()

    def test_echild_wait_error_fails_closed_without_numeric_signal(self):
        error = ChildProcessError(errno.ECHILD, "injected lost child ownership")
        waits = mock.Mock(side_effect=error)
        with (mock.patch.object(workspace.os, "waitpid", waits),
              mock.patch.object(workspace.os, "kill") as kill,
              mock.patch.object(workspace.time, "monotonic", return_value=0.0)):
            self.assertIsNone(workspace._reap_aborted_native_adapter_child(123))

        self.assertEqual(error.errno, errno.ECHILD)
        waits.assert_called_once_with(123, workspace.os.WNOHANG)
        kill.assert_not_called()

    def test_unexpected_nonzero_waitpid_result_fails_closed_without_signal(self):
        waits = mock.Mock(return_value=(124, 0))
        with (mock.patch.object(workspace.os, "waitpid", waits),
              mock.patch.object(workspace.os, "kill") as kill,
              mock.patch.object(workspace.time, "monotonic", return_value=0.0)):
            self.assertIsNone(workspace._reap_aborted_native_adapter_child(123))

        waits.assert_called_once_with(123, workspace.os.WNOHANG)
        kill.assert_not_called()

    def test_wait_error_after_unreaped_observation_fails_closed_without_signal(self):
        current, monotonic, sleep = self.fake_clock()
        waits = mock.Mock(side_effect=[
            (0, 0), OSError(errno.EIO, "injected wait error after observation")])
        with (mock.patch.object(workspace.os, "waitpid", waits),
              mock.patch.object(workspace.os, "kill") as kill,
              mock.patch.object(workspace.time, "monotonic", side_effect=monotonic),
              mock.patch.object(workspace.time, "sleep", side_effect=sleep) as sleeper):
            self.assertIsNone(workspace._reap_aborted_native_adapter_child(123))

        self.assertEqual(waits.call_args_list, [
            mock.call(123, workspace.os.WNOHANG),
            mock.call(123, workspace.os.WNOHANG),
        ])
        sleeper.assert_called_once_with(0.01)
        self.assertEqual(current[0], 0.01)
        kill.assert_not_called()

    def test_unreaped_intermediate_has_a_fixed_bounded_abort_return(self):
        current, monotonic, sleep = self.fake_clock()
        waits = mock.Mock(return_value=(0, 0))
        signals = []

        def kill(pid, sig):
            self.assertEqual(pid, 123)
            signals.append(sig)

        with (mock.patch.object(workspace.os, "waitpid", waits),
              mock.patch.object(workspace.os, "kill", side_effect=kill),
              mock.patch.object(workspace.time, "monotonic", side_effect=monotonic),
              mock.patch.object(workspace.time, "sleep", side_effect=sleep)):
            self.assertIsNone(workspace._reap_aborted_native_adapter_child(123))

        self.assertEqual(signals, [workspace.signal.SIGTERM, workspace.signal.SIGKILL])
        self.assertLessEqual(current[0], 0.91)
        self.assertLessEqual(waits.call_count, 3 * 64)


class WorkspaceBootstrapRecipeOrchestrationTests(unittest.TestCase):
    """Mocked orchestration checks only; these do not prove kernel feasibility."""

    def test_pre_userns_preparation_failure_blocks_parent_map_handshake(self):
        writes = []
        failure = workspace._WorkspaceBootstrapFailure(
            "private mount failure", stage="bind-restricted-proc-view",
            operation="mount", error_number=errno.EPERM)
        with (mock.patch.object(workspace, "_prepare_proc_before_identity_namespace",
                                side_effect=failure),
              mock.patch.object(workspace.os, "setgroups") as setgroups,
              mock.patch.object(workspace, "_unshare_identity_user_namespace") as unshare,
              mock.patch.object(workspace.os, "write",
                                side_effect=lambda fd, data: writes.append((fd, data)) or len(data)),
              mock.patch.object(workspace, "_report_workspace_bootstrap_failure")):
            self.assertFalse(workspace._initialize_identity_namespace_child(41))

        self.assertEqual(writes, [(41, b"X\n")])
        setgroups.assert_not_called()
        unshare.assert_not_called()
        map_child = mock.Mock()
        with (mock.patch.object(workspace, "_pipe_line", return_value=b"X\n"),
              mock.patch.object(workspace, "_write_and_verify_namespace_maps",
                                side_effect=map_child),
              self.assertRaisesRegex(workspace.Refused, "user namespace could not be created")):
            workspace._parent_map_identity_namespace_child(
                42, 123, 1.0, workspace.WorkspaceIdentityMaps("", ""))
        map_child.assert_not_called()

    def test_native_adapter_enters_pinned_root_after_private_root_proc_and_workspace_setup(self):
        class NativeOperations:
            def __init__(self):
                self.events = []

            def create_native_mount_namespace(self):
                self.events.append("private-mount-namespace")

            def create_pre_userns_mount_namespace(self):
                self.events.append("pre-userns-private-mount-namespace")

            def make_mount_tree_private(self):
                self.events.append("private-propagation")

            def verify_native_runtime_root_readonly(self):
                self.events.append("pinned-root-readonly-and-empty-targets")

            def verify_mapped_runtime_root(self):
                self.events.append("mapped-root-proc-and-workspace-checks")

            def bind_restricted_proc_view(self):
                self.events.append("restricted-proc-bind")

            def bind_verified_workspace(self, source, target, *, device, inode):
                self.workspace = (source, target, device, inode)
                self.events.append("assigned-workspace-bind")

            def enter_native_runtime_root(self, *, device, inode):
                self.root_workspace = (device, inode)
                self.events.append("enter-pinned-root")

        operations = NativeOperations()
        workspace._prepare_proc_before_identity_namespace(operations=operations)
        operations.events.append("userns-maps-written-and-verified")
        workspace._prepare_native_runtime_root(
            shared_dir=pathlib.Path("/assigned"), device=8, inode=19,
            operations=operations)

        self.assertEqual(operations.events, [
            "pre-userns-private-mount-namespace", "private-propagation",
            "pinned-root-readonly-and-empty-targets", "restricted-proc-bind",
            "userns-maps-written-and-verified", "private-mount-namespace",
            "private-propagation", "mapped-root-proc-and-workspace-checks",
            "assigned-workspace-bind", "enter-pinned-root",
        ])
        self.assertEqual(operations.workspace,
                         (pathlib.Path("/assigned"), workspace.RUNTIME_WORKSPACE, 8, 19))
        self.assertEqual(operations.root_workspace, (8, 19))
        self.assertNotIn("pivot-root", operations.events)
        self.assertNotIn("mount-fresh-proc", operations.events)

    def test_proc_is_bound_nonrecursively_before_userns_then_mapped_mountns_is_new(self):
        operations = workspace.BootstrapOperations()
        events = []

        def syscall(*args, **kwargs):
            events.append(("syscall", args, kwargs))

        def mount(*args, **kwargs):
            events.append(("mount", args, kwargs))

        def verify_proc():
            events.append(("verify-proc-root-only",))

        with (mock.patch.object(workspace, "_syscall", side_effect=syscall),
              mock.patch.object(workspace, "_mount", side_effect=mount),
              mock.patch.object(workspace, "_verify_restricted_proc_view_bind",
                                side_effect=verify_proc),
              mock.patch.object(operations, "verify_native_runtime_root_readonly",
                                side_effect=lambda: events.append(("verify-initial-root",))),
              mock.patch.object(operations, "verify_mapped_runtime_root",
                                side_effect=lambda: events.append(("verify-mapped-root",))),
              mock.patch.object(operations, "bind_verified_workspace",
                                side_effect=lambda *_args, **_kwargs:
                                events.append(("bind-workspace",))),
              mock.patch.object(operations, "enter_native_runtime_root",
                                side_effect=lambda **_kwargs: events.append(("chroot",))),
              mock.patch.object(workspace, "_unshare_identity_user_namespace",
                                side_effect=lambda: events.append(("userns-boundary",)))):
            workspace._prepare_proc_before_identity_namespace(operations=operations)
            workspace._unshare_identity_user_namespace()
            workspace._prepare_native_runtime_root(
                shared_dir=pathlib.Path("/assigned"), device=8, inode=19,
                operations=operations)

        self.assertEqual(events, [
            ("syscall", ("unshare", 0x00020000), {
                "bootstrap_step": "unshare-pre-userns-mount-namespace",
                "operation": "unshare(CLONE_NEWNS)"}),
            ("mount", (None, pathlib.Path("/"), None, 16384 | 262144), {
                "bootstrap_step": "make-mount-tree-private"}),
            ("verify-initial-root",),
            ("mount", ("/proc", workspace.RUNTIME_PROC, None, 4096), {
                "bootstrap_step": "bind-restricted-proc-view"}),
            ("verify-proc-root-only",),
            ("userns-boundary",),
            ("syscall", ("unshare", 0x00020000), {
                "bootstrap_step": "unshare-native-mount-namespace",
                "operation": "unshare(CLONE_NEWNS)"}),
            ("mount", (None, pathlib.Path("/"), None, 16384 | 262144), {
                "bootstrap_step": "make-mount-tree-private"}),
            ("verify-mapped-root",),
            ("bind-workspace",),
            ("chroot",),
        ])

    def test_systemd_pinned_runtime_root_is_verified_readonly_without_custom_mount(self):
        directory = SimpleNamespace(st_mode=stat.S_IFDIR | 0o555)
        events = []
        operations = workspace.BootstrapOperations()
        with (mock.patch.object(workspace.os, "lstat", return_value=directory),
              mock.patch.object(workspace.os, "listdir", return_value=[]),
              mock.patch.object(workspace, "_mount",
                                side_effect=lambda *args, **kwargs: events.append((args, kwargs))),
              mock.patch.object(workspace.os, "statvfs",
                                return_value=SimpleNamespace(f_flag=os.ST_RDONLY)) as statvfs):
            operations.verify_native_runtime_root_readonly()

        self.assertEqual(events, [])
        statvfs.assert_called_once_with(workspace.RUNTIME_ROOT)

    def test_systemd_pinned_runtime_root_refuses_a_writable_mount(self):
        directory = SimpleNamespace(st_mode=stat.S_IFDIR | 0o555)
        events = []
        operations = workspace.BootstrapOperations()
        with (mock.patch.object(workspace.os, "lstat", return_value=directory),
              mock.patch.object(workspace.os, "listdir", return_value=[]),
              mock.patch.object(workspace, "_mount",
                                side_effect=lambda *args, **kwargs: events.append((args, kwargs))),
              mock.patch.object(workspace.os, "statvfs",
                                return_value=SimpleNamespace(f_flag=0))):
            with self.assertRaisesRegex(workspace._WorkspaceBootstrapFailure,
                                        "pinned runtime root is not read-only"):
                operations.verify_native_runtime_root_readonly()

        self.assertEqual(events, [])

    def test_mapped_mount_namespace_rechecks_readonly_root_proc_identity_and_workspace_target(self):
        directory = SimpleNamespace(st_mode=stat.S_IFDIR | 0o555)
        with (mock.patch.object(workspace.os, "statvfs",
                                return_value=SimpleNamespace(f_flag=os.ST_RDONLY)) as statvfs,
              mock.patch.object(workspace, "_verify_restricted_proc_view_bind") as verify_proc,
              mock.patch.object(workspace.os, "lstat", return_value=directory) as lstat,
              mock.patch.object(workspace.os, "listdir", return_value=[]) as listdir):
            workspace.BootstrapOperations().verify_mapped_runtime_root()

        statvfs.assert_called_once_with(workspace.RUNTIME_ROOT)
        verify_proc.assert_called_once_with()
        lstat.assert_called_once_with(workspace.RUNTIME_WORKSPACE)
        listdir.assert_called_once_with(workspace.RUNTIME_WORKSPACE)

    def test_mapped_mount_namespace_fails_closed_on_writable_root_or_invalid_proc_bind(self):
        operations = workspace.BootstrapOperations()
        with (mock.patch.object(workspace.os, "statvfs",
                                return_value=SimpleNamespace(f_flag=0)),
              mock.patch.object(workspace, "_verify_restricted_proc_view_bind") as verify_proc):
            with self.assertRaisesRegex(workspace._WorkspaceBootstrapFailure,
                                        "pinned runtime root is not read-only"):
                operations.verify_mapped_runtime_root()
        verify_proc.assert_not_called()

        with (mock.patch.object(workspace.os, "statvfs",
                                return_value=SimpleNamespace(f_flag=os.ST_RDONLY)),
              mock.patch.object(workspace, "_verify_restricted_proc_view_bind",
                                side_effect=workspace.Refused("private proc mismatch"))):
            with self.assertRaises(workspace._WorkspaceBootstrapFailure) as caught:
                operations.verify_mapped_runtime_root()
        self.assertEqual((caught.exception.stage, caught.exception.operation),
                         ("verify-restricted-proc-view", "verify"))

    def test_runtime_root_mount_target_failures_have_fixed_substages_and_errno(self):
        cases = (
            (workspace.RUNTIME_PROC, "verify-runtime-proc-target"),
            (workspace.RUNTIME_WORKSPACE, "verify-runtime-workspace-target"),
        )
        for target, expected_stage in cases:
            directory = SimpleNamespace(st_mode=stat.S_IFDIR | 0o555)

            def lstat(path):
                if path == target:
                    raise OSError(errno.EACCES, "private path")
                return directory

            with self.subTest(stage=expected_stage), \
                    mock.patch.object(workspace.os, "lstat", side_effect=lstat), \
                    mock.patch.object(workspace.os, "listdir", return_value=[]):
                with self.assertRaises(workspace._WorkspaceBootstrapFailure) as caught:
                    workspace.BootstrapOperations().verify_native_runtime_root_readonly()
            self.assertEqual(caught.exception.stage, expected_stage)
            self.assertEqual(caught.exception.operation, "verify")
            self.assertEqual(caught.exception.failure_errno, errno.EACCES)

            output = io.StringIO()
            with contextlib.redirect_stderr(output):
                workspace._report_workspace_bootstrap_failure(caught.exception)
            records = workspace_diagnostics(output.getvalue())
            self.assertEqual(len(records), 1)
            self.assertEqual(records[0]["stage"], expected_stage)
            self.assertEqual(records[0]["errno"], errno.EACCES)
            self.assertNotIn(str(target), output.getvalue())

    def test_runtime_root_readonly_check_has_fixed_substage_and_errno(self):
        directory = SimpleNamespace(st_mode=stat.S_IFDIR | 0o555)
        with (mock.patch.object(workspace.os, "lstat", return_value=directory),
              mock.patch.object(workspace.os, "listdir", return_value=[]),
              mock.patch.object(workspace, "_mount"),
              mock.patch.object(workspace.os, "statvfs",
                                side_effect=OSError(errno.EIO, "private mount"))):
            with self.assertRaises(workspace._WorkspaceBootstrapFailure) as caught:
                workspace.BootstrapOperations().verify_native_runtime_root_readonly()

        self.assertEqual(caught.exception.stage, "verify-runtime-root-readonly")
        self.assertEqual(caught.exception.failure_errno, errno.EIO)

    def test_entering_runtime_root_chroots_before_root_relative_identity_checks(self):
        root = SimpleNamespace(st_dev=1, st_ino=2)
        assigned = SimpleNamespace(st_dev=8, st_ino=19)
        observed = []

        def fake_stat(path, *args, **kwargs):
            rendered = str(path)
            observed.append(rendered)
            if rendered in (str(workspace.RUNTIME_ROOT), "/"):
                return root
            if rendered == "/workspace":
                return assigned
            if rendered in ("/proc/self/fd", "/proc/self/mountinfo"):
                return SimpleNamespace(st_dev=2, st_ino=3)
            raise AssertionError(f"unexpected stat path: {rendered}")

        with (mock.patch.object(workspace.os, "stat", side_effect=fake_stat),
              mock.patch.object(workspace, "_syscall") as syscall):
            workspace.BootstrapOperations().enter_native_runtime_root(device=8, inode=19)

        self.assertEqual(syscall.call_args_list, [
            mock.call("chroot", os.fsencode(workspace.RUNTIME_ROOT),
                      bootstrap_step="enter-pinned-runtime-root", operation="chroot"),
            mock.call("chdir", b"/", bootstrap_step="runtime-root-chdir", operation="chdir"),
        ])
        self.assertEqual(observed, [
            str(workspace.RUNTIME_ROOT), "/", "/workspace",
            "/proc/self/fd", "/proc/self/mountinfo",
        ])

    def test_entered_runtime_root_path_and_identity_checks_are_distinct(self):
        root = SimpleNamespace(st_dev=1, st_ino=2)
        assigned = SimpleNamespace(st_dev=8, st_ino=19)
        cases = (
            ("/proc/self/mountinfo", "verify-entered-proc-mountinfo", errno.EACCES),
            ("/", "verify-entered-root-identity", None),
            ("/workspace", "verify-entered-workspace-identity", None),
        )
        for failing_path, expected_stage, expected_errno in cases:
            def fake_stat(path, *args, **kwargs):
                rendered = str(path)
                if rendered == str(workspace.RUNTIME_ROOT):
                    return root
                if rendered == failing_path and expected_errno is not None:
                    raise OSError(expected_errno, "private path")
                if rendered == "/":
                    return root if expected_stage != "verify-entered-root-identity" else assigned
                if rendered == "/workspace":
                    return assigned if expected_stage != "verify-entered-workspace-identity" else root
                if rendered in ("/proc/self/fd", "/proc/self/mountinfo"):
                    return SimpleNamespace(st_dev=2, st_ino=3)
                raise AssertionError(f"unexpected stat path: {rendered}")

            with self.subTest(stage=expected_stage), \
                    mock.patch.object(workspace.os, "stat", side_effect=fake_stat), \
                    mock.patch.object(workspace, "_syscall"):
                with self.assertRaises(workspace._WorkspaceBootstrapFailure) as caught:
                    workspace.BootstrapOperations().enter_native_runtime_root(
                        device=8, inode=19)
            self.assertEqual(caught.exception.stage, expected_stage)
            self.assertEqual(caught.exception.failure_errno, expected_errno)

    def test_native_launch_prepares_root_then_execs_only_root_relative_daemon(self):
        events = []

        def prepare(**kwargs):
            events.append(("prepare", kwargs))

        def set_inheritable(fd, value):
            events.append(("inheritable", fd, value))

        def close_except(keep):
            events.append(("close-except", keep))

        def execve(path, argv, environment):
            events.append(("exec", path, argv, environment))

        with (mock.patch.object(workspace, "_prepare_native_runtime_root", side_effect=prepare),
              mock.patch.object(workspace.os, "set_inheritable", side_effect=set_inheritable),
              mock.patch.object(workspace.os, "get_inheritable", return_value=True),
              mock.patch.object(workspace.os, "fstat",
                                return_value=SimpleNamespace(st_dev=7, st_ino=11)),
              mock.patch.object(workspace, "_close_except", side_effect=close_except),
              mock.patch.object(workspace.os, "execve", side_effect=execve)):
            workspace._exec_native_virtiofsd(
                shared_dir=pathlib.Path("/assigned"), device=8, inode=19,
                lock_fds=(3, 4), exec_fd=5, listener_identity=(7, 11))

        self.assertEqual([event[0] for event in events], [
            "prepare", "inheritable", "inheritable", "close-except", "exec"])
        self.assertEqual(events[0][1], {
            "shared_dir": pathlib.Path("/assigned"), "device": 8, "inode": 19})
        self.assertEqual(events[3][1], {0, 1, 2, workspace.LISTENER_FD, 3, 4, 5})
        self.assertEqual(events[4][1], "/usr/bin/virtiofsd")
        self.assertEqual(events[4][2], workspace.build_virtiofsd_argv())
        self.assertEqual(events[4][3], {"PATH": "/usr/bin", "LANG": "C", "LC_ALL": "C"})
        self.assertFalse(hasattr(workspace, "VIRTIOFSD_CANDIDATES"))

    def test_child_pre_exec_refuses_changed_or_noninheritable_listener(self):
        for actual_identity, inheritable in (((7, 12), True), ((7, 11), False)):
            with self.subTest(identity=actual_identity, inheritable=inheritable):
                execve = mock.Mock()
                with (mock.patch.object(workspace, "_prepare_native_runtime_root"),
                      mock.patch.object(workspace.os, "set_inheritable"),
                      mock.patch.object(workspace, "_close_except"),
                      mock.patch.object(workspace.os, "fstat", return_value=SimpleNamespace(
                          st_dev=actual_identity[0], st_ino=actual_identity[1])),
                      mock.patch.object(workspace.os, "get_inheritable",
                                        return_value=inheritable),
                      mock.patch.object(workspace.os, "execve", execve)):
                    with self.assertRaisesRegex(
                            workspace.Refused, "listener descriptor changed before exec"):
                        workspace._exec_native_virtiofsd(
                            shared_dir=pathlib.Path("/assigned"), device=8, inode=19,
                            lock_fds=(3,), exec_fd=5, listener_identity=(7, 11))
                execve.assert_not_called()

    def test_prepared_proc_bind_keeps_root_identity_without_inheriting_masks(self):
        target = workspace.RUNTIME_PROC
        common = {
            "mount_options": frozenset(("rw", "nosuid", "nodev", "noexec")),
            "filesystem": "proc", "source": "proc",
            "super_options": frozenset(("rw", "relatime")),
            "device": "0:42",
        }
        rows = [
            workspace.ProcMountEvidence("1", "/", "/proc", **common),
            workspace.ProcMountEvidence("2", "/sys", "/proc/sys",
                                        mount_options=frozenset(("ro", "nosuid", "nodev", "noexec")),
                                        filesystem="proc", source="proc",
                                        super_options=frozenset(("rw", "relatime")), device="0:42"),
            workspace.ProcMountEvidence("3", "/", str(target), **common),
        ]
        with mock.patch.object(workspace, "_proc_mount_records", return_value=rows):
            workspace._verify_restricted_proc_view_bind()

        # The source may keep systemd's child masks; only the prepared target
        # must contain the one matching proc root mount.
        with mock.patch.object(workspace, "_proc_mount_records", return_value=rows + [
                workspace.ProcMountEvidence("4", "/sys", str(target / "sys"),
                                            mount_options=frozenset(("ro", "nosuid", "nodev", "noexec")),
                                            filesystem="proc", source="proc",
                                            super_options=frozenset(("rw", "relatime")),
                                            device="0:42")]), \
                self.assertRaisesRegex(workspace.Refused, "missing or ambiguous"):
            workspace._verify_restricted_proc_view_bind()

        for changed in (
                workspace.ProcMountEvidence("5", "/", str(target), **(common | {"device": "0:43"})),
                workspace.ProcMountEvidence("5", "/", str(target), **(common | {
                    "mount_options": frozenset(("ro", "nosuid", "nodev", "noexec"))})),
                workspace.ProcMountEvidence("5", "/sys", str(target), **common),
                workspace.ProcMountEvidence("5", "/", str(target), optional_fields=frozenset(("shared:8",)),
                                            **common),
        ):
            with self.subTest(target=changed), \
                    mock.patch.object(workspace, "_proc_mount_records", return_value=[
                        rows[0], rows[1], changed]), \
                    self.assertRaises(workspace.Refused):
                workspace._verify_restricted_proc_view_bind()

class WorkspaceBootstrapChildTests(unittest.TestCase):
    @staticmethod
    def snapshot(proc_overrides=None, *, namespace_targets=None):
        proc_files = {
            "/proc/self/status": b"NoNewPrivs:\t1\nSeccomp:\t2\n",
            "/proc/self/uid_map": b"0 901 1\n1000 1200 1\n",
            "/proc/self/gid_map": b"0 902 1\n1000 1200 1\n",
            "/proc/self/setgroups": b"allow\n",
            "/proc/self/attr/current": b"unconfined\n",
            "/proc/self/mountinfo": b"1 0 0:1 / / rw - rootfs rootfs rw\n",
        }
        proc_files.update(proc_overrides or {})
        namespaces = namespace_targets or {
            name: f"{name}:[{index}]" for index, name in enumerate(
                ("user", "mnt", "pid", "net"), 100)}

        def open_proc(path, *_args, **_kwargs):
            value = proc_files[str(path)]
            if isinstance(value, BaseException):
                raise value
            return io.BytesIO(value if isinstance(value, bytes) else value.encode("ascii"))

        with (mock.patch.object(pathlib.Path, "open", autospec=True, side_effect=open_proc),
              mock.patch.object(workspace.os, "readlink",
                                side_effect=lambda path: namespaces[path.name])):
            return workspace._bootstrap_failure_state()

    def test_failed_fixed_syscall_names_the_stage_and_errno(self):
        libc = SimpleNamespace(mount=mock.Mock(return_value=-1))
        with (mock.patch.object(workspace.ctypes, "CDLL", return_value=libc),
              mock.patch.object(workspace.ctypes, "get_errno", return_value=errno.EPERM)):
            with self.assertRaisesRegex(
                    workspace.Refused,
                    r"stage=bind-assigned-workspace syscall=mount failed errno=1 \(EPERM\)"):
                workspace._syscall("mount", bootstrap_step="bind-assigned-workspace")

    def test_child_failure_snapshot_is_bounded_and_redacts_mount_sources(self):
        mountinfo = (
            "1 0 0:1 / / rw,relatime - rootfs rootfs rw\n"
            "2 1 8:1 / /workspace rw,nosuid - ext4 /private/host/workspace rw\n"
            f"3 1 0:42 / {workspace.RUNTIME_ROOT}/proc ro,nosuid,nodev,noexec "
            "- proc proc rw\n")
        proc_files = {
            "/proc/self/status": (
                "Uid:\t0 0 0 0\nGid:\t902 902 902 902\nNSpid:\t234 1\n"
                "CapEff:\t00000000a00425fb\nCapPrm:\t00000000a00425fb\n"
                "CapBnd:\t00000000a00425fb\nCapInh:\t0000000000000000\n"
                "CapAmb:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\n"),
            "/proc/self/uid_map": "0 901 1\n1000 1200 1\n",
            "/proc/self/gid_map": "0 902 1\n1000 1200 1\n1001 27 1\n",
            "/proc/self/setgroups": "allow\n",
            "/proc/self/attr/current": "unconfined (enforce)\n",
            "/proc/self/mountinfo": mountinfo,
        }

        def open_proc(path, *_args, **_kwargs):
            return io.BytesIO(proc_files[str(path)].encode("ascii"))

        namespaces = {name: f"{name}:[{index}]" for index, name in enumerate(
            ("user", "mnt", "pid", "net"), 100)}
        with (mock.patch.object(pathlib.Path, "open", autospec=True, side_effect=open_proc),
              mock.patch.object(workspace.os, "readlink",
                                side_effect=lambda path: namespaces[path.name])):
            state = workspace._bootstrap_failure_state()

        rendered = json.dumps(state, sort_keys=True)
        self.assertLess(len(rendered.encode("ascii")), workspace.BOOTSTRAP_DIAGNOSTIC_LIMIT)
        self.assertEqual(state["namespaces"], {
            "user": "100", "mnt": "101", "pid": "102", "net": "103"})
        self.assertEqual(state["uid_map"], ["0 901 1", "1000 1200 1"])
        self.assertEqual(state["gid_map"], ["0 902 1", "1000 1200 1", "1001 27 1"])
        self.assertEqual(state["status"]["NoNewPrivs"], "1")
        self.assertEqual(state["status"]["Seccomp"], "2")
        self.assertEqual(state["security_label"], "unconfined")
        self.assertIn("assigned_workspace", state["mounts"])
        self.assertNotIn("/private/host/workspace", rendered)

    def test_only_readonly_proc_mount_failure_emits_supplemental_state(self):
        state = self.snapshot({
            "/proc/self/status": "NSpid:\t234 1\nNoNewPrivs:\t1\nSeccomp:\t2\n",
            "/proc/self/mountinfo": (
                "1 0 0:1 / / rw - rootfs rootfs rw\n"
                "2 1 8:1 / /workspace rw - ext4 /private/host/workspace rw\n"),
        })
        failure = workspace._WorkspaceBootstrapFailure(
            "private exception text", stage="mount-readonly-procfs",
            operation="mount", error_number=errno.EPERM)
        output = io.StringIO()
        with (contextlib.redirect_stderr(output),
              mock.patch.object(workspace, "_bootstrap_failure_state", return_value=state)):
            workspace._report_workspace_bootstrap_failure(failure)

        rendered = output.getvalue()
        records = workspace_diagnostics(rendered)
        self.assertEqual(len(records), 1)
        self.assertEqual((records[0]["stage"], records[0]["syscall"],
                          records[0]["errno"]), ("mount-readonly-procfs", "mount", errno.EPERM))
        self.assertIn("child_state", records[0])
        self.assertNotIn("NSpid", rendered)
        self.assertNotIn("234", rendered)
        self.assertNotIn("/private/host/workspace", rendered)
        self.assertNotIn("private exception text", rendered)

    def test_supplemental_state_failure_keeps_original_mount_eperm_record(self):
        failure = workspace._WorkspaceBootstrapFailure(
            "private exception text", stage="mount-readonly-procfs",
            operation="mount", error_number=errno.EPERM)
        oversized = {"diagnostics": "x" * (workspace.BOOTSTRAP_DIAGNOSTIC_LIMIT + 1)}
        for label, result in (
                ("unavailable", None),
                ("raising", RuntimeError("/private/supplemental/error")),
                ("base-exception", KeyboardInterrupt("/private/supplemental/interrupted")),
                ("oversized", oversized)):
            with self.subTest(supplement=label):
                output = io.StringIO()
                with (contextlib.redirect_stderr(output),
                      mock.patch.object(workspace, "_bootstrap_failure_state",
                                        side_effect=result if isinstance(result, BaseException)
                                        else None, return_value=result)):
                    workspace._report_workspace_bootstrap_failure(failure)

                rendered = output.getvalue()
                self.assertEqual(workspace_diagnostics(rendered), [{
                    "kind": "bootstrap", "stage": "mount-readonly-procfs",
                    "syscall": "mount", "errno": errno.EPERM, "error": "EPERM",
                }])
                self.assertNotIn("child_state", rendered)
                self.assertNotIn("/private/supplemental/error", rendered)
                self.assertLessEqual(
                    len(rendered.strip().encode("ascii")),
                    workspace.WORKSPACE_DIAGNOSTIC_MAX_BYTES)

    def test_current_diagnostic_child_state_schema_and_bounds_are_strict(self):
        state = {"diagnostics": "unavailable"}
        valid = workspace.encode_workspace_diagnostic(
            "bootstrap", "mount-readonly-procfs", errno.EPERM, child_state=state)
        decoded, recognized = workspace.decode_workspace_diagnostic(valid)
        self.assertTrue(recognized)
        self.assertEqual(decoded["child_state"], state)
        self.assertLessEqual(
            len(valid.encode("ascii")), workspace.WORKSPACE_DIAGNOSTIC_MAX_BYTES)

        state_prefix = '{"diagnostics":"'
        state_suffix = '"}'
        exact_state = {"diagnostics": "x" * (
            workspace.BOOTSTRAP_DIAGNOSTIC_LIMIT - len(state_prefix) - len(state_suffix))}
        self.assertEqual(len(json.dumps(
            exact_state, separators=(",", ":"), ensure_ascii=True).encode("ascii")),
            workspace.BOOTSTRAP_DIAGNOSTIC_LIMIT)
        exact = workspace.encode_workspace_diagnostic(
            "bootstrap", "mount-readonly-procfs", errno.EPERM, child_state=exact_state)
        self.assertLessEqual(len(exact.encode("ascii")), workspace.WORKSPACE_DIAGNOSTIC_MAX_BYTES)
        with self.assertRaises(ValueError):
            workspace.encode_workspace_diagnostic(
                "bootstrap", "mount-readonly-procfs", errno.EPERM,
                child_state={"diagnostics": "x" * (
                    workspace.BOOTSTRAP_DIAGNOSTIC_LIMIT - len(state_prefix)
                    - len(state_suffix) + 1)})

        adapter = workspace.encode_workspace_diagnostic(
            "adapter-verification", "uid-map")
        self.assertEqual(workspace.decode_workspace_diagnostic(adapter), ({
            "kind": "adapter-verification", "stage": "uid-map",
            "errno": None, "error": "none",
        }, True))
        argv_difference = {
            "index": 1, "expected_count": 3, "observed_count": 3,
            "expected": "--fd", "observed": "--socket-path",
            "observed_truncated": False,
        }
        argv_record = workspace.encode_workspace_diagnostic(
            "adapter-verification", "argv", argv_difference=argv_difference)
        self.assertEqual(workspace.decode_workspace_diagnostic(argv_record), ({
            "kind": "adapter-verification", "stage": "argv",
            "errno": None, "error": "none", "argv_difference": argv_difference,
        }, True))
        self.assertTrue(workspace.workspace_diagnostic_is_primary(
            {"kind": "adapter-verification", "stage": "uid-map"}))
        unavailable = workspace.encode_workspace_diagnostic(
            "adapter-verification", "read-status", errno.EACCES)
        decoded, recognized = workspace.decode_workspace_diagnostic(unavailable)
        self.assertTrue(recognized)
        self.assertEqual((decoded["stage"], decoded["errno"], decoded["error"]),
                         ("read-status", errno.EACCES, "EACCES"))

        for raw in (
                {"version": workspace.WORKSPACE_DIAGNOSTIC_VERSION, "kind": "bootstrap",
                 "stage": "unshare-user-namespace", "errno": errno.EPERM,
                 "error": "EPERM", "syscall": "unshare(CLONE_NEWUSER)",
                 "child_state": state},
                {"version": workspace.WORKSPACE_DIAGNOSTIC_VERSION, "kind": "bootstrap",
                 "stage": "mount-readonly-procfs", "errno": errno.EPERM,
                 "error": "EPERM", "syscall": "mount", "child_state": []},
                {"version": workspace.WORKSPACE_DIAGNOSTIC_VERSION, "kind": "bootstrap",
                 "stage": "mount-readonly-procfs", "errno": errno.EPERM,
                 "error": "EPERM", "syscall": "mount", "extra": True},
                {"version": workspace.WORKSPACE_DIAGNOSTIC_VERSION,
                 "kind": "adapter-verification", "stage": "private-path",
                 "errno": None, "error": "none"},
                {"version": workspace.WORKSPACE_DIAGNOSTIC_VERSION,
                 "kind": "adapter-verification", "stage": "uid-map",
                 "errno": errno.EPERM, "error": "EPERM", "extra": "sensitive"},
                {"version": workspace.WORKSPACE_DIAGNOSTIC_VERSION,
                 "kind": "adapter-verification", "stage": "argv",
                 "errno": None, "error": "none",
                 "argv_difference": {**argv_difference, "index": -1}},
                {"version": workspace.WORKSPACE_DIAGNOSTIC_VERSION,
                 "kind": "adapter-verification", "stage": "argv",
                 "errno": None, "error": "none",
                 "argv_difference": {**argv_difference, "index": 2,
                                     "expected_count": 1, "observed_count": 3,
                                     "expected": None, "observed": "extra"}},
                {"version": workspace.WORKSPACE_DIAGNOSTIC_VERSION,
                 "kind": "adapter-verification", "stage": "argv",
                 "errno": None, "error": "none",
                 "argv_difference": {**argv_difference, "observed": "x",
                                     "observed_truncated": True}},
                {"version": workspace.WORKSPACE_DIAGNOSTIC_VERSION,
                 "kind": "adapter-verification", "stage": "uid-map",
                 "errno": None, "error": "none",
                 "argv_difference": argv_difference},
        ):
            message = workspace.WORKSPACE_DIAGNOSTIC_PREFIX + json.dumps(
                raw, separators=(",", ":"), ensure_ascii=True)
            self.assertEqual(workspace.decode_workspace_diagnostic(message), (None, True))

        over_record = workspace.WORKSPACE_DIAGNOSTIC_PREFIX + " " * (
            workspace.WORKSPACE_DIAGNOSTIC_MAX_BYTES)
        self.assertEqual(workspace.decode_workspace_diagnostic(over_record), (None, True))

    def test_legacy_bootstrap_diagnostic_still_decodes_with_pid_redacted(self):
        legacy_state = {"status": {"NSpid": "234 1", "NoNewPrivs": "1"}}
        message = (
            "workspace namespace child refused: workspace bootstrap "
            "stage=mount-readonly-procfs syscall=mount failed errno=1 (EPERM); "
            "child_state=" + json.dumps(legacy_state, separators=(",", ":")))
        decoded, recognized = workspace.decode_workspace_diagnostic(message)
        self.assertTrue(recognized)
        self.assertEqual(decoded["child_state"], {"status": {"NoNewPrivs": "1"}})

    def test_uid_and_gid_map_whitespace_is_normalized_before_validation(self):
        state = self.snapshot({
            "/proc/self/uid_map": b"  0\t901    1  \n 1000  1200\t1\n",
            "/proc/self/gid_map": b" 0   902 1\n1000\t1200  1 \n 1001 27\t1\n",
        })

        self.assertEqual(state["uid_map"], ["0 901 1", "1000 1200 1"])
        self.assertEqual(state["gid_map"], ["0 902 1", "1000 1200 1", "1001 27 1"])

    def test_unknown_mount_filesystem_is_normalized_without_disclosure(self):
        state = self.snapshot({
            "/proc/self/mountinfo": (
                "1 0 0:1 / / rw,relatime - rootfs rootfs rw\n"
                "2 1 8:1 / /workspace rw,nosuid - private-command "
                "/private/host/workspace rw\n")})

        assigned = state["mounts"]["assigned_workspace"][0]
        self.assertEqual(assigned["filesystem"], "unknown")
        self.assertNotIn("private-command", json.dumps(state, sort_keys=True))

    def test_proc_mount_tree_retains_bounded_topology_and_redacts_mount_strings(self):
        mountinfo = (
            "1 0 0:1 / / rw,relatime - rootfs rootfs rw\n"
            "10 1 0:42 / /proc rw,nosuid,nodev,noexec - proc proc rw,nosuid,nodev,noexec\n"
            "11 10 0:42 /sys /proc/sys ro,nosuid,nodev,noexec - proc /proc/sys rw\n"
            "12 11 0:42 / /proc/sysrq-trigger rw,nosuid,nodev,noexec "
            "- proc proc rw\n"
            "13 10 0:42 /private/root /proc/private-descendant rw "
            "- private-fs /private/source rw,secret=/private/option\n")
        proc_files = {
            "/proc/self/status": "NoNewPrivs:\t1\nSeccomp:\t2\n",
            "/proc/self/uid_map": "0 901 1\n",
            "/proc/self/gid_map": "0 902 1\n",
            "/proc/self/setgroups": "allow\n",
            "/proc/self/attr/current": "unconfined\n",
            "/proc/self/mountinfo": mountinfo,
        }
        namespaces = {name: f"{name}:[{index}]" for index, name in enumerate(
            ("user", "mnt", "pid", "net"), 100)}

        def open_proc(path, *_args, **_kwargs):
            return io.BytesIO(proc_files[str(path)].encode("ascii"))

        with (mock.patch.object(pathlib.Path, "open", autospec=True, side_effect=open_proc),
              mock.patch.object(workspace.os, "readlink",
                                side_effect=lambda path: namespaces[path.name]),
              mock.patch.object(workspace.os, "uname",
                                return_value=SimpleNamespace(release="6.8.0-test+1"))):
            state = workspace._bootstrap_failure_state()

        self.assertEqual(state["kernel_release"], {
            "state": "available", "value": "6.8.0-test+1"})
        tree = state["proc_mount_tree"]
        self.assertEqual(tree["state"], "available")
        self.assertTrue(tree["selection_complete"])
        self.assertEqual(tree["matched_entries"], 4)
        self.assertEqual(tree["omitted_entries"], 0)
        entries = {entry["location"]: entry for entry in tree["entries"]}
        self.assertEqual(entries["proc-root"]["parent_mount_id"], "1")
        self.assertEqual(entries["proc-sys"]["parent_mount_id"], "10")
        self.assertTrue(entries["proc-sys"]["read_only"])
        self.assertFalse(entries["proc-sys"]["super_read_only"])
        self.assertFalse(entries["proc-sys"]["root_is_slash"])
        self.assertEqual(entries["other-proc-descendant"]["filesystem"], "unknown")
        self.assertEqual(set(entries["proc-root"]), {
            "mount_id", "parent_mount_id", "device", "location", "filesystem",
            "root_is_slash", "read_only", "nosuid", "nodev", "noexec",
            "super_read_only", "propagation",
        })
        rendered = json.dumps(state, sort_keys=True)
        for private_value in ("/private/root", "/private/source", "/private/option",
                              "private-descendant", "private-fs", "secret="):
            self.assertNotIn(private_value, rendered)

    def test_proc_mount_tree_classifies_unavailable_malformed_and_over_limit_input(self):
        for text, error, reason in (
                (None, "EACCES", "read-failed"),
                (None, "OVERSIZED", "oversized"),
                ("not mountinfo", None, "malformed"),
                ("", None, "malformed")):
            with self.subTest(reason=reason):
                self.assertEqual(workspace._bootstrap_proc_mount_tree(text, error), {
                    "state": "unavailable", "reason": reason})

        rows = ["1 0 0:1 / / rw - rootfs rootfs rw"]
        rows.extend(
            f"{index} 1 0:42 / /proc/tree-{index} ro,nosuid,nodev,noexec "
            f"- proc proc rw" for index in range(2, 16))
        rows.extend((
            "20 1 0:42 /sys /proc/sys ro,nosuid,nodev,noexec - proc proc rw",
            "21 1 0:42 / /proc rw,nosuid,nodev,noexec - proc proc rw",
        ))
        tree = workspace._bootstrap_proc_mount_tree("\n".join(rows), None)
        self.assertEqual(tree["state"], "available")
        self.assertEqual(tree["matched_entries"], 16)
        self.assertEqual(tree["matched_entries"],
                         len(tree["entries"]) + tree["omitted_entries"])
        self.assertLessEqual(len(tree["entries"]), workspace.BOOTSTRAP_PROC_TREE_ENTRIES)
        self.assertFalse(tree["selection_complete"])
        self.assertLessEqual(
            len(json.dumps(tree, separators=(",", ":")).encode("ascii")),
            workspace.BOOTSTRAP_PROC_TREE_LIMIT)
        self.assertEqual(tree["entries"][0]["location"], "proc-root")
        self.assertEqual(tree["entries"][1]["location"], "proc-sys")

    def test_unrelated_opaque_mount_fields_do_not_suppress_proc_tree_evidence(self):
        mountinfo = (
            "1 0 0:1 / / rw - rootfs rootfs rw\n"
            "2 1 8:1 / /mnt rw,owner=private-option-\ufffd - ext4 - rw\n"
            "3 1 0:42 / /proc rw - proc proc rw\n")
        tree = workspace._bootstrap_proc_mount_tree(mountinfo, None)

        self.assertEqual(tree["state"], "available")
        self.assertTrue(tree["selection_complete"])
        self.assertEqual([entry["location"] for entry in tree["entries"]], ["proc-root"])

    def test_oversized_mountinfo_read_is_classified_without_partial_tree(self):
        state = self.snapshot({
            "/proc/self/mountinfo": b"x" * (256 * 1024 + 1),
        })

        self.assertEqual(state["proc_mount_tree"], {
            "state": "unavailable", "reason": "oversized"})
        self.assertEqual(state["mounts"], "OVERSIZED")

    def test_escaped_proc_descendant_is_classified_without_emitting_its_name(self):
        mountinfo = (
            "1 0 0:1 / / rw - rootfs rootfs rw\n"
            "2 1 0:42 / /proc/secret\\040leaf rw - proc /private/source rw\n")
        tree = workspace._bootstrap_proc_mount_tree(mountinfo, None)
        rendered = json.dumps(tree, sort_keys=True)

        self.assertEqual(tree["state"], "available")
        self.assertEqual(tree["entries"][0]["location"], "other-proc-descendant")
        self.assertNotIn("secret", rendered)
        self.assertNotIn("leaf", rendered)
        self.assertNotIn("/private/source", rendered)

    def test_kernel_release_invalid_or_unavailable_is_fixed_and_non_disclosing(self):
        with mock.patch.object(workspace.os, "uname",
                               return_value=SimpleNamespace(release="6.8 /private/build")):
            invalid = workspace._bootstrap_kernel_release()
        with mock.patch.object(workspace.os, "uname", side_effect=OSError("/private/error")):
            unavailable = workspace._bootstrap_kernel_release()

        self.assertEqual(invalid, {"state": "unavailable", "reason": "invalid"})
        self.assertEqual(unavailable, {"state": "unavailable", "reason": "read-failed"})
        self.assertNotIn("/private", json.dumps([invalid, unavailable]))

    def test_kernel_release_accepts_its_full_bound_and_rejects_the_next_character(self):
        with mock.patch.object(workspace.os, "uname",
                               return_value=SimpleNamespace(release="x" * 128)):
            boundary = workspace._bootstrap_kernel_release()
        with mock.patch.object(workspace.os, "uname",
                               return_value=SimpleNamespace(release="x" * 129)):
            oversized = workspace._bootstrap_kernel_release()

        self.assertEqual(boundary, {"state": "available", "value": "x" * 128})
        self.assertEqual(oversized, {"state": "unavailable", "reason": "invalid"})

    def test_aggregate_budget_preserves_legacy_snapshot_when_extensions_do_not_fit(self):
        huge_namespace = {name: f"{name}:[{'7' * 850}]"
                          for name in ("user", "mnt", "pid", "net")}
        with mock.patch.object(workspace.os, "uname",
                               return_value=SimpleNamespace(release="6.8.0-fixture")):
            state = self.snapshot(namespace_targets=huge_namespace)
        legacy = {key: value for key, value in state.items()
                  if key not in ("kernel_release", "proc_mount_tree")}

        self.assertEqual(legacy, {
            "namespaces": {name: "7" * 850 for name in ("user", "mnt", "pid", "net")},
            "status": {"NoNewPrivs": "1", "Seccomp": "2"},
            "uid_map": ["0 901 1", "1000 1200 1"],
            "gid_map": ["0 902 1", "1000 1200 1"],
            "setgroups": "allow",
            "security_label": "unconfined",
            "mounts": {
                "namespace_root": [{
                    "mount_id": "1", "filesystem": "rootfs", "read_only": False,
                    "propagation": [],
                }],
                "assigned_workspace": "not-mounted",
                "profile_runtime": "not-mounted",
                "default_workspace_bind": "not-mounted",
                "default_socket_runtime": "not-mounted",
                "minimal_root": "not-mounted",
                "fresh_procfs_target": "not-mounted",
                "workspace_bind_target": "not-mounted",
            },
        })
        self.assertEqual(state["proc_mount_tree"], {
            "state": "unavailable", "reason": "budget-exceeded"})
        self.assertNotIn("kernel_release", state)
        self.assertLessEqual(
            len(json.dumps(state, separators=(",", ":")).encode("ascii")),
            workspace.BOOTSTRAP_DIAGNOSTIC_LIMIT)
        self.assertLessEqual(
            len(json.dumps(legacy, separators=(",", ":")).encode("ascii")),
            workspace.BOOTSTRAP_DIAGNOSTIC_LIMIT)
        self.assertNotEqual(state, {"diagnostics": "bounded-state-exceeded"})

    def test_security_label_only_reports_fixed_classifications(self):
        for label, expected in (
                ("/home/owner/workspace/private-profile (enforce)", "confined-enforce"),
                ("another_profile_name (complain)", "confined-complain")):
            with self.subTest(label=label):
                state = self.snapshot({"/proc/self/attr/current": label})
                rendered = json.dumps(state, sort_keys=True)
                self.assertEqual(state["security_label"], expected)
                self.assertNotIn(label, rendered)
                self.assertNotIn("another_profile_name", rendered)
                self.assertNotIn("/home/owner/workspace", rendered)

        unavailable = self.snapshot({
            "/proc/self/attr/current": PermissionError(errno.EACCES, "denied")})
        self.assertEqual(unavailable["security_label"], "unavailable")

    def test_oversized_proc_file_is_bounded_and_aggregate_state_falls_back(self):
        with tempfile.TemporaryDirectory(prefix="workspace-proc-evidence-") as raw:
            oversized_status = pathlib.Path(raw) / "status"
            oversized_status.write_bytes(b"N" * (16 * 1024 + 1))
            actual_open = pathlib.Path.open

            def open_status(path, *args, **kwargs):
                if str(path) == "/proc/self/status":
                    return open(oversized_status, *args, **kwargs)
                return actual_open(path, *args, **kwargs)

            with (mock.patch.object(pathlib.Path, "open", autospec=True,
                                    side_effect=open_status),
                  mock.patch.object(workspace.os, "readlink",
                                    side_effect=lambda path: f"{path.name}:[1]")):
                state = workspace._bootstrap_failure_state()
            self.assertEqual(state["status"], "OVERSIZED")

        huge_namespace = {name: f"{name}:[{'7' * 1500}]"
                          for name in ("user", "mnt", "pid", "net")}
        state = self.snapshot(namespace_targets=huge_namespace)
        self.assertEqual(state, {"diagnostics": "bounded-state-exceeded"})

    def test_unavailable_and_malformed_proc_evidence_stays_classified(self):
        unavailable = self.snapshot({
            "/proc/self/status": PermissionError(errno.EACCES, "denied"),
            "/proc/self/uid_map": OSError(errno.EIO, "unavailable"),
        })
        self.assertEqual(unavailable["status"], "EACCES")
        self.assertEqual(unavailable["uid_map"], "EIO")

        malformed = self.snapshot({
            "/proc/self/status": b"Uid: private-user\nNoNewPrivs: invalid\n",
            "/proc/self/uid_map": b"not a map /sensitive/path\n",
            "/proc/self/attr/current": b"/sensitive/profile without a mode\n",
        })
        self.assertEqual(malformed["status"], {})
        self.assertEqual(malformed["uid_map"], "invalid")
        self.assertEqual(malformed["security_label"], "confined-unknown")
        rendered = json.dumps(malformed, sort_keys=True)
        self.assertNotIn("/sensitive", rendered)

    def test_descriptor_closure_keeps_only_the_explicit_allowlist(self):
        with (mock.patch.object(workspace.os, "listdir", return_value=["0", "1", "2", "3", "64", "99"]),
              mock.patch.object(workspace.os, "close") as close):
            workspace._close_except({0, 1, 2, 3, 64})
        close.assert_called_once_with(99)

    def test_setup_capabilities_dropped_before_exec_and_no_ambient_or_inherited_caps(self):
        with (mock.patch.object(pathlib.Path, "read_text", return_value="40\n"),
              mock.patch.object(workspace, "_syscall") as syscall):
            workspace._exec_capabilities()
        dropped = {call.args[2] for call in syscall.call_args_list if call.args[:2] == ("prctl", 24)}
        self.assertEqual(dropped, set(range(41)) - workspace.EXEC_CAPS)
        capset = next(call for call in syscall.call_args_list if call.args[0] == "capset")
        data = capset.args[2]._obj
        mask = data[0].effective | data[1].effective << 32
        self.assertEqual(mask, sum(1 << cap for cap in workspace.EXEC_CAPS))
        self.assertEqual(data[0].inheritable | data[1].inheritable, 0)
        syscall.assert_any_call("prctl", 38, 1, 0, 0, 0,
                                bootstrap_step="set-no-new-privileges")
        self.assertNotIn(21, workspace.EXEC_CAPS)  # SYS_ADMIN never reaches exec

    def test_pipe_handshake_has_a_finite_deadline(self):
        with (mock.patch.object(workspace.time, "monotonic", return_value=100.0),
              mock.patch.object(workspace.select, "select", return_value=([], [], [])),
              mock.patch.object(workspace.os, "read") as read):
            with self.assertRaisesRegex(workspace.Refused, "timed out"):
                workspace._pipe_line(10, 101.0)
        read.assert_not_called()


class WorkspaceValidationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)
        self.home = self.root / "home"
        self.home.mkdir()
        self.repo = self.home / "little-mester"
        self.repo.mkdir()
        self.project = self.home / "project with spaces"
        self.project.mkdir()
        self.safe_project = self.home / "project-safe_2"
        self.safe_project.mkdir()
        self.protected = (self.root / "etc/lm-vm", self.root / "var/lib/lm-vm")
        for path in (self.home, self.repo, self.project, self.safe_project):
            path.chmod(0o755)

    def validate(self, path, **kwargs):
        options = {"mountpoints": (), **kwargs}
        return workspace.validate_workspace(
            str(path), uid=os.getuid(), home=self.home, repository=self.repo,
            protected_roots=self.protected, **options)

    def test_canonicalizes_symlink_argument_and_accepts_spaces(self):
        link = self.home / "project-link"
        link.symlink_to(self.project, target_is_directory=True)
        result = self.validate(link)
        self.assertEqual(result.path, self.project.resolve())
        self.assertEqual(result.identity, (self.project.stat().st_dev, self.project.stat().st_ino))

    def test_refuses_repository_without_explicit_unsafe_recurse(self):
        with self.assertRaisesRegex(workspace.Refused, "unsafe-recurse"):
            self.validate(self.repo)

    def test_unsafe_recurse_allows_repository_or_child_but_not_repository_parent(self):
        child = self.repo / "src"
        child.mkdir()
        child.chmod(0o755)
        self.assertEqual(self.validate(self.repo, unsafe_recurse=True).path, self.repo)
        self.assertEqual(self.validate(child, unsafe_recurse=True).path, child)
        with self.assertRaises(workspace.Refused):
            self.validate(self.home, unsafe_recurse=True)

    def test_refuses_root_home_and_protected_state(self):
        for path in (pathlib.Path("/"), self.home, self.protected[0], self.protected[1]):
            with self.subTest(path=path), self.assertRaises(workspace.Refused):
                self.validate(path)

    def test_refuses_nested_mount_boundary(self):
        nested = self.project / "mounted"
        nested.mkdir()
        with self.assertRaisesRegex(workspace.Refused, "mount"):
            self.validate(self.project, mountpoints=(nested,))

    def test_rechecks_identity_before_start(self):
        checked = self.validate(self.project)
        replacement = self.home / "replacement"
        replacement.mkdir()
        self.project.rmdir()
        self.project.symlink_to(replacement, target_is_directory=True)
        with self.assertRaisesRegex(workspace.Refused, "changed"):
            workspace.verify_identity(checked)

    def test_assignment_is_strict_and_atomic(self):
        checked = self.validate(self.project)
        assignment_path = self.root / "assignment.json"
        workspace.write_assignment(assignment_path, checked, uid=os.getuid())
        self.assertEqual(workspace.read_assignment(assignment_path, uid=os.getuid()), checked)
        assignment_path.write_text('{"version":1,"path":"/tmp","extra":true}\n')
        with self.assertRaises(workspace.Refused):
            workspace.read_assignment(assignment_path, uid=os.getuid())

    def test_assignment_envelope_can_be_checked_without_host_path_visibility(self):
        checked = self.validate(self.project)
        assignment_path = self.root / "assignment.json"
        workspace.write_assignment(assignment_path, checked, uid=os.getuid())
        self.project.rename(self.home / "renamed-while-sandboxed")
        with self.assertRaises(workspace.Refused):
            workspace.read_assignment(assignment_path, uid=os.getuid())
        # The workspace service validates the visible /workspace mount against
        # this envelope instead of reopening the hidden original home path.
        self.assertEqual(workspace.read_assignment(
            assignment_path, uid=os.getuid(), verify_path=False), checked)

    def test_assignment_refuses_wrong_owner_or_permissions(self):
        checked = self.validate(self.project)
        path = self.root / "assignment.json"
        workspace.write_assignment(path, checked, uid=os.getuid())
        path.chmod(0o644)
        with self.assertRaises(workspace.Refused):
            workspace.read_assignment(path, uid=os.getuid())

    def test_vm_host_preflight_requires_assignment_and_exact_generated_dropin(self):
        assigned = self.validate(self.safe_project)
        assignment = self.root / "workspace.json"
        dropin = self.root / "20-workspace.conf"
        workspace.write_assignment(assignment, assigned, uid=os.getuid())
        dropin.write_bytes(workspace._systemd_bind_path(self.safe_project).encode())
        with mock.patch.object(workspace, "ASSIGNMENT", assignment), \
                mock.patch.object(workspace, "DROPIN", dropin):
            self.assertEqual(workspace.verify_host_assignment(os.getuid()), assigned)
            dropin.write_text('[Service]\nBindPaths="/tmp:/workspace"\n')
            with self.assertRaisesRegex(workspace.Refused, "disagree"):
                workspace.verify_host_assignment(os.getuid())

    def test_systemd_bind_writer_emits_only_unquoted_parser_safe_paths(self):
        safe_path = self.home / "project-with.safe_chars_2"
        self.assertEqual(workspace._systemd_bind_path(safe_path),
                         f"[Service]\nBindPaths={safe_path}:{workspace.SHARE_DIR}\n")
        with self.assertRaisesRegex(workspace.Refused, "characters unsupported"):
            workspace._systemd_bind_path(self.project)
        specifier_path = self.home / "literal%u-name"
        specifier_path.mkdir()
        with self.assertRaisesRegex(workspace.Refused, "characters unsupported"):
            workspace._systemd_bind_path(specifier_path)
        with self.assertRaisesRegex(workspace.Refused, "characters unsupported"):
            workspace._systemd_bind_path(pathlib.Path("/tmp/work:other"))

    def test_systemd_bind_writer_rejects_parser_sensitive_paths(self):
        for raw in ("/tmp/with space", "/tmp/with\ttab", "/tmp/a%b", "/tmp/a\\b",
                    '/tmp/a"b', "/tmp/a'b", "/tmp/a:b", "/tmp/a\nb", "/tmp/a\rb",
                    "/tmp/a\x00b", "/tmp/a\x1fb", "/tmp/café"):
            with self.subTest(raw=raw), self.assertRaises(workspace.Refused):
                workspace._systemd_bind_path(pathlib.Path(raw))


    def test_native_identity_is_separate_from_live_mount_observations(self):
        first = workspace.inspect_workspace_identity(self.safe_project)
        second = workspace.inspect_workspace_identity(self.safe_project)

        self.assertEqual(first["identity"], second["identity"])
        self.assertEqual(set(first["identity"]), {
            "filesystem_uuid", "subvolume_uuid", "handle_type", "handle"})
        self.assertNotIn("device", first["identity"])
        self.assertNotIn("inode", first["identity"])
        self.assertNotIn("mount_id", first["identity"])
        self.assertGreater(first["device"], 0)
        self.assertGreater(first["inode"], 0)
        self.assertGreater(first["mount_id"], 0)
        self.assertEqual(first["info"].st_ino, first["inode"])

    def test_replacing_the_directory_at_the_same_path_changes_native_identity(self):
        expected = workspace.inspect_workspace_identity(self.safe_project)["identity"]
        displaced = self.root / "displaced"
        self.safe_project.rename(displaced)
        self.safe_project.mkdir(mode=0o700)

        current = workspace.inspect_workspace_identity(self.safe_project)
        self.assertNotEqual(current["identity"], expected)
        self.assertEqual(current["identity"]["filesystem_uuid"],
                         expected["filesystem_uuid"])

    def test_btrfs_native_identity_includes_the_containing_subvolume_uuid(self):
        fs_info = workspace._BtrfsFsInfo()
        fs_info.fsid[:] = bytes.fromhex("11" * 16)
        subvolume = workspace._BtrfsSubvolumeInfo()
        subvolume.treeid = 257
        subvolume.uuid[:] = bytes.fromhex("22" * 16)
        with mock.patch.object(workspace, "_ioctl_structure",
                               side_effect=(fs_info, subvolume)) as ioctl:
            fs_uuid, subvolume_uuid = workspace._filesystem_uuid(123)

        self.assertEqual(fs_uuid, bytes.fromhex("11" * 16))
        self.assertEqual(subvolume_uuid, bytes.fromhex("22" * 16))
        self.assertEqual(ioctl.call_args_list, [
            mock.call(123, workspace.BTRFS_IOC_FS_INFO, workspace._BtrfsFsInfo),
            mock.call(123, workspace.BTRFS_IOC_GET_SUBVOL_INFO,
                      workspace._BtrfsSubvolumeInfo),
        ])

    def test_effective_bind_property_requires_exactly_one_intended_recursive_bind(self):
        source = self.home / "path-safe_2"
        destination = workspace.SHARE_DIR
        dropin = workspace._systemd_bind_path(source)
        self.assertEqual(dropin,
                         f"[Service]\nBindPaths={source}:{destination}\n")
        self.assertTrue(workspace.effective_bind_paths_match(
            f"{source}:{destination}:rbind", [(source, destination)]))
        self.assertTrue(workspace.effective_bind_paths_match(
            f"{source}:{destination}", [(source, destination)]))
        self.assertTrue(workspace.effective_bind_paths_match(
            f"/-literal-path:{destination}:rbind", [("/-literal-path", destination)]))
        self.assertTrue(workspace.effective_bind_paths_match(
            f"{source}:{destination}:rbind /run/profile:/run/profile:rbind",
            [(source, destination), ("/run/profile", "/run/profile")]))
        self.assertFalse(workspace.effective_bind_paths_match(
            f"{source}:{destination}:{source}:{destination}:rbind", [(source, destination)]))
        self.assertFalse(workspace.effective_bind_paths_match(
            f"/wrong:{destination}:rbind", [(source, destination)]))
        for invalid in (
                f"{source}:{destination}:norbind",
                f"{source}:{destination}:rbind,unknown",
                f"-{source}:{destination}:rbind",
                f":{destination}:rbind",
                f"{source}::rbind",
                f"{source}:{destination}:rw",
                f"{source}:{destination}:rbind {source}:{destination}:rbind",
                f"{source}:{destination}:rbind /extra:/path:rbind"):
            with self.subTest(invalid=invalid):
                self.assertFalse(workspace.effective_bind_paths_match(
                    invalid, [(source, destination)]))

    def test_effective_read_only_runtime_root_requires_exact_recursive_pair(self):
        root = workspace.RUNTIME_ROOT
        expected = [(root, root)]
        self.assertTrue(workspace.effective_bind_paths_match(
            f"{root}:{root}:rbind", expected))
        self.assertTrue(workspace.effective_bind_paths_match(
            f"{root}:{root}", expected))
        for invalid in (
                f"/wrong:{root}:rbind",
                f"{root}:/wrong:rbind",
                f"{root}:{root}:norbind",
                f"{root}:{root}:rbind,unknown",
                f"{root}:{root}:rbind /extra:/path:rbind",
                f"{root}:{root}:rbind {root}:{root}:rbind"):
            with self.subTest(invalid=invalid):
                self.assertFalse(workspace.effective_bind_paths_match(invalid, expected))

    def test_rollback_pair_preserves_both_files_on_assignment_conflict(self):
        assignment_path = self.root / "workspace.json"
        dropin_path = self.root / "20-workspace.conf"
        assignment_path.write_bytes(b"unexpected concurrent assignment")
        dropin_path.write_bytes(b"candidate drop-in")
        with mock.patch.object(workspace, "_atomic_root_file") as write_file, \
                mock.patch.object(workspace, "_remove_root_file_if_unchanged") as remove_file:
            with self.assertRaisesRegex(workspace.Refused, "changed during rollback"):
                workspace._restore_workspace_pair(
                    assignment_path, dropin_path, assignment=b"candidate assignment",
                    previous_assignment=None, dropin=b"candidate drop-in",
                    previous_dropin=None, control_gid=55)
        write_file.assert_not_called()
        remove_file.assert_not_called()
        self.assertEqual(assignment_path.read_bytes(), b"unexpected concurrent assignment")
        self.assertEqual(dropin_path.read_bytes(), b"candidate drop-in")

    def test_rollback_pair_preserves_both_files_on_dropin_conflict(self):
        assignment_path = self.root / "workspace.json"
        dropin_path = self.root / "20-workspace.conf"
        assignment_path.write_bytes(b"candidate assignment")
        dropin_path.write_bytes(b"unexpected concurrent drop-in")
        with mock.patch.object(workspace, "_atomic_root_file") as write_file, \
                mock.patch.object(workspace, "_remove_root_file_if_unchanged") as remove_file:
            with self.assertRaisesRegex(workspace.Refused, "changed during rollback"):
                workspace._restore_workspace_pair(
                    assignment_path, dropin_path, assignment=b"candidate assignment",
                    previous_assignment=None, dropin=b"candidate drop-in",
                    previous_dropin=None, control_gid=55)
        write_file.assert_not_called()
        remove_file.assert_not_called()
        self.assertEqual(assignment_path.read_bytes(), b"candidate assignment")
        self.assertEqual(dropin_path.read_bytes(), b"unexpected concurrent drop-in")

    def test_workspace_configuration_rejects_unrepresentable_path_before_any_atomic_write(self):
        account = SimpleNamespace(pw_uid=1234, pw_gid=1234, pw_dir=str(self.home))
        fake_lock = os.open(os.devnull, os.O_RDONLY)
        with mock.patch.object(workspace.os, "geteuid", return_value=0), \
                mock.patch.object(workspace.os, "fstat", return_value=SimpleNamespace(
                    st_mode=stat.S_IFREG | 0o600, st_uid=0, st_nlink=1)), \
                mock.patch.object(workspace.pwd, "getpwuid", return_value=account), \
                mock.patch.object(workspace.grp, "getgrnam", return_value=SimpleNamespace(gr_gid=55)), \
                mock.patch.object(workspace.subprocess, "run",
                                  return_value=SimpleNamespace(returncode=0, stdout="inactive\n")), \
                mock.patch.object(workspace, "validate_workspace",
                                  return_value=workspace.Workspace(
                                      pathlib.Path("/tmp/unrepresentable workspace"), (1, 2), 1234)), \
                mock.patch.object(workspace, "read_assignment",
                                  side_effect=workspace.Refused("workspace assignment is missing or malformed")), \
                mock.patch.object(workspace, "_atomic_root_file") as write_file, \
                mock.patch.object(workspace.os, "open", return_value=fake_lock):
            with self.assertRaisesRegex(workspace.Refused, "characters unsupported"):
                workspace.configure("ignored", self.repo, owner_uid=1234,
                                    unsafe_recurse=False, reassign=False)
        write_file.assert_not_called()

    def test_dropin_publication_failure_rolls_back_new_assignment(self):
        account = SimpleNamespace(pw_uid=1234, pw_gid=1234, pw_dir=str(self.home))
        assigned = workspace.Workspace(self.safe_project, (1, 2), 1234)
        assignment_path = self.root / "workspace.json"
        dropin_path = self.root / "20-workspace.conf"
        fake_lock = os.open(os.devnull, os.O_RDONLY)
        published = {}
        original_open = os.open

        def open_lock(path, flags, *args, **kwargs):
            if str(path) == "/run/little-mester-vm-workspace-config.lock":
                return fake_lock
            return original_open(path, flags, *args, **kwargs)

        def atomic_write(path, payload, **kwargs):
            if pathlib.Path(path) == assignment_path:
                pathlib.Path(path).write_bytes(payload)
                return
            pathlib.Path(path).write_bytes(payload)
            raise OSError("injected drop-in publication failure")

        original_lstat = os.lstat
        original_stat = os.stat
        original_fstat = os.fstat
        fstat_calls = 0

        def lstat_as_root(path, *args, **kwargs):
            path = pathlib.Path(path)
            if path == assignment_path and assignment_path.exists():
                return SimpleNamespace(st_mode=stat.S_IFREG | 0o640, st_uid=0,
                                       st_gid=55, st_nlink=1)
            if path == dropin_path and dropin_path.exists():
                return SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_uid=0,
                                       st_gid=0, st_nlink=1)
            return original_lstat(path, *args, **kwargs)

        def stat_as_root(path, *args, **kwargs):
            path = pathlib.Path(path)
            if path == pathlib.Path(assignment_path.name) and kwargs.get("dir_fd") is not None:
                actual = original_stat(path, dir_fd=kwargs.get("dir_fd"))
                return SimpleNamespace(st_mode=stat.S_IFREG | 0o640, st_uid=0,
                                       st_gid=55, st_nlink=1, st_dev=actual.st_dev,
                                       st_ino=actual.st_ino)
            if path == pathlib.Path(dropin_path.name) and kwargs.get("dir_fd") is not None:
                actual = original_stat(path, dir_fd=kwargs.get("dir_fd"))
                return SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_uid=0,
                                       st_gid=0, st_nlink=1, st_dev=actual.st_dev,
                                       st_ino=actual.st_ino)
            return original_stat(path, *args, **kwargs)

        def fstat_with_root_lock(fd):
            nonlocal fstat_calls
            fstat_calls += 1
            if fstat_calls == 1:
                return SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=0, st_nlink=1)
            return original_fstat(fd)

        with mock.patch.object(workspace.os, "geteuid", return_value=0), \
                mock.patch.object(workspace.os, "open", side_effect=open_lock), \
                mock.patch.object(workspace.os, "fstat", side_effect=fstat_with_root_lock), \
                mock.patch.object(workspace.pwd, "getpwuid", return_value=account), \
                mock.patch.object(workspace.grp, "getgrnam", return_value=SimpleNamespace(gr_gid=55)), \
                mock.patch.object(workspace.subprocess, "run", side_effect=lambda args, **kwargs:
                                  SimpleNamespace(returncode=0, stdout="inactive\n")), \
                mock.patch.object(workspace, "_mountpoints", return_value=()), \
                 mock.patch.object(workspace, "validate_workspace", return_value=assigned), \
                 mock.patch.object(workspace, "read_assignment",
                                   side_effect=workspace.Refused("workspace assignment is missing or malformed")), \
                 mock.patch.object(workspace, "_revoke_default_workspace_access", return_value=None), \
                 mock.patch.object(workspace.os, "lstat", side_effect=lstat_as_root), \
                mock.patch.object(workspace.os, "stat", side_effect=stat_as_root), \
                mock.patch.object(workspace, "_atomic_root_file", side_effect=atomic_write) as write_file, \
                mock.patch.object(workspace, "ASSIGNMENT", assignment_path), \
                mock.patch.object(workspace, "DROPIN", dropin_path):
            with self.assertRaisesRegex(OSError, "injected drop-in"):
                workspace.configure(str(self.safe_project), self.repo, owner_uid=1234,
                                    unsafe_recurse=False, reassign=False)

        self.assertEqual(write_file.call_count, 2)
        self.assertFalse(assignment_path.exists(), "failed drop-in write must remove new assignment")
        self.assertFalse(dropin_path.exists(), "partially published drop-in must be removed")

    def test_daemon_reload_failure_restores_existing_assignment_and_dropin(self):
        account = SimpleNamespace(pw_uid=1234, pw_gid=1234, pw_dir=str(self.home))
        previous = workspace.Workspace(self.home / "previous", (3, 4), 1234)
        assigned = workspace.Workspace(self.safe_project, (1, 2), 1234)
        assignment_path = self.root / "workspace.json"
        dropin_path = self.root / "20-workspace.conf"
        old_assignment = b"previous assignment\n"
        old_dropin = b"previous drop-in\n"
        assignment_path.write_bytes(old_assignment)
        dropin_path.write_bytes(old_dropin)
        fake_lock = os.open(os.devnull, os.O_RDONLY)
        original_open, original_lstat, original_fstat = os.open, os.lstat, os.fstat
        writes = []
        systemd_calls = 0

        def open_lock(path, flags, *args, **kwargs):
            if str(path) == "/run/little-mester-vm-workspace-config.lock":
                return fake_lock
            return original_open(path, flags, *args, **kwargs)

        def lstat_root_dropin(path, *args, **kwargs):
            if pathlib.Path(path) == dropin_path:
                actual = original_lstat(path, *args, **kwargs)
                return SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_uid=0,
                                       st_gid=0, st_nlink=1, st_dev=actual.st_dev,
                                       st_ino=actual.st_ino)
            return original_lstat(path, *args, **kwargs)

        def fstat_root_lock(fd):
            if fd == fake_lock:
                return SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=0, st_nlink=1)
            return original_fstat(fd)

        def atomic_write(path, payload, **kwargs):
            pathlib.Path(path).write_bytes(payload)
            writes.append((pathlib.Path(path), payload))

        def systemd_run(args, **kwargs):
            nonlocal systemd_calls
            systemd_calls += 1
            if args[-1:] == ["daemon-reload"] and systemd_calls == 1:
                raise subprocess.CalledProcessError(1, args)
            return SimpleNamespace(returncode=0, stdout="inactive\n")

        with mock.patch.object(workspace.os, "geteuid", return_value=0), \
                mock.patch.object(workspace.os, "open", side_effect=open_lock), \
                mock.patch.object(workspace.os, "fstat", side_effect=fstat_root_lock), \
                mock.patch.object(workspace.os, "lstat", side_effect=lstat_root_dropin), \
                mock.patch.object(workspace.pwd, "getpwuid", return_value=account), \
                mock.patch.object(workspace.grp, "getgrnam", return_value=SimpleNamespace(gr_gid=55)), \
                mock.patch.object(workspace.subprocess, "run", side_effect=systemd_run), \
                mock.patch.object(workspace, "_mountpoints", return_value=()), \
                 mock.patch.object(workspace, "validate_workspace", return_value=assigned), \
                 mock.patch.object(workspace, "read_assignment", return_value=previous), \
                 mock.patch.object(workspace, "_revoke_default_workspace_access", return_value=None), \
                 mock.patch.object(workspace, "_atomic_root_file", side_effect=atomic_write), \
                mock.patch.object(workspace, "ASSIGNMENT", assignment_path), \
                mock.patch.object(workspace, "DROPIN", dropin_path):
            with self.assertRaises(subprocess.CalledProcessError):
                workspace.configure(str(self.safe_project), self.repo, owner_uid=1234,
                                    unsafe_recurse=False, reassign=True)

        self.assertEqual(assignment_path.read_bytes(), old_assignment)
        self.assertEqual(dropin_path.read_bytes(), old_dropin)
        self.assertEqual([payload for _path, payload in writes[-2:]],
                         [old_dropin, old_assignment])
        self.assertEqual(systemd_calls, 2, "rollback must reload the restored unit files")

    def test_reassignment_holds_lifecycle_lock_through_publication_and_reload(self):
        account = SimpleNamespace(pw_uid=1234, pw_gid=1234, pw_dir=str(self.home))
        old_path = self.home / "old-project"
        old_path.mkdir()
        previous = workspace.Workspace(old_path, (3, 4), 1234)
        assigned = workspace.Workspace(self.safe_project, (1, 2), 1234)
        assignment_path = self.root / "workspace.json"
        dropin_path = self.root / "20-workspace.conf"
        lifecycle_path = self.root / "lifecycle.lock"
        lifecycle_path.touch()
        assignment_path.write_bytes(b"old assignment\n")
        dropin_path.write_bytes(b"old drop-in\n")
        fake_config_lock = os.open(os.devnull, os.O_RDONLY)
        original_open, original_fstat, original_lstat = os.open, os.fstat, os.lstat
        acquired_locks = []
        writes = []

        def open_lock(path, flags, *args, **kwargs):
            if str(path) == "/run/little-mester-vm-workspace-config.lock":
                return fake_config_lock
            return original_open(path, flags, *args, **kwargs)

        def fstat_as_root(fd):
            if fd == fake_config_lock:
                return SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=0, st_nlink=1)
            return original_fstat(fd)

        def lstat_as_root(path, *args, **kwargs):
            if pathlib.Path(path) == dropin_path:
                actual = original_lstat(path, *args, **kwargs)
                return SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_uid=0,
                                       st_gid=0, st_nlink=1, st_dev=actual.st_dev,
                                       st_ino=actual.st_ino)
            return original_lstat(path, *args, **kwargs)

        def acquire_lifecycle_lock():
            fd = original_open(lifecycle_path, os.O_RDWR)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            acquired_locks.append(fd)
            return fd

        def assert_lifecycle_lock_held():
            probe = original_open(lifecycle_path, os.O_RDWR)
            try:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(probe)

        def atomic_write(path, payload, **_kwargs):
            assert_lifecycle_lock_held()
            pathlib.Path(path).write_bytes(payload)
            writes.append(pathlib.Path(path))

        def systemctl(argv, **_kwargs):
            self.assertEqual(argv[-1], "daemon-reload")
            assert_lifecycle_lock_held()
            return SimpleNamespace(returncode=0, stdout="")

        with (mock.patch.object(workspace.os, "geteuid", return_value=0),
              mock.patch.object(workspace.os, "open", side_effect=open_lock),
              mock.patch.object(workspace.os, "fstat", side_effect=fstat_as_root),
              mock.patch.object(workspace.os, "lstat", side_effect=lstat_as_root),
              mock.patch.object(workspace.pwd, "getpwuid", return_value=account),
              mock.patch.object(workspace.grp, "getgrnam", return_value=SimpleNamespace(gr_gid=55)),
              mock.patch.object(workspace.subprocess, "run", side_effect=systemctl),
              mock.patch.object(workspace, "_mountpoints", return_value=()),
              mock.patch.object(workspace, "validate_workspace", return_value=assigned),
              mock.patch.object(workspace, "read_assignment", return_value=previous),
              mock.patch.object(workspace, "_revoke_default_workspace_access",
                                side_effect=acquire_lifecycle_lock) as revoke,
              mock.patch.object(workspace, "_atomic_root_file", side_effect=atomic_write),
              mock.patch.object(workspace, "ASSIGNMENT", assignment_path),
              mock.patch.object(workspace, "DROPIN", dropin_path)):
            result = workspace.configure(str(self.safe_project), self.repo, owner_uid=1234,
                                         unsafe_recurse=False, reassign=True)

        self.assertEqual(result, assigned)
        revoke.assert_called_once_with()
        self.assertEqual(writes, [assignment_path, dropin_path])
        self.assertNotEqual(assignment_path.read_bytes(), b"old assignment\n")
        self.assertNotEqual(dropin_path.read_bytes(), b"old drop-in\n")
        probe = original_open(lifecycle_path, os.O_RDWR)
        try:
            fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            os.close(probe)


class DefaultWorkspaceRevocationTests(unittest.TestCase):
    def test_stop_barrier_verifies_all_consumers_and_returns_exclusive_lock(self):
        with tempfile.TemporaryDirectory() as raw:
            lock_path = pathlib.Path(raw) / "code-update.lock"
            lock_path.touch()
            events = []
            state_counts = {}

            def state_output(unit, *, active):
                state = "active" if active else "inactive"
                pid = "1234" if active else "0"
                return (f"LoadState=loaded\nActiveState={state}\nMainPID={pid}\n"
                        f"ControlGroup=/system.slice/{unit}\n")

            def systemctl(argv, **_kwargs):
                if argv[1] == "show":
                    unit = argv[-1]
                    count = state_counts.get(unit, 0)
                    state_counts[unit] = count + 1
                    events.append(("state", unit, count))
                    return SimpleNamespace(returncode=0,
                                           stdout=state_output(unit, active=count == 0))
                if argv[1] == "stop":
                    events.append(("stop", tuple(argv[2:])))
                    return SimpleNamespace(returncode=0, stdout="")
                self.fail(f"unexpected systemctl command: {argv}")

            def take_lock(control_gid):
                events.append(("lock", control_gid))
                fd = os.open(lock_path, os.O_RDWR)
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return fd

            def check_cgroup(group, *, unit):
                events.append(("cgroup", unit, group))

            def check_jobs():
                events.append(("jobs",))

            with (mock.patch.object(workspace.subprocess, "run", side_effect=systemctl),
                  mock.patch.object(workspace.grp, "getgrnam",
                                    return_value=SimpleNamespace(gr_gid=55)),
                  mock.patch.object(workspace, "_take_default_reassignment_lock",
                                    side_effect=take_lock),
                  mock.patch.object(workspace, "_require_empty_default_cgroup",
                                    side_effect=check_cgroup),
                  mock.patch.object(workspace, "_require_no_default_unit_jobs",
                                    side_effect=check_jobs)):
                lifecycle_fd = workspace._revoke_default_workspace_access()

            try:
                events_kinds = [event[0] for event in events]
                self.assertEqual(events_kinds[:5], ["state"] * 4 + ["stop"])
                self.assertEqual(events_kinds[5], "lock")
                self.assertEqual(events_kinds[-1], "jobs")
                self.assertEqual(sum(kind == "state" for kind in events_kinds), 8)
                self.assertEqual(sum(kind == "cgroup" for kind in events_kinds), 4)
                stop_event = next(event for event in events if event[0] == "stop")
                self.assertEqual(stop_event[1], workspace.DEFAULT_UNITS)
                probe = os.open(lock_path, os.O_RDWR)
                try:
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
                finally:
                    os.close(probe)
            finally:
                os.close(lifecycle_fd)

    def test_stop_barrier_refuses_a_consumer_that_remains_live(self):
        with tempfile.TemporaryDirectory() as raw:
            lock_path = pathlib.Path(raw) / "code-update.lock"
            lock_path.touch()
            calls = {}
            original_open = os.open

            def run(argv, **_kwargs):
                if argv[1] == "stop":
                    return SimpleNamespace(returncode=0, stdout="")
                unit = argv[-1]
                count = calls.get(unit, 0)
                calls[unit] = count + 1
                active = count == 0 or unit == workspace.DEFAULT_UNITS[-1]
                return SimpleNamespace(returncode=0, stdout=(
                    f"LoadState=loaded\nActiveState={'active' if active else 'inactive'}\n"
                    f"MainPID={'1234' if active else '0'}\n"
                    f"ControlGroup=/system.slice/{unit}\n"))

            def take_lock(_gid):
                fd = original_open(lock_path, os.O_RDWR)
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return fd

            with (mock.patch.object(workspace.subprocess, "run", side_effect=run),
                  mock.patch.object(workspace.grp, "getgrnam",
                                    return_value=SimpleNamespace(gr_gid=55)),
                  mock.patch.object(workspace, "_take_default_reassignment_lock",
                                    side_effect=take_lock),
                  mock.patch.object(workspace, "_require_empty_default_cgroup") as check_cgroup):
                with self.assertRaisesRegex(workspace.Refused, "stop left a live consumer"):
                    workspace._revoke_default_workspace_access()
            self.assertEqual(check_cgroup.call_count, len(workspace.DEFAULT_UNITS) - 1)
            probe = os.open(lock_path, os.O_RDWR)
            try:
                fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(probe)

    def test_pending_default_systemd_job_blocks_reassignment(self):
        with mock.patch.object(workspace.subprocess, "run", return_value=SimpleNamespace(
                returncode=0, stdout="17 little-mester-vm-workspace.service stop running\n")):
            with self.assertRaisesRegex(workspace.Refused, "pending systemd job"):
                workspace._require_no_default_unit_jobs()

    def test_cgroup_must_be_empty_after_stop(self):
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            path = root / "system.slice/little-mester-vm.service"
            path.mkdir(parents=True)
            with mock.patch.object(workspace, "CGROUP_ROOT", root), \
                    mock.patch.object(workspace, "_cgroup_members", return_value={123}):
                with self.assertRaisesRegex(workspace.Refused, "still has processes"):
                    workspace._require_empty_default_cgroup(
                        "/system.slice/little-mester-vm.service",
                        unit="little-mester-vm.service")
            with mock.patch.object(workspace, "CGROUP_ROOT", root), \
                    mock.patch.object(workspace, "_cgroup_members", return_value=set()):
                workspace._require_empty_default_cgroup(
                    "/system.slice/little-mester-vm.service",
                    unit="little-mester-vm.service")


class QemuWorkspaceArgvTests(unittest.TestCase):
    def open_system_fds(self, root):
        disk, seed = root / "disk.qcow2", root / "seed.iso"
        disk.write_bytes(b"disk")
        seed.write_bytes(b"seed")
        disk.chmod(0o600)
        seed.chmod(0o640)
        return (os.open(disk, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC),
                os.open(seed, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC))

    def test_system_qemu_requires_exact_vhost_user_socket(self):
        with tempfile.TemporaryDirectory() as temporary:
            fds = self.open_system_fds(pathlib.Path(temporary))
            try:
                args = qemu.build_system_qemu_argv(
                    executable="/usr/bin/qemu-system-x86_64", disk_fd=fds[0],
                    seed_fd=fds[1], seed_mode=0o640, ssh_port=22222,
                    proxy_port=32128, qmp_socket="/run/lm-vm/qmp.sock",
                    vm_name="little-mester-system-vm",
                    virtiofs_socket="/run/lm-vm-workspace/virtiofs.sock")
            finally:
                for fd in fds:
                    os.close(fd)
        self.assertIn("-chardev", args)
        self.assertIn("memory-backend-memfd,id=workspace-mem,size=4096M,share=on", args)
        index = args.index("-chardev")
        self.assertEqual(args[index + 1],
                         "socket,id=workspace,path=/run/lm-vm-workspace/virtiofs.sock")
        self.assertEqual(args[args.index("-device", index) + 1],
                         "vhost-user-fs-pci,chardev=workspace,tag=workspace")

    def test_system_qemu_rejects_unsafe_socket_paths(self):
        for path in ("relative.sock", "/tmp/a,b.sock", "/tmp/a\nsock"):
            with self.subTest(path=path), tempfile.TemporaryDirectory() as temporary:
                fds = self.open_system_fds(pathlib.Path(temporary))
                try:
                    with self.assertRaises(ValueError):
                        qemu.build_system_qemu_argv(
                            executable="/usr/bin/qemu-system-x86_64", disk_fd=fds[0],
                            seed_fd=fds[1], seed_mode=0o640, ssh_port=22222,
                            proxy_port=32128, qmp_socket="/run/lm-vm/qmp.sock",
                            vm_name="little-mester-system-vm", virtiofs_socket=path)
                finally:
                    for fd in fds:
                        os.close(fd)


class ServiceBoundaryTests(unittest.TestCase):
    def test_exact_bind_identity_accepts_only_assignment_inode_at_mount_target(self):
        identity = (123, 456)
        target = pathlib.Path("/run/little-mester-test-share")
        assigned = workspace.Workspace(pathlib.Path("/tmp/approved"), identity, os.getuid())
        present = {"state": "present", "kind": "directory",
                   "device": identity[0], "inode": identity[1]}
        with mock.patch.object(workspace, "_path_identity", return_value=present), \
                mock.patch.object(workspace, "_mount_context",
                                  return_value={"is_exact_mountpoint": True}):
            workspace._verify_bind_identity(assigned, target, True)

        hidden = {"state": "unavailable", "errno": workspace.errno.ENOENT,
                  "error": "ENOENT"}
        home_assigned = workspace.Workspace(pathlib.Path("/home/runner/approved"),
                                            identity, os.getuid())
        with mock.patch.object(workspace, "_path_identity", side_effect=[hidden, present]), \
                mock.patch.object(workspace, "_mount_context", side_effect=[
                    {"filesystem": "tmpfs"}, {"is_exact_mountpoint": True}]):
            workspace._verify_bind_identity(home_assigned, target, True)

        replaced = {**present, "inode": identity[1] + 1}
        with mock.patch.object(workspace, "_path_identity", side_effect=[replaced, present]), \
                mock.patch.object(workspace, "_mount_context",
                                  return_value={"is_exact_mountpoint": True}), \
                mock.patch.object(workspace, "_log_workspace_bind_diagnostic"):
            with self.assertRaisesRegex(workspace.Refused, "source changed"):
                workspace._verify_bind_identity(assigned, target, True)

        missing = {"state": "unavailable", "errno": workspace.errno.ENOENT,
                   "error": "ENOENT"}
        with mock.patch.object(workspace, "_path_identity", side_effect=[missing, present]), \
                mock.patch.object(workspace, "_mount_context", side_effect=[{}, {
                    "is_exact_mountpoint": True}]), \
                mock.patch.object(workspace, "_log_workspace_bind_diagnostic"):
            with self.assertRaisesRegex(workspace.Refused, "missing or inaccessible"):
                workspace._verify_bind_identity(assigned, target, True)

    def test_bind_failure_diagnostic_distinguishes_protected_source_and_wrong_target(self):
        identity = (123, 456)
        assigned = workspace.Workspace(pathlib.Path("/home/runner/workspace"),
                                       identity, os.getuid())
        hidden = {"state": "unavailable", "errno": workspace.errno.ENOENT,
                  "error": "ENOENT"}
        target = pathlib.Path("/run/little-mester-test-share")
        present = {"state": "present", "kind": "directory",
                   "device": identity[0], "inode": identity[1]}
        with mock.patch.object(workspace, "_path_identity", side_effect=[hidden, present]), \
                mock.patch.object(workspace, "_mount_context", side_effect=[
                    {"mount_id": 9, "filesystem": "tmpfs"},
                    {"mount_id": 10, "filesystem": "ext4", "is_exact_mountpoint": True}]):
            diagnostic = workspace._workspace_bind_diagnostic(assigned, target, True)
        self.assertEqual(diagnostic["source_visibility"], "hidden-by-ProtectHome-tmpfs")
        self.assertEqual(diagnostic["diagnosis"], "approved-bind-present")

        mismatch = {**present, "inode": identity[1] + 1}
        with mock.patch.object(workspace, "_path_identity", side_effect=[present, mismatch]), \
                mock.patch.object(workspace, "_mount_context", side_effect=[{}, {
                    "mount_id": 10, "filesystem": "ext4", "is_exact_mountpoint": True}]):
            diagnostic = workspace._workspace_bind_diagnostic(assigned, target, True)
        self.assertEqual(diagnostic["diagnosis"], "bind-target-identity-mismatch")

    def test_post_start_normalizes_socket_metadata_without_changing_runtime_directory(self):
        with tempfile.TemporaryDirectory() as temp:
            runtime = pathlib.Path(temp)
            socket_path = runtime / "virtiofs.sock"
            with socket.socket(socket.AF_UNIX) as sock:
                sock.bind(str(socket_path))
            socket_path.chmod(0o770)
            runtime.chmod(0o750)
            owner_uid, control_gid = os.getuid(), os.getgid()
            owner = SimpleNamespace(pw_uid=owner_uid, pw_gid=control_gid)
            real_lstat = os.lstat
            def lstat(path, *args, **kwargs):
                if pathlib.Path(path) == runtime:
                    return SimpleNamespace(st_mode=stat.S_IFDIR | 0o750,
                                           st_uid=0, st_gid=control_gid)
                return real_lstat(path, *args, **kwargs)
            with mock.patch.object(workspace, "SOCKET", socket_path), \
                    mock.patch.object(workspace, "SOCKET_DIR", runtime), \
                    mock.patch.object(workspace, "assignment_owner_uid", return_value=owner_uid), \
                    mock.patch.object(workspace, "read_assignment"), \
                    mock.patch.object(workspace.pwd, "getpwuid", return_value=owner), \
                    mock.patch.object(workspace.grp, "getgrnam",
                                      return_value=SimpleNamespace(gr_gid=control_gid)), \
                    mock.patch.object(workspace.os, "geteuid", return_value=owner_uid), \
                    mock.patch.object(workspace.os, "lstat", side_effect=lstat), \
                    mock.patch.object(workspace.os, "chown") as chown:
                workspace.fix_socket_permissions()
            chown.assert_not_called()
            info = socket_path.lstat()
            self.assertTrue(stat.S_ISSOCK(info.st_mode))
            self.assertEqual((info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)),
                             (owner_uid, control_gid, 0o660))

    def test_default_runtime_directory_migrates_legacy_owner_in_place(self):
        owner_uid, control_gid = os.getuid(), os.getgid()
        with tempfile.TemporaryDirectory(prefix="default-workspace-runtime-migration-") as temp:
            runtime = pathlib.Path(temp) / "workspace"
            runtime.mkdir(mode=0o750)
            runtime.chmod(0o750)
            sentinel = runtime / "retained-evidence"
            sentinel.write_text("preserve", encoding="ascii")
            before = os.lstat(runtime)
            migration = {"complete": False}
            real_lstat = os.lstat
            real_fstat = os.fstat

            def root_owned(info):
                return SimpleNamespace(st_mode=stat.S_IFDIR | 0o750, st_uid=0,
                                       st_gid=control_gid, st_dev=info.st_dev,
                                       st_ino=info.st_ino, st_nlink=info.st_nlink)

            def lstat(path, *args, **kwargs):
                info = real_lstat(path, *args, **kwargs)
                if pathlib.Path(path) == runtime and migration["complete"]:
                    return root_owned(info)
                return info

            def fstat(fd):
                info = real_fstat(fd)
                if ((info.st_dev, info.st_ino) == (before.st_dev, before.st_ino)
                        and migration["complete"]):
                    return root_owned(info)
                return info

            def chown(fd, uid, gid):
                self.assertEqual((uid, gid), (0, control_gid))
                migration["complete"] = True

            with (mock.patch.object(workspace.os, "lstat", side_effect=lstat),
                  mock.patch.object(workspace.os, "fstat", side_effect=fstat),
                  mock.patch.object(workspace.os, "fchown", side_effect=chown) as chown_call,
                  mock.patch.object(workspace.os, "fchmod", wraps=os.fchmod)):
                workspace._protect_default_socket_directory(
                    runtime, owner_uid=owner_uid, control_gid=control_gid)

            chown_call.assert_called_once()
            self.assertEqual((runtime.stat().st_dev, runtime.stat().st_ino),
                             (before.st_dev, before.st_ino))
            self.assertEqual(stat.S_IMODE(runtime.stat().st_mode), 0o750)
            self.assertEqual(sentinel.read_text(encoding="ascii"), "preserve")

    def test_default_runtime_directory_refuses_unknown_metadata(self):
        with tempfile.TemporaryDirectory(prefix="default-workspace-runtime-refusal-") as temp:
            runtime = pathlib.Path(temp) / "workspace"
            runtime.mkdir(mode=0o700)
            with mock.patch.object(workspace.os, "fchown") as chown:
                with self.assertRaisesRegex(workspace.Refused, "unsafe metadata"):
                    workspace._protect_default_socket_directory(
                        runtime, owner_uid=os.getuid(), control_gid=os.getgid())
            chown.assert_not_called()

    def test_profile_socket_refusal_reports_socket_and_directory_metadata(self):
        with tempfile.TemporaryDirectory() as temp:
            runtime = pathlib.Path(temp)
            socket_path = runtime / "virtiofs.sock"
            runtime.chmod(0o750)
            with socket.socket(socket.AF_UNIX) as sock:
                sock.bind(str(socket_path))
            socket_path.chmod(0o600)

            with mock.patch.object(workspace.grp, "getgrnam",
                                   return_value=SimpleNamespace(gr_gid=os.getgid())):
                with self.assertRaises(workspace.Refused) as caught:
                    workspace.verify_profile_service_socket(
                        runtime, socket_path, owner_uid=os.geteuid(), vm_gid=os.getegid())

        message = str(caught.exception)
        self.assertIn("observed", message)
        self.assertIn("type=directory,mode=0750", message)
        self.assertIn("type=socket,mode=0600", message)
        self.assertIn(f"uid={os.geteuid()},gid={os.getegid()}", message)

    def test_profile_socket_access_refusal_names_path_traversal_errno(self):
        runtime = pathlib.Path("/run/profile/workspace")
        socket_path = runtime / "virtiofs.sock"
        denied = PermissionError(errno.EACCES, "Permission denied")
        with mock.patch.object(workspace.os, "lstat", side_effect=denied):
            with self.assertRaisesRegex(
                    workspace.Refused,
                    r"profile workspace virtiofs socket path traversal is denied \(errno=13\)"):
                workspace.verify_profile_service_socket(
                    runtime, socket_path, owner_uid=123, vm_gid=456)

    def test_socket_permission_normalizer_names_path_traversal_errno(self):
        runtime = pathlib.Path("/run/profile/workspace")
        socket_path = runtime / "virtiofs.sock"
        denied = PermissionError(errno.EACCES, "Permission denied")
        with (mock.patch.object(workspace.os, "geteuid", return_value=123),
              mock.patch.object(workspace.os, "getegid", return_value=456),
              mock.patch.object(workspace.os, "lstat", side_effect=denied)):
            with self.assertRaisesRegex(
                    workspace.Refused,
                    r"profile virtiofs socket path traversal is denied \(errno=13\)"):
                workspace.fix_profile_socket_permissions(
                    runtime, socket_path, uid=123, gid=456)

    def test_profile_socket_readiness_normalizes_virtiofsd_0700_socket(self):
        with tempfile.TemporaryDirectory(prefix="profile-socket-normalize-") as temp:
            runtime = pathlib.Path(temp)
            socket_path = runtime / "virtiofs.sock"
            runtime.chmod(0o750)
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                listener.bind(str(socket_path))
            socket_path.chmod(0o700)

            actual_lstat = os.lstat
            def protected_runtime_lstat(path, *args, **kwargs):
                if pathlib.Path(path) == runtime:
                    return SimpleNamespace(st_mode=stat.S_IFDIR | 0o750,
                                           st_uid=0, st_gid=os.getgid(),
                                           st_nlink=2, st_size=0,
                                           st_dev=runtime.stat().st_dev,
                                           st_ino=runtime.stat().st_ino)
                return actual_lstat(path, *args, **kwargs)

            with (mock.patch.object(workspace.grp, "getgrnam",
                                    return_value=SimpleNamespace(gr_gid=os.getgid())),
                  mock.patch.object(workspace.os, "lstat",
                                    side_effect=protected_runtime_lstat)):
                with self.assertRaisesRegex(workspace.Refused, "unsafe access metadata"):
                    workspace.verify_profile_service_socket(
                        runtime, socket_path, owner_uid=os.geteuid(), vm_gid=os.getegid())
                workspace.fix_profile_socket_permissions(
                    runtime, socket_path, uid=os.geteuid(), gid=os.getegid())
                workspace.verify_profile_service_socket(
                    runtime, socket_path, owner_uid=os.geteuid(), vm_gid=os.getegid())

            info = socket_path.lstat()
            self.assertEqual(stat.S_IMODE(info.st_mode), 0o660)

    def test_virtiofsd_fixed_host_identity_mapping(self):
        argv = workspace.build_virtiofsd_argv()
        self.assertEqual(argv[0], "/usr/bin/virtiofsd")
        self.assertEqual(argv[argv.index("--fd") + 1], str(workspace.LISTENER_FD))
        self.assertEqual(argv[argv.index("--sandbox") + 1], "namespace")
        self.assertIn("--no-announce-submounts", argv)
        self.assertIn("--cache=never", argv)
        self.assertFalse(any(arg.startswith(("--uid-map", "--gid-map", "--socket-path",
                                             "--socket-group")) for arg in argv))
        self.assertEqual(workspace.RUNTIME_VIRTIOFSD,
                         workspace.RUNTIME_ROOT / "usr/bin/virtiofsd")
        self.assertFalse(hasattr(workspace, "VIRTIOFSD_CANDIDATES"))

    def test_nested_mounts_are_rejected_in_the_export_namespace(self):
        workspace.reject_nested_mounts((pathlib.Path("/"), workspace.SHARE_DIR))
        with self.assertRaisesRegex(workspace.Refused, "nested mount"):
            workspace.reject_nested_mounts((workspace.SHARE_DIR,
                                            workspace.SHARE_DIR / "foreign-mount"))

    def test_qemu_is_ordered_after_and_bound_to_owner_scoped_share(self):
        unit = (ROOT / "systemd/little-mester-vm.service").read_text()
        self.assertIn("little-mester-vm-workspace.service", unit.split("Requires=", 1)[1].splitlines()[0])
        self.assertIn("little-mester-vm-workspace.service", unit.split("BindsTo=", 1)[1].splitlines()[0])
        self.assertIn("little-mester-vm-workspace.service", unit.split("After=", 1)[1].splitlines()[0])
        self.assertIn("little-mester-vm-metrics.service", unit.split("Requires=", 1)[1].splitlines()[0])
        self.assertIn("ExecStartPre=/usr/bin/python3 -I /usr/lib/little-mester-vm/system-vm.py check", unit)

    def test_share_service_is_owner_scoped_and_path_limited(self):
        unit_path = ROOT / "systemd/little-mester-vm-workspace.service"
        self.assertTrue(unit_path.is_file())
        unit = unit_path.read_text()
        self.assertIn("Type=notify", unit)
        self.assertIn("NotifyAccess=all", unit)
        self.assertNotIn("ExecStartPre=", unit)
        self.assertIn("ExecStart=/usr/bin/python3 -I /usr/lib/little-mester-vm/system-vm.py locked-service workspace --owner=@LM_VM_OWNER@", unit)
        self.assertIn("code-update.lock", unit)
        helper = (ROOT / "lib/vm/system-vm-workspace.py").read_text()
        self.assertIn('def bootstrap_workspace(', helper)
        self.assertIn('"--sandbox", "namespace"', helper)
        self.assertNotIn("VIRTIOFSD_CANDIDATES", helper)
        self.assertIn("_prepare_native_runtime_root", helper)
        self.assertIn("bind_restricted_proc_view", helper)
        self.assertIn("os.stat(RUNTIME_VIRTIOFSD)", helper)
        self.assertIn("build_virtiofsd_argv", helper)
        self.assertIn("verify_service_workspace()", helper)
        self.assertNotIn("--announce-submounts", unit)
        self.assertIn("ProtectSystem=strict", unit)
        self.assertIn("ProtectHome=tmpfs", unit)
        self.assertNotIn("ProtectHome=yes", unit)
        self.assertIn("NoNewPrivileges=yes", unit)
        self.assertIn(
            f"CapabilityBoundingSet={EXPECTED_BOOTSTRAP_CAP_NAMES}\n", unit)
        self.assertIn("NoExecPaths=/", unit)
        self.assertIn("ExecPaths=/usr/bin /usr/lib -/usr/lib64 -/usr/libexec /lib -/lib64", unit)
        for forced_nnp in ("PrivateDevices=", "ProtectKernelTunables=",
                           "ProtectKernelModules=", "RestrictSUIDSGID=",
                           "LockPersonality=", "RestrictAddressFamilies="):
            self.assertNotIn(forced_nnp, unit)
        self.assertIn(
            "RuntimeDirectory=little-mester-vm-workspace little-mester-vm-workspace-share "
            "little-mester-vm-workspace-staging", unit)
        self.assertIn("TimeoutStartSec=45s", unit)
        self.assertIn("ReadWritePaths=/run/little-mester-vm-workspace-share", unit)
        self.assertIn("ExecStartPost=/usr/bin/python3 -I /usr/lib/little-mester-vm/system-vm-workspace.py default-ready", unit)
        self.assertNotIn("ExecStartPost=+", unit)
        self.assertIn("stat.S_IMODE(info.st_mode) != 0o660", helper)
        self.assertNotIn("os.chown(SOCKET,", helper)
        self.assertIn("_protect_default_socket_directory(", helper)
        self.assertIn("os.fchown(directory_fd", helper)
        self.assertIn("os.chmod(SOCKET, 0o660, follow_symlinks=False)", helper)

    def test_systemd_host_bind_target_is_created_runtime_path_not_guest_mountpoint(self):
        unit = (ROOT / "systemd/little-mester-vm-workspace.service").read_text()
        dropin = workspace._systemd_bind_path(pathlib.Path("/selected/disposable-workspace"))
        self.assertIn(str(workspace.SHARE_DIR), dropin)
        self.assertNotIn(":/workspace\n", dropin)
        self.assertNotIn("/workspace", unit)
        self.assertIn("RuntimeDirectoryMode=0750", unit)
        self.assertIn("Group=lm-vm-control", unit)

    def test_metrics_endpoint_uses_a_private_unix_socket_and_get_only(self):
        source = (ROOT / "lib/vm/system-vm-metrics.py").read_text()
        self.assertIn('DEFAULT_SOCKET = pathlib.Path("/run/little-mester-vm-metrics/metrics.sock")', source)
        self.assertIn("address_family = socket.AF_UNIX", source)
        self.assertIn("stat.S_IMODE(info.st_mode) != 0o600", source)
        self.assertIn('parsed.path == "/metrics"', source)
        self.assertIn('parsed.path == "/history"', source)
        self.assertIn("def do_POST", source)
        self.assertIn('self._respond(405, {"error": "method_not_allowed"})', source)
    def test_metrics_sidecar_is_required_and_lifecycle_bound(self):
        unit = (ROOT / "systemd/little-mester-vm.service").read_text()
        for relationship in ("Requires=", "BindsTo=", "After="):
            self.assertIn("little-mester-vm-metrics.service",
                          unit.split(relationship, 1)[1].splitlines()[0])
        metrics = (ROOT / "systemd/little-mester-vm-metrics.service").read_text()
        self.assertIn("User=lm-vm", metrics)
        self.assertIn("UMask=0177", metrics)
        self.assertIn("NoNewPrivileges=yes", metrics)
        self.assertIn("locked-service metrics", metrics)
        self.assertIn('"system-vm-metrics.py"',
                      (ROOT / "lib/vm/system-vm.py").read_text())
        self.assertIn("code-update.lock", metrics)
        self.assertIn("RestrictAddressFamilies=AF_UNIX", metrics)
        self.assertIn("RuntimeDirectoryMode=0700", metrics)
        self.assertIn("ExecStartPost=/usr/bin/python3 -I /usr/lib/little-mester-vm/system-vm.py metrics-ready", metrics)
        self.assertIn("ProtectSystem=strict", metrics)
        self.assertIn("DevicePolicy=closed", metrics)
        self.assertIn("DeviceAllow=/dev/nvidia0 rw", metrics)
        self.assertNotIn("PrivateDevices=yes", metrics)


if __name__ == "__main__":
    unittest.main()

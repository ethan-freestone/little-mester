#!/usr/bin/env python3
"""Pure policy and argv regressions for the fixed system VM workspace export."""

import contextlib
import errno
import fcntl
import importlib.util
import io
import json
import os
import pathlib
import secrets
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


workspace = load("system_vm_workspace", ROOT / "lib/vm/system-vm-workspace.py")
qemu = load("parent_qemu_workspace", ROOT / "lib/vm/parent-qemu.py")


def workspace_diagnostics(output):
    records = []
    for line in output.splitlines():
        record, recognized = workspace.decode_workspace_diagnostic(line)
        if recognized and record is not None:
            records.append(record)
    return records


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
    def test_runtime_root_verification_does_not_require_owner_control_helper(self):
        verify = mock.Mock()
        loader = mock.Mock()
        spec = SimpleNamespace(loader=loader)
        with (mock.patch.object(workspace.importlib.machinery, "SourceFileLoader",
                                return_value=loader) as source_loader,
              mock.patch.object(workspace.importlib.util, "spec_from_loader", return_value=spec),
              mock.patch.object(workspace.importlib.util, "module_from_spec",
                                return_value=SimpleNamespace(verify=verify)),
              mock.patch.object(workspace.subprocess, "run") as run):
            for version in sorted(workspace.REVIEWED_VIRTIOFSD_VERSIONS):
                with self.subTest(version=version):
                    run.return_value = SimpleNamespace(returncode=0, stdout=version + "\n")
                    workspace._verify_runtime_root()
            self.assertEqual(source_loader.call_count, 1)
            self.assertEqual(verify.call_count, 1)
            self.assertEqual(run.call_count, 1)
            source_loader.assert_called_with(
                "workspace_root_verifier", "/usr/lib/little-mester-vm/runtime-root.py")
            argv = run.call_args.args[0]
            self.assertEqual(argv[:3], ["/usr/bin/python3", "-I", "-c"])
            self.assertEqual(argv[4], str(workspace.RUNTIME_ROOT))
            self.assertIn("os.chroot(sys.argv[1])", argv[3])
            self.assertIn("os.execve('/usr/bin/virtiofsd'", argv[3])
            self.assertEqual(run.call_args.kwargs["env"], {
                "PATH": "/usr/bin", "LANG": "C", "LC_ALL": "C"})
            self.assertNotEqual(argv[0], "/usr/bin/virtiofsd")

    def test_pinned_root_version_probe_never_depends_on_a_host_virtiofsd(self):
        loader = mock.Mock()
        spec = SimpleNamespace(loader=loader)
        with (mock.patch.object(workspace.importlib.machinery, "SourceFileLoader",
                                 return_value=loader),
              mock.patch.object(workspace.importlib.util, "spec_from_loader", return_value=spec),
              mock.patch.object(workspace.importlib.util, "module_from_spec",
                                return_value=SimpleNamespace(verify=mock.Mock())),
              mock.patch.object(workspace.subprocess, "run", return_value=SimpleNamespace(
                  returncode=0, stdout="virtiofsd 1.13.2\n", stderr="")) as run):
            workspace._verify_runtime_root()
        argv = run.call_args.args[0]
        self.assertEqual(argv[0], "/usr/bin/python3")
        self.assertNotIn("/usr/bin/virtiofsd", argv[:1])
        self.assertIn("os.chroot(sys.argv[1])", argv[3])
        self.assertIn("os.execve('/usr/bin/virtiofsd'", argv[3])
        self.assertEqual(argv[4], str(workspace.RUNTIME_ROOT))

    def test_runtime_root_verification_refuses_unreviewed_or_failed_daemon_versions(self):
        loader = mock.Mock()
        spec = SimpleNamespace(loader=loader)
        with (mock.patch.object(workspace.importlib.machinery, "SourceFileLoader",
                                return_value=loader),
              mock.patch.object(workspace.importlib.util, "spec_from_loader", return_value=spec),
              mock.patch.object(workspace.importlib.util, "module_from_spec",
                                return_value=SimpleNamespace(verify=mock.Mock())),
              mock.patch.object(workspace.subprocess, "run") as run):
            for result in (SimpleNamespace(returncode=0, stdout="virtiofsd 1.13.1\n"),
                           SimpleNamespace(returncode=0, stdout="virtiofsd 1.14.0\n"),
                           SimpleNamespace(returncode=1, stdout="virtiofsd 1.13.2\n")):
                with self.subTest(result=result), self.assertRaisesRegex(
                        workspace.Refused, "reviewed virtiofsd"):
                    run.return_value = result
                    workspace._verify_runtime_root()

    def test_invalid_runtime_manifest_prevents_pinned_root_execution_probe(self):
        loader = mock.Mock()
        spec = SimpleNamespace(loader=loader)
        with (mock.patch.object(workspace.importlib.machinery, "SourceFileLoader",
                                 return_value=loader),
              mock.patch.object(workspace.importlib.util, "spec_from_loader", return_value=spec),
              mock.patch.object(workspace.importlib.util, "module_from_spec",
                                return_value=SimpleNamespace(
                                    verify=mock.Mock(side_effect=RuntimeError("bad root")))),
              mock.patch.object(workspace.subprocess, "run") as run,
              self.assertRaisesRegex(workspace.Refused, "bad root")):
            workspace._verify_runtime_root()
        run.assert_not_called()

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
    def test_production_and_candidate_dispatch_share_only_their_intended_paths(self):
        args = dict(
            shared_dir=pathlib.Path("/workspace"), socket_dir=pathlib.Path("/run/profile"),
            owner_uid=1000, socket_uid=1000, socket_gid=400, service_name="lmw-test",
            device=8, inode=19, lock_fds=(3,), unit="test.service")
        with (mock.patch.object(workspace, "_bootstrap_workspace_native") as native,
              mock.patch.object(workspace, "_bootstrap_workspace_custom_diagnostic") as diagnostic):
            workspace.bootstrap_workspace(**args)
            native.assert_called_once_with(**args)
            diagnostic.assert_not_called()

            native.reset_mock()
            diagnostic.reset_mock()
            staging = pathlib.Path("/run/test-staging")
            workspace.bootstrap_workspace(
                **(args | {"order": workspace.BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE,
                           "candidate_staging_root": staging,
                           "unit": "little-mester-vm-profile-012345abcdef-workspace-candidate.service"}))
            native.assert_not_called()
            self.assertEqual(diagnostic.call_count, 1)
            self.assertIs(diagnostic.call_args.kwargs["order"],
                          workspace.BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE)
            self.assertEqual(diagnostic.call_args.kwargs["candidate_staging_root"], staging)

    def test_production_native_start_writes_maps_then_exec_verifies_and_hands_off(self):
        owner = SimpleNamespace(pw_name="owner", pw_gid=1000)
        service = SimpleNamespace(pw_uid=901, pw_gid=902)
        maps = workspace.WorkspaceIdentityMaps(
            uid_map="0 901 1\n1000 1000 1\n",
            gid_map="0 902 1\n1000 1000 1\n1001 27 1\n")
        regular = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=0, st_nlink=1)
        directory = SimpleNamespace(st_mode=stat.S_IFDIR | 0o750, st_uid=0, st_gid=55)
        listener = mock.Mock()
        listener.fileno.return_value = 9
        real_read_text = pathlib.Path.read_text

        def read_text(path, *args, **kwargs):
            if str(path) in ("/proc/self/uid_map", "/proc/self/gid_map"):
                return "0 0 4294967295\n"
            return real_read_text(path, *args, **kwargs)

        def fstat(fd):
            if fd == workspace.LISTENER_FD:
                raise OSError(errno.EBADF, "listener fd is unused")
            return regular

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
            stack.enter_context(mock.patch.object(workspace.os, "write", return_value=2))
            stack.enter_context(mock.patch.object(workspace, "_pipe_line", return_value=b"U\n"))
            write_maps = stack.enter_context(
                mock.patch.object(workspace, "_write_and_verify_namespace_maps"))
            stack.enter_context(mock.patch.object(workspace.select, "select",
                                                  return_value=([14], [], [])))
            stack.enter_context(mock.patch.object(workspace.os, "read", return_value=b""))
            verify = stack.enter_context(
                mock.patch.object(workspace, "_verify_native_adapter_process"))
            notify = stack.enter_context(mock.patch.object(workspace, "_notify_mainpid"))

            workspace._bootstrap_workspace_native(
                shared_dir=pathlib.Path("/workspace"), socket_dir=pathlib.Path("/run/profile"),
                owner_uid=1000, socket_uid=1000, socket_gid=400, service_name="lmw-test",
                device=8, inode=19, lock_fds=(3,), unit="test.service")

        write_maps.assert_called_once_with(pathlib.Path("/proc/123"), maps)
        verify.assert_called_once_with(
            123, service=service, maps=maps, lock_fds=(3,), device=8, inode=19)
        notify.assert_called_once()
        self.assertEqual(notify.call_args.args[:2], (123, "test.service"))
        self.assertIn(mock.call(workspace.signal.SIGCHLD, workspace.signal.SIG_DFL),
                      signal_change.call_args_list)


class WorkspaceUnitGroupPolicyTests(unittest.TestCase):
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
        cases = (("lm-vm-control", "", "workspace daemon did not prove confinement"),
                 ("root", "", "workspace unit has unsafe notify, identity, or privilege state"),
                 ("lm-vm-control", "unexpected", "workspace unit has unsafe notify, identity, or privilege state"))
        for group, supplementary, message in cases:
            properties = "\n".join((
                "Type=notify", "NotifyAccess=all", "ActiveState=activating",
                "SubState=start-post", "MainPID=123456789", "ControlGroup=/system.slice/test",
                f"InvocationID={invocation}", "User=", f"Group={group}",
                f"SupplementaryGroups={supplementary}", "PrivateUsers=no",
                "NoNewPrivileges=yes",
                f"CapabilityBoundingSet={EXPECTED_BOOTSTRAP_CAP_NAMES}",
                "AmbientCapabilities="))

            real_stat = os.stat

            def stat_runtime_paths(path, *args, real_stat_fn=real_stat, **kwargs):
                if pathlib.Path(path) in (workspace.RUNTIME_ROOT, workspace.RUNTIME_VIRTIOFSD):
                    return SimpleNamespace(st_dev=1, st_ino=2)
                return real_stat_fn(path, *args, **kwargs)

            with self.subTest(group=group, supplementary=supplementary):
                with (mock.patch.object(workspace.os, "geteuid", return_value=0),
                      mock.patch.object(workspace.pwd, "getpwuid", return_value=owner),
                      mock.patch.object(workspace, "_private_service_account", return_value=service),
                      mock.patch.object(workspace.os, "getgrouplist", return_value=[1000]),
                      mock.patch.object(workspace, "workspace_identity_maps"),
                      mock.patch.object(workspace.subprocess, "run", return_value=SimpleNamespace(
                           returncode=0, stdout=properties, stderr="")),
                      mock.patch.object(workspace.os, "stat", side_effect=stat_runtime_paths),
                      mock.patch.object(workspace.time, "monotonic", side_effect=[0.0, 9.0]),
                      self.assertRaisesRegex(workspace.Refused, message)):
                    workspace.workspace_ready(
                        unit="little-mester-vm-workspace.service",
                        service_name="lm-vm-workspace", owner_uid=1000, device=1, inode=2)


class WorkspaceBootstrapParentTests(unittest.TestCase):
    """All fork, socket, namespace, signal, map-write and FD operations are mocked."""

    def setUp(self):
        stack = self.enterContext(contextlib.ExitStack())
        self.owner = SimpleNamespace(pw_name="owner", pw_gid=1000)
        self.service = SimpleNamespace(pw_uid=901, pw_gid=902)
        self.maps = workspace.workspace_identity_maps(
            service_uid=901, service_gid=902, owner_uid=1000, owner_gid=1000,
            supplementary_gids=[1000, 27])
        self.text = {
            "/proc/self/uid_map": "0 0 4294967295\n",
            "/proc/self/gid_map": "0 0 4294967295\n",
            "/proc/123/setgroups": "allow\n",
            "/proc/123/uid_map": self.maps.uid_map,
            "/proc/123/gid_map": self.maps.gid_map,
            "/proc/234/setgroups": "allow\n",
            "/proc/234/status": "Uid:\t901 901 901 901\nGid:\t902 902 902 902\nNSpid:\t234 1\n",
            "/proc/234/uid_map": self.maps.uid_map,
            "/proc/234/gid_map": self.maps.gid_map,
            "/proc/self/cgroup": "0::/system.slice/test.service\n",
            "/proc/234/cgroup": "0::/system.slice/test.service\n",
        }
        stack.enter_context(mock.patch.dict(workspace.os.environ, {"NOTIFY_SOCKET": "/test/notify"}))
        stack.enter_context(mock.patch.object(pathlib.Path, "read_text", autospec=True,
                                             side_effect=lambda path, *a, **kw: self.text[str(path)]))
        stack.enter_context(mock.patch.object(pathlib.Path, "read_bytes", autospec=True,
                                             side_effect=lambda path: self.text[str(path)].encode("ascii")))
        self.map_write = stack.enter_context(mock.patch.object(pathlib.Path, "write_text", autospec=True))
        for name in ("_verify_runtime_root", "_require_unused_service_uid",
                     "_require_bootstrap_only_cgroup", "verify_profile_share", "_publish_listener"):
            stack.enter_context(mock.patch.object(workspace, name))
        stack.enter_context(mock.patch.object(workspace, "_private_service_account", return_value=self.service))
        stack.enter_context(mock.patch.object(workspace.pwd, "getpwuid", return_value=self.owner))
        stack.enter_context(mock.patch.object(
            workspace.grp, "getgrnam", return_value=SimpleNamespace(gr_gid=55)))
        stack.enter_context(mock.patch.object(workspace.os, "getgrouplist", return_value=[1000, 27]))
        stack.enter_context(mock.patch.object(workspace.os, "getuid", return_value=0))
        stack.enter_context(mock.patch.object(workspace.os, "geteuid", return_value=0))
        stack.enter_context(mock.patch.object(workspace.os, "lstat", return_value=SimpleNamespace(
            st_mode=stat.S_IFDIR | 0o750, st_uid=0, st_gid=55)))
        self.regular = SimpleNamespace(
            st_mode=stat.S_IFREG | 0o600, st_uid=0, st_nlink=1, st_dev=7, st_ino=8)

        def fstat(fd):
            if fd == workspace.LISTENER_FD:
                raise OSError(errno.EBADF, "unused test FD")
            return self.regular

        self.fstat = stack.enter_context(mock.patch.object(workspace.os, "fstat", side_effect=fstat))
        def open_fd(path, *_args, **_kwargs):
            return 72 if str(path).startswith("/proc/self/fdinfo/") else 70

        stack.enter_context(mock.patch.object(workspace.os, "open", side_effect=open_fd))
        def readlink(path):
            if str(path).endswith("/80"):
                return "anon_inode:[pidfd]"
            if str(path).endswith("/81"):
                return "pid:[8]"
            return "pid:[8]"

        stack.enter_context(mock.patch.object(
            workspace.os, "readlink", side_effect=readlink))
        self.listener = mock.Mock()
        self.listener.fileno.return_value = 9
        stack.enter_context(mock.patch.object(workspace.socket, "socket", return_value=self.listener))
        self.pid_host_channel = mock.Mock()
        self.pid_child_channel = mock.Mock()
        record = workspace.PID1_HANDOFF_RECORD.pack(
            workspace.PID1_HANDOFF_MAGIC, workspace.PID1_HANDOFF_VERSION, 234, 7, 8)
        self.pid_host_channel.recvmsg.return_value = (
            record, [(workspace.socket.SOL_SOCKET, workspace.socket.SCM_RIGHTS,
                      struct.pack("ii", 80, 81))], 0, None)
        self.pid_host_channel.send.return_value = 1
        self.pid_child_channel.sendmsg.return_value = len(record)
        self.pid_child_channel.recv.return_value = workspace.PID1_HANDOFF_ACK
        stack.enter_context(mock.patch.object(
            workspace.socket, "socketpair",
            return_value=(self.pid_host_channel, self.pid_child_channel)))
        for name in ("chown", "chmod", "dup2"):
            stack.enter_context(mock.patch.object(workspace.os, name))
        self.pipe2 = stack.enter_context(mock.patch.object(
            workspace.os, "pipe2", side_effect=[(10, 11), (12, 13), (14, 15)]))
        self.fork = stack.enter_context(mock.patch.object(workspace.os, "fork", return_value=123))
        self.close = stack.enter_context(mock.patch.object(workspace.os, "close"))
        self.kill = stack.enter_context(mock.patch.object(workspace.os, "kill"))
        stack.enter_context(mock.patch.object(workspace.os, "waitpid", return_value=(123, 0)))
        self.pidfd_open = stack.enter_context(mock.patch.object(
            workspace.os, "pidfd_open", return_value=80))
        self.pidfd_kill = stack.enter_context(mock.patch.object(workspace.signal, "pidfd_send_signal"))
        self.write = stack.enter_context(mock.patch.object(workspace.os, "write"))
        self.write.return_value = 2
        def read_fd(fd, _size):
            return b"Pid:\t234\n" if fd == 72 else b""

        stack.enter_context(mock.patch.object(workspace.os, "read", side_effect=read_fd))
        stack.enter_context(mock.patch.object(
            workspace.fcntl, "ioctl", return_value=workspace.PID_NAMESPACE_NSTYPE))
        stack.enter_context(mock.patch.object(workspace.time, "monotonic", return_value=100.0))
        self.select = stack.enter_context(mock.patch.object(
            workspace.select, "select", side_effect=lambda fds, *a: ([] if fds == [80] else fds, [], [])))
        self.receive = stack.enter_context(mock.patch.object(
            workspace, "_pipe_line", side_effect=[b"U\n", b"R\n"]))
        self.notify = stack.enter_context(mock.patch.object(workspace, "_notify_mainpid"))

    @contextlib.contextmanager
    def candidate_scratch_mocks(self):
        unit = "little-mester-vm-profile-012345abcdef-workspace-candidate.service"
        staging = pathlib.Path("/run") / (unit.removesuffix(".service") + "-staging")
        scratch = workspace.CandidateScratch(
            staging_root=staging, child_name=".lm-proc-" + secrets.token_hex(8),
            root_identity=(1, secrets.randbelow(100000) + 1),
            run_identity=(2, secrets.randbelow(100000) + 1),
            staging_identity=(3, secrets.randbelow(100000) + 1),
            scratch_identity=(4, secrets.randbelow(100000) + 1),
            proc_mountpoint_identity=(5, secrets.randbelow(100000) + 1),
            service_uid=901, service_gid=902)
        with (mock.patch.object(workspace, "_create_candidate_scratch",
                                return_value=scratch) as create,
              mock.patch.object(workspace, "_cleanup_candidate_scratch") as cleanup):
            yield unit, staging, scratch, create, cleanup

    @contextlib.contextmanager
    def sender_namespace_mocks(self):
        with mock.patch.object(workspace, "_open_pid_namespace_for_children",
                                return_value=(71, (7, 8))):
            yield

    def launch(self, **changes):
        args = dict(shared_dir=pathlib.Path("/workspace"), socket_dir=pathlib.Path("/run/profile"),
                    owner_uid=1000, socket_uid=1000, socket_gid=400, service_name="lmw-test",
                    device=8, inode=19, lock_fds=(3,), unit="test.service")
        order = changes.get("order", workspace.BootstrapOrder.PRODUCTION)
        if order is workspace.BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE:
            unit = "little-mester-vm-profile-012345abcdef-workspace-candidate.service"
            args.update(unit=unit, candidate_staging_root=(
                pathlib.Path("/run") / (unit.removesuffix(".service") + "-staging")))
        workspace._bootstrap_workspace_custom_diagnostic(**(args | changes))

    def fail_candidate_before_scratch_cleanup(self, *, pidfd_exited: bool,
                                              inventory_members=None,
                                              inventory_error: BaseException | None = None):
        self.text["/proc/234/status"] = (
            "Uid:\t901 901 901 901\nGid:\t902 902 902 902\nNSpid:\t234 2\n")
        with self.candidate_scratch_mocks() as (_unit, _staging, scratch, _create, cleanup):
            self.receive.side_effect = [b"U\n", b"R\n"]
            pidfd_checks = 0

            def select(fds, *_args):
                nonlocal pidfd_checks
                if fds == [80]:
                    pidfd_checks += 1
                    return ([80] if pidfd_checks >= 2 and pidfd_exited else [], [], [])
                return (fds, [], [])

            with mock.patch.object(workspace.select, "select", side_effect=select):
                if inventory_error is not None:
                    with mock.patch.object(workspace, "_cgroup_members",
                                           side_effect=inventory_error):
                        with self.assertRaisesRegex(workspace.Refused, "mapped PID1"):
                            self.launch(order=workspace.BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE)
                else:
                    with mock.patch.object(workspace, "_cgroup_members",
                                           return_value=inventory_members):
                        with self.assertRaisesRegex(workspace.Refused, "mapped PID1"):
                            self.launch(order=workspace.BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE)
        return scratch, cleanup

    def test_parent_writes_exact_maps_and_hands_off_actual_host_pid(self):
        self.launch()
        self.assertEqual(self.map_write.call_args_list, [
            mock.call(pathlib.Path("/proc/123/uid_map"), self.maps.uid_map, encoding="ascii"),
            mock.call(pathlib.Path("/proc/123/gid_map"), self.maps.gid_map, encoding="ascii")])
        self.assertEqual(self.write.call_args_list, [
            mock.call(13, b"M\n"), mock.call(13, b"E\n")])
        self.notify.assert_called_once()
        self.assertEqual(self.notify.call_args.args[:2], (234, "test.service"))
        self.kill.assert_not_called()
        self.pidfd_kill.assert_not_called()
        self.pidfd_open.assert_not_called()
        self.pid_host_channel.send.assert_called_once_with(workspace.PID1_HANDOFF_ACK)
        for fd in (10, 11, 12, 13, 14, 15, 64, 72, 80, 81):
            self.close.assert_any_call(fd)

    def test_host_keeps_intermediate_channel_open_through_proc_verification(self):
        events = []
        original = self.text

        def read_text(path, *_args, **_kwargs):
            if str(path) == "/proc/234/status":
                events.append("host-proc-verification")
            return original[str(path)]

        self.notify.side_effect = lambda *_args: events.append("mainpid-notified")
        self.pid_host_channel.close.side_effect = lambda: events.append("host-channel-closed")
        with (mock.patch.object(pathlib.Path, "read_text", new=read_text),
              self.candidate_scratch_mocks()):
            self.receive.side_effect = [b"U\n", b"R\n"]
            self.launch(order=workspace.BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE)

        self.assertLess(events.index("host-proc-verification"),
                        events.index("mainpid-notified"))
        self.assertLess(events.index("mainpid-notified"),
                        events.index("host-channel-closed"))

    def test_host_timeout_during_mainpid_notification_closes_only_after_abort(self):
        events = []

        def fail_notify(*_args):
            events.append("mainpid-notification-failed")
            self.assertFalse(self.pid_host_channel.close.called)
            raise workspace.Refused("injected MainPID notification timeout")

        self.notify.side_effect = fail_notify
        self.pid_host_channel.close.side_effect = lambda: events.append("host-channel-abort")
        with self.candidate_scratch_mocks():
            self.receive.side_effect = [b"U\n", b"R\n"]
            with self.assertRaisesRegex(workspace.Refused, "notification timeout"):
                self.launch(order=workspace.BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE)

        self.assertLess(events.index("mainpid-notification-failed"),
                        events.index("host-channel-abort"))
        self.pidfd_kill.assert_called_once_with(80, workspace.signal.SIGKILL)
        self.kill.assert_not_called()

    def test_host_keeps_intermediate_unreaped_when_sigchld_was_ignored(self):
        events = []

        def set_signal(signum, handler):
            events.append((signum, handler))

        def fork():
            self.assertIn((workspace.signal.SIGCHLD, workspace.signal.SIG_DFL), events)
            return 123

        with (mock.patch.object(workspace.signal, "getsignal",
                                return_value=workspace.signal.SIG_IGN),
              mock.patch.object(workspace.signal, "signal", side_effect=set_signal),
              mock.patch.object(workspace.os, "fork", side_effect=fork)):
            self.launch()

        self.assertEqual(events, [
            (workspace.signal.SIGCHLD, workspace.signal.SIG_DFL),
            (workspace.signal.SIGCHLD, workspace.signal.SIG_IGN)])

    def test_candidate_transferred_pidfd_covers_numeric_use_until_intermediate_release(self):
        events = []

        def reap(pid, _options):
            events.append("intermediate-reaped")
            return pid, 0

        def write(_fd, payload):
            events.append({b"M\n": "map-release", b"E\n": "exec-release"}[payload])
            return 2

        responses = iter([b"U\n", b"R\n"])

        def receive(*_args, **_kwargs):
            response = next(responses)
            if response == b"R\n":
                # Readiness follows pivot cleanup and post-pivot proc checks.
                events.extend(("old-root-subtree-detached", "pid1-final-root-ready"))
            return response

        def recvmsg(*_args, **_kwargs):
            events.append("pidfd-received")
            return self.pid_host_channel.recvmsg.return_value

        def acknowledge(payload):
            self.assertEqual(payload, workspace.PID1_HANDOFF_ACK)
            events.append("intermediate-release-ack")
            return 1

        self.write.side_effect = write
        workspace.os.waitpid.side_effect = reap
        self.notify.side_effect = lambda *_args: events.append("notify")
        with self.candidate_scratch_mocks() as (_unit, staging, scratch, create, cleanup):
            self.receive.side_effect = receive
            self.pid_host_channel.recvmsg.side_effect = recvmsg
            self.pid_host_channel.send.side_effect = acknowledge
            cleanup.side_effect = lambda _scratch: events.append("parent-cleanup")
            workspace.os.pipe2.side_effect = [(10, 11), (12, 13), (14, 15)]
            self.launch(order=workspace.BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE)

        self.assertEqual(self.map_write.call_args_list, [
            mock.call(pathlib.Path("/proc/234/uid_map"), self.maps.uid_map, encoding="ascii"),
            mock.call(pathlib.Path("/proc/234/gid_map"), self.maps.gid_map, encoding="ascii")])
        self.assertEqual(self.notify.call_args.args[:2], (
            234, "little-mester-vm-profile-012345abcdef-workspace-candidate.service"))
        self.assertTrue(all(call.args[0] is not None for call in workspace.os.waitpid.call_args_list))
        self.assertLess(events.index("pidfd-received"), events.index("map-release"))
        self.assertLess(events.index("old-root-subtree-detached"), events.index("parent-cleanup"))
        self.assertLess(events.index("pid1-final-root-ready"), events.index("parent-cleanup"))
        self.assertLess(events.index("parent-cleanup"), events.index("exec-release"))
        self.assertLess(events.index("exec-release"), events.index("notify"))
        self.assertLess(events.index("notify"), events.index("intermediate-release-ack"))
        self.assertLess(events.index("intermediate-release-ack"),
                        events.index("intermediate-reaped"))
        create.assert_called_once_with(
            staging, unit=_unit, service_uid=self.service.pw_uid, service_gid=self.service.pw_gid)
        cleanup.assert_called_once_with(scratch)
        self.kill.assert_not_called()
        self.pidfd_kill.assert_not_called()
        self.pidfd_open.assert_not_called()

    def test_candidate_cleanup_failure_kills_pid1_and_prevents_exec_handoff(self):
        events = []
        responses = iter([b"U\n", b"R\n"])

        def receive(*_args, **_kwargs):
            response = next(responses)
            if response == b"R\n":
                events.append("pid1-ready")
            return response

        def fail_cleanup(_scratch):
            events.append("parent-cleanup")
            raise workspace.Refused("injected host scratch cleanup failure")

        with self.candidate_scratch_mocks() as (_unit, _staging, scratch, _create, cleanup):
            self.receive.side_effect = receive
            cleanup.side_effect = fail_cleanup
            with self.assertRaisesRegex(workspace.Refused, "scratch cleanup failure"):
                self.launch(order=workspace.BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE)

        self.assertLess(events.index("pid1-ready"), events.index("parent-cleanup"))
        self.assertEqual(self.write.call_args_list, [mock.call(13, b"M\n")])
        cleanup.assert_called_once_with(scratch)
        self.notify.assert_not_called()
        self.pidfd_kill.assert_called_once_with(80, workspace.signal.SIGKILL)
        self.kill.assert_not_called()

    def test_candidate_missing_transfer_never_signals_reported_numeric_pid(self):
        self.pid_host_channel.recvmsg.return_value = (b"", [], 0, None)
        with (self.candidate_scratch_mocks() as (_unit, _staging, _scratch, _create, cleanup),
              mock.patch.object(workspace, "_bootstrap_has_no_child_processes",
                                return_value=False),
              self.assertRaisesRegex(workspace.Refused, "peer closed before the handoff")):
            self.launch(order=workspace.BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE)

        self.kill.assert_not_called()
        self.pidfd_kill.assert_not_called()
        self.pidfd_open.assert_not_called()
        self.notify.assert_not_called()
        cleanup.assert_not_called()

    def test_candidate_transfer_timeout_before_received_pidfd_fails_closed(self):
        with (self.candidate_scratch_mocks(),
              mock.patch.object(workspace, "_bootstrap_has_no_child_processes",
                                return_value=False),
              mock.patch.object(workspace.select, "select", return_value=([], [], [])),
              self.assertRaisesRegex(workspace.Refused, "pidfd transfer timed out")):
            self.launch(order=workspace.BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE)

        self.pidfd_open.assert_not_called()
        self.pidfd_kill.assert_not_called()
        self.kill.assert_not_called()

    def test_candidate_nonzero_intermediate_exit_clears_reap_ownership(self):
        reaped = []
        workspace.os.waitpid.side_effect = lambda pid, options: (
            reaped.append((pid, options)) or (pid, 256))
        with self.candidate_scratch_mocks():
            self.receive.side_effect = [b"U\n", b"R\n"]
            with self.assertRaisesRegex(workspace.Refused, "did not exit cleanly"):
                self.launch(order=workspace.BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE)

        self.assertEqual(reaped, [(123, workspace.os.WNOHANG)])
        self.kill.assert_not_called()
        self.pidfd_kill.assert_called_once_with(80, workspace.signal.SIGKILL)
        self.close.assert_any_call(80)
        self.notify.assert_called_once()

    def test_candidate_failed_map_readback_never_releases_or_notifies(self):
        self.text["/proc/234/gid_map"] = "0 902 1\n1000 1000 1\n"
        with self.candidate_scratch_mocks():
            self.receive.side_effect = [b"U\n"]
            with self.assertRaisesRegex(workspace.Refused, "map readback differs"):
                self.launch(order=workspace.BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE)

        self.assertEqual(self.write.call_args_list, [])
        self.notify.assert_not_called()
        self.kill.assert_not_called()
        self.pidfd_kill.assert_called_once_with(80, workspace.signal.SIGKILL)

    def test_candidate_map_write_failure_never_releases_or_notifies(self):
        self.map_write.side_effect = OSError(errno.EPERM, "map write denied")
        with self.candidate_scratch_mocks():
            self.receive.side_effect = [b"U\n"]
            with self.assertRaisesRegex(workspace.Refused, "could not be written and read back"):
                self.launch(order=workspace.BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE)

        self.assertEqual(self.write.call_args_list, [])
        self.notify.assert_not_called()
        self.kill.assert_not_called()
        self.pidfd_kill.assert_called_once_with(80, workspace.signal.SIGKILL)

    def test_candidate_reap_timeout_escalates_without_releasing_live_child_ownership(self):
        waits = []
        current = [0.0]

        def monotonic():
            return current[0]

        def sleep(duration):
            current[0] += duration

        def waitpid(pid, options):
            waits.append((pid, options))
            return (0, 0) if options == workspace.os.WNOHANG else (pid, 0)

        workspace.os.waitpid.side_effect = waitpid
        with (self.candidate_scratch_mocks(),
              mock.patch.object(workspace.time, "monotonic", side_effect=monotonic),
              mock.patch.object(workspace.time, "sleep", side_effect=sleep),
              mock.patch.object(workspace, "_reap_namespace_intermediate",
                                side_effect=workspace.Refused("exit timed out")),
              self.assertRaisesRegex(workspace.Refused, "exit timed out")):
            self.receive.side_effect = [b"U\n", b"R\n"]
            self.launch(order=workspace.BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE)

        self.assertTrue(waits)
        self.assertTrue(all(pid == 123 and options == workspace.os.WNOHANG
                            for pid, options in waits))
        self.kill.assert_has_calls([
            mock.call(123, workspace.signal.SIGTERM),
            mock.call(123, workspace.signal.SIGKILL),
        ])
        self.assertLessEqual(current[0], 0.91)
        self.pidfd_kill.assert_called_once_with(80, workspace.signal.SIGKILL)
        self.notify.assert_called_once()

    def test_candidate_readiness_failure_never_notifies(self):
        with self.candidate_scratch_mocks():
            self.receive.side_effect = [b"U\n", b"not-ready\n"]
            with self.assertRaisesRegex(workspace.Refused, "readiness handshake"):
                self.launch(order=workspace.BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE)

        self.assertEqual(self.write.call_args_list, [mock.call(13, b"M\n")])
        self.notify.assert_not_called()
        self.kill.assert_not_called()
        self.pidfd_kill.assert_called_once_with(80, workspace.signal.SIGKILL)

    def test_candidate_notify_failure_cleans_pidfd_without_stale_child_cleanup(self):
        workspace.os.waitpid.return_value = (123, 0)
        self.notify.side_effect = workspace.Refused("notify acknowledgement failed")
        with self.candidate_scratch_mocks():
            self.receive.side_effect = [b"U\n", b"R\n"]
            with self.assertRaisesRegex(workspace.Refused, "notify acknowledgement"):
                self.launch(order=workspace.BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE)

        self.notify.assert_called_once()
        self.assertEqual(workspace.os.waitpid.call_count, 1)
        self.kill.assert_not_called()
        self.pidfd_kill.assert_called_once_with(80, workspace.signal.SIGKILL)
        self.close.assert_any_call(80)

    def test_uncertain_aborted_intermediate_reap_blocks_candidate_scratch_cleanup(self):
        waits = mock.Mock(side_effect=OSError(errno.EIO, "persistent injected wait error"))
        pidfd_checks = 0

        def select(fds, *_args):
            nonlocal pidfd_checks
            if fds == [80]:
                pidfd_checks += 1
                # First check is before host PID1 use; second is the abort-path
                # pidfd exit observation after the host sent SIGKILL.
                return ([80] if pidfd_checks >= 2 else [], [], [])
            return (fds, [], [])

        with (self.candidate_scratch_mocks() as (_unit, _staging, _scratch, _create, cleanup),
              mock.patch.object(workspace.os, "waitpid", waits),
              mock.patch.object(workspace.select, "select", side_effect=select),
              mock.patch.object(workspace, "_bootstrap_has_no_child_processes",
                                return_value=True) as cgroup_gate):
            self.receive.side_effect = [b"U\n", b"not-ready\n"]
            with self.assertRaisesRegex(workspace.Refused, "readiness handshake"):
                self.launch(order=workspace.BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE)

        waits.assert_called_once_with(123, workspace.os.WNOHANG)
        cgroup_gate.assert_not_called()
        cleanup.assert_not_called()
        self.pidfd_kill.assert_called_once_with(80, workspace.signal.SIGKILL)
        self.kill.assert_not_called()


    def test_candidate_cleanup_gate_refuses_live_descendants(self):
        _scratch, cleanup = self.fail_candidate_before_scratch_cleanup(
            pidfd_exited=True, inventory_members={os.getpid(), 234, 345})
        cleanup.assert_not_called()
        self.pidfd_kill.assert_called_once_with(80, workspace.signal.SIGKILL)
        self.kill.assert_not_called()

    def test_candidate_cleanup_gate_refuses_failed_cgroup_inventory(self):
        _scratch, cleanup = self.fail_candidate_before_scratch_cleanup(
            pidfd_exited=True,
            inventory_error=workspace.Refused("injected cgroup traversal failure"))
        cleanup.assert_not_called()
        self.pidfd_kill.assert_called_once_with(80, workspace.signal.SIGKILL)
        self.kill.assert_not_called()

    def test_candidate_cleanup_gate_refuses_unconfirmed_pidfd_exit(self):
        _scratch, cleanup = self.fail_candidate_before_scratch_cleanup(
            pidfd_exited=False, inventory_members={os.getpid()})
        cleanup.assert_not_called()
        self.pidfd_kill.assert_called_once_with(80, workspace.signal.SIGKILL)
        self.kill.assert_not_called()

    def test_candidate_cleanup_runs_only_after_pidfd_and_cgroup_confirm_exit(self):
        scratch, cleanup = self.fail_candidate_before_scratch_cleanup(
            pidfd_exited=True, inventory_members={os.getpid()})
        cleanup.assert_called_once_with(scratch)
        self.pidfd_kill.assert_called_once_with(80, workspace.signal.SIGKILL)
        self.kill.assert_not_called()

    def test_host_rejects_pid1_already_exited_before_receive_and_never_uses_numeric_kill(self):
        with (self.candidate_scratch_mocks(),
              mock.patch.object(workspace, "_bootstrap_has_no_child_processes",
                                return_value=False),
              mock.patch.object(workspace.select, "select",
                                side_effect=lambda fds, *_args:
                                ([80] if fds == [80] else fds, [], [])),
              self.assertRaisesRegex(workspace.Refused,
                                     "exited before its transferred pidfd")):
            self.launch(order=workspace.BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE)

        self.pidfd_kill.assert_called_once_with(80, workspace.signal.SIGKILL)
        self.kill.assert_not_called()
        self.pidfd_open.assert_not_called()
        self.map_write.assert_not_called()
        self.notify.assert_not_called()

    def test_transferred_namespace_identity_failure_closes_both_received_descriptors(self):
        def mismatch(fd):
            if fd == workspace.LISTENER_FD:
                raise OSError(errno.EBADF, "unused test FD")
            if fd == 81:
                return SimpleNamespace(st_dev=9, st_ino=10)
            return self.regular

        self.fstat.side_effect = mismatch
        with self.assertRaisesRegex(workspace.Refused, "differs from its record"):
            self.launch()

        self.close.assert_any_call(80)
        self.close.assert_any_call(81)
        self.notify.assert_not_called()

    def test_numeric_pid_reuse_simulation_only_signals_the_transferred_pidfd(self):
        # Procfs now shows a different UID at the reported number. Treat it as
        # an unrelated reused PID; the host must never open or numeric-signal it.
        self.text["/proc/234/status"] = (
            "Uid:\t777 777 777 777\nGid:\t778 778 778 778\nNSpid:\t234 1\n")
        with self.candidate_scratch_mocks():
            self.receive.side_effect = [b"U\n", b"R\n"]
            with self.assertRaisesRegex(workspace.Refused, "mapped PID1"):
                self.launch(order=workspace.BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE)

        self.pidfd_open.assert_not_called()
        self.pidfd_kill.assert_called_once_with(80, workspace.signal.SIGKILL)
        self.kill.assert_not_called()
        self.notify.assert_not_called()

    def test_truncated_and_extra_scm_rights_are_closed_and_refused(self):
        record = self.pid_host_channel.recvmsg.return_value[0]
        one_fd = struct.pack("i", 80)
        three_fds = struct.pack("iii", 80, 81, 82)
        for ancillary, flags in (
                ([(workspace.socket.SOL_SOCKET, workspace.socket.SCM_RIGHTS, one_fd)],
                 workspace.socket.MSG_CTRUNC),
                ([(workspace.socket.SOL_SOCKET, workspace.socket.SCM_RIGHTS, three_fds)], 0)):
            with self.subTest(flags=flags, ancillary=ancillary):
                self.pid_host_channel.recvmsg.return_value = (
                    record, ancillary, flags, None)
                with mock.patch.object(workspace.select, "select",
                                       return_value=([self.pid_host_channel], [], [])), \
                        self.assertRaisesRegex(workspace.Refused, "truncated or unexpected"):
                    workspace._receive_pid1_pidfd(self.pid_host_channel, 101.0)
                self.assertIn(mock.call(80), self.close.call_args_list)
                if len(ancillary[0][2]) == 12:
                    self.assertIn(mock.call(81), self.close.call_args_list)
                    self.assertIn(mock.call(82), self.close.call_args_list)

    def test_wrong_descriptor_order_and_wrong_namespace_type_close_both_fds(self):
        record = self.pid_host_channel.recvmsg.return_value[0]
        for descriptors, links in (
                ((81, 80), {80: "anon_inode:[pidfd]", 81: "pid:[8]"}),
                ((80, 81), {80: "anon_inode:[pidfd]", 81: "mnt:[8]"})):
            with self.subTest(descriptors=descriptors), \
                    mock.patch.object(workspace.os, "readlink",
                                       side_effect=lambda path, links=links:
                                       links[int(str(path).rsplit("/", 1)[1])]):
                self.close.reset_mock()
                self.pid_host_channel.recvmsg.return_value = (
                    record, [(workspace.socket.SOL_SOCKET, workspace.socket.SCM_RIGHTS,
                              struct.pack("ii", *descriptors))], 0, None)
                with mock.patch.object(workspace.select, "select",
                                       return_value=([self.pid_host_channel], [], [])), \
                        self.assertRaises(workspace.Refused):
                    workspace._receive_pid1_pidfd(self.pid_host_channel, 101.0)
                self.assertIn(mock.call(80), self.close.call_args_list)
                self.assertIn(mock.call(81), self.close.call_args_list)

    def test_empty_peer_eof_is_distinct_from_empty_malformed_transfer(self):
        with (mock.patch.object(workspace.select, "select",
                                return_value=([self.pid_host_channel], [], [])),
              self.assertRaisesRegex(workspace.Refused, "peer closed before the handoff")):
            self.pid_host_channel.recvmsg.return_value = (b"", [], 0, None)
            workspace._receive_pid1_pidfd(self.pid_host_channel, 101.0)

        for ancillary, flags in (
                ([(workspace.socket.SOL_SOCKET, workspace.socket.SCM_RIGHTS,
                   struct.pack("ii", 80, 81))], 0),
                ([], workspace.socket.MSG_CTRUNC)):
            with self.subTest(ancillary=ancillary, flags=flags):
                self.close.reset_mock()
                self.pid_host_channel.recvmsg.return_value = (b"", ancillary, flags, None)
                with (mock.patch.object(workspace.select, "select",
                                        return_value=([self.pid_host_channel], [], [])),
                      self.assertRaisesRegex(workspace.Refused, "truncated or unexpected")):
                    workspace._receive_pid1_pidfd(self.pid_host_channel, 101.0)
                if ancillary:
                    self.close.assert_has_calls([mock.call(80), mock.call(81)])

    def test_expected_pid_namespace_handle_is_opened_fstatted_and_retained(self):
        close = mock.Mock()
        with (mock.patch.object(workspace.os, "open", return_value=70) as open_fd,
              mock.patch.object(workspace.os, "fstat", return_value=self.regular) as fstat,
              mock.patch.object(workspace.os, "close", close)):
            self.assertEqual(workspace._open_pid_namespace_for_children(), (70, (7, 8)))
        open_fd.assert_called_once_with(
            "/proc/self/ns/pid_for_children", os.O_RDONLY | os.O_CLOEXEC)
        fstat.assert_called_once_with(70)
        close.assert_not_called()

    def test_expected_pid_namespace_handle_failures_report_stage_and_errno(self):
        with contextlib.redirect_stderr(io.StringIO()) as diagnostics:
            with (mock.patch.object(workspace.os, "open",
                                    side_effect=OSError(errno.EACCES, "private path")),
                  self.assertRaisesRegex(workspace.Refused, "handle is unavailable") as raised):
                workspace._open_pid_namespace_for_children()
        self.assertEqual(raised.exception.stage, "namespace-open")
        self.assertEqual(raised.exception.failure_errno, errno.EACCES)
        self.assertEqual(workspace_diagnostics(diagnostics.getvalue()), [{
            "kind": "pid1-handoff", "stage": "namespace-open",
            "errno": errno.EACCES, "error": "EACCES",
        }])

        with contextlib.redirect_stderr(io.StringIO()) as diagnostics:
            with (mock.patch.object(workspace.os, "open", return_value=70),
                  mock.patch.object(workspace.os, "fstat",
                                    side_effect=OSError(errno.EBADF, "bad handle")),
                  mock.patch.object(workspace.os, "close") as close,
                  self.assertRaisesRegex(workspace.Refused, "cannot be inspected") as raised):
                workspace._open_pid_namespace_for_children()
        self.assertEqual(raised.exception.stage, "namespace-fstat")
        self.assertEqual(raised.exception.failure_errno, errno.EBADF)
        close.assert_called_once_with(70)
        self.assertEqual(workspace_diagnostics(diagnostics.getvalue()), [{
            "kind": "pid1-handoff", "stage": "namespace-fstat",
            "errno": errno.EBADF, "error": "EBADF",
        }])

    def test_expected_pid_namespace_handle_close_error_preserves_evidence_error(self):
        with contextlib.redirect_stderr(io.StringIO()) as diagnostics:
            with (mock.patch.object(workspace.os, "open", return_value=70),
                  mock.patch.object(workspace.os, "fstat",
                                    side_effect=OSError(errno.EBADF, "bad handle")),
                  mock.patch.object(workspace.os, "close",
                                    side_effect=OSError(errno.EIO, "close failure")),
                  self.assertRaisesRegex(workspace.Refused, "cannot be inspected") as raised):
                workspace._open_pid_namespace_for_children()
        self.assertEqual(raised.exception.stage, "namespace-fstat")
        self.assertIn({
            "kind": "pid1-handoff", "stage": "namespace-close",
            "errno": errno.EIO, "error": "EIO",
        }, workspace_diagnostics(diagnostics.getvalue()))

    def test_host_checks_transferred_namespace_fd_identity_and_type(self):
        with (mock.patch.object(workspace.select, "select", return_value=([], [], [])),
              mock.patch.object(workspace, "_pidfd_info_reported_pid", return_value=234),
              mock.patch.object(workspace.os, "fstat", return_value=self.regular),
              mock.patch.object(workspace.os, "readlink", return_value="pid:[8]"),
              mock.patch.object(workspace.fcntl, "ioctl",
                                return_value=workspace.PID_NAMESPACE_NSTYPE),
              self.assertRaisesRegex(workspace.Refused, "differs from its record")):
            workspace._verify_received_pid1(234, 80, 81, (9, 10))

        with (mock.patch.object(workspace.select, "select", return_value=([], [], [])),
              mock.patch.object(workspace, "_pidfd_info_reported_pid", return_value=234),
              mock.patch.object(workspace.os, "fstat", return_value=self.regular),
              mock.patch.object(workspace.os, "readlink", return_value="pid:[8]"),
              mock.patch.object(workspace.fcntl, "ioctl", return_value=workspace.PID_NAMESPACE_NSTYPE + 1),
              self.assertRaisesRegex(workspace.Refused, "wrong namespace type")):
            workspace._verify_received_pid1(234, 80, 81, (7, 8))

    def test_host_rejects_pidfd_for_different_pid_and_bounds_fdinfo(self):
        with (mock.patch.object(workspace.select, "select", return_value=([], [], [])),
              mock.patch.object(workspace, "_pidfd_info_reported_pid", return_value=235),
              self.assertRaisesRegex(workspace.Refused, "different reported PID")):
            workspace._verify_received_pid1(234, 80, 81, (7, 8))

        with (mock.patch.object(workspace.os, "open", return_value=70),
              mock.patch.object(workspace.os, "read",
                                return_value=b"x" * (workspace.PID1_HANDOFF_FDINFO_LIMIT + 1)),
              mock.patch.object(workspace.os, "close") as close,
              self.assertRaisesRegex(workspace.Refused, "exceeds its fixed bound")):
            workspace._pidfd_info_reported_pid(80)
        close.assert_called_once_with(70)

    def test_host_allows_unavailable_ns_get_nstype_only_after_pid_fd_checks(self):
        with (mock.patch.object(workspace.select, "select", return_value=([], [], [])),
              mock.patch.object(workspace, "_pidfd_info_reported_pid", return_value=234),
              mock.patch.object(workspace.os, "fstat", return_value=self.regular),
              mock.patch.object(workspace.os, "readlink", return_value="pid:[8]"),
              mock.patch.object(workspace.fcntl, "ioctl",
                                side_effect=OSError(errno.ENOTTY, "unsupported ioctl"))):
            self.assertIsNone(workspace._verify_received_pid1(234, 80, 81, (7, 8)))

        with (mock.patch.object(workspace.select, "select", return_value=([], [], [])),
              mock.patch.object(workspace, "_pidfd_info_reported_pid", return_value=234),
              mock.patch.object(workspace.os, "fstat", return_value=self.regular),
              mock.patch.object(workspace.os, "readlink", return_value="pid:[8]"),
              mock.patch.object(workspace.fcntl, "ioctl",
                                side_effect=OSError(errno.EBADF, "bad descriptor")),
              self.assertRaisesRegex(workspace.Refused, "type cannot be verified")):
            workspace._verify_received_pid1(234, 80, 81, (7, 8))

    def test_sender_failure_diagnostic_contains_only_bounded_stage_and_errno(self):
        channel = mock.Mock()
        with contextlib.redirect_stderr(io.StringIO()) as diagnostics:
            with (mock.patch.object(workspace.os, "pidfd_open",
                                    side_effect=OSError(errno.ESRCH, "sensitive detail")),
                  mock.patch.object(workspace.os, "waitpid", return_value=(234, 0)),
                  self.assertRaisesRegex(workspace.Refused, "could not be pinned")):
                workspace._send_pid1_pidfd_and_wait_for_ack(234, channel, 11, 12, 14, 15)
        output = diagnostics.getvalue()
        self.assertIn({"kind": "pid1-handoff", "stage": "pidfd-open",
                       "errno": errno.ESRCH, "error": "ESRCH"},
                      workspace_diagnostics(output))
        self.assertNotIn("sensitive detail", output)
        channel.sendmsg.assert_not_called()

    def test_sender_send_and_release_errors_have_distinct_errno_stages(self):
        for stage, channel_error in (
                ("send", OSError(errno.EPIPE, "send detail")),
                ("release", OSError(errno.EAGAIN, "release detail"))):
            with self.subTest(stage=stage), contextlib.redirect_stderr(io.StringIO()) as output:
                channel = mock.Mock()
                if stage == "send":
                    channel.sendmsg.side_effect = channel_error
                else:
                    channel.sendmsg.return_value = workspace.PID1_HANDOFF_RECORD.size
                    channel.recv.side_effect = channel_error
                with (self.sender_namespace_mocks(),
                      mock.patch.object(workspace.os, "pidfd_open", return_value=80),
                      mock.patch.object(workspace.os, "close") as close,
                      mock.patch.object(workspace.os, "waitpid", return_value=(234, 0)),
                      self.assertRaises(workspace.Refused)):
                    workspace._send_pid1_pidfd_and_wait_for_ack(234, channel, 11, 12, 14, 15)
                self.assertEqual(close.call_args_list.count(mock.call(80)), 1)
                self.assertEqual(close.call_args_list.count(mock.call(71)), 1)
            diagnostic = output.getvalue()
            expected_errno = errno.EPIPE if stage == "send" else errno.EAGAIN
            expected_name = "EPIPE" if stage == "send" else "EAGAIN"
            self.assertIn({"kind": "pid1-handoff", "stage": stage,
                           "errno": expected_errno, "error": expected_name},
                          workspace_diagnostics(diagnostic))
            self.assertNotIn("detail", diagnostic)

    def test_sender_preserves_original_failure_when_direct_child_reap_cleanup_fails(self):
        channel = mock.Mock()
        with contextlib.redirect_stderr(io.StringIO()) as diagnostics:
            with (mock.patch.object(workspace.os, "pidfd_open",
                                    side_effect=OSError(errno.ESRCH, "pin detail")),
                  mock.patch.object(workspace.os, "waitpid",
                                    side_effect=ChildProcessError(errno.ECHILD, "reap detail")),
                  self.assertRaisesRegex(workspace.Refused, "could not be pinned")):
                workspace._send_pid1_pidfd_and_wait_for_ack(234, channel, 11, 12, 14, 15)
        output = diagnostics.getvalue()
        self.assertIn({"kind": "pid1-handoff", "stage": "pidfd-open",
                       "errno": errno.ESRCH, "error": "ESRCH"},
                      workspace_diagnostics(output))
        self.assertIn({"kind": "pid1-handoff", "stage": "abort-reap",
                       "errno": errno.ECHILD, "error": "ECHILD"},
                      workspace_diagnostics(output))
        self.assertNotIn("pin detail", output)
        self.assertNotIn("reap detail", output)

    def test_intermediate_transfer_failures_abort_and_reap_only_its_direct_child(self):
        channel = mock.Mock()
        with (mock.patch.object(workspace.os, "pidfd_open",
                                side_effect=OSError(errno.ESRCH, "injected pin failure")),
              mock.patch.object(workspace.os, "waitpid", return_value=(234, 0)) as waitpid,
              self.assertRaisesRegex(workspace.Refused, "could not be pinned")):
            workspace._send_pid1_pidfd_and_wait_for_ack(234, channel, 11, 12, 14, 15)
        channel.sendmsg.assert_not_called()
        self.kill.assert_not_called()
        self.pidfd_kill.assert_not_called()
        waitpid.assert_called_once_with(234, 0)

        channel = mock.Mock()
        def open_namespace(path, flags):
            self.assertEqual(path, "/proc/self/ns/pid_for_children")
            self.assertEqual(flags, os.O_RDONLY | os.O_CLOEXEC)
            return 71

        with (mock.patch.object(workspace.os, "pidfd_open", return_value=80),
              mock.patch.object(workspace.os, "open", side_effect=open_namespace) as open_fd,
              mock.patch.object(workspace.os, "fstat", return_value=self.regular),
              mock.patch.object(workspace.os, "close") as close,
              mock.patch.object(workspace.os, "waitpid", return_value=(234, 0)) as waitpid,
              self.assertRaisesRegex(workspace.Refused, "transfer failed")):
            channel.sendmsg.side_effect = OSError(errno.EPIPE, "injected send failure")
            workspace._send_pid1_pidfd_and_wait_for_ack(234, channel, 11, 12, 14, 15)
        open_fd.assert_called_once_with(
            "/proc/self/ns/pid_for_children", os.O_RDONLY | os.O_CLOEXEC)
        close.assert_has_calls([
            mock.call(11), mock.call(12), mock.call(14), mock.call(15),
            mock.call(80), mock.call(71)])
        self.assertEqual(close.call_args_list.count(mock.call(71)), 1)
        channel.recv.assert_not_called()
        waitpid.assert_called_once_with(234, 0)
        self.pidfd_kill.assert_called_once_with(80, workspace.signal.SIGKILL)

    def test_intermediate_eof_aborts_and_reaps_child_without_ack_timeout(self):
        events = []
        channel = mock.Mock()
        channel.sendmsg.side_effect = lambda *_args: (
            events.append("pidfd-sent") or workspace.PID1_HANDOFF_RECORD.size)
        channel.recv.side_effect = lambda _size: events.append("channel-eof") or b""

        def close(fd):
            events.append(f"close-{fd}")

        waits = 0

        def waitpid(pid, options):
            nonlocal waits
            self.assertEqual((pid, options), (234, 0))
            waits += 1
            if waits == 1:
                raise InterruptedError(errno.EINTR, "injected wait interruption")
            events.append("direct-child-reaped")
            return pid, 0

        with (self.sender_namespace_mocks(),
              mock.patch.object(workspace.os, "pidfd_open", return_value=80),
              mock.patch.object(workspace.os, "close", side_effect=close),
              mock.patch.object(workspace.os, "waitpid", side_effect=waitpid),
              mock.patch.object(workspace.time, "monotonic",
                                side_effect=AssertionError("intermediate timeout forbidden")),
              self.assertRaisesRegex(workspace.Refused, "channel closed")):
            workspace._send_pid1_pidfd_and_wait_for_ack(234, channel, 11, 12, 14, 15)

        self.assertLess(events.index("close-14"), events.index("pidfd-sent"))
        self.assertLess(events.index("close-15"), events.index("pidfd-sent"))
        self.assertLess(events.index("channel-eof"), events.index("direct-child-reaped"))
        self.assertEqual(waits, 2)
        self.pidfd_kill.assert_called_once_with(80, workspace.signal.SIGKILL)

    def test_ready_eof_and_notify_follow_closure_of_every_non_pid1_writer(self):
        # Model the three inherited references to ready_w explicitly. The host
        # closes its copy after the first fork; the intermediate must close its
        # copy after the PID1 fork; CLOEXEC drops PID1's copy only at exec.
        writers = {"host", "intermediate", "pid1"}
        events = []

        def close(fd):
            if fd == 11 and "intermediate" in writers:
                writers.remove("intermediate")
                events.append("intermediate-writer-closed")

        # This actual helper call verifies the intermediate closes both of its
        # unused pipe endpoints before it can wait for host release.
        channel = mock.Mock()
        channel.sendmsg.return_value = workspace.PID1_HANDOFF_RECORD.size

        def release(_size):
            self.assertEqual(writers, {"pid1"})
            self.assertNotIn("ready-eof", events)
            events.append("host-terminal-release")
            return workspace.PID1_HANDOFF_ACK

        channel.recv.side_effect = release
        with (self.sender_namespace_mocks(),
              mock.patch.object(workspace.os, "pidfd_open", return_value=80),
              mock.patch.object(workspace.os, "close", side_effect=close)):
            # The host's actual parent branch closes ready_w/release_r; model
            # that ownership transition before exercising the intermediate.
            writers.remove("host")
            events.append("host-writer-closed")
            workspace._send_pid1_pidfd_and_wait_for_ack(234, channel, 11, 12, 14, 15)

        self.assertEqual(writers, {"pid1"})
        self.assertLess(events.index("host-writer-closed"),
                        events.index("intermediate-writer-closed"))
        self.assertNotIn("ready-eof", events)
        writers.remove("pid1")  # PID1's CLOEXEC writer disappears at exec.
        events.append("ready-eof")
        self.assertEqual(writers, set())
        events.append("notify-mainpid")
        self.assertLess(events.index("intermediate-writer-closed"), events.index("ready-eof"))
        self.assertLess(events.index("ready-eof"), events.index("notify-mainpid"))

    def test_intermediate_release_barrier_spans_host_proc_and_mainpid_operations(self):
        events = []
        state = {"numeric_pid_reserved": True, "host_operations_active": True}
        channel = mock.Mock()
        channel.sendmsg.return_value = workspace.PID1_HANDOFF_RECORD.size

        def release_after_host_operations(_size):
            events.append("intermediate-waiting-with-unreaped-child")
            for operation in ("host-proc-verification", "host-mainpid-notification"):
                self.assertTrue(state["numeric_pid_reserved"])
                self.assertTrue(state["host_operations_active"])
                events.append(operation)
            state["host_operations_active"] = False
            events.append("host-terminal-release")
            return workspace.PID1_HANDOFF_ACK

        channel.recv.side_effect = release_after_host_operations
        with (self.sender_namespace_mocks(),
              mock.patch.object(workspace.os, "pidfd_open", return_value=80),
              mock.patch.object(workspace.os, "close"),
              mock.patch.object(workspace.time, "monotonic",
                                side_effect=AssertionError("intermediate timeout forbidden"))):
            workspace._send_pid1_pidfd_and_wait_for_ack(234, channel, 11, 12, 14, 15)

        self.assertTrue(state["numeric_pid_reserved"])
        self.assertFalse(state["host_operations_active"])
        self.assertLess(events.index("host-proc-verification"),
                        events.index("host-terminal-release"))
        self.assertLess(events.index("host-mainpid-notification"),
                        events.index("host-terminal-release"))
        # Only after terminal release may parent exit/adoption make the number
        # available; this is a model, not an attempt to trigger PID reuse.
        state["numeric_pid_reserved"] = False

    def test_host_ack_failure_signals_received_pidfd_and_only_direct_intermediate(self):
        self.pid_host_channel.send.side_effect = OSError(errno.EPIPE, "injected ack failure")
        with self.candidate_scratch_mocks():
            self.receive.side_effect = [b"U\n", b"R\n"]
            with self.assertRaisesRegex(workspace.Refused, "acknowledgement failed"):
                self.launch(order=workspace.BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE)

        self.notify.assert_called_once()
        self.pidfd_kill.assert_called_once_with(80, workspace.signal.SIGKILL)
        self.kill.assert_not_called()

    def test_cgroup_inventory_walk_errors_are_not_silently_treated_as_empty(self):
        root_base = pathlib.Path("/fake-cgroup")
        root = root_base / "system.slice/example.service"

        def root_error(_root, *, followlinks, onerror):
            self.assertFalse(followlinks)
            onerror(PermissionError(errno.EACCES, "injected root traversal failure"))
            yield from ()

        def descendant_error(_root, *, followlinks, onerror):
            self.assertFalse(followlinks)
            yield str(root), ["nested"], []
            onerror(PermissionError(errno.EACCES,
                                    "injected descendant traversal failure"))
            yield from ()

        for walk in (root_error, descendant_error):
            with self.subTest(walk=walk.__name__), self.assertRaisesRegex(
                    workspace.Refused, "could not be traversed"):
                workspace._cgroup_members(
                    "/system.slice/example.service", root_base=root_base, walk=walk)

    def test_cgroup_inventory_rejects_existing_directory_os_walk_did_not_visit(self):
        root_base = pathlib.Path("/fake-cgroup")
        root = root_base / "system.slice/example.service"

        def omit_descendant(_root, *, followlinks, onerror):
            self.assertFalse(followlinks)
            yield str(root), ["nested"], []

        with self.assertRaisesRegex(workspace.Refused, "unvisited directories"):
            workspace._cgroup_members(
                "/system.slice/example.service", root_base=root_base,
                walk=omit_descendant)

    def test_intermediate_opens_and_sends_both_fds_before_continue_and_final_ack(self):
        events = []

        channel = mock.Mock()
        channel.sendmsg.side_effect = lambda *_args: (
            events.append("pidfd-sent") or workspace.PID1_HANDOFF_RECORD.size)
        channel.recv.return_value = workspace.PID1_HANDOFF_ACK

        def open_pidfd(pid, flags):
            self.assertEqual((pid, flags), (234, 0))
            events.append("pidfd-opened-as-direct-parent")
            return 80

        def open_namespace(path, flags):
            self.assertEqual(path, "/proc/self/ns/pid_for_children")
            self.assertEqual(flags, os.O_RDONLY | os.O_CLOEXEC)
            events.append("namespace-opened-while-pid1-blocked")
            return 71

        self.write.side_effect = lambda _fd, _data: (
            events.append("pid1-continue-released") or 2)
        with (mock.patch.object(workspace.os, "pidfd_open", side_effect=open_pidfd),
              mock.patch.object(workspace.os, "open", side_effect=open_namespace) as open_fd,
              mock.patch.object(workspace.os, "fstat", return_value=self.regular),
              mock.patch.object(workspace.os, "close") as close):
            workspace._send_pid1_pidfd_and_wait_for_ack(234, channel, 11, 12, 14, 15)

        self.assertLess(events.index("pidfd-opened-as-direct-parent"),
                        events.index("pidfd-sent"))
        self.assertLess(events.index("namespace-opened-while-pid1-blocked"),
                        events.index("pid1-continue-released"))
        self.assertLess(events.index("pid1-continue-released"), events.index("pidfd-sent"))
        open_fd.assert_called_once_with(
            "/proc/self/ns/pid_for_children", os.O_RDONLY | os.O_CLOEXEC)
        channel.sendmsg.assert_called_once()
        ancillary = channel.sendmsg.call_args.args[1]
        self.assertEqual(struct.unpack("ii", ancillary[0][2]), (80, 71))
        payload = channel.sendmsg.call_args.args[0][0]
        self.assertEqual(workspace.PID1_HANDOFF_RECORD.unpack(payload),
                         (workspace.PID1_HANDOFF_MAGIC,
                          workspace.PID1_HANDOFF_VERSION, 234, 7, 8))
        self.assertEqual(channel.recv.call_args.args, (8,))
        close.assert_has_calls([
            mock.call(11), mock.call(12), mock.call(14), mock.call(15),
            mock.call(80), mock.call(71)])
        self.assertEqual(close.call_args_list.count(mock.call(71)), 1)

    def test_parent_refuses_map_readback_that_differs_from_the_exact_payload(self):
        self.text["/proc/123/gid_map"] = "0 902 1\n1000 1000 1\n"
        with self.assertRaisesRegex(workspace.Refused, "map readback differs"):
            self.launch()
        self.notify.assert_not_called()

    def test_occupied_fixed_descriptor_is_never_overwritten_or_closed(self):
        self.fstat.side_effect = None
        self.fstat.return_value = self.regular
        with self.assertRaisesRegex(workspace.Refused, "already occupied"):
            self.launch()
        self.fork.assert_not_called()
        self.close.assert_not_called()

    def test_wrong_pid_namespace_or_map_never_notifies(self):
        for key, value in (("/proc/234/status", "Uid: 901 901 901 901\nNSpid: 234 2\n"),
                           ("/proc/234/uid_map", "1000 1000 1\n")):
            with self.subTest(key=key):
                original = self.text[key]
                self.text[key] = value
                self.receive.side_effect = [b"U\n", b"R\n"]
                workspace.os.pipe2.side_effect = [(10, 11), (12, 13), (14, 15)]
                with self.assertRaisesRegex(workspace.Refused, "mapped PID1"):
                    self.launch()
                self.notify.assert_not_called()
                self.text[key] = original

    def test_setgroups_deny_is_not_silently_accepted(self):
        self.text["/proc/123/setgroups"] = "deny\n"
        with self.assertRaisesRegex(workspace.Refused, "setgroups=allow"):
            self.launch()
        self.map_write.assert_not_called()
        self.notify.assert_not_called()

    def test_old_cgroup_holder_refuses_before_any_fork(self):
        workspace._require_bootstrap_only_cgroup.side_effect = workspace.Refused("old holders")
        with self.assertRaisesRegex(workspace.Refused, "old holders"):
            self.launch()
        self.fork.assert_not_called()

    def test_reused_service_identity_refuses_before_any_fork(self):
        workspace._require_unused_service_uid.side_effect = workspace.Refused("live process")
        with self.assertRaisesRegex(workspace.Refused, "live process"):
            self.launch()
        self.fork.assert_not_called()

    def test_failed_notify_ack_kills_pid1_through_pidfd(self):
        self.notify.side_effect = workspace.Refused("ack timed out")
        with self.assertRaisesRegex(workspace.Refused, "ack timed out"):
            self.launch()
        self.pidfd_kill.assert_called_once_with(80, workspace.signal.SIGKILL)

    def test_unprivileged_or_nested_identity_context_never_forks(self):
        workspace.os.geteuid.return_value = 1000
        with self.assertRaisesRegex(workspace.Refused, "host root"):
            self.launch()
        workspace.os.geteuid.return_value = 0
        self.text["/proc/self/uid_map"] = "0 1000 1\n"
        with self.assertRaisesRegex(workspace.Refused, "host identity namespace"):
            self.launch()
        self.fork.assert_not_called()

    def test_child_unshare_failures_log_the_exact_namespace_stage(self):
        class ChildStopped(Exception):
            pass

        for failing_call, expected_step, expected_operation in (
                (1, "unshare-user-namespace", "unshare(CLONE_NEWUSER)"),
                (2, "unshare-mount-pid-network-namespaces",
                 "unshare(CLONE_NEWNS|CLONE_NEWPID|CLONE_NEWNET)")):
            with self.subTest(stage=expected_step):
                self.fork.return_value = 0
                workspace.os.pipe2.side_effect = [(10, 11), (12, 13), (14, 15)]
                self.receive.side_effect = [b"M\n"] if failing_call == 2 else []
                calls = [0]

                def unshare(_flags):
                    calls[0] += 1
                    return -1 if calls[0] == failing_call else 0

                libc = SimpleNamespace(unshare=mock.Mock(side_effect=unshare))
                output = io.StringIO()
                with (contextlib.redirect_stderr(output),
                      mock.patch.object(workspace.ctypes, "CDLL", return_value=libc),
                      mock.patch.object(workspace.ctypes, "get_errno", return_value=errno.EPERM),
                      mock.patch.object(workspace.os, "setgroups"),
                      mock.patch.object(workspace.os, "setresgid"),
                      mock.patch.object(workspace.os, "setresuid"),
                      mock.patch.object(workspace, "_bootstrap_failure_state") as collect_state,
                      mock.patch.object(workspace.os, "_exit", side_effect=ChildStopped)):
                    with self.assertRaises(ChildStopped):
                        self.launch()

                self.assertEqual(workspace_diagnostics(output.getvalue()), [{
                    "kind": "bootstrap", "stage": expected_step,
                    "syscall": expected_operation, "errno": errno.EPERM,
                    "error": "EPERM",
                }])
                self.assertNotIn("child_state", output.getvalue())
                self.assertEqual(libc.unshare.call_count, failing_call)
                collect_state.assert_not_called()

    def test_diagnostic_probe_failure_does_not_replace_original_stage_and_errno(self):
        class ChildStopped(Exception):
            pass

        self.fork.return_value = 0
        self.receive.side_effect = []
        diagnostic_error = "/sensitive/diagnostic/path"
        libc = SimpleNamespace(unshare=mock.Mock(return_value=-1))
        output = io.StringIO()
        with (contextlib.redirect_stderr(output),
              mock.patch.object(workspace.ctypes, "CDLL", return_value=libc),
              mock.patch.object(workspace.ctypes, "get_errno", return_value=errno.EPERM),
              mock.patch.object(workspace.os, "_exit", side_effect=ChildStopped)):
            with self.assertRaises(ChildStopped):
                self.launch()

        rendered = output.getvalue()
        self.assertEqual(workspace_diagnostics(rendered), [{
            "kind": "bootstrap", "stage": "unshare-user-namespace",
            "syscall": "unshare(CLONE_NEWUSER)", "errno": errno.EPERM,
            "error": "EPERM",
        }])
        self.assertNotIn(diagnostic_error, rendered)

    def test_unclassified_bootstrap_error_emits_no_exception_text_or_payload(self):
        private_text = "/sensitive/path and pid=781239"
        output = io.StringIO()
        with (contextlib.redirect_stderr(output),
              mock.patch.object(workspace, "_bootstrap_failure_state") as collect_state):
            workspace._report_workspace_bootstrap_failure(RuntimeError(private_text))
        self.assertEqual(workspace_diagnostics(output.getvalue()), [{
            "kind": "bootstrap", "stage": "bootstrap-refused",
            "syscall": "unknown", "errno": None, "error": "none",
        }])
        self.assertNotIn(private_text, output.getvalue())
        self.assertNotIn("781239", output.getvalue())
        collect_state.assert_not_called()


@unittest.skipUnless(sys.platform.startswith("linux"), "pidfd transport is Linux-only")
class WorkspacePidfdKernelTransportTests(unittest.TestCase):
    """Unprivileged kernel SCM_RIGHTS transport only, not namespace feasibility."""

    def test_direct_subprocess_transfers_live_pidfd_over_seqpacket(self):
        if (not hasattr(os, "pidfd_open") or not hasattr(socket, "SOCK_SEQPACKET")
                or not hasattr(socket, "SCM_RIGHTS")):
            self.skipTest("pidfd or SOCK_SEQPACKET/SCM_RIGHTS API is unavailable")
        flags = socket.SOCK_SEQPACKET | getattr(socket, "SOCK_CLOEXEC", 0)
        parent, child = socket.socketpair(socket.AF_UNIX, flags)
        script = r'''import errno,os,signal,socket,struct,sys
fd=int(sys.argv[1])
signal.alarm(6)
if not hasattr(os,"pidfd_open"):
 print("PIDFD_UNAVAILABLE api",flush=True); raise SystemExit(77)
try:
 pidfd=os.pidfd_open(os.getpid(),0)
except OSError as error:
 if error.errno==errno.ENOSYS:
  print("PIDFD_UNAVAILABLE errno=ENOSYS",flush=True); raise SystemExit(77)
 raise
namespace_fd=os.open("/proc/self/ns/pid",os.O_RDONLY|os.O_CLOEXEC)
info=os.fstat(namespace_fd)
record=struct.pack("!4sBIQQ",b"LMWP",2,os.getpid(),info.st_dev,info.st_ino)
channel=socket.socket(fileno=fd)
try:
  sent=channel.sendmsg([record],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,struct.pack("ii",pidfd,namespace_fd))])
  if sent!=len(record): raise SystemExit("short test handoff send")
  os.close(pidfd)
  os.close(namespace_fd)
  channel.settimeout(3.0)
  if channel.recv(8)!=b"A": raise SystemExit("test handoff acknowledgement missing")
finally:
  channel.close()
  for owned in (pidfd,namespace_fd):
   try: os.close(owned)
   except OSError: pass
'''
        process = None
        received_pidfd = None
        received_namespace_fd = None
        output = b""
        error_output = b""
        try:
            process = subprocess.Popen(
                [sys.executable, "-c", script, str(child.fileno())],
                pass_fds=(child.fileno(),), stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, close_fds=True)
            child.close()
            try:
                pid, received_pidfd, received_namespace_fd, identity = \
                    workspace._receive_pid1_pidfd(parent, workspace.time.monotonic() + 4.0)
            except workspace.Refused as receive_error:
                output, error_output = process.communicate(timeout=7)
                if (process.returncode == 77
                        and output in (b"PIDFD_UNAVAILABLE api\n",
                                       b"PIDFD_UNAVAILABLE errno=ENOSYS\n")):
                    self.skipTest("kernel pidfd_open syscall is unavailable")
                self.fail(f"unexpected kernel pidfd transport refusal: {receive_error}; "
                          f"child={process.returncode} stderr={error_output!r}")
            self.assertEqual(pid, process.pid)
            actual = os.fstat(received_namespace_fd)
            self.assertEqual(identity, (actual.st_dev, actual.st_ino))
            workspace._verify_received_pid1(
                pid, received_pidfd, received_namespace_fd, identity)
            workspace._ack_pid1_pidfd_transfer(parent)
            output, error_output = process.communicate(timeout=7)
            self.assertEqual(process.returncode, 0, error_output.decode("utf-8", "replace"))
            self.assertEqual(output, b"")
        finally:
            parent.close()
            child.close()
            if received_pidfd is not None:
                os.close(received_pidfd)
            if received_namespace_fd is not None:
                os.close(received_namespace_fd)
            if process is not None and process.poll() is None:
                # Closing the seqpacket endpoint tells the bounded child to exit;
                # its own alarm is the final cleanup backstop, not a PID signal.
                try:
                    process.communicate(timeout=7)
                except subprocess.TimeoutExpired:
                    self.fail("kernel transport subprocess exceeded its bounded lifetime")


class WorkspaceAbortedIntermediateTests(unittest.TestCase):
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
            status = workspace._reap_aborted_namespace_intermediate(123)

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
                    self.assertIsNone(workspace._reap_aborted_namespace_intermediate(123))
                self.assertEqual(waits.call_count, expected_calls)
                waits.assert_called_with(123, workspace.os.WNOHANG)
                kill.assert_not_called()

    def test_echild_wait_error_fails_closed_without_numeric_signal(self):
        error = ChildProcessError(errno.ECHILD, "injected lost child ownership")
        waits = mock.Mock(side_effect=error)
        with (mock.patch.object(workspace.os, "waitpid", waits),
              mock.patch.object(workspace.os, "kill") as kill,
              mock.patch.object(workspace.time, "monotonic", return_value=0.0)):
            self.assertIsNone(workspace._reap_aborted_namespace_intermediate(123))

        self.assertEqual(error.errno, errno.ECHILD)
        waits.assert_called_once_with(123, workspace.os.WNOHANG)
        kill.assert_not_called()

    def test_unexpected_nonzero_waitpid_result_fails_closed_without_signal(self):
        waits = mock.Mock(return_value=(124, 0))
        with (mock.patch.object(workspace.os, "waitpid", waits),
              mock.patch.object(workspace.os, "kill") as kill,
              mock.patch.object(workspace.time, "monotonic", return_value=0.0)):
            self.assertIsNone(workspace._reap_aborted_namespace_intermediate(123))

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
            self.assertIsNone(workspace._reap_aborted_namespace_intermediate(123))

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
            self.assertIsNone(workspace._reap_aborted_namespace_intermediate(123))

        self.assertEqual(signals, [workspace.signal.SIGTERM, workspace.signal.SIGKILL])
        self.assertLessEqual(current[0], 0.91)
        self.assertLessEqual(waits.call_count, 3 * 64)


class WorkspaceBootstrapRecipeOrchestrationTests(unittest.TestCase):
    """Mocked orchestration checks only; these do not prove kernel feasibility."""

    def test_native_adapter_enters_pinned_root_after_private_root_proc_and_workspace_setup(self):
        class NativeOperations:
            def __init__(self):
                self.events = []

            def create_native_mount_namespace(self):
                self.events.append("private-mount-namespace")

            def make_mount_tree_private(self):
                self.events.append("private-propagation")

            def bind_native_runtime_root_readonly(self):
                self.events.append("pinned-root-readonly")

            def bind_restricted_proc_view(self):
                self.events.append("restricted-proc-bind")

            def bind_verified_workspace(self, source, target, *, device, inode):
                self.workspace = (source, target, device, inode)
                self.events.append("assigned-workspace-bind")

            def enter_native_runtime_root(self, *, device, inode):
                self.root_workspace = (device, inode)
                self.events.append("enter-pinned-root")

        operations = NativeOperations()
        workspace._prepare_native_runtime_root(
            shared_dir=pathlib.Path("/assigned"), device=8, inode=19,
            operations=operations)

        self.assertEqual(operations.events, [
            "private-mount-namespace", "private-propagation", "pinned-root-readonly",
            "restricted-proc-bind", "assigned-workspace-bind", "enter-pinned-root",
        ])
        self.assertEqual(operations.workspace,
                         (pathlib.Path("/assigned"), workspace.RUNTIME_WORKSPACE, 8, 19))
        self.assertEqual(operations.root_workspace, (8, 19))
        self.assertNotIn("pivot-root", operations.events)
        self.assertNotIn("mount-fresh-proc", operations.events)

    def test_native_mount_namespace_and_proc_bind_are_explicit_and_recursive(self):
        operations = workspace.BootstrapOperations()
        with (mock.patch.object(workspace, "_syscall") as syscall,
              mock.patch.object(workspace, "_mount") as mount,
              mock.patch.object(workspace, "_verify_restricted_proc_view_bind") as verify):
            operations.create_native_mount_namespace()
            operations.make_mount_tree_private()
            operations.bind_restricted_proc_view()

        syscall.assert_called_once_with(
            "unshare", 0x00020000, bootstrap_step="unshare-native-mount-namespace",
            operation="unshare(CLONE_NEWNS)")
        self.assertEqual(mount.call_args_list[0], mock.call(
            None, pathlib.Path("/"), None, 16384 | 262144,
            bootstrap_step="make-mount-tree-private"))
        self.assertEqual(mount.call_args_list[1], mock.call(
            "/proc", workspace.RUNTIME_PROC, None, 4096 | 16384,
            bootstrap_step="bind-restricted-proc-view"))
        verify.assert_called_once_with()

    def test_pinned_runtime_root_is_bound_and_verified_readonly(self):
        directory = SimpleNamespace(st_mode=stat.S_IFDIR | 0o555)
        events = []
        operations = workspace.BootstrapOperations()
        with (mock.patch.object(workspace.os, "lstat", return_value=directory),
              mock.patch.object(workspace.os, "listdir", return_value=[]),
              mock.patch.object(workspace, "_mount",
                                side_effect=lambda *args, **kwargs: events.append((args, kwargs))),
              mock.patch.object(workspace.os, "statvfs",
                                return_value=SimpleNamespace(f_flag=os.ST_RDONLY))):
            operations.bind_native_runtime_root_readonly()

        self.assertEqual(events, [
            ((str(workspace.RUNTIME_ROOT), workspace.RUNTIME_ROOT, None, 4096),
             {"bootstrap_step": "bind-pinned-runtime-root"}),
            ((None, workspace.RUNTIME_ROOT, None, 4096 | 32 | 1),
             {"bootstrap_step": "remount-pinned-runtime-root-readonly"}),
        ])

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
              mock.patch.object(workspace, "_close_except", side_effect=close_except),
              mock.patch.object(workspace.os, "execve", side_effect=execve)):
            workspace._exec_native_virtiofsd(
                shared_dir=pathlib.Path("/assigned"), device=8, inode=19,
                lock_fds=(3, 4), exec_fd=5)

        self.assertEqual([event[0] for event in events], [
            "prepare", "inheritable", "inheritable", "close-except", "exec"])
        self.assertEqual(events[0][1], {
            "shared_dir": pathlib.Path("/assigned"), "device": 8, "inode": 19})
        self.assertIn(workspace.LISTENER_FD, events[3][1])
        self.assertIn(5, events[3][1])
        self.assertEqual(events[4][1], "/usr/bin/virtiofsd")
        self.assertEqual(events[4][2], workspace.build_virtiofsd_argv())
        self.assertEqual(events[4][3], {"PATH": "/usr/bin", "LANG": "C", "LC_ALL": "C"})
        self.assertFalse(hasattr(workspace, "VIRTIOFSD_CANDIDATES"))

    def test_restricted_proc_bind_requires_matching_masked_mount_topology(self):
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
            workspace.ProcMountEvidence("4", "/sys", str(target / "sys"),
                                        mount_options=frozenset(("ro", "nosuid", "nodev", "noexec")),
                                        filesystem="proc", source="proc",
                                        super_options=frozenset(("rw", "relatime")), device="0:42"),
        ]
        with mock.patch.object(workspace, "_proc_mount_records", return_value=rows):
            workspace._verify_restricted_proc_view_bind()

        weakened = [*rows[:3], workspace.ProcMountEvidence(
            "5", "/sys", str(target / "sys"),
            mount_options=frozenset(("rw", "nosuid", "nodev", "noexec")),
            filesystem="proc", source="proc",
            super_options=frozenset(("rw", "relatime")), device="0:42")]
        with mock.patch.object(workspace, "_proc_mount_records", return_value=weakened), \
                self.assertRaisesRegex(workspace.Refused, "differs from the service proc topology"):
            workspace._verify_restricted_proc_view_bind()

    class RecordingOperations:
        def __init__(self, fail_at=None, fail_occurrence=1):
            self.events = []
            self.fail_at = fail_at
            self.fail_occurrence = fail_occurrence
            self.failed_occurrences = 0

        def record(self, event):
            self.events.append(event)
            if event == self.fail_at:
                self.failed_occurrences += 1
                if self.failed_occurrences == self.fail_occurrence:
                    raise workspace.Refused("injected orchestration failure")

        def create_user_namespace(self):
            self.record("user-namespace")

        def create_production_mount_pid_network_namespaces(self):
            self.record("mapped-mount-pid-network")

        def create_candidate_pid_mount_namespaces(self):
            self.record("initial-pid-mount")

        def create_candidate_mount_network_namespaces(self):
            self.record("mapped-mount-network")

        def restore_mapped_namespace_root_identity(self):
            self.record("restore-mapped-root-identity")

        def make_mount_tree_private(self):
            self.record("private-propagation")

        def bind_minimal_root(self):
            self.record("bind-minimal-root")

        def mount_restricted_proc(self, _target):
            self.record("mount-restricted-proc")

        def verify_candidate_scratch(self, _scratch):
            self.record("verify-generated-scratch")

        def capture_candidate_proc_source(self, scratch):
            self.record("capture-current-proc-source")
            return workspace.PreparedProcMount(
                scratch=scratch, source_identity=(8, 10),
                pid_namespace_identity=(11, 22))

        def verify_candidate_proc_source(self, _prepared):
            self.record("reopen-verify-current-proc-source")

        def attach_prepared_proc(self, _prepared, _target):
            self.record("attach-path-proc")

        def verify_candidate_proc_before_pivot(self, _prepared, _target):
            self.record("verify-proc-source-and-target-before-pivot")

        def verify_candidate_proc_after_pivot(self, _prepared):
            self.record("verify-surviving-proc-after-pivot")

    @staticmethod
    def scratch():
        return workspace.CandidateScratch(
            staging_root=pathlib.Path("/run/candidate-staging"),
            child_name=".lm-proc-generated", root_identity=(1, 2), run_identity=(3, 4),
            staging_identity=(5, 6), scratch_identity=(7, 8),
            proc_mountpoint_identity=(9, 10), service_uid=901, service_gid=902)

    @staticmethod
    def map_barrier(operations):
        def await_maps():
            operations.record("parent-map-write-readback")
        return await_maps

    @classmethod
    def run_production(cls, operations):
        workspace._production_namespace_recipe(
            operations, cls.map_barrier(operations))

    @classmethod
    def run_candidate(cls, operations):
        workspace._candidate_parent_namespace_recipe(operations)
        return workspace._candidate_pid1_namespace_recipe(
            operations, cls.map_barrier(operations), cls.scratch())

    @staticmethod
    def assert_precedes(test, events, before, after):
        test.assertLess(events.index(before), events.index(after),
                        f"required relation {before} < {after} was not preserved")

    def test_reviewed_orders_preserve_distinct_namespace_owner_models(self):
        production = self.RecordingOperations()
        candidate = self.RecordingOperations()
        self.run_production(production)
        prepared_proc = self.run_candidate(candidate)
        workspace._prepare_final_root(
            candidate, order=workspace.BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE,
            prepared_proc=prepared_proc)

        self.assert_precedes(self, production.events, "user-namespace",
                             "parent-map-write-readback")
        self.assert_precedes(self, production.events, "parent-map-write-readback",
                             "restore-mapped-root-identity")
        self.assert_precedes(self, production.events, "restore-mapped-root-identity",
                             "mapped-mount-pid-network")
        self.assert_precedes(self, production.events, "mapped-mount-pid-network",
                             "private-propagation")

        self.assert_precedes(self, candidate.events, "initial-pid-mount",
                             "mount-restricted-proc")
        self.assert_precedes(self, candidate.events, "verify-generated-scratch",
                             "mount-restricted-proc")
        self.assert_precedes(self, candidate.events, "mount-restricted-proc",
                             "capture-current-proc-source")
        self.assert_precedes(self, candidate.events, "capture-current-proc-source",
                             "user-namespace")
        self.assert_precedes(self, candidate.events, "user-namespace",
                             "parent-map-write-readback")
        self.assert_precedes(self, candidate.events, "parent-map-write-readback",
                             "restore-mapped-root-identity")
        self.assert_precedes(self, candidate.events, "restore-mapped-root-identity",
                             "mapped-mount-network")
        self.assert_precedes(self, candidate.events, "mapped-mount-network",
                             "reopen-verify-current-proc-source")
        self.assertLess(candidate.events.index("mapped-mount-network"),
                        candidate.events.index("private-propagation", 2),
                        "mapped child mount/network namespaces need private propagation")
        self.assertLess(candidate.events.index("private-propagation", 2),
                        candidate.events.index("bind-minimal-root"))
        self.assert_precedes(self, candidate.events, "bind-minimal-root",
                             "attach-path-proc")
        self.assert_precedes(
            self, candidate.events, "attach-path-proc",
            "verify-proc-source-and-target-before-pivot")
        self.assertNotIn("detach-source-proc", candidate.events)
        self.assertEqual(
            workspace.BOOTSTRAP_PID_NAMESPACE_OWNERS[workspace.BootstrapOrder.PRODUCTION],
            workspace.PidNamespaceOwner.MAPPED_USER_NAMESPACE)
        self.assertEqual(
            workspace.BOOTSTRAP_PID_NAMESPACE_OWNERS[
                workspace.BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE],
            workspace.PidNamespaceOwner.INITIAL_USER_NAMESPACE)

    def test_pid_namespace_fd_is_opened_after_fork_before_continue_and_transfer(self):
        events = []
        channel = mock.Mock()
        channel.sendmsg.side_effect = lambda *_args: (
            events.append("pidfd-record-sent") or workspace.PID1_HANDOFF_RECORD.size)
        channel.recv.return_value = workspace.PID1_HANDOFF_ACK

        def fork():
            events.append("pid1-fork")
            return 234

        def open_namespace():
            events.append("pid-for-children-fd-opened")
            return 81, (7, 8)

        def write(fd, payload):
            self.assertEqual((fd, payload), (15, b"C\n"))
            events.append("pid1-continue-released")
            return 2

        with (mock.patch.object(workspace.os, "fork", side_effect=fork),
              mock.patch.object(workspace.os, "pidfd_open",
                                side_effect=lambda pid, _flags:
                                events.append(("pidfd-open", pid)) or 80),
              mock.patch.object(workspace, "_open_pid_namespace_for_children",
                                side_effect=open_namespace),
              mock.patch.object(workspace.os, "write", side_effect=write),
              mock.patch.object(workspace.os, "close"),
              mock.patch.object(workspace.signal, "pidfd_send_signal"),
              mock.patch.object(workspace.os, "waitpid")):
            pipe_ownership = [14, 15]
            pid = workspace._fork_pid1_and_handoff(
                channel, 11, 12, 14, 15, 101.0, pipe_ownership)

        self.assertEqual(pid, 234)
        self.assertEqual(pipe_ownership, [])
        self.assertLess(events.index("pid1-fork"), events.index("pid-for-children-fd-opened"))
        self.assertLess(events.index("pid-for-children-fd-opened"),
                        events.index("pid1-continue-released"))
        self.assertLess(events.index("pid1-continue-released"),
                        events.index("pidfd-record-sent"))

    def test_postfork_namespace_open_failure_kills_pinned_child_and_reaps_directly(self):
        events = []
        channel = mock.Mock()

        def waitpid(pid, options):
            events.append(("direct-child-reaped", pid, options))
            return pid, 0

        with (mock.patch.object(workspace.os, "fork",
                                side_effect=lambda: events.append("pid1-fork") or 234),
              mock.patch.object(workspace.os, "pidfd_open",
                                side_effect=lambda pid, _flags:
                                events.append(("pidfd-open", pid)) or 80),
              mock.patch.object(workspace, "_open_pid_namespace_for_children",
                                side_effect=workspace.Refused("injected postfork open failure")),
              mock.patch.object(workspace.os, "write") as write,
              mock.patch.object(workspace.os, "close"),
              mock.patch.object(workspace.signal, "pidfd_send_signal",
                                side_effect=lambda fd, sig:
                                events.append(("pidfd-kill", fd, sig))),
              mock.patch.object(workspace.os, "waitpid", side_effect=waitpid),
              mock.patch.object(workspace.os, "kill") as numeric_kill,
              contextlib.redirect_stderr(io.StringIO()),
              self.assertRaisesRegex(workspace.Refused, "injected postfork")):
            pipe_ownership = [14, 15]
            workspace._fork_pid1_and_handoff(
                channel, 11, 12, 14, 15, 101.0, pipe_ownership)

        self.assertLess(events.index("pid1-fork"), events.index(("pidfd-open", 234)))
        self.assertLess(events.index(("pidfd-open", 234)),
                        events.index(("pidfd-kill", 80, workspace.signal.SIGKILL)))
        self.assertLess(events.index(("pidfd-kill", 80, workspace.signal.SIGKILL)),
                        events.index(("direct-child-reaped", 234, 0)))
        write.assert_not_called()
        channel.sendmsg.assert_not_called()
        numeric_kill.assert_not_called()

    def test_pid1_continue_barrier_blocks_until_parent_writes_explicit_release(self):
        reader, writer = os.pipe2(os.O_CLOEXEC)
        waiting = threading.Event()
        continued = threading.Event()
        failures = []

        def await_continue():
            waiting.set()
            try:
                workspace._await_pid1_continue(reader, workspace.time.monotonic() + 2.0)
            except BaseException as error:
                failures.append(error)
            else:
                continued.set()

        child = threading.Thread(target=await_continue)
        try:
            child.start()
            self.assertTrue(waiting.wait(1.0))
            self.assertFalse(continued.wait(0.05))
            self.assertEqual(os.write(writer, b"C\n"), 2)
            child.join(2.0)
            self.assertFalse(child.is_alive())
            self.assertEqual(failures, [])
            self.assertTrue(continued.is_set())
        finally:
            os.close(writer)
            if child.is_alive():
                child.join(2.0)

    @unittest.skipUnless(sys.platform.startswith("linux"), "fork/pipe regression is Linux-only")
    def test_continue_reader_is_inherited_across_second_fork_and_writer_copies_reach_eof(self):
        watchdog = 10.0

        def reap(pid):
            while True:
                try:
                    return os.waitpid(pid, 0)
                except InterruptedError:
                    continue

        def terminate_and_reap(pid):
            # This is an exact direct child which remains unreaped, so its PID
            # cannot have been recycled between the timeout and this signal.
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            return reap(pid)

        def wait_bounded(pid, timeout):
            deadline = workspace.time.monotonic() + timeout
            while True:
                try:
                    waited, status = os.waitpid(pid, os.WNOHANG)
                except InterruptedError:
                    continue
                if waited == pid:
                    return status
                remaining = deadline - workspace.time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("forked child exceeded its independent deadline")
                workspace.select.select([], [], [], min(remaining, 0.01))

        def wait_for_event(fd, expected):
            deadline = workspace.time.monotonic() + watchdog
            while True:
                remaining = deadline - workspace.time.monotonic()
                if remaining <= 0 or not workspace.select.select(
                        [fd], [], [], remaining)[0]:
                    raise TimeoutError("forked child synchronization watchdog expired")
                event = os.read(fd, len(expected))
                if event != expected:
                    raise AssertionError("forked child sent an unexpected synchronization event")
                return

        for leaked_writer in (False, True):
            with self.subTest(leaked_writer=leaked_writer):
                reader, writer = os.pipe2(os.O_CLOEXEC)
                event_reader, event_writer = os.pipe2(os.O_CLOEXEC)
                ownership = [reader, writer]
                intermediate = None
                intermediate_reaped = False

                def send_continue(pid, _channel, _ready_writer, _release_reader,
                                  continue_reader, continue_writer):
                    child_reaped = False
                    writer_open = True
                    try:
                        os.close(continue_reader)
                        if os.write(continue_writer, b"C\n") != 2:
                            raise AssertionError("parent continue write was incomplete")
                        if not leaked_writer:
                            os.close(continue_writer)
                            writer_open = False
                        else:
                            # Keep the writer open until PID1 has consumed the
                            # continue record and confirmed EOF is not yet ready.
                            wait_for_event(event_reader, b"R\n")
                            os.close(continue_writer)
                            writer_open = False
                        status = wait_bounded(pid, watchdog)
                        child_reaped = True
                        if not os.WIFEXITED(status):
                            raise AssertionError("forked PID1 did not exit normally")
                        if os.WEXITSTATUS(status) != 0:
                            raise AssertionError("forked PID1 did not complete the pipe check")
                    finally:
                        if writer_open:
                            os.close(continue_writer)
                        if not child_reaped:
                            terminate_and_reap(pid)

                def await_continue_and_eof(child_reader, _deadline):
                    data = bytearray()
                    try:
                        while not data.endswith(b"\n"):
                            block = os.read(child_reader, 1)
                            if not block:
                                break
                            data.extend(block)
                        if data != b"C\n":
                            raise AssertionError("inherited reader missed the continue record")
                        if leaked_writer:
                            if workspace.select.select([child_reader], [], [], 0)[0]:
                                raise AssertionError(
                                    "intentionally leaked writer did not prevent pipe EOF")
                            if os.write(event_writer, b"R\n") != 2:
                                raise AssertionError("pipe synchronization event was incomplete")
                        eof = os.read(child_reader, 1)
                    finally:
                        os.close(child_reader)
                    if eof != b"":
                        raise AssertionError("inherited reader did not receive writer EOF")

                try:
                    with (mock.patch.object(workspace, "_send_pid1_pidfd_and_wait_for_ack",
                                            side_effect=send_continue),
                          mock.patch.object(workspace, "_await_pid1_continue",
                                            side_effect=await_continue_and_eof)):
                        intermediate = os.fork()
                        if intermediate == 0:
                            try:
                                pid1 = workspace._fork_pid1_and_handoff(
                                    mock.Mock(), 11, 12, reader, writer,
                                    workspace.time.monotonic() + 3.0, ownership)
                                os._exit(0 if pid1 >= 0 else 4)
                            except BaseException:
                                os._exit(5)

                        os.close(reader)
                        reader = -1
                        os.close(writer)
                        writer = -1
                        os.close(event_reader)
                        event_reader = -1
                        os.close(event_writer)
                        event_writer = -1
                        status = wait_bounded(intermediate, watchdog + 5.0)
                        intermediate_reaped = True
                        self.assertTrue(os.WIFEXITED(status))
                        self.assertEqual(os.WEXITSTATUS(status), 0)
                finally:
                    for fd in (reader, writer, event_reader, event_writer):
                        if fd >= 0:
                            os.close(fd)
                    if intermediate is not None and not intermediate_reaped:
                        try:
                            terminate_and_reap(intermediate)
                        except ChildProcessError:
                            # A bounded wait may have already killed and reaped it.
                            pass

    def test_each_recipe_stops_at_injected_operation_failure(self):
        production_steps = (
            "user-namespace", "parent-map-write-readback", "restore-mapped-root-identity",
            "mapped-mount-pid-network", "private-propagation")
        candidate_steps = (
            "initial-pid-mount", "private-propagation", "verify-generated-scratch",
            "mount-restricted-proc", "capture-current-proc-source", "user-namespace",
            "parent-map-write-readback", "restore-mapped-root-identity",
            "mapped-mount-network", "private-propagation",
            "reopen-verify-current-proc-source")
        for order, steps, run_recipe in (
                ("production", production_steps, self.run_production),
                ("candidate", candidate_steps, self.run_candidate)):
            for stage in set(steps):
                for occurrence in range(1, steps.count(stage) + 1):
                    with self.subTest(order=order, stage=stage, occurrence=occurrence):
                        operations = self.RecordingOperations(
                            fail_at=stage, fail_occurrence=occurrence)
                        with self.assertRaisesRegex(workspace.Refused,
                                                     "injected orchestration failure"):
                            run_recipe(operations)
                        self.assertEqual(operations.events[-1], stage)

    def test_both_recipes_share_root_pivot_and_handoff_without_early_exec(self):
        class FinalOperations:
            def __init__(self, recipe, fail_at=None):
                self.recipe = recipe
                self.events = []
                self.fail_at = fail_at

            def record(self, event):
                self.events.append(event)
                if event == self.fail_at:
                    raise workspace.Refused("injected root/handoff failure")

            def bind_minimal_root(self):
                self.record("minimal-root")

            def mount_restricted_proc(self, _target):
                self.record("restricted-proc")

            def attach_prepared_proc(self, _prepared, _target):
                self.record("attach-prepared-proc")

            def verify_candidate_proc_before_pivot(self, _prepared, _target):
                self.record("verify-proc-before-pivot")

            def verify_candidate_proc_after_pivot(self, _prepared):
                self.record("verify-surviving-proc-after-pivot")

            def bind_verified_workspace(self, _source, _target, *, device, inode):
                self.assert_identity = (device, inode)
                self.record("verified-workspace")

            def pivot_root_and_detach(self, *, number):
                self.pivot_abi = number
                self.record("pivot-detach")

            def prepare_descriptor_capability_handoff(self, **_kwargs):
                self.record("descriptor-capability-handoff")

        class ExecReached(Exception):
            pass

        observed = {}
        for order in (workspace.BootstrapOrder.PRODUCTION,
                      workspace.BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE):
            operations = FinalOperations(order)
            def exec_daemon(*_args):
                operations.events.append("exec")
                raise ExecReached

            with (mock.patch.object(workspace.os, "uname",
                                    return_value=SimpleNamespace(machine="x86_64")),
                  mock.patch.object(workspace.os, "execve", side_effect=exec_daemon) as execute):
                with self.assertRaises(ExecReached):
                    workspace._exec_workspace_pid1(
                        shared_dir=pathlib.Path("/assigned"), device=8, inode=19,
                        lock_fds=(3,), ready_fd=11, release_fd=12, deadline=100.0,
                        order=order,
                        prepared_proc=(workspace.PreparedProcMount(
                            scratch=self.scratch(), source_identity=(8, 19),
                            pid_namespace_identity=(4, 5))
                            if order is workspace.BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE
                            else None),
                        operations=operations)
            self.assertLess(operations.events.index("verified-workspace"),
                            operations.events.index("pivot-detach"))
            self.assertLess(operations.events.index("pivot-detach"),
                            operations.events.index("descriptor-capability-handoff"))
            if order is workspace.BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE:
                self.assertLess(
                    operations.events.index("verify-proc-before-pivot"),
                    operations.events.index("pivot-detach"))
                self.assertLess(
                    operations.events.index("pivot-detach"),
                    operations.events.index("verify-surviving-proc-after-pivot"))
                self.assertLess(
                    operations.events.index("verify-surviving-proc-after-pivot"),
                    operations.events.index("descriptor-capability-handoff"))
            self.assertLess(operations.events.index("descriptor-capability-handoff"),
                            operations.events.index("exec"))
            self.assertEqual(operations.assert_identity, (8, 19))
            self.assertEqual(operations.pivot_abi, 155)
            self.assertTrue(execute.called)
            observed[order] = operations.events

        self.assertLess(observed[workspace.BootstrapOrder.PRODUCTION].index("minimal-root"),
                        observed[workspace.BootstrapOrder.PRODUCTION].index("restricted-proc"))
        self.assertLess(observed[workspace.BootstrapOrder.PRODUCTION].index("restricted-proc"),
                        observed[workspace.BootstrapOrder.PRODUCTION].index("verified-workspace"))
        self.assertLess(
            observed[workspace.BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE].index(
                "minimal-root"),
            observed[workspace.BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE].index(
                "attach-prepared-proc"),
            "candidate final-root bind must precede attaching pinned proc")
        self.assertLess(
            observed[workspace.BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE].index(
                "attach-prepared-proc"),
            observed[workspace.BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE].index(
                "verify-proc-before-pivot"))
        self.assertLess(
            observed[workspace.BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE].index(
                "verify-proc-before-pivot"),
            observed[workspace.BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE].index(
                "verified-workspace"))
        self.assertLess(
            observed[workspace.BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE].index(
                "verified-workspace"),
            observed[workspace.BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE].index(
                "pivot-detach"))
        self.assertLess(
            observed[workspace.BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE].index(
                "pivot-detach"),
            observed[workspace.BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE].index(
                "verify-surviving-proc-after-pivot"))
        self.assertLess(
            observed[workspace.BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE].index(
                "verify-surviving-proc-after-pivot"),
            observed[workspace.BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE].index(
                "descriptor-capability-handoff"))
        self.assertNotIn("restricted-proc", observed[
            workspace.BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE])

        for order, stages in (
                (workspace.BootstrapOrder.PRODUCTION,
                 ("minimal-root", "restricted-proc", "verified-workspace",
                  "pivot-detach", "descriptor-capability-handoff")),
                (workspace.BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE,
                 ("minimal-root", "attach-prepared-proc", "verify-proc-before-pivot",
                  "verified-workspace", "pivot-detach", "verify-surviving-proc-after-pivot",
                  "descriptor-capability-handoff"))):
            for stage in stages:
                operations = FinalOperations(order, fail_at=stage)
                with self.subTest(order=order, stage=stage):
                    with (mock.patch.object(workspace.os, "uname",
                                            return_value=SimpleNamespace(machine="x86_64")),
                          mock.patch.object(workspace.os, "execve") as execute):
                        with self.assertRaisesRegex(workspace.Refused,
                                                     "injected root/handoff failure"):
                            workspace._exec_workspace_pid1(
                                shared_dir=pathlib.Path("/assigned"), device=8, inode=19,
                                lock_fds=(3,), ready_fd=11, release_fd=12, deadline=100.0,
                                order=order,
                                prepared_proc=(workspace.PreparedProcMount(
                                    scratch=self.scratch(), source_identity=(8, 19),
                                    pid_namespace_identity=(4, 5))
                                    if order is workspace.BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE
                                    else None),
                                operations=operations)
                    self.assertEqual(operations.events[-1], stage)
                    execute.assert_not_called()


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

    def test_pid1_mounts_fresh_readonly_proc_closes_handles_then_execs_only_pinned_daemon(self):
        events = []
        class ExecReached(Exception):
            pass
        with contextlib.ExitStack() as stack:
            mount = stack.enter_context(mock.patch.object(
                workspace, "_mount", side_effect=lambda *a, **kw: events.append(
                    kw["bootstrap_step"])))
            stack.enter_context(mock.patch.object(workspace.os, "stat", return_value=SimpleNamespace(st_dev=8, st_ino=19)))
            stack.enter_context(mock.patch.object(workspace.os, "open", side_effect=[70, 71]))
            stack.enter_context(mock.patch.object(
                workspace, "_verify_restricted_proc_mount",
                side_effect=lambda **_kwargs: events.append("verify-proc")))
            stack.enter_context(mock.patch.object(workspace.os, "uname", return_value=SimpleNamespace(machine="x86_64")))
            syscall = stack.enter_context(mock.patch.object(
                workspace, "_syscall", side_effect=lambda *a, **kw: events.append(
                    kw.get("operation", a[0]))))
            for name in ("chroot", "chdir", "fchdir", "set_inheritable", "write", "close"):
                stack.enter_context(mock.patch.object(workspace.os, name))
            close = stack.enter_context(mock.patch.object(workspace, "_close_except", side_effect=lambda *a: events.append("close")))
            stack.enter_context(mock.patch.object(workspace, "_exec_capabilities", side_effect=lambda: events.append("caps")))
            stack.enter_context(mock.patch.object(workspace, "_pipe_line", return_value=b"E\n"))
            execute = stack.enter_context(mock.patch.object(workspace.os, "execve", side_effect=ExecReached))
            with self.assertRaises(ExecReached):
                workspace._exec_workspace_pid1(
                    shared_dir=pathlib.Path("/assigned"), device=8, inode=19,
                    lock_fds=(3, 4), ready_fd=11, release_fd=12, deadline=112.0)
        for before, after in (
                ("bind-minimal-root", "mount-readonly-procfs"),
                ("mount-readonly-procfs", "verify-proc"),
                ("verify-proc", "bind-assigned-workspace"),
                ("bind-assigned-workspace", "pivot_root"),
                ("pivot_root", "make-old-root-slave"),
                ("make-old-root-slave", "umount2(MNT_DETACH)"),
                ("umount2(MNT_DETACH)", "close"),
                ("close", "caps")):
            self.assertLess(events.index(before), events.index(after))
        mounts_by_step = {call.kwargs["bootstrap_step"]: call for call in mount.call_args_list}
        self.assertEqual(mounts_by_step["bind-minimal-root"].args[:4],
                         (str(workspace.RUNTIME_ROOT), workspace.RUNTIME_ROOT, None, 4096))
        self.assertEqual(mounts_by_step["mount-readonly-procfs"].args[:4],
                         ("proc", workspace.RUNTIME_ROOT / "proc", "proc", 15))
        self.assertEqual(mounts_by_step["bind-assigned-workspace"].args[:4],
                         ("/assigned", workspace.RUNTIME_ROOT / "workspace", None, 4096))
        syscall.assert_any_call("syscall", 155, b".", b".",
                                bootstrap_step="pivot-root",
                                operation="pivot_root")
        syscall.assert_any_call("umount2", b".", 2,
                                bootstrap_step="detach-old-root",
                                operation="umount2(MNT_DETACH)")
        self.assertEqual(close.call_args.args[0],
                         {0, 1, 2, 3, 4, 11, 12, workspace.LISTENER_FD})
        self.assertEqual(execute.call_args,
                          mock.call("/usr/bin/virtiofsd", workspace._build_diagnostic_chroot_argv(),
                                    {"PATH": "/usr/bin", "LANG": "C", "LC_ALL": "C"}))

    def test_pivot_detaches_whole_old_root_then_closes_both_root_fds_before_return(self):
        events = []

        def syscall(_name, *_args, operation, **_kwargs):
            events.append(operation)

        def mount(_source, _target, _kind, _flags, *, bootstrap_step):
            events.append(bootstrap_step)

        def fchdir(fd):
            events.append(f"fchdir-{fd}")

        with (mock.patch.object(workspace.os, "open", side_effect=[70, 71]),
              mock.patch.object(workspace.os, "fchdir", side_effect=fchdir),
              mock.patch.object(workspace.os, "chdir", side_effect=lambda path:
                                events.append(f"chdir-{path}")),
              mock.patch.object(workspace.os, "close", side_effect=lambda fd:
                                events.append(f"close-{fd}")),
              mock.patch.object(workspace, "_syscall", side_effect=syscall),
              mock.patch.object(workspace, "_mount", side_effect=mount)):
            workspace.BootstrapOperations().pivot_root_and_detach(number=155)

        for before, after in (
                ("fchdir-71", "pivot_root"),
                ("pivot_root", "fchdir-70"),
                ("fchdir-70", "make-old-root-slave"),
                ("make-old-root-slave", "umount2(MNT_DETACH)"),
                ("umount2(MNT_DETACH)", "close-71"),
                ("close-71", "close-70"),
                ("close-70", "chdir-/")):
            self.assertLess(events.index(before), events.index(after))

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

    def test_effective_bind_property_requires_exactly_one_intended_recursive_bind(self):
        source = self.home / "path-safe_2"
        destination = workspace.SHARE_DIR
        dropin = workspace._systemd_bind_path(source)
        self.assertEqual(dropin,
                         f"[Service]\nBindPaths={source}:{destination}\n")
        self.assertTrue(workspace.effective_bind_paths_match(
            f"{source}:{destination}:rbind", source, destination))
        self.assertFalse(workspace.effective_bind_paths_match(
            f"{source}:{destination}:{source}:{destination}:rbind", source, destination))
        self.assertFalse(workspace.effective_bind_paths_match(
            f"/wrong:{destination}:rbind", source, destination))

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
        self.assertIn('"--sandbox", "chroot"', helper)  # diagnostic-only candidate recipe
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

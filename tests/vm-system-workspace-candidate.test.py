#!/usr/bin/env python3
"""Mocked path and policy checks for the unapproved workspace-order candidate."""

import dataclasses
import errno
import importlib.util
import pathlib
import secrets
import stat
import sys
import unittest
from types import SimpleNamespace
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "system_vm_workspace_candidate", ROOT / "lib/vm/system-vm-workspace.py")
workspace = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = workspace
SPEC.loader.exec_module(workspace)


class CandidateProcPathTests(unittest.TestCase):
    @staticmethod
    def directory(*, device, inode, mode=0o755, uid=0, gid=0):
        return SimpleNamespace(st_mode=stat.S_IFDIR | mode, st_dev=device, st_ino=inode,
                               st_uid=uid, st_gid=gid)

    @staticmethod
    def scratch():
        unit = "little-mester-vm-profile-012345abcdef-workspace-candidate.service"
        staging = pathlib.Path("/run") / (unit.removesuffix(".service") + "-staging")
        return workspace.CandidateScratch(
            staging_root=staging, child_name=".lm-proc-" + secrets.token_hex(8),
            root_identity=(1, secrets.randbelow(100000) + 1),
            run_identity=(2, secrets.randbelow(100000) + 1),
            staging_identity=(3, secrets.randbelow(100000) + 1),
            scratch_identity=(4, secrets.randbelow(100000) + 1),
            proc_mountpoint_identity=(5, secrets.randbelow(100000) + 1),
            service_uid=901, service_gid=902)

    @staticmethod
    def proc_row(mount_id, target, options="ro,nosuid,nodev,noexec", *, fs="proc", root="/"):
        return f"{mount_id} 1 0:99 {root} {target} {options} - {fs} proc rw\n"

    @classmethod
    def mountinfo(cls, scratch, *, source_id="41", target_id=None,
                  source_options="ro,nosuid,nodev,noexec", source_fs="proc", source_root="/"):
        rows = ["10 1 0:1 / /run rw - tmpfs tmpfs rw\n",
                f"20 10 0:1 /candidate {scratch.staging_root} rw - tmpfs tmpfs rw\n",
                cls.proc_row(source_id, scratch.proc_path, source_options,
                             fs=source_fs, root=source_root)]
        if target_id is not None:
            rows.append(cls.proc_row(target_id, workspace.RUNTIME_ROOT / "proc"))
        return "".join(rows).encode("ascii")

    def mapped_fixture(self, scratch, *, pidns=(11, 22), target_mode=0o555,
                       source_identity=None):
        identity = source_identity or (
            secrets.randbelow(1000) + 1, secrets.randbelow(100000) + 1)
        paths = {
            pathlib.Path("/"): self.directory(
                device=scratch.root_identity[0], inode=scratch.root_identity[1]),
            pathlib.Path("/run"): self.directory(
                device=scratch.run_identity[0], inode=scratch.run_identity[1]),
            scratch.staging_root: self.directory(
                device=scratch.staging_identity[0], inode=scratch.staging_identity[1],
                mode=0o711, uid=65534, gid=65534),
            scratch.scratch_path: self.directory(
                device=scratch.scratch_identity[0], inode=scratch.scratch_identity[1],
                mode=0o700),
            scratch.proc_path: self.directory(
                device=identity[0], inode=identity[1], mode=0o555, uid=65534, gid=65534),
            workspace.RUNTIME_ROOT / "proc": self.directory(
                device=90, inode=secrets.randbelow(100000) + 1, mode=target_mode),
        }
        listing = {scratch.staging_root: [scratch.child_name],
                   scratch.scratch_path: [workspace._CANDIDATE_PROC_CHILD]}
        return identity, paths, listing, pidns

    def test_generated_scratch_is_private_and_owned_by_exact_service_ids(self):
        unit = "little-mester-vm-profile-012345abcdef-workspace-candidate.service"
        staging = pathlib.Path("/run") / (unit.removesuffix(".service") + "-staging")
        name = ".lm-proc-" + secrets.token_hex(8)
        child, proc = staging / name, staging / name / workspace._CANDIDATE_PROC_CHILD
        metadata = {
            pathlib.Path("/"): self.directory(device=1, inode=2),
            pathlib.Path("/run"): self.directory(device=2, inode=3),
            staging: self.directory(device=3, inode=4, mode=0o711),
            child: self.directory(device=4, inode=5, mode=0o700, uid=901, gid=902),
            proc: self.directory(device=4, inode=6, mode=0o700, uid=901, gid=902),
        }
        entries = {staging: [], child: [workspace._CANDIDATE_PROC_CHILD], proc: []}
        runtime_mountinfo = (
            f"10 1 0:1 / /run rw - tmpfs tmpfs rw\n"
            f"20 10 0:1 /candidate {staging} rw - tmpfs tmpfs rw\n").encode()

        def create_temp(*, prefix, dir):
            self.assertEqual((prefix, dir), (".lm-proc-", staging))
            entries[staging] = [name]
            return str(child)

        with (mock.patch.object(workspace.os, "lstat",
                                side_effect=lambda path: metadata[pathlib.Path(path)]),
              mock.patch.object(workspace.os, "listdir",
                                side_effect=lambda path: entries[pathlib.Path(path)]),
              mock.patch.object(pathlib.Path, "read_bytes", return_value=runtime_mountinfo),
              mock.patch.object(workspace.tempfile, "mkdtemp", side_effect=create_temp) as mkdtemp,
              mock.patch.object(workspace.os, "chown") as chown,
              mock.patch.object(workspace.os, "chmod") as chmod,
              mock.patch.object(workspace.os, "mkdir") as mkdir):
            result = workspace._create_candidate_scratch(
                staging, unit=unit, service_uid=901, service_gid=902)

        self.assertEqual(result.child_name, name)
        self.assertEqual((result.service_uid, result.service_gid), (901, 902))
        self.assertEqual(stat.S_IMODE(metadata[staging].st_mode), 0o711)
        self.assertFalse(stat.S_IMODE(metadata[staging].st_mode) & 0o044)
        mkdtemp.assert_called_once_with(prefix=".lm-proc-", dir=staging)
        self.assertEqual(chown.call_args_list, [
            mock.call(child, 901, 902, follow_symlinks=False),
            mock.call(proc, 901, 902, follow_symlinks=False)])
        self.assertEqual(chmod.call_args_list, [
            mock.call(child, 0o700, follow_symlinks=False),
            mock.call(proc, 0o700, follow_symlinks=False)])
        mkdir.assert_called_once_with(proc, mode=0o700)

    def test_source_and_target_are_verified_by_current_path_with_local_mount_ids(self):
        scratch = self.scratch()
        identity, paths, listing, pidns = self.mapped_fixture(scratch)
        prepared = workspace.PreparedProcMount(scratch, identity, pidns)
        target = workspace.RUNTIME_ROOT / "proc"
        mountinfo = [self.mountinfo(scratch), self.mountinfo(scratch),
                     self.mountinfo(scratch), self.mountinfo(scratch, target_id="97")]

        def stat_path(path):
            path = pathlib.Path(path)
            if path == target:
                return self.directory(device=identity[0], inode=identity[1], mode=0o555)
            if path == pathlib.Path("/proc/self/ns/pid"):
                return SimpleNamespace(st_dev=pidns[0], st_ino=pidns[1])
            return paths[path]

        with (mock.patch.object(workspace.os, "lstat",
                                side_effect=lambda path: paths[pathlib.Path(path)]),
              mock.patch.object(workspace.os, "stat", side_effect=stat_path),
              mock.patch.object(workspace.os, "listdir",
                                side_effect=lambda path: listing[pathlib.Path(path)]) as listdir,
              mock.patch.object(workspace, "_pid_namespace_identity", return_value=pidns),
              mock.patch.object(pathlib.Path, "read_bytes", side_effect=mountinfo) as read_mountinfo,
              mock.patch.object(workspace, "_mount") as mount,
              mock.patch.object(workspace, "_verify_restricted_proc_mount",
                                wraps=workspace._verify_restricted_proc_mount) as verify_mount):
            workspace.BootstrapOperations().attach_prepared_proc(prepared, target)

        self.assertEqual(mount.call_args,
                         mock.call(str(scratch.proc_path), target, None, 4096,
                                   bootstrap_step="attach-prepared-proc"))
        self.assertNotIn("/proc/self/fd/", str(mount.call_args.args[0]))
        self.assertNotIn("/proc/self/fd/", str(mount.call_args.args[1]))
        self.assertEqual(read_mountinfo.call_count, 4)
        self.assertFalse(any(pathlib.Path(call.args[0]) == scratch.staging_root
                             for call in listdir.call_args_list))
        checks = [call.kwargs["records"] for call in verify_mount.call_args_list
                  if "records" in call.kwargs]
        source = next(row for row in checks[0] if row.mountpoint == str(scratch.proc_path))
        self.assertEqual(verify_mount.call_args_list[-1].kwargs["target"], target)
        self.assertEqual(verify_mount.call_args_list[-1].kwargs["identity"], identity)
        with mock.patch.object(pathlib.Path, "read_bytes", return_value=mountinfo[-1]):
            attached = next(row for row in workspace._proc_mount_records()
                            if row.mountpoint == str(target))
        self.assertNotEqual(source.mount_id, attached.mount_id)
        self.assertEqual((source.filesystem, source.root, source.mount_options),
                         (attached.filesystem, attached.root, attached.mount_options))
        self.assertNotIn("fd", {field.name for field in dataclasses.fields(prepared)})

    def test_path_source_and_pid_namespace_mutations_refuse_before_mount(self):
        for mutation in ("path", "options", "filesystem", "root", "pidns"):
            with self.subTest(mutation=mutation):
                scratch = self.scratch()
                identity, paths, listing, pidns = self.mapped_fixture(scratch)
                if mutation == "path":
                    original = paths[scratch.staging_root]
                    paths[scratch.staging_root] = self.directory(
                        device=original.st_dev, inode=original.st_ino + 1, mode=0o711,
                        uid=65534, gid=65534)
                current_pidns = (11, 23) if mutation == "pidns" else pidns
                options = "nosuid,nodev,noexec" if mutation == "options" else "ro,nosuid,nodev,noexec"
                fstype = "tmpfs" if mutation == "filesystem" else "proc"
                root = "/self" if mutation == "root" else "/"
                mountinfo = self.mountinfo(
                    scratch, source_options=options, source_fs=fstype, source_root=root)
                prepared = workspace.PreparedProcMount(scratch, identity, pidns)

                def stat_path(path, *, current_pidns=current_pidns, paths=paths):
                    path = pathlib.Path(path)
                    if path == pathlib.Path("/proc/self/ns/pid"):
                        return SimpleNamespace(st_dev=current_pidns[0], st_ino=current_pidns[1])
                    return paths[path]

                with (mock.patch.object(workspace.os, "lstat",
                                        side_effect=lambda path, paths=paths:
                                        paths[pathlib.Path(path)]),
                      mock.patch.object(workspace.os, "stat", side_effect=stat_path),
                      mock.patch.object(workspace.os, "listdir",
                                        side_effect=lambda path, listing=listing:
                                        listing[pathlib.Path(path)]),
                      mock.patch.object(workspace, "_pid_namespace_identity",
                                        return_value=current_pidns),
                      mock.patch.object(pathlib.Path, "read_bytes", return_value=mountinfo),
                      mock.patch.object(workspace, "_mount") as mount,
                      self.assertRaises(workspace.Refused)):
                    workspace.BootstrapOperations().attach_prepared_proc(
                        prepared, workspace.RUNTIME_ROOT / "proc")
                mount.assert_not_called()

    def test_target_mutation_refuses_before_bind(self):
        scratch = self.scratch()
        identity, paths, listing, pidns = self.mapped_fixture(scratch, target_mode=0o700)
        prepared = workspace.PreparedProcMount(scratch, identity, pidns)
        with (mock.patch.object(workspace.os, "lstat",
                                side_effect=lambda path: paths[pathlib.Path(path)]),
              mock.patch.object(workspace.os, "stat",
                                side_effect=lambda path: paths[pathlib.Path(path)]),
              mock.patch.object(workspace.os, "listdir",
                                side_effect=lambda path: listing[pathlib.Path(path)]),
              mock.patch.object(workspace, "_pid_namespace_identity", return_value=pidns),
              mock.patch.object(pathlib.Path, "read_bytes", return_value=self.mountinfo(scratch)),
              mock.patch.object(workspace, "_mount") as mount,
              self.assertRaisesRegex(workspace.Refused, "target changed before attachment")):
            workspace.BootstrapOperations().attach_prepared_proc(
                prepared, workspace.RUNTIME_ROOT / "proc")
        mount.assert_not_called()

    def test_host_cleanup_removes_only_verified_empty_child_after_mount_disappears(self):
        scratch = self.scratch()
        paths = {
            pathlib.Path("/"): self.directory(device=scratch.root_identity[0],
                                                inode=scratch.root_identity[1]),
            pathlib.Path("/run"): self.directory(device=scratch.run_identity[0],
                                                   inode=scratch.run_identity[1]),
            scratch.staging_root: self.directory(device=scratch.staging_identity[0],
                                                  inode=scratch.staging_identity[1], mode=0o711),
            scratch.scratch_path: self.directory(device=scratch.scratch_identity[0],
                                                  inode=scratch.scratch_identity[1],
                                                  mode=0o700, uid=901, gid=902),
            scratch.proc_path: self.directory(
                device=scratch.proc_mountpoint_identity[0],
                inode=scratch.proc_mountpoint_identity[1], mode=0o700, uid=901, gid=902),
        }
        entries = {scratch.staging_root: [scratch.child_name],
                   scratch.scratch_path: [workspace._CANDIDATE_PROC_CHILD],
                   scratch.proc_path: []}
        runtime_mounts = (
            f"10 1 0:1 / /run rw - tmpfs tmpfs rw\n"
            f"20 10 0:1 /candidate {scratch.staging_root} rw - tmpfs tmpfs rw\n").encode()

        def remove(path):
            path = pathlib.Path(path)
            if path == scratch.proc_path:
                entries[scratch.scratch_path] = []
            elif path == scratch.scratch_path:
                entries[scratch.staging_root] = []
                paths.pop(scratch.scratch_path)
                paths.pop(scratch.proc_path)

        with (mock.patch.object(workspace.os, "lstat",
                                side_effect=lambda path: paths[pathlib.Path(path)]),
              mock.patch.object(workspace.os, "listdir",
                                side_effect=lambda path: entries[pathlib.Path(path)]),
              mock.patch.object(pathlib.Path, "read_bytes", return_value=runtime_mounts),
              mock.patch.object(workspace.os, "rmdir", side_effect=remove) as rmdir):
            workspace._cleanup_candidate_scratch(scratch)
        self.assertEqual(rmdir.call_args_list,
                         [mock.call(scratch.proc_path), mock.call(scratch.scratch_path)])

    def test_source_and_target_are_verified_before_pivot_without_individual_unmount(self):
        scratch = self.scratch()
        prepared = workspace.PreparedProcMount(
            scratch=scratch, source_identity=(12, 34), pid_namespace_identity=(56, 78))
        target = workspace.RUNTIME_ROOT / "proc"
        events = []

        def verify_target(**kwargs):
            self.assertEqual(kwargs["target"], target)
            events.append("verify-target-proc")

        with (mock.patch.object(workspace, "_verify_candidate_proc_source",
                                side_effect=lambda _prepared:
                                events.append("verify-source-proc")),
              mock.patch.object(workspace, "_verify_restricted_proc_mount",
                                 side_effect=verify_target) as verify_target_mount,
              mock.patch.object(workspace, "_proc_mount_records", return_value=[]) as records,
              mock.patch.object(workspace, "_pid_namespace_identity",
                                return_value=prepared.pid_namespace_identity),
              mock.patch.object(workspace, "_unmount") as unmount,
              mock.patch.object(workspace.os, "listdir") as listdir,
              mock.patch.object(workspace.os, "rmdir") as rmdir):
            workspace.BootstrapOperations().verify_candidate_proc_before_pivot(
                prepared, target)

        self.assertEqual(events, ["verify-source-proc", "verify-target-proc"])
        records.assert_called_once_with()
        unmount.assert_not_called()
        listdir.assert_not_called()
        rmdir.assert_not_called()

    def test_post_pivot_verification_requires_surviving_proc_and_no_old_source_mount(self):
        scratch = self.scratch()
        prepared = workspace.PreparedProcMount(
            scratch=scratch, source_identity=(12, 34), pid_namespace_identity=(56, 78))
        target = pathlib.Path("/proc")
        events = []

        def verify(*, target, identity, records):
            self.assertEqual((target, identity), (pathlib.Path("/proc"), (12, 34)))
            events.append("verify-surviving-proc")
            return SimpleNamespace(mountpoint="/proc")

        mountinfo = [
            workspace.ProcMountEvidence("97", "/", "/proc",
                                        frozenset(("ro", "nosuid", "nodev", "noexec")),
                                        "proc", "proc")]
        with (mock.patch.object(workspace, "_proc_mount_records", return_value=mountinfo),
              mock.patch.object(workspace, "_verify_restricted_proc_mount",
                                side_effect=verify),
              mock.patch.object(workspace, "_pid_namespace_identity",
                                return_value=prepared.pid_namespace_identity)):
            workspace.BootstrapOperations().verify_candidate_proc_after_pivot(prepared)

        self.assertEqual(events, ["verify-surviving-proc"])

    def test_post_pivot_verification_rejects_source_mount_that_survived_old_root_detach(self):
        scratch = self.scratch()
        prepared = workspace.PreparedProcMount(
            scratch=scratch, source_identity=(12, 34), pid_namespace_identity=(56, 78))
        source_row = workspace.ProcMountEvidence(
            "41", "/", str(scratch.proc_path),
            frozenset(("ro", "nosuid", "nodev", "noexec")), "proc", "proc")
        with (mock.patch.object(workspace, "_proc_mount_records", return_value=[source_row]),
              mock.patch.object(workspace, "_verify_restricted_proc_mount") as verify,
              self.assertRaisesRegex(workspace.Refused, "survived old-root detach")):
            workspace.BootstrapOperations().verify_candidate_proc_after_pivot(prepared)
        verify.assert_not_called()

    def test_cleanup_refuses_mount_below_generated_child(self):
        scratch = self.scratch()
        paths = {
            pathlib.Path("/"): self.directory(device=scratch.root_identity[0],
                                                inode=scratch.root_identity[1]),
            pathlib.Path("/run"): self.directory(device=scratch.run_identity[0],
                                                   inode=scratch.run_identity[1]),
            scratch.staging_root: self.directory(device=scratch.staging_identity[0],
                                                  inode=scratch.staging_identity[1], mode=0o711),
            scratch.scratch_path: self.directory(device=scratch.scratch_identity[0],
                                                  inode=scratch.scratch_identity[1],
                                                  mode=0o700, uid=901, gid=902),
            scratch.proc_path: self.directory(
                device=scratch.proc_mountpoint_identity[0],
                inode=scratch.proc_mountpoint_identity[1], mode=0o700, uid=901, gid=902),
        }
        mountinfo = (
            f"10 1 0:1 / /run rw - tmpfs tmpfs rw\n"
            f"20 10 0:1 /candidate {scratch.staging_root} rw - tmpfs tmpfs rw\n"
            + self.proc_row("41", scratch.proc_path)).encode()
        with (mock.patch.object(workspace.os, "lstat",
                                side_effect=lambda path: paths[pathlib.Path(path)]),
              mock.patch.object(workspace.os, "listdir", return_value=[scratch.child_name]),
              mock.patch.object(pathlib.Path, "read_bytes", return_value=mountinfo),
              mock.patch.object(workspace.os, "rmdir") as rmdir,
              self.assertRaises(workspace.Refused)):
            workspace._cleanup_candidate_scratch(scratch)
        rmdir.assert_not_called()

    def test_partial_cleanup_is_not_recursive_and_next_start_uses_fresh_runtime_directory(self):
        unit = "little-mester-vm-profile-012345abcdef-workspace-candidate.service"
        staging = pathlib.Path("/run") / (unit.removesuffix(".service") + "-staging")
        stale_name = ".lm-proc-stale"
        stale = workspace.CandidateScratch(
            staging_root=staging, child_name=stale_name,
            root_identity=(1, 2), run_identity=(2, 3), staging_identity=(3, 4),
            scratch_identity=(4, 5), proc_mountpoint_identity=(4, 6),
            service_uid=901, service_gid=902)
        paths = {
            pathlib.Path("/"): self.directory(device=1, inode=2),
            pathlib.Path("/run"): self.directory(device=2, inode=3),
            staging: self.directory(device=3, inode=4, mode=0o711),
            stale.scratch_path: self.directory(
                device=4, inode=5, mode=0o700, uid=901, gid=902),
            stale.proc_path: self.directory(
                device=4, inode=6, mode=0o700, uid=901, gid=902),
        }
        entries = {staging: [stale_name], stale.scratch_path: [workspace._CANDIDATE_PROC_CHILD],
                   stale.proc_path: []}
        runtime_mounts = (
            f"10 1 0:1 / /run rw - tmpfs tmpfs rw\n"
            f"20 10 0:1 /candidate {staging} rw - tmpfs tmpfs rw\n").encode()
        rmdir_calls = []

        def remove(path):
            path = pathlib.Path(path)
            rmdir_calls.append(path)
            if path == stale.proc_path:
                entries[stale.scratch_path] = []
                return
            raise OSError(errno.EBUSY, "injected partial cleanup failure")

        with (mock.patch.object(workspace.os, "lstat",
                                side_effect=lambda path: paths[pathlib.Path(path)]),
              mock.patch.object(workspace.os, "listdir",
                                side_effect=lambda path: entries[pathlib.Path(path)]),
              mock.patch.object(pathlib.Path, "read_bytes", return_value=runtime_mounts),
              mock.patch.object(workspace.os, "rmdir", side_effect=remove),
              mock.patch.object(workspace.tempfile, "mkdtemp") as mkdtemp,
              mock.patch.object(workspace.os, "chown"),
              mock.patch.object(workspace.os, "chmod"),
              mock.patch.object(workspace.os, "mkdir") as mkdir):
            with self.assertRaisesRegex(workspace.Refused, "cleanup could not be verified"):
                workspace._cleanup_candidate_scratch(stale)
            self.assertEqual(rmdir_calls, [stale.proc_path, stale.scratch_path])
            self.assertEqual(entries[stale.scratch_path], [])

            # An incomplete private RuntimeDirectory is never adopted or recursively
            # erased by the next start; systemd owns its removal on service stop.
            with self.assertRaisesRegex(workspace.Refused, "RuntimeDirectory is not empty"):
                workspace._create_candidate_scratch(
                    staging, unit=unit, service_uid=901, service_gid=902)
            mkdtemp.assert_not_called()
            mkdir.assert_not_called()

            # Model systemd's removal/recreation of its private RuntimeDirectory.
            entries[staging] = []
            paths.pop(stale.scratch_path)
            paths.pop(stale.proc_path)
            fresh_name = ".lm-proc-fresh"
            fresh_child = staging / fresh_name
            fresh_proc = fresh_child / workspace._CANDIDATE_PROC_CHILD

            def create_temp(*, prefix, dir):
                self.assertEqual((prefix, dir), (".lm-proc-", staging))
                entries[staging] = [fresh_name]
                paths[fresh_child] = self.directory(
                    device=5, inode=7, mode=0o700, uid=901, gid=902)
                entries[fresh_child] = [workspace._CANDIDATE_PROC_CHILD]
                return str(fresh_child)

            def make_proc(path, *, mode):
                self.assertEqual((pathlib.Path(path), mode), (fresh_proc, 0o700))
                paths[fresh_proc] = self.directory(
                    device=5, inode=8, mode=0o700, uid=901, gid=902)
                entries[fresh_proc] = []

            mkdtemp.side_effect = create_temp
            mkdir.side_effect = make_proc
            result = workspace._create_candidate_scratch(
                staging, unit=unit, service_uid=901, service_gid=902)

        self.assertEqual(result.child_name, fresh_name)
        self.assertEqual(result.scratch_identity, (5, 7))


if __name__ == "__main__":
    unittest.main()

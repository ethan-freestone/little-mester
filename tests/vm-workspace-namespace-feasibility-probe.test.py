#!/usr/bin/env python3
"""Pure protocol/guard regressions; never execute privileged namespace code."""

from __future__ import annotations

import contextlib
import errno
import hashlib
import importlib.util
import io
import os
import pathlib
import signal
import socket
import stat
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
PROBE_PATH = ROOT / "tests/vm-workspace-namespace-feasibility-probe.py"
SPEC = importlib.util.spec_from_file_location("workspace_namespace_feasibility_probe", PROBE_PATH)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("namespace feasibility probe is unavailable")
PROBE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = PROBE
SPEC.loader.exec_module(PROBE)


def runtime_mountinfo(*, root_options="ro", run_options="ro,nosuid,nodev",
                      runtime_options="rw,nosuid,nodev", runtime_root=None,
                      runtime_device="0:55", runtime_fstype="tmpfs",
                      runtime_source="tmpfs", extra_rows=b""):
    runtime = f"/run/{PROBE.SCRATCH_RUNTIME_NAME}"
    root = runtime_root or f"/{PROBE.SCRATCH_RUNTIME_NAME}"
    return (
        f"1 0 8:1 / / {root_options} - ext4 /dev/root rw\n"
        f"5 1 0:55 / /run {run_options} - tmpfs tmpfs rw\n"
        f"7 5 {runtime_device} {root} {runtime} {runtime_options} "
        f"- {runtime_fstype} {runtime_source} rw\n"
    ).encode() + extra_rows


def candidate_proc_mountinfo(*, child_name, root_id=1, run_id=5, runtime_id=7,
                              proc_id=8, run_parent_id=None, runtime_parent_id=None,
                              proc_parent_id=None, proc_mountpoint=None, proc_type="proc",
                              proc_device="0:42", proc_root="/",
                              proc_options="ro,nosuid,nodev,noexec,relatime",
                              proc_source="proc", proc_superoptions="ro,hidepid=invisible",
                              extra_rows=b""):
    runtime = f"/run/{PROBE.SCRATCH_RUNTIME_NAME}"
    run_parent_id = root_id if run_parent_id is None else run_parent_id
    runtime_parent_id = run_id if runtime_parent_id is None else runtime_parent_id
    proc_parent_id = runtime_id if proc_parent_id is None else proc_parent_id
    proc_mountpoint = proc_mountpoint or f"{runtime}/{child_name}/pre-userns-proc"
    return (
        f"{root_id} 0 8:1 / / ro - ext4 /dev/root rw\n"
        f"{run_id} {run_parent_id} 0:55 / /run ro,nosuid,nodev - tmpfs tmpfs rw\n"
        f"{runtime_id} {runtime_parent_id} 0:55 /{PROBE.SCRATCH_RUNTIME_NAME} {runtime} "
        "rw,nosuid,nodev - tmpfs tmpfs rw\n"
        f"{proc_id} {proc_parent_id} {proc_device} {proc_root} {proc_mountpoint} "
        f"{proc_options} - {proc_type} {proc_source} {proc_superoptions}\n"
    ).encode() + extra_rows


class CapturingReceiver:
    """Keep a real socket's readiness/data path while injecting recvmsg metadata."""

    def __init__(self, sock, *, ancillary_override=None, added_flags=0):
        self.sock = sock
        self.ancillary_override = ancillary_override
        self.added_flags = added_flags
        self.received_fds = []
        self.recvmsg_args = None

    def fileno(self):
        return self.sock.fileno()

    def recvmsg(self, *args):
        self.recvmsg_args = args
        raw, ancillary, flags, address = self.sock.recvmsg(*args)
        for level, kind, data in ancillary:
            if level == socket.SOL_SOCKET and kind == getattr(socket, "SCM_RIGHTS", -1):
                whole_bytes = len(data) - (len(data) % 4)
                self.received_fds.extend(
                    item[0] for item in PROBE.struct.iter_unpack("=i", data[:whole_bytes]))
        if self.ancillary_override is not None:
            ancillary = self.ancillary_override
        return raw, ancillary, flags | self.added_flags, address


class OptInGuardTests(unittest.TestCase):
    def test_import_and_default_entry_are_inert(self):
        output = io.StringIO()
        with (contextlib.redirect_stdout(output),
              mock.patch.object(PROBE, "_check_initial_namespace_and_policy") as preflight,
              mock.patch.object(PROBE, "_run_candidate") as candidate,
              mock.patch.object(PROBE.os, "fork") as fork):
            status = PROBE.main([])
        self.assertEqual(status, 2)
        self.assertIn("NAMESPACE_FEASIBILITY=NOT_RUN", output.getvalue())
        preflight.assert_not_called()
        candidate.assert_not_called()
        fork.assert_not_called()

    def test_partial_opt_in_does_not_reach_preflight(self):
        output = io.StringIO()
        with (contextlib.redirect_stdout(output),
              mock.patch.object(PROBE, "_check_initial_namespace_and_policy") as preflight,
              mock.patch.object(PROBE.os, "fork") as fork):
            status = PROBE.main(["--run-privileged-probe"])
        self.assertEqual(status, 2)
        self.assertIn("NOT_RUN", output.getvalue())
        preflight.assert_not_called()
        fork.assert_not_called()

    def test_systemd_guard_requires_dedicated_invocation_and_direct_exec_pid(self):
        env = {
            PROBE.AUTH_ENV: PROBE.AUTH_VALUE,
            "INVOCATION_ID": "0123456789abcdef0123456789abcdef",
            "SYSTEMD_EXEC_PID": "73",
            "NOTIFY_SOCKET": "/run/systemd/notify",
        }
        cgroup = f"0::/system.slice/{PROBE.PROBE_UNIT}\n".encode()
        self.assertEqual(PROBE.verify_systemd_invocation(env=env, cgroup=cgroup,
                                                         current_pid=73),
                         env["INVOCATION_ID"])
        for bad_env, bad_cgroup in (
                ({**env, PROBE.AUTH_ENV: ""}, cgroup),
                ({**env, "SYSTEMD_EXEC_PID": "74"}, cgroup),
                (env, b"0::/system.slice/little-mester-vm-workspace.service\n"),
                (env, b"0::/system.slice/little-mester-vm-profile-feasibility-probe.service/child\n"),
                ({key: value for key, value in env.items() if key != "INVOCATION_ID"}, cgroup)):
            with self.subTest(env=bad_env, cgroup=bad_cgroup), self.assertRaises(PROBE.ProbeBlocked):
                PROBE.verify_systemd_invocation(env=bad_env, cgroup=bad_cgroup,
                                                current_pid=73)

    def test_scratch_must_be_the_service_runtime_directory(self):
        scratch = pathlib.Path("/run") / PROBE.SCRATCH_RUNTIME_NAME
        PROBE.verify_runtime_directory(env={"RUNTIME_DIRECTORY": str(scratch)}, scratch=scratch)
        with self.assertRaises(PROBE.ProbeBlocked):
            PROBE.verify_runtime_directory(
                env={"RUNTIME_DIRECTORY": "/run/other"}, scratch=scratch)

    def test_scratch_path_is_exact_direct_fixed_runtime_directory(self):
        maps = PROBE.identity_maps(
            service_uid=901, service_gid=902, owner_uid=1000, owner_gid=1001,
            supplementary_gids=[])
        for path in (pathlib.Path("/run"), pathlib.Path("/run/other"),
                     pathlib.Path("/run") / PROBE.SCRATCH_RUNTIME_NAME / "nested",
                     pathlib.Path("/tmp") / PROBE.SCRATCH_RUNTIME_NAME,
                     pathlib.Path("/run/../run") / PROBE.SCRATCH_RUNTIME_NAME):
            with self.subTest(path=path), self.assertRaises(PROBE.ProbeBlocked):
                PROBE._validate_scratch(path, maps)

    def test_runtime_mount_requires_exact_rw_child_mount_and_matching_parent_source(self):
        runtime = f"/run/{PROBE.SCRATCH_RUNTIME_NAME}"
        mountinfo = runtime_mountinfo()
        mounts = PROBE.parse_mountinfo(mountinfo)
        row, parent = PROBE._validate_runtime_mount(
            mounts, path=pathlib.Path(runtime),
            expected_parent_source=("0:55", "tmpfs", "tmpfs"))
        self.assertEqual((row["mount_id"], parent["mount_id"]), (7, 5))
        for altered in (
                mountinfo.replace(
                    b"7 5 0:55 /" + PROBE.SCRATCH_RUNTIME_NAME.encode(),
                    b"7 5 0:55 /unrelated"),
                runtime_mountinfo(run_options="rw,nosuid,nodev"),
                runtime_mountinfo(root_options="rw"),
                mountinfo.replace(
                    b"rw,nosuid,nodev - tmpfs tmpfs rw\n",
                    b"rw,nosuid,nodev - ext4 /dev/other rw\n"),
                runtime_mountinfo(runtime_device="0:56"),
                runtime_mountinfo(runtime_source="unrelated"),
                runtime_mountinfo(runtime_fstype="ext4"),
                runtime_mountinfo(
                    extra_rows=b"8 5 0:55 /other /run/other rw - tmpfs tmpfs rw\n"),
                runtime_mountinfo(
                    extra_rows=(f"8 5 0:55 /{PROBE.SCRATCH_RUNTIME_NAME} {runtime} "
                                "rw,nosuid,nodev - tmpfs tmpfs rw\n".encode())),
                runtime_mountinfo(
                    extra_rows=(f"8 7 0:55 /{PROBE.SCRATCH_RUNTIME_NAME}/nested "
                                f"{runtime}/nested ro - tmpfs tmpfs rw\n".encode())),
                mountinfo.replace(runtime.encode(), b"/run/other"),
        ):
            with self.subTest(altered=altered), self.assertRaises(PROBE.ProbeBlocked):
                PROBE._validate_runtime_mount(
                    PROBE.parse_mountinfo(altered), path=pathlib.Path(runtime))

        unrelated_path = pathlib.Path("/run/other")
        with self.assertRaisesRegex(PROBE.ProbeBlocked, "fixed direct /run path"):
            PROBE._validate_runtime_mount(mounts, path=unrelated_path)

    def test_runtime_mount_validation_distinguishes_pristine_and_exact_proc_child(self):
        runtime = pathlib.Path("/run") / PROBE.SCRATCH_RUNTIME_NAME
        child_name = "namespace-feasibility-" + ("e" * 32)
        pristine = PROBE.parse_mountinfo(runtime_mountinfo())
        PROBE._validate_runtime_mount(pristine, path=runtime)

        proc_options = frozenset(("ro", "nosuid", "nodev", "noexec", "relatime"))
        proc_superoptions = PROBE.PROC_RESTRICTED_SUPEROPTIONS
        candidate = PROBE.CandidateProcMount(
            child_name, "0:42", "/", "proc", "proc", proc_options,
            proc_superoptions, (), (os.makedev(0, 42), 77))
        expected_mountinfo = candidate_proc_mountinfo(child_name=child_name)
        expected_mounts = PROBE.parse_mountinfo(expected_mountinfo)
        with self.assertRaisesRegex(PROBE.ProbeBlocked, "unexpected nested mount"):
            PROBE._validate_runtime_mount(expected_mounts, path=runtime)
        PROBE._validate_runtime_mount(
            expected_mounts, path=runtime, candidate_proc_mount=candidate)

        bad_mountinfos = (
            candidate_proc_mountinfo(
                child_name=child_name,
                proc_mountpoint=f"{runtime}/{child_name}/wrong-proc"),
            candidate_proc_mountinfo(child_name=child_name, proc_type="tmpfs"),
            candidate_proc_mountinfo(
                child_name=child_name, proc_options="rw,nosuid,nodev,noexec,relatime"),
            candidate_proc_mountinfo(child_name=child_name, proc_superoptions="ro,hidepid=1"),
            candidate_proc_mountinfo(child_name=child_name, proc_superoptions="rw,hidepid=invisible"),
            candidate_proc_mountinfo(child_name=child_name, proc_superoptions="ro,hidepid=2"),
            candidate_proc_mountinfo(
                child_name=child_name,
                proc_superoptions="ro,hidepid=invisible,errors=continue"),
            candidate_proc_mountinfo(
                child_name=child_name,
                extra_rows=(f"9 7 0:43 / {runtime}/{child_name}/fresh-proc "
                            "ro,nosuid,nodev,noexec - proc proc ro,hidepid=invisible\n".encode())),
        )
        for altered in bad_mountinfos:
            with self.subTest(altered=altered), self.assertRaises(PROBE.ProbeBlocked):
                PROBE._validate_runtime_mount(
                    PROBE.parse_mountinfo(altered), path=runtime,
                    candidate_proc_mount=candidate)

    def test_restricted_proc_mount_requires_exact_canonical_superoptions(self):
        child_name = "namespace-feasibility-" + ("d" * 32)
        valid_mounts = PROBE.parse_mountinfo(
            candidate_proc_mountinfo(child_name=child_name))
        valid_proc = valid_mounts[-1]
        self.assertEqual(valid_proc["superoptions"], frozenset(("ro", "hidepid=invisible")))
        PROBE._validate_restricted_proc_mount(valid_proc, "test-proc-superoptions")

        for superoptions in (
                "rw,hidepid=invisible",
                "ro,hidepid=2",
                "ro,hidepid=invisible,errors=continue",
                "ro,hidepid=invisible,unexpected=value"):
            with self.subTest(superoptions=superoptions):
                altered = PROBE.parse_mountinfo(candidate_proc_mountinfo(
                    child_name=child_name, proc_superoptions=superoptions))[-1]
                with self.assertRaisesRegex(
                        PROBE.ProbeBlocked, "exact restricted superblock options"):
                    PROBE._validate_restricted_proc_mount(altered, "test-proc-superoptions")

    def test_runtime_bind_root_is_relative_to_inherited_run_mount(self):
        runtime = f"/run/{PROBE.SCRATCH_RUNTIME_NAME}"
        mountinfo = (
            b"1 0 8:1 / / ro - ext4 /dev/root rw\n"
            b"5 1 8:1 /host/run /run ro - ext4 /dev/root rw\n"
            + f"7 5 8:1 /host/run/{PROBE.SCRATCH_RUNTIME_NAME} {runtime} "
              "rw - ext4 /dev/root rw\n".encode()
        )
        row, parent = PROBE._validate_runtime_mount(
            PROBE.parse_mountinfo(mountinfo), path=pathlib.Path(runtime))
        self.assertEqual((row["root"], parent["root"]), (
            f"/host/run/{PROBE.SCRATCH_RUNTIME_NAME}", "/host/run"))

    def test_scratch_pinning_rejects_symlinks_and_unprotected_ancestors(self):
        with tempfile.TemporaryDirectory() as raw:
            parent = pathlib.Path(raw)
            target = parent / "target"
            target.mkdir()
            (parent / "link").symlink_to(target, target_is_directory=True)
            parent_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                with self.assertRaises(PROBE.ProbeBlocked):
                    PROBE._open_directory_at(parent_fd, "link", "test-link")
            finally:
                os.close(parent_fd)
        for mode, uid in ((stat.S_IFDIR | 0o775, 0),
                          (stat.S_IFDIR | 0o757, 0),
                          (stat.S_IFDIR | 0o755, 123),
                          (stat.S_IFLNK | 0o777, 0)):
            with self.subTest(mode=oct(mode), uid=uid), self.assertRaises(PROBE.ProbeBlocked):
                PROBE._directory_metadata_is_safe(
                    SimpleNamespace(st_mode=mode, st_uid=uid), "ancestor")
        PROBE._directory_metadata_is_safe(
            SimpleNamespace(st_mode=stat.S_IFDIR | 0o711, st_uid=0), "traversal-only")

    def test_scratch_preflight_pins_root_owned_0711_mountpoint_and_parent_source(self):
        maps = PROBE.identity_maps(
            service_uid=901, service_gid=902, owner_uid=1000, owner_gid=1001,
            supplementary_gids=[])
        scratch_path = pathlib.Path("/run") / PROBE.SCRATCH_RUNTIME_NAME
        mountinfo = runtime_mountinfo()
        stats = {
            10: SimpleNamespace(st_dev=1, st_ino=1, st_mode=stat.S_IFDIR | 0o755, st_uid=0),
            11: SimpleNamespace(st_dev=1, st_ino=2, st_mode=stat.S_IFDIR | 0o755, st_uid=0),
            12: SimpleNamespace(st_dev=1, st_ino=3, st_mode=stat.S_IFDIR | 0o711, st_uid=0),
        }
        with (mock.patch.object(PROBE.os, "open", return_value=10),
              mock.patch.object(PROBE, "_open_directory_at", side_effect=(11, 12)),
              mock.patch.object(PROBE.os, "fstat", side_effect=stats.__getitem__),
              mock.patch.object(PROBE.os, "listdir", return_value=[]),
              mock.patch.object(PROBE, "_read_bounded", return_value=mountinfo),
              mock.patch.object(PROBE, "_mount_id_for_fd", side_effect=(5, 7)),
              mock.patch.object(PROBE.os, "close")):
            pinned = PROBE._validate_scratch(scratch_path, maps)
        self.assertEqual((pinned.fd, pinned.device, pinned.inode), (12, 1, 3))
        self.assertEqual(pinned.parent_source, ("0:55", "tmpfs", "tmpfs"))
        self.assertEqual((pinned.service_uid, pinned.service_gid), (901, 902))

    def test_generated_mount_scratch_is_descriptor_created_private_service_owned_child(self):
        maps = PROBE.identity_maps(
            service_uid=901, service_gid=902, owner_uid=1000, owner_gid=1001,
            supplementary_gids=[])
        runtime_path = pathlib.Path("/run") / PROBE.SCRATCH_RUNTIME_NAME
        scratch = PROBE.ScratchDirectory(
            runtime_path, 10, 1, 2, parent_source=("0:55", "tmpfs", "tmpfs"),
            service_uid=901, service_gid=902)
        mountinfo = runtime_mountinfo()
        child_name = "namespace-feasibility-" + ("c" * 32)
        directory_before = SimpleNamespace(
            st_dev=3, st_ino=4, st_mode=stat.S_IFDIR | 0o700, st_uid=0, st_gid=0)
        directory_after = SimpleNamespace(
            st_dev=3, st_ino=4, st_mode=stat.S_IFDIR | 0o700, st_uid=901, st_gid=902)
        calls = 0

        def fstat(descriptor):
            nonlocal calls
            if descriptor == 10:
                return SimpleNamespace(
                    st_dev=1, st_ino=2, st_mode=stat.S_IFDIR | 0o711, st_uid=0)
            if descriptor == 11:
                calls += 1
                return directory_before if calls == 1 else directory_after
            raise AssertionError(descriptor)

        with (mock.patch.object(PROBE.os, "fstat", side_effect=fstat),
              mock.patch.object(PROBE, "_read_bounded", return_value=mountinfo),
              mock.patch.object(PROBE, "_mount_id_for_fd", return_value=7),
              mock.patch.object(PROBE.secrets, "token_hex", return_value="c" * 32),
              mock.patch.object(PROBE.os, "mkdir") as mkdir,
              mock.patch.object(PROBE.os, "open", return_value=11) as open_child,
              mock.patch.object(PROBE.os, "stat", return_value=directory_before),
              mock.patch.object(PROBE.os, "fchown") as fchown,
              mock.patch.object(PROBE.os, "fchmod") as fchmod):
            name, descriptor, identity = PROBE._create_pinned_scratch_child(scratch, maps)
        self.assertEqual((name, descriptor, identity), (child_name, 11, (3, 4)))
        mkdir.assert_called_once_with(child_name, mode=0o700, dir_fd=10)
        open_child.assert_called_once()
        self.assertEqual(open_child.call_args.kwargs["dir_fd"], 10)
        self.assertTrue(open_child.call_args.args[1] & os.O_NOFOLLOW)
        fchown.assert_called_once_with(11, 901, 902)
        fchmod.assert_called_once_with(11, 0o700)

    def test_scratch_reanchor_uses_fixed_nofollow_ancestry_and_exact_inodes(self):
        child_name = "namespace-feasibility-" + ("a" * 32)
        scratch = PROBE.ScratchDirectory(
            pathlib.Path("/run") / PROBE.SCRATCH_RUNTIME_NAME, -1, 8, 90,
            (1, 2), (3, 4), ("0:55", "tmpfs", "tmpfs"), 991, 992)

        def open_path(path, _flags, *, dir_fd=None):
            if path == "/" and dir_fd is None:
                return 9
            if path == child_name and dir_fd == 11:
                return 12
            raise AssertionError(f"unexpected scratch lookup: {path!r} via {dir_fd}")

        def fstat(descriptor):
            if descriptor == 9:
                return SimpleNamespace(
                    st_dev=1, st_ino=2, st_mode=stat.S_IFDIR | 0o755)
            if descriptor == 11:
                return SimpleNamespace(
                    st_dev=8, st_ino=90, st_mode=stat.S_IFDIR | 0o711, st_uid=0)
            if descriptor == 12:
                return SimpleNamespace(
                    st_dev=7, st_ino=33, st_mode=stat.S_IFDIR | 0o700,
                    st_uid=991, st_gid=992)
            raise AssertionError(descriptor)

        named = SimpleNamespace(st_dev=7, st_ino=33, st_mode=stat.S_IFDIR | 0o700)
        mountinfo = runtime_mountinfo()
        with (mock.patch.object(PROBE.os, "open", side_effect=open_path),
              mock.patch.object(PROBE, "_directory_metadata_is_safe") as safe_dir,
              mock.patch.object(PROBE, "_open_directory_at", side_effect=(10, 11)) as open_at,
              mock.patch.object(PROBE, "_read_bounded", return_value=mountinfo),
              mock.patch.object(PROBE, "_mount_id_for_fd", side_effect=(5, 7, 7)),
              mock.patch.object(PROBE.os, "fstat", side_effect=fstat),
              mock.patch.object(PROBE.os, "stat", return_value=named),
              mock.patch.object(PROBE, "_current_namespace_inode", return_value=99),
              mock.patch.object(PROBE.os, "close")):
            descriptor = PROBE._reopen_generated_scratch(
                scratch=scratch, child_name=child_name,
                expected_identity=(7, 33), initial_userns_inode=99,
                stage="test-reanchor")
        self.assertEqual(descriptor, 12)
        self.assertEqual([call.args[1:] for call in open_at.call_args_list], [
            ("run", "/run"), (PROBE.SCRATCH_RUNTIME_NAME, "RuntimeDirectory")])
        self.assertEqual(safe_dir.call_count, 1)

    def test_child_userns_reanchor_checks_preverified_root_owned_inode_chain(self):
        child_name = "namespace-feasibility-" + ("b" * 32)
        scratch = PROBE.ScratchDirectory(
            pathlib.Path("/run") / PROBE.SCRATCH_RUNTIME_NAME, -1, 8, 90,
            (1, 2), (3, 4), ("0:55", "tmpfs", "tmpfs"), 991, 992)

        def open_path(path, _flags, *, dir_fd=None):
            if path == "/" and dir_fd is None:
                return 9
            if path == child_name and dir_fd == 11:
                return 12
            raise AssertionError((path, dir_fd))

        def fstat(descriptor):
            return {
                9: SimpleNamespace(st_dev=1, st_ino=2, st_mode=stat.S_IFDIR | 0o755),
                11: SimpleNamespace(st_dev=8, st_ino=90, st_mode=stat.S_IFDIR | 0o711,
                                    st_uid=65534),
                12: SimpleNamespace(st_dev=7, st_ino=33, st_mode=stat.S_IFDIR | 0o700,
                                    st_uid=0, st_gid=0),
            }[descriptor]

        named = SimpleNamespace(st_dev=7, st_ino=33, st_mode=stat.S_IFDIR | 0o700)
        mountinfo = (
            b"1 0 8:1 / / ro - ext4 /dev/root rw\n"
            b"8 1 0:55 / /run ro,nosuid,nodev - tmpfs tmpfs rw\n"
            + f"15 8 0:55 /{PROBE.SCRATCH_RUNTIME_NAME} /run/{PROBE.SCRATCH_RUNTIME_NAME} "
              "rw,nosuid,nodev - tmpfs tmpfs rw\n".encode())
        with (mock.patch.object(PROBE.os, "open", side_effect=open_path),
              mock.patch.object(PROBE.os, "fstat", side_effect=fstat),
              mock.patch.object(PROBE.os, "stat", return_value=named),
              mock.patch.object(PROBE, "_read_bounded", return_value=mountinfo),
              mock.patch.object(PROBE, "_current_namespace_inode", return_value=101),
              mock.patch.object(PROBE, "_open_directory_at") as initial_lookup,
              mock.patch.object(PROBE, "_open_directory_at_identity",
                                side_effect=(10, 11)) as trusted_lookup,
              mock.patch.object(PROBE, "_mount_id_for_fd", side_effect=(8, 15, 15)),
              mock.patch.object(PROBE.os, "close")):
            descriptor = PROBE._reopen_generated_scratch(
                scratch=scratch, child_name=child_name,
                expected_identity=(7, 33), initial_userns_inode=99,
                stage="test-child-userns-reanchor")
        self.assertEqual(descriptor, 12)
        initial_lookup.assert_not_called()
        self.assertEqual([call.args[1:] for call in trusted_lookup.call_args_list], [
            ("run", "/run", (3, 4)),
            (PROBE.SCRATCH_RUNTIME_NAME, "RuntimeDirectory", (8, 90)),
        ])
        self.assertTrue(all(call.kwargs.get("path_only") is True
                            for call in trusted_lookup.call_args_list))

    def test_child_mount_namespace_sequence_uses_real_reanchor_for_verified_proc_mount(self):
        child_name = "namespace-feasibility-" + ("f" * 32)
        runtime_path = pathlib.Path("/run") / PROBE.SCRATCH_RUNTIME_NAME
        scratch = PROBE.ScratchDirectory(
            runtime_path, -1, 8, 90, (1, 2), (3, 4), ("0:55", "tmpfs", "tmpfs"), 991, 992)
        proc_stage = pathlib.Path("/proc-target")
        proc_display = runtime_path / child_name / "pre-userns-proc"
        initial_mountinfo = candidate_proc_mountinfo(child_name=child_name)
        cloned_mountinfo = candidate_proc_mountinfo(
            child_name=child_name, root_id=11, run_id=15, runtime_id=17, proc_id=18)
        proc_root_info = SimpleNamespace(
            st_dev=os.makedev(0, 42), st_ino=77,
            st_mode=stat.S_IFDIR | 0o555, st_uid=0, st_gid=0)

        ledger = PROBE.StageLedger(list(PROBE.STAGE_ORDER[:4]))
        with (mock.patch.object(PROBE, "_mount") as mount,
              mock.patch.object(PROBE, "_check_proc_mount", return_value={"pid": "1"}) as check_proc):
            evidence = PROBE._mount_proc_before_userns(ledger, proc_stage, proc_display)
        mount.assert_called_once_with(
            "proc", proc_stage, "proc", PROBE.PROC_MOUNT_FLAGS,
            PROBE.PROC_RESTRICTED_OPTIONS, "pre-userns-proc-mount")
        check_proc.assert_called_once_with(
            proc_stage, stage="pre-userns-proc-audit", mountpoint=str(proc_display))
        self.assertEqual(evidence, {"pid": "1"})

        def open_initial_proc(name, _flags, *, dir_fd):
            self.assertEqual((name, dir_fd), ("pre-userns-proc", 41))
            return 51

        with (mock.patch.object(PROBE, "_read_bounded", return_value=initial_mountinfo),
              mock.patch.object(PROBE.os, "open", side_effect=open_initial_proc),
              mock.patch.object(PROBE.os, "fstat", return_value=proc_root_info),
              mock.patch.object(PROBE, "_mount_id_for_fd", return_value=8),
              mock.patch.object(PROBE.os, "close")):
            candidate_proc = PROBE._capture_candidate_proc_mount(
                scratch=scratch, child_name=child_name, scratch_fd=41)
        self.assertEqual(candidate_proc.inode_identity, (os.makedev(0, 42), 77))
        self.assertEqual(candidate_proc.child_name, child_name)
        self.assertNotIn("mount_id", candidate_proc.__dataclass_fields__)
        for stage in PROBE.STAGE_ORDER[5:10]:
            ledger.record(stage)

        def open_cloned_path(path, _flags, *, dir_fd=None):
            if path == "/" and dir_fd is None:
                return 9
            if path == child_name and dir_fd == 61:
                return 62
            if path == "pre-userns-proc" and dir_fd == 62:
                return 63
            raise AssertionError(f"unexpected cloned scratch lookup: {path!r} via {dir_fd}")

        runtime_info = SimpleNamespace(
            st_dev=8, st_ino=90, st_mode=stat.S_IFDIR | 0o711, st_uid=65534)
        child_info = SimpleNamespace(
            st_dev=7, st_ino=33, st_mode=stat.S_IFDIR | 0o700, st_uid=0, st_gid=0)

        def cloned_fstat(descriptor):
            if descriptor == 9:
                return SimpleNamespace(st_dev=1, st_ino=2, st_mode=stat.S_IFDIR | 0o755)
            return {61: runtime_info, 62: child_info, 63: proc_root_info}[descriptor]

        named_child = SimpleNamespace(st_dev=7, st_ino=33, st_mode=stat.S_IFDIR | 0o700)
        cloned_named_proc = SimpleNamespace(
            st_dev=os.makedev(0, 42), st_ino=77, st_mode=stat.S_IFDIR | 0o555)

        def cloned_stat(name, *, dir_fd, follow_symlinks):
            self.assertFalse(follow_symlinks)
            return {(child_name, 61): named_child,
                    ("pre-userns-proc", 62): cloned_named_proc}[(name, dir_fd)]

        reanchored = []

        def real_reanchor():
            descriptor = PROBE._reopen_generated_scratch(
                scratch=scratch, child_name=child_name, expected_identity=(7, 33),
                initial_userns_inode=99, stage="child-mount-scratch-reanchor",
                candidate_proc_mount=candidate_proc)
            reanchored.append(descriptor)

        with (mock.patch.object(PROBE, "_unshare") as unshare,
              mock.patch.object(PROBE, "_namespace_owner_inode", return_value=101),
              mock.patch.object(PROBE, "_current_namespace_inode", return_value=101),
              mock.patch.object(PROBE, "_make_private", return_value=[]),
              mock.patch.object(PROBE, "_read_bounded", return_value=cloned_mountinfo),
              mock.patch.object(PROBE.os, "open", side_effect=open_cloned_path),
              mock.patch.object(PROBE.os, "fstat", side_effect=cloned_fstat),
              mock.patch.object(PROBE.os, "stat", side_effect=cloned_stat),
              mock.patch.object(PROBE, "_directory_metadata_is_safe"),
              mock.patch.object(PROBE, "_open_directory_at_identity",
                                side_effect=(60, 61)) as trusted_lookup,
              mock.patch.object(PROBE, "_mount_id_for_fd", side_effect=(15, 17, 17, 18)),
              mock.patch.object(PROBE.os, "close")):
            PROBE._create_child_owned_namespaces(ledger, real_reanchor)

        self.assertEqual(reanchored, [62])
        self.assertEqual([call.args[1:] for call in trusted_lookup.call_args_list], [
            ("run", "/run", (3, 4)),
            (PROBE.SCRATCH_RUNTIME_NAME, "RuntimeDirectory", (8, 90)),
        ])
        self.assertTrue(all(call.kwargs.get("path_only") is True
                            for call in trusted_lookup.call_args_list))
        self.assertEqual([call.args for call in unshare.call_args_list], [
            (PROBE.CLONE_NEWNS, "child-mount-namespace"),
            (PROBE.CLONE_NEWNET, "child-network-namespace"),
        ])
        self.assertEqual(ledger.events, list(PROBE.STAGE_ORDER[:13]))


class PurePolicyTests(unittest.TestCase):
    def test_identity_maps_match_exact_narrow_parent_written_shape(self):
        maps = PROBE.identity_maps(
            service_uid=991, service_gid=992, owner_uid=1000, owner_gid=1001,
            supplementary_gids=[1003, 1002, 1001, 1003])
        self.assertEqual(maps.uid_map, "0 991 1\n1000 1000 1\n")
        self.assertEqual(maps.gid_map, "0 992 1\n1000 1001 1\n1001 1002 1\n1002 1003 1\n")
        self.assertEqual(maps.supplementary_gids, (1002, 1003))

    def test_identity_maps_refuse_root_overlap_and_oversized_groups(self):
        invalid = (
            {"service_uid": 0, "service_gid": 992, "owner_uid": 1000, "owner_gid": 1001,
             "supplementary_gids": []},
            {"service_uid": 991, "service_gid": 992, "owner_uid": 991, "owner_gid": 1001,
             "supplementary_gids": []},
            {"service_uid": 991, "service_gid": 992, "owner_uid": 1000, "owner_gid": 1001,
             "supplementary_gids": [992]},
            {"service_uid": 991, "service_gid": 992, "owner_uid": 1000, "owner_gid": 1001,
             "supplementary_gids": list(range(2000, 2065))},
        )
        for args in invalid:
            with self.subTest(args=args), self.assertRaises(PROBE.ProbeBlocked):
                PROBE.identity_maps(**args)

    def test_id_map_readback_normalizes_kernel_padding_and_requires_exact_rows(self):
        maps = PROBE.identity_maps(
            service_uid=901, service_gid=902, owner_uid=1000, owner_gid=1001,
            supplementary_gids=[44])
        padded_uid = b"         0        901          1\n      1000       1000          1\n"
        padded_gid = (b"         0        902          1\n"
                      b"      1000       1001          1\n"
                      b"      1001         44          1\n")
        self.assertEqual(PROBE._verify_map_readback(
            padded_uid, maps.uid_map, kind="UID", stage="test-map"),
            ((0, 901, 1), (1000, 1000, 1)))
        self.assertEqual(PROBE._verify_map_readback(
            padded_gid, maps.gid_map, kind="GID", stage="test-map"),
            ((0, 902, 1), (1000, 1001, 1), (1001, 44, 1)))
        for bad in (
                b"0 901\n1000 1000 1\n",
                b"0 901 1 extra\n1000 1000 1\n",
                b"0 901 1\n\n1000 1000 1\n",
                b"0 901 1\n1000 1000 1\n999 123 1\n",
                b"1000 1000 1\n0 901 1\n",
                b"0 901 -1\n1000 1000 1\n",
                b"0 901 1\r\n1000 1000 1\r\n",
        ):
            with self.subTest(bad=bad), self.assertRaises(PROBE.ProbeBlocked):
                PROBE._verify_map_readback(bad, maps.uid_map, kind="UID", stage="test-map")

    def test_service_ids_must_match_exact_owner_profile_nonlogin_account(self):
        owner_uid, owner_gid, service_uid, service_gid = 1000, 1001, 901, 902
        profile = "dev"
        account_name = "lmw-" + hashlib.sha256(
            f"{owner_uid}:{profile}".encode("ascii")).hexdigest()[:12]
        owner = SimpleNamespace(pw_name="owner", pw_uid=owner_uid, pw_gid=owner_gid)
        service = SimpleNamespace(
            pw_name=account_name, pw_uid=service_uid, pw_gid=service_gid,
            pw_gecos=f"little-mester-vm-profile-v1/{owner_uid}/{profile}/workspace",
            pw_dir="/var/empty", pw_shell="/usr/sbin/nologin")
        service_group = SimpleNamespace(gr_name=account_name, gr_gid=service_gid, gr_mem=[])
        owner_group = SimpleNamespace(gr_name="owner", gr_gid=owner_gid, gr_mem=[])

        def by_uid(uid):
            if uid == owner_uid:
                return owner
            if uid == service_uid:
                return service
            raise KeyError(uid)

        with (mock.patch.object(PROBE.pwd, "getpwuid", side_effect=by_uid),
              mock.patch.object(PROBE.pwd, "getpwnam", return_value=service),
              mock.patch.object(PROBE.pwd, "getpwall", return_value=[owner, service]),
              mock.patch.object(PROBE.grp, "getgrnam", return_value=service_group),
              mock.patch.object(PROBE.grp, "getgrgid", return_value=service_group),
              mock.patch.object(PROBE.grp, "getgrall", return_value=[owner_group, service_group]),
              mock.patch.object(PROBE.os, "getgrouplist", side_effect=lambda name, gid:
                                [service_gid] if name == account_name else [owner_gid, 44])):
            maps = PROBE.identity_maps(
                service_uid=service_uid, service_gid=service_gid,
                owner_uid=owner_uid, owner_gid=owner_gid, supplementary_gids=[44])
            self.assertEqual(PROBE._validate_profile_service_identity(maps, profile), account_name)
            with self.assertRaises(PROBE.ProbeBlocked):
                PROBE._validate_profile_service_identity(maps, "other-profile")
            wrong_uid = PROBE.identity_maps(
                service_uid=903, service_gid=service_gid, owner_uid=owner_uid,
                owner_gid=owner_gid, supplementary_gids=[44])
            with self.assertRaises(PROBE.ProbeBlocked):
                PROBE._validate_profile_service_identity(wrong_uid, profile)
            wrong_groups = PROBE.identity_maps(
                service_uid=service_uid, service_gid=service_gid,
                owner_uid=owner_uid, owner_gid=owner_gid, supplementary_gids=[])
            with self.assertRaises(PROBE.ProbeBlocked):
                PROBE._validate_profile_service_identity(wrong_groups, profile)

    def test_stage_ledger_rejects_reordering_and_incomplete_evidence(self):
        ledger = PROBE.StageLedger()
        ledger.record("pid_namespace_created")
        with self.assertRaises(PROBE.ProbeBlocked) as raised:
            ledger.record("pre_userns_proc_mounted")
        self.assertEqual(raised.exception.stage, "protocol-order")
        with self.assertRaisesRegex(PROBE.ProbeBlocked, "incomplete or reordered"):
            PROBE.validate_stage_order(["pid_namespace_created"])
        PROBE.validate_stage_order(list(PROBE.STAGE_ORDER))

    def test_child_orchestrator_orders_maps_identity_and_reanchors_both_namespaces(self):
        observed = []
        maps = PROBE.identity_maps(
            service_uid=901, service_gid=902, owner_uid=1000, owner_gid=1001,
            supplementary_gids=[])
        ledger = PROBE.StageLedger()

        def unshare(_flags, stage):
            observed.append(f"unshare:{stage}")

        def make_private(stage):
            observed.append(f"private:{stage}")
            return []

        def send(_control, packet):
            observed.append(f"send:{packet['kind']}")

        responses = iter((
            {"kind": "pidns-proved", "pid_namespace_proof": {
                "pid_namespace_inode": 44, "owner_userns_inode": 55}},
            {"kind": "maps-written"},
            {"kind": "continue"},
        ))

        def receive(_control, _deadline, stage):
            observed.append(f"receive:{stage}")
            return next(responses)

        def mount(*_args):
            observed.append(f"mount:{_args[-1]}")

        def proc_check(*_args, **kwargs):
            observed.append(f"audit:{kwargs['stage']}")
            return {"pid": "1"}

        def read_map(path, _stage):
            observed.append(f"read-map:{path.name}")
            return (maps.uid_map if path.name == "uid_map" else maps.gid_map).encode("ascii")

        child_ops = PROBE.ChildProtocolOperations(
            mount_proc=PROBE._mount_proc_before_userns,
            create_userns=lambda current_ledger: current_ledger.perform(
                "user_namespace_created",
                lambda: PROBE._unshare(PROBE.CLONE_NEWUSER, "user-namespace")),
            current_pid_inode=lambda: 44,
            send=send,
            receive=receive,
            read_map=read_map,
            verify_map=PROBE._verify_map_readback,
            map_namespace_protocol=PROBE._mapped_child_namespace_protocol,
        )
        with (mock.patch.object(PROBE, "_unshare", side_effect=unshare),
              mock.patch.object(PROBE, "_make_private", side_effect=make_private),
              mock.patch.object(PROBE, "_namespace_owner_inode", return_value=77),
              mock.patch.object(PROBE, "_current_namespace_inode", return_value=77),
              mock.patch.object(PROBE, "_mount", side_effect=mount),
              mock.patch.object(PROBE, "_check_proc_mount", side_effect=proc_check)):
            PROBE._initialize_worker_namespaces(
                ledger, lambda: observed.append("reanchor:worker-mountns"))
            ledger.perform("pid1_forked", lambda: observed.append("fork:pid1") or 73)
            proc_evidence, proof = PROBE._run_child_identity_protocol(
                operations=child_ops, ledger=ledger, control=object(), deadline=10.0,
                maps=maps, initial_userns_inode=55,
                proc_stage=pathlib.Path("/proc-target"),
                proc_display=pathlib.Path("/run/display/pre-proc"),
                restore_identity=lambda: observed.append("restore:mapped-identity"),
                reanchor_scratch=lambda: observed.append("reanchor:child-mountns"))

        self.assertEqual(proc_evidence, {"pid": "1"})
        self.assertEqual(proof, {"pid_namespace_inode": 44, "owner_userns_inode": 55})
        self.assertEqual(observed, [
            "unshare:pid-namespace", "unshare:initial-mount-namespace",
            "reanchor:worker-mountns", "private:initial-mount-propagation",
            "fork:pid1", "mount:pre-userns-proc-mount",
            "audit:pre-userns-proc-audit", "send:pidns-ready",
            "receive:pid-namespace-proof-handshake", "unshare:user-namespace",
            "send:userns-ready", "receive:identity-map-handshake",
            "read-map:uid_map", "read-map:gid_map", "restore:mapped-identity",
            "send:mapped-ready", "receive:mapped-identity-handshake",
            "unshare:child-mount-namespace", "reanchor:child-mountns",
            "unshare:child-network-namespace", "private:child-mount-propagation",
        ])
        self.assertEqual(ledger.events, [
            "pid_namespace_created", "mount_namespace_created",
            "initial_mount_propagation_private", "pid1_forked",
            "pre_userns_proc_mounted", "pid_namespace_parent_owner_verified",
            "user_namespace_created", "uid_gid_maps_parent_written",
            "child_identity_restored", "child_identity_parent_verified",
            "child_mount_namespace_created", "child_network_namespace_created",
            "child_mount_propagation_private",
        ])

    def test_final_capability_policy_excludes_admin_and_module_loading(self):
        self.assertNotIn(PROBE.CAP_SYS_ADMIN, PROBE.DAEMON_CAPS)
        self.assertNotIn(16, PROBE.EXPECTED_CAP_BND)  # CAP_SYS_MODULE
        self.assertNotIn(PROBE.CAP_SYS_ADMIN, PROBE.DAEMON_CAPS)

    def test_mountinfo_parser_reports_restrictive_proc_flags(self):
        sample = (
            b"1 0 8:1 / / rw - ext4 /dev/root rw\n"
            b"2 1 0:42 / /proc ro,nosuid,nodev,noexec - proc proc ro,hidepid=invisible\n"
            b"3 2 0:43 / /proc/sys ro,nosuid,nodev,noexec - proc proc rw\n"
        )
        mounts = PROBE.parse_mountinfo(sample)
        proc = PROBE._mount_row(mounts, "/proc")
        self.assertEqual(proc["fstype"], "proc")
        self.assertTrue({"ro", "nosuid", "nodev", "noexec"}.issubset(proc["options"]))
        self.assertEqual(proc["superoptions"], PROBE.PROC_RESTRICTED_SUPEROPTIONS)
        self.assertEqual(PROBE._effective_mount_row(mounts, "/proc/sys/kernel/hostname")["mountpoint"],
                         "/proc/sys")

    def test_descriptor_inventory_filters_stale_listdir_duplicate_but_keeps_live_unexpected_fd(self):
        directory_fd, stale_duplicate, report_fd, unexpected_fd = 90, 91, 92, 93

        def fstat(descriptor):
            if descriptor == stale_duplicate:
                raise OSError(errno.EBADF, "fdopendir duplicate vanished")
            if descriptor in (report_fd, unexpected_fd):
                return SimpleNamespace(st_mode=stat.S_IFREG | 0o600)
            raise AssertionError(descriptor)

        with (mock.patch.object(PROBE.os, "open", return_value=directory_fd),
              mock.patch.object(PROBE.os, "listdir", return_value=[
                  str(directory_fd), str(stale_duplicate), str(report_fd), str(unexpected_fd)]),
              mock.patch.object(PROBE.os, "fstat", side_effect=fstat),
              mock.patch.object(PROBE.os, "close") as close):
            inventory = PROBE._fd_numbers()
        self.assertEqual(inventory, [report_fd, unexpected_fd])
        self.assertNotEqual(inventory, [report_fd])
        close.assert_called_once_with(directory_fd)

        # If there is no genuine extra live FD, the transient duplicate must not
        # create a false final-audit failure.
        with (mock.patch.object(PROBE.os, "open", return_value=directory_fd),
              mock.patch.object(PROBE.os, "listdir", return_value=[
                  str(directory_fd), str(stale_duplicate), str(report_fd)]),
              mock.patch.object(PROBE.os, "fstat", side_effect=fstat),
              mock.patch.object(PROBE.os, "close")):
            self.assertEqual(PROBE._fd_numbers(), [report_fd])

    def test_descriptor_inventory_fails_closed_on_non_ebadf_fstat_error(self):
        with (mock.patch.object(PROBE.os, "open", return_value=90),
              mock.patch.object(PROBE.os, "listdir", return_value=["91"]),
              mock.patch.object(PROBE.os, "fstat", side_effect=OSError(errno.EIO, "injected")),
              mock.patch.object(PROBE.os, "close"),
              self.assertRaisesRegex(PROBE.ProbeBlocked, "verify a candidate")):
            PROBE._fd_numbers()

    def test_descriptor_inventory_includes_an_open_real_descriptor(self):
        descriptor = os.open("/dev/null", os.O_RDONLY | os.O_CLOEXEC)
        try:
            self.assertIn(descriptor, PROBE._fd_numbers())
        finally:
            os.close(descriptor)


class NamespaceBindingTests(unittest.TestCase):
    def test_child_never_queries_ancestor_pid_namespace_owner(self):
        current = {"pid": 44, "mnt": 55, "net": 66, "user": 77}
        owner_calls = []

        def current_inode(name):
            return current[name]

        def owner_inode(name, stage):
            owner_calls.append((name, stage))
            return current["user"]

        with (mock.patch.object(PROBE, "_current_namespace_inode", side_effect=current_inode),
              mock.patch.object(PROBE, "_namespace_owner_inode", side_effect=owner_inode)):
            evidence = PROBE._namespace_evidence_before_drop(9, 44)
        self.assertEqual({name for name, _stage in owner_calls}, {"mnt", "net"})
        self.assertNotIn("pid_owner_userns", evidence)
        self.assertEqual(evidence["pid"], 44)

    def test_initial_userns_worker_retains_exact_namespace_fd_and_pidfd(self):
        ns_path = pathlib.Path("/proc/4242/ns/pid")
        with (mock.patch.object(PROBE.os, "pidfd_open", return_value=70) as pidfd_open,
              mock.patch.object(PROBE.os, "open", return_value=71) as open_ns,
              mock.patch.object(PROBE.os, "fstat",
                                return_value=SimpleNamespace(st_ino=1234)),
              mock.patch.object(PROBE, "_namespace_owner_inode_fd",
                                return_value=9) as owner_call,
              mock.patch.object(PROBE, "_pidfd_exited", return_value=False)):
            proof = PROBE._capture_child_pid_namespace_proof(
                4242, initial_userns_inode=9, reported_inode=1234)
        self.assertEqual(proof.evidence(), {
            "pid_namespace_inode": 1234, "owner_userns_inode": 9})
        self.assertEqual((proof.pid, proof.namespace_fd, proof.pidfd), (4242, 71, 70))
        pidfd_open.assert_called_once_with(4242, 0)
        self.assertEqual(open_ns.call_args.args[0], ns_path)
        owner_call.assert_called_once_with(71, "pid", "pid-namespace-parent-owner-audit")

        # Result binding consults only the held namespace FD and pidfd, never
        # protected /proc/<child> files after the mapped-identity transition.
        with (mock.patch.object(PROBE.os, "stat", side_effect=AssertionError("/proc read")),
              mock.patch.object(PROBE.os, "fstat",
                                return_value=SimpleNamespace(st_ino=1234)),
              mock.patch.object(PROBE, "_namespace_owner_inode_fd", return_value=9),
              mock.patch.object(PROBE, "_pidfd_exited", return_value=False)):
            PROBE._verify_child_pid_namespace_binding(
                proof, pid=4242, initial_userns_inode=9)

    def test_namespace_capture_mismatch_closes_both_retained_handles(self):
        with (mock.patch.object(PROBE.os, "pidfd_open", return_value=70),
              mock.patch.object(PROBE.os, "open", return_value=71),
              mock.patch.object(PROBE.os, "fstat",
                                return_value=SimpleNamespace(st_ino=1234)),
              mock.patch.object(PROBE, "_namespace_owner_inode_fd", return_value=9),
              mock.patch.object(PROBE, "_pidfd_exited", return_value=False),
              mock.patch.object(PROBE.os, "close") as close,
              self.assertRaises(PROBE.ProbeBlocked)):
            PROBE._capture_child_pid_namespace_proof(
                4242, initial_userns_inode=9, reported_inode=1235)
        self.assertCountEqual([call.args[0] for call in close.call_args_list], [70, 71])

    def test_exited_pidfd_is_valid_result_race_but_changed_owner_blocks(self):
        proof = PROBE.PidNamespaceProof(4242, 71, 70, 1234, 9)
        with (mock.patch.object(PROBE.os, "fstat",
                                return_value=SimpleNamespace(st_ino=1234)),
              mock.patch.object(PROBE, "_namespace_owner_inode_fd", return_value=9),
              mock.patch.object(PROBE, "_pidfd_exited", return_value=True)):
            PROBE._verify_child_pid_namespace_binding(
                proof, pid=4242, initial_userns_inode=9)
        with (mock.patch.object(PROBE.os, "fstat",
                                return_value=SimpleNamespace(st_ino=1234)),
              mock.patch.object(PROBE, "_namespace_owner_inode_fd", return_value=10),
              mock.patch.object(PROBE, "_pidfd_exited", return_value=False),
              self.assertRaisesRegex(PROBE.ProbeBlocked, "changed before result")):
            PROBE._verify_child_pid_namespace_binding(
                proof, pid=4242, initial_userns_inode=9)

    def test_malformed_parent_map_handshake_is_blocked(self):
        prefix = ["pid_namespace_created", "mount_namespace_created",
                  "initial_mount_propagation_private", "pid1_forked",
                  "pre_userns_proc_mounted"]
        for response in (
                {"kind": "pidns-proved"},
                {"kind": "pidns-proved", "pid_namespace_proof": {
                    "pid_namespace_inode": 45, "owner_userns_inode": 9}},
                {"kind": "unexpected", "pid_namespace_proof": {
                    "pid_namespace_inode": 44, "owner_userns_inode": 9}},
        ):
            with self.subTest(response=response), self.assertRaises(PROBE.ProbeBlocked):
                PROBE._record_parent_pid_namespace_proof(
                    PROBE.StageLedger(prefix), response=response, current_pid_inode=44,
                    initial_userns_inode=9)


class WorkerOrchestrationTests(unittest.TestCase):
    def _run_handshake(self, *, wait_result=0, verify_binding=None,
                       verify_credentials=None, kill_result=None,
                       initial_credentials=(4242, 0, 0),
                       userns_credentials=(4242, 0, 0),
                       mapped_credentials=(4242, 901, 902),
                       final_credentials=(4242, 901, 902), actual_verifier=False,
                       actual_binding=False):
        maps = PROBE.identity_maps(
            service_uid=901, service_gid=902, owner_uid=1000, owner_gid=1001,
            supplementary_gids=[])
        proof = PROBE.PidNamespaceProof(4242, 71, 70, 1234, 9)
        events = []
        self.last_events = events
        messages = iter((
            ({"kind": "pidns-ready", "pid_namespace_inode": 1234}, initial_credentials),
            ({"kind": "userns-ready"}, userns_credentials),
            ({"kind": "mapped-ready"}, mapped_credentials),
            ({"kind": "result", "status": "PASS", "evidence": {
                 "stages": list(PROBE.STAGE_ORDER), "namespace_ids": {"pid": 1234}}},
             final_credentials),
        ))

        def receive(_channel, _deadline, stage):
            events.append(f"receive:{stage}")
            return next(messages)

        def send(_channel, packet):
            events.append(f"send:{packet['kind']}")

        def capture(pid, *, initial_userns_inode, reported_inode):
            events.append("capture:namespace-fd+pidfd")
            self.assertEqual((pid, initial_userns_inode, reported_inode), (4242, 9, 1234))
            return proof

        def write_maps(pid, _maps, _cgroup):
            events.append("write:maps")
            self.assertEqual(pid, proof.pid)

        def verify_sender(_credentials, **_expected):
            events.append("verify:sender-credentials")
            if verify_credentials is not None:
                verify_credentials()
            if actual_verifier:
                PROBE._verify_sender_credentials(_credentials, **_expected)

        def verify_namespace(_proof, **_expected):
            events.append("verify:retained-namespace+pidfd")
            self.assertIs(_proof, proof)
            if verify_binding is not None:
                verify_binding()
            if actual_binding:
                PROBE._verify_child_pid_namespace_binding(_proof, **_expected)

        def waitpid(pid, _deadline, stage):
            events.append(f"wait:{stage}")
            self.assertEqual(pid, proof.pid)
            if isinstance(wait_result, BaseException):
                raise wait_result
            return wait_result

        def kill_and_reap(pid, stage):
            events.append(f"kill-and-reap:{stage}")
            if isinstance(kill_result, BaseException):
                raise kill_result
            return 0

        sender_verifier = PROBE._verify_sender_credentials if actual_verifier else verify_sender
        operations = PROBE.WorkerProtocolOperations(
            receive=receive, send=send,
            current_userns_inode=lambda: events.append("verify:initial-userns") or 9,
            capture_namespace_proof=capture, write_maps=write_maps,
            verify_sender=sender_verifier,
            verify_namespace_binding=verify_namespace,
            validate_stages=lambda stages: events.append("validate:stages"),
            validate_pass=lambda *_args, **_kwargs: events.append("validate:PASS"),
            waitpid=waitpid, kill_and_reap=kill_and_reap,
            monotonic=lambda: 100.0)
        retained = []
        reaped = []
        result = PROBE._coordinate_pid1(
            channel=object(), child_pid=4242, maps=maps,
            preflight={"initial_userns_inode": 9}, parent_cgroup=b"0::test\n",
            deadline=200.0, retained_proofs=retained,
            mark_reaped=lambda: (events.append("mark:reaped"), reaped.append(True)),
            operations=operations)
        return result, events, retained, reaped

    def test_worker_runs_map_owner_result_then_successful_reap_before_PASS(self):
        result, events, retained, reaped = self._run_handshake()
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(retained[0].pid_namespace_inode, 1234)
        self.assertEqual(reaped, [True])
        self.assertLess(events.index("capture:namespace-fd+pidfd"), events.index("write:maps"))
        self.assertLess(events.index("send:pidns-proved"),
                        events.index("receive:user-namespace-handshake"))
        self.assertLess(events.index("receive:user-namespace-handshake"),
                        events.index("write:maps"))
        self.assertLess(events.index("write:maps"), events.index("send:maps-written"))
        self.assertLess(events.index("receive:final-evidence-handshake"),
                        events.index("wait:pid1-cleanup"))
        self.assertLess(events.index("wait:pid1-cleanup"), events.index("mark:reaped"))
        self.assertEqual(events[-2:], ["wait:pid1-cleanup", "mark:reaped"])

    def test_final_handshake_uses_real_sender_verifier_and_accepts_exited_pidfd(self):
        with (mock.patch.object(PROBE.os, "fstat",
                                return_value=SimpleNamespace(st_ino=1234)),
              mock.patch.object(PROBE, "_namespace_owner_inode_fd", return_value=9),
              mock.patch.object(PROBE, "_pidfd_exited", return_value=True),
              mock.patch.object(PROBE, "_verify_sender_credentials",
                                wraps=PROBE._verify_sender_credentials) as verify_sender):
            result, events, _retained, reaped = self._run_handshake(
                actual_verifier=True, actual_binding=True)
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(reaped, [True])
        self.assertEqual([call.kwargs["stage"] for call in verify_sender.call_args_list], [
            "pid1-initial-handshake",
            "user-namespace-handshake", "mapped-identity-parent-audit",
            "final-evidence-handshake",
        ])
        self.assertLess(events.index("verify:retained-namespace+pidfd"),
                        events.index("wait:pid1-cleanup"))

    def test_final_packet_reads_and_checks_kernel_sender_credentials(self):
        receiver, sender = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        try:
            receiver.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            PROBE._send_packet(sender, {"kind": "result", "status": "PASS", "evidence": {}})
            capture = CapturingReceiver(receiver)
            packet, credentials = PROBE._recv_packet_with_credentials(
                capture, PROBE.time.monotonic() + 1.0, "final-evidence-handshake")
            self.assertEqual(packet["status"], "PASS")
            PROBE._verify_sender_credentials(
                credentials, pid=os.getpid(), uid=os.getuid(), gid=os.getgid(),
                stage="final-evidence-handshake")
            self.assertEqual(capture.recvmsg_args[2], socket.MSG_CMSG_CLOEXEC)
            self.assertEqual(capture.received_fds, [])
        finally:
            receiver.close()
            sender.close()

    def test_pass_packet_with_scm_rights_is_rejected_and_received_fd_is_closed(self):
        receiver, sender = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        source_fd = os.open("/dev/null", os.O_RDONLY | os.O_CLOEXEC)
        try:
            receiver.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            payload = PROBE.json.dumps(
                {"kind": "result", "status": "PASS", "evidence": {}}).encode("ascii")
            sender.sendmsg(
                [payload], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, PROBE.struct.pack("=i", source_fd))])
            capture = CapturingReceiver(receiver)
            with self.assertRaisesRegex(PROBE.ProbeBlocked, "SCM_RIGHTS"):
                PROBE._recv_packet_with_credentials(
                    capture, PROBE.time.monotonic() + 1.0, "final-evidence-handshake")
            self.assertEqual(len(capture.received_fds), 1)
            with self.assertRaises(OSError) as raised:
                os.fstat(capture.received_fds[0])
            self.assertEqual(raised.exception.errno, errno.EBADF)
        finally:
            os.close(source_fd)
            receiver.close()
            sender.close()

    def test_recvmsg_truncation_flags_reject_and_close_any_delivered_fd(self):
        receiver, sender = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        source_fd = os.open("/dev/null", os.O_RDONLY | os.O_CLOEXEC)
        try:
            receiver.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            payload = PROBE.json.dumps(
                {"kind": "result", "status": "PASS", "evidence": {}}).encode("ascii")
            sender.sendmsg(
                [payload], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, PROBE.struct.pack("=i", source_fd))])
            capture = CapturingReceiver(
                receiver, added_flags=getattr(socket, "MSG_CTRUNC", 0))
            with self.assertRaisesRegex(PROBE.ProbeBlocked, "SCM_RIGHTS|truncated"):
                PROBE._recv_packet_with_credentials(
                    capture, PROBE.time.monotonic() + 1.0, "truncated-control-data")
            self.assertEqual(len(capture.received_fds), 1)
            with self.assertRaises(OSError) as raised:
                os.fstat(capture.received_fds[0])
            self.assertEqual(raised.exception.errno, errno.EBADF)
        finally:
            os.close(source_fd)
            receiver.close()
            sender.close()

        receiver, sender = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        try:
            receiver.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            PROBE._send_packet(sender, {"kind": "result", "status": "PASS", "evidence": {}})
            capture = CapturingReceiver(receiver, added_flags=getattr(socket, "MSG_CTRUNC", 0))
            with self.assertRaisesRegex(PROBE.ProbeBlocked, "truncated"):
                PROBE._recv_packet_with_credentials(
                    capture, PROBE.time.monotonic() + 1.0, "truncated-control-data")
        finally:
            receiver.close()
            sender.close()

        receiver, sender = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        try:
            receiver.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            sender.sendall(b"x" * (PROBE.MAX_PACKET + 20))
            with self.assertRaisesRegex(PROBE.ProbeBlocked, "truncated|oversized"):
                PROBE._recv_packet_with_credentials(
                    receiver, PROBE.time.monotonic() + 1.0, "truncated-payload")
        finally:
            receiver.close()
            sender.close()

    def test_credential_expected_receiver_rejects_missing_extra_and_malformed_creds(self):
        credential = PROBE.struct.pack("=3i", os.getpid(), os.getuid(), os.getgid())
        invalid_credential = PROBE.struct.pack("=3i", 0, os.getuid(), os.getgid())
        cases = (
            ([], "unavailable"),
            ([(socket.SOL_SOCKET, socket.SCM_CREDENTIALS, credential),
              (socket.SOL_SOCKET, socket.SCM_CREDENTIALS, credential)], "duplicate"),
            ([(socket.SOL_SOCKET, socket.SCM_CREDENTIALS, b"short")], "malformed"),
            ([(socket.SOL_SOCKET, socket.SCM_CREDENTIALS, invalid_credential)], "invalid"),
            ([(socket.SOL_SOCKET, 0x7fff, b"unknown")], "unknown ancillary"),
        )
        for ancillary, message in cases:
            with self.subTest(message=message):
                receiver, sender = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
                try:
                    PROBE._send_packet(sender, {"kind": "result", "status": "PASS", "evidence": {}})
                    injected = CapturingReceiver(receiver, ancillary_override=ancillary)
                    with self.assertRaisesRegex(PROBE.ProbeBlocked, message):
                        PROBE._recv_packet_with_credentials(
                            injected, PROBE.time.monotonic() + 1.0, "credential-injection")
                finally:
                    receiver.close()
                    sender.close()

    def test_noncredential_receiver_rejects_any_supplied_credentials(self):
        receiver, sender = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        try:
            PROBE._send_packet(sender, {"kind": "continue"})
            injected = CapturingReceiver(
                receiver,
                ancillary_override=[(socket.SOL_SOCKET, socket.SCM_CREDENTIALS,
                                     PROBE.struct.pack("=3i", os.getpid(), os.getuid(), os.getgid()))])
            with self.assertRaisesRegex(PROBE.ProbeBlocked, "unexpected kernel sender credentials"):
                PROBE._recv_packet(injected, PROBE.time.monotonic() + 1.0, "unexpected-creds")
        finally:
            receiver.close()
            sender.close()

    def test_wrong_final_credentials_and_nonzero_exit_block_pass(self):
        with self.assertRaisesRegex(PROBE.ProbeBlocked, "sender credentials"):
            self._run_handshake(
                actual_verifier=True, final_credentials=(4242, 902, 902))
        with self.assertRaisesRegex(PROBE.ProbeBlocked, "exited unsuccessfully"):
            self._run_handshake(wait_result=256)

    def test_each_handshake_stage_requires_the_exact_current_sender_identity(self):
        invalid = (
            {"initial_credentials": (4243, 0, 0)},
            {"userns_credentials": (4242, 901, 902)},
            {"mapped_credentials": (4242, 0, 0)},
            {"final_credentials": (4242, 0, 0)},
        )
        for credentials in invalid:
            with self.subTest(credentials=credentials), self.assertRaisesRegex(
                    PROBE.ProbeBlocked, "sender credentials"):
                self._run_handshake(actual_verifier=True, **credentials)

    def test_timeout_signal_and_failed_reap_never_return_PASS(self):
        timeout = PROBE.ProbeBlocked("pid1-cleanup", "injected reap timeout")
        with self.assertRaisesRegex(PROBE.ProbeBlocked, "did not exit"):
            self._run_handshake(wait_result=timeout)
        self.assertIn("kill-and-reap:pid1-cleanup", self.last_events)
        self.assertIn("mark:reaped", self.last_events)

        # A signaled child status is rejected even though it was reaped.
        with self.assertRaisesRegex(PROBE.ProbeBlocked, "exited unsuccessfully"):
            self._run_handshake(wait_result=signal.SIGTERM)
        self.assertIn("mark:reaped", self.last_events)

        cleanup_failure = PROBE.ProbeBlocked("pid1-cleanup", "injected kill/reap failure")
        with self.assertRaisesRegex(PROBE.ProbeBlocked, "injected kill/reap failure"):
            self._run_handshake(wait_result=timeout, kill_result=cleanup_failure)
        self.assertNotIn("mark:reaped", self.last_events)

    def test_invalid_sender_or_retained_binding_cannot_produce_PASS(self):
        with self.assertRaisesRegex(PROBE.ProbeBlocked, "identity proof failed"):
            self._run_handshake(
                verify_binding=lambda: (_ for _ in ()).throw(
                    PROBE.ProbeBlocked("pid-namespace-parent-proof", "identity proof failed")))
        with self.assertRaisesRegex(PROBE.ProbeBlocked, "sender proof failed"):
            self._run_handshake(
                verify_credentials=lambda: (_ for _ in ()).throw(
                    PROBE.ProbeBlocked("final-evidence-handshake", "sender proof failed")))

    def _run_worker(self, *, coordinate_result, cleanup_result=0, close_failure=None):
        result_socket = mock.Mock()
        result_socket.fileno.return_value = 40
        worker_channel, child_channel = mock.Mock(), mock.Mock()
        proof = PROBE.PidNamespaceProof(4242, 71, 70, 1234, 9)
        sent = []

        def initialize(ledger, _reanchor):
            ledger.record("pid_namespace_created")
            ledger.record("mount_namespace_created")
            ledger.record("initial_mount_propagation_private")

        def coordinate(**kwargs):
            if isinstance(coordinate_result, BaseException):
                raise coordinate_result
            kwargs["retained_proofs"].append(proof)
            kwargs["mark_reaped"]()
            return coordinate_result

        def reap(_pid, _stage):
            if isinstance(cleanup_result, BaseException):
                raise cleanup_result
            return cleanup_result

        def close_descriptor(descriptor):
            if descriptor == 71 and close_failure is not None:
                raise close_failure

        patches = (
            mock.patch.object(PROBE, "_close_except"),
            mock.patch.object(PROBE, "_read_bounded", return_value=b"0::test\n"),
            mock.patch.object(PROBE, "_initialize_worker_namespaces", side_effect=initialize),
            mock.patch.object(PROBE, "_namespace_owner_inode", return_value=9),
            mock.patch.object(PROBE.socket, "socketpair", return_value=(worker_channel, child_channel)),
            mock.patch.object(PROBE.os, "fork", return_value=4242),
            mock.patch.object(PROBE.os, "setpgid"),
            mock.patch.object(PROBE, "_coordinate_pid1", side_effect=coordinate),
            mock.patch.object(PROBE, "_kill_and_reap", side_effect=reap),
            mock.patch.object(PROBE, "_send_packet", side_effect=lambda _sock, value: sent.append(value)),
            mock.patch.object(PROBE.os, "_exit"),
        )
        with contextlib.ExitStack() as stack:
            for patcher in patches:
                stack.enter_context(patcher)
            close = stack.enter_context(mock.patch.object(
                PROBE.os, "close", side_effect=close_descriptor))
            self.last_worker_sent = sent
            PROBE._worker_main(
                result_socket=result_socket,
                scratch=PROBE.ScratchDirectory(pathlib.Path("/run") / PROBE.SCRATCH_RUNTIME_NAME,
                                              90, 1, 2),
                scratch_name="namespace-feasibility-" + ("a" * 32),
                scratch_identity=(1, 3), scratch_display=pathlib.Path("/run/scratch/child"),
                scratch_fd=90,
                maps=PROBE.identity_maps(
                    service_uid=901, service_gid=902, owner_uid=1000,
                    owner_gid=1001, supplementary_gids=[]),
                preflight={"initial_userns_inode": 9}, expected_identity=(2, 4))
            return sent, proof, close.call_args_list, worker_channel, child_channel, result_socket

    def test_worker_closes_retained_handles_and_scratch_after_successful_reap(self):
        sent, proof, closed, worker_channel, child_channel, result_socket = self._run_worker(
            coordinate_result={"status": "PASS", "evidence": {}})
        self.assertEqual(sent[0]["status"], "PASS")
        self.assertEqual((proof.namespace_fd, proof.pidfd), (-1, -1))
        self.assertCountEqual([call.args[0] for call in closed], [71, 70, 90])
        worker_channel.setsockopt.assert_called_once_with(
            socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        child_channel.setsockopt.assert_not_called()
        worker_channel.close.assert_called_once()
        child_channel.close.assert_called_once()
        result_socket.close.assert_called_once()

    def test_worker_handle_close_failure_changes_pass_to_blocked(self):
        sent, _proof, closed, *_rest = self._run_worker(
            coordinate_result={"status": "PASS", "evidence": {}},
            close_failure=OSError(errno.EBADF, "injected close failure"))
        self.assertEqual(sent[0]["status"], "BLOCKED")
        self.assertCountEqual([call.args[0] for call in closed], [71, 70, 90])

    def test_worker_cleanup_failure_is_reported_blocked_and_never_passes(self):
        sent, _proof, _closed, *_rest = self._run_worker(
            coordinate_result=PROBE.ProbeBlocked("handshake", "injected failure"))
        self.assertEqual(sent[0]["status"], "BLOCKED")
        self.assertNotIn("cleanup_uncertain", sent[0]["evidence"])

    def test_worker_uncertain_cleanup_is_blocked_without_a_pass_packet(self):
        class StopAfterBlockedReport(BaseException):
            pass

        cleanup_failure = PROBE.ProbeBlocked("worker-reap", "reap uncertain")
        with (mock.patch.object(PROBE.signal, "pause", side_effect=StopAfterBlockedReport),
              self.assertRaises(StopAfterBlockedReport)):
            self._run_worker(
                coordinate_result=PROBE.ProbeBlocked("handshake", "injected failure"),
                cleanup_result=cleanup_failure)
        # The worker sends its bounded BLOCKED result before retaining an
        # unreaped child; it cannot report PASS on this cleanup-uncertain path.
        self.assertEqual(self.last_worker_sent[0]["status"], "BLOCKED")
        self.assertTrue(self.last_worker_sent[0]["evidence"]["cleanup_uncertain"])


class FailureBoundaryTests(unittest.TestCase):
    def test_changed_scratch_identity_is_retained_not_deleted(self):
        with tempfile.TemporaryDirectory(prefix="namespace-scratch-cleanup-test-") as raw:
            parent = pathlib.Path(raw)
            parent_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.mkdir("generated", dir_fd=parent_fd)
                child_fd = os.open("generated", os.O_RDONLY | os.O_DIRECTORY,
                                   dir_fd=parent_fd)
                try:
                    marker_fd = os.open("original", os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                                        0o600, dir_fd=child_fd)
                    os.close(marker_fd)
                    child_info = os.fstat(child_fd)
                    inventory = PROBE._scratch_tree_inventory(child_fd)
                    scratch_info = os.fstat(parent_fd)
                    scratch = PROBE.ScratchDirectory(
                        parent, parent_fd, scratch_info.st_dev, scratch_info.st_ino)
                    os.unlink("original", dir_fd=child_fd)
                    replacement_fd = os.open("replacement", os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                                             0o600, dir_fd=child_fd)
                    os.close(replacement_fd)
                    with (mock.patch.object(PROBE, "_assert_no_mounts_below"),
                          self.assertRaisesRegex(PROBE.ProbeBlocked, "identity changed")):
                        PROBE._remove_scratch_tree(
                            scratch=scratch, name="generated", root_fd=child_fd,
                            expected_top=(child_info.st_dev, child_info.st_ino),
                            expected_inventory=inventory,
                            display_path=parent / "generated")
                    self.assertTrue((parent / "generated" / "replacement").exists())
                finally:
                    os.close(child_fd)
            finally:
                os.close(parent_fd)

    def test_expired_handshake_and_unreaped_child_are_blocked(self):
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        try:
            with self.assertRaisesRegex(PROBE.ProbeBlocked, "timed out"):
                PROBE._recv_packet(left, PROBE.time.monotonic() - 1, "test-timeout")
        finally:
            left.close()
            right.close()
        with (mock.patch.object(PROBE.os, "waitpid", return_value=(0, 0)),
              mock.patch.object(PROBE.time, "monotonic", side_effect=(1.0, 2.0)),
              self.assertRaisesRegex(PROBE.ProbeBlocked, "did not exit")):
            PROBE._waitpid_bounded(17, 1.5, "test-reap")

    def test_kill_and_reap_failure_is_not_silently_accepted(self):
        with (mock.patch.object(PROBE.os, "kill", side_effect=OSError(errno.EPERM, "denied")),
              self.assertRaises(PROBE.ProbeBlocked)):
            PROBE._kill_and_reap(17, "test-reap")

    def test_pass_requires_complete_evidence(self):
        maps = PROBE.identity_maps(
            service_uid=901, service_gid=902, owner_uid=1000, owner_gid=1001,
            supplementary_gids=[])
        with self.assertRaises(PROBE.ProbeBlocked):
            PROBE._validate_pass_evidence({}, maps=maps,
                                          preflight={"initial_userns_inode": 9})

    def _run_candidate_with_failures(self, *, receive, reap, terminate, cleanup,
                                    validate=True):
        with tempfile.TemporaryDirectory(prefix="namespace-probe-test-") as raw:
            root = pathlib.Path(raw)
            root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            root_info = os.fstat(root_fd)
            scratch = PROBE.ScratchDirectory(root, root_fd, root_info.st_dev, root_info.st_ino)
            maps = PROBE.identity_maps(
                service_uid=901, service_gid=902, owner_uid=1000, owner_gid=1001,
                supplementary_gids=[])

            def create_tree(_scratch, _maps):
                name = "generated"
                os.mkdir(name, dir_fd=root_fd)
                descriptor = os.open(name, os.O_RDONLY | os.O_DIRECTORY, dir_fd=root_fd)
                info = os.fstat(descriptor)
                return name, descriptor, (info.st_dev, info.st_ino)

            def patch_result(target, value):
                if isinstance(value, BaseException):
                    return mock.patch.object(PROBE, target, side_effect=value)
                return mock.patch.object(PROBE, target, return_value=value)

            patches = (
                mock.patch.object(PROBE, "_create_pinned_scratch_child", side_effect=create_tree),
                mock.patch.object(PROBE, "_prepare_scratch",
                                  return_value=(root / "workspace", {}, (1, 2))),
                mock.patch.object(PROBE, "_assert_no_mounts_below"),
                mock.patch.object(PROBE, "_scratch_tree_inventory", return_value={}),
                mock.patch.object(PROBE.os, "fork", return_value=77),
                mock.patch.object(PROBE.os, "setpgid"),
                patch_result("_recv_packet", receive),
                patch_result("_waitpid_bounded", reap),
                patch_result("_kill_worker_group_and_reap", terminate),
                patch_result("_remove_scratch_tree", cleanup),
            )
            if validate:
                patches += (mock.patch.object(PROBE, "_validate_pass_evidence"),)
            try:
                with contextlib.ExitStack() as stack:
                    for patcher in patches:
                        stack.enter_context(patcher)
                    result = PROBE._run_candidate(
                        scratch=scratch, maps=maps, preflight={"initial_userns_inode": 9})
                return result
            finally:
                os.close(root_fd)

    def test_candidate_never_returns_pass_after_timeout_reap_or_cleanup_failure(self):
        pass_packet = {"status": "PASS", "evidence": {}}
        timeout = PROBE.ProbeBlocked("worker-result", "injected timeout")
        with self.assertRaises(PROBE.ProbeBlocked):
            self._run_candidate_with_failures(
                receive=timeout, reap=0, terminate=None,
                cleanup=AssertionError("cleanup must not run after timeout"))

        reap_error = PROBE.ProbeBlocked("worker-cleanup", "injected reap timeout")
        with self.assertRaises(PROBE.ProbeBlocked):
            self._run_candidate_with_failures(
                receive=pass_packet, reap=reap_error, terminate=reap_error,
                cleanup=AssertionError("cleanup must not run after uncertain reap"))

        cleanup_error = PROBE.ProbeBlocked("scratch-cleanup", "injected cleanup failure")
        with self.assertRaisesRegex(PROBE.ProbeBlocked, "injected cleanup failure"):
            self._run_candidate_with_failures(
                receive=pass_packet, reap=0, terminate=None, cleanup=cleanup_error)

        with self.assertRaises(PROBE.ProbeBlocked):
            self._run_candidate_with_failures(
                receive=pass_packet, reap=0, terminate=None, cleanup=None, validate=False)


if __name__ == "__main__":
    unittest.main()

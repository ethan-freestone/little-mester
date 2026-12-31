#!/usr/bin/env python3
"""Test bounded diagnostics for failures before/during named-profile startup."""

from __future__ import annotations

import ast
import base64
import contextlib
import errno
import hashlib
import importlib.util
import inspect
import io
import json
import os
import pathlib
import re
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from types import SimpleNamespace
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "ci_kvm_profile_diagnostics", ROOT / "tests/ci-kvm-profile.py")
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("could not load hosted profile qualification")
PROFILE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = PROFILE
SPEC.loader.exec_module(PROFILE)
TIMEOUT_PACKAGE_SPEC = importlib.util.spec_from_file_location(
    "ci_gnu_timeout_package_fixture", ROOT / "tests/fixtures/gnu-timeout-package.py")
if TIMEOUT_PACKAGE_SPEC is None or TIMEOUT_PACKAGE_SPEC.loader is None:
    raise RuntimeError("could not load the pinned GNU timeout package fixture")
GNU_TIMEOUT_PACKAGE = importlib.util.module_from_spec(TIMEOUT_PACKAGE_SPEC)
sys.modules[TIMEOUT_PACKAGE_SPEC.name] = GNU_TIMEOUT_PACKAGE
TIMEOUT_PACKAGE_SPEC.loader.exec_module(GNU_TIMEOUT_PACKAGE)
OBSERVER_SPEC = importlib.util.spec_from_file_location(
    "ci_kvm_profile_observer_tests", ROOT / "tests/ci-kvm-profile-observer.py")
if OBSERVER_SPEC is None or OBSERVER_SPEC.loader is None:
    raise RuntimeError("could not load the checked-in fixed profile observer")
OBSERVER = importlib.util.module_from_spec(OBSERVER_SPEC)
sys.modules[OBSERVER_SPEC.name] = OBSERVER
OBSERVER_SPEC.loader.exec_module(OBSERVER)
CHECKER_SPEC = importlib.util.spec_from_file_location(
    "workspace_diagnostic_contract_checker",
    ROOT / "scripts/check-workspace-diagnostic-contract.py")
if CHECKER_SPEC is None or CHECKER_SPEC.loader is None:
    raise RuntimeError("could not load workspace diagnostic contract checker")
WORKSPACE_CHECKER = importlib.util.module_from_spec(CHECKER_SPEC)
sys.modules[CHECKER_SPEC.name] = WORKSPACE_CHECKER
CHECKER_SPEC.loader.exec_module(WORKSPACE_CHECKER)


def pid_namespace_diagnostic_context() -> dict[str, object]:
    return {
        "observer_pid": 789,
        "observer_uid": [0, 0, 0], "observer_gid": [0, 0, 0],
        "observer_cap_sys_ptrace": True,
        "dirfd_stat": [2049, 987654, stat.S_IFDIR | 0o555],
        "dirfd_fs_magic": OBSERVER.PROC_SUPER_MAGIC,
        "dirfd_mount_id": 41,
    }


def pid_namespace_diagnostic(**overrides) -> dict[str, object]:
    value = {
        "operation": "readlink", "path": "ns/pid", "errno": errno.EACCES,
        "caller": "target-process-identity",
        "target_pid": 123, "lookup_pid": 123, "descriptor": 9,
        "dirfd": 17, "dirfd_role": "target-process-directory",
        **pid_namespace_diagnostic_context(),
    }
    value.update(overrides)
    return value


def start_proc_fd_worker(*, table_count: int = 1,
                         foreign_table_path: str | None = None) -> tuple[int, tuple[int, ...], int]:
    """Fork a stable worker holding self or foreign proc-FD directory handles."""
    evidence_read, evidence_write = os.pipe()
    release_read, release_write = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.close(evidence_read)
            os.close(release_write)
            if foreign_table_path is not None:
                descriptors = [os.open(
                    foreign_table_path,
                    os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)]
            else:
                descriptors = [os.open(
                    "/proc/self/fd",
                    os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
                    for _ in range(table_count)]
            retained = {0, 1, 2, evidence_write, release_read, *descriptors}
            for entry in os.listdir("/proc/self/fd"):
                number = int(entry)
                if number not in retained:
                    try:
                        os.close(number)
                    except OSError:
                        pass
            os.write(evidence_write,
                     (" ".join(str(number) for number in descriptors) + "\n").encode())
            os.close(evidence_write)
            os.read(release_read, 1)
            os._exit(0)
        except BaseException:
            os._exit(127)
    os.close(evidence_write)
    os.close(release_read)
    with os.fdopen(evidence_read, "rb", closefd=True) as evidence:
        raw = evidence.readline(256)
    if not raw.endswith(b"\n"):
        os.write(release_write, b"x")
        os.close(release_write)
        os.waitpid(pid, 0)
        raise RuntimeError("proc FD worker failed before reporting its descriptors")
    return pid, tuple(map(int, raw.split())), release_write


def stop_proc_fd_worker(pid: int, release_fd: int) -> None:
    try:
        os.write(release_fd, b"x")
    finally:
        os.close(release_fd)
    _, status = os.waitpid(pid, 0)
    if status != 0:
        raise RuntimeError("proc FD worker exited unsuccessfully")


class ProfileObserverPidNamespaceTests(unittest.TestCase):
    def test_status_group_ids_accept_namespace_pid_one_and_reject_invalid_chains(self):
        self.assertEqual(OBSERVER._status_group_ids(
            b"Name:\tvirtiofsd\nTgid:\t420\nNStgid:\t420 1\n", "host view"),
            (420, (420, 1)))
        self.assertEqual(OBSERVER._status_group_ids(
            b"Tgid:\t1\nNStgid:\t1\n", "nested view"),
            (1, (1,)))

        for value in (1, 0, -1, True, 2**31):
            with self.subTest(host_request_pid=value), self.assertRaises(
                    OBSERVER.ObserverError):
                OBSERVER._pid(value, "target")
        self.assertEqual(OBSERVER._pid(420, "target"), 420)

        malformed = (
            b"Tgid:\t1 2\nNStgid:\t1\n",
            b"Tgid:\t0\nNStgid:\t0\n",
            b"Tgid:\t-1\nNStgid:\t-1\n",
            b"Tgid:\t1\nNStgid:\t1 0\n",
            b"Tgid:\t1\nNStgid:\t2 1\n",
            b"Tgid:\t1\nNStgid:\t1 +2\n",
            b"Tgid:\t1\nTgid:\t1\nNStgid:\t1\n",
            b"Tgid:\t1\nNStgid:\t" + b" ".join(
                str(number).encode() for number in range(1, OBSERVER.MAX_PID_NAMESPACE_DEPTH + 2)),
        )
        for raw in malformed:
            with self.subTest(status=raw), self.assertRaises(OBSERVER.ObserverError):
                OBSERVER._status_group_ids(raw, "proc view")

    def test_target_identity_uses_trusted_host_proc_without_root_ancestry(self):
        pid = os.getpid()
        expected_tgid, expected_chain = OBSERVER._status_group_ids(
            pathlib.Path(f"/proc/{pid}/status").read_bytes(), "host proc view")
        expected_namespace = int(
            os.readlink(f"/proc/{pid}/ns/pid").removeprefix("pid:[")[:-1])
        with mock.patch.object(OBSERVER.os, "open", wraps=os.open) as open_proc:
            tgid, chain, namespace = OBSERVER._target_process_evidence(
                pid, pathlib.Path("/proc"), descriptor=0)
        self.assertEqual((tgid, chain, namespace),
                         (expected_tgid, expected_chain, expected_namespace))
        opened_paths = [os.fsdecode(call.args[0]) for call in open_proc.call_args_list]
        self.assertFalse(any(path == "root/proc" for path in opened_paths))
        self.assertFalse(any(".." in os.fspath(call.args[0]).split("/")
                             for call in open_proc.call_args_list))

    def test_process_identity_reads_nstgid_without_opening_namespace_fds(self):
        process_fd = os.open("/proc/self", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        native_open = os.open
        native_readlink = os.readlink
        namespace_fd_attempts = []

        def deny_namespace_fd(path, flags, *args, **kwargs):
            normalized_path = os.path.normpath(os.fsdecode(os.fspath(path)))
            if normalized_path == "ns/pid" or normalized_path.endswith("/ns/pid"):
                namespace_fd_attempts.append((path, kwargs.get("dir_fd")))
                raise PermissionError(errno.EACCES, "namespace descriptors unavailable")
            return native_open(path, flags, *args, **kwargs)

        try:
            with (mock.patch.object(OBSERVER.os, "open", side_effect=deny_namespace_fd),
                  mock.patch.object(OBSERVER.os, "readlink",
                                    wraps=native_readlink) as readlink):
                tgid, group_ids, namespace_identity = OBSERVER._proc_process_identity(
                    process_fd, "live proc")
            readlink.assert_called_once_with("ns/pid", dir_fd=process_fd)
            self.assertEqual(namespace_fd_attempts, [])
        finally:
            os.close(process_fd)
        self.assertEqual(tgid, os.getpid())
        expected_tgid, expected_group_ids = OBSERVER._status_group_ids(
            pathlib.Path("/proc/self/status").read_bytes(), "live proc")
        self.assertEqual((tgid, group_ids), (expected_tgid, expected_group_ids))
        self.assertGreater(namespace_identity, 0)

    def test_pid_namespace_symlink_identity_is_bounded_and_typed(self):
        process_fd = os.open("/proc/self", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            expected = int(os.readlink("/proc/self/ns/pid").removeprefix("pid:[")[:-1])
            self.assertEqual(OBSERVER._pid_namespace_identity(process_fd), expected)
        finally:
            os.close(process_fd)

        for target in ("mnt:[123]", "pid:123", "pid:[0]", "pid:[-1]", "pid:[١٢٣]",
                       f"pid:[{2**64}]"):
            with self.subTest(target=target), \
                    mock.patch.object(OBSERVER.os, "readlink", return_value=target), \
                    self.assertRaises(OBSERVER.ProcEvidenceInvalid) as error:
                OBSERVER._pid_namespace_identity(0)
            self.assertEqual(error.exception.code, "pid_namespace_type_invalid")

        with (mock.patch.object(OBSERVER.os, "readlink",
                                side_effect=PermissionError(errno.EACCES, "denied")),
              mock.patch.object(OBSERVER, "_observer_lookup_context",
                                return_value=pid_namespace_diagnostic_context()),
              self.assertRaises(OBSERVER.ProcObservationUnavailable) as error):
            OBSERVER._pid_namespace_identity(
                17, caller="target-process-identity", target_pid=123,
                lookup_pid=123, descriptor=9,
                dirfd_role="target-process-directory")
        self.assertEqual(error.exception.code, "pid_namespace_unavailable")
        self.assertEqual(error.exception.diagnostic,
                         pid_namespace_diagnostic())
        self.assertTrue(OBSERVER.proc_pid_namespace_diagnostic_valid(
            error.exception.diagnostic, descriptor=9))
        for field, invalid in (
                ("observer_pid", 2**31), ("observer_uid", [0, 2**32, 0]),
                ("observer_gid", [0, 0]), ("observer_cap_sys_ptrace", 1),
                ("dirfd_stat", [1, 2]),
                ("dirfd_stat", [2**64, 2, stat.S_IFDIR]),
                ("dirfd_stat", [1, 2, 2**32]),
                ("dirfd_fs_magic", 1), ("dirfd_mount_id", 2**31)):
            malformed = pid_namespace_diagnostic(**{field: invalid})
            with self.subTest(field=field, invalid=invalid):
                self.assertFalse(OBSERVER.proc_pid_namespace_diagnostic_valid(
                    malformed, descriptor=9))

    def test_pid_namespace_diagnostic_reports_bounded_live_observer_context(self):
        process_fd = os.open("/proc/self", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            context = OBSERVER._observer_lookup_context(process_fd)
        finally:
            os.close(process_fd)
        self.assertEqual(context["observer_pid"], os.getpid())
        self.assertEqual(context["observer_uid"][:2], [os.getuid(), os.geteuid()])
        self.assertEqual(context["observer_gid"][:2], [os.getgid(), os.getegid()])
        self.assertEqual(context["dirfd_fs_magic"], OBSERVER.PROC_SUPER_MAGIC)
        self.assertGreater(context["dirfd_stat"][0], -1)
        self.assertGreater(context["dirfd_stat"][1], 0)
        self.assertTrue(stat.S_ISDIR(context["dirfd_stat"][2]))
        self.assertGreater(context["dirfd_mount_id"], 0)
        self.assertIn(context["observer_cap_sys_ptrace"], (True, False, None))


class ProfileObserverConfinedCapabilityTests(unittest.TestCase):
    def test_real_capability_drop_after_empty_root_chroot(self):
        if os.geteuid() != 0:
            self.skipTest("requires root CAP_SYS_CHROOT and CAP_SETPCAP for a real chroot/drop")
        helper = ROOT / "tests/ci-kvm-profile-observer-confined-child.py"
        observer = ROOT / "tests/ci-kvm-profile-observer.py"
        with tempfile.TemporaryDirectory(prefix="profile-observer-empty-root-") as raw:
            empty_root = pathlib.Path(raw)
            self.assertEqual(list(empty_root.iterdir()), [])
            process = subprocess.Popen(
                [sys.executable, "-B", "-I", str(helper), str(observer), str(empty_root)],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                close_fds=True,
                env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"})
            try:
                stdout, stderr = process.communicate(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate(timeout=5)
                self.fail("empty-root observer child timed out and was terminated")

            self.assertIsNotNone(process.returncode, "subprocess was not reaped by communicate")
            self.assertEqual(process.returncode, 0, stderr.decode("utf-8", "replace"))
            evidence = json.loads(stdout)
            self.assertEqual(evidence["chroot_empty"], True)
            self.assertEqual(evidence["effective"], OBSERVER._OBSERVER_CAPABILITY_MASK)
            self.assertEqual(evidence["permitted"], OBSERVER._OBSERVER_CAPABILITY_MASK)
            self.assertEqual(evidence["inheritable"], 0)
            self.assertGreater(evidence["bounding_supported"], 0)
            self.assertEqual(evidence["no_new_privs"], 1)
            self.assertEqual(evidence["nonstdio_fds"], [])


class ProfileProcCandidateAttributionTests(unittest.TestCase):
    @staticmethod
    def _fixture_proc_root(root: pathlib.Path, descriptors: list[int]) -> pathlib.Path:
        fd_directory = root / "123" / "fd"
        fd_directory.mkdir(parents=True)
        for number in descriptors:
            target = root / f"target-{number}"
            target.mkdir()
            (fd_directory / str(number)).symlink_to(target, target_is_directory=True)
        return root

    @staticmethod
    def _accepted_assessment(pid: int, number: int) -> dict[str, object]:
        return {
            "outcome": "accepted", "reason": "qualified",
            "view": {"filesystem": "proc", "process_pid": pid,
                     "descriptor": number, "entries": [0, number],
                     "fdinfo_flags": os.O_PATH, "mount_id": 12,
                     "read_only": False, "process_tgid": pid,
                     "pid_namespace": 4026531836, "tgid_chain": [pid],
                     "fd_table_snapshot_equivalent": True},
        }

    def test_candidate_reports_are_bounded_and_zero_multiple_are_distinct(self):
        observer = PROFILE.PROFILE_OBSERVER
        with tempfile.TemporaryDirectory(prefix="proc-candidate-attribution-") as raw:
            root = pathlib.Path(raw)
            proc_root = self._fixture_proc_root(root / "many", list(range(1, 31)))
            with mock.patch.object(
                    observer, "_assess_process_fd_directory",
                    side_effect=lambda pid, number, _fd, _proc:
                    {"outcome": "rejected", "reason": "fd_entry_not_magic_link"}):
                bounded = observer.proc_exposure(123, proc_root)
            self.assertEqual(bounded["status"], "rejected")
            self.assertEqual(bounded["reason"], "no_qualifying_view")
            self.assertEqual(bounded["candidate_count"], 30)
            self.assertEqual(len(bounded["candidate_reports"]),
                             bounded["candidate_count"])
            self.assertEqual(bounded["candidate_reports_omitted"], 0)
            self.assertEqual(bounded["rejection_counts"]["fd_entry_not_magic_link"], 30)
            self.assertLess(len(json.dumps(bounded).encode()), 32 * 1024)

            zero_root = self._fixture_proc_root(root / "zero", [40])
            with mock.patch.object(
                 observer, "_assess_process_fd_directory",
                 return_value={"outcome": "rejected", "reason": "procfs_type_mismatch"}):
                zero = observer.proc_exposure(123, zero_root)
            self.assertEqual((zero["status"], zero["accepted_count"]), ("rejected", 0))

            multiple_root = self._fixture_proc_root(root / "multiple", [41, 42])
            with mock.patch.object(
                    observer, "_assess_process_fd_directory",
                    side_effect=lambda pid, number, _fd, _proc:
                    self._accepted_assessment(pid, number)):
                multiple = observer.proc_exposure(123, multiple_root)
            self.assertEqual((multiple["status"], multiple["accepted_count"]),
                             ("ambiguous", 2))
            self.assertEqual(len(multiple["descriptor_views"]), 2)

    def test_observed_mismatch_and_observation_error_remain_distinct(self):
        observer = PROFILE.PROFILE_OBSERVER
        with tempfile.TemporaryDirectory(prefix="proc-candidate-classification-") as raw:
            mismatch_root = self._fixture_proc_root(pathlib.Path(raw) / "mismatch", [8])
            with mock.patch.object(
                     observer, "_assess_process_fd_directory",
                     return_value={"outcome": "violation",
                                    "reason": "worker_fd_table_contents_mismatch"}):
                mismatch = observer.proc_exposure(123, mismatch_root)
            self.assertEqual(mismatch["status"], "violation")
            self.assertEqual(mismatch["candidate_reports"][0]["reasons"],
                              ["worker_fd_table_contents_mismatch"])

            unavailable_root = self._fixture_proc_root(pathlib.Path(raw) / "unavailable", [9])
            with mock.patch.object(
                     observer, "_assess_process_fd_directory",
                     return_value={"outcome": "unavailable",
                                    "reason": "fd_table_changed_during_observation"}):
                unavailable = observer.proc_exposure(123, unavailable_root)
            self.assertEqual(unavailable["status"], "unavailable")
            self.assertEqual(unavailable["observation_error_count"], 1)
            self.assertEqual(unavailable["violation_count"], 0)

    def test_pid_namespace_lookup_diagnostic_is_attributed_and_strictly_validated(self):
        observer = PROFILE.PROFILE_OBSERVER
        diagnostic = pid_namespace_diagnostic()
        raw = observer._proc_observation_from_candidates(2, [
            (9, {"outcome": "unavailable", "reason": "pid_namespace_unavailable",
                 "diagnostic": diagnostic}),
            (12, {"outcome": "rejected", "reason": "descriptor_not_directory"}),
        ])
        self.assertEqual(raw["candidate_reports"][0]["diagnostic"], diagnostic)
        self.assertIs(PROFILE.verify_profile_workspace_proc_exposure(
            raw, pid=123, allow_inconclusive=True), raw)

        malformed = json.loads(json.dumps(raw))
        malformed["candidate_reports"][0]["diagnostic"]["dirfd"] = -1
        with self.assertRaisesRegex(RuntimeError, "PID namespace lookup diagnostic"):
            PROFILE.verify_profile_workspace_proc_exposure(
                malformed, pid=123, allow_inconclusive=True)

    def test_maximum_namespace_lookup_reports_fit_fixed_observer_response_bound(self):
        observer = PROFILE.PROFILE_OBSERVER
        assessments = [
            (number, {
                "outcome": "unavailable", "reason": "pid_namespace_unavailable",
                "diagnostic": pid_namespace_diagnostic(descriptor=number),
            })
            for number in range(observer.MAX_PROC_CANDIDATE_REPORTS)
        ]
        raw = observer._proc_observation_from_candidates(len(assessments), assessments)
        encoded = json.dumps(raw, sort_keys=True, separators=(",", ":")).encode()
        self.assertLessEqual(len(encoded) + 1, observer.MAX_RESPONSE_BYTES)

    def test_directory_open_rejections_are_reported_as_numeric_candidates(self):
        observer = PROFILE.PROFILE_OBSERVER
        with tempfile.TemporaryDirectory(prefix="proc-open-rejection-accounting-") as raw:
            root = pathlib.Path(raw)
            fd_directory = root / "123" / "fd"
            fd_directory.mkdir(parents=True)
            (root / "ordinary-file").write_text("not a directory", encoding="ascii")
            (fd_directory / "30").symlink_to(root / "ordinary-file")
            (fd_directory / "31").symlink_to(root / "ordinary-file")
            native_open = os.open

            def reject_einval(path, flags, *args, **kwargs):
                if pathlib.Path(path) == fd_directory / "31":
                    raise OSError(errno.EINVAL, "injected descriptor race")
                return native_open(path, flags, *args, **kwargs)

            with mock.patch.object(observer.os, "open", side_effect=reject_einval):
                result = observer.proc_exposure(123, root)
            self.assertEqual(result["status"], "rejected")
            self.assertEqual(result["descriptor_count"], 2)
            self.assertEqual(result["candidate_count"], 2)
            self.assertEqual(result["candidate_reports_omitted"], 0)
            self.assertEqual(result["candidate_reports"], [
                {"descriptor": 30, "outcome": "rejected",
                 "reasons": ["descriptor_not_directory"]},
                {"descriptor": 31, "outcome": "rejected",
                 "reasons": ["descriptor_not_directory"]},
            ])

    def test_malformed_host_target_status_is_invalid_not_unavailable(self):
        observer = PROFILE.PROFILE_OBSERVER
        with tempfile.TemporaryDirectory(prefix="proc-malformed-identities-") as raw:
            root = pathlib.Path(raw)
            target_proc = root / "proc" / "12"
            (target_proc / "root" / "proc").mkdir(parents=True)
            (target_proc / "status").write_text(
                "Tgid:\t12 malformed\nNStgid:\t12\n", encoding="ascii")
            with (mock.patch.object(observer, "_is_procfs", return_value=True),
                  mock.patch.object(observer, "_pid_namespace_identity",
                                    return_value=4026531836),
                  self.assertRaises(observer.ProcEvidenceInvalid) as target_error):
                observer._target_process_evidence(12, root / "proc", descriptor=9)
            self.assertEqual(target_error.exception.code, "process_identity_invalid")

    def test_process_namespace_observer_preserves_typed_proc_unavailability(self):
        observer = PROFILE.PROFILE_OBSERVER
        with tempfile.TemporaryDirectory(prefix="proc-namespace-unavailable-") as raw:
            root_fd = os.open(raw, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            request = {
                "target_pid": 123, "peer_pid": 456,
                "runtime_identity": [1, 2], "host_identity": [3, 4],
                "control_identities": [[5, 6], [7, 8], [9, 10], [11, 12]],
            }
            original_open = os.open

            def open_target_root(path, flags, *args, **kwargs):
                if path == "/proc/123/root":
                    return root_fd
                return original_open(path, flags, *args, **kwargs)

            with (mock.patch.object(observer.os, "open", side_effect=open_target_root),
                  mock.patch.object(
                      observer, "_numeric_entries",
                      side_effect=observer.ProcObservationUnavailable(
                          "process_fd_listing_unavailable"))):
                evidence = observer.observe_workspace_process_namespace(request)
            self.assertEqual(evidence["proc_observation"]["status"], "unavailable")
            self.assertEqual(evidence["proc_observation"]["observation_error_count"], 1)
            self.assertEqual(evidence["process_probe_status"], "not_run")
            self.assertIsNone(evidence["process_probe"])

    def test_observer_clears_groups_before_user_namespace_can_deny_setgroups(self):
        observer = PROFILE.PROFILE_OBSERVER
        request = {
            "target_pid": 123, "peer_pid": 456,
            "runtime_identity": [1, 2], "host_identity": [3, 4],
            "control_identities": [[5, 6], [7, 8], [9, 10], [11, 12]],
        }
        fds = {
            "/proc/123/root": 100,
            "/proc/123/fd/7": 101,
            "/proc/123/ns/user": 102,
            "/proc/123/ns/mnt": 103,
        }
        entered_user_namespace = {"value": False}
        events = []

        def clear_groups(groups):
            events.append("setgroups")
            if entered_user_namespace["value"]:
                raise PermissionError(errno.EPERM, "setgroups denied in user namespace")
            self.assertEqual(groups, [])

        class FakeLibc:
            @staticmethod
            def setns(fd, _namespace):
                if fd == 102:
                    events.append("setns:user")
                    entered_user_namespace["value"] = True
                else:
                    events.append("setns:mount")
                return 0

        def open_path(path, *_args, **_kwargs):
            return fds[path]

        def numeric_entries(path, **_kwargs):
            return [7] if path == "/proc/123/fd" else [0, 1, 2]

        with (mock.patch.object(observer.os, "open", side_effect=open_path),
              mock.patch.object(observer.os, "close"),
              mock.patch.object(observer.os, "setgroups", side_effect=clear_groups),
              mock.patch.object(observer.os, "setresgid"),
              mock.patch.object(observer.os, "setresuid"),
              mock.patch.object(observer.os, "fchdir"),
              mock.patch.object(observer.os, "chroot"),
              mock.patch.object(observer.os, "chdir"),
              mock.patch.object(observer, "_LIBC", FakeLibc()),
              mock.patch.object(observer, "_numeric_entries", side_effect=numeric_entries),
              mock.patch.object(observer, "_assess_process_fd_directory",
                                return_value={"outcome": "accepted", "view": {}}),
              mock.patch.object(observer, "_proc_observation_from_candidates",
                                return_value={"status": "accepted"}),
              mock.patch.object(observer, "_drop_observer_capabilities"),
              mock.patch.object(observer, "workspace_process_probe", return_value={})):
            evidence = observer.observe_workspace_process_namespace(request)

        self.assertEqual(events, ["setgroups", "setns:user", "setns:mount"])
        self.assertEqual(evidence["process_probe_status"], "accepted")

    def test_candidate_predicates_keep_table_contents_magic_links_and_opath(self):
        observer = PROFILE.PROFILE_OBSERVER
        with tempfile.TemporaryDirectory(prefix="proc-candidate-predicates-") as raw:
            root = pathlib.Path(raw)
            candidate = root / "candidate"
            candidate.mkdir()
            (candidate / "1").mkdir()
            root_fd = os.open(candidate, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)

            def assess(*, target_error=None, table_error=None,
                       fdinfo=(os.O_PATH, 12)):
                fdinfo_patch = (mock.patch.object(observer, "_fdinfo", side_effect=fdinfo)
                                if isinstance(fdinfo, BaseException) else
                                mock.patch.object(observer, "_fdinfo", return_value=fdinfo))
                target_patch = mock.patch.object(
                    observer, "_target_process_evidence",
                    **({"side_effect": target_error} if target_error else {
                        "return_value": (123, (123,), 4026531836)}))
                table_patch = mock.patch.object(
                    observer, "_fd_table_contents_match_worker",
                    side_effect=table_error if table_error else None)
                with (mock.patch.object(observer, "_is_procfs", return_value=True),
                      target_patch, table_patch, fdinfo_patch):
                    return observer._assess_process_fd_directory(
                        123, 7, root_fd, pathlib.Path("/proc"))

            try:
                accepted = assess()
                self.assertEqual(accepted["outcome"], "accepted")
                self.assertEqual(accepted["view"]["process_tgid"], 123)
                self.assertEqual(accepted["view"]["tgid_chain"], [123])
                self.assertTrue(accepted["view"]["fd_table_snapshot_equivalent"])
                mismatch = assess(table_error=observer.ProcSecurityViolation(
                    "worker_fd_table_contents_mismatch"))
                self.assertEqual(mismatch["outcome"], "violation")
                self.assertEqual(mismatch["reason"],
                                 "worker_fd_table_contents_mismatch")
                unavailable = assess(target_error=observer.ProcObservationUnavailable(
                    "target_identity_unavailable"))
                self.assertEqual(unavailable["outcome"], "unavailable")
                rejected = assess(table_error=observer.ProcPredicateRejected(
                    "fd_entry_not_magic_link"))
                self.assertEqual(rejected["outcome"], "rejected")
                self.assertEqual(assess(fdinfo=(0, 12))["reason"],
                                 "retained_descriptor_not_opath")
                self.assertEqual(assess(fdinfo=(os.O_PATH, 987654))["outcome"],
                                 "accepted")
                self.assertEqual(assess(fdinfo=OSError(errno.EACCES, "denied"))["reason"],
                                 "fdinfo_unavailable")
                self.assertEqual(assess(fdinfo=observer.ObserverError("fdinfo parse"))["outcome"],
                                 "invalid")
            finally:
                os.close(root_fd)

    def test_proc_candidate_numeric_listing_rejects_invalid_duplicate_and_over_bound(self):
        observer = PROFILE.PROFILE_OBSERVER
        with tempfile.TemporaryDirectory(prefix="proc-listing-predicates-") as raw:
            root = pathlib.Path(raw)

            def assess(names: list[str], number: int = 7):
                directory = root / f"candidate-{len(list(root.iterdir()))}"
                directory.mkdir()
                for name in names:
                    (directory / name).touch()
                root_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
                try:
                    with mock.patch.object(observer, "_is_procfs", return_value=True):
                        return observer._assess_process_fd_directory(
                            123, number, root_fd, pathlib.Path("/proc"))
                finally:
                    os.close(root_fd)

            self.assertEqual(assess(["7", "bad"])["reason"], "fd_listing_invalid")
            self.assertEqual(assess(["7", "07"])["reason"], "fd_listing_duplicate")
            self.assertEqual(assess([str(number) for number in range(513)])["reason"],
                             "fd_listing_bound_exceeded")
            self.assertEqual(assess([])["reason"], "fd_listing_empty")

    def test_process_evidence_qualifies_only_the_selected_mainpid_worker(self):
        observer = PROFILE.PROFILE_OBSERVER
        parent = {"pid": 410, "argv": ["virtiofsd", "--parent"]}
        worker = {"pid": 411, "argv": ["/usr/bin/virtiofsd", "--worker"]}
        with (mock.patch.object(observer, "_bounded_read", return_value=b"410\n411\n"),
              mock.patch.object(observer, "_record_process",
                                side_effect=lambda number: {410: parent, 411: worker}[number]),
              mock.patch.object(observer, "proc_exposure", return_value={
                  "status": "accepted", "descriptor_views": []}) as expose):
            evidence = observer.observe_process_evidence({
                "pid": 411, "cgroup": "/system.slice/example.service", "workspace": "",
            })
        expose.assert_called_once_with(411, pathlib.Path("/proc"))
        daemons = {item["pid"]: item for item in evidence["virtiofsd"]}
        self.assertNotIn("proc_exposure", daemons[410])
        self.assertEqual(daemons[411]["proc_exposure"]["status"], "accepted")


class WorkspaceDiagnosticContractTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="lm-workspace-diagnostic-contract-")
        self.addCleanup(self.temporary.cleanup)
        self.root = pathlib.Path(self.temporary.name)
        for directory in ("lib/vm", "tests", "scripts", "tools"):
            (self.root / directory).mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / "lib/vm/system-vm-workspace.py",
                     self.root / "lib/vm/system-vm-workspace.py")
        shutil.copy2(ROOT / "tests/ci-kvm-profile.py",
                     self.root / "tests/ci-kvm-profile.py")

    def test_unrelated_diagnostic_is_accepted_but_raw_contract_bypass_is_rejected(self):
        unrelated = self.root / "lib/vm/unrelated-diagnostic.py"
        unrelated.write_text(
            'def report():\n    print("unrelated_diagnostic stage=example")\n',
            encoding="utf-8")
        self.assertEqual(WORKSPACE_CHECKER.check_repository(self.root), [])

        unrelated.write_text(
            'def report(stage):\n'
            '    print(f"workspace_diagnostic_v1 {stage}")\n',
            encoding="utf-8")
        diagnostics = WORKSPACE_CHECKER.check_repository(self.root)
        self.assertTrue(any(
            "raw workspace diagnostic prefix bypasses the contract" in item
            for item in diagnostics), diagnostics)

        unrelated.write_text(
            "WORKSPACE_DIAGNOSTIC_HANDOFF_STAGES = frozenset()\n", encoding="utf-8")
        diagnostics = WORKSPACE_CHECKER.check_repository(self.root)
        self.assertTrue(any("duplicate workspace diagnostic registry" in item
                            for item in diagnostics), diagnostics)

        unrelated.write_text(
            "import re\n"
            "WORKSPACE_DIAGNOSTIC_MESSAGE_RE = re.compile(r'workspace_diagnostic_v1 ')\n",
            encoding="utf-8")
        diagnostics = WORKSPACE_CHECKER.check_repository(self.root)
        self.assertTrue(any("duplicate workspace diagnostic parser regex" in item
                            for item in diagnostics), diagnostics)

    def test_contract_module_raw_emitter_is_rejected_and_parser_receiver_is_not_fixed(self):
        contract = self.root / "lib/vm/system-vm-workspace.py"
        original_contract = contract.read_text(encoding="utf-8")
        contract.write_text(
            original_contract
            + '\n\ndef _review_added_raw_emitter():\n'
              '    print(WORKSPACE_DIAGNOSTIC_PREFIX + "{}")\n',
            encoding="utf-8")
        diagnostics = WORKSPACE_CHECKER.check_repository(self.root)
        self.assertTrue(any(
            "raw workspace diagnostic prefix bypasses the contract" in item
            for item in diagnostics), diagnostics)
        contract.write_text(original_contract, encoding="utf-8")

        contract.write_text(
            original_contract + "\nWORKSPACE_DIAGNOSTIC_HANDOFF_STAGES = frozenset()\n",
            encoding="utf-8")
        diagnostics = WORKSPACE_CHECKER.check_repository(self.root)
        self.assertTrue(any("duplicate workspace diagnostic registry" in item
                            for item in diagnostics), diagnostics)
        contract.write_text(original_contract, encoding="utf-8")

        parser = self.root / "tests/ci-kvm-profile.py"
        original_parser = parser.read_text(encoding="utf-8")
        parser.write_text(original_parser.replace(
            "WORKSPACE_POLICY.decode_workspace_diagnostic(message)",
            "renamed_codec.decode_workspace_diagnostic(message)"), encoding="utf-8")
        self.assertEqual(WORKSPACE_CHECKER.check_repository(self.root), [])

        parser.write_text(original_parser.replace(
            "WORKSPACE_POLICY.decode_workspace_diagnostic(message)",
            "WORKSPACE_POLICY.decode(message)"), encoding="utf-8")
        diagnostics = WORKSPACE_CHECKER.check_repository(self.root)
        self.assertTrue(any(
            "journal record parser must call the shared diagnostic decoder" in item
            for item in diagnostics), diagnostics)

    def test_checker_tracks_prefix_and_emitter_aliases_in_contract_module(self):
        contract = self.root / "lib/vm/system-vm-workspace.py"
        original = contract.read_text(encoding="utf-8")
        bypasses = (
            (
                "module prefix alias visible in a producer",
                ("\nRAW_PREFIX = WORKSPACE_DIAGNOSTIC_PREFIX\n"
                 "def _review_added_raw_emitter():\n"
                 "    print(RAW_PREFIX + '{}')\n"),
            ),
            (
                "module-attribute prefix alias",
                ("\nimport codec as codec_alias\n"
                 "def _review_added_raw_emitter():\n"
                 "    print(codec_alias.WORKSPACE_DIAGNOSTIC_PREFIX + '{}')\n"),
            ),
            (
                "aliased print emitter",
                ("\ndef _review_added_raw_emitter():\n"
                 "    raw_prefix = WORKSPACE_DIAGNOSTIC_PREFIX\n"
                 "    emit = print\n"
                 "    emit(raw_prefix + '{}')\n"),
            ),
        )
        for label, bypass in bypasses:
            with self.subTest(bypass=label):
                contract.write_text(original + bypass, encoding="utf-8")
                diagnostics = WORKSPACE_CHECKER.check_repository(self.root)
                self.assertTrue(any(
                    "raw workspace diagnostic prefix bypasses the contract" in item
                    for item in diagnostics), diagnostics)
        contract.write_text(original, encoding="utf-8")
        self.assertEqual(WORKSPACE_CHECKER.check_repository(self.root), [])


class WorkspaceRuntimeProvenanceTests(unittest.TestCase):
    def test_runtime_checkpoint_reports_exact_candidate_source_and_module_digest(self):
        candidate_sha = "a" * 40
        source_sha = "b" * 40
        with tempfile.TemporaryDirectory(prefix="lm-workspace-runtime-provenance-") as raw:
            runtime = pathlib.Path(raw) / candidate_sha
            module = runtime / "lib/vm/system-vm-workspace.py"
            module.parent.mkdir(parents=True)
            module.write_bytes(b"verified installed workspace implementation\n")
            expected_digest = hashlib.sha256(module.read_bytes()).hexdigest()
            output = io.StringIO()
            with (mock.patch.object(PROFILE.OWNER_ACCEPTANCE, "verify_install",
                                    return_value=runtime) as verify,
                  mock.patch.dict(os.environ, {
                      "LM_CI_SOURCE_HEAD_SHA": source_sha,
                  }),
                  contextlib.redirect_stdout(output)):
                result = PROFILE.verify_profile_runtime_checkpoint(
                    "before-workspace-unit-start", candidate_sha)

        self.assertEqual(result, runtime)
        verify.assert_called_once_with(PROFILE.REPO, candidate_sha, PROFILE.CI_INSTALL_PREFIX)
        rendered = output.getvalue()
        self.assertIn(
            f"profile_runtime_tree=PASS checkpoint=before-workspace-unit-start "
            f"candidate_sha={candidate_sha} source_head_sha={source_sha}", rendered)
        self.assertIn(
            f"profile_workspace_module=PASS candidate_sha={candidate_sha} "
            f"source_head_sha={source_sha} runtime_sha={candidate_sha} "
            f"path={module} sha256={expected_digest}", rendered)
        self.assertIn('workspace_unit_exec_argv=["/usr/bin/python3","-B","-I",'
                      f'"{PROFILE.CONTROL_HELPER}","service","workspace","ci-profile"]',
                      rendered)


class WorkspaceMainDaemonSelectionTests(unittest.TestCase):
    workspace_identity = [2049, 8532031]

    @staticmethod
    def daemon(pid, *, root=(2049, 8532031), namespace_pid=1):
        return {"pid": pid, "root_device": root[0], "root_inode": root[1],
                "namespace_pid": namespace_pid}

    def test_selects_acknowledged_mainpid_independent_of_process_order(self):
        parent = self.daemon(4205, namespace_pid=4205)
        worker = self.daemon(4209)
        unit = {"MainPID": "4209"}
        for daemons in ([parent, worker], [worker, parent]):
            with self.subTest(order=[item["pid"] for item in daemons]):
                selected = PROFILE.select_profile_workspace_daemon(
                    unit, {"main": worker, "virtiofsd": daemons},
                    self.workspace_identity)
                self.assertIs(selected, worker)

    def test_rejects_non_daemon_mainpid_wrong_workspace_and_non_pid1(self):
        worker = self.daemon(4209)
        cases = (
            ({"MainPID": "4261"},
             {"main": self.daemon(4261), "virtiofsd": [worker]},
             self.workspace_identity, "MainPID is not exactly one"),
            ({"MainPID": "4209"}, {"main": worker, "virtiofsd": [worker]},
             [2049, 999], "root differs"),
            ({"MainPID": "4209"},
             {"main": self.daemon(4209, namespace_pid=4209),
              "virtiofsd": [self.daemon(4209, namespace_pid=4209)]},
             self.workspace_identity, "not namespace PID 1"),
        )
        for unit, processes, identity, reason in cases:
            with self.subTest(reason=reason), self.assertRaisesRegex(RuntimeError, reason):
                PROFILE.select_profile_workspace_daemon(unit, processes, identity)


class EarlyProfileDiagnosticTests(unittest.TestCase):
    WORKSPACE_UNIT = "little-mester-vm-profile-0123456789ab-workspace.service"
    INVOCATION_ID = "b" * 32

    @staticmethod
    def workspace_child_state():
        return {
            "namespaces": {
                "user": "4026532444", "mnt": "4026532445",
                "pid": "4026532446", "net": "4026532447",
            },
            "status": {
                "Uid": "0 0 0 0", "Gid": "0 0 0 0", "NSpid": "4164 1",
                "CapEff": "00000000a80425fb", "CapPrm": "00000000a80425fb",
                "CapBnd": "00000000a80425fb", "NoNewPrivs": "0", "Seccomp": "2",
            },
            "uid_map": ["0 1000 1"],
            "gid_map": ["0 1000 1"],
            "setgroups": "deny",
            "security_label": "unconfined",
            "kernel_release": {"state": "available", "value": "6.8.0-fixture"},
            "proc_mount_tree": {
                "state": "available",
                "selection_complete": True,
                "matched_entries": 2,
                "omitted_entries": 0,
                "entries": [
                    {
                        "mount_id": "80", "parent_mount_id": "67", "device": "0:42",
                        "location": "proc-root", "filesystem": "proc",
                        "root_is_slash": True, "read_only": False, "nosuid": True,
                        "nodev": True, "noexec": True, "super_read_only": False,
                        "propagation": [],
                    },
                    {
                        "mount_id": "81", "parent_mount_id": "80", "device": "0:42",
                        "location": "proc-sys", "filesystem": "proc",
                        "root_is_slash": False, "read_only": True, "nosuid": True,
                        "nodev": True, "noexec": True, "super_read_only": False,
                        "propagation": ["master"],
                    },
                ],
            },
            "mounts": {
                "namespace_root": [{
                    "mount_id": "40", "filesystem": "ext4", "read_only": False,
                    "propagation": ["shared"],
                }],
                "minimal_root": [{
                    "mount_id": "41", "filesystem": "tmpfs", "read_only": False,
                    "propagation": [],
                }],
                "assigned_workspace": [{
                    "mount_id": "42", "filesystem": "virtiofs", "read_only": False,
                    "propagation": [],
                }],
                "profile_runtime": "not-mounted",
                "default_workspace_bind": "not-mounted",
                "default_socket_runtime": "not-mounted",
                "fresh_procfs_target": "not-mounted",
                "workspace_bind_target": "not-mounted",
            },
        }

    @classmethod
    def workspace_failure_record(cls):
        message = (
            "workspace namespace child refused: workspace bootstrap "
            "stage=mount-readonly-procfs syscall=mount failed errno=1 (EPERM); "
            "child_state=" + json.dumps(cls.workspace_child_state(), separators=(",", ":")))
        return {
            "_SYSTEMD_UNIT": cls.WORKSPACE_UNIT,
            "_SYSTEMD_INVOCATION_ID": cls.INVOCATION_ID,
            "MESSAGE": message,
        }

    @classmethod
    def current_workspace_failure_record(cls, child_state=None):
        diagnostic = {
            "version": PROFILE.WORKSPACE_POLICY.WORKSPACE_DIAGNOSTIC_VERSION,
            "kind": "bootstrap", "stage": "mount-readonly-procfs",
            "errno": 1, "error": "EPERM", "syscall": "mount",
            "child_state": (cls.workspace_child_state()
                            if child_state is None else child_state),
        }
        message = (PROFILE.WORKSPACE_POLICY.WORKSPACE_DIAGNOSTIC_PREFIX
                   + json.dumps(diagnostic, separators=(",", ":")))
        return {
            "_SYSTEMD_UNIT": cls.WORKSPACE_UNIT,
            "_SYSTEMD_INVOCATION_ID": cls.INVOCATION_ID,
            "MESSAGE": message,
        }

    @classmethod
    def workspace_journal_output(cls):
        failure = cls.workspace_failure_record()
        decoys = [
            {
                "_SYSTEMD_UNIT": cls.WORKSPACE_UNIT,
                "_SYSTEMD_INVOCATION_ID": cls.INVOCATION_ID,
                "MESSAGE": (
                    'REFUSED profile="/sensitive/profile" name="/sensitive/path" '
                    'comm="private-command" path="/private/unit/source"'),
                "profile": "/sensitive/profile", "name": "/sensitive/path",
                "comm": "private-command", "unit_file": "/private/unit/source",
            },
            {
                "_SYSTEMD_UNIT": "unrelated-private-unit.service",
                "MESSAGE": "workspace namespace child refused: /private/exception/path",
                "_EXE": "/private/command/source",
            },
        ]
        return "\n".join(json.dumps(record) for record in (failure, *decoys)) + "\n"

    @staticmethod
    def profile_instance():
        prefix = "little-mester-vm-profile-0123456789ab"
        return SimpleNamespace(
            name="ci-profile", vm_unit=prefix + ".service",
            proxy_unit=prefix + "-proxy.service",
            workspace_unit=prefix + "-workspace.service",
            metrics_unit=prefix + "-metrics.service", ssh_port=22223, proxy_port=41234,
            metrics_socket=pathlib.Path("/run/profile/metrics.sock"))

    @classmethod
    def systemd_properties_output(cls, instance):
        return (
            f"Id={instance.vm_unit}\nInvocationID={'a' * 32}\n"
            f"Id={instance.workspace_unit}\nInvocationID={cls.INVOCATION_ID}\n"
            "ExecStart={ path=/usr/bin/python3 ; argv[]=/usr/bin/python3 -B -I ; "
            "code=exited ; status=1/FAILURE }\n"
            "ExecStartPost={ path=/usr/libexec/profile-control ; argv[]=profile-control "
            "service workspace-socket-ready ; code=exited ; status=2/FAILURE }\n"
            "ActiveState=failed\nProtectKernelTunables=yes\n")

    @staticmethod
    def hostile_journal_output(argv):
        if "-k" in argv:
            message = (
                'audit: type=1400 audit(1.2:3): apparmor="DENIED" '
                'operation="unshare" class="namespace" denied_mask="rw" '
                'profile="/sensitive/profile" name="/sensitive/path" '
                'comm="private-command" path="/private/host/path" '
                'command="/usr/bin/private-command" pid=123 errno=1')
            return 0, json.dumps({"MESSAGE": message}) + "\n", False
        if "-u" in argv:
            return 0, EarlyProfileDiagnosticTests.workspace_journal_output(), False
        # A global short-iso or JSON journal dump would return arbitrary messages.
        return 0, (
            '2026-12-04T12:00:00Z host kernel: profile="/sensitive/profile" '
            'name="/sensitive/path" comm="private-command" '
            'path="/private/host/path" command="/usr/bin/private-command"\n'), False

    def assert_private_journal_values_absent(self, text):
        for private_value in (
                "/sensitive/profile", "/sensitive/path", "private-command",
                "/private/host/path", "/usr/bin/private-command",
                "/private/unit/source", "/private/command/source",
                "/private/exception/path", "unrelated-private-unit.service",
                "profile=", "name=", "comm="):
            self.assertNotIn(private_value, text)

    def test_embedded_namespace_probe_compiles_and_rejects_input_before_host_access(self):
        source = PROFILE._PROFILE_NAMESPACE_PROBE
        compile(source, "<profile-namespace-probe>", "exec")
        result = subprocess.run(
            [sys.executable, "-I", "-c", source, "0", "1000", "1000", "{}"],
            capture_output=True, text=True, timeout=5)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("invalid fixed profile namespace probe input", result.stderr)
        self.assertNotIn("SyntaxError", result.stderr)

    def test_workspace_unit_only_preparation_starts_python_with_bytecode_disabled(self):
        instance = SimpleNamespace(name="ci-profile", owner_uid=1000)
        with mock.patch.object(PROFILE, "run") as run:
            PROFILE.prepare_profile_workspace_for_unit_only(
                instance, pathlib.Path("/workspace"), ROOT)
        argv = run.call_args.args[0]
        self.assertIn("-B", argv)
        self.assertLess(argv.index("-B"), argv.index("-I"))
        self.assertEqual(argv[argv.index("-c") + 1].splitlines()[0],
                         "import contextlib,importlib.machinery,importlib.util,os,pathlib,sys")
        preparation = argv[argv.index("-c") + 1]
        self.assertNotIn("systemctl start", preparation)
        self.assertNotIn("qemu-system", preparation)

    def test_workspace_prestart_diagnostic_rechecks_host_visible_runtime(self):
        sha = "a" * 40
        lines = []
        failure = PROFILE.OWNER_ACCEPTANCE.GateError(
            "BLOCKED", "installation directory inventory differs: "
            "path='/srv/runtime/lib/vm/__pycache__' observed[uid=0 gid=0 mode=0755]")
        with (mock.patch.object(
                PROFILE, "PROFILE_QUALIFICATION_PHASE",
                PROFILE.Stage.PROFILE_WORKSPACE_UNIT_ONLY_START.value),
              mock.patch.dict(os.environ, {"GITHUB_SHA": sha}),
              mock.patch.object(PROFILE.STAGE_REPORTING, "run_process",
                                return_value=subprocess.CompletedProcess(
                                    [], 1, b"", f"{failure}\n".encode())) as run):
            PROFILE.append_profile_runtime_host_recheck(lines)
        self.assertEqual(len(lines), 1)
        self.assertIn("profile_runtime_host_recheck=FAIL", lines[0])
        self.assertIn("lib/vm/__pycache__", lines[0])
        self.assertIn("uid=0 gid=0 mode=0755", lines[0])
        self.assertGreater(run.call_args.kwargs["timeout"], 0)
        self.assertLessEqual(run.call_args.kwargs["timeout"], 60)
        self.assertEqual(run.call_args.kwargs["output_limit"], 8192)

        lines.clear()
        with (mock.patch.object(
                PROFILE, "PROFILE_QUALIFICATION_PHASE",
                PROFILE.Stage.PROFILE_WORKSPACE_UNIT_ONLY_START.value),
              mock.patch.dict(os.environ, {"GITHUB_SHA": sha}),
              mock.patch.object(PROFILE.STAGE_REPORTING, "run_process",
                                return_value=subprocess.CompletedProcess(
                                    [], 0, f"/srv/runtime/{sha}\n".encode(), b""))):
            PROFILE.append_profile_runtime_host_recheck(lines)
        self.assertEqual(lines, [
            f"profile_runtime_host_recheck=PASS sha={sha} path=/srv/runtime/{sha}"])

        lines.clear()
        with (mock.patch.object(
                PROFILE, "PROFILE_QUALIFICATION_PHASE",
                PROFILE.Stage.PROFILE_WORKSPACE_UNIT_ONLY_START.value),
              mock.patch.dict(os.environ, {"GITHUB_SHA": sha}),
              mock.patch.object(PROFILE.STAGE_REPORTING, "run_process",
                                side_effect=subprocess.TimeoutExpired([], 15))):
            PROFILE.append_profile_runtime_host_recheck(lines)
        self.assertEqual(lines, [
            "profile_runtime_host_recheck=unavailable error=TimeoutExpired"])

    def test_run_retains_command_exit_and_separate_captured_streams(self):
        completed = subprocess.CompletedProcess(
            ["/usr/bin/example"], 19, b"stdout evidence\n", b"stderr evidence\n")
        completed.output_truncated = False
        with mock.patch.object(PROFILE.STAGE_REPORTING, "run_process",
                               return_value=completed) as run_process:
            result = PROFILE.run(["/usr/bin/example", "argument"], check=False,
                                 capture_diagnostics=True)
        self.assertEqual(result.stdout, "stdout evidence\n")
        self.assertEqual(result.stderr, "stderr evidence\n")
        self.assertEqual(PROFILE.PROFILE_LAST_COMMAND, ["/usr/bin/example", "argument"])
        self.assertEqual(PROFILE.PROFILE_LAST_COMMAND_RESULT, {
            "returncode": 19, "stdout": "stdout evidence\n",
            "stderr": "stderr evidence\n", "truncated": False,
        })
        self.assertTrue(run_process.call_args.kwargs["capture"])
        self.assertTrue(run_process.call_args.kwargs["stream"])


    def test_prestart_failure_writes_private_bounded_actionable_artifact(self):
        with tempfile.TemporaryDirectory(prefix="lm-profile-diagnostics-") as temp:
            failure = RuntimeError("candidate is missing lib/vm/vm-stage-reporting.py")
            def captured(argv, **_kwargs):
                if any("journalctl" in str(arg) for arg in argv):
                    return subprocess.CompletedProcess(
                        argv, *self.hostile_journal_output(argv)[:2])
                return subprocess.CompletedProcess(argv, 0, "host-diagnostic\n", "")

            output = io.StringIO()
            with (mock.patch.dict(os.environ, {"RUNNER_TEMP": temp}),
                  contextlib.redirect_stdout(output),
                  mock.patch.object(PROFILE, "PROFILE_STARTED", False),
                  mock.patch.object(PROFILE, "PROFILE_QUALIFICATION_PHASE", "profile_host_enrollment"),
                  mock.patch.object(PROFILE, "PROFILE_LAST_COMMAND",
                                    ["/usr/bin/sudo", "-n", "/usr/bin/system-vm-install"]),
                  mock.patch.object(PROFILE, "PROFILE_LAST_COMMAND_STAGE", "profile_host_enrollment"),
                  mock.patch.object(PROFILE, "PROFILE_LAST_COMMAND_RESULT", {
                      "returncode": 7, "stdout": "installer stdout\n",
                      "stderr": "installer stderr\n", "truncated": False}),
                  mock.patch.object(PROFILE, "PROFILE_JOURNAL_CURSOR", None),
                  mock.patch.object(PROFILE.STAGE_REPORTING, "run_process",
                                   side_effect=captured) as run,
                  mock.patch.object(PROFILE.SINGLETON_CI, "bounded_diagnostic_command",
                                    side_effect=self.hostile_journal_output) as bounded):
                PROFILE.report_profile_startup_diagnostics(failure)

            artifact = pathlib.Path(temp) / PROFILE.PROFILE_DIAGNOSTIC_NAME
            payload = artifact.read_bytes()
            self.assertLessEqual(len(payload), PROFILE.PROFILE_DIAGNOSTIC_LIMIT)
            self.assertEqual(stat.S_IMODE(artifact.stat().st_mode), 0o600)
            text = payload.decode()
            self.assertIn("profile_started=false", text)
            self.assertIn("failure_type=RuntimeError", text)
            self.assertIn("vm-stage-reporting.py", text)
            self.assertIn("profile_startup_evidence=profile-not-started", text)
            self.assertIn("qualification_phase=profile_host_enrollment", text)
            self.assertIn("apparmor-unprivileged-userns-policy", text)
            self.assertIn("installer stdout", text)
            self.assertIn("installer stderr", text)
            self.assertIn("state=omitted reason=raw-system-journal-disabled", text)
            self.assertIn("kernel-apparmor-audit-since-profile-qualification", text)
            self.assertIn("state=unavailable reason=no-qualification-cursor", text)
            self.assertNotIn("profile-unit-status", text)
            self.assert_private_journal_values_absent(text)
            self.assert_private_journal_values_absent(output.getvalue())
            self.assertEqual(run.call_count, 4)
            self.assertFalse(any(
                any("journalctl" in str(arg) for arg in call.args[0])
                for call in run.call_args_list))
            bounded.assert_not_called()

    def test_prestart_failure_with_cursor_emits_only_safe_kernel_summary(self):
        with tempfile.TemporaryDirectory(prefix="lm-profile-diagnostics-cursor-") as temp:
            output = io.StringIO()

            def captured(argv, **_kwargs):
                if any("journalctl" in str(arg) for arg in argv):
                    return subprocess.CompletedProcess(
                        argv, *self.hostile_journal_output(argv)[:2])
                return subprocess.CompletedProcess(argv, 0, "host-diagnostic\n", "")

            with (mock.patch.dict(os.environ, {"RUNNER_TEMP": temp}),
                  contextlib.redirect_stdout(output),
                  mock.patch.object(PROFILE, "PROFILE_STARTED", False),
                  mock.patch.object(PROFILE, "PROFILE_QUALIFICATION_PHASE", "profile_install"),
                  mock.patch.object(PROFILE, "PROFILE_LAST_COMMAND", None),
                  mock.patch.object(PROFILE, "PROFILE_JOURNAL_CURSOR", "cursor-test"),
                  mock.patch.object(PROFILE.STAGE_REPORTING, "run_process",
                                    side_effect=captured) as run,
                  mock.patch.object(PROFILE.SINGLETON_CI, "bounded_diagnostic_command",
                                    side_effect=self.hostile_journal_output) as bounded):
                PROFILE.report_profile_startup_diagnostics(RuntimeError("profile install failed"))

                artifact = pathlib.Path(temp) / PROFILE.PROFILE_DIAGNOSTIC_NAME
                text = artifact.read_text(encoding="utf-8")
            self.assertIn("state=omitted reason=raw-system-journal-disabled", text)
            self.assertIn("event=apparmor-denied", text)
            self.assertIn("operation=unshare", text)
            self.assert_private_journal_values_absent(text)
            self.assert_private_journal_values_absent(output.getvalue())
            route_calls = [call.args[0] for call in run.call_args_list
                           if "--identifier=little-mester-profile-control" in call.args[0]]
            other_run_calls = [call.args[0] for call in run.call_args_list
                               if "--identifier=little-mester-profile-control"
                               not in call.args[0]]
            self.assertEqual(len(route_calls), 1)
            self.assertEqual(len(other_run_calls), 4)
            self.assertFalse(any(
                any("journalctl" in str(arg) for arg in argv)
                for argv in other_run_calls))
            journal_calls = [call.args[0] for call in bounded.call_args_list
                             if any("journalctl" in str(arg) for arg in call.args[0])]
            self.assertEqual(len(journal_calls), 1)
            self.assertIn("-k", journal_calls[0])
            self.assertIn("--after-cursor=cursor-test", journal_calls[0])

    def test_failed_workspace_diagnostics_omit_raw_journals_and_keep_properties(self):
        instance = self.profile_instance()
        commands_seen = []

        def capture(argv):
            commands_seen.append(argv)
            if any("journalctl" in str(arg) for arg in argv):
                return self.hostile_journal_output(argv)
            if len(argv) > 1 and argv[1] == "status":
                return 0, self.hostile_journal_output(argv)[1], False
            if any(str(arg).startswith("--property=") for arg in argv):
                return 0, self.systemd_properties_output(instance), False
            return 0, "", False

        def capture_workspace_journal(argv, **kwargs):
            completed = subprocess.CompletedProcess(
                argv, 0, self.workspace_journal_output().encode(), b"")
            completed.output_truncated = False
            workspace_journal_calls.append((argv, kwargs))
            return completed

        workspace_journal_calls = []
        output = io.StringIO()
        with tempfile.TemporaryDirectory(prefix="profile-structured-journal-") as temporary, \
                contextlib.redirect_stdout(output), \
                mock.patch.dict(os.environ, {
                    "GITHUB_SHA": "a" * 40, "RUNNER_TEMP": temporary}), \
                mock.patch.object(PROFILE, "PROFILE_STARTED", True), \
                mock.patch.object(PROFILE, "PROFILE_JOURNAL_CURSOR", "cursor-test"), \
                mock.patch.object(PROFILE, "append_profile_runtime_host_recheck"), \
                mock.patch.object(PROFILE, "append_last_command_diagnostics"), \
                mock.patch.object(PROFILE.CONTROL, "_instance", return_value=instance), \
                mock.patch.object(PROFILE.SINGLETON_CI, "bounded_diagnostic_command",
                                  side_effect=capture) as commands, \
                mock.patch.object(PROFILE.STAGE_REPORTING, "run_process",
                                  side_effect=capture_workspace_journal) as run_process, \
                mock.patch.object(PROFILE, "profile_workspace_process_evidence", return_value={}), \
                 mock.patch.object(PROFILE, "profile_workspace_socket_evidence", return_value={}):
            PROFILE.report_profile_startup_diagnostics(RuntimeError("workspace start failed"))
            artifact = pathlib.Path(temporary) / PROFILE.PROFILE_DIAGNOSTIC_NAME
            artifact_text = artifact.read_text(encoding="utf-8")

        text = output.getvalue()
        self.assertIn("profile-unit-properties", text)
        self.assertIn("ActiveState=failed", text)
        self.assertIn("ProtectKernelTunables=yes", text)
        self.assertIn("workspace_exec_start_outcome=state=available commands=1 "
                      "outcome[1]=code=exited status=1", text)
        self.assertIn("workspace_exec_start_post_outcome=state=available commands=1 "
                      "outcome[1]=code=exited status=2", text)
        self.assertNotIn("ExecStart={", text)
        self.assertNotIn("argv[]=", text)
        self.assertNotIn("profile-journal-and-serial", text)
        self.assertNotIn("profile-journal-structured", text)
        self.assertNotIn("profile-unit-status", text)
        self.assertIn("state=omitted reason=raw-system-journal-disabled", text)
        self.assertIn("state=omitted reason=raw-system-journal-disabled", artifact_text)
        self.assertIn("profile-workspace-service-journal", text)
        self.assertIn("stage=mount-readonly-procfs syscall=mount errno=1 (EPERM)", text)
        self.assertIn("stage=mount-readonly-procfs syscall=mount errno=1 (EPERM)", artifact_text)
        for diagnostic_text in (text, artifact_text):
            self.assertIn("workspace_exec_start_outcome=state=available commands=1 "
                          "outcome[1]=code=exited status=1", diagnostic_text)
            self.assertIn("workspace_exec_start_post_outcome=state=available commands=1 "
                          "outcome[1]=code=exited status=2", diagnostic_text)
            self.assertNotIn("ExecStart={", diagnostic_text)
            self.assertNotIn("argv[]=", diagnostic_text)
            self.assertEqual(
                diagnostic_text.count("stage=mount-readonly-procfs syscall=mount errno=1 (EPERM)"),
                1)
            self.assertLess(
                diagnostic_text.index("stage=mount-readonly-procfs syscall=mount errno=1 (EPERM)"),
                diagnostic_text.index("--- profile-unit-properties"))
            self.assertIn('"uid_map":["0 1000 1"]', diagnostic_text)
            self.assertIn('"gid_map":["0 1000 1"]', diagnostic_text)
            self.assertIn('"user":"4026532444"', diagnostic_text)
            self.assertIn('"mnt":"4026532445"', diagnostic_text)
            self.assertIn('"pid":"4026532446"', diagnostic_text)
            self.assertIn('"net":"4026532447"', diagnostic_text)
            self.assertIn('"security_label":"unconfined"', diagnostic_text)
            self.assertIn('"kernel_release":{"state":"available",'
                          '"value":"6.8.0-fixture"}', diagnostic_text)
            self.assertIn('"location":"proc-root"', diagnostic_text)
            self.assertIn('"location":"proc-sys"', diagnostic_text)
            self.assertIn('"parent_mount_id":"80"', diagnostic_text)
            self.assertIn('"super_read_only":false', diagnostic_text)
            self.assertIn('"fresh_procfs_target":"not-mounted"', diagnostic_text)
            self.assertIn('"minimal_root":[{"filesystem":"tmpfs","mount_id":"41",'
                          '"propagation":[],"read_only":false}]', diagnostic_text)
            self.assertIn('"assigned_workspace":[{"filesystem":"virtiofs",'
                          '"mount_id":"42","propagation":[],"read_only":false}]',
                          diagnostic_text)
            self.assertIn('"CapEff":"00000000a80425fb"', diagnostic_text)
        self.assertIn("diagnostic_only=repeat-hosted-KVM-qualification-before-any-sandbox-policy-change", text)
        self.assertIn("event=apparmor-denied", text)
        self.assertIn("event=apparmor-denied", artifact_text)
        self.assertIn("operation=unshare", text)
        self.assert_private_journal_values_absent(text)
        self.assert_private_journal_values_absent(artifact_text)
        self.assert_private_journal_values_absent(output.getvalue())
        for diagnostic_text in (text, artifact_text):
            self.assertNotIn("workspace namespace child refused:", diagnostic_text)
            self.assertNotIn('"MESSAGE"', diagnostic_text)
            self.assertNotIn("_SYSTEMD_UNIT", diagnostic_text)
        kernel_journal_calls = [call.args[0] for call in commands.call_args_list
                                if any("journalctl" in str(arg) for arg in call.args[0])]
        self.assertEqual(len(kernel_journal_calls), 1)
        kernel = kernel_journal_calls[0]
        self.assertIn("--after-cursor=cursor-test", kernel)
        self.assertIn("--output=json", kernel)
        self.assertIn("-k", kernel)
        route_journal_calls = [(argv, kwargs) for argv, kwargs in workspace_journal_calls
                               if "--identifier=little-mester-profile-control" in argv]
        workspace_unit_calls = [(argv, kwargs) for argv, kwargs in workspace_journal_calls
                                if "--unit" in argv]
        self.assertEqual(len(route_journal_calls), 1)
        self.assertEqual(len(workspace_unit_calls), 1)
        workspace_argv, workspace_kwargs = workspace_unit_calls[0]
        self.assertEqual(workspace_argv[:4], [
            "/usr/bin/sudo", "-n", "/usr/bin/journalctl", "--no-pager"])
        self.assertIn("--after-cursor=cursor-test", workspace_argv)
        self.assertNotIn("--grep", " ".join(workspace_argv))
        self.assertEqual(workspace_argv.count("-n"), 1)  # sudo's non-interactive flag only
        self.assertEqual(workspace_argv[workspace_argv.index("--unit") + 1],
                         instance.workspace_unit)
        self.assertIn("--boot=0", workspace_argv)
        self.assertFalse(any("_SYSTEMD_INVOCATION_ID=" in str(argument)
                             for argument in workspace_argv))
        self.assertTrue(any(str(argument).startswith("--output-fields=")
                            for argument in workspace_argv))
        self.assertIn("--output=json", workspace_argv)
        self.assertGreater(workspace_kwargs["timeout"], 0)
        self.assertLessEqual(workspace_kwargs["timeout"], 60)
        self.assertEqual(workspace_kwargs["output_limit"], 64 * 1024)
        self.assertFalse(workspace_kwargs["kill_on_output_limit"])
        self.assertFalse(workspace_kwargs["stream"])
        self.assertTrue(workspace_kwargs["capture"])
        self.assertFalse(workspace_kwargs.get("merge_stderr", False))
        self.assertTrue(workspace_kwargs["preserve_capture_prefix"])
        properties = next(call.args[0] for call in commands.call_args_list
                          if any(str(arg).startswith("--property=") for arg in call.args[0]))
        requested = next(arg for arg in properties if str(arg).startswith("--property="))
        self.assertIn("InvocationID", requested)
        self.assertNotIn(self.INVOCATION_ID, text)
        self.assertNotIn("cursor-test", text)
        self.assertNotIn(self.WORKSPACE_UNIT, text)
        self.assertNotIn("_SYSTEMD_INVOCATION_ID", text)
        for name in ("ProtectKernelTunables", "ProtectKernelModules",
                     "ProtectControlGroups", "RestrictSUIDSGID", "LockPersonality"):
            self.assertIn(name, requested)

    def test_poststart_failure_without_cursor_never_queries_any_journal(self):
        instance = self.profile_instance()
        output = io.StringIO()
        bounded_commands = []

        def capture(argv):
            bounded_commands.append(argv)
            if any(str(arg).startswith("--property=") for arg in argv):
                return 0, self.systemd_properties_output(instance), False
            return 0, "", False

        def direct_command(argv, **_kwargs):
            raise AssertionError("journal command must not run without a cursor")

        with tempfile.TemporaryDirectory(prefix="profile-no-cursor-") as temporary, \
                contextlib.redirect_stdout(output), \
                mock.patch.dict(os.environ, {
                    "GITHUB_SHA": "a" * 40, "RUNNER_TEMP": temporary}), \
                mock.patch.object(PROFILE, "PROFILE_STARTED", True), \
                mock.patch.object(PROFILE, "PROFILE_JOURNAL_CURSOR", None), \
                mock.patch.object(PROFILE, "append_profile_runtime_host_recheck"), \
                mock.patch.object(PROFILE, "append_last_command_diagnostics"), \
                mock.patch.object(PROFILE.CONTROL, "_instance", return_value=instance), \
                mock.patch.object(PROFILE.SINGLETON_CI, "bounded_diagnostic_command",
                                  side_effect=capture), \
                mock.patch.object(PROFILE.STAGE_REPORTING, "run_process",
                                  side_effect=direct_command), \
                mock.patch.object(PROFILE, "profile_workspace_process_evidence", return_value={}), \
                mock.patch.object(PROFILE, "profile_workspace_socket_evidence", return_value={}):
            PROFILE.report_profile_startup_diagnostics(RuntimeError("workspace start failed"))
            artifact = pathlib.Path(temporary) / PROFILE.PROFILE_DIAGNOSTIC_NAME
            artifact_text = artifact.read_text(encoding="utf-8")

        for text in (output.getvalue(), artifact_text):
            self.assertIn("profile-workspace-service-journal", text)
            self.assertIn("state=unavailable reason=no-qualification-cursor", text)
            self.assertIn("state=unavailable reason=no-qualification-cursor", text)
            self.assertNotIn("mount-readonly-procfs", text)
            self.assert_private_journal_values_absent(text)
        self.assertFalse(any("journalctl" in arg for argv in bounded_commands for arg in argv))

    def test_poststart_failure_without_invocation_id_uses_exact_unit_cursor_query(self):
        instance = self.profile_instance()
        properties = f"Id={instance.workspace_unit}\nActiveState=failed\n"
        output = io.StringIO()
        journal_record = json.dumps({
            "_SYSTEMD_UNIT": instance.vm_unit,
            "MESSAGE": "scoped profile journal evidence without invocation ID",
        }).encode() + b"\n"
        completed = subprocess.CompletedProcess([], 0, journal_record, b"")
        completed.output_truncated = False

        def capture(argv):
            if any(str(arg).startswith("--property=") for arg in argv):
                return 0, properties, False
            if any("journalctl" in str(arg) for arg in argv):
                return self.hostile_journal_output(argv)
            return 0, "", False

        with tempfile.TemporaryDirectory(prefix="profile-no-invocation-") as temporary, \
                contextlib.redirect_stdout(output), \
                mock.patch.dict(os.environ, {
                    "GITHUB_SHA": "a" * 40, "RUNNER_TEMP": temporary}), \
                mock.patch.object(PROFILE, "PROFILE_STARTED", True), \
                mock.patch.object(PROFILE, "PROFILE_JOURNAL_CURSOR", "cursor-test"), \
                mock.patch.object(PROFILE, "append_profile_runtime_host_recheck"), \
                mock.patch.object(PROFILE, "append_last_command_diagnostics"), \
                mock.patch.object(PROFILE.CONTROL, "_instance", return_value=instance), \
                mock.patch.object(PROFILE.SINGLETON_CI, "bounded_diagnostic_command",
                                  side_effect=capture), \
                mock.patch.object(PROFILE.STAGE_REPORTING, "run_process",
                                  return_value=completed) as run_process, \
                mock.patch.object(PROFILE, "profile_workspace_process_evidence", return_value={}), \
                mock.patch.object(PROFILE, "profile_workspace_socket_evidence", return_value={}):
            PROFILE.report_profile_startup_diagnostics(RuntimeError("workspace start failed"))
            artifact = pathlib.Path(temporary) / PROFILE.PROFILE_DIAGNOSTIC_NAME
            artifact_text = artifact.read_text(encoding="utf-8")

        for text in (output.getvalue(), artifact_text):
            self.assertIn("state=unavailable reason=no-invocation-id", text)
            self.assertIn("state=available scope=unit-start-boundary records=1", text)
            self.assertIn("scoped profile [REDACTED] evidence without invocation ID", text)
            self.assertNotIn("stage=mount-readonly-procfs syscall=mount errno=1 (EPERM)", text)
            self.assertNotIn(self.INVOCATION_ID, text)
            self.assert_private_journal_values_absent(text)
        route_calls = [call.args[0] for call in run_process.call_args_list
                       if "--identifier=little-mester-profile-control" in call.args[0]]
        commands = [call.args[0] for call in run_process.call_args_list
                    if "--identifier=little-mester-profile-control" not in call.args[0]]
        self.assertEqual(len(route_calls), 1)
        self.assertEqual(len(commands), 2)
        for argv in commands:
            self.assertIn("--boot=0", argv)
            self.assertIn("--after-cursor=cursor-test", argv)
            self.assertFalse(any("_SYSTEMD_INVOCATION_ID=" in str(argument)
                                 for argument in argv))
        self.assertTrue(any(argv[argv.index("--unit") + 1] == instance.vm_unit
                            for argv in commands))
        self.assertTrue(any(argv[argv.index("--unit") + 1] == instance.workspace_unit
                            for argv in commands))

    def test_workspace_journal_query_is_unit_boot_and_cursor_scoped_without_invocation(self):
        with mock.patch.object(PROFILE, "PROFILE_JOURNAL_CURSOR", "cursor-test"):
            command = PROFILE.workspace_unit_journal_diagnostic_command(self.WORKSPACE_UNIT, None)
        self.assertIsNotNone(command)
        self.assertIn("--boot=0", command)
        self.assertIn("--after-cursor=cursor-test", command)
        self.assertEqual(command[command.index("--unit") + 1], self.WORKSPACE_UNIT)
        self.assertIn("--output=json", command)
        output_fields = next(argument for argument in command
                             if str(argument).startswith("--output-fields="))
        self.assertIn("_SYSTEMD_INVOCATION_ID", output_fields)
        self.assertIn("MESSAGE", output_fields)
        self.assertEqual(command.count("-n"), 1)  # sudo's non-interactive flag only
        self.assertNotIn("-n", command[command.index("/usr/bin/journalctl") + 1:])
        self.assertFalse(any("_SYSTEMD_INVOCATION_ID=" in str(argument)
                             for argument in command))
        with mock.patch.object(PROFILE, "PROFILE_JOURNAL_CURSOR", "cursor-test"):
            command = PROFILE.workspace_unit_journal_diagnostic_command(
                self.WORKSPACE_UNIT, self.INVOCATION_ID)
        self.assertIsNotNone(command)
        summary = PROFILE.summarize_workspace_unit_journal_output(
            json.dumps(self.workspace_failure_record()), self.WORKSPACE_UNIT, None)
        self.assertIn("state=available scope=unit-after-cursor records=1", summary)
        self.assertIn("failure[1] kind=bootstrap stage=mount-readonly-procfs", summary)
        self.assertNotIn("workspace namespace child refused", summary)

        with mock.patch.object(PROFILE, "PROFILE_JOURNAL_CURSOR", None):
            self.assertIsNone(PROFILE.workspace_unit_journal_diagnostic_command(
                self.WORKSPACE_UNIT, None))

    def test_workspace_journal_includes_scoped_sanitized_startup_messages(self):
        adapter_verification = PROFILE.WORKSPACE_POLICY.encode_workspace_diagnostic(
            "adapter-verification", "cgroup")
        records = [
            {"_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
             "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
             "MESSAGE": "Failed at step EXEC spawning /usr/bin/virtiofsd: No such file or directory"},
            {"_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
             "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
             "MESSAGE": "workspace helper refused: token=secret-value"},
            {"_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
             "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
             "MESSAGE": ("Failed to start Little Mester workspace export for profile "
                         "confidential-client at workspaces/private/client")},
            {"_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
             "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
             "MESSAGE": "Main process exited, code=exited, status=1/CONFIDENTIAL_CLIENT"},
            {"_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
             "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
             "MESSAGE": ("REFUSED: workspace daemon did not prove confinement; "
                         "workspace readiness evidence role=worker "
                         "predicate=root-identity state=mismatch errno_class=none "
                         "remaining_predicates_unchecked=21")},
            {"_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
             "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
             "MESSAGE": adapter_verification},
            {"_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
             "_SYSTEMD_INVOCATION_ID": "c" * 32,
             "MESSAGE": "ignore stale invocation message"},
            {"_SYSTEMD_UNIT": "foreign.service", "MESSAGE": "ignore foreign message"},
        ]
        summary = PROFILE.summarize_workspace_unit_journal_output(
            "\n".join(json.dumps(record) for record in records),
            self.WORKSPACE_UNIT, self.INVOCATION_ID)

        self.assertIn("Failed at step EXEC", summary)
        self.assertIn("/usr/bin/virtiofsd", summary)
        self.assertIn("workspace helper refused:", summary)
        self.assertIn("Failed to start Little Mester workspace export", summary)
        self.assertIn("[REDACTED PATH]", summary)
        self.assertIn("Main process exited, code=exited, status=1", summary)
        self.assertIn("workspace readiness evidence role=worker predicate=root-identity "
                      "state=mismatch errno_class=none", summary)
        self.assertIn("failure[1] kind=adapter-verification stage=cgroup "
                      "errno=none (none)", summary)
        self.assertNotIn("secret-value", summary)
        self.assertNotIn("confidential-client", summary)
        self.assertNotIn("CONFIDENTIAL_CLIENT", summary)
        self.assertNotIn("workspaces/private/client", summary)
        self.assertNotIn("ignore stale invocation", summary)
        self.assertNotIn("ignore foreign message", summary)

    def test_human_service_journal_preserves_errors_and_redacts_credentials_and_paths(self):
        records = [
            {
                "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
                "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
                "_COMM": "virtiofsd", "SYSLOG_IDENTIFIER": "virtiofsd",
                "_EXE": "/usr/lib/little-mester-vm/virtiofs-root/usr/bin/virtiofsd",
                "PRIORITY": "3",
                "MESSAGE": "virtiofsd: failed to open /mnt/workspaces/client: "
                           "Permission denied; token=DAEMON_CANARY",
            },
            {
                "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
                "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
                "PRIORITY": "3",
                "MESSAGE": ("workspace helper refused: bootstrap failed for "
                            "https://user:URL_PASSWORD_CANARY@example.test/profiles/client "
                            "password=BOOTSTRAP_PASSWORD_CANARY"),
            },
            {
                "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
                "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
                "PRIORITY": "4",
                "MESSAGE": ("REFUSED: workspace daemon readiness failed for "
                            "/tmp/lm-profile-workspace-canary"),
            },
            {
                "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
                "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
                "PRIORITY": "3",
                "MESSAGE": ("private key rejected:\n"
                            "-----BEGIN OPENSSH PRIVATE KEY-----\n"
                            "PRIVATE_KEY_CANARY\n"
                            "-----END OPENSSH PRIVATE KEY-----"),
            },
            {
                "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
                "_SYSTEMD_INVOCATION_ID": "c" * 32,
                "MESSAGE": "stale invocation SECRET_CANARY",
            },
            {
                "_SYSTEMD_UNIT": "foreign.service",
                "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
                "MESSAGE": "foreign unit SECRET_CANARY",
            },
            {
                "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
                "MESSAGE": "missing invocation SECRET_CANARY",
            },
        ]
        summary = PROFILE.summarize_workspace_unit_journal_output(
            "\n".join(json.dumps(record) for record in records),
            self.WORKSPACE_UNIT, self.INVOCATION_ID)

        self.assertIn("virtiofsd: failed to open [REDACTED PATH] Permission denied", summary)
        self.assertIn("workspace helper refused: bootstrap failed", summary)
        self.assertIn("[REDACTED URL]", summary)
        self.assertIn("REFUSED: workspace daemon readiness failed", summary)
        self.assertIn("private key rejected", summary)
        for canary in (
                "DAEMON_CANARY", "URL_PASSWORD_CANARY", "BOOTSTRAP_PASSWORD_CANARY",
                "PRIVATE_KEY_CANARY", "SECRET_CANARY", "user:URL_PASSWORD_CANARY",
                "/mnt/workspaces/client", "/profiles/client",
                "/tmp/lm-profile-workspace-canary"):
            self.assertNotIn(canary, summary)
        self.assertNotIn(self.INVOCATION_ID, summary)
        self.assertNotIn("foreign unit", summary)
        self.assertNotIn("stale invocation", summary)
        self.assertNotIn("missing invocation", summary)
        self.assertNotIn("BEGIN OPENSSH PRIVATE KEY", summary)
        self.assertLessEqual(summary.count("journal_message["), PROFILE.WORKSPACE_JOURNAL_MAX_MESSAGES)

    def test_workspace_readiness_refusal_precedes_routine_messages_at_report_limit(self):
        messages = [f"routine workspace manager message {index}" for index in range(8)]
        messages.append("REFUSED: workspace readiness failed for "
                        "/private/WORKSPACE_REFUSAL_PATH token=WORKSPACE_REFUSAL_TOKEN")
        messages.extend(f"routine teardown message {index}" for index in range(12))
        records = [{
            "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
            "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
            "MESSAGE": message,
        } for message in messages]
        summary = PROFILE.summarize_workspace_unit_journal_output(
            "\n".join(json.dumps(record) for record in records),
            self.WORKSPACE_UNIT, self.INVOCATION_ID)

        projected = [line for line in summary.splitlines()
                     if line.startswith("journal_message[")]
        self.assertTrue(projected[0].startswith(
            "journal_message[1]=REFUSED: workspace readiness failed"), projected)
        self.assertIn("routine workspace manager message 0", projected[1])
        self.assertLessEqual(len(projected), PROFILE.WORKSPACE_JOURNAL_MAX_MESSAGES)
        self.assertNotIn("WORKSPACE_REFUSAL_PATH", summary)
        self.assertNotIn("WORKSPACE_REFUSAL_TOKEN", summary)

    def test_bounded_journal_redacts_complete_punctuated_unicode_paths_and_inline_credentials(self):
        messages = (
            "failed to open /mnt/workspaces/customer=PATH_CANARY: Permission denied",
            "failed to map /mnt/workspaces/customer@PATH_CANARY: Permission denied",
            "failed to inspect /mnt/workspaces/客户CANARY: Permission denied",
            "inline credential=CREDENTIAL_CANARY was refused",
            ('quoted path="/mnt/workspaces/customer@QUOTED_PATH_CANARY" '
             'credential="QUOTED_CREDENTIAL_CANARY" was refused'),
            "rejected relative workspaces/客户=RELATIVE_PATH_CANARY, please retry",
        )
        records = [
            {"_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
             "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
             "MESSAGE": message}
            for message in messages
        ]
        summary = PROFILE.summarize_workspace_unit_journal_output(
            "\n".join(json.dumps(record) for record in records),
            self.WORKSPACE_UNIT, self.INVOCATION_ID)

        for canary in (
                "PATH_CANARY", "customer=", "customer@", "客户CANARY",
                "CREDENTIAL_CANARY", "QUOTED_PATH_CANARY", "QUOTED_CREDENTIAL_CANARY",
                "RELATIVE_PATH_CANARY"):
            self.assertNotIn(canary, summary)
        self.assertEqual(summary.count("Permission denied"), 3)
        self.assertIn("inline [REDACTED] was refused", summary)
        self.assertIn("quoted [REDACTED] [REDACTED] was refused", summary)
        self.assertIn("rejected relative [REDACTED PATH] please retry", summary)
        rendered_messages = [line.partition("=")[2] for line in summary.splitlines()
                             if line.startswith("journal_message[")]
        self.assertLessEqual(len(rendered_messages), PROFILE.WORKSPACE_JOURNAL_MAX_MESSAGES)
        self.assertTrue(all(len(message.encode("utf-8"))
                            <= PROFILE.WORKSPACE_JOURNAL_MAX_MESSAGE_BYTES
                            for message in rendered_messages))
        self.assertLessEqual(len(summary.encode("utf-8")), PROFILE.WORKSPACE_JOURNAL_MAX_BYTES)

    def test_bounded_journal_redacts_quoted_absolute_paths_with_spaces_and_unmatched_quotes(self):
        messages = (
            ("FileNotFoundError: [Errno 2] No such file or directory: "
             "'/mnt/workspaces/Customer PRIVATE_PATH_CANARY'"),
            ('Permission denied opening "/mnt/workspaces/Customer DOUBLE_QUOTE_PATH_CANARY"'),
            r"cannot open '/mnt/workspaces/Customer\' ESCAPED_SINGLE_PATH_CANARY' (Permission denied)",
            'cannot open "/mnt/workspaces/客户 UNICODE_SUFFIX_CANARY" (Permission denied)',
            ("FileNotFoundError: [Errno 2] No such file or directory: "
             "'/mnt/workspaces/Customer UNMATCHED_PATH_CANARY"),
            ("Failed at step EXEC spawning '/usr/bin/virtiofsd': "
             "No such file or directory"),
        )
        records = [
            {"_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
             "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
             "MESSAGE": message}
            for message in messages
        ]
        summary = PROFILE.summarize_workspace_unit_journal_output(
            "\n".join(json.dumps(record) for record in records),
            self.WORKSPACE_UNIT, self.INVOCATION_ID)

        for canary in (
                "PRIVATE_PATH_CANARY", "DOUBLE_QUOTE_PATH_CANARY",
                "ESCAPED_SINGLE_PATH_CANARY", "UNICODE_SUFFIX_CANARY",
                "UNMATCHED_PATH_CANARY"):
            self.assertNotIn(canary, summary)
        self.assertIn("FileNotFoundError: [Errno 2] No such file or directory", summary)
        self.assertIn("Permission denied opening \"[REDACTED PATH]\"", summary)
        self.assertIn("cannot open '[REDACTED PATH]' (Permission denied)", summary)
        self.assertIn("cannot open \"[REDACTED PATH]\" (Permission denied)", summary)
        self.assertIn("Failed at step EXEC spawning '/usr/bin/virtiofsd':", summary)
        self.assertLessEqual(summary.count("journal_message["), PROFILE.WORKSPACE_JOURNAL_MAX_MESSAGES)

    def test_bounded_journal_redacts_escaped_double_quote_inside_absolute_path(self):
        record = {
            "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
            "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
            "MESSAGE": r'cannot open "/mnt/workspaces/Customer\" ESCAPED_DOUBLE_PATH_CANARY" '
                       '(Permission denied)',
        }
        summary = PROFILE.summarize_workspace_unit_journal_output(
            json.dumps(record), self.WORKSPACE_UNIT, self.INVOCATION_ID)

        self.assertNotIn("ESCAPED_DOUBLE_PATH_CANARY", summary)
        self.assertIn("cannot open \"[REDACTED PATH]\" (Permission denied)", summary)

    def test_escaped_quotes_in_sensitive_field_values_are_redacted_in_bounded_summary(self):
        messages = (
            r'cannot open path="/mnt/workspaces/Customer\" PRIVATE_PATH_CANARY" '
            '(Permission denied)',
            r'cannot use credential="Customer\" CREDENTIAL_CANARY" (Permission denied)',
            'cannot retry credential="CREDENTIAL_\nMULTILINE_CANARY" (Permission denied)',
        )
        records = [
            {"_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
             "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
             "MESSAGE": message}
            for message in messages
        ]
        summary = PROFILE.summarize_workspace_unit_journal_output(
            "\n".join(json.dumps(record) for record in records),
            self.WORKSPACE_UNIT, self.INVOCATION_ID)

        for canary in ("PRIVATE_PATH_CANARY", "CREDENTIAL_CANARY", "MULTILINE_CANARY"):
            self.assertNotIn(canary, summary)
        self.assertIn("cannot open [REDACTED] (Permission denied)", summary)
        self.assertIn("cannot use [REDACTED] (Permission denied)", summary)
        self.assertIn("cannot retry [REDACTED] (Permission denied)", summary)
        self.assertEqual(summary.count("Permission denied"), 3)

    def test_escaped_quoted_token_and_password_assignments_are_redacted_in_summary(self):
        cases = (
            (r'cannot use token="Customer\" TOKEN_CANARY" (Permission denied)',
             "TOKEN_CANARY", "cannot use [REDACTED] (Permission denied)"),
            (r'cannot retry password="Customer\" PASSWORD_CANARY" (Permission denied)',
             "PASSWORD_CANARY", "cannot retry [REDACTED] (Permission denied)"),
        )
        for message, canary, useful_error in cases:
            with self.subTest(canary=canary):
                record = {
                    "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
                    "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
                    "MESSAGE": message,
                }
                summary = PROFILE.summarize_workspace_unit_journal_output(
                    json.dumps(record), self.WORKSPACE_UNIT, self.INVOCATION_ID)

                self.assertNotIn(canary, summary)
                self.assertIn(useful_error, summary)

    def test_workspace_exec_start_outcomes_are_independent_and_unit_scoped(self):
        instance = self.profile_instance()
        properties = (
            f"Id={instance.vm_unit}\nInvocationID={'a' * 32}\n"
            "ExecStart={ path=/private/vm/command ; code=exited ; status=99 }\n"
            f"Id={instance.workspace_unit}\nInvocationID={self.INVOCATION_ID}\n"
            "ExecStart={ path=/private/daemon ; argv[]=/private/daemon --secret=value ; "
            "code=exited ; status=1/FAILURE }\n"
            "ExecStartPost={ path=/private/readiness ; argv[]=/private/readiness ; "
            "code=exited ; status=2/FAILURE }\n"
            "Id=little-mester-vm-profile-ffffffffffff-workspace.service\n"
            f"InvocationID={'c' * 32}\n"
            "ExecStart={ path=/private/other ; code=killed ; status=9/SIGKILL }\n")

        summaries = PROFILE.workspace_unit_exec_outcome_summaries(
            properties, instance.workspace_unit, self.INVOCATION_ID)

        self.assertEqual(summaries, [
            "workspace_exec_start_outcome=state=available commands=1 "
            "outcome[1]=code=exited status=1",
            "workspace_exec_start_post_outcome=state=available commands=1 "
            "outcome[1]=code=exited status=2",
        ])
        self.assertNotIn("/private", "\n".join(summaries))
        self.assertNotIn("secret", "\n".join(summaries))

        multiple = properties.replace(
            "status=1/FAILURE }\nExecStartPost=",
            "status=1/FAILURE } ; { path=/private/second ; code=killed ; "
            "status=9/SIGKILL }\nExecStartPost=")
        multiple_summaries = PROFILE.workspace_unit_exec_outcome_summaries(
            multiple, instance.workspace_unit, self.INVOCATION_ID)
        self.assertIn("commands=2 outcome[1]=code=exited status=1 "
                      "outcome[2]=code=killed status=9", multiple_summaries[0])

        wrong_invocation = PROFILE.workspace_unit_exec_outcome_summaries(
            properties, instance.workspace_unit, "d" * 32)
        self.assertTrue(all("state=unavailable reason=invocation-mismatch" in line
                            for line in wrong_invocation))

    def test_vm_exec_start_outcomes_are_unit_and_invocation_scoped(self):
        instance = self.profile_instance()
        vm_invocation = "b" * 32
        properties = (
            f"Id={instance.vm_unit}\nInvocationID={vm_invocation}\n"
            "Result=exit-code\nExecMainCode=1\nExecMainStatus=15\n"
            "ExecStart={ path=/private/qemu ; code=exited ; status=15/SIGTERM }\n"
            "ExecStartPost={ path=/private/readiness ; code=not-run ; status=0 }\n"
            f"Id={instance.workspace_unit}\nInvocationID={self.INVOCATION_ID}\n"
            "ExecStart={ path=/private/daemon ; code=exited ; status=1/FAILURE }\n")

        observed_id = PROFILE.profile_unit_invocation_id_from_properties(
            properties, instance.vm_unit)
        outcomes = PROFILE.profile_unit_exec_outcome_summaries(
            properties, instance.vm_unit, observed_id, label_prefix="profile_vm")
        main_outcome = PROFILE.profile_unit_main_outcome_summary(
            properties, instance.vm_unit, observed_id, label_prefix="profile_vm")

        self.assertEqual(observed_id, vm_invocation)
        self.assertEqual(main_outcome, "profile_vm_unit_outcome=state=available "
                         "Result=exit-code ExecMainCode=1 ExecMainStatus=15")
        self.assertEqual(outcomes, [
            ("profile_vm_exec_start_outcome=state=available commands=1 "
             "outcome[1]=code=exited status=15"),
            ("profile_vm_exec_start_post_outcome=state=available commands=1 "
             "outcome[1]=code=not-run status=0"),
        ])
        self.assertNotIn("/private", "\n".join(outcomes))
        self.assertTrue(PROFILE.profile_unit_failed_in_properties(
            f"Id={instance.vm_unit}\nActiveState=failed\nResult=exit-code\n",
            instance.vm_unit))
        self.assertFalse(PROFILE.profile_unit_failed_in_properties(
            f"Id={instance.workspace_unit}\nActiveState=failed\n",
            instance.vm_unit))

    def test_vm_unit_journal_query_and_projection_are_unit_scoped_and_redacted(self):
        instance = self.profile_instance()
        vm_invocation = "b" * 32
        message = ("Main process exited, status=15/SIGTERM "
                   "path=/private/VM_PATH_CANARY token=VM_SECRET_CANARY")
        records = [
            {"_SYSTEMD_UNIT": instance.vm_unit,
             "_SYSTEMD_INVOCATION_ID": vm_invocation, "_PID": "2456",
             "_COMM": "qemu-system-x86", "MESSAGE": message},
            {"_SYSTEMD_UNIT": "init.scope", "_SYSTEMD_INVOCATION_ID": "d" * 32,
             "_PID": "1", "_COMM": "systemd", "UNIT": instance.vm_unit,
             "INVOCATION_ID": vm_invocation,
             "MESSAGE": "Failed to start named profile virtual machine"},
            {"_SYSTEMD_UNIT": instance.vm_unit,
             "_SYSTEMD_INVOCATION_ID": "c" * 32,
             "MESSAGE": "ignore stale invocation"},
            {"_PID": "1", "_COMM": "systemd", "UNIT": instance.vm_unit,
             "INVOCATION_ID": "c" * 32,
             "MESSAGE": "ignore stale manager invocation"},
            {"_SYSTEMD_UNIT": instance.workspace_unit,
             "_SYSTEMD_INVOCATION_ID": vm_invocation,
             "MESSAGE": "ignore another generated unit"},
            {"_PID": "1", "_COMM": "systemd", "UNIT": instance.workspace_unit,
             "INVOCATION_ID": vm_invocation,
             "MESSAGE": "ignore manager record for another unit"},
            {"_PID": "2456", "_COMM": "qemu-system-x86",
             "UNIT": instance.vm_unit, "INVOCATION_ID": vm_invocation,
             "MESSAGE": "ignore untrusted forged manager fields"},
            {"UNIT": instance.vm_unit, "INVOCATION_ID": vm_invocation,
             "MESSAGE": "ignore untrusted fields without manager identity"},
        ]
        with mock.patch.object(PROFILE, "PROFILE_JOURNAL_CURSOR", "cursor-test"):
            command = PROFILE.profile_unit_journal_diagnostic_command(
                instance.vm_unit, vm_invocation)
            no_invocation_command = PROFILE.profile_unit_journal_diagnostic_command(
                instance.vm_unit, None)
        self.assertIsNotNone(command)
        self.assertIsNotNone(no_invocation_command)
        self.assertEqual(command[command.index("--unit") + 1], instance.vm_unit)
        self.assertEqual(no_invocation_command[
            no_invocation_command.index("--unit") + 1], instance.vm_unit)
        self.assertIn("--boot=0", command)
        self.assertIn("--boot=0", no_invocation_command)
        self.assertNotIn(f"_SYSTEMD_INVOCATION_ID={vm_invocation}", command)
        self.assertFalse(any(str(argument).startswith("--invocation=")
                             for argument in command))
        self.assertIn("--after-cursor=cursor-test", command)
        self.assertIn("--after-cursor=cursor-test", no_invocation_command)
        self.assertNotIn("--reverse", command)
        self.assertIn("--output=json", command)
        self.assertTrue(any(str(argument).startswith("--output-fields=")
                            for argument in command))
        self.assertEqual(command.count("-n"), 1)  # sudo's non-interactive flag only
        self.assertNotIn("-n", command[command.index("/usr/bin/journalctl") + 1:])

        summary = PROFILE.summarize_profile_unit_journal_output(
            "\n".join(json.dumps(record) for record in records),
            instance.vm_unit, vm_invocation)
        self.assertIn("state=available scope=unit-start-boundary records=2", summary)
        self.assertIn("Main process exited, status=15", summary)
        self.assertIn("Failed to start named", summary)
        self.assertNotIn("VM_PATH_CANARY", summary)
        self.assertNotIn("VM_SECRET_CANARY", summary)
        self.assertNotIn(vm_invocation, summary)

        no_invocation = PROFILE.summarize_profile_unit_journal_output(
            json.dumps({"_SYSTEMD_UNIT": instance.vm_unit,
                        "MESSAGE": "Failed to start named guest service"}),
            instance.vm_unit, None)
        self.assertIn("state=available scope=unit-start-boundary records=1", no_invocation)
        self.assertIn("Failed to start named guest service", no_invocation)

    def test_failed_vm_start_diagnostics_include_only_its_bounded_journal(self):
        instance = self.profile_instance()
        vm_invocation = "b" * 32
        workspace_invocation = "c" * 32
        properties = (
            f"Id={instance.vm_unit}\nInvocationID={vm_invocation}\n"
            "ActiveState=failed\nResult=exit-code\nExecMainCode=1\nExecMainStatus=15\n"
            "ExecStart={ path=/private/qemu ; code=exited ; status=15/SIGTERM }\n"
            "ExecStartPost={ path=/private/readiness ; code=not-run ; status=0 }\n"
            f"Id={instance.workspace_unit}\nInvocationID={workspace_invocation}\n"
            "ActiveState=inactive\n"
            "ExecStart={ path=/private/workspace ; code=exited ; status=1/FAILURE }\n"
            "ExecStartPost={ path=/private/socket-ready ; code=exited ; status=2/FAILURE }\n")
        vm_records = [
            {"_SYSTEMD_UNIT": instance.vm_unit,
             "_SYSTEMD_INVOCATION_ID": vm_invocation, "_PID": "2456",
             "_COMM": "qemu-system-x86",
             "MESSAGE": "Main process exited path=/private/VM_FAILURE_PATH token=VM_FAILURE_SECRET"},
            {"_SYSTEMD_UNIT": "init.scope", "_SYSTEMD_INVOCATION_ID": "d" * 32,
             "_PID": "1", "_COMM": "systemd", "UNIT": instance.vm_unit,
             "INVOCATION_ID": vm_invocation,
             "MESSAGE": "Manager failed to start named profile VM"},
        ]
        journal_calls = []

        def verbose_recheck(lines, **_kwargs):
            lines.append("verbose-runtime-snapshot=" + "x" * PROFILE.PROFILE_DIAGNOSTIC_LIMIT)

        def bounded_command(argv):
            if any(str(arg).startswith("--property=") for arg in argv):
                return 0, properties, False
            return self.hostile_journal_output(argv)

        def unit_journal(argv, **kwargs):
            journal_calls.append((argv, kwargs))
            result = subprocess.CompletedProcess(
                argv, 0,
                ("\n".join(json.dumps(record) for record in vm_records) + "\n").encode(), b"")
            result.output_truncated = False
            return result

        output = io.StringIO()
        with tempfile.TemporaryDirectory(prefix="profile-vm-start-diagnostics-") as temporary, \
                contextlib.redirect_stdout(output), \
                mock.patch.dict(os.environ, {
                    "GITHUB_SHA": "a" * 40, "RUNNER_TEMP": temporary}), \
                mock.patch.object(PROFILE, "PROFILE_STARTED", True), \
                mock.patch.object(PROFILE, "PROFILE_JOURNAL_CURSOR", "cursor-test"), \
                mock.patch.object(PROFILE, "append_profile_runtime_host_recheck",
                                  side_effect=verbose_recheck), \
                mock.patch.object(PROFILE, "append_last_command_diagnostics"), \
                mock.patch.object(PROFILE.CONTROL, "_instance", return_value=instance), \
                mock.patch.object(PROFILE.SINGLETON_CI, "bounded_diagnostic_command",
                                  side_effect=bounded_command), \
                mock.patch.object(PROFILE.STAGE_REPORTING, "run_process",
                                  side_effect=unit_journal), \
                mock.patch.object(PROFILE, "profile_workspace_process_evidence", return_value={}), \
                mock.patch.object(PROFILE, "profile_workspace_socket_evidence", return_value={}):
            PROFILE.report_profile_startup_diagnostics(RuntimeError("named VM failed to start"))
            artifact = pathlib.Path(temporary) / PROFILE.PROFILE_DIAGNOSTIC_NAME
            artifact_text = artifact.read_text(encoding="utf-8")

        text = output.getvalue()
        for diagnostic_text in (text, artifact_text):
            self.assertIn("--- profile-vm-unit-journal ---", diagnostic_text)
            self.assertIn("[artifact truncated]", diagnostic_text)
            self.assertIn("state=available scope=unit-start-boundary records=2", diagnostic_text)
            self.assertIn("Manager failed to start named", diagnostic_text)
            self.assertIn("profile_vm_unit_outcome=state=available Result=exit-code "
                          "ExecMainCode=1 ExecMainStatus=15", diagnostic_text)
            self.assertIn("profile_vm_exec_start_outcome=state=available commands=1 "
                          "outcome[1]=code=exited status=15", diagnostic_text)
            self.assertIn("profile_vm_exec_start_post_outcome=state=available commands=1 "
                          "outcome[1]=code=not-run status=0", diagnostic_text)
            self.assertIn("profile-workspace-service-journal", diagnostic_text)
            self.assertIn("workspace_exec_start_outcome=state=available commands=1 "
                          "outcome[1]=code=exited status=1", diagnostic_text)
            self.assertIn("workspace_exec_start_post_outcome=state=available commands=1 "
                          "outcome[1]=code=exited status=2", diagnostic_text)
            self.assertNotIn("VM_FAILURE_PATH", diagnostic_text)
            self.assertNotIn("VM_FAILURE_SECRET", diagnostic_text)
            self.assertNotIn(vm_invocation, diagnostic_text)
        route_calls = [(argv, kwargs) for argv, kwargs in journal_calls
                       if "--identifier=little-mester-profile-control" in argv]
        unit_journal_calls = [(argv, kwargs) for argv, kwargs in journal_calls
                              if "--unit" in argv]
        self.assertEqual(len(route_calls), 1)
        self.assertEqual(len(unit_journal_calls), 2)
        self.assertIn("--after-cursor=cursor-test", route_calls[0][0])
        self.assertIn("--lines=64", route_calls[0][0])
        vm_argv, kwargs = next(
            (argv, kwargs) for argv, kwargs in unit_journal_calls
            if argv[argv.index("--unit") + 1] == instance.vm_unit)
        workspace_argv, _workspace_kwargs = next(
            (argv, kwargs) for argv, kwargs in unit_journal_calls
            if instance.workspace_unit in argv)
        self.assertIn("--boot=0", vm_argv)
        self.assertFalse(any(str(argument).startswith("--invocation=")
                             for argument in vm_argv))
        self.assertFalse(any("_SYSTEMD_INVOCATION_ID=" in str(argument)
                             for argument in workspace_argv))
        self.assertIn("--boot=0", workspace_argv)
        self.assertIn("--after-cursor=cursor-test", workspace_argv)
        self.assertTrue(any(str(argument).startswith("--output-fields=")
                            for argument in workspace_argv))
        self.assertIn("--after-cursor=cursor-test", vm_argv)
        self.assertGreater(kwargs["timeout"], 0)
        self.assertLessEqual(kwargs["timeout"], PROFILE.WORKSPACE_JOURNAL_TIMEOUT)
        self.assertEqual(kwargs["output_limit"], PROFILE.PROFILE_UNIT_JOURNAL_MAX_BYTES)
        self.assertFalse(kwargs["kill_on_output_limit"])
        self.assertNotIn("merge_stderr", kwargs)
        self.assertTrue(kwargs["preserve_capture_prefix"])

    def test_observer_candidate_failure_reaches_final_report_and_artifact(self):
        instance = self.profile_instance()
        target_pid = 2456
        diagnostic = pid_namespace_diagnostic(
            target_pid=target_pid, lookup_pid=target_pid, descriptor=9,
            dirfd=17, observer_pid=789, dirfd_mount_id=41)
        proc_observation = {
            "status": "unavailable", "reason": "candidate_observation_incomplete",
            "accepted_count": 0, "rejected_count": 1, "descriptor_views": [],
            "descriptor_count": 2, "candidate_count": 2,
            "candidate_reports": [
                {"descriptor": 9, "outcome": "unavailable",
                 "reasons": ["pid_namespace_unavailable"], "diagnostic": diagnostic},
                # Unknown response fields must not leak through the final artifact.
                {"descriptor": 11, "outcome": "rejected",
                 "reasons": ["descriptor_not_directory"],
                 "untrusted": "OBSERVER_SECRET_CANARY"},
            ],
            "candidate_reports_omitted": 0, "observation_error_count": 1,
            "violation_count": 0, "invalid_count": 0,
            "rejection_counts": {"descriptor_not_directory": 1,
                                 "pid_namespace_unavailable": 1},
        }
        evidence = {
            "unit": {"MainPID": str(target_pid)},
            "process": {
                "main": {"pid": target_pid},
                "virtiofsd": [{"pid": target_pid, "proc_exposure": proc_observation}],
            },
        }

        def bounded_command(argv):
            if any(str(arg).startswith("--property=") for arg in argv):
                return 0, f"Id={instance.vm_unit}\nActiveState=failed\n", False
            return 0, "", False

        def verbose_recheck(lines, **_kwargs):
            lines.append("verbose-runtime-snapshot=" + "x" * PROFILE.PROFILE_DIAGNOSTIC_LIMIT)

        output = io.StringIO()
        with tempfile.TemporaryDirectory(prefix="profile-observer-report-") as temporary, \
                contextlib.redirect_stdout(output), \
                mock.patch.dict(os.environ, {
                    "GITHUB_SHA": "a" * 40, "RUNNER_TEMP": temporary}), \
                mock.patch.object(PROFILE, "PROFILE_STARTED", True), \
                mock.patch.object(PROFILE, "PROFILE_JOURNAL_CURSOR", None), \
                mock.patch.object(PROFILE, "append_profile_runtime_host_recheck",
                                  side_effect=verbose_recheck), \
                mock.patch.object(PROFILE, "append_last_command_diagnostics"), \
                mock.patch.object(PROFILE.CONTROL, "_instance", return_value=instance), \
                mock.patch.object(PROFILE.SINGLETON_CI, "bounded_diagnostic_command",
                                  side_effect=bounded_command), \
                mock.patch.object(PROFILE, "profile_workspace_process_evidence",
                                  return_value=evidence), \
                mock.patch.object(PROFILE, "profile_workspace_socket_evidence",
                                  return_value={}):
            PROFILE.report_profile_startup_diagnostics(RuntimeError("observer refused"))
            artifact = pathlib.Path(temporary) / PROFILE.PROFILE_DIAGNOSTIC_NAME
            artifact_text = artifact.read_text(encoding="utf-8")

        expected = (
            "descriptor=9 security_outcome=unavailable reason=pid_namespace_unavailable "
            "operation=readlink path=ns/pid caller=target-process-identity "
            f"target_pid={target_pid} lookup_pid={target_pid} dirfd=17 "
            "dirfd_role=target-process-directory")
        for report in (output.getvalue(), artifact_text):
            self.assertIn("profile-workspace-proc-candidate-diagnostics", report)
            self.assertIn("profile_workspace_proc_observation=status=unavailable "
                          "reason=candidate_observation_incomplete", report)
            self.assertIn(expected, report)
            self.assertIn("errno=13(EACCES)", report)
            self.assertIn("profile_workspace_proc_candidate_reports_omitted=1", report)
            self.assertIn("profile_workspace_proc_raw_candidate_reports=omitted", report)
            self.assertNotIn("OBSERVER_SECRET_CANARY", report)
            self.assertLessEqual(len(report.encode("utf-8")), PROFILE.PROFILE_DIAGNOSTIC_LIMIT)
            self.assertIn("[artifact truncated]", report)

    def test_failed_journal_query_exit_and_sanitized_stderr_reach_final_report(self):
        instance = self.profile_instance()
        vm_invocation = "b" * 32
        workspace_invocation = "c" * 32
        properties = (
            f"Id={instance.vm_unit}\nInvocationID={vm_invocation}\n"
            "ActiveState=failed\nResult=exit-code\nExecMainCode=1\nExecMainStatus=15\n"
            "ExecStart={ path=/private/qemu ; code=exited ; status=15/SIGTERM }\n"
            "ExecStartPost={ path=/private/readiness ; code=exited ; status=2/FAILURE }\n"
            f"Id={instance.workspace_unit}\nInvocationID={workspace_invocation}\n"
            "ActiveState=inactive\n")
        journal_calls = []

        def bounded_command(argv):
            if any(str(arg).startswith("--property=") for arg in argv):
                return 0, properties, False
            return 0, "", False

        def journal_command(argv, **kwargs):
            journal_calls.append((argv, kwargs))
            if instance.vm_unit in argv:
                stderr = (
                    "journalctl: invalid --output-fields selection "
                    "at /private/journal/secret profiles/ci-profile/workspace-secret "
                    "profile ci-profile https://private.example/tenant/secret "
                    "token=JOURNAL_SECRET_CANARY "
                    + "x" * 900)
                result = subprocess.CompletedProcess(argv, 1, b"", stderr.encode())
            else:
                result = subprocess.CompletedProcess(argv, 0, b"", b"")
            result.output_truncated = False
            return result

        output = io.StringIO()
        with tempfile.TemporaryDirectory(prefix="profile-journal-failure-report-") as temporary, \
                contextlib.redirect_stdout(output), \
                mock.patch.dict(os.environ, {
                    "GITHUB_SHA": "a" * 40, "RUNNER_TEMP": temporary}), \
                mock.patch.object(PROFILE, "PROFILE_STARTED", True), \
                mock.patch.object(PROFILE, "PROFILE_JOURNAL_CURSOR", "cursor-test"), \
                mock.patch.object(PROFILE, "append_profile_runtime_host_recheck"), \
                mock.patch.object(PROFILE, "append_last_command_diagnostics"), \
                mock.patch.object(PROFILE.CONTROL, "_instance", return_value=instance), \
                mock.patch.object(PROFILE.SINGLETON_CI, "bounded_diagnostic_command",
                                  side_effect=bounded_command), \
                mock.patch.object(PROFILE.STAGE_REPORTING, "run_process",
                                  side_effect=journal_command), \
                mock.patch.object(PROFILE, "profile_workspace_process_evidence", return_value={}), \
                mock.patch.object(PROFILE, "profile_workspace_socket_evidence", return_value={}):
            PROFILE.report_profile_startup_diagnostics(RuntimeError("readiness failed"))
            artifact = pathlib.Path(temporary) / PROFILE.PROFILE_DIAGNOSTIC_NAME
            artifact_text = artifact.read_text(encoding="utf-8")

        for report in (output.getvalue(), artifact_text):
            self.assertIn("--- profile-vm-unit-journal ---", report)
            self.assertIn("state=partial scope=unit-start-boundary", report)
            self.assertIn("partial_reason=journal-command-failed incomplete=true", report)
            self.assertIn("stderr=journalctl: invalid --output-fields selection", report)
            self.assertNotIn(vm_invocation, report)
            self.assertNotIn(workspace_invocation, report)
            self.assertNotIn("cursor-test", report)
            self.assertNotIn("/private/journal/secret", report)
            self.assertNotIn("workspace-secret", report)
            self.assertNotIn("profile ci-profile", report)
            self.assertNotIn("private.example", report)
            self.assertIn("[REDACTED PATH]", report)
            self.assertIn("profile [REDACTED]", report)
            self.assertIn("[REDACTED URL]", report)
            self.assertNotIn("JOURNAL_SECRET_CANARY", report)
            self.assertLessEqual(len(report.encode("utf-8")), PROFILE.PROFILE_DIAGNOSTIC_LIMIT)
        route_calls = [(argv, kwargs) for argv, kwargs in journal_calls
                       if "--identifier=little-mester-profile-control" in argv]
        unit_journal_calls = [(argv, kwargs) for argv, kwargs in journal_calls
                              if "--unit" in argv]
        self.assertEqual(len(route_calls), 1)
        self.assertEqual(len(unit_journal_calls), 2)
        self.assertIn("--identifier=little-mester-profile-control", route_calls[0][0])
        vm_argv, vm_kwargs = next(
            call for call in journal_calls
            if instance.vm_unit in call[0] and "--unit" in call[0])
        self.assertIn("--boot=0", vm_argv)
        self.assertEqual(vm_argv[vm_argv.index("--unit") + 1], instance.vm_unit)
        self.assertIn("--after-cursor=cursor-test", vm_argv)
        self.assertFalse(vm_kwargs.get("merge_stderr", False))
        self.assertLessEqual(len(next(
            line for line in artifact_text.splitlines()
            if line.startswith("journal_command_failure ")).encode()),
            PROFILE.PROFILE_JOURNAL_COMMAND_STDERR_LIMIT + 100)

    def run_report_with_real_journal_runner(
            self, stdout_bytes, *, stderr_bytes=b"", exit_code=0,
            sleep_seconds=0, timeout=5):
        """Exercise report rendering and the real bounded subprocess runner."""
        instance = self.profile_instance()
        vm_invocation = "a" * 32
        workspace_invocation = self.INVOCATION_ID
        properties = (
            f"Id={instance.vm_unit}\nInvocationID={vm_invocation}\n"
            "ActiveState=failed\nResult=exit-code\nExecMainCode=1\nExecMainStatus=7\n"
            f"Id={instance.workspace_unit}\nInvocationID={workspace_invocation}\n"
            "ActiveState=inactive\n")

        def bounded_command(argv):
            if any(str(arg).startswith("--property=") for arg in argv):
                return 0, properties, False
            return 0, "", False

        def verbose_recheck(lines, **_kwargs):
            lines.append("verbose-runtime-snapshot="
                         + "x" * PROFILE.PROFILE_DIAGNOSTIC_LIMIT)

        output = io.StringIO()
        with tempfile.TemporaryDirectory(prefix="profile-real-journal-report-") as temporary:
            stdout_path = pathlib.Path(temporary) / "journal.stdout"
            stderr_path = pathlib.Path(temporary) / "journal.stderr"
            stdout_path.write_bytes(stdout_bytes)
            stderr_path.write_bytes(stderr_bytes)
            fixture = ROOT / "tests/ci-kvm-profile-journal-fixture.py"
            command = [sys.executable, str(fixture), str(stdout_path), str(stderr_path),
                       str(exit_code), str(sleep_seconds)]
            with contextlib.redirect_stdout(output), \
                    mock.patch.dict(os.environ, {
                        "GITHUB_SHA": "a" * 40, "RUNNER_TEMP": temporary}), \
                    mock.patch.object(PROFILE, "PROFILE_STARTED", True), \
                    mock.patch.object(PROFILE, "PROFILE_JOURNAL_CURSOR", "cursor-test"), \
                    mock.patch.object(PROFILE, "WORKSPACE_JOURNAL_TIMEOUT", timeout), \
                    mock.patch.object(PROFILE, "append_profile_runtime_host_recheck",
                                      side_effect=verbose_recheck), \
                    mock.patch.object(PROFILE, "append_last_command_diagnostics"), \
                    mock.patch.object(PROFILE.CONTROL, "_instance", return_value=instance), \
                    mock.patch.object(PROFILE.SINGLETON_CI, "bounded_diagnostic_command",
                                      side_effect=bounded_command), \
                     mock.patch.object(PROFILE, "profile_unit_journal_diagnostic_command",
                                       return_value=command), \
                     mock.patch.object(PROFILE, "workspace_unit_journal_diagnostic_command",
                                       return_value=command), \
                     mock.patch.object(PROFILE, "profile_route_journal_diagnostic_command",
                                       return_value=["/usr/bin/true"]), \
                     mock.patch.object(PROFILE, "profile_workspace_process_evidence",
                                       return_value={}), \
                    mock.patch.object(PROFILE, "profile_workspace_socket_evidence",
                                      return_value={}), \
                    mock.patch.object(PROFILE.STAGE_REPORTING, "run_process",
                                      wraps=PROFILE.STAGE_REPORTING.run_process) as runner:
                PROFILE.report_profile_startup_diagnostics(
                    RuntimeError("unit-start diagnostic fixture"))
                artifact = pathlib.Path(temporary) / PROFILE.PROFILE_DIAGNOSTIC_NAME
                artifact_text = artifact.read_text(encoding="utf-8")
                runner_calls = list(runner.call_args_list)
        return output.getvalue(), artifact_text, runner_calls

    def test_real_runner_retains_over_8kib_prefix_and_prioritizes_refusal_in_final_report(self):
        instance = self.profile_instance()
        invocation_id = "a" * 32

        def record(message):
            return json.dumps({
                "_SYSTEMD_UNIT": instance.vm_unit,
                "_SYSTEMD_INVOCATION_ID": invocation_id,
                "MESSAGE": message,
            }, separators=(",", ":"))

        messages = [
            "ordinary daemon startup diagnostic",
            ("REFUSED: workspace daemon readiness failed for "
             "/private/REFUSAL_PATH_CANARY token=REFUSAL_TOKEN_CANARY"),
        ]
        messages.extend(f"journal filler {index} " + "x" * 900 for index in range(12))
        payload = ("\n".join(record(message) for message in messages) + "\n").encode()
        self.assertGreater(len(payload), PROFILE.PROFILE_UNIT_JOURNAL_MAX_BYTES)
        stdout, artifact, runner_calls = self.run_report_with_real_journal_runner(payload)

        for report in (stdout, artifact):
            self.assertIn("--- profile-vm-unit-journal ---", report)
            self.assertIn("[artifact truncated]", report)
            self.assertIn("state=partial scope=unit-start-boundary", report)
            self.assertIn("partial_reason=output-truncated", report)
            journal_messages = [line for line in report.splitlines()
                                if line.startswith("journal_message[")]
            self.assertTrue(journal_messages[0].startswith(
                "journal_message[1]=REFUSED: workspace daemon readiness failed"),
                journal_messages)
            self.assertIn("journal_message[2]=ordinary daemon startup diagnostic",
                          journal_messages)
            self.assertIn("[REDACTED PATH]", journal_messages[0])
            self.assertNotIn("REFUSAL_PATH_CANARY", report)
            self.assertNotIn("REFUSAL_TOKEN_CANARY", report)
            self.assertNotIn(invocation_id, report)
            self.assertLessEqual(len(report.encode("utf-8")),
                                 PROFILE.PROFILE_DIAGNOSTIC_LIMIT)
        route_calls = [call for call in runner_calls if call.args[0] == ["/usr/bin/true"]]
        unit_runner_calls = [call for call in runner_calls
                             if call.args[0] != ["/usr/bin/true"]]
        self.assertEqual(len(route_calls), 1)
        self.assertEqual(len(unit_runner_calls), 2)
        profile_call = next(call for call in unit_runner_calls
                            if call.kwargs.get("output_limit")
                            == PROFILE.PROFILE_UNIT_JOURNAL_MAX_BYTES)
        self.assertFalse(profile_call.kwargs["kill_on_output_limit"])
        self.assertTrue(profile_call.kwargs["preserve_capture_prefix"])

    def test_real_runner_nonzero_journal_exit_keeps_partial_evidence_and_redacts_stderr(self):
        instance = self.profile_instance()
        invocation_id = "a" * 32
        records = [
            {"_SYSTEMD_UNIT": instance.vm_unit,
             "_SYSTEMD_INVOCATION_ID": invocation_id,
             "MESSAGE": "ordinary message before nonzero exit"},
            {"_SYSTEMD_UNIT": instance.vm_unit,
             "_SYSTEMD_INVOCATION_ID": invocation_id,
             "MESSAGE": "REFUSED: diagnostic remained available"},
        ]
        payload = ("\n".join(json.dumps(record) for record in records) + "\n").encode()
        stderr = (b"journalctl failed at /private/NONZERO_PATH_CANARY "
                  b"token=NONZERO_TOKEN_CANARY")
        stdout, artifact, runner_calls = self.run_report_with_real_journal_runner(
            payload, stderr_bytes=stderr, exit_code=7)

        for report in (stdout, artifact):
            self.assertIn("[artifact truncated]", report)
            self.assertIn("state=partial scope=unit-start-boundary", report)
            self.assertIn("partial_reason=journal-command-failed", report)
            self.assertIn("journal_command_failure exit=7", report)
            self.assertIn("journal_message[1]=REFUSED: diagnostic remained available", report)
            self.assertIn("journal_message[2]=ordinary message before nonzero exit", report)
            self.assertNotIn("NONZERO_PATH_CANARY", report)
            self.assertNotIn("NONZERO_TOKEN_CANARY", report)
            self.assertLessEqual(len(report.encode("utf-8")),
                                 PROFILE.PROFILE_DIAGNOSTIC_LIMIT)
        self.assertEqual(sum(call.args[0] == ["/usr/bin/true"]
                             for call in runner_calls), 1)
        self.assertEqual(sum(call.args[0] != ["/usr/bin/true"]
                             for call in runner_calls), 2)

    def test_real_runner_timeout_keeps_complete_prefix_in_final_report(self):
        instance = self.profile_instance()
        invocation_id = "a" * 32
        record = {
            "_SYSTEMD_UNIT": instance.vm_unit,
            "_SYSTEMD_INVOCATION_ID": invocation_id,
            "MESSAGE": "complete journal prefix before timeout",
        }
        payload = (json.dumps(record) + "\n").encode()
        stdout, artifact, runner_calls = self.run_report_with_real_journal_runner(
            payload, sleep_seconds=10, timeout=1)

        for report in (stdout, artifact):
            self.assertIn("[artifact truncated]", report)
            self.assertIn("state=partial scope=unit-start-boundary", report)
            self.assertIn(
                "partial_reason=output-truncated+journal-command-timeout", report)
            self.assertIn("journal_command_failure exit=timeout", report)
            self.assertIn("journal_message[1]=complete journal prefix before timeout", report)
            self.assertNotIn(invocation_id, report)
            self.assertLessEqual(len(report.encode("utf-8")),
                                 PROFILE.PROFILE_DIAGNOSTIC_LIMIT)
        self.assertEqual(sum(call.args[0] == ["/usr/bin/true"]
                             for call in runner_calls), 1)
        self.assertEqual(sum(call.args[0] != ["/usr/bin/true"]
                             for call in runner_calls), 2)

    def test_real_workspace_collector_keeps_over_64kib_partial_refusal_in_final_report(self):
        instance = self.profile_instance()
        records = [{
            "_SYSTEMD_UNIT": instance.workspace_unit,
            "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
            "MESSAGE": f"routine workspace startup {index} " + "x" * 900,
        } for index in range(8)]
        records.append({
            "_SYSTEMD_UNIT": instance.workspace_unit,
            "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
            "MESSAGE": ("REFUSED: workspace readiness rejected "
                        "/private/WORKSPACE_REPORT_PATH token=WORKSPACE_REPORT_TOKEN"),
        })
        records.extend({
            "_SYSTEMD_UNIT": instance.workspace_unit,
            "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
            "MESSAGE": f"routine teardown {index} " + "y" * 900,
        } for index in range(90))
        payload = ("\n".join(json.dumps(record, separators=(",", ":"))
                              for record in records) + "\n").encode()
        self.assertGreater(len(payload), PROFILE.WORKSPACE_JOURNAL_MAX_BYTES)
        stdout, artifact, runner_calls = self.run_report_with_real_journal_runner(
            payload, exit_code=7)

        for report in (stdout, artifact):
            self.assertIn("--- profile-workspace-service-journal", report)
            self.assertIn("state=partial scope=unit-after-cursor", report)
            self.assertIn("incomplete=true", report)
            self.assertIn("output-truncated", report)
            self.assertIn("journal_command_failure exit=7", report)
            first_message = next(line for line in report.splitlines()
                                 if line.startswith("journal_message[1]="))
            self.assertTrue(first_message.startswith(
                "journal_message[1]=REFUSED: workspace readiness rejected"), first_message)
            self.assertIn("[REDACTED PATH]", first_message)
            self.assertNotIn("WORKSPACE_REPORT_PATH", report)
            self.assertNotIn("WORKSPACE_REPORT_TOKEN", report)
            self.assertNotIn(self.INVOCATION_ID, report)
            self.assertLessEqual(len(report.encode("utf-8")),
                                 PROFILE.PROFILE_DIAGNOSTIC_LIMIT)
        workspace_call = next(call for call in runner_calls
                              if call.kwargs.get("output_limit")
                              == PROFILE.WORKSPACE_JOURNAL_MAX_BYTES)
        self.assertFalse(workspace_call.kwargs["kill_on_output_limit"])
        self.assertTrue(workspace_call.kwargs["preserve_capture_prefix"])

    def test_workspace_exec_outcomes_report_missing_and_malformed_properties_safely(self):
        missing = PROFILE.workspace_unit_exec_outcome_summaries(
            f"Id={self.WORKSPACE_UNIT}\nInvocationID={self.INVOCATION_ID}\n",
            self.WORKSPACE_UNIT, self.INVOCATION_ID)
        self.assertTrue(all("state=unavailable reason=property-missing" in line
                            for line in missing))

        malformed = PROFILE.workspace_unit_exec_outcome_summaries(
            f"Id={self.WORKSPACE_UNIT}\nInvocationID={self.INVOCATION_ID}\n"
            "ExecStart={ path=/private/daemon ; code=private-code ; status=secret }\n"
            "ExecStartPost={ path=/private/ready ; code=exited ; status=999 }\n",
            self.WORKSPACE_UNIT, self.INVOCATION_ID)
        self.assertTrue(all("state=unavailable reason=malformed-properties" in line
                            for line in malformed))
        self.assertNotIn("private", "\n".join(malformed))
        self.assertNotIn("secret", "\n".join(malformed))

        unavailable = PROFILE.workspace_unit_exec_outcome_summaries(
            "", self.WORKSPACE_UNIT, None, returncode=None)
        self.assertTrue(all("state=unavailable reason=property-query-unavailable" in line
                            for line in unavailable))

        unscoped = PROFILE.workspace_unit_exec_outcome_summaries(
            f"Id={self.WORKSPACE_UNIT}\n"
            "ExecStart={ path=/private/daemon ; code=exited ; status=1 }\n"
            "ExecStartPost={ path=/private/ready ; code=exited ; status=2 }\n",
            self.WORKSPACE_UNIT, None)
        self.assertEqual(unscoped, [
            "workspace_exec_start_outcome=state=available commands=1 "
            "outcome[1]=code=exited status=1",
            "workspace_exec_start_post_outcome=state=available commands=1 "
            "outcome[1]=code=exited status=2",
        ])

    def test_named_profile_qualification_uses_shared_full_bind_comparator(self):
        instance = self.profile_instance()
        instance.workspace_runtime = pathlib.Path(
            "/run/little-mester-vm-profiles/ci-profile/workspace")
        workspace = pathlib.Path("/tmp/ci-profile-workspace")
        runtime_directory = instance.workspace_unit.removesuffix(".service") + "-staging"
        read_write_paths = {
            "/workspace", "/run/profile", f"/run/{runtime_directory}",
            str(PROFILE.CONTROL.CODE_LOCK), str(PROFILE.CONTROL.CONTROL_LOCK_ROOT),
        }
        unit = {
            "User": "root", "Group": "root", "Type": "notify", "NotifyAccess": "all",
            "SupplementaryGroups": "", "ProtectKernelTunables": "yes",
            "ProtectKernelModules": "yes", "ProtectControlGroups": "yes",
            "ProtectHome": "yes", "ProtectSystem": "strict",
            "BindReadOnlyPaths": (
                f"{PROFILE.CONTROL.PROFILE_VIRTIOFS_ROOT}:"
                f"{PROFILE.CONTROL.PROFILE_VIRTIOFS_ROOT}:rbind"),
            "NoNewPrivileges": "yes", "RestrictSUIDSGID": "yes",
            "LockPersonality": "yes", "RestrictAddressFamilies": "AF_UNIX",
            "DevicePolicy": "closed", "DeviceAllow": "/dev/null r", "UMask": "0007",
            "PrivateUsers": "no", "PrivateNetwork": "no",
            "CapabilityBoundingSet": " ".join(PROFILE.EXPECTED_BOOTSTRAP_CAPS),
            "AmbientCapabilities": "",
            "ExecStart": "profile-control service workspace ci-profile",
            "ExecStartPost": "profile-control service workspace-socket-ready ci-profile",
            "BindPaths": (f"{workspace}:/workspace:rbind "
                          f"{instance.workspace_runtime}:/run/profile:rbind"),
            "RuntimeDirectory": runtime_directory, "RuntimeDirectoryMode": "0700",
            "ReadWritePaths": " ".join(sorted(read_write_paths)),
        }
        with (mock.patch.object(
                  PROFILE, "profile_workspace_process_evidence",
                  return_value={"unit": unit, "process": {}}),
              mock.patch.object(
                  PROFILE.WORKSPACE_POLICY, "effective_bind_paths_match",
                  wraps=PROFILE.WORKSPACE_POLICY.effective_bind_paths_match) as matcher):
            with self.assertRaisesRegex(RuntimeError, "assigned workspace identity"):
                PROFILE.verify_profile_workspace_service(instance, os.getuid(), workspace)

        self.assertEqual(matcher.call_count, 2)
        self.assertEqual(
            matcher.call_args_list[0].args[1],
            [(PROFILE.CONTROL.PROFILE_VIRTIOFS_ROOT,
              PROFILE.CONTROL.PROFILE_VIRTIOFS_ROOT)])
        self.assertEqual(set(matcher.call_args_list[1].args[1]), {
            (workspace, pathlib.Path("/workspace")),
            (instance.workspace_runtime, pathlib.Path("/run/profile")),
        })

    def test_profile_readiness_refusal_survives_without_bootstrap_record(self):
        record = {
            "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
            "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
            "MESSAGE": ("REFUSED: workspace daemon did not prove confinement or native "
                        "accept-loop readiness for /private/workspace as private-user"),
        }
        summary = PROFILE.summarize_workspace_unit_journal_output(
            json.dumps(record), self.WORKSPACE_UNIT, self.INVOCATION_ID)

        self.assertIn("records=0 malformed=0 ignored=1", summary)
        self.assertIn("REFUSED: workspace daemon did not prove confinement", summary)
        self.assertNotIn("failure[1]", summary)
        self.assertNotIn("/private", summary)
        self.assertIn("[REDACTED PATH]", summary)

    def test_scoped_daemon_error_is_classified_and_human_reason_survives_sanitization(self):
        record = {
            "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
            "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
            "_COMM": "virtiofsd",
            "SYSLOG_IDENTIFIER": "virtiofsd",
            "_EXE": "/private/runtime/usr/bin/virtiofsd",
            "PRIORITY": "3",
            "_EXIT_STATUS": "2",
            "MESSAGE": ("virtiofsd: failed to open /private/workspace/secret: "
                        "Permission denied"),
        }
        summary = PROFILE.summarize_workspace_unit_journal_output(
            json.dumps(record), self.WORKSPACE_UNIT, self.INVOCATION_ID)

        self.assertIn("daemon_error daemon=virtiofsd class=permission priority=3 status=2",
                      summary)
        self.assertNotIn("/private", summary)
        self.assertNotIn("secret", summary)
        self.assertIn("Permission denied", summary)
        self.assertIn("failed to open [REDACTED PATH]", summary)
        self.assertNotIn('"MESSAGE"', summary)

    def test_unknown_daemon_error_is_unclassified_and_wrong_scope_is_excluded(self):
        daemon_identity = {
            "_COMM": "virtiofsd", "SYSLOG_IDENTIFIER": "virtiofsd",
            "_EXE": "/private/runtime/usr/bin/virtiofsd", "PRIORITY": 3,
        }
        unknown = {
            **daemon_identity,
            "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
            "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
            "MESSAGE": "new daemon failure involving /private/credential",
        }
        wrong_unit = {
            **daemon_identity,
            "_SYSTEMD_UNIT": "unrelated.service",
            "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
            "MESSAGE": "permission denied at /private/wrong-unit",
        }
        wrong_invocation = {
            **daemon_identity,
            "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
            "_SYSTEMD_INVOCATION_ID": "c" * 32,
            "MESSAGE": "permission denied at /private/stale-invocation",
        }
        summary = PROFILE.summarize_workspace_unit_journal_output(
            "\n".join(json.dumps(record)
                     for record in (unknown, wrong_unit, wrong_invocation)),
            self.WORKSPACE_UNIT, self.INVOCATION_ID)

        self.assertIn("daemon_error daemon=virtiofsd class=unclassified priority=3", summary)
        self.assertEqual(summary.count("daemon_error"), 1)
        for private_value in ("/private", "wrong-unit", "stale-invocation", "credential"):
            self.assertNotIn(private_value, summary)

    def test_workspace_diagnostic_contract_reports_hosted_root_and_causal_release(self):
        namespace_failure = {
            "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
            "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
            "MESSAGE": (
                "workspace_pid_namespace_lookup_failure stage=namespace-open "
                "errno=13 errno_name=EACCES"),
        }
        release_eof = {
            "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
            "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
            "MESSAGE": (
                "workspace_pid1_handoff_failure stage=release-eof "
                "errno=none errno_name=none"),
        }
        expected = (
            "state=available scope=unit-after-cursor records=2 malformed=0 ignored=0\n"
            "diagnostic_only=repeat-hosted-KVM-qualification-before-any-sandbox-policy-change\n"
            "failure[1] kind=namespace-lookup stage=namespace-open errno=13 (EACCES)\n"
            "failure[2] kind=pid1-handoff stage=release-eof errno=none (none) "
            "relation=downstream")

        forward = PROFILE.summarize_workspace_unit_journal_output(
            "\n".join(json.dumps(record) for record in
                     (namespace_failure, release_eof)),
            self.WORKSPACE_UNIT, self.INVOCATION_ID)
        reversed_order = PROFILE.summarize_workspace_unit_journal_output(
            "\n".join(json.dumps(record) for record in
                     (release_eof, namespace_failure)),
            self.WORKSPACE_UNIT, self.INVOCATION_ID)
        self.assertEqual(forward, expected)
        self.assertEqual(reversed_order, expected)

    def test_standalone_release_eof_is_cause_unknown_and_unrelated_records_are_ignored(self):
        release_eof = {
            "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
            "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
            "MESSAGE": (
                "workspace_pid1_handoff_failure stage=release-eof "
                "errno=none errno_name=none"),
        }
        standalone = PROFILE.summarize_workspace_unit_journal_output(
            json.dumps(release_eof), self.WORKSPACE_UNIT, self.INVOCATION_ID)
        self.assertIn("stage=release-eof errno=none (none) relation=cause-unknown", standalone)

        unrelated = {
            "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
            "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
            "MESSAGE": "ordinary service progress, not a workspace diagnostic",
        }
        wrong_unit = {
            "_SYSTEMD_UNIT": "unrelated.service",
            "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
            "MESSAGE": release_eof["MESSAGE"],
        }
        summary = PROFILE.summarize_workspace_unit_journal_output(
            "\n".join(json.dumps(record) for record in (unrelated, wrong_unit)),
            self.WORKSPACE_UNIT, self.INVOCATION_ID)
        self.assertIn("records=0 malformed=0 ignored=2", summary)
        self.assertNotIn("malformed=1", summary)

    def test_primary_sorts_ahead_of_cleanup_under_render_cap(self):
        records = [{
            "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
            "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
            "MESSAGE": (
                "workspace_pid1_handoff_failure stage=release-eof "
                "errno=none errno_name=none"),
        } for _ in range(PROFILE.WORKSPACE_JOURNAL_MAX_FAILURES)]
        records.append({
            "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
            "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
            "MESSAGE": (
                "workspace_pid_namespace_lookup_failure stage=namespace-open "
                "errno=13 errno_name=EACCES"),
        })
        summary = PROFILE.summarize_workspace_unit_journal_output(
            "\n".join(json.dumps(record) for record in records),
            self.WORKSPACE_UNIT, self.INVOCATION_ID)
        self.assertIn("failure[1] kind=namespace-lookup stage=namespace-open errno=13 (EACCES)",
                      summary)
        self.assertIn("additional_failures_omitted=1", summary)

    def test_truncated_chronological_prefix_preserves_complete_primary(self):
        primary = self.workspace_failure_record()
        partial_json = '{"_SYSTEMD_UNIT":"' + self.WORKSPACE_UNIT + '","MESSAGE":"secret'
        summary = PROFILE.summarize_workspace_unit_journal_output(
            json.dumps(primary) + "\n" + partial_json,
            self.WORKSPACE_UNIT, self.INVOCATION_ID, truncated=True)

        self.assertIn("state=partial", summary)
        self.assertIn("partial_reason=output-truncated", summary)
        self.assertIn("stage=mount-readonly-procfs", summary)
        self.assertNotIn("secret", summary)
        self.assertNotIn("_SYSTEMD_UNIT", summary)
        self.assertIn("omitted_records=1", summary)

    def test_primary_in_prefix_survives_more_than_record_cap_of_trailing_chatter(self):
        records = [self.workspace_failure_record()]
        records.extend({
            "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
            "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
            "MESSAGE": "ordinary trailing service chatter",
        } for _ in range(PROFILE.WORKSPACE_JOURNAL_LIMIT + 5))
        summary = PROFILE.summarize_workspace_unit_journal_output(
            "\n".join(json.dumps(record) for record in records),
            self.WORKSPACE_UNIT, self.INVOCATION_ID)

        self.assertIn("state=partial", summary)
        self.assertIn("partial_reason=record-count-exceeded", summary)
        self.assertIn("omitted_records=6", summary)
        self.assertIn("stage=mount-readonly-procfs", summary)

    def test_byte_and_record_caps_keep_earliest_primary_and_mark_partial(self):
        primary = self.workspace_failure_record()
        huge_tail = "\n".join(
            json.dumps({
                "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
                "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
                "MESSAGE": "x" * 7000,
            }) for _ in range(10))
        byte_capped = PROFILE.summarize_workspace_unit_journal_output(
            json.dumps(primary) + "\n" + huge_tail,
            self.WORKSPACE_UNIT, self.INVOCATION_ID)
        self.assertIn("state=partial", byte_capped)
        self.assertIn("partial_reason=output-oversized", byte_capped)
        self.assertIn("stage=mount-readonly-procfs", byte_capped)

        records = [primary] + [{
            "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
            "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
            "MESSAGE": "ordinary trailing service chatter",
        } for _ in range(PROFILE.WORKSPACE_JOURNAL_LIMIT + 5)]
        record_capped = PROFILE.summarize_workspace_unit_journal_output(
            "\n".join(json.dumps(record) for record in records),
            self.WORKSPACE_UNIT, self.INVOCATION_ID)
        self.assertIn("state=partial", record_capped)
        self.assertIn("partial_reason=record-count-exceeded", record_capped)
        self.assertIn("omitted_records=6", record_capped)
        self.assertIn("stage=mount-readonly-procfs", record_capped)

    def test_nonzero_journal_result_reports_captured_records_only_as_partial(self):
        record = self.workspace_failure_record()
        summary = PROFILE.summarize_workspace_unit_journal_output(
            json.dumps(record), self.WORKSPACE_UNIT, self.INVOCATION_ID, returncode=1)
        self.assertIn("state=partial", summary)
        self.assertIn("partial_reason=journal-command-failed", summary)
        self.assertIn("stage=mount-readonly-procfs", summary)
        failed = PROFILE.summarize_workspace_unit_journal_output(
            "permission denied", self.WORKSPACE_UNIT, self.INVOCATION_ID,
            returncode=1, command_stderr=(
                f"journalctl: permission denied for {self.WORKSPACE_UNIT} "
                f"invocation={self.INVOCATION_ID} /private/journal/path"))
        self.assertIn("state=unavailable reason=journal-command-failed exit=1", failed)
        self.assertIn("stderr=journalctl: permission denied for [GENERATED UNIT]", failed)
        self.assertNotIn(self.INVOCATION_ID, failed)
        self.assertNotIn("/private", failed)

    def test_real_journal_acquisition_keeps_primary_at_output_cap(self):
        primary = {
            "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
            "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
            "MESSAGE": (
                "workspace_pid_namespace_lookup_failure stage=namespace-open "
                "errno=13 errno_name=EACCES"),
        }
        cleanup = {
            "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
            "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
            "MESSAGE": (
                "workspace_pid1_handoff_failure stage=release-eof "
                "errno=none errno_name=none"),
        }
        primary_line = json.dumps(primary, separators=(",", ":")) + "\n"
        cleanup_line = json.dumps(cleanup, separators=(",", ":")) + "\n"
        script = (
            "import sys; "
            f"sys.stdout.write({primary_line!r}); "
            f"sys.stdout.write({cleanup_line!r} * 2000); "
            "sys.stdout.flush()")
        with mock.patch.object(
                PROFILE, "workspace_unit_journal_diagnostic_command",
                return_value=[sys.executable, "-c", script]):
            summary = PROFILE.workspace_unit_journal_diagnostic_summary(
                self.WORKSPACE_UNIT, self.INVOCATION_ID)

        self.assertIn("state=partial", summary)
        self.assertIn("partial_reason=output-truncated", summary)
        self.assertIn(
            "failure[1] kind=namespace-lookup stage=namespace-open errno=13 (EACCES)",
            summary)
        self.assertIn("stage=release-eof errno=none (none) relation=downstream", summary)

    def test_journal_timeout_summarizes_captured_primary_as_partial(self):
        primary = {
            "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
            "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
            "MESSAGE": (
                "workspace_pid_namespace_lookup_failure stage=namespace-open "
                "errno=13 errno_name=EACCES"),
        }
        line = json.dumps(primary, separators=(",", ":")) + "\n"
        script = (
            "import sys,time; "
            f"sys.stdout.write({line!r}); "
            "sys.stdout.flush(); time.sleep(30)")
        with (mock.patch.object(
                  PROFILE, "workspace_unit_journal_diagnostic_command",
                  return_value=[sys.executable, "-c", script]),
              mock.patch.object(PROFILE, "WORKSPACE_JOURNAL_TIMEOUT", 1)):
            summary = PROFILE.workspace_unit_journal_diagnostic_summary(
                self.WORKSPACE_UNIT, self.INVOCATION_ID)

        self.assertIn("state=partial", summary)
        self.assertIn("partial_reason=output-truncated+journal-command-timeout", summary)
        self.assertIn(
            "failure[1] kind=namespace-lookup stage=namespace-open errno=13 (EACCES)",
            summary)
        self.assertNotIn("workspace_pid_namespace_lookup_failure", summary)

    def test_qualification_diagnostics_select_the_production_snapshot_unit(self):
        snapshots = [{
            "label": "production", "phase": "profile_workspace_unit_only_start",
            "unit": self.WORKSPACE_UNIT,
        }]
        commands = []
        journals = []

        def capture(argv):
            commands.append(argv)
            unit = argv[-1]
            return 0, f"Id={unit}\nInvocationID={self.INVOCATION_ID}\nActiveState=failed\n", False

        def journal(unit, invocation_id):
            journals.append((unit, invocation_id))
            return f"selected-unit={unit} selected-invocation={invocation_id}"

        lines = []
        with (mock.patch.object(PROFILE.SINGLETON_CI, "bounded_diagnostic_command",
                                side_effect=capture),
              mock.patch.object(PROFILE, "workspace_unit_journal_diagnostic_summary",
                                side_effect=journal)):
            PROFILE.append_qualification_failure_unit_diagnostics(
                lines, snapshots, "Id,InvocationID,ActiveState")

        self.assertEqual([command[-1] for command in commands], [self.WORKSPACE_UNIT])
        self.assertEqual(journals, [(self.WORKSPACE_UNIT, self.INVOCATION_ID)])
        rendered = "\n".join(lines)
        self.assertIn(f"phase=profile_workspace_unit_only_start unit={self.WORKSPACE_UNIT}", rendered)
        self.assertNotIn("InvocationID=", rendered)

    def test_workspace_journal_parser_bounds_and_skips_malformed_records_safely(self):
        oversized = json.dumps({
            "_SYSTEMD_UNIT": self.WORKSPACE_UNIT,
            "_SYSTEMD_INVOCATION_ID": self.INVOCATION_ID,
            "MESSAGE": "x" * PROFILE.WORKSPACE_JOURNAL_MAX_RECORD_BYTES,
        })
        malformed_message = self.workspace_failure_record()
        malformed_message["MESSAGE"] = malformed_message["MESSAGE"].replace(
            "syscall=mount", "syscall=private-operation")
        invalid_errno = self.workspace_failure_record()
        invalid_errno["MESSAGE"] = invalid_errno["MESSAGE"].replace(
            "errno=1 (EPERM)", "errno=2 (EPERM)")
        bad_state = self.workspace_failure_record()
        bad_state["MESSAGE"] = bad_state["MESSAGE"].replace(
            '"user":"4026532444"', '"user":"/sensitive/path"')
        payload = "\n".join((
            json.dumps(self.workspace_failure_record()),
            json.dumps(malformed_message), json.dumps(invalid_errno),
            json.dumps(bad_state), oversized,
        ))
        summary = PROFILE.summarize_workspace_unit_journal_output(
            payload, self.WORKSPACE_UNIT, self.INVOCATION_ID)
        self.assertIn("records=2 malformed=3 ignored=1", summary)
        self.assertIn("stage=mount-readonly-procfs", summary)
        self.assertIn('"diagnostics":"unavailable"', summary)
        self.assertNotIn("4164", summary)
        self.assertNotIn('"NSpid"', summary)
        self.assertNotIn("/sensitive/path", summary)
        self.assertNotIn("private-operation", summary)
        oversized_summary = PROFILE.summarize_workspace_unit_journal_output(
            "x" * (PROFILE.WORKSPACE_JOURNAL_MAX_BYTES + 1),
            self.WORKSPACE_UNIT, self.INVOCATION_ID)
        self.assertIn("state=partial", oversized_summary)
        self.assertIn("partial_reason=output-oversized", oversized_summary)
        too_many = "\n".join("{}" for _ in range(PROFILE.WORKSPACE_JOURNAL_LIMIT + 1))
        too_many_summary = PROFILE.summarize_workspace_unit_journal_output(
            too_many, self.WORKSPACE_UNIT, self.INVOCATION_ID)
        self.assertIn("state=partial", too_many_summary)
        self.assertIn("partial_reason=record-count-exceeded", too_many_summary)
        self.assertIn("omitted_records=1", too_many_summary)

    def test_workspace_journal_accepts_legacy_child_state_without_new_evidence(self):
        legacy = self.workspace_child_state()
        legacy.pop("kernel_release")
        legacy.pop("proc_mount_tree")
        record = self.workspace_failure_record()
        record["MESSAGE"] = record["MESSAGE"].split("child_state=", 1)[0] + (
            "child_state=" + json.dumps(legacy, separators=(",", ":")))

        summary = PROFILE.summarize_workspace_unit_journal_output(
            json.dumps(record), self.WORKSPACE_UNIT, self.INVOCATION_ID)

        self.assertIn("records=1 malformed=0", summary)
        self.assertIn("stage=mount-readonly-procfs syscall=mount errno=1 (EPERM)", summary)
        self.assertNotIn("kernel_release", summary)
        self.assertNotIn("proc_mount_tree", summary)
        self.assertNotIn("NSpid", summary)

    def test_current_workspace_diagnostic_normalizes_state_without_nspid(self):
        summary = PROFILE.summarize_workspace_unit_journal_output(
            json.dumps(self.current_workspace_failure_record()),
            self.WORKSPACE_UNIT, self.INVOCATION_ID)

        self.assertIn("records=1 malformed=0", summary)
        self.assertIn(
            "failure[1] kind=bootstrap stage=mount-readonly-procfs "
            "syscall=mount errno=1 (EPERM)", summary)
        self.assertIn('"uid_map":["0 1000 1"]', summary)
        self.assertNotIn("NSpid", summary)
        self.assertNotIn("4164", summary)

    def test_workspace_journal_rejects_unsafe_extensions_without_losing_original_failure(self):
        invalid_child_states = []
        invalid_kernel = self.workspace_child_state()
        invalid_kernel["kernel_release"] = {
            "state": "available", "value": "6.8 /private/kernel-build"}
        invalid_child_states.append(invalid_kernel)

        inconsistent_tree = self.workspace_child_state()
        inconsistent_tree["proc_mount_tree"]["matched_entries"] += 1
        invalid_child_states.append(inconsistent_tree)

        unknown_tree_field = self.workspace_child_state()
        unknown_tree_field["proc_mount_tree"]["entries"][0]["source"] = "/private/source"
        invalid_child_states.append(unknown_tree_field)

        boolean_count = self.workspace_child_state()
        boolean_count["proc_mount_tree"]["entries"] = \
            boolean_count["proc_mount_tree"]["entries"][:1]
        boolean_count["proc_mount_tree"]["matched_entries"] = True
        invalid_child_states.append(boolean_count)

        non_boolean_flag = self.workspace_child_state()
        non_boolean_flag["proc_mount_tree"]["entries"][0]["read_only"] = 1
        invalid_child_states.append(non_boolean_flag)

        unknown_location = self.workspace_child_state()
        unknown_location["proc_mount_tree"]["entries"][0]["location"] = "private-location"
        invalid_child_states.append(unknown_location)

        duplicate_mount_id = self.workspace_child_state()
        duplicate_mount_id["proc_mount_tree"]["entries"][1]["mount_id"] = \
            duplicate_mount_id["proc_mount_tree"]["entries"][0]["mount_id"]
        invalid_child_states.append(duplicate_mount_id)

        inconsistent_completeness = self.workspace_child_state()
        inconsistent_completeness["proc_mount_tree"]["selection_complete"] = False
        invalid_child_states.append(inconsistent_completeness)

        for child_state in invalid_child_states:
            record = self.workspace_failure_record()
            record["MESSAGE"] = record["MESSAGE"].split("child_state=", 1)[0] + (
                "child_state=" + json.dumps(child_state, separators=(",", ":")))
            summary = PROFILE.summarize_workspace_unit_journal_output(
                json.dumps(record), self.WORKSPACE_UNIT, self.INVOCATION_ID)
            self.assertIn("records=1 malformed=1", summary)
            self.assertIn("stage=mount-readonly-procfs syscall=mount errno=1 (EPERM)", summary)
            self.assertIn('child_state={"diagnostics":"unavailable"}', summary)
            self.assertNotIn("/private", summary)

        duplicate_child = self.workspace_child_state()
        duplicate_json = json.dumps(duplicate_child, separators=(",", ":"))
        duplicate_json = duplicate_json[:-1] + ',"kernel_release":{"state":"available",'
        duplicate_json += '"value":"duplicate"}}'
        record = self.workspace_failure_record()
        record["MESSAGE"] = record["MESSAGE"].split("child_state=", 1)[0] + (
            "child_state=" + duplicate_json)
        summary = PROFILE.summarize_workspace_unit_journal_output(
            json.dumps(record), self.WORKSPACE_UNIT, self.INVOCATION_ID)
        self.assertIn("records=1 malformed=1", summary)
        self.assertIn("stage=mount-readonly-procfs syscall=mount errno=1 (EPERM)", summary)
        self.assertIn('child_state={"diagnostics":"unavailable"}', summary)
        self.assertNotIn("duplicate", summary)

    def test_kernel_release_schema_enforces_valid_boundary_values(self):
        self.assertEqual(PROFILE._workspace_kernel_release({
            "state": "available", "value": "x" * 128,
        }), {"state": "available", "value": "x" * 128})
        self.assertIsNone(PROFILE._workspace_kernel_release({
            "state": "available", "value": "x" * 129,
        }))
        self.assertEqual(PROFILE._workspace_kernel_release({
            "state": "unavailable", "reason": "read-failed",
        }), {"state": "unavailable", "reason": "read-failed"})
        self.assertIsNone(PROFILE._workspace_kernel_release({
            "state": "unavailable", "reason": "/private/error",
        }))

    def test_workspace_journal_child_state_enforces_proc_tree_byte_and_shape_limits(self):
        child_state = self.workspace_child_state()
        template = child_state["proc_mount_tree"]["entries"][0]
        entries = []
        for index in range(PROFILE.WORKSPACE_PROC_TREE_MAX_ENTRIES):
            entry = dict(template)
            entry["mount_id"] = str(10000000000000000000 + index)
            entry["parent_mount_id"] = "18446744073709551615"
            entry["device"] = "18446744073709551615:18446744073709551615"
            entries.append(entry)
        tree = {
            "state": "available", "selection_complete": True,
            "matched_entries": len(entries), "omitted_entries": 0, "entries": entries,
        }
        self.assertGreater(
            len(json.dumps(tree, separators=(",", ":")).encode("ascii")),
            PROFILE.WORKSPACE_PROC_TREE_MAX_BYTES)
        child_state["proc_mount_tree"] = tree
        self.assertIsNone(PROFILE.normalize_workspace_child_state(child_state))

        record = self.workspace_failure_record()
        record["MESSAGE"] = record["MESSAGE"].split("child_state=", 1)[0] + (
            "child_state=" + json.dumps(child_state, separators=(",", ":")))
        summary = PROFILE.summarize_workspace_unit_journal_output(
            json.dumps(record), self.WORKSPACE_UNIT, self.INVOCATION_ID)
        self.assertIn("stage=mount-readonly-procfs syscall=mount errno=1 (EPERM)", summary)
        self.assertIn('child_state={"diagnostics":"unavailable"}', summary)

    def test_workspace_journal_child_state_enforces_aggregate_bound_without_extensions(self):
        child_state = self.workspace_child_state()
        child_state["uid_map"] = [
            f"{4000000000 + index} {3000000000 + index} 1" for index in range(60)]
        child_state["gid_map"] = list(child_state["uid_map"])

        legacy = dict(child_state)
        legacy.pop("kernel_release")
        legacy.pop("proc_mount_tree")
        self.assertIsNotNone(PROFILE.normalize_workspace_child_state(legacy))
        self.assertIsNone(PROFILE.normalize_workspace_child_state(child_state))

    def test_workspace_journal_normalizes_unrecognized_filesystem_names(self):
        child_state = self.workspace_child_state()
        child_state["mounts"]["namespace_root"][0]["filesystem"] = "private-command"
        record = self.workspace_failure_record()
        record["MESSAGE"] = record["MESSAGE"].split("child_state=", 1)[0] + (
            "child_state=" + json.dumps(child_state, separators=(",", ":")))

        summary = PROFILE.summarize_workspace_unit_journal_output(
            json.dumps(record), self.WORKSPACE_UNIT, self.INVOCATION_ID)

        self.assertIn('"filesystem":"unknown"', summary)
        self.assertNotIn("private-command", summary)

    def test_workspace_journal_capture_permission_error_is_fixed_and_bounded(self):
        with mock.patch.object(PROFILE, "PROFILE_JOURNAL_CURSOR", "cursor-test"), \
                mock.patch.object(PROFILE.STAGE_REPORTING, "run_process",
                                  side_effect=PermissionError("/sensitive/journal/path")) as run:
            summary = PROFILE.workspace_unit_journal_diagnostic_summary(
                self.WORKSPACE_UNIT, self.INVOCATION_ID)
        self.assertEqual(summary, "state=unavailable reason=journal-command-unavailable")
        self.assertNotIn("/sensitive/journal/path", summary)
        self.assertGreater(run.call_args.kwargs["timeout"], 0)
        self.assertLessEqual(run.call_args.kwargs["timeout"], 60)
        self.assertEqual(run.call_args.kwargs["output_limit"], 64 * 1024)

    def test_kernel_journal_probe_is_bounded_and_requires_qualification_cursor(self):
        with mock.patch.object(PROFILE, "PROFILE_JOURNAL_CURSOR", "cursor-value"):
            command = PROFILE.kernel_journal_diagnostic_command()
        self.assertEqual(command[:4], [
            "/usr/bin/sudo", "-n", "/usr/bin/journalctl", "--no-pager"])
        self.assertIn("--after-cursor=cursor-value", command)
        self.assertIn("-k", command)
        self.assertEqual(command[command.index("-n", 4) + 1], "80")
        self.assertIn("--output=json", command)

        with (mock.patch.object(PROFILE, "PROFILE_JOURNAL_CURSOR", None),
              mock.patch.object(PROFILE.SINGLETON_CI, "bounded_diagnostic_command") as run):
            command = PROFILE.kernel_journal_diagnostic_command()
            self.assertIsNone(command)
            self.assertEqual(PROFILE.kernel_journal_diagnostic_summary(),
                             "state=unavailable reason=no-qualification-cursor")
            run.assert_not_called()

    def test_kernel_journal_summary_redacts_untrusted_audit_fields(self):
        message = (
            'audit: type=1400 audit(1.2:3): apparmor="DENIED" '
            'operation="mount" class="file" requested_mask="rw" denied_mask="rw" '
            'profile="/sensitive/profile" name="/sensitive/path" '
            'comm="private-command" pid=4242 uid=1000 errno=-13')
        payload = json.dumps({
            "MESSAGE": message,
            "_PID": "7777",
            "_COMM": "host-command",
            "_SYSTEMD_UNIT": "unrelated-host-unit.service",
            "HOSTNAME": "private-host",
        }) + "\n"
        with mock.patch.object(PROFILE, "PROFILE_JOURNAL_CURSOR", "cursor-value"), \
                mock.patch.object(PROFILE.SINGLETON_CI, "bounded_diagnostic_command",
                                  return_value=(0, payload, False)) as run:
            summary = PROFILE.kernel_journal_diagnostic_summary()

        self.assertEqual(summary, (
            "state=available records=1 malformed=0\n"
            "event=apparmor-denied class=file denied_mask=rw errno=-13 operation=mount "
            "pid=4242 requested_mask=rw uid=1000"))
        for private_value in (
                "/sensitive/profile", "/sensitive/path", "private-command",
                "host-command", "unrelated-host-unit.service", "private-host",
                "profile=", "name=", "comm=", "_PID", "_SYSTEMD_UNIT"):
            self.assertNotIn(private_value, summary)
        argv = run.call_args.args[0]
        self.assertIn("--after-cursor=cursor-value", argv)
        self.assertIn("--output=json", argv)

    def test_kernel_journal_summary_handles_truncated_oversized_and_unreadable_input(self):
        secret = json.dumps({"MESSAGE": 'audit: name="/sensitive/path"'})
        self.assertEqual(PROFILE.summarize_kernel_journal_output(
            secret, truncated=True), "state=unavailable reason=output-truncated")
        self.assertEqual(PROFILE.summarize_kernel_journal_output(
            "x" * (PROFILE.KERNEL_JOURNAL_MAX_BYTES + 1)),
            "state=unavailable reason=output-oversized")
        oversized_record = json.dumps({"MESSAGE": "audit: type=1400 " + "x" * 9000})
        self.assertEqual(PROFILE.summarize_kernel_journal_output(oversized_record),
                         "state=available records=0 malformed=1")

        with mock.patch.object(PROFILE, "PROFILE_JOURNAL_CURSOR", "cursor-value"), \
                mock.patch.object(PROFILE.SINGLETON_CI, "bounded_diagnostic_command",
                                  return_value=(1, "permission denied /sensitive/path", False)):
            denied = PROFILE.kernel_journal_diagnostic_summary()
        self.assertEqual(denied, "state=unavailable reason=journal-command-failed")
        self.assertNotIn("/sensitive/path", denied)

        with mock.patch.object(PROFILE, "PROFILE_JOURNAL_CURSOR", "cursor-value"), \
                mock.patch.object(PROFILE.SINGLETON_CI, "bounded_diagnostic_command",
                                  side_effect=PermissionError("/sensitive/path")):
            unavailable = PROFILE.kernel_journal_diagnostic_summary()
        self.assertEqual(unavailable,
                         "state=unavailable reason=journal-command-unavailable")
        self.assertNotIn("/sensitive/path", unavailable)


class ProfileRouteJournalDiagnosticTests(unittest.TestCase):
    def test_route_journal_query_is_fixed_bounded_and_cursor_scoped(self):
        with mock.patch.object(PROFILE, "PROFILE_JOURNAL_CURSOR", "cursor-value"):
            command = PROFILE.profile_route_journal_diagnostic_command()
        self.assertIsNotNone(command)
        self.assertIn("--boot=0", command)
        self.assertIn("--after-cursor=cursor-value", command)
        self.assertIn("--identifier=little-mester-profile-control", command)
        self.assertIn("--lines=64", command)
        self.assertIn("--output=json", command)
        self.assertIn("--output-fields=SYSLOG_IDENTIFIER,MESSAGE", command)
        self.assertIn("-n", command)  # sudo's non-interactive flag only
        self.assertNotIn("-n", command[command.index("/usr/bin/journalctl") + 1:])
        with mock.patch.object(PROFILE, "PROFILE_JOURNAL_CURSOR", "unsafe cursor"):
            self.assertIsNone(PROFILE.profile_route_journal_diagnostic_command())

    def test_route_summary_projects_only_allowlisted_phases_and_status(self):
        identifier = PROFILE.PROFILE_ROUTE_JOURNAL_IDENTIFIER
        records = [
            {"SYSLOG_IDENTIFIER": identifier,
             "MESSAGE": "lm_profile_route operation=ssh phase=request_received",
             "PRIVATE_FIELD": "ROUTE_SECRET_CANARY"},
            {"SYSLOG_IDENTIFIER": identifier,
             "MESSAGE": "lm_profile_route operation=tui phase=ssh_exec_returned status=255"},
            {"SYSLOG_IDENTIFIER": identifier,
             "MESSAGE": "lm_profile_route operation=ssh phase=helper_refused"},
            {"SYSLOG_IDENTIFIER": identifier,
             "MESSAGE": "lm_profile_route operation=ssh phase=ssh_exec_returned status=999"},
            {"SYSLOG_IDENTIFIER": identifier,
             "MESSAGE": "lm_profile_route operation=ssh phase=unknown_phase"},
            {"SYSLOG_IDENTIFIER": identifier,
             "MESSAGE": "unstructured token=ROUTE_SECRET_CANARY"},
        ]
        summary = PROFILE.summarize_profile_route_journal_output(
            "\n".join(json.dumps(record) for record in records))
        self.assertIn("state=available records=3 malformed=1", summary)
        self.assertIn("route_event[1]=operation=ssh phase=request_received", summary)
        self.assertIn("route_event[2]=operation=tui phase=ssh_exec_returned status=255", summary)
        self.assertIn("route_event[3]=operation=ssh phase=helper_refused", summary)
        self.assertIn("route_result[ssh]=helper_refused", summary)
        self.assertIn("route_result[tui]=ssh_exit status=255", summary)
        self.assertNotIn("unknown_phase", summary)
        self.assertNotIn("ROUTE_SECRET_CANARY", summary)

    def test_route_failure_classification_uses_only_the_fixed_route_summary(self):
        with mock.patch.object(PROFILE, "profile_route_journal_diagnostic_summary",
                               return_value=("state=available\n"
                                             "route_result[ssh]=helper_refused")):
            self.assertEqual(
                PROFILE.profile_route_failure_classification("ssh"), "helper_refused")
        with mock.patch.object(PROFILE, "profile_route_journal_diagnostic_summary",
                               return_value="state=unavailable reason=journal-command-failed"):
            self.assertEqual(
                PROFILE.profile_route_failure_classification("tui"),
                "route-outcome-unavailable")

    def test_route_summary_fails_closed_on_command_and_capture_limits(self):
        self.assertEqual(
            PROFILE.summarize_profile_route_journal_output("", returncode=1),
            "state=unavailable reason=journal-command-failed")
        self.assertEqual(
            PROFILE.summarize_profile_route_journal_output("", command_timed_out=True),
            "state=unavailable reason=journal-command-timeout")
        self.assertEqual(
            PROFILE.summarize_profile_route_journal_output("x", truncated=True),
            "state=unavailable reason=output-truncated")

    def test_route_summary_retains_the_newest_events_in_journal_order(self):
        identifier = PROFILE.PROFILE_ROUTE_JOURNAL_IDENTIFIER
        records = [
            json.dumps({
                "SYSLOG_IDENTIFIER": identifier,
                "MESSAGE": ("lm_profile_route operation="
                            + ("ssh" if index % 2 == 0 else "tui")
                            + f" phase=ssh_exec_returned status={index}"),
            })
            for index in range(34)
        ]
        summary = PROFILE.summarize_profile_route_journal_output("\n".join(records))
        self.assertIn("state=available records=34 malformed=0", summary)
        self.assertIn("route_event[1]=operation=ssh phase=ssh_exec_returned status=2", summary)
        self.assertIn("route_event[32]=operation=tui phase=ssh_exec_returned status=33", summary)
        self.assertIn("additional_route_events_omitted=2", summary)


class ProfileControlRecoveryMarkerTests(unittest.TestCase):
    def test_control_recovery_creates_and_cleans_its_own_disk_marker(self):
        instance = SimpleNamespace(name="ci-profile", owner_uid=os.getuid())
        with mock.patch.object(
                PROFILE.secrets, "token_hex", side_effect=["a" * 24, "b" * 24]) as token_hex:
            marker_identity = PROFILE.new_profile_disk_persistence_marker(
                purpose=PROFILE.PROFILE_CONTROL_RECOVERY_MARKER_PURPOSE)
        marker, value = marker_identity
        self.assertEqual(marker, ".lm-system-accept-recovery-" + "a" * 24)
        self.assertEqual(value, "recovery-" + "b" * 24)
        self.assertEqual(token_hex.call_args_list, [mock.call(12), mock.call(12)])

        with mock.patch.object(PROFILE, "profile_guest_exec", return_value=b"") as guest_exec:
            PROFILE.create_profile_disk_persistence_marker(
                instance, *marker_identity, phase="recovery-marker-create")
        guest_exec.assert_called_once_with(
            instance,
            PROFILE.SYSTEM_ACCEPTANCE._guest_persistence_marker_command(
                "create", marker, value),
            phase="recovery-marker-create")

        actions = ("create", "verify", "remove", "remove-if-present")
        commands = {
            action: PROFILE.SYSTEM_ACCEPTANCE._guest_persistence_marker_command(
                action, marker, value)
            for action in actions
        }
        for action, command in commands.items():
            with self.subTest(action=action):
                self.assertLessEqual(
                    len(command.encode("utf-8")), PROFILE.PROFILE_GUEST_EXEC_COMMAND_LIMIT)
        self.assertEqual(max(commands, key=lambda action: len(commands[action])),
                         "remove-if-present")
        recovery = inspect.getsource(PROFILE.qualify_profile_control_recovery)
        self.assertIn(
            "purpose=PROFILE_CONTROL_RECOVERY_MARKER_PURPOSE", recovery)
        completed = SimpleNamespace(
            returncode=0, stdout=b"", stderr=b"", output_truncated=False)
        with mock.patch.object(
                PROFILE.STAGE_REPORTING, "run_process", return_value=completed) as run_process:
            for action, command in commands.items():
                PROFILE._public_profile_guest_exec(instance, command, timeout=45)
        self.assertEqual(run_process.call_count, len(actions))
        self.assertEqual([call.args[0][-1] for call in run_process.call_args_list],
                         list(commands.values()))

        original_phase = PROFILE.PROFILE_QUALIFICATION_PHASE
        PROFILE.PROFILE_QUALIFICATION_PHASE = "profile_control_recovery_signed_update"
        try:
            with mock.patch.object(PROFILE, "_public_profile_guest_exec",
                                   side_effect=RuntimeError("cleanup transport failure")) as route:
                with self.assertRaisesRegex(RuntimeError, "cleanup transport failure"):
                    PROFILE.cleanup_profile_disk_persistence_marker(
                        instance, marker, value)
            route.assert_called_once_with(instance, commands["remove-if-present"], timeout=45)
            self.assertEqual(
                PROFILE.PROFILE_QUALIFICATION_PHASE,
                "profile_control_recovery_signed_update")
        finally:
            PROFILE.PROFILE_QUALIFICATION_PHASE = original_phase

        signature = str(inspect.signature(PROFILE.qualify_profile_control_recovery))
        self.assertNotIn("disk_marker", signature)
        allocated = recovery.index("recovery_disk_marker = new_profile_disk_persistence_marker")
        created = recovery.index("create_profile_disk_persistence_marker(", allocated)
        self.assertLess(allocated, created)
        self.assertIn('"verify", recovery_marker, recovery_value', recovery)
        self.assertIn('"remove", recovery_marker, recovery_value', recovery)
        marker_cleanup_start = recovery.index("if recovery_disk_marker is not None:")
        marker_cleanup = recovery[marker_cleanup_start:]
        self.assertIn("profile_control_recovery_marker_cleanup=SKIPPED", marker_cleanup)
        self.assertIn("reason=no_unreceipted_profile_restart", marker_cleanup)
        self.assertNotIn("cleanup_profile_disk_persistence_marker", marker_cleanup)
        self.assertNotIn('"profile", "up"', marker_cleanup)


class PublicProfileWorkspaceReassignmentTests(unittest.TestCase):
    def test_export_absence_probe_is_bounded_to_a_safe_workspace_leaf(self):
        command = PROFILE.profile_workspace_export_absence_command(
            ".profile-a-only-marker")
        argv = shlex.split(command)
        self.assertEqual(argv[:2], ["python3", "-I"])
        self.assertEqual(argv[2], "-c")
        source = argv[3]
        compile(source, "workspace-export-absence", "exec")
        self.assertIn("'/workspace/.profile-a-only-marker'", source)
        self.assertIn("FileNotFoundError", source)
        self.assertIn("old workspace export is visible", source)
        for unsafe in ("../outside", "/etc/passwd", "a/b", ""):
            with self.subTest(unsafe=unsafe), self.assertRaises(RuntimeError):
                PROFILE.profile_workspace_export_absence_command(unsafe)

    def test_public_reassignment_checks_old_export_disk_and_live_peer(self):
        sha = "a" * 40
        with tempfile.TemporaryDirectory(prefix="lm-profile-public-switch-test-") as raw:
            root = pathlib.Path(raw)
            workspace_a = root / "workspace-a"
            workspace_b = root / "workspace-b"
            denied = root / "workspace-denied"
            for path in (workspace_a, workspace_b, denied):
                path.mkdir(mode=0o700)
            owner_uid = os.getuid()
            owner_gid = PROFILE.pwd.getpwuid(owner_uid).pw_gid
            disk_path = root / "profile-disk.qcow2"
            disk_fd = os.open(disk_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.fchown(disk_fd, owner_uid, owner_gid)
                os.fchmod(disk_fd, 0o600)
            finally:
                os.close(disk_fd)
            disk_info = os.lstat(disk_path)
            disk_identity = (disk_info.st_dev, disk_info.st_ino,
                             disk_info.st_uid, disk_info.st_gid,
                             stat.S_IMODE(disk_info.st_mode))
            old_token = "workspace-a-token"
            workspace_b_token = "workspace-b-token"
            persistence_token = "c" * 32
            disk_marker = ".lm-system-accept-" + "d" * 32
            disk_value = "disk-value"
            primary = SimpleNamespace(
                name="ci-profile", owner_uid=owner_uid, runtime_sha=sha,
                ssh_port=22223, proxy_port=22224, metrics_port=22225,
                vm_unit="ci-profile.service", proxy_unit="ci-profile-proxy.service",
                workspace_unit="ci-profile-workspace.service",
                metrics_unit="ci-profile-metrics.service", workspace_path=workspace_a,
                disk=disk_path, vm_uid=owner_uid, vm_gid=owner_gid)
            peer = SimpleNamespace(
                name="ci-profile-peer", owner_uid=owner_uid, runtime_sha=sha,
                ssh_port=22226, proxy_port=22227, metrics_port=22228,
                vm_unit="ci-profile-peer.service", proxy_unit="ci-profile-peer-proxy.service",
                workspace_unit="ci-profile-peer-workspace.service",
                metrics_unit="ci-profile-peer-metrics.service", workspace_path=root / "peer")
            states = {unit: {"ActiveState": "active", "MainPID": str(100 + index)}
                      for index, unit in enumerate((
                           primary.vm_unit, primary.proxy_unit, primary.workspace_unit,
                           primary.metrics_unit, peer.vm_unit, peer.proxy_unit,
                           peer.workspace_unit, peer.metrics_unit))}
            assigned = {"path": workspace_a}
            mapping_path = (pathlib.Path("/etc/little-mester-vm/profiles")
                            / PROFILE.PROFILE_NAME / "profile.json")
            mapping_identity = {"device": 1, "inode": 2}
            mapping_bytes = b"unchanged-mapping"
            initial_states = {unit: dict(value) for unit, value in states.items()}
            refusal_observations = []
            mapping_identity_reads = []
            mapping_byte_reads = []
            mapping_identity_values = []
            mapping_byte_values = []
            disk_identity_reads = []
            loaded_paths = []
            service_checks = []
            no_sync_calls = []
            guest_file_phases = []
            immediate_coherence_paths = []
            sentinel_identities = []
            workspace_exec_phases = []
            guest_directory_phases = []
            public_guest_phases = []
            disk_marker_state = {"present": True, "value": disk_value}
            disk_marker_events = []
            reassigned_workspace_b_entries = []

            coherence_fixture = ".profile-coherence-fixture"
            guest_fixture = ".profile-guest-fixture"
            persistence_fixture = ".profile-persistence-fixture"
            sentinel_fixture = PROFILE.PROFILE_REASSIGNMENT_SENTINEL
            guest_file_by_phase = {
                "profile_guest_workspace_identity_baseline": coherence_fixture,
                "profile_workspace_host_append_guest_read": coherence_fixture,
                "profile_workspace_guest_append_readback": coherence_fixture,
                "profile_workspace_host_metadata_guest_stat": coherence_fixture,
                "profile_workspace_guest_metadata_stat": coherence_fixture,
                "profile_workspace_host_create_guest_stat": ".profile-coherence-host-created",
                "profile_workspace_guest_create_readback": ".profile-coherence-guest-created",
                "profile_workspace_host_rename_guest_stat": ".profile-coherence-host-renamed",
                "profile_workspace_guest_rename_readback": ".profile-coherence-guest-renamed",
                "profile_workspace_reassignment_sentinel_initial": sentinel_fixture,
                "profile_workspace_reassignment_sentinel_refusal": sentinel_fixture,
                "profile_workspace_persistence_pre_restart_readback": persistence_fixture,
                "profile_guest_workspace_readback": guest_fixture,
            }
            guest_directory_phases_expected = {
                "profile_workspace_host_create_guest_readdir",
                "profile_workspace_host_rename_guest_readdir",
                "profile_workspace_guest_rename_readback",
                "profile_workspace_guest_unlink_readback",
                "profile_workspace_host_unlink_guest_readdir",
            }
            exec_fixture_by_phase = {
                "profile_guest_workspace_write": (guest_fixture,),
                "profile_workspace_guest_append": (coherence_fixture,),
                "profile_workspace_guest_metadata": (coherence_fixture,),
                "profile_workspace_guest_create": (".profile-coherence-guest-created",),
                "profile_workspace_guest_rename": (
                    ".profile-coherence-guest-created",
                    ".profile-coherence-guest-renamed"),
                "profile_workspace_guest_unlink": (".profile-coherence-guest-renamed",),
                "profile_workspace_persistence_create": (persistence_fixture,),
            }
            coherence_tokens = {workspace_a: old_token, workspace_b: workspace_b_token}

            def write_fixture(workspace, leaf, payload, *, sync=False):
                safe_leaf = PROFILE.profile_workspace_fixture_name(leaf)
                self.assertLessEqual(len(payload), PROFILE.PROFILE_WORKSPACE_EVIDENCE_LIMIT)
                path = workspace / safe_leaf
                self.assertEqual(path.parent, workspace)
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                             | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
                try:
                    os.fchown(fd, -1, owner_gid)
                    os.fchmod(fd, 0o600)
                    view = memoryview(payload)
                    while view:
                        count = os.write(fd, view)
                        self.assertGreater(count, 0)
                        view = view[count:]
                    if sync:
                        os.fsync(fd)
                finally:
                    os.close(fd)
                return path

            def append_fixture(workspace, leaf, payload):
                safe_leaf = PROFILE.profile_workspace_fixture_name(leaf)
                self.assertLessEqual(len(payload), PROFILE.PROFILE_WORKSPACE_EVIDENCE_LIMIT)
                path = workspace / safe_leaf
                fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC)
                try:
                    info = os.fstat(fd)
                    self.assertTrue(stat.S_ISREG(info.st_mode))
                    self.assertEqual(stat.S_IMODE(info.st_mode), 0o600)
                    view = memoryview(payload)
                    while view:
                        count = os.write(fd, view)
                        self.assertGreater(count, 0)
                        view = view[count:]
                finally:
                    os.close(fd)

            def switch_command(argv, **_kwargs):
                operation = argv[3]
                name = argv[4]
                if name == primary.name and operation == "up" and "--dir" in argv:
                    requested = pathlib.Path(argv[argv.index("--dir") + 1])
                    if requested == denied:
                        refusal_observations.append({
                            "assigned": assigned["path"],
                            "states": {unit: dict(value) for unit, value in states.items()},
                            "denied_entries": list(denied.iterdir()),
                            "denied_identity": PROFILE.profile_workspace_directory_identity(
                                denied, owner_uid),
                            "peer": {unit: dict(states[unit]) for unit in (
                                peer.vm_unit, peer.proxy_unit,
                                peer.workspace_unit, peer.metrics_unit)},
                        })
                        return subprocess.CompletedProcess(argv, 3, "", "active refusal")
                    if requested == workspace_b:
                        reassigned_workspace_b_entries.append(list(workspace_b.iterdir()))
                    assigned["path"] = requested
                if name == primary.name:
                    active = operation == "up"
                    for unit in (primary.vm_unit, primary.proxy_unit,
                                 primary.workspace_unit, primary.metrics_unit):
                        states[unit] = ({"ActiveState": "active", "MainPID": "999"}
                                        if active else
                                        {"ActiveState": "inactive", "MainPID": "0"})
                return subprocess.CompletedProcess(argv, 0, "", "")

            def load_instance(name, owner, runtime_sha):
                current = primary if name == primary.name else peer
                loaded = SimpleNamespace(**vars(current))
                if name == primary.name:
                    loaded.workspace_path = assigned["path"]
                    loaded_paths.append(loaded.workspace_path)
                return ({"workspace": {"path": str(loaded.workspace_path)},
                         "runtime": {"sha": runtime_sha}}, loaded)

            def protected_path_lstat(path):
                if path == disk_path:
                    info = os.lstat(disk_path)
                    observed = (info.st_dev, info.st_ino, info.st_uid, info.st_gid,
                                stat.S_IMODE(info.st_mode))
                    disk_identity_reads.append(observed)
                    return {
                        "device": info.st_dev, "inode": info.st_ino,
                        "mode": info.st_mode, "uid": info.st_uid, "gid": info.st_gid,
                        "nlink": info.st_nlink,
                    }
                self.assertEqual(path, mapping_path)
                mapping_identity_reads.append(path)
                mapping_identity_values.append(dict(mapping_identity))
                return dict(mapping_identity)

            def protected_file_bytes(path, *, limit):
                self.assertEqual(path, mapping_path)
                self.assertEqual(limit, 1024 * 1024)
                mapping_byte_reads.append(path)
                mapping_byte_values.append(mapping_bytes)
                return mapping_bytes

            def guest_file_evidence(current, leaf, *, phase):
                self.assertIn(phase, guest_file_by_phase)
                expected_leaf = guest_file_by_phase[phase]
                self.assertEqual(leaf, expected_leaf,
                                 f"unexpected fixture for guest evidence phase {phase}")
                self.assertEqual(current.workspace_path, assigned["path"])
                guest_file_phases.append((current.workspace_path, leaf, phase))
                # The verifier passes host_file.name to this first cross-view read;
                # record the actual immediate path selected by verify_profile_workspace.
                if phase == "profile_workspace_host_append_guest_read":
                    immediate_coherence_paths.append(current.workspace_path / leaf)
                host = PROFILE.profile_workspace_host_file_evidence(
                    current.workspace_path / leaf)
                if phase in (
                        "profile_workspace_reassignment_sentinel_initial",
                        "profile_workspace_reassignment_sentinel_refusal"):
                    sentinel_identities.append((
                        phase, (host["device"], host["inode"]),
                        base64.b64decode(host["content_b64"], validate=True)))
                return {
                    **host, "device": host["device"] + 1_000_000_000,
                    "inode": host["inode"] + 1_000_000_000,
                    "uid": 1000, "gid": 1000, "guest_open_elapsed_ns": 1,
                }

            def guest_directory_evidence(current, *, phase):
                self.assertIn(phase, guest_directory_phases_expected)
                self.assertEqual(current.workspace_path, assigned["path"])
                guest_directory_phases.append((current.workspace_path, phase))
                return PROFILE.profile_workspace_host_directory_evidence(
                    current.workspace_path)

            def workspace_exec(current, command, *, phase):
                self.assertLessEqual(len(command.encode("utf-8")),
                                     PROFILE.PROFILE_GUEST_EXEC_COMMAND_LIMIT)
                self.assertIn(phase, exec_fixture_by_phase)
                expected_leaves = exec_fixture_by_phase[phase]
                for leaf in expected_leaves:
                    self.assertEqual(PROFILE.profile_workspace_fixture_name(leaf), leaf)
                workspace = current.workspace_path
                self.assertEqual(workspace, assigned["path"])
                workspace_exec_phases.append((workspace, phase, expected_leaves))

                if phase == "profile_guest_workspace_write":
                    token = coherence_tokens[workspace]
                    write_fixture(workspace, guest_fixture,
                                  ("guest-workspace-" + token).encode("ascii"))
                elif phase == "profile_workspace_guest_append":
                    token = coherence_tokens[workspace]
                    append_fixture(workspace, coherence_fixture,
                                   ("-guest-" + token).encode("ascii"))
                elif phase == "profile_workspace_guest_metadata":
                    path = workspace / coherence_fixture
                    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
                    try:
                        info = os.fstat(fd)
                        self.assertTrue(stat.S_ISREG(info.st_mode))
                        self.assertEqual(stat.S_IMODE(info.st_mode), 0o640)
                        os.fchmod(fd, 0o600)
                        guest_timestamp = 1_710_000_000_987_654_321
                        os.utime(fd, ns=(guest_timestamp, guest_timestamp))
                    finally:
                        os.close(fd)
                elif phase == "profile_workspace_guest_create":
                    write_fixture(workspace, expected_leaves[0], b"guest-entry")
                elif phase == "profile_workspace_guest_rename":
                    source, target = expected_leaves
                    os.rename(workspace / source, workspace / target)
                elif phase == "profile_workspace_guest_unlink":
                    (workspace / expected_leaves[0]).unlink()
                elif phase == "profile_workspace_persistence_create":
                    write_fixture(
                        workspace, persistence_fixture,
                        ("guest-workspace-" + persistence_token).encode("ascii"), sync=True)
                else:
                    self.fail(f"unhandled guest workspace phase: {phase}")
                return b""

            def verify_workspace_service(current, owner, workspace, *, allow_proc_inconclusive):
                self.assertEqual(current.workspace_path, workspace)
                self.assertEqual(owner, current.owner_uid)
                self.assertTrue(allow_proc_inconclusive)
                service_checks.append(workspace)
                return {"unit": {"ActiveState": "active"}}

            def public_guest_exec(current, command, *, phase, timeout=45):
                self.assertLessEqual(timeout, 45)
                public_guest_phases.append((current.workspace_path, phase, command))
                if phase == "profile_workspace_reassignment_initial_boot_id":
                    self.assertEqual(current.workspace_path, workspace_a)
                    self.assertEqual(command, "cat /proc/sys/kernel/random/boot_id")
                    return b"11111111-1111-4111-8111-111111111111\n"
                if phase == "profile_subsequent_boot_network_wait_qualification":
                    self.assertEqual(current.workspace_path, workspace_b)
                    self.assertIn("--json=short get-property", command)
                    self.assertIn("org.freedesktop.systemd1.Service ExecStart", command)
                    return (
                        b"InvocationID=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
                        b"NeedDaemonReload=no\n"
                        b"ExecMainStartTimestampMonotonic=123456\n"
                        b"ExecMainExitTimestampMonotonic=123467\n"
                        b"ExecMainStatus=0\n"
                        b"Result=success\n"
                        b"invocation_before=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
                        b"ExecStartJson={\"type\":\"a(sasbttttuii)\","
                        b"\"data\":[[\"/lib/systemd/systemd-networkd-wait-online\","
                        b"[\"/lib/systemd/systemd-networkd-wait-online\","
                        b"\"--any\",\"-o\",\"routable\"],false,1,123456,2,123467,"
                        b"123,1,0]]}\n"
                        b"boot_id_before=22222222-2222-4222-8222-222222222222\n"
                        b"boot_id_after=22222222-2222-4222-8222-222222222222\n")
                self.assertEqual(current.workspace_path, workspace_b)
                if phase in (
                        "profile_guest_workspace_reassignment_export_absence",
                        "profile_guest_workspace_reassignment_retained_export_absence"):
                    self.assertEqual(
                        command, PROFILE.profile_workspace_export_absence_command(
                            PROFILE.PROFILE_REASSIGNMENT_SENTINEL))
                    self.assertFalse((workspace_b / PROFILE.PROFILE_REASSIGNMENT_SENTINEL).exists())
                elif phase in (
                        "profile_guest_persistence_reassignment_verify",
                        "profile_guest_persistence_retained_verify"):
                    self.assertEqual(command,
                                     PROFILE.SYSTEM_ACCEPTANCE._guest_persistence_marker_command(
                                         "verify", disk_marker, disk_value))
                    self.assertTrue(disk_marker_state["present"])
                    self.assertEqual(disk_marker_state["value"], disk_value)
                    disk_marker_events.append((phase, "verified"))
                elif phase == "profile_guest_persistence_retained_remove":
                    self.assertEqual(command,
                                     PROFILE.SYSTEM_ACCEPTANCE._guest_persistence_marker_command(
                                         "remove", disk_marker, disk_value))
                    self.assertTrue(disk_marker_state["present"])
                    disk_marker_state["present"] = False
                    disk_marker_events.append((phase, "removed"))
                else:
                    self.fail(f"unexpected public guest phase: {phase}")
                return b""

            # The shared two-direction no-fsync probe has its own adapter regression;
            # this lifecycle test isolates the mutating coherence path rather than
            # coupling in random no-sync fixtures.
            def skip_established_no_sync_probe(current, workspace):
                self.assertIn(workspace, (workspace_a, workspace_b))
                self.assertEqual(current.workspace_path, workspace)
                no_sync_calls.append(workspace)

            env = {"PATH": "/usr/bin"}
            cleanup_identity = {
                "generation": "12345678-1234-4234-9234-123456789abc",
                "runtime_sha": sha,
                "disk": {"device": disk_identity[0], "inode": disk_identity[1]},
                "ports": {
                    "ssh": primary.ssh_port,
                    "proxy": primary.proxy_port,
                    "metrics": primary.metrics_port,
                },
                "units": {},
            }
            output = io.StringIO()
            with (mock.patch.object(PROFILE, "run", side_effect=switch_command) as run,
                  mock.patch.object(
                      PROFILE, "registered_profile_cleanup_identity",
                      return_value=cleanup_identity),
                  mock.patch.object(PROFILE, "load_qualification_instance",
                                    side_effect=load_instance),
                  mock.patch.object(PROFILE.SINGLETON_CI, "service_state",
                                    side_effect=lambda unit: dict(states[unit])),
                  mock.patch.object(PROFILE.SINGLETON_CI, "protected_path_lstat",
                                    side_effect=protected_path_lstat),
                  mock.patch.object(PROFILE.SINGLETON_CI, "protected_file_bytes",
                                    side_effect=protected_file_bytes),
                  mock.patch.object(PROFILE, "profile_workspace_guest_file_evidence",
                                    side_effect=guest_file_evidence),
                  mock.patch.object(PROFILE, "profile_workspace_guest_directory_evidence",
                                    side_effect=guest_directory_evidence),
                  mock.patch.object(PROFILE, "profile_workspace_exec",
                                    side_effect=workspace_exec),
                  mock.patch.object(PROFILE, "verify_profile_workspace_no_sync",
                                    side_effect=skip_established_no_sync_probe),
                  mock.patch.object(PROFILE, "verify_profile_workspace_service",
                                    side_effect=verify_workspace_service),
                  mock.patch.object(PROFILE, "profile_guest_exec",
                                    side_effect=public_guest_exec),
                  contextlib.redirect_stdout(output)):
                # These are production calls: the coherence fixture is mutated by the
                # real immediate probe before the real public reassignment lifecycle.
                workspace_a_guest_file = PROFILE.verify_profile_workspace(
                    primary, workspace_a, old_token)
                persistence_path = PROFILE.create_profile_workspace_persistence_marker(
                    primary, workspace_a, persistence_token)
                result = PROFILE.qualify_public_workspace_reassignment(
                    primary, peer, workspace_a, workspace_b, denied, old_token,
                    disk_marker, disk_value, env, sha)

            expected_a_coherence = (
                old_token + "-host-" + old_token + "-guest-" + old_token).encode("ascii")
            expected_b_coherence = (
                workspace_b_token + "-host-" + workspace_b_token
                + "-guest-" + workspace_b_token).encode("ascii")
            self.assertEqual(workspace_a_guest_file, workspace_a / guest_fixture)
            self.assertEqual(workspace_a_guest_file.read_bytes(),
                             ("guest-workspace-" + old_token).encode("ascii"))
            self.assertEqual((workspace_a / coherence_fixture).read_bytes(),
                             expected_a_coherence)
            self.assertEqual((workspace_b / coherence_fixture).read_bytes(),
                             expected_b_coherence)
            self.assertEqual((workspace_b / guest_fixture).read_bytes(),
                             ("guest-workspace-" + workspace_b_token).encode("ascii"))
            self.assertEqual(persistence_path, workspace_a / persistence_fixture)
            self.assertEqual(persistence_path.read_bytes(),
                             ("guest-workspace-" + persistence_token).encode("ascii"))

            # This is observed in the real coherence probe's first post-append guest
            # read, whose filename is taken from verify_profile_workspace's host path.
            self.assertEqual(immediate_coherence_paths, [
                workspace_a / coherence_fixture, workspace_b / coherence_fixture])
            self.assertEqual([path.name for path in immediate_coherence_paths], [
                ".profile-coherence-fixture", ".profile-coherence-fixture"])
            self.assertNotEqual(
                (workspace_a / coherence_fixture).stat().st_ino,
                (workspace_b / coherence_fixture).stat().st_ino)
            self.assertEqual(PROFILE.PROFILE_REASSIGNMENT_SENTINEL,
                             ".profile-reassignment-sentinel")
            self.assertIn((workspace_a, sentinel_fixture,
                           "profile_workspace_reassignment_sentinel_initial"),
                          guest_file_phases)
            self.assertIn((workspace_a, sentinel_fixture,
                           "profile_workspace_reassignment_sentinel_refusal"),
                          guest_file_phases)
            self.assertEqual(len(sentinel_identities), 2)
            self.assertEqual(sentinel_identities[0][0],
                             "profile_workspace_reassignment_sentinel_initial")
            self.assertEqual(sentinel_identities[1][0],
                             "profile_workspace_reassignment_sentinel_refusal")
            self.assertEqual(sentinel_identities[1][1], sentinel_identities[0][1])
            self.assertEqual(sentinel_identities[0][2], old_token.encode("ascii"))
            self.assertEqual(sentinel_identities[1][2], old_token.encode("ascii"))
            sentinel_a = workspace_a / PROFILE.PROFILE_REASSIGNMENT_SENTINEL
            self.assertEqual(sentinel_a.read_bytes(), old_token.encode("ascii"))
            self.assertFalse((workspace_b / PROFILE.PROFILE_REASSIGNMENT_SENTINEL).exists())

            self.assertEqual(result.workspace_path, workspace_b)
            self.assertEqual(assigned["path"], workspace_b)
            self.assertEqual(loaded_paths, [workspace_a, workspace_b, workspace_b])
            self.assertEqual(reassigned_workspace_b_entries, [[]])
            self.assertEqual(no_sync_calls, [workspace_a, workspace_b])
            self.assertEqual(service_checks, [workspace_b, workspace_b])
            self.assertEqual(len(refusal_observations), 1)
            refusal = refusal_observations[0]
            self.assertEqual(refusal["assigned"], workspace_a)
            self.assertEqual(refusal["states"], initial_states)
            self.assertEqual(refusal["peer"], {
                unit: initial_states[unit] for unit in (
                    peer.vm_unit, peer.proxy_unit, peer.workspace_unit, peer.metrics_unit)})
            self.assertEqual(refusal["denied_entries"], [])
            self.assertEqual(refusal["denied_identity"],
                             PROFILE.profile_workspace_directory_identity(denied, owner_uid))
            self.assertEqual(list(denied.iterdir()), [])
            self.assertEqual([dict(states[unit]) for unit in (
                peer.vm_unit, peer.proxy_unit, peer.workspace_unit, peer.metrics_unit)], [
                    initial_states[unit] for unit in (
                        peer.vm_unit, peer.proxy_unit, peer.workspace_unit, peer.metrics_unit)])
            self.assertEqual(mapping_identity_reads, [mapping_path, mapping_path])
            self.assertEqual(mapping_byte_reads, [mapping_path, mapping_path])
            self.assertEqual(mapping_identity_values, [mapping_identity, mapping_identity])
            self.assertEqual(mapping_byte_values, [mapping_bytes, mapping_bytes])
            self.assertTrue(disk_identity_reads)
            self.assertTrue(all(identity == disk_identity for identity in disk_identity_reads),
                            (disk_identity, disk_identity_reads))
            self.assertEqual(disk_marker_events, [
                ("profile_guest_persistence_reassignment_verify", "verified"),
                ("profile_guest_persistence_retained_verify", "verified"),
                ("profile_guest_persistence_retained_remove", "removed"),
            ])
            self.assertFalse(disk_marker_state["present"])
            self.assertEqual(
                [phase for _workspace, phase, _command in public_guest_phases].count(
                    "profile_guest_workspace_reassignment_export_absence"), 1)
            self.assertEqual(
                [phase for _workspace, phase, _command in public_guest_phases].count(
                    "profile_guest_workspace_reassignment_retained_export_absence"), 1)
            self.assertIn(
                (workspace_a, "profile_workspace_reassignment_initial_boot_id",
                 "cat /proc/sys/kernel/random/boot_id"), public_guest_phases)
            self.assertTrue(any(
                phase == "profile_subsequent_boot_network_wait_qualification"
                and workspace == workspace_b
                for workspace, phase, _command in public_guest_phases))
            self.assertIn((workspace_b, "profile_guest_workspace_readback"), [
                (workspace, phase) for workspace, _leaf, phase in guest_file_phases
                if phase == "profile_guest_workspace_readback"])
            self.assertEqual(len({(path.stat().st_dev, path.stat().st_ino) for path in (
                workspace_a / coherence_fixture, sentinel_a, persistence_path,
                workspace_a_guest_file)}), 4)
            self.assertEqual(len({(path.stat().st_dev, path.stat().st_ino) for path in (
                workspace_b / coherence_fixture, workspace_b / guest_fixture)}), 2)
            self.assertEqual(
                [phase for workspace, phase, _leaves in workspace_exec_phases
                 if workspace == workspace_a],
                ["profile_guest_workspace_write", "profile_workspace_guest_append",
                 "profile_workspace_guest_metadata", "profile_workspace_guest_create",
                 "profile_workspace_guest_rename", "profile_workspace_guest_unlink",
                 "profile_workspace_persistence_create"])
            self.assertEqual(
                [phase for workspace, phase, _leaves in workspace_exec_phases
                 if workspace == workspace_b],
                ["profile_guest_workspace_write", "profile_workspace_guest_append",
                 "profile_workspace_guest_metadata", "profile_workspace_guest_create",
                 "profile_workspace_guest_rename", "profile_workspace_guest_unlink"])
            for workspace in (workspace_a, workspace_b):
                self.assertEqual(
                    [phase for current, phase in guest_directory_phases if current == workspace],
                    ["profile_workspace_host_create_guest_readdir",
                     "profile_workspace_host_rename_guest_readdir",
                     "profile_workspace_guest_rename_readback",
                     "profile_workspace_guest_unlink_readback",
                     "profile_workspace_host_unlink_guest_readdir"])

            commands = [call.args[0] for call in run.call_args_list]
            self.assertEqual(len(commands), 5)
            self.assertEqual(commands[0][3:5], ["up", "ci-profile"])
            self.assertIn(str(denied), commands[0])
            self.assertEqual(commands[1][3:5], ["down", "ci-profile"])
            self.assertEqual(commands[2][3:5], ["up", "ci-profile"])
            self.assertIn("--reassign", commands[2])
            self.assertIn(str(workspace_b), commands[2])
            self.assertEqual(commands[3][3:5], ["down", "ci-profile"])
            self.assertEqual(commands[4][3:5], ["up", "ci-profile"])
            self.assertNotIn("--dir", commands[4])
            for down_call in (run.call_args_list[1], run.call_args_list[3]):
                self.assertEqual(
                    json.loads(down_call.kwargs["env"]["LM_CI_PROFILE_CLEANUP_IDENTITY"]),
                    cleanup_identity)

    def test_actual_fixture_setup_keeps_coherence_sentinel_and_persistence_independent(self):
        owner_uid = os.getuid()
        owner_gid = PROFILE.pwd.getpwuid(owner_uid).pw_gid
        instance = SimpleNamespace(owner_uid=owner_uid)
        coherence_bytes = b"immutable-coherence-seed"
        sentinel_bytes = b"immutable-reassignment-token"
        persistence_token = "a" * 32
        persistence_bytes = ("guest-workspace-" + persistence_token).encode("ascii")
        with tempfile.TemporaryDirectory(prefix="profile-workspace-fixture-sequence-") as raw:
            workspace = pathlib.Path(raw)
            expected_by_leaf = {
                ".profile-coherence-fixture": coherence_bytes,
                PROFILE.PROFILE_REASSIGNMENT_SENTINEL: sentinel_bytes,
                ".profile-persistence-fixture": persistence_bytes,
            }
            guest_reads = []
            guest_writes = []

            def guest_file_evidence(current, leaf, *, phase):
                self.assertIs(current, instance)
                self.assertIn(leaf, expected_by_leaf)
                guest_reads.append((leaf, phase))
                host = PROFILE.profile_workspace_host_file_evidence(workspace / leaf)
                return {
                    **host, "device": host["device"] + 1_000_000_000,
                    "inode": host["inode"] + 1_000_000_000,
                    "uid": 1000, "gid": 1000, "guest_open_elapsed_ns": 1,
                }

            def guest_workspace_exec(current, command, *, phase):
                self.assertIs(current, instance)
                self.assertLessEqual(len(command.encode("utf-8")),
                                     PROFILE.PROFILE_GUEST_EXEC_COMMAND_LIMIT)
                self.assertEqual(phase, "profile_workspace_persistence_create")
                leaf = ".profile-persistence-fixture"
                self.assertEqual(PROFILE.profile_workspace_fixture_name(leaf), leaf)
                guest_writes.append((phase, leaf))
                fd = os.open(workspace / leaf, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                             | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
                try:
                    os.fchown(fd, -1, owner_gid)
                    self.assertEqual(os.write(fd, persistence_bytes), len(persistence_bytes))
                    os.fsync(fd)
                finally:
                    os.close(fd)
                return b""

            with (mock.patch.object(PROFILE, "profile_workspace_guest_file_evidence",
                                    side_effect=guest_file_evidence),
                  mock.patch.object(PROFILE, "profile_workspace_exec",
                                    side_effect=guest_workspace_exec),
                  contextlib.redirect_stdout(io.StringIO())):
                coherence, coherence_host, coherence_guest, coherence_initial = (
                    PROFILE.prepare_profile_workspace_fixture(
                        instance, workspace, ".profile-coherence-fixture", coherence_bytes,
                        phase="fixture-sequence-coherence-initial",
                        operation="fixture-sequence-coherence-initial",
                        owner_uid=owner_uid, owner_gid=owner_gid, mode=0o600))
                sentinel, sentinel_host, sentinel_guest, sentinel_initial = (
                    PROFILE.prepare_profile_workspace_fixture(
                        instance, workspace, PROFILE.PROFILE_REASSIGNMENT_SENTINEL,
                        sentinel_bytes, phase="fixture-sequence-sentinel-initial",
                        operation="fixture-sequence-sentinel-initial",
                        owner_uid=owner_uid, owner_gid=owner_gid, mode=0o600))
                persistence = PROFILE.create_profile_workspace_persistence_marker(
                    instance, workspace, persistence_token)

                identities = {}
                for path, expected in (
                        (coherence, coherence_bytes), (sentinel, sentinel_bytes),
                        (persistence, persistence_bytes)):
                    host, guest, passed = PROFILE.profile_workspace_fixture_evidence(
                        instance, path, phase="fixture-sequence-independent-readback",
                        operation="fixture-sequence-independent-readback", expected=expected,
                        owner_uid=owner_uid, owner_gid=owner_gid, mode=0o600)
                    self.assertIsNotNone(guest)
                    self.assertTrue(passed)
                    identities[path] = (host["device"], host["inode"])

                self.assertEqual(tuple(path.name for path in (coherence, sentinel, persistence)),
                                 (".profile-coherence-fixture",
                                  PROFILE.PROFILE_REASSIGNMENT_SENTINEL,
                                  ".profile-persistence-fixture"))
                self.assertEqual(len(set(identities.values())), 3)
                self.assertTrue(coherence_initial)
                self.assertTrue(sentinel_initial)
                self.assertIsNotNone(coherence_guest)
                self.assertIsNotNone(sentinel_guest)
                self.assertEqual(coherence_host["inode"], identities[coherence][1])
                self.assertEqual(sentinel_host["inode"], identities[sentinel][1])
                self.assertEqual(guest_writes, [
                    ("profile_workspace_persistence_create", ".profile-persistence-fixture")])

                sentinel.write_bytes(b"corrupted-reassignment-token")
                _, _, corrupted_sentinel_matches = PROFILE.profile_workspace_fixture_evidence(
                    instance, sentinel, phase="fixture-sequence-corrupted",
                    operation="fixture-sequence-corrupted", expected=sentinel_bytes,
                    owner_uid=owner_uid, owner_gid=owner_gid, mode=0o600,
                    expected_host_identity=identities[sentinel])
                self.assertFalse(corrupted_sentinel_matches)

                self.assertIn((".profile-coherence-fixture",
                               "fixture-sequence-coherence-initial"), guest_reads)
                self.assertIn((PROFILE.PROFILE_REASSIGNMENT_SENTINEL,
                               "fixture-sequence-sentinel-initial"), guest_reads)
                self.assertIn((".profile-persistence-fixture",
                               "profile_workspace_persistence_pre_restart_readback"), guest_reads)


class ProfileOnlyHostPreparationTests(unittest.TestCase):
    def test_host_prerequisite_check_allows_state_parent_but_no_singleton_identity(self):
        gid = 998
        state_parent = pathlib.Path("/var/lib/little-mester-vm")
        observed = []
        state = {"mode": stat.S_IFDIR | 0o751, "uid": 0, "gid": gid,
                 "nlink": 2, "size": 0, "device": 1, "inode": 2}

        def lstat(path):
            path = pathlib.Path(path)
            observed.append(path)
            return state if path == state_parent else None

        with (mock.patch.object(PROFILE.SINGLETON_CI, "protected_path_lstat",
                                side_effect=lstat),
              mock.patch.object(PROFILE.grp, "getgrnam",
                                return_value=SimpleNamespace(gr_gid=gid)),
              mock.patch.object(PROFILE.pwd, "getpwnam", side_effect=KeyError("absent"))):
            PROFILE.verify_profile_host_preparation()

        self.assertIn(state_parent, observed)
        self.assertIn(pathlib.Path("/var/lib/little-mester-vm/disk.qcow2"), observed)
        self.assertIn(pathlib.Path("/etc/systemd/system/little-mester-vm.service"), observed)

    def test_host_preparation_accepts_empty_profile_namespace_and_retained_approved_base(self):
        with tempfile.TemporaryDirectory(prefix="profile-host-state-") as temporary:
            state_parent = pathlib.Path(temporary) / "state"
            profiles = state_parent / "profiles"
            bases = state_parent / "bases"
            base_sha = "a" * 64
            base_dir = bases / base_sha
            state_parent.mkdir(mode=0o751)
            os.chmod(state_parent, 0o751)
            profiles.mkdir(mode=0o711)
            os.chmod(profiles, 0o711)
            base_dir.mkdir(parents=True, mode=0o755)
            os.chmod(bases, 0o755)
            os.chmod(base_dir, 0o755)
            base_path = base_dir / "base.qcow2"
            base_path.write_bytes(b"approved immutable base fixture")
            base_path.chmod(0o444)

            def protected_lstat(raw_path):
                path = pathlib.Path(raw_path)
                try:
                    info = os.lstat(path)
                except FileNotFoundError:
                    return None
                gid = 998 if path == state_parent else 0
                return {
                    "mode": info.st_mode,
                    "uid": 0,
                    "gid": gid,
                    "nlink": info.st_nlink,
                    "size": info.st_size,
                    "device": info.st_dev,
                    "inode": info.st_ino,
                }

            with (mock.patch.object(PROFILE.SINGLETON_CI, "protected_path_lstat",
                                    side_effect=protected_lstat),
                  mock.patch.object(PROFILE.SINGLETON_CI, "run", return_value=(
                      subprocess.CompletedProcess([], 0, "", ""))),
                  mock.patch.object(PROFILE.grp, "getgrnam",
                                    return_value=SimpleNamespace(gr_gid=998)),
                  mock.patch.object(PROFILE.pwd, "getpwnam", side_effect=KeyError("absent")),
                  mock.patch.object(PROFILE.CONTROL, "_core", return_value=SimpleNamespace(
                      APPROVED_BASE_IMAGES={base_sha: {"virtual_size": 1}}))):
                PROFILE.verify_profile_host_preparation(state_parent)

    def test_host_preparation_rejects_nonempty_profile_namespace_and_unknown_base(self):
        for mutation, expected in (("profile-entry", "unexpected retained per-profile state"),
                                   ("unknown-base", "unrecognized entry")):
            with self.subTest(mutation=mutation), \
                    tempfile.TemporaryDirectory(prefix="profile-host-state-unsafe-") as temporary:
                state_parent = pathlib.Path(temporary) / "state"
                profiles = state_parent / "profiles"
                state_parent.mkdir(mode=0o751)
                os.chmod(state_parent, 0o751)
                profiles.mkdir(mode=0o711)
                os.chmod(profiles, 0o711)
                if mutation == "profile-entry":
                    (profiles / "unremoved-profile").mkdir()
                else:
                    bases = state_parent / "bases"
                    foreign = bases / "foreign"
                    foreign.mkdir(parents=True, mode=0o755)
                    os.chmod(bases, 0o755)
                    os.chmod(foreign, 0o755)

                def protected_lstat(raw_path):
                    path = pathlib.Path(raw_path)
                    try:
                        info = os.lstat(path)
                    except FileNotFoundError:
                        return None
                    return {
                        "mode": info.st_mode,
                        "uid": 0,
                        "gid": 998 if path == state_parent else 0,
                        "nlink": info.st_nlink,
                        "size": info.st_size,
                        "device": info.st_dev,
                        "inode": info.st_ino,
                    }

                def directory_probe(argv, **_kwargs):
                    output = ("entry\n" if mutation == "profile-entry"
                              and str(profiles) in argv else "")
                    return subprocess.CompletedProcess(argv, 0, output, "")

                with (mock.patch.object(PROFILE.SINGLETON_CI, "protected_path_lstat",
                                        side_effect=protected_lstat),
                      mock.patch.object(PROFILE.SINGLETON_CI, "run", side_effect=directory_probe),
                      mock.patch.object(PROFILE.grp, "getgrnam",
                                        return_value=SimpleNamespace(gr_gid=998)),
                      mock.patch.object(PROFILE.pwd, "getpwnam",
                                        side_effect=KeyError("absent")),
                      mock.patch.object(PROFILE.CONTROL, "_core", return_value=SimpleNamespace(
                          APPROVED_BASE_IMAGES={"a" * 64: {"virtual_size": 1}})),
                      self.assertRaisesRegex(RuntimeError, expected)):
                    PROFILE.verify_profile_host_preparation(state_parent)

    def test_host_prerequisite_check_rejects_unexpected_singleton_user_or_parent(self):
        state_parent = pathlib.Path("/var/lib/little-mester-vm")
        info = {"mode": stat.S_IFDIR | 0o750, "uid": 0, "gid": 998,
                "nlink": 2, "size": 0, "device": 1, "inode": 2}
        with (mock.patch.object(PROFILE.SINGLETON_CI, "protected_path_lstat",
                                return_value=info),
              mock.patch.object(PROFILE.grp, "getgrnam",
                                return_value=SimpleNamespace(gr_gid=998)),
              mock.patch.object(PROFILE.pwd, "getpwnam", side_effect=KeyError("absent")),
              self.assertRaisesRegex(RuntimeError, "state parent")):
            PROFILE.verify_profile_host_preparation()

        info["mode"] = stat.S_IFDIR | 0o751
        with (mock.patch.object(PROFILE.SINGLETON_CI, "protected_path_lstat",
                                side_effect=lambda path: ({"mode": stat.S_IFDIR | 0o751,
                                    "uid": 0, "gid": 998, "nlink": 2, "size": 0,
                                    "device": 1, "inode": 2}
                                    if pathlib.Path(path) == state_parent else None)),
              mock.patch.object(PROFILE.grp, "getgrnam",
                                return_value=SimpleNamespace(gr_gid=998)),
              mock.patch.object(PROFILE.pwd, "getpwnam",
                                return_value=SimpleNamespace(pw_name="lm-vm")),
              self.assertRaisesRegex(RuntimeError, "singleton service account")):
            PROFILE.verify_profile_host_preparation()


class ProfileWorkspaceSocketMetadataTests(unittest.TestCase):
    OWNER_UID = 1234
    VM_GID = 2345
    CONTROL_GID = 3456

    def metadata(self):
        return {
            "directory": {
                "type": "directory", "uid": 0, "gid": self.CONTROL_GID,
                "permissions": "0750",
            },
            "socket": {
                "type": "socket", "uid": self.OWNER_UID, "gid": self.VM_GID,
                "permissions": "0660",
            },
        }

    def verify(self, metadata):
        PROFILE.verify_profile_workspace_socket_metadata(
            metadata, owner_uid=self.OWNER_UID, vm_gid=self.VM_GID,
            control_gid=self.CONTROL_GID)

    def test_accepts_root_controlled_directory_and_assigned_socket(self):
        self.verify(self.metadata())

    def test_rejects_wrong_and_legacy_directory_or_socket_metadata(self):
        cases = (
            ("directory type", "directory", "type", "symlink"),
            ("directory owner", "directory", "uid", self.OWNER_UID),
            ("directory group", "directory", "gid", self.VM_GID),
            ("legacy directory mode", "directory", "permissions", "2710"),
            ("directory mode", "directory", "permissions", "0700"),
            ("socket type", "socket", "type", "regular"),
            ("socket owner", "socket", "uid", 0),
            ("socket group", "socket", "gid", self.CONTROL_GID),
            ("socket mode", "socket", "permissions", "0666"),
        )
        for label, object_name, field, wrong_value in cases:
            with self.subTest(metadata=label):
                evidence = self.metadata()
                evidence[object_name][field] = wrong_value
                with self.assertRaisesRegex(
                        RuntimeError, f"workspace {object_name} metadata differs"):
                    self.verify(evidence)


class ProfileCleanupTests(unittest.TestCase):
    def test_enrolled_handoff_preserves_hosted_cleanup_receipt_identity(self):
        source = inspect.getsource(PROFILE.qualification)
        self.assertIn("GITHUB_RUN_ID", PROFILE.PROFILE_ENROLLED_PRESERVE_ENV)
        self.assertIn("GITHUB_RUN_ATTEMPT", PROFILE.PROFILE_ENROLLED_PRESERVE_ENV)
        self.assertIn('f"--preserve-env={preserve_environment}"', source)

    def test_guest_workspace_mount_probe_distinguishes_mounted_from_not_mounted(self):
        script = PROFILE.guest_unmounted_path_check("/proc/self")
        self.assertIn("mountpoint_status=$?", script)
        self.assertIn('test "$mountpoint_status" -eq 32', script)
        self.assertNotIn("! /usr/bin/mountpoint", script)
        ordinary = subprocess.run(
            ["/bin/sh", "-eu", "-c", script], check=False,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        mounted = subprocess.run(
            ["/bin/sh", "-eu", "-c", PROFILE.guest_unmounted_path_check("/proc")],
            check=False, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertEqual(ordinary.returncode, 0, ordinary.stderr)
        self.assertNotEqual(mounted.returncode, 0)

    @staticmethod
    def instance():
        return SimpleNamespace(
            vm_unit="profile.service", proxy_unit="profile-proxy.service",
            workspace_unit="profile-workspace.service", metrics_unit="profile-metrics.service",
            ssh_port=22229, proxy_port=22230, metrics_port=22231,
            state_root=pathlib.Path("/var/lib/little-mester-vm/profiles/ci-profile"),
            workspace_dropin=pathlib.Path(
                "/etc/systemd/system/profile-workspace.service.d/20-workspace.conf"),
            workspace_socket=pathlib.Path("/run/profile/virtiofs.sock"),
            metrics_socket=pathlib.Path("/run/profile/metrics.sock"),
            qmp_socket=pathlib.Path("/run/profile/qmp.sock"),
            proxy_port_file=pathlib.Path("/run/profile/proxy/port"))

    @staticmethod
    def cleanup_identity():
        unit_names = {
            "vm": "profile.service",
            "proxy": "profile-proxy.service",
            "workspace": "profile-workspace.service",
            "metrics": "profile-metrics.service",
        }
        return {
            "generation": "12345678-1234-4234-9234-123456789abc",
            "runtime_sha": "a" * 40,
            "disk": {"device": 1, "inode": 2},
            "catalog": {"device": 1, "inode": 3},
            "ports": {"ssh": 22229, "proxy": 22230, "metrics": 22231},
            "units": {
                role: {
                    "name": unit_names[role],
                    "identity": {
                        "device": 1, "inode": index + 10,
                        "sha256": hashlib.sha256(role.encode()).hexdigest(),
                    },
                }
                for index, role in enumerate(("vm", "proxy", "workspace", "metrics"))
            },
        }

    def test_hosted_cleanup_reuses_production_terminal_proof(self):
        cleanup_source = inspect.getsource(PROFILE.cleanup_profile)
        removed_source = inspect.getsource(PROFILE._require_profile_cleanup_fully_removed)
        self.assertIn(
            "CONTROL._require_profile_shutdown_terminal(\n"
            "        instance, deadline=deadline, **terminal_kwargs)",
            cleanup_source)
        self.assertIn(
            "expected_ports=tuple(expected[\"ports\"][key]",
            removed_source)

    def test_missing_mapping_requires_empty_catalog_state_and_removed_unit_graph(self):
        name, owner_uid, sha = "ci-profile", os.getuid(), "a" * 40
        instance = self.instance()
        identity = self.cleanup_identity()
        state = {
            "LoadState": "not-found", "ActiveState": "inactive",
            "MainPID": "0", "ControlGroup": "",
        }

        def paths_lstat(paths, **_kwargs):
            return {str(path): None for path in paths}

        with (mock.patch.object(PROFILE.CONTROL, "_instance", return_value=instance),
              mock.patch.object(PROFILE.SINGLETON_CI, "protected_paths_lstat",
                                side_effect=paths_lstat) as path_info,
              mock.patch.object(PROFILE.CONTROL, "_query_systemd_unit",
                                 return_value=state) as query,
              mock.patch.object(PROFILE.CONTROL, "_require_empty_cgroup_tree") as cgroup,
              mock.patch.object(PROFILE.CONTROL, "_check_profile_jobs") as jobs,
              mock.patch.object(PROFILE.CONTROL, "_assert_profile_ports_unbound") as ports,
              mock.patch.object(
                  PROFILE.SINGLETON_CI, "run",
                  return_value=subprocess.CompletedProcess([], 0, "", "")) as run):
            self.assertIsNone(PROFILE._verify_profile_cleanup_identity(
                name, owner_uid, sha, identity))
        self.assertEqual(query.call_count, 4)
        self.assertEqual(cgroup.call_count, 4)
        jobs.assert_called_once_with(
            PROFILE.CONTROL._profile_unit_names(instance), deadline=None)
        ports.assert_called_once_with(
            instance, deadline=None, expected_ports=(22229, 22230, 22231))
        run.assert_called_once_with(
            ["/usr/bin/systemctl", "list-jobs", "--no-legend", "--no-pager"],
            timeout=15, check=False)
        batches = [{str(path) for path in call.args[0]}
                   for call in path_info.call_args_list]
        catalog = pathlib.Path("/etc/little-mester-vm/profiles/ci-profile")
        mapping = catalog / "profile.json"
        self.assertEqual(len(batches), 3)
        self.assertIn(str(mapping), batches[0])
        self.assertIn(str(catalog), batches[1])
        self.assertIn(str(mapping), batches[1])
        self.assertIn(str(instance.state_root), batches[1])
        self.assertIn(str(catalog), batches[2])
        self.assertIn(str(mapping), batches[2])
        self.assertEqual(
            [(call.args, call.kwargs) for call in cgroup.call_args_list],
            [((f"/system.slice/{row['name']}",),
              {"unit": row["name"], "deadline": None})
             for row in identity["units"].values()])

    def test_missing_mapping_allows_only_receipt_pinned_final_directory_recovery(self):
        name, owner_uid, sha = "ci-profile", os.getuid(), "a" * 40
        instance = self.instance()
        identity = self.cleanup_identity()
        catalog = pathlib.Path("/etc/little-mester-vm/profiles") / name

        def paths_lstat(paths, **_kwargs):
            return {
                str(path): ({"mode": stat.S_IFDIR | 0o700, "uid": 0, "gid": 0,
                             "device": identity["catalog"]["device"],
                             "inode": identity["catalog"]["inode"]}
                            if pathlib.Path(path) == catalog else None)
                for path in paths
            }

        with (mock.patch.object(PROFILE.CONTROL, "_instance", return_value=instance),
              mock.patch.object(PROFILE.SINGLETON_CI, "protected_paths_lstat",
                                side_effect=paths_lstat),
              mock.patch.object(PROFILE.CONTROL, "_query_systemd_unit") as query):
            self.assertEqual(
                PROFILE._verify_profile_cleanup_identity(name, owner_uid, sha, identity),
                "final-unlink")
        query.assert_not_called()

        def replaced_catalog(paths, **_kwargs):
            return {
                str(path): ({"mode": stat.S_IFDIR | 0o700, "uid": 0, "gid": 0,
                             "device": identity["catalog"]["device"],
                             "inode": identity["catalog"]["inode"] + 1}
                            if pathlib.Path(path) == catalog else None)
                for path in paths
            }

        with (mock.patch.object(PROFILE.CONTROL, "_instance", return_value=instance),
              mock.patch.object(PROFILE.SINGLETON_CI, "protected_paths_lstat",
                                side_effect=replaced_catalog),
              mock.patch.object(PROFILE.CONTROL, "_query_systemd_unit") as query):
            with self.assertRaisesRegex(RuntimeError, "changed profile catalog identity"):
                PROFILE._verify_profile_cleanup_identity(name, owner_uid, sha, identity)
        query.assert_not_called()

        with (mock.patch.object(PROFILE.CONTROL, "_instance", return_value=instance),
              mock.patch.object(
                  PROFILE.SINGLETON_CI, "protected_paths_lstat",
                  side_effect=lambda paths, **_kwargs: {
                      str(path): None for path in paths}),
              mock.patch.object(PROFILE.CONTROL, "_query_systemd_unit", return_value={
                  "LoadState": "not-found", "ActiveState": "active",
                  "MainPID": "41", "ControlGroup": "",
              })):
            with self.assertRaisesRegex(RuntimeError, "absent profile unit has live"):
                PROFILE._verify_profile_cleanup_identity(name, owner_uid, sha, identity)

        with (mock.patch.object(PROFILE.CONTROL, "_instance", return_value=instance),
              mock.patch.object(
                  PROFILE.SINGLETON_CI, "protected_paths_lstat",
                  side_effect=lambda paths, **_kwargs: {
                      str(path): None for path in paths}),
              mock.patch.object(PROFILE.CONTROL, "_query_systemd_unit", return_value={
                  "LoadState": "not-found", "ActiveState": "inactive",
                  "MainPID": "0", "ControlGroup": "",
              }),
              mock.patch.object(PROFILE.CONTROL, "_require_empty_cgroup_tree"),
              mock.patch.object(PROFILE.CONTROL, "_check_profile_jobs"),
              mock.patch.object(PROFILE.CONTROL, "_assert_profile_ports_unbound"),
              mock.patch.object(
                  PROFILE.SINGLETON_CI, "run",
                  return_value=subprocess.CompletedProcess(
                      [], 0, "  42 profile.service stop running\n", ""))):
            with self.assertRaisesRegex(RuntimeError, "pending systemd job"):
                PROFILE._verify_profile_cleanup_identity(name, owner_uid, sha, identity)

    def test_final_recheck_rejects_catalog_mapping_recreated_during_verification(self):
        name, owner_uid, sha = "ci-profile", os.getuid(), "a" * 40
        instance = self.instance()
        identity = self.cleanup_identity()
        mapping_path = pathlib.Path(
            "/etc/little-mester-vm/profiles/ci-profile/profile.json")
        calls = 0

        def paths_lstat(paths, **_kwargs):
            nonlocal calls
            calls += 1
            return {
                str(path): (
                    {"mode": stat.S_IFREG | 0o600}
                    if calls == 3 and pathlib.Path(path) == mapping_path
                    else None)
                for path in paths
            }

        with (mock.patch.object(PROFILE.CONTROL, "_instance", return_value=instance),
              mock.patch.object(PROFILE.SINGLETON_CI, "protected_paths_lstat",
                                side_effect=paths_lstat),
              mock.patch.object(PROFILE.CONTROL, "_query_systemd_unit", return_value={
                  "LoadState": "not-found", "ActiveState": "inactive",
                  "MainPID": "0", "ControlGroup": "",
              }),
              mock.patch.object(PROFILE.CONTROL, "_require_empty_cgroup_tree"),
              mock.patch.object(PROFILE.CONTROL, "_check_profile_jobs"),
              mock.patch.object(PROFILE.CONTROL, "_assert_profile_ports_unbound"),
              mock.patch.object(
                  PROFILE.SINGLETON_CI, "run",
                  return_value=subprocess.CompletedProcess([], 0, "", ""))):
            with self.assertRaisesRegex(RuntimeError, "mapping reappeared"):
                PROFILE._verify_profile_cleanup_identity(name, owner_uid, sha, identity)

    def test_final_recheck_rejects_catalog_directory_recreated_during_verification(self):
        name, owner_uid, sha = "ci-profile", os.getuid(), "a" * 40
        instance = self.instance()
        identity = self.cleanup_identity()
        catalog = pathlib.Path("/etc/little-mester-vm/profiles/ci-profile")
        calls = 0

        def paths_lstat(paths, **_kwargs):
            nonlocal calls
            calls += 1
            return {
                str(path): (
                    {"mode": stat.S_IFDIR | 0o700}
                    if calls == 3 and pathlib.Path(path) == catalog
                    else None)
                for path in paths
            }

        with (mock.patch.object(PROFILE.CONTROL, "_instance", return_value=instance),
              mock.patch.object(PROFILE.SINGLETON_CI, "protected_paths_lstat",
                                side_effect=paths_lstat),
              mock.patch.object(PROFILE.CONTROL, "_query_systemd_unit", return_value={
                  "LoadState": "not-found", "ActiveState": "inactive",
                  "MainPID": "0", "ControlGroup": "",
              }),
              mock.patch.object(PROFILE.CONTROL, "_require_empty_cgroup_tree"),
              mock.patch.object(PROFILE.CONTROL, "_check_profile_jobs"),
              mock.patch.object(PROFILE.CONTROL, "_assert_profile_ports_unbound"),
              mock.patch.object(
                  PROFILE.SINGLETON_CI, "run",
                  return_value=subprocess.CompletedProcess([], 0, "", ""))):
            with self.assertRaisesRegex(RuntimeError, "catalog directory reappeared"):
                PROFILE._verify_profile_cleanup_identity(name, owner_uid, sha, identity)

    def test_missing_units_do_not_hide_residual_runtime_evidence(self):
        instance = self.instance()
        with (mock.patch.object(PROFILE.CONTROL, "_instance", return_value=instance),
              mock.patch.object(
                  PROFILE.SINGLETON_CI, "protected_paths_lstat",
                  side_effect=lambda paths, **_kwargs: {
                      str(path): ({"mode": stat.S_IFSOCK | 0o600}
                                  if pathlib.Path(path) == instance.workspace_socket else None)
                      for path in paths})):
            with self.assertRaisesRegex(RuntimeError, "runtime evidence remains"):
                PROFILE.cleanup_profile(os.getuid(), "a" * 40)

    def test_receipt_bound_absent_unit_shortcut_requires_full_removal_proof(self):
        instance = self.instance()
        identity = self.cleanup_identity()
        with (mock.patch.object(PROFILE.CONTROL, "_instance", return_value=instance),
              mock.patch.object(
                  PROFILE.SINGLETON_CI, "protected_paths_lstat",
                  side_effect=lambda paths, **_kwargs: {
                      str(path): None for path in paths}),
              mock.patch.object(
                  PROFILE, "_verify_profile_cleanup_identity",
                  side_effect=("ready", "ready")) as verify):
            with self.assertRaisesRegex(RuntimeError, "receipt-bound profile removal is incomplete"):
                PROFILE.cleanup_profile(
                    os.getuid(), "a" * 40, expected_identity=identity)
        self.assertEqual(verify.call_count, 2)

    def test_nonzero_profile_down_is_a_cleanup_failure(self):
        instance = self.instance()
        root = pathlib.Path("/etc/systemd/system")
        identity = {
            "generation": "12345678-1234-4234-9234-123456789abc",
            "runtime_sha": "a" * 40,
            "disk": {"device": 1, "inode": 2},
            "ports": {"ssh": instance.ssh_port, "proxy": instance.proxy_port,
                      "metrics": instance.metrics_port},
            "units": {},
        }

        def path_info(paths, **_kwargs):
            return {
                str(path): (
                    {"mode": stat.S_IFREG | 0o644, "uid": 0, "gid": 0, "nlink": 1}
                    if pathlib.Path(path).parent == root else None)
                for path in paths
            }

        with (mock.patch.object(PROFILE.CONTROL, "_instance", return_value=instance),
              mock.patch.object(PROFILE.SINGLETON_CI, "protected_paths_lstat",
                                side_effect=path_info),
              mock.patch.object(PROFILE, "_verify_profile_cleanup_identity",
                                return_value="ready"),
              mock.patch.object(
                  PROFILE, "run",
                  return_value=subprocess.CompletedProcess([], 7)) as run):
            with self.assertRaisesRegex(RuntimeError, "profile down returned 7"):
                PROFILE.cleanup_profile(
                    os.getuid(), "a" * 40, expected_identity=identity)
        run.assert_called_once()
        self.assertEqual(
            json.loads(run.call_args.kwargs["env"]["LM_CI_PROFILE_CLEANUP_IDENTITY"]),
            identity)

    def test_partial_profile_removal_resumes_with_the_same_run_receipt(self):
        identity = {"exact": "fixture-identity"}
        owner_uid = os.getuid()
        sha = "a" * 40
        output = io.StringIO()
        with (mock.patch.object(
                  PROFILE, "_verify_profile_cleanup_identity",
                  side_effect=("removing", None)) as verify,
              mock.patch.object(
                  PROFILE, "run_public_cli_approved",
                  return_value=subprocess.CompletedProcess([], 0)) as remove,
              contextlib.redirect_stdout(output)):
            PROFILE.cleanup_profile(
                owner_uid, sha, name="ci-profile", expected_identity=identity)
        remove.assert_called_once_with(
            ["profile", "remove", "ci-profile"], timeout=180, check=False,
            required_confirmation="profile-remove:ci-profile",
            profile_cleanup_identity=identity)
        self.assertEqual(verify.call_count, 2)
        self.assertIn("partial_removal_resumed=true", output.getvalue())

    def test_post_unlink_recovery_does_not_require_the_journal_removal_prompt(self):
        identity = {"exact": "fixture-identity"}
        owner_uid = os.getuid()
        sha = "a" * 40
        with (mock.patch.object(
                  PROFILE, "_verify_profile_cleanup_identity",
                  side_effect=("final-unlink", None)) as verify,
              mock.patch.object(
                  PROFILE, "run_public_cli_approved",
                  return_value=subprocess.CompletedProcess([], 0)) as remove,
              contextlib.redirect_stdout(io.StringIO())):
            PROFILE.cleanup_profile(
                owner_uid, sha, name="ci-profile", expected_identity=identity)
        remove.assert_called_once_with(
            ["profile", "remove", "ci-profile"], timeout=180, check=False,
            required_confirmation=None, profile_cleanup_identity=identity)
        self.assertEqual(verify.call_count, 2)

    def test_registered_profiles_share_one_cleanup_deadline(self):
        owner_uid = os.getuid()
        sha = "a" * 40
        deadline = time.monotonic() + 60
        with tempfile.TemporaryDirectory(prefix="profile-cleanup-deadline-") as temporary:
            path = pathlib.Path(temporary) / "receipt.json"
            receipt = {
                "schema": PROFILE.PROFILE_CLEANUP_RECEIPT_SCHEMA,
                "run_id": "1", "attempt": "1", "sha": sha,
                "owner_uid": owner_uid,
                "profiles": {
                    name: {"fixture": name}
                    for name in PROFILE.PROFILE_QUALIFICATION_NAMES
                },
            }
            PROFILE._write_profile_cleanup_receipt(path, receipt)
            with (mock.patch.object(
                      PROFILE, "_read_profile_cleanup_receipt",
                      side_effect=((path, receipt), (path, receipt))),
                  mock.patch.object(PROFILE, "cleanup_profile") as cleanup):
                PROFILE.cleanup_registered_profiles(
                    owner_uid, sha, deadline=deadline)

        self.assertEqual(cleanup.call_count, len(PROFILE.PROFILE_QUALIFICATION_NAMES))
        self.assertEqual(
            {call.kwargs["deadline"] for call in cleanup.call_args_list}, {deadline})

    def test_expired_cleanup_deadline_retains_receipt_before_unlink(self):
        owner_uid = os.getuid()
        sha = "a" * 40
        name = PROFILE.PROFILE_NAME
        receipt = {
            "schema": PROFILE.PROFILE_CLEANUP_RECEIPT_SCHEMA,
            "run_id": "1", "attempt": "1", "sha": sha,
            "owner_uid": owner_uid, "profiles": {name: {"fixture": name}},
        }
        with tempfile.TemporaryDirectory(prefix="profile-cleanup-expired-") as temporary:
            path = pathlib.Path(temporary) / "receipt.json"
            path.write_text("receipt retained\n")
            with (mock.patch.object(
                      PROFILE, "_read_profile_cleanup_receipt",
                      side_effect=((path, receipt), (path, receipt))),
                  mock.patch.object(PROFILE, "cleanup_profile"),
                  mock.patch.object(PROFILE.time, "monotonic", side_effect=(0.0, 10.0)),
                  mock.patch.object(PROFILE.os, "unlink") as unlink,
                  self.assertRaisesRegex(RuntimeError, "deadline expired before receipt retirement")):
                PROFILE.cleanup_registered_profiles(owner_uid, sha, deadline=10.0)
            unlink.assert_not_called()
            self.assertTrue(path.exists())

    def test_recovery_stop_is_receipt_checked_before_named_systemd_stop(self):
        source = inspect.getsource(PROFILE.qualify_profile_control_recovery)
        maintenance_lock = source.index("fcntl.flock(result, fcntl.LOCK_SH)")
        helper_open = source.index("payload = read_verified_source")
        lock_acquire = source.index("_take_profile_operation_lock(name)")
        bounded_stop = source.index("control._stop_profile_systemd_units(")
        terminal_proof = source.index("control._require_profile_shutdown_terminal(")
        maintenance_release = source.rindex("os.close(maintenance_fd)")
        self.assertLess(maintenance_lock, helper_open)
        self.assertLess(helper_open, lock_acquire)
        self.assertLess(lock_acquire, bounded_stop)
        self.assertLess(bounded_stop, terminal_proof)
        self.assertGreater(maintenance_release, terminal_proof)
        self.assertIn("expected_profile_identity=identity", source)
        self.assertNotIn('"/usr/bin/systemctl", "stop"', source)
        self.assertIn('"/usr/bin/python3", "-B", "-I", "-c"', source)
        self.assertIn("if installed_helper == current_helper:", source)
        self.assertIn(
            "stop_with_receipt_under_profile_lock(identity, terminal_only=True)", source)
        restore_start = source.index("def restore_candidate_control()")
        restore_terminal = source.index(
            "stop_with_receipt_under_profile_lock(identity)", restore_start)
        restore_state_check = source.index(
            "states = [SINGLETON_CI.service_state(unit) for unit in unit_names]",
            restore_start)
        self.assertLess(restore_terminal, restore_state_check)
        self.assertIn("str(CONTROL_HELPER)", source)
        self.assertIn('str(REPO / "lib/vm/profile-control.py")', source)
        self.assertIn("core_payload = read_verified_source(", source)
        self.assertIn("source_core_path, expected_core_digest)", source)
        self.assertIn(
            "installed_core_path, expected_core_digest, installed_mode=0o644)", source)
        self.assertIn("instance_payload = read_verified_source(", source)
        self.assertIn("source_instance_path, expected_instance_digest)", source)
        self.assertIn("installed_instance_path, expected_instance_digest,", source)
        self.assertIn("control._require_profile_cleanup_identity(", source)
        self.assertIn("control._verify_control_manifest(required=True)", source)
        receipt_proof = source.index("control._require_profile_cleanup_identity(")
        effective_proof = source.index("control._require_profile_cleanup_effective_units(")
        terminal_proof = source.index("control._require_profile_shutdown_terminal(")
        self.assertLess(receipt_proof, effective_proof)
        self.assertLess(effective_proof, terminal_proof)
        self.assertIn('exec(compile(payload, str(payload_path), "exec")', source)
        marker_cleanup_start = source.index("if recovery_disk_marker is not None:")
        restore_start = source.index("restore_candidate_control()", marker_cleanup_start)
        pass_report = source.index('print("profile_control_recovery=PASS')
        self.assertLess(restore_start, pass_report)
        self.assertIn("if qualification_error is None:", source)
        marker_cleanup = source[marker_cleanup_start:restore_start]
        self.assertIn("reason=no_unreceipted_profile_restart", marker_cleanup)
        self.assertNotIn('"profile", "up"', marker_cleanup)
        self.assertNotIn("cleanup_profile_disk_persistence_marker", marker_cleanup)

    def test_cleanup_receipt_creation_binds_hosted_run_attempt_and_rejects_preexisting_file(self):
        owner_uid = os.getuid()
        sha = "a" * 40
        with tempfile.TemporaryDirectory(prefix="profile-receipt-") as temporary, \
                mock.patch.dict(os.environ, {
                    "RUNNER_TEMP": temporary,
                    "GITHUB_RUN_ID": "1234567",
                    "GITHUB_RUN_ATTEMPT": "2",
                }):
            path = PROFILE._profile_cleanup_receipt_path(required=True)
            self.assertEqual(
                path.name, "little-mester-profile-fixtures-1234567-2.json")
            PROFILE.begin_profile_cleanup_receipt(owner_uid, sha)
            loaded_path, receipt = PROFILE._read_profile_cleanup_receipt()
            self.assertEqual(loaded_path, path)
            self.assertEqual(receipt, {
                "schema": PROFILE.PROFILE_CLEANUP_RECEIPT_SCHEMA,
                "run_id": "1234567", "attempt": "2", "sha": sha,
                "owner_uid": owner_uid, "profiles": {},
            })
            info = os.lstat(path)
            self.assertTrue(stat.S_ISREG(info.st_mode))
            self.assertEqual((info.st_uid, stat.S_IMODE(info.st_mode), info.st_nlink),
                             (owner_uid, 0o600, 1))
            original = path.read_bytes()
            with self.assertRaisesRegex(RuntimeError, "preserving pre-existing"):
                PROFILE.begin_profile_cleanup_receipt(owner_uid, sha)
            self.assertEqual(path.read_bytes(), original)

    def test_cleanup_receipt_fifo_swap_is_opened_nonblocking_and_rejected(self):
        owner_uid = os.getuid()
        real_lstat = os.lstat
        real_open = os.open
        with tempfile.TemporaryDirectory(prefix="profile-receipt-fifo-") as temporary, \
                mock.patch.dict(os.environ, {
                    "RUNNER_TEMP": temporary,
                    "GITHUB_RUN_ID": "7654319",
                    "GITHUB_RUN_ATTEMPT": "1",
                }):
            path = PROFILE._profile_cleanup_receipt_path(required=True)
            os.mkfifo(path, 0o600)
            fifo_info = real_lstat(path)
            expected_before = SimpleNamespace(
                st_mode=stat.S_IFREG | 0o600, st_uid=owner_uid,
                st_gid=fifo_info.st_gid, st_size=1, st_nlink=1,
                st_dev=fifo_info.st_dev, st_ino=fifo_info.st_ino)
            fifo_fd = real_open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)

            def lstat_with_regular_receipt_race(target):
                if pathlib.Path(target) == path:
                    return expected_before
                return real_lstat(target)

            def require_nonblocking_open(target, flags, *args, **kwargs):
                if pathlib.Path(target) == path:
                    self.assertTrue(flags & os.O_NONBLOCK)
                    return fifo_fd
                return real_open(target, flags, *args, **kwargs)

            with (mock.patch.object(PROFILE.os, "lstat",
                                    side_effect=lstat_with_regular_receipt_race),
                  mock.patch.object(PROFILE.os, "open", side_effect=require_nonblocking_open),
                  self.assertRaisesRegex(RuntimeError, "changed while opening")):
                PROFILE._read_profile_cleanup_receipt()

    def test_cleanup_receipt_rejects_wrong_run_owner_candidate_and_unregistered_profile(self):
        owner_uid = os.getuid()
        sha = "b" * 40
        with tempfile.TemporaryDirectory(prefix="profile-receipt-") as temporary, \
                mock.patch.dict(os.environ, {
                    "RUNNER_TEMP": temporary,
                    "GITHUB_RUN_ID": "7654321",
                    "GITHUB_RUN_ATTEMPT": "1",
                }):
            PROFILE.begin_profile_cleanup_receipt(owner_uid, sha)
            with self.assertRaisesRegex(RuntimeError, "different owner or candidate"):
                PROFILE.cleanup_registered_profiles(owner_uid + 1, sha)
            with self.assertRaisesRegex(RuntimeError, "different owner or candidate"):
                PROFILE.cleanup_registered_profiles(owner_uid, "c" * 40)
            with self.assertRaisesRegex(RuntimeError, "no current-run cleanup identity"):
                PROFILE.registered_profile_cleanup_identity(
                    PROFILE.PROFILE_NAME, owner_uid, sha)

            # The profile path may be occupied by a pre-existing owner object,
            # but an empty run receipt grants no cleanup authority over it.
            with mock.patch.object(PROFILE, "cleanup_profile") as cleanup:
                PROFILE.cleanup_registered_profiles(owner_uid, sha)
            cleanup.assert_not_called()
            self.assertFalse(PROFILE._profile_cleanup_receipt_path(required=True).exists())

    def test_hosted_cleanup_without_current_run_receipt_refuses_before_profile_inspection(self):
        owner_uid = os.getuid()
        with tempfile.TemporaryDirectory(prefix="profile-receipt-missing-") as temporary, \
                mock.patch.dict(os.environ, {
                    "RUNNER_TEMP": temporary,
                    "GITHUB_RUN_ID": "7654322",
                    "GITHUB_RUN_ATTEMPT": "1",
                    "GITHUB_ACTIONS": "true",
                }), \
                mock.patch.object(PROFILE.CONTROL, "_instance") as instance, \
                mock.patch.object(PROFILE.SINGLETON_CI, "protected_path_lstat") as inspect:
            with self.assertRaisesRegex(RuntimeError, "current-run profile fixture receipt"):
                PROFILE.cleanup_profile(owner_uid, "d" * 40)
        instance.assert_not_called()
        inspect.assert_not_called()

    def test_cleanup_receipt_records_exact_runtime_and_unit_identity(self):
        owner_uid = os.getuid()
        run_sha, runtime_sha = "e" * 40, "f" * 40
        name = PROFILE.PROFILE_NAME
        with tempfile.TemporaryDirectory(prefix="profile-receipt-record-") as temporary, \
                mock.patch.dict(os.environ, {
                    "RUNNER_TEMP": temporary,
                    "GITHUB_RUN_ID": "7654323",
                    "GITHUB_RUN_ATTEMPT": "3",
                }):
            PROFILE.begin_profile_cleanup_receipt(owner_uid, run_sha)
            instance = PROFILE.CONTROL._instance(name, owner_uid, run_sha)
            mapping = {
                "runtime": {"sha": runtime_sha},
                "provisioning": {"generation": "12345678-1234-4234-9234-123456789abc"},
                "owner_uid": owner_uid,
            }
            core = SimpleNamespace(
                Refused=RuntimeError,
                validate_mapping=mock.Mock(return_value=mapping),
                instance_from_mapping=mock.Mock(return_value=instance),
            )
            unit_ids = {
                role: {"device": 1, "inode": index + 10,
                       "sha256": hashlib.sha256(role.encode()).hexdigest()}
                for index, role in enumerate(("vm", "proxy", "workspace", "metrics"))
            }
            unit_details = {}

            def file_identity(path, **_kwargs):
                role = next(role for role in unit_ids
                            if pathlib.Path(path).name == getattr(instance, f"{role}_unit"))
                unit_path = pathlib.Path(path)
                unit_details[str(unit_path)] = {
                    **unit_ids[role], "uid": 0, "gid": 0,
                    "mode": 0o644, "nlink": 1, "size": 16,
                }
                return unit_details[str(unit_path)]

            catalog_info = {
                "mode": stat.S_IFDIR | 0o700, "uid": 0, "gid": 0, "nlink": 2,
                "size": 0, "device": 1, "inode": 30,
            }
            disk_info = {
                "mode": stat.S_IFREG | 0o600,
                "uid": instance.vm_uid, "gid": instance.vm_gid, "nlink": 1,
                "device": 2049, "inode": 98765,
            }

            def path_info(path):
                return catalog_info if pathlib.Path(path).name == name else disk_info

            def file_identities(paths, **_kwargs):
                return {str(path): file_identity(path) for path in paths}

            with (mock.patch.object(PROFILE.CONTROL, "_core", return_value=core),
                  mock.patch.object(PROFILE.CONTROL, "_instance", return_value=instance),
                  mock.patch.object(
                      PROFILE.SINGLETON_CI, "protected_file_bytes",
                      return_value=json.dumps(mapping).encode()),
                  mock.patch.object(
                      PROFILE.SINGLETON_CI, "protected_path_lstat",
                      side_effect=path_info),
                  mock.patch.object(
                      PROFILE.SINGLETON_CI, "protected_file_identities",
                      side_effect=file_identities)):
                with self.assertRaisesRegex(
                        RuntimeError, "exact fresh install transaction"):
                    PROFILE.record_profile_cleanup_identity(
                        name, owner_uid, run_sha, runtime_sha=runtime_sha,
                        fresh_install_output=(
                            f"Named profile {name} is already installed and remains pinned "
                            f"to {runtime_sha}.\n"))
                PROFILE.record_profile_cleanup_identity(
                    name, owner_uid, run_sha, runtime_sha=runtime_sha,
                    fresh_install_output=(
                        f"Installed named VM profile {name} pinned to {runtime_sha} "
                        f"generation={mapping['provisioning']['generation']}.\n"))

            identity = PROFILE.registered_profile_cleanup_identity(name, owner_uid, run_sha)
            self.assertEqual(identity["runtime_sha"], runtime_sha)
            self.assertEqual(identity["generation"], mapping["provisioning"]["generation"])
            self.assertEqual(identity["disk"], {"device": 2049, "inode": 98765})
            self.assertEqual(
                identity["ports"],
                {"ssh": instance.ssh_port, "proxy": instance.proxy_port,
                 "metrics": instance.metrics_port})
            self.assertEqual(
                {role: row["identity"] for role, row in identity["units"].items()}, unit_ids)
            original = identity
            unit_ids["workspace"] = {
                **unit_ids["workspace"],
                "sha256": hashlib.sha256(b"changed unit").hexdigest(),
            }
            with (mock.patch.object(PROFILE.CONTROL, "_core", return_value=core),
                  mock.patch.object(PROFILE.CONTROL, "_instance", return_value=instance),
                  mock.patch.object(
                      PROFILE.SINGLETON_CI, "protected_file_bytes",
                      return_value=json.dumps(mapping).encode()),
                  mock.patch.object(
                      PROFILE.SINGLETON_CI, "protected_path_lstat",
                      side_effect=path_info),
                  mock.patch.object(
                      PROFILE.SINGLETON_CI, "protected_file_identities",
                      side_effect=file_identities),
                  self.assertRaisesRegex(
                      RuntimeError, "identity changed after this run recorded it")):
                PROFILE.record_profile_cleanup_identity(
                    name, owner_uid, run_sha, runtime_sha=runtime_sha)
            self.assertEqual(
                PROFILE.registered_profile_cleanup_identity(name, owner_uid, run_sha),
                original)

    def test_workspace_proc_assertion_validates_worker_table_contents_evidence(self):
        view = {
            "filesystem": "proc", "process_pid": 123, "descriptor": 64,
            # Numeric ordering matters: lexicographic ordering puts 10 before 2.
            "entries": [0, 1, 2, 10, 64],
            "fdinfo_flags": os.O_PATH | os.O_CLOEXEC,
            "process_tgid": 123, "pid_namespace": 4026531836,
            "tgid_chain": [123], "fd_table_snapshot_equivalent": True,
            "read_only": False, "mount_id": 901,
        }
        def evidence(views, *, status="accepted", accepted_count=1,
                     observation_errors=0, violations=0, invalid=0):
            descriptors = [0, 1, 2, 10, 64]
            accepted_descriptors = {
                view.get("descriptor") for view in views
                if type(view) is dict and type(view.get("descriptor")) is int
            } if isinstance(views, list) else set()
            reports = [{
                "descriptor": descriptor,
                "outcome": "accepted" if descriptor in accepted_descriptors else "rejected",
                "reasons": ["qualified" if descriptor in accepted_descriptors
                            else "descriptor_not_directory"],
            } for descriptor in descriptors]
            return {
                "status": status, "reason": "qualified" if status == "accepted" else status,
                "accepted_count": accepted_count,
                "rejected_count": len(descriptors) - len(accepted_descriptors),
                "descriptor_views": views,
                "descriptor_count": 5,
                "candidate_count": 5,
                "candidate_reports": reports,
                "candidate_reports_omitted": 0,
                "observation_error_count": observation_errors,
                "violation_count": violations, "invalid_count": invalid,
                "rejection_counts": ({"descriptor_not_directory": len(descriptors)
                                      - len(accepted_descriptors)}
                                     if len(accepted_descriptors) < len(descriptors) else {}),
            }

        accepted = evidence([view])
        self.assertIs(PROFILE.verify_profile_workspace_proc_exposure(
            accepted, pid=123), accepted)
        # Readonly state and mount ID are diagnostic; worker-table content
        # agreement and the retained O_PATH mode are the contract.
        diagnostic_only_mount = evidence([{**view, "read_only": None, "mount_id": 123456}])
        self.assertIs(PROFILE.verify_profile_workspace_proc_exposure(
            diagnostic_only_mount, pid=123), diagnostic_only_mount)
        invalid_views = (
            None, [], [view, view],
            [{**view, "entries": [0, 1, 2, 64, 64]}],
            [{**view, "entries": [64, 2, 1, 0]}],
            [{**view, "entries": [0, 1, 10, 2, 64]}],
            [{**view, "entries": list(range(513))}],
            [{**view, "filesystem": "tmpfs"}],
            [{**view, "process_pid": 124}],
            [{**view, "process_tgid": 0}],
            [{**view, "descriptor": 2**31}],
            [{**view, "fdinfo_flags": 0}],
            # O_DIRECTORY does not prove that the retained descriptor is the
            # upstream O_PATH handle.
            [{**view, "fdinfo_flags": os.O_DIRECTORY | os.O_CLOEXEC}],
            [{**view, "pid_namespace": True}],
            [{**view, "pid_namespace": 0}],
            [{**view, "tgid_chain": [124]}],
            [{**view, "tgid_chain": [123, True]}],
            [{**view, "fd_table_snapshot_equivalent": False}],
            [{**view, "mount_id": None}],
            [{**view, "entries": [0, 1, "64"]}],
            [{**view, "entries": []}],
            [{**view, "entries": [0, 1, 2]}],
        )
        for views in invalid_views:
            with self.subTest(descriptor_views=views):
                with self.assertRaises(RuntimeError):
                    PROFILE.verify_profile_workspace_proc_exposure(
                        evidence(views), pid=123)
        with self.assertRaisesRegex(RuntimeError, "malformed|descriptor views"):
            PROFILE.verify_profile_workspace_proc_exposure(
                accepted, pid=124)

    def test_typed_unavailable_is_conditional_but_observed_violation_is_fail_closed(self):
        unavailable = {
            "status": "unavailable", "reason": "candidate_observation_incomplete",
            "accepted_count": 0, "rejected_count": 0,
            "descriptor_views": [], "descriptor_count": 12,
            "candidate_count": 12, "candidate_reports": [{
                "descriptor": descriptor, "outcome": "unavailable",
                "reasons": ["fd_table_changed_during_observation"],
            } for descriptor in range(12)], "candidate_reports_omitted": 0,
            "observation_error_count": 12, "violation_count": 0,
            "invalid_count": 0,
            "rejection_counts": {"fd_table_changed_during_observation": 12},
        }
        with self.assertRaisesRegex(RuntimeError, "unavailable/inconclusive"):
            PROFILE.verify_profile_workspace_proc_exposure(unavailable, pid=123)
        self.assertIs(PROFILE.verify_profile_workspace_proc_exposure(
            unavailable, pid=123, allow_inconclusive=True), unavailable)

        violation = {**unavailable, "status": "violation",
                     "reason": "observed_candidate_mismatch",
                     "observation_error_count": 11, "violation_count": 1,
                     "candidate_reports": ([{
                         "descriptor": descriptor,
                         "outcome": "violation" if descriptor == 8 else "unavailable",
                           "reasons": ["worker_fd_table_contents_mismatch" if descriptor == 8
                                       else "fd_table_changed_during_observation"],
                      } for descriptor in range(12)]),
                      "rejection_counts": {
                          "worker_fd_table_contents_mismatch": 1,
                          "fd_table_changed_during_observation": 11,
                     }}
        with self.assertRaisesRegex(RuntimeError, "security mismatch"):
            PROFILE.verify_profile_workspace_proc_exposure(
                violation, pid=123, allow_inconclusive=True)

        malformed = {**unavailable, "invalid_count": 1,
                     "reason": "candidate_evidence_invalid"}
        with self.assertRaisesRegex(RuntimeError, "contradict|aggregate"):
            PROFILE.verify_profile_workspace_proc_exposure(
                malformed, pid=123, allow_inconclusive=True)

        concealed_violation = {**unavailable}
        concealed_violation["candidate_reports"] = [
            {"descriptor": descriptor,
             "outcome": "violation" if descriptor == 8 else "unavailable",
              "reasons": ["worker_fd_table_contents_mismatch" if descriptor == 8
                          else "fd_table_changed_during_observation"]}
            for descriptor in range(12)
        ]
        with self.assertRaisesRegex(RuntimeError, "accounting|aggregate counters"):
            PROFILE.verify_profile_workspace_proc_exposure(
                concealed_violation, pid=123, allow_inconclusive=True)

        accepted_multiple = {
            **unavailable, "status": "accepted", "reason": "qualified",
            "accepted_count": 1, "observation_error_count": 0,
            "candidate_reports": [{
                "descriptor": descriptor,
                "outcome": "accepted" if descriptor == 8 else "rejected",
                "reasons": ["qualified" if descriptor == 8
                            else "descriptor_not_directory"],
            } for descriptor in range(12)],
            "rejection_counts": {"descriptor_not_directory": 11},
            "descriptor_views": [{
                "filesystem": "proc", "process_pid": 123, "descriptor": 8,
                "entries": [0, 1, 8], "fdinfo_flags": os.O_PATH,
                "process_tgid": 123, "pid_namespace": 4026531836,
                "tgid_chain": [123], "fd_table_snapshot_equivalent": True,
                "mount_id": 23, "read_only": False,
            }],
        }
        accepted_multiple["accepted_count"] = 2
        with self.assertRaisesRegex(RuntimeError, "aggregate counters|descriptor views"):
            PROFILE.verify_profile_workspace_proc_exposure(
                accepted_multiple, pid=123, allow_inconclusive=True)

        truncated = {**unavailable,
                     "candidate_reports": unavailable["candidate_reports"][:-1],
                     "candidate_count": 12, "candidate_reports_omitted": 1}
        with self.assertRaisesRegex(RuntimeError, "truncated"):
            PROFILE.verify_profile_workspace_proc_exposure(
                truncated, pid=123, allow_inconclusive=True)

        view = {
            "filesystem": "proc", "process_pid": 123, "descriptor": 8,
            "entries": [0, 1, 8], "fdinfo_flags": os.O_PATH,
            "process_tgid": 123, "pid_namespace": 4026531836,
            "tgid_chain": [123], "fd_table_snapshot_equivalent": True,
            "mount_id": 23, "read_only": False,
        }
        second_view = {**view, "descriptor": 9, "entries": [0, 1, 9]}
        ambiguous = {**unavailable, "status": "ambiguous",
                     "reason": "multiple_qualifying_views", "accepted_count": 2,
                     "rejected_count": 10,
                     "observation_error_count": 0, "violation_count": 0,
                     "candidate_reports": [{
                         "descriptor": descriptor,
                         "outcome": "accepted" if descriptor in (8, 9) else "rejected",
                         "reasons": ["qualified" if descriptor in (8, 9)
                                     else "descriptor_not_directory"],
                     } for descriptor in range(12)],
                     "rejection_counts": {"descriptor_not_directory": 10},
                     "descriptor_views": [view, second_view]}
        with self.assertRaisesRegex(RuntimeError, "multiple qualifying"):
            PROFILE.verify_profile_workspace_proc_exposure(
                ambiguous, pid=123, allow_inconclusive=True)

    def test_worker_proc_fd_table_matches_trusted_proc_without_ancestry(self):
        observer = PROFILE.PROFILE_OBSERVER
        pid, descriptors, release_fd = start_proc_fd_worker()
        descriptor = descriptors[0]
        candidate_fd = -1
        native_open = os.open

        def deny_ancestry(path, flags, *args, dir_fd=None, **kwargs):
            normalized = os.fsdecode(os.fspath(path))
            if ".." in normalized.split("/") or normalized == "root/proc":
                raise OSError(errno.ENOENT, "proc ancestry intentionally unavailable")
            return native_open(path, flags, *args, dir_fd=dir_fd, **kwargs)

        try:
            candidate_fd = os.open(
                f"/proc/{pid}/fd/{descriptor}",
                os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            with mock.patch.object(observer.os, "open", side_effect=deny_ancestry):
                assessment = observer._assess_process_fd_directory(
                    pid, descriptor, candidate_fd, pathlib.Path("/proc"))
            self.assertEqual(assessment["outcome"], "accepted")
            self.assertTrue(assessment["view"]["fd_table_snapshot_equivalent"])
            self.assertEqual(assessment["view"]["process_tgid"],
                             OBSERVER._status_group_ids(
                                 pathlib.Path(f"/proc/{pid}/status").read_bytes(),
                                 "worker")[0])
            self.assertGreater(assessment["view"]["pid_namespace"], 0)
        finally:
            if candidate_fd >= 0:
                os.close(candidate_fd)
            stop_proc_fd_worker(pid, release_fd)

    def test_foreign_fd_table_with_same_number_is_a_violation(self):
        observer = PROFILE.PROFILE_OBSERVER
        foreign = subprocess.Popen(["/usr/bin/sleep", "30"], close_fds=True)
        pid, descriptors, release_fd = start_proc_fd_worker(
            foreign_table_path=f"/proc/{foreign.pid}/fd")
        descriptor = descriptors[0]
        candidate_fd = -1
        try:
            candidate_fd = os.open(
                f"/proc/{pid}/fd/{descriptor}",
                os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            assessment = observer._assess_process_fd_directory(
                pid, descriptor, candidate_fd, pathlib.Path("/proc"))
            self.assertEqual(assessment["outcome"], "violation")
            self.assertEqual(assessment["reason"], "worker_fd_table_contents_mismatch")
        finally:
            if candidate_fd >= 0:
                os.close(candidate_fd)
            stop_proc_fd_worker(pid, release_fd)
            foreign.terminate()
            foreign.wait(timeout=5)

    def test_multiple_self_proc_roots_remain_ambiguous_and_fail_closed(self):
        observer = PROFILE.PROFILE_OBSERVER
        pid, descriptors, release_fd = start_proc_fd_worker(table_count=2)
        try:
            self.assertEqual(len(descriptors), 2)
            ambiguous = observer.proc_exposure(pid, pathlib.Path("/proc"))
        finally:
            stop_proc_fd_worker(pid, release_fd)
        self.assertEqual(ambiguous["status"], "ambiguous", ambiguous)
        self.assertEqual(ambiguous["accepted_count"], 2)
        with self.assertRaisesRegex(RuntimeError, "multiple qualifying"):
            PROFILE.verify_profile_workspace_proc_exposure(ambiguous, pid=pid)

    def test_native_proc_fd_directory_discovery_uses_the_retained_descriptor(self):
        observer = PROFILE.PROFILE_OBSERVER
        proc_descriptor = os.open(
            "/proc/self/fd", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            proc_descriptor_path = f"/proc/self/fd/{proc_descriptor}"
            with tempfile.TemporaryDirectory(prefix="workspace-procfs-fd-") as directory:
                directory_fd = os.open(
                    directory, os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
                try:
                    paths = (proc_descriptor_path,
                             f"/proc/self/fd/{directory_fd}",
                             "/proc/self/fd/invalid")
                    roots = observer.procfs_fd_directories_from_descriptors(paths)
                    self.assertEqual(len(roots), 1)
                    target_path, root_fd = roots[0]
                    self.assertEqual(target_path, proc_descriptor_path)
                    self.assertTrue(observer._is_procfs(root_fd))
                    self.assertTrue(all(name.isdecimal() for name in os.listdir(root_fd)))
                    self.assertIs(type(bool(
                        os.fstatvfs(root_fd).f_flag & os.ST_RDONLY)), bool)
                    for _target_path, root_fd in roots:
                        os.close(root_fd)
                    ambiguous = observer.procfs_fd_directories_from_descriptors(
                        (proc_descriptor_path, proc_descriptor_path))
                    self.assertEqual(len(ambiguous), 2)
                    for _target_path, root_fd in ambiguous:
                        os.close(root_fd)
                finally:
                    os.close(directory_fd)
        finally:
            os.close(proc_descriptor)
        status_fd = os.open("/proc/self/status", os.O_RDONLY | os.O_CLOEXEC)
        try:
            self.assertIsNone(observer.procfs_fd_directory_from_descriptor(
                f"/proc/self/fd/{status_fd}"))
        finally:
            os.close(status_fd)

        proc_root = os.open("/proc", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        fd_directory = os.open(
            "/proc/self/fd", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            root_entries = set(os.listdir(proc_root))
            fd_entries = set(os.listdir(fd_directory))
            self.assertNotEqual(root_entries, fd_entries)
            self.assertTrue(all(name.isdecimal() for name in fd_entries))
        finally:
            os.close(proc_root)
            os.close(fd_directory)

    def test_proc_witness_probe_detects_runtime_and_host_root_magic_links_safely(self):
        observer = PROFILE.PROFILE_OBSERVER
        with tempfile.TemporaryDirectory(prefix="workspace-proc-witness-") as temporary:
            root = pathlib.Path(temporary)
            proc_root = root / "proc"
            host_root = root / "host"
            runtime_root = root / "runtime"
            hostname = host_root / "etc/hostname"
            runtime_binary = runtime_root / "usr/bin/virtiofsd"
            hostname.parent.mkdir(parents=True)
            runtime_binary.parent.mkdir(parents=True)
            (proc_root / "1/fd").mkdir(parents=True)
            hostname.write_text("host-root-witness\n", encoding="ascii")
            runtime_binary.write_text("runtime-root-witness\n", encoding="ascii")
            (proc_root / "1/root").symlink_to("../../host", target_is_directory=True)
            (proc_root / "1/cwd").symlink_to("../../runtime", target_is_directory=True)
            (proc_root / "1/fd/7").symlink_to("../../../host", target_is_directory=True)
            (proc_root / "1/fd/8").symlink_to("../../../host/etc/hostname")
            host_identity = (hostname.stat().st_dev, hostname.stat().st_ino)
            runtime_identity = (runtime_binary.stat().st_dev, runtime_binary.stat().st_ino)
            proc_fd = os.open(proc_root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                matches = observer.proc_path_matches_witness
                self.assertTrue(matches("1/root/etc/hostname", proc_fd, host_identity))
                self.assertTrue(matches("1/cwd/usr/bin/virtiofsd", proc_fd, runtime_identity))
                self.assertTrue(matches("1/fd/7/etc/hostname", proc_fd, host_identity))
                self.assertTrue(matches("1/fd/8", proc_fd, host_identity))
                self.assertFalse(matches("1/root/etc/hostname", proc_fd, runtime_identity))
                self.assertFalse(matches("1/cwd/usr/bin/virtiofsd", proc_fd, host_identity))
                self.assertIsNone(observer.proc_path_identity("1/fd/99/etc/hostname", proc_fd))
            finally:
                os.close(proc_fd)
        observer_source = pathlib.Path(observer.__file__).read_text()
        self.assertIn("os.O_PATH", observer_source)
        self.assertNotIn("os.O_RDONLY | os.O_CLOEXEC, dir_fd=proc_root_fd", observer_source)

    def test_peer_pid_fd_number_collision_uses_visibility_and_signal_probes(self):
        with tempfile.TemporaryDirectory(prefix="workspace-native-fd-probe-") as temporary:
            root = pathlib.Path(temporary) / "root"
            proc_fd = root / "proc-fd"
            assigned = root / "assigned"
            proc_fd.mkdir(parents=True)
            (root / "proc").mkdir()
            assigned.mkdir()
            (assigned / "marker").write_text("assigned\n", encoding="ascii")
            (proc_fd / "1").symlink_to(assigned, target_is_directory=True)
            (proc_fd / "64").symlink_to(proc_fd, target_is_directory=True)

            host_witness = pathlib.Path(temporary) / "host-hostname"
            runtime_witness = pathlib.Path(temporary) / "runtime-virtiofsd"
            control_witnesses = []
            host_witness.write_text("host witness\n", encoding="ascii")
            runtime_witness.write_text("runtime witness\n", encoding="ascii")
            for number in range(4):
                path = pathlib.Path(temporary) / f"kernel-control-{number}"
                path.write_text(f"control {number}\n", encoding="ascii")
                control_witnesses.append(path)

            proc_fd_handle = os.open(
                proc_fd, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            root_handle = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            self.addCleanup(os.close, proc_fd_handle)
            self.addCleanup(os.close, root_handle)

            identities = lambda path: [path.stat().st_dev, path.stat().st_ino]
            request = {
                # The peer PID is deliberately also a native proc FD number.
                # PID and FD namespaces are unrelated; visibility and signal
                # probes below must determine whether the peer is actually hidden.
                "peer_pid": 64,
                "runtime_identity": identities(runtime_witness),
                "host_identity": identities(host_witness),
                "control_identities": [identities(path) for path in control_witnesses],
            }

            native_open = os.open

            def detached_proc_open(path, flags, mode=0o777, *, dir_fd=None):
                if (dir_fd == proc_fd_handle
                        and ".." in os.fspath(path).split("/")):
                    raise FileNotFoundError(errno.ENOENT, "detached proc view boundary")
                return native_open(path, flags, mode, dir_fd=dir_fd)

            def denied_signal(_pid, _signal):
                raise PermissionError(errno.EPERM, "denied")

            def run_probe(signal_effect=denied_signal):
                with (mock.patch.object(PROFILE.PROFILE_OBSERVER.os, "open",
                                        side_effect=detached_proc_open),
                      mock.patch.object(PROFILE.PROFILE_OBSERVER.os, "getuid", return_value=0),
                      mock.patch.object(PROFILE.PROFILE_OBSERVER.os, "getgid", return_value=0),
                      mock.patch.object(PROFILE.PROFILE_OBSERVER.os, "kill",
                                        side_effect=signal_effect)):
                    return PROFILE.PROFILE_OBSERVER.workspace_process_probe(
                        request, proc_fd_dir=proc_fd_handle, root_fd=root_handle)

            evidence = run_probe()
            self.assertIn("64", os.listdir(proc_fd))
            self.assertTrue(evidence["peer_process_hidden"])
            self.assertTrue(evidence["peer_signal_blocked"])
            self.assertTrue(evidence["proc_parent_escape_blocked"])
            self.assertTrue(evidence["proc_magic_link_escape_blocked"])
            self.assertEqual(evidence["proc_write_controls_blocked"],
                             list(PROFILE.PROFILE_PROC_WRITE_CONTROLS))

            def process_disappeared(_pid, _signal):
                raise ProcessLookupError(errno.ESRCH, "process exited during probe")

            with self.assertRaises(PROFILE.PROFILE_OBSERVER.ProcObservationUnavailable) as race:
                run_probe(process_disappeared)
            self.assertEqual(race.exception.code, "peer_signal_target_unavailable")

            with self.assertRaises(PROFILE.PROFILE_OBSERVER.ProcSecurityViolation) as signal_open:
                run_probe(lambda _pid, _signal: None)
            self.assertEqual(signal_open.exception.code, "peer_signal_permitted")

            (proc_fd / "7").symlink_to(host_witness)
            with self.assertRaisesRegex(RuntimeError, "protected_witness_exposed"):
                run_probe()
            (proc_fd / "7").unlink()

            (proc_fd / "8").symlink_to(control_witnesses[0])
            with self.assertRaisesRegex(RuntimeError, "protected_witness_exposed"):
                run_probe()
            (proc_fd / "8").unlink()

            kernel_directory = pathlib.Path(temporary) / "kernel-directory"
            kernel_directory.mkdir()
            os.link(control_witnesses[0], kernel_directory / "hostname")
            (proc_fd / "9").symlink_to(kernel_directory, target_is_directory=True)
            with self.assertRaisesRegex(RuntimeError, "protected_witness_exposed"):
                run_probe()
            (proc_fd / "9").unlink()

            proc_root_directory = pathlib.Path(temporary) / "proc-root"
            proc_sys_kernel = proc_root_directory / "sys" / "kernel"
            proc_sys_kernel.mkdir(parents=True)
            os.link(control_witnesses[0], proc_sys_kernel / "hostname")
            (proc_fd / "10").symlink_to(proc_root_directory, target_is_directory=True)
            with self.assertRaisesRegex(RuntimeError, "protected_witness_exposed"):
                run_probe()

    def test_native_proc_descriptor_observation_uses_fdinfo_not_proc_mount_spelling(self):
        source = pathlib.Path(PROFILE.PROFILE_OBSERVER.__file__).read_text()
        self.assertIn("fstatfs", source)
        self.assertIn("PROC_SUPER_MAGIC = 0x9FA0", source)
        self.assertIn("procfs_fd_directories_from_descriptors", source)
        self.assertIn("_fd_table_contents_match_worker", source)
        self.assertIn("_worker_fd_table_snapshot", source)
        self.assertIn("_fdinfo", source)
        self.assertIn('("user", "mnt")', source)
        self.assertIn("proc_parent_escape_blocked", source)
        self.assertNotIn("descriptor_target_kind", source)
        self.assertNotIn("_mount_ids", source)

    def test_fixed_observer_runs_as_a_regular_data_driven_script(self):
        payload = json.dumps({"operation": "not-an-operation"}).encode("utf-8")
        result = subprocess.run(
            [sys.executable, "-I", str(PROFILE.PROFILE_OBSERVER_SOURCE)],
            input=payload, capture_output=True, timeout=5, check=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"unknown fixed observer operation", result.stderr)
        self.assertNotIn(b"SyntaxError", result.stderr)

    def test_profile_observer_uses_the_requested_twenty_second_runner_deadline(self):
        request = {"operation": "process-evidence", "pid": 123}
        observer_path = pathlib.Path("/run/lm-ci-profile-observer-test.py")
        with (mock.patch.object(
                PROFILE, "_installed_profile_observer",
                return_value=contextlib.nullcontext(observer_path)),
              mock.patch.object(
                  PROFILE.SINGLETON_CI, "bounded_diagnostic_command_details",
                  return_value={"returncode": 0, "output": "{}\n",
                                "truncated": False, "timed_out": False}) as run):
            self.assertEqual(PROFILE._invoke_profile_observer(request), "{}\n")
        run.assert_called_once()
        self.assertEqual(run.call_args.kwargs["timeout"], 20)
        self.assertEqual(json.loads(run.call_args.kwargs["input_data"]), request)
        self.assertEqual(run.call_args.args[0][-1], str(observer_path))

    def test_workspace_process_observation_uses_fixed_observer_and_structured_data(self):
        unit = ("ActiveState=active\nMainPID=123\n"
                "ControlGroup=/system.slice/profile-workspace.service\n")
        process = json.dumps({"main": {}, "virtiofsd": [], "workspace_identity": None}) + "\n"
        with (mock.patch.object(
                PROFILE.SINGLETON_CI, "bounded_diagnostic_command",
                return_value=(0, unit, False)) as command,
              mock.patch.object(PROFILE, "_invoke_profile_observer", return_value=process)
              as observer):
            evidence = PROFILE.profile_workspace_process_evidence(
                SimpleNamespace(workspace_unit="profile-workspace.service"), "/tmp")
        self.assertIs(type(evidence["proc_observation_duration_ms"]), int)
        self.assertGreaterEqual(evidence["proc_observation_duration_ms"], 0)
        command.assert_called_once()
        request = observer.call_args.args[0]
        self.assertEqual(request, {
            "operation": "process-evidence", "pid": 123,
            "cgroup": "/system.slice/profile-workspace.service", "workspace": "/tmp",
        })

    def test_native_proc_identity_contract_keeps_file_handles_rejected(self):
        observer = PROFILE.PROFILE_OBSERVER
        source = pathlib.Path(observer.__file__).read_text()
        self.assertIn("_target_process_evidence", source)
        self.assertIn("_fd_table_contents_match_worker", source)
        self.assertIn("_worker_fd_table_snapshot", source)
        self.assertNotIn('os.open(".."', source)

        fdinfo_fd = os.open("/proc/self/fdinfo", os.O_PATH | os.O_CLOEXEC)
        try:
            root_fd = observer.procfs_fd_directory_from_descriptor(
                f"/proc/self/fd/{fdinfo_fd}")
            self.assertIsNotNone(root_fd)
            try:
                entries = tuple(observer._numeric_entries(
                    root_fd, limit=observer.MAX_PROC_FDS,
                    label="fdinfo fixture", reason_prefix="fd_listing"))
                with self.assertRaises(observer.ProcPredicateRejected) as error:
                    observer._fd_table_contents_match_worker(
                        os.getpid(), fdinfo_fd, root_fd, entries, pathlib.Path("/proc"))
                self.assertEqual(error.exception.code, "fd_entry_not_magic_link")
            finally:
                os.close(root_fd)
        finally:
            os.close(fdinfo_fd)

    def test_hosted_security_check_uses_independent_daemon_capability_contract(self):
        expected = frozenset((0, 1, 3, 4, 6, 7, 27, 31))
        self.assertEqual(PROFILE.EXPECTED_DAEMON_CAPS, expected)
        self.assertEqual(PROFILE.WORKSPACE_POLICY.DAEMON_CAPS, expected)
        self.assertEqual(sum(1 << capability for capability in expected), 0x880000DB)


class ProfileProcObservationSequencingTests(unittest.TestCase):
    @staticmethod
    def _fixture():
        instance = SimpleNamespace(
            workspace_unit="profile-workspace.service",
            workspace_runtime=pathlib.Path("/run/profile/workspace"),
            workspace_user="profile-workspace", vm_user="profile-vm")
        workspace = pathlib.Path("/tmp/profile-workspace")
        owner_uid, owner_gid = 1000, 1001
        service = SimpleNamespace(pw_uid=2001, pw_gid=2002)
        vm = SimpleNamespace(pw_gid=2003)
        owner = SimpleNamespace(pw_uid=owner_uid, pw_gid=owner_gid, pw_name="owner")
        control_group = SimpleNamespace(gr_gid=2004)
        maps = SimpleNamespace(uid_map="0 2001 1", gid_map="0 2002 1")
        workspace_identity = [44, 55]
        daemon_namespace = {name: f"worker-{name}-namespace"
                            for name in ("user", "mnt", "pid", "net")}
        daemon_caps = sum(1 << capability for capability in PROFILE.EXPECTED_DAEMON_CAPS)
        nr_open = int(pathlib.Path("/proc/sys/fs/nr_open").read_text().strip())
        descriptor_target = min(1_000_000, nr_open)
        daemon = {
            "pid": 123, "namespace_pid": 1,
            "root_device": workspace_identity[0], "root_inode": workspace_identity[1],
            "effective_uid": service.pw_uid, "effective_gid": service.pw_gid,
            "argv": PROFILE.WORKSPACE_POLICY.build_virtiofsd_argv(),
            "namespaces": daemon_namespace,
            "pid_namespace_owner_userns": daemon_namespace["user"],
            "uid_map": maps.uid_map.split(), "gid_map": maps.gid_map.split(),
            "supplementary_groups": [], "no_new_privs": True,
            "capabilities": {
                "CapEff": daemon_caps, "CapPrm": daemon_caps,
                "CapAmb": 0, "CapInh": 0, "CapBnd": daemon_caps,
            },
            "seccomp": "2", "max_open_files": [descriptor_target, descriptor_target],
            "proc_exposure": {
                "status": "unavailable", "reason": "candidate_observation_incomplete",
                "accepted_count": 0, "rejected_count": 0,
                "descriptor_views": [], "descriptor_count": 1,
                "candidate_count": 1, "candidate_reports": [{
                    "descriptor": 8, "outcome": "unavailable",
                    "reasons": ["fd_table_changed_during_observation"],
                }], "candidate_reports_omitted": 0,
                "observation_error_count": 1, "violation_count": 0,
                "invalid_count": 0,
                "rejection_counts": {"fd_table_changed_during_observation": 1},
            },
        }
        runtime_directory = instance.workspace_unit.removesuffix(".service") + "-staging"
        unit = {
            "MainPID": "123", "User": "root", "Group": "root",
            "Type": "notify", "NotifyAccess": "all", "SupplementaryGroups": "",
            "RootDirectory": "", "ProtectKernelTunables": "yes",
            "ProtectKernelModules": "yes", "ProtectControlGroups": "yes",
            "ProtectHome": "yes", "ProtectSystem": "strict",
            "BindReadOnlyPaths": "fixed-policy-bind", "NoNewPrivileges": "yes",
            "RestrictSUIDSGID": "yes", "LockPersonality": "yes",
            "RestrictAddressFamilies": "AF_UNIX", "DevicePolicy": "closed",
            "DeviceAllow": "/dev/null r", "UMask": "0007",
            "PrivateUsers": "no", "PrivateNetwork": "no",
            "CapabilityBoundingSet": " ".join(PROFILE.EXPECTED_BOOTSTRAP_CAPS),
            "AmbientCapabilities": "", "ExecStart": "profile-control service workspace profile",
            "ExecStartPost": "profile-control service workspace-socket-ready profile",
            "BindPaths": "fixed-workspace-binds", "RuntimeDirectory": runtime_directory,
            "RuntimeDirectoryMode": "0700",
            "ReadWritePaths": " ".join(sorted({
                "/workspace", "/run/profile", f"/run/{runtime_directory}",
                str(PROFILE.CONTROL.CODE_LOCK), str(PROFILE.CONTROL.CONTROL_LOCK_ROOT),
            })),
        }
        processes = {
            "workspace_identity": workspace_identity,
            "main": {"pid": 123}, "virtiofsd": [daemon],
        }
        socket_metadata = {
            "directory": {"type": "directory", "uid": 0, "gid": control_group.gr_gid,
                          "permissions": "0750"},
            "socket": {"type": "socket", "uid": owner_uid, "gid": vm.pw_gid,
                       "permissions": "0660"},
            "pid_file": None,
        }
        return (instance, workspace, owner_uid, owner, service, vm, control_group,
                maps, unit, processes, daemon, socket_metadata)

    def _run_service_check(self, *, allow_inconclusive: bool,
                           socket_failure: bool = False,
                           worker_failure: bool = False):
        (instance, workspace, owner_uid, owner, service, vm, control_group,
         maps, unit, processes, daemon, socket_metadata) = self._fixture()
        if worker_failure:
            daemon["effective_uid"] += 1
        events = []
        self._last_events = events
        original_socket_check = PROFILE.verify_profile_workspace_socket_metadata
        original_proc_check = PROFILE.verify_profile_workspace_proc_exposure

        def socket_check(*args, **kwargs):
            events.append("socket")
            if socket_failure:
                raise RuntimeError("workspace socket prerequisite failed")
            return original_socket_check(*args, **kwargs)

        def proc_check(*args, **kwargs):
            events.append("proc")
            return original_proc_check(*args, **kwargs)

        names = {instance.workspace_user: service, instance.vm_user: vm}
        with (
            mock.patch.object(PROFILE, "profile_workspace_process_evidence",
                              return_value={"unit": unit, "process": processes}),
            mock.patch.object(PROFILE, "profile_workspace_socket_evidence",
                              return_value=socket_metadata),
            mock.patch.object(PROFILE, "verify_profile_workspace_socket_metadata",
                              side_effect=socket_check),
            mock.patch.object(PROFILE, "verify_profile_workspace_proc_exposure",
                              side_effect=proc_check),
            mock.patch.object(PROFILE, "record_proc_security",
                              side_effect=lambda status, *_args, **_kwargs:
                              events.append(f"security:{status}")),
            mock.patch.object(PROFILE.pwd, "getpwuid", return_value=owner),
            mock.patch.object(PROFILE.pwd, "getpwnam", side_effect=names.__getitem__),
            mock.patch.object(PROFILE.grp, "getgrnam", return_value=control_group),
            mock.patch.object(PROFILE.os, "getgrouplist", return_value=[owner.pw_gid]),
            mock.patch.object(PROFILE.WORKSPACE_POLICY, "workspace_identity_maps",
                              return_value=maps),
            mock.patch.object(PROFILE.WORKSPACE_POLICY, "effective_bind_paths_match",
                              return_value=True),
        ):
            return (PROFILE.verify_profile_workspace_service(
                instance, owner_uid, workspace,
                allow_proc_inconclusive=allow_inconclusive), events, daemon)

    def test_inconclusive_continues_only_after_worker_and_socket_checks(self):
        evidence, events, _daemon = self._run_service_check(allow_inconclusive=True)
        self.assertEqual(evidence["proc_exposure"]["status"], "unavailable")
        self.assertEqual(events, ["socket", "proc", "security:unavailable"])

        with self.assertRaisesRegex(RuntimeError, "effective identity"):
            self._run_service_check(allow_inconclusive=True, worker_failure=True)
        self.assertEqual(self._last_events, [])

        with self.assertRaisesRegex(RuntimeError, "socket prerequisite failed"):
            self._run_service_check(allow_inconclusive=True, socket_failure=True)
        self.assertEqual(self._last_events, ["socket"])

    def test_workspace_services_default_still_fails_on_typed_inconclusive_result(self):
        with self.assertRaisesRegex(RuntimeError, "unavailable/inconclusive"):
            self._run_service_check(allow_inconclusive=False)
        self.assertEqual(self._last_events, ["socket", "proc", "security:unavailable"])


class ProfileProcNamespaceEvidenceTests(unittest.TestCase):
    @staticmethod
    def accepted_observation(pid=123):
        view = {
            "filesystem": "proc", "process_pid": pid, "descriptor": 9,
            "entries": [0, 1, 9], "fdinfo_flags": os.O_PATH,
            "mount_id": 12, "read_only": False,
            "process_tgid": pid, "pid_namespace": 4026531836,
            "tgid_chain": [pid], "fd_table_snapshot_equivalent": True,
        }
        return {
            "status": "accepted", "reason": "qualified",
            "accepted_count": 1, "rejected_count": 1,
            "descriptor_views": [view], "descriptor_count": 2,
            "candidate_count": 2,
            "candidate_reports": [
                {"descriptor": 0, "outcome": "rejected",
                 "reasons": ["descriptor_not_directory"]},
                {"descriptor": 9, "outcome": "accepted", "reasons": ["qualified"]},
            ],
            "candidate_reports_omitted": 0,
            "observation_error_count": 0, "violation_count": 0, "invalid_count": 0,
            "rejection_counts": {"descriptor_not_directory": 1},
        }

    @staticmethod
    def unavailable_observation():
        return {
            "status": "unavailable", "reason": "candidate_observation_incomplete",
            "accepted_count": 0, "rejected_count": 0, "descriptor_views": [],
            "descriptor_count": 1, "candidate_count": 1,
            "candidate_reports": [{
                "descriptor": 8, "outcome": "unavailable",
                "reasons": ["fd_table_changed_during_observation"],
            }],
            "candidate_reports_omitted": 0,
            "observation_error_count": 1, "violation_count": 0, "invalid_count": 0,
            "rejection_counts": {"fd_table_changed_during_observation": 1},
        }

    def test_later_typed_unavailability_is_recorded_and_failed_assertions_are_violations(self):
        unavailable = {
            "proc_observation": self.unavailable_observation(),
            "process_probe_status": "not_run", "process_probe_reason": "not_run",
            "process_probe": None,
        }
        with (mock.patch.object(PROFILE, "PROFILE_PROC_SECURITY_FAILED", False),
              mock.patch.object(PROFILE, "PROFILE_PROC_SECURITY_ERROR", ""),
              mock.patch.object(PROFILE, "PROFILE_PROC_SECURITY_FAILURE_STATUS", None),
              mock.patch.object(PROFILE, "PROFILE_PROC_SECURITY_DURATION_MS", 0),
              mock.patch.dict(PROFILE.PROFILE_SUMMARY_STAGES, {}, clear=True)):
            self.assertEqual(PROFILE.verify_profile_process_namespace_evidence(
                unavailable, pid=123, duration_ms=11), "unavailable")
            self.assertTrue(PROFILE.PROFILE_PROC_SECURITY_FAILED)
            self.assertEqual(PROFILE.PROFILE_PROC_SECURITY_FAILURE_STATUS, "unavailable")
            self.assertEqual(PROFILE.PROFILE_SUMMARY_STAGES["proc_security"]["status"], "FAIL")

        probe = {
            "peer_process_hidden": True, "peer_signal_blocked": False,
            "proc_parent_escape_blocked": True, "proc_magic_link_escape_blocked": True,
            "proc_write_controls_blocked": list(PROFILE.PROFILE_PROC_WRITE_CONTROLS),
        }
        violation = {
            "proc_observation": self.accepted_observation(),
            "process_probe_status": "accepted", "process_probe_reason": "qualified",
            "process_probe": probe,
        }
        with (mock.patch.object(PROFILE, "PROFILE_PROC_SECURITY_FAILED", False),
              mock.patch.object(PROFILE, "PROFILE_PROC_SECURITY_ERROR", ""),
              mock.patch.object(PROFILE, "PROFILE_PROC_SECURITY_FAILURE_STATUS", None),
              mock.patch.object(PROFILE, "PROFILE_PROC_SECURITY_DURATION_MS", 0),
              mock.patch.dict(PROFILE.PROFILE_SUMMARY_STAGES, {}, clear=True)):
            with self.assertRaisesRegex(RuntimeError, "peer_signal_permitted"):
                PROFILE.verify_profile_process_namespace_evidence(violation, pid=123)
            self.assertEqual(PROFILE.PROFILE_PROC_SECURITY_FAILURE_STATUS, "violation")
            self.assertIn("observed proc security mismatch",
                          PROFILE.PROFILE_PROC_SECURITY_ERROR)

    def test_proc_failure_is_sticky_and_only_an_observed_violation_upgrades_it(self):
        with (mock.patch.object(PROFILE, "PROFILE_PROC_SECURITY_FAILED", False),
              mock.patch.object(PROFILE, "PROFILE_PROC_SECURITY_ERROR", ""),
              mock.patch.object(PROFILE, "PROFILE_PROC_SECURITY_FAILURE_STATUS", None),
              mock.patch.object(PROFILE, "PROFILE_PROC_SECURITY_DURATION_MS", 0),
              mock.patch.dict(PROFILE.PROFILE_SUMMARY_STAGES, {}, clear=True)):
            PROFILE.record_proc_security("unavailable", "fd_listing_unavailable")
            first_error = PROFILE.PROFILE_PROC_SECURITY_ERROR
            PROFILE.record_proc_security("invalid", "later_malformed_status")
            PROFILE.record_proc_security("accepted", "later_view_qualified")
            self.assertEqual(PROFILE.PROFILE_PROC_SECURITY_ERROR, first_error)
            self.assertEqual(PROFILE.PROFILE_SUMMARY_STAGES["proc_security"]["status"], "FAIL")
            PROFILE.record_proc_security("violation", "peer_signal_permitted")
            self.assertIn("observed proc security mismatch",
                          PROFILE.PROFILE_PROC_SECURITY_ERROR)
            self.assertIn("peer_signal_permitted", PROFILE.PROFILE_PROC_SECURITY_ERROR)
            PROFILE.record_proc_security("accepted", "later_view_qualified")
            self.assertEqual(PROFILE.PROFILE_PROC_SECURITY_FAILURE_STATUS, "violation")
            self.assertIn("peer_signal_permitted", PROFILE.PROFILE_PROC_SECURITY_ERROR)

    def test_descriptor_and_namespace_successes_wait_for_explicit_finalization(self):
        with (mock.patch.object(PROFILE, "PROFILE_PROC_SECURITY_FAILED", False),
              mock.patch.object(PROFILE, "PROFILE_PROC_SECURITY_ERROR", ""),
              mock.patch.object(PROFILE, "PROFILE_PROC_SECURITY_FAILURE_STATUS", None),
              mock.patch.object(PROFILE, "PROFILE_PROC_SECURITY_DURATION_MS", 0),
              mock.patch.dict(PROFILE.PROFILE_PROC_SECURITY_CHECKS,
                              {"descriptor": 0, "namespace": 0}, clear=True),
              mock.patch.dict(PROFILE.PROFILE_SUMMARY_STAGES, {}, clear=True)):
            for _ in range(5):
                PROFILE.record_proc_security("accepted", "qualified", check="descriptor")
                self.assertNotIn("proc_security", PROFILE.PROFILE_SUMMARY_STAGES)
            for _ in range(2):
                PROFILE.record_proc_security("accepted", "qualified", check="namespace")
            self.assertNotIn("proc_security", PROFILE.PROFILE_SUMMARY_STAGES)
            self.assertTrue(PROFILE.finalize_proc_security("named-profile"))
            self.assertEqual(PROFILE.PROFILE_SUMMARY_STAGES["proc_security"]["status"], "PASS")

    def test_functional_failure_after_descriptor_success_leaves_security_not_run(self):
        namespace_probes = []
        stdout_capture = io.StringIO()
        stderr_capture = io.StringIO()

        def fail_before_namespace_probes():
            PROFILE.record_proc_security("accepted", "qualified", check="descriptor")
            raise RuntimeError("injected functional failure before namespace probes")

        def namespace_probe(*_args, **_kwargs):
            namespace_probes.append("called")
            return "accepted"

        patchers = (
            mock.patch.dict(PROFILE.PROFILE_SUMMARY_STAGES, {}, clear=True),
            mock.patch.dict(PROFILE.PROFILE_PROC_SECURITY_CHECKS,
                            {"descriptor": 0, "namespace": 0}, clear=True),
            mock.patch.object(PROFILE, "PROFILE_JOB_MODE", "named-profile"),
            mock.patch.object(PROFILE, "PROFILE_STARTED", True),
            mock.patch.object(PROFILE, "PROFILE_STAGE_REPORT_PATH", None),
            mock.patch.object(PROFILE, "PROFILE_PROC_SECURITY_FAILED", False),
            mock.patch.object(PROFILE, "PROFILE_PROC_SECURITY_ERROR", ""),
            mock.patch.object(PROFILE, "PROFILE_PROC_SECURITY_FAILURE_STATUS", None),
            mock.patch.object(PROFILE, "PROFILE_PROC_SECURITY_DURATION_MS", 0),
            mock.patch.object(PROFILE, "qualification", side_effect=fail_before_namespace_probes),
            mock.patch.object(PROFILE, "probe_service_namespace", side_effect=namespace_probe),
            mock.patch.object(PROFILE, "cleanup_registered_profiles"),
            mock.patch.object(PROFILE, "report_profile_startup_diagnostics"),
            mock.patch.object(PROFILE, "write_profile_step_summary"),
            mock.patch.dict(os.environ, {
                "GITHUB_SHA": "a" * 40, "GITHUB_ACTIONS": "",
                "GITHUB_STEP_SUMMARY": "",
            }, clear=False),
            mock.patch.object(sys, "argv", ["ci-kvm-profile.py"]),
        )
        with contextlib.ExitStack() as stack:
            for patcher in patchers:
                stack.enter_context(patcher)
            PROFILE.record_profile_stage(
                "workspace_unit", "PASS", reason="workspace unit passed", duration_ms=1)
            PROFILE.record_profile_stage(
                "profile_vm_start", "PASS", reason="fixture", duration_ms=1)
            with (contextlib.redirect_stdout(stdout_capture),
                  contextlib.redirect_stderr(stderr_capture)):
                result = PROFILE.main()
                summary = PROFILE.render_profile_step_summary()
            descriptor_checks = PROFILE.PROFILE_PROC_SECURITY_CHECKS["descriptor"]
            namespace_checks = PROFILE.PROFILE_PROC_SECURITY_CHECKS["namespace"]
            security_stage_recorded = "proc_security" in PROFILE.PROFILE_SUMMARY_STAGES
            functional_stage_recorded = "profile_functional" in PROFILE.PROFILE_SUMMARY_STAGES

        self.assertEqual(result, 1)
        self.assertEqual(namespace_probes, [])
        self.assertEqual(descriptor_checks, 1)
        self.assertEqual(namespace_checks, 0)
        self.assertFalse(security_stage_recorded)
        self.assertIn("Workspace proc security acceptance: **NOT RUN**", summary)
        self.assertTrue(functional_stage_recorded)

    def test_later_namespace_probe_checks_peer_artifacts_before_returning_unavailable(self):
        instance = SimpleNamespace(
            workspace_unit="source-workspace.service", workspace_user="source-workspace",
            vm_user="source-vm", vm_unit="source-vm.service",
            metrics_unit="source-metrics.service", proxy_unit="source-proxy.service")
        target = SimpleNamespace(name="target-profile")
        events = []
        response = {
            "proc_observation": self.unavailable_observation(),
            "process_probe_status": "not_run", "process_probe_reason": "not_run",
            "process_probe": None,
        }
        service = SimpleNamespace(pw_uid=1001, pw_gid=1002)
        namespace_reply = {
            "denied": ["peer_disk"], "workspace_marker": "own-only",
            "shared_runtime": None,
        }

        def run(*_args, **_kwargs):
            events.append("peer-artifacts-probed")
            return subprocess.CompletedProcess([], 0, json.dumps(namespace_reply), "")

        def observer(_request):
            events.append("proc-probe")
            return json.dumps(response)

        with (mock.patch.object(PROFILE.SINGLETON_CI, "service_state",
                                return_value={"ActiveState": "active", "MainPID": "123"}),
              mock.patch.object(PROFILE.pwd, "getpwnam", return_value=service),
              mock.patch.object(PROFILE, "profile_private_artifacts",
                                return_value=[("peer_disk", pathlib.Path("/private/disk"), "file")]),
              mock.patch.object(PROFILE, "run", side_effect=run),
              mock.patch.object(PROFILE.SINGLETON_CI, "protected_path_lstat",
                                return_value={"mode": stat.S_IFREG | 0o444,
                                              "device": 1, "inode": 2}),
              mock.patch.object(PROFILE, "_invoke_profile_observer", side_effect=observer),
              mock.patch.object(PROFILE, "PROFILE_PROC_SECURITY_FAILED", False),
              mock.patch.object(PROFILE, "PROFILE_PROC_SECURITY_ERROR", ""),
              mock.patch.object(PROFILE, "PROFILE_PROC_SECURITY_FAILURE_STATUS", None),
              mock.patch.object(PROFILE, "PROFILE_PROC_SECURITY_DURATION_MS", 0),
              mock.patch.dict(PROFILE.PROFILE_SUMMARY_STAGES, {}, clear=True)):
            outcome = PROFILE.probe_service_namespace(
                instance, "workspace", target, workspace_marker=(".marker", "value"),
                peer_pid=456)
            self.assertEqual(outcome, "unavailable")
            self.assertTrue(PROFILE.PROFILE_PROC_SECURITY_FAILED)
            self.assertEqual(events, ["peer-artifacts-probed", "proc-probe"])

    def test_cross_profile_unavailability_completes_independent_probes_shutdown_and_fails(self):
        with tempfile.TemporaryDirectory(prefix="profile-proc-orchestration-") as raw:
            root = pathlib.Path(raw)
            workspace_one = root / "workspace-one"
            workspace_two = root / "workspace-two"
            workspace_one.mkdir()
            workspace_two.mkdir()
            marker = workspace_one / ".fixture"
            marker.write_text("guest-workspace-token", encoding="ascii")
            marker.chmod(0o600)
            mapping_path = root / "profile.json"
            disk = root / "disk.qcow2"
            seed = root / "seed.iso"
            for path in (disk, seed, mapping_path):
                path.write_bytes(b"persistent")

            first = SimpleNamespace(
                name="first", owner_uid=os.getuid(), vm_uid=10, proxy_uid=11, workspace_uid=12,
                runtime_sha="same-runtime", workspace_path=workspace_one,
                vm_unit="first-vm", proxy_unit="first-proxy",
                workspace_unit="first-workspace", metrics_unit="first-metrics",
                disk=disk, seed=seed, proxy_port_file=root / "first-port",
                workspace_socket=root / "first-workspace.sock",
                qmp_socket=root / "first-qmp.sock", metrics_socket=root / "first-metrics.sock",
            )
            peer = SimpleNamespace(
                name="peer", owner_uid=os.getuid(),
                vm_uid=20, proxy_uid=21, workspace_uid=22,
                runtime_sha="same-runtime", workspace_path=workspace_two,
                vm_unit="peer-vm", proxy_unit="peer-proxy",
                workspace_unit="peer-workspace", metrics_unit="peer-metrics",
            )
            event_log = []
            unit_states = {
                **{unit: "inactive" for unit in (
                    peer.vm_unit, peer.proxy_unit, peer.workspace_unit, peer.metrics_unit)},
                first.vm_unit: "active", first.proxy_unit: "active",
                first.workspace_unit: "active", first.metrics_unit: "active",
            }

            def namespace_probe(source, role, _target, **_kwargs):
                event_log.append(f"probe:{source.name}:{role}")
                if role == "workspace":
                    PROFILE.record_proc_security(
                        "unavailable", "candidate_observation_incomplete", duration_ms=4)
                    return "unavailable"
                return None

            def timed_run(_stage, argv, **_kwargs):
                profile_name = argv[-1]
                event_log.append(f"down:{profile_name}")
                if profile_name == "ci-profile":
                    for unit in (first.vm_unit, first.proxy_unit,
                                 first.workspace_unit, first.metrics_unit):
                        unit_states[unit] = "inactive"

            def service_state(unit):
                return {"ActiveState": unit_states[unit], "MainPID": "0"}

            def protected_path_lstat(path):
                if pathlib.Path(path) in (disk, seed, mapping_path):
                    return {"mode": stat.S_IFREG | 0o600}
                return None

            def history(instance):
                run_id = "run-first" if instance.name == "first" else "run-peer"
                return [{"run_id": run_id}]

            def qualification():
                outcome = PROFILE.qualify_cross_profile_isolation(
                    first, peer, workspace_one, workspace_two,
                    ("marker", "value-one"), ("marker", "value-two"))
                self.assertEqual(outcome, "unavailable")
                event_log.append("cross-isolation-complete")
                PROFILE.shutdown_profile_qualification(
                    first, peer, marker, "token", mapping_path, {}, "a" * 40)
                PROFILE.record_profile_stage(
                    "interactive_ssh", "PASS",
                    reason="guest shell readiness and sentinel passed", duration_ms=1)
                PROFILE.record_profile_stage(
                    "named_profile_development", "PASS",
                    reason="assigned workspace smoke passed", duration_ms=1)
                PROFILE.record_profile_stage(
                    "populated_mcp_update", "PASS",
                    reason="same-bundle persistence passed", duration_ms=1)
                PROFILE.finish_profile_functional_acceptance(time.monotonic() - 1)

            patchers = (
                mock.patch.dict(PROFILE.PROFILE_SUMMARY_STAGES, {}, clear=True),
                mock.patch.object(PROFILE, "PROFILE_STARTED", True),
                mock.patch.object(PROFILE, "PROFILE_VERIFIED_SHUTDOWN_DURATION_MS", None),
                mock.patch.object(PROFILE, "PROFILE_PROC_SECURITY_FAILED", False),
                mock.patch.object(PROFILE, "PROFILE_PROC_SECURITY_ERROR", ""),
                mock.patch.object(PROFILE, "PROFILE_PROC_SECURITY_FAILURE_STATUS", None),
                mock.patch.object(PROFILE, "PROFILE_PROC_SECURITY_DURATION_MS", 0),
                mock.patch.object(PROFILE, "PROFILE_STAGE_REPORT_PATH", None),
                mock.patch.object(PROFILE, "verify_private_artifacts_exist",
                                  return_value=list(range(14))),
                mock.patch.object(PROFILE.SINGLETON_CI, "protected_file_bytes",
                                  return_value=b"manifest"),
                mock.patch.object(PROFILE, "probe_service_namespace",
                                  side_effect=namespace_probe),
                mock.patch.object(PROFILE, "profile_metrics_identity",
                                  side_effect=lambda instance: (
                                      "run-first" if instance.name == "first" else "run-peer", 1)),
                mock.patch.object(PROFILE, "profile_metrics_history", side_effect=history),
                mock.patch.object(PROFILE, "timed_run", side_effect=timed_run),
                mock.patch.object(
                    PROFILE, "registered_profile_cleanup_identity", return_value={}),
                mock.patch.object(PROFILE.SINGLETON_CI, "service_state",
                                  side_effect=service_state),
                mock.patch.object(PROFILE.SINGLETON_CI, "protected_path_lstat",
                                  side_effect=protected_path_lstat),
                mock.patch.object(PROFILE, "profile_guest_exec",
                                  side_effect=lambda *_args, **_kwargs:
                                  event_log.append("primary-guest-check")),
                mock.patch.object(PROFILE, "qualification", side_effect=qualification),
                mock.patch.object(PROFILE, "report_profile_startup_diagnostics"),
                mock.patch.object(PROFILE, "write_profile_step_summary"),
                mock.patch.dict(os.environ, {
                    "GITHUB_SHA": "a" * 40, "GITHUB_STEP_SUMMARY": "",
                    "GITHUB_ACTIONS": "",
                }, clear=False),
                mock.patch.object(sys, "argv", ["ci-kvm-profile.py"]),
            )
            stdout_capture = io.StringIO()
            stderr_capture = io.StringIO()
            with contextlib.ExitStack() as patch_stack:
                for patcher in patchers:
                    patch_stack.enter_context(patcher)
                with (contextlib.redirect_stdout(stdout_capture),
                      contextlib.redirect_stderr(stderr_capture)):
                    exit_status = PROFILE.main()
                    functional_status = PROFILE.PROFILE_SUMMARY_STAGES.get(
                        "profile_functional", {}).get("status")
                    security_status = PROFILE.PROFILE_SUMMARY_STAGES.get(
                        "proc_security", {}).get("status")
                    cleanup_record = PROFILE.PROFILE_SUMMARY_STAGES.get("cleanup", {})

            self.assertEqual(exit_status, 1)
            self.assertIn("named_profile_kvm_qualification=FAIL",
                          stderr_capture.getvalue())
            self.assertEqual([item for item in event_log if item.startswith("probe:")], [
                "probe:first:vm", "probe:first:metrics", "probe:first:proxy",
                "probe:first:workspace", "probe:peer:vm", "probe:peer:metrics",
                "probe:peer:proxy", "probe:peer:workspace",
            ])
            self.assertLess(event_log.index("cross-isolation-complete"),
                            event_log.index("down:ci-profile-peer"))
            self.assertLess(event_log.index("down:ci-profile-peer"),
                            event_log.index("primary-guest-check"))
            self.assertLess(event_log.index("primary-guest-check"),
                            event_log.index("down:ci-profile"))
            self.assertEqual(functional_status, "PASS",
                             stderr_capture.getvalue() + stdout_capture.getvalue())
            self.assertEqual(security_status, "FAIL")
            self.assertEqual(cleanup_record["status"], "PASS")
            self.assertIsNotNone(cleanup_record["duration_ms"])


class ProfileObserverRunnerTests(unittest.TestCase):
    def test_observer_response_limit_accepts_exact_bound_and_refuses_one_byte_over(self):
        observer = PROFILE.PROFILE_OBSERVER
        maximum = observer.MAX_RESPONSE_BYTES
        empty = json.dumps({"payload": ""}, sort_keys=True, separators=(",", ":"))
        exact = {"payload": "x" * (maximum - len(empty.encode("utf-8")) - 1)}
        exact_output = json.dumps(exact, sort_keys=True, separators=(",", ":"))
        self.assertEqual(len(exact_output.encode("utf-8")) + 1, maximum)
        over = {"payload": exact["payload"] + "x"}
        self.assertEqual(len(json.dumps(over, sort_keys=True, separators=(",", ":"))
                             .encode("utf-8")) + 1, maximum + 1)

        accepted_stdout = io.StringIO()
        with (mock.patch.object(observer, "_request", return_value={
                  "operation": "process-evidence"}),
              mock.patch.object(observer, "observe_process_evidence", return_value=exact),
              mock.patch.object(observer.sys, "stdout", accepted_stdout),
              mock.patch.object(observer.sys, "stderr", io.StringIO())):
            self.assertEqual(observer.main(), 0)
        self.assertEqual(len(accepted_stdout.getvalue().encode("utf-8")), maximum)

        rejected_stdout = io.StringIO()
        rejected_stderr = io.StringIO()
        with (mock.patch.object(observer, "_request", return_value={
                  "operation": "process-evidence"}),
              mock.patch.object(observer, "observe_process_evidence", return_value=over),
              mock.patch.object(observer.sys, "stdout", rejected_stdout),
              mock.patch.object(observer.sys, "stderr", rejected_stderr)):
            self.assertEqual(observer.main(), 1)
        self.assertEqual(rejected_stdout.getvalue(), "")
        self.assertIn("observer evidence exceeds its fixed output bound",
                      rejected_stderr.getvalue())

    def test_observer_failure_output_reaches_bounded_final_artifact(self):
        observer_path = pathlib.Path("/run/lm-ci-profile-observer-test.py")
        merged = "observer stdout evidence\nobserver stderr refusal\n"
        failure = None
        command_result = None

        with tempfile.TemporaryDirectory(prefix="profile-observer-command-report-") as temp, \
                mock.patch.dict(os.environ, {
                    "GITHUB_SHA": "a" * 40, "RUNNER_TEMP": temp}), \
                mock.patch.object(PROFILE, "PROFILE_LAST_COMMAND", None), \
                mock.patch.object(PROFILE, "PROFILE_LAST_COMMAND_STAGE", None), \
                mock.patch.object(PROFILE, "PROFILE_LAST_COMMAND_RESULT", None), \
                mock.patch.object(PROFILE, "PROFILE_LAST_COMMAND_SEQUENCE", 0), \
                mock.patch.object(PROFILE, "PROFILE_QUALIFICATION_ATTEMPT_COMMAND_SEQUENCE", 0), \
                mock.patch.object(PROFILE, "PROFILE_QUALIFICATION_ATTEMPT_UNIT",
                                  "little-mester-profile-ci-profile-workspace.service"), \
                mock.patch.object(PROFILE, "PROFILE_QUALIFICATION_PHASE",
                                  "profile_process_observer"), \
                mock.patch.object(PROFILE, "_installed_profile_observer",
                                  return_value=contextlib.nullcontext(observer_path)), \
                mock.patch.object(PROFILE.SINGLETON_CI, "bounded_diagnostic_command_details",
                                  return_value={"returncode": 23, "output": merged,
                                                "truncated": False, "timed_out": False}), \
                mock.patch.object(PROFILE, "PROFILE_STARTED", False), \
                mock.patch.object(PROFILE, "PROFILE_JOURNAL_CURSOR", None), \
                mock.patch.object(PROFILE, "append_profile_runtime_host_recheck"), \
                mock.patch.object(PROFILE, "append_pre_profile_diagnostics"), \
                contextlib.redirect_stdout(io.StringIO()) as output:
            try:
                PROFILE._invoke_profile_observer({"operation": "process-evidence", "pid": 123})
            except RuntimeError as error:
                failure = error
            self.assertIsNotNone(failure)
            snapshot = PROFILE.capture_qualification_failure_snapshot(
                "observer-invocation", failure)
            self.assertEqual(snapshot["merged_output"], merged.rstrip().replace("\n", " "))
            command_result = dict(PROFILE.PROFILE_LAST_COMMAND_RESULT)
            PROFILE._attach_qualification_failure_snapshots(failure, [snapshot])
            PROFILE.report_profile_startup_diagnostics(failure)
            artifact = pathlib.Path(temp) / PROFILE.PROFILE_DIAGNOSTIC_NAME
            artifact_text = artifact.read_text(encoding="utf-8")

        self.assertEqual(command_result, {
            "returncode": 23, "timeout_seconds": 20, "timed_out": False,
            "truncated": False, "merged_output": merged,
        })
        for report in (output.getvalue(), artifact_text):
            self.assertIn("failure_command_output_channel=stdout+stderr", report)
            self.assertIn("observer stdout evidence", report)
            self.assertIn("observer stderr refusal", report)
            self.assertIn("last_command_output_channel=stdout+stderr", report)
            self.assertLessEqual(len(report.encode("utf-8")), PROFILE.PROFILE_DIAGNOSTIC_LIMIT)

    def test_observer_timeout_remains_distinct_from_exit_and_output_truncation(self):
        observer_path = pathlib.Path("/run/lm-ci-profile-observer-test.py")
        command_result = None
        with (mock.patch.object(
                PROFILE, "_installed_profile_observer",
                return_value=contextlib.nullcontext(observer_path)),
              mock.patch.object(PROFILE.SINGLETON_CI, "bounded_diagnostic_command_details",
                                return_value={"returncode": None, "output": "partial evidence",
                                              "truncated": True, "timed_out": True}),
              mock.patch.object(PROFILE, "PROFILE_LAST_COMMAND", None),
              mock.patch.object(PROFILE, "PROFILE_LAST_COMMAND_STAGE", None),
              mock.patch.object(PROFILE, "PROFILE_LAST_COMMAND_RESULT", None),
              mock.patch.object(PROFILE, "PROFILE_LAST_COMMAND_SEQUENCE", 0)):
            with self.assertRaisesRegex(
                    RuntimeError,
                    r"exit=None, timeout=True, truncated=True\): partial evidence"):
                PROFILE._invoke_profile_observer({"operation": "process-evidence", "pid": 123})
            command_result = dict(PROFILE.PROFILE_LAST_COMMAND_RESULT)

        self.assertEqual(command_result, {
            "returncode": None, "timeout_seconds": 20, "timed_out": True,
            "truncated": True, "merged_output": "partial evidence",
        })


class ProfileMainSummaryAccountingTests(unittest.TestCase):
    def run_main(self, qualification, *, argv=("ci-kvm-profile.py",),
                 profile_started=False, cleanup_side_effect=None,
                 real_qualification=False):
        stdout = io.StringIO()
        stderr = io.StringIO()
        patchers = (
            mock.patch.dict(PROFILE.PROFILE_SUMMARY_STAGES, {}, clear=True),
            mock.patch.object(PROFILE, "PROFILE_JOB_MODE", "named-profile"),
            mock.patch.object(PROFILE, "PROFILE_STARTED", profile_started),
            mock.patch.object(PROFILE, "PROFILE_STAGE_REPORT_PATH", None),
            mock.patch.object(PROFILE, "PROFILE_QUALIFICATION_PHASE", "main_summary_fixture"),
            mock.patch.object(PROFILE, "PROFILE_VERIFIED_SHUTDOWN_DURATION_MS", None),
            mock.patch.object(PROFILE, "PROFILE_PROC_SECURITY_FAILED", False),
            mock.patch.object(PROFILE, "PROFILE_PROC_SECURITY_ERROR", ""),
            mock.patch.object(PROFILE, "PROFILE_PROC_SECURITY_FAILURE_STATUS", None),
            mock.patch.object(PROFILE, "PROFILE_PROC_SECURITY_DURATION_MS", 0),
            mock.patch.object(
                PROFILE, "cleanup_registered_profiles", side_effect=cleanup_side_effect),
            mock.patch.object(PROFILE, "report_profile_startup_diagnostics"),
            mock.patch.object(PROFILE, "write_profile_step_summary"),
            mock.patch.dict(os.environ, {
                "GITHUB_SHA": "a" * 40, "GITHUB_ACTIONS": "",
                "GITHUB_STEP_SUMMARY": "",
            }, clear=False),
            mock.patch.object(sys, "argv", list(argv)),
        )
        with contextlib.ExitStack() as stack:
            for patcher in patchers:
                stack.enter_context(patcher)
            if not real_qualification:
                stack.enter_context(mock.patch.object(
                    PROFILE, "qualification", side_effect=qualification))
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                result = PROFILE.main()
                summary = PROFILE.render_profile_step_summary()
            stages = {key: dict(value) for key, value in PROFILE.PROFILE_SUMMARY_STAGES.items()}
            mode = PROFILE.PROFILE_JOB_MODE
        return result, summary, stages, mode, stderr.getvalue(), stdout.getvalue()

    def test_early_main_preflight_refusal_is_failed_and_cleanup_remains_separate(self):
        with mock.patch.object(
                PROFILE, "assert_kvm",
                side_effect=RuntimeError("injected hosted KVM preflight refusal")):
            result, summary, stages, mode, _stderr, stdout = self.run_main(
                None, real_qualification=True)

        self.assertEqual(result, 1)
        self.assertEqual(mode, "named-profile")
        self.assertEqual(stages["preflight"]["status"], "FAIL")
        self.assertEqual(stages["cleanup"]["status"], "NOT RUN")
        self.assertIn("| Hosted profile preflight | prerequisite | FAIL |", summary)
        self.assertIn("| Disposable profile cleanup | cleanup | NOT RUN |", summary)
        terminal = next(line for line in stdout.splitlines()
                        if line.startswith("profile_acceptance_summary="))
        payload = json.loads(terminal.split("=", 1)[1])
        self.assertEqual(payload["outcome"], "FAIL")
        self.assertEqual(payload["attempted_failures"], ["preflight"])
        self.assertEqual(
            next(stage["status"] for stage in payload["stages"]
                 if stage["stage"] == "cleanup"), "NOT RUN")

    def test_main_peer_install_failure_keeps_later_aggregate_stages_not_run(self):
        def fail_during_peer_install():
            PROFILE.record_profile_stage(
                "workspace_unit", "PASS", reason="workspace unit passed", duration_ms=10)
            PROFILE.record_profile_stage(
                "profile_vm_start", "PASS", reason="VM readiness passed", duration_ms=20)
            with PROFILE.profile_acceptance_stage("peer_profile_install", report_timing=False):
                raise RuntimeError("injected peer install failure")

        result, summary, stages, mode, _stderr, stdout = self.run_main(fail_during_peer_install)

        self.assertEqual(result, 1)
        self.assertEqual(mode, "named-profile")
        self.assertEqual(stages["profile_vm_start"]["status"], "PASS")
        self.assertEqual(stages["peer_profile_install"]["status"], "FAIL")
        self.assertNotIn("peer_resource_check", stages)
        self.assertNotIn("profile_functional", stages)
        self.assertIn("Functional acceptance: **FAIL**", summary)
        self.assertIn("| Peer profile install | functional | FAIL |", summary)
        self.assertIn("| Initial peer-resource denial check | functional | NOT RUN |", summary)
        self.assertIn("| Named-profile functional acceptance | functional | NOT RUN |", summary)
        self.assertIn("| Workspace proc observer security acceptance | security | NOT RUN |",
                      summary)
        terminal = next(line for line in stdout.splitlines()
                        if line.startswith("profile_acceptance_summary="))
        payload = json.loads(terminal.split("=", 1)[1])
        statuses = {item["stage"]: item["status"] for item in payload["stages"]}
        self.assertEqual(payload["outcome"], "FAIL")
        self.assertEqual(payload["attempted_failures"], ["peer_profile_install"])
        self.assertEqual(statuses["peer_resource_check"], "NOT RUN")
        self.assertEqual(statuses["profile_functional"], "NOT RUN")

    def test_main_untracked_post_readiness_failure_still_fails_aggregate_functional_stage(self):
        def fail_in_untracked_functional_segment():
            PROFILE.record_profile_stage(
                "workspace_unit", "PASS", reason="workspace unit passed", duration_ms=10)
            PROFILE.record_profile_stage(
                "profile_vm_start", "PASS", reason="VM readiness passed", duration_ms=20)
            raise RuntimeError("injected untracked post-readiness failure")

        result, summary, stages, mode, _stderr, _stdout = self.run_main(
            fail_in_untracked_functional_segment)

        self.assertEqual(result, 1)
        self.assertEqual(mode, "named-profile")
        self.assertEqual(stages["profile_vm_start"]["status"], "PASS")
        self.assertEqual(stages["profile_functional"]["status"], "FAIL")
        self.assertIn("Functional acceptance: **FAIL**", summary)
        self.assertIn("| Named-profile functional acceptance | functional | FAIL |", summary)
        self.assertIn("| Workspace proc observer security acceptance | security | NOT RUN |",
                      summary)

    def test_main_workspace_services_failure_still_drives_its_functional_headline(self):
        def fail_workspace_services(*, service_only=False):
            self.assertTrue(service_only)
            PROFILE.record_profile_stage(
                "workspace_unit", "PASS", reason="workspace unit passed", duration_ms=10)
            with PROFILE.profile_acceptance_stage("workspace_services", report_timing=False):
                raise RuntimeError("injected workspace-services failure")

        result, summary, stages, mode, _stderr, _stdout = self.run_main(
            fail_workspace_services,
            argv=("ci-kvm-profile.py", "--workspace-services-only"))

        self.assertEqual(result, 1)
        self.assertEqual(mode, "workspace-services-only")
        self.assertEqual(stages["workspace_services"]["status"], "FAIL")
        self.assertNotIn("profile_functional", stages)
        self.assertIn("Functional acceptance: **FAIL**", summary)
        self.assertIn("| Workspace-services functional acceptance | functional | FAIL |", summary)
        self.assertIn("| Production VM readiness | functional | N/A |", summary)
        self.assertIn("| Named-profile functional acceptance | functional | N/A |", summary)
        self.assertIn("| Workspace proc observer security acceptance | security | NOT RUN |",
                      summary)

    def test_successful_qualification_with_cleanup_failure_is_not_reported_as_success(self):
        def qualify():
            PROFILE.record_profile_stage(
                "profile_vm_start", "PASS", reason="VM readiness passed", duration_ms=20)
            PROFILE.record_profile_stage(
                "profile_functional", "PASS", reason="functional checks passed", duration_ms=30)

        result, _summary, stages, _mode, stderr, stdout = self.run_main(
            qualify, profile_started=True,
            cleanup_side_effect=RuntimeError("injected cleanup failure"))

        self.assertEqual(result, 1)
        self.assertEqual(stages["profile_functional"]["status"], "PASS")
        self.assertEqual(stages["cleanup"]["status"], "FAIL")
        self.assertIn("profile_cleanup=FAIL", stderr)
        terminal = next(line for line in stdout.splitlines()
                        if line.startswith("profile_acceptance_summary="))
        payload = json.loads(terminal.split("=", 1)[1])
        self.assertEqual(payload["outcome"], "FAIL")
        self.assertEqual(payload["attempted_failures"], ["cleanup"])

    def test_primary_and_cleanup_failures_are_both_preserved(self):
        def fail_qualification():
            PROFILE.record_profile_stage(
                "profile_vm_start", "PASS", reason="VM readiness passed", duration_ms=20)
            raise RuntimeError("injected primary failure")

        result, _summary, stages, _mode, stderr, stdout = self.run_main(
            fail_qualification, profile_started=True,
            cleanup_side_effect=RuntimeError("injected cleanup failure"))

        self.assertEqual(result, 1)
        self.assertEqual(stages["profile_functional"]["status"], "FAIL")
        self.assertEqual(stages["cleanup"]["status"], "FAIL")
        self.assertIn("named_profile_kvm_qualification=FAIL", stderr)
        self.assertIn("profile_cleanup=FAIL", stderr)
        terminal = next(line for line in stdout.splitlines()
                        if line.startswith("profile_acceptance_summary="))
        payload = json.loads(terminal.split("=", 1)[1])
        self.assertEqual(payload["attempted_failures"], ["profile_functional", "cleanup"])


class ProfileNativeSummaryTests(unittest.TestCase):
    def test_enrolled_parent_deadline_signal_writes_child_stage_handoff(self):
        with tempfile.TemporaryDirectory(prefix="profile-deadline-report-") as raw:
            report = pathlib.Path(raw) / "profile-stage-report.json"
            stdout = io.StringIO()
            stderr = io.StringIO()

            def interrupt_child(**_kwargs):
                signal.raise_signal(signal.SIGTERM)

            with (
                mock.patch.dict(os.environ, {
                    "GITHUB_SHA": "a" * 40, "RUNNER_TEMP": raw}),
                mock.patch.object(PROFILE.sys, "argv", [
                    "ci-kvm-profile.py", "--enrolled-profile",
                    "--stage-report", str(report)]),
                mock.patch.object(PROFILE, "PROFILE_JOB_MODE", "named-profile"),
                mock.patch.object(PROFILE, "PROFILE_STARTED", False),
                mock.patch.object(PROFILE, "PROFILE_VERIFIED_SHUTDOWN_DURATION_MS", None),
                mock.patch.object(PROFILE, "PROFILE_PROC_SECURITY_FAILED", False),
                mock.patch.object(PROFILE, "PROFILE_PROC_SECURITY_ERROR", ""),
                mock.patch.dict(PROFILE.PROFILE_SUMMARY_STAGES, {}, clear=True),
                mock.patch.object(
                    PROFILE, "qualification_enrolled", side_effect=interrupt_child),
                mock.patch.object(PROFILE, "report_profile_startup_diagnostics"),
                contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr),
            ):
                self.assertEqual(PROFILE.main(), 1)

            payload = json.loads(report.read_text(encoding="utf-8"))
            stages = {record["stage"]: record for record in payload["stages"]}
            self.assertEqual(stages["profile_functional"]["status"], "FAIL")
            self.assertEqual(stages["cleanup"]["status"], "NOT RUN")
            self.assertIn("parent deadline", stages["profile_functional"]["reason"])
            self.assertIn("SystemExit: 143", stderr.getvalue())

    def test_populated_update_phase_survives_shared_stage_timer_label(self):
        phase = "profile_populated_mcp_runtime_update"
        completed = subprocess.CompletedProcess(["lab"], 0, stdout="", stderr="")
        with (mock.patch.object(PROFILE, "PROFILE_QUALIFICATION_PHASE", "before-update"),
              mock.patch.object(PROFILE, "PROFILE_LAST_COMMAND", None),
              mock.patch.object(PROFILE, "PROFILE_LAST_COMMAND_STAGE", None),
              mock.patch.object(PROFILE, "PROFILE_LAST_COMMAND_RESULT", None),
              mock.patch.object(PROFILE, "PROFILE_LAST_COMMAND_SEQUENCE", 0),
              mock.patch.object(PROFILE.SINGLETON_CI, "run", return_value=completed)):
            result = PROFILE.timed_run(
                PROFILE.Stage.PROFILE_FUNCTIONAL_ACCEPTANCE, ["lab", "vm", "update"],
                timeout=1800, diagnostic_stage=phase)
            self.assertIs(result, completed)
            self.assertEqual(PROFILE.PROFILE_QUALIFICATION_PHASE, phase)
            self.assertEqual(PROFILE.PROFILE_LAST_COMMAND_STAGE, phase)

    def test_startup_failure_marks_functional_acceptance_fail_without_running_later_stages(self):
        with (mock.patch.dict(PROFILE.PROFILE_SUMMARY_STAGES, {}, clear=True),
              mock.patch.object(PROFILE, "PROFILE_JOB_MODE", "named-profile")):
            PROFILE.record_profile_stage(
                "workspace_unit", "PASS", reason="socket checks passed", duration_ms=4)
            PROFILE.record_profile_stage(
                "profile_vm_start", "FAIL", reason="workspace socket traversal denied",
                duration_ms=2000)
            rendered = PROFILE.render_profile_step_summary()

        self.assertIn("Functional acceptance: **FAIL**", rendered)
        self.assertIn("| Production VM readiness | functional | FAIL | 2.000s |", rendered)
        self.assertIn("| Peer profile install | functional | NOT RUN |", rendered)
        self.assertIn("| Initial peer-resource denial check | functional | NOT RUN |", rendered)
        self.assertIn("| Named-profile functional acceptance | functional | NOT RUN |", rendered)
        self.assertIn("| Workspace proc observer security acceptance | security | NOT RUN |",
                      rendered)

    def test_peer_install_and_resource_check_are_explicit_functional_milestones(self):
        with (mock.patch.dict(PROFILE.PROFILE_SUMMARY_STAGES, {}, clear=True),
              mock.patch.object(PROFILE, "PROFILE_JOB_MODE", "named-profile")):
            PROFILE.record_profile_stage(
                "workspace_unit", "PASS", reason="workspace unit passed", duration_ms=1)
            PROFILE.record_profile_stage(
                "profile_vm_start", "PASS", reason="VM ready", duration_ms=1000)
            PROFILE.record_profile_stage(
                "peer_profile_install", "PASS", reason="peer ready mapping installed",
                duration_ms=800)
            PROFILE.record_profile_stage(
                "peer_resource_check", "FAIL", reason="peer-private artifact was reachable",
                duration_ms=30)
            rendered = PROFILE.render_profile_step_summary()

        self.assertIn("Functional acceptance: **FAIL**", rendered)
        self.assertIn("| Peer profile install | functional | PASS | 0.800s |", rendered)
        self.assertIn("| Initial peer-resource denial check | functional | FAIL | 0.030s |",
                      rendered)
        self.assertIn("| Named-profile functional acceptance | functional | NOT RUN |",
                      rendered)

    def test_unreached_profile_functional_acceptance_keeps_not_run_aggregate(self):
        with (mock.patch.dict(PROFILE.PROFILE_SUMMARY_STAGES, {}, clear=True),
              mock.patch.object(PROFILE, "PROFILE_JOB_MODE", "named-profile")):
            PROFILE.record_profile_stage(
                "workspace_unit", "PASS", reason="workspace unit passed", duration_ms=1)
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                PROFILE.emit_profile_terminal_summary()
            rendered = PROFILE.render_profile_step_summary()

        terminal = next(line for line in output.getvalue().splitlines()
                        if line.startswith("profile_acceptance_summary="))
        payload = json.loads(terminal.split("=", 1)[1])
        statuses = {item["stage"]: item["status"] for item in payload["stages"]}
        self.assertEqual(payload["outcome"], "NOT RUN")
        self.assertEqual(payload["attempted_failures"], [])
        self.assertEqual(statuses["workspace_services"], "N/A")
        self.assertEqual(statuses["profile_vm_start"], "NOT RUN")
        self.assertEqual(statuses["profile_functional"], "NOT RUN")
        self.assertIn("Functional acceptance: **NOT RUN**", rendered)
        self.assertIn("| Named-profile functional acceptance | functional | NOT RUN |",
                      rendered)

    def test_stages_use_shared_timer_and_optional_groups_without_leaking_error_text(self):
        with (mock.patch.dict(PROFILE.PROFILE_SUMMARY_STAGES, {}, clear=True),
              mock.patch.dict(os.environ, {
                  "GITHUB_ACTIONS": "true", "LM_CI_GHA_GROUPS": "1",
              }, clear=False),
              contextlib.redirect_stdout(io.StringIO()) as output):
            with PROFILE.profile_acceptance_stage("workspace_unit"):
                pass
            with self.assertRaisesRegex(ValueError, "token="):
                with PROFILE.profile_acceptance_stage("profile_vm_start"):
                    raise ValueError("token=ghp_abcdefghijklmnopqrstuvwxyz")
            self.assertEqual(PROFILE.PROFILE_SUMMARY_STAGES["workspace_unit"]["status"], "PASS")
            self.assertEqual(PROFILE.PROFILE_SUMMARY_STAGES["profile_vm_start"]["status"], "FAIL")
            rendered = output.getvalue()
        self.assertIn("::group::Workspace unit and socket checks", rendered)
        self.assertIn("::endgroup::", rendered)
        self.assertIn('"outcome":"PASS"', rendered)
        self.assertIn('"outcome":"FAIL"', rendered)
        self.assertNotIn("ghp_abcdefghijklmnopqrstuvwxyz", rendered)

    def test_summary_separates_functional_security_and_explicit_not_run(self):
        with (mock.patch.dict(PROFILE.PROFILE_SUMMARY_STAGES, {}, clear=True),
              mock.patch.object(PROFILE, "PROFILE_JOB_MODE", "named-profile"),
              mock.patch.object(PROFILE, "PROFILE_PROC_SECURITY_FAILED", False),
              mock.patch.object(PROFILE, "PROFILE_PROC_SECURITY_ERROR", ""),
              mock.patch.object(PROFILE, "PROFILE_PROC_SECURITY_DURATION_MS", 0)):
            PROFILE.record_profile_stage(
                "workspace_unit", "PASS", reason="workspace unit passed", duration_ms=1)
            PROFILE.record_profile_stage(
                "profile_functional", "PASS", reason="guest checks passed", duration_ms=1200)
            initial = PROFILE.render_profile_step_summary()
            self.assertIn("Functional acceptance: **PASS**", initial)
            self.assertIn("Workspace proc security acceptance: **NOT RUN**", initial)
            self.assertIn("| Workspace proc observer security acceptance | security | NOT RUN |", initial)

            PROFILE.record_proc_security(
                "unavailable", "candidate_observation_incomplete", duration_ms=35)
            rendered = PROFILE.render_profile_step_summary()
            self.assertIn("Functional acceptance: **PASS**", rendered)
            self.assertIn("Workspace proc security acceptance: **FAIL**", rendered)
            self.assertIn("observer unavailable/inconclusive", rendered)

    def test_summary_escaping_redaction_and_step_file(self):
        self.assertEqual(
            PROFILE._markdown_escape(r"\|![x](https://example.invalid)"),
            r"\\\|!\[x\](https://example.invalid)")
        with tempfile.TemporaryDirectory(prefix="profile-step-summary-") as raw:
            summary = pathlib.Path(raw) / "step-summary.md"
            summary.touch(mode=0o600)
            with (mock.patch.dict(PROFILE.PROFILE_SUMMARY_STAGES, {}, clear=True),
                  mock.patch.object(PROFILE, "PROFILE_JOB_MODE", "workspace-services-only"),
                  mock.patch.object(PROFILE, "PROFILE_PROC_SECURITY_FAILED", False),
                  mock.patch.object(PROFILE, "PROFILE_PROC_SECURITY_ERROR", ""),
                  mock.patch.object(PROFILE, "PROFILE_PROC_SECURITY_DURATION_MS", 0),
                  mock.patch.dict(os.environ, {
                      "RUNNER_TEMP": raw, "GITHUB_STEP_SUMMARY": str(summary),
                      "GITHUB_ACTIONS": "true",
                  }, clear=False),
                  contextlib.redirect_stdout(io.StringIO()) as output):
                PROFILE.record_profile_stage(
                    "workspace_services", "PASS", reason="service checks passed", duration_ms=4)
                PROFILE.record_profile_stage(
                    "candidate_install", "FAIL",
                    reason="unsafe <value>| token=ghp_abcdefghijklmnopqrstuvwxyz",
                    duration_ms=7)
                PROFILE.record_proc_security(
                    "violation", "worker_fd_table_contents_mismatch", duration_ms=8)
                PROFILE.write_profile_step_summary()
            rendered = summary.read_text(encoding="utf-8")
            self.assertIn("Workspace proc security acceptance: **FAIL**", rendered)
            self.assertIn("workspace-services-only lane", rendered)
            self.assertIn("unsafe &lt;value&gt;\\|", rendered)
            self.assertNotIn("ghp_abcdefghijklmnopqrstuvwxyz", rendered)
            self.assertIn("profile_step_summary=written", output.getvalue())

    def test_stage_report_handoff_is_private_scoped_and_keeps_security_failure_sticky(self):
        with tempfile.TemporaryDirectory(prefix="profile-stage-report-") as raw:
            root = pathlib.Path(raw)
            runner_temp = root / "runner-temp"
            runner_temp.mkdir(mode=0o700)
            report = runner_temp / "profile-stage-report.json"
            with (mock.patch.dict(os.environ, {"RUNNER_TEMP": str(runner_temp)}),
                  mock.patch.dict(PROFILE.PROFILE_SUMMARY_STAGES, {}, clear=True),
                  mock.patch.object(PROFILE, "PROFILE_PROC_SECURITY_FAILED", False),
                  mock.patch.object(PROFILE, "PROFILE_PROC_SECURITY_ERROR", ""),
                  mock.patch.object(PROFILE, "PROFILE_PROC_SECURITY_DURATION_MS", 0)):
                self.assertEqual(PROFILE.validate_stage_report_path(str(report)), report)
                with self.assertRaisesRegex(ValueError, "under RUNNER_TEMP"):
                    PROFILE.validate_stage_report_path(
                        str(root / "profile-stage-report.json"))
                PROFILE.record_profile_stage(
                    "candidate_install", "PASS", reason="candidate verified", duration_ms=2)
                PROFILE.record_proc_security(
                    "violation", "worker_fd_table_contents_mismatch", duration_ms=3)
                PROFILE._write_stage_report(report)
                self.assertEqual(stat.S_IMODE(report.stat().st_mode), 0o600)
                with self.assertRaisesRegex(ValueError, "already exists"):
                    PROFILE.validate_stage_report_path(str(report))

            with (mock.patch.dict(PROFILE.PROFILE_SUMMARY_STAGES, {}, clear=True),
                  mock.patch.object(PROFILE, "PROFILE_PROC_SECURITY_FAILED", False),
                  mock.patch.object(PROFILE, "PROFILE_PROC_SECURITY_ERROR", ""),
                  mock.patch.object(PROFILE, "PROFILE_PROC_SECURITY_DURATION_MS", 0)):
                PROFILE._merge_stage_report(report)
                self.assertEqual(
                    PROFILE.PROFILE_SUMMARY_STAGES["candidate_install"]["status"], "PASS")
                self.assertEqual(
                    PROFILE.PROFILE_SUMMARY_STAGES["proc_security"]["status"], "FAIL")
                self.assertTrue(PROFILE.PROFILE_PROC_SECURITY_FAILED)

            report.write_text(json.dumps({"schema": 1, "stages": [{"stage": []}]}),
                               encoding="utf-8")
            report.chmod(0o600)
            with self.assertRaisesRegex(ValueError, "invalid outcome"):
                PROFILE._merge_stage_report(report)

            report.write_text(json.dumps({"schema": 1, "stages": [{
                "stage": "workspace_coherence", "status": "N/A",
                "category": "functional", "reason": "not attempted", "duration_ms": None,
            }]}), encoding="utf-8")
            report.chmod(0o600)
            with self.assertRaisesRegex(ValueError, "invalid outcome"):
                PROFILE._merge_stage_report(report)

    def test_child_stage_report_merges_only_recorded_child_outcomes(self):
        with tempfile.TemporaryDirectory(prefix="profile-child-report-") as temporary:
            runner_temp = pathlib.Path(temporary) / "runner-temp"
            runner_temp.mkdir(mode=0o700)
            report = runner_temp / "profile-stage-report.json"
            with mock.patch.dict(PROFILE.PROFILE_SUMMARY_STAGES, {}, clear=True):
                PROFILE.record_profile_stage(
                    "preflight", "PASS", reason="parent preflight passed", duration_ms=4)

                # A separate child process has no recorded preflight result;
                # terminal NOT RUN/N/A fillers must never enter its report.
                with mock.patch.dict(PROFILE.PROFILE_SUMMARY_STAGES, {}, clear=True):
                    PROFILE.record_profile_stage(
                        "workspace_coherence", "PASS",
                        reason="child workspace probe passed", duration_ms=8)
                    PROFILE._write_stage_report(report)

                child_payload = json.loads(report.read_text(encoding="utf-8"))
                self.assertEqual(
                    [record["stage"] for record in child_payload["stages"]],
                    ["workspace_coherence"])
                PROFILE._merge_stage_report(report)
                self.assertEqual(
                    PROFILE.PROFILE_SUMMARY_STAGES["preflight"]["status"], "PASS")
                self.assertEqual(
                    PROFILE.PROFILE_SUMMARY_STAGES["workspace_coherence"]["status"], "PASS")

    def test_always_run_cleanup_appends_compact_outcome_after_main_summary(self):
        with tempfile.TemporaryDirectory(prefix="profile-summary-retry-") as raw:
            root = pathlib.Path(raw)
            summary = root / "step-summary.md"
            summary.touch(mode=0o600)
            output = io.StringIO()
            with (mock.patch.dict(PROFILE.PROFILE_SUMMARY_STAGES, {}, clear=True),
                  mock.patch.object(PROFILE, "PROFILE_JOB_MODE", "named-profile"),
                  mock.patch.dict(os.environ, {
                      "RUNNER_TEMP": raw, "GITHUB_STEP_SUMMARY": str(summary),
                      "GITHUB_ACTIONS": "true",
                  }, clear=False), contextlib.redirect_stdout(output),
                  contextlib.redirect_stderr(output)):
                PROFILE.record_profile_stage(
                    "cleanup", "PASS", reason="verified shutdown", duration_ms=1234)
                PROFILE.write_profile_step_summary()
                PROFILE.record_profile_stage(
                    "cleanup", "FAIL", reason="later cleanup check failed", duration_ms=29)
                PROFILE.write_profile_step_summary(fallback=True)
            rendered = summary.read_text(encoding="utf-8")
            self.assertEqual(rendered.count("## VM workspace/profile acceptance"), 1)
            self.assertIn("### Disposable profile cleanup", rendered)
            self.assertIn("Result: **FAIL**", rendered)
            self.assertIn("Duration: 0.029s", rendered)
            self.assertIn("later cleanup check failed", rendered)
            self.assertIn("profile_step_summary=cleanup_outcome", output.getvalue())
            self.assertIn("profile_step_summary=written", output.getvalue())

    def test_duplicate_diagnostic_artifact_keeps_first_exclusive_bytes(self):
        with tempfile.TemporaryDirectory(prefix="profile-artifact-first-") as raw:
            artifact = pathlib.Path(raw) / PROFILE.PROFILE_DIAGNOSTIC_NAME
            artifact.write_bytes(b"first bounded evidence\n")
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                PROFILE._write_profile_diagnostic_artifact(artifact, b"replacement evidence\n")
            self.assertEqual(artifact.read_bytes(), b"first bounded evidence\n")
            self.assertIn("retained first artifact", output.getvalue())


class FixedGuestCommandSourceTests(unittest.TestCase):
    def _compile_command(self, command: str, label: str) -> str:
        argv = shlex.split(command)
        self.assertGreaterEqual(len(argv), 4)
        self.assertEqual(argv[:3], ["python3", "-I", "-c"])
        compile(argv[3], f"<{label}>", "exec")
        return argv[3]

    def test_workspace_fixture_guest_commands_are_valid_fixed_python(self):
        expected = "A1B2C3D4E5F6"
        with tempfile.TemporaryDirectory(prefix="profile-command-source-") as temporary:
            workspace = pathlib.Path(temporary)
            instance = SimpleNamespace(owner_uid=os.getuid(), name="ci-profile")
            captured = []

            def capture_workspace_write(_instance, command, **_kwargs):
                captured.append(command)
                argv = shlex.split(command)
                self.assertEqual(argv[:3], ["python3", "-I", "-c"])
                source = argv[3]
                compile(source, "<workspace-fixture-command>", "exec")
                if "print(json.dumps" in source:
                    match = re.search(r"path='/workspace/([^']+)'", source)
                    self.assertIsNotNone(match)
                    evidence_path = workspace / match.group(1)
                    info = evidence_path.stat()
                    payload = evidence_path.read_bytes()
                    evidence = {
                        "device": info.st_dev, "inode": info.st_ino,
                        "size": info.st_size, "mode": stat.S_IMODE(info.st_mode),
                        # Guest-side IDs come from the fixed map, not the test runner.
                        "uid": 1000, "gid": 1000,
                        "regular": stat.S_ISREG(info.st_mode),
                        "mtime_ns": info.st_mtime_ns,
                        "content_b64": base64.b64encode(payload).decode("ascii"),
                        "content_truncated": False, "guest_open_elapsed_ns": 1,
                    }
                    return json.dumps(evidence, separators=(",", ":")).encode("ascii")
                if "path='/workspace/.profile-guest-fixture'" in source:
                    guest_output = workspace / ".profile-guest-fixture"
                    guest_output.write_text("guest-workspace-" + expected, encoding="ascii")
                    guest_output.chmod(0o600)
                return b""

            with (mock.patch.object(PROFILE, "profile_guest_exec",
                                    side_effect=capture_workspace_write),
                  mock.patch.object(PROFILE, "verify_profile_workspace_no_sync"),
                  mock.patch.object(PROFILE, "verify_profile_workspace_secondary_gid"),
                  mock.patch.object(PROFILE, "verify_profile_workspace_immediate_coherence")):
                PROFILE.verify_profile_workspace(instance, workspace, expected)
            # The fixture write and its independent pre-mutation guest identity
            # observation both use fixed Python workspace commands.
            self.assertEqual(len(captured), 2)
            for index, command in enumerate(captured):
                self.assertLessEqual(len(command.encode("utf-8")),
                                     PROFILE.PROFILE_GUEST_EXEC_COMMAND_LIMIT)
                self._compile_command(command, f"workspace-fixture-command-{index}")

            self._compile_command(PROFILE.profile_workspace_export_absence_command("safe-file"),
                                  "workspace-export-absence")
            with self.assertRaises(RuntimeError):
                PROFILE.profile_workspace_export_absence_command("../unsafe")

            source = PROFILE.profile_workspace_secondary_gid_script(expected, 1001)
            compile(source, "<workspace-secondary-gid-write>", "exec")

            secondary_bytes = ("secondary-guest-" + expected + "-host-edit").encode("ascii")
            host_evidence = {
                "regular": True, "uid": instance.owner_uid, "gid": 1002, "mode": 0o600,
                "content_b64": base64.b64encode(secondary_bytes).decode("ascii"),
                "content_truncated": False, "device": 1, "inode": 2,
                "size": len(secondary_bytes), "mtime_ns": 1, "host_read_elapsed_ns": 1,
            }
            guest_evidence = {
                **host_evidence, "uid": 1000, "gid": 1001,
                "guest_open_elapsed_ns": 1,
            }
            with (mock.patch.object(PROFILE, "profile_workspace_secondary_gid",
                                    return_value=(1002, 1001)),
                  mock.patch.object(PROFILE, "profile_workspace_host_file_evidence",
                                    return_value=host_evidence),
                  mock.patch.object(PROFILE, "profile_workspace_guest_file_evidence",
                                    return_value=guest_evidence)):
                PROFILE.verify_profile_workspace_secondary_gid_readback(
                    instance, workspace, expected)

            path = workspace / ".profile-guest-fixture"
            captured.clear()
            with (mock.patch.object(PROFILE, "profile_guest_exec",
                                    side_effect=capture_workspace_write),
                  mock.patch.object(PROFILE,
                                    "verify_profile_workspace_secondary_gid_readback")):
                PROFILE.verify_profile_workspace_readback(instance, path, expected)
            self.assertEqual(len(captured), 1)
            self._compile_command(captured.pop(), "workspace-fixture-readback")

    def test_named_profile_adapter_uses_shared_bidirectional_no_sync_probe(self):
        with tempfile.TemporaryDirectory(prefix="profile-workspace-no-sync-") as temporary:
            workspace = pathlib.Path(temporary)
            instance = SimpleNamespace(owner_uid=os.getuid(), name="ci-profile")
            phases = []

            def run_profile_workspace(current, command, *, phase):
                self.assertIs(current, instance)
                phases.append(phase)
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

            with (mock.patch.object(PROFILE, "profile_workspace_exec",
                                    side_effect=run_profile_workspace),
                  mock.patch.object(PROFILE.SYSTEM_ACCEPTANCE.os, "fsync",
                                    side_effect=AssertionError("no-sync probe called fsync"))):
                PROFILE.verify_profile_workspace_no_sync(instance, workspace)

            self.assertEqual(phases, [
                "profile_workspace_no_sync_host_observation",
                "profile_workspace_no_sync_guest_observation",
            ])
            self.assertEqual(list(workspace.iterdir()), [])

        persistence_source = PROFILE.SYSTEM_ACCEPTANCE.GUEST_PERSISTENCE_MARKER_SCRIPT
        self.assertIn("os.fsync(marker_fd)", persistence_source)
        self.assertIn("os.fsync(state_fd)", persistence_source)
        shared_writer = PROFILE.SYSTEM_ACCEPTANCE.guest_workspace_write_close_command(
            ".profile-guest-fixture", "guest-workspace-test-token")
        self.assertNotIn("os.fsync", shared_writer)

    def test_real_workspace_coherence_keeps_host_and_guest_identities_view_local(self):
        def exercise(identity_replacement=None):
            with tempfile.TemporaryDirectory(prefix="profile-view-local-identity-") as temporary:
                workspace = pathlib.Path(temporary)
                host_file = workspace / ".profile-coherence-fixture"
                instance = SimpleNamespace(owner_uid=os.getuid(), name="ci-profile")
                owner_gid = PROFILE.pwd.getpwuid(instance.owner_uid).pw_gid
                expected = "view-local-identity"
                expected_bytes = expected.encode("ascii")
                fd = os.open(host_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                try:
                    os.fchown(fd, -1, owner_gid)
                    os.write(fd, expected_bytes)
                finally:
                    os.close(fd)

                real_host_file_evidence = PROFILE.profile_workspace_host_file_evidence
                real_host_directory_evidence = PROFILE.profile_workspace_host_directory_evidence
                initial_host = real_host_file_evidence(host_file)
                initial_host_identity = (initial_host["device"], initial_host["inode"])

                def make_guest_evidence(leaf):
                    host = real_host_file_evidence(workspace / leaf)
                    return {
                        **host,
                        "device": host["device"] + 1_000_000_000,
                        "inode": host["inode"] + 1_000_000_000,
                        "uid": 1000, "gid": 1000,
                        "guest_open_elapsed_ns": 1,
                    }

                initial_guest = make_guest_evidence(host_file.name)
                initial_guest_identity = (
                    initial_guest["device"], initial_guest["inode"])
                self.assertNotEqual(initial_host_identity[0], initial_guest_identity[0])
                PROFILE.profile_workspace_require_file_security(
                    "test-initial-view-local-identity", initial_host, initial_guest,
                    owner_uid=instance.owner_uid, owner_gid=owner_gid, mode=0o600)
                self.assertEqual(
                    base64.b64decode(initial_host["content_b64"], validate=True), expected_bytes)
                self.assertEqual(
                    base64.b64decode(initial_guest["content_b64"], validate=True), expected_bytes)

                host_replaced = False
                guest_replaced = False

                def observe_host_file(path):
                    nonlocal host_replaced
                    evidence = real_host_file_evidence(path)
                    if (identity_replacement == "host" and path == host_file
                            and not host_replaced):
                        evidence["inode"] += 1
                        host_replaced = True
                    return evidence

                def observe_guest_file(_instance, leaf, *, phase):
                    nonlocal guest_replaced
                    evidence = make_guest_evidence(leaf)
                    if (identity_replacement == "guest" and leaf == host_file.name
                            and not guest_replaced):
                        evidence["inode"] += 1
                        guest_replaced = True
                    return evidence

                def execute_guest_fixture(_instance, command, *, phase):
                    argv = shlex.split(command)
                    self.assertEqual(argv[:3], ["python3", "-I", "-c"])
                    source = argv[3].replace("/workspace/", f"{workspace}/")
                    source = source.replace("st.st_uid!=1000", f"st.st_uid!={os.getuid()}")
                    source = source.replace("st.st_gid!=1000", f"st.st_gid!={os.getgid()}")
                    result = subprocess.run(
                        [sys.executable, "-I", "-c", source], stdin=subprocess.DEVNULL,
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=3, check=False)
                    if result.returncode:
                        raise RuntimeError(result.stderr.decode(errors="replace"))
                    return result.stdout

                def guest_directory(_instance, *, phase):
                    return real_host_directory_evidence(workspace)

                output = io.StringIO()
                with (mock.patch.object(PROFILE, "profile_workspace_host_file_evidence",
                                        side_effect=observe_host_file),
                      mock.patch.object(PROFILE, "profile_workspace_guest_file_evidence",
                                        side_effect=observe_guest_file),
                      mock.patch.object(PROFILE, "profile_workspace_guest_directory_evidence",
                                        side_effect=guest_directory),
                      mock.patch.object(PROFILE, "profile_workspace_exec",
                                        side_effect=execute_guest_fixture),
                      contextlib.redirect_stdout(output)):
                    if identity_replacement is None:
                        PROFILE.verify_profile_workspace_immediate_coherence(
                            instance, workspace, host_file, initial_host_identity,
                            initial_guest_identity, expected)
                    else:
                        with self.assertRaises(PROFILE.ProfileWorkspaceCoherenceError):
                            PROFILE.verify_profile_workspace_immediate_coherence(
                                instance, workspace, host_file, initial_host_identity,
                                initial_guest_identity, expected)

                records = [
                    json.loads(line.split("=", 1)[1])
                    for line in output.getvalue().splitlines()
                    if line.startswith("profile_workspace_coherence_evidence=")]
                self.assertTrue(records)
                if identity_replacement is None:
                    self.assertTrue(all(record["result"] == "PASS" for record in records))
                    first = records[0]
                    self.assertNotEqual(
                        first["host"]["device"], first["guest"]["device"])
                else:
                    self.assertEqual(records[0]["result"], "FAIL")
                    self.assertEqual(
                        records[0]["operation"], "host-append-then-new-guest-open")

        exercise()
        exercise("host")
        exercise("guest")

    def test_tui_runs_when_disk_persistence_fixture_setup_fails(self):
        output = io.StringIO()
        with (mock.patch.dict(PROFILE.PROFILE_SUMMARY_STAGES, {}, clear=True),
              mock.patch.object(PROFILE, "profile_guest_exec",
                                side_effect=RuntimeError("injected persistence failure")) as guest,
              mock.patch.object(PROFILE, "pty_tui") as tui,
              contextlib.redirect_stdout(output), contextlib.redirect_stderr(output)):
            marker, value, created, failure = PROFILE.qualify_profile_tui_independently(
                SimpleNamespace(name="ci-profile"), {"PATH": "/usr/bin"})
            tui_status = PROFILE.PROFILE_SUMMARY_STAGES["interactive_tui"]["status"]

        self.assertTrue(marker.startswith(".lm-system-accept-"))
        self.assertTrue(value.startswith("profile-disk-"))
        self.assertFalse(created)
        self.assertIn("guest disk-persistence fixture failed", failure)
        guest.assert_called_once()
        tui.assert_called_once()
        self.assertEqual(tui_status, "PASS")
        self.assertIn("continuing independent TUI/lifecycle checks", output.getvalue())

    def test_workspace_security_mismatches_are_not_coherence_failures(self):
        host = {"regular": True, "uid": 100, "gid": 202, "mode": 0o600}
        guest = {"regular": True, "uid": 1000, "gid": 1000, "mode": 0o600}
        with self.assertRaises(PROFILE.ProfileWorkspaceSecurityError):
            PROFILE.profile_workspace_require_file_security(
                "fixture", host, guest, owner_uid=101, owner_gid=202, mode=0o600)
        unsafe = dict(host, uid=101, mode=0o644)
        with self.assertRaises(PROFILE.ProfileWorkspaceSecurityError):
            PROFILE.profile_workspace_require_file_security(
                "fixture", unsafe, guest, owner_uid=101, owner_gid=202, mode=0o600)

    def test_workspace_missing_guest_file_is_functional_but_permission_denial_is_security(self):
        instance = SimpleNamespace(name="ci-profile", owner_uid=os.getuid())
        def execute_probe(_instance, command, **_kwargs):
            result = subprocess.run(
                shlex.split(command), capture_output=True, check=False, timeout=5)
            if result.returncode:
                raise RuntimeError("generated workspace probe failed")
            return result.stdout

        with mock.patch.object(PROFILE, "profile_guest_exec", side_effect=execute_probe):
            with self.assertRaises(PROFILE.ProfileWorkspaceCoherenceError):
                PROFILE.profile_workspace_exec(
                    instance,
                    "python3 -I -c 'import os; os.open(\"/no-such-workspace-fixture\",os.O_RDONLY)'",
                    phase="test")
        with mock.patch.object(PROFILE, "profile_guest_exec", side_effect=execute_probe):
            with self.assertRaises(PROFILE.ProfileWorkspaceSecurityError):
                PROFILE.profile_workspace_exec(
                    instance, "python3 -I -c 'raise PermissionError(13, \"denied\")'",
                    phase="test")

    def test_workspace_file_evidence_rejects_socket_and_reads_only_fixed_secondary_paths(self):
        instance = SimpleNamespace(name="ci-profile", owner_uid=os.getuid())
        with tempfile.TemporaryDirectory(prefix="workspace-special-file-") as temporary:
            root = pathlib.Path(temporary)
            secondary = root / ".profile-secondary-gid"
            secondary.mkdir()
            socket_path = secondary / "host"
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                listener.bind(str(socket_path))
                with self.assertRaises(PROFILE.ProfileWorkspaceSecurityError):
                    PROFILE.profile_workspace_host_file_evidence(socket_path)
                regular_info = SimpleNamespace(st_mode=stat.S_IFREG | 0o600)
                with (mock.patch.object(PROFILE.os, "lstat", return_value=regular_info),
                      mock.patch.object(
                          PROFILE.os, "open",
                          side_effect=OSError(errno.ENXIO, "replaced by special file")),
                      self.assertRaises(PROFILE.ProfileWorkspaceSecurityError)):
                    PROFILE.profile_workspace_host_file_evidence(socket_path)

                def local_guest_runner(leaf, local_path):
                    def execute_local_guest_probe(_instance, command, **_kwargs):
                        argv = shlex.split(command)
                        source = argv[3].replace(f"/workspace/{leaf}", str(local_path))
                        result = subprocess.run(
                            [sys.executable, "-I", "-c", source],
                            capture_output=True, check=False, timeout=5)
                        if result.returncode:
                            raise RuntimeError("local guest evidence probe failed")
                        return result.stdout
                    return execute_local_guest_probe

                with mock.patch.object(PROFILE, "profile_guest_exec",
                                       side_effect=local_guest_runner(
                                           ".profile-secondary-gid/host", socket_path)):
                    with self.assertRaises(PROFILE.ProfileWorkspaceSecurityError):
                        PROFILE.profile_workspace_guest_file_evidence(
                            instance, ".profile-secondary-gid/host", phase="test")
                with self.assertRaises(PROFILE.ProfileWorkspaceEvidenceInvalid):
                    PROFILE.profile_workspace_guest_file_evidence(
                        instance, ".profile-secondary-gid/../escape", phase="test")
            finally:
                listener.close()
            socket_path.unlink()
            for leaf in PROFILE.PROFILE_WORKSPACE_SECONDARY_GID_LEAVES:
                local_path = secondary / leaf.rsplit("/", 1)[1]
                local_path.write_text(leaf, encoding="ascii")
                with mock.patch.object(
                        PROFILE, "profile_guest_exec",
                        side_effect=local_guest_runner(leaf, local_path)):
                    evidence = PROFILE.profile_workspace_guest_file_evidence(
                        instance, leaf, phase="test")
                self.assertEqual(
                    base64.b64decode(evidence["content_b64"], validate=True),
                    leaf.encode("ascii"))

    def test_final_shutdown_records_missing_workspace_retention_as_mandatory_failure(self):
        root = pathlib.Path("/tmp/profile-final-down-test")
        instance = SimpleNamespace(
            vm_unit="lm-vm-profile-ci-profile.service",
            proxy_unit="lm-vm-profile-ci-profile-proxy.service",
            workspace_unit="lm-vm-profile-ci-profile-workspace.service",
            metrics_unit="lm-vm-profile-ci-profile-metrics.service",
            disk=root / "disk", seed=root / "seed", proxy_port_file=root / "proxy-port",
            workspace_socket=root / "workspace.sock", qmp_socket=root / "qmp.sock",
            metrics_socket=root / "metrics.sock", owner_uid=os.getuid())
        peer = SimpleNamespace(
            owner_uid=os.getuid(),
            vm_unit="lm-vm-profile-ci-profile-peer.service",
            proxy_unit="lm-vm-profile-ci-profile-peer-proxy.service",
            workspace_unit="lm-vm-profile-ci-profile-peer-workspace.service",
            metrics_unit="lm-vm-profile-ci-profile-peer-metrics.service")
        vm_state_calls = 0

        def service_state(unit):
            nonlocal vm_state_calls
            if unit == instance.vm_unit:
                vm_state_calls += 1
                return {"ActiveState": "active" if vm_state_calls == 1 else "inactive"}
            return {"ActiveState": "inactive"}

        def protected_lstat(path):
            if path in (instance.disk, instance.seed, root / "mapping.json"):
                return {"mode": stat.S_IFREG | 0o600}
            return None

        output = io.StringIO()
        with (mock.patch.dict(PROFILE.PROFILE_SUMMARY_STAGES, {}, clear=True),
              mock.patch.object(PROFILE, "PROFILE_JOB_MODE", "named-profile"),
              mock.patch.object(PROFILE, "PROFILE_STARTED", True),
              mock.patch.object(PROFILE, "PROFILE_VERIFIED_SHUTDOWN_DURATION_MS", None),
              mock.patch.object(PROFILE, "timed_run"),
              mock.patch.object(
                  PROFILE, "registered_profile_cleanup_identity", return_value={}),
              mock.patch.object(PROFILE, "_profile_shutdown_progress", return_value=None),
              mock.patch.object(PROFILE.SINGLETON_CI, "service_state", side_effect=service_state),
              mock.patch.object(PROFILE.SINGLETON_CI, "protected_path_lstat",
                                side_effect=protected_lstat),
              mock.patch.object(PROFILE, "profile_guest_exec", return_value=b""),
              mock.patch.object(
                  PROFILE, "profile_workspace_host_file_evidence",
                  side_effect=PROFILE.ProfileWorkspaceCoherenceError("fixture missing")),
              contextlib.redirect_stdout(output)):
            PROFILE.shutdown_profile_qualification(
                instance, peer, root / "workspace-marker", "a" * 32,
                root / "mapping.json", {}, "a" * 40)
            self.assertEqual(
                PROFILE.PROFILE_SUMMARY_STAGES["workspace_persistence"]["status"], "FAIL")
            self.assertFalse(PROFILE.PROFILE_STARTED)
        self.assertIn("workspace_marker_retained=false", output.getvalue())

    def test_profile_metrics_commands_are_fixed_and_syntactically_valid(self):
        commands = []
        responses = iter((
            json.dumps({"run_id": "a" * 32, "sequence": 1}).encode(),
            b"[{}]",
        ))
        with mock.patch.object(
                PROFILE, "profile_guest_exec",
                side_effect=lambda _instance, command, **_kwargs: (
                    commands.append(command), next(responses))[1]):
            self.assertEqual(PROFILE.profile_metrics_identity(SimpleNamespace()),
                             ("a" * 32, 1))
            self.assertEqual(PROFILE.profile_metrics_history(SimpleNamespace()), [{}])

        self.assertEqual(len(commands), 2)
        for index, command in enumerate(commands):
            source = self._compile_command(command, f"profile-metrics-{index}")
            self.assertIn("timeout=3", source)

    def test_privileged_workspace_preparation_source_is_static_and_compiles(self):
        function_source = inspect.getsource(PROFILE.prepare_profile_workspace_for_unit_only)
        function = ast.parse(function_source).body[0]
        script_assignment = next(
            node for node in ast.walk(function)
            if isinstance(node, ast.Assign)
            and any(isinstance(target, ast.Name) and target.id == "script"
                    for target in node.targets))
        script = ast.literal_eval(script_assignment.value)
        compile(script, "<profile-workspace-unit-only-preparation>", "exec")
        self.assertIn("control._prepare_profile_workspace(", script)
        self.assertIn('sys.argv[6] not in ("true","false")', script)


class ProfileGuestExecOpenSshTests(unittest.TestCase):
    def test_unbootstrap_shared_directory_snapshot_ignores_child_count_only(self):
        parent = pathlib.Path("/usr/libexec")
        before = {"device": 1, "inode": 2, "uid": 0, "gid": 0,
                  "mode": stat.S_IFDIR | 0o755, "nlink": 5, "size": 160}
        after = {**before, "nlink": 4, "size": 128}
        with mock.patch.object(PROFILE.SINGLETON_CI, "protected_path_lstat",
                               side_effect=(before, after)):
            self.assertEqual(PROFILE._protected_snapshot([parent]),
                             PROFILE._protected_snapshot([parent]))

        changed_identity = {**after, "inode": 3}
        with mock.patch.object(PROFILE.SINGLETON_CI, "protected_path_lstat",
                               return_value=changed_identity):
            changed_snapshot = PROFILE._protected_snapshot([parent])
        self.assertNotEqual(changed_snapshot, {parent: (
            {key: before[key] for key in ("device", "inode", "uid", "gid", "mode")}, None)})

    def test_public_cli_reaps_successful_child_after_pty_eof(self):
        with tempfile.TemporaryDirectory(prefix="public-cli-pty-eof-") as temporary:
            root = pathlib.Path(temporary)
            fake_lab = root / "lab"
            fake_lab.write_text(
                "#!/bin/sh\nprintf 'public-cli-complete\\n'\nexit 0\n",
                encoding="ascii")
            fake_lab.chmod(0o755)
            with (mock.patch.object(PROFILE, "REPO", root),
                  mock.patch.object(PROFILE.os, "write",
                                    side_effect=lambda _fd, payload: len(payload))):
                result = PROFILE.run_public_cli_approved(["status"], timeout=5)

        self.assertEqual(result.returncode, 0)
        self.assertIn(b"public-cli-complete", result.stdout)
        self.assertEqual(PROFILE.PROFILE_LAST_COMMAND_RESULT["returncode"], 0)

    def test_public_cli_drains_all_output_after_child_exit(self):
        with tempfile.TemporaryDirectory(prefix="public-cli-pty-drain-") as temporary:
            root = pathlib.Path(temporary)
            fake_lab = root / "lab"
            fake_lab.write_text(
                "#!/usr/bin/python3\n"
                "import os\n"
                "payload = b'x' * 10000 + b'final-output-marker\\n'\n"
                "view = memoryview(payload)\n"
                "while view:\n"
                "    view = view[os.write(1, view):]\n",
                encoding="ascii")
            fake_lab.chmod(0o755)
            with (mock.patch.object(PROFILE, "REPO", root),
                  mock.patch.object(PROFILE.os, "write",
                                    side_effect=lambda _fd, payload: len(payload))):
                result = PROFILE.run_public_cli_approved(["status"], timeout=5)

        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.count(b"x"), 10000)
        self.assertTrue(result.stdout.endswith(b"final-output-marker\r\n"))

    def test_public_cli_timeout_bounds_term_escalation_and_reaps_pty_child(self):
        with tempfile.TemporaryDirectory(prefix="public-cli-pty-timeout-") as temporary:
            root = pathlib.Path(temporary)
            fake_lab = root / "lab"
            pid_path = root / "lab.pid"
            fake_lab.write_text(
                "#!/usr/bin/python3\n"
                "import os,signal,time\n"
                "signal.signal(signal.SIGTERM,signal.SIG_IGN)\n"
                f"open({str(pid_path)!r},'w').write(str(os.getpid()))\n"
                "while True: time.sleep(0.05)\n",
                encoding="ascii")
            fake_lab.chmod(0o755)
            started = time.monotonic()
            with (mock.patch.object(PROFILE, "REPO", root),
                  mock.patch.object(PROFILE.os, "write",
                                    side_effect=lambda _fd, payload: len(payload)),
                  self.assertRaises(subprocess.TimeoutExpired)):
                PROFILE.run_public_cli_approved(["status"], timeout=0.2)
            elapsed = time.monotonic() - started

            child_pid = int(pid_path.read_text(encoding="ascii"))
            self.assertLess(elapsed, 3.0)
            with self.assertRaises(ChildProcessError):
                os.waitpid(child_pid, os.WNOHANG)

    def test_profile_tui_waits_for_prompt_then_uses_unique_dialog_q_confirmation(self):
        with tempfile.TemporaryDirectory(prefix="profile-tui-state-") as temporary:
            root = pathlib.Path(temporary)
            fake_lab = root / "lab"
            fake_lab.write_text(
                "#!/usr/bin/python3\n"
                "import os,select,time,tty\n"
                "tty.setraw(0)\n"
                "os.write(1,b'checking OpenCode prerequisites...\\r\\n')\n"
                "ready,_,_=select.select([0],[],[],0.2)\n"
                "if ready: raise SystemExit(91)\n"
                "time.sleep(0.15)\n"
                "os.write(1,b'Ask anything'+b' ordinary readiness tail '*8)\n"
                "if os.read(0,1)!=b'\\x03': raise SystemExit(91)\n"
                "os.write(1,b'\\r\\nClose Little Mester?'+b' ordinary dialog tail '*8+b'\\r\\n')\n"
                "if os.read(0,1)!=b'q': raise SystemExit(92)\n",
                encoding="ascii")
            fake_lab.chmod(0o755)
            with mock.patch.object(PROFILE, "REPO", root):
                PROFILE.pty_tui({"PATH": "/usr/bin"}, timeout=5)

    def test_tui_does_not_accept_an_exit_dialog_emitted_before_ctrl_c(self):
        import pexpect

        with tempfile.TemporaryDirectory(prefix="profile-tui-preinterrupt-dialog-") as temporary:
            root = pathlib.Path(temporary)
            fake_lab = root / "lab"
            pid_path = root / "tui.pid"
            fake_lab.write_text(
                "#!/usr/bin/python3\n"
                "import os,signal,time,tty\n"
                "tty.setraw(0)\n"
                "signal.signal(signal.SIGTERM,signal.SIG_IGN)\n"
                f"open({str(pid_path)!r},'w').write(str(os.getpid()))\n"
                "os.write(1,b'Ask anything\\r\\nClose Little Mester?')\n"
                "if os.read(0,1)!=b'\\x03': raise SystemExit(91)\n"
                "while True: time.sleep(1)\n",
                encoding="ascii")
            fake_lab.chmod(0o755)
            children = []
            real_spawn = pexpect.spawn

            def capture_spawn(*args, **kwargs):
                child = real_spawn(*args, **kwargs)
                children.append(child)
                return child

            with (mock.patch.object(pexpect, "spawn", side_effect=capture_spawn),
                  self.assertRaisesRegex(
                      PROFILE.TUI_ACCEPTANCE.TuiAcceptanceError,
                      "unique exit-confirmation dialog")):
                PROFILE.TUI_ACCEPTANCE.qualify_tui(
                    [str(fake_lab)], {"PATH": "/usr/bin"}, readiness_timeout=2,
                    dialog_timeout=0.2, cleanup_timeout=0.4)

            self.assertEqual(len(children), 1)
            child = children[0]
            self.assertTrue(child.closed, "pre-interrupt false-positive left the PTY open")
            self.assertEqual(child.signalstatus, signal.SIGKILL)
            pid = int(pid_path.read_text(encoding="ascii"))
            self.assertEqual(pid, child.pid)
            with self.assertRaises(ChildProcessError):
                os.waitpid(pid, os.WNOHANG)

    def test_tui_readiness_timeout_kills_and_reaps_the_real_pty_child(self):
        import pexpect

        with tempfile.TemporaryDirectory(prefix="profile-tui-timeout-") as temporary:
            root = pathlib.Path(temporary)
            fake_lab = root / "lab"
            pid_path = root / "tui.pid"
            fake_lab.write_text(
                "#!/usr/bin/python3\n"
                "import os,signal,time\n"
                "signal.signal(signal.SIGTERM,signal.SIG_IGN)\n"
                f"open({str(pid_path)!r},'w').write(str(os.getpid()))\n"
                "while True: time.sleep(1)\n",
                encoding="ascii")
            fake_lab.chmod(0o755)
            children = []
            real_spawn = pexpect.spawn

            def capture_spawn(*args, **kwargs):
                child = real_spawn(*args, **kwargs)
                children.append(child)
                return child

            with (mock.patch.object(pexpect, "spawn", side_effect=capture_spawn),
                  self.assertRaisesRegex(
                      PROFILE.TUI_ACCEPTANCE.TuiAcceptanceError,
                      "did not reach the Ask anything prompt")):
                PROFILE.TUI_ACCEPTANCE.qualify_tui(
                    [str(fake_lab)], {"PATH": "/usr/bin"},
                    readiness_timeout=0.2, cleanup_timeout=0.4)

            self.assertEqual(len(children), 1)
            child = children[0]
            self.assertTrue(child.closed, "timeout left the real PTY child open")
            self.assertEqual(child.signalstatus, signal.SIGKILL,
                             "timeout cleanup did not escalate and stop the PTY process")
            pid = int(pid_path.read_text(encoding="ascii"))
            self.assertEqual(pid, child.pid)
            with self.assertRaises(ChildProcessError):
                os.waitpid(pid, os.WNOHANG)

    def test_tui_output_budget_exception_kills_and_reaps_the_real_pty_child(self):
        import pexpect

        with tempfile.TemporaryDirectory(prefix="profile-tui-output-budget-") as temporary:
            root = pathlib.Path(temporary)
            pid_path = root / "tui.pid"
            fixture = ROOT / "tests/fixtures/profile-tui-output-budget.py"
            children = []
            real_spawn = pexpect.spawn

            def capture_spawn(*args, **kwargs):
                child = real_spawn(*args, **kwargs)
                children.append(child)
                return child

            started = time.monotonic()
            with (mock.patch.object(pexpect, "spawn", side_effect=capture_spawn),
                  self.assertRaisesRegex(
                      PROFILE.TUI_ACCEPTANCE.TuiAcceptanceError,
                      "exceeded its bounded terminal output")):
                PROFILE.TUI_ACCEPTANCE.qualify_tui(
                    ["/usr/bin/python3", "-I", str(fixture), str(pid_path)],
                    {"PATH": "/usr/bin"}, readiness_timeout=2,
                    cleanup_timeout=0.5)

            elapsed = time.monotonic() - started
            self.assertLess(elapsed, 4.0, "output-budget cleanup exceeded its bound")
            self.assertEqual(len(children), 1)
            child = children[0]
            self.assertTrue(child.closed, "output-budget failure left the real PTY child open")
            self.assertEqual(child.signalstatus, signal.SIGKILL,
                             "output-budget cleanup did not escalate against the TERM-resistant child")
            pid = int(pid_path.read_text(encoding="ascii"))
            self.assertEqual(pid, child.pid)
            with self.assertRaises(ChildProcessError):
                os.waitpid(pid, os.WNOHANG)

    def test_static_cancellation_runner_rejects_unsafe_timeout_fixture_paths(self):
        runner = ROOT / "tests/fixtures/profile-system-vm-guest-command-runner.py"
        with tempfile.TemporaryDirectory(prefix="cancel-runner-timeout-path-") as temporary:
            root = pathlib.Path(temporary)
            symlink = root / "timeout"
            symlink.symlink_to("/usr/bin/timeout")
            invalid_paths = (
                "relative-timeout", str(root / ".." / "escape-timeout"),
                str(root / "unsafe\ntimeout"), str(root / "missing" / "timeout"),
                str(symlink),
            )
            for invalid_path in invalid_paths:
                with self.subTest(timeout_binary=invalid_path):
                    result = subprocess.run(
                        ["/usr/bin/python3", "-I", str(runner),
                         str(ROOT / "lib/vm/system-vm.py"),
                         str(ROOT / "tests/fixtures/profile-ssh-guest-command.py"),
                         str(root / "record"), "2222", str(root / "identity"),
                         str(root / "known-hosts"), str(root / "runtime"), invalid_path],
                        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE, timeout=3, check=False)
                    self.assertEqual(result.returncode, 1)
                    self.assertIn(b"GNU timeout fixture", result.stderr)

    def test_retired_singleton_tui_route_refuses_and_profile_tui_uses_shared_contract(self):
        with tempfile.TemporaryDirectory(prefix="shared-tui-adapters-") as temporary:
            root = pathlib.Path(temporary)
            with (mock.patch.object(PROFILE.TUI_ACCEPTANCE, "qualify_tui") as profile_check,
                  mock.patch.object(PROFILE, "REPO", root)):
                with self.assertRaisesRegex(
                        PROFILE.SYSTEM_ACCEPTANCE.AcceptanceError,
                        "fixed-singleton acceptance is retired"):
                    PROFILE.SYSTEM_ACCEPTANCE.accept(root)
                env = {"PATH": "/usr/bin", "TERM": "xterm-256color"}
                PROFILE.pty_tui(env, timeout=17)

        profile_check.assert_called_once()
        self.assertEqual(profile_check.call_args.args[0],
                         [str(root / "lab"), "vm", "profile", "tui", PROFILE.PROFILE_NAME])
        self.assertEqual(profile_check.call_args.kwargs["readiness_timeout"], 17)

    def test_hosted_profile_lane_qualifies_the_public_read_only_verification_route(self):
        source = inspect.getsource(PROFILE.qualification_enrolled)
        qualification = inspect.getsource(PROFILE.qualification)
        teardown = inspect.getsource(PROFILE.qualify_public_profile_control_teardown)
        self.assertIn("run_public_cli_approved", qualification)
        self.assertIn('["bootstrap"]', qualification)
        self.assertIn("qualify_public_profile_control_teardown", source)
        self.assertIn("public_profile_verify", source)
        self.assertIn("profile_signature", qualification)
        self.assertIn("capture_diagnostics=True).stdout.splitlines()", qualification)
        self.assertIn("protected_file_bytes(TRUST_KEY, limit=4096)", qualification)
        self.assertIn("protected_file_bytes(TRUST_KEY, limit=4096)", teardown)
        self.assertNotIn("TRUST_KEY.read_bytes()", qualification + teardown)
        self.assertNotIn("create_test_signed_bundle", qualification)
        self.assertIn("public_profile_verify", PROFILE.PROFILE_SUMMARY_STAGE_SPECS)
        self.assertEqual(PROFILE.PROFILE_SUMMARY_STAGE_DEPENDENCIES[
            "public_profile_verify"], ("profile_vm_start",))
        self.assertIn("public_profile_verify",
                      PROFILE.PROFILE_SUMMARY_STAGE_DEPENDENCIES["profile_functional"])
        self.assertEqual(PROFILE.PROFILE_SUMMARY_STAGE_DEPENDENCIES[
            "named_profile_development"], ("profile_vm_start",))
        self.assertIn("named_profile_development",
                      PROFILE.PROFILE_SUMMARY_STAGE_DEPENDENCIES["profile_functional"])
        self.assertEqual(
            PROFILE.PROFILE_SUMMARY_STAGE_DEPENDENCIES["native_mcp_store_prepare"],
            ("profile_vm_start",))
        self.assertIn(
            "native_mcp_store_prepare",
            PROFILE.PROFILE_SUMMARY_STAGE_DEPENDENCIES["profile_functional"])
        self.assertIn("populated_mcp_update",
                      PROFILE.PROFILE_SUMMARY_STAGE_DEPENDENCIES["profile_functional"])
        with mock.patch.object(PROFILE, "PROFILE_JOB_MODE", "workspace-services-only"):
            not_applicable = PROFILE._profile_summary_not_applicable()
        self.assertIn("named_profile_development", not_applicable)
        self.assertIn("native_mcp_store_prepare", not_applicable)
        self.assertIn("populated_mcp_update", not_applicable)

        with mock.patch.dict(PROFILE.PROFILE_SUMMARY_STAGES, {}, clear=True):
            PROFILE.record_profile_stage(
                "profile_vm_start", "PASS", reason="VM readiness passed", duration_ms=10)
            PROFILE.record_profile_stage(
                "public_profile_verify", "PASS",
                reason="public read-only verification passed", duration_ms=5)
            PROFILE.record_profile_stage(
                "native_mcp_store_prepare", "PASS",
                reason="private assigned-store directory prepared", duration_ms=3)
            PROFILE.record_profile_stage(
                "populated_mcp_update", "PASS",
                reason=("same MCP bundle persistence; different-bundle compatibility "
                        "NOT TESTED"),
                duration_ms=7)
            rendered = PROFILE.render_profile_step_summary()
        self.assertIn("| Public read-only profile verification | functional | PASS | 0.005s |",
                      rendered)
        self.assertIn(
            "same MCP bundle persistence; different-bundle compatibility NOT TESTED",
            rendered)

    def test_profile_run_capture_diagnostics_returns_text(self):
        completed = subprocess.CompletedProcess(
            ["/usr/bin/true"], 0, b"0:0:700:directory\n", b"")
        with mock.patch.object(PROFILE.STAGE_REPORTING, "run_process",
                               return_value=completed):
            result = PROFILE.run(["/usr/bin/true"], capture_diagnostics=True)

        self.assertEqual(result.stdout, "0:0:700:directory\n")
        self.assertIsInstance(result.stdout, str)

    def test_named_profile_kvm_lane_qualifies_guest_local_first_boot(self):
        source = inspect.getsource(PROFILE.qualification_enrolled)
        guest_local = inspect.getsource(PROFILE.qualify_guest_local_profile_first_boot)
        self.assertIn("qualify_guest_local_profile_first_boot(owner_uid, sha, env)", source)
        self.assertIn('"guest_local_first_boot"', guest_local)
        self.assertIn('"--workspace", "guest-local"', guest_local)
        self.assertIn('mapping.get("workspace") == {"kind": "guest-local"}', guest_local)
        self.assertIn("workspace_state.get(\"ActiveState\")", guest_local)
        self.assertIn("instance.workspace_dropin", guest_local)
        self.assertIn('str(instance.workspace_socket) + ".pid"', guest_local)
        self.assertIn("profile_guest_exec(", guest_local)
        self.assertIn("guest-local-workspace-write=PASS", guest_local)
        self.assertIn("guest-local-workspace-persist=PASS", guest_local)
        self.assertIn("profile_names=PROFILE_QUALIFICATION_NAMES", source)
        self.assertIn(PROFILE.PROFILE_GUEST_LOCAL_NAME, PROFILE.PROFILE_QUALIFICATION_NAMES)
        self.assertEqual(
            PROFILE.PROFILE_SUMMARY_STAGE_DEPENDENCIES["guest_local_first_boot"],
            ("profile_install", "workspace_unit"))
        self.assertIn(
            "guest_local_first_boot",
            PROFILE.PROFILE_SUMMARY_STAGE_DEPENDENCIES["profile_functional"])
        with mock.patch.object(PROFILE, "PROFILE_JOB_MODE", "workspace-services-only"):
            self.assertIn("guest_local_first_boot",
                          PROFILE._profile_summary_not_applicable())

    def test_forced_stop_restart_uses_supported_shared_timed_run_reporting(self):
        restart = PROFILE.Stage.PROFILE_FORCED_STOP_RECOVERY_RESTART
        source = inspect.getsource(PROFILE.qualification_enrolled)
        self.assertIn("restart_result = timed_run(", source)
        self.assertIn("PROFILE_FORCED_STOP_RECOVERY_RESTART", source)

        with mock.patch.object(PROFILE, "run", wraps=PROFILE.run) as shared_run:
            result = PROFILE.timed_run(restart, ["/usr/bin/true"], timeout=5)

        self.assertEqual(result.returncode, 0)
        shared_run.assert_called_once()
        self.assertIs(shared_run.call_args.kwargs["stage"], restart)
        self.assertIsNotNone(shared_run.call_args.kwargs["reporter"])
        self.assertEqual(shared_run.call_args.kwargs["progress_interval"], 15)

    def test_interactive_qualification_does_not_modify_guest_shell_init(self):
        instance = SimpleNamespace(name="ci-profile")
        result = {"session_established": True, "input_delivered": True,
                  "command_executed": True, "completed": True, "ssh_exit_code": 0}
        with mock.patch.object(PROFILE, "pty_ssh", return_value=result) as pty_ssh:
            self.assertEqual(PROFILE.qualify_profile_interactive_ssh(
                instance, {"PATH": "/usr/bin"}), result)
        call = pty_ssh.call_args
        self.assertRegex(call.kwargs["command_token"], r"^[a-f0-9]{32}$")
        self.assertEqual(call.args[0], {"PATH": "/usr/bin"})
        self.assertNotIn("shell_readiness", inspect.getsource(
            PROFILE.qualify_profile_interactive_ssh))
        self.assertNotIn(".bashrc", inspect.getsource(PROFILE.pty_ssh))

    def test_functional_stage_summary_keeps_reached_and_unreached_semantics(self):
        source = inspect.getsource(PROFILE.qualification_enrolled)
        self.assertIn("qualify_profile_noninteractive_guest_exec(", source)
        self.assertIn("qualify_profile_interactive_ssh(", source)
        self.assertIn("qualify_profile_tui_independently(", source)

        with (mock.patch.dict(PROFILE.PROFILE_SUMMARY_STAGES, {}, clear=True),
              mock.patch.object(PROFILE, "PROFILE_JOB_MODE", "named-profile")):
            PROFILE.record_profile_stage(
                "profile_vm_start", "PASS", reason="VM readiness passed", duration_ms=281707)
            PROFILE.record_profile_stage(
                "noninteractive_guest_exec", "PASS",
                reason="public bounded guest command preserved exact stdout", duration_ms=120)
            PROFILE.record_profile_stage(
                "guest_timeout", "FAIL", reason="managed timeout identity did not qualify",
                duration_ms=880)
            PROFILE.record_profile_stage(
                "interactive_ssh", "FAIL", reason="public interactive route timed out",
                duration_ms=95185)
            PROFILE.record_profile_stage(
                "interactive_tui", "FAIL", reason="public TUI route timed out",
                duration_ms=45120)
            rendered = PROFILE.render_profile_step_summary()
            self.assertEqual(PROFILE._mandatory_functional_failure()[0], "FAIL")
        self.assertIn("| Production VM readiness | functional | PASS | 281.707s |", rendered)
        self.assertIn("| Noninteractive guest execution | functional | PASS | 0.120s |", rendered)
        self.assertIn("| Guest GNU timeout qualification | functional | FAIL | 0.880s |", rendered)
        self.assertIn("| Interactive SSH session | functional | FAIL | 95.185s |", rendered)
        self.assertIn("| Interactive TUI route | functional | FAIL | 45.120s |", rendered)
        self.assertIn("Functional acceptance: **FAIL**", rendered)

    def test_noninteractive_guest_exec_requires_exact_public_stdout(self):
        instance = SimpleNamespace(name="ci-profile", owner_uid=os.getuid())
        observed = []

        def guest_exec(_instance, command, *, phase, timeout):
            observed.append((command, phase, timeout))
            match = re.fullmatch(
                r"printf '%s' (LM_PROFILE_GUEST_EXECUTED_[a-f0-9]{32})", command)
            self.assertIsNotNone(match)
            self.assertEqual(phase, "profile_guest_noninteractive_exec")
            self.assertEqual(timeout, 30)
            return match.group(1).encode("ascii")

        report = io.StringIO()
        with (mock.patch.object(PROFILE, "profile_guest_exec", side_effect=guest_exec),
              contextlib.redirect_stdout(report)):
            result = PROFILE.qualify_profile_noninteractive_guest_exec(instance)
        self.assertRegex(result.decode("ascii"), r"^LM_PROFILE_GUEST_EXECUTED_[a-f0-9]{32}$")
        self.assertIn("profile_guest_noninteractive_exec=PASS exact_stdout=true", report.getvalue())
        self.assertEqual(len(observed), 1)

        with mock.patch.object(PROFILE, "profile_guest_exec", return_value=b"wrong"), \
              self.assertRaisesRegex(RuntimeError, "unexpected output"):
            PROFILE.qualify_profile_noninteractive_guest_exec(instance)

    def test_profile_guest_timeout_identity_uses_bounded_shared_gnu_contract(self):
        version_output = (
            b"timeout (GNU coreutils) 9.7\n"
            b"Copyright wording may vary across supported coreutils releases.\n")
        identity_output = (
            b"resolved_path=/usr/bin/gnutimeout\n"
            b"package_owner=gnu-coreutils: /usr/bin/gnutimeout\n"
            b"package_version=9.7-1ubuntu2\nversion_output_begin\n" + version_output)
        expected = {
            "path": "/usr/bin/timeout", "resolved_path": "/usr/bin/gnutimeout",
            "package": "gnu-coreutils", "package_version": "9.7-1ubuntu2",
            "version": "9.7",
        }
        self.assertEqual(PROFILE._parse_profile_guest_timeout_identity(identity_output), expected)
        self.assertEqual(PROFILE.parse_gnu_timeout_version(version_output), "9.7")
        self.assertIsNone(PROFILE.parse_gnu_timeout_version(
            b"notice: GNU timeout\ntimeout (GNU coreutils) 9.7\n"))
        self.assertIsNone(PROFILE.parse_gnu_timeout_version(
            b"timeout (uutils coreutils) 0.0\n"))
        self.assertIsNone(PROFILE.parse_gnu_timeout_version(
            b"x" * (PROFILE.GNU_TIMEOUT_VERSION_OUTPUT_LIMIT + 1)))
        for bad in (
                identity_output.replace(b"/usr/bin/gnutimeout", b"/usr/bin/timeout", 1),
                identity_output.replace(b"gnu-coreutils: /usr/bin/gnutimeout", b"uutils: /usr/bin/timeout"),
                identity_output.replace(b"package_version=9.7-1ubuntu2", b"package_version=unknown")):
            self.assertIsNone(PROFILE._parse_profile_guest_timeout_identity(bad))

    def test_profile_guest_timeout_qualification_keeps_live_timeout_separate_from_exec(self):
        temporary = tempfile.TemporaryDirectory(prefix="profile-timeout-contract-")
        self.addCleanup(temporary.cleanup)
        instance = SimpleNamespace(
            name="ci-profile", owner_uid=os.getuid(),
            workspace_path=pathlib.Path(temporary.name))
        identity_output = (
            b"resolved_path=/usr/bin/gnutimeout\n"
            b"package_owner=gnu-coreutils: /usr/bin/gnutimeout\n"
            b"package_version=9.7-1ubuntu2\nversion_output_begin\n"
            b"timeout (GNU coreutils) 9.7\nCopyright changed\n")
        parent = {"pid": 100, "ppid": 99, "pgid": 99, "sid": 90, "starttime": 1000}
        descendant = {"pid": 101, "ppid": 100, "pgid": 99, "sid": 90, "starttime": 1001}
        inspection = json.dumps({
            "records": [parent, descendant], "before": [None, None],
            "after": [None, None], "cleanup_signals": [],
            "record_errors": [], "anchors_removed": True,
        }, separators=(",", ":")).encode("ascii")
        calls = []

        def guest_exec(_instance, command, *, phase, timeout):
            calls.append((command, phase, timeout))
            if phase == "profile_guest_timeout_behavior":
                time.sleep(0.85)
                raise PROFILE.ProfileGuestExecError(
                    "public profile guest command failed (255)", route_status=255,
                    stdout=PROFILE.GNU_TIMEOUT.FIXTURE_READY_LINE)
            if phase == "profile_guest_timeout_behavior_inspection":
                return inspection
            return identity_output

        with (mock.patch.object(PROFILE, "profile_guest_exec", side_effect=guest_exec),
              mock.patch.object(PROFILE, "_profile_ssh_staging_directories", return_value=()),
              contextlib.redirect_stdout(io.StringIO())):
            PROFILE.qualify_profile_guest_timeout(instance)

        self.assertEqual([item[1] for item in calls], [
            "profile_guest_timeout_tool_qualification",
            "profile_guest_timeout_behavior",
            "profile_guest_timeout_behavior_inspection",
        ])
        self.assertEqual(calls[1][2], 1,
                         "the managed public exec timeout must be the tested remote deadline")
        command = shlex.split(calls[1][0])
        self.assertEqual(command[:2], ["/usr/bin/python3", "-I"])
        self.assertEqual(command[3], "timeout-parent-exits")
        self.assertTrue(command[2].startswith("/workspace/.lm-profile-timeout-fixture-"))
        self.assertTrue(command[4].startswith("/workspace/.lm-profile-timeout-"))
        self.assertEqual(calls[2][2], 20)
        self.assertEqual(shlex.split(calls[2][0])[3], "inspect-timeout")
        self.assertEqual(list(pathlib.Path(temporary.name).iterdir()), [])

    def test_profile_guest_timeout_null_and_malformed_inspection_cannot_qualify(self):
        malformed_roots = (
            None, [], {}, {"records": []},
            {"records": "not-a-list"},
        )
        for evidence in malformed_roots:
            with self.subTest(evidence=evidence):
                self.assertFalse(
                    PROFILE._profile_timeout_inspection_evidence_valid(evidence))

        temporary = tempfile.TemporaryDirectory(prefix="profile-timeout-null-evidence-")
        self.addCleanup(temporary.cleanup)
        instance = SimpleNamespace(
            name="ci-profile", owner_uid=os.getuid(),
            workspace_path=pathlib.Path(temporary.name))
        identity_output = (
            b"resolved_path=/usr/bin/gnutimeout\n"
            b"package_owner=gnu-coreutils: /usr/bin/gnutimeout\n"
            b"package_version=9.7-1ubuntu2\nversion_output_begin\n"
            b"timeout (GNU coreutils) 9.7\n")
        calls = []

        def guest_exec(_instance, command, *, phase, timeout):
            calls.append((command, phase, timeout))
            if phase == "profile_guest_timeout_tool_qualification":
                return identity_output
            if phase == "profile_guest_timeout_behavior":
                time.sleep(0.85)
                raise PROFILE.ProfileGuestExecError(
                    "public profile guest command failed (255)", route_status=255,
                    stdout=PROFILE.GNU_TIMEOUT.FIXTURE_READY_LINE)
            return b"null\n"

        report = io.StringIO()
        with (mock.patch.object(PROFILE, "profile_guest_exec", side_effect=guest_exec),
              mock.patch.object(PROFILE, "_profile_ssh_staging_directories", return_value=()),
              contextlib.redirect_stdout(report),
              self.assertRaisesRegex(
                  RuntimeError, "process evidence is malformed or incomplete")):
            PROFILE.qualify_profile_guest_timeout(instance)

        self.assertEqual([call[1] for call in calls], [
            "profile_guest_timeout_tool_qualification",
            "profile_guest_timeout_behavior",
            "profile_guest_timeout_behavior_inspection",
        ])
        self.assertNotIn("profile_guest_timeout_behavior=PASS", report.getvalue())
        self.assertEqual(list(pathlib.Path(temporary.name).iterdir()), [])

    def test_profile_guest_timeout_checks_credentials_even_if_remote_inspection_fails(self):
        temporary = tempfile.TemporaryDirectory(prefix="profile-timeout-failure-")
        self.addCleanup(temporary.cleanup)
        instance = SimpleNamespace(
            name="ci-profile", owner_uid=os.getuid(),
            workspace_path=pathlib.Path(temporary.name))
        identity_output = (
            b"resolved_path=/usr/bin/gnutimeout\n"
            b"package_owner=gnu-coreutils: /usr/bin/gnutimeout\n"
            b"package_version=9.7-1ubuntu2\nversion_output_begin\n"
            b"timeout (GNU coreutils) 9.7\n")
        phases = []

        def guest_exec(_instance, command, *, phase, timeout):
            phases.append((phase, command, timeout))
            if phase == "profile_guest_timeout_tool_qualification":
                return identity_output
            if phase == "profile_guest_timeout_behavior":
                time.sleep(0.85)
                raise PROFILE.ProfileGuestExecError(
                    "remote timeout disconnected the SSH command", route_status=255,
                    stdout=PROFILE.GNU_TIMEOUT.FIXTURE_READY_LINE)
            raise RuntimeError("injected guest inspection failure")

        with (mock.patch.object(PROFILE, "profile_guest_exec", side_effect=guest_exec),
              mock.patch.object(PROFILE, "_profile_ssh_staging_directories",
                                side_effect=[(), ()]) as credentials,
              contextlib.redirect_stdout(io.StringIO()),
              self.assertRaisesRegex(RuntimeError, "remote timeout identity inspection failed")):
            PROFILE.qualify_profile_guest_timeout(instance)

        self.assertEqual(credentials.call_count, 2,
                         "credential cleanup must run even after guest inspection fails")
        self.assertEqual([item[0] for item in phases], [
            "profile_guest_timeout_tool_qualification",
            "profile_guest_timeout_behavior",
            "profile_guest_timeout_behavior_inspection",
        ])
        self.assertEqual(phases[1][2], 1)
        self.assertEqual(list(pathlib.Path(temporary.name).iterdir()), [])

    def test_profile_guest_exec_classifies_public_transport_deadline_separately(self):
        instance = SimpleNamespace(name="ci-profile", owner_uid=os.getuid())
        command_result = subprocess.CompletedProcess(
            ["lab"], 124, stdout=b"", stderr=b"guest command timed out after 1 seconds\n")
        with mock.patch.object(PROFILE.STAGE_REPORTING, "run_process",
                               return_value=command_result) as run_process:
            with self.assertRaises(PROFILE.ProfileGuestExecError) as raised:
                PROFILE._public_profile_guest_exec(instance, "true", timeout=1)
        self.assertEqual(raised.exception.route_status, 124)
        self.assertTrue(raised.exception.local_transport_deadline)
        self.assertEqual(run_process.call_args.args[0], [
            str(PROFILE.REPO / "lab"), "vm", "profile", "exec", "ci-profile",
            "--timeout", "1", "--", "/bin/bash", "-lc", "true",
        ])

        command_result.returncode = 255
        command_result.stderr = b""
        with mock.patch.object(PROFILE.STAGE_REPORTING, "run_process",
                               return_value=command_result):
            with self.assertRaises(PROFILE.ProfileGuestExecError) as raised:
                PROFILE._public_profile_guest_exec(instance, "true", timeout=1)
        self.assertEqual(raised.exception.route_status, 255)
        self.assertFalse(raised.exception.local_transport_deadline)

    def test_bounded_noninteractive_exec_over_real_openssh(self):
        """Exercise quoting, streams, stdin, status, timeout, and cleanup via sshd."""
        if os.getuid() == 0 or os.geteuid() == 0:
            self.skipTest("run the local OpenSSH exec regression as an unprivileged user")
        if not pathlib.Path("/usr/bin/ssh").is_file():
            self.fail("required profile OpenSSH regression lacks /usr/bin/ssh")

        contract_spec = importlib.util.spec_from_file_location(
            "profile_exec_openssh_fixture", ROOT / "tests/ci-kvm-contract.test.py")
        if contract_spec is None or contract_spec.loader is None:
            self.fail("local OpenSSH fixture source is unavailable")
        contract = importlib.util.module_from_spec(contract_spec)
        sys.modules[contract_spec.name] = contract
        contract_spec.loader.exec_module(contract)
        ssh_fixture = contract.LocalSshReadinessTests
        system_vm_spec = importlib.util.spec_from_file_location(
            "profile_exec_shared_system_vm", ROOT / "lib/vm/system-vm.py")
        if system_vm_spec is None or system_vm_spec.loader is None:
            self.fail("shared system VM SSH runner is unavailable")
        system_vm = importlib.util.module_from_spec(system_vm_spec)
        sys.modules[system_vm_spec.name] = system_vm
        system_vm_spec.loader.exec_module(system_vm)

        try:
            try:
                ssh_fixture.setUpClass()
            except unittest.SkipTest as error:
                self.fail(f"required local OpenSSH fixture prerequisites are unavailable: {error}")
            with tempfile.TemporaryDirectory(prefix="profile-exec-openssh-") as raw:
                root = pathlib.Path(raw)
                private_timeout = GNU_TIMEOUT_PACKAGE.extract_verified_timeout(
                    root / "verified-gnu-coreutils")
                original_guest_ssh_argv = system_vm.guest_ssh_argv

                def local_fixture_ssh_argv(**kwargs):
                    argv = original_guest_ssh_argv(**kwargs)
                    argv[-1] = f"{ssh_fixture.username}@127.0.0.1"
                    return argv

                runtime = root / "runtime"
                runtime.mkdir(mode=0o700)
                runtime.chmod(0o700)
                guest_fixture = ROOT / "tests/fixtures/profile-ssh-guest-command.py"

                def invoke_command(command: list[str], *, stdin: bytes = b"",
                                   timeout: int = 15) -> tuple[int, bytes, bytes]:
                    with (tempfile.TemporaryFile() as input_file,
                          tempfile.TemporaryFile() as stdout_file,
                          tempfile.TemporaryFile() as stderr_file):
                        input_file.write(stdin)
                        input_file.seek(0)
                        saved = [os.dup(fd) for fd in (0, 1, 2)]
                        try:
                            os.dup2(input_file.fileno(), 0)
                            os.dup2(stdout_file.fileno(), 1)
                            os.dup2(stderr_file.fileno(), 2)
                            with mock.patch.object(
                                    system_vm, "GUEST_TIMEOUT_BINARY",
                                    str(private_timeout)), \
                                    mock.patch.object(
                                        system_vm, "guest_ssh_argv",
                                        side_effect=local_fixture_ssh_argv):
                                status = system_vm.run_guest_command(
                                    command, timeout_seconds=timeout,
                                    ssh_port=ssh_fixture.port,
                                    identity_file=ssh_fixture.client_key,
                                    known_hosts=ssh_fixture.known_hosts,
                                    expected_identity_uid=os.getuid(),
                                    runtime_directory=runtime,
                                    expected_runtime_uid=os.getuid())
                        finally:
                            for target, source in zip((0, 1, 2), saved):
                                os.dup2(source, target)
                                os.close(source)
                        stdout_file.seek(0)
                        stderr_file.seek(0)
                        return status, stdout_file.read(), stderr_file.read()

                def invoke(arguments: list[str], *, stdin: bytes = b"",
                           timeout: int = 15) -> tuple[int, bytes, bytes]:
                    return invoke_command(
                        ["/usr/bin/python3", "-I", str(guest_fixture), *arguments],
                        stdin=stdin, timeout=timeout)

                def invoke_timeout_fixture(mode: str, record: pathlib.Path,
                                           *, timeout: int = 1):
                    return invoke_command(
                        list(PROFILE.GNU_TIMEOUT.behavior_fixture_argv(
                            guest_fixture, mode, record)), timeout=timeout)

                injection_marker = root / "shell-injection-marker"
                expected_argv = [
                    "-oProxyCommand=none",
                    f"quote' ; $(touch {injection_marker})",
                    "line one\nline two\ttab", "snowman-☃",
                ]
                status, stdout, stderr = invoke(["argv", *expected_argv])
                self.assertEqual(status, 0, stderr.decode("utf-8", "replace"))
                self.assertEqual(json.loads(stdout.decode("utf-8")), expected_argv)
                self.assertFalse(injection_marker.exists(), "guest argv was interpreted by a shell")

                status, stdout, stderr = invoke(["tty"])
                self.assertEqual(status, 0, stderr.decode("utf-8", "replace"))
                self.assertEqual(stdout, b"stdin=False stdout=False stderr=False\n")

                guest_stdin = b"raw stdin\x00with binary\xff\n"
                status, stdout, stderr = invoke(["stdin"], stdin=guest_stdin)
                self.assertEqual(status, 7)
                self.assertEqual(stdout, guest_stdin)
                self.assertEqual(stderr, b"guest-stderr\n")

                timeout_marker = root / "timeout-command-started"
                status, stdout, stderr = invoke(["hang", str(timeout_marker)], timeout=1)
                self.assertEqual(status, 255, stderr.decode("utf-8", "replace"))
                self.assertIn(b"timeout-command-started\n", stdout)
                self.assertEqual(stderr, b"")
                self.assertTrue(timeout_marker.is_file(), "timeout occurred before remote execution")
                self.assertEqual(list(runtime.iterdir()), [],
                                 "staged SSH credentials survived an exec result/timeout")

                def process_active(record):
                    try:
                        fields = pathlib.Path(f"/proc/{record['pid']}/stat").read_text().rsplit(") ", 1)[1].split()
                    except (FileNotFoundError, ProcessLookupError):
                        return False
                    return int(fields[19]) == record["starttime"] and fields[0] != "Z"

                remote_child_record = root / "remote-timeout-child.json"
                timeout_started = time.monotonic()
                status, _stdout, stderr = invoke_timeout_fixture(
                    "timeout-resistant", remote_child_record, timeout=1)
                # Immediate group KILL is abrupt: the remote shell/timeout can
                # disappear before OpenSSH receives an exit-status packet.
                self.assertEqual(status, 255, stderr.decode("utf-8", "replace"))
                self.assertGreaterEqual(time.monotonic() - timeout_started, 0.8,
                                        "the remote GNU timeout deadline must elapse")
                self.assertLess(time.monotonic() - timeout_started, 8.0,
                                "the local SSH transport deadline must retain grace and remain bounded")
                remote_child = json.loads(remote_child_record.read_text(encoding="utf-8"))
                self.assertFalse(process_active(remote_child),
                                 "remote process group survived deadline KILL")
                self.assertEqual(list(runtime.iterdir()), [])

                parent_record_path = root / "remote-timeout-parent.json"
                timeout_started = time.monotonic()
                status, _stdout, stderr = invoke_timeout_fixture(
                    "timeout-parent-exits", parent_record_path, timeout=1)
                self.assertEqual(status, 255, stderr.decode("utf-8", "replace"))
                self.assertLess(time.monotonic() - timeout_started, 8.0,
                                "hard remote cleanup must remain within transport grace")
                remote_parent = json.loads(parent_record_path.read_text(encoding="utf-8"))
                remote_resistant_child = json.loads(
                    pathlib.Path(str(parent_record_path) + ".child").read_text(encoding="utf-8"))
                self.assertFalse(process_active(remote_parent),
                                  "direct command parent survived process-group KILL")
                self.assertFalse(process_active(remote_resistant_child),
                                  "TERM-resistant child survived after parent exited on TERM")
                self.assertEqual(list(runtime.iterdir()), [])

                # A signal to the exec owner must unwind real credential staging
                # and reap its local SSH group. Remote cleanup of the exec
                # process is separately bounded by guest timeout, not claimed
                # to be immediate on client cancellation.
                cancel_runtime = root / "cancel-runtime"
                cancel_runtime.mkdir(mode=0o700)
                cancel_runtime.chmod(0o700)
                cancel_record = root / "remote-cancel-child.json"
                runner = root / "profile-exec-owner.py"
                shutil.copyfile(
                    ROOT / "tests/fixtures/profile-system-vm-guest-command-runner.py", runner)
                runner.chmod(0o700)
                owner_process = subprocess.Popen(
                    ["/usr/bin/python3", "-I", str(runner),
                     str(ROOT / "lib/vm/system-vm.py"), str(guest_fixture),
                     str(cancel_record), str(ssh_fixture.port), str(ssh_fixture.client_key),
                     str(ssh_fixture.known_hosts), str(cancel_runtime), str(private_timeout)],
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    close_fds=True)
                local_ssh_pids = []
                ready_deadline = time.monotonic() + 8
                while time.monotonic() < ready_deadline:
                    try:
                        record = json.loads(cancel_record.read_text(encoding="utf-8"))
                    except (FileNotFoundError, json.JSONDecodeError):
                        record = None
                    staged_dirs = list(cancel_runtime.glob("lm-system-ssh-*"))
                    try:
                        children_text = pathlib.Path(
                            f"/proc/{owner_process.pid}/task/{owner_process.pid}/children").read_text()
                        local_ssh_pids = [int(value) for value in children_text.split()]
                    except FileNotFoundError:
                        local_ssh_pids = []
                    if record is not None and staged_dirs and local_ssh_pids:
                        break
                    if owner_process.poll() is not None:
                        break
                    time.sleep(0.025)
                self.assertIsNotNone(record, "remote command did not start before cancellation")
                self.assertTrue(staged_dirs, "real credential staging did not appear")
                self.assertTrue(local_ssh_pids, "local OpenSSH child was not observed")
                staged_files = list(staged_dirs[0].iterdir())
                self.assertEqual({path.name for path in staged_files}, {"identity", "known_hosts"})
                self.assertTrue(all(stat.S_IMODE(path.stat().st_mode) == 0o600
                                    for path in staged_files))
                owner_process.send_signal(signal.SIGTERM)
                _owner_stdout, owner_stderr = owner_process.communicate(timeout=5)
                self.assertEqual(owner_process.returncode, 128 + signal.SIGTERM,
                                 owner_stderr.decode("utf-8", "replace"))
                self.assertEqual(list(cancel_runtime.iterdir()), [],
                                 "SIGTERM left staged identity or known_hosts behind")
                for local_pid in local_ssh_pids:
                    try:
                        local_stat = pathlib.Path(f"/proc/{local_pid}/stat").read_text()
                    except FileNotFoundError:
                        continue
                    self.assertEqual(local_stat.rsplit(") ", 1)[1].split()[0], "Z",
                                     "SIGTERM left a live local OpenSSH process")
                remote_cleanup_deadline = time.monotonic() + 8
                while time.monotonic() < remote_cleanup_deadline and process_active(record):
                    time.sleep(0.05)
                self.assertFalse(process_active(record),
                                 "remote GNU timeout did not eventually clean up after client cancellation")

                # Exercise the local public PTY route over real OpenSSH without
                # touching the account's shell initialization. The fixture asks
                # Bash to skip startup files, while the hosted qualification
                # exercises the installed account's normal login shell.
                interactive_root = root / "interactive"
                interactive_root.mkdir(mode=0o700)
                ssh_argv = local_fixture_ssh_argv(
                    ssh_port=ssh_fixture.port,
                    identity_file=ssh_fixture.client_key,
                    known_hosts=ssh_fixture.known_hosts,
                    tty=True)
                ssh_argv_path = interactive_root / "ssh-argv.json"
                ssh_argv_path.write_text(json.dumps(ssh_argv), encoding="utf-8")
                fake_lab = interactive_root / "lab"
                shutil.copyfile(
                    ROOT / "tests/fixtures/profile-ssh-command-launcher.py", fake_lab)
                fake_lab.chmod(0o700)
                interactive_env = {
                    "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                    "HOME": str(ssh_fixture.shell_home),
                    "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
                    "PROFILE_SSH_FIXTURE_ARGS": str(ssh_argv_path),
                    "PROFILE_SSH_FIXTURE_COMMAND": shlex.join([
                        "/bin/bash", "--noprofile", "--norc", "-i",
                    ]),
                }
                command_token = uuid.uuid4().hex
                with mock.patch.object(PROFILE, "REPO", interactive_root):
                    evidence = PROFILE.pty_ssh(
                        interactive_env, command_token=command_token, timeout=8)
                self.assertEqual(evidence, {
                    "session_established": True, "input_delivered": True,
                    "command_executed": True, "completed": True, "ssh_exit_code": 0})
        finally:
            ssh_fixture.doClassCleanups()

    def test_metrics_guest_failure_records_exec_phase_after_status_passes(self):
        instance = SimpleNamespace(name="ci-profile", owner_uid=os.getuid())
        with (mock.patch.object(PROFILE, "PROFILE_QUALIFICATION_PHASE", "preflight"),
              mock.patch.object(PROFILE.SINGLETON_CI, "run",
                                return_value=subprocess.CompletedProcess([], 0))):
            PROFILE.run([str(ROOT / "lab"), "vm", "profile", "status", "ci-profile"],
                        stage=PROFILE.Stage.PROFILE_STATUS)
            self.assertEqual(PROFILE.PROFILE_QUALIFICATION_PHASE, "profile_status")
            with (mock.patch.object(PROFILE, "_public_profile_guest_exec",
                                    side_effect=RuntimeError("exec fixture failed")),
                  self.assertRaisesRegex(RuntimeError, "exec fixture failed") as failure):
                PROFILE.profile_metrics_identity(instance)
            snapshot = PROFILE.capture_qualification_failure_snapshot(
                "guest-metrics", failure.exception)
            self.assertEqual(snapshot["phase"], "profile_guest_metrics_identity")


class ProfileSubsequentBootNetworkWaitTests(unittest.TestCase):
    @staticmethod
    def _render_output(
            records, *, signature="a(sasbttttuii)", exec_start_json=None,
            invocation_before="a" * 32, invocation="a" * 32,
            boot_before="22222222-2222-4222-8222-222222222222",
            boot_after="22222222-2222-4222-8222-222222222222",
            need_reload="no", main_status="0", result="success",
            main_started="123456", main_finished="123467"):
        if exec_start_json is None:
            exec_start_json = json.dumps(
                {"type": signature, "data": records},
                separators=(",", ":")).encode("ascii")
        elif isinstance(exec_start_json, str):
            exec_start_json = exec_start_json.encode("ascii")
        return (
            b"InvocationID=" + invocation.encode("ascii") + b"\n"
            + b"NeedDaemonReload=" + need_reload.encode("ascii") + b"\n"
            + b"ExecMainStartTimestampMonotonic=" + main_started.encode("ascii") + b"\n"
            + b"ExecMainExitTimestampMonotonic=" + main_finished.encode("ascii") + b"\n"
            + b"ExecMainStatus=" + main_status.encode("ascii") + b"\n"
            + b"Result=" + result.encode("ascii") + b"\n"
            + b"invocation_before=" + invocation_before.encode("ascii") + b"\n"
            + b"ExecStartJson=" + exec_start_json + b"\n"
            + b"boot_id_before=" + boot_before.encode("ascii") + b"\n"
            + b"boot_id_after=" + boot_after.encode("ascii") + b"\n")

    def test_requires_effective_policy_and_success_for_one_new_boot_invocation(self):
        previous_boot_id = "11111111-1111-4111-8111-111111111111"
        current_boot_id = "22222222-2222-4222-8222-222222222222"
        path = "/lib/systemd/systemd-networkd-wait-online"
        record = [path, [path, "--any", "-o", "routable"], False,
                  1798667921000000, 123456, 1798667921000011, 123467,
                  123, 1, 0]
        invocation_id = "a" * 32
        output = self._render_output([record])
        with (mock.patch.object(PROFILE, "profile_guest_exec", return_value=output) as guest_exec,
              contextlib.redirect_stdout(io.StringIO())):
            evidence = PROFILE.qualify_profile_subsequent_boot_network_wait(
                SimpleNamespace(name="dev"), previous_boot_id=previous_boot_id)
        self.assertEqual(evidence["boot_id_before"], current_boot_id)
        self.assertEqual(evidence["boot_id_after"], current_boot_id)
        self.assertEqual(evidence["InvocationID"], invocation_id)
        command = guest_exec.call_args.args[1]
        self.assertEqual(command.count("systemctl show"), 2)
        self.assertIn("--json=short get-property", command)
        self.assertIn("org.freedesktop.systemd1.Service ExecStart", command)
        self.assertIn(
            PROFILE.SYSTEM_ACCEPTANCE._expected_systemd_unit_object_path(
                "systemd-networkd-wait-online.service"), command)
        self.assertIn("invocation_before=$(systemctl show --property=InvocationID --value",
                      command)
        self.assertIn("--property=NeedDaemonReload", command)
        self.assertNotIn("--property=ExecStart ", command)
        self.assertIn("boot_id_before=$(cat /proc/sys/kernel/random/boot_id)", command)
        self.assertIn('test "$boot_id_before" = "$boot_id_after"', command)
        self.assertEqual(
            guest_exec.call_args.kwargs["phase"],
            "profile_subsequent_boot_network_wait_qualification")

    def test_rejects_argv_ambiguity_wrong_exec_multiple_records_or_stale_evidence(self):
        previous_boot_id = "11111111-1111-4111-8111-111111111111"
        current_boot_id = "22222222-2222-4222-8222-222222222222"
        path = "/lib/systemd/systemd-networkd-wait-online"
        record = [path, [path, "--any", "-o", "routable"], False,
                  1798667921000000, 123456, 1798667921000011, 123467,
                  123, 1, 0]
        wrong_executable = [
            "/bin/true", ["/bin/true", "--any", "-o", "routable"], False,
            *record[3:],
        ]
        ambiguous_argv = [
            path, [path + " --any", "-o", "routable"], False,
            *record[3:],
        ]
        dns_argv = [
            path, [path, "--any", "--dns", "-o", "routable"], False,
            *record[3:],
        ]
        failed_status = [*record[:-1], 1]
        failed_code = [*record[:-2], 2, 0]
        duplicate_key_json = json.dumps(
            {"type": "a(sasbttttuii)", "data": [record]},
            separators=(",", ":")).encode("ascii")
        duplicate_key_json = duplicate_key_json.replace(
            b'{"type":', b'{"type":"a(sasbttttuii)","type":', 1)
        cases = (
            self._render_output([wrong_executable]),
            self._render_output([ambiguous_argv]),
            self._render_output([dns_argv]),
            self._render_output([failed_status]),
            self._render_output([failed_code]),
            self._render_output([record, record]),
            self._render_output([record], signature="a(sasbttuii)"),
            self._render_output([record[:-1]]),
            self._render_output(
                [record], exec_start_json=b'{"type":"a(sasbttttuii)","data":['
                b'["/lib/systemd/systemd-networkd-wait-online"]]}'),
            self._render_output([record], exec_start_json=duplicate_key_json),
            self._render_output([record], need_reload="yes"),
            self._render_output([record], main_status="1", result="exit-code"),
            self._render_output([record], invocation_before="b" * 32),
            self._render_output(
                [record], boot_before=previous_boot_id, boot_after=previous_boot_id),
            self._render_output([record], boot_after=previous_boot_id),
            self._render_output([record], main_started="123455"),
        )
        for output in cases:
            with self.subTest(output=output), \
                    mock.patch.object(PROFILE, "profile_guest_exec", return_value=output), \
                    contextlib.redirect_stdout(io.StringIO()), \
                    self.assertRaises(RuntimeError):
                PROFILE.qualify_profile_subsequent_boot_network_wait(
                    SimpleNamespace(name="dev"), previous_boot_id=previous_boot_id)


if __name__ == "__main__":
    unittest.main()

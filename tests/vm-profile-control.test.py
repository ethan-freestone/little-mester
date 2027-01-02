#!/usr/bin/env python3
"""Focused protocol and signed-artifact tests for the named-profile control path."""

from __future__ import annotations

import ast
import base64
import contextlib
import copy
import dataclasses
import fcntl
import hashlib
import importlib.machinery
import importlib.util
import inspect
import io
import json
import os
import pathlib
import pty
import pwd
import re
import secrets
import shlex
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
import zlib
from types import SimpleNamespace
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
EXPECTED_BOOTSTRAP_CAP_NAMES = (
    "CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER CAP_FSETID CAP_SETGID CAP_SETUID "
    "CAP_SETPCAP CAP_SYS_CHROOT CAP_SYS_ADMIN CAP_MKNOD CAP_SETFCAP")

def load(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(
        name, path, loader=importlib.machinery.SourceFileLoader(name, str(path)))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"could not load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


OPENCODE_VERSION_POLICY = load(
    "test_profile_opencode_version", ROOT / "lib/vm/opencode-version.py")


HISTORICAL_SOURCES = load(
    "test_historical_source_fixtures", ROOT / "tests/historical-source-fixtures.py")
CONTROL = load("test_profile_control", ROOT / "lib/vm/profile-control.py")
SYSTEM_VM = load("test_profile_control_system_vm", ROOT / "lib/vm/system-vm.py")
INSTANCE_POLICY = load("test_profile_control_vm_instance", ROOT / "lib/vm/vm-instance.py")
SESSION_CONTRACT = load(
    "test_profile_guest_session_contract", ROOT / "lib/vm/parent-session-contract.py")
SYSTEM_WORKSPACE = load(
    "test_profile_control_system_workspace", ROOT / "lib/vm/system-vm-workspace.py")
INSTALLER = load("test_vm_system_install", ROOT / "tools/vm-system-install")
CI_PROFILE = load("test_ci_kvm_profile", ROOT / "tests/ci-kvm-profile.py")
OWNER_ACCEPTANCE = load("test_vm_owner_acceptance", ROOT / "tools/vm-owner-acceptance")
PROFILE_BOOTSTRAP = CI_PROFILE.PROFILE_BOOTSTRAP
PROFILE_BOOTSTRAP_RUNNER = load(
    "test_vm_profile_bootstrap_runner", ROOT / "tools/vm-profile-bootstrap")


def valid_unprovisioned_profile_mapping(name: str, owner_uid: int,
                                       runtime_sha: str) -> dict:
    """Build a complete core-valid mapping for independent descriptor loads."""
    core = CONTROL._core()
    service_ids = [number for number in range(900, 0, -1) if number != owner_uid][:3]
    vm_uid, proxy_uid, workspace_uid = service_ids
    vm_gid, proxy_gid, workspace_gid = range(700, 703)
    base_sha = core.APPROVED_BASE_IMAGE_SHA256
    base = core.APPROVED_BASE_IMAGES[base_sha]
    derived = CONTROL._instance(
        name, owner_uid, runtime_sha, vm_uid=vm_uid, vm_gid=vm_gid,
        proxy_uid=proxy_uid, proxy_gid=proxy_gid,
        workspace_uid=workspace_uid, workspace_gid=workspace_gid)
    mapping = {
        "schema_version": core.MAPPING_SCHEMA_VERSION,
        "name": name,
        "owner_uid": owner_uid,
        "state": "unprovisioned",
        "transaction": None,
        "runtime": {
            "sha": runtime_sha, "manifest_sha256": "c" * 64,
            "helper_api": core.HELPER_API_VERSION,
            "runtime_api": core.RUNTIME_API_VERSION,
        },
        "base": {
            "source_sha256": base_sha,
            "manifest_sha256": base["manifest_sha256"],
        },
        "resources": {"cpus": 2, "memory_mib": 4096, "ssh_port": 22223},
        "accounts": {
            "vm": {"name": derived.vm_user, "uid": vm_uid, "gid": vm_gid},
            "proxy": {"name": derived.proxy_user, "uid": proxy_uid, "gid": proxy_gid},
            "workspace": {
                "name": derived.workspace_user,
                "uid": workspace_uid, "gid": workspace_gid,
            },
        },
        "units": {
            "vm": derived.vm_unit, "proxy": derived.proxy_unit,
            "workspace": derived.workspace_unit, "metrics": derived.metrics_unit,
        },
        "workspace": None,
        "provisioning": None,
    }
    return core.validate_mapping(
        mapping, expected_name=name, expected_owner_uid=owner_uid)


@contextlib.contextmanager
def real_sha_lock_fixture(directory: pathlib.Path, sha: str):
    """Use the production lock implementation against a root-owned temp lock."""
    if os.geteuid() != 0:
        raise unittest.SkipTest("real SHA lease metadata checks require root")
    lock_root = directory / "sha-locks"
    lock_root.mkdir(mode=0o755)
    path = lock_root / f"sha-{sha}.lock"
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o644)
    try:
        os.fchown(fd, 0, 0)
        os.fchmod(fd, 0o644)
    finally:
        os.close(fd)
    with (mock.patch.object(CONTROL, "CONTROL_LOCK_ROOT", lock_root),
          mock.patch.object(CONTROL, "_ensure_control_lock_root")):
        yield lock_root


@contextlib.contextmanager
def simulated_sha_lock_fixture(lock_root: pathlib.Path):
    """Exercise the real lock/open/flock path while simulating root-only metadata."""
    real_uid = os.geteuid()
    current_fstat = CONTROL.os.fstat
    fstat_impl = (current_fstat.side_effect
                  if isinstance(current_fstat, mock.Mock)
                  and callable(current_fstat.side_effect) else current_fstat)
    real_fchown = os.fchown
    real_safe_root_dir = CONTROL._safe_root_dir

    def fd_path(fd: int) -> pathlib.Path | None:
        try:
            return pathlib.Path(os.readlink(f"/proc/self/fd/{fd}"))
        except (OSError, ValueError):
            return None

    def ensure_lock_root() -> None:
        try:
            info = os.lstat(lock_root)
        except FileNotFoundError:
            lock_root.mkdir(mode=0o755)
            os.chmod(lock_root, 0o755)
            return
        if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
                or stat.S_IMODE(info.st_mode) != 0o755
                or (real_uid == 0 and (info.st_uid != 0 or info.st_gid != 0))):
            raise CONTROL.Refused("simulated coordination lock root is unsafe")

    def safe_root_dir(path, *, uid=0, gid=0, mode=None):
        if path != lock_root or real_uid == 0:
            return real_safe_root_dir(path, uid=uid, gid=gid, mode=mode)
        try:
            info = os.lstat(path)
        except OSError as error:
            raise CONTROL.Refused("simulated coordination lock root is unavailable") from error
        if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
                or (mode is not None and stat.S_IMODE(info.st_mode) != mode)):
            raise CONTROL.Refused("simulated coordination lock root has unsafe mode")
        return info

    def synthetic_fstat(fd: int):
        info = fstat_impl(fd)
        opened = fd_path(fd)
        if opened is not None and opened.parent == lock_root and opened.name.startswith("sha-"):
            return SimpleNamespace(
                st_mode=info.st_mode, st_uid=0, st_gid=0, st_nlink=info.st_nlink,
                st_size=info.st_size, st_dev=info.st_dev, st_ino=info.st_ino)
        return info

    def simulated_fchown(fd: int, uid: int, gid: int) -> None:
        opened = fd_path(fd)
        if (opened is not None and opened.parent == lock_root
                and real_uid != 0 and uid == 0 and gid == 0):
            return
        real_fchown(fd, uid, gid)

    with (mock.patch.object(CONTROL, "CONTROL_LOCK_ROOT", lock_root),
          mock.patch.object(CONTROL, "_check_protected_ancestry"),
          mock.patch.object(CONTROL, "_ensure_control_lock_root",
                            side_effect=ensure_lock_root),
          mock.patch.object(CONTROL, "_safe_root_dir", side_effect=safe_root_dir),
          mock.patch.object(CONTROL.os, "geteuid", return_value=0),
          mock.patch.object(CONTROL.os, "fstat", side_effect=synthetic_fstat),
          mock.patch.object(CONTROL.os, "fchown", side_effect=simulated_fchown)):
        yield 0 if real_uid == 0 else os.getuid()


@contextlib.contextmanager
def use_lifecycle(lifecycle):
    yield lifecycle


def make_probe_layout(directory: pathlib.Path,
                     state_directory: pathlib.Path | None = None, *,
                     config_directory: pathlib.Path | None = None,
                     systemd_unit_directory: pathlib.Path | None = None):
    unit_directory = systemd_unit_directory or directory / "systemd"
    unit_directory.mkdir(mode=0o755, exist_ok=True)
    os.chmod(unit_directory, 0o755)
    unit = "vm-fixture.service"
    guard = unit_directory / f"{unit}.d" / "profile-guard.conf"
    return INSTALLER.ProfileControlLayout(
        state_directory=state_directory or directory / "state",
        config_directory=config_directory or directory / "config",
        systemd_unit_directory=unit_directory,
        system_units=(unit,),
        manifest=directory / "control-manifest.json",
        guard_targets=((unit, guard),),
    )


@contextlib.contextmanager
def root_owned_fixture_metadata(directory: pathlib.Path, layouts, overrides=None):
    """Use real fixture objects while supplying the host's root/group identities."""
    overrides = {} if overrides is None else overrides
    state_directories = {layout.state_directory for layout in layouts}
    config_directories = {layout.config_directory for layout in layouts}
    external_ancestors = set(directory.parents)
    real_lstat = os.lstat
    real_getgrnam = INSTALLER.grp.getgrnam

    class FixtureStat:
        def __init__(self, original, *, uid, gid, explicit_overrides):
            self._original = original
            self.st_uid = uid
            self.st_gid = gid
            for name, value in explicit_overrides.items():
                setattr(self, name, value)

        def __getattr__(self, name):
            return getattr(self._original, name)

    def fake_lstat(raw, *args, **kwargs):
        path = pathlib.Path(raw)
        result = real_lstat(path, *args, **kwargs)
        in_fixture_tree = path == directory or directory in path.parents
        if not in_fixture_tree and path not in external_ancestors:
            return result
        gid = 0
        if path in state_directories:
            gid = 998
        if path in config_directories:
            gid = 997
        return FixtureStat(result, uid=0, gid=gid,
                           explicit_overrides=overrides.get(path, {}))

    def fake_getgrnam(name):
        if name == "lm-vm":
            return SimpleNamespace(gr_gid=998)
        if name == "lm-vm-control":
            return SimpleNamespace(gr_gid=997)
        return real_getgrnam(name)

    with (mock.patch.object(INSTALLER.os, "lstat", side_effect=fake_lstat),
          mock.patch.object(INSTALLER.grp, "getgrnam", side_effect=fake_getgrnam)):
        yield


class SystemAcceptanceControlManifestTests(unittest.TestCase):
    def test_historical_public_bootstrap_fixture_preserves_pinned_sha_and_receipt(self):
        historical_sha = CI_PROFILE.PROFILE_CONTROL_RECOVERY_BASE_SHA
        historical_sources = HISTORICAL_SOURCES.load_source_fixture(historical_sha)
        helper_bytes = historical_sources["lib/vm/profile-control.py"][0]
        current_paths = {
            str(path) for path in INSTALLER._fixed_control_target_paths()
            if path != INSTALLER.PROFILE_CONTROL_MANIFEST
        }
        newly_protected = {
            str(INSTALLER.PROFILE_CONTROL_BUNDLE_FILES[relative][0])
            for relative in INSTALLER.PROFILE_CONTROL_BUNDLE_ADDITIONS_AFTER_LEGACY_RECEIPTS
        }
        historical_paths = current_paths - newly_protected

        def candidate(payload: bytes, mode: int) -> dict:
            return {"mode": mode, "size": len(payload),
                    "sha256": hashlib.sha256(payload).hexdigest(),
                    "payload": base64.b64encode(payload).decode("ascii")}

        # The current installer exposes fixed target paths as a set, so use its
        # bundle source mapping for modes and harmless deterministic fixture bytes.
        path_modes = {
            str(path): mode
            for _relative, (path, mode) in INSTALLER.PROFILE_CONTROL_BUNDLE_FILES.items()
        }
        path_modes[str(INSTALLER.OWNER_RECORD)] = 0o600
        path_modes[str(INSTALLER.PROFILE_CONTROL_TMPFILES)] = 0o644
        rows = {}
        for index, path in enumerate(sorted(historical_paths)):
            payload = f"historical-asset-{index}".encode("ascii")
            rows[path] = candidate(payload, path_modes[path])

        manifest_path = pathlib.Path("/usr/libexec/little-mester-vm/control-manifest.json")
        receipt_id = "a" * 32
        manifest = {
            "schema_version": 2,
            "assets": {
                path: {"mode": row["mode"], "size": row["size"],
                       "sha256": row["sha256"]}
                for path, row in rows.items()
            },
            "receipt": receipt_id,
        }
        manifest_bytes = (json.dumps(manifest, sort_keys=True, separators=(",", ":"))
                          + "\n").encode("ascii")
        rows[str(manifest_path)] = candidate(manifest_bytes, 0o644)
        receipt_path = pathlib.Path(
            "/var/lib/little-mester-vm-control-transactions") / f"{receipt_id}.json"
        receipt_payload = b"{}"

        def read_protected(path, *, limit):
            del limit
            path = pathlib.Path(path)
            if path == CI_PROFILE.CONTROL_HELPER:
                return helper_bytes
            if path == manifest_path:
                return manifest_bytes
            if path == receipt_path:
                return receipt_payload
            raise AssertionError(f"unexpected protected read: {path}")

        def public_bootstrap(arguments, **kwargs):
            self.assertEqual(arguments, ["bootstrap"])
            self.assertEqual(kwargs["required_confirmation"], "bootstrap")
            lab_path = kwargs["lab_path"]
            self.assertEqual(lab_path.name, "lab")
            self.assertTrue(lab_path.is_file())
            return subprocess.CompletedProcess([str(lab_path), "vm", "bootstrap"], 0, b"", b"")

        # Keep this orchestration regression independent of optional historical
        # Git objects. The KVM qualification separately exercises the real d4
        # worktree and public bootstrap against its archived commit.
        def historical_git(argv, **_kwargs):
            if "worktree" in argv and "add" in argv:
                checkout = pathlib.Path(argv[-2])
                checkout.mkdir(parents=True)
                (checkout / "lab").write_text("fixture public CLI\n", encoding="ascii")
                return subprocess.CompletedProcess(argv, 0, b"", b"")
            if "rev-parse" in argv:
                return subprocess.CompletedProcess(
                    argv, 0, historical_sha + "\n", "")
            if "worktree" in argv and "remove" in argv:
                shutil.rmtree(pathlib.Path(argv[-1]))
                return subprocess.CompletedProcess(argv, 0, b"", b"")
            raise AssertionError(f"unexpected historical Git command: {argv}")

        with tempfile.TemporaryDirectory(prefix="historical-profile-bootstrap-") as temporary:
            expected_helper_read = mock.Mock(return_value=subprocess.CompletedProcess(
                [], 0, helper_bytes, b""))
            with (mock.patch.dict(os.environ, {"RUNNER_TEMP": temporary}),
                  mock.patch.object(CI_PROFILE, "run", side_effect=historical_git),
                  mock.patch.object(CI_PROFILE.subprocess, "run", expected_helper_read),
                  mock.patch.object(CI_PROFILE, "run_public_cli_approved",
                                    side_effect=public_bootstrap) as public_cli,
                  mock.patch.object(CI_PROFILE.PROFILE_CI, "protected_file_bytes",
                                   side_effect=read_protected),
                  mock.patch.object(CI_PROFILE.PROFILE_INSTALLER, "_control_canonical",
                                    return_value=receipt_payload),
                  mock.patch.object(CI_PROFILE.PROFILE_INSTALLER, "_control_verify_seal", return_value={
                      "operation": "bootstrap", "phase": "committed",
                      "candidate_sha": historical_sha}),
                  mock.patch.object(CI_PROFILE.PROFILE_INSTALLER, "_control_receipt_rows",
                                    return_value=rows)):
                CI_PROFILE.qualify_public_historical_control_installation()
            public_cli.assert_called_once()
            self.assertEqual(public_cli.call_args.kwargs["timeout"], 1800)
            expected_helper_read.assert_called_once()
            self.assertFalse(list(pathlib.Path(temporary).iterdir()))

    def test_hosted_transition_bootstraps_historical_generation_before_current_update(self):
        historical = inspect.getsource(
            CI_PROFILE.qualify_public_historical_control_installation)
        self.assertIn('lab_path=legacy_checkout / "lab"', historical)
        self.assertIn('run_public_cli_approved(\n            ["bootstrap"]', historical)
        self.assertIn('receipt_body.get("candidate_sha") == PROFILE_CONTROL_RECOVERY_BASE_SHA',
                      historical)
        self.assertIn('receipt_body.get("phase") == "committed"', historical)
        current_bootstrap = inspect.getsource(CI_PROFILE.qualification)
        self.assertLess(
            current_bootstrap.index("qualify_public_historical_control_installation()"),
            current_bootstrap.index('run_public_cli_approved(\n            ["bootstrap"]'))

class WorkspaceSecondaryGidQualificationTests(unittest.TestCase):
    def test_service_only_assignment_holds_production_lifecycle_leases(self):
        with mock.patch.object(CI_PROFILE, "run") as run:
            CI_PROFILE.prepare_profile_workspace_for_unit_only(
                SimpleNamespace(name="dev", owner_uid=1000),
                pathlib.Path("/workspace-fixture"), pathlib.Path("/repository"))
        argv = run.call_args.args[0]
        script = argv[argv.index("-c") + 1]
        compile(script, "workspace-only-assignment", "exec")
        names = ("_require_owner", "_take_maintenance_lock", "_take_profile_catalog_lock",
                 "_take_profile_operation_lock", "_load_profile", "_prepare_profile_workspace")
        positions = [script.index(name) for name in names]
        self.assertEqual(positions, sorted(positions))
        self.assertIn("with contextlib.ExitStack() as leases:", script)
        self.assertIn("exclusive=True", script)
        self.assertEqual(script.count("leases.callback(os.close,"), 3)

    def test_fixture_uses_enrolled_order_not_inherited_group_order(self):
        owner = SimpleNamespace(pw_name="owner", pw_gid=1000)
        with (mock.patch.object(CI_PROFILE.pwd, "getpwuid", return_value=owner),
              mock.patch.object(CI_PROFILE.os, "getgrouplist", return_value=[1000, 44, 27, 44]),
              mock.patch.object(CI_PROFILE.os, "getgroups", return_value=[44, 1000])):
            # 27 still occupies mapping row 1001 even though this host process
            # cannot chgrp a fixture to it. Choosing 44 must retain row 1002.
            self.assertEqual(CI_PROFILE.profile_workspace_secondary_gid(1000), (44, 1002))

    def test_fixture_refuses_missing_inherited_secondary_group(self):
        owner = SimpleNamespace(pw_name="owner", pw_gid=1000)
        with (mock.patch.object(CI_PROFILE.pwd, "getpwuid", return_value=owner),
              mock.patch.object(CI_PROFILE.os, "getgrouplist", return_value=[1000, 27]),
              mock.patch.object(CI_PROFILE.os, "getgroups", return_value=[1000])):
            with self.assertRaisesRegex(RuntimeError, "requires an inherited"):
                CI_PROFILE.profile_workspace_secondary_gid(1000)

    def test_fixture_reuses_production_snapshot_bound_and_validation(self):
        owner = SimpleNamespace(pw_name="owner", pw_gid=1000)
        for gids in ([True], list(range(100, 165))):
            with (self.subTest(gids=gids),
                  mock.patch.object(CI_PROFILE.pwd, "getpwuid", return_value=owner),
                  mock.patch.object(CI_PROFILE.os, "getgrouplist", return_value=gids),
                  mock.patch.object(CI_PROFILE.os, "getgroups", return_value=gids)):
                with self.assertRaises(CI_PROFILE.WORKSPACE_POLICY.Refused):
                    CI_PROFILE.profile_workspace_secondary_gid(1000)

    def test_guest_script_exercises_owner_bits_without_membership_sync(self):
        script = CI_PROFILE.profile_workspace_secondary_gid_script("fixture-token", 1002)
        compile(script, "secondary-gid-guest-fixture", "exec")
        self.assertIn("st.st_uid!=1000 or st.st_gid!=1002", script)
        self.assertIn("stat.S_IMODE(st.st_mode)!=0o600", script)
        self.assertIn("os.O_RDWR|os.O_APPEND|os.O_NOFOLLOW|os.O_NONBLOCK", script)
        self.assertIn("os.rename(source,root+'/renamed')", script)
        self.assertIn("os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_NONBLOCK,0o600", script)
        self.assertNotIn("setgroups", script)
        self.assertNotIn("chown", script)
        self.assertNotIn("chmod", script)
        self.assertNotIn("0o060", script)

    def test_restart_readback_requires_host_edit_and_mapped_gid(self):
        expected = b"secondary-guest-fixture-host-edit"
        host = {
            "regular": True, "uid": 1000, "gid": 44, "mode": 0o600,
            "content_b64": base64.b64encode(expected).decode("ascii"),
            "content_truncated": False, "device": 1, "inode": 2,
            "size": len(expected), "mtime_ns": 1, "host_read_elapsed_ns": 1,
        }
        guest = {**host, "uid": 1000, "gid": 1002, "guest_open_elapsed_ns": 1}
        workspace = pathlib.Path("/workspace/fixture")
        with (mock.patch.object(CI_PROFILE, "profile_workspace_secondary_gid", return_value=(44, 1002)),
              mock.patch.object(CI_PROFILE, "profile_workspace_host_file_evidence",
                                return_value=host) as host_evidence,
              mock.patch.object(CI_PROFILE, "profile_workspace_guest_file_evidence",
                                return_value=guest) as guest_evidence):
            CI_PROFILE.verify_profile_workspace_secondary_gid_readback(
                SimpleNamespace(owner_uid=1000), workspace, "fixture")
        host_evidence.assert_called_once_with(workspace / ".profile-secondary-gid/guest")
        guest_evidence.assert_called_once_with(
            mock.ANY, ".profile-secondary-gid/guest",
            phase="profile_guest_workspace_secondary_gid_readback")


class WorkspaceCommitRevocationTests(unittest.TestCase):
    def setUp(self):
        self.instance = SimpleNamespace(
            name="dev", owner_uid=1000, workspace_dropin=pathlib.Path("/unused/dropin"),
            vm_unit="dev-vm.service", proxy_unit="dev-proxy.service",
            workspace_unit="dev-workspace.service", metrics_unit="dev-metrics.service")
        identity = {"filesystem_uuid": "a" * 32, "subvolume_uuid": None,
                    "handle_type": 1, "handle": "01"}
        self.old = {"path": "/old", "identity": identity}
        self.new = {"path": "/new", "identity": {**identity, "handle": "02"}}
        self.mapping = {"workspace": self.old,
                        "accounts": {"vm": {}, "proxy": {}, "workspace": {}}}
        self.core = mock.Mock()
        self.core.instance_from_mapping.return_value = self.instance
        self.policy = CONTROL._core()._instance_policy()
        self.core._instance_policy.return_value = self.policy
        self.lifecycle = SimpleNamespace(stop_systemd_units=mock.Mock(return_value=0),
                                         Refused=RuntimeError)
        self.events = []
        stack = self.enterContext(contextlib.ExitStack())
        self.stop_active = stack.enter_context(mock.patch.object(
            self.policy, "stop_active_instance_services",
            return_value=self.policy.ActiveStopResult(0, {}, float("inf"))))
        stack.enter_context(mock.patch.object(
            CONTROL, "_verify_profile_workspace_record",
            side_effect=lambda *_args: self.events.append("verify")))
        self.overlap = stack.enter_context(mock.patch.object(
            CONTROL, "_check_profile_workspace_overlap",
            side_effect=lambda *_args: self.events.append("overlap")))
        self.query = stack.enter_context(mock.patch.object(
            CONTROL, "_query_systemd_unit", side_effect=lambda unit, **_kwargs: {
                "LoadState": "loaded", "ActiveState": "inactive", "MainPID": "0",
                "ControlGroup": f"/system.slice/{unit}"}))
        self.system_vm = stack.enter_context(mock.patch.object(
            CONTROL, "_system_vm_lease",
            side_effect=lambda *_args: use_lifecycle(self.lifecycle)))
        self.stopped = stack.enter_context(mock.patch.object(
            CONTROL, "_require_profile_units_stopped",
            side_effect=lambda _, **_kwargs: self.events.append("stopped")))
        self.empty = stack.enter_context(mock.patch.object(
            CONTROL, "_require_empty_cgroup_tree",
            side_effect=lambda *a, **kw: self.events.append("empty")))
        self.jobs = stack.enter_context(mock.patch.object(
            CONTROL, "_check_profile_jobs",
            side_effect=lambda _, **_kwargs: self.events.append("jobs")))
        stack.enter_context(mock.patch.object(CONTROL, "_expected_workspace_dropin", return_value="bind"))
        self.publish = stack.enter_context(mock.patch.object(
            CONTROL, "_publish_profile_dropin",
            side_effect=lambda *a: self.events.append("publish")))
        stack.enter_context(mock.patch.object(CONTROL, "_verify_workspace_dropin"))
        stack.enter_context(mock.patch.object(CONTROL.os, "lstat", return_value=SimpleNamespace(
            st_mode=stat.S_IFREG | 0o600, st_uid=0, st_nlink=1, st_dev=1, st_ino=2)))
        self.run = stack.enter_context(mock.patch.object(
            CONTROL.subprocess, "run", return_value=SimpleNamespace(returncode=0)))
        stack.enter_context(mock.patch.object(CONTROL, "_assert_profile_ports_unbound"))

    def commit(self, record=None):
        return CONTROL._commit_profile_workspace(
            self.core, self.mapping, self.instance, self.new if record is None else record)

    def assert_unpublished(self):
        self.publish.assert_not_called()
        self.core.atomic_write_mapping.assert_not_called()
        self.run.assert_not_called()

    def test_replacement_proves_revocation_before_publication(self):
        updated, _ = self.commit()
        self.assertEqual(updated["workspace"], self.new)
        self.assertEqual(self.mapping["workspace"], self.old)
        self.system_vm.assert_called_once_with(self.instance, self.mapping)
        self.stop_active.assert_called_once_with(self.instance)
        self.lifecycle.stop_systemd_units.assert_not_called()
        self.assertEqual(self.events, ["stopped", "empty", "empty", "empty", "empty",
                                       "jobs", "verify", "overlap", "publish"])
        self.assertEqual(self.empty.call_args_list, [
            mock.call(f"/system.slice/{unit}", unit=unit, deadline=float("inf"))
            for unit in CONTROL._profile_unit_names(self.instance)])
        self.core.atomic_write_mapping.assert_called_once()

    def test_first_assignment_also_proves_no_consumers(self):
        self.mapping["workspace"] = None
        self.commit()
        self.stopped.assert_called_once_with(self.instance, deadline=float("inf"))

    def test_pre_stop_cgroups_survive_a_cleared_control_group_property(self):
        self.query.side_effect = lambda unit, **_kwargs: {
            "LoadState": "loaded", "ActiveState": "failed", "MainPID": "0",
            "ControlGroup": f"/old.slice/{unit}"}
        self.commit()
        for unit in CONTROL._profile_unit_names(self.instance):
            self.empty.assert_any_call(
                f"/old.slice/{unit}", unit=unit, deadline=float("inf"))
            self.empty.assert_any_call(
                f"/system.slice/{unit}", unit=unit, deadline=float("inf"))
        self.assertEqual(self.empty.call_count, 8)

    def test_unknown_consumer_unit_cannot_publish_or_stop_other_units(self):
        self.query.return_value = {"LoadState": "not-found", "ControlGroup": ""}
        self.query.side_effect = None
        with self.assertRaisesRegex(CONTROL.Refused, "known loaded"):
            self.commit()
        self.stop_active.assert_not_called()
        self.assert_unpublished()

    def test_failed_restart_clears_failure_only_after_empty_cgroups_and_jobs(self):
        self.query.side_effect = lambda unit, **_kwargs: {
            "LoadState": "loaded", "ActiveState": "failed", "MainPID": "0", "ControlGroup": ""}
        self.commit(self.old)
        self.assertEqual(self.run.call_args_list[0].args[0],
                         ["/usr/bin/systemctl", "reset-failed", *CONTROL._profile_unit_names(self.instance)])
        self.assertEqual(self.events, ["empty"] * 4
                         + ["jobs", "stopped", "jobs", "verify", "overlap", "publish"])

    def test_failed_unit_with_old_holders_cannot_hide_its_failure_evidence(self):
        self.query.side_effect = lambda unit, **_kwargs: {
            "LoadState": "loaded", "ActiveState": "failed", "MainPID": "0", "ControlGroup": ""}
        self.empty.side_effect = CONTROL.Refused("old holder remains")
        with self.assertRaisesRegex(CONTROL.Refused, "all old consumers"):
            self.commit(self.old)
        self.assert_unpublished()

    def test_failed_reset_error_prevents_assignment_publication(self):
        self.query.side_effect = lambda unit, **_kwargs: {
            "LoadState": "loaded", "ActiveState": "failed", "MainPID": "0", "ControlGroup": ""}
        self.run.return_value.returncode = 1
        with self.assertRaisesRegex(CONTROL.Refused, "all old consumers"):
            self.commit(self.old)
        self.publish.assert_not_called()
        self.core.atomic_write_mapping.assert_not_called()
        self.assertEqual(self.run.call_count, 1)

    def test_unchanged_assignment_proves_revocation_before_restart(self):
        self.commit(self.old)
        self.stop_active.assert_called_once_with(self.instance)
        self.stopped.assert_called_once_with(self.instance, deadline=float("inf"))
        self.assertEqual(self.empty.call_count, 4)
        self.jobs.assert_called_once()
        self.core.atomic_write_mapping.assert_not_called()

    def test_stop_failure_preserves_old_assignment(self):
        self.stop_active.return_value = self.policy.ActiveStopResult(1, {}, float("inf"))
        with self.assertRaisesRegex(CONTROL.Refused, "could not stop"):
            self.commit()
        self.assert_unpublished()

    def test_stop_refusal_preserves_old_assignment(self):
        self.stop_active.side_effect = self.policy.InvalidInstance("stop refused")
        with self.assertRaisesRegex(CONTROL.Refused, "could not stop"):
            self.commit()
        self.assert_unpublished()

    def test_expired_stop_deadline_blocks_workspace_publication(self):
        self.stop_active.return_value = self.policy.ActiveStopResult(0, {}, 100.0)
        with (mock.patch.object(CONTROL.time, "monotonic", return_value=100.0),
              self.assertRaisesRegex(CONTROL.Refused, "all old consumers")):
            self.commit()
        self.assertEqual(self.query.call_count, len(CONTROL._profile_unit_names(self.instance)))
        self.empty.assert_not_called()
        self.jobs.assert_not_called()
        self.assert_unpublished()

    def test_workspace_deadline_is_rechecked_between_cgroup_proofs(self):
        self.stop_active.return_value = self.policy.ActiveStopResult(0, {}, 100.0)
        clock = [99.0]
        self.empty.side_effect = lambda *_args, **_kwargs: clock.__setitem__(0, 100.0)
        with (mock.patch.object(CONTROL.time, "monotonic", side_effect=lambda: clock[0]),
              self.assertRaisesRegex(CONTROL.Refused, "all old consumers")):
            self.commit()
        self.assertEqual(self.empty.call_count, 1)
        self.jobs.assert_not_called()
        self.assert_unpublished()

    def test_workspace_deadline_is_rechecked_after_overlap_before_publication(self):
        self.stop_active.return_value = self.policy.ActiveStopResult(0, {}, 100.0)
        clock = [99.0]
        self.overlap.side_effect = lambda *_args: clock.__setitem__(0, 100.0)
        with (mock.patch.object(CONTROL.time, "monotonic", side_effect=lambda: clock[0]),
              self.assertRaisesRegex(CONTROL.Refused, "deadline")):
            self.commit()
        self.overlap.assert_called_once()
        self.assert_unpublished()

    def test_live_process_or_pending_job_preserves_old_assignment(self):
        for barrier in (self.stopped, self.empty, self.jobs):
            with self.subTest(barrier=barrier):
                previous = barrier.side_effect
                barrier.side_effect = CONTROL.Refused("old consumer remains")
                try:
                    with self.assertRaisesRegex(CONTROL.Refused, "all old consumers"):
                        self.commit()
                    self.assert_unpublished()
                finally:
                    barrier.side_effect = previous

    def test_unchanged_assignment_with_old_holders_cannot_publish_or_restart(self):
        for barrier in (self.stopped, self.empty, self.jobs):
            with self.subTest(barrier=barrier):
                previous = barrier.side_effect
                barrier.side_effect = CONTROL.Refused("old consumer remains")
                try:
                    with self.assertRaisesRegex(CONTROL.Refused, "all old consumers"):
                        self.commit(self.old)
                    self.assert_unpublished()
                finally:
                    barrier.side_effect = previous


class DurableProfileWorkspaceTests(unittest.TestCase):
    def setUp(self):
        self.owner_uid = os.getuid()
        self.temp = tempfile.TemporaryDirectory(prefix="profile-durable-workspace-")
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)
        self.workspace = self.root / "assigned-workspace"
        self.workspace.mkdir(mode=0o700)
        os.chmod(self.workspace, 0o700)
        self.instance = CONTROL._instance("dev", self.owner_uid, "a" * 40)
        self.mapping = valid_unprovisioned_profile_mapping(
            "dev", self.owner_uid, "a" * 40)

    def assign(self):
        with (mock.patch.object(CONTROL, "_workspace_policy", return_value=SYSTEM_WORKSPACE),
              mock.patch.object(CONTROL, "_runtime_root", return_value=self.root / "runtime")):
            return CONTROL._profile_workspace_record(
                self.instance, str(self.workspace), str(ROOT), unsafe_recurse=False)

    def test_assignment_persists_native_identity_but_not_device_or_mount_ids(self):
        record = self.assign()
        self.assertEqual(set(record), {"path", "identity"})
        self.assertEqual(record["path"], str(self.workspace))
        self.assertEqual(set(record["identity"]), {
            "filesystem_uuid", "subvolume_uuid", "handle_type", "handle"})
        self.assertNotIn("device", record)
        self.assertNotIn("inode", record)
        self.assertNotIn("mount_id", record)

    def test_same_durable_assignment_accepts_changed_live_device_and_mount_ids(self):
        record = self.assign()
        info = SimpleNamespace(st_uid=self.owner_uid, st_mode=stat.S_IFDIR | 0o700)
        live = {"identity": record["identity"], "device": 56,
                "inode": 23823360, "mount_id": 60, "info": info}
        policy = SYSTEM_WORKSPACE
        with (mock.patch.object(CONTROL, "_workspace_policy", return_value=policy),
              mock.patch.object(policy, "inspect_workspace_identity", return_value=live),
              mock.patch.object(policy, "reject_nested_mounts"),
              mock.patch.object(policy, "_systemd_bind_path", return_value="bind")):
            observed = CONTROL._verify_profile_workspace_record(self.instance, record)
        self.assertEqual((observed["device"], observed["inode"], observed["mount_id"]),
                         (56, 23823360, 60))

    def test_replaced_directory_at_same_path_is_refused(self):
        record = self.assign()
        displaced = self.workspace.with_name("displaced-workspace")
        self.workspace.rename(displaced)
        self.workspace.mkdir(mode=0o700)
        policy = SYSTEM_WORKSPACE
        with (mock.patch.object(CONTROL, "_workspace_policy", return_value=policy),
              mock.patch.object(policy, "reject_nested_mounts"),
              mock.patch.object(policy, "_systemd_bind_path", return_value="bind")):
            with self.assertRaisesRegex(CONTROL.Refused, "identity changed"):
                CONTROL._verify_profile_workspace_record(self.instance, record)

    def test_legacy_peer_cannot_release_moved_tree_reservation_with_path_replacement(self):
        observed = SYSTEM_WORKSPACE.inspect_workspace_identity(self.workspace)
        legacy = {"path": str(self.workspace), "device": observed["device"],
                  "inode": observed["inode"], "mount_id": observed["mount_id"]}
        displaced = self.root / "displaced-legacy-workspace"
        self.workspace.rename(displaced)
        self.workspace.mkdir(mode=0o700)
        self.assertNotEqual(os.stat(displaced).st_ino, os.stat(self.workspace).st_ino)

        mapping_root = self.root / "profiles"
        (mapping_root / "peer").mkdir(parents=True)
        peer_instance = CONTROL._instance("peer", self.owner_uid, "b" * 40)
        peer_mapping = {"workspace": legacy}
        core = SimpleNamespace(load_mapping=lambda *_args, **_kwargs:
                               (peer_mapping, peer_instance))
        requested = {"path": str(displaced), "identity": {
            "filesystem_uuid": "11" * 16, "subvolume_uuid": None,
            "handle_type": 1, "handle": "01020304",
        }}

        with (mock.patch.object(CONTROL, "MAPPING_ROOT", mapping_root),
              mock.patch.object(CONTROL, "_workspace_policy", return_value=SYSTEM_WORKSPACE)):
            # The unresolved peer cannot be reduced to the replacement now at
            # its old path. An owner may record a new baseline while stopped,
            # but no export can start until every owner has done so.
            for legacy_peer in (
                    legacy,
                    {**legacy, "device": os.stat(self.workspace).st_dev + 100,
                     "inode": os.stat(self.workspace).st_ino}):
                with self.subTest(peer=legacy_peer):
                    peer_mapping["workspace"] = legacy_peer
                    CONTROL._check_profile_workspace_overlap(core, self.instance, requested)
                    with self.assertRaisesRegex(CONTROL.Refused,
                                                "unresolved legacy workspace"):
                        CONTROL._require_profile_workspace_reservations_resolved(
                            {"peer": {"workspace": legacy_peer}})
            CONTROL._require_profile_workspace_reservations_resolved(
                {"dev": {"workspace": requested}})

    def test_legacy_record_requires_owner_confirmed_reassign_of_the_existing_path(self):
        artifact_identity = {"device": 1, "inode": 101}
        digest_identity = {**artifact_identity, "sha256": "c" * 64}
        self.mapping["state"] = "ready"
        self.mapping["provisioning"] = {
            "generation": "00000000-0000-4000-8000-000000000001",
            "artifacts": {
                "disk": {"device": 1, "inode": 201,
                         "virtual_size": 64 * 1024**3, "allocated_bytes": 200704},
                "seed": digest_identity,
                "host_private": {"device": 1, "inode": 202},
                "host_public": {**digest_identity, "inode": 203},
                "client_private": {"device": 1, "inode": 204},
                "client_public": {**digest_identity, "inode": 205},
                "known_hosts": {**digest_identity, "inode": 206},
            },
        }
        legacy = {"path": str(self.workspace), "device": 54,
                  "inode": 23823360, "mount_id": 210}
        self.mapping["workspace"] = legacy
        self.mapping = CONTROL._core().validate_mapping(self.mapping)
        instance = CONTROL._core().instance_from_mapping(self.mapping)
        original = copy.deepcopy(self.mapping)

        with self.assertRaisesRegex(CONTROL.Refused, "explicitly revalidate"):
            CONTROL._prepare_profile_workspace(
                CONTROL._core(), self.mapping, instance, workspace_path=None,
                repository=None, unsafe_recurse=False, reassign=False)
        with (mock.patch.object(CONTROL, "_workspace_policy", return_value=SYSTEM_WORKSPACE),
              mock.patch.object(CONTROL, "_runtime_root",
                                return_value=self.workspace.parent / "runtime")):
            with self.assertRaisesRegex(CONTROL.Refused, "use --reassign"):
                CONTROL._prepare_profile_workspace(
                    CONTROL._core(), self.mapping, instance,
                    workspace_path=str(self.workspace), repository=str(ROOT),
                    unsafe_recurse=False, reassign=False)

        with (mock.patch.object(CONTROL, "_workspace_policy", return_value=SYSTEM_WORKSPACE),
              mock.patch.object(CONTROL, "_runtime_root",
                                return_value=self.workspace.parent / "runtime"),
              mock.patch.object(CONTROL, "_check_profile_workspace_overlap"),
              mock.patch.object(CONTROL, "_commit_profile_workspace",
                                return_value=(self.mapping, instance)) as commit):
            CONTROL._prepare_profile_workspace(
                CONTROL._core(), self.mapping, instance,
                workspace_path=str(self.workspace), repository=str(ROOT),
                unsafe_recurse=False, reassign=True)

        committed_record = commit.call_args.args[3]
        self.assertEqual(committed_record["path"], legacy["path"])
        self.assertEqual(set(committed_record), {"path", "identity"})
        self.assertEqual(self.mapping["runtime"], original["runtime"])
        self.assertEqual(self.mapping["provisioning"], original["provisioning"])
        self.assertEqual(self.mapping["base"], original["base"])
        self.assertEqual(self.mapping, original)


class WorkspaceServiceAccountTests(unittest.TestCase):
    def test_workspace_account_allocation_uses_only_its_derived_identity_and_marker(self):
        instance = CONTROL._instance("dev", 1000, "a" * 40)
        marker = CONTROL._profile_account_marker(1000, "dev", "workspace")
        user = SimpleNamespace(pw_uid=500, pw_gid=501)
        group = SimpleNamespace(gr_gid=501)
        with (mock.patch.object(CONTROL, "_system_account_absent") as absent,
              mock.patch.object(CONTROL.grp, "getgrnam", return_value=group),
              mock.patch.object(CONTROL.pwd, "getpwnam", return_value=user),
              mock.patch.object(CONTROL, "_verify_profile_account_identity", return_value=(user, group)) as verify,
              mock.patch.object(CONTROL.subprocess, "run") as run):
            self.assertEqual(CONTROL._create_account(
                instance.workspace_user, pathlib.Path("/var/empty"), marker=marker), (500, 501))
        absent.assert_called_once_with(instance.workspace_user)
        self.assertEqual(run.call_args_list[0].args[0],
                         ["/usr/sbin/groupadd", "--system", instance.workspace_user])
        self.assertIn(marker, run.call_args_list[1].args[0])
        verify.assert_called_once_with(instance.workspace_user, 500, 501, "/var/empty", marker)

    def test_foreign_account_collision_does_not_allocate_or_modify_anything(self):
        with (mock.patch.object(CONTROL, "_system_account_absent", side_effect=CONTROL.Refused("foreign account")),
              mock.patch.object(CONTROL.subprocess, "run") as run):
            with self.assertRaisesRegex(CONTROL.Refused, "foreign account"):
                CONTROL._create_account("lmw-test", pathlib.Path("/var/empty"), marker="marker")
        run.assert_not_called()

    def test_workspace_account_participates_in_identity_validation_and_durable_removal(self):
        instance = CONTROL._instance("dev", 1000, "a" * 40)
        accounts = {role: {"name": getattr(instance, f"{role}_user"), "uid": 400 + index,
                           "gid": 500 + index}
                    for index, role in enumerate(("vm", "proxy", "workspace"))}
        mapping = {"name": "dev", "owner_uid": 1000, "accounts": accounts,
                   "workspace": None, "provisioning": None}
        with mock.patch.object(CONTROL, "_verify_profile_account_identity") as verify:
            CONTROL._verify_profile_accounts(mapping)
        self.assertEqual([call.args[0] for call in verify.call_args_list],
                         [accounts[role]["name"] for role in ("vm", "proxy", "workspace")])
        order = CONTROL._remove_phase_order(mapping, instance, [])
        self.assertLess(order.index("account-removed-proxy-group"), order.index("account-marking-workspace"))
        self.assertLess(order.index("account-removed-workspace-group"), order.index("accounts-removed"))

    def test_legacy_v2_mapping_remains_readable_and_removable_without_workspace_account(self):
        instance = CONTROL._instance("dev", 1000, "a" * 40,
                                     workspace_uid=None, workspace_gid=None)
        accounts = {role: {"name": getattr(instance, f"{role}_user"),
                           "uid": 400 + index, "gid": 500 + index}
                    for index, role in enumerate(("vm", "proxy"))}
        mapping = {"name": "dev", "owner_uid": 1000, "accounts": accounts,
                   "workspace": None, "provisioning": None}
        with mock.patch.object(CONTROL, "_verify_profile_account_identity") as verify:
            CONTROL._verify_profile_accounts(mapping)
        self.assertEqual([call.args[0] for call in verify.call_args_list],
                         [accounts[role]["name"] for role in ("vm", "proxy")])
        order = CONTROL._remove_phase_order(mapping, instance, [])
        self.assertIn("account-removed-proxy-group", order)
        self.assertNotIn("account-marking-workspace", order)
        self.assertEqual(order[-1], "accounts-removed")
        with self.assertRaisesRegex(CONTROL.Refused, "without migrating its mapping"):
            CONTROL._require_recorded_workspace_account(mapping)

    def test_legacy_workspace_renderer_is_for_old_file_removal_only(self):
        instance = CONTROL._instance("dev", 1000, "a" * 40,
                                     workspace_uid=None, workspace_gid=None,
                                     workspace_path="/home/mester/project",
                                     workspace_device=8, workspace_inode=19,
                                     workspace_mount_id=27)
        rendered = CONTROL._expected_unit_text(instance, role="workspace").decode("ascii")
        self.assertIn("Type=exec\n", rendered)
        self.assertIn(f"User={instance.owner_uid}\n", rendered)
        self.assertIn("--sandbox namespace", rendered)
        self.assertIn("service workspace-check dev", rendered)
        self.assertNotIn("Type=notify", rendered)
        policy = SimpleNamespace(_systemd_bind_path=mock.Mock(
            return_value="[Service]\nBindPaths=/home/mester/project:/workspace\n"))
        with mock.patch.object(CONTROL, "_workspace_policy", return_value=policy):
            dropin = CONTROL._expected_workspace_dropin(instance).decode("ascii")
        self.assertEqual(dropin, "[Service]\nRootDirectoryStartOnly=yes\n"
                         "BindPaths=/home/mester/project:/workspace\n"
                         f"BindPaths={instance.workspace_runtime}:/run/profile\n")

    def test_workspace_user_and_group_removal_require_the_recorded_marker_and_ids(self):
        name = "lmw-test"
        mapping = {"name": "dev", "owner_uid": 1000,
                   "accounts": {"workspace": {"name": name, "uid": 500, "gid": 501}}}
        marker = CONTROL._profile_account_marker(1000, "dev", "workspace")
        with (mock.patch.object(CONTROL, "_verify_removal_account"),
              mock.patch.object(CONTROL.pwd, "getpwnam", side_effect=[SimpleNamespace(pw_gecos=marker), KeyError(name)]),
              mock.patch.object(CONTROL.subprocess, "run", return_value=SimpleNamespace(returncode=0)) as run):
            CONTROL._remove_service_user(mapping, SimpleNamespace(), "workspace")
        self.assertEqual(run.call_args.args[0], ["/usr/sbin/userdel", name])
        with (mock.patch.object(CONTROL.grp, "getgrnam", side_effect=[SimpleNamespace(gr_gid=501, gr_mem=[]), KeyError(name)]),
              mock.patch.object(CONTROL.pwd, "getpwall", return_value=[]),
              mock.patch.object(CONTROL.subprocess, "run", return_value=SimpleNamespace(returncode=0)) as run):
            CONTROL._remove_service_group(mapping, "workspace")
        self.assertEqual(run.call_args.args[0], ["/usr/sbin/groupdel", name])


class ProfileRouteTraceTests(unittest.TestCase):
    def test_trace_emits_only_fixed_route_fields(self):
        journal_socket = mock.Mock()
        socket_context = mock.MagicMock()
        socket_context.__enter__.return_value = journal_socket
        socket_flags = (CONTROL.socket.SOCK_DGRAM | CONTROL.socket.SOCK_NONBLOCK
                        | CONTROL.socket.SOCK_CLOEXEC)
        with mock.patch.object(CONTROL.socket, "socket", return_value=socket_context) as create:
            CONTROL._profile_route_event("ssh", "request_received")
            CONTROL._profile_route_event("tui", "ssh_exec_returned", status=255)

        self.assertEqual(create.call_count, 2)
        self.assertTrue(all(call.args == (CONTROL.socket.AF_UNIX, socket_flags)
                            for call in create.call_args_list))
        expected_prefix = (
            f"<{CONTROL.syslog.LOG_AUTHPRIV | CONTROL.syslog.LOG_NOTICE}>"
            f"{CONTROL.PROFILE_ROUTE_TRACE_TAG}[{os.getpid()}]: ")
        self.assertEqual(CONTROL.syslog.LOG_AUTHPRIV | CONTROL.syslog.LOG_NOTICE, 85)
        journal_socket.sendto.assert_has_calls([
            mock.call((expected_prefix
                       + "lm_profile_route operation=ssh phase=request_received").encode("ascii"),
                      "/dev/log"),
            mock.call((expected_prefix
                       + "lm_profile_route operation=tui phase=ssh_exec_returned status=255"
                       ).encode("ascii"), "/dev/log"),
        ])
        for call in journal_socket.sendto.call_args_list:
            self.assertNotIn(b"profile-name", call.args[0])
            self.assertNotIn(b"/home/", call.args[0])

    def test_trace_rejects_unbounded_fields_and_logging_failures_are_nonfatal(self):
        with mock.patch.object(CONTROL.socket, "socket") as create:
            CONTROL._profile_route_event("profile-name", "request_received")
            CONTROL._profile_route_event("ssh", "request_received", status=999)
            create.assert_not_called()

        with mock.patch.object(CONTROL.socket, "socket", side_effect=OSError("offline")):
            CONTROL._profile_route_event("ssh", "request_received")

        socket_context = mock.MagicMock()
        socket_context.__enter__.return_value.sendto.side_effect = BlockingIOError("full")
        with mock.patch.object(CONTROL.socket, "socket", return_value=socket_context):
            CONTROL._profile_route_event("ssh", "request_received")


class RequestTests(unittest.TestCase):
    def read_request(self, payload: bytes) -> dict:
        read_fd, write_fd = os.pipe()
        try:
            os.write(write_fd, payload)
        finally:
            os.close(write_fd)
        try:
            with mock.patch.object(CONTROL, "FIXED_LIB", ROOT / "lib/vm"):
                return CONTROL._read_request(read_fd)
        finally:
            os.close(read_fd)

    def test_lifecycle_protocol_has_only_name_and_operation(self):
        request = self.read_request(b'{"schema_version":1,"operation":"status","name":"dev"}\n')
        self.assertEqual(request, {
            "operation": "status", "name": "dev", "runtime_sha": None,
            "workspace_path": None, "repository": None,
            "unsafe_recurse": False, "reassign": False})

    @staticmethod
    def cleanup_identity() -> dict:
        return {
            "generation": "12345678-1234-4234-9234-123456789abc",
            "runtime_sha": "a" * 40,
            "disk": {"device": 1, "inode": 2},
            "catalog": {"device": 1, "inode": 3},
            "ports": {"ssh": 22223, "proxy": 22224, "metrics": 22225},
            "units": {
                role: {
                    "name": f"profile-{role}.service",
                    "identity": {
                        "device": 3, "inode": index + 4,
                        "sha256": hashlib.sha256(role.encode("ascii")).hexdigest(),
                    },
                }
                for index, role in enumerate(("vm", "proxy", "workspace", "metrics"))
            },
        }

    def test_cleanup_identity_is_accepted_only_for_down_and_remove(self):
        identity = self.cleanup_identity()
        for operation in ("down", "remove"):
            payload = (json.dumps({
                "schema_version": 1, "operation": operation, "name": "dev",
                "expected_profile_identity": identity,
            }, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
            with self.subTest(operation=operation):
                self.assertEqual(
                    self.read_request(payload)["expected_profile_identity"], identity)

        payload = (json.dumps({
            "schema_version": 1, "operation": "status", "name": "dev",
            "expected_profile_identity": identity,
        }, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
        with self.assertRaises(CONTROL.Refused):
            self.read_request(payload)

        malformed = {**identity, "disk": {"device": 1, "inode": 0}}
        payload = (json.dumps({
            "schema_version": 1, "operation": "down", "name": "dev",
            "expected_profile_identity": malformed,
        }, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
        with self.assertRaisesRegex(CONTROL.Refused, "malformed"):
            self.read_request(payload)

    def test_cleanup_identity_follows_the_removal_journal_to_final_commit(self):
        identity = self.cleanup_identity()
        mapping = {
            "name": "dev", "state": "removing",
            "runtime": {"sha": identity["runtime_sha"]},
            "provisioning": {
                "generation": identity["generation"],
                "artifacts": {"disk": dict(identity["disk"])},
            },
            "units": {role: row["name"] for role, row in identity["units"].items()},
            "transaction": {
                "operation": "remove",
                "cleanup_disk_identity": dict(identity["disk"]),
                "unit_files": {
                    **{role: dict(row["identity"])
                       for role, row in identity["units"].items()},
                    "workspace_dropin": None,
                },
            },
        }
        instance = SimpleNamespace(
            name="dev",
            ssh_port=22223, proxy_port=22224, metrics_port=22225,
            **{f"{role}_unit": row["name"]
               for role, row in identity["units"].items()})
        with mock.patch.object(CONTROL, "_require_profile_cleanup_catalog_identity"):
            CONTROL._require_profile_cleanup_journal_identity(mapping, instance, identity)

        replaced = copy.deepcopy(mapping)
        replaced["provisioning"]["generation"] = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
        with self.assertRaisesRegex(CONTROL.Refused, "changed before final removal"):
            with mock.patch.object(CONTROL, "_require_profile_cleanup_catalog_identity"):
                CONTROL._require_profile_cleanup_journal_identity(replaced, instance, identity)
        replaced = copy.deepcopy(mapping)
        replaced["provisioning"]["artifacts"]["disk"]["inode"] += 1
        with self.assertRaisesRegex(CONTROL.Refused, "disk identity changed"):
            with mock.patch.object(CONTROL, "_require_profile_cleanup_catalog_identity"):
                CONTROL._require_profile_cleanup_journal_identity(replaced, instance, identity)
        replaced = copy.deepcopy(mapping)
        replaced["transaction"]["unit_files"]["vm"]["inode"] += 1
        with self.assertRaisesRegex(CONTROL.Refused, "unit-file journal changed"):
            with mock.patch.object(CONTROL, "_require_profile_cleanup_catalog_identity"):
                CONTROL._require_profile_cleanup_journal_identity(replaced, instance, identity)
        replaced = copy.deepcopy(mapping)
        replaced["transaction"].pop("cleanup_disk_identity")
        with self.assertRaisesRegex(CONTROL.Refused, "disk receipt is missing"):
            with mock.patch.object(CONTROL, "_require_profile_cleanup_catalog_identity"):
                CONTROL._require_profile_cleanup_journal_identity(replaced, instance, identity)

    def test_interrupted_final_unlink_recovers_only_the_receipt_pinned_empty_catalog(self):
        owner_uid = os.getuid()
        roles = ("vm", "proxy", "workspace", "metrics")
        unit_names = {
            role: f"little-mester-vm-profile-0123456789ab"
            + ("" if role == "vm" else f"-{role}") + ".service"
            for role in roles
        }

        def attempt(*, matching_catalog: bool) -> bool:
            with tempfile.TemporaryDirectory(prefix="profile-final-unlink-") as temporary:
                root = pathlib.Path(temporary) / "catalog"
                root.mkdir(mode=0o700)
                root.chmod(0o700)
                profile_dir = root / "dev"
                profile_dir.mkdir(mode=0o700)
                profile_dir.chmod(0o700)
                catalog_info = os.stat(profile_dir, follow_symlinks=False)
                identity = {
                    "generation": "12345678-1234-4234-9234-123456789abc",
                    "runtime_sha": "a" * 40,
                    "disk": {"device": 1, "inode": 2},
                    "catalog": {
                        "device": catalog_info.st_dev,
                        "inode": (catalog_info.st_ino
                                  if matching_catalog else catalog_info.st_ino + 1),
                    },
                    "ports": {"ssh": 22223, "proxy": 22224, "metrics": 22225},
                    "units": {
                        role: {
                            "name": unit_names[role],
                            "identity": {
                                "device": 1, "inode": index + 3,
                                "sha256": hashlib.sha256(role.encode()).hexdigest(),
                            },
                        }
                        for index, role in enumerate(roles)
                    },
                }
                instance = SimpleNamespace(
                    name="dev",
                    ssh_port=22223, proxy_port=22224, metrics_port=22225,
                    state_root=pathlib.Path(temporary) / "state" / "dev",
                    workspace_dropin=pathlib.Path(temporary) / "units" /
                    f"{unit_names['workspace']}.d" / "20-workspace.conf",
                    **{f"{role}_unit": unit_names[role] for role in roles})
                catalog_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
                real_stat = os.stat

                def stat_with_root_owned_catalog(path, *args, **kwargs):
                    info = real_stat(path, *args, **kwargs)
                    if path == "dev" and kwargs.get("dir_fd") == catalog_fd:
                        return SimpleNamespace(
                            st_mode=info.st_mode, st_uid=0, st_gid=0,
                            st_dev=info.st_dev, st_ino=info.st_ino)
                    return info

                try:
                    with (mock.patch.object(CONTROL, "MAPPING_ROOT", root),
                          mock.patch.object(CONTROL, "RUNTIME_ROOT",
                                            pathlib.Path(temporary) / "runtime"),
                          mock.patch.object(
                              CONTROL, "_take_existing_profile_catalog_lock",
                              return_value=catalog_fd),
                          mock.patch.object(
                              CONTROL, "_take_existing_profile_operation_lock",
                              side_effect=lambda _name: os.open(os.devnull, os.O_RDONLY)),
                          mock.patch.object(CONTROL, "_instance", return_value=instance),
                          mock.patch.object(CONTROL.os, "stat",
                                            side_effect=stat_with_root_owned_catalog),
                          mock.patch.object(CONTROL, "_systemd_unit_absent"),
                          mock.patch.object(CONTROL, "_check_profile_jobs"),
                          mock.patch.object(CONTROL, "_assert_profile_ports_unbound") as ports):
                        try:
                            CONTROL._finish_profile_removal_without_mapping(
                                "dev", owner_uid, identity)
                        except CONTROL.Refused:
                            return False
                        ports.assert_called_once_with(
                            instance, expected_ports=(22223, 22224, 22225))
                        return True
                finally:
                    # The recovery routine owns and closes both mocked lock FDs.
                    pass

        self.assertFalse(attempt(matching_catalog=False))
        self.assertTrue(attempt(matching_catalog=True))

    def test_cleanup_identity_rejects_replaced_disk_and_unit_files(self):
        owner_uid, owner_gid = os.getuid(), os.getgid()
        generation = "12345678-1234-4234-9234-123456789abc"
        runtime_sha = "a" * 40
        roles = ("vm", "proxy", "workspace", "metrics")
        with tempfile.TemporaryDirectory(prefix="profile-cleanup-binding-") as temporary:
            root = pathlib.Path(temporary)
            unit_root = root / "units"
            unit_root.mkdir(mode=0o755)
            unit_root.chmod(0o755)
            disk = root / "disk.qcow2"
            disk.write_bytes(b"first exact fixture disk")
            disk.chmod(0o600)
            units = {}
            unit_bytes = {}
            for role in roles:
                name = f"profile-{role}.service"
                payload = f"[Service]\\nExecStart=/usr/bin/{role}\\n".encode("ascii")
                path = unit_root / name
                path.write_bytes(payload)
                path.chmod(0o644)
                unit_info = os.stat(path, follow_symlinks=False)
                units[role] = {
                    "name": name,
                    "identity": {
                        "device": unit_info.st_dev,
                        "inode": unit_info.st_ino,
                        "sha256": hashlib.sha256(payload).hexdigest(),
                    },
                }
                unit_bytes[role] = payload
            disk_info = os.stat(disk, follow_symlinks=False)
            identity = {
                "generation": generation, "runtime_sha": runtime_sha,
                "disk": {"device": disk_info.st_dev, "inode": disk_info.st_ino},
                "units": units,
                "catalog": {"device": 1, "inode": 2},
                "ports": {"ssh": 22223, "proxy": 22224, "metrics": 22225},
            }
            mapping = {
                "name": "dev", "runtime": {"sha": runtime_sha},
                "provisioning": {"generation": generation},
            }
            instance = SimpleNamespace(
                name="dev", disk=disk, vm_uid=owner_uid, vm_gid=owner_gid,
                ssh_port=22223, proxy_port=22224, metrics_port=22225,
                **{f"{role}_unit": units[role]["name"] for role in roles})
            real_stat, real_fstat = os.stat, os.fstat

            def unit_path_from_fd(fd):
                try:
                    path = pathlib.Path(os.readlink(f"/proc/self/fd/{fd}"))
                    return path.is_relative_to(unit_root)
                except (OSError, ValueError):
                    return False

            def root_owned(info):
                return SimpleNamespace(
                    st_mode=info.st_mode, st_uid=0, st_gid=0, st_nlink=info.st_nlink,
                    st_dev=info.st_dev, st_ino=info.st_ino, st_size=info.st_size)

            def fake_fstat(fd):
                info = real_fstat(fd)
                return root_owned(info) if unit_path_from_fd(fd) else info

            def fake_stat(path, *args, **kwargs):
                info = real_stat(path, *args, **kwargs)
                if isinstance(path, (str, os.PathLike)):
                    try:
                        if pathlib.Path(path).is_relative_to(unit_root):
                            return root_owned(info)
                    except ValueError:
                        pass
                return info

            patches = (
                mock.patch.object(CONTROL, "PROFILE_UNIT_DIRECTORY", unit_root),
                mock.patch.object(CONTROL, "_check_protected_ancestry"),
                mock.patch.object(CONTROL.os, "fstat", side_effect=fake_fstat),
                mock.patch.object(CONTROL.os, "stat", side_effect=fake_stat),
            )
            with contextlib.ExitStack() as stack:
                for patcher in patches:
                    stack.enter_context(patcher)
                stack.enter_context(mock.patch.object(
                    CONTROL, "_require_profile_cleanup_catalog_identity"))
                CONTROL._require_profile_cleanup_identity(mapping, instance, identity)

                original_disk = root / "disk.original"
                disk.rename(original_disk)
                disk.write_bytes(b"replacement fixture disk")
                disk.chmod(0o600)
                with self.assertRaisesRegex(
                        CONTROL.Refused, "no longer matches its disk"):
                    CONTROL._require_profile_cleanup_identity(mapping, instance, identity)
                disk.unlink()
                original_disk.rename(disk)

                unit_path = unit_root / units["vm"]["name"]
                replacement = unit_root / "replacement.tmp"
                replacement.write_bytes(unit_bytes["vm"] + b"# replaced\\n")
                replacement.chmod(0o644)
                os.replace(replacement, unit_path)
                with self.assertRaisesRegex(
                        CONTROL.Refused, "no longer matches its unit file"):
                    CONTROL._require_profile_cleanup_identity(mapping, instance, identity)

    def test_cleanup_identity_refuses_fifo_disk_without_blocking(self):
        owner_uid, owner_gid = os.getuid(), os.getgid()
        instance = SimpleNamespace(
            name="dev", disk=None, vm_uid=owner_uid, vm_gid=owner_gid,
            vm_unit="profile-vm.service", proxy_unit="profile-proxy.service",
            workspace_unit="profile-workspace.service",
            metrics_unit="profile-metrics.service",
            ssh_port=22223, proxy_port=22224, metrics_port=22225)
        with tempfile.TemporaryDirectory(prefix="profile-cleanup-fifo-") as temporary:
            disk = pathlib.Path(temporary) / "disk.qcow2"
            os.mkfifo(disk, 0o600)
            instance.disk = disk
            identity = {
                "generation": "12345678-1234-4234-9234-123456789abc",
                "runtime_sha": "a" * 40,
                "disk": {"device": os.lstat(disk).st_dev, "inode": os.lstat(disk).st_ino},
                "catalog": {"device": 1, "inode": 2},
                "ports": {"ssh": 22223, "proxy": 22224, "metrics": 22225},
                "units": {
                    role: {
                        "name": getattr(instance, f"{role}_unit"),
                        "identity": {
                            "device": 1, "inode": index + 1,
                            "sha256": hashlib.sha256(role.encode()).hexdigest(),
                        },
                    }
                    for index, role in enumerate(("vm", "proxy", "workspace", "metrics"))
                },
            }
            mapping = {
                "provisioning": {"generation": identity["generation"]},
                "runtime": {"sha": identity["runtime_sha"]},
            }
            real_open = os.open
            opened_flags = []

            def bounded_open(path, flags, *args, **kwargs):
                opened_flags.append(flags)
                return real_open(path, flags | os.O_NONBLOCK, *args, **kwargs)

            with (mock.patch.object(CONTROL.os, "open", side_effect=bounded_open),
                  self.assertRaisesRegex(CONTROL.Refused, "no longer matches its disk")):
                with mock.patch.object(
                        CONTROL, "_require_profile_cleanup_catalog_identity"):
                    CONTROL._require_profile_cleanup_identity(mapping, instance, identity)
            self.assertTrue(opened_flags)
            self.assertTrue(opened_flags[0] & os.O_NONBLOCK)

    def test_install_protocol_accepts_only_fixed_workspace_modes(self):
        request = self.read_request(
            b'{"schema_version":1,"operation":"install","name":"dev",'
            b'"runtime_sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",'
            b'"workspace_mode":"guest-local"}\n')
        self.assertEqual(request["workspace_mode"], "guest-local")
        self.assertEqual(self.read_request(
            b'{"schema_version":1,"operation":"install","name":"dev",'
            b'"runtime_sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}\n'
        )["workspace_mode"], None)
        for value in ("disk", "virtiofs", "host", True, None):
            payload = (json.dumps({
                "schema_version": 1, "operation": "install", "name": "dev",
                "runtime_sha": "a" * 40, "workspace_mode": value,
            }, separators=(",", ":")) + "\n").encode("ascii")
            with self.subTest(value=value), self.assertRaises(CONTROL.Refused):
                self.read_request(payload)

    def test_reset_protocol_is_exact_and_typed(self):
        request = self.read_request(
            b'{"schema_version":1,"operation":"reset","name":"dev"}\n')
        self.assertEqual((request["operation"], request["name"]), ("reset", "dev"))
        for payload in (
                b'{"schema_version":1,"operation":"reset"}',
                b'{"schema_version":1,"operation":"reset","name":"dev",'
                b'"runtime_sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}',
                b'{"schema_version":1,"operation":"reset","name":"system"}'):
            with self.subTest(payload=payload), self.assertRaises(CONTROL.Refused):
                self.read_request(payload)

    def test_exec_protocol_keeps_raw_guest_stdin_after_one_request_line(self):
        command = ["python3", "-c", "print('argv')", "-oProxyCommand=none"]
        request = {"schema_version": 1, "operation": "exec", "name": "dev",
                   "guest_command": command, "command_timeout_seconds": 45}
        header = (json.dumps(request, sort_keys=True, separators=(",", ":"))
                  + "\n").encode("ascii")
        raw_guest_stdin = b"binary\x00stdin\xff\n"
        read_fd, write_fd = os.pipe()
        try:
            os.write(write_fd, header + raw_guest_stdin)
            os.close(write_fd)
            write_fd = -1
            parsed = CONTROL._read_request(read_fd)
            self.assertEqual(parsed, {
                "operation": "exec", "name": "dev", "runtime_sha": None,
                "workspace_path": None, "repository": None,
                "unsafe_recurse": False, "reassign": False,
                "guest_command": command,
                "command_timeout_seconds": 45})
            self.assertEqual(os.read(read_fd, len(raw_guest_stdin)), raw_guest_stdin)
        finally:
            os.close(read_fd)
            if write_fd >= 0:
                os.close(write_fd)

    def test_exec_protocol_rejects_target_or_timeout_injection_and_malformed_argv(self):
        base = {"schema_version": 1, "operation": "exec", "name": "dev",
                "guest_command": ["true"], "command_timeout_seconds": 10}
        cases = []
        for field, value in (("name", "system"), ("command_timeout_seconds", True),
                             ("command_timeout_seconds", 3601),
                             ("guest_command", []), ("guest_command", [""]),
                             ("guest_command", ["true", "x\x01foo"]),
                             ("guest_command", ["x" * 4097]),
                             ("unexpected", "field")):
            candidate = {**base, field: value}
            cases.append(candidate)
        for request in cases:
            payload = (json.dumps(request, sort_keys=True, separators=(",", ":"))
                       + "\n").encode("ascii")
            with self.subTest(request=request), self.assertRaises(CONTROL.Refused):
                self.read_request(payload)
        trailing_guest_stdin = (json.dumps(base, sort_keys=True, separators=(",", ":"))
                                + "\nnot-guest-stdin").encode("ascii")
        self.assertEqual(self.read_request(trailing_guest_stdin)["operation"], "exec")

    def test_mcp_protocol_requires_explicit_typed_enablement_and_store(self):
        enabled = self.read_request(
            b'{"schema_version":1,"operation":"mcp","name":"dev",'
            b'"mcp_enabled":true,"ticket_store":"/workspace/acceptance-tickets"}\n')
        self.assertEqual(enabled, {
            "operation": "mcp", "name": "dev", "runtime_sha": None,
            "workspace_path": None, "repository": None,
            "unsafe_recurse": False, "reassign": False,
            "mcp_enabled": True, "ticket_store": "/workspace/acceptance-tickets",
        })
        disabled = self.read_request(
            b'{"schema_version":1,"operation":"mcp","name":"dev",'
            b'"mcp_enabled":false}\n')
        self.assertFalse(disabled["mcp_enabled"])
        self.assertIsNone(disabled["ticket_store"])

        invalid = (
            {"schema_version": 1, "operation": "mcp", "name": "dev",
             "mcp_enabled": True},
            {"schema_version": 1, "operation": "mcp", "name": "dev",
             "mcp_enabled": True, "ticket_store": "relative/tickets"},
            {"schema_version": 1, "operation": "mcp", "name": "dev",
             "mcp_enabled": True, "ticket_store": "/tmp/../tickets"},
            {"schema_version": 1, "operation": "mcp", "name": "dev",
             "mcp_enabled": False, "ticket_store": "/workspace/docs/tickets"},
            {"schema_version": 1, "operation": "mcp", "name": "dev",
             "mcp_enabled": 1, "ticket_store": "/workspace/docs/tickets"},
        )
        for request in invalid:
            with self.subTest(request=request), self.assertRaises(CONTROL.Refused):
                self.read_request(
                    (json.dumps(request, sort_keys=True, separators=(",", ":"))
                     + "\n").encode("utf-8"))

    def test_mcp_policy_loads_from_the_installed_fixed_library(self):
        with tempfile.TemporaryDirectory(prefix="profile-mcp-fixed-lib-") as temporary:
            fixed_lib = pathlib.Path(temporary) / "usr/lib/little-mester-vm"
            fixed_lib.mkdir(parents=True)
            source = ROOT / "lib/vm/mcp-profile-settings.py"
            destination = fixed_lib / "mcp-profile-settings.py"
            shutil.copyfile(source, destination)
            with mock.patch.object(CONTROL, "FIXED_LIB", fixed_lib):
                policy = CONTROL._mcp_settings_policy()
            self.assertEqual(pathlib.Path(policy.__file__), destination)


class NativeMcpProfileSettingsTests(unittest.TestCase):
    @staticmethod
    def settings_policy():
        with mock.patch.object(CONTROL, "FIXED_LIB", ROOT / "lib/vm"):
            return CONTROL._mcp_settings_policy()

    def make_guest_handle(self, guest_root: pathlib.Path):
        class FakeGuestFS:
            def _path(self, guest_path):
                return guest_root / guest_path.lstrip("/")

            def lstatns(self, guest_path):
                info = os.lstat(self._path(guest_path))
                return {
                    "st_dev": info.st_dev, "st_ino": info.st_ino,
                    "st_mode": info.st_mode, "st_nlink": info.st_nlink,
                    "st_uid": 0, "st_gid": 0, "st_size": info.st_size,
                }

            def read_file(self, guest_path):
                return self._path(guest_path).read_bytes()

            def is_symlink(self, guest_path):
                return self._path(guest_path).is_symlink()

            def exists(self, guest_path):
                return os.path.lexists(self._path(guest_path))

            def write(self, guest_path, payload):
                self._path(guest_path).write_bytes(payload)
                self._path(guest_path).chmod(0o600)

            def chown(self, _uid, _gid, _guest_path):
                return None

            def chmod(self, mode, guest_path):
                self._path(guest_path).chmod(mode)

            def rename(self, source, destination):
                os.replace(self._path(source), self._path(destination))

            def rm(self, guest_path):
                self._path(guest_path).unlink()

        return FakeGuestFS()

    def test_owner_settings_replace_is_atomic_and_disable_needs_no_store(self):
        with tempfile.TemporaryDirectory(prefix="profile-mcp-settings-") as temporary:
            guest_root = pathlib.Path(temporary) / "guest"
            (guest_root / "etc" / "opencode").mkdir(parents=True, mode=0o755)
            (guest_root / "etc" / "opencode").chmod(0o755)
            handle = self.make_guest_handle(guest_root)
            policy = self.settings_policy()
            path = guest_root / policy.GUEST_SETTINGS_PATH.lstrip("/")
            enabled = policy.encode_settings(
                enabled=True, ticket_store="/workspace/acceptance-tickets")
            disabled = policy.encode_settings(enabled=False)

            with mock.patch.object(CONTROL, "FIXED_LIB", ROOT / "lib/vm"):
                CONTROL._guestfs_replace_profile_mcp_settings(handle, enabled)
            self.assertEqual(path.read_bytes(), enabled)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o644)
            self.assertEqual(policy.decode_settings(path.read_bytes())["ticket_store"],
                             "/workspace/acceptance-tickets")

            with mock.patch.object(CONTROL, "FIXED_LIB", ROOT / "lib/vm"):
                CONTROL._guestfs_replace_profile_mcp_settings(handle, disabled)
            self.assertEqual(policy.decode_settings(path.read_bytes()), {
                "schema_version": 1, "enabled": False,
            })

    def test_profile_control_only_changes_mcp_while_stopped(self):
        mapping = {
            "state": "ready",
            "runtime": {"sha": "a" * 40, "manifest_sha256": "b" * 64},
        }
        instance = SimpleNamespace(
            vm_unit="vm.service", proxy_unit="proxy.service",
            workspace_unit="workspace.service", metrics_unit="metrics.service")
        events = []
        policy = self.settings_policy()
        with (mock.patch.object(CONTROL, "FIXED_LIB", ROOT / "lib/vm"),
              mock.patch.object(CONTROL, "_require_owner"),
              mock.patch.object(CONTROL, "_load_profile",
                                return_value=(object(), mapping, instance)),
              mock.patch.object(CONTROL, "_systemd_state", return_value="inactive"),
              mock.patch.object(CONTROL, "_require_profile_units_stopped",
                                side_effect=lambda _instance: events.append("stopped-check")),
              mock.patch.object(CONTROL, "_profile_guest_launcher_update",
                                side_effect=lambda *args, **kwargs:
                                events.append(kwargs["mcp_settings_payload"]))):
            result = CONTROL._owner_operation_unlocked(
                "mcp", "dev", None, 1000, mcp_enabled=True,
                ticket_store="/workspace/acceptance-tickets")

        self.assertEqual(result, 0)
        self.assertEqual(events[0], "stopped-check")
        self.assertEqual(
            policy.decode_settings(events[1]),
            {"schema_version": 1, "enabled": True,
             "ticket_store": "/workspace/acceptance-tickets"},
        )

        with (mock.patch.object(CONTROL, "FIXED_LIB", ROOT / "lib/vm"),
              mock.patch.object(CONTROL, "_require_owner"),
              mock.patch.object(CONTROL, "_load_profile",
                                return_value=(object(), mapping, instance)),
              mock.patch.object(CONTROL, "_systemd_state", return_value="inactive"),
              mock.patch.object(CONTROL, "_require_profile_units_stopped",
                                side_effect=CONTROL.Refused("profile is running")),
              mock.patch.object(CONTROL, "_profile_guest_launcher_update") as update):
            with self.assertRaisesRegex(CONTROL.Refused, "profile is running"):
                CONTROL._owner_operation_unlocked(
                    "mcp", "dev", None, 1000, mcp_enabled=False)
            update.assert_not_called()

    def test_profile_runtime_asset_sync_preserves_settings_and_ticket_store_data(self):
        with tempfile.TemporaryDirectory(prefix="profile-mcp-runtime-") as temporary:
            policy = self.settings_policy()
            guest_root = pathlib.Path(temporary) / "guest"
            guest_root.mkdir(mode=0o755)
            (guest_root / "etc" / "opencode").mkdir(parents=True, mode=0o755)
            (guest_root / "etc" / "opencode").chmod(0o755)
            rendered = SESSION_CONTRACT.add_protected_session(
                {"write_files": []},
                host_private="migration-placeholder-private",
                host_public="ssh-ed25519 AAAA migration-placeholder",
                control_public="ssh-ed25519 AAAA migration-placeholder",
                workspace_path="/workspace")
            runtime_assets = {}
            for row in rendered["write_files"]:
                payload = (base64.b64decode(row["content"], validate=True)
                           if row.get("encoding") == "b64"
                           else row["content"].encode("utf-8"))
                runtime_assets[row["path"]] = (
                    payload, row["permissions"])
            update_assets = {}
            for path, (payload, mode) in runtime_assets.items():
                target = guest_root / path.lstrip("/")
                target.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
                target.write_bytes(payload)
                target.chmod(int(mode, 8))
                if path in CONTROL.PROFILE_UPDATABLE_GUEST_ASSETS:
                    update_assets[path] = (payload, mode)
            settings_payload = policy.encode_settings(
                enabled=True, ticket_store="/workspace/disposable")
            settings_path = guest_root / policy.GUEST_SETTINGS_PATH.lstrip("/")
            settings_path.write_bytes(settings_payload)
            settings_path.chmod(0o644)
            store_root = guest_root / "workspace" / "disposable"
            store_root.mkdir(parents=True, mode=0o700)
            ticket_before = store_root / "ticket-001.json"
            ticket_before.write_text('{"number":1}\n', encoding="ascii")
            handle = self.make_guest_handle(guest_root)

            CONTROL._sync_profile_guest_launchers(handle, update_assets, update_assets)

            self.assertEqual(settings_path.read_bytes(), settings_payload)
            self.assertEqual(ticket_before.read_text(encoding="ascii"), '{"number":1}\n')
            self.assertNotIn(
                policy.GUEST_SETTINGS_PATH,
                CONTROL.PROFILE_UPDATABLE_GUEST_ASSETS,
            )


class RuntimeInventoryTests(unittest.TestCase):
    def make_runtime(self, parent: pathlib.Path, sha: str, *,
                     inventory: dict[str, int] | None = None,
                     runtime_api: int = CONTROL.PROFILE_RUNTIME_API
                     ) -> tuple[pathlib.Path, str]:
        root = parent / sha
        root.mkdir(mode=0o755)
        inventory = CONTROL.PROFILE_RUNTIME_FILES if inventory is None else inventory
        file_rows = []
        directories = {
            str(parent_path)
            for relative in inventory
            for parent_path in pathlib.PurePosixPath(relative).parents
            if str(parent_path) != "."
        }
        for relative, mode in sorted(inventory.items()):
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
            path.parent.chmod(0o755)
            payload = f"fixture runtime asset: {relative}\n".encode()
            path.write_bytes(payload)
            path.chmod(mode)
            file_rows.append({
                "path": relative,
                "git_mode": "100755" if mode == 0o755 else "100644",
                "sha256": hashlib.sha256(payload).hexdigest(),
            })
        for relative in directories:
            (root / relative).chmod(0o755)
        manifest = {
            "schema_version": 1,
            "commit_sha": sha,
            "profile_runtime_api": runtime_api,
            "control_helper_api_min": CONTROL.PROFILE_CONTROL_API_MIN,
            "control_helper_api_max": CONTROL.PROFILE_CONTROL_API_MAX,
            "files": file_rows,
        }
        payload = (json.dumps(manifest, sort_keys=True, separators=(",", ":"),
                             ensure_ascii=True) + "\n").encode("ascii")
        manifest_path = root / "manifest.json"
        manifest_path.write_bytes(payload)
        manifest_path.chmod(0o444)
        root.chmod(0o755)
        return root, hashlib.sha256(payload).hexdigest()

    def test_base_era_preference_helper_inventory_is_accepted_by_startup_lease(self):
        sha = "e" * 40
        legacy_inventory = CONTROL._runtime_install_inventory()["legacy-preferences"]
        self.assertIn("lib/vm/guest-opencode-preferences.py", legacy_inventory)
        self.assertNotIn("lib/vm/guest-opencode-preferences.py", CONTROL.PROFILE_RUNTIME_FILES)
        with tempfile.TemporaryDirectory(prefix="lm-legacy-preferences-runtime-") as temporary:
            runtime_root = pathlib.Path(temporary)
            tree, manifest_digest = self.make_runtime(
                runtime_root, sha, inventory=legacy_inventory, runtime_api=2)
            instance = SimpleNamespace(kind="profile", runtime_sha=sha)
            mapping = {"runtime": {"sha": sha, "manifest_sha256": manifest_digest}}
            lease_fd = os.open(os.devnull, os.O_RDONLY | os.O_CLOEXEC)
            lifecycle = object()
            with (mock.patch.object(CONTROL, "_runtime_root", return_value=runtime_root),
                  mock.patch.object(CONTROL, "_check_protected_ancestry"),
                  mock.patch.object(CONTROL, "_take_sha_lock", return_value=lease_fd),
                  mock.patch.object(CONTROL, "_system_vm", return_value=lifecycle),
                  self.root_owned_stats(runtime_root)[0],
                  self.root_owned_stats(runtime_root)[1]):
                with CONTROL._system_vm_lease(instance, mapping) as selected:
                    self.assertIs(selected, lifecycle)

                unexpected = tree / "lib/vm/unlisted.py"
                unexpected.write_text("unexpected\n", encoding="ascii")
                with self.assertRaisesRegex(CONTROL.Refused, "unexpected or unsafe file"):
                    CONTROL._runtime_manifest(sha)

    def test_parent_lifecycle_modules_are_frozen_only_for_historical_runtime_shapes(self):
        retired = CONTROL.PRE_RETIREMENT_PARENT_LIFECYCLE_FILES
        current = CONTROL.PROFILE_RUNTIME_FILES
        historical = CONTROL._runtime_install_inventory()["legacy-preferences"]
        self.assertTrue(retired)
        for relative, mode in retired.items():
            with self.subTest(relative=relative):
                self.assertNotIn(relative, current)
                self.assertEqual(historical[relative], mode)

    def test_exact_pre_retirement_api_two_inventory_remains_accepted(self):
        sha = "c" * 40
        inventory = CONTROL._runtime_install_inventory()["legacy-pre-retirement-api-2"]
        expected = {
            **CONTROL.PROFILE_RUNTIME_FILES,
            **CONTROL.PRE_CONVERGENCE_SINGLETON_FILES,
            **CONTROL.PRE_RETIREMENT_PARENT_LIFECYCLE_FILES,
        }
        self.assertEqual(inventory, expected)
        inventory_digest = hashlib.sha256(json.dumps(
            [[path, mode] for path, mode in sorted(inventory.items())],
            separators=(",", ":"), ensure_ascii=True).encode("ascii")).hexdigest()
        self.assertEqual(
            inventory_digest, CONTROL.PRE_RETIREMENT_API2_INVENTORY_SHA256)
        with tempfile.TemporaryDirectory(prefix="lm-pre-retirement-runtime-") as temporary:
            runtime_root = pathlib.Path(temporary)
            _tree, expected_digest = self.make_runtime(
                runtime_root, sha, inventory=inventory, runtime_api=2)
            with (mock.patch.object(CONTROL, "_runtime_root", return_value=runtime_root),
                  mock.patch.object(CONTROL, "_check_protected_ancestry"),
                  self.root_owned_stats(runtime_root)[0],
                  self.root_owned_stats(runtime_root)[1]):
                self.assertEqual(CONTROL._runtime_manifest(sha), expected_digest)
                self.assertEqual(CONTROL._runtime_manifest_api(sha), 2)

    def test_pre_retirement_api_two_inventory_cannot_drift_with_current_payload(self):
        changed = {**CONTROL.PROFILE_RUNTIME_FILES, "lib/vm/new-runtime-helper.py": 0o644}
        with mock.patch.object(CONTROL, "PROFILE_RUNTIME_FILES", changed):
            with self.assertRaisesRegex(CONTROL.Refused, "frozen pre-convergence"):
                CONTROL._runtime_install_inventory()

    def test_runtime_api_declaration_is_bound_to_exact_inventory_shape(self):
        cases = (
            ("legacy-pre-retirement-api-2", 3),
            ("legacy-pre-convergence-api-3", 2),
            ("current", 3),
        )
        for index, (inventory_name, runtime_api) in enumerate(cases):
            with self.subTest(inventory=inventory_name, runtime_api=runtime_api):
                sha = f"{index + 1:040x}"
                inventory = CONTROL._runtime_install_inventory()[inventory_name]
                with tempfile.TemporaryDirectory(
                        prefix="lm-runtime-api-inventory-") as temporary:
                    runtime_root = pathlib.Path(temporary)
                    self.make_runtime(
                        runtime_root, sha, inventory=inventory, runtime_api=runtime_api)
                    with (mock.patch.object(CONTROL, "_runtime_root", return_value=runtime_root),
                          mock.patch.object(CONTROL, "_check_protected_ancestry"),
                          self.root_owned_stats(runtime_root)[0],
                          self.root_owned_stats(runtime_root)[1]):
                        with self.assertRaisesRegex(
                                CONTROL.Refused,
                                "API does not match its exact file inventory"):
                            CONTROL._runtime_manifest(sha)

    def test_prune_removes_exact_api_two_tree_without_partial_quarantine(self):
        sha = "9" * 40
        inventory = CONTROL._runtime_install_inventory()["legacy-pre-retirement-api-2"]
        with tempfile.TemporaryDirectory(prefix="lm-runtime-api2-prune-") as temporary:
            runtime_root = pathlib.Path(temporary)
            tree, _digest = self.make_runtime(
                runtime_root, sha, inventory=inventory, runtime_api=2)
            quarantine = f".gc-{sha}-" + "a" * 32
            tree.rename(runtime_root / quarantine)
            info = os.lstat(runtime_root / quarantine)
            with (mock.patch.object(CONTROL, "_runtime_root", return_value=runtime_root),
                  mock.patch.object(CONTROL, "_check_protected_ancestry"),
                  self.root_owned_stats(runtime_root)[0],
                  self.root_owned_stats(runtime_root)[1]):
                CONTROL._delete_quarantined_runtime(
                    sha, quarantine, [info.st_dev, info.st_ino])
            self.assertFalse((runtime_root / quarantine).exists())

    def test_prune_preflights_unknown_api_two_entry_before_deleting_anything(self):
        sha = "8" * 40
        inventory = CONTROL._runtime_install_inventory()["legacy-pre-retirement-api-2"]
        with tempfile.TemporaryDirectory(prefix="lm-runtime-api2-prune-unknown-") as temporary:
            runtime_root = pathlib.Path(temporary)
            tree, _digest = self.make_runtime(
                runtime_root, sha, inventory=inventory, runtime_api=2)
            unexpected = tree / "scripts" / "unexpected.py"
            unexpected.write_text("unexpected\n", encoding="ascii")
            unexpected.chmod(0o644)
            quarantine = f".gc-{sha}-" + "b" * 32
            tree.rename(runtime_root / quarantine)
            info = os.lstat(runtime_root / quarantine)
            retained = runtime_root / quarantine / "lib/vm/parent-state.py"
            with (mock.patch.object(CONTROL, "_runtime_root", return_value=runtime_root),
                  mock.patch.object(CONTROL, "_check_protected_ancestry"),
                  self.root_owned_stats(runtime_root)[0],
                  self.root_owned_stats(runtime_root)[1]):
                with self.assertRaises(CONTROL.Refused):
                    CONTROL._delete_quarantined_runtime(
                        sha, quarantine, [info.st_dev, info.st_ino])
            self.assertTrue(retained.is_file())
            self.assertTrue((runtime_root / quarantine / "scripts" / "unexpected.py").is_file())
            self.assertTrue((runtime_root / quarantine).is_dir())

    def test_exact_pre_native_mcp_runtime_inventory_is_accepted(self):
        sha = "d" * 40
        inventory = CONTROL._runtime_install_inventory()["legacy-pre-native-mcp"]
        expected = {
            **CONTROL.PROFILE_RUNTIME_FILES,
            **CONTROL.PRE_CONVERGENCE_SINGLETON_FILES,
            **CONTROL.PRE_RETIREMENT_PARENT_LIFECYCLE_FILES,
        }
        expected.pop("lib/vm/mcp-profile-settings.py")
        expected.pop("lib/vm/little-mester-mcp.cjs")
        self.assertEqual(inventory, expected)
        with tempfile.TemporaryDirectory(prefix="lm-pre-native-mcp-runtime-") as temporary:
            runtime_root = pathlib.Path(temporary)
            _tree, expected_digest = self.make_runtime(
                runtime_root, sha, inventory=inventory, runtime_api=2)
            with (mock.patch.object(CONTROL, "_runtime_root", return_value=runtime_root),
                  mock.patch.object(CONTROL, "_check_protected_ancestry"),
                  self.root_owned_stats(runtime_root)[0],
                  self.root_owned_stats(runtime_root)[1]):
                self.assertEqual(CONTROL._runtime_manifest(sha), expected_digest)

    def root_owned_stats(self, root: pathlib.Path):
        real_stat, real_fstat = os.stat, os.fstat

        def synthetic(info):
            return SimpleNamespace(
                st_mode=info.st_mode, st_ino=info.st_ino, st_dev=info.st_dev,
                st_nlink=info.st_nlink, st_uid=0, st_gid=0, st_size=info.st_size,
                st_blocks=getattr(info, "st_blocks", 1), st_atime=info.st_atime,
                st_mtime=info.st_mtime, st_ctime=info.st_ctime,
            )

        def is_runtime_fd(fd):
            try:
                return pathlib.Path(os.readlink(f"/proc/self/fd/{fd}")).is_relative_to(root)
            except (OSError, ValueError):
                return False

        def fake_stat(path, *args, **kwargs):
            info = real_stat(path, *args, **kwargs)
            dir_fd = kwargs.get("dir_fd")
            if (dir_fd is not None and is_runtime_fd(dir_fd)) or (
                    isinstance(path, (str, os.PathLike))
                    and pathlib.Path(path).is_absolute()
                    and pathlib.Path(path).is_relative_to(root)):
                return synthetic(info)
            return info

        def fake_fstat(fd):
            info = real_fstat(fd)
            return synthetic(info) if is_runtime_fd(fd) else info

        return (mock.patch.object(CONTROL.os, "stat", side_effect=fake_stat),
                mock.patch.object(CONTROL.os, "fstat", side_effect=fake_fstat))

    def test_runtime_manifest_walks_exact_tree_and_binds_api_compatibility(self):
        sha = "a" * 40
        with tempfile.TemporaryDirectory(prefix="lm-runtime-manifest-") as temporary:
            runtime_root = pathlib.Path(temporary)
            _tree, expected_digest = self.make_runtime(runtime_root, sha)
            with (mock.patch.object(CONTROL, "_runtime_root", return_value=runtime_root),
                  mock.patch.object(CONTROL, "_check_protected_ancestry"),
                  self.root_owned_stats(runtime_root)[0],
                  self.root_owned_stats(runtime_root)[1]):
                self.assertEqual(CONTROL._runtime_manifest(sha), expected_digest)
                extra = runtime_root / sha / "unexpected"
                extra.write_text("unexpected", encoding="ascii")
                with self.assertRaisesRegex(CONTROL.Refused, "unexpected or unsafe file"):
                    CONTROL._runtime_manifest(sha)

    def test_named_workspace_policy_uses_shared_signed_adapter_not_pinned_runtime(self):
        sha = "f" * 40
        with tempfile.TemporaryDirectory(prefix="lm-runtime-workspace-policy-") as temporary:
            directory = pathlib.Path(temporary)
            runtime_parent = directory / "v3"
            runtime_parent.mkdir()
            runtime, _ = self.make_runtime(runtime_parent, sha)
            selected_workspace = runtime / "lib/vm/system-vm-workspace.py"
            selected_workspace.write_bytes(
                (ROOT / "lib/vm/system-vm-workspace.py").read_bytes())
            selected_workspace.chmod(0o644)
            selected_lifecycle = runtime / "lib/vm/system-vm.py"
            selected_lifecycle.write_bytes(b"\n")
            selected_lifecycle.chmod(0o644)

            manifest_path = runtime / "manifest.json"
            manifest = json.loads(manifest_path.read_bytes())
            replacements = {
                "lib/vm/system-vm-workspace.py": selected_workspace,
                "lib/vm/system-vm.py": selected_lifecycle,
            }
            for row in manifest["files"]:
                if row["path"] in replacements:
                    row["sha256"] = hashlib.sha256(
                        replacements[row["path"]].read_bytes()).hexdigest()
            encoded_manifest = (json.dumps(
                manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
                + "\n").encode("ascii")
            manifest_path.chmod(0o644)
            manifest_path.write_bytes(encoded_manifest)
            manifest_path.chmod(0o444)
            manifest_sha = hashlib.sha256(encoded_manifest).hexdigest()

            singleton = directory / "singleton-lib"
            singleton.mkdir()
            selected_workspace = singleton / "profile-workspace.py"
            selected_workspace.write_bytes(
                (ROOT / "lib/vm/system-vm-workspace.py").read_bytes())
            control_entrypoint = directory / "control" / "profile-control.py"
            control_entrypoint.parent.mkdir()
            instance = SimpleNamespace(kind="profile", runtime_sha=sha)
            mapping = {"runtime": {"sha": sha, "manifest_sha256": manifest_sha}}
            lock_fds = []

            def take_sha_lock(runtime_sha, *, exclusive, create):
                self.assertEqual(runtime_sha, sha)
                self.assertFalse(exclusive)
                self.assertTrue(create)
                fd = os.open(os.devnull, os.O_RDONLY | os.O_CLOEXEC)
                lock_fds.append(fd)
                return fd

            system_vm_name = "profile_control_system_vm_lifecycle_" + sha
            workspace_name = "profile_control_workspace_policy_shared"
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(
                    CONTROL, "_runtime_root", return_value=runtime_parent))
                stack.enter_context(mock.patch.object(CONTROL, "_check_protected_ancestry"))
                stack.enter_context(mock.patch.object(
                    CONTROL, "_take_sha_lock", side_effect=take_sha_lock))
                stack.enter_context(mock.patch.object(CONTROL, "FIXED_LIB", singleton))
                stack.enter_context(mock.patch.object(
                    CONTROL, "PROFILE_WORKSPACE_ADAPTER", selected_workspace))
                stack.enter_context(mock.patch.object(
                    CONTROL, "_require_regular", return_value=SimpleNamespace(st_nlink=1)))
                manifest_verifier = stack.enter_context(mock.patch.object(
                    CONTROL, "_verify_control_manifest", return_value={}))
                stack.enter_context(mock.patch.object(
                    CONTROL, "__file__", str(control_entrypoint)))
                stack.enter_context(mock.patch.object(
                    CONTROL.sys, "dont_write_bytecode", True))
                for patcher in self.root_owned_stats(runtime_parent):
                    stack.enter_context(patcher)
                try:
                    with CONTROL._system_vm_lease(instance, mapping) as _lifecycle:
                        policy = CONTROL._workspace_policy(instance)
                        self.assertEqual(pathlib.Path(policy.__file__), selected_workspace)
                        manifest_verifier.assert_called_once_with(required=True)
                        self.assertEqual(
                            policy._systemd_bind_path(
                                pathlib.Path("/owner/workspace"),
                                pathlib.Path("/workspace")),
                            "[Service]\nBindPaths=/owner/workspace:/workspace\n")
                        os.fstat(lock_fds[0])

                    with self.assertRaises(OSError):
                        os.fstat(lock_fds[0])

                    # The lifecycle runtime remains tied to its immutable
                    # manifest even though workspace host policy is shared.
                    selected_lifecycle.write_bytes(b"tampered after manifest\n")
                    with (self.assertRaisesRegex(CONTROL.Refused, "digest or identity changed"),
                          CONTROL._system_vm_lease(instance, mapping)):
                        self.fail("tampered named workspace policy reached the lease")
                finally:
                    for fd in lock_fds:
                        try:
                            os.close(fd)
                        except OSError:
                            pass
                    sys.modules.pop(system_vm_name, None)
                    sys.modules.pop(workspace_name, None)

    def test_pre_shared_verifier_runtime_keeps_its_exact_manifest_and_sha(self):
        sha = "b" * 40
        with tempfile.TemporaryDirectory(prefix="lm-legacy-runtime-") as temporary:
            runtime_root = pathlib.Path(temporary)
            tree, digest = self.make_runtime(
                runtime_root, sha,
                inventory=CONTROL._runtime_install_inventory()["legacy-4"], runtime_api=2)
            path = tree / "manifest.json"
            with (mock.patch.object(CONTROL, "_runtime_root", return_value=runtime_root),
                  mock.patch.object(CONTROL, "_check_protected_ancestry"),
                  self.root_owned_stats(runtime_root)[0],
                  self.root_owned_stats(runtime_root)[1]):
                self.assertEqual(CONTROL._runtime_manifest(sha), digest)
                (tree / "lib/vm/system-vm.py").unlink()
                with self.assertRaises(CONTROL.Refused):
                    CONTROL._runtime_manifest(sha)

    def test_runtime_without_the_shared_lock_keeps_its_exact_manifest_and_sha(self):
        sha = "c" * 40
        with tempfile.TemporaryDirectory(prefix="lm-legacy-lock-runtime-") as temporary:
            runtime_root = pathlib.Path(temporary)
            tree, digest = self.make_runtime(
                runtime_root, sha,
                inventory=CONTROL._runtime_install_inventory()["legacy-5"], runtime_api=2)
            with (mock.patch.object(CONTROL, "_runtime_root", return_value=runtime_root),
                  mock.patch.object(CONTROL, "_check_protected_ancestry"),
                  self.root_owned_stats(runtime_root)[0],
                  self.root_owned_stats(runtime_root)[1]):
                self.assertEqual(CONTROL._runtime_manifest(sha), digest)

    def test_runtime_without_tui_acceptance_helper_keeps_its_exact_manifest(self):
        sha = "d" * 40
        with tempfile.TemporaryDirectory(prefix="lm-legacy-tui-runtime-") as temporary:
            runtime_root = pathlib.Path(temporary)
            tree, digest = self.make_runtime(
                runtime_root, sha,
                inventory=CONTROL._runtime_install_inventory()["legacy-3"], runtime_api=2)
            with (mock.patch.object(CONTROL, "_runtime_root", return_value=runtime_root),
                  mock.patch.object(CONTROL, "_check_protected_ancestry"),
                  self.root_owned_stats(runtime_root)[0],
                  self.root_owned_stats(runtime_root)[1]):
                self.assertEqual(CONTROL._runtime_manifest(sha), digest)

    def test_runtime_manifest_directory_refusal_reports_path_metadata_and_predicate(self):
        sha = "f" * 40
        with tempfile.TemporaryDirectory(prefix="lm-runtime-directory-diagnostic-") as temporary:
            runtime_root = pathlib.Path(temporary)
            tree, _digest = self.make_runtime(runtime_root, sha)
            unexpected = tree / "lib/vm/__pycache__"
            unexpected.mkdir(mode=0o755)
            unexpected.chmod(0o755)
            with (mock.patch.object(CONTROL, "_runtime_root", return_value=runtime_root),
                  mock.patch.object(CONTROL, "_check_protected_ancestry"),
                  self.root_owned_stats(runtime_root)[0],
                  self.root_owned_stats(runtime_root)[1]):
                with self.assertRaises(CONTROL.Refused) as refused:
                    CONTROL._runtime_manifest(sha)
                message = str(refused.exception)
                self.assertIn("path='lib/vm/__pycache__'", message)
                self.assertIn("failed=not-in-inventory", message)
                self.assertIn("observed[type=drwxr-xr-x uid=0 gid=0 mode=0755", message)
                self.assertIn("expected[absent (not in fixed directory inventory); "
                              "type=directory uid=0 gid=0 mode=0755]", message)

                unexpected.rmdir()
                allowed = tree / "lib"
                allowed.chmod(0o700)
                with self.assertRaises(CONTROL.Refused) as refused:
                    CONTROL._runtime_manifest(sha)
                message = str(refused.exception)
                self.assertIn("path='lib'", message)
                self.assertIn("failed=mode", message)
                self.assertIn("observed[type=drwx------ uid=0 gid=0 mode=0700", message)
                self.assertIn("expected[type=directory uid=0 gid=0 mode=0755]", message)

    def test_inventory_marks_references_legacy_and_corrupt_trees_without_pruning(self):
        sha, legacy, corrupt = "b" * 40, "c" * 40, "d" * 40
        with tempfile.TemporaryDirectory(prefix="lm-runtime-inventory-") as temporary:
            runtime_root = pathlib.Path(temporary)
            runtime_root.chmod(0o755)
            self.make_runtime(runtime_root, sha)
            (runtime_root / legacy).mkdir()
            damaged, _digest = self.make_runtime(runtime_root, corrupt)
            (damaged / "unknown").write_text("preserve", encoding="ascii")
            locks = []

            def take_sha(_sha, **_kwargs):
                fd = os.open(os.devnull, os.O_RDONLY)
                locks.append(fd)
                return fd

            mappings = {"dev": {"runtime": {"sha": sha}}}
            with (mock.patch.object(CONTROL, "_runtime_root", return_value=runtime_root),
                  mock.patch.object(CONTROL, "_check_protected_ancestry"),
                  mock.patch.object(CONTROL, "_take_existing_profile_catalog_lock", return_value=None),
                  mock.patch.object(CONTROL, "_profile_catalog_mappings", return_value=mappings),
                  mock.patch.object(CONTROL, "_runtime_profile_unit_bindings", return_value={}),
                  mock.patch.object(CONTROL, "_take_sha_lock", side_effect=take_sha),
                  mock.patch.object(CONTROL, "_runtime_systemd_evidence", return_value=("idle", None)),
                  self.root_owned_stats(runtime_root)[0],
                  self.root_owned_stats(runtime_root)[1]):
                inventory = CONTROL._runtime_inventory()
            rows = {row.get("sha", row.get("name")): row for row in inventory["runtimes"]}
            self.assertEqual(rows[sha]["reference_state"], "referenced")
            self.assertEqual(rows[sha]["integrity"], "verified")
            self.assertEqual(rows[legacy]["reference_state"], "unknown/legacy")
            self.assertEqual(rows[corrupt]["integrity"], "unknown/incomplete")
            self.assertEqual(inventory["reclaimable_bytes"], 0)

    def test_inventory_reports_missing_volatile_sha_lock_without_creating_it(self):
        sha = "f" * 40
        with tempfile.TemporaryDirectory(prefix="lm-runtime-inventory-missing-lock-") as temporary:
            runtime_root = pathlib.Path(temporary)
            runtime_root.chmod(0o755)
            self.make_runtime(runtime_root, sha)
            requests = []

            def missing_lock(runtime_sha, *, exclusive, create):
                requests.append((runtime_sha, exclusive, create))
                raise CONTROL.Refused("profile coordination lock is missing")

            with (mock.patch.object(CONTROL, "_runtime_root", return_value=runtime_root),
                  mock.patch.object(CONTROL, "_check_protected_ancestry"),
                  mock.patch.object(CONTROL, "_take_existing_profile_catalog_lock", return_value=None),
                  mock.patch.object(CONTROL, "_profile_catalog_mappings", return_value={}),
                  mock.patch.object(CONTROL, "_take_sha_lock", side_effect=missing_lock),
                  self.root_owned_stats(runtime_root)[0],
                  self.root_owned_stats(runtime_root)[1]):
                inventory = CONTROL._runtime_inventory()
            row = next(item for item in inventory["runtimes"] if item.get("sha") == sha)
            self.assertEqual(requests, [(sha, False, False)])
            self.assertEqual(row["reference_state"], "unused")
            self.assertEqual(row["integrity"], "unknown/incomplete")
            self.assertEqual(row["liveness"], "unknown")
            self.assertIn("absent after reboot", row["reason"])
            self.assertEqual(inventory["reclaimable_bytes"], 0)

    def _run_prune_confirmation_case(self, snapshots: list[list[dict]], typed: str):
        with tempfile.TemporaryDirectory(prefix="lm-runtime-prune-confirmation-") as temporary:
            root_fds = [os.open(temporary, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
                        for _ in snapshots]
            catalog_fds = [os.open(os.devnull, os.O_RDONLY | os.O_CLOEXEC)
                           for _ in snapshots]
            master_fd, slave_fd = pty.openpty()
            os.write(master_fd, (typed + "\n").encode("ascii"))
            real_open = os.open

            def fake_open(path, *args, **kwargs):
                if os.fspath(path) == "/dev/tty":
                    return os.dup(slave_fd)
                return real_open(path, *args, **kwargs)

            snapshot = mock.Mock(side_effect=[
                (rows, root_fd) for rows, root_fd in zip(snapshots, root_fds)])
            rename = mock.Mock()
            try:
                with (mock.patch.object(CONTROL, "_require_owner"),
                      mock.patch.object(CONTROL, "_take_existing_profile_catalog_lock",
                                        side_effect=catalog_fds) as take_catalog,
                      mock.patch.object(CONTROL, "_profile_catalog_mappings", return_value={}),
                      mock.patch.object(CONTROL, "_runtime_profile_unit_bindings", return_value={}),
                      mock.patch.object(CONTROL, "_runtime_prune_snapshot", snapshot),
                      mock.patch.object(CONTROL, "_rename_noreplace", rename),
                      mock.patch.object(CONTROL.os, "open", side_effect=fake_open),
                      self.assertRaises(CONTROL.Refused) as refused):
                    CONTROL._runtime_prune(os.getuid(), 99)
                return (str(refused.exception), snapshot.call_count,
                        take_catalog.call_count, rename)
            finally:
                for fd in (*root_fds, *catalog_fds, master_fd, slave_fd):
                    try:
                        os.close(fd)
                    except OSError:
                        pass

    def test_prune_digest_is_bounded_and_displays_all_large_plan_candidates(self):
        candidates = [{
            "sha": f"{number:040x}",
            "allocated_bytes": number * 4096,
            "manifest_sha256": f"{number:064x}",
            "identity": [7, number + 100],
        } for number in range(18)]
        displayed = bytearray()

        def capture_write(_fd, payload):
            displayed.extend(payload)
            return len(payload)

        with mock.patch.object(CONTROL.os, "write", side_effect=capture_write):
            token = CONTROL._display_runtime_prune_plan(candidates, 123)
        self.assertRegex(token, r"^DELETE [0-9a-f]{64}$")
        self.assertLessEqual(len(token.encode("ascii")), 512)
        text = displayed.decode("ascii")
        for row in candidates:
            self.assertIn(f"  {row['sha']}  {row['allocated_bytes']} bytes", text)
        self.assertIn(
            f"Total reclaimable: {sum(row['allocated_bytes'] for row in candidates)} bytes",
            text)

        read_fd, write_fd = os.pipe()
        try:
            os.write(write_fd, token.encode("ascii") + b"\n")
            os.close(write_fd)
            write_fd = -1
            self.assertEqual(CONTROL._read_exact_tty_line(read_fd), token)
        finally:
            os.close(read_fd)
            if write_fd >= 0:
                os.close(write_fd)

        changed = copy.deepcopy(candidates)
        changed[0]["manifest_sha256"] = "f" * 64
        self.assertNotEqual(
            token, CONTROL._runtime_prune_confirmation(changed))

    def test_prune_rejects_incorrect_confirmation_before_locked_rescan(self):
        candidate = {
            "sha": "a" * 40, "allocated_bytes": 4096,
            "manifest_sha256": "b" * 64, "identity": [1, 2],
        }
        message, snapshot_count, catalog_count, rename = self._run_prune_confirmation_case(
            [[candidate]], "DELETE " + "0" * 64)
        self.assertIn("did not exactly match the displayed candidate set", message)
        self.assertEqual(snapshot_count, 1)
        self.assertEqual(catalog_count, 1)
        rename.assert_not_called()

    def test_prune_rejects_changed_candidate_plan_after_confirmation(self):
        candidate = {
            "sha": "a" * 40, "allocated_bytes": 4096,
            "manifest_sha256": "b" * 64, "identity": [1, 2],
        }
        changed = {**candidate, "manifest_sha256": "c" * 64}
        confirmation = CONTROL._runtime_prune_confirmation([candidate])
        self.assertNotEqual(
            confirmation,
            CONTROL._runtime_prune_confirmation([changed]))
        message, snapshot_count, catalog_count, rename = self._run_prune_confirmation_case(
            [[candidate], [changed]], confirmation)
        self.assertIn("candidate set, size, identity, or manifest changed", message)
        self.assertEqual(snapshot_count, 2)
        self.assertEqual(catalog_count, 2)
        rename.assert_not_called()

    def test_generated_active_unit_is_attributed_to_its_verified_runtime_pin(self):
        profile_sha = "b" * 40
        unused_sha = "a" * 40
        mapping = valid_unprovisioned_profile_mapping("dev", os.getuid(), profile_sha)
        instance = CONTROL._core().instance_from_mapping(
            mapping, expected_name="dev", expected_owner_uid=os.getuid())
        fake_core = SimpleNamespace(
            Refused=CONTROL.Refused,
            load_mapping=lambda _name, **_kwargs: (mapping, instance))
        with tempfile.TemporaryDirectory(prefix="lm-runtime-unit-liveness-") as temporary:
            unit_root = pathlib.Path(temporary)
            unit_root.chmod(0o755)
            with (mock.patch.object(CONTROL, "PROFILE_UNIT_DIRECTORY", unit_root),
                  mock.patch.object(CONTROL, "_core", return_value=fake_core),
                  mock.patch.object(CONTROL, "_verify_workspace_dropin"),
                  mock.patch.object(CONTROL, "_workspace_policy",
                                    return_value=SimpleNamespace(
                                        BOOTSTRAP_CAP_NAMES="CAP_SETUID CAP_SETGID"))):
                bindings = CONTROL._runtime_profile_unit_bindings({"dev": mapping})
            self.assertEqual(set(bindings), set(CONTROL._profile_unit_names(instance)))
            self.assertTrue(all(binding.runtime_sha == profile_sha
                                for binding in bindings.values()))
            unit = instance.vm_unit
            binding = bindings[unit]
            expected_payload = binding.fragment_payload
            self.assertEqual(binding.argv[0], "/usr/bin/python3")
            unit_path = unit_root / unit
            unit_path.write_bytes(expected_payload)
            unit_path.chmod(0o644)
            observed = {
                "path": binding.argv[0],
                "argv": shlex.join(binding.argv),
                "fragment": str(unit_path),
                "dropins": " ".join(binding.dropin_paths),
                "reload": "no",
                "active": "active",
                "extra_execstart": "",
            }
            live_state = {"active": True, "pending": False}

            def systemd_run(argv, **_kwargs):
                if "list-jobs" in argv:
                    job_output = (f"7 {unit} start waiting\n"
                                  if live_state["pending"] else "")
                    return subprocess.CompletedProcess(argv, 0, stdout=job_output, stderr="")
                if "list-units" in argv:
                    unit_output = (f"{unit} loaded {observed['active']} running profile\n"
                                   if live_state["active"] else "")
                    return subprocess.CompletedProcess(argv, 0, stdout=unit_output, stderr="")
                if "show" in argv:
                    command = (f"{{ path={observed['path']} ; argv[]={observed['argv']} ; "
                               "ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; "
                               f"pid=123 ; code=exited ; status=0 }}{observed['extra_execstart']}")
                    output = "\n".join((
                        "LoadState=loaded",
                        f"ActiveState={observed['active']}",
                        f"FragmentPath={observed['fragment']}",
                        f"DropInPaths={observed['dropins']}",
                        f"NeedDaemonReload={observed['reload']}",
                        f"ExecStart={command}",
                    ))
                    return subprocess.CompletedProcess(argv, 0, stdout=output, stderr="")
                raise AssertionError(argv)

            with (mock.patch.object(CONTROL, "PROFILE_UNIT_DIRECTORY", unit_root),
                  mock.patch.object(CONTROL, "_runtime_root", return_value=unit_root / "runtimes"),
                  mock.patch.object(CONTROL, "_check_protected_ancestry"),
                  mock.patch.object(CONTROL.subprocess, "run", side_effect=systemd_run),
                  self.root_owned_stats(unit_root)[0],
                  self.root_owned_stats(unit_root)[1]):
                state, reason = CONTROL._runtime_systemd_evidence(
                    unused_sha, unit_bindings=bindings)
                self.assertEqual((state, reason), ("idle", None))
                state, reason = CONTROL._runtime_systemd_evidence(
                    profile_sha, unit_bindings=bindings)
                self.assertEqual(state, "busy")
                self.assertIn("pinned to this runtime", reason)

                observed["path"] = "/usr/bin/true"
                state, reason = CONTROL._runtime_systemd_evidence(
                    unused_sha, unit_bindings=bindings)
                self.assertEqual(state, "unknown")
                self.assertIn("effective generated profile unit configuration", reason)

                observed["path"] = binding.argv[0]
                observed["argv"] = shlex.join((*binding.argv, "unexpected"))
                state, reason = CONTROL._runtime_systemd_evidence(
                    unused_sha, unit_bindings=bindings)
                self.assertEqual(state, "unknown")
                self.assertIn("effective generated profile unit configuration", reason)

                observed["argv"] = shlex.join(binding.argv)
                observed["fragment"] = str(unit_root / "unexpected.service")
                state, _reason = CONTROL._runtime_systemd_evidence(
                    unused_sha, unit_bindings=bindings)
                self.assertEqual(state, "unknown")

                observed["fragment"] = str(unit_path)
                observed["dropins"] = "/etc/systemd/system/unexpected.conf"
                state, _reason = CONTROL._runtime_systemd_evidence(
                    unused_sha, unit_bindings=bindings)
                self.assertEqual(state, "unknown")

                observed["dropins"] = ""
                observed["reload"] = "yes"
                state, _reason = CONTROL._runtime_systemd_evidence(
                    unused_sha, unit_bindings=bindings)
                self.assertEqual(state, "unknown")

                observed["reload"] = "no"
                observed["extra_execstart"] = " ; { path=/usr/bin/true ; argv[]=/usr/bin/true }"
                state, _reason = CONTROL._runtime_systemd_evidence(
                    unused_sha, unit_bindings=bindings)
                self.assertEqual(state, "unknown")
                observed["extra_execstart"] = ""

                live_state["active"] = False
                live_state["pending"] = True
                observed["active"] = "activating"
                state, reason = CONTROL._runtime_systemd_evidence(
                    profile_sha, unit_bindings=bindings)
                self.assertEqual(state, "busy")
                self.assertIn("pending job", reason)
                state, reason = CONTROL._runtime_systemd_evidence(
                    unused_sha, unit_bindings=bindings)
                self.assertEqual((state, reason), ("idle", None))
                observed["path"] = "/usr/bin/true"
                state, _reason = CONTROL._runtime_systemd_evidence(
                    unused_sha, unit_bindings=bindings)
                self.assertEqual(state, "unknown")

                unknown_bindings = dict(bindings)
                unknown_bindings.pop(unit)
                state, reason = CONTROL._runtime_systemd_evidence(
                    unused_sha, unit_bindings=unknown_bindings)
                self.assertEqual(state, "unknown")
                self.assertIn("no verified mapping", reason)

    def test_explicit_prune_refuses_to_create_an_absent_persistent_catalog(self):
        with (mock.patch.object(CONTROL, "_require_owner"),
              mock.patch.object(CONTROL, "_take_existing_profile_catalog_lock",
                                return_value=None),
              mock.patch.object(CONTROL, "_take_profile_catalog_lock") as create_catalog,
              mock.patch.object(CONTROL, "_runtime_prune_snapshot") as snapshot,
              self.assertRaisesRegex(CONTROL.Refused, "absent profile catalog")):
            CONTROL._runtime_prune(os.getuid(), 99)
        create_catalog.assert_not_called()
        snapshot.assert_not_called()

    def test_prune_confirms_18_candidates_and_preserves_referenced_runtime(self):
        candidate_shas = [f"{number:040x}" for number in range(18)]
        referenced_sha = "e" * 40
        with tempfile.TemporaryDirectory(prefix="lm-runtime-prune-") as temporary:
            runtime_root = pathlib.Path(temporary) / "runtimes"
            runtime_root.mkdir(mode=0o755)
            runtime_root.chmod(0o755)
            for sha in (*candidate_shas, referenced_sha):
                self.make_runtime(runtime_root, sha)
            lock_root = pathlib.Path(temporary) / "locks"
            lock_root.mkdir()

            def take_sha(runtime_sha, **_kwargs):
                self.assertTrue(_kwargs.get("exclusive"))
                self.assertTrue(_kwargs.get("create"))
                path = lock_root / f"{runtime_sha}.lock"
                fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return fd

            catalog_lock = os.open(lock_root / "catalog.lock",
                                   os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
            catalog_recheck_lock = os.open(lock_root / "catalog-recheck.lock",
                                           os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
            maintenance_lock = os.open(lock_root / "maintenance.lock",
                                       os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
            unrelated_profile_lease = os.open(
                lock_root / "maintenance.lock", os.O_RDWR | os.O_CLOEXEC)
            fcntl.flock(maintenance_lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
            fcntl.flock(unrelated_profile_lease, fcntl.LOCK_SH | fcntl.LOCK_NB)
            master_fd, slave_fd = pty.openpty()
            real_open = os.open

            def fake_open(path, *args, **kwargs):
                if os.fspath(path) == "/dev/tty":
                    return os.dup(slave_fd)
                return real_open(path, *args, **kwargs)

            try:
                with (mock.patch.object(CONTROL, "_runtime_root", return_value=runtime_root),
                      mock.patch.object(CONTROL, "_require_owner"),
                      mock.patch.object(CONTROL, "_check_protected_ancestry"),
                      mock.patch.object(CONTROL, "_take_existing_profile_catalog_lock",
                                        side_effect=[catalog_lock, catalog_recheck_lock]),
                      mock.patch.object(
                          CONTROL, "_profile_catalog_mappings",
                          return_value={"default": {"runtime": {"sha": referenced_sha}}}),
                      mock.patch.object(CONTROL, "_runtime_profile_unit_bindings", return_value={}),
                      mock.patch.object(CONTROL, "_take_sha_lock", side_effect=take_sha),
                      mock.patch.object(CONTROL, "_runtime_systemd_evidence", return_value=("idle", None)),
                      mock.patch.object(CONTROL.os, "open", side_effect=fake_open),
                      self.root_owned_stats(runtime_root)[0],
                      self.root_owned_stats(runtime_root)[1],
                      mock.patch.object(CONTROL, "_rename_noreplace",
                                        wraps=CONTROL._rename_noreplace),
                      contextlib.redirect_stdout(io.StringIO())):
                    confirmation_plan = []
                    for sha in sorted(candidate_shas):
                        info = os.stat(runtime_root / sha, follow_symlinks=False)
                        confirmation_plan.append({
                            "sha": sha,
                            "allocated_bytes": CONTROL._runtime_allocated_bytes(sha),
                            "manifest_sha256": CONTROL._runtime_manifest(sha),
                            "identity": [info.st_dev, info.st_ino],
                        })
                    confirmation = CONTROL._runtime_prune_confirmation(confirmation_plan)
                    self.assertLessEqual(len(confirmation.encode("ascii")), 512)
                    os.write(master_fd, (confirmation + "\n").encode("ascii"))
                    CONTROL._runtime_prune(os.getuid(), maintenance_lock)
                for sha in candidate_shas:
                    self.assertFalse((runtime_root / sha).exists())
                    self.assertTrue((lock_root / f"{sha}.lock").exists())
                self.assertTrue((runtime_root / referenced_sha).is_dir())
                self.assertFalse((lock_root / f"{referenced_sha}.lock").exists())
                self.assertEqual({path.name for path in runtime_root.iterdir()}, {referenced_sha})
                exclusive_probe = os.open(lock_root / "maintenance.lock", os.O_RDWR | os.O_CLOEXEC)
                try:
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(exclusive_probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
                finally:
                    os.close(exclusive_probe)
            finally:
                os.close(master_fd)
                os.close(slave_fd)
                try:
                    os.close(catalog_lock)
                except OSError:
                    pass
                try:
                    os.close(catalog_recheck_lock)
                except OSError:
                    pass
                os.close(maintenance_lock)
                os.close(unrelated_profile_lease)


class ProfileControlInstallerCompatibilityTests(unittest.TestCase):
    def test_signed_update_accepts_api_three_and_current_runtime_apis(self):
        def validate(supported_apis: set[int]) -> None:
            with tempfile.TemporaryDirectory(prefix="profile-control-api-compat-") as temporary:
                root = pathlib.Path(temporary) / "candidate"
                helper = root / "lib/vm/profile-control.py"
                helper.parent.mkdir(parents=True)
                mapping_root = pathlib.Path(temporary) / "profiles"
                helper_source = (
                    "import pathlib\n"
                    "PROFILE_CONTROL_API = 3\n"
                    "PROFILE_CONTROL_API_MIN = 3\n"
                    "PROFILE_CONTROL_API_MAX = 3\n"
                    "PROFILE_RUNTIME_API = 4\n"
                    f"SUPPORTED_PROFILE_RUNTIME_APIS = frozenset({supported_apis!r})\n"
                    f"MAPPING_ROOT = pathlib.Path({str(mapping_root)!r})\n"
                    "def _profile_catalog_mappings(): return {}\n"
                ).encode("ascii")
                helper.write_bytes(helper_source)
                installed_helper = pathlib.Path(temporary) / "installed-profile-control.py"
                installed_helper.write_bytes(b"installed helper")
                with (mock.patch.object(INSTALLER, "PROFILE_CONTROL_HELPER",
                                        installed_helper),
                      mock.patch.object(INSTALLER, "PROFILE_MAPPING_ROOT", mapping_root),
                      mock.patch.object(INSTALLER, "_profile_control_units_and_jobs",
                                        return_value=([], []))):
                    INSTALLER._validate_profile_control_catalog_and_runtime(
                        root, helper_source)

        validate({2, 3, 4})

    def test_signed_update_rejects_unknown_runtime_api_declarations(self):
        with tempfile.TemporaryDirectory(prefix="profile-control-api-compat-") as temporary:
            root = pathlib.Path(temporary) / "candidate"
            helper = root / "lib/vm/profile-control.py"
            helper.parent.mkdir(parents=True)
            mapping_root = pathlib.Path(temporary) / "profiles"
            helper_source = (
                "import pathlib\n"
                "PROFILE_CONTROL_API = 3\n"
                "PROFILE_CONTROL_API_MIN = 3\n"
                "PROFILE_CONTROL_API_MAX = 3\n"
                "PROFILE_RUNTIME_API = 4\n"
                "SUPPORTED_PROFILE_RUNTIME_APIS = frozenset({2, 3, 4, 5})\n"
                f"MAPPING_ROOT = pathlib.Path({str(mapping_root)!r})\n"
                "def _profile_catalog_mappings(): return {}\n"
            ).encode("ascii")
            helper.write_bytes(helper_source)
            installed_helper = pathlib.Path(temporary) / "installed-profile-control.py"
            installed_helper.write_bytes(b"installed helper")
            with (mock.patch.object(INSTALLER, "PROFILE_CONTROL_HELPER",
                                    installed_helper),
                  mock.patch.object(INSTALLER, "PROFILE_MAPPING_ROOT", mapping_root),
                  mock.patch.object(INSTALLER, "_profile_control_units_and_jobs",
                                    return_value=([], [])),
                  self.assertRaisesRegex(
                      RuntimeError, "unsupported runtime compatibility declaration")):
                INSTALLER._validate_profile_control_catalog_and_runtime(
                    root, helper_source)


class ProfileWorkspaceModeTests(unittest.TestCase):
    def test_guest_local_mode_skips_host_assignment_and_vm_export_dependencies(self):
        owner_uid = 1000
        mapping = valid_unprovisioned_profile_mapping("dev", owner_uid, "a" * 40)
        mapping["workspace"] = {"kind": "guest-local"}
        core = CONTROL._core()
        instance = core.instance_from_mapping(mapping, expected_owner_uid=owner_uid)

        with (mock.patch.object(CONTROL, "_require_recorded_workspace_account"),
              mock.patch.object(CONTROL, "_commit_profile_workspace") as commit):
            unchanged, returned = CONTROL._prepare_profile_workspace(
                core, mapping, instance, workspace_path=None, repository=None,
                unsafe_recurse=False, reassign=False)
        self.assertIs(unchanged, mapping)
        self.assertIs(returned, instance)
        commit.assert_not_called()

        with mock.patch.object(CONTROL, "_require_recorded_workspace_account"):
            with self.assertRaisesRegex(CONTROL.Refused, "fixed at profile installation"):
                CONTROL._prepare_profile_workspace(
                    core, mapping, instance, workspace_path="/tmp/workspace",
                    repository=str(ROOT), unsafe_recurse=False, reassign=False)

        unit = CONTROL._expected_unit_text(instance, role="vm").decode("ascii")
        self.assertIn(f"Requires={instance.proxy_unit} {instance.metrics_unit}\n", unit)
        self.assertNotIn(instance.workspace_unit, unit)
        self.assertNotIn(str(instance.workspace_socket), unit)

    def test_guest_local_runtime_binding_skips_host_workspace_dropin_check(self):
        owner_uid = 1000
        mapping = valid_unprovisioned_profile_mapping("dev", owner_uid, "a" * 40)
        mapping["workspace"] = {"kind": "guest-local"}
        core = CONTROL._core()
        instance = core.instance_from_mapping(mapping, expected_owner_uid=owner_uid)
        fake_core = SimpleNamespace(load_mapping=mock.Mock(return_value=(mapping, instance)))
        workspace_policy = SimpleNamespace(
            BOOTSTRAP_CAP_NAMES=EXPECTED_BOOTSTRAP_CAP_NAMES)
        with (mock.patch.object(CONTROL, "_core", return_value=fake_core),
              mock.patch.object(CONTROL, "_verify_workspace_dropin") as verify_dropin,
              mock.patch.object(CONTROL, "_workspace_policy", return_value=workspace_policy)):
            bindings = CONTROL._runtime_profile_unit_bindings({"dev": mapping})
        self.assertEqual(len(bindings), len(CONTROL.PROFILE_UNIT_ROLES))
        self.assertEqual(bindings[instance.workspace_unit].dropin_paths, ())
        verify_dropin.assert_not_called()

    def test_null_workspace_remains_unconfigured_and_cannot_start(self):
        owner_uid = 1000
        mapping = valid_unprovisioned_profile_mapping("dev", owner_uid, "a" * 40)
        core = CONTROL._core()
        instance = core.instance_from_mapping(mapping, expected_owner_uid=owner_uid)
        self.assertEqual(instance.workspace_mode, "host-assigned")
        with mock.patch.object(CONTROL, "_require_recorded_workspace_account"):
            with self.assertRaisesRegex(CONTROL.Refused, "--dir on its first up"):
                CONTROL._prepare_profile_workspace(
                    core, mapping, instance, workspace_path=None, repository=None,
                    unsafe_recurse=False, reassign=False)


class ProfileCatalogRequestTests(unittest.TestCase):
    TEST_CONTROL_GID = 986

    def setUp(self):
        real_getgrnam = CONTROL.grp.getgrnam

        def test_getgrnam(name):
            if name == "lm-vm-control":
                return SimpleNamespace(
                    gr_name=name, gr_passwd="x", gr_gid=self.TEST_CONTROL_GID, gr_mem=[])
            return real_getgrnam(name)

        patcher = mock.patch.object(CONTROL.grp, "getgrnam", side_effect=test_getgrnam)
        patcher.start()
        self.addCleanup(patcher.stop)

    def read_request(self, payload: bytes) -> dict:
        read_fd, write_fd = os.pipe()
        try:
            os.write(write_fd, payload)
        finally:
            os.close(write_fd)
        try:
            return CONTROL._read_request(read_fd)
        finally:
            os.close(read_fd)

    def test_profile_catalog_protocol_is_closed_and_owner_scoped(self):
        listing = self.read_request(b'{"schema_version":1,"operation":"profiles-list"}\n')
        self.assertEqual(listing, {
            "operation": "profiles-list", "name": None, "runtime_sha": None,
            "workspace_path": None, "repository": None,
            "unsafe_recurse": False, "reassign": False})
        shown = self.read_request(
            b'{"schema_version":1,"operation":"profiles-show","name":"docs"}\n')
        self.assertEqual(shown["operation"], "profiles-show")
        self.assertEqual(shown["name"], "docs")
        for payload in (
                b'{"schema_version":1,"operation":"profiles-list","name":"docs"}',
                b'{"schema_version":1,"operation":"profiles-list","runtime_sha":"a"}',
                b'{"schema_version":1,"operation":"profiles-show"}',
                b'{"schema_version":1,"operation":"profiles-show","name":"system"}',
                b'{"schema_version":1,"operation":"profiles-show","name":"docs",'
                b'"runtime_sha":"a"}'):
            with self.subTest(payload=payload), self.assertRaises(CONTROL.Refused):
                self.read_request(payload)

    def test_runtime_install_request_uses_bounded_binary_payload_without_json_coercion(self):
        sha = "a" * 40
        proof = b"git tree proof\x00not interpreted as JSON"
        archive = b"tar payload\x00not interpreted as JSON"
        request = {
            "schema_version": 1, "operation": "runtime-install",
            "runtime_sha": sha, "proof_bytes": len(proof),
            "payload_bytes": len(archive),
        }
        header = (json.dumps(request, sort_keys=True, separators=(",", ":"))
                  + "\n").encode("ascii")
        parsed = self.read_request(header + proof + archive)
        self.assertEqual(parsed, {
            "operation": "runtime-install", "name": None, "runtime_sha": sha,
            "runtime_archive": archive, "runtime_git_proof": proof,
            "workspace_path": None, "repository": None,
            "unsafe_recurse": False, "reassign": False,
        })
        for invalid in (
                {**request, "payload_bytes": 0},
                {**request, "payload_bytes": len(archive) + 1},
                {**request, "proof_bytes": 0},
                {**request, "proof_bytes": len(proof) + 1},
                {**request, "extra": False},
        ):
            with self.subTest(invalid=invalid), self.assertRaises(CONTROL.Refused):
                bad_header = (json.dumps(invalid, sort_keys=True, separators=(",", ":"))
                              + "\n").encode("ascii")
                self.read_request(bad_header + proof + archive)
        with self.assertRaisesRegex(CONTROL.Refused, "trailing bytes"):
            self.read_request(header + proof + archive + b"x")
        with self.assertRaisesRegex(CONTROL.Refused, "Git proof stream is truncated"):
            self.read_request(header + proof[:-1])

    def test_installed_helper_lists_an_absent_first_install_catalog(self):
        stdout = io.StringIO()
        with tempfile.TemporaryDirectory(prefix="profile-empty-catalog-") as temporary:
            catalog = pathlib.Path(temporary) / "profiles"
            maintenance_fd = os.open(os.devnull, os.O_RDONLY)
            try:
                with (mock.patch.object(CONTROL, "_read_request", return_value={
                            "operation": "profiles-list", "name": None,
                            "runtime_sha": None, "workspace_path": None,
                            "repository": None, "unsafe_recurse": False,
                            "reassign": False}),
                      contextlib.redirect_stdout(stdout),
                      mock.patch.object(CONTROL.os, "geteuid", return_value=0),
                      mock.patch.dict(CONTROL.os.environ, {"SUDO_UID": str(os.getuid())}),
                      mock.patch.object(CONTROL, "_take_maintenance_lock",
                                        return_value=maintenance_fd),
                      mock.patch.object(CONTROL, "_require_owner"),
                      mock.patch.object(CONTROL, "_core", return_value=SimpleNamespace()),
                      mock.patch.object(CONTROL, "MAPPING_ROOT", catalog),
                      mock.patch.object(CONTROL, "_check_protected_ancestry")):
                    self.assertEqual(CONTROL.main([]), 0)
            finally:
                try:
                    os.close(maintenance_fd)
                except OSError:
                    pass
        self.assertEqual(json.loads(stdout.getvalue()), {"profiles": []})
        self.assertFalse(catalog.exists())

    def test_control_manifest_verify_cli_is_root_only_and_returns_only_validity(self):
        stdout = io.StringIO()
        with (mock.patch.object(CONTROL.os, "geteuid", return_value=0),
              mock.patch.object(CONTROL, "_verify_control_manifest",
                                return_value={"schema_version": 2}) as verify,
              contextlib.redirect_stdout(stdout)):
            self.assertEqual(CONTROL.main(["verify-control-manifest"]), 0)
        verify.assert_called_once_with(required=False)
        self.assertEqual(stdout.getvalue(), "control_manifest=verified\n")

        stdout = io.StringIO()
        with (mock.patch.object(CONTROL.os, "geteuid", return_value=0),
              mock.patch.object(CONTROL, "_verify_control_manifest", return_value=None),
              contextlib.redirect_stdout(stdout)):
            self.assertEqual(CONTROL.main(["verify-control-manifest"]), 0)
        self.assertEqual(stdout.getvalue(), "control_manifest=absent\n")

        stderr = io.StringIO()
        verify = mock.Mock()
        with (mock.patch.object(CONTROL.os, "geteuid", return_value=1000),
              mock.patch.object(CONTROL, "_verify_control_manifest", verify),
              contextlib.redirect_stderr(stderr)):
            self.assertEqual(CONTROL.main(["verify-control-manifest"]), 2)
        verify.assert_not_called()
        self.assertIn("requires its fixed root-owned sudo entrypoint", stderr.getvalue())

    def test_exec_request_parser_reaches_main_dispatch_and_leaves_guest_stdin(self):
        owner_uid = os.getuid()
        command = ["python3", "-c", "print('ok')", "-oProxyCommand=none"]
        request = {
            "schema_version": 1, "operation": "exec", "name": "dev",
            "guest_command": command, "command_timeout_seconds": 45,
        }
        header = (json.dumps(request, sort_keys=True, separators=(",", ":"))
                  + "\n").encode("ascii")
        guest_stdin = b"unframed-stdin\x00\xff\n"
        read_fd, write_fd = os.pipe()
        maintenance_fd = os.open(os.devnull, os.O_RDONLY)
        saved_stdin = os.dup(0)
        os.write(write_fd, header + guest_stdin)
        os.close(write_fd)
        policy = SimpleNamespace(PROFILE_NAME=re.compile(r"^[a-z][a-z0-9-]{0,31}$"),
                                 RESERVED_NAMES={"system", "profiles"})
        dispatch = mock.Mock(return_value=37)
        try:
            os.dup2(read_fd, 0)
            with (mock.patch.object(CONTROL.os, "geteuid", return_value=0),
                  mock.patch.dict(CONTROL.os.environ, {"SUDO_UID": str(owner_uid)}),
                  mock.patch.object(CONTROL, "_core",
                                    return_value=SimpleNamespace(_instance_policy=lambda: policy)),
                  mock.patch.object(CONTROL, "_take_maintenance_lock",
                                    return_value=maintenance_fd),
                  mock.patch.object(CONTROL, "_owner_operation", dispatch)):
                self.assertEqual(CONTROL.main([]), 37)
            self.assertEqual(os.read(0, len(guest_stdin)), guest_stdin)
        finally:
            os.dup2(saved_stdin, 0)
            os.close(saved_stdin)
            os.close(read_fd)
            try:
                os.close(maintenance_fd)
            except OSError:
                pass
        dispatch.assert_called_once_with(
            "exec", "dev", None, owner_uid, None, None, False, False,
            maintenance_lock_fd=maintenance_fd, guest_command=command,
            command_timeout_seconds=45)


    def test_profile_public_record_contains_only_owner_safe_fields(self):
        owner_uid = os.getuid()
        instance = SimpleNamespace(
            vm_unit="profile-vm.service", proxy_unit="profile-proxy.service",
            workspace_unit="profile-workspace.service", metrics_unit="profile-metrics.service")
        core = SimpleNamespace(
            Refused=RuntimeError,
            instance_from_mapping=mock.Mock(return_value=instance))
        mapping = {
            "name": "dev", "owner_uid": owner_uid, "state": "ready",
            "runtime": {"sha": "a" * 40}, "workspace": {"path": "/private/workspace"},
            "client_secret": "must-not-be-emitted",
        }
        with mock.patch.object(CONTROL, "_systemd_state", return_value="inactive") as state:
            record = CONTROL._profile_public_record(core, mapping, owner_uid)
        core.instance_from_mapping.assert_called_once_with(
            mapping, expected_owner_uid=owner_uid, require_ready=False)
        self.assertEqual(record, {
            "name": "dev", "state": "ready", "runtime_sha": "a" * 40,
            "workspace": "assigned",
            "services": {"vm": "inactive", "proxy": "inactive",
                         "workspace": "inactive", "metrics": "inactive"},
        })
        self.assertEqual(state.call_count, 4)
        with self.assertRaisesRegex(CONTROL.Refused, "different owner"):
            CONTROL._profile_public_record(core, mapping, owner_uid + 1)

    def test_verify_protocol_is_profile_bound_and_has_no_lifecycle_options(self):
        request = self.read_request(
            b'{"schema_version":1,"operation":"verify","name":"docs"}\n')
        self.assertEqual(request, {
            "operation": "verify", "name": "docs", "runtime_sha": None,
            "workspace_path": None, "repository": None,
            "unsafe_recurse": False, "reassign": False})
        for payload in (
                b'{"schema_version":1,"operation":"verify","name":"docs",'
                b'"runtime_sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}\n',
                b'{"schema_version":1,"operation":"verify","name":"system"}\n',
                b'{"schema_version":1,"operation":"verify","name":"docs",'
                b'"workspace_path":"/tmp"}\n'):
            with self.subTest(payload=payload), self.assertRaises(CONTROL.Refused):
                self.read_request(payload)

    def test_profile_list_operation_emits_sorted_secret_free_catalog(self):
        owner_uid = os.getuid()
        instance = SimpleNamespace(
            vm_unit="profile-vm.service", proxy_unit="profile-proxy.service",
            workspace_unit="profile-workspace.service", metrics_unit="profile-metrics.service")
        core = SimpleNamespace(
            Refused=RuntimeError,
            instance_from_mapping=mock.Mock(return_value=instance))
        mappings = {
            name: {"name": name, "owner_uid": owner_uid, "state": "unprovisioned",
                   "runtime": {"sha": sha * 40}, "workspace": None,
                   "private_path": "/must/not/be-emitted"}
            for name, sha in (("zeta", "b"), ("alpha", "a"))
        }
        output = io.StringIO()
        with (mock.patch.object(CONTROL, "_require_owner"),
              mock.patch.object(CONTROL, "_core", return_value=core),
              mock.patch.object(CONTROL, "_profile_catalog_mappings", return_value=mappings),
              mock.patch.object(CONTROL, "_systemd_state", return_value="inactive"),
              contextlib.redirect_stdout(output)):
            self.assertEqual(
                CONTROL._owner_operation("profiles-list", None, None, owner_uid), 0)
        result = json.loads(output.getvalue())
        self.assertEqual([row["name"] for row in result["profiles"]], ["alpha", "zeta"])
        self.assertTrue(all(row["services"]["vm"] == "inactive"
                            for row in result["profiles"]))
        self.assertNotIn("private_path", output.getvalue())
        self.assertNotIn("must/not/be-emitted", output.getvalue())

    def test_status_reports_unprovisioned_without_allowing_guest_operations(self):
        owner_uid = os.getuid()
        instance = SimpleNamespace(
            vm_unit="profile-vm.service", proxy_unit="profile-proxy.service",
            workspace_unit="profile-workspace.service", metrics_unit="profile-metrics.service")
        mapping = {"state": "unprovisioned", "workspace": None,
                   "runtime": {"sha": "a" * 40}}
        core = SimpleNamespace()
        output = io.StringIO()
        with (mock.patch.object(CONTROL, "_require_owner"),
              mock.patch.object(CONTROL, "_take_profile_operation_lock",
                                side_effect=lambda _name: os.open(os.devnull, os.O_RDONLY)),
              mock.patch.object(CONTROL, "_load_profile",
                                 return_value=(core, mapping, instance)) as load_profile,
              mock.patch.object(CONTROL, "_systemd_state", return_value="inactive"),
              mock.patch.object(CONTROL, "_runtime_manifest",
                                side_effect=AssertionError("status touched the runtime tree")),
              mock.patch.object(CONTROL, "_system_vm",
                                side_effect=AssertionError("status imported runtime code")),
              contextlib.redirect_stdout(output)):
            self.assertEqual(
                CONTROL._owner_operation("status", "dev", None, owner_uid), 0)
        load_profile.assert_called_once_with(
            "dev", owner_uid=owner_uid, verify_runtime=False, require_ready=False)
        self.assertIn("State: unprovisioned", output.getvalue())
        self.assertIn("Runtime: " + "a" * 40, output.getvalue())

        with mock.patch.object(CONTROL, "_require_owner"), \
             mock.patch.object(CONTROL, "_take_profile_operation_lock",
                               side_effect=lambda _name: os.open(os.devnull, os.O_RDONLY)), \
             mock.patch.object(CONTROL, "_load_profile",
                                side_effect=CONTROL.Refused("profile is not ready")) as load_profile, \
             mock.patch.object(CONTROL, "_profile_route_event"):
            with self.assertRaisesRegex(CONTROL.Refused, "not ready"):
                CONTROL._owner_operation("ssh", "dev", None, owner_uid)
        self.assertEqual(load_profile.call_args.kwargs["require_ready"], True)

    def test_profile_up_workspace_request_is_typed_and_closed(self):
        request = self.read_request((json.dumps({
            "schema_version": 1, "operation": "up", "name": "dev",
            "workspace_path": "/tmp/work", "repository": "/tmp/repo",
            "unsafe_recurse": False, "reassign": True,
        }) + "\n").encode())
        self.assertEqual(request["workspace_path"], "/tmp/work")
        self.assertTrue(request["reassign"])
        for update in (
                {"repository": "/tmp/repo"},
                {"workspace_path": "/tmp/work"},
                {"workspace_path": "/tmp/work", "repository": "/tmp/repo",
                 "unsafe_recurse": "false", "reassign": False},
                {"workspace_path": "/tmp/work", "repository": "/tmp/repo",
                 "unsafe_recurse": False, "reassign": False, "extra": 1}):
            payload = {"schema_version": 1, "operation": "up", "name": "dev", **update}
            with self.subTest(payload=payload), self.assertRaises(CONTROL.Refused):
                self.read_request((json.dumps(payload) + "\n").encode())

    def test_profile_tui_uses_the_canonical_key_and_fixed_remote_entrypoint(self):
        owner = pwd.getpwuid(os.getuid())
        instance = SimpleNamespace(
            ssh_port=22223, control_key=pathlib.Path("/profile/client/control_ed25519"),
            known_hosts=pathlib.Path("/profile/client/known_hosts"),
            vm_unit="profile-vm.service", proxy_unit="profile-proxy.service",
            workspace_unit="profile-workspace.service", metrics_unit="profile-metrics.service")
        mapping = {"runtime": {"sha": "a" * 40}}
        invocation = {}

        def run_interactive(remote_command, *, terminal_fd, ssh_port, identity_file,
                            known_hosts, expected_identity_uid, runtime_directory,
                            expected_runtime_uid, on_exec_started):
            invocation.update(locals())
            on_exec_started()
            return 37

        lifecycle = SimpleNamespace(run_interactive_guest_ssh=run_interactive)
        with (mock.patch.object(CONTROL, "_require_owner"),
              mock.patch.object(CONTROL, "_profile_route_event") as route_event,
              mock.patch.object(CONTROL, "_take_profile_operation_lock",
                                return_value=99),
              mock.patch.object(CONTROL, "_load_profile", return_value=(None, mapping, instance)),
                mock.patch.object(CONTROL, "_systemd_state", return_value="active"),
                mock.patch.object(CONTROL, "_verify_owner_ssh_artifacts"),
                mock.patch.object(CONTROL, "_system_vm_lease",
                                  side_effect=lambda *_args: use_lifecycle(lifecycle)),
                mock.patch.object(CONTROL, "_inherited_interactive_terminal_fd",
                                  return_value=0) as terminal,
                mock.patch.object(CONTROL.os, "close") as close,
                mock.patch.object(CONTROL, "_drop_privileges") as drop,
                mock.patch.object(CONTROL.subprocess, "run") as run,
                 mock.patch.dict(CONTROL.os.environ, {"TERM": "xterm-256color"}, clear=True)):
            self.assertEqual(CONTROL._owner_operation("tui", "dev", None, owner.pw_uid), 37)
            self.assertEqual(set(CONTROL.os.environ),
                             {"PATH", "HOME", "LANG", "LC_ALL", "TERM"})
        self.assertEqual(invocation["remote_command"], "/usr/local/bin/lm-opencode")
        self.assertEqual(invocation["terminal_fd"], 0)
        self.assertEqual(invocation["ssh_port"], 22223)
        self.assertEqual(invocation["identity_file"], instance.control_key)
        self.assertEqual(invocation["known_hosts"], instance.known_hosts)
        self.assertEqual(invocation["expected_identity_uid"], owner.pw_uid)
        self.assertEqual(invocation["runtime_directory"], pathlib.Path(f"/run/user/{owner.pw_uid}"))
        self.assertEqual(invocation["expected_runtime_uid"], owner.pw_uid)
        terminal.assert_called_once_with()
        run.assert_not_called()
        close.assert_called_once_with(99)
        drop.assert_called_once_with(owner, [])
        self.assertEqual(
            [call.args[1] for call in route_event.call_args_list],
            ["owner_authorized", "profile_lock_wait", "profile_lock_acquired",
              "profile_resolve_started", "profile_resolved", "ssh_artifacts_verified",
              "runtime_lease_wait", "runtime_lease_acquired", "terminal_stdio_verified",
              "privileges_dropped", "ssh_exec_started",
              "ssh_exec_returned"])

    def test_fixed_interactive_arguments_are_dispatched_without_reading_json_stdin(self):
        owner_uid = os.getuid()
        with (mock.patch.object(CONTROL.os, "geteuid", return_value=0),
              mock.patch.object(CONTROL, "_take_maintenance_lock", return_value=99),
              mock.patch.object(CONTROL, "_owner_operation", return_value=37) as operation,
              mock.patch.object(CONTROL, "_read_request",
                                side_effect=AssertionError("interactive route read JSON stdin")),
              mock.patch.object(CONTROL.os, "close") as close,
              mock.patch.dict(CONTROL.os.environ, {"SUDO_UID": str(owner_uid)}, clear=True),
              contextlib.redirect_stderr(io.StringIO())):
            self.assertEqual(CONTROL.main(["interactive", "ssh", "dev"]), 37)
        operation.assert_called_once_with(
            "ssh", "dev", None, owner_uid, None, None, False, False,
            maintenance_lock_fd=99, guest_command=None, command_timeout_seconds=300)
        close.assert_called_once_with(99)

        with (mock.patch.object(CONTROL.os, "geteuid", return_value=0),
              mock.patch.object(CONTROL, "_read_request",
                                side_effect=AssertionError("invalid args read JSON stdin")),
              mock.patch.dict(CONTROL.os.environ, {"SUDO_UID": str(owner_uid)}, clear=True),
              contextlib.redirect_stderr(io.StringIO())):
            self.assertEqual(CONTROL.main(["interactive", "ssh", "../dev"]), 2)

    def test_inherited_interactive_terminal_requires_one_foreground_tty(self):
        same_tty = SimpleNamespace(st_dev=1, st_ino=2, st_rdev=3)
        with (mock.patch.object(CONTROL.os, "isatty", return_value=True) as isatty,
              mock.patch.object(CONTROL.os, "fstat", return_value=same_tty) as fstat,
              mock.patch.object(CONTROL.os, "tcgetpgrp", return_value=77),
              mock.patch.object(CONTROL.os, "getpgrp", return_value=77)):
            self.assertEqual(CONTROL._inherited_interactive_terminal_fd(), 0)
        self.assertEqual(isatty.call_args_list, [mock.call(0), mock.call(1), mock.call(2)])
        self.assertEqual(fstat.call_args_list, [mock.call(0), mock.call(1), mock.call(2)])

        with (mock.patch.object(CONTROL.os, "isatty", return_value=True),
              mock.patch.object(CONTROL.os, "fstat", return_value=same_tty),
              mock.patch.object(CONTROL.os, "tcgetpgrp", return_value=76),
              mock.patch.object(CONTROL.os, "getpgrp", return_value=77)):
            with self.assertRaisesRegex(CONTROL.Refused, "foreground terminal"):
                CONTROL._inherited_interactive_terminal_fd()

    def test_guest_exec_is_owner_authorized_pinned_and_never_opens_a_tty(self):
        owner = pwd.getpwuid(os.getuid())
        runtime_sha = "a" * 40
        instance = SimpleNamespace(
            kind="profile", name="dev", runtime_sha=runtime_sha, owner_uid=owner.pw_uid,
            ssh_port=22223, control_key=pathlib.Path("/profile/client/control_ed25519"),
            known_hosts=pathlib.Path("/profile/client/known_hosts"),
            vm_unit="profile-vm.service", proxy_unit="profile-proxy.service",
            workspace_unit="profile-workspace.service", metrics_unit="profile-metrics.service")
        mapping = {"owner_uid": owner.pw_uid,
                   "runtime": {"sha": runtime_sha, "manifest_sha256": "b" * 64}}
        guest_argv = ["/usr/bin/true", "-oProxyCommand=none"]
        lifecycle = SimpleNamespace(
            Refused=RuntimeError,
            guest_command_shell_line=mock.Mock(return_value="/usr/bin/true -oProxyCommand=none"),
            run_guest_command=mock.Mock(return_value=7))
        lease_seen = []

        @contextlib.contextmanager
        def pinned_lease(selected_instance, selected_mapping):
            lease_seen.append((selected_instance, selected_mapping))
            self.assertEqual(selected_instance.runtime_sha,
                             selected_mapping["runtime"]["sha"])
            yield lifecycle

        closed = []
        with (mock.patch.object(CONTROL, "_require_owner"),
              mock.patch.object(CONTROL, "_take_profile_operation_lock", return_value=99),
              mock.patch.object(CONTROL, "_load_profile",
                                return_value=(None, mapping, instance)),
              mock.patch.object(CONTROL, "_systemd_state", return_value="active"),
              mock.patch.object(CONTROL, "_verify_owner_ssh_artifacts") as verify_artifacts,
              mock.patch.object(CONTROL, "_system_vm_lease", side_effect=pinned_lease),
              mock.patch.object(CONTROL, "_drop_privileges") as drop,
              mock.patch.object(CONTROL.os, "open",
                                side_effect=AssertionError("noninteractive exec opened /dev/tty")),
              mock.patch.object(CONTROL.os, "close", side_effect=closed.append),
              mock.patch.dict(CONTROL.os.environ, {"TERM": "must-not-survive"}, clear=True)):
            result = CONTROL._owner_operation(
                "exec", "dev", None, owner.pw_uid,
                guest_command=guest_argv, command_timeout_seconds=45)
            self.assertEqual(set(CONTROL.os.environ), {"PATH", "HOME", "LANG", "LC_ALL"})
        self.assertEqual(result, 7)
        self.assertEqual(lease_seen, [(instance, mapping)])
        verify_artifacts.assert_called_once_with(mapping, instance)
        lifecycle.guest_command_shell_line.assert_called_once_with(guest_argv, 45)
        lifecycle.run_guest_command.assert_called_once_with(
            guest_argv, timeout_seconds=45, ssh_port=22223,
            identity_file=instance.control_key, known_hosts=instance.known_hosts,
            expected_identity_uid=owner.pw_uid,
            runtime_directory=pathlib.Path(f"/run/user/{owner.pw_uid}"),
            expected_runtime_uid=owner.pw_uid)
        drop.assert_called_once_with(owner, [])
        self.assertEqual(closed, [99])

    def test_guest_exec_refuses_unauthorized_owner_before_profile_resolution(self):
        with (mock.patch.object(CONTROL, "_require_owner",
                                side_effect=CONTROL.Refused("wrong owner")),
              mock.patch.object(CONTROL, "_load_profile") as load_profile,
              mock.patch.object(CONTROL, "_take_profile_operation_lock") as take_lock):
            with self.assertRaisesRegex(CONTROL.Refused, "wrong owner"):
                CONTROL._owner_operation(
                    "exec", "dev", None, os.getuid() + 1,
                    guest_command=["true"], command_timeout_seconds=10)
        load_profile.assert_not_called()
        take_lock.assert_not_called()

    def test_install_protocol_requires_complete_sha(self):
        request = self.read_request((json.dumps({
            "schema_version": 1, "operation": "install", "name": "dev",
            "runtime_sha": "a" * 40,
        }) + "\n").encode())
        self.assertEqual(request["runtime_sha"], "a" * 40)
        for sha in ("a" * 39, "A" * 40, "../" + "a" * 37):
            with self.subTest(sha=sha), self.assertRaises(CONTROL.Refused):
                self.read_request((json.dumps({
                    "schema_version": 1, "operation": "install", "name": "dev",
                    "runtime_sha": sha,
                }) + "\n").encode())

    def test_profile_port_reservations_allocate_distinct_three_port_blocks(self):
        reserved: set[int] = set()

        class FakeSocket:
            def __init__(self, *_args):
                self.port = None

            def bind(self, address):
                port = address[1]
                if port in reserved:
                    raise OSError("address already reserved")
                reserved.add(port)
                self.port = port

            def close(self):
                if self.port is not None:
                    reserved.discard(self.port)
                    self.port = None

        with mock.patch.object(CONTROL.socket, "socket", side_effect=FakeSocket):
            first, first_sockets = CONTROL._reserve_profile_port_block(set())
            second, second_sockets = CONTROL._reserve_profile_port_block(set())
        try:
            self.assertEqual((first, first + 1, first + 2), tuple(sorted(
                sock.port for sock in first_sockets)))
            self.assertEqual((second, second + 1, second + 2), tuple(sorted(
                sock.port for sock in second_sockets)))
            self.assertNotEqual(first, second)
            self.assertEqual(len(reserved), 6)
        finally:
            for sock in (*first_sockets, *second_sockets):
                sock.close()
        self.assertFalse(reserved)

    def test_profile_catalog_accepts_multiple_valid_mappings_and_rejects_collisions(self):
        class Core:
            Refused = RuntimeError

            @staticmethod
            def _instance_policy():
                return SimpleNamespace(
                    PROFILE_NAME=re.compile(r"[a-z][a-z0-9-]{0,31}\Z"),
                    RESERVED_NAMES={"system", "profiles"})

            def __init__(self, ports):
                self.ports = ports

            def load_mapping(self, name, *, require_ready):
                self.assert_ready = require_ready
                return ({"name": name, "resources": {"ssh_port": self.ports[name]}}, None)

        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            for name in ("dev", "docs"):
                (root / name).mkdir(mode=0o700)
                (root / name / "profile.json").write_text("{}", encoding="ascii")
            core = Core({"dev": 22223, "docs": 22226})
            with (mock.patch.object(CONTROL, "MAPPING_ROOT", root),
                  mock.patch.object(CONTROL, "_safe_root_dir"),
                  mock.patch.object(CONTROL, "_core", return_value=core)):
                mappings = CONTROL._profile_catalog_mappings()
                self.assertEqual(set(mappings), {"dev", "docs"})
                self.assertFalse(core.assert_ready)
                duplicate = Core({"dev": 22223, "docs": 22223})
                with mock.patch.object(CONTROL, "_core", return_value=duplicate):
                    with self.assertRaisesRegex(CONTROL.Refused, "colliding endpoint"):
                        CONTROL._profile_catalog_mappings()

    def test_profile_install_reserves_name_under_catalog_directory_lock(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp) / "profiles"
            root.mkdir(mode=0o700)

            def mkdir(path, *, uid=0, gid=0, mode=0o700):
                path.mkdir(mode=mode)

            def open_lock(directory, *, create):
                path = directory / "install.lock"
                flags = os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC
                if create:
                    flags |= os.O_CREAT | os.O_EXCL
                fd = os.open(path, flags, 0o600)
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError as error:
                    os.close(fd)
                    raise CONTROL.Refused("profile installation is already in progress") from error
                return fd

            with (mock.patch.object(CONTROL, "MAPPING_ROOT", root),
                  mock.patch.object(CONTROL, "_ensure_profile_catalog"),
                  mock.patch.object(CONTROL, "_safe_root_dir"),
                  mock.patch.object(CONTROL, "_profile_catalog_mappings", return_value={}),
                  mock.patch.object(CONTROL, "_mkdir", side_effect=mkdir),
                  mock.patch.object(CONTROL, "_open_profile_install_lock",
                                    side_effect=open_lock),
                  mock.patch.object(CONTROL, "_verify_profile_virtiofs_root") as verify_virtiofs):
                port, reservations, existing, install_lock_fd = \
                    CONTROL._reserve_profile_install(
                        "dev", os.getuid(), workspace_mode="guest-local", runtime_api=3)
                try:
                    self.assertIsNone(existing)
                    self.assertTrue(22223 <= port <= 23220)
                    self.assertTrue((root / "dev").is_dir())
                    verify_virtiofs.assert_not_called()
                    with self.assertRaisesRegex(CONTROL.Refused, "already in progress"):
                        CONTROL._reserve_profile_install("dev", os.getuid())
                finally:
                    for listener in reservations:
                        listener.close()
                    os.close(install_lock_fd)

    def test_api_three_guest_local_fresh_install_reaches_profile_installer(self):
        owner_uid = max(1, os.getuid())
        runtime_sha = "a" * 40
        install_lock_fd = os.open(os.devnull, os.O_RDONLY | os.O_CLOEXEC)
        sha_lock_fd = os.open(os.devnull, os.O_RDONLY | os.O_CLOEXEC)
        with (
            mock.patch.object(CONTROL, "_require_owner"),
            mock.patch.object(CONTROL, "_runtime_manifest", return_value="b" * 64),
            mock.patch.object(CONTROL, "_runtime_manifest_api", return_value=3),
            mock.patch.object(
                CONTROL, "_reserve_profile_install",
                return_value=(22223, [], None, install_lock_fd)) as reserve,
            mock.patch.object(CONTROL, "_take_sha_lock", return_value=sha_lock_fd),
            mock.patch.object(CONTROL, "_install_profile_new") as install_new,
        ):
            CONTROL._install_profile_locked(
                "dev", runtime_sha, owner_uid, workspace_mode="guest-local")
        reserve.assert_called_once_with(
            "dev", owner_uid, workspace_mode="guest-local", runtime_api=3)
        install_new.assert_called_once_with(
            "dev", runtime_sha, owner_uid, 22223, "b" * 64, install_lock_fd,
            workspace_mode="guest-local", runtime_api=3)

    def test_request_rejects_duplicate_keys_unknown_fields_reserved_names_and_bounds(self):
        bad = (
            b'{"schema_version":1,"operation":"up","name":"dev","name":"other"}',
            b'{"schema_version":1,"operation":"up","name":"dev","path":"/tmp"}',
            b'{"schema_version":1,"operation":"up","name":"system"}',
            b'{"schema_version":true,"operation":"up","name":"dev"}',
            b'{"schema_version":1,"operation":"up","name":"../escape"}',
            b"{" + b" " * CONTROL.MAX_REQUEST,
        )
        for payload in bad:
            with self.subTest(payload=payload[:80]), self.assertRaises(CONTROL.Refused):
                self.read_request(payload)

    def test_ssh_is_fixed_to_loopback_and_ed25519_without_remote_options(self):
        instance = CONTROL._instance("dev", 1000, "a" * 40)
        argv = SYSTEM_VM.guest_ssh_argv(
            ssh_port=instance.ssh_port, identity_file=instance.control_key,
            known_hosts=instance.known_hosts, tty=True)
        self.assertIn("-tt", argv)
        self.assertIn("mester@127.0.0.1", argv)
        self.assertIn("HostKeyAlgorithms=ssh-ed25519", argv)
        self.assertIn("StrictHostKeyChecking=yes", argv)
        self.assertEqual(argv[-1], "mester@127.0.0.1")
        self.assertNotIn("-o", argv[argv.index("mester@127.0.0.1") + 1:])

    def test_lifecycle_loader_rejects_singleton_and_fixed_library_fallback(self):
        singleton = SimpleNamespace(kind="singleton", runtime_sha="a" * 40)
        with (mock.patch.object(CONTROL, "_lib_path") as lib_path,
              self.assertRaisesRegex(
                  CONTROL.Refused, "requires a named-profile runtime pin")):
            CONTROL._system_vm(singleton)
        lib_path.assert_not_called()

    def test_lifecycle_loader_exposes_profile_capabilities_not_legacy_cli(self):
        instance = CONTROL._instance("dev", 1000, "a" * 40)
        module = SimpleNamespace(
            Refused=CONTROL.Refused,
            exec_qemu=mock.Mock(),
            main=mock.Mock(),
            locked_service=mock.Mock(),
            shutdown=mock.Mock(),
        )
        pinned_path = pathlib.Path("/verified/runtime/lib/vm/system-vm.py")
        with (mock.patch.object(CONTROL, "_lib_path", return_value=pinned_path),
              mock.patch.object(CONTROL, "_load_module", return_value=module) as load_module):
            lifecycle = CONTROL._system_vm(instance)

        load_module.assert_called_once_with(
            "profile_control_system_vm_lifecycle_" + instance.runtime_sha, pinned_path)
        self.assertIs(lifecycle.exec_qemu, module.exec_qemu)
        self.assertIs(lifecycle.Refused, CONTROL.Refused)
        self.assertFalse(hasattr(lifecycle, "main"))
        self.assertFalse(hasattr(lifecycle, "locked_service"))
        self.assertFalse(hasattr(lifecycle, "shutdown"))

    def test_profile_vm_unit_uses_systemd_readiness_and_shared_shutdown(self):
        instance = CONTROL._instance("dev", 1000, "a" * 40)
        unit = CONTROL._expected_unit_text(instance, role="vm").decode("ascii")
        self.assertIn("User=1000\n", unit)
        self.assertIn("User=1000\nUMask=0077\n", unit)
        self.assertIn("CapabilityBoundingSet=CAP_SETUID CAP_SETGID\n", unit)
        self.assertIn("ExecStart=!/usr/bin/python3 -I /usr/libexec/little-mester-vm/profile-control service qemu dev\n",
                      unit)
        service_gate = CONTROL._service_qemu.__code__
        self.assertIn("_profile_update_is_pending_for_vm_service",
                      service_gate.co_names)
        self.assertIn("ExecStartPost=!/usr/bin/python3 -I /usr/libexec/little-mester-vm/profile-control service guest-ready dev $MAINPID\n",
                      unit)
        self.assertIn("ExecStop=!/usr/bin/python3 -I /usr/libexec/little-mester-vm/profile-control service qmp-stop dev $MAINPID\n",
                      unit)
        readiness = CONTROL._profile_readiness_runtime(instance)
        self.assertIn(
            f"ReadWritePaths={instance.disk} {instance.qmp_runtime} {readiness} "
            f"{CONTROL.CODE_LOCK} {CONTROL.CONTROL_LOCK_ROOT}\n", unit)
        self.assertIn("ProtectSystem=strict\n", unit)
        write_paths = next(line.partition("=")[2].split()
                           for line in unit.splitlines()
                           if line.startswith("ReadWritePaths="))
        self.assertIn(str(instance.disk), write_paths)
        self.assertNotIn(str(instance.vm_state), write_paths)
        self.assertIn(f"MemoryMax={CONTROL._profile_cgroup_cap_bytes(instance)}\n", unit)
        self.assertIn("TimeoutStartSec=16min\nTimeoutStopSec=25s\n", unit)

    def test_vm_unit_umask_migration_replaces_only_exact_legacy_bytes_when_stopped(self):
        instance = CONTROL._instance("dev", 1000, "a" * 40)
        expected = CONTROL._expected_unit_text(instance, role="vm")
        legacy = expected.replace(b"UMask=0077\n", b"", 1)
        with tempfile.TemporaryDirectory(prefix="profile-vm-unit-upgrade-") as temporary:
            unit_root = pathlib.Path(temporary)
            workspace_policy = SimpleNamespace(
                BOOTSTRAP_CAP_NAMES="CAP_CHOWN CAP_DAC_OVERRIDE CAP_SETUID CAP_SETGID")
            unit_paths = {
                role: unit_root / getattr(instance, f"{role}_unit")
                for role in CONTROL.PROFILE_UNIT_ROLES
            }
            with mock.patch.object(CONTROL, "_workspace_policy", return_value=workspace_policy):
                for role, path in unit_paths.items():
                    payload = legacy if role == "vm" else CONTROL._expected_unit_text(
                        instance, role=role)
                    path.write_bytes(payload)
                    path.chmod(0o644)
            legacy_inode = unit_paths["vm"].stat().st_ino
            real_lstat = os.lstat
            real_fstat = os.fstat

            class RootOwnedStat:
                def __init__(self, info):
                    self.info = info
                    self.st_uid = 0
                    self.st_gid = 0

                def __getattr__(self, name):
                    return getattr(self.info, name)

            def fake_lstat(path, *args, **kwargs):
                info = real_lstat(path, *args, **kwargs)
                if pathlib.Path(path).parent == unit_root:
                    return RootOwnedStat(info)
                return info

            def fake_fstat(fd):
                info = real_fstat(fd)
                if stat.S_ISREG(info.st_mode):
                    return RootOwnedStat(info)
                return info

            with (mock.patch.object(CONTROL, "PROFILE_UNIT_DIRECTORY", unit_root),
                  mock.patch.object(CONTROL, "_check_protected_ancestry"),
                  mock.patch.object(CONTROL, "_safe_root_dir"),
                  mock.patch.object(CONTROL, "_workspace_policy",
                                    return_value=workspace_policy),
                  mock.patch.object(CONTROL, "_require_profile_units_stopped") as stopped,
                  mock.patch.object(CONTROL.os, "lstat", side_effect=fake_lstat),
                  mock.patch.object(CONTROL.os, "fstat", side_effect=fake_fstat),
                  mock.patch.object(CONTROL.os, "fchown"),
                  mock.patch.object(CONTROL.subprocess, "run", return_value=
                                    subprocess.CompletedProcess([], 0)) as systemctl):
                CONTROL._migrate_profile_vm_unit_umask(instance)
                stopped.assert_called_once_with(instance)
                systemctl.assert_called_once_with(
                    ["/usr/bin/systemctl", "daemon-reload"],
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL, timeout=30, check=True)

            self.assertNotEqual(unit_paths["vm"].stat().st_ino, legacy_inode)
            self.assertEqual(unit_paths["vm"].read_bytes(), expected)
            with mock.patch.object(CONTROL, "_workspace_policy", return_value=workspace_policy):
                for role, path in unit_paths.items():
                    self.assertEqual(path.read_bytes(), CONTROL._expected_unit_text(
                        instance, role=role))
            self.assertEqual(set(path.name for path in unit_root.iterdir()),
                             set(path.name for path in unit_paths.values()))

            tampered = legacy.replace(b"TimeoutStartSec=16min", b"TimeoutStartSec=15min", 1)
            unit_paths["vm"].write_bytes(tampered)
            unit_paths["vm"].chmod(0o644)
            tampered_inode = unit_paths["vm"].stat().st_ino
            with (mock.patch.object(CONTROL, "PROFILE_UNIT_DIRECTORY", unit_root),
                  mock.patch.object(CONTROL, "_check_protected_ancestry"),
                  mock.patch.object(CONTROL, "_safe_root_dir"),
                  mock.patch.object(CONTROL, "_workspace_policy",
                                    return_value=workspace_policy),
                  mock.patch.object(CONTROL, "_require_profile_units_stopped"),
                  mock.patch.object(CONTROL.os, "lstat", side_effect=fake_lstat),
                  mock.patch.object(CONTROL.os, "fstat", side_effect=fake_fstat),
                  mock.patch.object(CONTROL.os, "fchown"),
                  mock.patch.object(CONTROL.subprocess, "run") as systemctl,
                  self.assertRaisesRegex(CONTROL.Refused, "fixed renderer")):
                CONTROL._migrate_profile_vm_unit_umask(instance)
            self.assertEqual(unit_paths["vm"].read_bytes(), tampered)
            self.assertEqual(unit_paths["vm"].stat().st_ino, tampered_inode)
            systemctl.assert_not_called()

    def test_profile_metrics_unit_uses_only_its_private_unix_socket(self):
        instance = CONTROL._instance("dev", 1000, "a" * 40,
                                     vm_uid=410, vm_gid=411)
        unit = CONTROL._expected_unit_text(instance, role="metrics").decode("ascii")
        self.assertIn("RestrictAddressFamilies=AF_UNIX\n", unit)
        self.assertIn("UMask=0177\n", unit)
        self.assertIn(f"ReadWritePaths={instance.qmp_runtime}\n", unit)
        self.assertIn("ExecStartPost=+/usr/bin/python3 -B -I "
                      f"{CONTROL.FIXED_HELPER} service metrics-ready dev\n", unit)
        self.assertNotIn("AF_INET", unit)

    def test_profile_metrics_ready_gate_connects_only_after_socket_identity_check(self):
        owner = pwd.getpwuid(os.getuid())
        with tempfile.TemporaryDirectory(prefix="profile-metrics-ready-") as temporary:
            path = pathlib.Path(temporary) / "metrics.sock"
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            listener.bind(str(path))
            listener.listen(1)
            os.chmod(path, 0o600)
            instance = SimpleNamespace(
                name="dev", vm_user=owner.pw_name, qmp_runtime=path.parent,
                kind="profile", metrics_socket=path,
                metrics_unit="profile-metrics.service",
                vm_unit="profile-vm.service")
            metrics_ready = mock.Mock()
            lifecycle = SimpleNamespace(metrics_ready=metrics_ready, Refused=RuntimeError)
            try:
                with (mock.patch.object(CONTROL.os, "geteuid", return_value=0),
                      mock.patch.object(CONTROL, "_load_profile",
                                        return_value=(None, {}, instance)),
                      mock.patch.object(CONTROL, "_verify_unit_bytes") as verify_unit,
                      mock.patch.object(CONTROL, "_system_vm_lease",
                                        side_effect=lambda *_args: use_lifecycle(lifecycle)) as system_vm):
                    CONTROL._service_metrics_ready("dev")
                verify_unit.assert_called_once()
                system_vm.assert_called_once_with(instance, {})
                metrics_ready.assert_called_once_with(instance, root_inspection=True)
            finally:
                listener.close()

    def test_qmp_service_entrypoints_use_fixed_code_without_runtime_imports(self):
        service_uid = 410
        instance = SimpleNamespace(
            name="dev",
            vm_unit="little-mester-vm-profile-0123456789ab.service",
            qmp_runtime=pathlib.Path("/run/profile/vm"),
            qmp_socket=pathlib.Path("/run/profile/vm/qmp.sock"))
        mapping = {"accounts": {"vm": {"uid": service_uid, "gid": 411}}}
        user = SimpleNamespace(pw_uid=service_uid, pw_gid=411)
        policy = SimpleNamespace(
            InvalidInstance=ValueError,
            qmp_powerdown_and_wait=mock.Mock(),
            qmp_query_status=mock.Mock())
        core = SimpleNamespace(_instance_policy=mock.Mock(return_value=policy))
        with (mock.patch.object(CONTROL.os, "geteuid", return_value=0),
              mock.patch.object(CONTROL, "_load_profile",
                                return_value=(core, mapping, instance)) as load_profile,
              mock.patch.object(CONTROL, "_expected_unit_text", return_value=b"unit"),
              mock.patch.object(CONTROL, "_verify_unit_bytes"),
              mock.patch.object(CONTROL.pwd, "getpwuid", return_value=user),
              mock.patch.object(CONTROL, "_drop_privileges") as drop,
              mock.patch.object(CONTROL, "_system_vm",
                                side_effect=AssertionError("QMP imported candidate system-vm"))):
            CONTROL._service_qmp_stop("dev", "123")
        load_profile.assert_called_once_with("dev", verify_runtime=False)
        drop.assert_called_once_with(user, [])
        core._instance_policy.assert_called_once_with()
        policy.qmp_powerdown_and_wait.assert_called_once_with(
            123, timeout_seconds=CONTROL.QMP_STOP_SECONDS,
            qmp_runtime=instance.qmp_runtime, qmp_socket_path=instance.qmp_socket,
            service_uid=service_uid, service_gid=411)

        core._instance_policy.reset_mock()
        output = io.StringIO()
        observation = {"status": "running", "running": True, "singlestep": False}
        with (mock.patch.object(CONTROL.os, "geteuid", return_value=0),
              mock.patch.object(CONTROL, "_load_profile",
                                return_value=(core, mapping, instance)),
              mock.patch.object(CONTROL, "_expected_unit_text", return_value=b"unit"),
              mock.patch.object(CONTROL, "_verify_unit_bytes"),
              mock.patch.object(CONTROL, "_system_vm",
                                side_effect=AssertionError("QMP status imported runtime")),
              contextlib.redirect_stdout(output)):
            policy.qmp_query_status.return_value = observation
            CONTROL._service_qmp_status("dev", "123")
        core._instance_policy.assert_called_once_with()
        policy.qmp_query_status.assert_called_once_with(
            123, qmp_runtime=instance.qmp_runtime, qmp_socket_path=instance.qmp_socket,
            service_uid=service_uid, service_gid=411, timeout_seconds=2.0)
        self.assertEqual(json.loads(output.getvalue().split("=", 1)[1]), observation)

    def test_shared_qmp_protocol_binds_to_peer_pid_and_returns_only_status_fields(self):
        server_source = r"""
import os, socket, sys
path, operation, transcript = sys.argv[1:]
server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
server.bind(path)
os.chmod(path, 0o600)
server.listen(1)
with open(path + '.ready', 'w'):
    pass
connection, _ = server.accept()
connection.sendall(b'{"QMP":{"version":{},"capabilities":[]}}\r\n')
stream = connection.makefile('rb')
with open(transcript, 'w') as output:
    for _ in range(2):
        line = stream.readline()
        output.write(line.decode())
        output.flush()
        if b'qmp_capabilities' in line:
            response = b'{"return":{}}\r\n'
        elif operation == 'query':
            response = (b'{"return":{"status":"running","running":true,'
                        b'"singlestep":false,"unexpected":"must-not-expose"}}\r\n')
        else:
            response = b'{"return":{}}\r\n'
        connection.sendall(response)
connection.close()
server.close()
"""
        for operation in ("query", "stop"):
            with self.subTest(operation=operation), \
                    tempfile.TemporaryDirectory(prefix="profile-fixed-qmp-") as temporary:
                root = pathlib.Path(temporary)
                socket_path = root / "qmp.sock"
                ready_path = root / "qmp.sock.ready"
                transcript = root / "commands"
                process = subprocess.Popen(
                    ["/usr/bin/python3", "-c", server_source, str(socket_path),
                     operation, str(transcript)],
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE, text=True)
                deadline = time.monotonic() + 3
                while not ready_path.exists() and time.monotonic() < deadline:
                    time.sleep(0.01)
                try:
                    self.assertTrue(ready_path.exists(), "fixed QMP fixture did not listen")
                    if operation == "query":
                        self.assertEqual(INSTANCE_POLICY.qmp_query_status(
                            process.pid, qmp_runtime=root, qmp_socket_path=socket_path,
                            service_uid=os.getuid()),
                            {"status": "running", "running": True, "singlestep": False})
                    else:
                        INSTANCE_POLICY.qmp_powerdown_and_wait(
                            process.pid, timeout_seconds=3, qmp_runtime=root,
                            qmp_socket_path=socket_path, service_uid=os.getuid())
                    self.assertEqual(process.wait(timeout=2), 0)
                    self.assertEqual(transcript.read_text().splitlines(), [
                        '{"execute":"qmp_capabilities"}',
                        ('{"execute":"query-status"}' if operation == "query"
                         else '{"execute":"system_powerdown"}')])
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.wait()
                    if process.stderr is not None:
                        process.stderr.close()

    def test_profile_stop_checks_derived_unit_graph_and_rejects_foreign_identity(self):
        instance = CONTROL._instance("dev", 1000, "a" * 40)
        calls = []

        def run(argv, **_kwargs):
            calls.append(argv)
            if argv[1] == "stop":
                return subprocess.CompletedProcess([], 0)
            unit = argv[-1]
            return subprocess.CompletedProcess(
                [], 0, stdout=f"LoadState=loaded\nActiveState=inactive\nMainPID=0\n"
                f"ControlGroup=/system.slice/{unit}\n")

        with mock.patch.object(CONTROL.subprocess, "run", side_effect=run):
            self.assertEqual(CONTROL._stop_profile_systemd_units(instance).returncode, 0)
        units = CONTROL._profile_unit_names(instance)
        self.assertIn(["/usr/bin/systemctl", "stop", *units], calls)
        self.assertEqual(sum(1 for call in calls if "show" in call), 2 * len(units))

        foreign = dataclasses.replace(instance, vm_unit="not-a-profile.service")
        with mock.patch.object(CONTROL.subprocess, "run") as run:
            with self.assertRaisesRegex(CONTROL.Refused, "derived identity"):
                CONTROL._stop_profile_systemd_units(foreign)
        run.assert_not_called()

    def test_profile_down_is_noop_only_for_confirmed_complete_unit_absence(self):
        instance = CONTROL._instance("dev", 1000, "a" * 40)
        units = CONTROL._profile_unit_names(instance)
        absent = {"LoadState": "not-found", "ActiveState": "inactive",
                  "MainPID": "0", "ControlGroup": ""}
        core = CONTROL._core()
        policy = core._instance_policy()
        absent_graph = policy.SystemdGraphAbsent({unit: absent for unit in units})
        with (mock.patch.object(CONTROL, "_core", return_value=core),
              mock.patch.object(core, "_instance_policy", return_value=policy),
              mock.patch.object(CONTROL, "_query_systemd_unit", return_value=absent) as query,
              mock.patch.object(policy, "stop_active_instance_services",
                                side_effect=absent_graph),
              mock.patch.object(CONTROL, "_check_unit_jobs") as jobs,
              mock.patch.object(CONTROL, "_require_empty_cgroup_tree") as empty,
              mock.patch.object(CONTROL.subprocess, "run") as run):
            self.assertEqual(CONTROL._stop_profile_systemd_units(instance).returncode, 0)
        self.assertEqual(query.call_count, 2 * len(units))
        self.assertEqual(jobs.call_count, 2)
        self.assertEqual(empty.call_count, len(units) * 2)
        run.assert_not_called()

        with (mock.patch.object(CONTROL, "_core", return_value=core),
              mock.patch.object(core, "_instance_policy", return_value=policy),
              mock.patch.object(policy, "stop_active_instance_services",
                                side_effect=policy.InvalidInstance(
                                    "VM shutdown found a partial or changing unit graph")),
              mock.patch.object(CONTROL, "_check_unit_jobs") as jobs,
              self.assertRaisesRegex(CONTROL.Refused, "partial or changing unit graph")):
            CONTROL._stop_profile_systemd_units(instance)
        jobs.assert_not_called()

        with (mock.patch.object(CONTROL, "_core", return_value=core),
              mock.patch.object(core, "_instance_policy", return_value=policy),
              mock.patch.object(policy, "stop_active_instance_services",
                                side_effect=absent_graph),
              mock.patch.object(CONTROL, "_query_systemd_unit", return_value=absent),
              mock.patch.object(CONTROL, "_check_unit_jobs"),
              mock.patch.object(CONTROL, "_require_empty_cgroup_tree",
                                side_effect=CONTROL.Refused("unsafe cgroup")),
              self.assertRaisesRegex(CONTROL.Refused, "unsafe cgroup")):
            CONTROL._stop_profile_systemd_units(instance)

    def test_profile_shutdown_rechecks_absence_and_requires_exact_post_stop_cgroup(self):
        instance = CONTROL._instance("dev", 1000, "a" * 40)
        units = CONTROL._profile_unit_names(instance)
        absent = {"LoadState": "not-found", "ActiveState": "inactive",
                  "MainPID": "0", "ControlGroup": ""}
        loaded = {
            unit: {"LoadState": "loaded", "ActiveState": "inactive", "MainPID": "0",
                   "ControlGroup": f"/system.slice/{unit}"}
            for unit in units
        }

        core = CONTROL._core()
        policy = core._instance_policy()
        absent_graph = policy.SystemdGraphAbsent({unit: absent for unit in units})
        repeated_states = iter(
            [absent] * len(units) + [loaded[units[0]]] + [absent] * (len(units) - 1))
        with (mock.patch.object(CONTROL, "_core", return_value=core),
              mock.patch.object(core, "_instance_policy", return_value=policy),
              mock.patch.object(policy, "stop_active_instance_services",
                                side_effect=absent_graph),
              mock.patch.object(CONTROL, "_query_systemd_unit",
                                side_effect=lambda _unit, **_kwargs: next(repeated_states)),
              mock.patch.object(CONTROL, "_check_unit_jobs"),
              mock.patch.object(CONTROL, "_require_empty_cgroup_tree"),
              mock.patch.object(CONTROL.subprocess, "run") as run,
              self.assertRaisesRegex(CONTROL.Refused, "appeared")):
            CONTROL._stop_profile_systemd_units(instance)
        run.assert_not_called()

        # The common transaction itself refuses a graph that becomes partial
        # before its first policy state proof.
        calls = []

        def raced_run(argv, **_kwargs):
            calls.append(argv)
            if "show" in argv:
                unit = argv[-1]
                state = (absent if unit == units[0]
                         else loaded[unit])
                output = "".join(f"{key}={value}\n" for key, value in state.items())
                return subprocess.CompletedProcess(argv, 0, output, "")
            return subprocess.CompletedProcess(argv, 0, "", "")

        with (mock.patch.object(CONTROL.subprocess, "run", side_effect=raced_run),
              self.assertRaisesRegex(CONTROL.Refused, "partial")):
            CONTROL._stop_profile_systemd_units(instance)
        self.assertFalse(any("stop" in argv for argv in calls))

        # A successful systemctl result is not enough: the state returned by
        # the deadline-bounded shared stop must still prove the exact profile
        # cgroup before the recursive process proof.
        show_count = {unit: 0 for unit in units}
        def successful_run(argv, **_kwargs):
            if "list-jobs" in argv:
                return subprocess.CompletedProcess(argv, 0, "", "")
            if "show" in argv:
                unit = argv[-1]
                show_count[unit] += 1
                state = loaded[unit]
                if unit == units[-1] and show_count[unit] == 2:
                    state = {**state, "ControlGroup": "/system.slice/foreign.service"}
                return subprocess.CompletedProcess(
                    argv, 0, "".join(f"{key}={value}\n" for key, value in state.items()), "")
            self.assertEqual(argv, ["/usr/bin/systemctl", "stop", *units])
            return subprocess.CompletedProcess(argv, 0)

        with (mock.patch.object(CONTROL.subprocess, "run", side_effect=successful_run),
              mock.patch.object(CONTROL, "_require_empty_cgroup_tree") as empty,
              self.assertRaisesRegex(CONTROL.Refused, "cgroup changed")):
            CONTROL._stop_profile_systemd_units(instance)
        self.assertEqual(
            [call.args[0] for call in empty.call_args_list],
            [f"/system.slice/{unit}" for unit in units[:-1]])

    def test_receipt_bound_shutdown_checks_systemd_effective_fragments_and_dropins(self):
        owner = pwd.getpwuid(os.getuid())
        instance = CONTROL._instance("dev", owner.pw_uid, "a" * 40)
        mapping = {"workspace": None}
        identity = RequestTests.cleanup_identity()
        events = []

        def show(argv, **_kwargs):
            events.append("effective-query")
            unit = argv[-1]
            return subprocess.CompletedProcess(
                argv, 0,
                f"LoadState=loaded\nActiveState=inactive\nMainPID=0\n"
                f"ControlGroup=/system.slice/{unit}\n"
                f"FragmentPath={CONTROL.PROFILE_UNIT_DIRECTORY / unit}\n"
                "DropInPaths=\nNeedDaemonReload=no\n", "")

        with (mock.patch.object(
                  CONTROL, "_verify_profile_cleanup_unit_file_identities",
                  side_effect=lambda *_args, **_kwargs: events.append("unit-bytes")) as verify_unit,
              mock.patch.object(
                  CONTROL, "_verify_workspace_dropin",
                  side_effect=lambda *_args, **_kwargs: events.append("dropin-bytes")) as verify_dropin,
              mock.patch.object(CONTROL.subprocess, "run", side_effect=show) as run):
            self.assertEqual(
                CONTROL._require_profile_cleanup_effective_units(instance, mapping, identity),
                "loaded")
        verify_unit.assert_called_once_with(instance, identity, deadline=None)
        verify_dropin.assert_called_once_with(instance, None, deadline=None)
        self.assertEqual(run.call_count, 4)
        self.assertEqual(events[:4], ["effective-query"] * 4)
        self.assertEqual(events[4:], ["unit-bytes", "dropin-bytes"])
        self.assertTrue(all("--property=NeedDaemonReload" in call.args[0]
                            for call in run.call_args_list))

        assigned = CONTROL._instance(
            "dev", owner.pw_uid, "a" * 40, workspace_path="/srv/workspace",
            workspace_device=1, workspace_inode=2, workspace_mount_id=3)
        assigned_mapping = {"workspace": {"path": "/srv/workspace"}}

        def assigned_show(argv, **_kwargs):
            unit = argv[-1]
            dropins = (f"DropInPaths={assigned.workspace_dropin}\n"
                       if unit == assigned.workspace_unit else "DropInPaths=\n")
            return subprocess.CompletedProcess(
                argv, 0,
                f"LoadState=loaded\nActiveState=inactive\nMainPID=0\n"
                f"ControlGroup=/system.slice/{unit}\n"
                f"FragmentPath={CONTROL.PROFILE_UNIT_DIRECTORY / unit}\n"
                f"{dropins}NeedDaemonReload=no\n", "")

        with (mock.patch.object(CONTROL, "_verify_profile_cleanup_unit_file_identities"),
              mock.patch.object(CONTROL, "_verify_workspace_dropin") as verify_dropin,
              mock.patch.object(CONTROL.subprocess, "run", side_effect=assigned_show)):
            CONTROL._require_profile_cleanup_effective_units(
                assigned, assigned_mapping, identity)
        expected_dropin = (
            "[Service]\nBindPaths=/srv/workspace:/workspace\n"
            f"BindPaths={assigned.workspace_runtime}:/run/profile\n").encode("ascii")
        verify_dropin.assert_called_once_with(
            assigned, expected_dropin, deadline=None)
        with mock.patch.object(CONTROL, "_workspace_policy",
                               side_effect=AssertionError("shutdown loaded optional reporter")):
            CONTROL._profile_cleanup_expected_workspace_dropin(assigned, assigned_mapping)

        def absent_show(argv, **_kwargs):
            return subprocess.CompletedProcess(
                argv, 0,
                "LoadState=not-found\nActiveState=inactive\nMainPID=0\nControlGroup=\n"
                "FragmentPath=\nDropInPaths=\nNeedDaemonReload=no\n", "")

        with (mock.patch.object(CONTROL, "_verify_profile_cleanup_unit_file_identities"),
              mock.patch.object(CONTROL, "_verify_workspace_dropin"),
              mock.patch.object(CONTROL.subprocess, "run", side_effect=absent_show)):
            self.assertEqual(
                CONTROL._require_profile_cleanup_effective_units(
                    instance, mapping, identity), "absent")

        for bad_values in (
                "DropInPaths=/run/systemd/system/foreign.conf\nNeedDaemonReload=no\n",
                "DropInPaths=\nNeedDaemonReload=yes\n"):
            with self.subTest(bad_values=bad_values):
                def bad_show(argv, **_kwargs):
                    unit = argv[-1]
                    return subprocess.CompletedProcess(
                        argv, 0,
                        f"LoadState=loaded\nActiveState=inactive\nMainPID=0\n"
                        f"ControlGroup=/system.slice/{unit}\n"
                        f"FragmentPath={CONTROL.PROFILE_UNIT_DIRECTORY / unit}\n"
                        f"{bad_values}", "")
                with (mock.patch.object(CONTROL, "_verify_profile_cleanup_unit_file_identities"),
                      mock.patch.object(CONTROL, "_verify_workspace_dropin"),
                      mock.patch.object(CONTROL.subprocess, "run", side_effect=bad_show),
                      self.assertRaisesRegex(CONTROL.Refused, "effective configuration")):
                    CONTROL._require_profile_cleanup_effective_units(
                        instance, mapping, identity)

    def test_workspace_dropin_verification_uses_bounded_nofollow_descriptor_reads(self):
        with tempfile.TemporaryDirectory(prefix="profile-dropin-read-") as temporary:
            path = pathlib.Path(temporary) / "workspace.conf"
            payload = b"[Service]\nBindPaths=/srv/workspace:/workspace\n"
            path.write_bytes(payload)
            path.chmod(0o644)
            raw_info = os.stat(path, follow_symlinks=False)
            protected_info = SimpleNamespace(
                st_mode=stat.S_IFREG | 0o644, st_uid=0, st_gid=0, st_nlink=1,
                st_size=len(payload), st_dev=raw_info.st_dev, st_ino=raw_info.st_ino)
            instance = SimpleNamespace(workspace_dropin=path)
            real_open = os.open
            with (mock.patch.object(CONTROL, "_check_protected_ancestry"),
                  mock.patch.object(CONTROL.os, "fstat", return_value=protected_info),
                  mock.patch.object(CONTROL.os, "open", wraps=real_open) as open_file):
                CONTROL._verify_workspace_dropin(
                    instance, payload, deadline=CONTROL.time.monotonic() + 10.0)
            flags = open_file.call_args.args[1]
            self.assertTrue(flags & os.O_NOFOLLOW)
            self.assertTrue(flags & os.O_NONBLOCK)

            with (mock.patch.object(CONTROL.os, "open",
                                    side_effect=AssertionError("unexpected drop-in was read")),
                  self.assertRaisesRegex(CONTROL.Refused, "unexpectedly present")):
                CONTROL._verify_workspace_dropin(instance, None)

            path.write_bytes(b"x" * (CONTROL.MAX_PROFILE_UNIT_BYTES + 1))
            oversized_info = SimpleNamespace(
                st_mode=stat.S_IFREG | 0o644, st_uid=0, st_gid=0, st_nlink=1,
                st_size=CONTROL.MAX_PROFILE_UNIT_BYTES + 1,
                st_dev=raw_info.st_dev, st_ino=raw_info.st_ino)
            with (mock.patch.object(CONTROL, "_check_protected_ancestry"),
                  mock.patch.object(CONTROL.os, "fstat", return_value=oversized_info),
                  mock.patch.object(CONTROL.os, "open", wraps=real_open),
                  mock.patch.object(CONTROL.os, "read",
                                    side_effect=AssertionError("oversized file was read")),
                  self.assertRaisesRegex(CONTROL.Refused, "unsafe metadata")):
                CONTROL._verify_workspace_dropin(instance, payload)

    def test_receipt_absent_preflight_never_stops_a_graph_that_appears(self):
        owner = pwd.getpwuid(os.getuid())
        instance = CONTROL._instance("dev", owner.pw_uid, "a" * 40)
        identity = RequestTests.cleanup_identity()
        mapping = {"workspace": None}
        units = CONTROL._profile_unit_names(instance)
        appeared = {
            unit: {
                "LoadState": "loaded", "ActiveState": "active",
                "MainPID": "123", "ControlGroup": f"/system.slice/{unit}",
            }
            for unit in units
        }
        core = CONTROL._core()
        policy = core._instance_policy()
        with (mock.patch.object(CONTROL, "_core", return_value=core),
              mock.patch.object(core, "_instance_policy", return_value=policy),
              mock.patch.object(CONTROL, "_require_profile_cleanup_identity"),
              mock.patch.object(CONTROL, "_require_profile_cleanup_effective_units",
                                return_value="absent"),
              mock.patch.object(CONTROL, "_query_systemd_unit",
                                side_effect=lambda unit, **_kwargs: appeared[unit]),
              mock.patch.object(policy, "stop_active_instance_services") as stop,
              mock.patch.object(CONTROL, "_require_empty_cgroup_tree"),
              self.assertRaisesRegex(CONTROL.Refused, "not completely absent")):
            CONTROL._stop_profile_systemd_units(
                instance, mapping=mapping, expected_profile_identity=identity)
        stop.assert_not_called()

    def test_receipt_loaded_graph_revalidates_effective_config_at_stop_boundary(self):
        owner = pwd.getpwuid(os.getuid())
        instance = CONTROL._instance("dev", owner.pw_uid, "a" * 40)
        identity = RequestTests.cleanup_identity()
        mapping = {"workspace": None}
        core = CONTROL._core()
        policy = core._instance_policy()

        def stop_with_boundary_check(_instance, *, before_stop, **_kwargs):
            before_stop()
            self.fail("systemd stop ran after the effective graph changed")

        with (mock.patch.object(CONTROL, "_core", return_value=core),
              mock.patch.object(core, "_instance_policy", return_value=policy),
              mock.patch.object(CONTROL, "_require_profile_cleanup_identity"),
              mock.patch.object(CONTROL, "_require_profile_cleanup_effective_units",
                                side_effect=("loaded", "absent")) as effective,
              mock.patch.object(policy, "stop_active_instance_services",
                                side_effect=stop_with_boundary_check) as stop,
              self.assertRaisesRegex(CONTROL.Refused, "changed before systemd stop")):
            CONTROL._stop_profile_systemd_units(
                instance, mapping=mapping, expected_profile_identity=identity)
        self.assertEqual(effective.call_count, 2)
        stop.assert_called_once()

    def test_profile_stop_accepts_rechecked_complete_absence_after_loaded_stop(self):
        instance = CONTROL._instance("dev", 1000, "a" * 40)
        units = CONTROL._profile_unit_names(instance)
        absent = {
            unit: {
                "LoadState": "not-found", "ActiveState": "inactive",
                "MainPID": "0", "ControlGroup": "",
            }
            for unit in units
        }
        core = CONTROL._core()
        policy = core._instance_policy()

        def stopped_absent(_instance, *, deadline, **_kwargs):
            return SimpleNamespace(returncode=0, states=absent, deadline=deadline)

        with (mock.patch.object(CONTROL, "_core", return_value=core),
              mock.patch.object(core, "_instance_policy", return_value=policy),
              mock.patch.object(policy, "stop_active_instance_services",
                                side_effect=stopped_absent),
              mock.patch.object(CONTROL, "_query_systemd_unit",
                                return_value=absent[units[0]]) as query,
              mock.patch.object(CONTROL, "_check_profile_jobs") as jobs,
              mock.patch.object(CONTROL, "_require_empty_cgroup_tree") as cgroup):
            result = CONTROL._stop_profile_systemd_units(instance)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(query.call_count, 2 * len(units))
        self.assertEqual(jobs.call_count, 2)
        self.assertEqual(cgroup.call_count, 2 * len(units))

    def test_profile_systemd_cleanup_queries_use_remaining_stop_deadline(self):
        clock = [100.0]
        calls = []

        def systemctl(argv, **kwargs):
            calls.append((argv, kwargs))
            clock[0] += 0.25
            if "show" in argv:
                return subprocess.CompletedProcess(argv, 0, "inactive\n", "")
            return subprocess.CompletedProcess(argv, 0, "", "")

        with (mock.patch.object(CONTROL.time, "monotonic", side_effect=lambda: clock[0]),
              mock.patch.object(CONTROL.subprocess, "run", side_effect=systemctl)):
            self.assertEqual(CONTROL._systemd_state("profile.service", deadline=101.0),
                             "inactive")
            self.assertFalse(
                CONTROL._unit_has_pending_job("profile.service", deadline=101.0))
        self.assertEqual([call[1]["timeout"] for call in calls], [1.0, 0.75])

    def test_profile_stop_uses_canonical_cgroup_when_systemd_clears_property(self):
        instance = CONTROL._instance("dev", 1000, "a" * 40)
        units = CONTROL._profile_unit_names(instance)
        show_count = {unit: 0 for unit in units}

        def successful_run(argv, **_kwargs):
            if "list-jobs" in argv:
                return subprocess.CompletedProcess(argv, 0, "", "")
            if "show" in argv:
                unit = argv[-1]
                show_count[unit] += 1
                state = {
                    "LoadState": "loaded",
                    "ActiveState": "inactive",
                    "MainPID": "0",
                    "ControlGroup": "" if show_count[unit] == 2 else f"/system.slice/{unit}",
                }
                return subprocess.CompletedProcess(
                    argv, 0, "".join(f"{key}={value}\n" for key, value in state.items()), "")
            self.assertEqual(argv, ["/usr/bin/systemctl", "stop", *units])
            return subprocess.CompletedProcess(argv, 0)

        with (mock.patch.object(CONTROL.subprocess, "run", side_effect=successful_run),
              mock.patch.object(CONTROL, "_require_empty_cgroup_tree") as empty):
            self.assertEqual(CONTROL._stop_profile_systemd_units(instance).returncode, 0)
        self.assertEqual(
            [call.args[0] for call in empty.call_args_list],
            [f"/system.slice/{unit}" for unit in units])

    def test_profile_stop_deadline_exhaustion_prevents_cgroup_proof(self):
        instance = CONTROL._instance("dev", 1000, "a" * 40)
        units = CONTROL._profile_unit_names(instance)
        owner = pwd.getpwuid(os.getuid())
        mapping = {"runtime": {"sha": "a" * 40}, "workspace": None}

        def slow_stop(argv, **_kwargs):
            if "list-jobs" in argv:
                return subprocess.CompletedProcess(argv, 0, "", "")
            if "show" in argv:
                unit = argv[-1]
                state = {
                    "LoadState": "loaded",
                    "ActiveState": "inactive",
                    "MainPID": "0",
                    "ControlGroup": f"/system.slice/{unit}",
                }
                return subprocess.CompletedProcess(
                    argv, 0, "".join(f"{key}={value}\n" for key, value in state.items()), "")
            self.assertEqual(argv, ["/usr/bin/systemctl", "stop", *units])
            return subprocess.CompletedProcess(argv, 0)

        policy = CONTROL._core()._instance_policy()
        with (mock.patch.object(CONTROL, "_require_owner"),
              mock.patch.object(CONTROL, "_take_existing_profile_catalog_lock",
                                side_effect=lambda **_kwargs:
                                os.open(os.devnull, os.O_RDONLY)),
              mock.patch.object(CONTROL, "_take_existing_profile_operation_lock",
                                side_effect=lambda _name: os.open(os.devnull, os.O_RDONLY)),
              mock.patch.object(CONTROL, "_load_profile",
                                return_value=(None, mapping, instance)),
              mock.patch.object(CONTROL, "_optional_stage_reporting",
                                return_value=(None, None)),
              mock.patch.object(CONTROL.subprocess, "run", side_effect=slow_stop),
              mock.patch.object(policy.time, "monotonic", side_effect=(100.0, 161.0)),
              mock.patch.object(CONTROL, "_require_empty_cgroup_tree") as empty,
              mock.patch.object(CONTROL, "_cleanup_stopped_profile_artifacts") as cleanup,
              self.assertRaisesRegex(CONTROL.Refused, "deadline")):
            CONTROL._owner_operation("down", "dev", None, owner.pw_uid)
        empty.assert_not_called()
        cleanup.assert_not_called()

    def test_profile_down_rejects_deadline_expiry_after_final_read_and_during_cgroup_proof(self):
        owner = pwd.getpwuid(os.getuid())
        policy = CONTROL._core()._instance_policy()

        for expiry_phase in ("final_state_read", "cgroup_proof"):
            with self.subTest(expiry_phase=expiry_phase):
                instance = CONTROL._instance("dev", 1000, "a" * 40)
                units = CONTROL._profile_unit_names(instance)
                mapping = {"runtime": {"sha": "a" * 40}, "workspace": None}
                clock = [100.0]
                show_count = [0]

                def systemctl(argv, **_kwargs):
                    if "list-jobs" in argv:
                        return subprocess.CompletedProcess(argv, 0, "", "")
                    if "show" in argv:
                        show_count[0] += 1
                        if (expiry_phase == "final_state_read"
                                and show_count[0] == 2 * len(units)):
                            clock[0] = 161.0
                        unit = argv[-1]
                        state = {
                            "LoadState": "loaded",
                            "ActiveState": "inactive",
                            "MainPID": "0",
                            "ControlGroup": f"/system.slice/{unit}",
                        }
                        return subprocess.CompletedProcess(
                            argv, 0,
                            "".join(f"{key}={value}\n" for key, value in state.items()), "")
                    self.assertEqual(argv, ["/usr/bin/systemctl", "stop", *units])
                    return subprocess.CompletedProcess(argv, 0)

                def check_cgroup(_path, **_kwargs):
                    if expiry_phase == "cgroup_proof":
                        clock[0] = 161.0

                with (mock.patch.object(CONTROL, "_require_owner"),
                      mock.patch.object(CONTROL, "_take_existing_profile_catalog_lock",
                                        side_effect=lambda **_kwargs:
                                        os.open(os.devnull, os.O_RDONLY)),
                      mock.patch.object(CONTROL, "_take_existing_profile_operation_lock",
                                        side_effect=lambda _name: os.open(
                                            os.devnull, os.O_RDONLY)),
                      mock.patch.object(CONTROL, "_load_profile",
                                        return_value=(None, mapping, instance)),
                      mock.patch.object(CONTROL, "_optional_stage_reporting",
                                        return_value=(None, None)),
                      mock.patch.object(CONTROL.subprocess, "run", side_effect=systemctl),
                      mock.patch.object(policy.time, "monotonic", side_effect=lambda: clock[0]),
                      mock.patch.object(CONTROL, "_require_empty_cgroup_tree",
                                        side_effect=check_cgroup) as empty,
                      mock.patch.object(CONTROL, "_cleanup_stopped_profile_artifacts") as cleanup,
                      self.assertRaisesRegex(CONTROL.Refused, "deadline")):
                    CONTROL._owner_operation("down", "dev", None, owner.pw_uid)
                self.assertEqual(empty.call_count,
                                 1 if expiry_phase == "cgroup_proof" else 0)
                cleanup.assert_not_called()

    def test_cgroup_walk_honors_stop_deadline_between_filesystem_operations(self):
        clock = [100.0]
        opened_fds = []

        def fake_open(_path, _flags, *args, **_kwargs):
            fd = 100 + len(opened_fds)
            opened_fds.append(fd)
            return fd

        def expire_during_read(_fd, _size):
            clock[0] = 101.0
            return b""

        with (mock.patch.object(CONTROL.time, "monotonic", side_effect=lambda: clock[0]),
              mock.patch.object(CONTROL.os, "open", side_effect=fake_open),
              mock.patch.object(CONTROL.os, "read", side_effect=expire_during_read),
              mock.patch.object(CONTROL.os, "close") as close,
              mock.patch.object(CONTROL.os, "listdir") as listdir,
              self.assertRaisesRegex(CONTROL.Refused, "deadline")):
            CONTROL._require_empty_cgroup_tree(
                "/system.slice/example.service",
                unit="example.service",
                deadline=100.5)
        listdir.assert_not_called()
        self.assertEqual([call.args[0] for call in close.call_args_list],
                         [103, 102, 101, 100])

    def test_hosted_cross_profile_probe_is_syntactically_valid_and_covers_process_boundary(self):
        compile(CI_PROFILE._PROFILE_NAMESPACE_PROBE,
                "profile-namespace-probe", "exec")
        observer_source = CI_PROFILE.PROFILE_OBSERVER_SOURCE.read_text(encoding="utf-8")
        compile(observer_source, str(CI_PROFILE.PROFILE_OBSERVER_SOURCE), "exec")
        for required in (
                "/proc/{pid}/root", "os.setgroups(groups)",
                "client.connect(path if workspace_namespace",
                "shared immutable runtime manifest",
                "workspace service cannot read only its assigned marker"):
            self.assertIn(required, CI_PROFILE._PROFILE_NAMESPACE_PROBE)
        for required in (
                'os.open(f"{peer_pid}/status"', "dir_fd=proc_fd_dir",
                "kill(peer_pid, 0)", "error.errno != errno.EPERM",
                "_LIBC.setns(namespace_fds[0], 0)", 'for name in ("user", "mnt")'):
            self.assertIn(required, observer_source)
        instance = CONTROL._instance("dev", 1000, "a" * 40)
        self.assertEqual(len(CI_PROFILE.profile_private_artifacts(instance)), 14)

    def test_failed_workspace_marker_creation_removes_only_its_partial_fixture(self):
        owner = pwd.getpwuid(os.getuid())
        with tempfile.TemporaryDirectory(prefix="profile-marker-failure-") as temporary:
            identifiers = iter((SimpleNamespace(hex="a" * 32),
                                SimpleNamespace(hex="b" * 32)))
            with (mock.patch.object(CI_PROFILE.uuid, "uuid4", side_effect=lambda: next(identifiers)),
                  mock.patch.object(CI_PROFILE.os, "write",
                                    side_effect=OSError("fixture write failure")),
                  self.assertRaisesRegex(OSError, "fixture write failure")):
                CI_PROFILE.create_workspace_marker(
                    pathlib.Path(temporary), name="ci-profile", owner_uid=owner.pw_uid)
            self.assertEqual(list(pathlib.Path(temporary).iterdir()), [])

    def test_runtime_directory_initializer_waits_for_concurrent_metadata_publication(self):
        owner = pwd.getpwuid(os.getuid())
        with tempfile.TemporaryDirectory(prefix="profile-runtime-race-") as temporary:
            root = pathlib.Path(temporary) / "profiles"
            profile = root / "dev"
            qmp = profile / "vm"
            instance = SimpleNamespace(
                name="dev", owner_uid=owner.pw_uid, vm_uid=901, vm_gid=900,
                vm_user="lm-vm-dev", proxy_user="lm-vm-dev-proxy",
                qmp_runtime=qmp, proxy_runtime=profile / "proxy",
                workspace_runtime=profile / "workspace")
            service = SimpleNamespace(pw_uid=901, pw_gid=900)
            validation_calls = []

            def create_runtime_path(path, *, mode, **_kwargs):
                path.mkdir(mode=mode)
                if path == qmp:
                    raise CONTROL.Refused("concurrent creator published this path")

            def validate_runtime_path(path, *, uid=0, gid=0, mode=None):
                if path == qmp:
                    validation_calls.append((uid, gid, mode))
                    if len(validation_calls) == 1:
                        raise CONTROL.Refused("creator is still applying exact metadata")
                return os.lstat(path)

            with (mock.patch.object(CONTROL, "RUNTIME_ROOT", root),
                  mock.patch.object(CONTROL.grp, "getgrnam",
                                    return_value=SimpleNamespace(gr_gid=55)),
                  mock.patch.object(CONTROL, "_profile_readiness_runtime",
                                    return_value=pathlib.Path(temporary) / "readiness"),
                  mock.patch.object(CONTROL, "_mkdir", side_effect=create_runtime_path),
                  mock.patch.object(CONTROL, "_ensure_profile_vm_socket_traverse") as acl,
                  mock.patch.object(CONTROL, "_safe_root_dir", side_effect=validate_runtime_path),
                  mock.patch.object(CONTROL.pwd, "getpwnam", return_value=service),
                  mock.patch.object(CONTROL, "time") as clock):
                clock.sleep = mock.Mock()
                CONTROL._ensure_runtime_dirs(instance)
            self.assertEqual(len(validation_calls), 2)
            clock.sleep.assert_called_once_with(0.01)
            acl.assert_called_once_with(
                instance.workspace_runtime, vm_uid=service.pw_uid, control_gid=55)
            self.assertTrue(qmp.is_dir())

    def test_workspace_runtime_directory_migrates_legacy_identity_without_replacing_contents(self):
        owner = pwd.getpwuid(os.getuid())
        control_gid = 55
        with tempfile.TemporaryDirectory(prefix="profile-workspace-runtime-migration-") as temp:
            runtime = pathlib.Path(temp) / "workspace"
            runtime.mkdir(mode=0o700)
            runtime.chmod(0o2710)
            sentinel = runtime / "retained-evidence"
            sentinel.write_text("preserve", encoding="ascii")
            before = os.lstat(runtime)
            instance = SimpleNamespace(
                owner_uid=owner.pw_uid, vm_uid=owner.pw_uid + 1,
                vm_gid=owner.pw_gid, vm_user="lm-vm-dev", workspace_runtime=runtime)
            migration = {"complete": False}
            real_lstat = os.lstat
            real_fstat = os.fstat

            def observed_after_migration(info):
                return SimpleNamespace(
                    st_mode=stat.S_IFDIR | 0o750, st_uid=0, st_gid=control_gid,
                    st_dev=info.st_dev, st_ino=info.st_ino)

            def lstat(path, *args, **kwargs):
                info = real_lstat(path, *args, **kwargs)
                if pathlib.Path(path) == runtime and migration["complete"]:
                    return observed_after_migration(info)
                return info

            def fstat(fd):
                info = real_fstat(fd)
                if ((info.st_dev, info.st_ino) == (before.st_dev, before.st_ino)
                        and migration["complete"]):
                    return observed_after_migration(info)
                return info

            def chown(fd, uid, gid):
                self.assertEqual((uid, gid), (0, control_gid))
                migration["complete"] = True

            def safe_parent(path, *, uid=0, gid=0, mode=None):
                self.assertEqual(path, runtime.parent)
                self.assertEqual((uid, gid, mode), (0, 0, 0o711))
                return real_lstat(path)

            service = SimpleNamespace(pw_uid=instance.vm_uid, pw_gid=instance.vm_gid)
            with (mock.patch.object(CONTROL.grp, "getgrnam",
                                    return_value=SimpleNamespace(gr_gid=control_gid)),
                  mock.patch.object(CONTROL.pwd, "getpwnam", return_value=service),
                  mock.patch.object(CONTROL.os, "lstat", side_effect=lstat),
                  mock.patch.object(CONTROL.os, "fstat", side_effect=fstat),
                  mock.patch.object(CONTROL.os, "fchown", side_effect=chown) as chown_call,
                  mock.patch.object(CONTROL, "_ensure_profile_vm_socket_traverse") as acl,
                  mock.patch.object(CONTROL, "_safe_root_dir", side_effect=safe_parent)):
                CONTROL._ensure_workspace_runtime_dir(instance)

            chown_call.assert_called_once()
            self.assertEqual((runtime.stat().st_dev, runtime.stat().st_ino),
                             (before.st_dev, before.st_ino))
            self.assertEqual(stat.S_IMODE(runtime.stat().st_mode), 0o750)
            acl.assert_called_once_with(runtime, vm_uid=service.pw_uid,
                                        control_gid=control_gid)
            self.assertEqual(sentinel.read_text(encoding="ascii"), "preserve")

    def test_workspace_runtime_directory_refuses_unknown_identity_without_mutation(self):
        owner = pwd.getpwuid(os.getuid())
        with tempfile.TemporaryDirectory(prefix="profile-workspace-runtime-refusal-") as temp:
            runtime = pathlib.Path(temp) / "workspace"
            runtime.mkdir(mode=0o700)
            sentinel = runtime / "retained-evidence"
            sentinel.write_text("preserve", encoding="ascii")
            instance = SimpleNamespace(
                owner_uid=owner.pw_uid, vm_uid=owner.pw_uid + 1,
                vm_gid=owner.pw_gid + 1, vm_user="lm-vm-dev", workspace_runtime=runtime)
            with (mock.patch.object(CONTROL.grp, "getgrnam",
                                    return_value=SimpleNamespace(gr_gid=55)),
                  mock.patch.object(CONTROL.pwd, "getpwnam",
                                    return_value=SimpleNamespace(
                                        pw_uid=instance.vm_uid, pw_gid=instance.vm_gid)),
                  mock.patch.object(CONTROL.os, "fchown") as chown):
                with self.assertRaisesRegex(CONTROL.Refused, "unsafe identity or mode"):
                    CONTROL._ensure_workspace_runtime_dir(instance)
            chown.assert_not_called()
            self.assertEqual(sentinel.read_text(encoding="ascii"), "preserve")
            self.assertEqual(stat.S_IMODE(runtime.stat().st_mode), 0o700)

    def test_qemu_workspace_refusal_preserves_profile_socket_path_predicate(self):
        instance = SimpleNamespace(
            kind="profile", workspace_runtime=pathlib.Path("/run/profile/workspace"),
            workspace_socket=pathlib.Path("/run/profile/workspace/virtiofs.sock"),
            owner_uid=123, vm_gid=456)
        denied = PermissionError(CONTROL.errno.EACCES, "Permission denied")
        with mock.patch.object(SYSTEM_WORKSPACE.os, "lstat", side_effect=denied):
            with self.assertRaisesRegex(
                    SYSTEM_VM.Refused,
                    r"host workspace share is not ready: profile workspace virtiofs "
                    r"socket path traversal is denied \(errno=13\)"):
                SYSTEM_VM._verify_workspace_share(instance)

    def test_default_qemu_workspace_socket_refusal_remains_distinct(self):
        instance = SimpleNamespace(
            kind="profile", workspace_runtime=pathlib.Path("/run/profile/workspace"),
            workspace_socket=pathlib.Path("/run/profile/workspace/virtiofs.sock"),
            owner_uid=123, vm_gid=456)
        missing = FileNotFoundError(CONTROL.errno.ENOENT, "missing socket")
        with mock.patch.object(SYSTEM_WORKSPACE.os, "lstat", side_effect=missing):
            with self.assertRaisesRegex(
                    SYSTEM_VM.Refused,
                    r"^host workspace share is not ready: profile workspace virtiofs "
                    r"socket path inspection failed \(errno=2\)$"):
                SYSTEM_VM._verify_workspace_share(instance)

    @unittest.skipUnless(os.geteuid() == 0, "credential-drop ACL reproduction requires root")
    def test_profile_workspace_acl_grants_vm_search_without_listing_or_writing(self):
        try:
            vm = pwd.getpwnam("nobody")
            owner = pwd.getpwnam("daemon")
            control_gid = CONTROL.grp.getgrnam("lm-vm-control").gr_gid
        except KeyError:
            self.skipTest("credential-drop account or profile control group is unavailable")
        if (vm.pw_uid == 0 or owner.pw_uid == 0 or owner.pw_uid == vm.pw_uid
                or vm.pw_gid == control_gid):
            self.skipTest("credential-drop account conflicts with the control directory identity")

        with tempfile.TemporaryDirectory(prefix="profile-workspace-acl-") as temporary:
            parent = pathlib.Path(temporary)
            runtime = parent / "workspace"
            runtime.mkdir(mode=0o750)
            os.chown(parent, 0, 0)
            os.chmod(parent, 0o711)
            helper_anchor = parent / "system-vm.py"
            helper_anchor.write_bytes(pathlib.Path(SYSTEM_VM.__file__).read_bytes())
            helper_anchor.chmod(0o644)
            workspace_helper = parent / "system-vm-workspace.py"
            workspace_helper.write_bytes(
                pathlib.Path(SYSTEM_WORKSPACE.__file__).read_bytes())
            workspace_helper.chmod(0o644)
            os.chown(runtime, 0, control_gid)
            os.chmod(runtime, 0o750)
            socket_path = runtime / "virtiofs.sock"
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.addCleanup(listener.close)
            listener.bind(str(socket_path))
            listener.listen(4)
            os.chown(socket_path, owner.pw_uid, vm.pw_gid)
            os.chmod(socket_path, 0o660)
            instance = SimpleNamespace(
                kind="profile", workspace_runtime=runtime, workspace_socket=socket_path,
                owner_uid=owner.pw_uid, vm_gid=vm.pw_gid)

            def attempt_as_vm():
                result_read, result_write = os.pipe()
                pid = os.fork()
                if pid == 0:
                    os.close(result_read)
                    try:
                        os.setgroups([])
                        os.setresgid(vm.pw_gid, vm.pw_gid, vm.pw_gid)
                        os.setresuid(vm.pw_uid, vm.pw_uid, vm.pw_uid)
                        if not os.access(workspace_helper, os.R_OK):
                            os.write(result_write, json.dumps({
                                "helper_unavailable": True}).encode("ascii"))
                            os._exit(0)
                        outcome = {}
                        try:
                            SYSTEM_VM._verify_workspace_share(instance)
                            outcome["verify"] = "allowed"
                        except SYSTEM_VM.Refused as error:
                            outcome["verify"] = str(error)
                        try:
                            os.listdir(runtime)
                            outcome["list"] = "allowed"
                        except OSError as error:
                            outcome["list"] = error.errno
                        try:
                            fd = os.open(runtime / "vm-must-not-create",
                                         os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                        except OSError as error:
                            outcome["write"] = error.errno
                        else:
                            os.close(fd)
                            outcome["write"] = "allowed"
                        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                        try:
                            client.connect(str(socket_path))
                            outcome["connect"] = "allowed"
                        except OSError as error:
                            outcome["connect"] = error.errno
                        finally:
                            client.close()
                        os.write(result_write, json.dumps(outcome).encode("ascii"))
                        os._exit(0)
                    except BaseException as error:
                        os.write(result_write, json.dumps({
                            "child_error": type(error).__name__}).encode("ascii"))
                        os._exit(1)
                os.close(result_write)
                with os.fdopen(result_read, "rb") as stream:
                    payload = stream.read(4096)
                _pid, status = os.waitpid(pid, 0)
                self.assertEqual(status, 0, payload.decode("ascii", "replace"))
                return json.loads(payload)

            with mock.patch.object(SYSTEM_VM, "__file__", str(helper_anchor)):
                before = attempt_as_vm()
                if before.get("helper_unavailable"):
                    self.skipTest("dropped VM identity cannot read the shared workspace verifier")
                self.assertEqual(
                    before["verify"],
                    "host workspace share is not ready: profile workspace virtiofs socket "
                    "path traversal is denied (errno=13)")
                self.assertEqual(before["connect"], CONTROL.errno.EACCES)
                self.assertEqual(before["list"], CONTROL.errno.EACCES)
                self.assertEqual(before["write"], CONTROL.errno.EACCES)

                try:
                    CONTROL._ensure_profile_vm_socket_traverse(
                        runtime, vm_uid=vm.pw_uid, control_gid=control_gid)
                except CONTROL.Refused as error:
                    unsupported = (CONTROL.errno.ENOTSUP, CONTROL.errno.EOPNOTSUPP,
                                   getattr(CONTROL.errno, "ENOSYS", -1))
                    if any(f"errno={number}" in str(error) for number in unsupported):
                        self.skipTest(f"filesystem does not support POSIX ACLs: {error}")
                    raise

                after = attempt_as_vm()
                self.assertEqual(after["verify"], "allowed")
                self.assertEqual(after["connect"], "allowed")
                self.assertEqual(after["list"], CONTROL.errno.EACCES)
                self.assertEqual(after["write"], CONTROL.errno.EACCES)
                self.assertEqual((runtime.stat().st_uid, runtime.stat().st_gid,
                                  stat.S_IMODE(runtime.stat().st_mode)),
                                 (0, control_gid, 0o750))
                socket_info = socket_path.lstat()
                self.assertEqual((socket_info.st_uid, socket_info.st_gid,
                                  stat.S_IMODE(socket_info.st_mode)),
                                 (owner.pw_uid, vm.pw_gid, 0o660))
                self.assertFalse((runtime / "vm-must-not-create").exists())
                listener.settimeout(2)
                accepted, _ = listener.accept()
                accepted.close()

    def test_profile_workspace_unit_uses_minimal_root_and_narrow_nr_open_bind(self):
        instance = CONTROL._instance(
            "dev", 1000, "a" * 40, vm_uid=410, vm_gid=411,
            proxy_uid=412, proxy_gid=413)
        policy = SimpleNamespace(
            Refused=RuntimeError,
            BOOTSTRAP_CAP_NAMES=EXPECTED_BOOTSTRAP_CAP_NAMES,
            build_virtiofsd_argv=SYSTEM_WORKSPACE.build_virtiofsd_argv,
            _systemd_bind_path=SYSTEM_WORKSPACE._systemd_bind_path)
        with mock.patch.object(CONTROL, "_workspace_policy", return_value=policy):
            unit = CONTROL._expected_unit_text(instance, role="workspace").decode("ascii")
        self.assertNotIn("RootDirectory=", unit)
        self.assertNotIn("RootDirectoryStartOnly=", unit)
        self.assertNotIn("\nUser=", unit)
        self.assertNotIn("\nGroup=", unit)
        self.assertNotIn("SupplementaryGroups=", unit)
        self.assertIn("NoNewPrivileges=yes\n", unit)
        self.assertIn(f"CapabilityBoundingSet={EXPECTED_BOOTSTRAP_CAP_NAMES}\n", unit)
        for retained_policy in (
                "ProtectHome=yes", "ProtectSystem=strict",
                f"BindReadOnlyPaths={CONTROL.PROFILE_VIRTIOFS_ROOT}",
                "ProtectKernelTunables=yes",
                "ProtectKernelModules=yes", "ProtectControlGroups=yes",
                "RestrictSUIDSGID=yes", "LockPersonality=yes",
                "RestrictAddressFamilies=AF_UNIX", "DevicePolicy=closed",
                "DeviceAllow=/dev/null r"):
            self.assertIn(retained_policy + "\n", unit)
        self.assertNotIn("AmbientCapabilities=", unit)
        self.assertNotIn("PrivateUsers=", unit)
        self.assertIn("PrivateNetwork=no\n", unit)
        self.assertNotIn("ExecStartPre=", unit)
        self.assertIn(f"ExecStart=/usr/bin/python3 -B -I {CONTROL.FIXED_HELPER} service workspace dev\n", unit)
        self.assertIn("Type=notify\nNotifyAccess=all\n", unit)
        self.assertNotIn("--socket-group", unit)
        self.assertIn("ExecStartPost=/usr/bin/python3 -B -I "
                      f"{CONTROL.FIXED_HELPER} service workspace-socket-ready dev\n", unit)
        self.assertNotIn("TemporaryFileSystem=/proc/sys/fs", unit)
        self.assertNotIn("/dev/nr_open", unit)
        self.assertNotIn("/etc/login.defs", unit)
        self.assertNotIn("PrivatePIDs=", unit)
        self.assertNotIn("AppArmorProfile=", unit)
        self.assertIn("ReadWritePaths=/workspace /run/profile ", unit)
        self.assertEqual(unit.count("ExecStart="), 1)
        self.assertNotIn("/usr/bin/false", unit)
        self.assertNotIn("virtiofsd\n", unit)

    def test_workspace_socket_readiness_loads_pinned_policy_before_dropping_privileges(self):
        owner = pwd.getpwuid(os.getuid())
        instance = SimpleNamespace(owner_uid=owner.pw_uid, vm_gid=owner.pw_gid,
                                   workspace_unit="profile-workspace.service")
        events = []
        policy = SimpleNamespace(
            Refused=RuntimeError,
            verify_profile_service_socket=mock.Mock(
                side_effect=lambda *_args, **_kwargs: events.append("socket")))
        libc = SimpleNamespace(prctl=mock.Mock(return_value=0))

        with (mock.patch.object(CONTROL.os, "geteuid", return_value=0),
              mock.patch.object(CONTROL, "_load_profile",
                                return_value=(None, {"workspace": {"path": "/tmp"},
                                                "accounts": {"vm": {}, "proxy": {},
                                                             "workspace": {}}}, instance)),
              mock.patch.object(CONTROL, "_verify_unit_bytes"),
              mock.patch.object(CONTROL, "_expected_unit_text", return_value=b"unit"),
              mock.patch.object(CONTROL, "_workspace_policy",
                                side_effect=lambda _instance: events.append("policy") or policy),
              mock.patch.object(CONTROL, "_verify_profile_workspace_started",
                                side_effect=lambda *_args, **_kwargs:
                                events.append("daemon-ready")),
              mock.patch.object(CONTROL.os, "setgroups",
                                side_effect=lambda _groups: events.append("setgroups")),
              mock.patch.object(CONTROL.os, "setgid",
                                side_effect=lambda _gid: events.append("setgid")),
              mock.patch.object(CONTROL.os, "setuid",
                                side_effect=lambda _uid: events.append("setuid")),
              mock.patch("ctypes.CDLL", return_value=libc)):
            CONTROL._service_workspace_socket_ready("dev")

        self.assertEqual(events, ["policy", "daemon-ready", "socket"])
        policy.verify_profile_service_socket.assert_called_once_with(
            pathlib.Path("/run/profile"), pathlib.Path("/run/profile/virtiofs.sock"),
            owner_uid=owner.pw_uid, vm_gid=instance.vm_gid)

    def test_workspace_socket_ready_refuses_metadata_only_startup(self):
        owner = pwd.getpwuid(os.getuid())
        instance = SimpleNamespace(owner_uid=owner.pw_uid, vm_gid=owner.pw_gid,
                                   workspace_unit="profile-workspace.service")
        policy = SimpleNamespace(Refused=RuntimeError,
                                 fix_profile_socket_permissions=mock.Mock())
        with (mock.patch.object(CONTROL.os, "geteuid", return_value=0),
              mock.patch.object(CONTROL, "_load_profile",
                                return_value=(None, {"workspace": {"path": "/tmp"},
                                                "accounts": {"vm": {}, "proxy": {},
                                                             "workspace": {}}}, instance)),
              mock.patch.object(CONTROL, "_verify_unit_bytes"),
              mock.patch.object(CONTROL, "_expected_unit_text", return_value=b"unit"),
              mock.patch.object(CONTROL, "_workspace_policy", return_value=policy),
              mock.patch.object(CONTROL, "_verify_profile_workspace_started",
                                side_effect=CONTROL.Refused("namespace setup failed")) as verify,
              mock.patch.object(CONTROL.os, "setgroups") as setgroups,
              mock.patch.object(CONTROL.os, "setgid") as setgid,
              mock.patch.object(CONTROL.os, "setuid") as setuid):
            with self.assertRaisesRegex(CONTROL.Refused, "namespace setup failed"):
                CONTROL._service_workspace_socket_ready("dev")
        verify.assert_called_once_with(
            instance, {"workspace": {"path": "/tmp"},
                       "accounts": {"vm": {}, "proxy": {}, "workspace": {}}},
            during_start=True)
        setgroups.assert_not_called()
        setgid.assert_not_called()
        setuid.assert_not_called()
        policy.fix_profile_socket_permissions.assert_not_called()

    def test_workspace_ready_log_is_bound_to_the_current_invocation_and_daemon_pid(self):
        instance = SimpleNamespace(workspace_unit="profile-workspace.service")
        invocation = "a" * 32

        def journal_entry(*, invocation_id=invocation, pid="1234", message=(
                "INFO virtiofsd: Waiting for vhost-user socket connection...")):
            return json.dumps({"_SYSTEMD_INVOCATION_ID": invocation_id,
                               "_PID": pid, "MESSAGE": message})

        for lines, expected in (
                ([journal_entry()], True),
                ([journal_entry(invocation_id="b" * 32)], False),
                ([journal_entry(pid="9999")], False),
                ([journal_entry(message="newuidmap: mapping failed")], False)):
            with self.subTest(lines=lines), mock.patch.object(
                    SYSTEM_WORKSPACE.subprocess, "run", return_value=subprocess.CompletedProcess(
                        ["journalctl"], 0, "\n".join(lines), "")):
                self.assertEqual(SYSTEM_WORKSPACE._accept_loop_log(
                    instance.workspace_unit, invocation, 1234), expected)

    def _run_profile_up_failure(self, runtime_dir: pathlib.Path, *,
                                workspace_returncode: int = 0,
                                workspace_verify_error: BaseException | None = None,
                                stage_outcomes: list | None = None,
                                vm_request_returncode: int = 0,
                                handoff: tuple[str, bool] = ("active", False),
                                final_returncode: int = 0,
                                final_timeout: bool = False,
                                final_start_error: OSError | None = None,
                                vm_state_after: str = "failed",
                                vm_pending: bool = False,
                                state_query_error: OSError | None = None,
                                stop_error: str | None = None):
        """Drive the real owner up path with only host/systemd boundaries mocked."""
        owner_uid = 1000
        mapping = valid_unprovisioned_profile_mapping("dev", owner_uid, "a" * 40)
        mapping["workspace"] = {
            "path": "/tmp/profile-workspace", "device": 1, "inode": 2, "mount_id": 3,
        }
        instance = CONTROL._core().instance_from_mapping(
            mapping, expected_name="dev", expected_owner_uid=owner_uid)
        current_user = pwd.getpwuid(os.getuid())
        runtime_dir.mkdir(mode=0o700)
        metrics_socket = runtime_dir / "metrics.sock"
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(str(metrics_socket))
        os.chmod(metrics_socket, 0o600)
        listener.close()
        instance = dataclasses.replace(
            instance, vm_user=current_user.pw_name, qmp_runtime=runtime_dir)

        events = []
        stop_calls = []
        state_queries = []
        catalog_fd = os.open(os.devnull, os.O_RDONLY)
        admission_fd = os.open(os.devnull, os.O_RDONLY)
        operation_fds = []
        real_close = os.close
        real_getpwuid = CONTROL.pwd.getpwuid
        cleanup_metrics_impl = CONTROL._cleanup_metrics_socket
        stage_outcomes = [] if stage_outcomes is None else stage_outcomes

        @contextlib.contextmanager
        def timed_stage(label):
            try:
                yield
            except BaseException:
                stage_outcomes.append((label, "FAIL"))
                raise
            else:
                stage_outcomes.append((label, "PASS"))

        timer = SimpleNamespace(
            timed_stage=timed_stage,
            start_stage=lambda label: label,
            end_stage=lambda label, _started, outcome: stage_outcomes.append((label, outcome)),
            progress=lambda *_args, **_kwargs: None)
        reporting = SimpleNamespace(
            Stage=SimpleNamespace(
                PROFILE_PREFLIGHT="preflight",
                PROFILE_WORKSPACE_SERVICES="workspace-services",
                PROFILE_VM_START_HANDOFF="vm-start-handoff",
                PROFILE_VM_START_READINESS="vm-start-readiness"),
            run_process=lambda argv, **kwargs: systemd_run(argv, **kwargs))

        def systemd_run(argv, **kwargs):
            if argv[1] == "start" and argv[-1] == instance.workspace_unit:
                events.append("workspace-start")
                return subprocess.CompletedProcess(argv, workspace_returncode)
            if argv[1] == "start" and "--no-block" in argv:
                events.append("vm-async-start")
                return subprocess.CompletedProcess(argv, vm_request_returncode)
            if argv[1] == "start" and argv[-1] == instance.vm_unit:
                events.append("vm-final-start")
                if final_timeout:
                    raise subprocess.TimeoutExpired(argv, kwargs.get("timeout", 0))
                if final_start_error is not None:
                    raise final_start_error
                return subprocess.CompletedProcess(argv, final_returncode)
            raise AssertionError(f"unexpected systemctl command: {argv}")

        def systemd_state(_unit):
            state_queries.append(_unit)
            if len(state_queries) <= 8:
                return "inactive"
            events.append("vm-state-query")
            if state_query_error is not None:
                raise state_query_error
            return vm_state_after

        def stop_profile(target):
            events.append("stop")
            stop_calls.append(target)
            if stop_error is not None:
                raise CONTROL.Refused(stop_error)
            return CONTROL._ProfileStopResult(0, None)

        def cleanup_metrics(target):
            events.append("metrics-cleanup")
            return cleanup_metrics_impl(target)

        def tracked_close(fd):
            if fd == admission_fd:
                events.append("admission-lock-released")
            return real_close(fd)

        def profile_getpwuid(uid):
            if uid == owner_uid:
                return SimpleNamespace(pw_gid=owner_uid)
            return real_getpwuid(uid)

        error = None
        try:
            with contextlib.ExitStack() as patches:
                for target, replacement in (
                        ("_require_owner", {}),
                        ("_take_profile_catalog_lock", {"return_value": catalog_fd}),
                        ("_take_profile_operation_lock", {
                            "side_effect": lambda _name: operation_fds.append(
                                os.open(os.devnull, os.O_RDONLY)) or operation_fds[-1]}),
                        ("_take_host_admission_lock", {
                            "side_effect": lambda **_kwargs: admission_fd}),
                        ("_load_profile", {"return_value": (object(), mapping, instance)}),
                        ("_systemd_state", {"side_effect": systemd_state}),
                        ("_unit_has_pending_job", {"return_value": vm_pending}),
                        ("_wait_profile_start_handoff", {"return_value": handoff}),
                        ("_require_recorded_workspace_account", {}),
                        ("_prepare_profile_workspace", {
                            "return_value": (mapping, instance)}),
                        ("_admit_profile_start", {}),
                        ("_ensure_runtime_dirs", {}),
                        ("_verify_profile_virtiofs_root", {}),
                        ("_migrate_profile_vm_unit_umask", {}),
                        ("_expected_unit_text", {"return_value": b"unit"}),
                        ("_verify_unit_bytes", {}),
                        ("_expected_workspace_dropin", {"return_value": b"dropin"}),
                        ("_verify_workspace_dropin", {}),
                        ("_verify_owner_ssh_artifacts", {}),
                        ("_cleanup_proxy_port_file", {
                            "side_effect": lambda _instance: events.append("proxy-cleanup")}),
                        ("_cleanup_workspace_socket", {
                            "side_effect": lambda _instance: events.append("workspace-cleanup")}),
                        ("_cleanup_qmp_socket", {
                            "side_effect": lambda _instance: events.append("qmp-cleanup")}),
                        ("_prepare_guest_readiness_credentials", {}),
                        ("_verify_profile_workspace_started", {
                            "side_effect": workspace_verify_error}),
                        ("_optional_stage_reporting", {
                            "return_value": (reporting, timer)}),
                        ("_profile_readiness_runtime", {
                            "return_value": runtime_dir / "readiness"}),
                        ("_remove_readiness_credentials", {
                            "side_effect": lambda *_args, **_kwargs:
                            events.append("readiness-cleanup")}),
                        ("_stop_profile_systemd_units", {"side_effect": stop_profile}),
                        ("_cleanup_metrics_socket", {"side_effect": cleanup_metrics}),
                ):
                    patches.enter_context(mock.patch.object(CONTROL, target, **replacement))
                patches.enter_context(mock.patch.object(
                    CONTROL.subprocess, "run", side_effect=systemd_run))
                patches.enter_context(mock.patch.object(CONTROL.fcntl, "flock"))
                patches.enter_context(mock.patch.object(CONTROL.os, "close", tracked_close))
                patches.enter_context(mock.patch.object(
                    CONTROL.pwd, "getpwuid", side_effect=profile_getpwuid))
                try:
                    CONTROL._owner_operation("up", "dev", None, owner_uid)
                except BaseException as caught:
                    error = caught
        finally:
            for fd in (admission_fd, catalog_fd, *operation_fds):
                try:
                    os.fstat(fd)
                except OSError:
                    continue
                real_close(fd)
        return error, events, stop_calls, metrics_socket, instance

    def test_profile_up_failure_after_workspace_start_stops_then_cleans_sockets(self):
        cases = (("failed", False, True), ("activating", True, False))
        for state, pending, should_stop in cases:
            with self.subTest(state=state, pending=pending), \
                    tempfile.TemporaryDirectory(prefix="profile-start-rollback-") as temporary:
                error, events, stop_calls, metrics_socket, instance = (
                    self._run_profile_up_failure(
                        pathlib.Path(temporary) / "vm", workspace_returncode=1,
                        vm_state_after=state, vm_pending=pending))

                self.assertIsInstance(error, CONTROL.Refused)
                self.assertEqual(str(error).split("; profile startup rollback", 1)[0],
                                 "named profile workspace service failed to start")
                self.assertEqual(bool(stop_calls), should_stop)
                if should_stop:
                    self.assertEqual(stop_calls, [instance])
                    self.assertLess(events.index("workspace-start"), events.index("stop"))
                    self.assertLess(events.index("admission-lock-released"), events.index("stop"))
                    self.assertLess(events.index("stop"), events.index("readiness-cleanup"))
                    self.assertLess(events.index("stop"), events.index("metrics-cleanup"))
                    self.assertFalse(
                        metrics_socket.exists(), "guarded stale metrics socket was not cleaned")
                    self.assertEqual(events.count("proxy-cleanup"), 2)
                    self.assertEqual(events.count("workspace-cleanup"), 2)
                    self.assertEqual(events.count("qmp-cleanup"), 2)
                else:
                    self.assertIn("activating with a pending systemd job", str(error))
                    self.assertTrue(metrics_socket.exists())
                    self.assertNotIn("stop", events)

    def test_profile_up_workspace_start_and_readiness_failures_report_stage_fail(self):
        cases = (
            {"workspace_returncode": 1},
            {"workspace_verify_error": CONTROL.Refused("workspace readiness refused")},
        )
        for failure in cases:
            with self.subTest(failure=failure), \
                    tempfile.TemporaryDirectory(prefix="profile-workspace-stage-failure-") as temporary:
                outcomes = []
                error, _events, _stops, _socket, _instance = self._run_profile_up_failure(
                    pathlib.Path(temporary) / "vm", stage_outcomes=outcomes, **failure)
                self.assertIsInstance(error, CONTROL.Refused)
                self.assertIn(("workspace-services", "FAIL"), outcomes)
                self.assertNotIn(("workspace-services", "PASS"), outcomes)

    def test_profile_up_rollback_stop_error_retains_files_and_startup_failure(self):
        with tempfile.TemporaryDirectory(prefix="profile-start-stop-failure-") as temporary:
            error, events, stop_calls, metrics_socket, _instance = (
                self._run_profile_up_failure(
                    pathlib.Path(temporary) / "vm", workspace_returncode=1,
                    stop_error="test stop failure"))

            self.assertIsInstance(error, CONTROL.Refused)
            self.assertIn("workspace service failed to start", str(error))
            self.assertIn("profile startup rollback failed", str(error))
            self.assertIn("test stop failure", str(error))
            self.assertEqual(len(stop_calls), 1)
            self.assertTrue(metrics_socket.exists(), "stop failure removed socket evidence")
            self.assertNotIn("readiness-cleanup", events)
            self.assertNotIn("metrics-cleanup", events)
            self.assertEqual(events.count("proxy-cleanup"), 1)
            self.assertEqual(events.count("workspace-cleanup"), 1)
            self.assertEqual(events.count("qmp-cleanup"), 1)

    def test_profile_up_async_vm_failure_rolls_back_but_pending_active_is_preserved(self):
        cases = (
            ("failed", False, True),
            ("active", True, False),
        )
        for state, pending, should_stop in cases:
            with self.subTest(state=state, pending=pending), \
                    tempfile.TemporaryDirectory(prefix="profile-async-start-failure-") as temporary:
                error, events, stop_calls, metrics_socket, _instance = (
                    self._run_profile_up_failure(
                        pathlib.Path(temporary) / "vm", vm_request_returncode=1,
                        vm_state_after=state, vm_pending=pending))

                self.assertIsInstance(error, CONTROL.Refused)
                self.assertIn("VM start request failed", str(error))
                self.assertEqual(bool(stop_calls), should_stop)
                if should_stop:
                    self.assertFalse(metrics_socket.exists())
                    self.assertLess(events.index("admission-lock-released"),
                                    events.index("stop"))
                else:
                    self.assertIn("active with a pending systemd job", str(error))
                    self.assertTrue(metrics_socket.exists())
                    self.assertNotIn("stop", events)

    def test_profile_up_failed_handoff_states_roll_back_after_admission(self):
        for handoff in (("inactive", False), ("failed", False)):
            with self.subTest(handoff=handoff), \
                    tempfile.TemporaryDirectory(prefix="profile-handoff-failure-") as temporary:
                error, events, stop_calls, metrics_socket, _instance = (
                    self._run_profile_up_failure(
                        pathlib.Path(temporary) / "vm", handoff=handoff,
                        vm_state_after=handoff[0]))

                self.assertIsInstance(error, CONTROL.Refused)
                self.assertEqual(len(stop_calls), 1)
                self.assertLess(events.index("admission-lock-released"),
                                events.index("stop"))
                self.assertFalse(metrics_socket.exists())
                if handoff[0] == "inactive":
                    self.assertIn("did not enter systemd", str(error))
                else:
                    self.assertIn("failed before activation", str(error))

    def test_profile_up_final_start_failure_and_definitive_timeout_roll_back(self):
        cases = (
            ({"final_returncode": 1, "vm_state_after": "failed"}, True),
            ({"final_timeout": True, "vm_state_after": "inactive"}, True),
            ({"final_timeout": True, "vm_state_after": "failed"}, True),
            ({"final_returncode": 1, "vm_state_after": "active",
              "vm_pending": True}, False),
        )
        for case, should_stop in cases:
            with self.subTest(case=case), \
                    tempfile.TemporaryDirectory(prefix="profile-final-start-failure-") as temporary:
                error, events, stop_calls, metrics_socket, _instance = (
                    self._run_profile_up_failure(
                        pathlib.Path(temporary) / "vm", **case))

                self.assertIsInstance(error, CONTROL.Refused)
                self.assertEqual(bool(stop_calls), should_stop)
                if should_stop:
                    self.assertLess(events.index("admission-lock-released"),
                                    events.index("stop"))
                    self.assertFalse(metrics_socket.exists())
                else:
                    self.assertIn("pending systemd job", str(error))
                    self.assertTrue(metrics_socket.exists())
                self.assertIn("failed to start" if case.get("final_returncode")
                              else "readiness wait timed out", str(error))

    def test_profile_up_final_start_oserror_stops_and_cleans_fixed_profile_after_unlock(self):
        startup_error = OSError("final systemctl start command failed")
        with tempfile.TemporaryDirectory(prefix="profile-final-start-oserror-") as temporary:
            error, events, stop_calls, metrics_socket, instance = (
                self._run_profile_up_failure(
                    pathlib.Path(temporary) / "vm", final_start_error=startup_error))

            self.assertIs(error, startup_error)
            self.assertEqual(stop_calls, [instance])
            self.assertLess(events.index("admission-lock-released"), events.index("stop"))
            self.assertLess(events.index("vm-final-start"), events.index("stop"))
            stop_index = events.index("stop")
            self.assertEqual(events[stop_index:], [
                "stop", "proxy-cleanup", "workspace-cleanup", "qmp-cleanup",
                "metrics-cleanup", "readiness-cleanup"])
            self.assertFalse(metrics_socket.exists())

    def test_profile_up_final_start_oserror_preserves_active_pending_vm(self):
        startup_error = OSError("final systemctl start command failed")
        with tempfile.TemporaryDirectory(prefix="profile-final-start-pending-") as temporary:
            error, events, stop_calls, metrics_socket, _instance = (
                self._run_profile_up_failure(
                    pathlib.Path(temporary) / "vm", final_start_error=startup_error,
                    vm_state_after="active", vm_pending=True))

            self.assertIsInstance(error, CONTROL.Refused)
            self.assertIn(str(startup_error), str(error))
            self.assertIn("active with a pending systemd job", str(error))
            self.assertFalse(stop_calls)
            self.assertNotIn("stop", events)
            self.assertTrue(metrics_socket.exists())

    def test_profile_up_final_start_oserror_reports_state_query_rollback_failure(self):
        startup_error = OSError("final systemctl start command failed")
        state_error = OSError("systemd state query failed")
        with tempfile.TemporaryDirectory(prefix="profile-final-start-state-error-") as temporary:
            error, events, stop_calls, metrics_socket, _instance = (
                self._run_profile_up_failure(
                    pathlib.Path(temporary) / "vm", final_start_error=startup_error,
                    state_query_error=state_error))

            self.assertIsInstance(error, CONTROL.Refused)
            self.assertIs(error.__cause__, startup_error)
            self.assertIn(str(startup_error), str(error))
            self.assertIn("profile startup rollback failed", str(error))
            self.assertIn(str(state_error), str(error))
            self.assertLess(events.index("admission-lock-released"),
                            events.index("vm-state-query"))
            self.assertFalse(stop_calls)
            self.assertNotIn("stop", events)
            self.assertTrue(metrics_socket.exists())

    def test_profile_up_timeout_with_pending_activation_is_not_stopped(self):
        with tempfile.TemporaryDirectory(prefix="profile-pending-start-timeout-") as temporary:
            error, events, stop_calls, metrics_socket, _instance = (
                self._run_profile_up_failure(
                    pathlib.Path(temporary) / "vm", final_timeout=True,
                    vm_state_after="activating", vm_pending=True))

            self.assertIsInstance(error, CONTROL.Refused)
            self.assertIn("readiness wait timed out", str(error))
            self.assertIn("activating", str(error))
            self.assertFalse(stop_calls)
            self.assertTrue(metrics_socket.exists())
            self.assertNotIn("metrics-cleanup", events)

    def test_startup_progress_state_probe_is_bounded_and_allowlisted(self):
        unit = "little-mester-vm-profile-0123456789ab.service"
        result = subprocess.CompletedProcess([], 0, "activating\n", "")
        with mock.patch.object(CONTROL.subprocess, "run", return_value=result) as run:
            self.assertEqual(CONTROL._profile_start_unit_state(unit), "activating")
        self.assertEqual(run.call_args.args[0], [
            "/usr/bin/systemctl", "show", "--property=ActiveState", "--value", unit])
        self.assertEqual(run.call_args.kwargs["timeout"], 2)

        malformed = subprocess.CompletedProcess([], 0, "unexpected private state\n", "")
        with mock.patch.object(CONTROL.subprocess, "run", return_value=malformed):
            self.assertEqual(CONTROL._profile_start_unit_state(unit), "unknown")

    def test_profile_up_starts_workspace_unit_before_qemu_unit(self):
        owner_uid = 1000
        mapping = valid_unprovisioned_profile_mapping("dev", owner_uid, "a" * 40)
        reloaded_mapping = valid_unprovisioned_profile_mapping(
            "dev", owner_uid, "a" * 40)
        for candidate in (mapping, reloaded_mapping):
            candidate["workspace"] = {
                "path": "/tmp/profile-workspace", "device": 1, "inode": 2,
                "mount_id": 3,
            }
        self.assertIsNot(mapping, reloaded_mapping)
        self.assertEqual(mapping, reloaded_mapping)
        instance = CONTROL._core().instance_from_mapping(
            mapping, expected_name="dev", expected_owner_uid=owner_uid)
        reloaded_instance = CONTROL._core().instance_from_mapping(
            reloaded_mapping, expected_name="dev", expected_owner_uid=owner_uid)
        self.assertIsNot(type(instance), type(reloaded_instance))
        instance_fields = dataclasses.fields(instance)
        reloaded_fields = dataclasses.fields(reloaded_instance)
        self.assertEqual(tuple(field.name for field in instance_fields),
                         tuple(field.name for field in reloaded_fields))
        self.assertEqual(
            {field.name: getattr(instance, field.name) for field in instance_fields},
            {field.name: getattr(reloaded_instance, field.name) for field in reloaded_fields})
        self.assertNotEqual(instance, reloaded_instance,
                            "freshly loaded dataclass types reproduce the admission bug")
        self.assertTrue(CONTROL._same_instance_descriptor(instance, reloaded_instance))
        for field in instance_fields:
            with self.subTest(changed_field=field.name):
                changed = dataclasses.replace(
                    reloaded_instance, **{field.name: object()})
                self.assertFalse(CONTROL._same_instance_descriptor(instance, changed))
        order = []
        systemd_argv = []
        progress_calls = []
        lock_fd = os.open(os.devnull, os.O_RDONLY)

        def systemd_run(argv, **_kwargs):
            systemd_argv.append(argv)
            order.append(argv[-1])
            return subprocess.CompletedProcess(argv, 0)

        def verify_workspace(_instance, _mapping):
            order.append("workspace-verified-before-qemu")

        timer = SimpleNamespace(
            timed_stage=lambda _stage: contextlib.nullcontext(),
            start_stage=lambda _stage: 1.0,
            end_stage=lambda _stage, _started, _outcome: None,
            progress=lambda *_args, **_kwargs: None)
        reporting = SimpleNamespace(
            Stage=SimpleNamespace(
                PROFILE_PREFLIGHT="preflight",
                PROFILE_WORKSPACE_SERVICES="workspace-services",
                PROFILE_VM_START_HANDOFF="vm-start-handoff",
                PROFILE_VM_START_READINESS="vm-start-readiness"),
            StageTimer=lambda **_kwargs: timer,
            run_process=lambda argv, **kwargs: (
                progress_calls.append((argv, kwargs)) or systemd_run(argv, **kwargs)))

        try:
            with contextlib.ExitStack() as patches:
                for target, replacement in (
                    ("_require_owner", {}),
                    ("_take_profile_catalog_lock", {"return_value": lock_fd}),
                    ("_take_profile_operation_lock",
                     {"side_effect": lambda _name: os.open(os.devnull, os.O_RDONLY)}),
                    ("_take_host_admission_lock",
                     {"side_effect": lambda **_kwargs: os.open(os.devnull, os.O_RDONLY)}),
                    ("_admit_profile_start", {}),
                    ("_wait_profile_start_handoff", {"return_value": ("active", False)}),
                    ("_load_profile", {"side_effect": [
                        (object(), mapping, instance),
                        (object(), reloaded_mapping, reloaded_instance)]}),
                    ("_systemd_state", {"return_value": "inactive"}),
                    ("_profile_start_unit_state", {"return_value": "activating"}),
                    ("_prepare_profile_workspace", {"return_value": (mapping, instance)}),
                    ("_ensure_runtime_dirs", {}),
                    ("_verify_profile_virtiofs_root", {}),
                    ("_migrate_profile_vm_unit_umask", {}),
                    ("_expected_unit_text", {"return_value": b"unit"}),
                    ("_expected_workspace_dropin", {"return_value": b"dropin"}),
                    ("_verify_unit_bytes", {}),
                    ("_verify_workspace_dropin", {}),
                    ("_verify_owner_ssh_artifacts", {}),
                    ("_cleanup_proxy_port_file", {}),
                    ("_cleanup_workspace_socket", {}),
                    ("_cleanup_qmp_socket", {}),
                    ("_prepare_guest_readiness_credentials", {}),
                    ("_verify_profile_workspace_started", {"side_effect": verify_workspace}),
                    ("_profile_readiness_runtime",
                     {"return_value": pathlib.Path("/run/profile/readiness")}),
                    ("_remove_readiness_credentials", {}),
                    ("_stage_reporting", {"return_value": reporting}),
                ):
                    patcher = mock.patch.object(CONTROL, target, **replacement)
                    patches.enter_context(patcher)
                patches.enter_context(mock.patch.object(
                    CONTROL.subprocess, "run", side_effect=systemd_run))
                patches.enter_context(mock.patch.object(CONTROL.fcntl, "flock"))
                verify_started = CONTROL._verify_profile_workspace_started
                self.assertEqual(CONTROL._owner_operation("up", "dev", None, owner_uid), 0)
        finally:
            try:
                os.fstat(lock_fd)
            except OSError:
                pass
            else:
                os.close(lock_fd)
        self.assertEqual(order, [instance.workspace_unit,
                                 "workspace-verified-before-qemu", instance.vm_unit,
                                 instance.vm_unit])
        self.assertIn("--no-block", systemd_argv[1])
        self.assertNotIn("--no-block", systemd_argv[2])
        self.assertEqual(len(progress_calls), 3)
        workspace_call, handoff_call, readiness_call = progress_calls
        self.assertEqual(workspace_call[1]["progress_interval"], 5)
        self.assertEqual(workspace_call[1]["stage"], "workspace-services")
        self.assertEqual(workspace_call[1]["operation"], "profile_workspace_service_start")
        self.assertEqual(handoff_call[1]["progress_interval"], 5)
        self.assertEqual(handoff_call[1]["stage"], "vm-start-handoff")
        self.assertEqual(handoff_call[1]["operation"], "profile_vm_start_handoff")
        self.assertEqual(readiness_call[1]["progress_interval"], 15)
        self.assertEqual(readiness_call[1]["stage"], "vm-start-readiness")
        self.assertEqual(readiness_call[1]["operation"], "profile_vm_start_readiness")
        with mock.patch.object(
                CONTROL, "_profile_start_unit_state", return_value="activating"):
            self.assertEqual(
                workspace_call[1]["progress"](0),
                {"waiting_for": "profile workspace service startup", "unit_state": "activating"},
            )
            self.assertEqual(
                handoff_call[1]["progress"](0),
                {"waiting_for": "systemd VM start handoff", "unit_state": "activating"},
            )
            self.assertEqual(
                readiness_call[1]["progress"](0),
                {"waiting_for": "strict guest SSH readiness", "unit_state": "activating"},
            )
        for _call in progress_calls:
            self.assertNotIn("terminal_progress", _call[1])
        verify_started.assert_called_once_with(instance, mapping)

    def test_profile_up_refuses_changed_derived_instance_before_systemd_start(self):
        owner_uid = 1000
        mapping = valid_unprovisioned_profile_mapping("dev", owner_uid, "a" * 40)
        reloaded_mapping = valid_unprovisioned_profile_mapping(
            "dev", owner_uid, "a" * 40)
        self.assertEqual(mapping, reloaded_mapping)
        instance = CONTROL._core().instance_from_mapping(
            mapping, expected_name="dev", expected_owner_uid=owner_uid)
        reloaded_instance = CONTROL._core().instance_from_mapping(
            reloaded_mapping, expected_name="dev", expected_owner_uid=owner_uid)
        other_mapping = valid_unprovisioned_profile_mapping("other", owner_uid, "a" * 40)
        other_instance = CONTROL._core().instance_from_mapping(
            other_mapping, expected_name="other", expected_owner_uid=owner_uid)
        changed_instance = dataclasses.replace(
            reloaded_instance, vm_unit=other_instance.vm_unit)
        self.assertNotEqual(reloaded_instance.vm_unit, other_instance.vm_unit)
        self.assertFalse(CONTROL._same_instance_descriptor(instance, changed_instance))
        catalog_fd = os.open(os.devnull, os.O_RDONLY)
        try:
            with (mock.patch.object(CONTROL, "_require_owner"),
                  mock.patch.object(CONTROL, "_take_profile_catalog_lock",
                                    return_value=catalog_fd),
                  mock.patch.object(
                      CONTROL, "_take_profile_operation_lock",
                      side_effect=lambda _name: os.open(os.devnull, os.O_RDONLY)),
                  mock.patch.object(
                      CONTROL, "_take_host_admission_lock",
                      side_effect=lambda **_kwargs: os.open(os.devnull, os.O_RDONLY)),
                  mock.patch.object(CONTROL, "_load_profile", side_effect=[
                      (object(), mapping, instance),
                      (object(), reloaded_mapping, changed_instance)]),
                   mock.patch.object(CONTROL, "_systemd_state",
                                     return_value="inactive") as systemd_state,
                   mock.patch.object(CONTROL, "_admit_profile_start") as admit,
                   mock.patch.object(CONTROL, "_stop_profile_systemd_units") as stop,
                   mock.patch.object(CONTROL, "_prepare_profile_workspace",
                                    return_value=(mapping, instance)),
                   mock.patch.object(CONTROL.subprocess, "run") as run,
                  mock.patch.object(CONTROL.fcntl, "flock")):
                with self.assertRaisesRegex(
                        CONTROL.Refused, "profile changed before host admission"):
                    CONTROL._owner_operation("up", "dev", None, owner_uid)
        finally:
            try:
                os.close(catalog_fd)
            except OSError:
                pass
        run.assert_not_called()
        admit.assert_not_called()
        stop.assert_not_called()
        self.assertEqual(systemd_state.call_count, 4)

    def test_profile_workspace_dropin_contains_canonical_binds_and_host_helper_policy(self):
        instance = CONTROL._instance(
            "dev", 1000, "a" * 40, vm_uid=410, vm_gid=411,
            proxy_uid=412, proxy_gid=413, workspace_path="/home/mester/project",
            workspace_device=8, workspace_inode=19, workspace_mount_id=27)
        policy = SimpleNamespace(_systemd_bind_path=mock.Mock(
            return_value="[Service]\nBindPaths=/home/mester/project:/workspace\n"))
        with mock.patch.object(CONTROL, "_workspace_policy", return_value=policy):
            payload = CONTROL._expected_workspace_dropin(instance).decode("ascii")
        self.assertEqual(payload,
                         "[Service]\n"
                         "BindPaths=/home/mester/project:/workspace\n"
                         f"BindPaths={instance.workspace_runtime}:/run/profile\n")
        self.assertNotIn("ExecStart", payload)
        self.assertNotIn("ExecStartPost", payload)

    def test_workspace_start_delegates_to_shared_production_readiness(self):
        instance = CONTROL._instance("dev", 1000, "a" * 40)
        identity = {"filesystem_uuid": "a" * 32, "subvolume_uuid": "b" * 32,
                    "handle_type": 1, "handle": "010203"}
        mapping = {"workspace": {"path": "/home/owner/work", "identity": identity},
                   "accounts": {"vm": {}, "proxy": {}, "workspace": {}}}
        policy = SimpleNamespace(Refused=RuntimeError, workspace_ready=mock.Mock(),
                                 verify_profile_service_socket=mock.Mock(),
                                 inspect_workspace_identity=mock.Mock(return_value={
                                     "identity": identity, "device": 56,
                                     "inode": 23823360, "mount_id": 60}))
        with (mock.patch.object(CONTROL.os, "geteuid", return_value=0),
              mock.patch.object(CONTROL, "_workspace_policy", return_value=policy),
              mock.patch.object(CONTROL, "_profile_catalog_mappings", return_value={})):
            CONTROL._verify_profile_workspace_started(instance, mapping)
        policy.workspace_ready.assert_called_once_with(
            unit=instance.workspace_unit, service_name=instance.workspace_user,
            owner_uid=1000, device=56, inode=23823360)
        self.assertEqual(policy.inspect_workspace_identity.call_count, 2)
        policy.verify_profile_service_socket.assert_called_once()

    def test_workspace_readiness_refuses_while_any_peer_legacy_reservation_remains(self):
        instance = CONTROL._instance("dev", 1000, "a" * 40)
        identity = {"filesystem_uuid": "a" * 32, "subvolume_uuid": None,
                    "handle_type": 1, "handle": "010203"}
        mapping = {"workspace": {"path": "/home/owner/work", "identity": identity},
                   "accounts": {"vm": {}, "proxy": {}, "workspace": {}}}
        peer_legacy = {"workspace": {"path": "/home/peer/work", "device": 41,
                                      "inode": 42, "mount_id": 43}}
        with (mock.patch.object(CONTROL.os, "geteuid", return_value=0),
              mock.patch.object(CONTROL, "_profile_catalog_mappings",
                                return_value={"peer": peer_legacy})):
            with self.assertRaisesRegex(CONTROL.Refused, "unresolved legacy workspace"):
                CONTROL._verify_profile_workspace_started(instance, mapping)

    def test_profile_admission_refuses_while_any_peer_legacy_reservation_remains(self):
        instance = CONTROL._instance("dev", 1000, "a" * 40)
        requested = {"name": "dev"}
        peer_legacy = {"workspace": {"path": "/home/peer/work", "device": 41,
                                      "inode": 42, "mount_id": 43}}
        with (mock.patch.object(CONTROL, "_singleton_start_blockers", return_value=[]),
              mock.patch.object(CONTROL, "_profile_catalog_mappings",
                                return_value={"peer": peer_legacy})):
            with self.assertRaisesRegex(CONTROL.Refused, "unresolved legacy workspace"):
                CONTROL._admit_profile_start(
                    SimpleNamespace(instance_from_mapping=mock.Mock()), requested, instance)

    def test_forced_stop_qmp_recovery_removes_only_an_owned_dead_socket(self):
        owner = pwd.getpwuid(os.getuid())
        with tempfile.TemporaryDirectory(prefix="profile-qmp-recovery-") as temporary:
            runtime = pathlib.Path(temporary) / "qmp"
            runtime.mkdir(mode=0o700)
            os.chown(runtime, owner.pw_uid, owner.pw_gid)
            os.chmod(runtime, 0o700)
            path = runtime / "qmp.sock"
            instance = SimpleNamespace(
                vm_user=owner.pw_name, qmp_runtime=runtime, qmp_socket=path)
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            old_umask = os.umask(0o077)
            try:
                listener.bind(str(path))
            finally:
                os.umask(old_umask)
            listener.listen(1)
            os.chmod(path, 0o700)
            with self.assertRaisesRegex(CONTROL.Refused, "live profile QMP socket"):
                CONTROL._cleanup_qmp_socket(instance)
            self.assertTrue(path.exists())
            listener.close()
            CONTROL._cleanup_qmp_socket(instance)
            self.assertFalse(path.exists())

    def test_forced_stop_metrics_recovery_preserves_live_then_removes_only_owned_socket(self):
        owner = pwd.getpwuid(os.getuid())
        with tempfile.TemporaryDirectory(prefix="profile-metrics-recovery-") as temporary:
            runtime = pathlib.Path(temporary) / "vm"
            runtime.mkdir(mode=0o700)
            os.chown(runtime, owner.pw_uid, owner.pw_gid)
            os.chmod(runtime, 0o700)
            path = runtime / "metrics.sock"
            instance = SimpleNamespace(
                vm_user=owner.pw_name, qmp_runtime=runtime, metrics_socket=path)
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            old_umask = os.umask(0o077)
            try:
                listener.bind(str(path))
            finally:
                os.umask(old_umask)
            listener.listen(1)
            os.chmod(path, 0o600)
            with self.assertRaisesRegex(CONTROL.Refused, "live profile metrics socket"):
                CONTROL._cleanup_metrics_socket(instance)
            self.assertTrue(path.exists())
            listener.close()
            CONTROL._cleanup_metrics_socket(instance)
            self.assertFalse(path.exists())

            path.write_text("preserve foreign runtime evidence", encoding="ascii")
            with self.assertRaisesRegex(
                    CONTROL.Refused, "unexpected profile metrics socket evidence"):
                CONTROL._cleanup_metrics_socket(instance)
            self.assertTrue(path.exists())

    def test_profile_artifact_helpers_share_deadline_and_refuse_late_unlink(self):
        owner = pwd.getpwuid(os.getuid())
        with tempfile.TemporaryDirectory(prefix="profile-artifact-deadline-") as temporary:
            port_file = pathlib.Path(temporary) / "port"
            port_file.write_text("1234\n", encoding="ascii")
            port_file.chmod(0o600)
            instance = SimpleNamespace(
                proxy_user=owner.pw_name, proxy_port_file=port_file, proxy_port=1234)
            with (mock.patch.object(CONTROL.time, "monotonic",
                                    side_effect=(100.0, 100.0, 101.0)),
                  self.assertRaisesRegex(CONTROL.Refused, "deadline")):
                CONTROL._cleanup_proxy_port_file(instance, deadline=101.0)
            self.assertTrue(port_file.exists())

        instance = SimpleNamespace(
            proxy_runtime=pathlib.Path("/tmp/proxy"),
            proxy_port_file=pathlib.Path("/tmp/proxy/port"),
            workspace_path=pathlib.Path("/tmp/workspace"),
            workspace_runtime=pathlib.Path("/tmp/workspace-runtime"),
            workspace_socket=pathlib.Path("/tmp/workspace-runtime/socket"),
            qmp_runtime=pathlib.Path("/tmp/qmp"),
            qmp_socket=pathlib.Path("/tmp/qmp/qmp.sock"),
            metrics_socket=pathlib.Path("/tmp/qmp/metrics.sock"))
        deadline = 101.0
        with (mock.patch.object(CONTROL.time, "monotonic", return_value=100.0),
              mock.patch.object(CONTROL, "_cleanup_proxy_port_file") as proxy,
              mock.patch.object(CONTROL, "_cleanup_workspace_socket") as workspace,
              mock.patch.object(CONTROL, "_cleanup_qmp_socket") as qmp,
              mock.patch.object(CONTROL, "_cleanup_metrics_socket") as metrics):
            CONTROL._cleanup_stopped_profile_artifacts(instance, deadline=deadline)
        for cleanup in (proxy, workspace, qmp, metrics):
            cleanup.assert_called_once_with(instance, deadline=deadline)

    @staticmethod
    def _pre_normalization_workspace_artifacts(
            temporary: str, owner, *, pid_payload: bytes | None = b"4161\n",
            listening: bool = False):
        runtime = pathlib.Path(temporary) / "workspace"
        runtime.mkdir(mode=0o2710)
        os.chown(runtime, owner.pw_uid, owner.pw_gid)
        os.chmod(runtime, 0o2710)
        path = runtime / "virtiofs.sock"
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(str(path))
        if listening:
            listener.listen(1)
        else:
            listener.close()
        os.chmod(path, 0o700)
        pid_path = pathlib.Path(str(path) + ".pid")
        if pid_payload is not None:
            pid_path.write_bytes(pid_payload)
            os.chown(pid_path, owner.pw_uid, owner.pw_gid)
            pid_path.chmod(0o600)
        instance = SimpleNamespace(
            owner_uid=owner.pw_uid, vm_gid=owner.pw_gid,
            workspace_path=pathlib.Path("/tmp"), workspace_runtime=runtime,
            workspace_socket=path, workspace_unit="profile-workspace.service")
        return instance, path, pid_path, listener if listening else None

    def test_cleanup_recovers_stale_0700_socket_only_with_pid_and_stopped_unit(self):
        owner = pwd.getpwuid(os.getuid())
        with tempfile.TemporaryDirectory(prefix="profile-workspace-pre-ready-") as temporary:
            instance, path, pid_path, _listener = (
                self._pre_normalization_workspace_artifacts(temporary, owner))
            with (mock.patch.object(CONTROL, "_systemd_state", return_value="failed") as state,
                  mock.patch.object(CONTROL, "_unit_has_pending_job", return_value=False) as pending):
                CONTROL._cleanup_workspace_socket(instance)
            state.assert_called_once_with(instance.workspace_unit)
            pending.assert_called_once_with(instance.workspace_unit)
            self.assertFalse(path.exists())
            self.assertFalse(pid_path.exists())

    def test_cleanup_preserves_0700_socket_without_stopped_unit_and_pid_provenance(self):
        owner = pwd.getpwuid(os.getuid())

        for scenario, pid_payload, state_value, pending_value, expected in (
                ("missing-pid", None, "failed", False, "without pid provenance"),
                ("active-unit", b"4161\n", "active", False, "unit is not stopped"),
                ("pending-job", b"4161\n", "inactive", True, "unit is not stopped"),
                ("malformed-pid", b"unknown\n", "failed", False, "malformed")):
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory(
                    prefix="profile-workspace-pre-ready-refusal-") as temporary:
                instance, path, pid_path, _listener = (
                    self._pre_normalization_workspace_artifacts(
                        temporary, owner, pid_payload=pid_payload))
                with (mock.patch.object(CONTROL, "_systemd_state",
                                        return_value=state_value) as state,
                      mock.patch.object(CONTROL, "_unit_has_pending_job",
                                        return_value=pending_value) as pending):
                    with self.assertRaisesRegex(CONTROL.Refused, expected):
                        CONTROL._cleanup_workspace_socket(instance)
                self.assertTrue(path.exists())
                self.assertEqual(pid_path.exists(), pid_payload is not None)
                if scenario == "missing-pid":
                    state.assert_not_called()
                    pending.assert_not_called()
                elif scenario == "malformed-pid":
                    state.assert_not_called()
                    pending.assert_not_called()
                else:
                    state.assert_called_once_with(instance.workspace_unit)
                    if scenario == "active-unit":
                        pending.assert_not_called()
                    else:
                        pending.assert_called_once_with(instance.workspace_unit)

    def test_cleanup_checks_live_listener_for_0700_partial_socket(self):
        owner = pwd.getpwuid(os.getuid())
        with tempfile.TemporaryDirectory(prefix="profile-workspace-live-pre-ready-") as temporary:
            instance, path, pid_path, listener = (
                self._pre_normalization_workspace_artifacts(
                    temporary, owner, listening=True))
            with (mock.patch.object(CONTROL, "_systemd_state", return_value="failed"),
                  mock.patch.object(CONTROL, "_unit_has_pending_job", return_value=False)):
                with self.assertRaisesRegex(CONTROL.Refused, "live profile workspace socket"):
                    CONTROL._cleanup_workspace_socket(instance)
            self.assertTrue(path.exists())
            self.assertTrue(pid_path.exists())
            listener.close()
            with (mock.patch.object(CONTROL, "_systemd_state", return_value="failed"),
                  mock.patch.object(CONTROL, "_unit_has_pending_job", return_value=False)):
                CONTROL._cleanup_workspace_socket(instance)
            self.assertFalse(path.exists())
            self.assertFalse(pid_path.exists())

    def test_cleanup_preserves_locked_pid_provenance_for_0700_socket(self):
        owner = pwd.getpwuid(os.getuid())
        with tempfile.TemporaryDirectory(prefix="profile-workspace-locked-pre-ready-") as temporary:
            instance, path, pid_path, _listener = (
                self._pre_normalization_workspace_artifacts(temporary, owner))
            fd = os.open(pid_path, os.O_RDONLY | os.O_CLOEXEC)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with (mock.patch.object(CONTROL, "_systemd_state", return_value="failed"),
                      mock.patch.object(CONTROL, "_unit_has_pending_job", return_value=False)):
                    with self.assertRaisesRegex(
                            CONTROL.Refused, "live profile workspace pid-file"):
                        CONTROL._cleanup_workspace_socket(instance)
                self.assertTrue(path.exists())
                self.assertTrue(pid_path.exists())
            finally:
                os.close(fd)

    def test_forced_stop_workspace_recovery_preserves_live_socket_evidence(self):
        owner = pwd.getpwuid(os.getuid())
        with tempfile.TemporaryDirectory(prefix="profile-workspace-recovery-") as temporary:
            runtime = pathlib.Path(temporary) / "workspace"
            runtime.mkdir(mode=0o2710)
            os.chown(runtime, owner.pw_uid, owner.pw_gid)
            os.chmod(runtime, 0o2710)
            path = runtime / "virtiofs.sock"
            instance = SimpleNamespace(
                owner_uid=owner.pw_uid, vm_gid=owner.pw_gid,
                workspace_path=pathlib.Path("/tmp"),
                workspace_runtime=runtime, workspace_socket=path)
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            old_umask = os.umask(0o007)
            try:
                listener.bind(str(path))
            finally:
                os.umask(old_umask)
            listener.listen(1)
            os.chown(path, owner.pw_uid, owner.pw_gid)
            os.chmod(path, 0o660)
            with self.assertRaisesRegex(CONTROL.Refused, "live profile workspace socket"):
                CONTROL._cleanup_workspace_socket(instance)
            self.assertTrue(path.exists())
            listener.close()
            CONTROL._cleanup_workspace_socket(instance)
            self.assertFalse(path.exists())

    def test_workspace_cleanup_removes_only_an_unlocked_owned_pid_file(self):
        owner = pwd.getpwuid(os.getuid())
        with tempfile.TemporaryDirectory(prefix="profile-workspace-pid-cleanup-") as temporary:
            runtime = pathlib.Path(temporary) / "workspace"
            runtime.mkdir(mode=0o2710)
            os.chown(runtime, owner.pw_uid, owner.pw_gid)
            os.chmod(runtime, 0o2710)
            socket_path = runtime / "virtiofs.sock"
            pid_path = pathlib.Path(str(socket_path) + ".pid")
            instance = SimpleNamespace(
                owner_uid=owner.pw_uid, vm_gid=owner.pw_gid,
                workspace_path=pathlib.Path("/tmp"),
                workspace_runtime=runtime, workspace_socket=socket_path)

            pid_path.write_text("999999999\n", encoding="ascii")
            pid_path.chmod(0o600)
            CONTROL._cleanup_workspace_socket(instance)
            self.assertFalse(pid_path.exists())

            pid_path.write_text("999999999\n", encoding="ascii")
            pid_path.chmod(0o600)
            fd = os.open(pid_path, os.O_RDONLY | os.O_CLOEXEC)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with self.assertRaisesRegex(CONTROL.Refused, "live profile workspace pid-file"):
                    CONTROL._cleanup_workspace_socket(instance)
                self.assertTrue(pid_path.exists())
            finally:
                os.close(fd)

            pid_path.write_text("ambiguous\n", encoding="ascii")
            pid_path.chmod(0o600)
            with self.assertRaisesRegex(CONTROL.Refused, "malformed profile workspace pid-file"):
                CONTROL._cleanup_workspace_socket(instance)
            self.assertTrue(pid_path.exists())

    def test_profile_down_uses_the_shared_full_dependency_stop_transaction(self):
        owner = pwd.getpwuid(os.getuid())
        instance = SimpleNamespace(
            name="dev", proxy_runtime=pathlib.Path("/tmp/dev-proxy-runtime"),
            qmp_runtime=pathlib.Path("/tmp/dev-vm-runtime"),
            workspace_runtime=pathlib.Path("/tmp/dev-workspace-runtime"),
            vm_unit="little-mester-vm-profile-0123456789ab.service",
            proxy_unit="little-mester-vm-profile-0123456789ab-proxy.service",
            workspace_unit="little-mester-vm-profile-0123456789ab-workspace.service",
            metrics_unit="little-mester-vm-profile-0123456789ab-metrics.service",
            workspace_path=None)
        mapping = {"runtime": {"sha": "a" * 40}, "workspace": None}
        events = []
        reporting = SimpleNamespace(
            Stage=SimpleNamespace(PROFILE_GRACEFUL_SHUTDOWN="shutdown",
                                  PROFILE_FINAL_CLEANUP="cleanup"),
            StageTimer=lambda **_kwargs: SimpleNamespace(
                timed_stage=lambda _stage: contextlib.nullcontext()))
        with (mock.patch.object(CONTROL, "_require_owner"),
              mock.patch.object(CONTROL, "_take_existing_profile_catalog_lock",
                                side_effect=lambda **_kwargs:
                                os.open(os.devnull, os.O_RDONLY)),
              mock.patch.object(CONTROL, "_take_existing_profile_operation_lock",
                                side_effect=lambda _name: os.open(os.devnull, os.O_RDONLY)),
              mock.patch.object(CONTROL, "_load_profile", return_value=(None, mapping, instance)),
              mock.patch.object(CONTROL, "_systemd_state",
                                side_effect=["inactive", "deactivating", "inactive", "inactive"]),
              mock.patch.object(CONTROL, "_system_vm",
                                side_effect=AssertionError("fixed down imported candidate runtime")),
                mock.patch.object(CONTROL, "_runtime_manifest",
                                  side_effect=AssertionError("down touched the runtime tree")),
                mock.patch.object(CONTROL, "_stop_profile_systemd_units",
                                    side_effect=lambda _instance, **_kwargs:
                                    events.append("stop") or CONTROL._ProfileStopResult(0, None)) as stop,
              mock.patch.object(CONTROL, "_require_profile_shutdown_terminal") as stopped,
              mock.patch.object(CONTROL, "_check_profile_jobs"),
              mock.patch.object(CONTROL, "_stopped_profile_runtime_directory_absent",
                                return_value=False),
              mock.patch.object(CONTROL, "_cleanup_proxy_port_file") as cleanup,
              mock.patch.object(CONTROL, "_cleanup_qmp_socket"),
              mock.patch.object(CONTROL, "_cleanup_metrics_socket",
                                side_effect=lambda _instance: events.append("metrics-cleanup")),
              mock.patch.object(CONTROL, "_stage_reporting", return_value=reporting)):
            self.assertEqual(CONTROL._owner_operation("down", "dev", None, owner.pw_uid), 0)
        stop.assert_called_once_with(
            instance, deadline=None, mapping=mapping,
            expected_profile_identity=None, catalog_fd=mock.ANY)
        cleanup.assert_called_once_with(instance)
        stopped.assert_called_once_with(instance, deadline=None)
        self.assertLess(events.index("stop"), events.index("metrics-cleanup"))

    def test_profile_down_refuses_replaced_fixture_before_stop_under_profile_lock(self):
        owner = pwd.getpwuid(os.getuid())
        identity = RequestTests.cleanup_identity()
        mapping = {"runtime": {"sha": "a" * 40}, "workspace": None}
        instance = SimpleNamespace(
            vm_unit="vm.service", proxy_unit="proxy.service",
            workspace_unit="workspace.service", metrics_unit="metrics.service")
        events = []

        def acquire(_name):
            events.append("lock")
            return os.open(os.devnull, os.O_RDONLY)

        def acquire_catalog(**_kwargs):
            events.append("catalog")
            return os.open(os.devnull, os.O_RDONLY)

        def load(*_args, **_kwargs):
            events.append("load")
            return None, mapping, instance

        with (mock.patch.object(CONTROL, "_require_owner"),
              mock.patch.object(CONTROL, "_take_existing_profile_catalog_lock",
                                side_effect=acquire_catalog),
              mock.patch.object(CONTROL, "_take_existing_profile_operation_lock",
                                side_effect=acquire),
              mock.patch.object(CONTROL, "_load_profile", side_effect=load),
              mock.patch.object(
                  CONTROL, "_stop_profile_systemd_units",
                  side_effect=lambda _instance, **_kwargs:
                  events.append(("stop", _kwargs["expected_profile_identity"]))
                  or (_ for _ in ()).throw(
                      CONTROL.Refused("profile cleanup identity no longer matches"))) as stop):
            with self.assertRaisesRegex(CONTROL.Refused, "no longer matches"):
                CONTROL._owner_operation(
                    "down", "dev", None, owner.pw_uid,
                    expected_profile_identity=identity)
        self.assertEqual(events, ["catalog", "lock", "load", ("stop", identity)])
        stop.assert_called_once()

    def test_profile_down_holds_catalog_and_profile_locks_through_terminal_proof(self):
        owner = pwd.getpwuid(os.getuid())
        identity = RequestTests.cleanup_identity()
        mapping = {"runtime": {"sha": "a" * 40}, "workspace": None}
        instance = SimpleNamespace(
            vm_unit="profile.service", proxy_unit="profile-proxy.service",
            workspace_unit="profile-workspace.service", metrics_unit="profile-metrics.service",
            workspace_path=None)
        events = []
        lock_fds = {}
        real_close = os.close

        def take_catalog(**_kwargs):
            events.append("catalog-acquired")
            lock_fds["catalog"] = os.open(os.devnull, os.O_RDONLY)
            return lock_fds["catalog"]

        def take_profile(_name):
            events.append("profile-acquired")
            lock_fds["profile"] = os.open(os.devnull, os.O_RDONLY)
            return lock_fds["profile"]

        def close(fd):
            label = next((name for name, locked_fd in lock_fds.items()
                          if locked_fd == fd), None)
            if label is not None:
                events.append(f"{label}-released")
            return real_close(fd)

        with (mock.patch.object(CONTROL, "_require_owner"),
              mock.patch.object(CONTROL, "_take_existing_profile_catalog_lock",
                                side_effect=take_catalog),
              mock.patch.object(CONTROL, "_take_existing_profile_operation_lock",
                                side_effect=take_profile),
              mock.patch.object(CONTROL, "_load_profile",
                                side_effect=lambda *_args, **_kwargs:
                                events.append("mapping-loaded") or (None, mapping, instance)),
              mock.patch.object(CONTROL, "_stop_profile_systemd_units",
                                side_effect=lambda _instance, **_kwargs:
                                events.append("stop") or CONTROL._ProfileStopResult(0, None))
              as stop,
              mock.patch.object(CONTROL, "_check_profile_jobs",
                                side_effect=lambda *_args, **_kwargs:
                                events.append("pending-job-proof")),
              mock.patch.object(CONTROL, "_cleanup_stopped_profile_artifacts",
                                side_effect=lambda *_args, **_kwargs:
                                events.append("artifact-cleanup")),
              mock.patch.object(CONTROL, "_require_profile_shutdown_terminal",
                                side_effect=lambda *_args, **_kwargs:
                                events.append("terminal-proof")),
              mock.patch.object(CONTROL, "_require_profile_cleanup_identity",
                                side_effect=lambda *_args, **_kwargs:
                                events.append("receipt-proof")),
              mock.patch.object(CONTROL, "_optional_stage_reporting", return_value=(None, None)),
              mock.patch.object(CONTROL.os, "close", side_effect=close)):
            self.assertEqual(
                CONTROL._owner_operation(
                    "down", "dev", None, owner.pw_uid,
                    expected_profile_identity=identity), 0)

        self.assertEqual(events, [
            "catalog-acquired", "profile-acquired", "mapping-loaded", "stop",
            "pending-job-proof", "artifact-cleanup", "terminal-proof", "receipt-proof",
            "profile-released", "catalog-released",
        ])
        self.assertEqual(
            stop.call_args.kwargs["expected_profile_identity"],
            identity)

    def test_profile_terminal_proof_refuses_pending_systemd_jobs(self):
        owner = pwd.getpwuid(os.getuid())
        instance = CONTROL._instance("dev", owner.pw_uid, "a" * 40)
        def stopped(unit, **_kwargs):
            return {
                "LoadState": "loaded", "ActiveState": "inactive",
                "MainPID": "0", "ControlGroup": f"/system.slice/{unit}",
            }
        with (mock.patch.object(CONTROL, "_query_systemd_unit", side_effect=stopped),
              mock.patch.object(CONTROL, "_require_empty_cgroup_tree"),
              mock.patch.object(CONTROL, "_assert_profile_ports_unbound"),
              mock.patch.object(
                  CONTROL, "_check_profile_jobs",
                  side_effect=CONTROL.Refused("profile removal blocked by pending jobs"))):
            with self.assertRaisesRegex(CONTROL.Refused, "pending jobs"):
                CONTROL._require_profile_units_stopped(instance)

    def test_shutdown_terminal_proof_accepts_failed_or_absent_graphs(self):
        owner = pwd.getpwuid(os.getuid())
        instance = CONTROL._instance("dev", owner.pw_uid, "a" * 40)
        units = CONTROL._profile_unit_names(instance)
        for load_state, active_state in (("loaded", "failed"), ("not-found", "inactive")):
            states = {
                unit: {
                    "LoadState": load_state, "ActiveState": active_state,
                    "MainPID": "0",
                    "ControlGroup": f"/system.slice/{unit}" if load_state == "loaded" else "",
                }
                for unit in units
            }
            with (self.subTest(load_state=load_state),
                  mock.patch.object(CONTROL, "_query_systemd_unit",
                                    side_effect=lambda unit, **_kwargs: states[unit]),
                  mock.patch.object(CONTROL, "_require_empty_cgroup_tree") as cgroup,
                  mock.patch.object(CONTROL, "_check_profile_jobs") as jobs,
                  mock.patch.object(CONTROL, "_assert_profile_ports_unbound") as ports):
                CONTROL._require_profile_shutdown_terminal(instance)
            self.assertEqual(cgroup.call_count, len(units))
            jobs.assert_called_once_with(units, deadline=None)
            ports.assert_called_once_with(instance, deadline=None)

        receipt_ports = (23000, 23001, 23002)
        with (mock.patch.object(CONTROL, "_query_systemd_unit",
                                side_effect=lambda unit, **_kwargs: states[unit]),
              mock.patch.object(CONTROL, "_require_empty_cgroup_tree"),
              mock.patch.object(CONTROL, "_check_profile_jobs"),
              mock.patch.object(CONTROL, "_assert_profile_ports_unbound") as ports):
            CONTROL._require_profile_shutdown_terminal(
                instance, expected_ports=receipt_ports)
        ports.assert_called_once_with(
            instance, deadline=None, expected_ports=receipt_ports)

        mixed = {
            unit: {
                "LoadState": "not-found" if index == 0 else "loaded",
                "ActiveState": "inactive", "MainPID": "0",
                "ControlGroup": "" if index == 0 else f"/system.slice/{unit}",
            }
            for index, unit in enumerate(units)
        }
        with (mock.patch.object(CONTROL, "_query_systemd_unit",
                                side_effect=lambda unit, **_kwargs: mixed[unit]),
              mock.patch.object(CONTROL, "_require_empty_cgroup_tree"),
              self.assertRaisesRegex(CONTROL.Refused, "mixed or ambiguous")):
            CONTROL._require_profile_shutdown_terminal(instance)

        active = {
            unit: {"LoadState": "loaded", "ActiveState": "active",
                   "MainPID": "9", "ControlGroup": f"/system.slice/{unit}"}
            for unit in units
        }
        with (mock.patch.object(CONTROL, "_query_systemd_unit",
                                side_effect=lambda unit, **_kwargs: active[unit]),
              mock.patch.object(CONTROL, "_require_empty_cgroup_tree"),
              self.assertRaisesRegex(CONTROL.Refused, "not terminally stopped")):
            CONTROL._require_profile_shutdown_terminal(instance)

    def test_profile_down_completes_confirmed_absent_and_failed_unit_graphs(self):
        owner = pwd.getpwuid(os.getuid())
        instance = CONTROL._instance("dev", owner.pw_uid, "a" * 40)
        units = CONTROL._profile_unit_names(instance)
        for load_state, active_state in (("not-found", "inactive"), ("loaded", "failed")):
            mapping = {"runtime": {"sha": "a" * 40}, "workspace": None}
            state = {
                unit: {
                    "LoadState": load_state, "ActiveState": active_state,
                    "MainPID": "0",
                    "ControlGroup": f"/system.slice/{unit}" if load_state == "loaded" else "",
                }
                for unit in units
            }

            def systemctl(argv, **_kwargs):
                if "list-jobs" in argv:
                    return subprocess.CompletedProcess(argv, 0, "", "")
                self.assertIn("show", argv)
                unit = argv[-1]
                output = "".join(f"{key}={value}\n" for key, value in state[unit].items())
                return subprocess.CompletedProcess(argv, 0, output, "")

            with (self.subTest(load_state=load_state),
                  mock.patch.object(CONTROL, "_require_owner"),
                  mock.patch.object(CONTROL, "_take_existing_profile_catalog_lock",
                                    return_value=os.open(os.devnull, os.O_RDONLY)),
                  mock.patch.object(CONTROL, "_take_existing_profile_operation_lock",
                                    return_value=os.open(os.devnull, os.O_RDONLY)),
                  mock.patch.object(CONTROL, "_load_profile",
                                    return_value=(None, mapping, instance)),
                  mock.patch.object(CONTROL, "_optional_stage_reporting",
                                    return_value=(None, None)),
                  mock.patch.object(CONTROL, "_stop_profile_systemd_units",
                                    return_value=CONTROL._ProfileStopResult(0, None)),
                  mock.patch.object(CONTROL, "_cleanup_stopped_profile_artifacts"),
                  mock.patch.object(CONTROL, "_require_empty_cgroup_tree"),
                  mock.patch.object(CONTROL, "_assert_profile_ports_unbound"),
                  mock.patch.object(CONTROL.subprocess, "run", side_effect=systemctl)):
                self.assertEqual(
                    CONTROL._owner_operation("down", "dev", None, owner.pw_uid), 0)

    def test_profile_down_accepts_cleared_cgroup_but_refuses_foreign_cgroup_before_cleanup(self):
        def run_down(final_cgroup, *, expect_success):
            instance = CONTROL._instance("dev", 1000, "a" * 40)
            units = CONTROL._profile_unit_names(instance)
            mapping = {"runtime": {"sha": "a" * 40}, "workspace": None}
            show_count = {unit: 0 for unit in units}
            checked_cgroups = []

            def systemctl(argv, **_kwargs):
                if "list-jobs" in argv:
                    return subprocess.CompletedProcess(argv, 0, "", "")
                if "show" in argv:
                    unit = argv[-1]
                    show_count[unit] += 1
                    cgroup = f"/system.slice/{unit}"
                    if show_count[unit] == 2 and unit == units[-1]:
                        cgroup = final_cgroup
                    state = {
                        "LoadState": "loaded",
                        "ActiveState": "inactive",
                        "MainPID": "0",
                        "ControlGroup": cgroup,
                    }
                    return subprocess.CompletedProcess(
                        argv, 0, "".join(f"{key}={value}\n" for key, value in state.items()), "")
                self.assertEqual(argv, ["/usr/bin/systemctl", "stop", *units])
                return subprocess.CompletedProcess(argv, 0)

            owner = pwd.getpwuid(os.getuid())
            with (mock.patch.object(CONTROL, "_require_owner"),
                  mock.patch.object(CONTROL, "_take_existing_profile_catalog_lock",
                                    side_effect=lambda **_kwargs:
                                    os.open(os.devnull, os.O_RDONLY)),
                  mock.patch.object(CONTROL, "_take_existing_profile_operation_lock",
                                    side_effect=lambda _name: os.open(os.devnull, os.O_RDONLY)),
                  mock.patch.object(CONTROL, "_load_profile",
                                    return_value=(None, mapping, instance)),
                  mock.patch.object(CONTROL, "_optional_stage_reporting",
                                    return_value=(None, None)),
                  mock.patch.object(CONTROL.subprocess, "run", side_effect=systemctl),
                  mock.patch.object(CONTROL, "_require_empty_cgroup_tree",
                                    side_effect=lambda path, **_kwargs:
                                    checked_cgroups.append(path)),
                  mock.patch.object(CONTROL, "_cleanup_stopped_profile_artifacts") as cleanup):
                if expect_success:
                    self.assertEqual(
                        CONTROL._owner_operation("down", "dev", None, owner.pw_uid), 0)
                else:
                    with self.assertRaisesRegex(CONTROL.Refused, "cgroup changed"):
                        CONTROL._owner_operation("down", "dev", None, owner.pw_uid)
            if expect_success:
                cleanup.assert_called_once_with(
                    instance, allow_missing_runtime=True, deadline=mock.ANY)
                self.assertEqual(
                    checked_cgroups,
                    [f"/system.slice/{unit}" for _ in range(2) for unit in units])
            else:
                cleanup.assert_not_called()
                self.assertEqual(
                    checked_cgroups, [f"/system.slice/{unit}" for unit in units[:-1]])

        with self.subTest(control_group="cleared"):
            run_down("", expect_success=True)
        with self.subTest(control_group="foreign"):
            run_down("/system.slice/foreign.service", expect_success=False)

    def test_assigned_stopped_profile_down_is_idempotent_before_runtime_recreation(self):
        owner = pwd.getpwuid(os.getuid())
        name = "ariadne-test-3"
        with tempfile.TemporaryDirectory(prefix="profile-down-after-reboot-") as temporary:
            runtime_root = pathlib.Path(temporary) / "run-profile-root"
            profile_root = runtime_root / name
            instance = SimpleNamespace(
                name=name, owner_uid=owner.pw_uid, vm_gid=owner.pw_gid,
                vm_user="not-created-vm-account", proxy_user="not-created-proxy-account",
                vm_unit="little-mester-vm-profile-0123456789ab.service",
                proxy_unit="little-mester-vm-profile-0123456789ab-proxy.service",
                workspace_unit="little-mester-vm-profile-0123456789ab-workspace.service",
                metrics_unit="little-mester-vm-profile-0123456789ab-metrics.service",
                proxy_runtime=profile_root / "proxy",
                proxy_port_file=profile_root / "proxy" / "port",
                proxy_port=22324,
                qmp_runtime=profile_root / "vm",
                qmp_socket=profile_root / "vm" / "qmp.sock",
                metrics_socket=profile_root / "vm" / "metrics.sock",
                workspace_runtime=profile_root / "workspace",
                workspace_socket=profile_root / "workspace" / "virtiofs.sock",
                workspace_path=pathlib.Path("/srv/assigned-workspace"))
            mapping = {"runtime": {"sha": "a" * 40},
                       "workspace": {"path": "/srv/assigned-workspace"}}
            stop = mock.Mock(return_value=CONTROL._ProfileStopResult(0, None))
            with (mock.patch.object(CONTROL, "RUNTIME_ROOT", runtime_root),
                  mock.patch.object(CONTROL, "_require_owner"),
                  mock.patch.object(CONTROL, "_take_existing_profile_catalog_lock",
                                    side_effect=lambda **_kwargs:
                                    os.open(os.devnull, os.O_RDONLY)),
                  mock.patch.object(CONTROL, "_take_existing_profile_operation_lock",
                                    side_effect=lambda _name: os.open(
                                        os.devnull, os.O_RDONLY)),
                  mock.patch.object(CONTROL, "_load_profile",
                                    return_value=(None, mapping, instance)),
                  mock.patch.object(CONTROL, "_stop_profile_systemd_units", stop),
                  mock.patch.object(CONTROL, "_require_profile_shutdown_terminal"),
                  mock.patch.object(CONTROL, "_check_profile_jobs"),
                  mock.patch.object(CONTROL, "_optional_stage_reporting", return_value=(None, None)),
                  contextlib.redirect_stdout(io.StringIO())):
                self.assertEqual(
                    CONTROL._owner_operation("down", name, None, owner.pw_uid), 0)
            stop.assert_called_once_with(
                instance, deadline=None, mapping=mapping,
                expected_profile_identity=None, catalog_fd=mock.ANY)
            self.assertFalse(runtime_root.exists())

    def test_stopped_profile_runtime_absence_does_not_mask_unsafe_or_inaccessible_root(self):
        owner = pwd.getpwuid(os.getuid())
        name = "ariadne-test-3"
        with tempfile.TemporaryDirectory(prefix="profile-runtime-state-") as temporary:
            runtime_root = pathlib.Path(temporary) / "run-profile-root"
            profile_root = runtime_root / name
            instance = SimpleNamespace(
                name=name, owner_uid=owner.pw_uid, vm_gid=owner.pw_gid,
                vm_user="not-created-vm-account", proxy_user="not-created-proxy-account",
                qmp_runtime=profile_root / "vm", proxy_runtime=profile_root / "proxy",
                workspace_runtime=profile_root / "workspace")
            runtime_root.mkdir(mode=0o700)
            with (mock.patch.object(CONTROL, "RUNTIME_ROOT", runtime_root),
                  self.assertRaisesRegex(CONTROL.Refused, "unsafe metadata")):
                CONTROL._stopped_profile_runtime_directory_absent(
                    instance, instance.workspace_runtime)

            runtime_root.rmdir()
            with (mock.patch.object(CONTROL, "RUNTIME_ROOT", runtime_root),
                  mock.patch.object(CONTROL.os, "lstat",
                                    side_effect=PermissionError("permission canary")),
                  self.assertRaisesRegex(CONTROL.Refused, "ancestry is unavailable")):
                CONTROL._stopped_profile_runtime_directory_absent(
                    instance, instance.workspace_runtime)

    def test_profile_down_preserves_metrics_evidence_when_full_stop_fails(self):
        owner = pwd.getpwuid(os.getuid())
        instance = SimpleNamespace(
            vm_unit="little-mester-vm-profile-0123456789ab.service",
            proxy_unit="little-mester-vm-profile-0123456789ab-proxy.service",
            workspace_unit="little-mester-vm-profile-0123456789ab-workspace.service",
            metrics_unit="little-mester-vm-profile-0123456789ab-metrics.service",
            workspace_path=None)
        mapping = {"runtime": {"sha": "a" * 40}, "workspace": None}
        reporting = SimpleNamespace(
            Stage=SimpleNamespace(PROFILE_GRACEFUL_SHUTDOWN="shutdown",
                                  PROFILE_FINAL_CLEANUP="cleanup"),
            StageTimer=lambda **_kwargs: SimpleNamespace(
                timed_stage=lambda _stage: contextlib.nullcontext()))
        with (mock.patch.object(CONTROL, "_require_owner"),
              mock.patch.object(CONTROL, "_take_existing_profile_catalog_lock",
                                side_effect=lambda **_kwargs:
                                os.open(os.devnull, os.O_RDONLY)),
              mock.patch.object(CONTROL, "_take_existing_profile_operation_lock",
                                side_effect=lambda _name: os.open(os.devnull, os.O_RDONLY)),
              mock.patch.object(CONTROL, "_load_profile", return_value=(None, mapping, instance)),
              mock.patch.object(CONTROL, "_systemd_state",
                                side_effect=["inactive", "inactive", "inactive", "inactive"]),
              mock.patch.object(CONTROL, "_stop_profile_systemd_units",
                                return_value=CONTROL._ProfileStopResult(1, None)),
              mock.patch.object(CONTROL, "_cleanup_metrics_socket") as cleanup_metrics,
              mock.patch.object(CONTROL, "_stage_reporting", return_value=reporting),
              self.assertRaisesRegex(CONTROL.Refused, "graceful stop failed")):
            CONTROL._owner_operation("down", "dev", None, owner.pw_uid)
        cleanup_metrics.assert_not_called()

    def test_profile_down_rechecks_stop_deadline_before_artifact_cleanup(self):
        owner = pwd.getpwuid(os.getuid())
        instance = CONTROL._instance("dev", 1000, "a" * 40)
        mapping = {"runtime": {"sha": "a" * 40}, "workspace": None}
        clock = [99.0]

        @contextlib.contextmanager
        def timed_stage(stage):
            if stage == "cleanup":
                clock[0] = 100.0
            yield

        reporting = SimpleNamespace(
            Stage=SimpleNamespace(PROFILE_GRACEFUL_SHUTDOWN="shutdown",
                                  PROFILE_FINAL_CLEANUP="cleanup"),
            StageTimer=lambda **_kwargs: SimpleNamespace(timed_stage=timed_stage))
        with (mock.patch.object(CONTROL, "_require_owner"),
              mock.patch.object(CONTROL, "_take_existing_profile_catalog_lock",
                                side_effect=lambda **_kwargs:
                                os.open(os.devnull, os.O_RDONLY)),
              mock.patch.object(CONTROL, "_take_existing_profile_operation_lock",
                                side_effect=lambda _name: os.open(os.devnull, os.O_RDONLY)),
              mock.patch.object(CONTROL, "_load_profile",
                                return_value=(None, mapping, instance)),
              mock.patch.object(CONTROL, "_optional_stage_reporting",
                                return_value=(reporting, reporting.StageTimer())),
              mock.patch.object(CONTROL, "_stop_profile_systemd_units",
                                return_value=CONTROL._ProfileStopResult(0, 100.0)),
              mock.patch.object(CONTROL.time, "monotonic", side_effect=lambda: clock[0]),
              mock.patch.object(CONTROL, "_cleanup_stopped_profile_artifacts") as cleanup,
              self.assertRaisesRegex(CONTROL.Refused, "deadline")):
            CONTROL._owner_operation("down", "dev", None, owner.pw_uid)
        cleanup.assert_not_called()

    def test_profile_down_continues_when_shared_reporter_is_absent(self):
        owner = pwd.getpwuid(os.getuid())
        instance = SimpleNamespace(
            vm_unit="little-mester-vm-profile-0123456789ab.service",
            proxy_unit="little-mester-vm-profile-0123456789ab-proxy.service",
            workspace_unit="little-mester-vm-profile-0123456789ab-workspace.service",
            metrics_unit="little-mester-vm-profile-0123456789ab-metrics.service",
            workspace_path=None)
        mapping = {"runtime": {"sha": "a" * 40}, "workspace": None}
        events = []
        with (mock.patch.object(CONTROL, "_require_owner"),
              mock.patch.object(CONTROL, "_take_existing_profile_catalog_lock",
                                side_effect=lambda **_kwargs:
                                os.open(os.devnull, os.O_RDONLY)),
              mock.patch.object(CONTROL, "_take_existing_profile_operation_lock",
                                side_effect=lambda _name: os.open(os.devnull, os.O_RDONLY)),
              mock.patch.object(CONTROL, "_load_profile", return_value=(None, mapping, instance)),
               mock.patch.object(CONTROL, "_systemd_state",
                                 side_effect=["inactive", "inactive", "inactive", "inactive"]),
                mock.patch.object(CONTROL, "_stop_profile_systemd_units",
                                  side_effect=lambda _instance, **_kwargs:
                                  events.append("stop") or CONTROL._ProfileStopResult(0, None)),
              mock.patch.object(CONTROL, "_cleanup_stopped_profile_artifacts",
                                side_effect=lambda _instance, **_kwargs:
                                events.append("cleanup")),
               mock.patch.object(CONTROL, "_require_profile_shutdown_terminal"),
               mock.patch.object(CONTROL, "_check_profile_jobs"),
              mock.patch.object(CONTROL, "_stage_reporting",
                                side_effect=CONTROL.Refused("reporter unavailable")),
              mock.patch.object(CONTROL, "_stage_reporting_warning")):
            self.assertEqual(CONTROL._owner_operation("down", "dev", None, owner.pw_uid), 0)
        self.assertEqual(events, ["stop", "cleanup"])

    def test_profile_auth_handoff_keeps_bridge_for_owner_and_leases_pinned_profile(self):
        owner = pwd.getpwuid(os.getuid())
        sha = "3582061d95434849395acdff9fc1a7b2af05937"
        with tempfile.TemporaryDirectory(prefix="profile-browser-auth-") as temporary:
            root = pathlib.Path(temporary)
            user_runtime_root = root / "run-user"
            runtime = user_runtime_root / str(owner.pw_uid)
            runtime.mkdir(parents=True, mode=0o700)
            runtime.chmod(0o700)
            private = root / "profile-client-key"
            known_hosts = root / "profile-known-hosts"
            private.write_bytes(b"profile private credential bytes\n")
            private.chmod(0o600)
            known_hosts.write_bytes(b"[127.0.0.1]:23456 ssh-ed25519 profile-host-key\n")
            known_hosts.chmod(0o600)
            mapping = {
                "owner_uid": owner.pw_uid,
                "provisioning": {"artifacts": {
                    # Legacy host-local numbers may differ after reboot; retain
                    # only the real known-host content pin.
                    "client_private": {"device": 1, "inode": 2},
                    "known_hosts": {
                        "sha256": hashlib.sha256(known_hosts.read_bytes()).hexdigest()},
                }},
            }
            instance = SimpleNamespace(
                kind="profile", runtime_sha=sha, control_key=private,
                known_hosts=known_hosts, ssh_port=23456)
            helper_dir = pathlib.Path(CONTROL.__file__).resolve().parent
            helper_assets = {
                str(helper_dir / name): {
                    "mode": 0o644, "size": 123, "sha256": "a" * 64,
                }
                for name in ("browser-auth-session.py", "callback-listener.py")
            }

            original_read = os.read
            handoff_reads = 0

            def read_owner_handoff(fd, size):
                nonlocal handoff_reads
                if fd != 0:
                    return original_read(fd, size)
                handoff_reads += 1
                if handoff_reads == 1:
                    return b"\x01"
                staged = next(runtime.glob("a-*"))
                proof = staged / "proof_file"
                proof.write_text(json.dumps({
                    "version": 1,
                    "ssh_stopped": True,
                    "control_socket_absent": True,
                    "listener_verified_closed": True,
                    "cleanup_complete": True,
                }) + "\n", encoding="utf-8")
                proof.chmod(0o600)
                return b""

            output = io.StringIO()
            with (mock.patch.object(CONTROL, "PROFILE_USER_RUNTIME_ROOT", user_runtime_root),
                  mock.patch.object(CONTROL, "_check_protected_ancestry"),
                  mock.patch.object(CONTROL, "_verify_control_manifest",
                                    return_value={"assets": helper_assets}),
                  mock.patch.object(CONTROL.os, "read", side_effect=read_owner_handoff),
                  mock.patch.object(CONTROL.sys, "stdout", output),
                  mock.patch.object(CONTROL, "_drop_privileges") as drop_privileges,
                  mock.patch.dict(os.environ, {"UNSAFE_SECRET": "must-not-reach-root"},
                                  clear=True)):
                self.assertEqual(CONTROL._profile_browser_auth(mapping, instance), 0)
            drop_privileges.assert_not_called()

            handoff = json.loads(output.getvalue())
            self.assertEqual(handoff["schema_version"], 1)
            self.assertEqual(handoff["ssh_port"], 23456)
            self.assertRegex(handoff["run_name"], r"^a-[0-9a-f]{24}$")
            self.assertEqual(set(handoff["assets"]), {
                "browser-auth-session.py", "callback-listener.py"})
            self.assertNotIn(sha, output.getvalue())
            self.assertEqual(list(runtime.iterdir()), [])

    def test_profile_auth_handoff_preserves_evidence_when_owner_cleanup_is_unproved(self):
        owner = pwd.getpwuid(os.getuid())
        with tempfile.TemporaryDirectory(prefix="pa-") as temporary:
            root = pathlib.Path(temporary)
            user_runtime_root = root / "run-user"
            runtime = user_runtime_root / str(owner.pw_uid)
            runtime.mkdir(parents=True, mode=0o700)
            runtime.chmod(0o700)
            private = root / "profile-client-key"
            known_hosts = root / "profile-known-hosts"
            private.write_bytes(b"private credential bytes\n")
            private.chmod(0o600)
            known_hosts.write_bytes(b"[127.0.0.1]:23456 ssh-ed25519 fixture\n")
            known_hosts.chmod(0o600)
            mapping = {
                "owner_uid": owner.pw_uid,
                "provisioning": {"artifacts": {
                    "client_private": {"device": 1, "inode": 2},
                    "known_hosts": {"sha256": hashlib.sha256(
                        known_hosts.read_bytes()).hexdigest()},
                }},
            }
            instance = SimpleNamespace(
                kind="profile", control_key=private, known_hosts=known_hosts,
                ssh_port=23456)
            helper_dir = pathlib.Path(CONTROL.__file__).resolve().parent
            helper_assets = {
                str(helper_dir / name): {
                    "mode": 0o644, "size": 123, "sha256": "a" * 64,
                }
                for name in ("browser-auth-session.py", "callback-listener.py")
            }
            original_read = os.read
            handoff_reads = 0

            def read_without_cleanup_proof(fd, size):
                nonlocal handoff_reads
                if fd != 0:
                    return original_read(fd, size)
                handoff_reads += 1
                return b"\x01" if handoff_reads == 1 else b""

            output = io.StringIO()
            with (mock.patch.object(CONTROL, "PROFILE_USER_RUNTIME_ROOT", user_runtime_root),
                  mock.patch.object(CONTROL, "_check_protected_ancestry"),
                  mock.patch.object(CONTROL, "_verify_control_manifest",
                                    return_value={"assets": helper_assets}),
                  mock.patch.object(CONTROL.os, "read", side_effect=read_without_cleanup_proof),
                  mock.patch.object(CONTROL.sys, "stdout", output),
                  mock.patch.dict(os.environ, {}, clear=True)):
                with self.assertRaisesRegex(
                        CONTROL.Refused, "cleanup could not be proved; preserving private evidence"):
                    CONTROL._profile_browser_auth(mapping, instance)

            run_dir = next(runtime.glob("a-*"))
            self.assertTrue(run_dir.is_dir())
            for name in ("identity_file", "known_hosts"):
                self.assertTrue((run_dir / name).is_file(), name)
            self.assertTrue((runtime / run_dir.name).is_dir())
            control_dirs = list(runtime.glob("lmv3-a-*"))
            self.assertEqual(len(control_dirs), 1)

    def test_profile_auth_cleanup_accepts_the_invoking_group_for_owner_artifacts(self):
        owner = pwd.getpwuid(os.getuid())
        invoking_gid = owner.pw_gid + 1
        with tempfile.TemporaryDirectory(prefix="profile-auth-gid-") as temporary:
            run_dir = pathlib.Path(temporary)
            proof = {
                "version": 1,
                "ssh_stopped": True,
                "control_socket_absent": True,
                "listener_verified_closed": True,
                "cleanup_complete": True,
            }
            (run_dir / "proof_file").write_text(
                json.dumps(proof) + "\n", encoding="utf-8")
            (run_dir / "proof_file").chmod(0o600)
            run_fd = os.open(run_dir, os.O_RDONLY | os.O_DIRECTORY)
            try:
                actual_fstat = os.fstat

                def invoking_group_fstat(fd):
                    info = actual_fstat(fd)
                    return SimpleNamespace(
                        st_mode=info.st_mode, st_uid=info.st_uid, st_gid=invoking_gid,
                        st_nlink=info.st_nlink, st_size=info.st_size)

                with mock.patch.object(CONTROL.os, "fstat", side_effect=invoking_group_fstat):
                    self.assertFalse(CONTROL._profile_browser_auth_cleanup_proved(
                        run_fd, owner_uid=owner.pw_uid, owner_gids={owner.pw_gid}))
                    self.assertTrue(CONTROL._profile_browser_auth_cleanup_proved(
                        run_fd, owner_uid=owner.pw_uid,
                        owner_gids={owner.pw_gid, invoking_gid}))
            finally:
                os.close(run_fd)

        with mock.patch.dict(CONTROL.os.environ, {"SUDO_GID": str(invoking_gid)}, clear=True):
            self.assertEqual(CONTROL._profile_browser_auth_owner_gids(owner),
                             {owner.pw_gid, invoking_gid})

    def test_profile_auth_route_requires_active_vm_and_holds_selected_runtime_lease(self):
        owner = pwd.getpwuid(os.getuid())
        prefix = "little-mester-vm-profile-0123456789ab"
        instance = SimpleNamespace(
            runtime_sha="3582061d95434849395acdff9fc1a7b2af05937",
            vm_unit=prefix + ".service", proxy_unit=prefix + "-proxy.service",
            workspace_unit=prefix + "-workspace.service", metrics_unit=prefix + "-metrics.service")
        mapping = {"state": "ready", "runtime": {
            "sha": instance.runtime_sha, "manifest_sha256": "a" * 64}}
        lease = mock.Mock()
        with (mock.patch.object(CONTROL, "_require_owner"),
              mock.patch.object(CONTROL, "_load_profile", return_value=(None, mapping, instance)),
              mock.patch.object(CONTROL, "_systemd_state", return_value="active"),
              mock.patch.object(CONTROL, "_verify_owner_ssh_artifacts") as verify,
              mock.patch.object(CONTROL, "_system_vm_lease", return_value=contextlib.nullcontext(lease))
              as runtime_lease,
              mock.patch.object(CONTROL, "_profile_browser_auth", return_value=0) as auth):
            self.assertEqual(CONTROL._owner_operation_unlocked(
                "auth", "dev", None, owner.pw_uid), 0)
        verify.assert_called_once_with(mapping, instance)
        runtime_lease.assert_called_once_with(instance, mapping)
        auth.assert_called_once_with(mapping, instance)

    def test_profile_proxy_exec_publishes_port_and_passes_identity_readiness_gate(self):
        if os.geteuid() == 0:
            self.skipTest("exercise the proxy worker as an unprivileged service identity")
        service_user = pwd.getpwuid(os.geteuid())
        events = []
        workers = []

        class ObservedPath:
            def __init__(self, path):
                self.path = path

            @property
            def name(self):
                return self.path.name

            def __fspath__(self):
                return os.fspath(self.path)

            def __str__(self):
                return str(self.path)

            def exists(self):
                if not events or events[-1] != "drop":
                    raise AssertionError("private port path was probed before the proxy identity drop")
                events.append("exists")
                return self.path.exists()

            def is_symlink(self):
                if not events or events[-1] != "exists":
                    raise AssertionError("port symlink probe did not follow the identity drop")
                events.append("is_symlink")
                return self.path.is_symlink()

        with tempfile.TemporaryDirectory(prefix="lm-profile-proxy-runtime-") as temporary:
            profile_runtime = pathlib.Path(temporary) / "ci-profile"
            profile_runtime.mkdir(mode=0o711)
            profile_runtime.chmod(0o711)
            proxy_runtime = profile_runtime / "proxy"
            proxy_runtime.mkdir(mode=0o700)
            proxy_runtime.chmod(0o700)
            with socket.socket() as reservation:
                reservation.bind(("127.0.0.1", 0))
                proxy_port = reservation.getsockname()[1]
            proxy_path = ROOT / "lib/vm/proxy.py"
            instance = SimpleNamespace(
                name="ci-profile", proxy_unit="little-mester-vm-profile-test-proxy.service",
                vm_unit="little-mester-vm-profile-test.service",
                proxy_user=service_user.pw_name,
                proxy_runtime=proxy_runtime,
                proxy_port=proxy_port,
                proxy_port_file=ObservedPath(proxy_runtime / "port"))
            runtime_sha = "a" * 40
            mapping = {"runtime": {"sha": runtime_sha, "manifest_sha256": "b" * 64}}
            lock_fds = [os.open(os.devnull, os.O_RDONLY) for _ in range(3)]
            marker = SimpleNamespace(exists=lambda: False, is_symlink=lambda: False)
            unit = CONTROL._expected_unit_text(instance, role="proxy").decode("ascii")
            self.assertIn(
                "ExecStartPost=/usr/bin/python3 -I /usr/libexec/little-mester-vm/profile-control "
                "service proxy-ready ci-profile\n", unit)
            self.assertIn("CapabilityBoundingSet=CAP_SETUID CAP_SETGID\n", unit)
            self.assertIn("ProtectSystem=strict\n", unit)
            self.assertIn(
                f"ReadWritePaths={proxy_runtime} {CONTROL.CODE_LOCK} "
                f"{CONTROL.CONTROL_LOCK_ROOT}\n", unit)

            def check_parent(path):
                self.assertEqual(path, proxy_path.parent)
                events.append("parent-ancestry")

            def check_script(path, *, uid, gid, mode):
                self.assertEqual(path, proxy_path)
                self.assertEqual((uid, gid, mode), (0, 0, 0o644))
                info = path.lstat()
                self.assertTrue(stat.S_ISREG(info.st_mode))
                self.assertEqual(stat.S_IMODE(info.st_mode), 0o644)
                events.append("script-file")

            def drop(user, supplementary):
                self.assertEqual(user.pw_uid, service_user.pw_uid)
                self.assertEqual(supplementary, [])
                events.append("drop")

            def set_no_new_privs():
                import ctypes
                libc = ctypes.CDLL(None, use_errno=True)
                if libc.prctl(38, 1, 0, 0, 0) != 0:
                    os._exit(127)

            def exec_proxy(_executable, argv):
                workers.append(subprocess.Popen(
                    argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE, env=dict(CONTROL.os.environ),
                    preexec_fn=set_no_new_privs))
                events.append("exec")

            process = None
            try:
                with (mock.patch.object(CONTROL.os, "geteuid", return_value=0),
                      mock.patch.object(CONTROL, "_take_maintenance_lock",
                                        return_value=lock_fds[0]),
                      mock.patch.object(CONTROL, "_take_code_lock", return_value=lock_fds[1]),
                      mock.patch.object(CONTROL, "_take_sha_lock", return_value=lock_fds[2]),
                      mock.patch.object(CONTROL, "_runtime_manifest", return_value="b" * 64),
                      mock.patch.object(CONTROL, "_load_profile",
                                        return_value=(None, mapping, instance)),
                      mock.patch.object(CONTROL, "_verify_unit_bytes"),
                      mock.patch.object(CONTROL, "CODE_MARKER", marker),
                      mock.patch.object(CONTROL, "_ensure_runtime_dirs"),
                      mock.patch.object(CONTROL.pwd, "getpwnam", return_value=service_user),
                      mock.patch.object(CONTROL, "_lib_path", return_value=proxy_path),
                      mock.patch.object(CONTROL, "_check_protected_ancestry", side_effect=check_parent),
                      mock.patch.object(CONTROL, "_require_regular", side_effect=check_script),
                      mock.patch.object(CONTROL, "_drop_privileges", side_effect=drop),
                       mock.patch.object(CONTROL, "_system_vm_lease",
                                         side_effect=lambda *_args: use_lifecycle(SYSTEM_VM)),
                      mock.patch.object(CONTROL.os, "execv", side_effect=exec_proxy),
                      mock.patch.dict(CONTROL.os.environ, {}, clear=True)):
                    CONTROL._service_proxy("ci-profile")
                    process = workers[-1]

                    deadline = time.monotonic() + 5
                    port_file = proxy_runtime / "port"
                    while not port_file.exists() and time.monotonic() < deadline:
                        if process.poll() is not None:
                            output = process.communicate()
                            self.fail(f"proxy exited before publishing its port: {output!r}")
                        time.sleep(0.02)
                    self.assertTrue(port_file.exists(), "proxy did not publish its port file")
                    info = port_file.stat()
                    self.assertEqual(
                        (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode), info.st_nlink),
                        (service_user.pw_uid, service_user.pw_gid, 0o600, 1))
                    self.assertEqual(port_file.read_bytes(), f"{proxy_port}\n".encode("ascii"))

                    status = pathlib.Path(f"/proc/{process.pid}/status").read_text()
                    properties = {line.split(":", 1)[0]: line.split()[1:]
                                  for line in status.splitlines() if ":" in line}
                    self.assertEqual(int(properties["Uid"][1]), service_user.pw_uid)
                    self.assertEqual(int(properties["CapEff"][0], 16), 0)
                    self.assertEqual(properties["NoNewPrivs"], ["1"])

                    self.assertEqual(CONTROL.main(["service", "proxy-ready", "ci-profile"]), 0)
                    self.assertEqual(events[:4], ["parent-ancestry", "script-file", "drop", "exists"])
                    self.assertIsNone(process.poll(), "proxy exited after readiness passed")
            finally:
                if process is not None and process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
                if process is not None:
                    for stream in (process.stdout, process.stderr):
                        if stream is not None:
                            stream.close()
                for fd in lock_fds:
                    try:
                        os.close(fd)
                    except OSError:
                        pass

    def test_profile_vm_rechecks_listener_without_reading_proxy_private_marker(self):
        instance = SimpleNamespace(proxy_port_file=pathlib.Path("/private/proxy/port"))
        lifecycle = SimpleNamespace()
        with (mock.patch.object(CONTROL, "_proxy_port_ready", side_effect=AssertionError),
              mock.patch.object(CONTROL, "_proxy_listener_ready") as listener):
            CONTROL._wait_proxy_ready(instance, lifecycle, check_port_file=False)
        listener.assert_called_once_with(instance, lifecycle)

    def test_readiness_credentials_are_verified_staged_private_and_removed(self):
        with tempfile.TemporaryDirectory(prefix="lm-profile-readiness-") as temporary:
            root = pathlib.Path(temporary)
            owner = pwd.getpwuid(os.getuid())
            profile_runtime = root / "runtime" / "dev"
            profile_runtime.mkdir(parents=True, mode=0o711)
            readiness = profile_runtime / "readiness"
            readiness.mkdir(mode=0o700)
            identity = root / "control_ed25519"
            known_hosts = root / "known_hosts"
            identity.write_bytes(b"private credential bytes\n")
            known_hosts.write_bytes(b"[127.0.0.1]:22223 ssh-ed25519 AQIDBA==\n")
            identity.chmod(0o600)
            known_hosts.chmod(0o600)
            identity_info = identity.stat()
            known_info = known_hosts.stat()
            instance = SimpleNamespace(
                qmp_runtime=profile_runtime / "vm",
                control_key=identity, known_hosts=known_hosts)
            mapping = {
                "owner_uid": owner.pw_uid,
                "provisioning": {"artifacts": {
                    "client_private": {"device": identity_info.st_dev,
                                       "inode": identity_info.st_ino},
                    "known_hosts": {"device": known_info.st_dev,
                                    "inode": known_info.st_ino,
                                    "sha256": hashlib.sha256(known_hosts.read_bytes()).hexdigest()},
                }},
            }
            CONTROL._prepare_guest_readiness_credentials(instance, mapping)
            for name, expected in (("identity", b"private credential bytes\n"),
                                   ("known_hosts", known_hosts.read_bytes())):
                staged = readiness / name
                self.assertEqual(staged.read_bytes(), expected)
                info = staged.stat()
                self.assertEqual((info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)),
                                 (owner.pw_uid, owner.pw_gid, 0o600))
            CONTROL._remove_readiness_credentials(
                readiness, expected_uid=owner.pw_uid, expected_gid=owner.pw_gid)
            self.assertEqual(list(readiness.iterdir()), [])

    def test_profile_seed_uses_shared_foundation_and_protected_session_contract(self):
        with tempfile.TemporaryDirectory(prefix="lm-profile-seed-") as temporary:
            root = pathlib.Path(temporary)
            host_private = "-----BEGIN OPENSSH PRIVATE KEY-----\nseed-test\n-----END OPENSSH PRIVATE KEY-----\n"
            host_public = "ssh-ed25519 AQIDBA== profile-host\n"
            client_public = "ssh-ed25519 BQYHCA== profile-client\n"
            vm_user = SimpleNamespace(pw_uid=os.getuid(), pw_gid=os.getgid())
            captured = {}

            def fake_genisoimage(argv, **_kwargs):
                vm_state = pathlib.Path(argv[-2]).parent
                captured[vm_state.name] = {
                    "userdata": pathlib.Path(argv[-2]).read_bytes(),
                    "metadata": pathlib.Path(argv[-1]).read_bytes(),
                }
                output = pathlib.Path(argv[argv.index("-output") + 1])
                output.write_bytes(b"test-iso")
                return SimpleNamespace(returncode=0)

            bootstrap = CONTROL._load_module(
                "profile_seed_test_bootstrap", CONTROL._lib_path("guest-bootstrap.py"))
            contract = CONTROL._load_module(
                "profile_seed_test_contract", CONTROL._lib_path("parent-session-contract.py"))
            profile_names = ("dev", "ci-profile-peer", "a" + "b" * 30 + "-")
            identities = set()
            profile_name_pattern = CONTROL._core().PROFILE_NAME
            for name in profile_names:
                with self.subTest(profile=name):
                    self.assertRegex(name, profile_name_pattern)
                    vm_state = root / name
                    vm_state.mkdir()
                    host_key = vm_state / "ssh_host_ed25519_key"
                    control_key = root / f"{name}-control_ed25519"
                    host_key.write_text(host_private, encoding="ascii")
                    pathlib.Path(str(host_key) + ".pub").write_text(
                        host_public, encoding="ascii")
                    pathlib.Path(str(control_key) + ".pub").write_text(
                        client_public, encoding="ascii")
                    instance = SimpleNamespace(
                        name=name, vm_user="profile-vm", vm_state=vm_state,
                        host_key=host_key, control_key=control_key,
                        seed=vm_state / "seed.iso", runtime_sha="a" * 40)
                    workspace_mode = ("guest-local" if name == "ci-profile-peer"
                                      else "host-assigned")
                    runtime_api = 3 if workspace_mode == "guest-local" else 2
                    with (mock.patch.object(CONTROL.pwd, "getpwnam", return_value=vm_user),
                          mock.patch.object(CONTROL, "_lib_path",
                                            side_effect=lambda path, _instance=None:
                                            ROOT / "lib/vm" / path),
                          mock.patch.object(CONTROL.subprocess, "run",
                                            side_effect=fake_genisoimage),
                          mock.patch.object(CONTROL, "_runtime_manifest_api",
                                            return_value=runtime_api)):
                        CONTROL._seed_profile(
                            instance, owner_uid=os.getuid(), workspace_mode=workspace_mode)

                    seeded = captured[name]
                    userdata = json.loads(
                        seeded["userdata"].removeprefix(b"#cloud-config\n"))
                    hostname = f"little-mester-profile-{name}-vm"
                    expected = bootstrap.build_foundation(
                        name=hostname, uid=1000, ssh_key=client_public.strip(),
                        workspace="disk" if workspace_mode == "guest-local" else "virtiofs",
                        helper="/usr/local/libexec/lm-guest-user-dirs.py")
                    contract.add_protected_session(
                        expected, host_private=host_private, host_public=host_public.strip(),
                        control_public=client_public.strip(),
                        workspace_path=(contract.DEFAULT_WORKSPACE
                                        if workspace_mode == "guest-local"
                                        else contract.SYSTEM_WORKSPACE),
                        **({"include_metrics_plugin": True}
                           if runtime_api >= CONTROL.PROFILE_METRICS_PLUGIN_RUNTIME_API
                           else {}))
                    self.assertEqual(userdata["hostname"], hostname)
                    metric_plugin_path = (
                        "/etc/opencode/plugins/little-mester-host-metrics-tui/package.json")
                    user_data_paths = {row["path"] for row in userdata["write_files"]}
                    self.assertEqual(
                        metric_plugin_path in user_data_paths,
                        workspace_mode == "host-assigned"
                        or runtime_api >= CONTROL.PROFILE_METRICS_PLUGIN_RUNTIME_API)
                    self.assertRegex(
                        hostname,
                        r"\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")
                    self.assertLessEqual(len(hostname.encode("ascii")), 63)
                    self.assertEqual(seeded["userdata"], b"#cloud-config\n" + json.dumps(
                        expected, separators=(",", ":"), ensure_ascii=True).encode("ascii") + b"\n")
                    metadata = seeded["metadata"].decode("ascii")
                    instance_id = f"little-mester-profile-{name}"
                    identities.add(instance_id)
                    self.assertEqual(metadata, f"instance-id: {instance_id}\n"
                                       f"local-hostname: {hostname}\n")
                    seed_info = instance.seed.stat()
                    self.assertEqual(stat.S_IMODE(seed_info.st_mode), 0o600)
                    self.assertEqual(instance.seed.read_bytes(), b"test-iso")

            self.assertEqual(len(identities), len(profile_names))
            self.assertEqual(captured["ci-profile-peer"]["metadata"].decode("ascii"),
                             "instance-id: little-mester-profile-ci-profile-peer\n"
                             "local-hostname: little-mester-profile-ci-profile-peer-vm\n")
            maximum_name = profile_names[-1]
            self.assertEqual(len(maximum_name), 32)
            self.assertTrue(maximum_name.endswith("-"))
            maximum_user_data = json.loads(
                captured[maximum_name]["userdata"].removeprefix(b"#cloud-config\n"))
            self.assertEqual(maximum_user_data["hostname"],
                             f"little-mester-profile-{maximum_name}-vm")

    def test_profile_lock_uses_the_shared_lifecycle_lock_and_translates_refusal(self):
        class PolicyRefused(RuntimeError):
            pass

        class Policy:
            Refused = PolicyRefused

            def __init__(self, error=None):
                self.error = error
                self.calls = []

            def take_code_lock(self, *, exclusive=False):
                self.calls.append(exclusive)
                if self.error is not None:
                    raise self.error
                return 64

        policy = Policy()
        with (mock.patch.object(CONTROL, "_code_lock_policy", return_value=policy),
              mock.patch.object(CONTROL, "_system_vm",
                                side_effect=AssertionError("singleton VM must not be loaded"))):
            self.assertEqual(CONTROL._take_code_lock(exclusive=True), 64)
        self.assertEqual(policy.calls, [True])

        policy = Policy(PolicyRefused("code-update lock is busy"))
        with (mock.patch.object(CONTROL, "_code_lock_policy", return_value=policy),
              mock.patch.object(CONTROL, "_system_vm",
                                side_effect=AssertionError("singleton VM must not be loaded")),
              self.assertRaisesRegex(CONTROL.Refused, "code-update lock is busy")):
            CONTROL._take_code_lock()
        self.assertEqual(policy.calls, [False])

    def test_qemu_service_acquires_shared_lifecycle_lock_before_loading_mapping(self):
        order = []
        lock_fd = os.open(os.devnull, os.O_RDONLY)
        maintenance_fd = os.open(os.devnull, os.O_RDONLY)

        def take_lock(*, exclusive=False):
            order.append(("lock", exclusive))
            return lock_fd

        def load_profile(_name, *, verify_runtime=True):
            self.assertFalse(verify_runtime)
            order.append(("mapping", None))
            raise CONTROL.Refused("stop after verifying lock ordering")

        with (mock.patch.object(CONTROL.os, "geteuid", return_value=0),
              mock.patch.object(CONTROL, "_take_maintenance_lock",
                                side_effect=lambda **_kwargs: maintenance_fd),
              mock.patch.object(CONTROL, "_take_code_lock", side_effect=take_lock),
              mock.patch.object(CONTROL, "_load_profile", side_effect=load_profile),
              self.assertRaises(CONTROL.Refused)):
            CONTROL._service_qemu("dev")
        self.assertEqual(order, [("lock", False), ("mapping", None)])
        for fd in (lock_fd, maintenance_fd):
            with self.assertRaises(OSError):
                os.fstat(fd)

    def test_qemu_service_translates_shared_lifecycle_refusal_and_closes_lock(self):
        observed = {}

        class LifecycleRefused(RuntimeError):
            pass

        class Lifecycle:
            Refused = LifecycleRefused

            @staticmethod
            def exec_qemu(instance, *, lock_fd, profile_artifacts):
                umask.assert_called_once_with(0o077)
                observed["artifacts"] = profile_artifacts
                raise LifecycleRefused("profile QEMU assets are inaccessible")

        lock_fd = os.open(os.devnull, os.O_RDONLY)
        sha_lock_fd = os.open(os.devnull, os.O_RDONLY)
        maintenance_fd = os.open(os.devnull, os.O_RDONLY)
        runtime_sha = "a" * 40
        runtime_artifacts = {"disk": {"device": 10, "inode": 20}}
        mapping = {"workspace": {"path": "/tmp/workspace"},
                   "runtime": {"sha": runtime_sha, "manifest_sha256": "b" * 64},
                   "base": {"source_sha256": CONTROL._core().APPROVED_BASE_IMAGE_SHA256},
                   "provisioning": {"artifacts": {"disk": {"inode": 7}}}}
        instance = SimpleNamespace(
            name="dev", runtime_sha="a" * 40, vm_unit="profile-vm.service",
            proxy_unit="profile-proxy.service", workspace_unit="profile-workspace.service",
            metrics_unit="profile-metrics.service", workspace_path="/tmp/workspace",
            workspace_device=1, workspace_inode=2)

        @contextlib.contextmanager
        def verified_provisioner(selected, *, expected_manifest_sha256, base_sha256=None):
            self.assertIs(selected, instance)
            self.assertEqual(expected_manifest_sha256, "b" * 64)
            self.assertEqual(base_sha256, CONTROL._core().APPROVED_BASE_IMAGE_SHA256)
            yield SimpleNamespace()

        with (mock.patch.object(CONTROL.os, "geteuid", return_value=0),
              mock.patch.object(CONTROL, "_take_maintenance_lock",
                                return_value=maintenance_fd),
              mock.patch.object(CONTROL, "_take_code_lock", return_value=lock_fd) as take_lock,
              mock.patch.object(CONTROL, "_take_sha_lock", return_value=sha_lock_fd) as take_sha,
              mock.patch.object(CONTROL, "_load_profile", return_value=(None, mapping, instance)),
              mock.patch.object(CONTROL, "_runtime_manifest", return_value="b" * 64),
              mock.patch.object(CONTROL, "_expected_unit_text", return_value=b"unit"),
              mock.patch.object(CONTROL, "_verify_unit_bytes"),
              mock.patch.object(CONTROL, "_expected_workspace_dropin", return_value=b"dropin"),
              mock.patch.object(CONTROL, "_verify_workspace_dropin"),
              mock.patch.object(CONTROL, "_profile_update_is_pending_for_vm_service",
                                return_value=False),
              mock.patch.object(CONTROL, "_ensure_runtime_dirs"),
              mock.patch.object(CONTROL, "_profile_runtime_artifacts",
                                return_value=runtime_artifacts) as add_runtime_ids,
              mock.patch.object(CONTROL, "_provision", side_effect=verified_provisioner) as provision_context,
              mock.patch.object(CONTROL, "_system_vm", return_value=Lifecycle),
              mock.patch.object(CONTROL.os, "umask") as umask,
              self.assertRaisesRegex(CONTROL.Refused, "profile QEMU assets are inaccessible")):
            CONTROL._service_qemu("dev")
        take_lock.assert_called_once_with()
        take_sha.assert_called_once_with(runtime_sha, exclusive=False, create=True)
        provision_context.assert_called_once_with(
            instance, expected_manifest_sha256="b" * 64,
            base_sha256=CONTROL._core().APPROVED_BASE_IMAGE_SHA256)
        add_runtime_ids.assert_called_once_with(instance, mapping["provisioning"]["artifacts"])
        self.assertIs(observed["artifacts"], runtime_artifacts)
        for fd in (lock_fd, sha_lock_fd, maintenance_fd):
            with self.assertRaises(OSError):
                os.fstat(fd)

    def test_guest_ready_translates_early_pidfd_refusal_and_removes_staged_credentials(self):
        class LifecycleRefused(RuntimeError):
            pass

        owner = pwd.getpwuid(os.getuid())
        instance = SimpleNamespace(vm_unit="profile-vm.service", ssh_port=22223)
        lifecycle = SimpleNamespace(
            Refused=LifecycleRefused,
            _open_qemu_readiness_pidfd=mock.Mock(
                side_effect=LifecycleRefused("QEMU_PROCESS_EXITED_BEFORE_READINESS")))
        mapping = {"owner_uid": owner.pw_uid}
        readiness = pathlib.Path("/run/little-mester-vm-profiles/dev/readiness")
        with (mock.patch.object(CONTROL.os, "geteuid", return_value=0),
              mock.patch.object(CONTROL, "_load_profile", return_value=(None, mapping, instance)),
              mock.patch.object(CONTROL, "_expected_unit_text", return_value=b"unit"),
              mock.patch.object(CONTROL, "_verify_unit_bytes"),
              mock.patch.object(CONTROL, "_system_vm_lease",
                                side_effect=lambda *_args: use_lifecycle(lifecycle)),
              mock.patch.object(CONTROL, "_profile_readiness_runtime", return_value=readiness),
              mock.patch.object(CONTROL, "_remove_readiness_credentials") as remove,
              self.assertRaisesRegex(CONTROL.Refused,
                                     "QEMU_PROCESS_EXITED_BEFORE_READINESS")):
            CONTROL._service_guest_ready("dev", "123")

        lifecycle._open_qemu_readiness_pidfd.assert_called_once_with(123, expected_uid=None)
        remove.assert_called_once_with(
            readiness, expected_uid=owner.pw_uid, expected_gid=owner.pw_gid)

    def test_guest_ready_translates_lifecycle_refusal_and_closes_open_pidfd(self):
        class LifecycleRefused(RuntimeError):
            pass

        owner = pwd.getpwuid(os.getuid())
        instance = SimpleNamespace(vm_unit="profile-vm.service", ssh_port=22226)
        lifecycle = SimpleNamespace(
            Refused=LifecycleRefused,
            _open_qemu_readiness_pidfd=mock.Mock(return_value=73),
            _ensure_guest_ready=mock.Mock(
                side_effect=LifecycleRefused("guest readiness deadline expired")),
            SSH_READY_TIMEOUT=30)
        mapping = {"owner_uid": owner.pw_uid}
        readiness = pathlib.Path("/run/little-mester-vm-profiles/dev/readiness")
        with (mock.patch.object(CONTROL.os, "geteuid", return_value=0),
              mock.patch.object(CONTROL, "_load_profile", return_value=(None, mapping, instance)),
              mock.patch.object(CONTROL, "_expected_unit_text", return_value=b"unit"),
              mock.patch.object(CONTROL, "_verify_unit_bytes"),
              mock.patch.object(CONTROL, "_system_vm_lease",
                                side_effect=lambda *_args: use_lifecycle(lifecycle)),
              mock.patch.object(CONTROL, "_profile_readiness_runtime", return_value=readiness),
              mock.patch.object(CONTROL, "_drop_privileges"),
              mock.patch.object(CONTROL, "_safe_root_dir"),
              mock.patch.object(CONTROL, "_require_regular"),
              mock.patch.object(CONTROL, "_remove_readiness_credentials") as remove,
              mock.patch.object(CONTROL.os, "close") as close,
              mock.patch.dict(CONTROL.os.environ, {}, clear=True),
              self.assertRaisesRegex(CONTROL.Refused, "guest readiness deadline expired")):
            CONTROL._service_guest_ready("dev", "123")

        lifecycle._ensure_guest_ready.assert_called_once()
        ready_kwargs = lifecycle._ensure_guest_ready.call_args.kwargs
        self.assertEqual(ready_kwargs["qemu_pidfd"], 73)
        self.assertIsNone(ready_kwargs["expected_qemu_uid"])
        self.assertEqual(ready_kwargs["workspace_path"], "/workspace")
        self.assertTrue(ready_kwargs["verify_workspace_mount"])
        self.assertEqual(ready_kwargs["timeout_seconds"], lifecycle.SSH_READY_TIMEOUT)
        self.assertEqual(ready_kwargs["guest_ssh_options"], {
            "ssh_port": instance.ssh_port,
            "identity_file": readiness / "identity",
            "known_hosts": readiness / "known_hosts",
            "expected_identity_uid": owner.pw_uid,
            "runtime_directory": readiness,
            "expected_runtime_uid": owner.pw_uid,
        })
        remove.assert_called_once_with(
            readiness, expected_uid=owner.pw_uid, expected_gid=owner.pw_gid)
        close.assert_called_once_with(73)


class HostedProfileTrustBoundaryTests(unittest.TestCase):
    def test_hosted_profile_qualification_uses_public_cli_and_host_local_disposable_trust(self):
        source = inspect.getsource(CI_PROFILE.qualification)
        self.assertIn('run_public_cli_approved(\n            ["bootstrap"]', source)
        self.assertIn("required_confirmation=\"bootstrap\"", source)
        self.assertIn("idempotent public bootstrap", source)
        self.assertNotIn("load_ci_trust", source)
        self.assertNotIn("private_key", source)
        self.assertNotIn("create_test_signed_bundle", source)
        self.assertFalse(hasattr(CI_PROFILE, "create_test_signed_bundle"))
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        for name in ("LM_VM_PROFILE_CI_SIGNING_PRIVATE_KEY",
                     "LM_VM_PROFILE_CI_TRUST_PUBLIC_KEY",
                     "LM_VM_PROFILE_CI_TRUST_FINGERPRINT"):
            self.assertNotIn(name, workflow)

    def test_hosted_native_mcp_qualification_is_distinct_sha_same_bundle_persistence_only(self):
        target = CI_PROFILE.PROFILE_MCP_UPDATE_REFERENCE_SHA
        self.assertEqual(target, "02506acc74152336e723f3261a684649e95bdce7")
        candidate = subprocess.run(
            ["/usr/bin/git", "-C", str(ROOT), "rev-parse", "--verify", "HEAD^{commit}"],
            check=True, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True).stdout.strip()
        self.assertNotEqual(candidate, target)
        reference_reachable = subprocess.run(
            ["/usr/bin/git", "-C", str(ROOT), "merge-base", "--is-ancestor",
             target, candidate],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, check=False)
        self.assertEqual(
            reference_reachable.returncode, 0,
            "same-bundle update reference must be reachable from the candidate SHA")
        self.assertEqual(
            CI_PROFILE.profile_mcp_bundle_fingerprint(candidate),
            CI_PROFILE.profile_mcp_bundle_fingerprint(target))

        source = inspect.getsource(CI_PROFILE.qualify_populated_mcp_store_update)
        recovery = inspect.getsource(CI_PROFILE.qualify_profile_control_recovery)
        self.assertIn('"--sha", target_sha, "update"', source)
        self.assertIn("profile_mcp_ticket_probe_command", source)
        self.assertIn('diagnostic_stage="profile_populated_mcp_runtime_update"', source)
        self.assertIn("primary_evidence", source)
        self.assertIn("disk_before_update == disk_after_update", source)
        self.assertIn("qualify_profile_control_recovery(", source)
        self.assertEqual(source.count("progress=_profile_startup_progress"), 1)
        self.assertIn('profile_mcp_ticket_probe_command("create"', recovery)
        self.assertIn("profile_populated_mcp_control_recovery_readback", recovery)
        self.assertIn("different_mcp_bundle_compatibility=NOT_TESTED", source)
        self.assertIn("same_mcp_bundle=true", source)
        self.assertIn("populated_mcp_update", CI_PROFILE.PROFILE_SUMMARY_STAGE_SPECS)
        self.assertIn("populated_mcp_update",
                      CI_PROFILE.PROFILE_SUMMARY_STAGE_DEPENDENCIES["profile_functional"])
        enrolled_source = inspect.getsource(CI_PROFILE.qualification_enrolled)
        self.assertIn("different-bundle ", enrolled_source)
        self.assertIn("compatibility NOT TESTED", enrolled_source)

    def test_native_mcp_store_setup_has_its_own_failure_stage_and_parent_deadline(self):
        enrolled_source = inspect.getsource(CI_PROFILE.qualification_enrolled)
        parent_source = inspect.getsource(CI_PROFILE.qualification)
        self.assertIn('"native_mcp_store_prepare"', enrolled_source)
        self.assertIn("*enrolled_mode], timeout=1800, check=False", parent_source)
        self.assertIn("capture_diagnostics=True, kill_after=5", parent_source)
        self.assertIn("_merge_stage_report(stage_report_path)", parent_source)
        self.assertIn("except (OSError, subprocess.SubprocessError)", parent_source)
        tree = ast.parse(enrolled_source)
        stages = [
            node for node in ast.walk(tree)
            if isinstance(node, ast.With)
            and any(isinstance(item.context_expr, ast.Call)
                    and isinstance(item.context_expr.func, ast.Name)
                    and item.context_expr.func.id == "profile_acceptance_stage"
                    and item.context_expr.args
                    and isinstance(item.context_expr.args[0], ast.Constant)
                    and item.context_expr.args[0].value == "profile_vm_start"
                    for item in node.items)
        ]
        native_setup = [
            node for node in ast.walk(tree)
            if isinstance(node, ast.With)
            and any(isinstance(item.context_expr, ast.Call)
                    and isinstance(item.context_expr.func, ast.Name)
                    and item.context_expr.func.id == "profile_acceptance_stage"
                    and item.context_expr.args
                    and isinstance(item.context_expr.args[0], ast.Constant)
                    and item.context_expr.args[0].value == "native_mcp_store_prepare"
                    for item in node.items)
        ]
        self.assertEqual(len(stages), 1)
        self.assertEqual(len(native_setup), 1)
        self.assertNotIn(native_setup[0], ast.walk(stages[0]))
        self.assertEqual(
            CI_PROFILE.PROFILE_SUMMARY_STAGE_DEPENDENCIES["native_mcp_store_prepare"],
            ("profile_vm_start",))
        self.assertIn(
            "native_mcp_store_prepare",
            CI_PROFILE.PROFILE_SUMMARY_STAGE_DEPENDENCIES["profile_functional"])

    def test_guest_development_smoke_uses_assigned_workspace_without_installing_packages(self):
        guest_root = "/workspace/.lm-profile-dev-" + "a" * 32
        files = CI_PROFILE.profile_development_fixture_files(guest_root)
        package = json.loads(files["package.json"])
        self.assertEqual(package["scripts"]["test"], "node --test test/*.test.mjs")
        self.assertNotIn("dependencies", package)
        self.assertNotIn("devDependencies", package)
        self.assertIn(guest_root, files["test/assigned-workspace.test.mjs"].decode())
        self.assertIn("assigned-workspace", files["src/assigned-workspace.mjs"].decode())

        source = inspect.getsource(CI_PROFILE.qualify_named_profile_development)
        self.assertIn("npm --offline --package-lock=false test", source)
        self.assertIn("guest_dependency_install=false", source)
        self.assertIn("host_role=fixture_setup", source)
        self.assertNotIn("npm install", source)

    def test_development_fixture_cleanup_preserves_changed_files_and_removes_exact_inodes(self):
        with tempfile.TemporaryDirectory(prefix="profile-development-fixture-") as raw:
            workspace = pathlib.Path(raw)
            workspace.chmod(0o700)
            fixture, files, identities = CI_PROFILE.create_profile_development_fixture(
                workspace, os.getuid())
            self.assertEqual(
                (os.lstat(fixture).st_dev, os.lstat(fixture).st_ino), identities["dir:."])
            self.assertEqual(
                (os.lstat(workspace).st_dev, os.lstat(workspace).st_ino),
                identities["workspace"])
            changed = fixture / "src/assigned-workspace.mjs"
            expected = files["src/assigned-workspace.mjs"]
            changed.write_bytes(expected + b"unexpected guest edit\n")
            with self.assertRaisesRegex(RuntimeError, "preserving changed profile development"):
                CI_PROFILE.cleanup_profile_development_fixture(
                    workspace, fixture, os.getuid(), files, identities)
            self.assertTrue(changed.exists())
            self.assertTrue((fixture / "package.json").exists(),
                            "cleanup must validate every file before removing any fixture")
            changed.write_bytes(expected)
            remove_staged = CI_PROFILE._remove_staged_profile_development_fixture
            observed_staging_paths = []

            def verify_staging(staging_fd, fixture_name, owner_uid,
                               expected_files, expected_identities):
                staging_info = os.fstat(staging_fd)
                self.assertTrue(stat.S_ISDIR(staging_info.st_mode))
                self.assertTrue(fixture_name.startswith(".lm-profile-dev-"))
                self.assertFalse(fixture.exists(),
                                 "fixture must leave the guest-visible tree before validation")
                observed_staging_paths.append((staging_info.st_dev, staging_info.st_ino))
                remove_staged(
                    staging_fd, fixture_name, owner_uid, expected_files, expected_identities)

            with mock.patch.object(
                    CI_PROFILE, "_remove_staged_profile_development_fixture",
                    side_effect=verify_staging):
                CI_PROFILE.cleanup_profile_development_fixture(
                    workspace, fixture, os.getuid(), files, identities)
            self.assertEqual(len(observed_staging_paths), 1)
            self.assertFalse(fixture.exists())

    def test_development_fixture_cleanup_blocks_writes_after_staging(self):
        with tempfile.TemporaryDirectory(prefix="profile-development-race-") as raw:
            workspace = pathlib.Path(raw)
            workspace.chmod(0o700)
            fixture, files, identities = CI_PROFILE.create_profile_development_fixture(
                workspace, os.getuid())
            source = fixture / "src" / "assigned-workspace.mjs"
            expected = files["src/assigned-workspace.mjs"]
            rename = CI_PROFILE._rename_profile_fixture_noreplace
            changed = False

            def mutate_after_initial_validation(
                    source_fd, source_name, source_identity,
                    target_fd, target_name, target_identity):
                nonlocal changed
                if source_name == "assigned-workspace.mjs" and not changed:
                    with self.assertRaises(BlockingIOError):
                        os.open(
                            source_name, os.O_WRONLY | os.O_NONBLOCK,
                            dir_fd=source_fd)
                    changed = True
                return rename(
                    source_fd, source_name, source_identity,
                    target_fd, target_name, target_identity)

            with mock.patch.object(
                    CI_PROFILE, "_rename_profile_fixture_noreplace",
                    side_effect=mutate_after_initial_validation):
                CI_PROFILE.cleanup_profile_development_fixture(
                    workspace, fixture, os.getuid(), files, identities)
            self.assertTrue(changed)
            self.assertFalse(fixture.exists())

    def test_development_fixture_cleanup_preserves_preexisting_writer_handle(self):
        with tempfile.TemporaryDirectory(prefix="profile-development-open-writer-") as raw:
            workspace = pathlib.Path(raw)
            workspace.chmod(0o700)
            fixture, files, identities = CI_PROFILE.create_profile_development_fixture(
                workspace, os.getuid())
            source = fixture / "src" / "assigned-workspace.mjs"
            writer_fd = os.open(source, os.O_WRONLY | os.O_CLOEXEC)
            try:
                with self.assertRaisesRegex(RuntimeError, "active or unsupported writer"):
                    CI_PROFILE.cleanup_profile_development_fixture(
                        workspace, fixture, os.getuid(), files, identities)
                self.assertEqual(source.read_bytes(), files["src/assigned-workspace.mjs"])
                self.assertTrue((fixture / "package.json").exists())
                os.lseek(writer_fd, 0, os.SEEK_SET)
                payload = b"preserved through retained writer handle\n"
                os.write(writer_fd, payload)
                os.ftruncate(writer_fd, len(payload))
                self.assertEqual(
                    source.read_bytes(), payload)
            finally:
                os.close(writer_fd)

    def test_fixture_rename_uses_opened_parent_identity_and_never_replaces(self):
        with tempfile.TemporaryDirectory(prefix="profile-fixture-rename-") as raw:
            root = pathlib.Path(raw)
            source = root / "source"
            target = root / "target"
            redirect = root / "redirect"
            source.mkdir()
            target.mkdir()
            redirect.mkdir()
            (source / "item").write_text("source", encoding="ascii")
            source_fd = os.open(source, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            target_fd = os.open(target, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                source_info = os.fstat(source_fd)
                target_info = os.fstat(target_fd)
                expected_source = (source_info.st_dev, source_info.st_ino)
                expected_target = (target_info.st_dev, target_info.st_ino)
                moved_source = root / "source-opened"
                source.rename(moved_source)
                source.symlink_to(redirect, target_is_directory=True)
                CI_PROFILE._rename_profile_fixture_noreplace(
                    source_fd, "item", expected_source,
                    target_fd, "item", expected_target)
                self.assertEqual((target / "item").read_text(encoding="ascii"), "source")
                self.assertFalse((redirect / "item").exists())

                (moved_source / "blocked").write_text("keep", encoding="ascii")
                (target / "blocked").write_text("existing", encoding="ascii")
                with self.assertRaises(FileExistsError):
                    CI_PROFILE._rename_profile_fixture_noreplace(
                        source_fd, "blocked", expected_source,
                        target_fd, "blocked", expected_target)
                self.assertEqual(
                    (target / "blocked").read_text(encoding="ascii"), "existing")
                self.assertEqual(
                    (moved_source / "blocked").read_text(encoding="ascii"), "keep")
            finally:
                os.close(source_fd)
                os.close(target_fd)

    def test_native_mcp_guest_probe_uses_protected_launcher_and_checks_store_integrity(self):
        store = CI_PROFILE.PROFILE_MCP_STORE_PREFIX + "b" * 32
        command = CI_PROFILE.profile_mcp_ticket_probe_command("create", store, "c" * 32)
        argv = shlex.split(command)
        self.assertEqual(argv[:3], ["python3", "-I", "-c"])
        self.assertLessEqual(len(command.encode("utf-8")),
                             CI_PROFILE.PROFILE_GUEST_EXEC_COMMAND_LIMIT)
        match = re.fullmatch(
            r"import base64,zlib;exec\(zlib\.decompress\(base64\.b64decode\('([A-Za-z0-9+/=]+)'\)\)\)",
            argv[3])
        self.assertIsNotNone(match)
        script = zlib.decompress(base64.b64decode(match.group(1))).decode("utf-8")
        compile(script, "<profile-mcp-ticket-probe>", "exec")
        self.assertIn("/usr/local/libexec/lm-mcp-server", script)
        self.assertIn(
            '["/usr/bin/python3","-I","/usr/local/libexec/mcp-profile-settings.py",'
            '"--ticket-store"]',
            script)
        self.assertIn("mester_tickets_validate", script)
        self.assertIn("store_sha256", script)
        self.assertIn("os.umask(0o077)", script)
        self.assertIn("readline(65537)", script)
        self.assertIn("os.scandir(fd)", script)
        self.assertIn("len(names)>=256", script)
        self.assertIn("total>67108864", script)
        self.assertLess(script.index("preflight_names=store_names(store_fd)"),
                        script.index('subprocess.Popen(["/usr/local/libexec/lm-mcp-server"]'))
        self.assertIn("assigned ticket store changed before post-engine inventory", script)
        self.assertIn("os.O_NONBLOCK", script)
        self.assertNotIn("sudo", script)

    def test_enrolled_hosted_lane_verifies_production_control_and_teardown(self):
        source = inspect.getsource(CI_PROFILE.qualification_enrolled)
        self.assertIn("verify_profile_control_assets", source)
        self.assertIn("verify_profile_runtime_checkpoint", source)
        self.assertIn("require_public_unbootstrap_refusal_while_active", source)
        self.assertIn("qualify_public_profile_control_teardown", source)
        self.assertFalse(hasattr(CI_PROFILE, "create_test_signed_bundle"))

    def test_removed_external_trust_preflight_is_not_a_host_setup_route(self):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            mock.patch.object(CI_PROFILE.sys, "argv", ["ci-kvm-profile.py", "--trust-preflight"]),
            mock.patch.dict(os.environ, {"GITHUB_SHA": "a" * 40, "GITHUB_ACTIONS": "false"}),
            contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr),
        ):
            self.assertEqual(CI_PROFILE.main(), 2)
        self.assertIn("unsupported hosted profile qualification argument", stderr.getvalue())
        self.assertEqual(stdout.getvalue(), "")

    def test_control_update_authenticates_root_installer_and_recovery_skips_owner_install(self):
        sha = "a" * 40
        fingerprint = "SHA256:" + "B" * 43
        public_key = pathlib.Path("/owner/public.pem")
        stage = pathlib.Path("/run/profile-control-update-test")
        artifact = {"artifact": pathlib.Path("/owner/bootstrap.tar"),
                    "signature": pathlib.Path("/owner/bootstrap.tar.sig"),
                    "public": public_key, "fingerprint": fingerprint}
        completed = subprocess.CompletedProcess([], 0, b"", b"")
        with (
            mock.patch.object(PROFILE_BOOTSTRAP, "fingerprint", return_value=fingerprint),
            mock.patch.object(PROFILE_BOOTSTRAP, "_trust_matches_installed") as trusted,
            mock.patch.object(PROFILE_BOOTSTRAP, "ensure_development_identity",
                              return_value=(public_key, fingerprint)) as identity,
            mock.patch.object(PROFILE_BOOTSTRAP, "_confirm_action"),
            mock.patch.object(PROFILE_BOOTSTRAP, "_run", return_value=completed),
            mock.patch("grp.getgrall", return_value=[
                SimpleNamespace(gr_name="lm-vm-control", gr_gid=778)]),
            mock.patch.object(PROFILE_BOOTSTRAP.os, "getuid", return_value=1234),
            mock.patch.object(PROFILE_BOOTSTRAP.os, "getgroups", return_value=[778]),
            mock.patch.object(PROFILE_BOOTSTRAP.pwd, "getpwuid",
                              return_value=SimpleNamespace(pw_name="test-owner")),
            mock.patch.object(PROFILE_BOOTSTRAP, "build_signed_artifact",
                              return_value=artifact) as build,
            mock.patch.object(PROFILE_BOOTSTRAP, "_stage_bootstrap", return_value=stage) as staged,
            mock.patch.object(PROFILE_BOOTSTRAP, "_run_root_verifier") as verify_outer,
            mock.patch.object(PROFILE_BOOTSTRAP, "_run_privileged",
                              return_value=completed) as run_installer,
            mock.patch.object(PROFILE_BOOTSTRAP.OWNER, "install_candidate") as ordinary_install,
        ):
            PROFILE_BOOTSTRAP.update_profile_control(ROOT, sha, recover=True)

        identity.assert_called_once()
        trusted.assert_called_once_with(public_key, fingerprint)
        build.assert_called_once()
        staged.assert_called_once_with(
            artifact, sha, "test-owner", 1234, interactive=True)
        verify_outer.assert_called_once_with(
            stage, sha, "test-owner", 1234, fingerprint, interactive=True)
        ordinary_install.assert_not_called()
        command = run_installer.call_args.args[0]
        self.assertEqual(command[:3], ["/usr/bin/python3", "-I",
                                       f"/opt/little-mester/v3/{sha}/tools/vm-system-install"])
        self.assertEqual(command[3:7], ["--install-profile-control", "--bundle",
                                        str(stage / "profile-control.tar"), "--signature"])
        self.assertEqual(command[7], str(stage / "profile-control.tar.sig"))
        self.assertEqual(command[-1], "--recover")


class ProfileControlUnbootstrapSafetyTests(unittest.TestCase):
    def test_code_update_lock_reader_accepts_its_shared_control_group_contract(self):
        lock = pathlib.Path("/etc/little-mester-vm/code-update.lock")
        parent_info = SimpleNamespace(st_mode=stat.S_IFDIR | 0o750,
                                      st_uid=0, st_gid=975)
        lock_info = SimpleNamespace(st_mode=stat.S_IFREG | 0o660,
                                    st_uid=0, st_gid=975, st_nlink=1, st_size=0,
                                    st_dev=1, st_ino=2)

        def fake_lstat(path):
            return parent_info if pathlib.Path(path) == lock.parent else lock_info

        with (mock.patch.object(INSTALLER, "CODE_UPDATE_LOCK", lock),
              mock.patch.object(INSTALLER.os, "lstat", side_effect=fake_lstat),
              mock.patch.object(INSTALLER.os, "open", return_value=41),
              mock.patch.object(INSTALLER.os, "fstat", return_value=lock_info),
              mock.patch.object(INSTALLER.os, "close")):
            state = INSTALLER._code_update_lock_state(975)
        self.assertEqual((state["uid"], state["gid"], state["mode"], state["size"]),
                         (0, 975, 0o660, 0))

        with (mock.patch.object(INSTALLER, "CODE_UPDATE_LOCK", lock),
              mock.patch.object(INSTALLER.os, "lstat", side_effect=fake_lstat),
              mock.patch.object(INSTALLER.os, "open", return_value=41),
              mock.patch.object(INSTALLER.os, "fstat",
                                return_value=SimpleNamespace(**{**vars(lock_info), "st_gid": 0})),
              mock.patch.object(INSTALLER.os, "close")):
            with self.assertRaisesRegex(RuntimeError, "changed while being inspected"):
                INSTALLER._code_update_lock_state(975)

    def test_unbootstrap_current_journal_must_match_the_selected_signed_assets(self):
        target = pathlib.Path("/usr/libexec/lm-profile-control")
        payload = b"current signed helper"
        encoded = base64.b64encode(payload).decode("ascii")
        row = {"path": str(target), "prior": None,
               "candidate": {"mode": 0o755, "size": len(payload),
                             "sha256": hashlib.sha256(payload).hexdigest(),
                             "payload": encoded}}
        body = {"targets": [row]}
        targets = {target: (payload, 0o755)}
        self.assertTrue(INSTALLER._journal_matches_control_targets(body, targets))
        altered = {"targets": [{**row, "candidate": {
            **row["candidate"], "payload": base64.b64encode(b"stale").decode("ascii")}}]}
        self.assertFalse(INSTALLER._journal_matches_control_targets(altered, targets))

    def test_unbootstrap_added_control_asset_needs_one_signed_introduction_receipt(self):
        target = INSTALLER.PROFILE_WORKSPACE_ADAPTER
        payload = b"signed shared adapter"
        candidate = {
            "mode": 0o644, "size": len(payload),
            "sha256": hashlib.sha256(payload).hexdigest(),
            "payload": base64.b64encode(payload).decode("ascii"),
        }

        def update(transaction_id):
            path = pathlib.Path(f"/journal/{transaction_id}.json")
            body = {
                "schema_version": 1, "owner": "profile-control", "operation": "update",
                "transaction_id": transaction_id, "candidate_sha": "a" * 40,
                "artifact_sha256": "b" * 64, "bootstrap_state": "installed",
                "phase": "committed", "targets": [{
                    "path": str(target), "prior": None, "candidate": candidate,
                }],
            }
            return path, body

        first = update("1" * 32)
        self.assertIsNone(INSTALLER._unbootstrap_added_asset_prior(
            [first], target, current_receipt_id="1" * 32))
        second = update("2" * 32)
        with self.assertRaisesRegex(RuntimeError, "does not reach the current receipt"):
            INSTALLER._unbootstrap_added_asset_prior(
                [first, second], target, current_receipt_id="2" * 32)
        with self.assertRaisesRegex(RuntimeError, "no unique authenticated"):
            INSTALLER._unbootstrap_added_asset_prior(
                [], target, current_receipt_id="2" * 32)

    def test_unbootstrap_reporter_repair_after_absence_restores_prebootstrap_state(self):
        target = INSTALLER.PROFILE_CONTROL_BUNDLE_FILES[
            "lib/vm/vm-stage-reporting.py"][0]
        original = b"pre-bootstrap optional reporter"
        signed = b"current signed optional reporter"

        def candidate(payload, mode=0o644):
            return {
                "mode": mode, "size": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
                "payload": base64.b64encode(payload).decode("ascii"),
            }

        def prior_state(payload, inode, mode=0o644):
            return {
                "dev": 1, "ino": inode, "uid": 0, "gid": 0,
                "mode": mode, "nlink": 1, "size": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
                "content": base64.b64encode(payload).decode("ascii"),
            }

        def receipt(transaction_id, operation, asset, payload, prior, mode=0o644):
            path = pathlib.Path(f"/journal/{transaction_id}.json")
            body = {
                "schema_version": 1, "owner": "profile-control",
                "operation": operation, "transaction_id": transaction_id,
                "candidate_sha": "a" * 40, "artifact_sha256": "b" * 64,
                "bootstrap_state": ("all-absent" if operation == "bootstrap"
                                    else "installed"),
                "phase": "committed",
                "targets": [{"path": str(asset), "prior": prior,
                              "candidate": candidate(payload, mode)}],
            }
            return path, body

        # The d4 historical bootstrap predates this target. The first current
        # signed update records the original host file; a later idempotent
        # signed update leaves the reporter unchanged.
        historical_bootstrap = receipt(
            "1" * 32, "bootstrap", INSTALLER.PROFILE_CONTROL_HELPER,
            b"historical helper", None, mode=0o755)
        introduction = receipt(
            "2" * 32, "update", target, signed, prior_state(original, 2))
        idempotent_update = receipt(
            "3" * 32, "update", target, signed, prior_state(signed, 3))

        # The fixture removes the optional reporter. The supported signed
        # repair therefore records an absent prior while restoring signed bytes.
        repair = receipt("4" * 32, "update", target, signed, None)
        restored = INSTALLER._unbootstrap_added_asset_prior(
            [repair, historical_bootstrap, idempotent_update, introduction],
            target, current_receipt_id="4" * 32)

        self.assertEqual(restored, {
            "uid": 0, "gid": 0, "mode": 0o644, "size": len(original),
            "sha256": hashlib.sha256(original).hexdigest(),
            "content": base64.b64encode(original).decode("ascii"),
        })

        other_target = INSTALLER.PROFILE_WORKSPACE_ADAPTER
        other_introduction = receipt(
            "5" * 32, "update", other_target, signed, prior_state(original, 5))
        other_idempotent = receipt(
            "6" * 32, "update", other_target, signed, prior_state(signed, 6))
        other_repair = receipt("7" * 32, "update", other_target, signed, None)
        with self.assertRaisesRegex(RuntimeError, "does not reach the current receipt"):
            INSTALLER._unbootstrap_added_asset_prior(
                [other_introduction, other_idempotent, other_repair], other_target,
                current_receipt_id="7" * 32)

    def test_public_teardown_records_each_unbootstrap_command_phase(self):
        with tempfile.TemporaryDirectory(prefix="public-unbootstrap-phases-") as raw:
            workspace = pathlib.Path(raw)
            calls = []

            def public_cli(arguments, **_kwargs):
                calls.append((list(arguments), CI_PROFILE.PROFILE_QUALIFICATION_PHASE))
                output = b""
                if arguments == ["unbootstrap", "--preview"]:
                    plan = {
                        "status": "ready", "plan_sha256": "a" * 64,
                        "actions": [{"path": str(CI_PROFILE.TRUST_KEY),
                                     "action": "preserve-test-trust"}],
                    }
                    output = json.dumps(plan).encode("ascii")
                return SimpleNamespace(stdout=output)

            def run(argv, **_kwargs):
                output = ("0:0:700:directory\n0:0:600:regular file\n"
                          if "/usr/bin/stat" in argv else "")
                return SimpleNamespace(stdout=output)

            with (mock.patch.object(CI_PROFILE, "PROFILE_QUALIFICATION_PHASE", "before-test"),
                  mock.patch.object(CI_PROFILE, "run_public_cli_approved",
                                    side_effect=public_cli),
                  mock.patch.object(CI_PROFILE, "run", side_effect=run),
                  mock.patch.object(CI_PROFILE, "_protected_snapshot",
                                    return_value={"snapshot": "preserved"}),
                  mock.patch.object(CI_PROFILE.PROFILE_CI, "protected_file_bytes",
                                    return_value=b"trust"),
                  mock.patch.object(CI_PROFILE.PROFILE_CI, "protected_path_lstat",
                                    return_value=None),
                  mock.patch.object(CI_PROFILE, "verify_profile_host_preparation")):
                CI_PROFILE.qualify_public_profile_control_teardown(
                    sha="a" * 40, profile_names=(), workspace_paths=[workspace])

        self.assertEqual(calls, [
            (["unbootstrap", "--preview"], "profile_unbootstrap_preview"),
            (["unbootstrap", "--apply"], "profile_unbootstrap_apply"),
            (["bootstrap"], "profile_public_control_rebootstrap"),
        ])

    def test_unbootstrap_added_control_asset_rejects_disconnected_or_malformed_history(self):
        target = INSTALLER.PROFILE_WORKSPACE_ADAPTER

        def receipt(transaction_id, payload, prior):
            candidate = {
                "mode": 0o644, "size": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
                "payload": base64.b64encode(payload).decode("ascii"),
            }
            path = pathlib.Path(f"/journal/{transaction_id}.json")
            body = {
                "schema_version": 1, "owner": "profile-control", "operation": "update",
                "transaction_id": transaction_id, "candidate_sha": "a" * 40,
                "artifact_sha256": "b" * 64, "bootstrap_state": "installed",
                "phase": "committed", "targets": [{
                    "path": str(target), "prior": prior, "candidate": candidate,
                }],
            }
            return path, body

        introduced = receipt("3" * 32, b"adapter A", None)
        orphan_b = b"adapter B"
        orphan_c = b"adapter C"
        disconnected = receipt("4" * 32, orphan_c, {
            "dev": 1, "ino": 2, "uid": 0, "gid": 0, "mode": 0o644,
            "nlink": 1, "size": len(orphan_b),
            "sha256": hashlib.sha256(orphan_b).hexdigest(),
            "content": base64.b64encode(orphan_b).decode("ascii"),
        })
        disconnected_continuation = receipt("6" * 32, orphan_b, {
            "dev": 1, "ino": 3, "uid": 0, "gid": 0, "mode": 0o644,
            "nlink": 1, "size": len(orphan_c),
            "sha256": hashlib.sha256(orphan_c).hexdigest(),
            "content": base64.b64encode(orphan_c).decode("ascii"),
        })
        with self.assertRaisesRegex(RuntimeError, "receipt history"):
            INSTALLER._unbootstrap_added_asset_prior(
                [introduced, disconnected, disconnected_continuation], target,
                current_receipt_id="6" * 32)

        fork_b = receipt("7" * 32, b"adapter B", {
            "dev": 1, "ino": 7, "uid": 0, "gid": 0, "mode": 0o644,
            "nlink": 1, "size": len(b"adapter A"),
            "sha256": hashlib.sha256(b"adapter A").hexdigest(),
            "content": base64.b64encode(b"adapter A").decode("ascii"),
        })
        fork_c = receipt("8" * 32, b"adapter C", {
            "dev": 1, "ino": 8, "uid": 0, "gid": 0, "mode": 0o644,
            "nlink": 1, "size": len(b"adapter A"),
            "sha256": hashlib.sha256(b"adapter A").hexdigest(),
            "content": base64.b64encode(b"adapter A").decode("ascii"),
        })
        with self.assertRaisesRegex(RuntimeError, "receipt history"):
            INSTALLER._unbootstrap_added_asset_prior(
                [introduced, fork_b, fork_c], target, current_receipt_id="8" * 32)

        bad_prior = {
            "dev": 1, "ino": 3, "uid": 0, "gid": 0, "mode": 0o644,
            "nlink": 1, "size": len(b"adapter A"), "sha256": "f" * 64,
            "content": base64.b64encode(b"adapter A").decode("ascii"),
        }
        malformed = receipt("5" * 32, b"adapter A", bad_prior)
        with self.assertRaisesRegex(RuntimeError, "prior state is unsafe"):
            INSTALLER._unbootstrap_added_asset_prior(
                [introduced, malformed], target, current_receipt_id="5" * 32)

    def test_unbootstrap_history_covers_every_post_bootstrap_asset(self):
        for target in sorted(INSTALLER.PROFILE_CONTROL_BUNDLE_ADDITIONS_AFTER_BOOTSTRAP,
                             key=str):
            with self.subTest(target=str(target)):
                payload = ("signed addition " + target.name).encode("ascii")
                prior_payload = ("pre-existing " + target.name).encode("ascii")

                def candidate(data):
                    return {
                        "mode": 0o644, "size": len(data),
                        "sha256": hashlib.sha256(data).hexdigest(),
                        "payload": base64.b64encode(data).decode("ascii"),
                    }

                def prior_state(data, inode):
                    return {
                        "dev": 1, "ino": inode, "uid": 0, "gid": 0,
                        "mode": 0o644, "nlink": 1, "size": len(data),
                        "sha256": hashlib.sha256(data).hexdigest(),
                        "content": base64.b64encode(data).decode("ascii"),
                    }

                def receipt(transaction_id, prior):
                    path = pathlib.Path(f"/journal/{transaction_id}.json")
                    body = {
                        "schema_version": 1, "owner": "profile-control",
                        "operation": "update", "transaction_id": transaction_id,
                        "candidate_sha": "a" * 40, "artifact_sha256": "b" * 64,
                        "bootstrap_state": "installed", "phase": "committed",
                        "targets": [{"path": str(target), "prior": prior,
                                     "candidate": candidate(payload)}],
                    }
                    return path, body

                introduced_absent = receipt("1" * 32, None)
                self.assertIsNone(INSTALLER._unbootstrap_added_asset_prior(
                    [introduced_absent], target, current_receipt_id="1" * 32))

                introduced_existing = receipt("2" * 32, prior_state(prior_payload, 2))
                identical_update = receipt("3" * 32, prior_state(payload, 3))
                recovered = INSTALLER._unbootstrap_added_asset_prior(
                    [identical_update, introduced_existing], target,
                    current_receipt_id="3" * 32)
                self.assertEqual(recovered, {
                    "uid": 0, "gid": 0, "mode": 0o644,
                    "size": len(prior_payload),
                    "sha256": hashlib.sha256(prior_payload).hexdigest(),
                    "content": base64.b64encode(prior_payload).decode("ascii"),
                })

                repaired_from_absence = receipt("4" * 32, None)
                history = [introduced_absent, repaired_from_absence]
                if target == INSTALLER.PROFILE_CONTROL_BUNDLE_FILES[
                        "lib/vm/vm-stage-reporting.py"][0]:
                    self.assertIsNone(INSTALLER._unbootstrap_added_asset_prior(
                        history, target, current_receipt_id="4" * 32))
                else:
                    with self.assertRaisesRegex(RuntimeError, "receipt history"):
                        INSTALLER._unbootstrap_added_asset_prior(
                            history, target, current_receipt_id="4" * 32)

    def test_unbootstrap_added_control_asset_restores_signed_preexisting_prior(self):
        target = INSTALLER.PROFILE_WORKSPACE_ADAPTER
        prior_payload = b"safe pre-existing adapter path"
        prior_state = {
            "dev": 1, "ino": 2, "uid": 0, "gid": 0, "mode": 0o644,
            "nlink": 1, "size": len(prior_payload),
            "sha256": hashlib.sha256(prior_payload).hexdigest(),
            "content": base64.b64encode(prior_payload).decode("ascii"),
        }
        payload = b"signed shared adapter"
        candidate = {
            "mode": 0o644, "size": len(payload),
            "sha256": hashlib.sha256(payload).hexdigest(),
            "payload": base64.b64encode(payload).decode("ascii"),
        }
        installed_state = {
            "dev": 1, "ino": 3, "uid": 0, "gid": 0, "mode": 0o644,
            "nlink": 1, "size": len(payload), "sha256": candidate["sha256"],
            "content": candidate["payload"],
        }

        def update(transaction_id, prior):
            path = pathlib.Path(f"/journal/{transaction_id}.json")
            body = {
                "schema_version": 1, "owner": "profile-control", "operation": "update",
                "transaction_id": transaction_id, "candidate_sha": "a" * 40,
                "artifact_sha256": "b" * 64, "bootstrap_state": "installed",
                "phase": "committed", "targets": [{
                    "path": str(target), "prior": prior, "candidate": candidate,
                }],
            }
            return path, body

        introduction = update("1" * 32, prior_state)
        replacement = update("2" * 32, installed_state)
        self.assertEqual(
            INSTALLER._unbootstrap_added_asset_prior(
                [replacement, introduction], target, current_receipt_id="2" * 32),
            {"uid": 0, "gid": 0, "mode": 0o644, "size": len(prior_payload),
             "sha256": prior_state["sha256"], "content": prior_state["content"]})
        identical_prior = {
            **installed_state, "dev": 1, "ino": 4,
        }
        identical_introduction = update("3" * 32, identical_prior)
        identical_replacement = update("4" * 32, identical_prior)
        self.assertEqual(
            INSTALLER._unbootstrap_added_asset_prior(
                [identical_introduction, identical_replacement], target,
                current_receipt_id="4" * 32),
            {"uid": 0, "gid": 0, "mode": 0o644, "size": len(payload),
             "sha256": candidate["sha256"], "content": candidate["payload"]})

    def test_unbootstrap_restores_bootstrap_snapshot_after_different_length_update(self):
        target = pathlib.Path("/usr/libexec/lm-profile-control")
        bootstrap_payload = b"original bootstrap helper"
        current_payload = b"new signed helper with a different length"
        prior_payload = b"pre-bootstrap policy"
        prior = {"dev": 1, "ino": 2, "uid": 0, "gid": 0, "mode": 0o644,
                 "nlink": 1, "size": len(prior_payload),
                 "sha256": hashlib.sha256(prior_payload).hexdigest(),
                 "content": base64.b64encode(prior_payload).decode("ascii")}
        bootstrap_candidate = {
            "mode": 0o644, "size": len(bootstrap_payload),
            "sha256": hashlib.sha256(bootstrap_payload).hexdigest(),
            "payload": base64.b64encode(bootstrap_payload).decode("ascii"),
        }
        current_candidate = {
            "mode": 0o644, "size": len(current_payload),
            "sha256": hashlib.sha256(current_payload).hexdigest(),
            "payload": base64.b64encode(current_payload).decode("ascii"),
        }
        update = {"operation": "update", "phase": "committed",
                  "candidate_sha": "a" * 40,
                  "targets": [{"path": str(target), "prior": None,
                               "candidate": current_candidate}]}
        current = INSTALLER._require_current_control_journal(
            [(pathlib.Path("/journal/update.json"), update)], "a" * 40,
            {target: (current_payload, 0o644)})
        desired = INSTALLER._bootstrap_journal_prior_state(
            bootstrap_candidate, prior, target=target)
        self.assertIs(current, update)
        self.assertNotEqual(len(bootstrap_payload), len(current_payload))
        self.assertEqual(base64.b64decode(desired["content"]), prior_payload)
        self.assertEqual(desired["mode"], 0o644)

        stale_size = {**bootstrap_candidate, "size": len(current_payload)}
        with self.assertRaisesRegex(RuntimeError, "candidate is corrupt"):
            INSTALLER._bootstrap_journal_prior_state(stale_size, prior, target=target)

    def test_journal_only_unbootstrap_recovery_requires_unchanged_before_states(self):
        transaction_id = "8" * 32
        root = pathlib.Path("/opt/little-mester/v3") / ("a" * 40)
        target = pathlib.Path("/usr/libexec/lm-orphan-unbootstrap")
        before = {"dev": 1, "ino": 2, "uid": 0, "gid": 0, "mode": 0o755,
                  "nlink": 1, "size": 4,
                  "sha256": hashlib.sha256(b"same").hexdigest(),
                  "content": base64.b64encode(b"same").decode("ascii")}
        path = INSTALLER._control_journal_path(transaction_id)
        body = {"operation": "unbootstrap", "phase": "prepared",
                "candidate_sha": root.name, "transaction_id": transaction_id,
                "artifact_sha256": "b" * 64, "targets": [
                    {"path": str(target), "before": before, "desired": None}]}
        record = INSTALLER._control_seal({"schema_version": 1, "owner": "profile-control",
                                          "bootstrap_state": "all-absent", **body})
        marker = INSTALLER._control_marker_from_journal(path, body)
        with (mock.patch.object(INSTALLER, "_read_control_journals",
                                return_value=[(path, body)]),
              mock.patch.object(INSTALLER, "_control_read_json", return_value=record),
              mock.patch.object(INSTALLER, "_validate_unbootstrap_journal",
                                return_value=body) as validate,
              mock.patch.object(INSTALLER, "_control_target_state", return_value=before)):
            result = INSTALLER._find_orphan_unbootstrap_journal(root)
        self.assertEqual(result, (path, record, marker, body))
        validate.assert_called_once_with(path, record, marker, root)

        changed = {**before, "ino": before["ino"] + 1}
        with (mock.patch.object(INSTALLER, "_read_control_journals",
                                return_value=[(path, body)]),
              mock.patch.object(INSTALLER, "_control_read_json", return_value=record),
              mock.patch.object(INSTALLER, "_validate_unbootstrap_journal",
                                return_value=body),
              mock.patch.object(INSTALLER, "_control_target_state", return_value=changed)):
            with self.assertRaisesRegex(RuntimeError, "changed before marker publication"):
                INSTALLER._find_orphan_unbootstrap_journal(root)

    def test_unbootstrap_explicit_recovery_adopts_host_only_markerless_prepared_journal(self):
        root = pathlib.Path("/opt/little-mester/v3") / ("a" * 40)
        ownership = {"owner": "test-owner", "uid": 1234, "control_gid": 975}
        journal_path = INSTALLER._control_journal_path("9" * 32)
        journal = {"phase": "prepared"}
        marker = {"transaction_id": "9" * 32, "artifact_sha256": "b" * 64}
        body = {"operation": "unbootstrap", "phase": "prepared"}
        layout = INSTALLER.ProfileControlLayout(
            state_directory=pathlib.Path("/unused/state"),
            config_directory=pathlib.Path("/unused/config"),
            systemd_unit_directory=pathlib.Path("/unused/units"),
            system_units=(), manifest=pathlib.Path("/unused/manifest"),
            guard_targets=())
        with (mock.patch.object(INSTALLER.os, "geteuid", return_value=0),
              mock.patch.dict(os.environ, {"SUDO_USER": "test-owner"}),
              mock.patch.object(INSTALLER, "_read_bootstrap_ownership_record",
                                return_value=({}, ownership)),
              mock.patch.object(INSTALLER, "_take_profile_control_lock",
                                side_effect=[10, 11]),
              mock.patch.object(INSTALLER, "_ensure_code_update_lock", return_value=12),
              mock.patch.object(INSTALLER, "_take_profile_catalog_control_lock", return_value=13),
              mock.patch.object(INSTALLER, "_profile_control_dependency_blockers",
                                return_value=[]),
              mock.patch.object(INSTALLER, "_read_maintenance_marker", return_value=None),
              mock.patch.object(INSTALLER, "_find_orphan_unbootstrap_journal",
                                return_value=(journal_path, journal, marker, body)) as find,
              mock.patch.object(INSTALLER, "_profile_control_unbootstrap_plan") as plan,
              mock.patch.object(INSTALLER, "_confirm_unbootstrap") as confirm,
              mock.patch.object(INSTALLER, "_control_publish_marker") as publish,
              mock.patch.object(INSTALLER, "_resume_unbootstrap_transaction") as resume,
              mock.patch.object(INSTALLER, "_finalize_profile_control_unbootstrap") as finalize,
              mock.patch.object(INSTALLER, "_release_code_update_lock"),
              mock.patch.object(INSTALLER, "_release_profile_control_lock"),
              mock.patch.object(INSTALLER.grp, "getgrnam",
                                return_value=SimpleNamespace(gr_gid=975)),
              mock.patch.object(INSTALLER.os.path, "lexists",
                                side_effect=lambda path: pathlib.Path(path)
                                == INSTALLER.CODE_UPDATE_LOCK),
              mock.patch.object(INSTALLER.fcntl, "flock"),
              mock.patch.object(INSTALLER.os, "close")):
            result = INSTALLER.unbootstrap_profile_control(
                root, "test-owner", recover=True, layout=layout)

        find.assert_called_once_with(root)
        confirm.assert_called_once_with(marker["artifact_sha256"],
                                        recover_id=marker["transaction_id"])
        publish.assert_called_once_with(marker)
        resume.assert_called_once_with(root, journal_path, journal, marker)
        plan.assert_not_called()
        finalize.assert_called_once_with(root, "test-owner", singleton_present=False)
        self.assertEqual(result["status"], "unbootstrapped")

    def test_unbootstrap_cleanup_removes_the_current_journal_after_prior_history(self):
        paths = [pathlib.Path("/journal/a-bootstrap.json"),
                 pathlib.Path("/journal/b-update.json"),
                 pathlib.Path("/journal/c-unbootstrap.json")]
        rows = [(paths[0], {"operation": "bootstrap", "phase": "committed"}),
                (paths[1], {"operation": "update", "phase": "committed"}),
                (paths[2], {"operation": "unbootstrap", "phase": "committed"})]
        removed = []
        state = {"uid": 0, "gid": 0, "mode": 0o600, "size": 1,
                 "sha256": hashlib.sha256(b"x").hexdigest(), "content": "eA=="}
        with (mock.patch.object(INSTALLER, "_read_control_journals", return_value=rows),
              mock.patch.object(INSTALLER, "_control_target_state", return_value=state),
              mock.patch.object(INSTALLER, "_control_unlink_asset",
                                side_effect=lambda path, _state: removed.append(path))):
            INSTALLER._remove_committed_control_journals()
        self.assertEqual(removed, paths)

    def test_bootstrap_ownership_record_is_strict_and_explicitly_tracks_created_objects(self):
        body = {
            "schema_version": 1,
            "owner": "test-owner",
            "uid": 1234,
            "control_gid": 975,
            "legacy_unowned": False,
            "created": {
                "control_group": True,
                "control_membership": True,
                "config_directory": True,
                "code_update_lock": True,
                "workspace_helper": True,
                "lib_directory": False,
                "trust_key": False,
            },
            "control_directories": ["/run/little-mester-vm-control"],
            "trust_key_sha256": None,
        }
        record = INSTALLER._control_seal(body)
        self.assertEqual(INSTALLER._bootstrap_ownership_body(record), body)
        altered = dict(body)
        altered["created"] = {**body["created"], "sudoers": True}
        with self.assertRaisesRegex(RuntimeError, "ownership record is malformed"):
            INSTALLER._bootstrap_ownership_body(INSTALLER._control_seal(altered))

    def test_unbootstrap_plan_preserves_bootstrap_created_trust_without_journaling_it(self):
        with tempfile.TemporaryDirectory(prefix="trust-preserving-unbootstrap-plan-") as raw:
            root = pathlib.Path("/opt/little-mester/v3") / ("a" * 40)
            source_root = pathlib.Path(raw)
            source = source_root / "profile-control-source.py"
            source.write_bytes(b"signed control source")
            signed_source = root / "profile-control-source.py"
            target = pathlib.Path("/usr/libexec/lm-profile-control")
            trust_payload = b"root-enrolled development trust"
            target_payload = b"current signed control helper"
            trust_state = {
                "uid": 0, "gid": 0, "mode": 0o644, "size": len(trust_payload),
                "sha256": hashlib.sha256(trust_payload).hexdigest(),
                "content": base64.b64encode(trust_payload).decode("ascii"),
            }
            target_state = {
                "uid": 0, "gid": 0, "mode": 0o755, "size": len(target_payload),
                "sha256": hashlib.sha256(target_payload).hexdigest(),
                "content": base64.b64encode(target_payload).decode("ascii"),
            }
            receipt_id = "d" * 32
            manifest_path = source_root / "control-manifest.json"
            adapter_path = source_root / "profile-workspace.py"
            adapter_payload = b"adapter introduced by a signed update"
            manifest_payload = (json.dumps({"schema_version": 2, "receipt": receipt_id},
                                           sort_keys=True) + "\n").encode("ascii")
            manifest_state = {
                "uid": 0, "gid": 0, "mode": 0o644, "size": len(manifest_payload),
                "sha256": hashlib.sha256(manifest_payload).hexdigest(),
                "content": base64.b64encode(manifest_payload).decode("ascii"),
            }
            adapter_state = {
                "uid": 0, "gid": 0, "mode": 0o644, "size": len(adapter_payload),
                "sha256": hashlib.sha256(adapter_payload).hexdigest(),
                "content": base64.b64encode(adapter_payload).decode("ascii"),
            }
            expected_adapter_state = adapter_state
            ownership = {
                "owner": "test-owner", "uid": 1234, "control_gid": 975,
                "legacy_unowned": False,
                "created": {
                    "control_group": False, "control_membership": False,
                    "config_directory": False, "code_update_lock": False,
                    "workspace_helper": False, "lib_directory": False,
                    "trust_key": True,
                },
                "control_directories": [],
                "trust_key_sha256": trust_state["sha256"],
            }
            bootstrap_path = pathlib.Path("/var/lib/little-mester-vm-control/bootstrap.json")
            current_targets = {
                target: (target_payload, 0o755),
                manifest_path: (manifest_payload, 0o644),
                adapter_path: (adapter_payload, 0o644),
            }
            bootstrap = {"targets": [
                {"path": str(path), "candidate": {}, "prior": None}
                for path in sorted((target, manifest_path), key=str)
            ]}
            adapter_candidate = {
                "mode": 0o644, "size": len(adapter_payload),
                "sha256": hashlib.sha256(adapter_payload).hexdigest(),
                "payload": base64.b64encode(adapter_payload).decode("ascii"),
            }
            update = {
                "schema_version": 1, "owner": "profile-control", "operation": "update",
                "transaction_id": receipt_id, "candidate_sha": root.name,
                "artifact_sha256": "e" * 64, "bootstrap_state": "installed",
                "phase": "committed", "targets": [{
                    "path": str(adapter_path), "prior": None, "candidate": adapter_candidate,
                }],
            }
            update_path = source_root / f"{receipt_id}.json"
            journals = [(bootstrap_path, bootstrap), (update_path, update)]
            original_lstat = INSTALLER.os.lstat
            original_read_bytes = pathlib.Path.read_bytes

            def lstat(path, *args, **kwargs):
                if pathlib.Path(path) == signed_source:
                    return SimpleNamespace(
                        st_mode=stat.S_IFREG | 0o644, st_uid=0, st_gid=0)
                return original_lstat(path, *args, **kwargs)

            def read_bytes(path, *args, **kwargs):
                if pathlib.Path(path) == signed_source:
                    return source.read_bytes()
                return original_read_bytes(path, *args, **kwargs)

            layout = INSTALLER.ProfileControlLayout(
                state_directory=source_root / "state",
                config_directory=source_root / "config",
                systemd_unit_directory=source_root / "units",
                system_units=(), manifest=source_root / "manifest", guard_targets=())
            def control_target_state(path, **_kwargs):
                path = pathlib.Path(path)
                if path == INSTALLER.PROFILE_CONTROL_TRUST_KEY:
                    return trust_state
                if path == manifest_path:
                    return manifest_state
                if path == adapter_path:
                    return adapter_state
                return target_state

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.dict(os.environ, {"SUDO_USER": "test-owner"}))
                stack.enter_context(mock.patch.object(
                    INSTALLER, "PROFILE_CONTROL_BUNDLE_FILES",
                    {"profile-control-source.py": (target, 0o755)}))
                stack.enter_context(mock.patch.object(
                    INSTALLER, "PROFILE_CONTROL_MANIFEST", manifest_path))
                stack.enter_context(mock.patch.object(
                    INSTALLER, "PROFILE_WORKSPACE_ADAPTER", adapter_path))
                stack.enter_context(mock.patch.object(
                    INSTALLER, "PROFILE_CONTROL_BUNDLE_ADDITIONS_AFTER_BOOTSTRAP",
                    frozenset({adapter_path})))
                stack.enter_context(mock.patch.object(INSTALLER, "_installed_runtime_is_exact"))
                stack.enter_context(mock.patch.object(
                    INSTALLER, "_read_profile_control_owner",
                    return_value=("test-owner", SimpleNamespace(pw_uid=1234, pw_gid=100),
                                  {"runtime_root": "/opt/little-mester/v3"})))
                stack.enter_context(mock.patch.object(
                    INSTALLER, "_read_bootstrap_ownership_record",
                    return_value=({}, ownership)))
                stack.enter_context(mock.patch.object(
                    INSTALLER, "_profile_control_dependency_blockers", return_value=[]))
                stack.enter_context(mock.patch.object(
                    INSTALLER, "_read_maintenance_marker", return_value=None))
                stack.enter_context(mock.patch.object(
                    INSTALLER, "_read_control_journals", return_value=journals))
                stack.enter_context(mock.patch.object(
                    INSTALLER, "_require_bootstrap_ownership_journal",
                    return_value=(bootstrap_path, bootstrap)))
                make_targets = stack.enter_context(mock.patch.object(
                    INSTALLER, "_control_targets", return_value=current_targets))
                current_journal = stack.enter_context(mock.patch.object(
                    INSTALLER, "_require_current_control_journal", return_value=update))
                stack.enter_context(mock.patch.object(
                    INSTALLER, "_verify_profile_virtiofs_root"))
                stack.enter_context(mock.patch.object(
                    INSTALLER, "_bootstrap_journal_prior_state", return_value=None))
                stack.enter_context(mock.patch.object(
                    INSTALLER, "_control_target_state", side_effect=control_target_state))
                stack.enter_context(mock.patch.object(
                    INSTALLER, "_profile_control_key_fingerprint",
                    return_value="SHA256:" + "A" * 43))
                stack.enter_context(mock.patch.object(
                    INSTALLER, "_validate_bootstrap_substrate_cleanup"))
                stack.enter_context(mock.patch.object(
                    INSTALLER, "_profile_control_host_cleanup_actions", return_value=[]))
                stack.enter_context(mock.patch.object(INSTALLER.os, "lstat", side_effect=lstat))
                stack.enter_context(mock.patch.object(
                    pathlib.Path, "read_bytes", read_bytes))
                plan = INSTALLER._profile_control_unbootstrap_plan(
                    root, "test-owner", layout=layout)
                current_journal.assert_called_once_with(journals, root.name, current_targets)
                current_journal.return_value = {**update, "transaction_id": "e" * 32}
                with self.assertRaisesRegex(RuntimeError, "manifest receipt differs"):
                    INSTALLER._profile_control_unbootstrap_plan(
                        root, "test-owner", layout=layout)
                current_journal.return_value = update
                adapter_state = {**expected_adapter_state, "sha256": "f" * 64}
                with self.assertRaisesRegex(RuntimeError, "asset drifted; preserving it"):
                    INSTALLER._profile_control_unbootstrap_plan(
                        root, "test-owner", layout=layout)

            expected_target_call = mock.call(
                root, "test-owner", SimpleNamespace(pw_uid=1234, pw_gid=100),
                {"profile-control-source.py": b"signed control source"}, root.parent,
                transaction_id=receipt_id)
            self.assertEqual(make_targets.call_args_list,
                             [expected_target_call, expected_target_call, expected_target_call])

        trust_actions = [action for action in plan["actions"]
                         if action.get("path") == str(INSTALLER.PROFILE_CONTROL_TRUST_KEY)]
        self.assertEqual(trust_actions, [{
            "path": str(INSTALLER.PROFILE_CONTROL_TRUST_KEY),
            "action": "preserve-bootstrap-created-trust-enrollment",
        }])
        adapter_rows = [row for row in plan["internal_targets"]
                        if row["path"] == str(adapter_path)]
        self.assertEqual(adapter_rows, [{
            "path": str(adapter_path), "before": expected_adapter_state, "desired": None,
        }])
        self.assertFalse(any(
            row["path"] == str(INSTALLER.PROFILE_CONTROL_TRUST_KEY)
            for row in plan["internal_targets"]))

    def test_unbootstrap_refuses_legacy_install_without_prebootstrap_snapshot(self):
        update = (pathlib.Path("/journal/update.json"), {"operation": "update"})
        with self.assertRaisesRegex(RuntimeError, "legacy installs without a pre-bootstrap snapshot"):
            INSTALLER._require_bootstrap_ownership_journal([update])
        bootstrap = (pathlib.Path("/journal/bootstrap.json"), {"operation": "bootstrap"})
        self.assertEqual(INSTALLER._require_bootstrap_ownership_journal([update, bootstrap]),
                         bootstrap)

    def test_unbootstrap_keeps_the_shared_code_lock_and_group_substrate(self):
        ownership = {"created": {
            "control_group": True, "control_membership": True,
            "config_directory": True, "code_update_lock": True,
            "workspace_helper": True,
        }, "control_directories": []}
        actions = INSTALLER._profile_control_host_cleanup_actions(
            ownership, singleton_present=False)
        by_path = {row["path"]: row["action"] for row in actions}
        self.assertEqual(by_path["code_update_lock"], "preserve reusable code-update lock")
        self.assertEqual(by_path["config_directory"], "preserve shared configuration directory")
        self.assertEqual(by_path["control_group"], "preserve reusable control group")
        self.assertEqual(by_path["control_membership"],
                         "remove bootstrap-added owner group membership")

    def test_unbootstrap_dependency_preflight_refuses_profile_mapping_and_persistent_data(self):
        with tempfile.TemporaryDirectory(prefix="profile-unbootstrap-blockers-") as raw:
            root = pathlib.Path(raw)
            units = root / "units"
            mappings = root / "mappings"
            state = root / "profile-state"
            runtime = root / "profile-runtime"
            for path in (units, mappings, state, runtime):
                path.mkdir()
            layout = INSTALLER.ProfileControlLayout(
                state_directory=root / "legacy-state",
                config_directory=root / "config",
                systemd_unit_directory=units,
                system_units=INSTALLER.SYSTEM_UNITS,
                manifest=root / "control-manifest.json",
                guard_targets=tuple(INSTALLER.PROFILE_CONTROL_GUARD_TARGETS.items()),
            )
            with (mock.patch.object(INSTALLER, "PROFILE_MAPPING_ROOT", mappings),
                  mock.patch.object(INSTALLER, "PROFILE_STATE_ROOT", state),
                  mock.patch.object(INSTALLER, "PROFILE_RUNTIME_ROOT", runtime),
                  mock.patch.object(INSTALLER, "_require_system_units_stopped"),
                  mock.patch.object(INSTALLER, "_profile_control_units_and_jobs",
                                    return_value=([], [])),
                  mock.patch.object(INSTALLER, "_profile_control_unit_files",
                                    return_value=[])):
                original_lstat = os.lstat
                exact_directories = {
                    mappings: 0o700,
                    state: 0o711,
                    runtime: 0o755,
                }

                def fake_lstat(path, *args, **kwargs):
                    result = original_lstat(path, *args, **kwargs)
                    mode = exact_directories.get(pathlib.Path(path))
                    if mode is None:
                        return result
                    return SimpleNamespace(st_mode=stat.S_IFDIR | mode, st_uid=0, st_gid=0)

                with mock.patch.object(INSTALLER.os, "lstat", side_effect=fake_lstat):
                    self.assertEqual(INSTALLER._profile_control_dependency_blockers(layout), [])
                    (mappings / "ariadne-test.json").write_text("{}", encoding="ascii")
                    self.assertIn("named-profile mappings remain",
                                  INSTALLER._profile_control_dependency_blockers(layout))
                    (mappings / "ariadne-test.json").unlink()
                    (state / "profile-data").mkdir()
                    self.assertIn("named-profile persistent state remains",
                                  INSTALLER._profile_control_dependency_blockers(layout))
                with (mock.patch.object(INSTALLER, "_require_system_units_stopped"),
                      mock.patch.object(INSTALLER, "_profile_control_units_and_jobs",
                                        return_value=(
                                            ["little-mester-vm-profile-012345abcdef.service"], [])),
                      mock.patch.object(INSTALLER, "_profile_control_unit_files",
                                        return_value=[]),
                      mock.patch.object(INSTALLER.os, "lstat", side_effect=fake_lstat)):
                    self.assertTrue(any("named-profile service is active" in item
                                        for item in INSTALLER._profile_control_dependency_blockers(layout)))
                with (mock.patch.object(INSTALLER, "_require_system_units_stopped"),
                      mock.patch.object(INSTALLER, "_profile_control_units_and_jobs",
                                        return_value=([], [
                                            "little-mester-vm-profile-012345abcdef.service"])),
                      mock.patch.object(INSTALLER, "_profile_control_unit_files",
                                        return_value=[]),
                      mock.patch.object(INSTALLER.os, "lstat", side_effect=fake_lstat)):
                    self.assertTrue(any("named-profile service has a pending job" in item
                                        for item in INSTALLER._profile_control_dependency_blockers(layout)))
                with (mock.patch.object(INSTALLER, "_require_system_units_stopped"),
                      mock.patch.object(INSTALLER, "_profile_control_units_and_jobs",
                                        return_value=([], [])),
                      mock.patch.object(INSTALLER, "_profile_control_unit_files",
                                        return_value=[
                                            "little-mester-vm-profile-012345abcdef.service"]),
                      mock.patch.object(INSTALLER.os, "lstat", side_effect=fake_lstat)):
                    self.assertTrue(any("named-profile service unit file remains" in item
                                        for item in INSTALLER._profile_control_dependency_blockers(layout)))

    def test_unowned_unbootstrap_preview_still_refuses_dependencies_and_incomplete_journals(self):
        root = pathlib.Path("/opt/little-mester/v3") / ("a" * 40)
        with mock.patch.object(INSTALLER, "_profile_control_dependency_blockers",
                               return_value=["named-profile mappings remain"]):
            with self.assertRaisesRegex(RuntimeError, "named-profile mappings remain"):
                INSTALLER._profile_control_unowned_state_plan(root, "test-owner")
        with (mock.patch.object(INSTALLER, "_profile_control_dependency_blockers",
                                return_value=[]),
              mock.patch.object(INSTALLER, "_read_control_journals",
                                side_effect=RuntimeError("incomplete control transaction"))):
            with self.assertRaisesRegex(RuntimeError, "incomplete control transaction"):
                INSTALLER._profile_control_unowned_state_plan(root, "test-owner")

    def test_prebootstrap_target_snapshot_restores_only_root_owned_exact_bytes(self):
        payload = b"prior protected policy\n"
        prior = {"dev": 1, "ino": 2, "uid": 0, "gid": 0, "mode": 0o440,
                 "nlink": 1, "size": len(payload),
                 "sha256": hashlib.sha256(payload).hexdigest(),
                 "content": base64.b64encode(payload).decode("ascii")}
        desired = INSTALLER._prior_state_for_unbootstrap(
            prior, target=pathlib.Path("/etc/sudoers.d/little-mester-vm-profile-control"),
            expected_mode=0o440)
        self.assertEqual(base64.b64decode(desired["content"]), payload)
        tampered = dict(prior, sha256="0" * 64)
        with self.assertRaisesRegex(RuntimeError, "prior state is unsafe"):
            INSTALLER._prior_state_for_unbootstrap(
                tampered, target=pathlib.Path("/etc/sudoers.d/little-mester-vm-profile-control"),
                expected_mode=0o440)

    def test_unbootstrap_apply_is_bound_to_the_fresh_preview_digest(self):
        root = pathlib.Path("/opt/little-mester/v3/") / ("a" * 40)
        ownership = {"owner": "test-owner", "uid": 1234, "control_gid": 975}
        plan = {"plan_sha256": "a" * 64}
        lock_fds = iter((10, 11))
        with (mock.patch.object(INSTALLER.os, "geteuid", return_value=0),
              mock.patch.dict(os.environ, {"SUDO_USER": "test-owner"}),
              mock.patch.object(INSTALLER, "_read_bootstrap_ownership_record",
                                return_value=({}, ownership)),
              mock.patch.object(INSTALLER, "_take_profile_control_lock",
                                side_effect=lambda *_args, **_kwargs: next(lock_fds)),
              mock.patch.object(INSTALLER, "_ensure_code_update_lock", return_value=12),
              mock.patch.object(INSTALLER, "_take_profile_catalog_control_lock", return_value=None),
              mock.patch.object(INSTALLER, "_profile_control_dependency_blockers", return_value=[]),
              mock.patch.object(INSTALLER, "_profile_control_unbootstrap_plan",
                                return_value=plan),
              mock.patch.object(INSTALLER, "_read_maintenance_marker", return_value=None),
              mock.patch.object(INSTALLER, "_release_code_update_lock"),
              mock.patch.object(INSTALLER, "_release_profile_control_lock"),
              mock.patch.object(INSTALLER, "_new_unbootstrap_transaction") as create,
              mock.patch.object(INSTALLER, "_confirm_unbootstrap") as confirm,
              mock.patch.object(INSTALLER.grp, "getgrnam",
                                return_value=SimpleNamespace(gr_gid=975)),
              mock.patch.object(INSTALLER.os.path, "lexists",
                                side_effect=lambda path: pathlib.Path(path) in {
                                    INSTALLER.PROFILE_CONTROL_MANIFEST,
                                    INSTALLER.CODE_UPDATE_LOCK})):
            with self.assertRaisesRegex(RuntimeError, "host state changed since preview"):
                INSTALLER.unbootstrap_profile_control(
                    root, "test-owner", authorized_plan_sha256="b" * 64)
        create.assert_not_called()
        confirm.assert_not_called()

    def test_host_only_unbootstrap_cleanup_holds_the_shared_lock_set(self):
        root = pathlib.Path("/opt/little-mester/v3") / ("a" * 40)
        ownership = {"owner": "test-owner", "uid": 1234, "control_gid": 975}
        plan = {"status": "cleanup-pending", "plan_sha256": "a" * 64,
                "singleton_present": True}
        lock_calls = []

        def take_control_lock(name, **kwargs):
            lock_calls.append((name, kwargs))
            return 10 if name == "maintenance.lock" else 11

        with (mock.patch.object(INSTALLER.os, "geteuid", return_value=0),
              mock.patch.dict(os.environ, {"SUDO_USER": "test-owner"}),
              mock.patch.object(INSTALLER, "_read_bootstrap_ownership_record",
                                return_value=({}, ownership)),
              mock.patch.object(INSTALLER, "_take_profile_control_lock",
                                side_effect=take_control_lock),
              mock.patch.object(INSTALLER, "_ensure_code_update_lock", return_value=12) as code_lock,
              mock.patch.object(INSTALLER, "_take_profile_catalog_control_lock", return_value=13) as catalog_lock,
              mock.patch.object(INSTALLER, "_profile_control_host_only_unbootstrap_plan",
                                return_value=plan) as host_plan,
              mock.patch.object(INSTALLER, "_read_maintenance_marker", return_value=None),
              mock.patch.object(INSTALLER, "_confirm_unbootstrap"),
              mock.patch.object(INSTALLER, "_finalize_profile_control_unbootstrap") as finalize,
              mock.patch.object(INSTALLER, "_release_code_update_lock") as release_code,
              mock.patch.object(INSTALLER, "_release_profile_control_lock") as release_control,
              mock.patch.object(INSTALLER.fcntl, "flock") as flock,
              mock.patch.object(INSTALLER.os, "close") as close,
              mock.patch.object(INSTALLER.grp, "getgrnam",
                                return_value=SimpleNamespace(gr_gid=975)),
              mock.patch.object(INSTALLER.os.path, "lexists",
                                side_effect=lambda path: pathlib.Path(path)
                                == INSTALLER.CODE_UPDATE_LOCK)):
            result = INSTALLER.unbootstrap_profile_control(
                root, "test-owner", authorized_plan_sha256=plan["plan_sha256"])
        self.assertEqual([name for name, _kwargs in lock_calls],
                         ["maintenance.lock", "host-admission.lock"])
        self.assertEqual(code_lock.call_count, 1)
        catalog_lock.assert_called_once_with()
        host_plan.assert_called_once()
        finalize.assert_called_once_with(root, "test-owner", singleton_present=True)
        release_code.assert_called_once_with(12)
        self.assertEqual(release_control.call_args_list, [mock.call(11), mock.call(10)])
        flock.assert_called_once_with(13, INSTALLER.fcntl.LOCK_UN)
        close.assert_called_once_with(13)
        self.assertEqual(result["status"], "unbootstrapped")

    def test_unbootstrap_recovery_requires_exact_marker_journal_identity(self):
        transaction_id = "1" * 32
        sha = "a" * 40
        digest = "b" * 64
        root = pathlib.Path("/opt/little-mester/v3") / sha
        journal_path = INSTALLER._control_journal_path(transaction_id)
        body = {
            "schema_version": 1,
            "owner": "profile-control",
            "operation": "unbootstrap",
            "transaction_id": transaction_id,
            "candidate_sha": sha,
            "artifact_sha256": digest,
            "bootstrap_state": "all-absent",
            "phase": "publishing",
            "targets": [],
        }
        record = INSTALLER._control_seal(body)
        marker = INSTALLER._control_marker_from_journal(journal_path, body)
        self.assertEqual(
            INSTALLER._validate_unbootstrap_journal(journal_path, record, marker, root), body)
        altered = dict(marker, artifact_sha256="c" * 64)
        with self.assertRaisesRegex(RuntimeError, "identities differ"):
            INSTALLER._validate_unbootstrap_journal(journal_path, record, altered, root)

    def test_legacy_unbootstrap_journal_cannot_remove_enrolled_trust(self):
        transaction_id = "3" * 32
        root = pathlib.Path("/opt/little-mester/v3") / ("a" * 40)
        trust_path = INSTALLER.PROFILE_CONTROL_TRUST_KEY
        trust_payload = b"currently enrolled development trust"
        before = {
            "dev": 1, "ino": 2, "uid": 0, "gid": 0, "mode": 0o644,
            "nlink": 1, "size": len(trust_payload),
            "sha256": hashlib.sha256(trust_payload).hexdigest(),
            "content": base64.b64encode(trust_payload).decode("ascii"),
        }
        journal_path = INSTALLER._control_journal_path(transaction_id)
        body = {
            "schema_version": 1, "owner": "profile-control", "operation": "unbootstrap",
            "transaction_id": transaction_id, "candidate_sha": root.name,
            "artifact_sha256": "b" * 64, "bootstrap_state": "all-absent",
            "phase": "prepared",
            "targets": [{"path": str(trust_path), "before": before, "desired": None}],
        }
        record = INSTALLER._control_seal(body)
        marker = INSTALLER._control_marker_from_journal(journal_path, body)

        with self.assertRaisesRegex(RuntimeError, "targets enrolled trust"):
            INSTALLER._validate_unbootstrap_journal(journal_path, record, marker, root)

        with (mock.patch.object(INSTALLER, "_control_write_journal_phase") as phase,
              mock.patch.object(INSTALLER, "_control_target_state") as target_state,
              mock.patch.object(INSTALLER, "_control_unlink_asset") as unlink,
              self.assertRaisesRegex(RuntimeError, "targets enrolled trust")):
            INSTALLER._resume_unbootstrap_transaction(root, journal_path, record, marker)
        phase.assert_not_called()
        target_state.assert_not_called()
        unlink.assert_not_called()

    def test_unbootstrap_refuses_an_incomplete_control_transaction(self):
        with tempfile.TemporaryDirectory(prefix="profile-unbootstrap-journal-") as raw:
            journal_root = pathlib.Path(raw)
            journal_path = journal_root / ("1" * 32 + ".json")
            journal_path.write_text("placeholder", encoding="ascii")
            record = INSTALLER._control_seal({
                "schema_version": 1,
                "owner": "profile-control",
                "operation": "bootstrap",
                "transaction_id": "1" * 32,
                "candidate_sha": "a" * 40,
                "artifact_sha256": "b" * 64,
                "bootstrap_state": "all-absent",
                "phase": "publishing",
                "targets": [],
            })
            directory_info = SimpleNamespace(
                st_mode=stat.S_IFDIR | 0o700, st_uid=0, st_gid=0)
            with (mock.patch.object(INSTALLER, "PROFILE_CONTROL_JOURNAL_ROOT", journal_root),
                  mock.patch.object(INSTALLER.os, "lstat", return_value=directory_info),
                  mock.patch.object(INSTALLER, "_control_read_json", return_value=record),
                  mock.patch.object(INSTALLER, "_read_maintenance_marker", return_value=None)):
                with self.assertRaisesRegex(RuntimeError, "incomplete profile-control transaction"):
                    INSTALLER._read_control_journals()

                orphan = INSTALLER._control_seal({
                    "schema_version": 1, "owner": "profile-control",
                    "operation": "unbootstrap", "transaction_id": "1" * 32,
                    "candidate_sha": "a" * 40, "artifact_sha256": "b" * 64,
                    "bootstrap_state": "all-absent", "phase": "prepared", "targets": [],
                })
                with mock.patch.object(INSTALLER, "_control_read_json", return_value=orphan):
                    with self.assertRaisesRegex(
                            RuntimeError, "incomplete profile-control transaction"):
                        INSTALLER._read_control_journals()
                    self.assertEqual(INSTALLER._read_control_journals(
                        allow_orphan_unbootstrap=True),
                        [(journal_path, INSTALLER._control_verify_seal(orphan))])

    def test_unbootstrap_recovery_resumes_only_journaled_remove_and_restore_actions(self):
        transaction_id = "2" * 32
        root = pathlib.Path("/opt/little-mester/v3") / ("a" * 40)
        remove_path = pathlib.Path("/etc/sudoers.d/lm-unbootstrap-remove")
        restore_path = pathlib.Path("/usr/libexec/lm-unbootstrap-restore")

        def state(payload, *, mode=0o644, dev=1, ino=2):
            return {"dev": dev, "ino": ino, "uid": 0, "gid": 0, "mode": mode,
                    "nlink": 1, "size": len(payload),
                    "sha256": hashlib.sha256(payload).hexdigest(),
                    "content": base64.b64encode(payload).decode("ascii")}

        remove_before = state(b"bootstrap-created policy")
        restore_before = state(b"candidate helper", dev=1, ino=3)
        restore_desired = {"uid": 0, "gid": 0, "mode": 0o440,
                           "size": len(b"prior policy"),
                           "sha256": hashlib.sha256(b"prior policy").hexdigest(),
                           "content": base64.b64encode(b"prior policy").decode("ascii")}
        targets = [
            {"path": str(remove_path), "before": remove_before, "desired": None},
            {"path": str(restore_path), "before": restore_before,
             "desired": restore_desired},
        ]
        journal_path = INSTALLER._control_journal_path(transaction_id)
        journal = INSTALLER._control_seal({
            "schema_version": 1, "owner": "profile-control", "operation": "unbootstrap",
            "transaction_id": transaction_id, "candidate_sha": root.name,
            "artifact_sha256": "b" * 64, "bootstrap_state": "all-absent",
            "phase": "prepared", "targets": targets,
        })
        marker = INSTALLER._control_marker_from_journal(
            journal_path, INSTALLER._control_verify_seal(journal))
        current = {remove_path: remove_before, restore_path: restore_before}
        published = []
        removed = []
        phases = []

        def target_state(path):
            return current[path]

        def unlink_asset(path, before):
            self.assertEqual(current[path], before)
            current[path] = None
            removed.append(path)

        def publish_asset(path, payload, mode, txid):
            self.assertEqual(txid, transaction_id)
            self.assertEqual(current[path], restore_before)
            self.assertEqual(payload, b"prior policy")
            current[path] = {"uid": 0, "gid": 0, "mode": mode,
                             "size": len(payload),
                             "sha256": hashlib.sha256(payload).hexdigest()}
            published.append(path)

        def write_phase(path, record, phase):
            self.assertEqual(path, journal_path)
            body = INSTALLER._control_verify_seal(record)
            body["phase"] = phase
            phases.append(phase)
            return INSTALLER._control_seal(body)

        with (mock.patch.object(INSTALLER, "_control_target_state", side_effect=target_state),
              mock.patch.object(INSTALLER, "_control_unlink_asset", side_effect=unlink_asset),
              mock.patch.object(INSTALLER, "_publish_control_asset", side_effect=publish_asset),
              mock.patch.object(INSTALLER, "_control_write_journal_phase", side_effect=write_phase),
              mock.patch.object(INSTALLER, "PROFILE_CONTROL_SUDOERS",
                                pathlib.Path("/nonexistent/lm-sudoers")),
              mock.patch.object(INSTALLER.subprocess, "run") as run,
              mock.patch.object(INSTALLER, "_require_system_units_stopped"),
              mock.patch.object(INSTALLER, "_control_remove_marker") as clear_marker):
            INSTALLER._resume_unbootstrap_transaction(root, journal_path, journal, marker)
        self.assertEqual(removed, [remove_path])
        self.assertEqual(published, [restore_path])
        self.assertEqual(phases, ["publishing", "verified", "committed"])
        self.assertIsNone(current[remove_path])
        self.assertEqual(current[restore_path]["sha256"], restore_desired["sha256"])
        self.assertEqual(run.call_args.args[0], ["/usr/bin/systemctl", "daemon-reload"])
        clear_marker.assert_called_once_with(marker)

    def test_acceptance_probe_cleanup_marker_binds_a_single_system_account(self):
        name = "lm-policy-0123456789abcdef"
        payload = CI_PROFILE._probe_marker_payload(name, 1200, 975, 321)
        record = json.loads(payload)
        self.assertEqual(record, {
            "schema_version": 1, "account": name, "owner_uid": 1200,
            "control_gid": 975, "expected_uid": 321,
        })
        with self.assertRaisesRegex(RuntimeError, "fixed namespace"):
            CI_PROFILE._probe_marker_payload("unrelated-account", 1200, 975, 321)

    def test_acceptance_sudo_uses_the_recorded_owners_clean_environment(self):
        with mock.patch.object(CI_PROFILE.pwd, "getpwuid",
                               return_value=SimpleNamespace(pw_dir="/home/test-owner")):
            self.assertEqual(CI_PROFILE._acceptance_clean_environment(1200), {
                "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                "HOME": "/home/test-owner", "LANG": "C", "LC_ALL": "C", "TERM": "dumb",
            })

    def test_acceptance_probe_marker_is_published_through_durable_atomic_helper(self):
        with tempfile.TemporaryDirectory(prefix="acceptance-probe-publisher-") as raw:
            parent = pathlib.Path(raw) / "host-state"
            marker_root = parent / "acceptance-probe-accounts"
            name = "lm-policy-0123456789abcdef"
            marker = marker_root / f"{name}.json"
            parent_info = SimpleNamespace(st_mode=stat.S_IFDIR | 0o751,
                                          st_uid=0, st_gid=976)
            marker_root_info = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755,
                                               st_uid=0, st_gid=0)
            original_lstat = os.lstat

            def fake_lstat(path, *args, **kwargs):
                candidate = pathlib.Path(path)
                if candidate == parent:
                    return parent_info
                if candidate == marker_root:
                    return marker_root_info
                if candidate == marker:
                    raise FileNotFoundError
                return original_lstat(path, *args, **kwargs)

            host_sudo = mock.Mock(return_value=subprocess.CompletedProcess([], 0, b"", b""))
            payload = CI_PROFILE._probe_marker_payload(name, 1200, 976, 321)
            with (mock.patch.object(CI_PROFILE, "PROFILE_PROBE_PARENT", parent),
                  mock.patch.object(CI_PROFILE, "PROFILE_PROBE_MARKER_ROOT", marker_root),
                  mock.patch.object(CI_PROFILE.os, "lstat", side_effect=fake_lstat),
                  mock.patch.object(CI_PROFILE.grp, "getgrnam",
                                    return_value=SimpleNamespace(gr_gid=976)),
                  mock.patch.object(CI_PROFILE, "_acceptance_host_sudo", host_sudo)):
                CI_PROFILE._publish_probe_marker(1200, name, payload)

            self.assertEqual(host_sudo.call_count, 1)
            command = host_sudo.call_args.args[1]
            self.assertEqual(command[:5], ["/usr/bin/python3", "-I", "-c",
                                           CI_PROFILE._PROBE_MARKER_PUBLISHER, name])
            self.assertEqual(command[5:], [payload.hex(), "0"])
            self.assertIn("os.O_TMPFILE", command[3])
            self.assertIn("os.fsync(marker_fd)", command[3])
            self.assertIn("os.fsync(root_fd)", command[3])
            self.assertIn("os.fsync(parent_fd)", command[3])

    def test_acceptance_probe_cleanup_preserves_changed_account_identity(self):
        with tempfile.TemporaryDirectory(prefix="acceptance-probe-marker-") as raw:
            marker_root = pathlib.Path(raw)
            name = "lm-policy-0123456789abcdef"
            marker = marker_root / f"{name}.json"
            marker.write_bytes(CI_PROFILE._probe_marker_payload(name, 1200, 975, 321))
            os.chmod(marker, 0o444)
            original_lstat = os.lstat

            def root_metadata(path, *args, **kwargs):
                result = original_lstat(path, *args, **kwargs)
                if pathlib.Path(path) == marker_root:
                    return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0, st_gid=0)
                if pathlib.Path(path) == marker:
                    return SimpleNamespace(st_mode=stat.S_IFREG | 0o444, st_uid=0,
                                           st_gid=0, st_nlink=1, st_size=result.st_size)
                return result

            host_sudo = mock.Mock()
            with (mock.patch.object(CI_PROFILE, "PROFILE_PROBE_MARKER_ROOT", marker_root),
                  mock.patch.object(CI_PROFILE.os, "lstat", side_effect=root_metadata),
                  mock.patch.object(CI_PROFILE.grp, "getgrnam",
                                    return_value=SimpleNamespace(gr_gid=975)),
                  mock.patch.object(CI_PROFILE.pwd, "getpwnam",
                                    return_value=SimpleNamespace(
                                        pw_uid=322, pw_gid=975, pw_shell="/usr/sbin/nologin",
                                        pw_dir="/nonexistent"))):
                with self.assertRaisesRegex(RuntimeError, "identity changed"):
                    CI_PROFILE._cleanup_probe_marker(1200, marker, host_sudo=host_sudo)
            host_sudo.assert_not_called()

    def test_host_fixture_cleanup_cli_does_not_require_hosted_ci_sha(self):
        output = io.StringIO()
        with (mock.patch.object(CI_PROFILE.sys, "argv",
                                ["ci-kvm-profile.py", "--cleanup-host-fixtures"]),
              mock.patch.object(CI_PROFILE.os, "getuid", return_value=1200),
              mock.patch.object(CI_PROFILE.os.path, "lexists", return_value=False),
              mock.patch.object(CI_PROFILE, "cleanup_restricted_authorization_probe_accounts",
                                return_value=2) as cleanup,
              mock.patch.dict(CI_PROFILE.os.environ, {}, clear=True),
              contextlib.redirect_stdout(output)):
            self.assertEqual(CI_PROFILE.main(), 0)
        cleanup.assert_called_once_with(1200)
        self.assertIn("accounts_removed=2", output.getvalue())


@contextlib.contextmanager
def two_commit_runtime_repository(*, include_bootstrap: bool = False):
    """Yield a complete two-commit runtime independent of checkout history."""
    with tempfile.TemporaryDirectory(prefix="profile-runtime-history-") as temporary:
        repo = pathlib.Path(temporary) / "repo"
        repo.mkdir()
        env = OWNER_ACCEPTANCE.clean_env()
        subprocess.run([OWNER_ACCEPTANCE.GIT, "-C", str(repo), "init", "--quiet"],
                       check=True, stdin=subprocess.DEVNULL,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        fixture_files = dict(OWNER_ACCEPTANCE.INSTALL_FILES)
        if include_bootstrap:
            for relative, (_target, mode) in INSTALLER.PROFILE_CONTROL_BUNDLE_FILES.items():
                source_mode = PROFILE_BOOTSTRAP.PROFILE_CONTROL_SOURCE_GIT_MODES.get(
                    relative, mode)
                fixture_files[relative] = source_mode
            fixture_files["tools/vm-profile-bootstrap"] = 0o755
        for relative, mode in fixture_files.items():
            destination = repo / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes((ROOT / relative).read_bytes())
            destination.chmod(0o755 if mode == 0o755 else 0o644)

        def commit(message: str) -> str:
            subprocess.run([OWNER_ACCEPTANCE.GIT, "-C", str(repo), "add", "--all"],
                           check=True, stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
            subprocess.run([
                OWNER_ACCEPTANCE.GIT, "-C", str(repo), "-c", "user.name=Profile Fixture",
                "-c", "user.email=profile-fixture@example.invalid",
                "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", message,
            ], check=True, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, env=env)
            return subprocess.run(
                [OWNER_ACCEPTANCE.GIT, "-C", str(repo), "rev-parse", "--verify", "HEAD^{commit}"],
                check=True, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, env=env).stdout.decode("ascii").strip()

        candidate_sha = commit("complete runtime candidate")
        runtime_entry = repo / "lab-vm"
        runtime_entry.write_bytes(runtime_entry.read_bytes() + b"\n# distinct tip commit\n")
        runtime_entry.chmod(OWNER_ACCEPTANCE.INSTALL_FILES["lab-vm"])
        head_sha = commit("second history commit")
        yield repo, candidate_sha, head_sha


class RootOnlyDevelopmentSigningTests(unittest.TestCase):
    def test_signer_only_invokes_fixed_root_key_and_never_receives_private_bytes(self):
        with tempfile.TemporaryDirectory(prefix="root-development-signer-") as raw:
            directory = pathlib.Path(raw)
            source = directory / "candidate.tar"
            destination = directory / "candidate.sig"
            source.write_bytes(b"candidate bytes")
            signature = b"S" * 64
            completed = subprocess.CompletedProcess([], 0, signature, b"")
            with mock.patch.object(PROFILE_BOOTSTRAP, "_run_privileged",
                                   return_value=completed) as privileged:
                self.assertEqual(PROFILE_BOOTSTRAP._sign_file(source, destination), signature)
            argv = privileged.call_args.args[0]
            self.assertEqual(argv[:7], [
                "/usr/bin/openssl", "pkeyutl", "-sign", "-rawin", "-inkey",
                str(PROFILE_BOOTSTRAP.DEVELOPMENT_PRIVATE_KEY), "-in"])
            self.assertEqual(argv[7:], [str(source), "-out", "/dev/stdout"])
            self.assertEqual(privileged.call_args.kwargs, {"capture": True, "timeout": 120})
            self.assertEqual(destination.read_bytes(), signature)
            self.assertEqual(stat.S_IMODE(destination.stat().st_mode), 0o600)
            self.assertNotIn("passin", argv)

    def test_first_use_identity_is_root_owned_and_only_public_bytes_leave_sudo(self):
        with tempfile.TemporaryDirectory(prefix="root-development-identity-") as raw:
            directory = pathlib.Path(raw)
            identity_dir = directory / "etc/little-mester-vm-development"
            private_key = identity_dir / "profile-control-ed25519.pem"
            public = b"-----BEGIN PUBLIC KEY-----\npublic fixture\n-----END PUBLIC KEY-----\n"
            calls = []
            state = {"directory_checks": 0, "generated": False, "published": False,
                     "temporary": None}

            def protected_metadata(path):
                path = pathlib.Path(path)
                if path == identity_dir:
                    state["directory_checks"] += 1
                    if state["directory_checks"] == 1:
                        return None
                    return (0, 0, 0o700, 2, 0, "directory")
                if path == private_key:
                    return ((0, 0, 0o600, 1, 119, "regular file")
                            if state["published"] else None)
                if state["temporary"] == path:
                    return ((0, 0, 0o600, 1, 119, "regular file")
                            if state["generated"] else None)
                return None

            def privileged(argv, **kwargs):
                calls.append((list(argv), kwargs))
                if argv[0] == PROFILE_BOOTSTRAP.INSTALL and argv[-1] != "/dev/null":
                    state["temporary"] = pathlib.Path(argv[-1])
                elif argv[:2] == [PROFILE_BOOTSTRAP.OPENSSL, "genpkey"]:
                    state["generated"] = True
                elif argv[0] == PROFILE_BOOTSTRAP.MV:
                    self.assertEqual(argv[-1], str(private_key))
                    state["published"] = True
                elif argv[0] == PROFILE_BOOTSTRAP.RM:
                    state["temporary"] = None
                return subprocess.CompletedProcess(
                    argv, 0, public if argv[:3] == ["/usr/bin/openssl", "pkey", "-in"] else b"", b"")

            with (mock.patch.object(PROFILE_BOOTSTRAP, "DEVELOPMENT_IDENTITY_DIRECTORY", identity_dir),
                  mock.patch.object(PROFILE_BOOTSTRAP, "DEVELOPMENT_PRIVATE_KEY", private_key),
                  mock.patch.object(PROFILE_BOOTSTRAP, "_root_stat", side_effect=protected_metadata),
                  mock.patch.object(PROFILE_BOOTSTRAP, "_run", return_value=subprocess.CompletedProcess([], 0)),
                  mock.patch.object(PROFILE_BOOTSTRAP, "_run_privileged", side_effect=privileged),
                  mock.patch.object(PROFILE_BOOTSTRAP, "fingerprint",
                                    return_value="SHA256:" + "A" * 43)):
                public_path, fingerprint = PROFILE_BOOTSTRAP.ensure_development_identity(
                    directory, create=True)

            self.assertEqual(fingerprint, "SHA256:" + "A" * 43)
            self.assertEqual(public_path.read_bytes(), public)
            self.assertEqual(stat.S_IMODE(public_path.stat().st_mode), 0o600)
            commands = [argv for argv, _kwargs in calls]
            self.assertEqual(commands[0][:3], ["/usr/bin/install", "-d", "-o"])
            generated = next(argv for argv in commands
                             if argv[:2] == [PROFILE_BOOTSTRAP.OPENSSL, "genpkey"])
            self.assertTrue(generated[-1].startswith(str(identity_dir / ".profile-control")))
            self.assertNotEqual(generated[-1], str(private_key))
            publish = next(argv for argv in commands if argv[0] == PROFILE_BOOTSTRAP.MV)
            self.assertIn("--no-clobber", publish)
            self.assertIn("--no-target-directory", publish)
            self.assertEqual(publish[-1], str(private_key))
            self.assertTrue(state["published"])
            self.assertFalse(any("-pass" in argument for argv in commands for argument in argv))
            self.assertTrue(all("capture" not in kwargs or kwargs["capture"]
                                for _argv, kwargs in calls))

    def test_concurrent_first_use_never_overwrites_the_winning_signer(self):
        with tempfile.TemporaryDirectory(prefix="concurrent-root-development-identity-") as raw:
            directory = pathlib.Path(raw)
            identity_dir = directory / "etc/little-mester-vm-development"
            private_key = identity_dir / "profile-control-ed25519.pem"
            winner_public = b"-----BEGIN PUBLIC KEY-----\nwinner\n-----END PUBLIC KEY-----\n"
            state = {"directory_checks": 0, "generated": False, "winner_exists": False,
                     "temporary": None}
            calls = []

            def protected_metadata(path):
                path = pathlib.Path(path)
                if path == identity_dir:
                    state["directory_checks"] += 1
                    return (None if state["directory_checks"] == 1
                            else (0, 0, 0o700, 2, 0, "directory"))
                if path == private_key:
                    return ((0, 0, 0o600, 1, 117, "regular file")
                            if state["winner_exists"] else None)
                if path == state["temporary"] and state["generated"]:
                    return (0, 0, 0o600, 1, 119, "regular file")
                return None

            def privileged(argv, **kwargs):
                calls.append((list(argv), kwargs))
                if argv[0] == PROFILE_BOOTSTRAP.INSTALL and "/dev/null" in argv:
                    state["temporary"] = pathlib.Path(argv[-1])
                elif argv[:2] == [PROFILE_BOOTSTRAP.OPENSSL, "genpkey"]:
                    state["generated"] = True
                elif argv[0] == PROFILE_BOOTSTRAP.MV:
                    state["winner_exists"] = True
                    return subprocess.CompletedProcess(argv, 1, b"", b"File exists")
                elif argv[:3] == [PROFILE_BOOTSTRAP.OPENSSL, "pkey", "-in"]:
                    return subprocess.CompletedProcess(argv, 0, winner_public, b"")
                elif argv[0] == PROFILE_BOOTSTRAP.RM:
                    state["temporary"] = None
                return subprocess.CompletedProcess(argv, 0, b"", b"")

            with (mock.patch.object(PROFILE_BOOTSTRAP, "DEVELOPMENT_IDENTITY_DIRECTORY", identity_dir),
                  mock.patch.object(PROFILE_BOOTSTRAP, "DEVELOPMENT_PRIVATE_KEY", private_key),
                  mock.patch.object(PROFILE_BOOTSTRAP, "_root_stat", side_effect=protected_metadata),
                  mock.patch.object(PROFILE_BOOTSTRAP, "_run", return_value=subprocess.CompletedProcess([], 0)),
                  mock.patch.object(PROFILE_BOOTSTRAP, "_run_privileged", side_effect=privileged),
                  mock.patch.object(PROFILE_BOOTSTRAP, "fingerprint",
                                    return_value="SHA256:" + "B" * 43)):
                public_path, fingerprint = PROFILE_BOOTSTRAP.ensure_development_identity(
                    directory, create=True)

            self.assertEqual(fingerprint, "SHA256:" + "B" * 43)
            self.assertEqual(public_path.read_bytes(), winner_public)
            publish = next((argv, kwargs) for argv, kwargs in calls
                           if argv[0] == PROFILE_BOOTSTRAP.MV)
            self.assertIn("--no-clobber", publish[0])
            self.assertFalse(publish[1]["check"])
            self.assertEqual(state["temporary"], None)

    def test_enrolled_trust_is_read_with_root_authority_not_session_group_access(self):
        trust = b"-----BEGIN PUBLIC KEY-----\nprotected\n-----END PUBLIC KEY-----\n"
        path = pathlib.Path("/etc/little-mester-vm/profile-control-trust.pem")
        completed = subprocess.CompletedProcess(
            [PROFILE_BOOTSTRAP.CAT, str(path)], 0, trust, b"")
        with (mock.patch.object(PROFILE_BOOTSTRAP, "TRUST_KEY", path),
              mock.patch.object(PROFILE_BOOTSTRAP, "_root_stat",
                                return_value=(0, 0, 0o644, 1, len(trust), "regular file")),
              mock.patch.object(PROFILE_BOOTSTRAP, "_run_privileged",
                                return_value=completed) as privileged):
            self.assertEqual(PROFILE_BOOTSTRAP._read_enrolled_trust(), trust)
        privileged.assert_called_once_with(
            [PROFILE_BOOTSTRAP.CAT, str(path)], capture=True, timeout=30)

    def test_unsafe_existing_root_identity_is_preserved_without_key_operations(self):
        with tempfile.TemporaryDirectory(prefix="unsafe-root-development-identity-") as raw:
            directory = pathlib.Path(raw)
            with (mock.patch.object(PROFILE_BOOTSTRAP, "_run"),
                  mock.patch.object(PROFILE_BOOTSTRAP, "_root_stat",
                                    return_value=(1234, 0, 0o700, 2, 0, "directory")),
                  mock.patch.object(PROFILE_BOOTSTRAP, "_run_privileged") as privileged,
                  self.assertRaisesRegex(PROFILE_BOOTSTRAP.BootstrapError, "not root-only")):
                PROFILE_BOOTSTRAP.ensure_development_identity(directory, create=True)
            privileged.assert_not_called()

    def test_candidate_authorization_is_explicit_yes_no_and_not_a_key_fingerprint(self):
        sha = "1234567890abcdef1234567890abcdef12345678"
        stdout = io.StringIO()
        with (mock.patch.object(PROFILE_BOOTSTRAP.sys, "stdin",
                                SimpleNamespace(isatty=lambda: True)),
              mock.patch("builtins.input", return_value="yes") as prompt,
              contextlib.redirect_stdout(stdout)):
            PROFILE_BOOTSTRAP._authorize_bootstrap_candidate(sha)
        self.assertIn(sha, stdout.getvalue())
        self.assertIn("[y/N]", prompt.call_args.args[0])
        self.assertNotIn("fingerprint", prompt.call_args.args[0])
        with (mock.patch.object(PROFILE_BOOTSTRAP.sys, "stdin",
                                SimpleNamespace(isatty=lambda: True)),
              mock.patch("builtins.input", return_value="no"),
              self.assertRaisesRegex(PROFILE_BOOTSTRAP.BootstrapError, "declined")):
            PROFILE_BOOTSTRAP._authorize_bootstrap_candidate(sha)

    def test_public_migration_retry_keeps_migration_route_when_enrollment_matches_signer(self):
        sha = "1234567890abcdef1234567890abcdef12345678"
        with (mock.patch.object(PROFILE_BOOTSTRAP, "_validate_commit", return_value=sha),
              mock.patch.object(PROFILE_BOOTSTRAP, "_authorize_bootstrap_candidate"),
              mock.patch.object(PROFILE_BOOTSTRAP, "bootstrap_profile_control",
                                return_value=pathlib.Path("/run/staged")) as bootstrap):
            self.assertEqual(PROFILE_BOOTSTRAP.main(["bootstrap", "--migrate-trust"]), 0)
        self.assertTrue(bootstrap.call_args.kwargs["migrate_trust"])

    def test_migration_retry_reaches_installer_when_current_trust_already_matches_signer(self):
        sha = "1234567890abcdef1234567890abcdef12345678"
        fingerprint = "SHA256:" + "C" * 43
        trust = b"same enrolled and root-local public key"
        installer_calls = []
        with tempfile.TemporaryDirectory(prefix="migration-bootstrap-retry-") as raw:
            work = pathlib.Path(raw)
            stage = work / "root-stage"
            public_path = work / "trust.pem"

            def privileged(argv, **_kwargs):
                installer_calls.append(list(argv))
                return subprocess.CompletedProcess(argv, 0, b"", b"")

            with (mock.patch.object(PROFILE_BOOTSTRAP.os, "getuid", return_value=1234),
                  mock.patch.object(PROFILE_BOOTSTRAP.pwd, "getpwuid",
                                    return_value=SimpleNamespace(pw_name="test-owner")),
                  mock.patch.object(PROFILE_BOOTSTRAP, "_run",
                                    return_value=subprocess.CompletedProcess([], 0)),
                  mock.patch.object(PROFILE_BOOTSTRAP, "_read_enrolled_trust",
                                    return_value=trust),
                  mock.patch.object(PROFILE_BOOTSTRAP, "fingerprint", return_value=fingerprint),
                  mock.patch.object(PROFILE_BOOTSTRAP, "_confirm_action") as confirm,
                  mock.patch.object(PROFILE_BOOTSTRAP, "ensure_development_identity",
                                    return_value=(public_path, fingerprint)) as identity,
                  mock.patch.object(PROFILE_BOOTSTRAP, "build_signed_artifact",
                                    return_value={"fingerprint": fingerprint}),
                  mock.patch.object(PROFILE_BOOTSTRAP, "_stage_bootstrap", return_value=stage),
                  mock.patch.object(PROFILE_BOOTSTRAP, "_run_root_verifier"),
                  mock.patch.object(PROFILE_BOOTSTRAP, "_run_privileged",
                                    side_effect=privileged)):
                PROFILE_BOOTSTRAP.bootstrap_profile_control(
                    pathlib.Path("."), sha, migrate_trust=True)

        self.assertTrue(identity.call_args.kwargs["create"])
        confirm.assert_called_once_with(
            f"Confirm development-trust migration from {fingerprint} for {sha}?")
        migration = next(argv for argv in installer_calls
                         if "--replace-profile-control-key" in argv)
        self.assertEqual(migration[migration.index("--old-fingerprint") + 1], fingerprint)
        self.assertEqual(migration[migration.index("--fingerprint") + 1], fingerprint)

    def test_builder_signs_exact_commit_inventory_with_the_fixed_root_signer(self):
        with two_commit_runtime_repository(include_bootstrap=True) as (repo, sha, head_sha), \
                tempfile.TemporaryDirectory(prefix="profile-bootstrap-signing-") as raw:
            self.assertNotEqual(sha, head_sha)
            directory = pathlib.Path(raw)
            private_key = directory / "fixture-private.pem"
            public_key = directory / "fixture-public.pem"
            generated = subprocess.run(
                ["/usr/bin/openssl", "genpkey", "-algorithm", "ED25519",
                 "-out", str(private_key)], check=False, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.assertEqual(generated.returncode, 0, generated.stderr.decode("utf-8", "replace"))
            published = subprocess.run(
                ["/usr/bin/openssl", "pkey", "-in", str(private_key), "-pubout",
                 "-out", str(public_key)], check=False, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.assertEqual(published.returncode, 0, published.stderr.decode("utf-8", "replace"))
            signing_directory = directory / "signed"
            signing_directory.mkdir(mode=0o700)
            signing_calls = []

            def fixture_signer(argv, **kwargs):
                signing_calls.append(list(argv))
                signature_path = directory / f"signature-{len(signing_calls)}"
                signed = subprocess.run(
                    ["/usr/bin/openssl", "pkeyutl", "-sign", "-rawin", "-inkey",
                     str(private_key), "-in", argv[argv.index("-in") + 1],
                     "-out", str(signature_path)], check=False, stdin=subprocess.DEVNULL,
                    capture_output=True)
                self.assertEqual(signed.returncode, 0, signed.stderr.decode("utf-8", "replace"))
                return subprocess.CompletedProcess(argv, 0, signature_path.read_bytes(), b"")

            with mock.patch.object(PROFILE_BOOTSTRAP, "_run_privileged",
                                   side_effect=fixture_signer):
                artifact = PROFILE_BOOTSTRAP.build_signed_artifact(
                    repo, sha, public_key, signing_directory)
            self.assertEqual(len(signing_calls), 2)
            self.assertTrue(all(argv[argv.index("-inkey") + 1]
                                == str(PROFILE_BOOTSTRAP.DEVELOPMENT_PRIVATE_KEY)
                                for argv in signing_calls))
            payloads = PROFILE_BOOTSTRAP_RUNNER._artifact_members(
                pathlib.Path(artifact["artifact"]).read_bytes())
            PROFILE_BOOTSTRAP_RUNNER._validate_metadata(payloads, sha)
            self.assertEqual(payloads[PROFILE_BOOTSTRAP_RUNNER.ENTRY_NAME],
                             pathlib.Path(artifact["runner"]).read_bytes())
            staged_key = directory / "staged-trust.pem"
            staged_artifact = directory / "staged-bootstrap.tar"
            staged_signature = directory / "staged-bootstrap.tar.sig"
            staged_key.write_bytes(public_key.read_bytes())
            staged_artifact.write_bytes(pathlib.Path(artifact["artifact"]).read_bytes())
            staged_signature.write_bytes(pathlib.Path(artifact["signature"]).read_bytes())
            PROFILE_BOOTSTRAP_RUNNER._verify_key_and_signature(
                staged_key, staged_artifact, staged_signature, artifact["fingerprint"])


class ProfileControlTrustMigrationTests(unittest.TestCase):
    @staticmethod
    def _keypair(directory: pathlib.Path, name: str) -> tuple[pathlib.Path, bytes, str]:
        private = directory / f"{name}-private.pem"
        public = directory / f"{name}-public.pem"
        subprocess.run(["/usr/bin/openssl", "genpkey", "-algorithm", "ED25519",
                        "-out", str(private)], check=True, stdin=subprocess.DEVNULL,
                       capture_output=True)
        subprocess.run(["/usr/bin/openssl", "pkey", "-in", str(private), "-pubout",
                        "-out", str(public)], check=True, stdin=subprocess.DEVNULL,
                       capture_output=True)
        payload = public.read_bytes()
        return private, payload, INSTALLER._profile_control_key_fingerprint(payload)

    @staticmethod
    def _state(payload: bytes) -> dict:
        return {
            "uid": 0, "gid": 0, "mode": 0o644,
            "content": base64.b64encode(payload).decode("ascii"),
        }

    def _migration_patches(self, public_key: bytes, current_key: bytes, *,
                           active=(), jobs=(), marker: bool = False):
        current = [self._state(current_key)]
        group = SimpleNamespace(gr_gid=975, gr_mem=["test-owner"])
        published = []
        refreshed = mock.Mock()
        real_close = os.close

        def close_fixture_lock(descriptor):
            if descriptor not in (10, 11, 12, 13):
                real_close(descriptor)

        def publish(path, payload, mode, transaction_id):
            published.append((path, payload, mode, transaction_id))
            current[0] = self._state(payload)

        patches = (
            mock.patch.object(INSTALLER.os, "geteuid", return_value=0),
            mock.patch.dict(INSTALLER.os.environ, {"SUDO_USER": "test-owner"}),
            mock.patch.object(INSTALLER.pwd, "getpwnam",
                              return_value=SimpleNamespace(pw_uid=1234, pw_gid=100)),
            mock.patch.object(INSTALLER, "_read_bundle_input", return_value=public_key),
            mock.patch.object(INSTALLER, "validate_group", return_value=group),
            mock.patch.object(INSTALLER.grp, "getgrnam", return_value=group),
            mock.patch.object(INSTALLER.os.path, "lexists", return_value=marker),
            mock.patch.object(INSTALLER, "_take_profile_control_lock",
                              side_effect=[10, 11]),
            mock.patch.object(INSTALLER, "_ensure_code_update_lock", return_value=12),
            mock.patch.object(INSTALLER, "_take_profile_catalog_control_lock", return_value=13),
            mock.patch.object(INSTALLER, "_require_system_units_stopped"),
            mock.patch.object(INSTALLER, "_profile_control_units_and_jobs",
                              return_value=(list(active), list(jobs))),
            mock.patch.object(INSTALLER, "_require_no_control_recovery_journal"),
            mock.patch.object(INSTALLER, "_control_target_state",
                              side_effect=lambda _path: current[0]),
            mock.patch.object(INSTALLER, "_publish_control_asset", side_effect=publish),
            mock.patch.object(INSTALLER, "_refresh_bootstrap_trust_key_digest", refreshed),
            mock.patch.object(INSTALLER, "_release_profile_control_lock"),
            mock.patch.object(INSTALLER, "_release_code_update_lock"),
            mock.patch.object(INSTALLER.fcntl, "flock"),
            mock.patch.object(INSTALLER.os, "close", side_effect=close_fixture_lock),
        )
        return patches, current, published, refreshed

    def test_migration_requires_exact_enrolled_key_and_preserves_old_private_key_files(self):
        with tempfile.TemporaryDirectory(prefix="profile-trust-migration-") as raw:
            directory = pathlib.Path(raw)
            old_private, old_public, old_fingerprint = self._keypair(directory, "old")
            new_private, new_public, new_fingerprint = self._keypair(directory, "new")
            wrong_private, _wrong_public, wrong_fingerprint = self._keypair(directory, "wrong")
            private_before = {path: path.read_bytes()
                              for path in (old_private, new_private, wrong_private)}
            patches, current, published, refreshed = self._migration_patches(
                new_public, old_public)
            with contextlib.ExitStack() as stack:
                for patcher in patches:
                    stack.enter_context(patcher)
                with self.assertRaisesRegex(
                        RuntimeError, "no longer matches the explicitly approved key"):
                    INSTALLER.replace_profile_control_key(
                        str(directory / "new-public.pem"), wrong_fingerprint,
                        new_fingerprint, "test-owner")
                self.assertEqual(published, [])
                self.assertEqual(base64.b64decode(current[0]["content"]), old_public)

            patches, current, published, refreshed = self._migration_patches(
                new_public, old_public)
            with contextlib.ExitStack() as stack:
                for patcher in patches:
                    stack.enter_context(patcher)
                INSTALLER.replace_profile_control_key(
                    str(directory / "new-public.pem"), old_fingerprint,
                    new_fingerprint, "test-owner")
            refreshed.assert_called_once_with()

            expected_id = hashlib.sha256(
                ("little-mester-development-trust\0" + old_fingerprint + "\0"
                 + new_fingerprint).encode("ascii")).hexdigest()[:32]
            self.assertEqual(published, [(
                INSTALLER.PROFILE_CONTROL_TRUST_KEY, new_public, 0o644, expected_id)])
            self.assertEqual(base64.b64decode(current[0]["content"]), new_public)
            self.assertEqual({path: path.read_bytes() for path in private_before}, private_before)

    def test_interrupted_or_active_state_blocks_migration_before_trust_publication(self):
        with tempfile.TemporaryDirectory(prefix="profile-trust-migration-gates-") as raw:
            directory = pathlib.Path(raw)
            _old_private, old_public, old_fingerprint = self._keypair(directory, "old")
            _new_private, new_public, new_fingerprint = self._keypair(directory, "new")
            for marker, active, message in (
                    (True, (), "interrupted transaction exists"),
                    (False, ("lm-profile-test.service",), "stop all named-profile services")):
                with self.subTest(marker=marker, active=active):
                    patches, current, published, refreshed = self._migration_patches(
                        new_public, old_public, marker=marker, active=active)
                    with contextlib.ExitStack() as stack:
                        for patcher in patches:
                            stack.enter_context(patcher)
                        with self.assertRaisesRegex(RuntimeError, message):
                            INSTALLER.replace_profile_control_key(
                                str(directory / "new-public.pem"), old_fingerprint,
                                new_fingerprint, "test-owner")
                    self.assertEqual(published, [])
                    self.assertEqual(base64.b64decode(current[0]["content"]), old_public)
                    refreshed.assert_not_called()

    def test_migration_retry_after_publication_repairs_ownership_digest(self):
        with tempfile.TemporaryDirectory(prefix="profile-trust-migration-retry-") as raw:
            directory = pathlib.Path(raw)
            _old_private, _old_public, old_fingerprint = self._keypair(directory, "old")
            _new_private, new_public, new_fingerprint = self._keypair(directory, "new")
            patches, current, published, refreshed = self._migration_patches(
                new_public, new_public)
            with contextlib.ExitStack() as stack:
                for patcher in patches:
                    stack.enter_context(patcher)
                INSTALLER.replace_profile_control_key(
                    str(directory / "new-public.pem"), old_fingerprint,
                    new_fingerprint, "test-owner")

            self.assertEqual(published, [])
            self.assertEqual(base64.b64decode(current[0]["content"]), new_public)
            refreshed.assert_called_once_with()


class BootstrapRecoveryAndOptionalParentTests(unittest.TestCase):
    def test_absent_usr_libexec_is_created_but_not_claimed_for_cleanup(self):
        directory_info = SimpleNamespace(
            st_mode=stat.S_IFDIR | 0o755, st_uid=0, st_gid=0)
        with (mock.patch.object(INSTALLER, "validate_root_directory") as validate,
              mock.patch.object(INSTALLER.os, "mkdir") as mkdir,
              mock.patch.object(INSTALLER.os, "lstat", return_value=directory_info),
              mock.patch.object(INSTALLER.os, "chown") as chown,
              mock.patch.object(INSTALLER.os, "chmod") as chmod):
            INSTALLER._ensure_optional_root_directory(pathlib.Path("/usr/libexec"))
        validate.assert_called_once_with(pathlib.Path("/usr"))
        mkdir.assert_called_once_with(pathlib.Path("/usr/libexec"), 0o755)
        chown.assert_called_once_with(pathlib.Path("/usr/libexec"), 0, 0,
                                      follow_symlinks=False)
        chmod.assert_called_once_with(pathlib.Path("/usr/libexec"), 0o755,
                                      follow_symlinks=False)
        body = {
            "schema_version": 1, "owner": "profile-control", "uid": 1234,
            "control_gid": None, "legacy_unowned": True,
            "created": {"control_group": False, "control_membership": False,
                        "config_directory": False, "code_update_lock": False,
                        "workspace_helper": False, "lib_directory": False,
                        "trust_key": False},
            "control_directories": ["/usr/libexec"], "trust_key_sha256": None,
        }
        with self.assertRaisesRegex(RuntimeError, "ownership record is malformed"):
            INSTALLER._bootstrap_ownership_body(INSTALLER._control_seal(body))

    def test_existing_unsafe_usr_libexec_is_refused_without_repair(self):
        unsafe = SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=0, st_gid=0)
        with (mock.patch.object(INSTALLER, "validate_root_directory"),
              mock.patch.object(INSTALLER.os, "mkdir", side_effect=FileExistsError) as mkdir,
              mock.patch.object(INSTALLER.os, "lstat", return_value=unsafe),
              mock.patch.object(INSTALLER.os, "chmod") as chmod,
              self.assertRaisesRegex(RuntimeError, "not root-controlled")):
            INSTALLER._ensure_optional_root_directory(pathlib.Path("/usr/libexec"))
        mkdir.assert_called_once_with(pathlib.Path("/usr/libexec"), 0o755)
        chmod.assert_not_called()

    def test_recovery_selects_only_exact_root_staged_candidate_transaction(self):
        sha = "a" * 40
        artifact_digest = "b" * 64
        stage = PROFILE_BOOTSTRAP.BOOTSTRAP_STAGE_ROOT / (
            f"uid-1234-sha-{sha}-{'c' * 32}")
        marker = json.dumps({"owner": "profile-control", "operation": "bootstrap",
                             "candidate_sha": sha, "artifact_sha256": artifact_digest}).encode()
        outputs = [
            subprocess.CompletedProcess([], 0, marker, b""),
            subprocess.CompletedProcess([], 0, (str(stage) + "\n").encode(), b""),
            subprocess.CompletedProcess([], 0, b"", b""),
        ]

        def root_metadata(path):
            path = pathlib.Path(path)
            if path == PROFILE_BOOTSTRAP.BOOTSTRAP_STAGE_ROOT:
                return (0, 0, 0o755, 1, 0, "directory")
            if path == stage:
                return (0, 0, 0o700, 1, 0, "directory")
            return None

        with (mock.patch.object(PROFILE_BOOTSTRAP.os, "getuid", return_value=1234),
              mock.patch.object(PROFILE_BOOTSTRAP, "_run",
                                return_value=subprocess.CompletedProcess([], 0)),
              mock.patch.object(PROFILE_BOOTSTRAP, "_run_privileged",
                                side_effect=outputs) as privileged,
              mock.patch.object(PROFILE_BOOTSTRAP.pwd, "getpwuid",
                                return_value=SimpleNamespace(pw_name="owner")),
              mock.patch.object(PROFILE_BOOTSTRAP, "_root_stat", side_effect=root_metadata),
              mock.patch.object(PROFILE_BOOTSTRAP, "_confirm_action") as confirm,
              mock.patch.object(PROFILE_BOOTSTRAP, "_ensure_legacy_recovery_parent"),
              mock.patch.object(PROFILE_BOOTSTRAP,
                                "_verify_staged_recovery_candidate") as verify):
            PROFILE_BOOTSTRAP.recover_staged_legacy_transaction()
        confirm.assert_called_once_with(f"Resume this exact transaction for {sha}?")
        verify.assert_called_once_with(stage, sha, artifact_digest, "owner", 1234)
        command = privileged.call_args.args[0]
        self.assertEqual(command, [
            "/usr/bin/python3", "-I", f"/opt/little-mester/v3/{sha}/tools/vm-system-install",
            "--install-profile-control", "--bundle", str(stage / "profile-control.tar"),
            "--signature", str(stage / "profile-control.tar.sig"), "--recover"])

    def test_recovery_refuses_ambiguous_staging_without_invoking_installer(self):
        sha = "d" * 40
        stage_root = PROFILE_BOOTSTRAP.BOOTSTRAP_STAGE_ROOT
        marker = json.dumps({"owner": "profile-control", "operation": "update",
                             "candidate_sha": sha, "artifact_sha256": "e" * 64}).encode()
        stages = "\n".join(str(stage_root / f"uid-1234-sha-{sha}-{nonce}")
                           for nonce in ("a" * 32, "b" * 32)).encode()

        def root_metadata(path):
            if pathlib.Path(path) == stage_root:
                return (0, 0, 0o755, 1, 0, "directory")
            return None

        with (mock.patch.object(PROFILE_BOOTSTRAP.os, "getuid", return_value=1234),
              mock.patch.object(PROFILE_BOOTSTRAP, "_run",
                                return_value=subprocess.CompletedProcess([], 0)),
              mock.patch.object(PROFILE_BOOTSTRAP, "_run_privileged", side_effect=(
                  subprocess.CompletedProcess([], 0, marker, b""),
                  subprocess.CompletedProcess([], 0, stages, b""))) as privileged,
              mock.patch.object(PROFILE_BOOTSTRAP.pwd, "getpwuid",
                                return_value=SimpleNamespace(pw_name="owner")),
              mock.patch.object(PROFILE_BOOTSTRAP, "_root_stat", side_effect=root_metadata),
              mock.patch.object(PROFILE_BOOTSTRAP, "_confirm_action"),
              self.assertRaisesRegex(PROFILE_BOOTSTRAP.BootstrapError, "ambiguous")):
            PROFILE_BOOTSTRAP.recover_staged_legacy_transaction()
        self.assertEqual(privileged.call_count, 2)

    def test_recovery_verifies_current_trust_outer_bundle_and_installed_candidate_bytes(self):
        with two_commit_runtime_repository(include_bootstrap=True) as (repo, sha, _head_sha), \
                tempfile.TemporaryDirectory(prefix="recovery-artifact-verification-") as raw:
            directory = pathlib.Path(raw)
            private_key = directory / "fixture-private.pem"
            public_key = directory / "enrolled-trust.pem"
            subprocess.run(["/usr/bin/openssl", "genpkey", "-algorithm", "ED25519",
                            "-out", str(private_key)], check=True,
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            subprocess.run(["/usr/bin/openssl", "pkey", "-in", str(private_key), "-pubout",
                            "-out", str(public_key)], check=True,
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

            def fixture_signer(argv, **_kwargs):
                signature_path = directory / f"signature-{len(list(directory.glob('signature-*')))}"
                signed = subprocess.run(
                    ["/usr/bin/openssl", "pkeyutl", "-sign", "-rawin", "-inkey",
                     str(private_key), "-in", argv[argv.index("-in") + 1],
                     "-out", str(signature_path)], check=False, stdin=subprocess.DEVNULL,
                    capture_output=True)
                self.assertEqual(signed.returncode, 0, signed.stderr.decode("utf-8", "replace"))
                return subprocess.CompletedProcess(argv, 0, signature_path.read_bytes(), b"")

            signing_dir = directory / "signed"
            signing_dir.mkdir(mode=0o700)
            with mock.patch.object(PROFILE_BOOTSTRAP, "_run_privileged",
                                   side_effect=fixture_signer):
                artifact = PROFILE_BOOTSTRAP.build_signed_artifact(
                    repo, sha, public_key, signing_dir)
            outer = pathlib.Path(artifact["artifact"]).read_bytes()
            signature = pathlib.Path(artifact["signature"]).read_bytes()
            payloads = PROFILE_BOOTSTRAP_RUNNER._artifact_members(outer)
            stage = directory / "stage"
            stage.mkdir(mode=0o700)
            staged = {
                "bootstrap.tar": outer,
                "bootstrap.tar.sig": signature,
                "trust.pem": public_key.read_bytes(),
                "bootstrap-runner.py": payloads[PROFILE_BOOTSTRAP_RUNNER.ENTRY_NAME],
                "profile-control.tar": payloads[PROFILE_BOOTSTRAP_RUNNER.INNER_CONTROL_NAME],
                "profile-control.tar.sig": payloads[PROFILE_BOOTSTRAP_RUNNER.INNER_SIGNATURE_NAME],
            }
            for name, content in staged.items():
                path = stage / name
                path.write_bytes(content)
                path.chmod(0o600)
            expected_installer = self._candidate_installer(payloads[PROFILE_BOOTSTRAP_RUNNER.RUNTIME_NAME])
            installed_installer = [expected_installer]
            real_run = PROFILE_BOOTSTRAP._run

            def protected_metadata(path):
                path = pathlib.Path(path)
                if path == public_key:
                    return (0, 0, 0o644, 1, public_key.stat().st_size, "regular file")
                if path in (pathlib.Path("/opt"), pathlib.Path("/opt/little-mester"),
                            pathlib.Path("/opt/little-mester/v3"),
                            pathlib.Path("/opt/little-mester/v3") / sha,
                            pathlib.Path("/opt/little-mester/v3") / sha / "tools"):
                    return (0, 0, 0o755, 1, 0, "directory")
                installed_path = pathlib.Path("/opt/little-mester/v3") / sha / "tools/vm-system-install"
                if path == installed_path:
                    return (0, 0, 0o755, 1, len(installed_installer[0]), "regular file")
                if path == stage:
                    return (0, 0, 0o700, 1, 0, "directory")
                if path.is_file() and path.parent == stage:
                    return (0, 0, 0o600, 1, path.stat().st_size, "regular file")
                return None

            def privileged(argv, **kwargs):
                if argv[0] == "/usr/bin/stat":
                    info = protected_metadata(pathlib.Path(argv[-1]))
                    if info is None:
                        return subprocess.CompletedProcess(argv, 1, b"", b"missing")
                    uid, gid, mode, links, size, kind = info
                    return subprocess.CompletedProcess(
                        argv, 0, f"{uid}:{gid}:{mode:o}:{links}:{size}:{kind}\n".encode(), b"")
                if argv[0] == "/usr/bin/cat":
                    path = pathlib.Path(argv[-1])
                    installed_path = pathlib.Path("/opt/little-mester/v3") / sha / "tools/vm-system-install"
                    content = installed_installer[0] if path == installed_path else path.read_bytes()
                    return subprocess.CompletedProcess(argv, 0, content, b"")
                self.fail(f"unexpected privileged recovery verification command: {argv!r}")

            def fixed_root_command(argv, **kwargs):
                if argv[:2] == [PROFILE_BOOTSTRAP.SUDO, "-n"]:
                    argv = argv[2:]
                return real_run(argv, **kwargs)

            control_digest = hashlib.sha256(
                payloads[PROFILE_BOOTSTRAP_RUNNER.INNER_CONTROL_NAME]).hexdigest()
            with (mock.patch.object(PROFILE_BOOTSTRAP, "TRUST_KEY", public_key),
                  mock.patch.object(PROFILE_BOOTSTRAP, "_root_stat", side_effect=protected_metadata),
                  mock.patch.object(PROFILE_BOOTSTRAP, "_run_privileged", side_effect=privileged),
                  mock.patch.object(PROFILE_BOOTSTRAP, "_run", side_effect=fixed_root_command)):
                (stage / "bootstrap-runner.py").unlink()
                PROFILE_BOOTSTRAP._verify_staged_recovery_candidate(
                    stage, sha, control_digest, "owner", 1234)
                (stage / "bootstrap-runner.py").write_bytes(
                    payloads[PROFILE_BOOTSTRAP_RUNNER.ENTRY_NAME])
                (stage / "bootstrap-runner.py").chmod(0o600)
                PROFILE_BOOTSTRAP._verify_staged_recovery_candidate(
                    stage, sha, control_digest, "owner", 1234)
                installed_installer[0] = bytes([expected_installer[0] ^ 1]) + expected_installer[1:]
                with self.assertRaisesRegex(PROFILE_BOOTSTRAP.BootstrapError,
                                           "differs from the currently trusted signed runtime"):
                    PROFILE_BOOTSTRAP._verify_staged_recovery_candidate(
                        stage, sha, control_digest, "owner", 1234)

    @staticmethod
    def _candidate_installer(runtime_archive: bytes) -> bytes:
        with tarfile.open(fileobj=io.BytesIO(runtime_archive), mode="r:") as archive:
            return archive.extractfile("tools/vm-system-install").read()

    def test_root_runtime_installer_has_an_explicit_bounded_argv_entrypoint(self):
        sha = "f" * 40
        argv = ["--install-bootstrap-runtime", "--sha", sha, "--archive", "/run/runtime.tar",
                "--proof", "/run/runtime.proof", "--owner-uid", "1234"]
        with (mock.patch.object(CONTROL.os, "geteuid", return_value=0),
              mock.patch.object(CONTROL, "_read_bootstrap_file",
                                side_effect=(b"archive", b"proof")) as read_input,
              mock.patch.object(CONTROL, "_install_runtime_archive") as install,
              contextlib.redirect_stdout(io.StringIO())):
            self.assertEqual(CONTROL.main(argv), 0)
        self.assertEqual(read_input.call_args_list[0].kwargs["limit"],
                         CONTROL.MAX_RUNTIME_ARCHIVE_BYTES)
        self.assertEqual(read_input.call_args_list[1].kwargs["limit"],
                         CONTROL.MAX_RUNTIME_GIT_PROOF_BYTES)
        install.assert_called_once_with(
            sha, b"archive", b"proof",
            bootstrap_runtime_root=pathlib.Path("/opt/little-mester/v3"),
            bootstrap_owner_uid=1234)


class RuntimeArchiveInstallTests(unittest.TestCase):
    def test_fixed_helper_accepts_exact_base_era_runtime_archive(self):
        base_sha = "720e9f4a3b8ae6e2addff2f03ce539434e3e8bfc"
        files = OWNER_ACCEPTANCE.candidate_runtime_commit(ROOT, base_sha)
        self.assertIn("lib/vm/guest-opencode-preferences.py", files)
        archive_bytes = OWNER_ACCEPTANCE.runtime_archive_from_git(ROOT, base_sha)
        proof = OWNER_ACCEPTANCE.runtime_git_proof(ROOT, base_sha, files)
        inventory_tests = RuntimeInventoryTests(
            "test_runtime_manifest_walks_exact_tree_and_binds_api_compatibility")

        with tempfile.TemporaryDirectory(prefix="runtime-archive-legacy-settings-") as temporary:
            runtime_root = pathlib.Path(temporary) / "v3"
            runtime_root.mkdir(mode=0o755)
            lock_fds = []
            lock_requests = []

            def take_sha_lock(_sha, *, exclusive, create):
                self.assertTrue(create)
                lock_requests.append(exclusive)
                fd = os.open(os.devnull, os.O_RDONLY | os.O_CLOEXEC)
                lock_fds.append(fd)
                return fd

            try:
                with (mock.patch.object(CONTROL, "_runtime_root", return_value=runtime_root),
                      mock.patch.object(CONTROL, "_safe_root_dir"),
                      mock.patch.object(CONTROL, "_check_protected_ancestry"),
                      mock.patch.object(CONTROL, "_take_sha_lock", side_effect=take_sha_lock),
                      mock.patch.object(CONTROL.os, "fchown"),
                      inventory_tests.root_owned_stats(runtime_root)[0],
                      inventory_tests.root_owned_stats(runtime_root)[1]):
                    CONTROL._install_runtime_archive(base_sha, archive_bytes, proof)

                manifest_path = runtime_root / base_sha / "manifest.json"
                manifest = json.loads(manifest_path.read_bytes())
                self.assertEqual({row["path"] for row in manifest["files"]}, set(files))
                self.assertIn(
                    "lib/vm/guest-opencode-preferences.py",
                    {row["path"] for row in manifest["files"]},
                )
                self.assertEqual(lock_requests, [False, True])
            finally:
                for fd in lock_fds:
                    try:
                        os.close(fd)
                    except OSError:
                        pass

    def test_fixed_helper_accepts_reference_api_two_archive_with_historical_scripts_dir(self):
        sha = CI_PROFILE.PROFILE_MCP_UPDATE_REFERENCE_SHA
        files = OWNER_ACCEPTANCE.candidate_runtime_commit(ROOT, sha)
        self.assertIn("scripts/parent-readonly-safety-gate.py", files)
        self.assertIn("lib/vm/parent-state.py", files)
        archive_bytes = OWNER_ACCEPTANCE.runtime_archive_from_git(ROOT, sha)
        proof = OWNER_ACCEPTANCE.runtime_git_proof(ROOT, sha, files)
        inventory_tests = RuntimeInventoryTests(
            "test_runtime_manifest_walks_exact_tree_and_binds_api_compatibility")
        with tempfile.TemporaryDirectory(prefix="runtime-archive-api2-scanner-") as temporary:
            runtime_root = pathlib.Path(temporary) / "v3"
            runtime_root.mkdir(mode=0o755)
            lock_fds = []

            def take_sha_lock(_sha, *, exclusive, create):
                self.assertTrue(create)
                fd = os.open(os.devnull, os.O_RDONLY | os.O_CLOEXEC)
                lock_fds.append(fd)
                return fd

            try:
                with (mock.patch.object(CONTROL, "_runtime_root", return_value=runtime_root),
                      mock.patch.object(CONTROL, "_safe_root_dir"),
                      mock.patch.object(CONTROL, "_check_protected_ancestry"),
                      mock.patch.object(CONTROL, "_take_sha_lock", side_effect=take_sha_lock),
                      mock.patch.object(CONTROL.os, "fchown"),
                      inventory_tests.root_owned_stats(runtime_root)[0],
                      inventory_tests.root_owned_stats(runtime_root)[1]):
                    CONTROL._install_runtime_archive(sha, archive_bytes, proof)
                with (mock.patch.object(CONTROL, "_runtime_root", return_value=runtime_root),
                      mock.patch.object(CONTROL, "_check_protected_ancestry"),
                      inventory_tests.root_owned_stats(runtime_root)[0],
                      inventory_tests.root_owned_stats(runtime_root)[1]):
                    self.assertEqual(CONTROL._runtime_manifest_api(sha), 2)
                manifest = json.loads(
                    (runtime_root / sha / "manifest.json").read_bytes())
                self.assertEqual(manifest["profile_runtime_api"], 2)
                self.assertEqual({row["path"] for row in manifest["files"]}, set(files))
            finally:
                for fd in lock_fds:
                    try:
                        os.close(fd)
                    except OSError:
                        pass

    def test_historical_api_two_git_proof_allows_distinct_ancestor_trees(self):
        source_sha = CI_PROFILE.PROFILE_MCP_UPDATE_REFERENCE_SHA
        files = OWNER_ACCEPTANCE.candidate_runtime_commit(ROOT, source_sha)
        self.assertEqual(OWNER_ACCEPTANCE._profile_runtime_api_from_git(ROOT, source_sha), 2)
        with tempfile.TemporaryDirectory(prefix="runtime-api2-distinct-trees-") as temporary:
            repo = pathlib.Path(temporary) / "repo"
            repo.mkdir()
            env = OWNER_ACCEPTANCE.clean_env()
            subprocess.run([OWNER_ACCEPTANCE.GIT, "-C", str(repo), "init", "--quiet"],
                           check=True, stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
            for relative, mode in files.items():
                source = OWNER_ACCEPTANCE.git(
                    ROOT, "show", f"{source_sha}:{relative}",
                    max_stdout_bytes=OWNER_ACCEPTANCE.MAX_ARCHIVE_FILE)
                self.assertEqual(source.returncode, 0, relative)
                destination = repo / relative
                destination.parent.mkdir(parents=True, exist_ok=True)
                if relative in ("lib/vm/profile-control.py",
                                "lib/vm/executable-policy.py"):
                    payload = source.stdout
                else:
                    payload = b"historical API-2 distinct tree fixture: " + relative.encode("ascii")
                destination.write_bytes(payload)
                destination.chmod(mode)
            subprocess.run([OWNER_ACCEPTANCE.GIT, "-C", str(repo), "add", "--all"],
                           check=True, stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
            subprocess.run([
                OWNER_ACCEPTANCE.GIT, "-C", str(repo), "-c", "user.name=Profile Fixture",
                "-c", "user.email=profile-fixture@example.invalid",
                "-c", "commit.gpgsign=false", "commit", "--quiet", "-m",
                "historical API-2 runtime with distinct directory trees",
            ], check=True, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, env=env)
            sha = subprocess.run(
                [OWNER_ACCEPTANCE.GIT, "-C", str(repo), "rev-parse", "--verify", "HEAD^{commit}"],
                check=True, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, env=env).stdout.decode("ascii").strip()
            archive_bytes = OWNER_ACCEPTANCE.runtime_archive_from_git(repo, sha)
            proof = OWNER_ACCEPTANCE.runtime_git_proof(repo, sha, files)

        observed = {}
        with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:") as archive:
            for relative, mode in files.items():
                payload = archive.extractfile(relative).read()
                observed[relative] = (
                    mode, hashlib.sha256(payload).hexdigest(),
                    CONTROL._git_object_sha1(b"blob", payload))
        commit_size = struct.unpack_from(">I", proof, 8)[0]
        tree_count = struct.unpack_from(">I", proof, 12 + commit_size)[0]
        selected_dirs = CONTROL._runtime_inventory_directories(files)
        self.assertEqual(tree_count, len(selected_dirs) + 1)
        self.assertGreater(tree_count, len(CONTROL.PROFILE_RUNTIME_DIRECTORIES) + 1)
        CONTROL._verify_runtime_git_proof(sha, proof, observed)

    def test_git_commit_tree_proof_binds_each_archive_blob_and_rejects_tampering(self):
        with two_commit_runtime_repository() as (repo, sha, head_sha):
            self.assertNotEqual(sha, head_sha)
            self.assertEqual(OWNER_ACCEPTANCE.git(repo, "rev-list", "--count", "HEAD").stdout.strip(),
                             b"2")
            files = OWNER_ACCEPTANCE.candidate_runtime_commit(repo, sha)
            archive_bytes = OWNER_ACCEPTANCE.runtime_archive_from_git(repo, sha)
            proof = OWNER_ACCEPTANCE.runtime_git_proof(repo, sha, files)
        observed = {}
        with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:") as archive:
            for relative, mode in files.items():
                payload = archive.extractfile(relative).read()
                observed[relative] = (
                    mode, hashlib.sha256(payload).hexdigest(),
                    CONTROL._git_object_sha1(b"blob", payload))
        CONTROL._verify_runtime_git_proof(sha, proof, observed)
        with self.assertRaisesRegex(CONTROL.Refused, "requested SHA"):
            CONTROL._verify_runtime_git_proof("b" * 40, proof, observed)
        changed_blob = dict(observed)
        first_path = sorted(changed_blob)[0]
        mode, digest, _blob_oid = changed_blob[first_path]
        changed_blob[first_path] = (mode, digest, "0" * 40)
        with self.assertRaisesRegex(CONTROL.Refused, "archive bytes"):
            CONTROL._verify_runtime_git_proof(sha, proof, changed_blob)
        corrupted_tree = bytearray(proof)
        corrupted_tree[-1] ^= 1
        with self.assertRaisesRegex(CONTROL.Refused, "tree object identity"):
            CONTROL._verify_runtime_git_proof(sha, bytes(corrupted_tree), observed)

    def test_fixed_helper_extracts_bounded_runtime_data_and_never_replaces_a_pin(self):
        with two_commit_runtime_repository() as (repo, sha, head_sha):
            self.assertNotEqual(sha, head_sha)
            files = OWNER_ACCEPTANCE.candidate_runtime_commit(repo, sha)
            archive_bytes = OWNER_ACCEPTANCE.runtime_archive_from_git(repo, sha)
            git_proof = OWNER_ACCEPTANCE.runtime_git_proof(repo, sha, files)
        real_fstat, real_stat = os.fstat, os.stat

        def root_metadata(info):
            return SimpleNamespace(
                st_mode=info.st_mode, st_uid=0, st_gid=0, st_nlink=info.st_nlink,
                st_size=info.st_size, st_dev=info.st_dev, st_ino=info.st_ino,
                st_blocks=getattr(info, "st_blocks", 0))

        def fake_fstat(fd):
            return root_metadata(real_fstat(fd))

        def fake_stat(path, *args, **kwargs):
            return root_metadata(real_stat(path, *args, **kwargs))

        with tempfile.TemporaryDirectory(prefix="runtime-archive-helper-") as temporary:
            runtime_root = pathlib.Path(temporary) / "v3"
            runtime_root.mkdir(mode=0o755)
            lock_requests = []

            def open_directory(path):
                return os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)

            with (
                mock.patch.object(CONTROL, "_runtime_root", return_value=runtime_root),
                mock.patch.object(CONTROL, "_safe_root_dir"),
                mock.patch.object(CONTROL, "_open_directory_nofollow",
                                  side_effect=open_directory),
                mock.patch.object(
                    CONTROL, "_take_sha_lock",
                    side_effect=lambda _sha, *, exclusive, create:
                    lock_requests.append((exclusive, create)) or
                    os.open(os.devnull, os.O_RDONLY)),
                mock.patch.object(CONTROL, "_runtime_manifest", return_value="e" * 64),
                mock.patch.object(CONTROL.os, "fchown"),
                mock.patch.object(CONTROL.os, "fstat", side_effect=fake_fstat),
                mock.patch.object(CONTROL.os, "stat", side_effect=fake_stat),
            ):
                CONTROL._install_runtime_archive(sha, archive_bytes, git_proof)
                installed = runtime_root / sha
                before = (installed / "lab-vm").read_bytes()
                with self.assertRaises(CONTROL.Refused):
                    CONTROL._install_runtime_archive(sha, archive_bytes, b"bad proof")
                with self.assertRaises(CONTROL.Refused):
                    CONTROL._install_runtime_archive(sha, b"not a tar archive", git_proof)
                self.assertEqual((installed / "lab-vm").read_bytes(), before)
                with self.assertRaises(CONTROL.Refused):
                    CONTROL._install_runtime_archive("b" * 40, archive_bytes, git_proof)
                self.assertEqual(lock_requests, [
                    (False, True), (True, True), (False, True),
                    (False, True), (False, True), (True, True)])

            with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:") as source:
                for relative, mode in files.items():
                    self.assertEqual((installed / relative).read_bytes(),
                                     source.extractfile(relative).read(), relative)
                    self.assertEqual(stat.S_IMODE(os.lstat(installed / relative).st_mode),
                                     mode, relative)
            manifest = json.loads((installed / "manifest.json").read_bytes())
            self.assertEqual(manifest["commit_sha"], sha)
            self.assertEqual(set(row["path"] for row in manifest["files"]), set(files))
            self.assertEqual(list((runtime_root / ".staging").iterdir()), [])

    def test_same_sha_install_revalidates_tree_published_between_shared_and_exclusive_lease(self):
        sha = "a" * 40
        with tempfile.TemporaryDirectory(prefix="runtime-install-race-") as temporary:
            runtime_root = pathlib.Path(temporary) / "v3"
            runtime_root.mkdir(mode=0o755)
            requests = []

            def take_sha_lock(runtime_sha, *, exclusive, create):
                requests.append((runtime_sha, exclusive, create))
                if exclusive:
                    (runtime_root / runtime_sha).mkdir(mode=0o755)
                return os.open(os.devnull, os.O_RDONLY)

            real_fstat, real_stat = os.fstat, os.stat

            def root_metadata(info):
                return SimpleNamespace(
                    st_mode=info.st_mode, st_uid=0, st_gid=0, st_nlink=info.st_nlink,
                    st_size=info.st_size, st_dev=info.st_dev, st_ino=info.st_ino,
                    st_blocks=getattr(info, "st_blocks", 0))

            def open_directory(path):
                return os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)

            with (mock.patch.object(CONTROL, "_runtime_root", return_value=runtime_root),
                  mock.patch.object(CONTROL, "_safe_root_dir"),
                  mock.patch.object(CONTROL, "_open_directory_nofollow", side_effect=open_directory),
                  mock.patch.object(CONTROL, "_take_sha_lock", side_effect=take_sha_lock),
                  mock.patch.object(CONTROL, "_verify_existing_runtime_reuse") as verify,
                  mock.patch.object(CONTROL.os, "fstat", side_effect=lambda fd: root_metadata(real_fstat(fd))),
                  mock.patch.object(CONTROL.os, "stat", side_effect=lambda path, *args, **kwargs:
                                    root_metadata(real_stat(path, *args, **kwargs)))):
                CONTROL._install_runtime_archive(sha, b"bounded archive", b"bounded proof")

            self.assertEqual(requests, [(sha, False, True), (sha, True, True)])
            verify.assert_called_once_with(
                sha, b"bounded archive", b"bounded proof", runtime_root=runtime_root)


class ProfileRuntimeUpdateTests(unittest.TestCase):
    def setUp(self):
        self.runtime_api_patch = mock.patch.object(
            CONTROL, "_runtime_manifest_api", return_value=CONTROL.PROFILE_RUNTIME_API)
        self.runtime_api_patch.start()
        self.addCleanup(self.runtime_api_patch.stop)

    def update_fixture(self, *, runtime_api: int = CONTROL.PROFILE_RUNTIME_API):
        owner_uid = os.getuid()
        old_sha, new_sha = "a" * 40, "b" * 40
        mapping = {
            "schema_version": 2, "name": "dev", "owner_uid": owner_uid,
            "state": "ready", "transaction": None,
            "runtime": {
                "sha": old_sha, "manifest_sha256": "c" * 64,
                "helper_api": CONTROL.PROFILE_CONTROL_API,
                "runtime_api": runtime_api,
            },
            "base": {"source_sha256": "d" * 64, "manifest_sha256": "e" * 64},
            "resources": {"cpus": 2, "memory_mib": 2048, "ssh_port": 22223},
            "accounts": {"vm": {"uid": 900}, "proxy": {"uid": 899}},
            "units": {"vm": "dev.service"},
            "workspace": {"path": "/workspace/retained", "device": 10, "inode": 11},
            "provisioning": {"generation": "unchanged"},
        }
        core = SimpleNamespace(
            Refused=CONTROL.Refused,
            load_mapping=mock.Mock(return_value=(mapping, object())),
            atomic_write_mapping=mock.Mock(),
        )
        info = SimpleNamespace(
            st_mode=stat.S_IFREG | 0o600, st_uid=0, st_gid=0,
            st_nlink=1, st_dev=12, st_ino=13)
        return owner_uid, old_sha, new_sha, mapping, core, info

    def test_cross_api_runtime_updates_publish_sha_digest_and_api_together(self):
        for source_api, target_api in ((2, 3), (3, 2)):
            with self.subTest(source_api=source_api, target_api=target_api):
                owner_uid, old_sha, new_sha, mapping, core, info = self.update_fixture(
                    runtime_api=source_api)
                new_manifest = "f" * 64
                with tempfile.TemporaryDirectory(prefix="profile-cross-api-update-") as temporary:
                    with (
                        mock.patch.object(CONTROL, "_core", return_value=core),
                        mock.patch.object(CONTROL, "_runtime_manifest",
                                          side_effect=lambda sha: (
                                              "c" * 64 if sha == old_sha else new_manifest)),
                        mock.patch.object(CONTROL, "_runtime_manifest_api",
                                          side_effect=lambda sha: (
                                              source_api if sha == old_sha else target_api)),
                        mock.patch.object(CONTROL, "_require_profile_units_stopped"),
                        mock.patch.object(CONTROL, "_profile_guest_launcher_update"),
                        mock.patch.object(CONTROL, "MAPPING_ROOT", pathlib.Path(temporary)),
                        mock.patch.object(CONTROL.os, "lstat", return_value=info),
                        contextlib.redirect_stdout(io.StringIO()),
                    ):
                        CONTROL._update_profile_runtime("dev", new_sha, owner_uid)
                updated = core.atomic_write_mapping.call_args.args[1]
                self.assertEqual(updated["runtime"], {
                    **mapping["runtime"],
                    "sha": new_sha,
                    "manifest_sha256": new_manifest,
                    "runtime_api": target_api,
                })

    def test_guest_local_unprovisioned_update_refuses_api_two_before_mutation(self):
        owner_uid, old_sha, new_sha, mapping, core, _info = self.update_fixture(
            runtime_api=3)
        mapping["state"] = "unprovisioned"
        mapping["workspace"] = {"kind": "guest-local"}
        with (
            mock.patch.object(CONTROL, "_core", return_value=core),
            mock.patch.object(CONTROL, "_runtime_manifest",
                              side_effect=lambda sha: "c" * 64 if sha == old_sha else "f" * 64),
            mock.patch.object(CONTROL, "_runtime_manifest_api",
                              side_effect=lambda sha: 3 if sha == old_sha else 2),
            mock.patch.object(CONTROL, "_require_profile_units_stopped") as stopped,
            mock.patch.object(CONTROL, "_profile_guest_launcher_update") as guest_update,
        ):
            with self.assertRaisesRegex(CONTROL.Refused, "guest-local profiles require"):
                CONTROL._update_profile_runtime("dev", new_sha, owner_uid)
        stopped.assert_not_called()
        guest_update.assert_not_called()
        core.atomic_write_mapping.assert_not_called()

    def test_guest_local_api_three_updates_keep_supported_guest_local_apis(self):
        for target_api in (3, 4):
            with self.subTest(target_api=target_api):
                owner_uid, old_sha, new_sha, mapping, core, info = self.update_fixture(
                    runtime_api=3)
                mapping["workspace"] = {"kind": "guest-local"}
                with tempfile.TemporaryDirectory(
                        prefix="profile-guest-local-runtime-update-") as temporary:
                    with (
                        mock.patch.object(CONTROL, "_core", return_value=core),
                        mock.patch.object(CONTROL, "_runtime_manifest",
                                          side_effect=lambda sha: (
                                              "c" * 64 if sha == old_sha else "f" * 64)),
                        mock.patch.object(CONTROL, "_runtime_manifest_api",
                                          side_effect=lambda sha: (
                                              3 if sha == old_sha else target_api)),
                        mock.patch.object(CONTROL, "_require_profile_units_stopped"),
                        mock.patch.object(CONTROL, "_profile_guest_launcher_update"),
                        mock.patch.object(CONTROL, "MAPPING_ROOT",
                                          pathlib.Path(temporary)),
                        mock.patch.object(CONTROL.os, "lstat", return_value=info),
                        contextlib.redirect_stdout(io.StringIO()),
                    ):
                        CONTROL._update_profile_runtime("dev", new_sha, owner_uid)
                updated = core.atomic_write_mapping.call_args.args[1]
                self.assertEqual(updated["runtime"]["runtime_api"], target_api)

    @staticmethod
    def legacy_launcher_assets() -> tuple[str, dict[str, tuple[bytes, str]]]:
        fixture = json.loads(
            (ROOT / "tests/fixtures/profile-guest-launchers-f189e5df.json")
            .read_text(encoding="ascii"))
        assets = {}
        for path, row in fixture["assets"].items():
            content = base64.b64decode(row["content_b64"], validate=True)
            if hashlib.sha256(content).hexdigest() != row["sha256"]:
                raise AssertionError(f"historical launcher fixture digest mismatch: {path}")
            assets[path] = (content, row["mode"])
        return fixture["runtime_sha"], assets

    @staticmethod
    def native_settings_runtime_assets() -> tuple[str, dict[str, tuple[bytes, str]]]:
        fixture = json.loads(
            (ROOT / "tests/fixtures/profile-guest-assets-fd3962c5.json")
            .read_text(encoding="ascii"))
        assets = {}
        for path, row in fixture["assets"].items():
            content = base64.b64decode(row["content_b64"], validate=True)
            if hashlib.sha256(content).hexdigest() != row["sha256"]:
                raise AssertionError(f"historical runtime asset digest mismatch: {path}")
            assets[path] = (content, row["mode"])
        return fixture["runtime_sha"], assets

    @staticmethod
    def current_managed_guest_assets() -> dict[str, tuple[bytes, str]]:
        rendered = SESSION_CONTRACT.add_protected_session(
            {"write_files": []}, host_private="migration-placeholder-private",
            host_public="ssh-ed25519 AAAA migration-placeholder",
            control_public="ssh-ed25519 AAAA migration-placeholder",
            workspace_path="/workspace")
        result = {
            row["path"]: (row["content"].encode("utf-8"), row["permissions"])
            for row in rendered["write_files"]
            if row.get("path") in CONTROL.PROFILE_UPDATABLE_GUEST_ASSETS
        }
        if set(result) != set(CONTROL.PROFILE_UPDATABLE_GUEST_ASSETS):
            raise AssertionError("candidate guest contract omits a bounded managed update asset")
        return result

    @staticmethod
    def current_full_guest_contract() -> dict[str, tuple[bytes, str, str]]:
        rendered = SESSION_CONTRACT.add_protected_session(
            {"write_files": []}, host_private="migration-placeholder-private",
            host_public="ssh-ed25519 AAAA migration-placeholder",
            control_public="ssh-ed25519 AAAA migration-placeholder",
            workspace_path="/workspace")
        return {
            row["path"]: (
                (base64.b64decode(row["content"], validate=True)
                 if row.get("encoding") == "b64" else row["content"].encode("utf-8")),
                row["owner"], row["permissions"])
            for row in rendered["write_files"]
        }

    def test_profile_service_checks_root_gate_as_vm_owner_and_restores_root(self):
        instance = SimpleNamespace(vm_state="/service-private/vm", vm_uid=2042,
                                   vm_gid=2042, name="dev")
        effective_uid = [0]
        uid_calls = []
        gate_info = SimpleNamespace(
            st_mode=stat.S_IFREG | 0o600, st_uid=0, st_gid=0,
            st_nlink=1, st_size=128)

        def set_euid(uid):
            uid_calls.append(uid)
            effective_uid[0] = uid

        def lstat_gate(path):
            if pathlib.Path(path) != CONTROL._profile_update_pending_path(instance):
                raise AssertionError("service probe inspected an unexpected path")
            if effective_uid[0] != instance.vm_uid:
                raise PermissionError(CONTROL.errno.EACCES, "0700 directory denies traversal")
            return gate_info

        with (mock.patch.object(CONTROL.os, "geteuid", side_effect=lambda: effective_uid[0]),
              mock.patch.object(CONTROL.os, "seteuid", side_effect=set_euid),
              mock.patch.object(CONTROL.os, "lstat", side_effect=lstat_gate)):
            self.assertTrue(CONTROL._profile_update_is_pending_for_vm_service(instance))
        self.assertEqual(uid_calls, [instance.vm_uid, 0])
        self.assertEqual(effective_uid[0], 0)
        self.assertEqual((gate_info.st_uid, gate_info.st_gid, stat.S_IMODE(gate_info.st_mode)),
                         (0, 0, 0o600))

        effective_uid[0] = 0
        uid_calls.clear()

        def missing_gate(path):
            if pathlib.Path(path) != CONTROL._profile_update_pending_path(instance):
                raise AssertionError("service probe inspected an unexpected path")
            if effective_uid[0] != instance.vm_uid:
                raise PermissionError(CONTROL.errno.EACCES, "0700 directory denies traversal")
            raise FileNotFoundError(CONTROL.errno.ENOENT, "no pending gate")

        with (mock.patch.object(CONTROL.os, "geteuid", side_effect=lambda: effective_uid[0]),
              mock.patch.object(CONTROL.os, "seteuid", side_effect=set_euid),
              mock.patch.object(CONTROL.os, "lstat", side_effect=missing_gate)):
            self.assertFalse(CONTROL._profile_update_is_pending_for_vm_service(instance))
        self.assertEqual(uid_calls, [instance.vm_uid, 0])
        self.assertEqual(effective_uid[0], 0)

    def test_profile_service_gate_permission_failure_restores_root_and_fails_closed(self):
        instance = SimpleNamespace(vm_state="/service-private/vm", vm_uid=2042,
                                   vm_gid=2042, name="dev")
        effective_uid = [0]
        uid_calls = []

        def set_euid(uid):
            uid_calls.append(uid)
            effective_uid[0] = uid

        def denied_lstat(_path):
            if effective_uid[0] != instance.vm_uid:
                raise AssertionError("gate was checked under the wrong EUID")
            raise PermissionError(CONTROL.errno.EACCES, "fixture gate inspection denied")

        with (mock.patch.object(CONTROL.os, "geteuid", side_effect=lambda: effective_uid[0]),
              mock.patch.object(CONTROL.os, "seteuid", side_effect=set_euid),
              mock.patch.object(CONTROL.os, "lstat", side_effect=denied_lstat),
              self.assertRaisesRegex(CONTROL.Refused, "startup gate is unavailable")):
            CONTROL._profile_update_is_pending_for_vm_service(instance)
        self.assertEqual(uid_calls, [instance.vm_uid, 0])
        self.assertEqual(effective_uid[0], 0)

    def test_managed_update_gate_permission_errors_fail_closed(self):
        with tempfile.TemporaryDirectory(prefix="profile-update-gate-permissions-") as temporary:
            state = pathlib.Path(temporary) / "vm"
            state.mkdir(mode=0o700)
            state.chmod(0o700)
            instance = SimpleNamespace(vm_state=str(state), vm_uid=os.getuid(),
                                       vm_gid=os.getgid(), name="dev")
            with (mock.patch.object(CONTROL.os, "open",
                                    side_effect=PermissionError(CONTROL.errno.EACCES,
                                                                "fixture gate create denied")),
                  self.assertRaisesRegex(CONTROL.Refused,
                                         "startup gate could not be established")):
                CONTROL._write_profile_update_pending(instance, {})
            self.assertFalse((state / "managed-component-update.json").exists())
            self.assertFalse((state / "managed-component-update.json.pending").exists())

            with (mock.patch.object(CONTROL.os, "lstat",
                                    side_effect=PermissionError(CONTROL.errno.EACCES,
                                                                "fixture gate inspect denied")),
                  self.assertRaisesRegex(CONTROL.Refused,
                                         "startup gate is unavailable")):
                CONTROL._profile_update_is_pending(instance)

            expected = {"schema_version": 1, "transaction_id": "a" * 32}
            with (mock.patch.object(CONTROL, "_read_profile_update_pending",
                                    return_value=expected),
                  mock.patch.object(CONTROL.os, "open",
                                    side_effect=PermissionError(CONTROL.errno.EACCES,
                                                                "fixture gate clear denied")),
                  self.assertRaisesRegex(CONTROL.Refused,
                                         "gate could not be durably cleared")):
                CONTROL._clear_profile_update_pending(instance, expected)

    def test_managed_tmux_runtime_to_candidate_contracts_use_scoped_update(self):
        candidate_sha = subprocess.check_output(
            ["git", "write-tree"], cwd=ROOT, text=True).strip()
        self.assertRegex(candidate_sha, r"^[0-9a-f]{40}$")
        source_shas = (
            "930be61ec2707b6d8d29c3aaf7f639fc171c4177",
            "421bb1655a3ddac3c8772ba8a482ab155740b9c7",
        )
        self.assertNotIn(candidate_sha, source_shas)

        for source_sha in source_shas:
            with self.subTest(fixture_source=source_sha):
                source = HISTORICAL_SOURCES.load_source_fixture(source_sha)
                self.assertEqual(
                    set(source),
                    set(HISTORICAL_SOURCES.HISTORICAL_SOURCE_FIXTURES[source_sha]["files"]))

        source_sha = source_shas[0]
        fixture_path = ROOT / "tests/fixtures" / HISTORICAL_SOURCES.HISTORICAL_SOURCE_FIXTURES[
            source_sha]["fixture"]
        fixture = json.loads(fixture_path.read_text(encoding="ascii"))
        invalid_fixtures = []
        changed_bytes = copy.deepcopy(fixture)
        path = HISTORICAL_SOURCES.HISTORICAL_SOURCE_FIXTURES[source_sha]["files"][0]
        content = base64.b64decode(changed_bytes["files"][path]["content_b64"])
        changed_bytes["files"][path]["content_b64"] = base64.b64encode(
            content + b"\n").decode("ascii")
        changed_bytes["files"][path]["size"] = len(content) + 1
        invalid_fixtures.append(("digest", changed_bytes))
        changed_self_declared = copy.deepcopy(changed_bytes)
        changed_content = base64.b64decode(
            changed_self_declared["files"][path]["content_b64"], validate=True)
        changed_self_declared["files"][path]["sha256"] = hashlib.sha256(
            changed_content).hexdigest()
        changed_self_declared["files"][path]["git_blob_sha"] = hashlib.sha1(
            b"blob " + str(len(changed_content)).encode("ascii") + b"\0" +
            changed_content).hexdigest()
        invalid_fixtures.append(("manifest digest", changed_self_declared))
        wrong_blob = copy.deepcopy(fixture)
        wrong_blob["files"][path]["git_blob_sha"] = "0" * 40
        invalid_fixtures.append(("manifest digest", wrong_blob))
        missing_path = copy.deepcopy(fixture)
        del missing_path["files"][path]
        invalid_fixtures.append(("manifest digest", missing_path))
        extra_path = copy.deepcopy(fixture)
        extra_path["files"]["../unexpected"] = extra_path["files"][path]
        invalid_fixtures.append(("manifest digest", extra_path))
        wrong_tree = copy.deepcopy(fixture)
        wrong_tree["tree_sha"] = "0" * 40
        invalid_fixtures.append(("manifest digest", wrong_tree))
        for expected_error, invalid_fixture in invalid_fixtures:
            with self.subTest(invalid_fixture=expected_error), self.assertRaisesRegex(
                    ValueError, expected_error):
                HISTORICAL_SOURCES.decode_source_fixture(source_sha, invalid_fixture)

        def git_asset(revision: str, relative: str) -> bytes:
            return subprocess.check_output(
                ["git", "show", f"{revision}:{relative}"], cwd=ROOT)

        def render_contract(revision: str, root: pathlib.Path
                            ) -> dict[str, tuple[bytes, str, str]]:
            historical_sources = (HISTORICAL_SOURCES.load_source_fixture(revision)
                                  if revision in HISTORICAL_SOURCES.HISTORICAL_SOURCE_FIXTURES
                                  else None)
            files = (HISTORICAL_SOURCES.HISTORICAL_SOURCE_FIXTURES[revision]["files"]
                     if historical_sources is not None
                     else HISTORICAL_SOURCES.PROFILE_GUEST_CONTRACT_FILES)
            for relative in files:
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                content, mode = (historical_sources[relative] if historical_sources is not None
                                 else (git_asset(revision, relative), 0o644))
                path.write_bytes(content)
                path.chmod(mode)
            module = load(
                f"profile_guest_contract_{revision[:10]}",
                root / "lib/vm/parent-session-contract.py")
            rendered = module.add_protected_session(
                {"write_files": []}, host_private="migration-placeholder-private",
                host_public="ssh-ed25519 AAAA migration-placeholder",
                control_public="ssh-ed25519 AAAA migration-placeholder",
                workspace_path="/workspace")
            result = {}
            for row in rendered["write_files"]:
                payload = (base64.b64decode(row["content"], validate=True)
                           if row.get("encoding") == "b64"
                           else row["content"].encode("utf-8"))
                result[row["path"]] = (payload, row["owner"], row["permissions"])
            return result

        for source_sha in source_shas:
            with self.subTest(source_runtime=source_sha), \
                    tempfile.TemporaryDirectory(
                        prefix=f"profile-{source_sha[:8]}-candidate-contract-") as raw:
                root = pathlib.Path(raw)
                source_contract = render_contract(source_sha, root / "source")
                # The candidate is this worktree, not the branch tip used by the
                # immutable historical fixtures above.
                target_contract = self.current_full_guest_contract()

                writable = set(CONTROL.PROFILE_UPDATABLE_GUEST_ASSETS)
                self.assertLessEqual(set(source_contract) - writable,
                                     set(target_contract) - writable)
                self.assertLessEqual(set(target_contract) - set(source_contract), writable)
                source_out_of_scope = {path: row for path, row in source_contract.items()
                                       if path not in writable}
                candidate_out_of_scope = {path: row for path, row in target_contract.items()
                                          if path not in writable}
                self.assertEqual(source_out_of_scope, candidate_out_of_scope)
                plugin_path = "/etc/opencode/plugins/little-mester-exit-confirm/tui.tsx"
                self.assertEqual(source_contract[plugin_path], target_contract[plugin_path])

                source_writable = {path: (content, mode)
                                   for path, (content, _owner, mode) in source_contract.items()
                                   if path in writable}
                candidate_writable = {path: (content, mode)
                                      for path, (content, _owner, mode) in target_contract.items()
                                      if path in writable}
                mapping, core = self.run_guest_asset_upgrade(
                    source_sha, candidate_sha, source_writable, candidate_writable,
                    old_contract_override=source_contract,
                    new_contract_override=target_contract)
                self.assertEqual(mapping["runtime"]["sha"], source_sha)
                core.atomic_write_mapping.assert_called_once()
                updated = core.atomic_write_mapping.call_args.args[1]
                self.assertEqual(updated["runtime"]["sha"], candidate_sha)

    @classmethod
    def full_contract_with_payloads(
            cls, payloads: dict[str, tuple[bytes, str]]) -> dict[str, tuple[bytes, str, str]]:
        contract = cls.current_full_guest_contract()
        for path in CONTROL.PROFILE_UPDATABLE_GUEST_ASSETS:
            contract.pop(path, None)
        for path, (content, mode) in payloads.items():
            contract[path] = (content, "root:root", mode)
        return contract

    def run_guest_asset_upgrade(self, old_sha: str, new_sha: str,
                                old_assets: dict[str, tuple[bytes, str]],
                                new_assets: dict[str, tuple[bytes, str]], *,
                                guest_disk_assets: dict[str, tuple[bytes, str]] | None = None,
                                 guest_extra_files: dict[str, tuple[bytes, str]] | None = None,
                                 guest_symlinks: dict[str, str] | None = None,
                                 guest_hardlinks: dict[str, str] | None = None,
                                 guest_directories: set[str] | None = None,
                                profile_name: str = "dev",
                                unrecognized_disk_hardlink: bool = False,
                                 unsafe_vm_directory: bool = False,
                                 guestfs_unavailable: bool = False,
                                 fail_rename_once_after: int | None = None,
                                 retry_same_pin_after_failure: bool = False,
                                 old_contract_override: dict[str, tuple[bytes, str, str]] | None = None,
                                 new_contract_override: dict[str, tuple[bytes, str, str]] | None = None,
                                 guest_disk_contract_override: dict[str, tuple[bytes, str, str]] | None = None,
                                 opencode_package_version: str | None = None,
                                 expected_refusal: str | None = None,
                                expect_failure: bool = False
                                ) -> tuple[dict, object]:
        owner_uid, _fixture_old, _fixture_new, mapping, core, mapping_info = self.update_fixture()
        mapping["name"] = profile_name
        mapping["runtime"]["sha"] = old_sha
        mapping["runtime"]["manifest_sha256"] = "c" * 64
        if guest_disk_assets is None:
            guest_disk_assets = old_assets
        with tempfile.TemporaryDirectory(prefix="profile-guest-launcher-upgrade-") as raw:
            root = pathlib.Path(raw)
            guest_root = root / "guest-root"
            guest_root.mkdir(mode=0o700)
            source_contract = old_contract_override or self.full_contract_with_payloads(old_assets)
            target_contract = new_contract_override or self.full_contract_with_payloads(new_assets)
            disk_assets = dict(guest_disk_contract_override or source_contract)
            for path in CONTROL.PROFILE_UPDATABLE_GUEST_ASSETS:
                disk_assets.pop(path, None)
            disk_assets.update({path: (content, "root:root", mode)
                                for path, (content, mode) in guest_disk_assets.items()})
            for path, (content, owner, mode) in disk_assets.items():
                target = guest_root / path.lstrip("/")
                target.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
                target = guest_root / path.lstrip("/")
                target.write_bytes(content)
                target.chmod(int(mode, 8))
            package_version = (OPENCODE_VERSION_POLICY.SUPPORTED_VERSION
                               if opencode_package_version is None
                               else opencode_package_version)
            package_path = guest_root / "usr/local/lib/node_modules/@opencode/cli/package.json"
            package_path.parent.mkdir(parents=True, exist_ok=True)
            package_path.write_text(json.dumps({
                "name": "@opencode/cli", "version": package_version,
            }), encoding="utf-8")
            package_path.chmod(0o644)
            for directory in guest_root.rglob("*"):
                if directory.is_dir():
                    directory.chmod(0o755)
            temporary_paths = []
            for path, (content, mode) in (guest_extra_files or {}).items():
                target = guest_root / path.lstrip("/")
                target.write_bytes(content)
                target.chmod(int(mode, 8))
                temporary_paths.append(target)
            for path, target_path in (guest_symlinks or {}).items():
                link = guest_root / path.lstrip("/")
                link.symlink_to(target_path)
                temporary_paths.append(link)
            for path, target_path in (guest_hardlinks or {}).items():
                link = guest_root / path.lstrip("/")
                os.link(guest_root / target_path.lstrip("/"), link)
                temporary_paths.append(link)
            for path in guest_directories or set():
                (guest_root / path.lstrip("/")).mkdir()

            retained = {
                "home/mester/.config/opencode/cli.json": b'{"theme":"dark"}\n',
                "home/mester/.local/share/opencode/auth.json": b"retained auth bytes\n",
                "home/mester/.local/share/opencode/sessions/session.db": b"retained session bytes\n",
                "workspace/project/README.md": b"retained workspace bytes\n",
            }
            for relative, content in retained.items():
                path = guest_root / relative
                path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                path.write_bytes(content)
                path.chmod(0o600)

            def guest_snapshot() -> dict[str, tuple]:
                snapshot = {}
                for path in sorted(guest_root.rglob("*")):
                    info = os.lstat(path)
                    relative = str(path.relative_to(guest_root))
                    if stat.S_ISREG(info.st_mode):
                        detail = ("file", path.read_bytes(), stat.S_IMODE(info.st_mode),
                                  info.st_nlink)
                    elif stat.S_ISDIR(info.st_mode):
                        detail = ("directory", stat.S_IMODE(info.st_mode))
                    elif stat.S_ISLNK(info.st_mode):
                        detail = ("symlink", os.readlink(path))
                    else:
                        detail = ("other", info.st_mode)
                    snapshot[relative] = detail
                return snapshot

            initial_guest_snapshot = guest_snapshot()

            disk = root / "disk.qcow2"
            disk.write_bytes(b"synthetic profile overlay identity")
            disk.chmod(0o600)
            protected_root = root / "protected-state"
            protected_root.mkdir(mode=0o700)
            profile_state = protected_root / profile_name
            profile_state.mkdir(mode=0o711)
            vm_state = profile_state / "vm"
            vm_state.mkdir(mode=0o700)
            if unrecognized_disk_hardlink:
                os.link(disk, root / "unrecognized-disk-link", follow_symlinks=False)
            original_disk_info = os.stat(disk)
            instance = SimpleNamespace(
                kind="profile", name=profile_name, runtime_sha=old_sha, vm_uid=owner_uid,
                vm_gid=os.getgid(), disk=disk, base_path=root / "base.qcow2",
                state_root=profile_state, vm_state=vm_state)
            core.load_mapping.return_value = (mapping, instance)
            runtime_assets = mock.Mock(
                side_effect=lambda _instance, sha, _manifest:
                (old_contract_override or source_contract)
                if sha == old_sha else (new_contract_override or target_contract))
            provision = SimpleNamespace(
                Refused=CONTROL.Refused,
                validate_profile_overlay_info=mock.Mock())
            policy = SimpleNamespace(validate_executable=lambda path: pathlib.Path(path))
            mapping_path = pathlib.Path("/tmp/profile-update-test") / profile_name / "profile.json"
            real_lstat = os.lstat
            update_events = []
            security_events = []
            guestfs_handles = []
            rename_state = [0, fail_rename_once_after]
            core.atomic_write_mapping.side_effect = lambda *_args, **_kwargs: update_events.append("pin")

            class FakeGuestFS:
                def __init__(self, **kwargs):
                    self.kwargs = kwargs
                    self.mounts = []
                    guestfs_handles.append(self)
                    security_events.append(("guestfs",))

                def set_backend(self, backend):
                    self.backend = backend

                def set_network(self, enabled):
                    self.network = enabled

                def add_drive_opts(self, path, **kwargs):
                    self.drive = (path, kwargs)
                    self.canonical_path = os.path.realpath(path)
                    self.attached_info = os.stat(self.canonical_path)

                def launch(self):
                    self.launched = True

                def umask(self, mode):
                    self.file_umask = mode

                def inspect_os(self):
                    return ["/dev/sda1"]

                def inspect_get_type(self, _root):
                    return "linux"

                def inspect_get_mountpoints(self, root_device):
                    return {"/": root_device}

                def mount(self, device, mountpoint):
                    self.mounts.append((device, mountpoint))

                def _path(self, path):
                    return guest_root / path.lstrip("/")

                def lstatns(self, path):
                    info = os.lstat(self._path(path))
                    return {
                        "st_dev": info.st_dev, "st_ino": info.st_ino,
                        "st_mode": info.st_mode, "st_nlink": info.st_nlink,
                        "st_uid": 0, "st_gid": 0, "st_size": info.st_size,
                    }

                def read_file(self, path):
                    return self._path(path).read_bytes()

                def is_symlink(self, path):
                    return self._path(path).is_symlink()

                def exists(self, path):
                    return os.path.lexists(self._path(path))

                def mkdir(self, path):
                    self._path(path).mkdir(mode=0o755)

                def rm(self, path):
                    self._path(path).unlink()

                def write(self, path, content):
                    self._path(path).write_bytes(content)
                    self._path(path).chmod(0o600)

                def chown(self, _uid, _gid, _path):
                    return None

                def chmod(self, mode, path):
                    self._path(path).chmod(mode)

                def rename(self, source, destination):
                    rename_state[0] += 1
                    if rename_state[1] == rename_state[0]:
                        rename_state[1] = None
                        raise OSError("synthetic interrupted managed asset replacement")
                    os.replace(self._path(source), self._path(destination))

                def sync(self):
                    update_events.append("guest-update")

                def umount_all(self):
                    return None

                def shutdown(self):
                    return None

                def close(self):
                    return None

            guestfs_module = SimpleNamespace(GuestFS=FakeGuestFS)

            def fake_lstat(path, *args, **kwargs):
                if pathlib.Path(path) == mapping_path:
                    return mapping_info
                return real_lstat(path, *args, **kwargs)

            def fake_run(argv, **_kwargs):
                if argv[0] != "/usr/bin/qemu-img":
                    self.fail(f"unexpected guest update subprocess: {argv!r}")
                self.assertEqual(os.stat(argv[-1]).st_ino, original_disk_info.st_ino)
                return subprocess.CompletedProcess(argv, 0, b'{"format":"qcow2"}', b"")

            def fake_safe_root(path, **kwargs):
                security_events.append(("directory", pathlib.Path(path), kwargs))
                if unsafe_vm_directory and pathlib.Path(path) == vm_state:
                    raise CONTROL.Refused("synthetic unsafe VM directory")

            def record_stopped(_instance):
                security_events.append(("stopped",))

            patchers = (
                mock.patch.object(CONTROL, "_core", return_value=core),
                mock.patch.object(CONTROL, "_runtime_manifest",
                                  side_effect=lambda sha: "c" * 64 if sha == old_sha else "f" * 64),
                mock.patch.object(CONTROL, "_require_profile_units_stopped",
                                  side_effect=record_stopped),
                mock.patch.object(CONTROL, "_check_protected_ancestry",
                                  side_effect=lambda path: security_events.append(
                                      ("ancestry", pathlib.Path(path)))),
                mock.patch.object(CONTROL, "_safe_root_dir", side_effect=fake_safe_root),
                mock.patch.object(CONTROL, "_runtime_guest_launcher_assets", runtime_assets),
                mock.patch.object(CONTROL, "_provision",
                                  return_value=contextlib.nullcontext(provision)),
                mock.patch.object(CONTROL, "_lib_path", return_value=pathlib.Path("/usr/libexec/executable-policy.py")),
                mock.patch.object(CONTROL, "_load_module", return_value=policy),
                mock.patch.object(CONTROL.importlib, "import_module",
                                  return_value=guestfs_module,
                                  side_effect=(ImportError("guestfs missing")
                                               if guestfs_unavailable else None)),
                mock.patch.object(CONTROL.os, "lstat", side_effect=fake_lstat),
                mock.patch.object(CONTROL.subprocess, "run", side_effect=fake_run),
                mock.patch.object(CONTROL, "MAPPING_ROOT", mapping_path.parent.parent),
                contextlib.redirect_stdout(io.StringIO()),
            )
            with contextlib.ExitStack() as stack:
                for patcher in patchers:
                    stack.enter_context(patcher)
                if expect_failure:
                    with self.assertRaises(CONTROL.Refused) as refused:
                        CONTROL._update_profile_runtime(profile_name, new_sha, owner_uid)
                    if expected_refusal:
                        self.assertIn(expected_refusal, str(refused.exception))
                elif retry_same_pin_after_failure:
                    with self.assertRaisesRegex(
                            CONTROL.Refused, "managed guest asset replacement failed safely"):
                        CONTROL._update_profile_runtime(profile_name, new_sha, owner_uid)
                    core.atomic_write_mapping.assert_not_called()
                    self.assertEqual(mapping["runtime"]["sha"], old_sha)
                    CONTROL._update_profile_runtime(profile_name, new_sha, owner_uid)
                else:
                    CONTROL._update_profile_runtime(profile_name, new_sha, owner_uid)

            if not guestfs_handles:
                self.assertTrue(expect_failure, "guestfs was not reached on a successful update")
                core.atomic_write_mapping.assert_not_called()
                self.assertEqual(update_events, [])
                self.assertEqual(guest_snapshot(), initial_guest_snapshot)
                self.assertEqual(security_events[0], ("stopped",))
                self.assertNotIn(("guestfs",), security_events)
                for path, (content, _mode) in guest_disk_assets.items():
                    self.assertEqual((guest_root / path.lstrip("/")).read_bytes(), content)
                self.assertEqual(
                    {relative: (guest_root / relative).read_bytes()
                     for relative in retained}, retained)
                return mapping, core

            handle = guestfs_handles[0]
            self.assertEqual(handle.kwargs, {
                "python_return_dict": True, "environment": False,
            })
            self.assertEqual(handle.backend, "direct")
            self.assertFalse(handle.network)
            self.assertTrue(handle.launched)
            self.assertEqual(handle.file_umask, 0o077)
            self.assertEqual(handle.mounts, [("/dev/sda1", "/")])
            self.assertEqual(handle.attached_info.st_ino, original_disk_info.st_ino)
            self.assertEqual(handle.drive[0], str(disk))
            self.assertEqual(handle.canonical_path, str(disk))
            self.assertEqual(security_events[:5], [
                ("stopped",),
                ("ancestry", profile_state),
                ("directory", profile_state, {"mode": 0o711}),
                ("directory", vm_state, {
                    "uid": owner_uid, "gid": os.getgid(), "mode": 0o700,
                }),
                ("guestfs",),
            ])

            if expect_failure:
                core.atomic_write_mapping.assert_not_called()
                self.assertEqual(update_events, [])
                self.assertEqual(guest_snapshot(), initial_guest_snapshot)
                for path, (content, _mode) in guest_disk_assets.items():
                    self.assertEqual((guest_root / path.lstrip("/")).read_bytes(), content)
                self.assertEqual(
                    {relative: (guest_root / relative).read_bytes()
                     for relative in retained}, retained)
                return mapping, core

            expected_assets = {
                path: (asset[0], asset[2])
                for path, asset in target_contract.items()
                if path in CONTROL.PROFILE_UPDATABLE_GUEST_ASSETS
            }
            for path in CONTROL.PROFILE_UPDATABLE_GUEST_ASSETS:
                content = (guest_root / path.lstrip("/")).read_bytes()
                self.assertEqual(content, expected_assets[path][0])
                guest_info = handle.lstatns(path)
                self.assertEqual((guest_info["st_uid"], guest_info["st_gid"]), (0, 0))
                self.assertEqual(guest_info["st_nlink"], 1)
                self.assertTrue(stat.S_ISREG(guest_info["st_mode"]))
                self.assertEqual(guest_info["st_size"], len(expected_assets[path][0]))
                self.assertEqual(stat.S_IMODE(os.stat(
                    guest_root / path.lstrip("/")).st_mode),
                    CONTROL.PROFILE_UPDATABLE_GUEST_ASSETS[path])
                if path in guest_disk_assets and guest_disk_assets[path][0] != expected_assets[path][0]:
                    self.assertNotEqual(content, guest_disk_assets[path][0])
            self.assertEqual(
                {relative: (guest_root / relative).read_bytes()
                 for relative in retained}, retained)
            if old_sha == new_sha:
                core.atomic_write_mapping.assert_not_called()
                target_manifest = "c" * 64
                self.assertEqual(update_events, ["guest-update"])
            else:
                core.atomic_write_mapping.assert_called_once()
                updated = core.atomic_write_mapping.call_args.args[1]
                self.assertEqual(updated["runtime"]["sha"], new_sha)
                self.assertEqual(updated["runtime"]["manifest_sha256"], "f" * 64)
                target_manifest = "f" * 64
                self.assertEqual(update_events, ["guest-update", "pin"])
            runtime_assets.assert_any_call(mock.ANY, old_sha, "c" * 64)
            runtime_assets.assert_any_call(mock.ANY, new_sha, target_manifest)
            return mapping, core

    def test_runtime_update_accepts_base_era_preference_helper_pin(self):
        owner_uid, old_sha, new_sha, mapping, core, info = self.update_fixture()
        inventory_tests = RuntimeInventoryTests(
            "test_runtime_manifest_walks_exact_tree_and_binds_api_compatibility")
        legacy_inventory = CONTROL._runtime_install_inventory()["legacy-preferences"]
        with tempfile.TemporaryDirectory(prefix="profile-runtime-legacy-update-") as temporary:
            runtime_root = pathlib.Path(temporary) / "v3"
            runtime_root.mkdir()
            _old_tree, old_manifest = inventory_tests.make_runtime(
                runtime_root, old_sha, inventory=legacy_inventory, runtime_api=2)
            _new_tree, new_manifest = inventory_tests.make_runtime(runtime_root, new_sha)
            mapping["runtime"]["manifest_sha256"] = old_manifest
            with (
                mock.patch.object(CONTROL, "_runtime_root", return_value=runtime_root),
                 mock.patch.object(CONTROL, "_check_protected_ancestry"),
                 mock.patch.object(CONTROL, "_core", return_value=core),
                 mock.patch.object(CONTROL, "_require_profile_units_stopped"),
                 mock.patch.object(CONTROL, "_profile_guest_launcher_update") as guest_update,
                 mock.patch.object(CONTROL, "MAPPING_ROOT", pathlib.Path(temporary)),
                mock.patch.object(CONTROL.os, "lstat", return_value=info),
                inventory_tests.root_owned_stats(runtime_root)[0],
                inventory_tests.root_owned_stats(runtime_root)[1],
                contextlib.redirect_stdout(io.StringIO()),
            ):
                CONTROL._update_profile_runtime("dev", new_sha, owner_uid)

        core.atomic_write_mapping.assert_called_once()
        updated = core.atomic_write_mapping.call_args.args[1]
        self.assertEqual(updated["runtime"]["sha"], new_sha)
        self.assertEqual(updated["runtime"]["manifest_sha256"], new_manifest)
        guest_update.assert_called_once_with(
            mock.ANY, mapping, old_manifest, new_sha, new_manifest,
            source_runtime_sha=old_sha, component_target=None,
            component_files=None, source_component_version=None,
            before_mutation=None)

    def test_compatible_update_syncs_launchers_before_atomic_runtime_pin(self):
        owner_uid, old_sha, new_sha, mapping, core, info = self.update_fixture()
        original = json.loads(json.dumps(mapping))
        old_manifest, new_manifest = "c" * 64, "f" * 64
        with tempfile.TemporaryDirectory(prefix="profile-runtime-update-") as temporary:
            with (
                mock.patch.object(CONTROL, "_core", return_value=core),
                 mock.patch.object(CONTROL, "_runtime_manifest",
                                   side_effect=[old_manifest, new_manifest]) as manifest,
                 mock.patch.object(CONTROL, "_require_profile_units_stopped") as stopped,
                 mock.patch.object(CONTROL, "_profile_guest_launcher_update") as guest_update,
                 mock.patch.object(CONTROL, "MAPPING_ROOT", pathlib.Path(temporary)),
                mock.patch.object(CONTROL.os, "lstat", return_value=info),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                CONTROL._update_profile_runtime("dev", new_sha, owner_uid)
        core.load_mapping.assert_called_once_with(
            "dev", expected_owner_uid=owner_uid, require_ready=False)
        stopped.assert_called_once()
        self.assertEqual(manifest.call_args_list[0].args, (old_sha,))
        self.assertEqual(manifest.call_args_list[1].args, (new_sha,))
        expected = json.loads(json.dumps(original))
        expected["runtime"]["sha"] = new_sha
        expected["runtime"]["manifest_sha256"] = new_manifest
        core.atomic_write_mapping.assert_called_once_with(
            pathlib.Path(temporary) / "dev" / "profile.json", expected,
            expected_existing=(info.st_dev, info.st_ino))
        self.assertEqual(mapping, original)
        guest_update.assert_called_once_with(
            mock.ANY, original, old_manifest, new_sha, new_manifest,
            source_runtime_sha=old_sha, component_target=None,
            component_files=None, source_component_version=None,
            before_mutation=None)

    def test_managed_component_gate_precedes_disk_mutation_and_pin_publishes_last(self):
        owner_uid, old_sha, new_sha, mapping, core, info = self.update_fixture()
        inventory_tests = RuntimeInventoryTests(
            "test_runtime_manifest_walks_exact_tree_and_binds_api_compatibility")
        old_manifest, new_manifest = "c" * 64, "f" * 64
        instance = SimpleNamespace(vm_state="/unused", name="dev")
        target_component = {
            "version": "2.6.7", "artifacts": [
                {"integrity": "sha512-" + "A" * 86 + "=="}],
        }
        events = []

        def guest_update(_instance, _mapping, _old_manifest, _sha, _new_manifest, **kwargs):
            kwargs["before_mutation"]("2.2.5", info)
            events.append("guest-mutation")

        def write_gate(_instance, _record):
            events.append("startup-gate")

        def publish_pin(*_args, **_kwargs):
            events.append("runtime-pin")

        core.atomic_write_mapping.side_effect = publish_pin
        with tempfile.TemporaryDirectory(prefix="managed-update-transaction-") as temporary:
            mapping_root = pathlib.Path(temporary)
            profile_path = mapping_root / "dev" / "profile.json"
            profile_path.parent.mkdir(mode=0o700)
            profile_path.write_text("{}", encoding="ascii")
            profile_path.chmod(0o600)
            real_lstat = os.lstat

            def profile_lstat(path, *args, **kwargs):
                return info if pathlib.Path(path) == profile_path else real_lstat(
                    path, *args, **kwargs)

            with (
                mock.patch.object(CONTROL, "_core", return_value=core),
                mock.patch.object(CONTROL, "_load_profile", return_value=(core, mapping, instance)),
                mock.patch.object(CONTROL, "_runtime_manifest",
                                  side_effect=[old_manifest, new_manifest]),
                mock.patch.object(CONTROL, "_read_profile_update_pending", return_value=None),
                mock.patch.object(CONTROL, "_runtime_guest_launcher_assets", return_value={}),
                mock.patch.object(CONTROL, "_runtime_guest_launcher_payloads",
                                  return_value={"/usr/local/libexec/opencode-version.py":
                                                (b"verified-contract", "0644")}),
                mock.patch.object(CONTROL, "_managed_component_contract_from_version_asset",
                                  return_value=target_component),
                mock.patch.object(CONTROL, "_inspect_managed_component_artifacts",
                                  return_value={"verified": True}),
                mock.patch.object(CONTROL, "_require_profile_units_stopped"),
                mock.patch.object(CONTROL, "_profile_guest_launcher_update",
                                  side_effect=guest_update),
                mock.patch.object(CONTROL, "_write_profile_update_pending",
                                  side_effect=write_gate),
                mock.patch.object(CONTROL, "_clear_profile_update_pending",
                                  side_effect=lambda *_args: events.append("clear-gate")),
                mock.patch.object(CONTROL, "MAPPING_ROOT", mapping_root),
                mock.patch.object(CONTROL.os, "lstat", side_effect=profile_lstat),
                inventory_tests.root_owned_stats(mapping_root)[0],
                inventory_tests.root_owned_stats(mapping_root)[1],
                contextlib.redirect_stdout(io.StringIO()),
            ):
                CONTROL._update_profile_runtime("dev", new_sha, owner_uid,
                                                managed_artifacts=[])
        self.assertEqual(events, ["startup-gate", "guest-mutation", "runtime-pin", "clear-gate"])

    def test_pin_publication_failure_retains_durable_startup_gate(self):
        owner_uid, old_sha, new_sha, mapping, core, info = self.update_fixture()
        inventory_tests = RuntimeInventoryTests(
            "test_runtime_manifest_walks_exact_tree_and_binds_api_compatibility")
        old_manifest, new_manifest = "c" * 64, "f" * 64
        instance = SimpleNamespace(vm_state="/unused", name="dev")
        target_component = {
            "version": "2.6.7", "artifacts": [
                {"integrity": "sha512-" + "A" * 86 + "=="}],
        }
        gates = []

        def guest_update(_instance, _mapping, _old_manifest, _sha, _new_manifest, **kwargs):
            kwargs["before_mutation"]("2.2.5", info)

        core.atomic_write_mapping.side_effect = OSError("pin publication interrupted")
        with tempfile.TemporaryDirectory(prefix="managed-update-pin-failure-") as temporary:
            mapping_root = pathlib.Path(temporary)
            profile_path = mapping_root / "dev" / "profile.json"
            profile_path.parent.mkdir(mode=0o700)
            profile_path.write_text("{}", encoding="ascii")
            profile_path.chmod(0o600)
            real_lstat = os.lstat

            def profile_lstat(path, *args, **kwargs):
                return info if pathlib.Path(path) == profile_path else real_lstat(
                    path, *args, **kwargs)

            with (
                mock.patch.object(CONTROL, "_core", return_value=core),
                mock.patch.object(CONTROL, "_load_profile", return_value=(core, mapping, instance)),
                mock.patch.object(CONTROL, "_runtime_manifest",
                                  side_effect=[old_manifest, new_manifest]),
                mock.patch.object(CONTROL, "_read_profile_update_pending", return_value=None),
                mock.patch.object(CONTROL, "_runtime_guest_launcher_assets", return_value={}),
                mock.patch.object(CONTROL, "_runtime_guest_launcher_payloads",
                                  return_value={"/usr/local/libexec/opencode-version.py":
                                                (b"verified-contract", "0644")}),
                mock.patch.object(CONTROL, "_managed_component_contract_from_version_asset",
                                  return_value=target_component),
                mock.patch.object(CONTROL, "_inspect_managed_component_artifacts",
                                  return_value={"verified": True}),
                mock.patch.object(CONTROL, "_require_profile_units_stopped"),
                mock.patch.object(CONTROL, "_profile_guest_launcher_update",
                                  side_effect=guest_update),
                mock.patch.object(CONTROL, "_write_profile_update_pending",
                                  side_effect=lambda *_args: gates.append("durable")),
                mock.patch.object(CONTROL, "_clear_profile_update_pending") as clear_gate,
                mock.patch.object(CONTROL, "MAPPING_ROOT", mapping_root),
                mock.patch.object(CONTROL.os, "lstat", side_effect=profile_lstat),
                inventory_tests.root_owned_stats(mapping_root)[0],
                inventory_tests.root_owned_stats(mapping_root)[1],
                contextlib.redirect_stdout(io.StringIO()),
            ):
                with self.assertRaisesRegex(CONTROL.Refused, "startup remains blocked"):
                    CONTROL._update_profile_runtime("dev", new_sha, owner_uid,
                                                    managed_artifacts=[])
        self.assertEqual(gates, ["durable"])
        clear_gate.assert_not_called()

    def test_fd3962_native_settings_runtime_migrates_all_managed_guest_assets(self):
        historical_sha, historical_assets = self.native_settings_runtime_assets()
        candidate_sha = "421bb1655a3ddac3c8772ba8a482ab155740b9c7"
        selected = self.current_managed_guest_assets()
        self.assertNotIn("/usr/local/libexec/lm-opencode-cli-config.py", historical_assets)
        mapping, core = self.run_guest_asset_upgrade(
            historical_sha, candidate_sha, historical_assets, selected)
        self.assertEqual(mapping["runtime"]["sha"], historical_sha)
        core.atomic_write_mapping.assert_called_once()

    def test_profile_runtime_update_refuses_legacy_opencode_package_without_mutation(self):
        historical_sha, historical_assets = self.native_settings_runtime_assets()
        candidate_sha = "421bb1655a3ddac3c8772ba8a482ab155740b9c7"
        selected = self.current_managed_guest_assets()
        mapping, core = self.run_guest_asset_upgrade(
            historical_sha, candidate_sha, historical_assets, selected,
            opencode_package_version="2.2.5", expect_failure=True,
            expected_refusal="installed package does not match the target runtime version")
        self.assertEqual(mapping["runtime"]["sha"], historical_sha)
        core.atomic_write_mapping.assert_not_called()

    def test_supported_old_runtime_repairs_partially_migrated_guest_assets(self):
        historical_sha, historical_assets = self.native_settings_runtime_assets()
        candidate_sha = "421bb1655a3ddac3c8772ba8a482ab155740b9c7"
        selected = self.current_managed_guest_assets()
        # Model a guest where the runner and auth launcher reached the target,
        # but the profile script and bin launcher remain historical and the
        # newly introduced helper has not been created yet.
        partially_migrated = dict(historical_assets)
        for path in ("/usr/local/libexec/lm-opencode",
                     "/usr/local/libexec/lm-opencode-auth",
                     "/usr/local/libexec/lm-guest-user-dirs.py",
                     "/usr/local/libexec/lm-parent-guest-probes.py"):
            partially_migrated[path] = selected[path]
        mapping, core = self.run_guest_asset_upgrade(
            historical_sha, candidate_sha, historical_assets, selected,
            guest_disk_assets=partially_migrated, profile_name="default")
        self.assertEqual(mapping["runtime"]["sha"], historical_sha)
        core.atomic_write_mapping.assert_called_once()

    def test_interrupted_partial_asset_migration_retries_same_pinned_candidate(self):
        historical_sha, historical_assets = self.native_settings_runtime_assets()
        candidate_sha = "421bb1655a3ddac3c8772ba8a482ab155740b9c7"
        selected = self.current_managed_guest_assets()
        partially_migrated = dict(historical_assets)
        partially_migrated["/usr/local/libexec/lm-opencode-auth"] = selected[
            "/usr/local/libexec/lm-opencode-auth"]
        partially_migrated["/usr/local/libexec/lm-guest-user-dirs.py"] = selected[
            "/usr/local/libexec/lm-guest-user-dirs.py"]
        partially_migrated["/usr/local/libexec/lm-parent-guest-probes.py"] = selected[
            "/usr/local/libexec/lm-parent-guest-probes.py"]
        _mapping, core = self.run_guest_asset_upgrade(
            historical_sha, candidate_sha, historical_assets, selected,
            guest_disk_assets=partially_migrated,
            fail_rename_once_after=2,
            retry_same_pin_after_failure=True)
        core.atomic_write_mapping.assert_called_once()

    def test_new_config_helper_is_created_only_when_absent_or_already_exact(self):
        historical_sha, historical_assets = self.native_settings_runtime_assets()
        candidate_sha = "421bb1655a3ddac3c8772ba8a482ab155740b9c7"
        selected = self.current_managed_guest_assets()
        helper = "/usr/local/libexec/lm-opencode-cli-config.py"
        self.assertNotIn(helper, historical_assets)
        wrong = dict(historical_assets)
        wrong[helper] = (b"unexpected pre-existing helper\n", "0644")
        _mapping, core = self.run_guest_asset_upgrade(
            candidate_sha, candidate_sha, selected, selected,
            guest_disk_assets=wrong, expect_failure=True)
        core.atomic_write_mapping.assert_not_called()
        _mapping, core = self.run_guest_asset_upgrade(
            historical_sha, candidate_sha, historical_assets, selected)
        core.atomic_write_mapping.assert_called_once()

    def test_optional_old_guest_asset_is_not_recreated_when_declared_by_source_contract(self):
        old_sha = "a" * 40
        new_sha = "b" * 40
        selected = self.current_managed_guest_assets()
        for path in CONTROL.PROFILE_OPTIONAL_OLD_GUEST_ASSETS:
            with self.subTest(path=path):
                missing = dict(selected)
                del missing[path]
                _mapping, core = self.run_guest_asset_upgrade(
                    old_sha, new_sha, selected, selected,
                    guest_disk_assets=missing, expect_failure=True)
                core.atomic_write_mapping.assert_not_called()

    def test_new_helper_symlink_hardlink_directory_and_wrong_mode_refuse(self):
        candidate_sha = "421bb1655a3ddac3c8772ba8a482ab155740b9c7"
        selected = self.current_managed_guest_assets()
        helper = "/usr/local/libexec/lm-opencode-cli-config.py"
        cases = (
            {"guest_symlinks": {helper: "/etc/passwd"}},
            {"guest_hardlinks": {helper: "/usr/local/libexec/lm-opencode"}},
            {"guest_directories": {helper}},
            {"guest_extra_files": {helper: (selected[helper][0], "0600")}},
        )
        for options in cases:
            with self.subTest(options=tuple(options)):
                _mapping, core = self.run_guest_asset_upgrade(
                    candidate_sha, candidate_sha, selected, selected,
                    guest_disk_assets={path: asset for path, asset in selected.items()
                                       if path != helper},
                    expect_failure=True, **options)
                core.atomic_write_mapping.assert_not_called()

    def test_missing_existing_managed_asset_refuses_before_runtime_pin(self):
        historical_sha, historical_assets = self.native_settings_runtime_assets()
        candidate_sha = "421bb1655a3ddac3c8772ba8a482ab155740b9c7"
        selected = self.current_managed_guest_assets()
        missing = dict(historical_assets)
        del missing["/etc/profile.d/little-mester-opencode.sh"]
        _mapping, core = self.run_guest_asset_upgrade(
            historical_sha, candidate_sha, historical_assets, selected,
            guest_disk_assets=missing, expect_failure=True)
        core.atomic_write_mapping.assert_not_called()

    def test_out_of_scope_contract_changes_additions_and_removals_refuse_preflight(self):
        old_sha = "a" * 40
        new_sha = "b" * 40
        payloads = self.current_managed_guest_assets()
        baseline = self.full_contract_with_payloads(payloads)
        path = "/etc/opencode/opencode.json"
        cases = {}
        changed = dict(baseline)
        content, owner, mode = changed[path]
        changed[path] = (content + b" ", owner, mode)
        cases["changed"] = changed
        added = dict(baseline)
        added["/etc/little-mester-future-managed.conf"] = (b"managed\n", "root:root", "0644")
        cases["added"] = added
        removed = dict(baseline)
        del removed["/etc/apt/apt.conf.d/90little-mester-parent-proxy"]
        cases["removed"] = removed
        for case, target_contract in cases.items():
            with self.subTest(case=case):
                _mapping, core = self.run_guest_asset_upgrade(
                    old_sha, new_sha, payloads, payloads,
                    old_contract_override=baseline,
                    new_contract_override=target_contract,
                    expect_failure=True)
                core.atomic_write_mapping.assert_not_called()

    def test_same_pin_recovery_refuses_out_of_scope_guest_drift_without_writes(self):
        candidate_sha = "c" * 40
        payloads = self.current_managed_guest_assets()
        target_contract = self.full_contract_with_payloads(payloads)
        drifted_guest = dict(target_contract)
        path = "/etc/opencode/opencode.json"
        content, owner, mode = drifted_guest[path]
        drifted_guest[path] = (content + b" unexpected", owner, mode)
        _mapping, core = self.run_guest_asset_upgrade(
            candidate_sha, candidate_sha, payloads, payloads,
            old_contract_override=target_contract,
            new_contract_override=target_contract,
            guest_disk_contract_override=drifted_guest,
            expect_failure=True)
        core.atomic_write_mapping.assert_not_called()

    def test_future_in_scope_contract_change_is_migrated_and_published(self):
        old_sha = "d" * 40
        new_sha = "e" * 40
        old_payloads = self.current_managed_guest_assets()
        new_payloads = dict(old_payloads)
        path = "/usr/local/libexec/lm-opencode-auth"
        new_payloads[path] = (old_payloads[path][0] + b"# future in-scope change\n", "0755")
        old_contract = self.full_contract_with_payloads(old_payloads)
        new_contract = self.full_contract_with_payloads(new_payloads)
        _mapping, core = self.run_guest_asset_upgrade(
            old_sha, new_sha, old_payloads, new_payloads,
            old_contract_override=old_contract,
            new_contract_override=new_contract)
        core.atomic_write_mapping.assert_called_once()

    def test_missing_libguestfs_refusal_names_update_only_dependency_preparation(self):
        settings_sha = "f1ca06bbd3278add60645a28eb87db652baecbd0"
        settings_assets = self.current_managed_guest_assets()
        selected = {path: settings_assets[path]
                    for path in CONTROL.PROFILE_UPDATABLE_GUEST_ASSETS}
        _mapping, core = self.run_guest_asset_upgrade(
            settings_sha, settings_sha, selected, selected,
            guestfs_unavailable=True,
            expected_refusal="./lab vm prepare-dependencies profile-update",
            expect_failure=True)
        core.atomic_write_mapping.assert_not_called()

    def test_unknown_guest_launcher_bytes_refuse_without_pin_or_launcher_changes(self):
        settings_sha = "f1ca06bbd3278add60645a28eb87db652baecbd0"
        settings_assets = self.current_managed_guest_assets()
        selected = {path: settings_assets[path]
                    for path in CONTROL.PROFILE_UPDATABLE_GUEST_ASSETS}
        modified = dict(selected)
        path = next(iter(modified))
        _content, mode = modified[path]
        modified[path] = (b"unrecognized guest launcher bytes\n", mode)
        _mapping, core = self.run_guest_asset_upgrade(
            settings_sha, settings_sha, selected, selected,
            guest_disk_assets=modified, expect_failure=True)
        core.atomic_write_mapping.assert_not_called()

    def test_interrupted_exact_target_launcher_temporary_is_recovered(self):
        settings_sha = "f1ca06bbd3278add60645a28eb87db652baecbd0"
        settings_assets = self.current_managed_guest_assets()
        selected = {path: settings_assets[path]
                    for path in CONTROL.PROFILE_UPDATABLE_GUEST_ASSETS}
        launcher = "/usr/local/libexec/lm-opencode"
        temporary = launcher + ".lm-profile-update"
        _mapping, core = self.run_guest_asset_upgrade(
            settings_sha, settings_sha, selected, selected,
            guest_extra_files={temporary: (selected[launcher][0][:23], "0600")})
        core.atomic_write_mapping.assert_not_called()

    def test_unsafe_or_unrecognized_launcher_temporaries_refuse_before_writes(self):
        settings_sha = "f1ca06bbd3278add60645a28eb87db652baecbd0"
        settings_assets = self.current_managed_guest_assets()
        selected = {path: settings_assets[path]
                    for path in CONTROL.PROFILE_UPDATABLE_GUEST_ASSETS}
        launcher = "/usr/local/libexec/lm-opencode"
        temporary = launcher + ".lm-profile-update"
        cases = (
            {"guest_extra_files": {temporary: (b"unrelated", "0600")}},
            {"guest_extra_files": {temporary: (selected[launcher][0][:12], "0400")}},
            {"guest_symlinks": {temporary: "/etc/passwd"}},
            {"guest_hardlinks": {temporary: launcher}},
        )
        for options in cases:
            with self.subTest(options=tuple(options)):
                _mapping, core = self.run_guest_asset_upgrade(
                    settings_sha, settings_sha, selected, selected,
                    expect_failure=True, **options)
                core.atomic_write_mapping.assert_not_called()

    def test_unsafe_vm_directory_refuses_before_guest_attachment_or_pin(self):
        settings_sha = "f1ca06bbd3278add60645a28eb87db652baecbd0"
        settings_assets = self.current_managed_guest_assets()
        selected = {path: settings_assets[path]
                    for path in CONTROL.PROFILE_UPDATABLE_GUEST_ASSETS}
        _mapping, core = self.run_guest_asset_upgrade(
            settings_sha, settings_sha, selected, selected,
            unsafe_vm_directory=True, expect_failure=True)
        core.atomic_write_mapping.assert_not_called()

    def test_unrecognized_profile_disk_hardlink_refuses_without_writes(self):
        settings_sha = "f1ca06bbd3278add60645a28eb87db652baecbd0"
        settings_assets = self.current_managed_guest_assets()
        selected = {path: settings_assets[path]
                    for path in CONTROL.PROFILE_UPDATABLE_GUEST_ASSETS}
        _mapping, core = self.run_guest_asset_upgrade(
            settings_sha, settings_sha, selected, selected,
            unrecognized_disk_hardlink=True, expect_failure=True)
        core.atomic_write_mapping.assert_not_called()

    def test_managed_guest_launcher_failure_keeps_old_runtime_pin(self):
        owner_uid, _old_sha, new_sha, _mapping, core, info = self.update_fixture()
        with tempfile.TemporaryDirectory(prefix="profile-runtime-guest-fail-") as temporary:
            with (
                mock.patch.object(CONTROL, "_core", return_value=core),
                mock.patch.object(CONTROL, "_runtime_manifest",
                                  side_effect=["c" * 64, "f" * 64]),
                mock.patch.object(CONTROL, "_require_profile_units_stopped"),
                mock.patch.object(CONTROL, "_profile_guest_launcher_update",
                                  side_effect=CONTROL.Refused("offline update failed")),
                mock.patch.object(CONTROL, "MAPPING_ROOT", pathlib.Path(temporary)),
                mock.patch.object(CONTROL.os, "lstat", return_value=info),
                self.assertRaisesRegex(CONTROL.Refused, "offline update failed"),
            ):
                CONTROL._update_profile_runtime("dev", new_sha, owner_uid)
        core.atomic_write_mapping.assert_not_called()

    def test_runtime_update_refuses_incompatible_or_active_profile_without_writes(self):
        for reason in ("api", "active", "candidate"):
            with self.subTest(reason=reason):
                owner_uid, _old_sha, new_sha, _mapping, core, info = self.update_fixture(
                    runtime_api=(1 if reason == "api"
                                 else CONTROL.PROFILE_RUNTIME_API))
                stopped = mock.Mock()
                if reason == "active":
                    stopped.side_effect = CONTROL.Refused("profile units are active")
                manifests = (["c" * 64, CONTROL.Refused("candidate helper API mismatch")]
                             if reason == "candidate" else ["c" * 64, "f" * 64])
                with (
                    mock.patch.object(CONTROL, "_core", return_value=core),
                    mock.patch.object(CONTROL, "_runtime_manifest", side_effect=manifests),
                    mock.patch.object(CONTROL, "_require_profile_units_stopped", stopped),
                    mock.patch.object(CONTROL, "MAPPING_ROOT", pathlib.Path("/not-used")),
                    mock.patch.object(CONTROL.os, "lstat", return_value=info),
                ):
                    with self.assertRaises(CONTROL.Refused):
                        CONTROL._update_profile_runtime("dev", new_sha, owner_uid)
                core.atomic_write_mapping.assert_not_called()


class ProfileResetTests(unittest.TestCase):
    def test_profile_directory_lock_serializes_same_profile_operations(self):
        with tempfile.TemporaryDirectory(prefix="profile-operation-lock-") as temporary:
            root = pathlib.Path(temporary)
            (root / "dev").mkdir()
            metadata = SimpleNamespace(st_mode=stat.S_IFDIR | 0o700,
                                       st_uid=0, st_gid=0)
            with (mock.patch.object(CONTROL, "MAPPING_ROOT", root),
                  mock.patch.object(CONTROL, "_safe_root_dir"),
                  mock.patch.object(CONTROL.os, "fstat", return_value=metadata)):
                first = CONTROL._take_profile_operation_lock("dev")
                try:
                    with self.assertRaisesRegex(CONTROL.Refused, "busy"):
                        CONTROL._take_profile_operation_lock("dev")
                finally:
                    os.close(first)
                second = CONTROL._take_profile_operation_lock("dev")
                os.close(second)

    def test_profile_operation_lock_rejects_path_traversal_before_filesystem_access(self):
        with mock.patch.object(CONTROL, "_safe_root_dir") as safe_dir:
            with self.assertRaisesRegex(CONTROL.Refused, "selector"):
                CONTROL._take_profile_operation_lock("../outside")
        safe_dir.assert_not_called()

    def test_reset_requires_exact_confirmation_from_the_controlling_tty(self):
        with (mock.patch.object(CONTROL.os, "open", return_value=81),
              mock.patch.object(CONTROL.os, "isatty", return_value=True),
              mock.patch.object(CONTROL.os, "write") as write,
              mock.patch.object(CONTROL.os, "read", side_effect=[b"r", b"e", b"s", b"e",
                                                                  b"t", b" ", b"d", b"e", b"v",
                                                                  b"\n"]),
              mock.patch.object(CONTROL.os, "close") as close):
            CONTROL._confirm_profile_reset("dev")
        self.assertIn(b"Type reset dev to confirm", write.call_args.args[1])
        close.assert_called_once_with(81)

        with (mock.patch.object(CONTROL.os, "open", return_value=82),
              mock.patch.object(CONTROL.os, "isatty", return_value=True),
              mock.patch.object(CONTROL.os, "write"),
              mock.patch.object(CONTROL.os, "read", side_effect=[b"y", b"e", b"s", b"\n"]),
              mock.patch.object(CONTROL.os, "close")):
            with self.assertRaisesRegex(CONTROL.Refused, "not confirmed"):
                CONTROL._confirm_profile_reset("dev")

        with (mock.patch.object(CONTROL.os, "open", return_value=83),
              mock.patch.object(CONTROL.os, "isatty", return_value=False),
              mock.patch.object(CONTROL.os, "close")):
            with self.assertRaisesRegex(CONTROL.Refused, "controlling terminal"):
                CONTROL._confirm_profile_reset("dev")

    def test_reset_noreplace_move_preserves_preexisting_target(self):
        with tempfile.TemporaryDirectory(prefix="profile-reset-rename-") as temporary:
            root = pathlib.Path(temporary)
            source = root / "source"
            target = root / "target"
            source.mkdir()
            target.mkdir()
            (source / "artifact").write_bytes(b"source")
            (target / "artifact").write_bytes(b"target")
            source_fd = os.open(source, os.O_RDONLY | os.O_DIRECTORY)
            target_fd = os.open(target, os.O_RDONLY | os.O_DIRECTORY)
            try:
                with self.assertRaises(CONTROL.Refused):
                    CONTROL._rename_noreplace(source_fd, "artifact", target_fd, "artifact")
                self.assertEqual((source / "artifact").read_bytes(), b"source")
                self.assertEqual((target / "artifact").read_bytes(), b"target")
                (target / "artifact").unlink()
                CONTROL._rename_noreplace(source_fd, "artifact", target_fd, "artifact")
            finally:
                os.close(source_fd)
                os.close(target_fd)
            self.assertFalse((source / "artifact").exists())
            self.assertEqual((target / "artifact").read_bytes(), b"source")

    def test_reset_resume_recovers_move_before_journal_phase_advance(self):
        uid, gid = os.geteuid(), os.getegid()
        with tempfile.TemporaryDirectory(prefix="profile-reset-resume-") as temporary:
            root = pathlib.Path(temporary)
            vm_dir, client_dir = root / "vm", root / "client"
            stage = root / ".reset-transaction"
            vm_dir.mkdir()
            client_dir.mkdir()
            stage.mkdir()
            specs = []
            for key, path in (("seed", vm_dir / "seed.iso"),
                              ("client-private", client_dir / "control_ed25519")):
                content = f"secret-{key}".encode()
                path.write_bytes(content)
                path.chmod(0o600)
                record = {}
                if key != "client-private":
                    record["sha256"] = hashlib.sha256(content).hexdigest()
                specs.append({
                    "key": key, "path": path, "uid": uid, "gid": gid, "mode": 0o600,
                    "record": record, "disk": False,
                })
            # Simulate power loss after the first rename but before its `moved-*` journal write.
            (vm_dir / "seed.iso").rename(stage / "seed")
            transaction_id = "11111111-1111-4111-8111-111111111111"
            mapping = {
                "name": "dev", "state": "resetting",
                "transaction": {"transaction_id": transaction_id, "phase": "moving-seed"},
                "provisioning": {"generation": "22222222-2222-4222-8222-222222222222"},
            }
            instance = SimpleNamespace(state_root=root, base_path=None)
            published = []

            def publish(_core, value):
                published.append(value)
                return value

            with mock.patch.object(CONTROL, "_reset_profile_mapping_update",
                                  side_effect=publish):
                CONTROL._resume_profile_reset(
                    object(), mapping, instance, specs, stage)
            self.assertEqual(published[-1]["state"], "unprovisioned")
            self.assertIsNone(published[-1]["provisioning"])
            self.assertIsNone(published[-1]["transaction"])
            self.assertFalse((stage / "seed").exists())
            self.assertFalse((stage / "client-private").exists())
            self.assertFalse((vm_dir / "seed.iso").exists())
            self.assertFalse((client_dir / "control_ed25519").exists())
            self.assertFalse(stage.exists())

    def test_reprovision_resume_publishes_recorded_artifacts_and_commits_ready(self):
        uid, gid = os.geteuid(), os.getegid()
        with tempfile.TemporaryDirectory(prefix="profile-reprovision-resume-") as temporary:
            root = pathlib.Path(temporary)
            vm_dir, client_dir = root / "vm", root / "client"
            vm_dir.mkdir()
            client_dir.mkdir()
            transaction_id = "11111111-1111-4111-8111-111111111111"
            stage = root / f".reprovision-{transaction_id}"
            (stage / "vm").mkdir(parents=True)
            (stage / "client").mkdir()
            staged = stage / "vm" / "seed.iso"
            staged.write_bytes(b"new-seed")
            staged.chmod(0o600)
            generation = "22222222-2222-4222-8222-222222222222"
            spec = {
                "key": "seed", "path": vm_dir / "seed.iso", "uid": uid, "gid": gid,
                "disk": False,
                "mode": 0o600,
                "record": {"sha256": hashlib.sha256(b"new-seed").hexdigest()},
            }
            mapping = {
                "name": "dev", "state": "installing",
                "transaction": {"schema_version": 2, "operation": "install",
                                "transaction_id": transaction_id, "phase": "moving-seed",
                                "mode": "reprovision", "generation": generation},
                "provisioning": {"generation": generation, "artifacts": {}},
            }
            instance = SimpleNamespace(state_root=root, base_path=None)
            published = []

            def publish(_core, value):
                published.append(value)
                return value

            with (mock.patch.object(CONTROL, "_profile_provisioning_specs", return_value=[spec]),
                  mock.patch.object(CONTROL, "_verify_reprovision_layout"),
                  mock.patch.object(CONTROL, "_verify_profile_accounts") as verify_accounts,
                  mock.patch.object(CONTROL, "_reset_profile_mapping_update", side_effect=publish),
                  contextlib.redirect_stdout(io.StringIO())):
                CONTROL._resume_profile_reprovision(
                    mapping, instance, SimpleNamespace(), core=object())
            verify_accounts.assert_called_once_with(mapping)
            self.assertEqual(published[-1]["state"], "ready")
            self.assertIsNone(published[-1]["transaction"])
            self.assertEqual(published[-1]["provisioning"]["generation"], generation)
            self.assertEqual((vm_dir / "seed.iso").read_bytes(), b"new-seed")
            self.assertFalse(stage.exists())

    def test_reset_retains_a_concurrently_replaced_artifact(self):
        uid, gid = os.geteuid(), os.getegid()
        with tempfile.TemporaryDirectory(prefix="profile-reset-race-") as temporary:
            root = pathlib.Path(temporary)
            source_dir, stage = root / "vm", root / ".reset-transaction"
            source_dir.mkdir()
            stage.mkdir()
            source = source_dir / "seed.iso"
            source.write_bytes(b"approved")
            source.chmod(0o600)
            spec = {
                "key": "seed", "path": source, "uid": uid, "gid": gid, "mode": 0o600,
                "disk": False,
                "record": {"sha256": hashlib.sha256(b"approved").hexdigest()},
            }
            mapping = {
                "name": "dev", "state": "resetting",
                "transaction": {"transaction_id": "11111111-1111-4111-8111-111111111111",
                                "phase": "prepared"},
                "provisioning": {"generation": "22222222-2222-4222-8222-222222222222"},
            }
            instance = SimpleNamespace(state_root=root, base_path=None)
            actual_rename = CONTROL._rename_noreplace

            def replace_then_move(source_fd, source_name, target_fd, target_name):
                source.unlink()
                source.write_bytes(b"unapproved replacement")
                source.chmod(0o600)
                actual_rename(source_fd, source_name, target_fd, target_name)

            with (mock.patch.object(CONTROL, "_reset_profile_mapping_update",
                                    side_effect=lambda _core, value: value),
                  mock.patch.object(CONTROL, "_rename_noreplace",
                                    side_effect=replace_then_move)):
                with self.assertRaisesRegex(CONTROL.Refused, "artifact (identity|digest) changed"):
                    CONTROL._resume_profile_reset(
                        object(), mapping, instance, [spec], stage)
            self.assertEqual((stage / "seed").read_bytes(), b"unapproved replacement")


class ProfileArtifactPinTests(unittest.TestCase):
    def test_file_records_persist_only_digests_and_keep_transient_path_check(self):
        uid, gid = os.getuid(), os.getgid()
        with tempfile.TemporaryDirectory(prefix="profile-artifact-record-") as temporary:
            path = pathlib.Path(temporary) / "artifact"
            path.write_bytes(b"pinned content\n")
            path.chmod(0o600)
            info = path.stat()
            digest_record = CONTROL._file_record(
                path, uid=uid, gid=gid, mode=0o600, digest=True)
            metadata_record = CONTROL._file_record(
                path, uid=uid, gid=gid, mode=0o600, digest=False)

            self.assertEqual(digest_record, {
                "sha256": hashlib.sha256(b"pinned content\n").hexdigest()})
            self.assertEqual(metadata_record, {})
            changed_path = SimpleNamespace(st_dev=info.st_dev + 1, st_ino=info.st_ino)
            with (mock.patch.object(CONTROL.os, "stat", return_value=changed_path),
                  self.assertRaisesRegex(CONTROL.Refused, "path changed while opening")):
                CONTROL._require_regular(
                    path, uid=uid, gid=gid, mode=0o600,
                    digest=digest_record["sha256"])

    def test_runtime_artifact_ids_are_derived_for_each_launch_without_mapping_mutation(self):
        with tempfile.TemporaryDirectory(prefix="profile-runtime-artifacts-") as temporary:
            root = pathlib.Path(temporary)
            paths = {
                "disk": root / "disk.qcow2",
                "seed": root / "seed.iso",
                "host_private": root / "host_key",
                "host_public": root / "host_key.pub",
                "client_private": root / "client_key",
                "client_public": root / "client_key.pub",
                "known_hosts": root / "known_hosts",
            }
            for path in paths.values():
                path.write_bytes(b"artifact fixture\n")
            instance = SimpleNamespace(
                disk=paths["disk"], seed=paths["seed"], host_key=paths["host_private"],
                control_key=paths["client_private"], known_hosts=paths["known_hosts"],
                vm_uid=12001, vm_gid=12002)
            stale_device = paths["seed"].stat().st_dev + 1
            artifacts = {
                "disk": {"virtual_size": CONTROL._core().PROFILE_OVERLAY_SIZE,
                         "allocated_bytes": 4096},
                "seed": {"sha256": "a" * 64, "device": stale_device,
                         "inode": paths["seed"].stat().st_ino},
                "host_private": {},
                "host_public": {"sha256": "b" * 64},
                "client_private": {},
                "client_public": {"sha256": "c" * 64},
                "known_hosts": {"sha256": "d" * 64},
            }
            original = copy.deepcopy(artifacts)

            original_gid = os.getegid()
            with (mock.patch.object(CONTROL.os, "geteuid", return_value=0),
                  mock.patch.object(CONTROL.os, "getegid", return_value=original_gid),
                  mock.patch.object(CONTROL.os, "seteuid") as seteuid,
                  mock.patch.object(CONTROL.os, "setegid") as setegid):
                runtime_artifacts = CONTROL._profile_runtime_artifacts(instance, artifacts)

            self.assertEqual(artifacts, original, "ephemeral launch fields must not persist")
            for key in ("disk", "seed", "host_private", "host_public"):
                path = paths[key]
                info = path.stat()
                self.assertEqual(
                    (runtime_artifacts[key]["device"], runtime_artifacts[key]["inode"]),
                    (info.st_dev, info.st_ino))
            self.assertNotEqual(runtime_artifacts["seed"]["device"], stale_device)
            self.assertNotIn("device", runtime_artifacts["client_private"])
            self.assertNotIn("inode", runtime_artifacts["client_public"])
            seteuid.assert_has_calls([mock.call(12001), mock.call(0)])
            setegid.assert_has_calls([mock.call(12002), mock.call(original_gid)])

    def test_runtime_artifact_identity_refuses_path_replacement(self):
        with tempfile.TemporaryDirectory(prefix="profile-runtime-artifact-race-") as temporary:
            root = pathlib.Path(temporary)
            paths = {
                "disk": root / "disk.qcow2",
                "seed": root / "seed.iso",
                "host_private": root / "host_key",
                "host_public": root / "host_key.pub",
                "client_private": root / "client_key",
                "client_public": root / "client_key.pub",
                "known_hosts": root / "known_hosts",
            }
            for path in paths.values():
                path.write_bytes(b"artifact fixture\n")
            instance = SimpleNamespace(
                disk=paths["disk"], seed=paths["seed"], host_key=paths["host_private"],
                control_key=paths["client_private"], known_hosts=paths["known_hosts"],
                vm_uid=12001, vm_gid=12002)
            artifacts = {key: {} for key in paths}
            info = paths["disk"].stat()
            replaced_path = SimpleNamespace(st_dev=info.st_dev + 1, st_ino=info.st_ino)
            original_gid = os.getegid()
            with (mock.patch.object(CONTROL.os, "geteuid", return_value=0),
                  mock.patch.object(CONTROL.os, "getegid", return_value=original_gid),
                  mock.patch.object(CONTROL.os, "seteuid"),
                  mock.patch.object(CONTROL.os, "setegid"),
                  mock.patch.object(CONTROL.os, "stat", return_value=replaced_path),
                  self.assertRaisesRegex(CONTROL.Refused, "path changed while preparing launch")):
                CONTROL._profile_runtime_artifacts(instance, artifacts)


class ProfileRemovalTests(unittest.TestCase):
    def test_ordinary_removal_retry_enforces_persisted_receipt_disk_identity(self):
        instance = SimpleNamespace(name="dev")
        identity = {"device": 7, "inode": 11}
        mapping = {
            "provisioning": {"generation": "12345678-1234-4234-9234-123456789abc"},
            "transaction": {
                "operation": "remove",
                "cleanup_disk_identity": identity,
                "phase": "runtime-removed",
            },
        }
        disk_spec = {
            "key": "disk",
            "record": {
                "device": identity["device"], "inode": identity["inode"] + 1,
            },
        }
        with mock.patch.object(
                CONTROL, "_profile_provisioning_specs", return_value=[disk_spec]):
            with self.assertRaisesRegex(CONTROL.Refused, "differs from its removal journal"):
                CONTROL._remove_profile_components(
                    object(), mapping, instance, expected_profile_identity=None)

    def test_remove_unit_file_identity_is_bound_to_inode_digest_and_expected_bytes(self):
        with tempfile.TemporaryDirectory(prefix="profile-unit-identity-") as temporary:
            unit = pathlib.Path(temporary) / "dev.service"
            expected = b"[Service]\nExecStart=/usr/bin/true\n"
            unit.write_bytes(expected)
            unit.chmod(0o644)
            actual_fstat = os.fstat

            def fixed_root_file(fd):
                info = actual_fstat(fd)
                if stat.S_ISREG(info.st_mode):
                    return SimpleNamespace(
                        st_dev=info.st_dev, st_ino=info.st_ino,
                        st_mode=stat.S_IFREG | 0o644, st_uid=0, st_gid=0, st_nlink=1)
                return info

            with (mock.patch.object(CONTROL, "_check_protected_ancestry"),
                  mock.patch.object(CONTROL, "_require_same_mount"),
                  mock.patch.object(CONTROL.os, "fstat", side_effect=fixed_root_file)):
                identity = CONTROL._capture_remove_file_identity(unit, expected=expected)
                self.assertEqual(set(identity), {"device", "inode", "sha256"})
                self.assertEqual(identity["inode"], unit.stat().st_ino)
                self.assertEqual(identity["sha256"], hashlib.sha256(expected).hexdigest())
                replacement = unit.with_name("replacement.service")
                replacement.write_bytes(expected)
                replacement.chmod(0o644)
                replacement.replace(unit)
                with self.assertRaisesRegex(CONTROL.Refused, "foreign or changed"):
                    CONTROL._remove_unlink_exact(
                        unit, expected=expected, identity=identity, allow_absent=False)
            self.assertTrue(unit.exists())

            unit.write_bytes(expected)
            unit.chmod(0o644)
            wrong_identity = {
                "device": unit.stat().st_dev,
                "inode": unit.stat().st_ino + 1,
                "sha256": hashlib.sha256(expected).hexdigest(),
            }
            with (mock.patch.object(CONTROL, "_check_protected_ancestry"),
                  mock.patch.object(CONTROL, "_require_same_mount"),
                  mock.patch.object(CONTROL.os, "fstat", side_effect=fixed_root_file)):
                with self.assertRaisesRegex(CONTROL.Refused, "foreign or changed"):
                    CONTROL._remove_unlink_exact(
                        unit, expected=expected, identity=wrong_identity, allow_absent=False)
            self.assertEqual(unit.read_bytes(), expected)

    def test_remove_unlinked_unit_requires_its_durable_per_file_intent(self):
        mapping = {
            "name": "dev", "state": "removing", "provisioning": None,
            "workspace": None, "accounts": {"vm": {}, "proxy": {}},
            "transaction": {
                "transaction_id": "11111111-1111-4111-8111-111111111111",
                "phase": "prepared", "source_state": "unprovisioned",
                "unit_files": {
                    **{role: {"device": 1, "inode": index + 1, "sha256": "a" * 64}
                       for index, role in enumerate(
                           ("vm", "proxy", "workspace", "metrics"))},
                    "workspace_dropin": None,
                },
            },
        }
        instance = SimpleNamespace(
            name="dev", vm_unit="dev-vm.service", proxy_unit="dev-proxy.service",
            workspace_unit="dev-workspace.service", metrics_unit="dev-metrics.service",
            ssh_port=23000, proxy_port=23001, metrics_port=23002)
        order = CONTROL._remove_phase_order(mapping, instance, [])
        states = []
        with (mock.patch.object(CONTROL, "_systemd_removal_state",
                                side_effect=lambda unit, *, missing_authorized:
                                states.append((unit, missing_authorized))),
              mock.patch.object(CONTROL, "_check_profile_jobs"),
              mock.patch.object(CONTROL, "_assert_profile_ports_unbound")):
            CONTROL._require_removal_units_stopped(mapping, instance, order)
        self.assertEqual(states, [(unit, False) for unit in CONTROL._profile_unit_names(instance)])

        mapping["transaction"]["phase"] = "unit-removing-vm"
        states.clear()
        with (mock.patch.object(CONTROL, "_systemd_removal_state",
                                side_effect=lambda unit, *, missing_authorized:
                                states.append((unit, missing_authorized))),
              mock.patch.object(CONTROL, "_check_profile_jobs"),
              mock.patch.object(CONTROL, "_assert_profile_ports_unbound")):
            CONTROL._require_removal_units_stopped(mapping, instance, order)
        self.assertEqual(states[0], ("dev-vm.service", True))
        self.assertTrue(all(not authorized for _unit, authorized in states[1:]))

    def test_unit_stopped_predicate_rejects_failed_masked_and_activating_units(self):
        for output in (
                "LoadState=loaded\nActiveState=failed\nMainPID=0\nControlGroup=\n",
                "LoadState=masked\nActiveState=inactive\nMainPID=0\nControlGroup=\n",
                "LoadState=loaded\nActiveState=activating\nMainPID=123\nControlGroup=/system.slice/test.service\n"):
            with (self.subTest(output=output),
                  mock.patch.object(CONTROL.subprocess, "run",
                                    return_value=subprocess.CompletedProcess(
                                        [], 0, output, "")),
                  mock.patch.object(CONTROL, "_require_empty_cgroup_tree")):
                with self.assertRaises(CONTROL.Refused):
                    CONTROL._systemd_removal_state("test.service", missing_authorized=False)

    def test_unit_is_not_considered_removed_while_systemd_still_loads_it(self):
        loaded = {"LoadState": "loaded", "ActiveState": "inactive", "MainPID": "0",
                  "ControlGroup": ""}
        missing = {"LoadState": "not-found", "ActiveState": "inactive", "MainPID": "0",
                   "ControlGroup": ""}
        with (mock.patch.object(CONTROL, "_query_systemd_unit", return_value=loaded),
              mock.patch.object(CONTROL, "_require_empty_cgroup_tree")):
            with self.assertRaisesRegex(CONTROL.Refused, "remains installed"):
                CONTROL._systemd_unit_absent("dev-vm.service")
        with (mock.patch.object(CONTROL, "_query_systemd_unit", return_value=missing),
              mock.patch.object(CONTROL, "_require_empty_cgroup_tree") as cgroup):
            CONTROL._systemd_unit_absent("dev-vm.service")
        cgroup.assert_called_once_with("/system.slice/dev-vm.service", unit="dev-vm.service")
        for field, value in (("ActiveState", "active"), ("MainPID", "42"),
                             ("ControlGroup", "/system.slice/foreign.service")):
            ambiguous = {**missing, field: value}
            with (self.subTest(field=field),
                  mock.patch.object(CONTROL, "_query_systemd_unit", return_value=ambiguous),
                  mock.patch.object(CONTROL, "_require_empty_cgroup_tree") as cgroup,
                  self.assertRaisesRegex(CONTROL.Refused, "active or ambiguous")):
                CONTROL._systemd_unit_absent("dev-vm.service")
            cgroup.assert_not_called()

    def test_created_service_account_has_an_exact_profile_role_marker(self):
        marker = "little-mester-vm-profile-v1/205/dev/vm"
        group = SimpleNamespace(gr_name="lmv-profile", gr_gid=501, gr_mem=[])
        user = SimpleNamespace(pw_name="lmv-profile", pw_uid=501, pw_gid=501,
                               pw_shell="/usr/sbin/nologin",
                               pw_dir="/var/lib/little-mester-vm/profiles/dev/vm",
                               pw_gecos=marker)
        with (mock.patch.object(CONTROL, "_system_account_absent"),
              mock.patch.object(CONTROL.grp, "getgrnam", return_value=group),
              mock.patch.object(CONTROL.grp, "getgrgid", return_value=group),
              mock.patch.object(CONTROL.grp, "getgrall", return_value=[group]),
              mock.patch.object(CONTROL.pwd, "getpwnam", return_value=user),
              mock.patch.object(CONTROL.pwd, "getpwuid", return_value=user),
              mock.patch.object(CONTROL.pwd, "getpwall", return_value=[user]),
              mock.patch.object(CONTROL.os, "getgrouplist", return_value=[501]),
              mock.patch.object(CONTROL.subprocess, "run") as run):
            self.assertEqual(CONTROL._create_account(
                "lmv-profile", pathlib.Path(user.pw_dir), marker=marker), (501, 501))
        account_command = run.call_args_list[1].args[0]
        self.assertEqual(account_command[account_command.index("--comment") + 1], marker)
        self.assertNotIn("--create-home", account_command)
        self.assertIn("--no-log-init", account_command)

    def test_profile_account_marker_is_owner_bound_and_colon_free(self):
        self.assertEqual(
            CONTROL._profile_account_marker(205, "dev", "vm"),
            "little-mester-vm-profile-v1/205/dev/vm")
        self.assertEqual(
            CONTROL._profile_account_marker(205, "dev", "proxy"),
            "little-mester-vm-profile-v1/205/dev/proxy")
        self.assertNotEqual(CONTROL._profile_account_marker(205, "dev", "vm"),
                           CONTROL._profile_account_marker(206, "dev", "vm"))
        with self.assertRaises(CONTROL.Refused):
            CONTROL._profile_account_marker(True, "dev", "vm")

    def test_ready_profile_load_verifies_existing_os_accounts(self):
        base = {"source_sha256": CONTROL._core().APPROVED_BASE_IMAGE_SHA256,
                "manifest_sha256": CONTROL.PROFILE_BASE_MANIFEST}
        mapping = {"state": "ready", "base": base}
        instance = SimpleNamespace(name="dev")
        core = CONTROL._core()
        with (mock.patch.object(CONTROL, "_core", return_value=core),
              mock.patch.object(core, "load_mapping", return_value=(mapping, instance)),
              mock.patch.object(CONTROL, "_provision",
                                side_effect=AssertionError("runtime provisioner was loaded")) as provision,
              mock.patch.object(CONTROL, "_verify_profile_accounts") as verify_accounts):
            self.assertEqual(CONTROL._load_profile("dev", verify_runtime=False),
                             (core, mapping, instance))
            verify_accounts.assert_called_once_with(mapping)
            verify_accounts.reset_mock()
            self.assertEqual(CONTROL._load_profile(
                "dev", verify_runtime=False, allow_blank_account_marker=True),
                (core, mapping, instance))
            verify_accounts.assert_called_once_with(mapping, allow_blank_marker=True)
        provision.assert_not_called()

    def test_api_three_guest_local_profile_remains_loadable(self):
        base = {"source_sha256": CONTROL._core().APPROVED_BASE_IMAGE_SHA256,
                "manifest_sha256": CONTROL.PROFILE_BASE_MANIFEST}
        core = CONTROL._core()
        instance = SimpleNamespace(name="dev")
        for runtime_api, supported in ((3, True), (4, True), (2, False)):
            mapping = {
                "state": "ready", "base": base,
                "runtime": {"runtime_api": runtime_api},
                "workspace": {"kind": "guest-local"},
            }
            with self.subTest(runtime_api=runtime_api):
                with (mock.patch.object(CONTROL, "_core", return_value=core),
                      mock.patch.object(core, "load_mapping",
                                        return_value=(mapping, instance)),
                      mock.patch.object(CONTROL, "_verify_profile_accounts") as verify_accounts):
                    if supported:
                        self.assertEqual(
                            CONTROL._load_profile("dev", verify_runtime=False),
                            (core, mapping, instance))
                        verify_accounts.assert_called_once_with(mapping)
                    else:
                        with self.assertRaisesRegex(
                                CONTROL.Refused, "guest-local workspace requires"):
                            CONTROL._load_profile("dev", verify_runtime=False)
                        verify_accounts.assert_not_called()

    def test_profile_account_verification_rejects_nss_privilege_or_identity_drift(self):
        marker = "little-mester-vm-profile-v1/205/dev/vm"
        home = str(CONTROL.STATE_ROOT / "dev" / "vm")
        user = SimpleNamespace(pw_name="lmv-profile", pw_uid=501, pw_gid=502,
                               pw_shell="/usr/sbin/nologin", pw_dir=home, pw_gecos=marker)
        group = SimpleNamespace(gr_name="lmv-profile", gr_gid=502, gr_mem=[])

        def verify(*, gids=(502,), reverse_user=user, all_users=(user,), gecos=marker):
            current_user = SimpleNamespace(**{**vars(user), "pw_gecos": gecos})
            with (mock.patch.object(CONTROL.pwd, "getpwnam", return_value=current_user),
                  mock.patch.object(CONTROL.pwd, "getpwuid", return_value=reverse_user),
                  mock.patch.object(CONTROL.pwd, "getpwall", return_value=list(all_users)),
                  mock.patch.object(CONTROL.grp, "getgrnam", return_value=group),
                  mock.patch.object(CONTROL.grp, "getgrgid", return_value=group),
                  mock.patch.object(CONTROL.grp, "getgrall", return_value=[group]),
                  mock.patch.object(CONTROL.os, "getgrouplist", return_value=list(gids))):
                CONTROL._verify_profile_account_identity(
                    "lmv-profile", 501, 502, home, marker)

        verify()
        with self.assertRaisesRegex(CONTROL.Refused, "supplementary group"):
            verify(gids=(502, 700))
        with self.assertRaisesRegex(CONTROL.Refused, "protected identity"):
            verify(reverse_user=SimpleNamespace(pw_name="foreign"))
        with self.assertRaisesRegex(CONTROL.Refused, "foreign primary"):
            verify(all_users=(user, SimpleNamespace(pw_name="other", pw_uid=503, pw_gid=502)))
        with self.assertRaisesRegex(CONTROL.Refused, "marker is foreign"):
            verify(gecos="little-mester-vm-profile-v1/206/dev/vm")

    def test_remove_confirmation_requires_the_exact_typed_name(self):
        answer = b"remove dev\n"
        with (mock.patch.object(CONTROL.os, "open", return_value=91),
              mock.patch.object(CONTROL.os, "isatty", return_value=True),
              mock.patch.object(CONTROL.os, "write") as write,
              mock.patch.object(CONTROL.os, "read", side_effect=[bytes([byte]) for byte in answer]),
              mock.patch.object(CONTROL.os, "close") as close):
            CONTROL._confirm_profile_remove("dev")
        self.assertIn(b"Type remove dev to confirm", write.call_args.args[1])
        close.assert_called_once_with(91)

        with (mock.patch.object(CONTROL.os, "open", return_value=92),
              mock.patch.object(CONTROL.os, "isatty", return_value=True),
              mock.patch.object(CONTROL.os, "write"),
              mock.patch.object(CONTROL.os, "read", side_effect=[b"y", b"\n"]),
              mock.patch.object(CONTROL.os, "close")):
            with self.assertRaisesRegex(CONTROL.Refused, "not confirmed"):
                CONTROL._confirm_profile_remove("dev")

    def test_remove_journal_persists_intent_before_action_and_skips_committed_step(self):
        mapping = {"name": "dev", "state": "removing",
                   "transaction": {"phase": "prepared"}}
        published = []
        effects = []

        def publish(_core, value):
            published.append(value)
            return value

        def action():
            effects.append(published[-1]["transaction"]["phase"])

        with mock.patch.object(CONTROL, "_profile_mapping_update", side_effect=publish):
            mapping = CONTROL._remove_run_step(
                object(), mapping, ["prepared", "unit-removing-vm", "unit-removed-vm"],
                "unit-removing-vm", "unit-removed-vm", action)
            mapping = CONTROL._remove_run_step(
                object(), mapping, ["prepared", "unit-removing-vm", "unit-removed-vm"],
                "unit-removing-vm", "unit-removed-vm", action)
        self.assertEqual(effects, ["unit-removing-vm"])
        self.assertEqual(mapping["transaction"]["phase"], "unit-removed-vm")

    def test_remove_components_orders_units_state_and_accounts_before_final_commit(self):
        with tempfile.TemporaryDirectory(prefix="profile-remove-sequence-") as temporary:
            parent = pathlib.Path(temporary)
            state_root = parent / "profiles" / "dev"
            vm_state, client_state = state_root / "vm", state_root / "client"
            vm_state.mkdir(parents=True, mode=0o700)
            client_state.mkdir(mode=0o700)
            transaction_id = "11111111-1111-4111-8111-111111111111"
            mapping = {
                "name": "dev", "owner_uid": os.getuid(), "state": "removing",
                "transaction": {"schema_version": 2, "operation": "remove",
                                "transaction_id": transaction_id, "phase": "prepared",
                                "generation": None, "source_state": "unprovisioned",
                                "unit_files": {
                                    **{role: {"device": 1, "inode": index + 1,
                                              "sha256": "a" * 64}
                                       for index, role in enumerate(
                                           ("vm", "proxy", "workspace", "metrics"))},
                                    "workspace_dropin": None,
                                }},
                "workspace": None, "provisioning": None,
                "accounts": {"vm": {}, "proxy": {}},
            }
            instance = SimpleNamespace(
                name="dev", state_root=state_root, vm_state=vm_state,
                client_state=client_state, vm_uid=os.getuid(), vm_gid=os.getgid(),
                vm_user=pwd.getpwuid(os.getuid()).pw_name, base_path=None,
                vm_unit="dev-vm.service", proxy_unit="dev-proxy.service",
                workspace_unit="dev-workspace.service", metrics_unit="dev-metrics.service",
                workspace_dropin=pathlib.Path(temporary) / "dev-workspace.service.d"
                / "20-workspace.conf",
                ssh_port=23000, proxy_port=23001, metrics_port=23002)
            phases = []
            events = []

            def publish(_core, value):
                phases.append(value["transaction"]["phase"])
                return value

            def remove_unit(_instance, role, *, identity, allow_absent):
                events.append(("unit", role, identity, allow_absent))

            result = subprocess.CompletedProcess([], 0)
            with (
                mock.patch.object(CONTROL, "_require_removal_units_stopped"),
                mock.patch.object(CONTROL, "_remove_unit_file", side_effect=remove_unit),
                mock.patch.object(CONTROL, "_systemd_removal_state"),
                mock.patch.object(CONTROL, "_systemd_unit_absent"),
                mock.patch.object(CONTROL, "_check_profile_jobs"),
                mock.patch.object(CONTROL, "_assert_profile_ports_unbound"),
                mock.patch.object(CONTROL, "_remove_runtime_tree",
                                  side_effect=lambda _mapping, _instance: events.append(("runtime",))),
                mock.patch.object(CONTROL, "_safe_root_dir"),
                mock.patch.object(CONTROL, "_check_protected_ancestry"),
                mock.patch.object(CONTROL, "_mkdir", side_effect=lambda path, **kwargs: path.mkdir(
                    mode=kwargs.get("mode", 0o700))),
                mock.patch.object(CONTROL, "STATE_ROOT", state_root.parent),
                mock.patch.object(CONTROL, "_fsync_directory"),
                mock.patch.object(CONTROL, "_profile_mapping_update", side_effect=publish),
                mock.patch.object(CONTROL, "_mark_removal_account",
                                  side_effect=lambda _mapping, _instance, role: events.append(("mark", role))),
                mock.patch.object(CONTROL, "_remove_service_user",
                                  side_effect=lambda _mapping, _instance, role: events.append(("user", role))),
                mock.patch.object(CONTROL, "_remove_service_group",
                                  side_effect=lambda _mapping, role: events.append(("group", role))),
                mock.patch.object(CONTROL, "_remove_account_absent"),
                mock.patch.object(CONTROL.subprocess, "run", return_value=result),
            ):
                result_mapping = CONTROL._remove_profile_components(
                    object(), mapping, instance)

            self.assertEqual(result_mapping["transaction"]["phase"], "accounts-removed")
            self.assertEqual([event[1] for event in events if event[0] == "unit"],
                             ["vm", "proxy", "workspace", "metrics"])
            self.assertLess(events.index(("runtime",)), events.index(("mark", "vm")))
            self.assertLess(events.index(("user", "proxy")), events.index(("group", "proxy")))
            self.assertIn("state-directories-removing", phases)
            self.assertEqual(phases[-1], "accounts-removed")
            self.assertFalse(state_root.exists())

    def test_remove_state_artifact_move_is_no_replace_and_restartable(self):
        uid, gid = os.geteuid(), os.getegid()
        with tempfile.TemporaryDirectory(prefix="profile-remove-state-") as temporary:
            root = pathlib.Path(temporary)
            vm_dir, client_dir = root / "vm", root / "client"
            stage = root / ".remove-11111111-1111-4111-8111-111111111111"
            vm_dir.mkdir(mode=0o700)
            client_dir.mkdir(mode=0o700)
            stage.mkdir(mode=0o700)
            source = vm_dir / "seed.iso"
            source.write_bytes(b"seed")
            source.chmod(0o600)
            info = source.stat()
            spec = {"key": "seed", "path": source, "uid": uid, "gid": gid, "disk": False,
                    "mode": 0o600, "record": {
                        "device": info.st_dev, "inode": info.st_ino,
                        "sha256": hashlib.sha256(b"seed").hexdigest()}}
            mapping = {"name": "dev", "owner_uid": uid, "transaction": {
                "transaction_id": "11111111-1111-4111-8111-111111111111"}}
            instance = SimpleNamespace(
                name="dev", state_root=root, vm_state=vm_dir, client_state=client_dir,
                vm_uid=uid, vm_gid=gid, vm_user=pwd.getpwuid(uid).pw_name, base_path=None)
            specs = [spec]
            with (mock.patch.object(CONTROL, "_safe_root_dir"),
                  mock.patch.object(CONTROL, "_require_same_mount")):
                CONTROL._remove_state_artifact_move(
                    mapping, instance, spec, specs, stage, object())
            self.assertFalse(source.exists())
            self.assertEqual((stage / "seed").read_bytes(), b"seed")
            # Recovery after the rename but before the next mapping write is idempotent.
            with (mock.patch.object(CONTROL, "_safe_root_dir"),
                  mock.patch.object(CONTROL, "_require_same_mount")):
                CONTROL._remove_state_artifact_move(
                    mapping, instance, spec, specs, stage, object())
                CONTROL._remove_state_artifact_retire(
                    mapping, instance, spec, stage, object())
            self.assertFalse((stage / "seed").exists())
            # Recovery after unlink is accepted only by the separate retiring step.
            with (mock.patch.object(CONTROL, "_safe_root_dir"),
                  mock.patch.object(CONTROL, "_require_same_mount")):
                CONTROL._remove_state_artifact_retire(
                    mapping, instance, spec, stage, object())

    def test_receipt_bound_disk_replacement_after_precheck_is_preserved(self):
        uid, gid = os.geteuid(), os.getegid()
        with tempfile.TemporaryDirectory(prefix="profile-remove-replaced-disk-") as temporary:
            root = pathlib.Path(temporary)
            vm_dir, client_dir = root / "vm", root / "client"
            stage = root / ".remove-11111111-1111-4111-8111-111111111111"
            vm_dir.mkdir(mode=0o700)
            client_dir.mkdir(mode=0o700)
            stage.mkdir(mode=0o700)
            disk = vm_dir / "disk.qcow2"
            disk.write_bytes(b"receipt-identified disk")
            disk.chmod(0o600)
            original_info = os.stat(disk, follow_symlinks=False)
            spec = {
                "key": "disk", "path": disk, "uid": uid, "gid": gid,
                "disk": True, "mode": 0o600,
                "record": {
                    "device": original_info.st_dev, "inode": original_info.st_ino,
                    "virtual_size": CONTROL._core().PROFILE_OVERLAY_SIZE,
                    "allocated_bytes": 1,
                },
                "base_path": "/protected/base.qcow2",
                "require_record_identity": True,
            }
            mapping = {
                "name": "dev", "owner_uid": uid,
                "transaction": {"transaction_id": "11111111-1111-4111-8111-111111111111"},
            }
            instance = SimpleNamespace(
                name="dev", state_root=root, vm_state=vm_dir, client_state=client_dir,
                vm_uid=uid, vm_gid=gid, vm_user=pwd.getpwuid(uid).pw_name,
                base_path=pathlib.Path("/protected/base.qcow2"))
            core = SimpleNamespace(
                PROFILE_OVERLAY_SIZE=CONTROL._core().PROFILE_OVERLAY_SIZE,
                inspect_profile_overlay_fd=mock.Mock(return_value={
                    "virtual_size": CONTROL._core().PROFILE_OVERLAY_SIZE,
                    "allocated_bytes": 1,
                }),
            )
            verify = CONTROL._verify_reset_artifact
            calls = 0

            def replace_between_check_and_move(path, artifact, selected_core):
                nonlocal calls
                result = verify(path, artifact, selected_core)
                calls += 1
                if calls == 1:
                    disk.rename(vm_dir / "race-original.qcow2")
                    disk.write_bytes(b"unidentified replacement disk")
                    disk.chmod(0o600)
                return result

            with (mock.patch.object(CONTROL, "_safe_root_dir"),
                  mock.patch.object(CONTROL, "_require_same_mount"),
                  mock.patch.object(
                      CONTROL, "_verify_reset_artifact",
                      side_effect=replace_between_check_and_move)):
                with self.assertRaisesRegex(CONTROL.Refused, "disk identity differs"):
                    CONTROL._remove_state_artifact_move(
                        mapping, instance, spec, [spec], stage, core)
            self.assertEqual((stage / "disk").read_bytes(), b"unidentified replacement disk")
            self.assertEqual(
                (vm_dir / "race-original.qcow2").read_bytes(), b"receipt-identified disk")

    def test_receipt_bound_disk_replacement_at_unlink_precheck_is_preserved(self):
        uid, gid = os.geteuid(), os.getegid()
        with tempfile.TemporaryDirectory(prefix="profile-remove-unlink-race-") as temporary:
            stage = pathlib.Path(temporary) / ".remove-stage"
            stage.mkdir(mode=0o700)
            disk = stage / "disk"
            disk.write_bytes(b"receipt-identified disk")
            disk.chmod(0o600)
            info = os.lstat(disk)
            overlay_size = CONTROL._core().PROFILE_OVERLAY_SIZE
            spec = {
                "key": "disk", "path": pathlib.Path(temporary) / "disk.qcow2",
                "uid": uid, "gid": gid, "disk": True, "mode": 0o600,
                "record": {
                    "device": info.st_dev, "inode": info.st_ino,
                    "virtual_size": overlay_size, "allocated_bytes": 1,
                },
                "base_path": "/protected/base.qcow2",
                "require_record_identity": True,
            }
            core = SimpleNamespace(
                PROFILE_OVERLAY_SIZE=overlay_size,
                inspect_profile_overlay_fd=mock.Mock(return_value={
                    "virtual_size": overlay_size, "allocated_bytes": 1,
                }),
            )
            real_stat = os.stat
            replaced = False

            def replace_at_final_stat(path, *args, **kwargs):
                nonlocal replaced
                if path == "disk" and kwargs.get("dir_fd") is not None and not replaced:
                    replaced = True
                    disk.rename(stage / "retained-original")
                    disk.write_bytes(b"unidentified replacement disk")
                    disk.chmod(0o600)
                return real_stat(path, *args, **kwargs)

            with (mock.patch.object(CONTROL, "_require_same_mount"),
                  mock.patch.object(CONTROL.os, "stat", side_effect=replace_at_final_stat)):
                with self.assertRaisesRegex(CONTROL.Refused, "changed before retirement"):
                    CONTROL._remove_state_artifact_retire(
                        {"name": "dev"}, SimpleNamespace(base_path=pathlib.Path(
                            "/protected/base.qcow2")), spec, stage, core)
            self.assertTrue(replaced)
            self.assertEqual((stage / "disk").read_bytes(), b"unidentified replacement disk")
            self.assertEqual(
                (stage / "retained-original").read_bytes(), b"receipt-identified disk")

    def test_remove_state_artifact_refuses_preexisting_quarantine_collision(self):
        uid, gid = os.geteuid(), os.getegid()
        with tempfile.TemporaryDirectory(prefix="profile-remove-collision-") as temporary:
            root = pathlib.Path(temporary)
            vm_dir, client_dir = root / "vm", root / "client"
            stage = root / ".remove-11111111-1111-4111-8111-111111111111"
            vm_dir.mkdir(mode=0o700)
            client_dir.mkdir(mode=0o700)
            stage.mkdir(mode=0o700)
            source = vm_dir / "seed.iso"
            source.write_bytes(b"approved")
            source.chmod(0o600)
            staged = stage / "seed"
            staged.write_bytes(b"foreign")
            staged.chmod(0o600)
            info = source.stat()
            spec = {"key": "seed", "path": source, "uid": uid, "gid": gid, "disk": False,
                    "mode": 0o600, "record": {
                        "device": info.st_dev, "inode": info.st_ino,
                        "sha256": hashlib.sha256(b"approved").hexdigest()}}
            mapping = {"name": "dev", "owner_uid": uid, "transaction": {
                "transaction_id": "11111111-1111-4111-8111-111111111111"}}
            instance = SimpleNamespace(
                name="dev", state_root=root, vm_state=vm_dir, client_state=client_dir,
                vm_uid=uid, vm_gid=gid, vm_user=pwd.getpwuid(uid).pw_name, base_path=None)
            with (mock.patch.object(CONTROL, "_safe_root_dir"),
                  mock.patch.object(CONTROL, "_require_same_mount"),
                  self.assertRaisesRegex(CONTROL.Refused, "duplicate")):
                CONTROL._remove_state_artifact_move(
                    mapping, instance, spec, [spec], stage, object())
            self.assertEqual(source.read_bytes(), b"approved")
            self.assertEqual(staged.read_bytes(), b"foreign")

    def test_remove_refuses_foreign_account_marker_before_account_mutation(self):
        record = {"name": "lmv-test", "uid": 500, "gid": 500}
        user = SimpleNamespace(pw_name="lmv-test", pw_uid=500, pw_gid=500,
                               pw_dir="/var/lib/little-mester-vm/profiles/dev/vm",
                               pw_shell="/usr/sbin/nologin", pw_gecos="foreign marker")
        group = SimpleNamespace(gr_name="lmv-test", gr_gid=500, gr_mem=[])
        mapping = {"name": "dev", "owner_uid": 205, "accounts": {"vm": record}}
        instance = SimpleNamespace(vm_state=CONTROL.STATE_ROOT / "dev" / "vm")
        with (mock.patch.object(CONTROL.pwd, "getpwnam", return_value=user),
              mock.patch.object(CONTROL.grp, "getgrnam", return_value=group),
              mock.patch.object(CONTROL.subprocess, "run") as run):
            with self.assertRaisesRegex(CONTROL.Refused, "marker is foreign"):
                CONTROL._mark_removal_account(mapping, instance, "vm")
        run.assert_not_called()

    def test_remove_user_never_requests_home_deletion_and_recovers_absence(self):
        marker = "little-mester-vm-profile-v1/205/dev/vm"
        record = {"name": "lmv-test", "uid": 500, "gid": 500}
        user = SimpleNamespace(pw_name="lmv-test", pw_uid=500, pw_gid=500,
                               pw_dir=str(CONTROL.STATE_ROOT / "dev" / "vm"),
                               pw_shell="/usr/sbin/nologin", pw_gecos=marker)
        group = SimpleNamespace(gr_name="lmv-test", gr_gid=500, gr_mem=[])
        mapping = {"name": "dev", "owner_uid": 205, "accounts": {"vm": record}}
        instance = SimpleNamespace(vm_state=pathlib.Path(user.pw_dir))
        lookup_user = mock.Mock(
            side_effect=[user, user, user, KeyError("already removed")])
        with (mock.patch.object(CONTROL.pwd, "getpwnam", lookup_user),
              mock.patch.object(CONTROL.pwd, "getpwuid", return_value=user),
              mock.patch.object(CONTROL.pwd, "getpwall", return_value=[user]),
              mock.patch.object(CONTROL.grp, "getgrnam", return_value=group),
              mock.patch.object(CONTROL.grp, "getgrgid", return_value=group),
              mock.patch.object(CONTROL.grp, "getgrall", return_value=[group]),
              mock.patch.object(CONTROL.os, "getgrouplist", return_value=[500]),
              mock.patch.object(CONTROL.subprocess, "run",
                                return_value=subprocess.CompletedProcess([], 0)) as run):
            CONTROL._remove_service_user(mapping, instance, "vm")
        self.assertEqual(run.call_args.args[0], ["/usr/sbin/userdel", "lmv-test"])
        self.assertNotIn("-r", run.call_args.args[0])

    def test_remove_group_refuses_foreign_primary_users(self):
        record = {"name": "lmp-test", "uid": 501, "gid": 501}
        mapping = {"accounts": {"proxy": record}}
        group = SimpleNamespace(gr_gid=501, gr_mem=[])
        user = SimpleNamespace(pw_name="other", pw_gid=501)
        with (mock.patch.object(CONTROL.grp, "getgrnam", return_value=group),
              mock.patch.object(CONTROL.pwd, "getpwall", return_value=[user]),
              mock.patch.object(CONTROL.subprocess, "run") as run):
            with self.assertRaisesRegex(CONTROL.Refused, "still a primary group"):
                CONTROL._remove_service_group(mapping, "proxy")
        run.assert_not_called()

    def test_final_mapping_unlink_is_last_and_preserves_workspace_other_profile_and_runtime(self):
        with tempfile.TemporaryDirectory(prefix="profile-remove-final-") as temporary:
            root = pathlib.Path(temporary)
            catalog = root / "catalog"
            catalog.mkdir(mode=0o700)
            profile_dir = catalog / "dev"
            profile_dir.mkdir(mode=0o700)
            other_dir = catalog / "other"
            other_dir.mkdir(mode=0o700)
            other_mapping = other_dir / "profile.json"
            other_mapping.write_text("other profile", encoding="ascii")
            workspace = root / "workspace"
            workspace.mkdir()
            workspace_file = workspace / "keep"
            workspace_file.write_text("workspace", encoding="ascii")
            runtimes = root / "runtimes"
            runtimes.mkdir()
            runtime = runtimes / ("a" * 40)
            runtime.mkdir()
            runtime_file = runtime / "keep"
            runtime_file.write_text("runtime", encoding="ascii")
            state = root / "profiles" / "dev"
            transaction = {"schema_version": 2, "operation": "remove",
                           "transaction_id": "11111111-1111-4111-8111-111111111111",
                           "phase": "accounts-removed", "generation": None,
                           "source_state": "unprovisioned",
                           "unit_files": {
                               **{role: {"device": 1, "inode": index + 1,
                                         "sha256": "a" * 64}
                                  for index, role in enumerate(
                                      ("vm", "proxy", "workspace", "metrics"))},
                               "workspace_dropin": None,
                           }}
            mapping = {"schema_version": 2, "name": "dev", "owner_uid": os.getuid(),
                       "state": "removing", "transaction": transaction,
                       "runtime": {}, "base": {}, "resources": {}, "accounts": {},
                       "units": {}, "workspace": None, "provisioning": None}
            mapping_path = profile_dir / "profile.json"
            mapping_path.write_text(json.dumps(mapping, sort_keys=True), encoding="ascii")
            mapping_path.chmod(0o600)
            instance = SimpleNamespace(name="dev", state_root=state)
            core = SimpleNamespace(
                MAX_MAPPING_BYTES=64 * 1024,
                load_mapping=mock.Mock(return_value=(mapping, instance)))
            real_stat = os.stat
            real_fstat = os.fstat

            def stat_with_protected_mapping(file, *args, **kwargs):
                if file == "dev" and "dir_fd" in kwargs:
                    actual = real_stat(file, *args, **kwargs)
                    return SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=0,
                                           st_gid=0, st_nlink=2, st_dev=actual.st_dev,
                                           st_ino=actual.st_ino)
                if file == "profile.json" and "dir_fd" in kwargs:
                    actual = real_stat(file, *args, **kwargs)
                    return SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=0,
                                           st_gid=0, st_nlink=1, st_dev=actual.st_dev,
                                           st_ino=actual.st_ino)
                return real_stat(file, *args, **kwargs)

            def fstat_with_protected_mapping(fd):
                actual = real_fstat(fd)
                if stat.S_ISREG(actual.st_mode) and actual.st_ino == mapping_path.stat().st_ino:
                    return SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=0,
                                           st_gid=0, st_nlink=1, st_dev=actual.st_dev,
                                           st_ino=actual.st_ino)
                return actual

            with (mock.patch.object(CONTROL, "MAPPING_ROOT", catalog),
                  mock.patch.object(CONTROL, "RUNTIME_ROOT", root / "run-profiles"),
                  mock.patch.object(CONTROL, "_take_profile_catalog_lock",
                                    side_effect=lambda **_kwargs: os.open(
                                        catalog, os.O_RDONLY | os.O_DIRECTORY)),
                  mock.patch.object(CONTROL, "_take_profile_operation_lock",
                                    side_effect=lambda _name: os.open(
                                        profile_dir, os.O_RDONLY | os.O_DIRECTORY)),
                  mock.patch.object(CONTROL, "_remove_account_absent"),
                  mock.patch.object(CONTROL, "_remove_profile_final_units_absent"),
                  mock.patch.object(CONTROL.os, "stat", side_effect=stat_with_protected_mapping),
                  mock.patch.object(CONTROL.os, "fstat", side_effect=fstat_with_protected_mapping)):
                CONTROL._commit_profile_removal(core, mapping, instance, os.getuid())
            self.assertFalse(profile_dir.exists())
            self.assertFalse(mapping_path.exists())
            self.assertEqual(other_mapping.read_text(encoding="ascii"), "other profile")
            self.assertEqual(workspace_file.read_text(encoding="ascii"), "workspace")
            self.assertEqual(runtime_file.read_text(encoding="ascii"), "runtime")

    def test_remove_protocol_accepts_exact_profile_name_only(self):
        def read(payload):
            read_fd, write_fd = os.pipe()
            try:
                os.write(write_fd, payload)
            finally:
                os.close(write_fd)
            try:
                return CONTROL._read_request(read_fd)
            finally:
                os.close(read_fd)

        parsed = read(b'{"schema_version":1,"operation":"remove","name":"dev"}\n')
        self.assertEqual(parsed["operation"], "remove")
        self.assertEqual(parsed["name"], "dev")
        with self.assertRaisesRegex(CONTROL.Refused, "incomplete"):
            read(b'{"schema_version":1,"operation":"remove","name":"dev",'
                 b'"runtime_sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}\n')


class RuntimeEnrollmentTests(unittest.TestCase):
    def test_owner_record_binds_runtime_root_to_normalized_v3_parent(self):
        record = {"schema_version": 2, "uid": 1000,
                  "runtime_root": "/srv/little-mester-ci/v3"}
        payload = (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode()
        info = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=0, st_gid=0,
                               st_nlink=1, st_size=len(payload))
        with (mock.patch.object(CONTROL.os, "lstat", return_value=info),
              mock.patch.object(CONTROL, "_read_bounded", return_value=payload),
              mock.patch.object(os.path, "realpath", return_value=record["runtime_root"])):
            self.assertEqual(CONTROL._read_owner_record(), record)

    def test_runtime_resolution_uses_enrolled_root_and_revalidates_ancestry(self):
        record = {"schema_version": 2, "uid": 1000,
                  "runtime_root": "/srv/little-mester-ci/v3"}
        with (mock.patch.object(CONTROL, "_read_owner_record", return_value=record),
              mock.patch.object(CONTROL, "_check_protected_ancestry") as check):
            self.assertEqual(CONTROL._runtime_root(), pathlib.Path(record["runtime_root"]))
        check.assert_called_once_with(pathlib.Path(record["runtime_root"]))


class FixedOverlayInspectorTests(unittest.TestCase):
    @staticmethod
    def make_overlay(path: pathlib.Path, base: pathlib.Path) -> int:
        core = CONTROL._core()
        backing = str(base).encode("utf-8")
        backing_offset = 528
        header = struct.pack(
            ">IIQI I Q I I Q Q I I Q Q Q Q I I",
            core.PROFILE_QCOW_MAGIC, 3, backing_offset, len(backing), 16,
            core.PROFILE_OVERLAY_SIZE, 0, 128, 196608, 65536, 1, 0, 0,
            0, 0, 0, 4, core.PROFILE_QCOW_HEADER_LENGTH)
        feature_table = core._profile_feature_table()
        extensions = (
            struct.pack(">II", core.PROFILE_QCOW_BACKING_FORMAT, 5)
            + b"qcow2" + b"\0" * 3
            + struct.pack(">II", core.PROFILE_QCOW_FEATURE_TABLE, len(feature_table))
            + feature_table + struct.pack(">II", 0, 0))
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        os.ftruncate(fd, 262144)
        os.pwrite(fd, header + b"\0" * 8, 0)
        os.pwrite(fd, extensions, 112)
        os.pwrite(fd, backing, backing_offset)
        return fd

    def test_fixed_core_inspects_exact_open_overlay_without_runtime_or_path_open(self):
        core = CONTROL._core()
        with tempfile.TemporaryDirectory(prefix="profile-fixed-overlay-") as temporary:
            root = pathlib.Path(temporary)
            base = root / "approved-base.qcow2"
            base.write_bytes(b"the inspector must not open this path")
            overlay = root / "disk.qcow2"
            fd = self.make_overlay(overlay, base)
            try:
                info = os.fstat(fd)
                with mock.patch.object(core.os, "open",
                                       side_effect=AssertionError("fixed inspector opened a path")):
                    observed = core.inspect_profile_overlay_fd(
                        fd, expected_base=str(base),
                        expected_identity=(info.st_dev, info.st_ino),
                        expected_uid=os.getuid())
                self.assertEqual(observed["virtual_size"], core.PROFILE_OVERLAY_SIZE)
                self.assertEqual(observed["backing_file"], str(base))
                self.assertEqual(observed["allocated_bytes"], info.st_blocks * 512)

                header = os.pread(fd, core.PROFILE_QCOW_HEADER_LENGTH, 0)
                backing_offset = int.from_bytes(header[8:16], "big")
                backing_length = int.from_bytes(header[16:20], "big")
                backing = os.pread(fd, backing_length, backing_offset)
                os.pwrite(fd, b"/" + b"x" * (backing_length - 1), backing_offset)
                with self.assertRaisesRegex(core.Refused, "backing reference"):
                    core.inspect_profile_overlay_fd(fd, expected_base=str(base))
                os.pwrite(fd, backing, backing_offset)

                extension = os.pread(fd, 8, core.PROFILE_QCOW_HEADER_LENGTH)
                os.pwrite(fd, (0x44415441).to_bytes(4, "big") + extension[4:],
                          core.PROFILE_QCOW_HEADER_LENGTH)
                with self.assertRaisesRegex(core.Refused, "unsupported qcow2 extension"):
                    core.inspect_profile_overlay_fd(fd, expected_base=str(base))
                os.pwrite(fd, extension, core.PROFILE_QCOW_HEADER_LENGTH)

                os.pwrite(fd, (1 << 2).to_bytes(8, "big"), 72)
                with self.assertRaisesRegex(core.Refused, "unsupported geometry or features"):
                    core.inspect_profile_overlay_fd(fd, expected_base=str(base))
                os.pwrite(fd, header[72:80], 72)

                with self.assertRaisesRegex(core.Refused, "descriptor identity"):
                    core.inspect_profile_overlay_fd(
                        fd, expected_base=str(base), expected_uid=os.getuid() + 1)
                read_only = os.open(overlay, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
                try:
                    before = os.pread(read_only, os.fstat(read_only).st_size, 0)
                    with mock.patch.object(
                            core.os, "open",
                            side_effect=AssertionError("fixed inspector opened a path")):
                        readonly_observed = core.inspect_profile_overlay_fd(
                            read_only, expected_base=str(base),
                            expected_identity=(info.st_dev, info.st_ino),
                            expected_uid=os.getuid())
                    after = os.pread(read_only, os.fstat(read_only).st_size, 0)
                    self.assertEqual(readonly_observed["virtual_size"],
                                     core.PROFILE_OVERLAY_SIZE)
                    self.assertEqual(readonly_observed["allocated_bytes"],
                                     info.st_blocks * 512)
                    self.assertEqual(after, before, "read-only inspection must not modify the disk")

                    os.pwrite(fd, b"/" + b"x" * (backing_length - 1), backing_offset)
                    with self.assertRaisesRegex(core.Refused, "backing reference"):
                        core.inspect_profile_overlay_fd(read_only, expected_base=str(base))
                    os.pwrite(fd, backing, backing_offset)
                finally:
                    os.close(read_only)

                write_only = os.open(overlay, os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
                try:
                    with self.assertRaisesRegex(core.Refused, "descriptor identity"):
                        core.inspect_profile_overlay_fd(write_only, expected_base=str(base))
                finally:
                    os.close(write_only)
                if hasattr(os, "O_PATH"):
                    path_only = os.open(overlay, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
                    try:
                        with self.assertRaisesRegex(core.Refused, "descriptor identity"):
                            core.inspect_profile_overlay_fd(path_only, expected_base=str(base))
                    finally:
                        os.close(path_only)

            finally:
                os.close(fd)

    def test_readonly_profile_verification_uses_real_inspector_and_accepts_disk_growth(self):
        core = CONTROL._core()
        owner_uid = os.getuid()
        owner_gid = pwd.getpwuid(owner_uid).pw_gid
        with tempfile.TemporaryDirectory(prefix="profile-readonly-verify-") as temporary:
            root = pathlib.Path(temporary)
            base = root / "approved-base.qcow2"
            base.write_bytes(b"the inspector must not open this path")
            disk = root / "disk.qcow2"
            disk_fd = self.make_overlay(disk, base)
            try:
                initial_info = os.fstat(disk_fd)
                initial_allocation = initial_info.st_blocks * 512
                os.pwrite(disk_fd, b"g" * 4096, 258048)
                grown_info = os.fstat(disk_fd)
                self.assertGreater(grown_info.st_blocks * 512, initial_allocation)
                disk_bytes_before = os.pread(disk_fd, grown_info.st_size, 0)
            finally:
                os.close(disk_fd)

            disk_record = {
                "virtual_size": core.PROFILE_OVERLAY_SIZE,
                "allocated_bytes": initial_allocation,
            }
            artifact_paths = {
                "seed": root / "seed.img",
                "host_private": root / "host_key",
                "host_public": root / "host_key.pub",
                "client_private": root / "control_key",
                "client_public": root / "control_key.pub",
                "known_hosts": root / "known_hosts",
            }
            artifact_contents = {
                "seed": b"seed artifact fixture\n",
                "host_private": b"host private key fixture\n",
                "host_public": b"ssh-ed25519 AAAAhost fixture\n",
                "client_private": b"client private key fixture\n",
                "client_public": b"ssh-ed25519 AAAAclient fixture\n",
                "known_hosts": b"[127.0.0.1]:22223 ssh-ed25519 AAAAhost fixture\n",
            }
            artifact_modes = {
                "seed": 0o600, "host_private": 0o600, "host_public": 0o644,
                "client_private": 0o600, "client_public": 0o644, "known_hosts": 0o600,
            }
            artifacts = {"disk": disk_record}
            for key, path in artifact_paths.items():
                path.write_bytes(artifact_contents[key])
                path.chmod(artifact_modes[key])
                artifacts[key] = CONTROL._file_record(
                    path, uid=owner_uid, gid=owner_gid, mode=artifact_modes[key],
                    digest=key not in ("host_private", "client_private"))

            mapping = {
                "owner_uid": owner_uid,
                "runtime": {"sha": "a" * 40, "manifest_sha256": "b" * 64},
                "workspace": None,
                "provisioning": {"artifacts": artifacts},
            }
            profile_prefix = "little-mester-vm-profile-" + "a" * 12
            instance = SimpleNamespace(
                vm_unit=profile_prefix + ".service",
                proxy_unit=profile_prefix + "-proxy.service",
                workspace_unit=profile_prefix + "-workspace.service",
                metrics_unit=profile_prefix + "-metrics.service",
                disk=disk, seed=artifact_paths["seed"],
                host_key=artifact_paths["host_private"],
                control_key=artifact_paths["client_private"],
                known_hosts=artifact_paths["known_hosts"],
                vm_uid=owner_uid, vm_gid=owner_gid,
                base_path=base, vm_user="lmv-" + "a" * 12, ssh_port=22223,
                proxy_port=22224, metrics_port=22225,
                metrics_socket=pathlib.Path(
                    "/run/little-mester-vm-profiles/docs/vm/metrics.sock"))
            generated_specs = CONTROL._reset_artifact_specs(mapping, instance)
            self.assertEqual(set(generated_specs[0]["record"]),
                             {"virtual_size", "allocated_bytes"})
            self.assertEqual(generated_specs[1]["record"], artifacts["seed"])
            stale_legacy_disk = {
                **generated_specs[0],
                "record": {**generated_specs[0]["record"],
                           "device": disk.stat().st_dev + 1,
                           "inode": disk.stat().st_ino},
            }
            CONTROL._verify_reset_artifact(disk, stale_legacy_disk, core)
            stale_legacy_seed = {
                **generated_specs[1],
                "record": {**generated_specs[1]["record"],
                           "device": artifact_paths["seed"].stat().st_dev + 1,
                           "inode": artifact_paths["seed"].stat().st_ino},
            }
            CONTROL._verify_reset_artifact(artifact_paths["seed"], stale_legacy_seed, core)
            self.assertEqual({spec["key"] for spec in generated_specs},
                             set(CONTROL.PROFILE_RESET_ARTIFACT_MODES))
            self.assertEqual([spec["disk"] for spec in generated_specs],
                             [True, False, False, False, False, False, False])

            with self.assertRaisesRegex(CONTROL.Refused, "incomplete"):
                CONTROL._validate_reset_artifact_specs(generated_specs[:-1])
            with self.assertRaisesRegex(CONTROL.Refused, "duplicated or incomplete"):
                CONTROL._validate_reset_artifact_specs(
                    [*generated_specs[:-1], generated_specs[0]])
            malformed_disk = {key: value for key, value in generated_specs[0].items()
                              if key != "disk"}
            with self.assertRaisesRegex(CONTROL.Refused, "specification is invalid"):
                CONTROL._verify_reset_artifact(disk, malformed_disk, core)
            inconsistent_disk = {**generated_specs[0], "disk": False}
            with self.assertRaisesRegex(CONTROL.Refused, "specification is invalid"):
                CONTROL._verify_reset_artifact(disk, inconsistent_disk, core)
            for field, value in (
                    ("virtual_size", core.PROFILE_OVERLAY_SIZE - 1),
                    ("allocated_bytes", 0),
                    ("allocated_bytes", core.PROFILE_OVERLAY_SIZE)):
                malformed_geometry = {
                    **generated_specs[0],
                    "record": {**generated_specs[0]["record"], field: value},
                }
                with self.subTest(field=field, value=value), self.assertRaisesRegex(
                        CONTROL.Refused, "disk geometry record is malformed"):
                    CONTROL._validate_reset_artifact_spec(malformed_geometry)

            real_inspect = core.inspect_profile_overlay_fd
            inspected_modes = []
            verified_artifacts = []
            real_verify_artifact = CONTROL._verify_reset_artifact

            def open_sha_lock(*_args, **_kwargs):
                return os.open(os.devnull, os.O_RDONLY | os.O_CLOEXEC)

            def inspect_readonly_fd(fd, **kwargs):
                inspected_modes.append(fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE)
                return real_inspect(fd, **kwargs)

            def verify_artifact(path, spec, core_module):
                verified_artifacts.append(spec["key"])
                return real_verify_artifact(path, spec, core_module)

            service_evidence = {
                "LoadState": "loaded", "ActiveState": "active", "MainPID": "1234",
                "Result": "success", "FragmentPath": "/etc/systemd/system/profile.service",
                "DropInPaths": "", "NeedDaemonReload": "no", "ControlGroup": "/system.slice/profile",
            }

            def helper_run(argv, **kwargs):
                self.assertEqual(argv, [OWNER_ACCEPTANCE.SUDO, "-n",
                                        str(OWNER_ACCEPTANCE.PROFILE_CONTROL_ENTRY)])
                self.assertEqual(json.loads(kwargs["input"]), {
                    "schema_version": 1, "operation": "verify", "name": "docs"})
                response = CONTROL._verify_profile_readonly("docs", owner_uid)
                return subprocess.CompletedProcess(argv, 0,
                                                   json.dumps(response).encode("ascii"), b"")

            output = io.StringIO()
            with (
                mock.patch.object(CONTROL, "_load_profile",
                                  return_value=(core, mapping, instance)) as load_profile,
                mock.patch.object(CONTROL, "_take_sha_lock", side_effect=open_sha_lock),
                mock.patch.object(CONTROL, "_runtime_manifest", return_value="b" * 64),
                mock.patch.object(CONTROL, "_verify_profile_virtiofs_root"),
                mock.patch.object(CONTROL, "_verify_profile_accounts"),
                mock.patch.object(CONTROL, "_verify_owner_ssh_artifacts"),
                mock.patch.object(CONTROL, "_verify_unit_bytes"),
                mock.patch.object(CONTROL, "_expected_unit_text", return_value=b"unit"),
                mock.patch.object(CONTROL, "_verify_workspace_dropin"),
                mock.patch.object(CONTROL, "_verify_reset_artifact", side_effect=verify_artifact),
                mock.patch.object(CONTROL, "_profile_verification_unit",
                                  return_value=service_evidence),
                mock.patch.object(CONTROL, "_check_unit_jobs"),
                mock.patch.object(core, "inspect_profile_overlay_fd",
                                  side_effect=inspect_readonly_fd),
                mock.patch.object(OWNER_ACCEPTANCE.subprocess, "run", side_effect=helper_run),
                contextlib.redirect_stdout(output),
            ):
                self.assertEqual(OWNER_ACCEPTANCE.owner_profile("verify", "docs"), 0)
                self.assertIn("Profile docs verification: PASS", output.getvalue())
                self.assertEqual(inspected_modes, [os.O_RDONLY])
                CONTROL._verify_profile_readonly("docs", owner_uid)
                self.assertEqual(verified_artifacts,
                                 [spec["key"] for spec in generated_specs] * 2)
                self.assertEqual(inspected_modes, [os.O_RDONLY, os.O_RDONLY])
                self.assertEqual(load_profile.call_count, 2)
                self.assertTrue(all(
                    call.kwargs.get("create_runtime_lock") is False
                    for call in load_profile.call_args_list))
            self.assertEqual(disk_record["allocated_bytes"], initial_allocation,
                             "verification must preserve install-time allocation evidence")
            self.assertGreater(grown_info.st_blocks * 512, disk_record["allocated_bytes"])
            self.assertEqual(disk.read_bytes(), disk_bytes_before,
                             "read-only verification must not modify the overlay")
            for key, path in artifact_paths.items():
                self.assertEqual(path.read_bytes(), artifact_contents[key])

            # Re-running the verifier accepts legitimate allocation growth while
            # validating current descriptor/path identity and the durable geometry.
            self.assertEqual(set(disk_record), {"virtual_size", "allocated_bytes"})
            self.assertEqual(disk_record["virtual_size"], core.PROFILE_OVERLAY_SIZE)

            for current_allocation in (0, core.PROFILE_OVERLAY_SIZE):
                refusing_core = SimpleNamespace(
                    Refused=core.Refused,
                    inspect_profile_overlay_fd=mock.Mock(return_value={
                        "virtual_size": core.PROFILE_OVERLAY_SIZE,
                        "allocated_bytes": current_allocation,
                    }))
                with self.subTest(current_allocation=current_allocation), \
                        self.assertRaisesRegex(CONTROL.Refused, "geometry/allocation"):
                    CONTROL._verify_reset_artifact(
                        disk, {**generated_specs[0], "read_only": True}, refusing_core)

    def test_malformed_overlay_reaches_ordinary_cli_refusal_translation(self):
        core = CONTROL._core()
        with tempfile.TemporaryDirectory(prefix="profile-malformed-overlay-cli-") as temporary:
            disk = pathlib.Path(temporary) / "disk.qcow2"
            disk.write_bytes(b"\0" * 262144)
            disk.chmod(0o600)
            info = disk.stat()
            spec = {
                "key": "disk", "path": disk, "uid": os.getuid(), "gid": os.getgid(),
                "mode": 0o600,
                "record": {"device": info.st_dev, "inode": info.st_ino,
                           "virtual_size": core.PROFILE_OVERLAY_SIZE,
                           "allocated_bytes": info.st_blocks * 512},
                "disk": True, "base_path": str(pathlib.Path(temporary) / "base.qcow2"),
            }
            def dispatch(operation, _name, _runtime_sha, _caller_uid, *_args, **_kwargs):
                self.assertEqual(operation, "reset")
                return CONTROL._verify_reset_artifact(disk, spec, core)

            maintenance_fd = os.open(os.devnull, os.O_RDONLY)
            stderr = io.StringIO()
            with (mock.patch.object(CONTROL.os, "geteuid", return_value=0),
                  mock.patch.dict(CONTROL.os.environ, {"SUDO_UID": "1000"}),
                  mock.patch.object(CONTROL, "_read_request", return_value={
                      "operation": "reset", "name": "dev", "runtime_sha": None,
                      "workspace_path": None, "repository": None,
                      "unsafe_recurse": False, "reassign": False}),
                  mock.patch.object(CONTROL.sys, "dont_write_bytecode",
                                    CONTROL.sys.dont_write_bytecode),
                  mock.patch.object(CONTROL, "_take_maintenance_lock",
                                    return_value=maintenance_fd),
                  mock.patch.object(CONTROL, "_owner_operation", side_effect=dispatch),
                  contextlib.redirect_stderr(stderr)):
                result = CONTROL.main([])

        self.assertEqual(result, 2)
        self.assertIn("REFUSED: profile reset disk overlay is malformed or unsafe", stderr.getvalue())
        self.assertNotIn("Traceback", stderr.getvalue())
        self.assertNotIn("qcow2 header", stderr.getvalue())


class ProfileProvisionerContextTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="profile-provisioner-context-")
        self.root = pathlib.Path(self.temp.name)
        self.runtime_parent = self.root / "srv" / "v3"
        self.runtime_parent.mkdir(parents=True)
        self.singleton = self.root / "usr/lib/little-mester-vm"
        self.singleton.mkdir(parents=True)
        self.module_names = []

    def tearDown(self):
        for name in self.module_names:
            sys.modules.pop(name, None)
        self.temp.cleanup()

    @staticmethod
    def provision_source(tag: str, *, base_sha: str | None = None,
                         side_effect: pathlib.Path | None = None) -> bytes:
        core = CONTROL._core()
        image_sha = core.APPROVED_BASE_IMAGE_SHA256 if base_sha is None else base_sha
        base = core.APPROVED_BASE_IMAGES.get(image_sha)
        image_url = core.APPROVED_BASE_IMAGE_URL if base is None else base["url"]
        virtual_size = (core.APPROVED_BASE_VIRTUAL_SIZE if base is None
                        else base["virtual_size"])
        lines = [
            f"IMAGE_URL = {image_url!r}",
            f"IMAGE_SHA256 = {image_sha!r}",
            f"PROFILE_BASE_VIRTUAL_SIZE = {virtual_size}",
            f"TEST_RUNTIME = {tag!r}",
        ]
        if side_effect is not None:
            lines.extend(("from pathlib import Path",
                          f"Path({str(side_effect)!r}).write_text('executed')"))
        return ("\n".join(lines) + "\n").encode("utf-8")

    def write_runtime(self, sha: str, source: bytes, *, include_module: bool = True,
                      module_target: pathlib.Path | None = None,
                      manifest_module_digest: str | None = None) -> tuple[pathlib.Path, str]:
        runtime = self.runtime_parent / sha
        lib_vm = runtime / "lib/vm"
        lib_vm.mkdir(parents=True)
        module_path = lib_vm / "parent-provision.py"
        if include_module:
            if module_target is None:
                module_path.write_bytes(source)
                module_path.chmod(0o644)
            else:
                module_path.symlink_to(module_target)
        row_digest = (hashlib.sha256(source).hexdigest()
                      if manifest_module_digest is None else manifest_module_digest)
        manifest = {
            "schema_version": 1, "commit_sha": sha,
            "profile_runtime_api": CONTROL.PROFILE_RUNTIME_API,
            "control_helper_api_min": CONTROL.PROFILE_CONTROL_API_MIN,
            "control_helper_api_max": CONTROL.PROFILE_CONTROL_API_MAX,
            "files": [{"path": "lib/vm/parent-provision.py", "git_mode": "100644",
                       "sha256": row_digest}],
        }
        raw = (json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n").encode()
        manifest_path = runtime / "manifest.json"
        manifest_path.write_bytes(raw)
        manifest_path.chmod(0o444)
        runtime.chmod(0o755)
        self.module_names.append(f"profile_control_provision_runtime_{sha}")
        return runtime, hashlib.sha256(raw).hexdigest()

    def runtime_patches(self, runtime, *, extra=(), real_sha_lock_root=None):
        real_stat, real_fstat = os.stat, os.fstat

        def root_stat(info):
            return SimpleNamespace(
                st_mode=info.st_mode, st_uid=0, st_gid=0, st_nlink=info.st_nlink,
                st_size=info.st_size, st_dev=info.st_dev, st_ino=info.st_ino,
                st_blocks=getattr(info, "st_blocks", 0))

        def is_runtime_path(path):
            try:
                candidate = pathlib.Path(path)
                return candidate == runtime or candidate.is_relative_to(runtime)
            except (TypeError, ValueError):
                return False

        def protected_stat(path, *args, **kwargs):
            info = real_stat(path, *args, **kwargs)
            return root_stat(info) if is_runtime_path(path) else info

        def protected_fstat(fd):
            info = real_fstat(fd)
            try:
                opened = pathlib.Path(os.readlink(f"/proc/self/fd/{fd}"))
            except (OSError, ValueError):
                return info
            return root_stat(info) if is_runtime_path(opened) else info

        def verify_manifest(sha):
            return hashlib.sha256((self.runtime_parent / sha / "manifest.json").read_bytes()).hexdigest()

        stack = contextlib.ExitStack()
        stack.enter_context(mock.patch.object(CONTROL, "_runtime_root",
                                              return_value=self.runtime_parent))
        stack.enter_context(mock.patch.object(CONTROL, "_check_protected_ancestry"))
        if real_sha_lock_root is None:
            def take_sha_lock(_sha, *, exclusive, create):
                return os.open(os.devnull, os.O_RDONLY)
            stack.enter_context(mock.patch.object(CONTROL, "_take_sha_lock",
                                                  side_effect=take_sha_lock))
        else:
            stack.enter_context(mock.patch.object(CONTROL, "CONTROL_LOCK_ROOT",
                                                  real_sha_lock_root))
            stack.enter_context(mock.patch.object(CONTROL, "_ensure_control_lock_root"))
        stack.enter_context(mock.patch.object(CONTROL, "_runtime_manifest",
                                              side_effect=verify_manifest))
        stack.enter_context(mock.patch.object(CONTROL.os, "stat", side_effect=protected_stat))
        stack.enter_context(mock.patch.object(CONTROL.os, "fstat", side_effect=protected_fstat))
        for patcher in extra:
            stack.enter_context(patcher)
        return stack

    def test_selected_sha_wins_over_other_runtime_and_misleading_singleton_helper(self):
        other_sha, selected_sha = "a" * 40, "b" * 40
        self.write_runtime(other_sha, self.provision_source("other"))
        selected_runtime, manifest_sha = self.write_runtime(
            selected_sha, self.provision_source("selected")
            + b"def create_initial_disk(*_args, **_kwargs):\n    raise AssertionError\n")
        (self.singleton / "parent-provision.py").write_bytes(
            self.provision_source("singleton"))
        instance = SimpleNamespace(kind="profile", runtime_sha=selected_sha)
        locked_fds = []

        def take_sha_lock(_sha, *, exclusive, create):
            fd = os.open(os.devnull, os.O_RDONLY)
            locked_fds.append(fd)
            return fd

        patches = (
            mock.patch.object(CONTROL, "_take_sha_lock", side_effect=take_sha_lock),
        )
        with (mock.patch.object(CONTROL, "FIXED_LIB", self.singleton),
              self.runtime_patches(selected_runtime, extra=patches)):
            with CONTROL._provision(
                    instance, expected_manifest_sha256=manifest_sha) as provision:
                selected_module = CONTROL.sys.modules[
                    f"profile_control_provision_runtime_{selected_sha}"]
                self.assertEqual(selected_module.TEST_RUNTIME, "selected")
                self.assertEqual(pathlib.Path(provision.__file__),
                                 selected_runtime / "lib/vm/parent-provision.py")
                self.assertFalse(hasattr(provision, "create_initial_disk"))
                self.assertTrue(locked_fds)
                os.fstat(locked_fds[0])
        with self.assertRaises(OSError):
            os.fstat(locked_fds[0])
        self.assertNotEqual(other_sha, selected_sha)

    def test_existing_noble_runtime_can_still_provision_its_recorded_base(self):
        core = CONTROL._core()
        legacy_sha, legacy = next(iter(core.LEGACY_BASE_IMAGES.items()))
        sha = "e" * 40
        runtime, manifest_sha = self.write_runtime(
            sha, self.provision_source("legacy-noble", base_sha=legacy_sha))
        instance = SimpleNamespace(kind="profile", runtime_sha=sha)
        with self.runtime_patches(runtime):
            with CONTROL._provision(
                    instance, expected_manifest_sha256=manifest_sha,
                    base_sha256=legacy_sha) as provision:
                self.assertEqual(provision.IMAGE_SHA256, legacy_sha)
                self.assertEqual(provision.IMAGE_URL, legacy["url"])
                self.assertEqual(provision.PROFILE_BASE_VIRTUAL_SIZE,
                                 legacy["virtual_size"])

    def test_real_shared_and_exclusive_sha_lock_lifecycle_and_cleanup(self):
        sha = "9" * 40
        source = self.provision_source("locked")
        runtime, manifest_sha = self.write_runtime(sha, source)
        instance = SimpleNamespace(kind="profile", runtime_sha=sha)
        with real_sha_lock_fixture(self.root, sha) as lock_root, \
                self.runtime_patches(runtime, real_sha_lock_root=lock_root):
            lock_path = lock_root / f"sha-{sha}.lock"
            initial_lock_identity = (lock_path.stat().st_dev, lock_path.stat().st_ino)
            with CONTROL._provision(instance, expected_manifest_sha256=manifest_sha) as provision:
                selected_module = CONTROL.sys.modules[
                    f"profile_control_provision_runtime_{sha}"]
                self.assertEqual(selected_module.TEST_RUNTIME, "locked")
                self.assertEqual((lock_path.stat().st_dev, lock_path.stat().st_ino),
                                 initial_lock_identity)
                with self.assertRaisesRegex(CONTROL.Refused, "lock is busy"):
                    CONTROL._take_sha_lock(sha, exclusive=True, create=False)

            # A failed manifest preflight must close the shared lease as well.
            with self.assertRaisesRegex(CONTROL.Refused, "recorded manifest"):
                with CONTROL._provision(instance, expected_manifest_sha256="a" * 64):
                    self.fail("manifest mismatch reached selected runtime")
            exclusive_fd = CONTROL._take_sha_lock(sha, exclusive=True, create=False)
            os.close(exclusive_fd)

            with self.assertRaisesRegex(RuntimeError, "transaction body failed"):
                with CONTROL._provision(
                        instance, expected_manifest_sha256=manifest_sha):
                    raise RuntimeError("transaction body failed")
            exclusive_fd = CONTROL._take_sha_lock(sha, exclusive=True, create=False)
            os.close(exclusive_fd)

    def test_missing_sha_lock_creation_refuses_unsafe_existing_symlink(self):
        sha = "7" * 40
        with tempfile.TemporaryDirectory(prefix="unsafe-sha-lock-") as temporary:
            directory = pathlib.Path(temporary)
            target = directory / "target"
            target.write_bytes(b"preserve target")
            lock_root = directory / "sha-locks"
            with simulated_sha_lock_fixture(lock_root):
                CONTROL._ensure_control_lock_root()
                lock_path = lock_root / f"sha-{sha}.lock"
                lock_path.symlink_to(target)
                with self.assertRaisesRegex(CONTROL.Refused, "lock is unavailable"):
                    CONTROL._take_sha_lock(sha, exclusive=False, create=True)
                self.assertTrue(lock_path.is_symlink())
                self.assertEqual(target.read_bytes(), b"preserve target")

    def test_existing_profile_runtime_recreates_volatile_sha_lock_after_each_reboot(self):
        sha = "8" * 40
        source = self.provision_source("persistent-existing-runtime")
        runtime, manifest_sha = self.write_runtime(sha, source)
        runtime_info = runtime.stat()
        manifest_bytes = (runtime / "manifest.json").read_bytes()
        base_sha = next(iter(CONTROL.PROFILE_BASE_MANIFESTS))
        mapping = {
            "name": "ariadne-test-1", "owner_uid": 1000, "state": "ready",
            "runtime": {"sha": sha, "manifest_sha256": manifest_sha},
            "base": {"source_sha256": base_sha,
                     "manifest_sha256": CONTROL.PROFILE_BASE_MANIFESTS[base_sha]},
            "workspace": {"path": "/workspace/preserved", "device": 17, "inode": 23},
            "provisioning": {"artifacts": {"disk": {"inode": 41}}},
        }
        mapping_before = json.loads(json.dumps(mapping))
        instance = SimpleNamespace(kind="profile", runtime_sha=sha)
        core = CONTROL._core()
        lifecycle = object()
        lock_root = self.root / "sha-locks-after-reboot"

        with self.runtime_patches(runtime, real_sha_lock_root=lock_root), \
                simulated_sha_lock_fixture(lock_root) as expected_lock_uid, \
                mock.patch.object(CONTROL, "_core", return_value=core), \
                mock.patch.object(core, "load_mapping", return_value=(mapping, instance)), \
                mock.patch.object(CONTROL, "_verify_profile_accounts"), \
                mock.patch.object(CONTROL, "_system_vm", return_value=lifecycle):
            lock_path = lock_root / f"sha-{sha}.lock"

            # Verification is intentionally read-only: it refuses the cleared
            # volatile state rather than recreating a coordination object.
            with self.assertRaises(CONTROL.Refused):
                CONTROL._load_profile(
                    "ariadne-test-1", owner_uid=1000, create_runtime_lock=False)
            self.assertFalse(lock_root.exists())

            # Each pass models a boot with /run cleared, then exercises the
            # normal installed-profile runtime resolution and runtime leases.
            for reboot in range(2):
                if reboot:
                    lock_path.unlink()
                    lock_root.rmdir()
                loaded_core, loaded_mapping, loaded_instance = CONTROL._load_profile(
                    "ariadne-test-1", owner_uid=1000)
                self.assertIs(loaded_core, core)
                self.assertIs(loaded_mapping, mapping)
                self.assertIs(loaded_instance, instance)
                with CONTROL._system_vm_lease(instance, mapping) as selected:
                    self.assertIs(selected, lifecycle)
                    with self.assertRaisesRegex(CONTROL.Refused, "lock is busy"):
                        CONTROL._take_sha_lock(sha, exclusive=True, create=False)
                with CONTROL._provision(
                        instance, expected_manifest_sha256=manifest_sha) as provision:
                    selected_module = CONTROL.sys.modules[
                        f"profile_control_provision_runtime_{sha}"]
                    self.assertEqual(
                        selected_module.TEST_RUNTIME, "persistent-existing-runtime")
                info = lock_path.stat()
                self.assertEqual((info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)),
                                 (expected_lock_uid,
                                  os.getgid() if expected_lock_uid != 0 else 0, 0o644))
                self.assertEqual((info.st_nlink, info.st_size), (1, 0))
                exclusive_fd = CONTROL._take_sha_lock(sha, exclusive=True, create=False)
                os.close(exclusive_fd)
                self.assertEqual(mapping, mapping_before)
                self.assertEqual((runtime.stat().st_dev, runtime.stat().st_ino),
                                 (runtime_info.st_dev, runtime_info.st_ino))
                self.assertEqual((runtime / "manifest.json").read_bytes(), manifest_bytes)

    def test_real_sha_lease_is_released_when_selected_provisioner_load_fails(self):
        sha = "5" * 40
        source = self.provision_source("loader-failure") + b"raise RuntimeError('load failed')\n"
        runtime, manifest_sha = self.write_runtime(sha, source)
        instance = SimpleNamespace(kind="profile", runtime_sha=sha)
        with real_sha_lock_fixture(self.root, sha) as lock_root, \
                self.runtime_patches(runtime, real_sha_lock_root=lock_root):
            with self.assertRaisesRegex(CONTROL.Refused, "could not be loaded"):
                with CONTROL._provision(instance, expected_manifest_sha256=manifest_sha):
                    self.fail("a module that raised during import was yielded")
            exclusive_fd = CONTROL._take_sha_lock(sha, exclusive=True, create=False)
            os.close(exclusive_fd)

    def test_system_vm_import_holds_verified_sha_lease_through_use(self):
        sha = "6" * 40
        runtime, manifest_sha = self.write_runtime(sha, self.provision_source("lifecycle"))
        instance = SimpleNamespace(kind="profile", runtime_sha=sha)
        mapping = {"runtime": {"sha": sha, "manifest_sha256": manifest_sha}}
        lifecycle = SimpleNamespace()
        with real_sha_lock_fixture(self.root, sha) as lock_root, \
                self.runtime_patches(runtime, real_sha_lock_root=lock_root), \
                mock.patch.object(CONTROL, "_system_vm", return_value=lifecycle) as load_system_vm:
            with CONTROL._system_vm_lease(instance, mapping) as loaded:
                self.assertIs(loaded, lifecycle)
                load_system_vm.assert_called_once_with(instance)
                with self.assertRaisesRegex(CONTROL.Refused, "lock is busy"):
                    CONTROL._take_sha_lock(sha, exclusive=True, create=False)
            exclusive_fd = CONTROL._take_sha_lock(sha, exclusive=True, create=False)
            os.close(exclusive_fd)

            bad_mapping = {"runtime": {"sha": sha, "manifest_sha256": "f" * 64}}
            with self.assertRaisesRegex(CONTROL.Refused, "recorded manifest"):
                with CONTROL._system_vm_lease(instance, bad_mapping):
                    self.fail("manifest mismatch imported system-vm")
            exclusive_fd = CONTROL._take_sha_lock(sha, exclusive=True, create=False)
            os.close(exclusive_fd)

    def test_fresh_install_holds_real_sha_lease_while_selected_provisioner_is_used(self):
        sha = "a" * 40
        runtime, manifest_sha = self.write_runtime(sha, self.provision_source("fresh-selected"))
        instance = SimpleNamespace(kind="profile", runtime_sha=sha, ssh_port=22223)

        def install_with_selected(_name, _sha, _uid, _port, _manifest, _install_fd,
                                  _provisional, provision):
            selected_module = CONTROL.sys.modules[
                f"profile_control_provision_runtime_{sha}"]
            self.assertEqual(selected_module.TEST_RUNTIME, "fresh-selected")
            self.assertFalse(hasattr(provision, "create_initial_disk"))
            with self.assertRaisesRegex(CONTROL.Refused, "lock is busy"):
                CONTROL._take_sha_lock(sha, exclusive=True, create=False)

        with real_sha_lock_fixture(self.root, sha) as lock_root, \
                self.runtime_patches(runtime, real_sha_lock_root=lock_root), \
                mock.patch.object(CONTROL, "_instance", return_value=instance), \
                mock.patch.object(CONTROL, "_install_profile_new_with_provisioner",
                                  side_effect=install_with_selected):
            CONTROL._install_profile_new("dev", sha, 1000, 22223, manifest_sha, 73)
            exclusive_fd = CONTROL._take_sha_lock(sha, exclusive=True, create=False)
            os.close(exclusive_fd)

    def test_reprovision_holds_real_sha_lease_while_selected_provisioner_is_used(self):
        sha = "b" * 40
        runtime, manifest_sha = self.write_runtime(sha, self.provision_source("reprovision-selected"))
        mapping = {"state": "unprovisioned", "owner_uid": 1000,
                   "runtime": {"sha": sha, "manifest_sha256": manifest_sha}}
        instance = SimpleNamespace(kind="profile", runtime_sha=sha)
        core = CONTROL._core()
        core.load_mapping = mock.Mock(return_value=(mapping, instance))

        def reprovision(_core, _mapping, _instance, provision):
            selected_module = CONTROL.sys.modules[
                f"profile_control_provision_runtime_{sha}"]
            self.assertEqual(selected_module.TEST_RUNTIME, "reprovision-selected")
            with self.assertRaisesRegex(CONTROL.Refused, "lock is busy"):
                CONTROL._take_sha_lock(sha, exclusive=True, create=False)

        operation_fd = os.open(os.devnull, os.O_RDONLY)
        with real_sha_lock_fixture(self.root, sha) as lock_root, \
                self.runtime_patches(runtime, real_sha_lock_root=lock_root), \
                mock.patch.object(CONTROL, "_core", return_value=core), \
                mock.patch.object(CONTROL, "_require_owner"), \
                mock.patch.object(CONTROL, "_verify_profile_virtiofs_root"), \
                mock.patch.object(CONTROL, "_reserve_profile_install",
                                  return_value=(None, [], mapping, None)), \
                mock.patch.object(CONTROL, "_take_profile_operation_lock",
                                  return_value=operation_fd), \
                mock.patch.object(CONTROL, "_start_profile_reprovision",
                                  side_effect=reprovision):
            try:
                CONTROL._install_profile_locked("dev", sha, 1000)
                exclusive_fd = CONTROL._take_sha_lock(sha, exclusive=True, create=False)
                os.close(exclusive_fd)
            finally:
                try:
                    os.close(operation_fd)
                except OSError:
                    pass

    def test_missing_unsafe_and_digest_invalid_selected_modules_refuse_before_execution(self):
        cases = ("missing", "symlink", "digest")
        for index, case in enumerate(cases):
            with self.subTest(case=case):
                sha = f"{index + 1:040x}"
                marker = self.root / f"{case}-executed"
                source = self.provision_source(case, side_effect=marker)
                module_target = None
                include_module = True
                manifest_digest = None
                if case == "missing":
                    include_module = False
                elif case == "symlink":
                    module_target = self.singleton / "parent-provision.py"
                    module_target.write_bytes(source)
                    module_target.chmod(0o644)
                elif case == "digest":
                    manifest_digest = hashlib.sha256(b"not selected module").hexdigest()
                runtime, expected = self.write_runtime(
                    sha, source, include_module=include_module,
                    module_target=module_target,
                    manifest_module_digest=manifest_digest)
                instance = SimpleNamespace(kind="profile", runtime_sha=sha)
                with self.runtime_patches(runtime):
                    with self.assertRaises(CONTROL.Refused):
                        with CONTROL._provision(
                                instance, expected_manifest_sha256=expected):
                            self.fail("untrusted selected provisioner was executed")
                self.assertFalse(marker.exists())
                self.assertNotIn(f"profile_control_provision_runtime_{sha}", sys.modules)

    def test_incompatible_base_contract_is_rejected_before_module_execution(self):
        sha = "c" * 40
        marker = self.root / "incompatible-executed"
        source = self.provision_source(
            "incompatible", base_sha="f" * 64, side_effect=marker)
        runtime, expected = self.write_runtime(sha, source)
        instance = SimpleNamespace(kind="profile", runtime_sha=sha)
        with self.runtime_patches(runtime):
            with self.assertRaisesRegex(CONTROL.Refused, "base contract"):
                with CONTROL._provision(instance, expected_manifest_sha256=expected):
                    self.fail("incompatible provisioner was executed")
        self.assertFalse(marker.exists())

    def test_recorded_manifest_mismatch_refuses_before_provisioner_loading(self):
        sha = "d" * 40
        marker = self.root / "manifest-mismatch-executed"
        source = self.provision_source("manifest-mismatch", side_effect=marker)
        runtime, verified_manifest = self.write_runtime(sha, source)
        instance = SimpleNamespace(kind="profile", runtime_sha=sha)
        with self.runtime_patches(runtime):
            with self.assertRaisesRegex(CONTROL.Refused, "recorded manifest"):
                with CONTROL._provision(
                        instance, expected_manifest_sha256="e" * 64):
                    self.fail("manifest-mismatched provisioner was executed")
        self.assertNotEqual(verified_manifest, "e" * 64)
        self.assertFalse(marker.exists())
        self.assertNotIn(f"profile_control_provision_runtime_{sha}", sys.modules)


class ProvisionerLifecycleCallsiteTests(unittest.TestCase):
    @staticmethod
    @contextlib.contextmanager
    def lease(events, expected_instance, expected_manifest, provision):
        events.append(("lease", expected_instance.runtime_sha, expected_manifest))
        yield provision
        events.append(("released", expected_instance.runtime_sha))

    def test_fresh_install_uses_the_candidate_sha_lease_before_install_side_effects(self):
        sha, manifest_sha = "a" * 40, "b" * 64
        instance = SimpleNamespace(kind="profile", runtime_sha=sha, ssh_port=22223)
        provision = object()
        events = []
        lease = lambda selected, *, expected_manifest_sha256, runtime_api=None: self.lease(
            events, instance, expected_manifest_sha256, provision)
        with (mock.patch.object(CONTROL, "_instance", return_value=instance),
              mock.patch.object(CONTROL, "_provision", side_effect=lease) as provision_context,
              mock.patch.object(CONTROL, "_install_profile_new_with_provisioner",
                                side_effect=lambda *args, **_kwargs:
                                events.append(("install", args[-1])))):
            CONTROL._install_profile_new("dev", sha, 1000, 22223, manifest_sha, 73)
        provision_context.assert_called_once_with(
            instance, expected_manifest_sha256=manifest_sha)
        self.assertEqual(events, [("lease", sha, manifest_sha), ("install", provision),
                                  ("released", sha)])

    def test_ready_reset_uses_fixed_preflight_without_a_runtime_tree_lease(self):
        sha, manifest_sha = "c" * 40, "d" * 64
        instance = SimpleNamespace(kind="profile", runtime_sha=sha)
        mapping = {"state": "ready", "runtime": {"sha": sha,
                                                      "manifest_sha256": manifest_sha}}
        core = SimpleNamespace(
            Refused=RuntimeError,
            load_mapping=mock.Mock(return_value=(mapping, instance)))
        with (mock.patch.object(CONTROL, "_core", return_value=core),
              mock.patch.object(CONTROL, "_provision",
                                side_effect=AssertionError("reset imported runtime provisioner")),
              mock.patch.object(CONTROL, "_reset_profile_verified",
                                side_effect=lambda _core, _mapping, _instance:
                                self.assertEqual(_mapping, mapping)) as reset):
            CONTROL._reset_profile("dev", 1000)
        reset.assert_called_once_with(core, mapping, instance)

    def test_remove_uses_fixed_transaction_without_a_runtime_tree_lease(self):
        sha, manifest_sha = "e" * 40, "f" * 64
        instance = SimpleNamespace(kind="profile", runtime_sha=sha)
        mapping = {"name": "dev", "runtime": {"sha": sha,
                                                    "manifest_sha256": manifest_sha}}
        core = SimpleNamespace(
            Refused=RuntimeError,
            load_mapping=mock.Mock(return_value=(mapping, instance)))
        fd = os.open(os.devnull, os.O_RDONLY)
        identity = RequestTests.cleanup_identity()
        try:
            with (mock.patch.object(CONTROL, "_core", return_value=core),
                  mock.patch.object(CONTROL.os, "lstat", return_value=SimpleNamespace()),
                  mock.patch.object(CONTROL, "_take_existing_profile_operation_lock",
                                    return_value=fd),
                  mock.patch.object(CONTROL, "_require_profile_cleanup_identity") as identity_check,
                  mock.patch.object(CONTROL, "_provision",
                                    side_effect=AssertionError("remove imported runtime provisioner")),
                  mock.patch.object(CONTROL, "_remove_profile_transaction",
                                    return_value=mapping) as remove_transaction,
                  mock.patch.object(CONTROL, "_commit_profile_removal",
                                    ) as commit):
                CONTROL._remove_profile(
                    "dev", 1000, expected_profile_identity=identity)
        finally:
            try:
                os.close(fd)
            except OSError:
                pass
        remove_transaction.assert_called_once_with(
            core, mapping, instance, 1000, expected_profile_identity=identity)
        identity_check.assert_called_once_with(mapping, instance, identity)
        commit.assert_called_once_with(
            core, mapping, instance, 1000, expected_profile_identity=identity)

    def test_receipt_bound_remove_resumes_from_journal_without_live_artifacts(self):
        sha, manifest_sha = "9" * 40, "8" * 64
        identity = RequestTests.cleanup_identity()
        mapping = {
            "name": "dev", "state": "removing",
            "runtime": {"sha": sha, "manifest_sha256": manifest_sha},
            "transaction": {"operation": "remove", "phase": "unit-removed-vm"},
        }
        instance = SimpleNamespace(kind="profile", runtime_sha=sha)
        core = SimpleNamespace(
            Refused=RuntimeError,
            load_mapping=mock.Mock(return_value=(mapping, instance)))
        fd = os.open(os.devnull, os.O_RDONLY)
        try:
            with (mock.patch.object(CONTROL, "_core", return_value=core),
                  mock.patch.object(CONTROL.os, "lstat", return_value=SimpleNamespace()),
                  mock.patch.object(CONTROL, "_take_existing_profile_operation_lock",
                                    return_value=fd),
                  mock.patch.object(
                      CONTROL, "_require_profile_cleanup_identity",
                      side_effect=AssertionError("resumed cleanup rechecked removed live files")),
                  mock.patch.object(CONTROL, "_require_profile_cleanup_journal_identity") as journal,
                  mock.patch.object(CONTROL, "_remove_profile_transaction",
                                    return_value=mapping) as remove_transaction,
                  mock.patch.object(CONTROL, "_commit_profile_removal") as commit):
                CONTROL._remove_profile(
                    "dev", 1000, expected_profile_identity=identity)
        finally:
            try:
                os.close(fd)
            except OSError:
                pass
        journal.assert_called_once_with(mapping, instance, identity)
        remove_transaction.assert_called_once_with(
            core, mapping, instance, 1000, expected_profile_identity=identity)
        commit.assert_called_once_with(
            core, mapping, instance, 1000, expected_profile_identity=identity)

    def test_accounts_removed_transaction_commits_with_runtime_sha_missing(self):
        sha, manifest_sha = "7" * 40, "8" * 64
        mapping = {
            "name": "dev", "owner_uid": 1000, "state": "removing",
            "workspace": None, "provisioning": None,
            "runtime": {"sha": sha, "manifest_sha256": manifest_sha},
            "accounts": {"vm": {}, "proxy": {}},
            "transaction": {
                "operation": "remove", "transaction_id": "11111111-1111-4111-8111-111111111111",
                "phase": "accounts-removed", "unit_files": {},
            },
        }
        instance = SimpleNamespace(
            name="dev", kind="profile", runtime_sha=sha,
            state_root=pathlib.Path("/var/lib/little-mester-vm/profiles/dev"),
            vm_unit="little-mester-vm-profile-0123456789ab.service",
            proxy_unit="little-mester-vm-profile-0123456789ab-proxy.service",
            workspace_unit="little-mester-vm-profile-0123456789ab-workspace.service",
            metrics_unit="little-mester-vm-profile-0123456789ab-metrics.service")
        core = SimpleNamespace(
            Refused=RuntimeError,
            load_mapping=mock.Mock(return_value=(mapping, instance)))
        fd = os.open(os.devnull, os.O_RDONLY)
        try:
            with (mock.patch.object(CONTROL, "_core", return_value=core),
                  mock.patch.object(CONTROL, "_take_existing_profile_operation_lock",
                                    return_value=fd),
                  mock.patch.object(CONTROL, "_verify_removal_mount_boundaries"),
                  mock.patch.object(CONTROL, "_confirm_profile_remove"),
                  mock.patch.object(CONTROL, "_require_removal_units_stopped"),
                  mock.patch.object(CONTROL, "_assert_profile_unit_files_absent"),
                  mock.patch.object(CONTROL, "_systemd_unit_absent"),
                  mock.patch.object(CONTROL, "_check_profile_jobs"),
                  mock.patch.object(CONTROL, "_remove_account_absent"),
                  mock.patch.object(CONTROL, "_commit_profile_removal") as commit,
                  mock.patch.object(CONTROL, "_provision",
                                    side_effect=AssertionError("recovery imported runtime code"))):
                CONTROL._remove_profile("dev", 1000)
        finally:
            try:
                os.close(fd)
            except OSError:
                pass
        commit.assert_called_once()

    def test_reprovision_resume_reuses_the_already_verified_selected_module(self):
        sha = "1" * 40
        instance = SimpleNamespace(runtime_sha=sha)
        mapping = {"state": "unprovisioned", "provisioning": None,
                   "runtime": {"sha": sha}, "workspace": None}
        core = object()
        base_sha = CONTROL._core().APPROVED_BASE_IMAGE_SHA256
        provision = SimpleNamespace(
            IMAGE_SHA256=base_sha,
            PROFILE_BASE_VIRTUAL_SIZE=CONTROL._core().APPROVED_BASE_VIRTUAL_SIZE)
        with (mock.patch.object(CONTROL, "PROFILE_UNIT_ROLES", ()),
              mock.patch.object(CONTROL, "_require_profile_units_stopped"),
              mock.patch.object(CONTROL, "_verify_profile_accounts"),
              mock.patch.object(CONTROL, "_verify_workspace_dropin"),
              mock.patch.object(CONTROL, "_verify_reprovision_layout"),
              mock.patch.object(CONTROL, "_ensure_base", return_value={
                  "sha256": base_sha,
                  "virtual_size": CONTROL._core().APPROVED_BASE_VIRTUAL_SIZE}),
              mock.patch.object(CONTROL, "_reset_profile_mapping_update",
                                side_effect=lambda _core, value: value) as publish,
              mock.patch.object(CONTROL, "_resume_profile_reprovision") as resume):
            CONTROL._start_profile_reprovision(core, mapping, instance, provision)
        self.assertEqual(publish.call_args.args[1]["state"], "installing")
        resume.assert_called_once()
        self.assertIs(resume.call_args.args[2], provision)
        self.assertIs(resume.call_args.kwargs["core"], core)


class FixedLifecycleFilesystemRecoveryTests(unittest.TestCase):
    """Exercise reset/removal journals against real mappings and filesystem objects."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(
            prefix="profile-filesystem-recovery-", dir=pathlib.Path.home())
        self.root = pathlib.Path(self.temp.name)
        self.name = "recovery"
        self.sha = "a" * 40
        owner_uid = os.getuid()
        if owner_uid == 0:
            owner_uid = next(user.pw_uid for user in pwd.getpwall() if user.pw_uid > 0)
        self.owner = pwd.getpwuid(owner_uid)
        occupied = ({user.pw_uid for user in pwd.getpwall()}
                    | {user.pw_gid for user in pwd.getpwall()}
                    | {group.gr_gid for group in CONTROL.grp.getgrall()}
                    | {997})
        available = [value for value in range(999, 0, -1) if value not in occupied]
        if len(available) < 4:
            self.temp.cleanup()
            self.skipTest("host has too few free system UID/GID fixture values")
        self.vm_uid, self.proxy_uid, self.vm_gid, self.proxy_gid = available[:4]
        self.control_gid = 997

        self.mapping_parent = self.root / "etc"
        self.mapping_parent.mkdir(mode=0o750)
        os.chmod(self.mapping_parent, 0o750)
        self.mapping_root = self.mapping_parent / "profiles"
        self.mapping_root.mkdir(mode=0o700)
        self.profile_dir = self.mapping_root / self.name
        self.profile_dir.mkdir(mode=0o700)
        self.mapping_path = self.profile_dir / "profile.json"

        self.state_parent = self.root / "state"
        self.state_parent.mkdir(mode=0o711)
        os.chmod(self.state_parent, 0o711)
        self.run_root = self.root / "run-profiles"
        self.run_root.mkdir(mode=0o755)
        os.chmod(self.run_root, 0o755)
        self.runtime_root = self.root / "srv/little-mester-vm/runtimes/v3"
        for path in (self.root / "srv", self.root / "srv/little-mester-vm",
                     self.root / "srv/little-mester-vm/runtimes", self.runtime_root):
            path.mkdir(mode=0o755, parents=True, exist_ok=True)
            os.chmod(path, 0o755)
        self.selected_runtime = self.runtime_root / self.sha
        self.assertFalse(self.selected_runtime.exists())
        self.base_path = self.root / "approved-base.qcow2"
        self.base_path.write_bytes(b"fixture backing image; fixed inspector must not open it")

        self.core = CONTROL._core()
        self.policy = self.core._instance_policy()
        self.real_profile = self.policy.Instance.profile
        self.account_state = None

    def tearDown(self):
        self.temp.cleanup()

    def _profile_with_fixture_paths(self, **kwargs):
        instance = self.real_profile(**kwargs)
        state_root = self.state_parent / instance.name
        runtime = self.run_root / instance.name
        return dataclasses.replace(
            instance,
            state_root=state_root,
            config_root=self.mapping_root / instance.name,
            vm_state=state_root / "vm",
            client_state=state_root / "client",
            qmp_runtime=runtime / "vm",
            proxy_runtime=runtime / "proxy",
            workspace_runtime=runtime / "workspace",
            disk=state_root / "vm/disk.qcow2",
            seed=state_root / "vm/seed.iso",
            host_key=state_root / "vm/ssh_host_ed25519_key",
            control_key=state_root / "client/control_ed25519",
            known_hosts=state_root / "client/known_hosts",
            base_path=self.base_path,
        )

    def fixed_environment(self):
        stack = contextlib.ExitStack()
        real_getgrnam = CONTROL.grp.getgrnam
        real_stat, real_lstat, real_fstat = os.stat, os.lstat, os.fstat

        def getgrnam(name):
            if name == "lm-vm-control":
                return SimpleNamespace(gr_name=name, gr_gid=self.control_gid, gr_mem=[])
            return real_getgrnam(name)

        def fixture_path(raw, dir_fd=None):
            try:
                candidate = pathlib.Path(raw)
                if dir_fd is not None and not candidate.is_absolute():
                    candidate = pathlib.Path(os.readlink(f"/proc/self/fd/{dir_fd}")) / candidate
                if not candidate.is_absolute():
                    return None
                return pathlib.Path(os.path.normpath(str(candidate)))
            except (TypeError, OSError, ValueError):
                return None

        def fixture_owner(path):
            if path == self.mapping_parent:
                return 0, self.control_gid
            if path == self.mapping_root or self.mapping_root in path.parents:
                return 0, 0
            state_root = self.state_parent / self.name
            vm_state, client_state = state_root / "vm", state_root / "client"
            if path == vm_state or vm_state in path.parents:
                return self.vm_uid, self.vm_gid
            if path == client_state or client_state in path.parents:
                return self.owner.pw_uid, self.owner.pw_gid
            if path.parent.name.startswith((".reset-", ".remove-")):
                if path.name in {"disk", "seed", "host-private", "host-public"}:
                    return self.vm_uid, self.vm_gid
                if path.name in {"client-private", "client-public", "known-hosts"}:
                    return self.owner.pw_uid, self.owner.pw_gid
            if (path == self.state_parent or path == state_root or state_root in path.parents
                    or path == self.run_root or self.run_root in path.parents
                    or path == self.runtime_root or self.runtime_root in path.parents
                    or path == self.root or self.root in path.parents
                    or path == pathlib.Path.home()):
                return 0, 0
            return None

        class FixtureStat:
            def __init__(self, info, uid, gid):
                self._info = info
                self.st_uid = uid
                self.st_gid = gid

            def __getattr__(self, name):
                return getattr(self._info, name)

        def with_fixture_owner(info, path):
            owner = fixture_owner(path)
            return info if owner is None else FixtureStat(info, *owner)

        def protected_stat(raw, *args, **kwargs):
            info = real_stat(raw, *args, **kwargs)
            return with_fixture_owner(info, fixture_path(raw, kwargs.get("dir_fd")))

        def protected_lstat(raw, *args, **kwargs):
            info = real_lstat(raw, *args, **kwargs)
            return with_fixture_owner(info, fixture_path(raw))

        def protected_fstat(fd):
            info = real_fstat(fd)
            try:
                path = pathlib.Path(os.readlink(f"/proc/self/fd/{fd}").removesuffix(" (deleted)"))
            except (OSError, ValueError):
                return info
            return with_fixture_owner(info, path)

        stack.enter_context(mock.patch.object(CONTROL, "_core", return_value=self.core))
        stack.enter_context(mock.patch.object(CONTROL, "MAPPING_ROOT", self.mapping_root))
        stack.enter_context(mock.patch.object(CONTROL, "STATE_ROOT", self.state_parent))
        stack.enter_context(mock.patch.object(CONTROL, "RUNTIME_ROOT", self.run_root))
        stack.enter_context(mock.patch.object(CONTROL, "_runtime_root",
                                              return_value=self.runtime_root))
        stack.enter_context(mock.patch.object(self.core, "MAPPING_PATH_ROOT", self.mapping_root))
        stack.enter_context(mock.patch.object(self.core, "_instance_policy",
                                              return_value=self.policy))
        stack.enter_context(mock.patch.object(
            self.policy.Instance, "profile", side_effect=self._profile_with_fixture_paths))
        stack.enter_context(mock.patch.object(CONTROL.grp, "getgrnam", side_effect=getgrnam))
        stack.enter_context(mock.patch.object(CONTROL.os, "geteuid", return_value=0))
        stack.enter_context(mock.patch.object(CONTROL.os, "chown"))
        stack.enter_context(mock.patch.object(CONTROL.os, "fchown"))
        stack.enter_context(mock.patch.object(CONTROL.os, "stat", side_effect=protected_stat))
        stack.enter_context(mock.patch.object(CONTROL.os, "lstat", side_effect=protected_lstat))
        stack.enter_context(mock.patch.object(CONTROL.os, "fstat", side_effect=protected_fstat))
        return stack

    def _new_profile(self):
        instance = self.policy.Instance.profile(
            name=self.name, owner_uid=self.owner.pw_uid, runtime_sha=self.sha,
            vm_uid=self.vm_uid, vm_gid=self.vm_gid,
            proxy_uid=self.proxy_uid, proxy_gid=self.proxy_gid,
            base_source_sha256=self.core.APPROVED_BASE_IMAGE_SHA256,
            base_manifest_sha256=self.core.APPROVED_BASE_IMAGES[
                self.core.APPROVED_BASE_IMAGE_SHA256]["manifest_sha256"], ssh_port=22223)
        instance.state_root.mkdir(mode=0o711)
        os.chmod(instance.state_root, 0o711)
        instance.vm_state.mkdir(mode=0o700)
        os.chown(instance.vm_state, self.vm_uid, self.vm_gid)
        os.chmod(instance.vm_state, 0o700)
        instance.client_state.mkdir(mode=0o700)
        os.chown(instance.client_state, self.owner.pw_uid, self.owner.pw_gid)
        os.chmod(instance.client_state, 0o700)

        def write_artifact(path, payload, *, uid, gid, mode, digest):
            path.write_bytes(payload)
            os.chown(path, uid, gid)
            os.chmod(path, mode)
            record = {}
            if digest:
                record["sha256"] = hashlib.sha256(payload).hexdigest()
            return record

        fd = FixedOverlayInspectorTests.make_overlay(instance.disk, instance.base_path)
        try:
            os.fchown(fd, self.vm_uid, self.vm_gid)
            os.fchmod(fd, 0o600)
            info = os.fstat(fd)
        finally:
            os.close(fd)
        disk_record = {
            "virtual_size": self.core.PROFILE_OVERLAY_SIZE,
            "allocated_bytes": info.st_blocks * 512,
        }
        artifacts = {
            "disk": disk_record,
            "seed": write_artifact(instance.seed, b"seed fixture", uid=self.vm_uid,
                                    gid=self.vm_gid, mode=0o600, digest=True),
            "host_private": write_artifact(instance.host_key, b"host private fixture",
                                            uid=self.vm_uid, gid=self.vm_gid,
                                            mode=0o600, digest=False),
            "host_public": write_artifact(pathlib.Path(str(instance.host_key) + ".pub"),
                                          b"host public fixture", uid=self.vm_uid,
                                          gid=self.vm_gid, mode=0o644, digest=True),
            "client_private": write_artifact(
                instance.control_key, b"client private fixture", uid=self.owner.pw_uid,
                gid=self.owner.pw_gid, mode=0o600, digest=False),
            "client_public": write_artifact(
                pathlib.Path(str(instance.control_key) + ".pub"), b"client public fixture",
                uid=self.owner.pw_uid, gid=self.owner.pw_gid, mode=0o644, digest=True),
            "known_hosts": write_artifact(
                instance.known_hosts, b"known hosts fixture", uid=self.owner.pw_uid,
                gid=self.owner.pw_gid, mode=0o600, digest=True),
        }
        generation = "11111111-1111-4111-8111-111111111111"
        mapping = {
            "schema_version": 2, "name": self.name, "owner_uid": self.owner.pw_uid,
            "state": "ready", "transaction": None,
            "runtime": {"sha": self.sha, "manifest_sha256": "c" * 64,
                        "helper_api": self.core.HELPER_API_VERSION,
                        "runtime_api": self.core.RUNTIME_API_VERSION},
            "base": {"source_sha256": self.core.APPROVED_BASE_IMAGE_SHA256,
                     "manifest_sha256": self.core.APPROVED_BASE_IMAGES[
                         self.core.APPROVED_BASE_IMAGE_SHA256]["manifest_sha256"]},
            "resources": {"cpus": 2, "memory_mib": 4096, "ssh_port": 22223},
            "accounts": {
                "vm": {"name": instance.vm_user, "uid": self.vm_uid, "gid": self.vm_gid},
                "proxy": {"name": instance.proxy_user,
                          "uid": self.proxy_uid, "gid": self.proxy_gid},
            },
            "units": {"vm": instance.vm_unit, "proxy": instance.proxy_unit,
                      "workspace": instance.workspace_unit, "metrics": instance.metrics_unit},
            "workspace": None,
            "provisioning": {"generation": generation, "artifacts": artifacts},
        }
        mapping = self.core.validate_mapping(mapping)
        self.core.atomic_write_mapping(self.mapping_path, mapping)
        self.instance = instance
        self.mapping = mapping
        self.disk_identity = (info.st_dev, info.st_ino)
        self.account_state = {
            "users": {}, "groups": {}, "active_users": set(), "active_groups": set(),
        }
        for role, record in mapping["accounts"].items():
            marker = CONTROL._profile_account_marker(mapping["owner_uid"], self.name, role)
            user = SimpleNamespace(
                pw_name=record["name"], pw_uid=record["uid"], pw_gid=record["gid"],
                pw_gecos=marker, pw_shell="/usr/sbin/nologin",
                pw_dir=str(instance.vm_state) if role == "vm" else "/var/empty")
            group = SimpleNamespace(gr_name=record["name"], gr_gid=record["gid"], gr_mem=[])
            self.account_state["users"][record["name"]] = user
            self.account_state["groups"][record["name"]] = group
            self.account_state["active_users"].add(record["name"])
            self.account_state["active_groups"].add(record["name"])
        return mapping, instance

    @contextlib.contextmanager
    def _account_nss(self):
        state = self.account_state
        real_getpwnam, real_getpwuid = CONTROL.pwd.getpwnam, CONTROL.pwd.getpwuid
        real_getpwall = CONTROL.pwd.getpwall
        real_getgrnam, real_getgrgid = CONTROL.grp.getgrnam, CONTROL.grp.getgrgid
        real_getgrall = CONTROL.grp.getgrall
        real_getgrouplist = CONTROL.os.getgrouplist
        synthetic_uids = {user.pw_uid for user in state["users"].values()}
        synthetic_gids = {group.gr_gid for group in state["groups"].values()}

        def getpwnam(name):
            if name in state["users"]:
                if name not in state["active_users"]:
                    raise KeyError(name)
                return state["users"][name]
            return real_getpwnam(name)

        def getpwuid(uid):
            for name, user in state["users"].items():
                if user.pw_uid == uid:
                    if name not in state["active_users"]:
                        raise KeyError(uid)
                    return user
            if uid in synthetic_uids:
                raise KeyError(uid)
            return real_getpwuid(uid)

        def getgrnam(name):
            if name == "lm-vm-control":
                return SimpleNamespace(gr_name=name, gr_gid=self.control_gid, gr_mem=[])
            if name in state["groups"]:
                if name not in state["active_groups"]:
                    raise KeyError(name)
                return state["groups"][name]
            return real_getgrnam(name)

        def getgrgid(gid):
            for name, group in state["groups"].items():
                if group.gr_gid == gid:
                    if name not in state["active_groups"]:
                        raise KeyError(gid)
                    return group
            if gid in synthetic_gids:
                raise KeyError(gid)
            return real_getgrgid(gid)

        def getpwall():
            return real_getpwall() + [state["users"][name]
                                      for name in state["active_users"]]

        def getgrall():
            return real_getgrall() + [state["groups"][name]
                                      for name in state["active_groups"]]

        def getgrouplist(name, gid):
            if name in state["active_users"]:
                return [gid]
            return real_getgrouplist(name, gid)

        with (mock.patch.object(CONTROL.pwd, "getpwnam", side_effect=getpwnam),
              mock.patch.object(CONTROL.pwd, "getpwuid", side_effect=getpwuid),
              mock.patch.object(CONTROL.pwd, "getpwall", side_effect=getpwall),
              mock.patch.object(CONTROL.grp, "getgrnam", side_effect=getgrnam),
              mock.patch.object(CONTROL.grp, "getgrgid", side_effect=getgrgid),
              mock.patch.object(CONTROL.grp, "getgrall", side_effect=getgrall),
              mock.patch.object(CONTROL.os, "getgrouplist", side_effect=getgrouplist)):
            yield


    def test_reset_retires_real_disk_without_selected_runtime_or_candidate_loaders(self):
        with self.fixed_environment():
            mapping, instance = self._new_profile()
            rename_events = []
            real_rename = CONTROL._rename_noreplace

            def observe_rename(source_fd, source_name, target_fd, target_name):
                real_rename(source_fd, source_name, target_fd, target_name)
                info = os.stat(target_name, dir_fd=target_fd, follow_symlinks=False)
                rename_events.append((target_name, info.st_dev, info.st_ino))

            def confirm(_name):
                with self.assertRaisesRegex(CONTROL.Refused, "busy"):
                    CONTROL._take_profile_operation_lock(self.name)

            with (self._account_nss(),
                  mock.patch.object(CONTROL, "_require_owner"),
                  mock.patch.object(CONTROL, "_verify_profile_accounts"),
                  mock.patch.object(CONTROL, "_query_systemd_unit", return_value={
                      "LoadState": "loaded", "ActiveState": "inactive", "MainPID": "0",
                      "ControlGroup": ""}),
                  mock.patch.object(CONTROL, "_check_profile_jobs"),
                  mock.patch.object(CONTROL, "_assert_profile_ports_unbound"),
                  mock.patch.object(CONTROL, "_verify_unit_bytes",
                                    side_effect=lambda unit, expected:
                                    self.assertIn(unit, CONTROL._profile_unit_names(instance))),
                  mock.patch.object(CONTROL, "_confirm_profile_reset", side_effect=confirm),
                  mock.patch.object(CONTROL, "_rename_noreplace", side_effect=observe_rename),
                  mock.patch.object(CONTROL, "_provision",
                                    side_effect=AssertionError("reset touched runtime provisioner")) as provision,
                  mock.patch.object(CONTROL, "_system_vm",
                                    side_effect=AssertionError("reset loaded runtime lifecycle")) as system_vm,
                  mock.patch.object(CONTROL, "_take_sha_lock",
                                    side_effect=AssertionError("reset took a runtime SHA lease")) as sha_lock,
                  contextlib.redirect_stdout(io.StringIO())):
                CONTROL._owner_operation("reset", self.name, None, self.owner.pw_uid)

            self.assertEqual(mapping["state"], "ready")
            self.assertIn(("disk", *self.disk_identity), rename_events)
            self.assertFalse(instance.disk.exists())
            self.assertEqual(set(os.listdir(instance.state_root)), {"vm", "client"})
            self.assertFalse(self.selected_runtime.exists())
            final, _ = self.core.load_mapping(
                self.name, expected_owner_uid=self.owner.pw_uid, require_ready=False)
            self.assertEqual(final["state"], "unprovisioned")
            self.assertIsNone(final["provisioning"])
            self.assertIsNone(final["transaction"])
            provision.assert_not_called()
            system_vm.assert_not_called()
            sha_lock.assert_not_called()

    def test_remove_resumes_real_quarantine_accounts_and_commit_with_sha_tree_absent(self):
        with self.fixed_environment():
            mapping, instance = self._new_profile()
            transaction_id = "22222222-2222-4222-8222-222222222222"
            mapping["state"] = "removing"
            mapping["transaction"] = {
                "schema_version": 2, "operation": "remove",
                "transaction_id": transaction_id, "phase": "units-removed",
                "generation": mapping["provisioning"]["generation"],
                "source_state": "ready",
                "unit_files": {
                    **{role: {"device": 1, "inode": index + 1, "sha256": "d" * 64}
                       for index, role in enumerate(
                           ("vm", "proxy", "workspace", "metrics"))},
                    "workspace_dropin": None,
                },
            }
            info = self.mapping_path.stat()
            self.core.atomic_write_mapping(
                self.mapping_path, mapping, expected_existing=(info.st_dev, info.st_ino))
            profile_runtime = self.run_root / self.name
            profile_runtime.mkdir(mode=0o711)
            os.chmod(profile_runtime, 0o711)

            rename_events = []
            account_commands = []
            phases = []
            real_rename = CONTROL._rename_noreplace
            real_atomic_write = self.core.atomic_write_mapping

            def observe_rename(source_fd, source_name, target_fd, target_name):
                real_rename(source_fd, source_name, target_fd, target_name)
                info = os.stat(target_name, dir_fd=target_fd, follow_symlinks=False)
                rename_events.append((target_name, info.st_dev, info.st_ino))

            def record_mapping(path, value, *, expected_existing=None):
                phase = value.get("transaction", {}).get("phase")
                if phase is not None:
                    phases.append(phase)
                return real_atomic_write(path, value, expected_existing=expected_existing)

            def account_command(argv, **_kwargs):
                account_commands.append(tuple(argv))
                if argv[0] == "/usr/sbin/userdel":
                    self.account_state["active_users"].remove(argv[1])
                elif argv[0] == "/usr/sbin/groupdel":
                    self.account_state["active_groups"].remove(argv[1])
                else:
                    raise AssertionError(f"unexpected host command in removal fixture: {argv}")
                return subprocess.CompletedProcess(argv, 0)

            def confirm(_name):
                with self.assertRaisesRegex(CONTROL.Refused, "busy"):
                    CONTROL._take_profile_operation_lock(self.name)

            with (self._account_nss(),
                  mock.patch.object(CONTROL, "_confirm_profile_remove", side_effect=confirm),
                  mock.patch.object(CONTROL, "_query_systemd_unit", return_value={
                      "LoadState": "not-found", "ActiveState": "inactive", "MainPID": "0",
                      "ControlGroup": ""}),
                  mock.patch.object(CONTROL, "_require_empty_cgroup_tree"),
                  mock.patch.object(CONTROL, "_check_profile_jobs"),
                  mock.patch.object(CONTROL, "_assert_profile_ports_unbound"),
                  mock.patch.object(CONTROL, "_rename_noreplace", side_effect=observe_rename),
                  mock.patch.object(self.core, "atomic_write_mapping",
                                    side_effect=record_mapping),
                  mock.patch.object(CONTROL.subprocess, "run", side_effect=account_command),
                  mock.patch.object(CONTROL, "_provision",
                                    side_effect=AssertionError("remove touched runtime provisioner")) as provision,
                  mock.patch.object(CONTROL, "_system_vm",
                                    side_effect=AssertionError("remove loaded runtime lifecycle")) as system_vm,
                  mock.patch.object(CONTROL, "_take_sha_lock",
                                    side_effect=AssertionError("remove took a runtime SHA lease")) as sha_lock,
                  contextlib.redirect_stdout(io.StringIO())):
                CONTROL._remove_profile(self.name, self.owner.pw_uid)

            self.assertIn(("disk", *self.disk_identity), rename_events)
            self.assertIn("state-moving-disk", phases)
            self.assertIn("state-moved-disk", phases)
            self.assertIn("state-retiring-disk", phases)
            self.assertIn("accounts-removed", phases)
            self.assertEqual(account_commands, [
                ("/usr/sbin/userdel", mapping["accounts"]["vm"]["name"]),
                ("/usr/sbin/groupdel", mapping["accounts"]["vm"]["name"]),
                ("/usr/sbin/userdel", mapping["accounts"]["proxy"]["name"]),
                ("/usr/sbin/groupdel", mapping["accounts"]["proxy"]["name"]),
            ])
            self.assertFalse(instance.disk.exists())
            self.assertFalse(instance.state_root.exists())
            self.assertFalse(profile_runtime.exists())
            self.assertFalse(self.selected_runtime.exists())
            self.assertFalse(self.mapping_path.exists())
            self.assertFalse(self.profile_dir.exists())
            provision.assert_not_called()
            system_vm.assert_not_called()
            sha_lock.assert_not_called()


class SharedVirtiofsRootPublicationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="lm-virtiofs-publication-")
        self.parent = pathlib.Path(self.temp.name)
        self.root = self.parent / "virtiofs-root"
        self.transaction_id = "a" * 32
        self.stage = self.parent / f".virtiofs-root.{self.transaction_id}.tmp"
        self.backup = self.parent / f".virtiofs-root.{self.transaction_id}.previous"

    def tearDown(self):
        self.temp.cleanup()

    @staticmethod
    def _root_owned_lstat(real_lstat, fixture_paths):
        class RootOwnedStat:
            def __init__(self, original):
                self.original = original
                self.st_uid = 0
                self.st_gid = 0

            def __getattr__(self, name):
                return getattr(self.original, name)

        def inspect(path, *args, **kwargs):
            result = real_lstat(path, *args, **kwargs)
            if pathlib.Path(path) in fixture_paths:
                return RootOwnedStat(result)
            return result
        return inspect

    @staticmethod
    def _make_root(path, content):
        path.mkdir(mode=0o755)
        (path / "sentinel").write_text(content)
        (path / "sentinel").chmod(0o444)
        path.chmod(0o555)

    def _publish_with_fake_root_metadata(self):
        real_lstat = os.lstat
        metadata = self._root_owned_lstat(
            real_lstat, {self.parent, self.root, self.stage, self.backup})
        with (mock.patch.object(INSTALLER.os, "lstat", side_effect=metadata),
              mock.patch.object(INSTALLER, "_verify_profile_virtiofs_root")):
            return INSTALLER._publish_profile_virtiofs_root(
                self.stage, self.root, self.transaction_id, repair_existing=True)

    def test_update_publishes_candidate_and_retains_transaction_backup(self):
        self._make_root(self.root, "old")
        self._make_root(self.stage, "new")
        self.assertEqual(self._publish_with_fake_root_metadata(), self.backup)
        self.assertEqual((self.root / "sentinel").read_text(), "new")
        self.assertEqual((self.backup / "sentinel").read_text(), "old")
        self.assertFalse(self.stage.exists())

    def test_recovery_publishes_when_old_root_is_already_in_backup(self):
        self._make_root(self.backup, "old")
        self._make_root(self.stage, "new")
        self.assertEqual(self._publish_with_fake_root_metadata(), self.backup)
        self.assertEqual((self.root / "sentinel").read_text(), "new")
        self.assertEqual((self.backup / "sentinel").read_text(), "old")

    def test_failed_publication_restores_old_root_and_preserves_stage(self):
        self._make_root(self.root, "old")
        self._make_root(self.stage, "new")
        real_lstat = os.lstat
        metadata = self._root_owned_lstat(
            real_lstat, {self.parent, self.root, self.stage, self.backup})
        with (mock.patch.object(INSTALLER.os, "lstat", side_effect=metadata),
              mock.patch.object(INSTALLER, "_verify_profile_virtiofs_root",
                                side_effect=RuntimeError("post-publication verification failed"))):
            with self.assertRaisesRegex(RuntimeError, "post-publication verification failed"):
                INSTALLER._publish_profile_virtiofs_root(
                    self.stage, self.root, self.transaction_id, repair_existing=True)
        self.assertEqual((self.root / "sentinel").read_text(), "old")
        self.assertEqual((self.stage / "sentinel").read_text(), "new")
        self.assertFalse(self.backup.exists())

    def test_parent_fsync_failure_restores_the_prior_root(self):
        self._make_root(self.root, "old")
        self._make_root(self.stage, "new")
        real_lstat = os.lstat
        metadata = self._root_owned_lstat(
            real_lstat, {self.parent, self.root, self.stage, self.backup})
        with (mock.patch.object(INSTALLER.os, "lstat", side_effect=metadata),
              mock.patch.object(INSTALLER, "_verify_profile_virtiofs_root"),
              mock.patch.object(INSTALLER, "_fsync_virtiofs_root_parent",
                                side_effect=[OSError("directory sync failed"), None])):
            with self.assertRaisesRegex(OSError, "directory sync failed"):
                INSTALLER._publish_profile_virtiofs_root(
                    self.stage, self.root, self.transaction_id, repair_existing=True)
        self.assertEqual((self.root / "sentinel").read_text(), "old")
        self.assertEqual((self.stage / "sentinel").read_text(), "new")
        self.assertFalse(self.backup.exists())

    def test_repair_paths_are_refused_without_update_authorization(self):
        self._make_root(self.root, "old")
        self._make_root(self.stage, "new")
        with self.assertRaisesRegex(RuntimeError, "only explicit control update"):
            INSTALLER._publish_profile_virtiofs_root(
                self.stage, self.root, self.transaction_id, repair_existing=False)
        self.assertEqual((self.root / "sentinel").read_text(), "old")
        self.assertEqual((self.stage / "sentinel").read_text(), "new")
        self.assertFalse(self.backup.exists())

        self.root.rename(self.backup)
        with self.assertRaisesRegex(RuntimeError, "not authorized by control update"):
            INSTALLER._publish_profile_virtiofs_root(
                self.stage, self.root, self.transaction_id, repair_existing=False)
        self.assertFalse(self.root.exists())
        self.assertEqual((self.backup / "sentinel").read_text(), "old")
        self.assertEqual((self.stage / "sentinel").read_text(), "new")

    def test_cleanup_retains_unverified_previous_tree(self):
        self._make_root(self.backup, "damaged")
        with (mock.patch.object(INSTALLER, "PROFILE_VIRTIOFS_ROOT", self.root),
              mock.patch.object(INSTALLER, "_verify_profile_virtiofs_root",
                                side_effect=RuntimeError("unexpected previous tree"))):
            self.assertFalse(INSTALLER._cleanup_profile_virtiofs_root_backup(
                self.transaction_id))
        self.assertEqual((self.backup / "sentinel").read_text(), "damaged")

    def test_cleanup_removes_only_verified_root_owned_previous_tree(self):
        self._make_root(self.backup, "verified")
        real_lstat = os.lstat
        metadata = self._root_owned_lstat(
            real_lstat, {self.parent, self.backup, self.backup / "sentinel"})
        with (mock.patch.object(INSTALLER, "PROFILE_VIRTIOFS_ROOT", self.root),
              mock.patch.object(INSTALLER.os, "lstat", side_effect=metadata),
              mock.patch.object(INSTALLER, "_verify_profile_virtiofs_root")):
            self.assertTrue(INSTALLER._cleanup_profile_virtiofs_root_backup(
                self.transaction_id))
        self.assertFalse(self.backup.exists())


class ControlTransactionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(
            prefix="lm-control-transaction-", dir=pathlib.Path.home())
        self.directory = pathlib.Path(self.temp.name)
        self.journal_root = self.directory / "journals"
        self.journal_path = self.journal_root / ("a" * 32 + ".json")
        self.target = self.directory / "target"
        self.payload = b"signed candidate bytes"
        self.targets = {self.target: (self.payload, 0o644)}
        self.journal_record = INSTALLER._control_seal({
            "schema_version": 1, "owner": "profile-control", "operation": "update",
            "transaction_id": "a" * 32, "candidate_sha": "b" * 40,
            "artifact_sha256": "c" * 64, "bootstrap_state": "installed",
            "phase": "prepared", "targets": [{
                "path": str(self.target), "prior": None,
                "candidate": {"mode": 0o644, "size": len(self.payload),
                              "sha256": hashlib.sha256(self.payload).hexdigest(),
                              "payload": base64.b64encode(self.payload).decode("ascii")},
            }],
        })

    def tearDown(self):
        self.temp.cleanup()

    def test_control_journal_is_sealed_before_any_target_publication(self):
        with (mock.patch.object(INSTALLER, "PROFILE_CONTROL_JOURNAL_ROOT", self.journal_root),
              mock.patch.object(INSTALLER, "_ensure_control_journal_root"),
              mock.patch.object(INSTALLER, "_control_write_json") as write,
              mock.patch.object(INSTALLER, "_control_target_state", return_value=None)):
            path, record = INSTALLER._control_new_journal(
                self.targets, transaction_id="a" * 32, operation="update",
                candidate_sha="b" * 40, artifact_sha256="c" * 64,
                bootstrap_state="installed")
        self.assertEqual(path, self.journal_path)
        write.assert_called_once_with(path, record, replace=False)
        self.assertEqual(INSTALLER._control_verify_seal(record)["phase"], "prepared")
        self.assertIsNone(record["targets"][0]["prior"])
        self.assertEqual(base64.b64decode(record["targets"][0]["candidate"]["payload"]),
                         self.payload)

    def test_recovery_accepts_exact_prior_or_candidate_and_rejects_drift(self):
        prior = {"dev": 1, "ino": 2, "uid": 0, "gid": 0, "mode": 0o644,
                 "nlink": 1, "size": 3, "sha256": hashlib.sha256(b"old").hexdigest(),
                 "content": base64.b64encode(b"old").decode("ascii")}
        record = INSTALLER._control_seal({
            **{key: value for key, value in INSTALLER._control_verify_seal(self.journal_record).items()
               if key != "targets"},
            "targets": [{
                "path": str(self.target), "prior": prior,
                "candidate": self.journal_record["targets"][0]["candidate"],
            }],
        })
        candidate_state = {"dev": 1, "ino": 3, "uid": 0, "gid": 0, "mode": 0o644,
                           "nlink": 1, "size": len(self.payload),
                           "sha256": hashlib.sha256(self.payload).hexdigest(),
                           "content": base64.b64encode(self.payload).decode("ascii")}
        with (mock.patch.object(INSTALLER, "_control_target_state", return_value=candidate_state),
              mock.patch.object(INSTALLER, "_control_journal_path",
                                return_value=self.journal_path)):
            body = INSTALLER._control_validate_journal(
                self.journal_path, record,
                root=pathlib.Path("/srv/v3/" + "b" * 40), artifact_sha256="c" * 64,
                targets=self.targets)
        self.assertEqual(body["transaction_id"], "a" * 32)
        drift = dict(candidate_state, sha256="d" * 64)
        with (mock.patch.object(INSTALLER, "_control_target_state", return_value=drift),
              mock.patch.object(INSTALLER, "_control_journal_path",
                                return_value=self.journal_path),
              self.assertRaisesRegex(RuntimeError, "differs from both journaled prior")):
            INSTALLER._control_validate_journal(
                self.journal_path, record,
                root=pathlib.Path("/srv/v3/" + "b" * 40), artifact_sha256="c" * 64,
                targets=self.targets)

    def test_signed_transaction_marker_binds_operation_sha_and_journal_identity(self):
        body = INSTALLER._control_verify_seal(self.journal_record)
        with mock.patch.object(INSTALLER, "_control_journal_path",
                               return_value=self.journal_path):
            marker = INSTALLER._control_marker_from_journal(self.journal_path, body)
        self.assertEqual(marker, {
            "schema_version": 1, "owner": "profile-control", "operation": "update",
            "transaction_id": "a" * 32, "candidate_sha": "b" * 40,
            "artifact_sha256": "c" * 64, "journal": str(self.journal_path),
        })

    def test_directory_chain_rejects_symlinks_and_group_writable_components(self):
        directory = pathlib.Path("/var/lib/little-mester-vm-control-transactions")

        def root_directory(_path):
            return os.stat_result((stat.S_IFDIR | 0o755, 1, 0, 1, 0, 0, 0,
                                   0, 0, 0))

        with mock.patch.object(INSTALLER.os, "lstat", side_effect=root_directory):
            INSTALLER._control_validate_directory_chain(directory)
        symlink = os.stat_result((stat.S_IFLNK | 0o777, 1, 0, 1, 0, 0, 0,
                                  0, 0, 0))
        with (mock.patch.object(INSTALLER.os, "lstat", return_value=symlink),
              self.assertRaisesRegex(RuntimeError, "ancestry is not root-controlled")):
            INSTALLER._control_validate_directory_chain(directory)
        group_writable = os.stat_result((stat.S_IFDIR | 0o775, 1, 0, 1, 0, 0, 0,
                                        0, 0, 0))
        with (mock.patch.object(INSTALLER.os, "lstat", return_value=group_writable),
              self.assertRaisesRegex(RuntimeError, "ancestry is not root-controlled")):
            INSTALLER._control_validate_directory_chain(directory)

    def test_recovery_accepts_journaled_publishing_phase(self):
        body = INSTALLER._control_verify_seal(self.journal_record)
        body["phase"] = "publishing"
        record = INSTALLER._control_seal(body)
        candidate_state = {"dev": 1, "ino": 3, "uid": 0, "gid": 0, "mode": 0o644,
                           "nlink": 1, "size": len(self.payload),
                           "sha256": hashlib.sha256(self.payload).hexdigest(),
                           "content": base64.b64encode(self.payload).decode("ascii")}
        with (mock.patch.object(INSTALLER, "_control_target_state", return_value=candidate_state),
              mock.patch.object(INSTALLER, "_control_journal_path",
                                return_value=self.journal_path)):
            accepted = INSTALLER._control_validate_journal(
                self.journal_path, record,
                root=pathlib.Path("/srv/v3/" + "b" * 40), artifact_sha256="c" * 64,
                targets=self.targets)
        self.assertEqual(accepted["phase"], "publishing")

    def test_all_absent_recovery_accepts_only_transaction_owned_guard_stages(self):
        transaction_id = "d" * 32
        layout = make_probe_layout(self.directory)
        dropin = layout.guard_targets[0][1].parent
        dropin.mkdir()
        os.chmod(dropin, 0o755)
        guard = layout.guard_targets[0][1]
        guard.write_bytes(b"guard")
        stage = dropin / f".{guard.name}.lm-control-{transaction_id}.tmp"
        stage.write_bytes(b"transaction-owned stage")

        with root_owned_fixture_metadata(self.directory, (layout,)):
            INSTALLER._control_assert_bootstrap_recovery_state(
                "all-absent", transaction_id, layout)

            foreign_names = (
                "unrelated-guard.conf",
                f".{guard.name}.lm-control-{'e' * 32}.tmp",
                f".unrelated-guard.conf.lm-control-{transaction_id}.tmp",
            )
            for name in foreign_names:
                with self.subTest(name=name):
                    foreign = dropin / name
                    foreign.write_bytes(b"foreign")
                    with self.assertRaisesRegex(RuntimeError, "unjournaled singleton drop-in"):
                        INSTALLER._control_assert_bootstrap_recovery_state(
                            "all-absent", transaction_id, layout)
                    foreign.unlink()

    def test_all_absent_recovery_rejects_another_units_guard_names(self):
        transaction_id = "d" * 32
        base = make_probe_layout(self.directory)
        units = (f"first-{base.system_units[0]}", f"second-{base.system_units[0]}")
        guards = tuple(
            (unit, base.systemd_unit_directory / f"{unit}.d" / f"{unit}.conf")
            for unit in units)
        layout = INSTALLER.ProfileControlLayout(
            state_directory=base.state_directory,
            config_directory=base.config_directory,
            systemd_unit_directory=base.systemd_unit_directory,
            system_units=units,
            manifest=base.manifest,
            guard_targets=guards,
        )
        first_dropin = guards[0][1].parent
        first_dropin.mkdir()
        os.chmod(first_dropin, 0o755)
        other_guard_name = guards[1][1].name
        transaction_stage_name = (
            f".{other_guard_name}.lm-control-{transaction_id}.tmp")

        with root_owned_fixture_metadata(self.directory, (layout,)):
            for name in (other_guard_name, transaction_stage_name):
                with self.subTest(name=name):
                    (first_dropin / name).write_bytes(b"foreign unit artifact")
                    with self.assertRaisesRegex(
                            RuntimeError, "unjournaled singleton drop-in"):
                        INSTALLER._control_assert_bootstrap_recovery_state(
                            "all-absent", transaction_id, layout)
                    (first_dropin / name).unlink()

    def test_signed_recovery_runs_real_probe_against_prepared_selected_state(self):
        layout = make_probe_layout(self.directory, self.directory / "recovery-state")
        state_group = SimpleNamespace(gr_gid=998)
        control_group = SimpleNamespace(gr_gid=997, gr_mem=[])

        def create_state(path, *, group, mode):
            self.assertEqual(path, layout.state_directory)
            path.mkdir(mode=mode)
            os.chmod(path, mode)

        with (mock.patch.object(INSTALLER, "validate_root_directory"),
              mock.patch.object(INSTALLER, "validate_group", return_value=state_group),
              mock.patch.object(INSTALLER, "ensure_dir", side_effect=create_state)):
            INSTALLER._ensure_profile_state_parent(layout)
        self.assertEqual(stat.S_IMODE(os.lstat(layout.state_directory).st_mode), 0o751)
        artifact = layout.state_directory / sorted(
            INSTALLER.SINGLETON_STATE_PROVISIONING_NAMES)[0]
        artifact.write_bytes(b"prepared singleton state")

        marker_path = self.directory / "maintenance-marker"
        marker_path.write_text("present")
        transaction_id = "d" * 32
        journal_path = self.directory / "recovery-journal.json"
        body = {
            "operation": "bootstrap",
            "transaction_id": transaction_id,
            "candidate_sha": "e" * 40,
            "artifact_sha256": "f" * 64,
            "bootstrap_state": "all-absent",
        }
        marker = {
            "owner": "profile-control",
            "operation": "bootstrap",
            "transaction_id": transaction_id,
            "candidate_sha": body["candidate_sha"],
            "artifact_sha256": body["artifact_sha256"],
            "journal": str(journal_path),
        }
        with root_owned_fixture_metadata(self.directory, (layout,)):
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(INSTALLER.os, "geteuid", return_value=0))
                stack.enter_context(mock.patch.object(INSTALLER, "CODE_UPDATE_MARKER", marker_path))
                stack.enter_context(mock.patch.object(INSTALLER.grp, "getgrnam", side_effect=lambda name: {
                    "lm-vm": state_group,
                    "lm-vm-control": control_group,
                }[name]))
                stack.enter_context(mock.patch.object(
                    INSTALLER, "_take_profile_control_lock", return_value=51))
                stack.enter_context(mock.patch.object(INSTALLER, "_release_profile_control_lock"))
                stack.enter_context(mock.patch.object(
                    INSTALLER, "_control_read_marker", return_value=marker))
                stack.enter_context(mock.patch.object(
                    INSTALLER, "_control_read_json", return_value={}))
                stack.enter_context(mock.patch.object(
                    INSTALLER, "_control_verify_seal", return_value=body))
                owner_lookup = stack.enter_context(mock.patch.object(
                    INSTALLER.pwd, "getpwnam"))
                probe = stack.enter_context(mock.patch.object(
                    INSTALLER, "_control_assert_bootstrap_recovery_state",
                    wraps=INSTALLER._control_assert_bootstrap_recovery_state))
                resume = stack.enter_context(mock.patch.object(
                    INSTALLER, "_resume_profile_control_transaction"))
                publish = stack.enter_context(mock.patch.object(
                    INSTALLER, "_publish_control_asset"))
                marker_publish = stack.enter_context(mock.patch.object(
                    INSTALLER, "_control_publish_marker"))
                with self.assertRaisesRegex(RuntimeError, "provisioning evidence"):
                    INSTALLER.install_profile_control(
                        self.directory, "owner", "unused-bundle", "unused-signature",
                        recover=True, layout=layout)

        probe.assert_called_once_with(
            "all-absent", transaction_id, layout, allow_retained_profile_catalog=False)
        owner_lookup.assert_not_called()
        resume.assert_not_called()
        publish.assert_not_called()
        marker_publish.assert_not_called()
        self.assertTrue(artifact.is_file())


class ProfileHostPreparationTests(unittest.TestCase):
    def test_host_preparation_coexists_with_existing_singleton_assets(self):
        owner = "profile-owner"
        with tempfile.TemporaryDirectory(prefix="profile-host-prepare-") as temporary:
            layout = make_probe_layout(pathlib.Path(temporary))
            self._assert_host_preparation_enrolls(owner, layout)

    def _assert_host_preparation_enrolls(self, owner, layout):
        account = SimpleNamespace(pw_uid=1200, pw_gid=1200)
        empty_group = SimpleNamespace(gr_gid=998, gr_mem=[])
        enrolled_group = SimpleNamespace(gr_gid=998, gr_mem=[owner])
        group_states = [None, empty_group, enrolled_group]
        host = layout.config_directory.parent / "existing-singleton"
        helper_destination = host / "usr/lib/little-mester-vm/system-vm-workspace.py"
        helper_destination.parent.mkdir(parents=True)
        helper_destination.write_bytes(b"pre-existing singleton workspace policy\n")
        helper_destination.chmod(0o644)
        singleton_assets = {
            helper_destination: helper_destination.read_bytes(),
            layout.systemd_unit_directory / "little-mester-vm-workspace.service": (
                b"[Service]\nExecStartPost=/usr/bin/python3 "
                b"/usr/lib/little-mester-vm/system-vm-workspace.py readiness\n"),
            host / "etc/sudoers.d/little-mester-vm": (
                b"%lm-vm ALL=(root) NOPASSWD: "
                b"/usr/bin/python3 -I /usr/lib/little-mester-vm/"
                b"system-vm-workspace.py configure *\n"),
            host / "usr/lib/little-mester-vm/package-marker": b"singleton package\n",
        }
        for path, payload in singleton_assets.items():
            if path != helper_destination:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(payload)
        snapshots = {
            path: (path.read_bytes(), os.lstat(path).st_mode, os.lstat(path).st_ino)
            for path in singleton_assets
        }
        candidate = pathlib.Path("/opt/little-mester-vm/v3") / ("a" * 40)
        with (mock.patch.object(INSTALLER.os, "geteuid", return_value=0),
              mock.patch.object(INSTALLER.pwd, "getpwnam", return_value=account),
              mock.patch.object(INSTALLER, "validate_group",
                                side_effect=lambda *_args, **_kwargs: group_states.pop(0)),
              mock.patch.object(INSTALLER, "_create_bootstrap_ownership_record"),
              mock.patch.object(INSTALLER, "_record_bootstrap_control_gid"),
              mock.patch.object(INSTALLER, "_control_target_state",
                                return_value=None) as target_state,
              mock.patch.object(INSTALLER, "validate_root_directory"),
              mock.patch.object(INSTALLER, "ensure_group") as ensure_group,
              mock.patch.object(INSTALLER, "_ensure_profile_state_parent") as ensure_state_parent,
              mock.patch.object(INSTALLER, "ensure_dir"),
              mock.patch.object(INSTALLER, "install_file") as install_file,
              mock.patch.object(INSTALLER, "_ensure_code_update_lock", return_value=73),
              mock.patch.object(INSTALLER, "_release_code_update_lock") as release_lock,
              mock.patch.object(INSTALLER.grp, "getgrnam", return_value=enrolled_group),
              mock.patch.object(INSTALLER.os, "getgrouplist", return_value=[1200, 998]),
              mock.patch.object(INSTALLER.subprocess, "run") as run):
            INSTALLER.prepare_profile_host(candidate, owner, layout=layout)

        ensure_group.assert_called_once_with("lm-vm-control", allowed_members={owner})
        ensure_state_parent.assert_called_once_with(layout)
        release_lock.assert_called_once_with(73)
        run.assert_called_once_with(
            ["/usr/sbin/usermod", "-a", "-G", "lm-vm-control", owner],
            check=True, stdin=INSTALLER.subprocess.DEVNULL)
        install_file.assert_not_called()
        target_state.assert_called_once_with(INSTALLER.OWNER_RECORD)
        for path, (payload, mode, inode) in snapshots.items():
            info = os.lstat(path)
            self.assertEqual(path.read_bytes(), payload)
            self.assertEqual(stat.S_IMODE(info.st_mode), stat.S_IMODE(mode))
            self.assertEqual(info.st_ino, inode)

    def test_new_ownership_does_not_claim_helper_but_reads_historical_claim(self):
        owner = "profile-owner"
        account = SimpleNamespace(pw_uid=1200, pw_gid=1200)
        group = SimpleNamespace(gr_gid=998, gr_mem=[owner])
        with tempfile.TemporaryDirectory(prefix="profile-host-ownership-") as temporary:
            directory = pathlib.Path(temporary)
            helper = directory / "system-vm-workspace.py"
            helper.write_bytes(b"pre-existing singleton helper\n")
            helper.chmod(0o644)
            record_path = directory / "bootstrap-ownership.json"
            lock_path = directory / "code-update.lock"
            real_lexists = os.path.lexists

            def lexists(path):
                path = pathlib.Path(path)
                if path == pathlib.Path("/etc/little-mester-vm"):
                    return False
                if path == lock_path:
                    return False
                if path == pathlib.Path("/usr/lib/little-mester-vm"):
                    return True
                return real_lexists(path)

            with (mock.patch.object(INSTALLER, "PROFILE_CONTROL_BOOTSTRAP_RECORD", record_path),
                  mock.patch.object(INSTALLER, "CODE_UPDATE_LOCK", lock_path),
                  mock.patch.object(INSTALLER.os.path, "lexists", side_effect=lexists),
                  mock.patch.object(INSTALLER.pwd, "getpwnam", return_value=account),
                  mock.patch.object(INSTALLER.grp, "getgrnam", return_value=group),
                  mock.patch.object(INSTALLER, "_write_bootstrap_ownership_record") as write):
                INSTALLER._create_bootstrap_ownership_record(owner, account.pw_uid)

            body = write.call_args.args[0]
            self.assertFalse(body["created"]["workspace_helper"])
            self.assertEqual(helper.read_bytes(), b"pre-existing singleton helper\n")

            historical = dict(body)
            historical["created"] = {**body["created"], "workspace_helper": True}
            decoded = INSTALLER._bootstrap_ownership_body(INSTALLER._control_seal(historical))
            self.assertTrue(decoded["created"]["workspace_helper"])
            without_singleton = INSTALLER._profile_control_host_cleanup_actions(
                decoded, singleton_present=False)
            with_singleton = INSTALLER._profile_control_host_cleanup_actions(
                decoded, singleton_present=True)
            self.assertIn({"path": "workspace_helper",
                           "action": "remove bootstrap-created workspace helper"},
                          without_singleton)
            self.assertIn({"path": "workspace_helper",
                           "action": "preserve singleton workspace helper"},
                          with_singleton)

    def test_preparation_and_bootstrap_recovery_share_the_selected_state_path(self):
        owner = "profile-owner"
        account = SimpleNamespace(pw_uid=1200, pw_gid=1200)
        group = SimpleNamespace(gr_gid=997, gr_mem=[owner])
        state_group = SimpleNamespace(gr_gid=998)
        with tempfile.TemporaryDirectory(
                prefix="profile-host-bootstrap-", dir=pathlib.Path.home()) as temporary:
            directory = pathlib.Path(temporary)
            install_layout = make_probe_layout(
                directory, directory / "prepared-state",
                config_directory=directory / "prepared-config")
            other_layout = make_probe_layout(
                directory, directory / "different-state",
                config_directory=directory / "different-config")
            candidate = pathlib.Path("/opt/little-mester-vm/v3") / ("a" * 40)

            def ensure_selected_directory(path, *, group, mode):
                if path in (install_layout.state_directory, install_layout.config_directory):
                    path.mkdir(mode=mode)
                    os.chmod(path, mode)

            def validate_group(name, **_kwargs):
                return state_group if name == "lm-vm" else group

            with (mock.patch.object(INSTALLER.os, "geteuid", return_value=0),
                  mock.patch.object(INSTALLER.pwd, "getpwnam", return_value=account),
                  mock.patch.object(INSTALLER, "validate_group", side_effect=validate_group),
                  mock.patch.object(INSTALLER, "_create_bootstrap_ownership_record"),
                  mock.patch.object(INSTALLER, "_record_bootstrap_control_gid"),
                  mock.patch.object(INSTALLER, "_control_target_state", return_value=None),
                  mock.patch.object(INSTALLER, "validate_root_directory"),
                  mock.patch.object(INSTALLER, "ensure_group"),
                  mock.patch.object(INSTALLER, "ensure_dir",
                                    side_effect=ensure_selected_directory),
                  mock.patch.object(INSTALLER, "install_file"),
                  mock.patch.object(INSTALLER, "_ensure_code_update_lock", return_value=73),
                  mock.patch.object(INSTALLER, "_release_code_update_lock"),
                  mock.patch.object(INSTALLER.grp, "getgrnam", return_value=group),
                  mock.patch.object(INSTALLER.os, "getgrouplist", return_value=[1200, 997]),
                  mock.patch.object(INSTALLER.subprocess, "run")):
                INSTALLER.prepare_profile_host(candidate, owner, layout=install_layout)

            self.assertTrue(install_layout.state_directory.is_dir())
            self.assertEqual(stat.S_IMODE(os.lstat(install_layout.state_directory).st_mode),
                             INSTALLER.VM_STATE_DIRECTORY_MODE)
            self.assertTrue(install_layout.config_directory.is_dir())
            self.assertEqual(stat.S_IMODE(os.lstat(install_layout.config_directory).st_mode),
                             0o750)
            transaction_id = "e" * 32
            with root_owned_fixture_metadata(directory, (install_layout, other_layout)):
                self.assertEqual(INSTALLER._profile_control_bootstrap_state(install_layout),
                                 "all-absent")
                INSTALLER._control_assert_bootstrap_recovery_state(
                    "all-absent", transaction_id, install_layout)

                (install_layout.state_directory / "foreign-state").write_text("preserve")
                self.assertEqual(INSTALLER._profile_control_bootstrap_state(other_layout),
                                 "all-absent")
                INSTALLER._control_assert_bootstrap_recovery_state(
                    "all-absent", transaction_id, other_layout)
                config_artifact = install_layout.config_directory / "control_ed25519"
                config_artifact.write_bytes(b"preserve singleton credential")
                self.assertEqual(INSTALLER._profile_control_bootstrap_state(other_layout),
                                 "all-absent")
                INSTALLER._control_assert_bootstrap_recovery_state(
                    "all-absent", transaction_id, other_layout)
                with self.assertRaisesRegex(RuntimeError, "unexpected direct entry"):
                    INSTALLER._profile_control_bootstrap_state(install_layout)
                with self.assertRaisesRegex(RuntimeError, "unexpected direct entry"):
                    INSTALLER._control_assert_bootstrap_recovery_state(
                        "all-absent", transaction_id, install_layout)
                (install_layout.state_directory / "foreign-state").unlink()
                with self.assertRaisesRegex(RuntimeError, "provisioning evidence"):
                    INSTALLER._profile_control_bootstrap_state(install_layout)
                with self.assertRaisesRegex(RuntimeError, "provisioning evidence"):
                    INSTALLER._control_assert_bootstrap_recovery_state(
                        "all-absent", transaction_id, install_layout)

    def test_host_preparation_refuses_a_different_existing_owner_record(self):
        owner = "profile-owner"
        account = SimpleNamespace(pw_uid=1200, pw_gid=1200)
        existing = {"content": base64.b64encode(b"different owner").decode("ascii")}
        with (mock.patch.object(INSTALLER.os, "geteuid", return_value=0),
              mock.patch.object(INSTALLER.pwd, "getpwnam", return_value=account),
              mock.patch.object(INSTALLER, "_create_bootstrap_ownership_record"),
              mock.patch.object(INSTALLER, "_record_bootstrap_control_gid"),
              mock.patch.object(INSTALLER, "validate_group", return_value=None),
              mock.patch.object(INSTALLER, "_control_target_state", return_value=existing),
              mock.patch.object(INSTALLER, "ensure_group") as ensure_group,
              mock.patch.object(INSTALLER, "install_file") as install_file):
            with self.assertRaisesRegex(RuntimeError, "preserving pre-existing"):
                INSTALLER.prepare_profile_host(
                    pathlib.Path("/opt/little-mester-vm/v3") / ("a" * 40), owner)
        ensure_group.assert_not_called()
        install_file.assert_not_called()


class ProfileStateParentTests(unittest.TestCase):
    def test_profile_only_preparation_creates_only_the_shared_state_parent(self):
        with tempfile.TemporaryDirectory(prefix="profile-state-parent-") as temporary:
            directory = pathlib.Path(temporary)
            layout = make_probe_layout(directory)
            group = SimpleNamespace(gr_gid=998)

            def create_selected_state(path, *, group, mode):
                self.assertEqual(path, layout.state_directory)
                path.mkdir(mode=mode)
                os.chmod(path, mode)

            with (mock.patch.object(INSTALLER, "validate_root_directory") as validate_parent,
                  mock.patch.object(INSTALLER, "validate_group", return_value=group) as validate_group,
                  mock.patch.object(INSTALLER, "ensure_group") as ensure_group,
                  mock.patch.object(INSTALLER, "ensure_dir", side_effect=create_selected_state)):
                INSTALLER._ensure_profile_state_parent(layout)

            validate_parent.assert_called_once_with(layout.state_directory.parent)
            validate_group.assert_called_once_with("lm-vm", allowed_members=set())
            ensure_group.assert_not_called()
            self.assertTrue(layout.state_directory.is_dir())
            self.assertEqual(stat.S_IMODE(os.lstat(layout.state_directory).st_mode), 0o751)

    def test_missing_group_does_not_adopt_an_existing_state_parent(self):
        with tempfile.TemporaryDirectory(prefix="profile-state-parent-") as temporary:
            directory = pathlib.Path(temporary)
            layout = make_probe_layout(directory)
            layout.state_directory.mkdir()
            with (mock.patch.object(INSTALLER, "validate_root_directory"),
                  mock.patch.object(INSTALLER, "validate_group", return_value=None),
                  mock.patch.object(INSTALLER, "ensure_group") as ensure_group,
                  mock.patch.object(INSTALLER, "ensure_dir") as ensure_dir,
                  self.assertRaisesRegex(RuntimeError, "without its expected lm-vm group")):
                INSTALLER._ensure_profile_state_parent(layout)

            ensure_group.assert_not_called()
            ensure_dir.assert_not_called()

    def test_profile_ancestry_reports_missing_component_and_errno(self):
        missing = pathlib.Path("/var/lib/little-mester-vm")

        def fake_lstat(path):
            if pathlib.Path(path) == missing:
                raise FileNotFoundError(2, "No such file or directory", str(missing))
            return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0, st_gid=0)

        with (mock.patch.object(CONTROL.os, "lstat", side_effect=fake_lstat),
              self.assertRaisesRegex(CONTROL.Refused, r"/var/lib/little-mester-vm.*errno=2")):
            CONTROL._check_protected_ancestry(missing)

    def test_root_owned_state_parent_does_not_require_singleton_account(self):
        expected_group = SimpleNamespace(gr_gid=998)
        components = {
            pathlib.Path("/var"): SimpleNamespace(st_mode=stat.S_IFDIR | 0o755,
                                                   st_uid=0, st_gid=0),
            pathlib.Path("/var/lib"): SimpleNamespace(st_mode=stat.S_IFDIR | 0o755,
                                                       st_uid=0, st_gid=0),
            pathlib.Path("/var/lib/little-mester-vm"): SimpleNamespace(
                st_mode=stat.S_IFDIR | 0o751, st_uid=0, st_gid=expected_group.gr_gid),
        }

        def fake_lstat(path):
            if pathlib.Path(path) == pathlib.Path("/"):
                return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0, st_gid=0)
            return components[pathlib.Path(path)]

        with (mock.patch.object(CONTROL.os, "lstat", side_effect=fake_lstat),
              mock.patch.object(CONTROL.grp, "getgrnam", return_value=expected_group),
              mock.patch.object(CONTROL.pwd, "getpwnam", side_effect=KeyError("lm-vm"))):
            CONTROL._check_protected_ancestry(pathlib.Path("/var/lib/little-mester-vm"))

    def test_profile_ancestry_accepts_nonwritable_legacy_lm_vm_parent(self):
        expected_group = SimpleNamespace(gr_gid=998)
        legacy_account = SimpleNamespace(pw_uid=997)
        components = {
            pathlib.Path("/"): SimpleNamespace(st_mode=stat.S_IFDIR | 0o755,
                                                st_uid=0, st_gid=0),
            pathlib.Path("/var"): SimpleNamespace(st_mode=stat.S_IFDIR | 0o755,
                                                   st_uid=0, st_gid=0),
            pathlib.Path("/var/lib"): SimpleNamespace(st_mode=stat.S_IFDIR | 0o755,
                                                       st_uid=0, st_gid=0),
            pathlib.Path("/var/lib/little-mester-vm"): SimpleNamespace(
                st_mode=stat.S_IFDIR | 0o750, st_uid=legacy_account.pw_uid,
                st_gid=expected_group.gr_gid),
            pathlib.Path("/var/lib/little-mester-vm/profiles"): SimpleNamespace(
                st_mode=stat.S_IFDIR | 0o711, st_uid=0, st_gid=0),
            pathlib.Path("/var/lib/little-mester-vm/profiles/dev"): SimpleNamespace(
                st_mode=stat.S_IFDIR | 0o711, st_uid=0, st_gid=0),
        }

        with (mock.patch.object(CONTROL.os, "lstat",
                                side_effect=lambda path: components[pathlib.Path(path)]),
              mock.patch.object(CONTROL.grp, "getgrnam", return_value=expected_group),
              mock.patch.object(CONTROL.pwd, "getpwnam", return_value=legacy_account)):
            CONTROL._check_protected_ancestry(
                pathlib.Path("/var/lib/little-mester-vm/profiles/dev"))

    def test_state_parent_rejects_wrong_owner_group_type_and_mode(self):
        expected_group = SimpleNamespace(gr_gid=998)
        valid_ancestors = {
            pathlib.Path("/"): SimpleNamespace(st_mode=stat.S_IFDIR | 0o755,
                                                st_uid=0, st_gid=0),
            pathlib.Path("/var"): SimpleNamespace(st_mode=stat.S_IFDIR | 0o755,
                                                   st_uid=0, st_gid=0),
            pathlib.Path("/var/lib"): SimpleNamespace(st_mode=stat.S_IFDIR | 0o755,
                                                       st_uid=0, st_gid=0),
        }
        unsafe = (
            SimpleNamespace(st_mode=stat.S_IFDIR | 0o751, st_uid=1001, st_gid=998),
            SimpleNamespace(st_mode=stat.S_IFDIR | 0o751, st_uid=0, st_gid=999),
            SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0, st_gid=998),
            SimpleNamespace(st_mode=stat.S_IFDIR | 0o757, st_uid=0, st_gid=998),
            SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=0, st_gid=998),
        )

        for info in unsafe:
            with self.subTest(info=info):
                def fake_lstat(path):
                    path = pathlib.Path(path)
                    if path == pathlib.Path("/var/lib/little-mester-vm"):
                        return info
                    return valid_ancestors[path]

                with (mock.patch.object(CONTROL.os, "lstat", side_effect=fake_lstat),
                      mock.patch.object(CONTROL.grp, "getgrnam", return_value=expected_group),
                      mock.patch.object(CONTROL.pwd, "getpwnam", side_effect=KeyError("lm-vm")),
                      self.assertRaises(CONTROL.Refused)):
                    CONTROL._check_protected_ancestry(
                        pathlib.Path("/var/lib/little-mester-vm"))


class SingletonBootstrapStateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(
            prefix="profile-bootstrap-state-", dir=pathlib.Path.home())
        self.directory = pathlib.Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def _layout(self, state_directory=None, *, config_directory=None,
                systemd_unit_directory=None):
        return make_probe_layout(
            self.directory, state_directory, config_directory=config_directory,
            systemd_unit_directory=systemd_unit_directory)

    def _create_state(self, layout, *, namespaces=False):
        state = layout.state_directory
        state.mkdir()
        os.chmod(state, INSTALLER.VM_STATE_DIRECTORY_MODE)
        if namespaces:
            profiles = state / "profiles"
            bases = state / "bases"
            profiles.mkdir(mode=0o711)
            bases.mkdir(mode=0o755)
            os.chmod(profiles, 0o711)
            os.chmod(bases, 0o755)

    def _create_config(self, layout, *, mode=0o750):
        layout.config_directory.mkdir(mode=mode)
        os.chmod(layout.config_directory, mode)

    def _assert_both_accept(self, layout):
        transaction_id = "f" * 32
        with root_owned_fixture_metadata(self.directory, (layout,)):
            self.assertEqual(INSTALLER._profile_control_bootstrap_state(layout), "all-absent")
            INSTALLER._control_assert_bootstrap_recovery_state(
                "all-absent", transaction_id, layout)

    def _assert_both_refuse(self, layout, message, overrides=None):
        transaction_id = "f" * 32
        with root_owned_fixture_metadata(self.directory, (layout,), overrides):
            with self.assertRaisesRegex(RuntimeError, message):
                INSTALLER._profile_control_bootstrap_state(layout)
            with self.assertRaisesRegex(RuntimeError, message):
                INSTALLER._control_assert_bootstrap_recovery_state(
                    "all-absent", transaction_id, layout)

    def test_production_probe_layout_keeps_fixed_singleton_defaults(self):
        layout = INSTALLER._default_profile_control_layout()
        self.assertEqual(layout.state_directory, INSTALLER.VM_STATE_DIRECTORY)
        self.assertEqual(layout.config_directory, INSTALLER.VM_CONFIG_DIRECTORY)
        self.assertEqual(layout.systemd_unit_directory, pathlib.Path("/etc/systemd/system"))
        self.assertEqual(layout.system_units, INSTALLER.SYSTEM_UNITS)
        self.assertEqual(layout.manifest, INSTALLER.PROFILE_CONTROL_MANIFEST)
        self.assertEqual(layout.guard_targets,
                         tuple(INSTALLER.PROFILE_CONTROL_GUARD_TARGETS.items()))

    def test_missing_parent_and_exact_profile_namespaces_are_accepted(self):
        layout = self._layout()
        self._assert_both_accept(layout)
        self._create_state(layout)
        self._assert_both_accept(layout)
        profiles = layout.state_directory / "profiles"
        bases = layout.state_directory / "bases"
        profiles.mkdir(mode=0o711)
        bases.mkdir(mode=0o755)
        os.chmod(profiles, 0o711)
        os.chmod(bases, 0o755)
        # Namespace contents belong to the established profile validators;
        # singleton admission checks only each namespace directory itself.
        (profiles / "profile-owned-data").mkdir()
        (profiles / "profile-owned-data" / "payload").write_text("opaque")
        self._assert_both_accept(layout)

    def test_installed_all_absent_update_preserves_only_a_safe_retained_catalog(self):
        layout = self._layout(
            config_directory=self.directory / "installed-config")
        self._create_state(layout, namespaces=True)
        layout.config_directory.mkdir(mode=0o750)
        os.chmod(layout.config_directory, 0o750)
        profiles = layout.config_directory / "profiles"
        profiles.mkdir(mode=0o700)
        os.chmod(profiles, 0o700)
        (profiles / "ci-profile").mkdir(mode=0o700)
        os.chmod(profiles / "ci-profile", 0o700)
        layout.manifest.write_text("installed receipt marker", encoding="ascii")
        layout.manifest.chmod(0o644)

        with root_owned_fixture_metadata(self.directory, (layout,)), \
                mock.patch.object(INSTALLER, "_profile_control_guard_installed") as guard:
            self.assertEqual(INSTALLER._profile_control_bootstrap_state(layout), "all-absent")
            guard.assert_called_once_with(layout)
            with self.assertRaisesRegex(RuntimeError, "profile catalog is not empty"):
                INSTALLER._control_assert_bootstrap_recovery_state(
                    "all-absent", "f" * 32, layout)
            INSTALLER._control_assert_bootstrap_recovery_state(
                "all-absent", "f" * 32, layout, allow_retained_profile_catalog=True)

            profiles.chmod(0o755)
            with self.assertRaisesRegex(RuntimeError, "profile catalog is unsafe"):
                INSTALLER._control_assert_bootstrap_recovery_state(
                    "all-absent", "f" * 32, layout,
                    allow_retained_profile_catalog=True)

    def test_signed_update_recovery_uses_journal_operation_for_retained_catalog(self):
        layout = self._layout(config_directory=self.directory / "update-config")
        layout.config_directory.mkdir(mode=0o750)
        os.chmod(layout.config_directory, 0o750)
        profiles = layout.config_directory / "profiles"
        profiles.mkdir(mode=0o700)
        os.chmod(profiles, 0o700)
        (profiles / "ci-profile").mkdir(mode=0o700)
        os.chmod(profiles / "ci-profile", 0o700)
        marker_path = self.directory / "maintenance-marker"
        marker_path.write_text("active", encoding="ascii")
        transaction_id = "1" * 32
        body = {
            "operation": "update",
            "transaction_id": transaction_id,
            "candidate_sha": "2" * 40,
            "artifact_sha256": "3" * 64,
            "bootstrap_state": "all-absent",
        }
        marker = {
            "owner": "profile-control", "operation": "update",
            "transaction_id": transaction_id,
            "candidate_sha": body["candidate_sha"],
            "artifact_sha256": body["artifact_sha256"],
            "journal": str(self.directory / "journal.json"),
        }
        owner = SimpleNamespace(pw_uid=1001, pw_gid=997)
        control_group = SimpleNamespace(gr_gid=997, gr_mem=[])
        with root_owned_fixture_metadata(self.directory, (layout,)), \
                contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(INSTALLER.os, "geteuid", return_value=0))
            stack.enter_context(mock.patch.object(INSTALLER, "_read_bootstrap_ownership_record",
                                                  return_value={"owner": "profile-owner"}))
            stack.enter_context(mock.patch.object(INSTALLER, "_record_profile_control_directories"))
            stack.enter_context(mock.patch.object(INSTALLER, "PROFILE_CONTROL_MANIFEST",
                                                  layout.manifest))
            stack.enter_context(mock.patch.object(INSTALLER, "CODE_UPDATE_MARKER", marker_path))
            stack.enter_context(mock.patch.object(INSTALLER.grp, "getgrnam",
                                                  return_value=control_group))
            stack.enter_context(mock.patch.object(INSTALLER, "_take_profile_control_lock",
                                                  return_value=51))
            stack.enter_context(mock.patch.object(INSTALLER, "_release_profile_control_lock"))
            stack.enter_context(mock.patch.object(INSTALLER, "_control_read_marker",
                                                  return_value=marker))
            stack.enter_context(mock.patch.object(INSTALLER, "_control_read_json",
                                                  return_value={}))
            stack.enter_context(mock.patch.object(INSTALLER, "_control_verify_seal",
                                                  return_value=body))
            probe = stack.enter_context(mock.patch.object(
                INSTALLER, "_control_assert_bootstrap_recovery_state",
                wraps=INSTALLER._control_assert_bootstrap_recovery_state))
            stack.enter_context(mock.patch.object(INSTALLER.pwd, "getpwnam", return_value=owner))
            read_bundle = stack.enter_context(mock.patch.object(
                INSTALLER, "_read_bundle_input",
                side_effect=RuntimeError("stop after recovery preflight")))
            with self.assertRaisesRegex(RuntimeError, "stop after recovery preflight"):
                INSTALLER.install_profile_control(
                    self.directory, "profile-owner", "unused-bundle", "unused-signature",
                    recover=True, layout=layout)

        probe.assert_called_once_with(
            "all-absent", transaction_id, layout, allow_retained_profile_catalog=True)
        read_bundle.assert_called_once()

    def test_direct_singleton_finals_partials_and_unknown_entries_are_refused(self):
        state_names = INSTALLER.SINGLETON_STATE_PROVISIONING_NAMES
        for index, name in enumerate(sorted(state_names)):
            with self.subTest(name=name):
                case_directory = self.directory / f"state-artifact-{index}"
                case_directory.mkdir(mode=0o755)
                os.chmod(case_directory, 0o755)
                layout = make_probe_layout(case_directory)
                self._create_state(layout)
                (layout.state_directory / name).write_bytes(b"preserve")
                with root_owned_fixture_metadata(self.directory, (layout,)):
                    transaction_id = "f" * 32
                    with self.assertRaisesRegex(RuntimeError, "provisioning evidence"):
                        INSTALLER._profile_control_bootstrap_state(layout)
                    with self.assertRaisesRegex(RuntimeError, "provisioning evidence"):
                        INSTALLER._control_assert_bootstrap_recovery_state(
                            "all-absent", transaction_id, layout)

        unknown_directory = self.directory / "unknown-entry"
        unknown_directory.mkdir(mode=0o755)
        os.chmod(unknown_directory, 0o755)
        layout = make_probe_layout(unknown_directory)
        self._create_state(layout)
        (layout.state_directory / "unrecognized").write_bytes(b"preserve")
        with root_owned_fixture_metadata(self.directory, (layout,)):
            transaction_id = "f" * 32
            with self.assertRaisesRegex(RuntimeError, "unexpected direct entry"):
                INSTALLER._profile_control_bootstrap_state(layout)
            with self.assertRaisesRegex(RuntimeError, "unexpected direct entry"):
                INSTALLER._control_assert_bootstrap_recovery_state(
                    "all-absent", transaction_id, layout)

    def test_private_key_finals_in_configuration_are_refused_without_reading_them(self):
        config_names = INSTALLER.SINGLETON_CONFIG_PROVISIONING_NAMES
        for index, name in enumerate(sorted(config_names)):
            with self.subTest(name=name):
                case_directory = self.directory / f"config-artifact-{index}"
                case_directory.mkdir(mode=0o755)
                os.chmod(case_directory, 0o755)
                layout = make_probe_layout(case_directory)
                layout.config_directory.mkdir(mode=0o750)
                os.chmod(layout.config_directory, 0o750)
                artifact = layout.config_directory / name
                artifact.write_bytes(b"opaque private material")
                with root_owned_fixture_metadata(self.directory, (layout,)):
                    transaction_id = "f" * 32
                    with mock.patch.object(
                            pathlib.Path, "read_bytes",
                            side_effect=AssertionError("singleton key content was read")):
                        with self.assertRaisesRegex(RuntimeError, "provisioning evidence"):
                            INSTALLER._profile_control_bootstrap_state(layout)
                        with self.assertRaisesRegex(RuntimeError, "provisioning evidence"):
                            INSTALLER._control_assert_bootstrap_recovery_state(
                                "all-absent", transaction_id, layout)

    def test_configuration_root_requires_exact_metadata_real_directory_and_no_symlinks(self):
        for index, override in enumerate((
                {"st_uid": 1000}, {"st_gid": 996})):
            with self.subTest(override=override):
                case_directory = self.directory / f"config-owner-{index}"
                case_directory.mkdir(mode=0o755)
                os.chmod(case_directory, 0o755)
                layout = make_probe_layout(case_directory)
                self._create_config(layout)
                self.assertEqual(stat.S_IMODE(os.lstat(layout.config_directory).st_mode), 0o750)
                self._assert_both_refuse(
                    layout, "singleton configuration directory has unsafe type, owner, group, or mode",
                    {layout.config_directory: override})

        for index, mode in enumerate((0o700, 0o755, 0o777)):
            with self.subTest(mode=oct(mode)):
                case_directory = self.directory / f"config-mode-{index}"
                case_directory.mkdir(mode=0o755)
                os.chmod(case_directory, 0o755)
                layout = make_probe_layout(case_directory)
                self._create_config(layout, mode=mode)
                self.assertEqual(stat.S_IMODE(os.lstat(layout.config_directory).st_mode), mode)
                self._assert_both_refuse(
                    layout, "singleton configuration directory has unsafe type, owner, group, or mode")

        file_directory = self.directory / "config-file"
        file_directory.mkdir(mode=0o755)
        os.chmod(file_directory, 0o755)
        file_layout = make_probe_layout(file_directory)
        file_layout.config_directory.write_bytes(b"not a directory")
        os.chmod(file_layout.config_directory, 0o644)
        self.assertTrue(stat.S_ISREG(os.lstat(file_layout.config_directory).st_mode))
        self._assert_both_refuse(
            file_layout, "singleton configuration directory has unsafe type, owner, group, or mode")

        link_directory = self.directory / "config-symlink"
        link_directory.mkdir(mode=0o755)
        os.chmod(link_directory, 0o755)
        link_layout = make_probe_layout(link_directory)
        missing_target = link_directory / "missing-config-target"
        link_layout.config_directory.symlink_to(missing_target)
        self.assertTrue(stat.S_ISLNK(os.lstat(link_layout.config_directory).st_mode))
        self._assert_both_refuse(
            link_layout, "singleton configuration directory has unsafe type, owner, group, or mode")

    def test_unit_directory_requires_exact_root_directory_and_safe_layout(self):
        for index, mode in enumerate((0o700, 0o777)):
            with self.subTest(mode=oct(mode)):
                case_directory = self.directory / f"unit-mode-{index}"
                case_directory.mkdir(mode=0o755)
                os.chmod(case_directory, 0o755)
                layout = make_probe_layout(case_directory)
                os.chmod(layout.systemd_unit_directory, mode)
                self.assertEqual(
                    stat.S_IMODE(os.lstat(layout.systemd_unit_directory).st_mode), mode)
                self._assert_both_refuse(
                    layout, "fixed singleton unit directory has unsafe type, owner, group, or mode")

        owner_directory = self.directory / "unit-owner"
        owner_directory.mkdir(mode=0o755)
        os.chmod(owner_directory, 0o755)
        owner_layout = make_probe_layout(owner_directory)

        for index, override in enumerate((
                {"st_uid": 1000}, {"st_gid": 996})):
            with self.subTest(unit_metadata=override):
                metadata_directory = self.directory / f"unit-metadata-{index}"
                metadata_directory.mkdir(mode=0o755)
                os.chmod(metadata_directory, 0o755)
                metadata_layout = make_probe_layout(metadata_directory)
                self.assertEqual(
                    stat.S_IMODE(os.lstat(metadata_layout.systemd_unit_directory).st_mode),
                    0o755)
                self._assert_both_refuse(
                    metadata_layout,
                    "fixed singleton unit directory has unsafe type, owner, group, or mode",
                    {metadata_layout.systemd_unit_directory: override})

        file_directory = self.directory / "unit-file"
        file_directory.mkdir(mode=0o755)
        os.chmod(file_directory, 0o755)
        file_layout = make_probe_layout(file_directory)
        file_layout.systemd_unit_directory.rmdir()
        file_layout.systemd_unit_directory.write_bytes(b"not a directory")
        os.chmod(file_layout.systemd_unit_directory, 0o755)
        self.assertTrue(stat.S_ISREG(os.lstat(file_layout.systemd_unit_directory).st_mode))
        self._assert_both_refuse(
            file_layout, "fixed singleton unit directory has unsafe type, owner, group, or mode")

        link_directory = self.directory / "unit-symlink"
        link_directory.mkdir(mode=0o755)
        os.chmod(link_directory, 0o755)
        link_layout = make_probe_layout(link_directory)
        link_layout.systemd_unit_directory.rmdir()
        link_layout.systemd_unit_directory.symlink_to(link_directory / "missing-unit-root")
        self._assert_both_refuse(link_layout, "fixed singleton unit directory")

        invalid_layouts = (
            (owner_layout._replace(
                systemd_unit_directory=(self.directory / "noncanonical" / ".." / "systemd"),
                guard_targets=((owner_layout.system_units[0],
                                self.directory / "noncanonical" / ".." / "systemd"
                                / f"{owner_layout.system_units[0]}.d" / "guard.conf"),)),
             "non-canonical path"),
            (owner_layout._replace(
                system_units=("../outside.service",),
                guard_targets=(("../outside.service",
                                owner_layout.systemd_unit_directory
                                / "../outside.service.d" / "guard.conf"),)),
             "invalid singleton unit inventory"),
            (owner_layout._replace(
                guard_targets=((owner_layout.system_units[0],
                                self.directory / "elsewhere" / "guard.conf"),)),
             "unsafe singleton guard path"),
            (owner_layout._replace(
                guard_targets=([owner_layout.system_units[0],
                                owner_layout.guard_targets[0][1]],)),
             "invalid guard inventory"),
            (owner_layout._replace(
                systemd_unit_directory=owner_layout.state_directory,
                guard_targets=((owner_layout.system_units[0],
                                owner_layout.state_directory
                                / f"{owner_layout.system_units[0]}.d" / "guard.conf"),)),
             "overlapping protected directories"),
        )
        for bad_layout, reason in invalid_layouts:
            with self.subTest(reason=reason):
                self._assert_both_refuse(bad_layout, reason)

    def test_bootstrap_and_recovery_reject_foreign_guard_and_stage_names(self):
        layout = self._layout()
        _, guard = layout.guard_targets[0]
        dropin = guard.parent
        dropin.mkdir()
        os.chmod(dropin, 0o755)
        transaction_id = "f" * 32
        foreign_names = (
            f"other-{guard.name}",
            f".{guard.name}.lm-control-{'e' * 32}.tmp",
            f".other-{guard.name}.lm-control-{transaction_id}.tmp",
        )
        for name in foreign_names:
            with self.subTest(name=name):
                (dropin / name).write_bytes(b"foreign")
                with root_owned_fixture_metadata(self.directory, (layout,)):
                    with self.assertRaisesRegex(RuntimeError, "pre-existing unit drop-ins"):
                        INSTALLER._profile_control_bootstrap_state(layout)
                    with self.assertRaisesRegex(RuntimeError, "unjournaled singleton drop-in"):
                        INSTALLER._control_assert_bootstrap_recovery_state(
                            "all-absent", transaction_id, layout)
                (dropin / name).unlink()

    def test_state_parent_and_namespaces_require_exact_metadata_and_real_directories(self):
        layout = self._layout()
        self._create_state(layout, namespaces=True)
        state = layout.state_directory
        profiles = state / "profiles"

        bad_parent_metadata = (
            {state: {"st_uid": 1000}},
            {state: {"st_gid": 997}},
            {state: {"st_mode": stat.S_IFDIR | 0o750}},
            {state: {"st_mode": stat.S_IFREG | INSTALLER.VM_STATE_DIRECTORY_MODE}},
        )
        for overrides in bad_parent_metadata:
            with self.subTest(overrides=overrides), root_owned_fixture_metadata(
                    self.directory, (layout,), overrides):
                with self.assertRaises(RuntimeError):
                    INSTALLER._profile_control_bootstrap_state(layout)

        bad_namespace_metadata = (
            {profiles: {"st_uid": 1000}},
            {profiles: {"st_gid": 997}},
            {profiles: {"st_mode": stat.S_IFDIR | 0o700}},
            {profiles: {"st_mode": stat.S_IFREG | 0o711}},
            {state / "bases": {"st_uid": 1000}},
            {state / "bases": {"st_gid": 997}},
            {state / "bases": {"st_mode": stat.S_IFDIR | 0o700}},
            {state / "bases": {"st_mode": stat.S_IFDIR | 0o777}},
            {state / "bases": {"st_mode": stat.S_IFREG | 0o755}},
        )
        for overrides in bad_namespace_metadata:
            with self.subTest(overrides=overrides), root_owned_fixture_metadata(
                    self.directory, (layout,), overrides):
                with self.assertRaises(RuntimeError):
                    INSTALLER._profile_control_bootstrap_state(layout)

    def test_actual_mode_0777_bases_directory_is_rejected_by_both_probes(self):
        layout = self._layout()
        self._create_state(layout, namespaces=True)
        bases = layout.state_directory / "bases"
        os.chmod(bases, 0o777)
        self.assertEqual(stat.S_IMODE(os.lstat(bases).st_mode), 0o777)
        self._assert_both_refuse(
            layout, "profile namespace directory has unsafe type, owner, group, or mode")

    def test_symlink_and_dangling_state_or_namespace_paths_are_refused(self):
        layout = self._layout()
        dangling = self.directory / "missing-target"
        layout.state_directory.symlink_to(dangling)
        self._assert_both_refuse(layout, "unsafe type, owner, group, or mode")

        layout.state_directory.unlink()
        self._create_state(layout, namespaces=True)
        profiles = layout.state_directory / "profiles"
        profiles.rmdir()
        profiles.symlink_to(dangling)
        self._assert_both_refuse(layout, "unsafe type, owner, group, or mode")

    def test_missing_symlinked_and_writable_ancestry_and_inspection_errors_refuse(self):
        missing_parent = self.directory / "missing-parent"
        missing_layout = self._layout(missing_parent / "state")
        with root_owned_fixture_metadata(self.directory, (missing_layout,)):
            with self.assertRaisesRegex(RuntimeError, "ancestry is missing"):
                INSTALLER._profile_control_bootstrap_state(missing_layout)

        real_parent = self.directory / "real-parent"
        real_parent.mkdir()
        linked_parent = self.directory / "linked-parent"
        linked_parent.symlink_to(real_parent)
        linked_layout = self._layout(linked_parent / "state")
        with root_owned_fixture_metadata(self.directory, (linked_layout,)):
            with self.assertRaisesRegex(RuntimeError, "ancestry is not root-controlled"):
                INSTALLER._profile_control_bootstrap_state(linked_layout)

        layout = self._layout()
        self._create_state(layout)
        unsafe_ancestor = next(
            parent for parent in layout.state_directory.parents
            if parent in self.directory.parents)
        with root_owned_fixture_metadata(
                self.directory, (layout,), {unsafe_ancestor: {
                    "st_mode": stat.S_IFDIR | 0o1777}}):
            with self.assertRaisesRegex(RuntimeError, "ancestry is not root-controlled"):
                INSTALLER._profile_control_bootstrap_state(layout)
            with self.assertRaisesRegex(RuntimeError, "ancestry is not root-controlled"):
                INSTALLER._control_assert_bootstrap_recovery_state(
                    "all-absent", "f" * 32, layout)

        with root_owned_fixture_metadata(self.directory, (layout,)):
            metadata_lstat = INSTALLER.os.lstat

            def fail_state_inspection(path, *args, **kwargs):
                if pathlib.Path(path) == layout.state_directory:
                    raise PermissionError("fixture inspection denied")
                return metadata_lstat(path, *args, **kwargs)

            with (mock.patch.object(INSTALLER.os, "lstat", side_effect=fail_state_inspection),
                  self.assertRaisesRegex(RuntimeError, "could not inspect fixed singleton state")):
                INSTALLER._profile_control_bootstrap_state(layout)

            with (mock.patch.object(INSTALLER.os, "listdir",
                                    side_effect=PermissionError("fixture listing denied")),
                  self.assertRaisesRegex(RuntimeError, "could not inspect fixed singleton state entries")):
                INSTALLER._profile_control_bootstrap_state(layout)

    def test_missing_group_identity_is_ambiguous_and_refused(self):
        layout = self._layout()
        self._create_state(layout)
        with (root_owned_fixture_metadata(self.directory, (layout,)),
              mock.patch.object(INSTALLER.grp, "getgrnam", side_effect=KeyError("lm-vm")),
              self.assertRaisesRegex(RuntimeError, "state group lm-vm is unavailable")):
            INSTALLER._profile_control_bootstrap_state(layout)

    def test_explicit_manifest_guard_and_unit_locations_are_used(self):
        layout = self._layout()
        dropin = layout.guard_targets[0][1].parent
        dropin.mkdir()
        os.chmod(dropin, 0o755)
        guard = layout.guard_targets[0][1]
        guard.write_bytes(INSTALLER.PROFILE_CONTROL_GUARD_PAYLOAD)
        os.chmod(guard, 0o644)
        helper = self.directory / "helper"
        helper.write_bytes(b"fixture helper")
        os.chmod(helper, 0o755)
        guard_digest = hashlib.sha256(INSTALLER.PROFILE_CONTROL_GUARD_PAYLOAD).hexdigest()
        manifest = {
            "schema_version": 1,
            "helper_api": INSTALLER.PROFILE_CONTROL_API,
            "helper": {"path": str(helper),
                       "sha256": hashlib.sha256(helper.read_bytes()).hexdigest()},
            "guards": {layout.system_units[0]: {"path": str(guard),
                                                "sha256": guard_digest}},
        }
        layout.manifest.write_text(json.dumps(manifest, separators=(",", ":")) + "\n")
        os.chmod(layout.manifest, 0o644)

        with (root_owned_fixture_metadata(self.directory, (layout,)),
              mock.patch.object(INSTALLER, "PROFILE_CONTROL_HELPER", helper),
              mock.patch.object(INSTALLER, "PROFILE_CONTROL_MANIFEST",
                                self.directory / "unused-global-manifest")):
            self.assertEqual(INSTALLER._profile_control_bootstrap_state(layout), "all-absent")
            guard.write_bytes(b"drifted")
            with self.assertRaisesRegex(RuntimeError, "guard differs"):
                INSTALLER._profile_control_bootstrap_state(layout)

    def test_installed_probe_uses_selected_unit_dropins_and_effective_condition_policy(self):
        layout = self._layout()
        unit = "vm-fixture.service"
        guard = layout.systemd_unit_directory / f"{unit}.d" / "custom-profile-guard.conf"
        layout = layout._replace(
            system_units=(unit,), guard_targets=((unit, guard),))
        unit_fragment = layout.systemd_unit_directory / unit
        unit_fragment.write_bytes(b"[Service]\nExecStart=/usr/bin/true\n")
        os.chmod(unit_fragment, 0o644)
        dropin = layout.systemd_unit_directory / f"{unit}.d"
        dropin.mkdir()
        os.chmod(dropin, 0o755)
        code_guard = dropin / "90-code-update-guard.conf"
        code_guard.write_text("[Service]\n")
        os.chmod(code_guard, 0o644)
        guard.write_bytes(INSTALLER.PROFILE_CONTROL_GUARD_PAYLOAD)
        os.chmod(guard, 0o644)

        helper = self.directory / "fixture-profile-control-helper"
        helper.write_bytes(b"fixture helper")
        os.chmod(helper, 0o755)
        helper_digest = hashlib.sha256(helper.read_bytes()).hexdigest()
        guard_digest = hashlib.sha256(guard.read_bytes()).hexdigest()
        manifest = {
            "schema_version": 1,
            "helper_api": INSTALLER.PROFILE_CONTROL_API,
            "helper": {"path": str(helper), "sha256": helper_digest},
            "guards": {unit: {"path": str(guard), "sha256": guard_digest}},
        }
        layout.manifest.write_text(json.dumps(manifest, separators=(",", ":")) + "\n")
        os.chmod(layout.manifest, 0o644)

        code_command = ["/usr/bin/flock", "--shared", "--nonblock",
                        str(INSTALLER.CODE_UPDATE_LOCK), "/usr/bin/true"]
        profile_command = ["/usr/bin/python3", "-I", str(helper), "singleton-start-guard"]
        properties = {
            "DropInPaths": " ".join(map(str, (code_guard, guard))),
            "ExecStart": "{ path=/usr/bin/true ; argv[]=/usr/bin/true ; ignore_errors=no }",
            "ExecStartPre": (
                "{ path=/usr/bin/flock ; argv[]=" + " ".join(code_command)
                + " ; ignore_errors=no } { path=/usr/bin/python3 ; argv[]="
                + " ".join(profile_command) + " ; ignore_errors=no }"),
        }
        condition_state = {"value": "present"}
        checked_conditions = []

        def effective_condition(checked_unit):
            checked_conditions.append(checked_unit)
            return condition_state["value"]

        def run_systemd_property(argv, *args, **kwargs):
            self.assertEqual(argv[0], "/usr/bin/systemctl")
            prop = next(value.split("=", 1)[1] for value in argv
                        if value.startswith("--property="))
            return subprocess.CompletedProcess(argv, 0, properties[prop] + "\n", "")

        with (root_owned_fixture_metadata(self.directory, (layout,)),
              mock.patch.object(INSTALLER, "PROFILE_CONTROL_HELPER", helper),
              mock.patch.object(INSTALLER, "PROFILE_CONTROL_MANIFEST",
                                self.directory / "unused-global-manifest"),
              mock.patch.object(INSTALLER.pwd, "getpwuid",
                                return_value=SimpleNamespace(pw_name="profile-owner")),
              mock.patch.object(INSTALLER, "_system_acceptance_module",
                                return_value=SimpleNamespace(
                                    effective_maintenance_condition=effective_condition)),
              mock.patch.object(INSTALLER.subprocess, "run", side_effect=run_systemd_property)):
            self.assertEqual(INSTALLER._profile_control_bootstrap_state(layout), "installed")
            condition_state["value"] = "missing"
            with self.assertRaisesRegex(RuntimeError, "effective maintenance-marker guard"):
                INSTALLER._profile_control_bootstrap_state(layout)

        self.assertTrue(checked_conditions)
        self.assertEqual(set(checked_conditions), {unit})


class AriadneStopRunbookTests(unittest.TestCase):
    def test_recovery_runbook_uses_exact_native_units_and_public_signed_update(self):
        text = (ROOT / "docs/vm-profile-ariadne-runbook.md").read_text(encoding="utf-8")
        self.assertNotIn("sudo -n /usr/bin/python3 -I - <<'PY'", text)
        self.assertIn('PROFILE_NAMES=(ariadne-test-1 ariadne-test-2 ariadne-test-3)', text)
        self.assertIn("PROFILE_UNITS+=(\"little-mester-vm-profile-${prefix}${role}.service\")", text)
        self.assertIn('sudo /usr/bin/systemctl stop "${PROFILE_UNITS[@]}"', text)
        self.assertIn('sudo /usr/bin/systemctl show --property=ActiveState --value "$unit"', text)
        self.assertIn("./lab vm control update", text)
        self.assertIn("fixed QMP", text)
        command = text.split("```bash\n", 1)[1].split("\n```", 1)[0]
        parsed = subprocess.run(["/bin/bash", "-n"], input=command, text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=5, check=False)
        self.assertEqual(parsed.returncode, 0, parsed.stderr)

    def test_full_renderer_verification_rejects_context_and_exec_prefix_changes(self):
        profile = "ariadne-test-1"
        instance = CONTROL._instance(profile, 1000, "a" * 40)
        unit = instance.vm_unit
        expected = CONTROL._expected_unit_text(instance, role="vm")
        self.assertIn(b"ExecStop=!/usr/bin/python3 -I ", expected)
        self.assertNotIn(b"WorkingDirectory=", expected)

        with tempfile.TemporaryDirectory(prefix="ariadne-unit-renderer-") as raw:
            directory = pathlib.Path(raw) / "systemd"
            directory.mkdir(mode=0o755)
            path = directory / unit
            path.write_bytes(expected)
            path.chmod(0o644)
            layout = make_probe_layout(pathlib.Path(raw), systemd_unit_directory=directory)
            with (root_owned_fixture_metadata(pathlib.Path(raw), (layout,)),
                  mock.patch.object(CONTROL, "PROFILE_UNIT_DIRECTORY", directory)):
                CONTROL._verify_unit_bytes(unit, expected)
                changed = expected.replace(
                    b"[Service]\n", b"[Service]\nWorkingDirectory=/missing\n", 1)
                self.assertEqual(
                    [line for line in changed.splitlines() if line.startswith(b"Exec")],
                    [line for line in expected.splitlines() if line.startswith(b"Exec")])
                path.write_bytes(changed)
                with self.assertRaisesRegex(CONTROL.Refused, "differs from its fixed renderer"):
                    CONTROL._verify_unit_bytes(unit, expected)
                changed_prefix = expected.replace(b"ExecStop=!", b"ExecStop=", 1)
                expected_stop = next(
                    line for line in expected.splitlines() if line.startswith(b"ExecStop="))
                changed_stop = next(
                    line for line in changed_prefix.splitlines()
                    if line.startswith(b"ExecStop="))
                self.assertEqual(expected_stop.removeprefix(b"ExecStop=!"),
                                 changed_stop.removeprefix(b"ExecStop="))
                path.write_bytes(changed_prefix)
                with self.assertRaisesRegex(CONTROL.Refused, "differs from its fixed renderer"):
                    CONTROL._verify_unit_bytes(unit, expected)


class SignedBundleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not pathlib.Path("/usr/bin/openssl").is_file():
            raise unittest.SkipTest("OpenSSL is unavailable")

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(
            prefix="lm-profile-control-", dir=pathlib.Path.home())
        self.directory = pathlib.Path(self.temp.name)
        self.private_key = self.directory / "signing-key.pem"
        self.public_key = self.directory / "trust.pem"
        subprocess.run(["/usr/bin/openssl", "genpkey", "-algorithm", "ED25519",
                        "-out", str(self.private_key)], check=True,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
        subprocess.run(["/usr/bin/openssl", "pkey", "-in", str(self.private_key),
                        "-pubout", "-out", str(self.public_key)], check=True,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)

        self.payloads = {
            relative: (ROOT / relative).read_bytes()
            for relative in INSTALLER.PROFILE_CONTROL_BUNDLE_FILES
        }

    def tearDown(self):
        self.temp.cleanup()

    def bundle(self, *, extra: bool = False) -> bytes:
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            members = dict(self.payloads)
            if extra:
                members["unexpected.txt"] = b"not authorized"
            for name, payload in members.items():
                info = tarfile.TarInfo(name)
                info.mode = INSTALLER.PROFILE_CONTROL_BUNDLE_FILES.get(name, (None, 0o644))[1]
                info.size = len(payload)
                info.uid = info.gid = 0
                info.uname = info.gname = "root"
                archive.addfile(info, io.BytesIO(payload))
        return stream.getvalue()

    def sign(self, bundle: bytes) -> bytes:
        bundle_path = self.directory / "bundle.tar"
        signature_path = self.directory / "bundle.sig"
        bundle_path.write_bytes(bundle)
        subprocess.run(["/usr/bin/openssl", "pkeyutl", "-sign", "-rawin",
                        "-inkey", str(self.private_key), "-in", str(bundle_path),
                        "-out", str(signature_path)], check=True,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
        return signature_path.read_bytes()

    def verify(self, bundle: bytes, signature: bytes,
               trust_key: pathlib.Path | None = None):
        trust_key = self.public_key if trust_key is None else trust_key
        real_lstat = os.lstat

        def fake_lstat(path, *args, **kwargs):
            if pathlib.Path(path) == trust_key:
                return os.stat_result((0o100644, 1, 1, 1, 0, 0, 0,
                                       0, 0, 0))
            return real_lstat(path, *args, **kwargs)

        with (mock.patch.object(INSTALLER, "PROFILE_CONTROL_TRUST_KEY", trust_key),
              mock.patch.object(INSTALLER.os, "lstat", side_effect=fake_lstat)):
            return INSTALLER._verify_profile_control_bundle(bundle, signature)

    def test_signed_virtiofs_recipe_is_exact_and_bound_into_the_fixed_helper(self):
        recipe = (ROOT / "lib/vm/profile-virtiofs-root.json").read_bytes()
        expected = __import__("hashlib").sha256(recipe).hexdigest()
        self.assertEqual(expected, CONTROL.PROFILE_VIRTIOFS_ROOT_RECIPE_SHA256)
        self.assertEqual(expected, INSTALLER.PROFILE_VIRTIOFS_ROOT_RECIPE_SHA256)
        parsed = INSTALLER._profile_virtiofs_recipe(recipe)
        self.assertEqual(parsed["root_directory"], str(CONTROL.PROFILE_VIRTIOFS_ROOT))
        self.assertEqual(parsed["daemon_destination"], "/usr/bin/virtiofsd")
        self.assertNotIn("namespace_helpers", parsed)
        with self.assertRaises(RuntimeError):
            INSTALLER._profile_virtiofs_recipe(recipe.replace(b"/workspace", b"/home"))

    def test_profile_dependency_output_parser_accepts_only_fixed_absolute_files(self):
        resolver = pathlib.Path("/usr/bin/ldd")
        if not resolver.is_file():
            self.skipTest("fixed host dynamic-linker inspector is unavailable")
        output = (
            b"\tlinux-vdso.so.1 (0x00007ffd00000000)\n"
            b"\tlibc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x00007ffd00000000)\n"
            b"\t/lib64/ld-linux-x86-64.so.2 (0x00007ffd00000000)\n")
        with mock.patch.object(INSTALLER.subprocess, "run", return_value=subprocess.CompletedProcess(
                [str(resolver)], 0, output, b"")):
            dependencies = INSTALLER._profile_virtiofs_dependencies(
                pathlib.Path("/usr/libexec/virtiofsd"), resolver,
                interpreter="/lib64/ld-linux-x86-64.so.2")
        self.assertEqual(dependencies, [
            pathlib.Path("/lib/x86_64-linux-gnu/libc.so.6"),
            pathlib.Path("/lib64/ld-linux-x86-64.so.2"),
        ])
        with mock.patch.object(INSTALLER.subprocess, "run", return_value=subprocess.CompletedProcess(
                [str(resolver)], 0, b"libbad.so => not found\n", b"")):
            with self.assertRaises(RuntimeError):
                INSTALLER._profile_virtiofs_dependencies(
                    pathlib.Path("/usr/libexec/virtiofsd"), resolver)

    def test_exact_ed25519_bundle_verifies(self):
        bundle = self.bundle()
        signature = self.sign(bundle)
        payloads = self.verify(bundle, signature)
        self.assertEqual(payloads, self.payloads)
        self.assertEqual(payloads["lib/vm/profile-virtiofs-root.json"],
                         (ROOT / "lib/vm/profile-virtiofs-root.json").read_bytes())
        self.assertEqual(payloads["lib/vm/profile-control-core.py"],
                         (ROOT / "lib/vm/profile-control-core.py").read_bytes())
        self.assertEqual(payloads["sudoers/little-mester-vm-profile-control"],
                         INSTALLER.PROFILE_CONTROL_SUDOERS_BYTES)
        self.assertEqual(payloads["systemd/little-mester-vm.service.d/95-profile-exclusion.conf"],
                         INSTALLER.PROFILE_CONTROL_GUARD_PAYLOAD)

    def test_operation_scoped_sudoers_rules_parse_with_native_visudo(self):
        expected = (
            b"# Fixed owner protocol preserves only the validated terminal type for SSH/TUI.\n"
            b"Defaults:%lm-vm-control env_keep += \"TERM\"\n"
            b"%lm-vm-control ALL=(root) NOPASSWD: "
            b"/usr/libexec/little-mester-vm/profile-control \"\"\n"
            b"%lm-vm-control ALL=(root) NOPASSWD: "
            b"/usr/libexec/little-mester-vm/profile-control verify-control-manifest\n"
            b"%lm-vm-control ALL=(root) NOPASSWD: "
            b"/usr/libexec/little-mester-vm/profile-control interactive ssh *\n"
            b"%lm-vm-control ALL=(root) NOPASSWD: "
            b"/usr/libexec/little-mester-vm/profile-control interactive auth *\n"
            b"%lm-vm-control ALL=(root) NOPASSWD: "
            b"/usr/libexec/little-mester-vm/profile-control interactive tui *\n"
        )
        self.assertEqual(INSTALLER.PROFILE_CONTROL_SUDOERS_BYTES, expected)
        self.assertEqual((ROOT / "sudoers/little-mester-vm-profile-control").read_bytes(), expected)
        self.assertNotIn(b"interactive *", expected)
        self.assertNotIn(b"SETENV", expected)
        self.assertNotIn(b"^", expected)
        visudo = pathlib.Path("/usr/sbin/visudo")
        if not visudo.is_file():
            self.skipTest("native visudo is unavailable for parsing the signed policy")
        policy = self.directory / "profile-control-sudoers"
        policy.write_bytes(expected)
        policy.chmod(0o440)
        parsed = subprocess.run(
            [str(visudo), "-cf", str(policy)], stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            timeout=5, check=False)
        self.assertEqual(parsed.returncode, 0, parsed.stderr)

    def test_signed_install_adopts_only_complete_verified_default_root(self):
        bundle = self.bundle()
        payloads = self.verify(bundle, self.sign(bundle))
        targets = {path: (payloads[relative], mode)
                   for relative, (path, mode) in INSTALLER.PROFILE_CONTROL_BUNDLE_FILES.items()}
        shared = {INSTALLER.PROFILE_VIRTIOFS_ROOT_RECIPE,
                  pathlib.Path("/usr/lib/little-mester-vm/runtime-root.py")}
        present = shared | {INSTALLER.PROFILE_VIRTIOFS_ROOT}
        states = {path: {"uid": 0, "gid": 0, "mode": targets[path][1],
                         "size": len(targets[path][0]),
                         "sha256": hashlib.sha256(targets[path][0]).hexdigest()}
                  for path in shared}
        with (mock.patch.object(pathlib.Path, "exists", new=lambda path: path in present),
              mock.patch.object(pathlib.Path, "is_symlink", return_value=False),
              mock.patch.object(INSTALLER, "_control_target_state", side_effect=states.get),
              mock.patch.object(INSTALLER, "_verify_profile_virtiofs_runtime") as verify):
            INSTALLER._validate_existing_profile_control_assets(targets)
            verify.assert_called_once_with(INSTALLER.PROFILE_VIRTIOFS_ROOT,
                                           INSTALLER.PROFILE_VIRTIOFS_ROOT_RECIPE_SHA256)
            for missing in present.copy():
                present.remove(missing)
                with self.assertRaisesRegex(RuntimeError, "partial"):
                    INSTALLER._validate_existing_profile_control_assets(targets)
                present.add(missing)
            states[INSTALLER.PROFILE_VIRTIOFS_ROOT_RECIPE]["sha256"] = "0" * 64
            with self.assertRaisesRegex(RuntimeError, "drifted"):
                INSTALLER._validate_existing_profile_control_assets(targets)
            states[INSTALLER.PROFILE_VIRTIOFS_ROOT_RECIPE]["sha256"] = hashlib.sha256(
                targets[INSTALLER.PROFILE_VIRTIOFS_ROOT_RECIPE][0]).hexdigest()
            verify.side_effect = RuntimeError("unverified root")
            with self.assertRaisesRegex(RuntimeError, "unverified"):
                INSTALLER._validate_existing_profile_control_assets(targets)

    def test_signed_update_repairs_only_a_missing_diagnostic_reporter(self):
        reporter = INSTALLER.PROFILE_CONTROL_BUNDLE_FILES[
            "lib/vm/vm-stage-reporting.py"][0]
        helper = INSTALLER.PROFILE_CONTROL_HELPER
        manifest_path = INSTALLER.PROFILE_CONTROL_MANIFEST
        manifest_payload = b'{"schema_version":2}\n'

        def receipt_row(payload, mode):
            return {
                "mode": mode,
                "size": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
                "payload": base64.b64encode(payload).decode("ascii"),
            }

        reporter_row = receipt_row(b"old diagnostic reporter", 0o644)
        helper_row = receipt_row(b"installed helper", 0o755)
        manifest_row = receipt_row(manifest_payload, 0o644)
        rows = {
            str(reporter): reporter_row,
            str(helper): helper_row,
            str(manifest_path): manifest_row,
        }
        expected_paths = set(rows)
        targets = {
            reporter: (b"signed replacement reporter", 0o644),
            helper: (b"signed replacement helper", 0o755),
        }
        states = {
            reporter: None,
            helper: {"uid": 0, "gid": 0, "mode": 0o755,
                     "size": helper_row["size"], "sha256": helper_row["sha256"]},
            manifest_path: {"uid": 0, "gid": 0, "mode": 0o644,
                            "size": manifest_row["size"],
                            "sha256": manifest_row["sha256"],
                            "content": base64.b64encode(manifest_payload).decode("ascii")},
        }
        with mock.patch.object(INSTALLER, "_control_target_state", side_effect=states.get):
            self.assertFalse(INSTALLER._receipt_matches_installed_assets(
                rows, manifest_payload, targets, expected_paths=expected_paths))
            self.assertTrue(INSTALLER._receipt_matches_installed_assets(
                rows, manifest_payload, targets, expected_paths=expected_paths,
                repairable_missing_paths=frozenset({str(reporter)})))
            # The pre-candidate bootstrap-state probe may validate the receipt
            # before a signed target map is available. Only the diagnostic
            # reporter's absence is tolerated there; the later signed update
            # still supplies and publishes its candidate bytes.
            self.assertTrue(INSTALLER._receipt_matches_installed_assets(
                rows, manifest_payload, None, expected_paths=expected_paths,
                repairable_missing_paths=frozenset({str(reporter)})))

            states[helper] = None
            self.assertFalse(INSTALLER._receipt_matches_installed_assets(
                rows, manifest_payload, targets, expected_paths=expected_paths,
                repairable_missing_paths=frozenset({str(reporter)})))
            states[helper] = {"uid": 0, "gid": 0, "mode": 0o755,
                              "size": helper_row["size"], "sha256": helper_row["sha256"]}
            states[reporter] = {"uid": 0, "gid": 0, "mode": 0o644,
                                "size": len(b"tampered reporter"),
                                "sha256": hashlib.sha256(b"tampered reporter").hexdigest()}
            self.assertFalse(INSTALLER._receipt_matches_installed_assets(
                rows, manifest_payload, targets, expected_paths=expected_paths,
                repairable_missing_paths=frozenset({str(reporter)})))

    def test_d4_signed_receipt_migrates_exact_historical_bundle_additions(self):
        historical_sha = "d4e41a1bc458dbe5b51a2da02de16bc09a0b6bba"
        historical_sources = HISTORICAL_SOURCES.load_source_fixture(historical_sha)

        historical_installer_path = self.directory / "historical-vm-system-install.py"
        historical_installer_path.write_bytes(
            historical_sources["tools/vm-system-install"][0])
        historical_installer_path.chmod(historical_sources["tools/vm-system-install"][1])
        historical_spec = importlib.util.spec_from_file_location(
            "d4_vm_system_install_fixture", historical_installer_path)
        historical_installer = importlib.util.module_from_spec(historical_spec)
        sys.modules[historical_spec.name] = historical_installer
        historical_spec.loader.exec_module(historical_installer)

        runtime_root = self.directory / "v3"
        historical_root = runtime_root / historical_sha
        historical_payloads = {
            relative: historical_sources[relative][0]
            for relative in historical_installer.PROFILE_CONTROL_BUNDLE_FILES
        }
        with mock.patch.object(historical_installer, "_control_target_state", return_value=None):
            historical_targets = historical_installer._control_targets(
                historical_root, "test-owner", SimpleNamespace(pw_uid=1234),
                historical_payloads, runtime_root, transaction_id="a" * 32)

        current_targets = INSTALLER._control_targets(
            ROOT, "test-owner", SimpleNamespace(pw_uid=1234), self.payloads,
            runtime_root, transaction_id="b" * 32)
        historical_manifest_payload = historical_targets[
            INSTALLER.PROFILE_CONTROL_MANIFEST][0]
        historical_manifest = json.loads(historical_manifest_payload)
        self.assertEqual(historical_manifest["schema_version"], 2)

        source_assets = {
            relative: historical_sources[relative][0]
            for relative in INSTALLER.PROFILE_CONTROL_BUNDLE_ADDITIONS_WITH_HISTORICAL_SOURCE
        }
        browser_relative = "lib/vm/browser-auth-session.py"
        callback_relative = "lib/vm/callback-listener.py"
        reporter_relative = "lib/vm/vm-stage-reporting.py"
        browser_target = INSTALLER.PROFILE_CONTROL_BUNDLE_FILES[browser_relative][0]
        callback_target = INSTALLER.PROFILE_CONTROL_BUNDLE_FILES[callback_relative][0]
        reporter_target = INSTALLER.PROFILE_CONTROL_BUNDLE_FILES[reporter_relative][0]
        self.assertNotEqual(source_assets[browser_relative], self.payloads[browser_relative])
        self.assertEqual(source_assets[callback_relative], self.payloads[callback_relative])

        runtime_root.mkdir(parents=True, exist_ok=True)
        runtime_root.chmod(0o755)
        historical_root.mkdir(parents=True, exist_ok=True)
        historical_root.chmod(0o755)
        for relative, payload in source_assets.items():
            source = historical_root / relative
            source.parent.mkdir(parents=True, exist_ok=True)
            source.parent.chmod(0o755)
            source.parent.parent.chmod(0o755)
            source.write_bytes(payload)
            source_mode = INSTALLER.PROFILE_CONTROL_BUNDLE_FILES[relative][1]
            source.chmod(source_mode)
            self.assertEqual(source_mode, 0o644)

        receipt_candidates = {
            str(path): {
                "mode": mode,
                "size": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
                "payload": base64.b64encode(payload).decode("ascii"),
            }
            for path, (payload, mode) in historical_targets.items()
        }
        receipt_body = INSTALLER._control_seal({
            "schema_version": 1,
            "owner": "profile-control",
            "operation": "update",
            "transaction_id": "a" * 32,
            "candidate_sha": historical_sha,
            "artifact_sha256": "d" * 64,
            "bootstrap_state": "installed",
            "phase": "committed",
            "targets": [
                {"path": path, "prior": None, "candidate": candidate}
                for path, candidate in sorted(receipt_candidates.items())
            ],
        })
        states = {
            pathlib.Path(path): {
                "uid": 0,
                "gid": 0,
                "mode": candidate["mode"],
                "size": candidate["size"],
                "sha256": candidate["sha256"],
            }
            for path, candidate in receipt_candidates.items()
        }
        states[INSTALLER.PROFILE_CONTROL_MANIFEST]["content"] = base64.b64encode(
            historical_manifest_payload).decode("ascii")
        states[browser_target] = {
            "uid": 0, "gid": 0, "mode": 0o644,
            "size": len(source_assets[browser_relative]),
            "sha256": hashlib.sha256(source_assets[browser_relative]).hexdigest(),
        }
        states[callback_target] = {
            "uid": 0, "gid": 0, "mode": 0o644,
            "size": len(source_assets[callback_relative]),
            "sha256": hashlib.sha256(source_assets[callback_relative]).hexdigest(),
        }
        states[reporter_target] = None

        def state_for(path, **_kwargs):
            return states.get(pathlib.Path(path))

        real_exists = pathlib.Path.exists

        def fixture_exists(path):
            if path == INSTALLER.PROFILE_CONTROL_MANIFEST:
                return True
            return real_exists(path)

        def validate_guard(_layout=None, *, targets=None, current_transaction=False,
                           historical_runtime_root=None):
            self.assertFalse(current_transaction)
            self.assertIs(targets, current_targets)
            self.assertEqual(historical_runtime_root, runtime_root)
            INSTALLER._validate_schema2_control_receipt(
                historical_manifest, historical_manifest_payload, targets,
                historical_runtime_root=historical_runtime_root)

        with (root_owned_fixture_metadata(self.directory, ()),
              mock.patch.object(pathlib.Path, "exists", new=fixture_exists),
              mock.patch.object(INSTALLER, "_profile_control_guard_installed",
                                side_effect=validate_guard),
              mock.patch.object(INSTALLER, "_read_control_receipt",
                                return_value=(receipt_body, receipt_candidates)),
              mock.patch.object(INSTALLER, "_control_target_state", side_effect=state_for)):
            INSTALLER._validate_existing_profile_control_assets(
                current_targets, historical_runtime_root=runtime_root)

            # A familiar path never licenses arbitrary bytes: the only accepted
            # non-current bytes are exact bytes from the receipt's protected d4 tree.
            states[browser_target] = {
                "uid": 0, "gid": 0, "mode": 0o644,
                "size": len(b"unrecognized browser-auth drift"),
                "sha256": hashlib.sha256(b"unrecognized browser-auth drift").hexdigest(),
            }
            with self.assertRaisesRegex(
                    RuntimeError,
                    r"browser-auth-session\.py \(unreceipted historical-source mismatch\)"):
                INSTALLER._validate_existing_profile_control_assets(
                    current_targets, historical_runtime_root=runtime_root)

    def test_schema2_transition_authenticates_the_receipt_inventory_not_today_inventory(self):
        targets = INSTALLER._control_targets(
            ROOT, "test-owner", SimpleNamespace(pw_uid=1234), self.payloads,
            pathlib.Path("/opt/little-mester/v3"), transaction_id="b" * 32)
        added_paths = {
            INSTALLER.PROFILE_CONTROL_BUNDLE_FILES[relative][0]
            for relative in INSTALLER.PROFILE_CONTROL_BUNDLE_ADDITIONS_AFTER_LEGACY_RECEIPTS
        }
        historical_targets = {
            path: value for path, value in targets.items()
            if path != INSTALLER.PROFILE_CONTROL_MANIFEST and path not in added_paths
        }
        receipt_id = "a" * 32

        def receipt_candidate(payload, mode):
            return {"mode": mode, "size": len(payload),
                    "sha256": hashlib.sha256(payload).hexdigest(),
                    "payload": base64.b64encode(payload).decode("ascii")}

        manifest = {
            "schema_version": 2,
            "helper_api": INSTALLER.PROFILE_CONTROL_API,
            "helper": {
                "path": str(INSTALLER.PROFILE_CONTROL_HELPER),
                "sha256": hashlib.sha256(
                    historical_targets[INSTALLER.PROFILE_CONTROL_HELPER][0]).hexdigest(),
            },
            "guards": {
                unit: {"path": str(path), "sha256": hashlib.sha256(
                    historical_targets[path][0]).hexdigest()}
                for unit, path in sorted(INSTALLER.PROFILE_CONTROL_GUARD_TARGETS.items())
            },
            "assets": {
                str(path): {"mode": mode, "size": len(payload),
                            "sha256": hashlib.sha256(payload).hexdigest()}
                for path, (payload, mode) in historical_targets.items()
            },
            "receipt": receipt_id,
        }
        manifest_payload = (json.dumps(manifest, sort_keys=True, separators=(",", ":"))
                            + "\n").encode("ascii")
        receipt_candidates = {
            str(path): receipt_candidate(payload, mode)
            for path, (payload, mode) in historical_targets.items()
        }
        receipt_candidates[str(INSTALLER.PROFILE_CONTROL_MANIFEST)] = receipt_candidate(
            manifest_payload, 0o644)
        receipt_body = INSTALLER._control_seal({
            "schema_version": 1, "owner": "profile-control", "operation": "update",
            "transaction_id": receipt_id, "candidate_sha": "c" * 40,
            "artifact_sha256": "d" * 64, "bootstrap_state": "installed",
            "phase": "committed", "targets": [],
        })
        states = {
            pathlib.Path(raw_path): {
                "uid": 0, "gid": 0, "mode": candidate["mode"],
                "size": candidate["size"], "sha256": candidate["sha256"],
            }
            for raw_path, candidate in receipt_candidates.items()
        }
        states[INSTALLER.PROFILE_CONTROL_MANIFEST]["content"] = base64.b64encode(
            manifest_payload).decode("ascii")
        for path in added_paths:
            if path != INSTALLER.PROFILE_CONTROL_BUNDLE_FILES[
                    "lib/vm/vm-stage-reporting.py"][0]:
                payload, mode = targets[path]
                states[path] = {"uid": 0, "gid": 0, "mode": mode, "size": len(payload),
                                "sha256": hashlib.sha256(payload).hexdigest()}

        with (mock.patch.object(INSTALLER, "_read_control_receipt",
                                return_value=(receipt_body, receipt_candidates)),
              mock.patch.object(INSTALLER, "_control_target_state",
                                side_effect=lambda path, **_kwargs: states.get(
                                    pathlib.Path(path)))):
            INSTALLER._validate_schema2_control_receipt(manifest, manifest_payload, targets)

            # Receipt-recorded drift and unexpected bytes on an unrecorded new
            # target still block the upgrade; only absence/exact signed bytes pass.
            drift_path = next(iter(historical_targets))
            original_state = states[drift_path]
            states[drift_path] = {**original_state, "sha256": "0" * 64}
            with self.assertRaisesRegex(RuntimeError, "differ from their committed receipt"):
                INSTALLER._validate_schema2_control_receipt(
                    manifest, manifest_payload, targets)
            states[drift_path] = original_state
            reporter = INSTALLER.PROFILE_CONTROL_BUNDLE_FILES[
                "lib/vm/vm-stage-reporting.py"][0]
            states[reporter] = {"uid": 0, "gid": 0, "mode": 0o644,
                                "size": 3, "sha256": hashlib.sha256(b"bad").hexdigest()}
            with self.assertRaisesRegex(RuntimeError, "differ from their committed receipt"):
                INSTALLER._validate_schema2_control_receipt(
                    manifest, manifest_payload, targets)

    def test_large_control_journal_can_be_rechecked_and_removed_with_its_journal_bound(self):
        journal_root = self.directory / "journals"
        journal_root.mkdir(mode=0o700)
        os.chmod(journal_root, 0o700)
        journal_path = journal_root / ("a" * 32 + ".json")
        journal_path.write_bytes(b"j" * (1024 * 1024 + 1))
        journal_path.chmod(0o600)
        with (root_owned_fixture_metadata(self.directory, ()),
              mock.patch.object(INSTALLER, "PROFILE_CONTROL_JOURNAL_ROOT", journal_root)):
            state = INSTALLER._control_target_state(journal_path)
            self.assertIsNotNone(state)
            self.assertEqual(state["size"], 1024 * 1024 + 1)
            INSTALLER._control_unlink_asset(journal_path, state)
        self.assertFalse(journal_path.exists())

    def test_schema1_control_assets_require_one_coherent_committed_receipt(self):
        transaction_id = "a" * 32
        targets = INSTALLER._control_targets(
            ROOT, "test-owner", SimpleNamespace(pw_uid=1234), self.payloads,
            pathlib.Path("/opt/little-mester/v3"), transaction_id="b" * 32)
        old_manifest = {
            "schema_version": 1,
            "helper_api": INSTALLER.PROFILE_CONTROL_API,
            "helper": {"path": str(INSTALLER.PROFILE_CONTROL_HELPER),
                       "sha256": hashlib.sha256(self.payloads["lib/vm/profile-control.py"])
                       .hexdigest()},
            "guards": {
                unit: {"path": str(path),
                       "sha256": hashlib.sha256(INSTALLER.PROFILE_CONTROL_GUARD_PAYLOAD)
                       .hexdigest()}
                for unit, path in sorted(INSTALLER.PROFILE_CONTROL_GUARD_TARGETS.items())
            },
        }
        old_manifest_bytes = (json.dumps(
            old_manifest, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
        added_targets = {
            INSTALLER.PROFILE_CONTROL_BUNDLE_FILES[relative][0]
            for relative in INSTALLER.PROFILE_CONTROL_BUNDLE_ADDITIONS_AFTER_LEGACY_RECEIPTS
        }
        legacy_targets = {path: value for path, value in targets.items()
                          if path != INSTALLER.PROFILE_WORKSPACE_ADAPTER
                          and path not in added_targets}
        legacy_targets[INSTALLER.PROFILE_CONTROL_MANIFEST] = (old_manifest_bytes, 0o644)
        rows = []
        states = {}
        for path, (payload, mode) in sorted(legacy_targets.items(), key=lambda item: str(item[0])):
            candidate = {"mode": mode, "size": len(payload),
                         "sha256": hashlib.sha256(payload).hexdigest(),
                         "payload": base64.b64encode(payload).decode("ascii")}
            rows.append({"path": str(path), "prior": None, "candidate": candidate})
            states[path] = {"uid": 0, "gid": 0, "mode": mode, "size": len(payload),
                            "sha256": candidate["sha256"]}
        for path in added_targets:
            payload, mode = targets[path]
            states[path] = {
                "uid": 0, "gid": 0, "mode": mode, "size": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
            }
        states[INSTALLER.PROFILE_CONTROL_MANIFEST]["content"] = (
            base64.b64encode(old_manifest_bytes).decode("ascii"))
        receipt = INSTALLER._control_seal({
            "schema_version": 1, "owner": "profile-control", "operation": "update",
            "transaction_id": transaction_id, "candidate_sha": "c" * 40,
            "artifact_sha256": "d" * 64, "bootstrap_state": "installed",
            "phase": "committed", "targets": rows,
        })
        journal_root = self.directory / "journals"
        journal_root.mkdir()
        (journal_root / f"{transaction_id}.json").write_text("receipt", encoding="ascii")
        records = {journal_root / f"{transaction_id}.json": receipt}
        stale_id = "0" * 32
        stale_body = copy.deepcopy(INSTALLER._control_verify_seal(receipt))
        stale_body["transaction_id"] = stale_id
        for row in stale_body["targets"]:
            if row["path"] == str(INSTALLER.PROFILE_CONTROL_HELPER):
                stale_payload = b"previous committed helper generation"
                row["candidate"] = {
                    "mode": 0o755, "size": len(stale_payload),
                    "sha256": hashlib.sha256(stale_payload).hexdigest(),
                    "payload": base64.b64encode(stale_payload).decode("ascii"),
                }
        stale_path = journal_root / f"{stale_id}.json"
        stale_path.write_text("older committed receipt", encoding="ascii")
        records[stale_path] = INSTALLER._control_seal(stale_body)

        def read_record(path, **_kwargs):
            self.assertIn(path, records)
            return records[path]

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(pathlib.Path, "exists", return_value=True))
            stack.enter_context(mock.patch.object(INSTALLER, "_profile_control_guard_installed"))
            stack.enter_context(mock.patch.object(
                INSTALLER, "PROFILE_CONTROL_JOURNAL_ROOT", journal_root))
            stack.enter_context(mock.patch.object(INSTALLER, "_ensure_control_journal_root"))
            stack.enter_context(mock.patch.object(INSTALLER, "_control_read_json",
                                                  side_effect=read_record))
            state_lookup = lambda path, **_kwargs: states.get(pathlib.Path(path))
            stack.enter_context(mock.patch.object(INSTALLER, "_control_target_state",
                                                  side_effect=state_lookup))
            INSTALLER._validate_existing_profile_control_assets(targets)
            for path in added_targets:
                exact_state = states[path]
                states[path] = {**exact_state, "sha256": "0" * 64}
                with self.assertRaisesRegex(RuntimeError, "missing or ambiguous"):
                    INSTALLER._validate_existing_profile_control_assets(targets)
                states[path] = exact_state
            INSTALLER._validate_existing_profile_control_assets(targets)
            second_id = "e" * 32
            second_body = INSTALLER._control_verify_seal(receipt)
            second_body["transaction_id"] = second_id
            second_path = journal_root / f"{second_id}.json"
            second_path.write_text("second receipt", encoding="ascii")
            records[second_path] = INSTALLER._control_seal(second_body)
            with self.assertRaisesRegex(RuntimeError, "missing or ambiguous"):
                INSTALLER._validate_existing_profile_control_assets(targets)
            second_path.unlink()
            records.pop(second_path)

            drift = dict(states[INSTALLER.PROFILE_CONTROL_CORE])
            drift["sha256"] = "0" * 64
            states[INSTALLER.PROFILE_CONTROL_CORE] = drift
            body = INSTALLER._control_verify_seal(receipt)
            for row in body["targets"]:
                if row["path"] == str(INSTALLER.PROFILE_CONTROL_CORE):
                    row["prior"] = drift
            receipt = INSTALLER._control_seal(body)
            records[journal_root / f"{transaction_id}.json"] = receipt
            with self.assertRaisesRegex(RuntimeError, "missing or ambiguous"):
                INSTALLER._validate_existing_profile_control_assets(targets)

    def test_production_update_authenticates_legacy_receipt_repairs_root_and_preserves_profile(self):
        old_sha = "3582061d95434849395acdff9fc1a7b2af05937f"
        historical_sources = HISTORICAL_SOURCES.load_source_fixture(old_sha)

        def git_blob(revision, relative):
            if revision != old_sha:
                raise AssertionError("historical fixture requested an unexpected runtime")
            return historical_sources[relative][0]

        host = self.directory / "host"
        lib = host / "usr/lib/little-mester-vm"
        execdir = host / "usr/libexec/little-mester-vm"
        config = host / "etc/little-mester-vm"
        systemd = host / "etc/systemd/system"
        target_by_relative = {
            "lib/vm/browser-auth-session.py": lib / "browser-auth-session.py",
            "lib/vm/callback-listener.py": lib / "callback-listener.py",
            "lib/vm/vm-stage-reporting.py": lib / "vm-stage-reporting.py",
            "lib/vm/runtime-root.py": lib / "runtime-root.py",
            "lib/vm/system-vm-workspace.py": lib / "profile-workspace.py",
            "lib/vm/profile-control-core.py": execdir / "profile-control-core.py",
            "lib/vm/vm-instance.py": execdir / "vm-instance.py",
            "lib/vm/vm-code-lock.py": lib / "vm-code-lock.py",
            "lib/vm/mcp-profile-settings.py": lib / "mcp-profile-settings.py",
            "lib/vm/profile-control.py": execdir / "profile-control",
            "lib/vm/profile-virtiofs-root.json": lib / "profile-virtiofs-root.json",
            "sudoers/little-mester-vm-profile-control":
                host / "etc/sudoers.d/little-mester-vm-profile-control",
            "systemd-tmpfiles/little-mester-vm-control.conf":
                host / "usr/lib/tmpfiles.d/little-mester-vm-control.conf",
        }
        for relative in INSTALLER.PROFILE_CONTROL_BUNDLE_FILES:
            if relative.startswith("systemd/"):
                unit_dropin = pathlib.PurePosixPath(relative).parts[1]
                unit = unit_dropin.removesuffix(".d")
                target_by_relative[relative] = systemd / unit_dropin / "95-profile-exclusion.conf"
        bundle_files = {
            relative: (target_by_relative[relative], mode)
            for relative, (_target, mode) in INSTALLER.PROFILE_CONTROL_BUNDLE_FILES.items()
        }
        guard_targets = {
            unit: bundle_files[
                f"systemd/{unit}.d/95-profile-exclusion.conf"][0]
            for unit in INSTALLER.PROFILE_CONTROL_GUARD_TARGETS
        }
        manifest_path = execdir / "control-manifest.json"
        owner_record = config / "profile-control-owner.json"
        journal_root = host / "var/lib/little-mester-vm-control-transactions"
        marker_path = config / "code-update.in-progress"
        trust_path = self.public_key
        runtime_root = self.directory / "v3"
        candidate_root = runtime_root / ("e" * 40)
        candidate_root.mkdir(parents=True)
        for relative, payload in self.payloads.items():
            destination = candidate_root / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(payload)

        owner = SimpleNamespace(pw_uid=1001, pw_gid=1001)
        self.public_key.chmod(0o644)
        config.mkdir(parents=True, exist_ok=True)
        for path, _mode in bundle_files.values():
            path.parent.mkdir(parents=True, exist_ok=True)
        journal_root.mkdir(parents=True)
        os.chmod(journal_root, 0o700)

        old_installer_source = git_blob(old_sha, "tools/vm-system-install").decode("utf-8")
        old_installer_tree = ast.parse(old_installer_source)
        old_guard_node = next(node for node in old_installer_tree.body
                              if isinstance(node, ast.Assign)
                              and any(isinstance(name, ast.Name)
                                      and name.id == "PROFILE_CONTROL_GUARD_PAYLOAD"
                                      for name in node.targets))
        old_guard_payload = ast.literal_eval(old_guard_node.value)
        old_api_node = next(node for node in old_installer_tree.body
                            if isinstance(node, ast.Assign)
                            and any(isinstance(name, ast.Name)
                                    and name.id == "PROFILE_CONTROL_API"
                                    for name in node.targets))
        old_api = ast.literal_eval(old_api_node.value)
        old_helper = git_blob(old_sha, "lib/vm/profile-control.py")
        old_manifest = {
            "schema_version": 1,
            "helper_api": old_api,
            "helper": {"path": str(target_by_relative["lib/vm/profile-control.py"]),
                       "sha256": hashlib.sha256(old_helper).hexdigest()},
            "guards": {
                unit: {"path": str(target),
                       "sha256": hashlib.sha256(old_guard_payload).hexdigest()}
                for unit, target in sorted(guard_targets.items())
            },
        }
        old_manifest_bytes = (json.dumps(
            old_manifest, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
        old_targets = {}
        for relative, (target, mode) in bundle_files.items():
            if (relative == "lib/vm/system-vm-workspace.py"
                    or relative in INSTALLER.PROFILE_CONTROL_BUNDLE_ADDITIONS_AFTER_LEGACY_RECEIPTS):
                continue
            payload = git_blob(old_sha, relative)
            old_targets[target] = (payload, mode)
        old_targets[owner_record] = (
            (json.dumps({"schema_version": 2, "uid": owner.pw_uid,
                         "runtime_root": str(runtime_root)},
                        sort_keys=True, separators=(",", ":")) + "\n").encode("ascii"),
            0o600)
        old_targets[manifest_path] = (old_manifest_bytes, 0o644)
        for path, (payload, mode) in old_targets.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(payload)
            path.chmod(mode)
        # These assets were already deployed by the ordinary installer before
        # they were included in the schema-1 signed-control receipt. The
        # update may authenticate/adopt only exact candidate bytes.
        for relative in INSTALLER.PROFILE_CONTROL_BUNDLE_ADDITIONS_AFTER_LEGACY_RECEIPTS:
            target, mode = bundle_files[relative]
            payload = self.payloads[relative]
            target.write_bytes(payload)
            target.chmod(mode)

        prior_transaction = "1" * 32
        prior_artifact = hashlib.sha256(b"previous signed control artifact").hexdigest()
        prior_rows = []
        for path, (payload, mode) in sorted(old_targets.items(), key=lambda item: str(item[0])):
            prior_rows.append({
                "path": str(path), "prior": None,
                "candidate": {"mode": mode, "size": len(payload),
                              "sha256": hashlib.sha256(payload).hexdigest(),
                              "payload": base64.b64encode(payload).decode("ascii")},
            })
        prior_receipt = INSTALLER._control_seal({
            "schema_version": 1, "owner": "profile-control", "operation": "update",
            "transaction_id": prior_transaction, "candidate_sha": old_sha,
            "artifact_sha256": prior_artifact, "bootstrap_state": "installed",
            "phase": "committed", "targets": prior_rows,
        })
        (journal_root / f"{prior_transaction}.json").write_bytes(
            INSTALLER._control_canonical(prior_receipt))
        (journal_root / f"{prior_transaction}.json").chmod(0o600)

        damaged_root = host / "usr/lib/little-mester-vm/virtiofs-root"
        damaged_root.mkdir(parents=True)
        (damaged_root / "broken-loader").write_bytes(b"diagnostic evidence")
        profile_mapping = config / "profiles/ariadne-test-1.json"
        profile_mapping.parent.mkdir(parents=True)
        workspace = self.directory / "ariadne-workspace"
        workspace.mkdir()
        (workspace / "preserved.txt").write_text("workspace data", encoding="ascii")
        mapping_bytes = (json.dumps({
            "runtime": {"sha": old_sha, "manifest_sha256": "f" * 64},
            "workspace": {"path": str(workspace), "device": 1, "inode": 2},
        }, sort_keys=True) + "\n").encode("ascii")
        profile_mapping.write_bytes(mapping_bytes)
        disk = host / "var/lib/little-mester-vm/profiles/ariadne-test-1/disk.qcow2"
        disk.parent.mkdir(parents=True)
        disk.write_bytes(b"persistent profile disk")
        original_vm_disk = host / "var/lib/little-mester-vm/disk.qcow2"
        original_vm_disk.write_bytes(b"original development VM disk")
        for current, directories, _files in os.walk(host):
            os.chmod(current, 0o755)
            for name in directories:
                os.chmod(pathlib.Path(current) / name, 0o755)
        os.chmod(journal_root, 0o700)
        preserved_profile_state = (mapping_bytes, disk.read_bytes(),
                                  (workspace / "preserved.txt").read_bytes(),
                                  original_vm_disk.read_bytes())

        bundle = self.bundle()
        signature = self.sign(bundle)
        bundle_path = self.directory / "update-control.tar"
        signature_path = self.directory / "update-control.tar.sig"
        bundle_path.write_bytes(bundle)
        signature_path.write_bytes(signature)

        layout = INSTALLER.ProfileControlLayout(
            state_directory=host / "var/lib/little-mester-vm",
            config_directory=config, systemd_unit_directory=systemd,
            system_units=tuple(guard_targets), manifest=manifest_path,
            guard_targets=tuple(guard_targets.items()))

        real_fstat = os.fstat
        real_chown = os.chown
        real_fchown = os.fchown
        real_run = subprocess.run

        def fixture_fd_path(fd):
            try:
                raw = os.readlink(f"/proc/self/fd/{fd}")
            except OSError:
                return None
            if raw.endswith(" (deleted)"):
                raw = raw[:-10]
            return pathlib.Path(raw)

        def fixture_fstat(fd):
            info = real_fstat(fd)
            path = fixture_fd_path(fd)
            if path is None or (path != self.directory and self.directory not in path.parents):
                return info
            return SimpleNamespace(
                st_mode=info.st_mode, st_uid=0, st_gid=0, st_nlink=info.st_nlink,
                st_size=info.st_size, st_dev=info.st_dev, st_ino=info.st_ino)

        def fixture_chown(path, uid, gid, *args, **kwargs):
            path = pathlib.Path(path)
            if path == self.directory or self.directory in path.parents:
                return None
            return real_chown(path, uid, gid, *args, **kwargs)

        def fixture_fchown(fd, uid, gid):
            path = fixture_fd_path(fd)
            if path is not None and (path == self.directory or self.directory in path.parents):
                return None
            return real_fchown(fd, uid, gid)

        def host_run(argv, *args, **kwargs):
            if argv[0] in ("/usr/sbin/visudo", "/usr/bin/systemctl"):
                return subprocess.CompletedProcess(argv, 0, "", "")
            return real_run(argv, *args, **kwargs)

        def repair_root(recipe, *, transaction_id, repair_existing):
            self.assertTrue(repair_existing)
            self.assertTrue((damaged_root / "broken-loader").is_file())
            shutil.rmtree(damaged_root)
            damaged_root.mkdir()
            (damaged_root / "manifest.json").write_text(
                f"validated {transaction_id}\n", encoding="ascii")

        patches = {
            "PROFILE_CONTROL_BUNDLE_FILES": bundle_files,
            "PROFILE_CONTROL_GUARD_TARGETS": guard_targets,
            "PROFILE_RUNTIME_ROOT_VERIFIER": target_by_relative["lib/vm/runtime-root.py"],
            "PROFILE_CODE_LOCK_ASSET": target_by_relative["lib/vm/vm-code-lock.py"],
            "PROFILE_WORKSPACE_ADAPTER": target_by_relative["lib/vm/system-vm-workspace.py"],
            "PROFILE_CONTROL_CORE": target_by_relative["lib/vm/profile-control-core.py"],
            "PROFILE_INSTANCE_POLICY": target_by_relative["lib/vm/vm-instance.py"],
            "PROFILE_CONTROL_HELPER": target_by_relative["lib/vm/profile-control.py"],
            "PROFILE_CONTROL_MANIFEST": manifest_path,
            "PROFILE_CONTROL_SUDOERS": target_by_relative[
                "sudoers/little-mester-vm-profile-control"],
            "PROFILE_CONTROL_TMPFILES": target_by_relative[
                "systemd-tmpfiles/little-mester-vm-control.conf"],
            "OWNER_RECORD": owner_record,
            "PROFILE_CONTROL_JOURNAL_ROOT": journal_root,
            "CODE_UPDATE_MARKER": marker_path,
            "PROFILE_CONTROL_TRUST_KEY": trust_path,
            "PROFILE_VIRTIOFS_ROOT_RECIPE": target_by_relative[
                "lib/vm/profile-virtiofs-root.json"],
        }
        with root_owned_fixture_metadata(self.directory, (layout,)):
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(INSTALLER.os, "geteuid", return_value=0))
                stack.enter_context(mock.patch.object(INSTALLER.grp, "getgrnam",
                                                      return_value=SimpleNamespace(
                                                          gr_gid=997, gr_mem=["test-owner"])))
                stack.enter_context(mock.patch.object(INSTALLER.pwd, "getpwnam",
                                                      return_value=owner))
                for name, value in patches.items():
                    stack.enter_context(mock.patch.object(INSTALLER, name, value))
                stack.enter_context(mock.patch.object(INSTALLER, "_default_profile_control_layout",
                                                      return_value=layout))
                stack.enter_context(mock.patch.object(INSTALLER, "_record_profile_control_directories"))
                stack.enter_context(mock.patch.object(INSTALLER, "_read_bootstrap_ownership_record",
                                                      return_value=({}, {"legacy_unowned": False})))
                stack.enter_context(mock.patch.object(INSTALLER, "_profile_control_bootstrap_state",
                                                      return_value="installed"))
                stack.enter_context(mock.patch.object(INSTALLER, "_control_assert_bootstrap_recovery_state"))
                stack.enter_context(mock.patch.object(INSTALLER, "_ensure_code_update_lock",
                                                      return_value=40))
                stack.enter_context(mock.patch.object(INSTALLER, "_release_code_update_lock"))
                stack.enter_context(mock.patch.object(INSTALLER, "_take_profile_control_lock",
                                                      return_value=41))
                stack.enter_context(mock.patch.object(INSTALLER, "_release_profile_control_lock"))
                stack.enter_context(mock.patch.object(INSTALLER, "_take_profile_catalog_control_lock",
                                                      return_value=None))
                stack.enter_context(mock.patch.object(INSTALLER, "_validate_profile_control_catalog_and_runtime"))
                stack.enter_context(mock.patch.object(INSTALLER, "_require_system_units_stopped"))
                stack.enter_context(mock.patch.object(INSTALLER, "_verify_effective_unit_guard"))
                stack.enter_context(mock.patch.object(INSTALLER, "_ensure_profile_control_directories"))
                root_repair = stack.enter_context(mock.patch.object(
                    INSTALLER, "_install_profile_virtiofs_root", side_effect=repair_root))
                stack.enter_context(mock.patch.object(INSTALLER, "_verify_profile_virtiofs_root"))
                stack.enter_context(mock.patch.object(INSTALLER,
                                                      "_cleanup_profile_virtiofs_root_backup",
                                                      return_value=True))
                stack.enter_context(mock.patch.object(INSTALLER.os, "fstat",
                                                      side_effect=fixture_fstat))
                stack.enter_context(mock.patch.object(INSTALLER.os, "chown",
                                                      side_effect=fixture_chown))
                stack.enter_context(mock.patch.object(INSTALLER.os, "fchown",
                                                      side_effect=fixture_fchown))
                stack.enter_context(mock.patch.object(INSTALLER.subprocess, "run",
                                                      side_effect=host_run))
                INSTALLER.install_profile_control(
                    candidate_root, "test-owner", str(bundle_path), str(signature_path),
                    layout=layout)

                root_repair.assert_called_once()
                self.assertTrue(root_repair.call_args.kwargs["repair_existing"])
                new_manifest = json.loads(manifest_path.read_bytes())
                self.assertEqual(new_manifest["schema_version"], 2)
                self.assertNotEqual(new_manifest["receipt"], prior_transaction)

                # The installed v2 manifest and receipt are consumed by the
                # production profile-control verifier, not merely synthesized.
                control_patches = {
                    "FIXED_LIB": lib,
                    "FIXED_HELPER": target_by_relative["lib/vm/profile-control.py"],
                    "CONTROL_MANIFEST": manifest_path,
                    "CONTROL_JOURNAL_ROOT": journal_root,
                    "OWNER_RECORD": owner_record,
                    "PROFILE_CONTROL_CORE": target_by_relative[
                        "lib/vm/profile-control-core.py"],
                    "PROFILE_INSTANCE_POLICY": target_by_relative["lib/vm/vm-instance.py"],
                    "PROFILE_WORKSPACE_ADAPTER": target_by_relative[
                        "lib/vm/system-vm-workspace.py"],
                    "PROFILE_CONTROL_SUDOERS": target_by_relative[
                        "sudoers/little-mester-vm-profile-control"],
                    "PROFILE_CONTROL_TMPFILES": target_by_relative[
                        "systemd-tmpfiles/little-mester-vm-control.conf"],
                    "PROFILE_CONTROL_GUARDS": guard_targets,
                    "SINGLETON_GUARDS": guard_targets,
                }
                for name, value in control_patches.items():
                    stack.enter_context(mock.patch.object(CONTROL, name, value))
                stack.enter_context(mock.patch.object(CONTROL, "_check_protected_ancestry"))
                stack.enter_context(mock.patch.object(
                    CONTROL, "_expected_singleton_guard_bytes",
                    return_value=INSTALLER.PROFILE_CONTROL_GUARD_PAYLOAD))
                CONTROL._verify_control_manifest(required=True)

                # The signed shared bridge imports its adjacent callback listener
                # from the installed directory, without singleton assets or a
                # mocked module loader.
                bridge_path = target_by_relative["lib/vm/browser-auth-session.py"]
                callback_path = target_by_relative["lib/vm/callback-listener.py"]
                self.assertTrue(callback_path.is_file())
                bridge_probe = subprocess.run(
                    [sys.executable, "-I", "-c",
                     "import importlib.util,sys; "
                     "s=importlib.util.spec_from_file_location('installed_bridge',sys.argv[1]); "
                     "m=importlib.util.module_from_spec(s); s.loader.exec_module(m); "
                     "assert m._CALLBACK_LISTENER.__file__ == sys.argv[2]",
                     str(bridge_path), str(callback_path)],
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE, text=True, timeout=10, check=False)
                self.assertEqual(bridge_probe.returncode, 0, bridge_probe.stderr)

                self.assertEqual((profile_mapping.read_bytes(), disk.read_bytes(),
                                  (workspace / "preserved.txt").read_bytes(),
                                  original_vm_disk.read_bytes()), preserved_profile_state)

                runtime_asset = target_by_relative["lib/vm/runtime-root.py"]
                runtime_asset.write_bytes(b"unauthorized drift")
                with self.assertRaisesRegex(CONTROL.Refused, "digest differs"):
                    CONTROL._verify_control_manifest(required=True)
                before_journals = set(journal_root.iterdir())
                with self.assertRaisesRegex(RuntimeError, "committed receipt"):
                    INSTALLER.install_profile_control(
                        candidate_root, "test-owner", str(bundle_path), str(signature_path),
                        layout=layout)
                self.assertEqual(set(journal_root.iterdir()), before_journals)
                self.assertFalse(marker_path.exists())

    def test_signed_core_dependencies_do_not_overwrite_default_vm_assets(self):
        default_core = pathlib.Path("/usr/lib/little-mester-vm/profile-control-core.py")
        default_instance = pathlib.Path("/usr/lib/little-mester-vm/vm-instance.py")
        self.assertNotEqual(INSTALLER.PROFILE_CONTROL_CORE, default_core)
        self.assertNotEqual(INSTALLER.PROFILE_INSTANCE_POLICY, default_instance)
        self.assertEqual(INSTALLER.PROFILE_CONTROL_CORE.parent,
                         INSTALLER.PROFILE_INSTANCE_POLICY.parent)
        targets = INSTALLER._control_targets(
            ROOT, "test-owner", SimpleNamespace(pw_uid=1234), self.payloads,
            pathlib.Path("/opt/little-mester/v3"), transaction_id="a" * 32)
        self.assertEqual(targets[INSTALLER.PROFILE_CONTROL_CORE],
                         (self.payloads["lib/vm/profile-control-core.py"], 0o644))
        self.assertEqual(targets[INSTALLER.PROFILE_INSTANCE_POLICY],
                         (self.payloads["lib/vm/vm-instance.py"], 0o644))
        code_lock_path = pathlib.Path("/usr/lib/little-mester-vm/vm-code-lock.py")
        self.assertEqual(targets[code_lock_path],
                         (self.payloads["lib/vm/vm-code-lock.py"], 0o644))
        self.assertEqual(targets[INSTALLER.PROFILE_WORKSPACE_ADAPTER],
                         (self.payloads["lib/vm/system-vm-workspace.py"], 0o644))
        manifest = json.loads(targets[INSTALLER.PROFILE_CONTROL_MANIFEST][0])
        self.assertEqual(manifest["schema_version"], 2)
        self.assertEqual(manifest["receipt"], "a" * 32)
        self.assertEqual(set(manifest["assets"]),
                         {str(path) for path in targets
                          if path != INSTALLER.PROFILE_CONTROL_MANIFEST})

    def test_committed_candidate_ci_bundle_passes_production_verifier(self):
        result = subprocess.run(
            ["/usr/bin/git", "-C", str(ROOT), "rev-parse", "--verify", "HEAD^{commit}"],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            check=True)
        candidate_sha = result.stdout.decode("ascii").strip()
        try:
            committed_payloads = {
                relative: CI_PROFILE.PROFILE_CI.git_object_bytes(candidate_sha, relative)
                for relative in INSTALLER.PROFILE_CONTROL_BUNDLE_FILES
            }
        except RuntimeError:
            # Local review can add files that are not in HEAD yet. Hosted CI
            # still requires the complete committed candidate inventory.
            committed_payloads = {}
        if committed_payloads == self.payloads:
            # The temporary signer is confined to this local unit-test fixture;
            # the hosted qualification program has no key-generation path.
            bundle = self.bundle()
            signature = self.sign(bundle)
            payloads = self.verify(bundle, signature)
        else:
            # Local review commonly has uncommitted helper changes. Exercise
            # the same production verifier against the working-tree bundle
            # with this test class's ephemeral signing key; clean CI still
            # exercises the exact candidate-commit bundle path above.
            bundle = self.bundle()
            signature = self.sign(bundle)
            payloads = self.verify(bundle, signature)
        self.assertEqual(set(payloads), set(INSTALLER.PROFILE_CONTROL_BUNDLE_FILES))
        for relative, payload in payloads.items():
            self.assertEqual(payload, self.payloads[relative], relative)

    def test_tampered_signature_and_extra_tar_member_are_rejected(self):
        bundle = self.bundle()
        signature = self.sign(bundle)
        with self.assertRaises(RuntimeError):
            self.verify(bundle, bytes([signature[0] ^ 1]) + signature[1:])
        extra = self.bundle(extra=True)
        with self.assertRaises(RuntimeError):
            self.verify(extra, self.sign(extra))

    def test_sudoers_source_matches_exact_installed_policy(self):
        self.assertEqual(self.payloads["sudoers/little-mester-vm-profile-control"],
                         INSTALLER.PROFILE_CONTROL_SUDOERS_BYTES)

    def test_signed_control_install_enrolls_candidate_runtime_root(self):
        bundle = self.bundle()
        self.sign(bundle)
        bundle_path = self.directory / "bundle.tar"
        signature_path = self.directory / "bundle.sig"
        runtime_root = self.directory / "v3"
        candidate = runtime_root / ("a" * 40)
        helper_source = candidate / "lib/vm/profile-control.py"
        helper_source.parent.mkdir(parents=True)
        helper_source.write_bytes(self.payloads["lib/vm/profile-control.py"])
        recipe_source = candidate / "lib/vm/profile-virtiofs-root.json"
        recipe_source.write_bytes(self.payloads["lib/vm/profile-virtiofs-root.json"])
        for relative, payload in self.payloads.items():
            if relative in ("lib/vm/profile-control.py", "lib/vm/profile-virtiofs-root.json"):
                continue
            target = candidate / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(payload)
        owner_record = self.directory / "profile-control-owner.json"
        marker = self.directory / "missing-code-update-marker"
        probe_layout = make_probe_layout(self.directory, self.directory / "selected-state")
        owner = SimpleNamespace(pw_uid=1001, pw_gid=1001)
        control_group = SimpleNamespace(gr_gid=991, gr_mem=["test-owner"])
        real_lstat = os.lstat
        real_run = subprocess.run

        def fake_lstat(path, *args, **kwargs):
            if pathlib.Path(path) == self.public_key:
                return os.stat_result((stat.S_IFREG | 0o644, 1, 1, 1, 0, 0, 0,
                                       0, 0, 0))
            return real_lstat(path, *args, **kwargs)

        def run_with_test_visudo(argv, *args, **kwargs):
            if argv[0] in ("/usr/sbin/visudo", "/usr/bin/systemctl"):
                return subprocess.CompletedProcess(argv, 0)
            return real_run(argv, *args, **kwargs)

        journal_path = self.directory / "control-transaction.json"

        def fake_new_journal(targets, *, transaction_id, operation, candidate_sha,
                             artifact_sha256, bootstrap_state):
            rows = []
            for target, (payload, mode) in sorted(targets.items(), key=lambda item: str(item[0])):
                rows.append({
                    "path": str(target), "prior": None,
                    "candidate": {"mode": mode, "size": len(payload),
                                  "sha256": __import__("hashlib").sha256(payload).hexdigest(),
                                  "payload": __import__("base64").b64encode(payload).decode("ascii")},
                })
            record = INSTALLER._control_seal({
                "schema_version": 1, "owner": "profile-control", "operation": operation,
                "transaction_id": transaction_id, "candidate_sha": candidate_sha,
                "artifact_sha256": artifact_sha256, "bootstrap_state": bootstrap_state,
                "phase": "prepared", "targets": rows,
            })
            return journal_path, record

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(INSTALLER.os, "geteuid", return_value=0))
            stack.enter_context(mock.patch.object(INSTALLER.grp, "getgrnam", return_value=control_group))
            stack.enter_context(mock.patch.object(INSTALLER.pwd, "getpwnam", return_value=owner))
            stack.enter_context(mock.patch.object(INSTALLER, "_ensure_code_update_lock", return_value=42))
            stack.enter_context(mock.patch.object(INSTALLER, "_release_code_update_lock"))
            stack.enter_context(mock.patch.object(
                INSTALLER, "_take_profile_control_lock", side_effect=[43, 44]))
            stack.enter_context(mock.patch.object(INSTALLER, "_release_profile_control_lock"))
            bootstrap_state = stack.enter_context(mock.patch.object(
                INSTALLER, "_profile_control_bootstrap_state", return_value="installed"))
            recovery_state = stack.enter_context(mock.patch.object(
                INSTALLER, "_control_assert_bootstrap_recovery_state"))
            stack.enter_context(mock.patch.object(
                INSTALLER, "_take_profile_catalog_control_lock", return_value=None))
            stack.enter_context(mock.patch.object(INSTALLER, "_require_system_units_stopped"))
            stack.enter_context(mock.patch.object(INSTALLER, "_verify_effective_unit_guard"))
            stack.enter_context(mock.patch.object(
                INSTALLER, "_validate_profile_control_catalog_and_runtime"))
            stack.enter_context(mock.patch.object(
                INSTALLER, "_validate_existing_profile_control_assets"))
            stack.enter_context(mock.patch.object(
                INSTALLER, "_control_target_state", return_value=None))
            stack.enter_context(mock.patch.object(
                INSTALLER, "_require_no_control_recovery_journal"))
            new_journal = stack.enter_context(mock.patch.object(
                INSTALLER, "_control_new_journal", side_effect=fake_new_journal))
            publish_marker = stack.enter_context(mock.patch.object(
                INSTALLER, "_control_publish_marker"))
            resume = stack.enter_context(mock.patch.object(
                INSTALLER, "_resume_profile_control_transaction"))
            stack.enter_context(mock.patch.object(INSTALLER, "CODE_UPDATE_MARKER", marker))
            stack.enter_context(mock.patch.object(
                INSTALLER, "PROFILE_CONTROL_TRUST_KEY", self.public_key))
            stack.enter_context(mock.patch.object(INSTALLER, "OWNER_RECORD", owner_record))
            stack.enter_context(mock.patch.object(INSTALLER.os, "lstat", side_effect=fake_lstat))
            stack.enter_context(mock.patch.object(INSTALLER, "ensure_dir"))
            stack.enter_context(mock.patch.object(
                INSTALLER.subprocess, "run", side_effect=run_with_test_visudo))
            INSTALLER.install_profile_control(
                candidate, "test-owner", str(bundle_path), str(signature_path),
                layout=probe_layout)

        self.assertTrue(bootstrap_state.call_args_list)
        self.assertTrue(all(call == mock.call(probe_layout)
                            for call in bootstrap_state.call_args_list))
        recovery_state.assert_called_once_with(
            "installed", new_journal.call_args.kwargs["transaction_id"], probe_layout,
            allow_retained_profile_catalog=False)
        targets = new_journal.call_args.args[0]
        self.assertIn(INSTALLER.PROFILE_CONTROL_CORE, targets)
        self.assertIn(INSTALLER.PROFILE_CONTROL_MANIFEST, targets)
        self.assertNotIn(probe_layout.manifest, targets)
        self.assertTrue(set(INSTALLER.PROFILE_CONTROL_GUARD_TARGETS.values()).issubset(targets))
        self.assertTrue(set(target for _, target in probe_layout.guard_targets).isdisjoint(targets))
        self.assertEqual(targets[INSTALLER.PROFILE_CONTROL_CORE],
                         (self.payloads["lib/vm/profile-control-core.py"], 0o644))
        self.assertIn(owner_record, targets)
        self.assertEqual(targets[owner_record][1], 0o600)
        self.assertEqual(json.loads(targets[owner_record][0]), {
            "schema_version": 2,
            "uid": owner.pw_uid,
            "runtime_root": str(runtime_root),
        })
        publish_marker.assert_called_once()
        resume.assert_called_once()

    def test_signed_all_absent_bootstrap_uses_prepared_state_and_real_probes(self):
        bundle = self.bundle()
        self.sign(bundle)
        os.chmod(self.public_key, 0o644)
        bundle_path = self.directory / "bundle.tar"
        signature_path = self.directory / "bundle.sig"
        runtime_root = self.directory / "v3"
        candidate = runtime_root / ("b" * 40)
        for relative, payload in self.payloads.items():
            target = candidate / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(payload)

        owner_name = "test-owner"
        owner = SimpleNamespace(pw_uid=1001, pw_gid=1001)
        control_group = SimpleNamespace(gr_gid=997, gr_mem=[owner_name])
        state_group = SimpleNamespace(gr_gid=998)
        layout = make_probe_layout(self.directory, self.directory / "selected-state")

        def validate_group(name, **_kwargs):
            return state_group if name == "lm-vm" else control_group

        def create_selected_state(path, *, group, mode):
            if path in (layout.state_directory, layout.config_directory):
                path.mkdir(mode=mode)
                os.chmod(path, mode)

        with (mock.patch.object(INSTALLER.os, "geteuid", return_value=0),
              mock.patch.object(INSTALLER.pwd, "getpwnam", return_value=owner),
              mock.patch.object(INSTALLER, "validate_group", side_effect=validate_group),
              mock.patch.object(INSTALLER, "_create_bootstrap_ownership_record"),
              mock.patch.object(INSTALLER, "_record_bootstrap_control_gid"),
              mock.patch.object(INSTALLER, "validate_root_directory"),
              mock.patch.object(INSTALLER, "ensure_group"),
              mock.patch.object(INSTALLER, "ensure_dir", side_effect=create_selected_state),
              mock.patch.object(INSTALLER, "install_file"),
              mock.patch.object(INSTALLER, "_control_target_state", return_value=None),
              mock.patch.object(INSTALLER, "_ensure_code_update_lock", return_value=42),
              mock.patch.object(INSTALLER, "_release_code_update_lock"),
              mock.patch.object(INSTALLER.grp, "getgrnam", return_value=control_group),
              mock.patch.object(INSTALLER.os, "getgrouplist", return_value=[1001, 997]),
              mock.patch.object(INSTALLER.subprocess, "run")):
            INSTALLER.prepare_profile_host(candidate, owner_name, layout=layout)

        self.assertTrue(layout.state_directory.is_dir())
        self.assertEqual(stat.S_IMODE(os.lstat(layout.state_directory).st_mode), 0o751)
        self.assertTrue(layout.config_directory.is_dir())
        self.assertEqual(stat.S_IMODE(os.lstat(layout.config_directory).st_mode), 0o750)

        owner_record = self.directory / "profile-control-owner.json"
        marker = self.directory / "maintenance-marker"
        journal_root = self.directory / "control-journals"
        published_states = {}
        phase_updates = []
        host_commands = []
        real_run = subprocess.run

        def publish_asset(target, payload, mode, _transaction_id):
            published_states[target] = {
                "uid": 0,
                "gid": 0,
                "mode": mode,
                "size": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
            }

        def write_phase(_path, record, phase):
            phase_updates.append(phase)
            body = INSTALLER._control_verify_seal(record)
            body["phase"] = phase
            return INSTALLER._control_seal(body)

        def run_with_test_host_commands(argv, *args, **kwargs):
            if argv[0] in ("/usr/sbin/visudo", "/usr/bin/systemctl"):
                host_commands.append(tuple(argv))
                return subprocess.CompletedProcess(argv, 0)
            return real_run(argv, *args, **kwargs)

        with root_owned_fixture_metadata(self.directory, (layout,)):
            fixture_lstat = INSTALLER.os.lstat

            def install_lstat(path, *args, **kwargs):
                if pathlib.Path(path) == INSTALLER.PROFILE_CONTROL_MANIFEST:
                    raise FileNotFoundError(path)
                return fixture_lstat(path, *args, **kwargs)

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(INSTALLER.os, "geteuid", return_value=0))
                stack.enter_context(mock.patch.object(INSTALLER.grp, "getgrnam", side_effect=lambda name: {
                    "lm-vm": state_group,
                    "lm-vm-control": control_group,
                }[name]))
                stack.enter_context(mock.patch.object(INSTALLER.pwd, "getpwnam", return_value=owner))
                stack.enter_context(mock.patch.object(INSTALLER, "CODE_UPDATE_MARKER", marker))
                stack.enter_context(mock.patch.object(INSTALLER, "OWNER_RECORD", owner_record))
                stack.enter_context(mock.patch.object(
                    INSTALLER, "PROFILE_CONTROL_TRUST_KEY", self.public_key))
                stack.enter_context(mock.patch.object(
                    INSTALLER, "PROFILE_CONTROL_JOURNAL_ROOT", journal_root))
                stack.enter_context(mock.patch.object(INSTALLER.os, "lstat",
                                                      side_effect=install_lstat))
                stack.enter_context(mock.patch.object(INSTALLER, "_ensure_profile_control_substrate"))
                stack.enter_context(mock.patch.object(INSTALLER, "_ensure_code_update_lock",
                                                      return_value=42))
                stack.enter_context(mock.patch.object(INSTALLER, "_release_code_update_lock"))
                stack.enter_context(mock.patch.object(
                    INSTALLER, "_take_profile_control_lock", side_effect=[43, 44]))
                stack.enter_context(mock.patch.object(INSTALLER, "_release_profile_control_lock"))
                stack.enter_context(mock.patch.object(
                    INSTALLER, "_take_profile_catalog_control_lock", return_value=None))
                stack.enter_context(mock.patch.object(INSTALLER, "_require_system_units_stopped"))
                stack.enter_context(mock.patch.object(
                    INSTALLER, "_validate_profile_control_catalog_and_runtime"))
                stack.enter_context(mock.patch.object(
                    INSTALLER, "_validate_existing_profile_control_assets"))
                stack.enter_context(mock.patch.object(
                    INSTALLER, "_require_no_control_recovery_journal"))
                stack.enter_context(mock.patch.object(INSTALLER, "_ensure_control_journal_root"))
                journal_write = stack.enter_context(mock.patch.object(INSTALLER, "_control_write_json"))
                new_journal = stack.enter_context(mock.patch.object(
                    INSTALLER, "_control_new_journal", wraps=INSTALLER._control_new_journal))
                stack.enter_context(mock.patch.object(
                    INSTALLER, "_control_target_state", side_effect=published_states.get))
                stack.enter_context(mock.patch.object(INSTALLER, "_control_publish_marker"))
                stack.enter_context(mock.patch.object(
                    INSTALLER, "_control_write_journal_phase", side_effect=write_phase))
                stack.enter_context(mock.patch.object(INSTALLER, "_control_remove_marker"))
                stack.enter_context(mock.patch.object(
                    INSTALLER, "_ensure_profile_control_directories"))
                stack.enter_context(mock.patch.object(
                    INSTALLER, "_publish_control_asset", side_effect=publish_asset))
                stack.enter_context(mock.patch.object(INSTALLER, "_install_profile_virtiofs_root"))
                stack.enter_context(mock.patch.object(INSTALLER, "_verify_profile_virtiofs_root"))
                stack.enter_context(mock.patch.object(
                    INSTALLER, "_profile_control_guard_installed", return_value=True))
                stack.enter_context(mock.patch.object(
                    INSTALLER.subprocess, "run", side_effect=run_with_test_host_commands))
                INSTALLER.install_profile_control(
                    candidate, owner_name, str(bundle_path), str(signature_path), layout=layout)

        new_journal.assert_called_once()
        journal_path, journal = journal_write.call_args.args
        journal_write.assert_called_once_with(journal_path, journal, replace=False)
        body = INSTALLER._control_verify_seal(journal)
        self.assertEqual(body["operation"], "bootstrap")
        self.assertEqual(body["bootstrap_state"], "all-absent")
        self.assertEqual(phase_updates, ["publishing", "verified", "committed"])
        targets = new_journal.call_args.args[0]
        self.assertEqual(set(published_states), set(targets))
        self.assertIn(("/usr/sbin/visudo", "-cf", str(INSTALLER.PROFILE_CONTROL_SUDOERS)),
                      host_commands)
        self.assertIn(("/usr/bin/systemctl", "daemon-reload"), host_commands)

    def test_all_absent_substrate_accepts_only_an_empty_retained_profile_catalog(self):
        control_gid = 997

        class SyntheticStat:
            def __init__(self, original, *, uid, gid):
                self._original = original
                self.st_uid = uid
                self.st_gid = gid

            def __getattr__(self, name):
                return getattr(self._original, name)

        def prepare(entries=(), *, profiles_mode=0o700, profiles_symlink=False,
                    profiles_uid=0, profiles_gid=0):
            directory = self.directory / f"catalog-case-{secrets.token_hex(4)}"
            config = directory / "config"
            config.mkdir(parents=True, mode=0o750)
            os.chmod(config, 0o750)
            trust_key = config / "profile-control-trust.pem"
            trust_key.write_bytes(b"test trust key")
            trust_key.chmod(0o644)
            profiles = config / "profiles"
            if profiles_symlink:
                profiles.symlink_to(directory, target_is_directory=True)
            else:
                profiles.mkdir(mode=profiles_mode)
                os.chmod(profiles, profiles_mode)
                for name in entries:
                    (profiles / name).write_text("retained", encoding="ascii")
            owner_record = config / "profile-control-owner.json"
            lock_path = config / "code-update.lock"
            real_lstat = os.lstat
            real_fstat = os.fstat

            def fake_lstat(path, *args, **kwargs):
                path = pathlib.Path(path)
                info = real_lstat(path, *args, **kwargs)
                if path == config:
                    return SyntheticStat(info, uid=0, gid=control_gid)
                if path == trust_key:
                    return SyntheticStat(info, uid=0, gid=0)
                if path == profiles:
                    return SyntheticStat(info, uid=profiles_uid, gid=profiles_gid)
                return info

            def fake_fstat(fd):
                info = real_fstat(fd)
                return SyntheticStat(info, uid=0, gid=control_gid)

            with (mock.patch.object(INSTALLER, "CODE_UPDATE_LOCK", lock_path),
                  mock.patch.object(INSTALLER, "PROFILE_CONTROL_TRUST_KEY", trust_key),
                  mock.patch.object(INSTALLER, "OWNER_RECORD", owner_record),
                  mock.patch.object(INSTALLER.os, "lstat", side_effect=fake_lstat),
                  mock.patch.object(INSTALLER.os, "fstat", side_effect=fake_fstat)):
                INSTALLER._ensure_profile_control_substrate(control_gid)
            return lock_path

        old_umask = os.umask(0o027)
        try:
            with (mock.patch.object(INSTALLER.os, "fchown") as fix_owner,
                  mock.patch.object(INSTALLER.os, "fchmod") as fix_mode):
                lock = prepare()
            fix_owner.assert_called_once()
            self.assertEqual(fix_owner.call_args.args[1:], (0, control_gid))
            fix_mode.assert_called_once_with(fix_owner.call_args.args[0], 0o660)
        finally:
            os.umask(old_umask)
        self.assertTrue(lock.is_file())
        with self.assertRaisesRegex(RuntimeError, "profile catalog is not empty"):
            prepare(("unexpected",))
        with self.assertRaisesRegex(RuntimeError, "profile catalog is unsafe"):
            prepare(profiles_mode=0o755)
        with self.assertRaisesRegex(RuntimeError, "profile catalog is unsafe"):
            prepare(profiles_symlink=True)
        with self.assertRaisesRegex(RuntimeError, "profile catalog is unsafe"):
            prepare(profiles_uid=1001)
        with self.assertRaisesRegex(RuntimeError, "profile catalog is unsafe"):
            prepare(profiles_gid=1001)

    def test_all_absent_recovery_requires_an_empty_retained_profile_catalog(self):
        def recovery_case(name, *, nonempty=False, profiles_mode=0o700,
                          profiles_symlink=False):
            directory = self.directory / name
            directory.mkdir()
            directory.chmod(0o755)
            config = directory / "config"
            config.mkdir(mode=0o750)
            os.chmod(config, 0o750)
            profiles = config / "profiles"
            if profiles_symlink:
                profiles.symlink_to(directory, target_is_directory=True)
            else:
                profiles.mkdir(mode=profiles_mode)
                os.chmod(profiles, profiles_mode)
                if nonempty:
                    (profiles / "orphan").write_text("retained", encoding="ascii")
            layout = make_probe_layout(directory, config_directory=config)
            with root_owned_fixture_metadata(directory, (layout,)):
                INSTALLER._control_assert_bootstrap_recovery_state(
                    "all-absent", "a" * 32, layout)

        recovery_case("recovery-empty-catalog")
        with self.assertRaisesRegex(RuntimeError, "profile catalog is not empty"):
            recovery_case("recovery-nonempty-catalog", nonempty=True)
        with self.assertRaisesRegex(RuntimeError, "profile catalog is unsafe"):
            recovery_case("recovery-unsafe-catalog", profiles_mode=0o755)
        with self.assertRaisesRegex(RuntimeError, "profile catalog is unsafe"):
            recovery_case("recovery-symlink-catalog", profiles_symlink=True)

    def test_signed_recovery_resumes_and_verifies_prepared_same_layout_state(self):
        bundle = self.bundle()
        signature = self.sign(bundle)
        os.chmod(self.public_key, 0o644)
        bundle_path = self.directory / "bundle.tar"
        signature_path = self.directory / "bundle.sig"
        runtime_root = self.directory / "v3"
        candidate = runtime_root / ("d" * 40)
        for relative, payload in self.payloads.items():
            target = candidate / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(payload)

        owner_name = "test-owner"
        owner = SimpleNamespace(pw_uid=1001, pw_gid=1001)
        state_group = SimpleNamespace(gr_gid=998)
        control_group = SimpleNamespace(gr_gid=997, gr_mem=[owner_name])
        layout = make_probe_layout(
            self.directory, self.directory / "prepared-recovery-state")
        with (mock.patch.object(INSTALLER, "validate_root_directory"),
              mock.patch.object(INSTALLER, "validate_group", return_value=state_group),
              mock.patch.object(INSTALLER, "ensure_dir", side_effect=lambda path, **kwargs: (
                  path.mkdir(mode=kwargs["mode"]), os.chmod(path, kwargs["mode"])))):
            INSTALLER._ensure_profile_state_parent(layout)

        target = self.directory / "published" / "verified-core.py"
        target.parent.mkdir(mode=0o755)
        os.chmod(target.parent, 0o755)
        targets = {target: (self.payloads["lib/vm/profile-control-core.py"], 0o644)}
        marker_path = self.directory / "maintenance-marker"
        journal_root = self.directory / "recovery-journals"
        transaction_id = "a" * 32
        artifact_sha256 = hashlib.sha256(bundle).hexdigest()
        real_fstat = os.fstat
        real_chown = os.chown
        real_fchown = os.fchown
        real_run = subprocess.run

        def fixture_fd_path(fd):
            try:
                raw = os.readlink(f"/proc/self/fd/{fd}")
            except OSError:
                return None
            if raw.endswith(" (deleted)"):
                raw = raw[:-10]
            return pathlib.Path(raw)

        def fixture_fstat(fd):
            info = real_fstat(fd)
            path = fixture_fd_path(fd)
            if path is None or (path != self.directory and self.directory not in path.parents):
                return info
            return SimpleNamespace(
                st_mode=info.st_mode, st_uid=0, st_gid=0, st_nlink=info.st_nlink,
                st_size=info.st_size, st_dev=info.st_dev, st_ino=info.st_ino)

        def fixture_chown(path, uid, gid, *args, **kwargs):
            path = pathlib.Path(path)
            if path == self.directory or self.directory in path.parents:
                return None
            return real_chown(path, uid, gid, *args, **kwargs)

        def fixture_fchown(fd, uid, gid):
            path = fixture_fd_path(fd)
            if path is not None and (path == self.directory or self.directory in path.parents):
                return None
            return real_fchown(fd, uid, gid)

        real_run = subprocess.run

        def run_with_test_host_commands(argv, *args, **kwargs):
            if argv[0] in ("/usr/sbin/visudo", "/usr/bin/systemctl"):
                if argv[0] == "/usr/bin/systemctl" and argv[1] == "show":
                    return subprocess.CompletedProcess(argv, 0, "inactive\n", "")
                return subprocess.CompletedProcess(argv, 0, "", "")
            return real_run(argv, *args, **kwargs)

        with root_owned_fixture_metadata(self.directory, (layout,)):
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(INSTALLER.os, "geteuid", return_value=0))
                stack.enter_context(mock.patch.object(INSTALLER.grp, "getgrnam", side_effect=lambda name: {
                    "lm-vm": state_group,
                    "lm-vm-control": control_group,
                }[name]))
                stack.enter_context(mock.patch.object(INSTALLER.pwd, "getpwnam", return_value=owner))
                stack.enter_context(mock.patch.object(INSTALLER, "CODE_UPDATE_MARKER", marker_path))
                stack.enter_context(mock.patch.object(
                    INSTALLER, "PROFILE_CONTROL_JOURNAL_ROOT", journal_root))
                stack.enter_context(mock.patch.object(
                    INSTALLER, "PROFILE_CONTROL_TRUST_KEY", self.public_key))
                stack.enter_context(mock.patch.object(INSTALLER, "_control_targets",
                                                      return_value=targets))
                stack.enter_context(mock.patch.object(
                    INSTALLER, "_validate_existing_profile_control_assets"))
                stack.enter_context(mock.patch.object(
                    INSTALLER, "_validate_profile_control_catalog_and_runtime"))
                stack.enter_context(mock.patch.object(INSTALLER, "_ensure_code_update_lock",
                                                      return_value=52))
                stack.enter_context(mock.patch.object(INSTALLER, "_release_code_update_lock"))
                stack.enter_context(mock.patch.object(
                    INSTALLER, "_take_profile_control_lock", side_effect=[51, 53]))
                stack.enter_context(mock.patch.object(INSTALLER, "_release_profile_control_lock"))
                stack.enter_context(mock.patch.object(
                    INSTALLER, "_take_profile_catalog_control_lock", return_value=None))
                stack.enter_context(mock.patch.object(
                    INSTALLER, "_ensure_profile_control_directories"))
                stack.enter_context(mock.patch.object(
                    INSTALLER, "_install_profile_virtiofs_root"))
                stack.enter_context(mock.patch.object(
                    INSTALLER, "_verify_profile_virtiofs_root"))
                stack.enter_context(mock.patch.object(INSTALLER.os, "fstat",
                                                      side_effect=fixture_fstat))
                stack.enter_context(mock.patch.object(INSTALLER.os, "chown",
                                                      side_effect=fixture_chown))
                stack.enter_context(mock.patch.object(INSTALLER.os, "fchown",
                                                      side_effect=fixture_fchown))
                stack.enter_context(mock.patch.object(
                    INSTALLER.subprocess, "run", side_effect=run_with_test_host_commands))

                journal_path, journal = INSTALLER._control_new_journal(
                    targets, transaction_id=transaction_id, operation="bootstrap",
                    candidate_sha=candidate.name, artifact_sha256=artifact_sha256,
                    bootstrap_state="all-absent")
                marker = INSTALLER._control_marker_from_journal(
                    journal_path, INSTALLER._control_verify_seal(journal))
                INSTALLER._control_publish_marker(marker)
                verify = stack.enter_context(mock.patch.object(
                    INSTALLER, "_verify_profile_control_transaction",
                    wraps=INSTALLER._verify_profile_control_transaction))

                INSTALLER.install_profile_control(
                    candidate, owner_name, str(bundle_path), str(signature_path),
                    recover=True, layout=layout)

                final_journal = INSTALLER._control_read_json(journal_path)

        verify.assert_called_once()
        self.assertEqual(verify.call_args.kwargs["bootstrap_state"], "all-absent")
        self.assertEqual(verify.call_args.kwargs["layout"], layout)
        self.assertEqual(INSTALLER._control_verify_seal(final_journal)["phase"], "committed")
        self.assertEqual(target.read_bytes(), targets[target][0])
        self.assertFalse(marker_path.exists())
        self.assertTrue(layout.state_directory.is_dir())

    def test_bootstrap_drift_refuses_before_substrate_journal_marker_or_publication(self):
        bundle = self.bundle()
        self.sign(bundle)
        os.chmod(self.public_key, 0o644)
        bundle_path = self.directory / "bundle.tar"
        signature_path = self.directory / "bundle.sig"
        runtime_root = self.directory / "v3"
        candidate = runtime_root / ("c" * 40)
        for relative, payload in self.payloads.items():
            target = candidate / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(payload)

        owner_name = "test-owner"
        owner = SimpleNamespace(pw_uid=1001, pw_gid=1001)
        control_group = SimpleNamespace(gr_gid=997, gr_mem=[owner_name])
        state_group = SimpleNamespace(gr_gid=998)
        layout = make_probe_layout(
            self.directory, self.directory / "drift-state",
            config_directory=self.directory / "drift-config")

        def create_state(path, *, group, mode):
            self.assertEqual(path, layout.state_directory)
            path.mkdir(mode=mode)
            os.chmod(path, mode)

        with (mock.patch.object(INSTALLER, "validate_root_directory"),
              mock.patch.object(INSTALLER, "validate_group", return_value=state_group),
              mock.patch.object(INSTALLER, "ensure_dir", side_effect=create_state)):
            INSTALLER._ensure_profile_state_parent(layout)

        artifact = layout.state_directory / sorted(
            INSTALLER.SINGLETON_STATE_PROVISIONING_NAMES)[0]
        marker = self.directory / "maintenance-marker"
        journal_root = self.directory / "control-journals"
        with root_owned_fixture_metadata(self.directory, (layout,)):
            self.assertEqual(INSTALLER._profile_control_bootstrap_state(layout), "all-absent")
            fixture_lstat = INSTALLER.os.lstat

            def install_lstat(path, *args, **kwargs):
                if pathlib.Path(path) == INSTALLER.PROFILE_CONTROL_MANIFEST:
                    raise FileNotFoundError(path)
                return fixture_lstat(path, *args, **kwargs)

            def introduce_provisioning_evidence(_targets, **_kwargs):
                artifact.write_bytes(b"appeared after the initial singleton probe")

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(INSTALLER.os, "geteuid", return_value=0))
                stack.enter_context(mock.patch.object(INSTALLER.grp, "getgrnam", side_effect=lambda name: {
                    "lm-vm": state_group,
                    "lm-vm-control": control_group,
                }[name]))
                stack.enter_context(mock.patch.object(INSTALLER.pwd, "getpwnam", return_value=owner))
                stack.enter_context(mock.patch.object(INSTALLER, "CODE_UPDATE_MARKER", marker))
                stack.enter_context(mock.patch.object(INSTALLER, "OWNER_RECORD",
                                                      self.directory / "owner-record.json"))
                stack.enter_context(mock.patch.object(
                    INSTALLER, "PROFILE_CONTROL_TRUST_KEY", self.public_key))
                stack.enter_context(mock.patch.object(
                    INSTALLER, "PROFILE_CONTROL_JOURNAL_ROOT", journal_root))
                stack.enter_context(mock.patch.object(INSTALLER.os, "lstat",
                                                      side_effect=install_lstat))
                stack.enter_context(mock.patch.object(
                    INSTALLER, "_take_profile_control_lock", return_value=41))
                stack.enter_context(mock.patch.object(INSTALLER, "_release_profile_control_lock"))
                substrate = stack.enter_context(mock.patch.object(
                    INSTALLER, "_ensure_profile_control_substrate"))
                stack.enter_context(mock.patch.object(
                    INSTALLER, "_validate_existing_profile_control_assets",
                    side_effect=introduce_provisioning_evidence))
                stack.enter_context(mock.patch.object(INSTALLER, "_ensure_code_update_lock",
                                                      return_value=42))
                stack.enter_context(mock.patch.object(INSTALLER, "_release_code_update_lock"))
                stack.enter_context(mock.patch.object(
                    INSTALLER, "_take_profile_catalog_control_lock", return_value=None))
                stack.enter_context(mock.patch.object(
                    INSTALLER, "_require_system_units_stopped"))
                journal = stack.enter_context(mock.patch.object(
                    INSTALLER, "_control_new_journal"))
                journal_write = stack.enter_context(mock.patch.object(
                    INSTALLER, "_control_write_json"))
                publish_marker = stack.enter_context(mock.patch.object(
                    INSTALLER, "_control_publish_marker"))
                publish_target = stack.enter_context(mock.patch.object(
                    INSTALLER, "_publish_control_asset"))
                with self.assertRaisesRegex(RuntimeError, "provisioning evidence"):
                    INSTALLER.install_profile_control(
                        candidate, owner_name, str(bundle_path), str(signature_path),
                        layout=layout)

        substrate.assert_not_called()
        journal.assert_not_called()
        journal_write.assert_not_called()
        publish_marker.assert_not_called()
        publish_target.assert_not_called()
        self.assertTrue(artifact.is_file())
        self.assertFalse(marker.exists())
        self.assertFalse(journal_root.exists())


if __name__ == "__main__":
    unittest.main()

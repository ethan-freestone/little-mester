#!/usr/bin/env python3
"""Contract that production service and diagnostic worker resolve one pinned workspace module."""

from __future__ import annotations

import contextlib
import hashlib
import importlib.machinery
import importlib.util
import os
import pathlib
import shutil
import stat
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load(name: str, path: pathlib.Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"could not load {path.name}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


CONTROL = load("test_workspace_bootstrap_path_control", ROOT / "lib/vm/profile-control.py")
REPRO = load(
    "test_workspace_bootstrap_path_repro",
    ROOT / "tools/diagnostics/workspace-proc-mount-repro.py")


class SharedPinnedWorkspacePathTests(unittest.TestCase):
    def test_production_service_and_diagnostic_worker_resolve_the_same_runtime_module(self):
        source = ROOT / "lib/vm/system-vm-workspace.py"
        sha = "d" * 40
        manifest_sha = "e" * 64
        control_gid = 789
        with tempfile.TemporaryDirectory(prefix="lm-workspace-path-contract-") as raw:
            runtime_root = pathlib.Path(raw) / "runtime"
            runtime = runtime_root / sha
            module_path = runtime / "lib/vm/system-vm-workspace.py"
            module_path.parent.mkdir(parents=True)
            shutil.copy2(source, module_path)
            instance = CONTROL._instance(
                "ci-profile", os.getuid(), sha,
                workspace_path=str(pathlib.Path(raw) / "workspace"),
                workspace_device=41, workspace_inode=42, workspace_mount_id=43)
            mapping = {
                "runtime": {"sha": sha, "manifest_sha256": manifest_sha},
                "workspace": {"device": 41, "inode": 42},
            }
            lock_fds = []

            def lock_fd(*_args, **_kwargs):
                fd = os.open(os.devnull, os.O_RDONLY)
                lock_fds.append(fd)
                return fd

            original_lstat = os.lstat

            def lstat(path, *args, **kwargs):
                if os.fspath(path) == "/run/profile":
                    return SimpleNamespace(
                        st_mode=stat.S_IFDIR | 0o750, st_uid=0, st_gid=control_gid)
                return original_lstat(path, *args, **kwargs)

            original_worker_context = REPRO._WORKER_CONTEXT
            original_worker_locks = REPRO._WORKER_LOCK_FDS
            REPRO._WORKER_CONTEXT = None
            REPRO._WORKER_LOCK_FDS = []
            try:
                with contextlib.ExitStack() as patches:
                    original_load_module = CONTROL._load_module
                    loaded_modules = {}
                    loaded_workspace_modules = []
                    boundaries = {}

                    def load_runtime_module(name, path):
                        if name in loaded_modules:
                            return loaded_modules[name]
                        module = original_load_module(name, path)
                        loaded_modules[name] = module
                        if pathlib.Path(path) == module_path:
                            loaded_workspace_modules.append(module)
                            boundaries["bootstrap"] = patches.enter_context(
                                mock.patch.object(module, "bootstrap_workspace"))
                            patches.enter_context(
                                mock.patch.object(module, "verify_profile_share"))
                            patches.enter_context(mock.patch.object(
                                module, "_mount_context",
                                return_value={"is_exact_mountpoint": True}))
                        return module

                    for patcher in (
                        mock.patch.object(CONTROL, "_runtime_root", return_value=runtime_root),
                        mock.patch.object(CONTROL, "_check_protected_ancestry"),
                        mock.patch.object(CONTROL, "_require_regular"),
                        mock.patch.object(CONTROL, "_take_maintenance_lock", side_effect=lock_fd),
                        mock.patch.object(CONTROL, "_take_code_lock", side_effect=lock_fd),
                        mock.patch.object(CONTROL, "_take_sha_lock", side_effect=lock_fd),
                        mock.patch.object(CONTROL, "_runtime_manifest", return_value=manifest_sha),
                        mock.patch.object(CONTROL, "_load_profile",
                                          return_value=(None, mapping, instance)),
                        mock.patch.object(CONTROL, "_require_recorded_workspace_account"),
                        mock.patch.object(CONTROL, "_verify_profile_virtiofs_root"),
                        mock.patch.object(CONTROL, "_verify_unit_bytes"),
                        mock.patch.object(CONTROL, "_verify_workspace_dropin"),
                        mock.patch.object(CONTROL.os, "geteuid", return_value=0),
                        mock.patch.object(CONTROL.os, "lstat", side_effect=lstat),
                        mock.patch.object(CONTROL.grp, "getgrnam",
                                          return_value=SimpleNamespace(gr_gid=control_gid)),
                        mock.patch.object(CONTROL, "_load_module",
                                          side_effect=load_runtime_module),
                    ):
                        patches.enter_context(patcher)
                    resolve_production = patches.enter_context(mock.patch.object(
                        CONTROL, "_workspace_policy", wraps=CONTROL._workspace_policy))
                    policy = CONTROL._workspace_policy(instance)
                    production_unit = CONTROL._expected_unit_text(
                        instance, role="workspace").decode("ascii")
                    self.assertIn(
                        f"ExecStart=/usr/bin/python3 -B -I {CONTROL.FIXED_HELPER} "
                        f"service workspace {instance.name}\n", production_unit)
                    CONTROL._service_workspace_ordered(instance.name, order="production")
                    self.assertGreaterEqual(resolve_production.call_count, 2)
                    self.assertIs(loaded_workspace_modules[0], policy)
                    bootstrap = boundaries["bootstrap"]
                    self.assertEqual(bootstrap.call_args.kwargs["order"],
                                     policy.BootstrapOrder.PRODUCTION)
                    self.assertEqual(pathlib.Path(policy.__file__), module_path)
                    self.assertEqual(hashlib.sha256(module_path.read_bytes()).hexdigest(),
                                     hashlib.sha256(source.read_bytes()).hexdigest())

                    with contextlib.ExitStack() as worker_mocks:
                        worker_mocks.enter_context(
                            mock.patch.object(REPRO, "_load_control", return_value=CONTROL))
                        worker_mocks.enter_context(mock.patch.object(
                            CONTROL, "_take_maintenance_lock", side_effect=lock_fd))
                        worker_mocks.enter_context(mock.patch.object(
                            CONTROL, "_take_sha_lock", side_effect=lock_fd))
                        diagnostic_policy = REPRO._production_workspace_for_worker()

                    self.assertIs(diagnostic_policy, policy)
                    self.assertEqual(pathlib.Path(diagnostic_policy.__file__), module_path)
                    self.assertIs(diagnostic_policy.BootstrapOperations,
                                  policy.BootstrapOperations)
            finally:
                REPRO._WORKER_CONTEXT = original_worker_context
                for fd in (*lock_fds, *REPRO._WORKER_LOCK_FDS):
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                REPRO._WORKER_LOCK_FDS = original_worker_locks


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Exercise the pinned profile-helper payload in an isolated install layout."""

from __future__ import annotations

import ast
import contextlib
import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
import pathlib
import pwd
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import unittest
from types import SimpleNamespace
from unittest import mock


ROOT = pathlib.Path(__file__).resolve().parents[1]


def load_extensionless(name: str, path: pathlib.Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"could not load extensionless entrypoint: {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


class InstalledProfilePayloadSmokeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="lm-profile-payload-smoke-")
        self.root = pathlib.Path(self.temp.name)
        self.source_root = self.root / "committed-source"
        self.candidate_root = self.root / "candidate"
        self.system_root = self.root / "system"
        self.sha = subprocess.run(
            ["git", "-C", str(ROOT), "rev-parse", "--verify", "HEAD^{commit}"],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        ).stdout.strip()
        self._materialize_committed_source_snapshot()
        self.owner = load_extensionless(
            f"profile_smoke_owner_acceptance_{id(self)}",
            self.source_root / "tools/vm-owner-acceptance")
        self.archive_payloads = self._build_candidate_archive()
        self.system_installer = load_extensionless(
            f"profile_smoke_system_installer_{id(self)}",
            self.candidate_root / "tools/vm-system-install")
        self.candidate_helper = load_extensionless(
            f"profile_smoke_runtime_manifest_{id(self)}",
            self.candidate_root / "lib/vm/profile-control.py")
        self._materialize_production_layout()

    def tearDown(self):
        for name in (
            "profile_control_core_runtime", "profile_control_vm_instance",
            "profile_control_parent_provision", "profile_control_provision_runtime",
            "profile_control_qemu_runtime", "parent_executable_policy",
            f"profile_control_provision_runtime_{getattr(self, 'sha', '')}",
            f"profile_control_workspace_policy_{getattr(self, 'sha', '')}",
            f"profile_control_system_vm_lifecycle_{getattr(self, 'sha', '')}",
            "system_vm_instance_policy", "system_vm_stage_reporting",
            f"profile_smoke_runtime_manifest_{id(self)}",
            f"profile_smoke_owner_acceptance_{id(self)}",
        ):
            sys.modules.pop(name, None)
        self.temp.cleanup()

    def _materialize_committed_source_snapshot(self) -> None:
        """Read test policy and candidate source only from the pinned Git tree."""
        result = subprocess.run(
            ["git", "-C", str(ROOT), "archive", "--format=tar", self.sha],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        self.source_root.mkdir()
        observed: set[str] = set()
        with tarfile.open(fileobj=io.BytesIO(result.stdout), mode="r:") as archive:
            for member in archive:
                relative = pathlib.PurePosixPath(member.name)
                if (relative.is_absolute() or ".." in relative.parts
                        or not relative.parts):
                    raise AssertionError(f"committed source has an unsafe path: {member.name}")
                destination = self.source_root.joinpath(*relative.parts)
                if member.isdir():
                    destination.mkdir(parents=True, exist_ok=True)
                    continue
                if member.issym():
                    # Keep the fixture to regular payload files; never follow archive links.
                    continue
                if not member.isfile() or member.name in observed:
                    raise AssertionError(f"committed source has an unsafe member: {member.name}")
                source = archive.extractfile(member)
                if source is None:
                    raise AssertionError(f"committed source member could not be read: {member.name}")
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(source.read())
                destination.chmod(member.mode & 0o777)
                observed.add(member.name)
        for relative in (
            "tools/vm-owner-acceptance", "tools/vm-system-install",
            "lib/vm/profile-control.py", "tests/vm-profile-install-smoke.test.py",
        ):
            self.assertIn(relative, observed)

    def _build_candidate_archive(self) -> set[str]:
        result = subprocess.run(
            self.owner.archive_arguments(ROOT, self.sha), check=True,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        observed = set()
        observed_directories = set()
        total_bytes = 0
        self.candidate_root.mkdir(parents=True)
        with tarfile.open(fileobj=io.BytesIO(result.stdout), mode="r:") as archive:
            for member in archive:
                name = member.name.removeprefix("./").rstrip("/")
                if member.isdir():
                    if name not in self.owner.INSTALL_DIRS or name in observed_directories:
                        raise AssertionError(f"production artifact has an unexpected directory: {name}")
                    observed_directories.add(name)
                    continue
                relative = pathlib.PurePosixPath(name)
                if (relative.is_absolute() or ".." in relative.parts
                        or name not in self.owner.INSTALL_FILES or not member.isfile()
                        or member.size > self.owner.MAX_ARCHIVE_FILE):
                    raise AssertionError(f"production artifact has an unexpected member: {name}")
                if name in observed:
                    raise AssertionError(f"production artifact duplicates a member: {name}")
                total_bytes += member.size
                if total_bytes > self.owner.MAX_ARCHIVE_TOTAL:
                    raise AssertionError("production artifact exceeds its total size bound")
                source = archive.extractfile(member)
                if source is None:
                    raise AssertionError(f"production artifact member could not be read: {name}")
                destination = self.candidate_root.joinpath(*relative.parts)
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(source.read())
                destination.chmod(self.owner.INSTALL_FILES[name])
                observed.add(name)
        if observed != set(self.owner.INSTALL_FILES):
            raise AssertionError(
                "production candidate archive does not match its exact inventory: "
                f"missing={sorted(set(self.owner.INSTALL_FILES) - observed)} "
                f"unexpected={sorted(observed - set(self.owner.INSTALL_FILES))}")
        if observed_directories != set(self.owner.INSTALL_DIRS):
            raise AssertionError(
                "production candidate archive does not match its exact directory inventory: "
                f"missing={sorted(set(self.owner.INSTALL_DIRS) - observed_directories)} "
                f"unexpected={sorted(observed_directories - set(self.owner.INSTALL_DIRS))}")
        return observed

    def _lifecycle_source_closure(self, roots: set[str]) -> set[str]:
        """Find literal sibling assets reached by dynamic lifecycle loaders."""
        pending = list(roots)
        closure: set[str] = set()
        while pending:
            relative = pending.pop()
            if relative in closure:
                continue
            closure.add(relative)
            path = self.candidate_root / relative
            self.assertTrue(path.is_file(), f"lifecycle source is absent from candidate: {relative}")
            try:
                tree = ast.parse(path.read_text(encoding="utf-8"), filename=relative)
            except (SyntaxError, UnicodeError):
                continue
            dependencies: set[str] = set()
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                function = node.func
                name = function.id if isinstance(function, ast.Name) else None
                value = None
                if (isinstance(function, ast.Attribute) and function.attr == "with_name"
                        and node.args and isinstance(node.args[0], ast.Constant)):
                    value = node.args[0].value
                elif (name == "_lib_path" and node.args
                      and isinstance(node.args[0], ast.Constant)):
                    value = node.args[0].value
                elif (name == "load" and len(node.args) > 1
                      and isinstance(node.args[1], ast.Constant)):
                    value = node.args[1].value
                if isinstance(value, str) and value.endswith(".py"):
                    dependencies.add((pathlib.PurePosixPath(relative).parent / value).as_posix())
            pending.extend(sorted(dependencies - closure))
        return closure

    def _materialize_production_layout(self) -> None:
        installer = self.system_installer
        lifecycle_closure = self._lifecycle_source_closure({
            "lib/vm/profile-control.py", "lib/vm/system-vm.py",
        })
        deployed_sources = set(installer.FILES) | set(installer.PROFILE_CONTROL_BUNDLE_FILES)
        self.assertTrue(lifecycle_closure.issubset(deployed_sources),
                        f"lifecycle dependencies are not deployed: "
                        f"{sorted(lifecycle_closure - deployed_sources)}")
        self.assertTrue(lifecycle_closure.issubset(self.owner.INSTALL_FILES),
                        f"lifecycle dependencies are not candidate-packaged: "
                        f"{sorted(lifecycle_closure - set(self.owner.INSTALL_FILES))}")

        # Keep the candidate allowlist, fixed installer destinations/modes,
        # signed helper bundle, and profile runtime pin separate. Assert their
        # source inventories agree without collapsing their trust policies.
        installer_sources = set(installer.FILES)
        self.assertTrue(installer_sources.issubset(self.owner.INSTALL_FILES))
        for relative, (_destination, deployed_mode) in installer.FILES.items():
            candidate_mode = self.owner.INSTALL_FILES[relative]
            expected_candidate_mode = 0o444 if relative == "sudoers/little-mester-vm" else deployed_mode
            self.assertEqual(candidate_mode, expected_candidate_mode, relative)
        for relative, (_destination, deployed_mode) in installer.PROFILE_CONTROL_BUNDLE_FILES.items():
            self.assertIn(relative, self.owner.INSTALL_FILES)
            expected_candidate_mode = {
                "lib/vm/profile-control.py": 0o644,
                "sudoers/little-mester-vm-profile-control": 0o444,
            }.get(relative, deployed_mode)
            self.assertEqual(self.owner.INSTALL_FILES[relative], expected_candidate_mode, relative)
        profile_runtime = self.candidate_helper.PROFILE_RUNTIME_FILES
        self.assertEqual(self.owner.INSTALL_FILES, profile_runtime)
        self.assertEqual(self.owner.INSTALL_DIRS,
                         set(self.candidate_helper.PROFILE_RUNTIME_DIRECTORIES))
        self.assertTrue(installer.UPDATE_ADDITIONALS.issubset(installer_sources))
        self.assertTrue(installer.PERMANENT_INTERLOCK_RELATIVES.issubset(installer_sources))
        self.assertTrue(installer.UPDATE_ADDITIONALS.issubset(self.owner.INSTALL_FILES))
        self.assertTrue(installer.PERMANENT_INTERLOCK_RELATIVES.issubset(self.owner.INSTALL_FILES))

        self.assertTrue(set(self.candidate_helper.PROFILE_RUNTIME_FILES).issubset(
            self.archive_payloads))

        owner = pwd.getpwuid(os.getuid()).pw_name
        for relative, (destination, mode) in installer.FILES.items():
            payload = installer.source_payload(self.candidate_root, relative, owner)
            path = self.system_root / pathlib.Path(destination).relative_to("/")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(payload)
            path.chmod(mode)

        # The production installer receives this extensionless helper through
        # its exact signed-bundle manifest, separate from the fixed library.
        for relative, (destination, mode) in installer.PROFILE_CONTROL_BUNDLE_FILES.items():
            path = self.system_root / pathlib.Path(destination).relative_to("/")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes((self.candidate_root / relative).read_bytes())
            path.chmod(mode)

        self.helper_path = (self.system_root /
                            pathlib.Path(installer.PROFILE_CONTROL_HELPER).relative_to("/"))
        self.fixed_lib = self.system_root / "usr/lib/little-mester-vm"
        self.assertTrue(self.helper_path.is_file())
        self.assertFalse(self.helper_path.name.endswith(".py"))
        self.assertTrue((self.candidate_root / "lab-vm").is_file())

    def _load_installed_helper(self):
        helper = load_extensionless(f"profile_smoke_control_{id(self)}", self.helper_path)
        # The production constant is absolute. Redirect only that fixed root to
        # this isolated system layout; the loader itself remains unchanged.
        helper.FIXED_LIB = self.fixed_lib
        old_adapter = helper.PROFILE_WORKSPACE_ADAPTER
        helper.PROFILE_WORKSPACE_ADAPTER = self.fixed_lib / "profile-workspace.py"
        helper.CONTROL_ASSETS = {
            (helper.PROFILE_WORKSPACE_ADAPTER if path == old_adapter
             else path): mode
            for path, mode in helper.CONTROL_ASSETS.items()
        }
        return helper

    def test_production_installer_manifest_passes_owner_and_protected_consumers(self):
        """Install Git-proof-bound bytes through the production runtime helper."""
        files = self.owner.candidate_runtime_commit(ROOT, self.sha)
        archive_bytes = self.owner.runtime_archive_from_git(ROOT, self.sha)
        proof_bytes = self.owner.runtime_git_proof(ROOT, self.sha, files)
        prefix = self.root / "candidate-runtime"
        runtime_parent = prefix / "v3"
        runtime_parent.mkdir(parents=True)
        runtime = runtime_parent / self.sha

        # Simulate only privileged identity checks/ownership changes. The fixed
        # helper's archive validation, Git proof, extraction and manifest writer
        # are the same production code used during first-use bootstrap.
        helper = self.candidate_helper

        def open_directory(path):
            return os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)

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

        with (
            mock.patch.object(helper, "_runtime_root", return_value=runtime_parent),
            mock.patch.object(helper, "_safe_root_dir"),
            mock.patch.object(helper, "_check_protected_ancestry"),
            mock.patch.object(helper, "_open_directory_nofollow", side_effect=open_directory),
            mock.patch.object(helper, "_take_sha_lock", side_effect=lambda *_a, **_kw:
                              os.open(os.devnull, os.O_RDONLY)),
            mock.patch.object(helper, "_runtime_manifest", return_value="e" * 64),
            mock.patch.object(helper.os, "geteuid", return_value=0),
            mock.patch.object(helper.os, "fchown"),
            mock.patch.object(helper.os, "fstat", side_effect=fake_fstat),
            mock.patch.object(helper.os, "stat", side_effect=fake_stat),
        ):
            helper._install_runtime_archive(self.sha, archive_bytes, proof_bytes)
        self.assertTrue(runtime.is_dir())

        # The sandbox substitutes only privileged ownership/ancestry metadata;
        # owner and protected consumers retain their independent verification.
        real_lstat = os.lstat

        def owner_lstat(path):
            info = real_lstat(path)
            path = pathlib.Path(path)
            if path == runtime or runtime in path.parents:
                return type("RootOwnedStat", (), {
                    "st_mode": info.st_mode, "st_uid": 0, "st_gid": 0,
                    "st_nlink": info.st_nlink,
                })()
            return info

        with (mock.patch.object(self.owner, "check_directory_chain"),
              mock.patch.object(self.owner.os, "lstat", side_effect=owner_lstat)):
            self.assertEqual(self.owner.verify_install(ROOT, self.sha, prefix), runtime)

        helper = self._load_installed_helper()
        real_stat, real_fstat = os.stat, os.fstat

        def synthetic(info):
            return type("RootOwnedStat", (), {
                "st_mode": info.st_mode, "st_uid": 0, "st_gid": 0,
                "st_nlink": info.st_nlink, "st_size": info.st_size,
                "st_dev": info.st_dev, "st_ino": info.st_ino,
            })()

        def runtime_fd(fd):
            try:
                opened = pathlib.Path(os.readlink(f"/proc/self/fd/{fd}"))
                return opened == runtime or opened.is_relative_to(runtime)
            except (OSError, ValueError):
                return False

        def protected_stat(path, *args, **kwargs):
            info = real_stat(path, *args, **kwargs)
            dir_fd = kwargs.get("dir_fd")
            if ((dir_fd is not None and runtime_fd(dir_fd))
                    or (isinstance(path, (str, os.PathLike))
                        and pathlib.Path(path).is_absolute()
                        and (pathlib.Path(path) == runtime
                             or pathlib.Path(path).is_relative_to(runtime)))):
                return synthetic(info)
            return info

        def protected_fstat(fd):
            info = real_fstat(fd)
            return synthetic(info) if runtime_fd(fd) else info

        original_require_regular = helper._require_regular

        def protected_require_regular(path, **kwargs):
            if pathlib.Path(path) == helper.PROFILE_WORKSPACE_ADAPTER:
                info = real_stat(path)
                if (not stat.S_ISREG(info.st_mode)
                        or stat.S_IMODE(info.st_mode) != kwargs.get("mode")):
                    raise AssertionError("synthetic shared adapter metadata is invalid")
                return synthetic(info)
            return original_require_regular(path, **kwargs)

        helper._runtime_root = lambda: runtime.parent
        manifest_bytes = (runtime / "manifest.json").read_bytes()
        with (mock.patch.object(helper, "_check_protected_ancestry"),
              mock.patch.object(helper.os, "stat", side_effect=protected_stat),
              mock.patch.object(helper.os, "fstat", side_effect=protected_fstat)):
            consumer_digest = helper._runtime_manifest(self.sha)

        self.assertEqual(consumer_digest, hashlib.sha256(manifest_bytes).hexdigest())
        manifest = json.loads(manifest_bytes)
        rows = {row["path"]: row for row in manifest["files"]}
        for relative in (
                "systemd-tmpfiles/little-mester-vm-control.conf",
                "systemd/little-mester-vm.service.d/95-profile-exclusion.conf",
                "systemd/little-mester-vm-proxy.service.d/95-profile-exclusion.conf",
                "systemd/little-mester-vm-workspace.service.d/95-profile-exclusion.conf",
                "systemd/little-mester-vm-metrics.service.d/95-profile-exclusion.conf"):
            self.assertIn(relative, rows)
            self.assertEqual(rows[relative]["git_mode"], "100644")
        for relative in ("sudoers/little-mester-vm",
                         "sudoers/little-mester-vm-profile-control"):
            self.assertEqual(stat.S_IMODE(os.stat(runtime / relative).st_mode), 0o444)
            self.assertEqual(rows[relative]["git_mode"], "100644")

        # Reproduce workspace-only preparation against disposable copies of the
        # installed runtime and signed shared adapter. Without -B, importing the
        # adapter creates bytecode in the protected shared library; the corrected
        # service boundary must run the same preparation without creating caches.
        reproduction_parent = self.root / "bytecode-reproduction" / "v3"
        reproduction_parent.mkdir(parents=True)
        reproduction_runtime = reproduction_parent / self.sha
        shutil.copytree(runtime, reproduction_runtime, copy_function=shutil.copy2)
        corrected_parent = self.root / "bytecode-corrected" / "v3"
        corrected_parent.mkdir(parents=True)
        corrected_runtime = corrected_parent / self.sha
        shutil.copytree(runtime, corrected_runtime, copy_function=shutil.copy2)
        with tempfile.TemporaryDirectory(prefix="lm-profile-workspace-fixture-") as temporary:
            workspace = pathlib.Path(temporary) / "workspace"
            workspace.mkdir(mode=0o700)
            workspace.chmod(0o700)
            workspace_prepare_probe = textwrap.dedent('''\
                import importlib.machinery, importlib.util, os, pathlib, sys, types
                helper_path = pathlib.Path(sys.argv[1])
                runtime_parent = pathlib.Path(sys.argv[2])
                sha, workspace, repository, no_bytecode, fixed_lib = sys.argv[3:]
                loader = importlib.machinery.SourceFileLoader(
                    "hosted_profile_control", str(helper_path))
                spec = importlib.util.spec_from_loader(loader.name, loader)
                assert spec is not None and spec.loader is not None
                control = importlib.util.module_from_spec(spec)
                sys.modules[spec.name] = control
                spec.loader.exec_module(control)
                assert sys.dont_write_bytecode == (no_bytecode == "true"), \
                    "workspace-only interpreter bytecode mode differs from its boundary"
                control._runtime_root = lambda: runtime_parent
                control.PROFILE_WORKSPACE_ADAPTER = (
                    pathlib.Path(fixed_lib) / "profile-workspace.py")
                control.CONTROL_ASSETS = {
                    control.PROFILE_WORKSPACE_ADAPTER: 0o644}
                # This probe isolates the bytecode boundary; manifest/receipt
                # authentication is covered by the signed-control tests.
                control._verify_control_manifest = lambda **_kwargs: {}
                control._check_protected_ancestry = lambda _path: None
                control._require_regular = lambda _path, **_kwargs: None
                instance = types.SimpleNamespace(
                    kind="profile", runtime_sha=sha, owner_uid=os.getuid(),
                    workspace_uid=103, workspace_gid=104,
                    state_root=runtime_parent.parent / "profile-state",
                    config_root=runtime_parent.parent / "profile-config")
                control._check_profile_workspace_overlap = lambda *_args: None
                control._commit_profile_workspace = lambda _core, mapping, profile, record: (
                    {**mapping, "workspace": record}, profile)
                load_policy = control._workspace_policy
                def workspace_policy(profile):
                    policy = load_policy(profile)
                    policy._mountpoints = lambda: ()
                    policy._systemd_bind_path = lambda path, destination: (
                        str(path) + ":" + str(destination))
                    return policy
                control._workspace_policy = workspace_policy
                mapping, _instance = control._prepare_profile_workspace(
                    None, {"workspace": None,
                           "accounts": {"vm": {}, "proxy": {}, "workspace": {}}}, instance,
                    workspace_path=workspace, repository=repository,
                    unsafe_recurse=False, reassign=False)
                assert mapping["workspace"]["path"] == workspace
            ''')

            def run_workspace_prepare(runtime_root, *, no_bytecode):
                fixed_lib = runtime_root.parent.parent / "system/usr/lib/little-mester-vm"
                fixed_lib.mkdir(parents=True)
                shutil.copy2(self.fixed_lib / "profile-workspace.py",
                             fixed_lib / "profile-workspace.py")
                argv = [sys.executable]
                if no_bytecode:
                    argv.append("-B")
                argv.extend(("-I", "-c", workspace_prepare_probe,
                             str(self.helper_path), str(runtime_root.parent),
                             self.sha, str(workspace), str(ROOT),
                             "true" if no_bytecode else "false", str(fixed_lib)))
                result = subprocess.run(
                    argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE, text=True, check=False)
                return result, fixed_lib

            ordinary, ordinary_fixed_lib = run_workspace_prepare(
                reproduction_runtime, no_bytecode=False)
            self.assertEqual(ordinary.returncode, 0, ordinary.stderr)
            generated_cache = ordinary_fixed_lib / "__pycache__"
            self.assertTrue(generated_cache.is_dir(),
                            "ordinary -I preparation did not create shared-adapter bytecode")
            self.assertTrue(any(generated_cache.glob("profile-workspace.*.pyc")))

            real_lstat = os.lstat

            def root_owned_lstat(root):
                def lstat(path, *args, **kwargs):
                    info = real_lstat(path, *args, **kwargs)
                    path = pathlib.Path(path)
                    if path == root or root in path.parents:
                        return SimpleNamespace(
                            st_mode=info.st_mode, st_uid=0, st_gid=0,
                            st_nlink=info.st_nlink)
                    return info
                return lstat

            with (mock.patch.object(self.owner, "install_path",
                                    return_value=reproduction_runtime),
                  mock.patch.object(self.owner, "check_directory_chain"),
                  mock.patch.object(self.owner.os, "lstat",
                                    side_effect=root_owned_lstat(reproduction_runtime))):
                self.assertEqual(
                    self.owner.verify_install(ROOT, self.sha, self.system_root),
                    reproduction_runtime)

            corrected, corrected_fixed_lib = run_workspace_prepare(
                corrected_runtime, no_bytecode=True)
            self.assertEqual(corrected.returncode, 0, corrected.stderr)
            self.assertFalse(any(corrected_runtime.rglob("__pycache__")))
            self.assertFalse((corrected_fixed_lib / "__pycache__").exists())
            with (mock.patch.object(self.owner, "install_path",
                                    return_value=corrected_runtime),
                  mock.patch.object(self.owner, "check_directory_chain"),
                  mock.patch.object(self.owner.os, "lstat",
                                    side_effect=root_owned_lstat(corrected_runtime))):
                self.assertEqual(
                    self.owner.verify_install(ROOT, self.sha, self.system_root),
                    corrected_runtime)

        # Compose the installed helper's real workspace preflight and its later
        # pinned system-vm import against the very same helper-installed tree.
        # Host mounts/accounts/systemd are seams here; both production entrypoint
        # dispatch and the strict runtime verifier remain live.
        owner_uid = max(os.getuid(), 1)
        vm_gid = os.getgid()
        instance = SimpleNamespace(
            kind="profile", runtime_sha=self.sha, owner_uid=owner_uid, vm_gid=vm_gid,
            workspace_user="lmw-ci-profile",
            workspace_unit="little-mester-ci-profile-workspace.service")
        workspace_identity = {
            "filesystem_uuid": "ab" * 16, "subvolume_uuid": None,
            "handle_type": 1, "handle": "01020304",
        }
        mapping = {
            "state": "ready", "owner_uid": owner_uid,
            "runtime": {"sha": self.sha, "manifest_sha256": consumer_digest},
            "base": {
                "source_sha256": helper._core().APPROVED_BASE_IMAGE_SHA256,
                "manifest_sha256": helper.PROFILE_BASE_MANIFEST,
            },
            "workspace": {"path": "/workspace", "identity": workspace_identity},
            "accounts": {"vm": {}, "proxy": {}, "workspace": {}},
        }
        original_core = helper._core

        def prestart_core():
            core = original_core()
            core._instance_policy()
            core.load_mapping = lambda _name, **_kwargs: (mapping, instance)
            return core

        original_workspace_policy = helper._workspace_policy

        def prestart_workspace_policy(profile):
            policy = original_workspace_policy(profile)
            policy.inspect_workspace_identity = lambda _path: {
                "identity": workspace_identity,
                "device": 1, "inode": 1, "mount_id": 1,
                "info": SimpleNamespace(st_uid=owner_uid),
            }
            policy.verify_profile_share = lambda *_args, **_kwargs: None
            policy._mount_context = lambda _path: {"is_exact_mountpoint": True}
            policy.bootstrap_workspace = mock.Mock()
            return policy

        control_gid = 55
        runtime_directory_info = os.stat_result((
            stat.S_IFDIR | 0o750, 1, 1, 2, 0, control_gid, 0, 0, 0, 0))
        real_lstat = os.lstat

        def prestart_lstat(path, *args, **kwargs):
            if os.fspath(path) == "/run/profile":
                return runtime_directory_info
            return real_lstat(path, *args, **kwargs)

        def null_fd(*_args, **_kwargs):
            return os.open(os.devnull, os.O_RDONLY)

        previous_dont_write_bytecode = sys.dont_write_bytecode
        try:
            sys.dont_write_bytecode = False
            patches = (
                mock.patch.object(helper, "_runtime_root", return_value=runtime.parent),
                mock.patch.object(helper, "_check_protected_ancestry"),
                mock.patch.object(helper.os, "stat", side_effect=protected_stat),
                mock.patch.object(helper.os, "fstat", side_effect=protected_fstat),
                mock.patch.object(helper.os, "lstat", side_effect=prestart_lstat),
                mock.patch.object(helper.os, "geteuid", return_value=0),
                mock.patch.object(helper, "_take_maintenance_lock", side_effect=null_fd),
                mock.patch.object(helper, "_take_code_lock", side_effect=null_fd),
                mock.patch.object(helper, "_take_sha_lock", side_effect=null_fd),
                mock.patch.object(helper, "_core", side_effect=prestart_core),
                mock.patch.object(helper, "_verify_control_manifest", return_value={}),
                mock.patch.object(helper, "_require_regular",
                                  side_effect=protected_require_regular),
                mock.patch.object(helper, "_verify_profile_accounts"),
                mock.patch.object(helper, "_verify_profile_virtiofs_root"),
                mock.patch.object(helper, "_verify_unit_bytes"),
                mock.patch.object(helper, "_ensure_runtime_dirs"),
                mock.patch.object(helper.grp, "getgrnam",
                                  return_value=SimpleNamespace(gr_gid=control_gid)),
                mock.patch.object(helper, "_verify_workspace_root_directory_start_only", create=True),
                mock.patch.object(helper, "_expected_unit_text", return_value=b""),
                mock.patch.object(helper, "_verify_workspace_dropin"),
                mock.patch.object(helper, "_expected_workspace_dropin", return_value=b""),
                mock.patch.object(helper, "_workspace_policy",
                                  side_effect=prestart_workspace_policy),
            )
            with contextlib.ExitStack() as stack:
                for patcher in patches:
                    stack.enter_context(patcher)
                self.assertEqual(
                    helper.main(["service", "workspace" if hasattr(helper, "_service_workspace")
                                 else "workspace-check", "ci-profile"]), 0)
                self.assertTrue(sys.dont_write_bytecode)

                # A separate systemd command starts a fresh interpreter. Reset
                # the flag to prove that dispatch itself sets it before loading
                # system-vm.py and its module-scope pinned dependencies.
                sys.dont_write_bytecode = False
                with mock.patch.object(
                        helper, "_service_qemu",
                        side_effect=lambda _name: helper._system_vm(instance)):
                    self.assertEqual(helper.main(["service", "qemu", "ci-profile"]), 2)
                self.assertTrue(sys.dont_write_bytecode)
                self.assertEqual(helper._runtime_manifest(self.sha), consumer_digest)
                self.assertFalse(any(runtime.rglob("__pycache__")))
        finally:
            sys.dont_write_bytecode = previous_dont_write_bytecode

    def test_installed_extensionless_helper_loads_its_complete_fixed_dependency_closure(self):
        helper = self._load_installed_helper()
        loaded_paths = []
        original_spec_from_file_location = importlib.util.spec_from_file_location

        def record_module_path(name, location, *args, **kwargs):
            loaded_paths.append(pathlib.Path(location).resolve())
            return original_spec_from_file_location(name, location, *args, **kwargs)

        with mock.patch.object(importlib.util, "spec_from_file_location",
                               side_effect=record_module_path):
            core = helper._core()
            self.assertEqual(core.FIXED_LIB, self.fixed_lib)
            instance_policy = core._instance_policy()
            self.assertTrue(instance_policy.Instance)
            approved_base_sha = core._approved_base_digest()
            qemu = helper._load_module(
                "profile_install_smoke_parent_qemu", helper._lib_path("parent-qemu.py"))
            system_vm = helper._system_vm()

        self.assertEqual(pathlib.Path(helper.__file__).resolve(), self.helper_path.resolve())
        self.assertEqual(helper._lib_path("proxy.py"), self.fixed_lib / "proxy.py")
        self.assertTrue(helper._lib_path("proxy.py").is_file())
        expected_dynamic_files = {
            "profile-control-core.py", "vm-instance.py",
            "parent-qemu.py", "system-vm.py",
            "vm-stage-reporting.py", "vm-code-lock.py", "cloud-init-status.py",
        }
        if not hasattr(core, "APPROVED_BASE_IMAGE_SHA256"):
            expected_dynamic_files.add("parent-provision.py")
        self.assertTrue(callable(qemu.build_system_qemu_argv))
        self.assertTrue(callable(system_vm.prepare_qemu_launch))
        self.assertEqual({path.name for path in loaded_paths}, expected_dynamic_files)
        signed_lib = self.helper_path.parent.resolve()
        singleton_lib = self.fixed_lib.resolve()
        self.assertTrue((singleton_lib / "profile-control-core.py").is_file())
        self.assertIn((signed_lib / "vm-instance.py").resolve(), loaded_paths)
        for path in loaded_paths:
            if path.name == "profile-control-core.py":
                self.assertTrue(path.is_relative_to(signed_lib), path)
            elif path.name == "vm-instance.py":
                self.assertIn(path, {signed_lib / "vm-instance.py",
                                     singleton_lib / "vm-instance.py"})
            else:
                self.assertTrue(path.is_relative_to(singleton_lib), path)
        self.assertFalse(any(path.is_relative_to(ROOT / "lib/vm") for path in loaded_paths))

    def test_signed_control_core_never_falls_back_to_singleton_library(self):
        installer = self.system_installer
        isolated = self.root / "missing-signed-core-system"
        helper_path = isolated / pathlib.Path(
            installer.PROFILE_CONTROL_HELPER).relative_to("/")
        helper_path.parent.mkdir(parents=True)
        helper_path.write_bytes((ROOT / "lib/vm/profile-control.py").read_bytes())
        helper_path.chmod(0o755)
        singleton_core = isolated / "usr/lib/little-mester-vm/profile-control-core.py"
        singleton_core.parent.mkdir(parents=True)
        singleton_core.write_bytes((ROOT / "lib/vm/profile-control-core.py").read_bytes())
        singleton_core.chmod(0o644)
        helper = load_extensionless(
            f"profile_smoke_missing_signed_core_{id(self)}", helper_path)
        helper.FIXED_LIB = isolated / "usr/lib/little-mester-vm"

        with self.assertRaises(OSError):
            helper._core()

    def test_signed_installed_helper_lists_catalog_from_its_bundled_core_read_only(self):
        installer = load_extensionless(
            f"profile_smoke_signed_installer_{id(self)}", ROOT / "tools/vm-system-install")
        core_relative = "lib/vm/profile-control-core.py"
        self.assertIn(core_relative, installer.PROFILE_CONTROL_BUNDLE_FILES)
        signed_root = self.root / "signed-only-system"
        for relative, (destination, mode) in installer.PROFILE_CONTROL_BUNDLE_FILES.items():
            installed = signed_root / pathlib.Path(destination).relative_to("/")
            installed.parent.mkdir(parents=True, exist_ok=True)
            installed.write_bytes((ROOT / relative).read_bytes())
            installed.chmod(mode)

        helper_path = signed_root / pathlib.Path(
            installer.PROFILE_CONTROL_HELPER).relative_to("/")
        helper = load_extensionless(
            f"profile_smoke_signed_control_{id(self)}", helper_path)
        helper.FIXED_LIB = signed_root / "usr/lib/little-mester-vm"
        core_path = helper_path.parent / "profile-control-core.py"
        self.assertTrue(core_path.is_file())
        self.assertTrue((helper.FIXED_LIB / "vm-code-lock.py").is_file())
        self.assertFalse((helper.FIXED_LIB / "system-vm.py").exists())
        instance_policy_path = helper_path.parent / "vm-instance.py"
        self.assertTrue(instance_policy_path.is_file())
        core = helper._core()
        self.assertTrue(core._instance_policy().Instance)
        catalog = self.root / "read-only-profiles"
        output = io.StringIO()
        loaded_paths = []
        original_spec_from_file_location = importlib.util.spec_from_file_location
        original_dont_write_bytecode = sys.dont_write_bytecode
        maintenance_fd = os.open(os.devnull, os.O_RDONLY)

        def record_module_path(name, location, *args, **kwargs):
            loaded_paths.append(pathlib.Path(location).resolve())
            return original_spec_from_file_location(name, location, *args, **kwargs)

        try:
            with (mock.patch.object(helper, "_read_request", return_value={
                      "operation": "profiles-list", "name": None,
                      "runtime_sha": None, "workspace_path": None,
                      "repository": None, "unsafe_recurse": False,
                      "reassign": False}),
                  contextlib.redirect_stdout(output),
                  mock.patch.object(helper.os, "geteuid", return_value=0),
                  mock.patch.dict(helper.os.environ, {"SUDO_UID": str(os.getuid())}),
                  mock.patch.object(helper, "_take_maintenance_lock",
                                    return_value=maintenance_fd),
                  mock.patch.object(helper, "_require_owner"),
                  mock.patch.object(helper, "_check_protected_ancestry"),
                  mock.patch.object(helper, "MAPPING_ROOT", catalog),
                  mock.patch.object(importlib.util, "spec_from_file_location",
                                    side_effect=record_module_path)):
                self.assertEqual(helper.main([]), 0)
        finally:
            sys.dont_write_bytecode = original_dont_write_bytecode
            try:
                os.close(maintenance_fd)
            except OSError:
                pass

        self.assertEqual(json.loads(output.getvalue()), {"profiles": []})
        self.assertFalse(catalog.exists(), "read-only catalog listing created its directory")
        self.assertEqual(loaded_paths, [core_path.resolve()])

    def test_installed_profile_down_uses_signed_policy_without_candidate_runtime(self):
        bundle = self.system_installer.PROFILE_CONTROL_BUNDLE_FILES
        for relative in (
                "lib/vm/profile-control.py", "lib/vm/profile-control-core.py",
                "lib/vm/vm-instance.py"):
            destination, mode = bundle[relative]
            installed = self.system_root / pathlib.Path(destination).relative_to("/")
            installed.write_bytes((ROOT / relative).read_bytes())
            installed.chmod(mode)

        helper = load_extensionless(
            f"profile_smoke_installed_down_{id(self)}", self.helper_path)
        helper.FIXED_LIB = self.fixed_lib
        core = helper._core()
        policy = core._instance_policy()
        owner_uid = 1000
        runtime_sha = "a" * 40
        instance = policy.Instance.profile(
            name="smoke", owner_uid=owner_uid, runtime_sha=runtime_sha,
            vm_uid=400, vm_gid=401, proxy_uid=402, proxy_gid=403,
            base_source_sha256=core._approved_base_digest(),
            base_manifest_sha256=helper.PROFILE_BASE_MANIFEST,
            ssh_port=22223)
        mapping = {"state": "ready", "owner_uid": owner_uid,
                   "runtime": {"sha": runtime_sha}}
        candidate_root = self.root / "missing-candidate-runtime" / "v3"
        self.assertFalse((candidate_root / runtime_sha).exists())
        units = (instance.vm_unit, instance.proxy_unit,
                 instance.workspace_unit, instance.metrics_unit)
        loaded_paths = []
        original_spec_from_file_location = importlib.util.spec_from_file_location
        maintenance_fd = os.open(os.devnull, os.O_RDONLY)
        operation_fd = os.open(os.devnull, os.O_RDONLY)
        stop_calls = []

        def record_module_path(name, location, *args, **kwargs):
            loaded_paths.append(pathlib.Path(location).resolve())
            return original_spec_from_file_location(name, location, *args, **kwargs)

        def systemctl(argv, **_kwargs):
            if "list-jobs" in argv:
                return subprocess.CompletedProcess(argv, 0, "", "")
            if "show" in argv:
                unit = argv[-1]
                output = (f"LoadState=loaded\nActiveState=inactive\nMainPID=0\n"
                          f"ControlGroup=/system.slice/{unit}\n")
                return subprocess.CompletedProcess(argv, 0, output, "")
            self.assertEqual(argv, ["/usr/bin/systemctl", "stop", *units])
            stop_calls.append(argv)
            return subprocess.CompletedProcess(argv, 0)

        try:
            with (
                mock.patch.object(helper, "_read_request", return_value={
                    "operation": "down", "name": "smoke", "runtime_sha": None,
                    "workspace_path": None, "repository": None,
                    "unsafe_recurse": False, "reassign": False}),
                mock.patch.object(helper.os, "geteuid", return_value=0),
                mock.patch.dict(helper.os.environ, {"SUDO_UID": str(owner_uid)}),
                mock.patch.object(helper, "_require_owner"),
                mock.patch.object(helper, "_take_maintenance_lock",
                                  return_value=maintenance_fd),
                mock.patch.object(helper, "_take_profile_operation_lock",
                                  return_value=operation_fd),
                mock.patch.object(helper, "_load_profile",
                                  return_value=(core, mapping, instance)),
                mock.patch.object(helper, "_optional_stage_reporting",
                                  return_value=(None, None)),
                mock.patch.object(helper, "_cleanup_stopped_profile_artifacts"),
                mock.patch.object(helper, "_require_empty_cgroup_tree"),
                mock.patch.object(helper, "_runtime_root", return_value=candidate_root),
                mock.patch.object(helper, "_system_vm",
                                  side_effect=AssertionError("candidate runtime was loaded")),
                mock.patch.object(helper.subprocess, "run", side_effect=systemctl),
                mock.patch.object(importlib.util, "spec_from_file_location",
                                  side_effect=record_module_path),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                self.assertEqual(helper.main([]), 0)
        finally:
            for fd in (maintenance_fd, operation_fd):
                try:
                    os.close(fd)
                except OSError:
                    pass

        signed_policy = (self.helper_path.parent / "vm-instance.py").resolve()
        self.assertIn(signed_policy, loaded_paths)
        self.assertFalse(any(path.is_relative_to(candidate_root) for path in loaded_paths))
        self.assertEqual(len(stop_calls), 1)

    def test_installed_fixed_owner_down_uses_fixed_policy_and_sudo(self):
        fixed_policy_path = self.fixed_lib / "vm-instance.py"
        fixed_runtime_path = self.fixed_lib / "system-vm.py"
        for relative, destination in (
                ("lib/vm/vm-instance.py", fixed_policy_path),
                ("lib/vm/system-vm.py", fixed_runtime_path)):
            destination.write_bytes((ROOT / relative).read_bytes())
            destination.chmod(0o644)

        loaded_paths = []
        original_spec_from_file_location = importlib.util.spec_from_file_location
        stop_calls = []

        def record_module_path(name, location, *args, **kwargs):
            loaded_paths.append(pathlib.Path(location).resolve())
            return original_spec_from_file_location(name, location, *args, **kwargs)

        def systemctl(argv, **_kwargs):
            if "list-jobs" in argv:
                return subprocess.CompletedProcess(argv, 0, "", "")
            if "show" in argv:
                unit = argv[-1]
                output = (f"LoadState=loaded\nActiveState=inactive\nMainPID=0\n"
                          f"ControlGroup=/system.slice/{unit}\n")
                return subprocess.CompletedProcess(argv, 0, output, "")
            self.assertEqual(
                argv, ["/usr/bin/sudo", "-n", "/usr/bin/systemctl", "stop",
                       *fixed.SYSTEM_UNITS])
            stop_calls.append(argv)
            return subprocess.CompletedProcess(argv, 0)

        with mock.patch.object(importlib.util, "spec_from_file_location",
                               side_effect=record_module_path):
            fixed = load_extensionless(
                f"profile_smoke_installed_fixed_down_{id(self)}", fixed_runtime_path)

        # The installed owner-down handler is the route under test; its
        # external fixed update lock is unrelated to the shared stop policy.
        with (
            mock.patch.object(fixed, "_fixed_exec",
                              side_effect=fixed._fixed_exec_locked),
            mock.patch.object(fixed.sys, "argv", [str(fixed_runtime_path), "owner", "down"]),
            mock.patch.object(fixed.subprocess, "run", side_effect=systemctl),
        ):
            self.assertEqual(fixed.main(), 0)

        self.assertIn(fixed_policy_path.resolve(), loaded_paths)
        self.assertEqual(len(stop_calls), 1)

    def test_copied_helper_payload_loads_only_the_selected_runtime_provisioner(self):
        """Exercise module selection in a synthetic tree, not signed installation.

        This fixture copies checkout bytes and fabricates a runtime manifest and
        mapping. Signature verification, base download/verification, and overlay
        creation are covered only by the clean-host production install path.
        """
        installer = self.system_installer
        signed_root = self.root / "signed-selected-runtime-system"
        for relative, (destination, mode) in installer.PROFILE_CONTROL_BUNDLE_FILES.items():
            installed = signed_root / pathlib.Path(destination).relative_to("/")
            installed.parent.mkdir(parents=True, exist_ok=True)
            installed.write_bytes((ROOT / relative).read_bytes())
            installed.chmod(mode)
        helper_path = signed_root / pathlib.Path(
            installer.PROFILE_CONTROL_HELPER).relative_to("/")
        helper = load_extensionless(
            f"profile_smoke_selected_control_{id(self)}", helper_path)
        helper.FIXED_LIB = signed_root / "usr/lib/little-mester-vm"
        fixed_provisioner = helper.FIXED_LIB / "parent-provision.py"
        self.assertFalse(fixed_provisioner.exists())

        runtime_parent = self.root / "selected-runtime" / "v3"
        runtime_parent.mkdir(parents=True)
        runtime = runtime_parent / self.sha
        runtime.mkdir()
        for directory in helper.PROFILE_RUNTIME_DIRECTORIES:
            (runtime / directory).mkdir(parents=True, exist_ok=True)
        rows = []
        for relative, mode in sorted(helper.PROFILE_RUNTIME_FILES.items()):
            source = ROOT / relative
            destination = runtime / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            payload = source.read_bytes()
            destination.write_bytes(payload)
            destination.chmod(mode)
            rows.append({
                "path": relative,
                "git_mode": "100755" if mode == 0o755 else "100644",
                "sha256": hashlib.sha256(payload).hexdigest(),
            })
        for directory in helper.PROFILE_RUNTIME_DIRECTORIES:
            (runtime / directory).chmod(0o755)
        runtime.chmod(0o755)
        manifest = {
            "schema_version": 1, "commit_sha": self.sha,
            "profile_runtime_api": helper.PROFILE_RUNTIME_API,
            "control_helper_api_min": helper.PROFILE_CONTROL_API_MIN,
            "control_helper_api_max": helper.PROFILE_CONTROL_API_MAX,
            "files": rows,
        }
        manifest_bytes = (json.dumps(
            manifest, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
        manifest_path = runtime / "manifest.json"
        manifest_path.write_bytes(manifest_bytes)
        manifest_path.chmod(0o444)
        manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()

        core = helper._core()
        instance = helper._instance(
            "smoke", 1000, self.sha, vm_uid=400, vm_gid=401,
            proxy_uid=402, proxy_gid=403, workspace_uid=404, workspace_gid=405)
        identity = {"device": 1, "inode": 101}
        hashed = {**identity, "sha256": "c" * 64}
        mapping = {
            "schema_version": 2, "name": "smoke", "owner_uid": 1000,
            "state": "ready", "transaction": None,
            "runtime": {"sha": self.sha, "manifest_sha256": manifest_sha256,
                        "helper_api": helper.PROFILE_CONTROL_API,
                        "runtime_api": helper.PROFILE_RUNTIME_API},
            "base": {"source_sha256": core.APPROVED_BASE_IMAGE_SHA256,
                     "manifest_sha256": helper.PROFILE_BASE_MANIFEST},
            "resources": {"cpus": 2, "memory_mib": 4096, "ssh_port": 22223},
            "accounts": {
                "vm": {"name": instance.vm_user, "uid": 400, "gid": 401},
                "proxy": {"name": instance.proxy_user, "uid": 402, "gid": 403},
                "workspace": {"name": instance.workspace_user, "uid": 404, "gid": 405},
            },
            "units": {"vm": instance.vm_unit, "proxy": instance.proxy_unit,
                      "workspace": instance.workspace_unit,
                      "metrics": instance.metrics_unit},
            "workspace": None,
            "provisioning": {
                "generation": "11111111-1111-4111-8111-111111111111",
                "artifacts": {
                    "disk": {"device": 1, "inode": 201,
                             "virtual_size": 64 * 1024**3, "allocated_bytes": 200704},
                    "seed": hashed, "host_private": {"device": 1, "inode": 202},
                    "host_public": {**hashed, "inode": 203},
                    "client_private": {"device": 1, "inode": 204},
                    "client_public": {**hashed, "inode": 205},
                    "known_hosts": {**hashed, "inode": 206},
                },
            },
        }

        mapping_root = self.root / "profile-mappings"
        profile_dir = mapping_root / "smoke"
        profile_dir.mkdir(parents=True)
        mapping_path = profile_dir / "profile.json"
        real_stat, real_fstat = os.stat, os.fstat

        def root_stat(info):
            return SimpleNamespace(
                st_mode=info.st_mode, st_uid=0, st_gid=0, st_nlink=info.st_nlink,
                st_size=info.st_size, st_dev=info.st_dev, st_ino=info.st_ino,
                st_blocks=getattr(info, "st_blocks", 0))

        def candidate_path(path, dir_fd=None):
            candidate = pathlib.Path(path)
            if dir_fd is not None and not candidate.is_absolute():
                try:
                    candidate = pathlib.Path(os.readlink(f"/proc/self/fd/{dir_fd}")) / candidate
                except (OSError, ValueError):
                    return None
            return candidate

        def protected_stat(path, *args, **kwargs):
            info = real_stat(path, *args, **kwargs)
            candidate = candidate_path(path, kwargs.get("dir_fd"))
            if candidate is not None and (candidate == runtime or candidate.is_relative_to(runtime)):
                return root_stat(info)
            return info

        def protected_fstat(fd):
            info = real_fstat(fd)
            try:
                opened = pathlib.Path(os.readlink(f"/proc/self/fd/{fd}"))
            except (OSError, ValueError):
                return info
            if opened == mapping_path:
                return SimpleNamespace(
                    st_mode=stat.S_IFREG | 0o600, st_uid=0, st_gid=0, st_nlink=1,
                    st_size=info.st_size, st_dev=info.st_dev, st_ino=info.st_ino)
            if opened == runtime or opened.is_relative_to(runtime):
                return root_stat(info)
            return info

        locked_fds = []

        def nonblocking_sha_lease(_sha, *, exclusive, create):
            fd = os.open(os.devnull, os.O_RDONLY)
            locked_fds.append(fd)
            return fd

        with (mock.patch.object(helper, "_runtime_root", return_value=runtime_parent),
              mock.patch.object(helper, "_check_protected_ancestry"),
              mock.patch.object(helper, "_take_sha_lock", side_effect=nonblocking_sha_lease),
              mock.patch.object(helper.os, "stat", side_effect=protected_stat),
              mock.patch.object(helper.os, "fstat", side_effect=protected_fstat),
              mock.patch.object(core, "MAPPING_PATH_ROOT", mapping_root),
              mock.patch.object(core, "_check_protected_directory"),
              mock.patch.object(core.os, "geteuid", return_value=0),
              mock.patch.object(core.os, "fchown"),
              mock.patch.object(core.grp, "getgrnam",
                                return_value=SimpleNamespace(gr_gid=987))):
            self.assertEqual(core.mapping_schema()["properties"]["base"]["properties"]
                             ["source_sha256"]["enum"], sorted(core.APPROVED_BASE_IMAGES))
            core.atomic_write_mapping(mapping_path, mapping)
            loaded, mapped_instance = core.load_mapping(
                "smoke", expected_owner_uid=1000, require_ready=True)
            with helper._provision(
                    mapped_instance,
                    expected_manifest_sha256=loaded["runtime"]["manifest_sha256"]) as provision:
                self.assertEqual(pathlib.Path(provision.__file__),
                                 runtime / "lib/vm/parent-provision.py")
                self.assertEqual(provision.IMAGE_SHA256, core.APPROVED_BASE_IMAGE_SHA256)
                self.assertTrue(locked_fds)
                os.fstat(locked_fds[-1])
        with self.assertRaises(OSError):
            os.fstat(locked_fds[-1])
        self.assertEqual(loaded, mapping)
        self.assertFalse(fixed_provisioner.exists())

    def test_profile_control_entrypoint_prevents_bytecode_in_pinned_runtime(self):
        runtime_root = self.root / "pinned" / "v3"
        sha = "a" * 40
        runtime = runtime_root / sha / "lib/vm"
        runtime.mkdir(parents=True)
        for name in ("system-vm.py", "vm-instance.py", "vm-stage-reporting.py"):
            source = self.candidate_root / "lib/vm" / name
            destination = runtime / name
            shutil.copyfile(source, destination)
            destination.chmod(stat.S_IMODE(source.stat().st_mode))

        probe = textwrap.dedent('''\
            import importlib.machinery, importlib.util, os, pathlib, sys, types

            helper = pathlib.Path(sys.argv[1])
            runtime_root = pathlib.Path(sys.argv[2])
            sha = sys.argv[3]
            loader = importlib.machinery.SourceFileLoader(
                "profile_control_bytecode_probe", str(helper))
            spec = importlib.util.spec_from_loader(loader.name, loader)
            assert spec is not None
            namespace = importlib.util.module_from_spec(spec)
            sys.modules[loader.name] = namespace
            loader.exec_module(namespace)
            assert not sys.dont_write_bytecode, "-I unexpectedly disabled bytecode writes"
            namespace._runtime_root = lambda: runtime_root
            namespace._check_protected_ancestry = lambda _path: None
            namespace._require_regular = lambda _path, **_kwargs: None
            namespace.os.geteuid = lambda: 0

            def exercise_pinned_runtime(name):
                assert name == "ci-profile"
                instance = types.SimpleNamespace(kind="profile", runtime_sha=sha)
                namespace._system_vm(instance)

            namespace._service_qemu = exercise_pinned_runtime
            status = namespace.main(["service", "qemu", "ci-profile"])
            assert status == 2, f"unexpected service probe status: {status}"
            assert sys.dont_write_bytecode, "profile-control main left bytecode writes enabled"
            assert not list(runtime_root.rglob("*.pyc")), "pinned runtime gained bytecode"
        ''')
        result = subprocess.run(
            [sys.executable, "-I", "-c", probe,
             str(self.candidate_root / "lib/vm/profile-control.py"),
             str(runtime_root), sha],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(any(runtime_root.rglob("__pycache__")))

    def test_missing_fixed_dependency_fails_without_source_checkout_fallback(self):
        policy_path = self.fixed_lib / "executable-policy.py"
        policy_path.unlink()
        helper = self._load_installed_helper()
        provision = helper._load_module(
            f"profile_smoke_missing_fixed_provision_{id(self)}",
            self.fixed_lib / "parent-provision.py")
        with self.assertRaises(FileNotFoundError):
            provision._validate_host_tool("/usr/bin/true")
        self.assertFalse(policy_path.exists())
        self.assertTrue((ROOT / "lib/vm/executable-policy.py").is_file())


class WorktreeInstalledInventoryTests(unittest.TestCase):
    def test_parent_guest_probe_is_in_the_pinned_and_actual_installed_inventories(self):
        relative = "lib/vm/parent-guest-probes.py"
        owner_name = f"worktree_inventory_owner_{id(self)}"
        installer_name = f"worktree_inventory_installer_{id(self)}"
        owner = load_extensionless(owner_name, ROOT / "tools/vm-owner-acceptance")
        installer = load_extensionless(installer_name, ROOT / "tools/vm-system-install")
        try:
            self.assertEqual(owner._profile_runtime_files_from_source()[relative], 0o644)
            self.assertEqual(
                installer.FILES[relative],
                ("/usr/lib/little-mester-vm/parent-guest-probes.py", 0o644))
            self.assertIn(relative, installer.UPDATE_ADDITIONALS)
            self.assertIn(relative, installer.PERMANENT_INTERLOCK_RELATIVES)
            source = ROOT / relative
            self.assertEqual(
                installer.source_payload(
                    ROOT, relative, pwd.getpwuid(os.getuid()).pw_name),
                source.read_bytes())
        finally:
            sys.modules.pop(owner_name, None)
            sys.modules.pop(installer_name, None)


if __name__ == "__main__":
    unittest.main()

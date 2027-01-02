#!/usr/bin/env python3
"""Managed OpenCode component contracts, streaming and interrupted retries."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import pathlib
import shutil
import stat
import sys
import threading
import tarfile
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "profile_control_managed_components", ROOT / "lib/vm/profile-control.py")
CONTROL = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
sys.modules[SPEC.name] = CONTROL
SPEC.loader.exec_module(CONTROL)


def synthetic_artifacts(directory: pathlib.Path, version: str):
    packages = (
        ("cli-package", "@opencode/cli", [
            ("package/package.json", {"name": "@opencode/cli", "bin": {
                "opencode": "./bin/opencode.exe", "opencode2": "./bin/opencode.exe"},
                "version": version}, 0o755),
            ("package/bin/opencode.exe", b"#!/usr/bin/env node\n", 0o755),
            ("package/postinstall.mjs", b"// verified synthetic lifecycle; never run\n", 0o755),
        ]),
        ("linux-x64-package", "@opencode/cli-linux-x64", [
            ("package/package.json", {"name": "@opencode/cli-linux-x64",
                "version": version, "os": ["linux"], "cpu": ["x64"]}, 0o755),
            ("package/bin/opencode", None, 0o755),
        ]),
        ("linux-x64-baseline-package", "@opencode/cli-linux-x64-baseline", [
            ("package/package.json", {"name": "@opencode/cli-linux-x64-baseline",
                "version": version, "os": ["linux"], "cpu": ["x64"]}, 0o755),
            ("package/bin/opencode", None, 0o755),
        ]),
    )
    native = bytearray(b"\x7fELF" + b"\x02\x01" + b"\x01" * 12 + b"\x3e\x00")
    native.extend(b"synthetic-future-opencode-binary")
    artifacts = []
    paths = []
    for role, name, rows in packages:
        path = directory / f"{role}.tgz"
        with tarfile.open(path, "w:gz") as archive:
            for member_name, value, mode in rows:
                if value is None:
                    value = bytes(native)
                elif isinstance(value, dict):
                    value = (json.dumps(value, sort_keys=True, separators=(",", ":"))
                             + "\n").encode()
                member = tarfile.TarInfo(member_name)
                member.mode = mode
                member.size = len(value)
                archive.addfile(member, io.BytesIO(value))
        path.chmod(0o600)
        archive_bytes = path.read_bytes()
        members = []
        with tarfile.open(path, "r:gz") as check:
            for member in check.getmembers():
                members.append({"path": member.name, "length": member.size,
                                "mode": member.mode & 0o777})
        artifacts.append({
            "role": role,
            "name": name,
            "version": version,
            "url": f"https://registry.npmjs.org/{name}/-/{name.rsplit('/', 1)[-1]}-{version}.tgz",
            "integrity": "sha512-" + __import__("base64").b64encode(
                hashlib.sha512(archive_bytes).digest()).decode("ascii"),
            "length": len(archive_bytes),
            "members": members,
        })
        paths.append(path)
    return artifacts, paths


def synthetic_contract(directory: pathlib.Path):
    version = "2.9.0"
    artifacts, paths = synthetic_artifacts(directory, version)
    contract = {
        "schema_version": 1,
        "components": [{
            "component_id": "opencode",
            "adapter": "opencode-npm-linux-x64-v1",
            "version": version,
            "package_name": "@opencode/cli",
            "layout": "npm-global-opencode-cli-v1",
            "platform": "linux-x64-glibc",
            "expected_version_output": f"opencode v{version}",
            "accepted_source_versions": ["2.8.0", version],
            "data_compatibility": {
                "id": "synthetic-forward-data-v1",
                "no_binary_rollback_after_first_launch": True,
            },
            "artifacts": artifacts,
        }],
    }
    source = ("MANAGED_COMPONENT_CONTRACT = "
              + repr(contract) + "\n").encode()
    parsed = CONTROL._managed_component_contract_from_version_asset(
        (source, "0644"))
    return parsed, paths


class FakeGuestFS:
    def __init__(self, root: pathlib.Path):
        self.root = root
        self.fail_rename_number = None
        self.renames = 0
        (root / "usr/local/lib/node_modules").mkdir(parents=True)
        (root / "usr/local/bin").mkdir(parents=True)
        for directory in (root / "usr", root / "usr/local",
                          root / "usr/local/lib", root / "usr/local/lib/node_modules",
                          root / "usr/local/bin"):
            directory.chmod(0o755)
        os.symlink("../lib/node_modules/@opencode/cli/bin/opencode.exe",
                   root / "usr/local/bin/opencode")
        os.symlink("../lib/node_modules/@opencode/cli/bin/opencode.exe",
                   root / "usr/local/bin/opencode2")
        cli = root / "usr/local/lib/node_modules/@opencode/cli"
        cli.mkdir(parents=True)
        for directory in (root / "usr/local/lib/node_modules/@opencode", cli):
            directory.chmod(0o755)
        package = {"name": "@opencode/cli", "version": "2.8.0"}
        (cli / "package.json").write_text(json.dumps(package), encoding="utf-8")
        (cli / "package.json").chmod(0o644)
        for name in ("cli-linux-x64", "cli-linux-x64-baseline"):
            optional = root / "usr/local/lib/node_modules/@opencode" / name
            (optional / "bin").mkdir(parents=True)
            optional.chmod(0o755)
            (optional / "bin").chmod(0o755)
            package_name = "@opencode/" + name
            metadata = optional / "package.json"
            metadata.write_text(json.dumps({"name": package_name, "version": "2.8.0"}),
                                encoding="utf-8")
            metadata.chmod(0o644)

    def _path(self, path: str) -> pathlib.Path:
        return self.root / path.lstrip("/")

    def exists(self, path: str) -> bool:
        return os.path.lexists(self._path(path))

    def is_file(self, path: str) -> bool:
        return self._path(path).is_file()

    def is_symlink(self, path: str) -> bool:
        return self._path(path).is_symlink()

    def readlink(self, path: str) -> str:
        return os.readlink(self._path(path))

    def lstatns(self, path: str):
        info = os.lstat(self._path(path))
        return {"st_dev": info.st_dev, "st_ino": info.st_ino,
                "st_mode": info.st_mode, "st_nlink": info.st_nlink,
                "st_uid": 0, "st_gid": 0, "st_size": info.st_size}

    def read_file(self, path: str) -> bytes:
        return self._path(path).read_bytes()

    def mkdir(self, path: str) -> None:
        self._path(path).mkdir()

    def chown(self, _uid: int, _gid: int, _path: str) -> None:
        return None

    def chmod(self, mode: int, path: str) -> None:
        self._path(path).chmod(mode)

    def rm(self, path: str) -> None:
        self._path(path).unlink()

    def write(self, path: str, payload: bytes) -> None:
        self._path(path).write_bytes(payload)

    def upload(self, source: str, destination: str) -> None:
        shutil.copyfile(source, self._path(destination))

    def checksum(self, algorithm: str, path: str) -> str:
        return hashlib.new(algorithm, self._path(path).read_bytes()).hexdigest()

    def rename(self, source: str, destination: str) -> None:
        self.renames += 1
        if self.fail_rename_number == self.renames:
            self.fail_rename_number = None
            raise OSError("synthetic interruption during managed replacement")
        os.replace(self._path(source), self._path(destination))

    def ln(self, source: str, destination: str) -> None:
        os.link(self._path(source), self._path(destination))

    def statvfs(self, _path: str):
        # Match libguestfs guestfs_statvfs field names, not host os.statvfs.
        return {"bavail": 500_000, "frsize": 4096}


class ManagedComponentContractTests(unittest.TestCase):
    def test_guestfs_space_preflight_uses_upstream_keys_and_keeps_reserve(self):
        members = {"linux-x64:opencode": {"length": 32 * 1024 * 1024}}
        handle = type("Handle", (), {
            "statvfs": lambda self, _path: {"bavail": 41_000, "frsize": 4096},
        })()
        CONTROL._guestfs_component_space_preflight(handle, members)

        # 32 MiB payload + 128 MiB recovery reserve is still mandatory.
        too_small = type("Handle", (), {
            "statvfs": lambda self, _path: {"bavail": 40_959, "frsize": 4096},
        })()
        with self.assertRaisesRegex(CONTROL.Refused, "fixed recovery reserve"):
            CONTROL._guestfs_component_space_preflight(too_small, members)

    def test_guestfs_space_preflight_rejects_missing_or_invalid_upstream_fields(self):
        members = {"linux-x64:opencode": {"length": 1024}}
        invalid = (
            {"f_bavail": 500_000, "f_frsize": 4096},
            {"bavail": -1, "frsize": 4096},
            {"bavail": 500_000, "frsize": 0},
            {"bavail": True, "frsize": 4096},
        )
        for values in invalid:
            handle = type("Handle", (), {
                "statvfs": lambda self, _path, result=values: result,
            })()
            with self.subTest(values=values), self.assertRaisesRegex(
                    CONTROL.Refused, "capacity metadata is invalid"):
                CONTROL._guestfs_component_space_preflight(handle, members)

    @unittest.skipUnless(os.environ.get("LM_TEST_REAL_LIBGUESTFS") == "1",
                         "set LM_TEST_REAL_LIBGUESTFS=1 for appliance-backed API contract")
    def test_real_libguestfs_statvfs_python_contract(self):
        try:
            import guestfs
        except ImportError as error:
            if os.environ.get("LM_TEST_REAL_LIBGUESTFS") == "1":
                raise RuntimeError(
                    "LM_TEST_REAL_LIBGUESTFS=1 requires the system Python guestfs binding"
                ) from error
            self.skipTest(f"Python libguestfs bindings unavailable: {error}")

        with tempfile.TemporaryDirectory(prefix="guestfs-statvfs-contract-") as temporary:
            image = pathlib.Path(temporary) / "contract.img"
            handle = guestfs.GuestFS(python_return_dict=True, environment=False)
            try:
                if os.environ.get("LM_GUESTFS_DIAGNOSTICS") == "1":
                    handle.set_verbose(1)
                    handle.set_trace(1)
                # Match the production offline updater: direct QEMU backend,
                # no guest networking, and only this disposable image attached.
                handle.set_backend("direct")
                handle.set_network(False)
                handle.disk_create(str(image), "raw", 256 * 1024 * 1024)
                handle.add_drive_opts(str(image), format="raw", readonly=0)
                handle.launch()
                device = handle.list_devices()[0]
                handle.part_disk(device, "mbr")
                partition = handle.list_partitions()[0]
                handle.mkfs("ext4", partition)
                handle.mount(partition, "/")
                values = handle.statvfs("/")
                self.assertIs(type(values), dict)
                self.assertIs(type(values.get("bavail")), int)
                self.assertIs(type(values.get("frsize")), int)
                self.assertNotIn("f_bavail", values)
                self.assertNotIn("f_frsize", values)
                self.assertGreaterEqual(values["bavail"], 0)
                self.assertGreater(values["frsize"], 0)
            finally:
                handle.close()

    def test_pending_gate_is_atomically_published_and_failed_write_leaves_no_gate(self):
        with tempfile.TemporaryDirectory(prefix="managed-component-gate-") as temporary:
            root = pathlib.Path(temporary)
            root.chmod(0o700)
            instance = type("Instance", (), {
                "vm_state": str(root), "vm_uid": os.getuid(), "vm_gid": os.getgid(),
                "name": "dev",
            })()
            record = {
                "schema_version": 1, "transaction_id": "1" * 32, "profile": "dev",
                "disk_device": 1, "disk_inode": 2,
                "source_runtime_sha": "a" * 40, "source_manifest_sha256": "c" * 64,
                "target_runtime_sha": "b" * 40, "target_manifest_sha256": "d" * 64,
                "source_component_version": "2.2.5", "target_component_version": "2.6.7",
                "target_contract_sha256": "e" * 64,
                "artifact_integrities": ["sha512-" + "A" * 86 + "=="],
            }
            path = CONTROL._profile_update_pending_path(instance)
            with (mock.patch.object(CONTROL, "_safe_root_dir"),
                  mock.patch.object(CONTROL.os, "fchown"),
                  mock.patch.object(CONTROL, "_fsync_directory")):
                CONTROL._write_profile_update_pending(instance, record)
                self.assertEqual(json.loads(path.read_text()), record)
                self.assertFalse(path.with_name(path.name + ".pending").exists())
                path.unlink()
                with mock.patch.object(CONTROL.os, "write", side_effect=OSError("interrupted")):
                    with self.assertRaisesRegex(CONTROL.Refused, "could not be made durable"):
                        CONTROL._write_profile_update_pending(instance, record)
            self.assertFalse(path.exists())
            self.assertFalse(path.with_name(path.name + ".pending").exists())

    def test_pending_source_and_target_are_runtime_prune_references(self):
        mapping = {"state": "ready", "runtime": {"sha": "a" * 40}}
        core = type("Core", (), {
            "instance_from_mapping": lambda self, _mapping, require_ready=False:
                type("Instance", (), {"name": "dev", "vm_state": "/unused"})(),
        })()
        pending = {"source_runtime_sha": "a" * 40,
                   "target_runtime_sha": "b" * 40}
        with (mock.patch.object(CONTROL, "_core", return_value=core),
              mock.patch.object(CONTROL, "_read_profile_update_pending", return_value=pending)):
            references = CONTROL._runtime_references({"dev": mapping})
        self.assertEqual(references["a" * 40], ["dev", "dev:pending-source"])
        self.assertEqual(references["b" * 40], ["dev:pending-target"])

    def test_interrupted_temporary_cleanup_refuses_symlinked_ancestor(self):
        with tempfile.TemporaryDirectory(prefix="managed-component-cleanup-") as temporary:
            root = pathlib.Path(temporary)
            guest_root = root / "guest"
            guest_root.mkdir()
            guest = FakeGuestFS(guest_root)
            outside = root / "outside"
            outside.mkdir()
            sentinel = outside / "opencode.lm-managed-update"
            sentinel.write_bytes(b"must remain")
            parent = guest_root / "usr/local/lib/node_modules/@opencode/cli-linux-x64/bin"
            shutil.rmtree(parent)
            parent.symlink_to(outside, target_is_directory=True)
            with self.assertRaisesRegex(CONTROL.Refused, "ancestor has unsafe metadata"):
                CONTROL._guestfs_clear_component_temporaries(guest)
            self.assertEqual(sentinel.read_bytes(), b"must remain")

    def test_tar_preflight_rejects_hidden_large_pax_extension(self):
        with tempfile.TemporaryDirectory(prefix="managed-component-pax-") as temporary:
            path = pathlib.Path(temporary) / "pax.tgz"
            payload = json.dumps({"name": "@opencode/cli", "version": "2.9.0"}).encode()
            member = tarfile.TarInfo("package/package.json")
            member.mode = 0o755
            member.size = len(payload)
            member.pax_headers = {"comment": "x" * (4 * 1024 * 1024)}
            with tarfile.open(path, "w:gz", format=tarfile.PAX_FORMAT) as archive:
                archive.addfile(member, io.BytesIO(payload))
            artifact = {"members": [{"path": "package/package.json",
                                     "length": len(payload), "mode": 0o755}]}
            path.chmod(0o600)
            with self.assertRaisesRegex(CONTROL.Refused, "extension or special header"):
                CONTROL._preflight_tar_headers(path, artifact)

    def test_update_request_stream_is_count_bounded_and_consumed_exactly(self):
        with tempfile.TemporaryDirectory(prefix="managed-component-frame-") as temporary:
            staged = pathlib.Path(temporary) / "staged"
            staged.mkdir(mode=0o700)
            artifact = b"fixed bounded artifact bytes"
            request = {
                "schema_version": 1,
                "operation": "update",
                "name": "dev",
                "runtime_sha": "b" * 40,
                "artifact_sizes": [len(artifact)],
            }
            payload = (json.dumps(request, separators=(",", ":")) + "\n").encode() + artifact
            read_fd, write_fd = os.pipe()
            os.write(write_fd, payload)
            os.close(write_fd)
            try:
                with mock.patch.object(
                        CONTROL.tempfile, "mkdtemp", return_value=str(staged)):
                    parsed = CONTROL._read_request(read_fd)
            finally:
                os.close(read_fd)
            self.assertEqual(parsed["managed_artifacts"][0].read_bytes(), artifact)
            self.assertEqual(parsed["managed_artifact_dir"], staged)
            shutil.rmtree(staged)

    def test_pending_gate_blocks_start_before_singleton_admission(self):
        instance = type("Instance", (), {"name": "dev"})()
        with (mock.patch.object(CONTROL, "_profile_update_is_pending", return_value=True),
              mock.patch.object(CONTROL, "_singleton_start_blockers") as blockers):
            with self.assertRaisesRegex(CONTROL.Refused, "pending managed-component update"):
                CONTROL._admit_profile_start(object(), {"name": "dev"}, instance)
        blockers.assert_not_called()

    def test_synthetic_future_transition_uses_fixed_adapter_and_retry(self):
        with tempfile.TemporaryDirectory(prefix="managed-component-future-") as temporary:
            temporary_path = pathlib.Path(temporary)
            component, artifacts = synthetic_contract(temporary_path)
            plan = CONTROL._managed_component_transition(
                {"name": "@opencode/cli", "version": "2.8.0"}, component)
            self.assertEqual(plan["source_version"], "2.8.0")
            self.assertEqual(plan["target_version"], "2.9.0")
            self.assertEqual(plan["adapter"], "opencode-npm-linux-x64-v1")
            with self.assertRaisesRegex(CONTROL.Refused, "recognized source contract"):
                CONTROL._managed_component_transition(
                    {"name": "@opencode/cli", "version": "2.7.9"}, component)

            extraction = temporary_path / "extracted"
            extraction.mkdir()
            members = CONTROL._inspect_managed_component_artifacts(
                artifacts, component, extraction, expected_uid=os.getuid())
            guest_root = temporary_path / "guest"
            guest_root.mkdir()
            guest = FakeGuestFS(guest_root)
            guest.fail_rename_number = 2
            with self.assertRaisesRegex(CONTROL.Refused, "metadata replacement failed"):
                CONTROL._materialize_opencode_component(
                    guest, component, members, source_version="2.8.0")

            # The fixed pending gate prevents launching this intermediate tree;
            # retry consumes the exact same target contract and repairs only its
            # fixed package files without running the upstream lifecycle script.
            CONTROL._materialize_opencode_component(
                guest, component, members, source_version="2.8.0")
            cli = guest_root / "usr/local/lib/node_modules/@opencode/cli"
            self.assertEqual(json.loads((cli / "package.json").read_text())["version"], "2.9.0")
            self.assertIn("never run", (cli / "postinstall.mjs").read_text())
            self.assertEqual(os.stat(cli / "bin/opencode.exe").st_ino,
                             os.stat(guest_root / "usr/local/lib/node_modules/@opencode/"
                                     "cli-linux-x64-baseline/bin/opencode").st_ino)
            self.assertTrue((guest_root / "usr/local/bin/opencode").is_symlink())

    def test_synthetic_artifact_digest_or_member_drift_refuses(self):
        with tempfile.TemporaryDirectory(prefix="managed-component-corrupt-") as temporary:
            directory = pathlib.Path(temporary)
            component, artifacts = synthetic_contract(directory)
            paths = list(artifacts)
            paths[1].write_bytes(paths[1].read_bytes() + b"x")
            with self.assertRaisesRegex(CONTROL.Refused, "metadata or length"):
                CONTROL._inspect_managed_component_artifacts(
                    paths, component, directory, expected_uid=os.getuid())


if __name__ == "__main__":
    unittest.main()

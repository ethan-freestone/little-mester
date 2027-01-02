#!/usr/bin/env python3
"""Closed v2 mapping and protected instance descriptor regressions."""

from __future__ import annotations

import copy
import importlib.util
import json
import pathlib
import stat
import sys
import tempfile
from types import SimpleNamespace
from unittest import mock
import unittest
import uuid

try:
    import jsonschema
except ImportError:
    jsonschema = None

ROOT = pathlib.Path(__file__).resolve().parents[1]
CORE_SPEC = importlib.util.spec_from_file_location(
    "profile_control_core", ROOT / "lib/vm/profile-control-core.py")
core = importlib.util.module_from_spec(CORE_SPEC)
assert CORE_SPEC.loader is not None
sys.modules[CORE_SPEC.name] = core
CORE_SPEC.loader.exec_module(core)
INSTANCE_SPEC = importlib.util.spec_from_file_location(
    "profile_core_vm_instance", ROOT / "lib/vm/vm-instance.py")
instance_policy = importlib.util.module_from_spec(INSTANCE_SPEC)
assert INSTANCE_SPEC.loader is not None
sys.modules[INSTANCE_SPEC.name] = instance_policy
INSTANCE_SPEC.loader.exec_module(instance_policy)


def ready_mapping() -> dict:
    instance = instance_policy.Instance.profile(
        name="dev", owner_uid=1000, runtime_sha="a" * 40,
        vm_uid=400, vm_gid=401, proxy_uid=402, proxy_gid=403,
        base_source_sha256=core.APPROVED_BASE_IMAGE_SHA256,
        base_manifest_sha256=core.APPROVED_BASE_IMAGES[
            core.APPROVED_BASE_IMAGE_SHA256]["manifest_sha256"], ssh_port=22223)
    digest_identity = {"sha256": "c" * 64}
    return {
        "schema_version": 2, "name": "dev", "owner_uid": 1000,
        "state": "ready", "transaction": None,
        "runtime": {"sha": "a" * 40, "manifest_sha256": "d" * 64,
                    "helper_api": core.HELPER_API_VERSION,
                    "runtime_api": core.RUNTIME_API_VERSION},
        "base": {"source_sha256": core.APPROVED_BASE_IMAGE_SHA256,
                 "manifest_sha256": core.APPROVED_BASE_IMAGES[
                     core.APPROVED_BASE_IMAGE_SHA256]["manifest_sha256"]},
        "resources": {"cpus": 2, "memory_mib": 4096, "ssh_port": 22223},
        "accounts": {
            "vm": {"name": instance.vm_user, "uid": 400, "gid": 401},
            "proxy": {"name": instance.proxy_user, "uid": 402, "gid": 403},
            "workspace": {"name": instance.workspace_user, "uid": 3, "gid": 3},
        },
        "units": {"vm": instance.vm_unit, "proxy": instance.proxy_unit,
                  "workspace": instance.workspace_unit, "metrics": instance.metrics_unit},
        "workspace": None,
        "provisioning": {
            "generation": str(uuid.uuid4()),
            "artifacts": {
                "disk": {"virtual_size": 64 * 1024**3, "allocated_bytes": 200704},
                "seed": dict(digest_identity),
                "host_private": {},
                "host_public": dict(digest_identity),
                "client_private": {},
                "client_public": dict(digest_identity),
                "known_hosts": dict(digest_identity),
            },
        },
    }


class ProfileMappingTests(unittest.TestCase):
    def test_workspace_account_is_optional_only_for_legacy_mappings(self):
        mapping = ready_mapping()
        instance = core.instance_from_mapping(mapping)
        self.assertEqual(instance.workspace_uid, 3)
        self.assertEqual(instance.workspace_gid, 3)
        self.assertEqual(instance.workspace_user, mapping["accounts"]["workspace"]["name"])
        for change in ({"uid": 400}, {"gid": 403}, {"uid": 1000},
                       {"uid": 0}, {"name": "lmw-foreign"}):
            candidate = copy.deepcopy(mapping)
            candidate["accounts"]["workspace"].update(change)
            with self.subTest(change=change), self.assertRaises(core.Refused):
                core.instance_from_mapping(candidate)
        del mapping["accounts"]["workspace"]
        unchanged = copy.deepcopy(mapping)
        legacy = core.instance_from_mapping(mapping)
        self.assertEqual(legacy.workspace_uid, None)
        self.assertEqual(legacy.workspace_gid, None)
        self.assertEqual(legacy.workspace_user, "lmw-" + legacy.vm_user.removeprefix("lmv-"))
        self.assertEqual(mapping, unchanged, "legacy metadata must not be migrated on read")

    def test_v2_mapping_loads_to_one_derived_instance_descriptor(self):
        mapping = ready_mapping()
        instance = core.instance_from_mapping(mapping, expected_name="dev",
                                              expected_owner_uid=1000, require_ready=True)
        self.assertEqual(instance.kind, "profile")
        self.assertEqual(instance.runtime_sha, "a" * 40)
        self.assertEqual(instance.vm_user, mapping["accounts"]["vm"]["name"])
        self.assertEqual(instance.vm_unit, mapping["units"]["vm"])
        self.assertEqual(instance.disk, pathlib.Path("/var/lib/little-mester-vm/profiles/dev/vm/disk.qcow2"))
        self.assertEqual(instance.base_path,
                         pathlib.Path("/var/lib/little-mester-vm/bases")
                         / core.APPROVED_BASE_IMAGE_SHA256 / "base.qcow2")
        self.assertEqual((instance.ssh_port, instance.proxy_port, instance.metrics_port),
                         (22223, 22224, 22225))

    def test_guest_local_workspace_is_explicit_and_null_remains_unassigned(self):
        mapping = ready_mapping()
        self.assertIsNone(mapping["workspace"])
        unassigned = core.instance_from_mapping(mapping)
        self.assertEqual(unassigned.workspace_mode, "host-assigned")
        self.assertIsNone(unassigned.workspace_path)

        local = copy.deepcopy(mapping)
        local["workspace"] = {"kind": "guest-local"}
        instance = core.instance_from_mapping(local)
        self.assertEqual(instance.workspace_mode, "guest-local")
        self.assertIsNone(instance.workspace_path)
        self.assertEqual(core.validate_mapping(local)["workspace"], {"kind": "guest-local"})

        for value in ({"kind": "host-assigned"}, {"kind": "guest-local", "path": "/tmp"},
                      {"kind": "guest-local", "extra": True}):
            malformed = copy.deepcopy(mapping)
            malformed["workspace"] = value
            with self.subTest(value=value), self.assertRaises(core.Refused):
                core.instance_from_mapping(malformed)

    def test_protected_mapping_schema_is_generated_from_the_authoritative_parser(self):
        schema_path = ROOT / "docs/vm-profile-mapping-v2.schema.json"
        self.assertTrue(schema_path.is_file())
        self.assertEqual(json.loads(schema_path.read_text()), core.mapping_schema())
        self.assertEqual(core.validate_mapping(ready_mapping())["state"], "ready")

    def test_new_artifact_records_use_content_and_geometry_pins_and_read_legacy_records(self):
        current = ready_mapping()
        artifacts = current["provisioning"]["artifacts"]
        self.assertEqual(set(artifacts["disk"]), {"virtual_size", "allocated_bytes"})
        self.assertEqual(set(artifacts["seed"]), {"sha256"})
        self.assertEqual(artifacts["host_private"], {})
        self.assertEqual(set(artifacts["host_public"]), {"sha256"})
        self.assertEqual(artifacts["client_private"], {})
        self.assertEqual(set(artifacts["client_public"]), {"sha256"})
        self.assertEqual(set(artifacts["known_hosts"]), {"sha256"})
        self.assertEqual(core.validate_mapping(current), current)

        legacy = copy.deepcopy(current)
        legacy_artifacts = legacy["provisioning"]["artifacts"]
        legacy_artifacts["disk"].update(device=1, inode=201)
        for index, key in enumerate(("seed", "host_public", "client_public", "known_hosts"), 1):
            legacy_artifacts[key].update(device=1, inode=201 + index)
        legacy_artifacts["host_private"].update(device=1, inode=210)
        legacy_artifacts["client_private"].update(device=1, inode=211)
        unchanged = copy.deepcopy(legacy)
        self.assertEqual(core.validate_mapping(legacy), legacy)
        self.assertEqual(legacy, unchanged, "legacy pin shapes remain readable without migration")

    def test_schema_validation_instance_and_publication_need_no_singleton_provisioner(self):
        mapping = ready_mapping()
        with tempfile.TemporaryDirectory(prefix="profile-core-no-provisioner-") as temporary:
            root = pathlib.Path(temporary)
            mapping_root = root / "profiles"
            profile_dir = mapping_root / mapping["name"]
            profile_dir.mkdir(parents=True)
            path = profile_dir / "profile.json"
            real_fstat = core.os.fstat

            def root_mapping_stat(fd):
                info = real_fstat(fd)
                return SimpleNamespace(
                    st_mode=stat.S_IFREG | 0o600, st_uid=0, st_gid=0, st_nlink=1,
                    st_size=info.st_size, st_dev=info.st_dev, st_ino=info.st_ino)

            with (mock.patch.object(core, "FIXED_LIB", root / "no-singleton-lib"),
                  mock.patch.object(core, "MAPPING_PATH_ROOT", mapping_root),
                  mock.patch.object(core, "_check_protected_directory"),
                  mock.patch.object(core.os, "geteuid", return_value=0),
                  mock.patch.object(core.os, "fchown"),
                  mock.patch.object(core.os, "fstat", side_effect=root_mapping_stat),
                  mock.patch.object(core.grp, "getgrnam",
                                    return_value=SimpleNamespace(gr_gid=987))):
                self.assertIn("base", core.mapping_schema()["properties"])
                self.assertEqual(core.validate_mapping(mapping)["state"], "ready")
                self.assertEqual(core.instance_from_mapping(mapping).runtime_sha, "a" * 40)
                core.atomic_write_mapping(path, mapping)
                loaded, instance = core.load_mapping("dev", expected_owner_uid=1000,
                                                     require_ready=True)
            self.assertEqual(loaded, mapping)
            self.assertEqual(instance.runtime_sha, "a" * 40)
            self.assertFalse((root / "no-singleton-lib" / "parent-provision.py").exists())

    def test_rejects_v1_unknown_fields_and_wrong_owner_before_instance_creation(self):
        mapping = ready_mapping()
        for change in (
                {"schema_version": 1}, {"unknown": "field"}, {"owner_uid": 1001},
                {"name": "other"}, {"runtime": {**mapping["runtime"], "sha": "a" * 39}}):
            candidate = copy.deepcopy(mapping)
            candidate.update(change)
            with self.subTest(change=change), self.assertRaises(core.Refused):
                core.instance_from_mapping(candidate, expected_name="dev",
                                           expected_owner_uid=1000)

    def test_rejects_unapproved_base_port_identity_and_resource_changes(self):
        mutations = (
            lambda m: m["base"].update(source_sha256="e" * 64),
            lambda m: m["base"].update(manifest_sha256="e" * 64),
            lambda m: m["resources"].update(ssh_port=22224),
            lambda m: m["resources"].update(memory_mib=True),
            lambda m: m["accounts"]["vm"].update(name="arbitrary"),
            lambda m: m["accounts"]["proxy"].update(uid=m["accounts"]["vm"]["uid"]),
            lambda m: m["units"].update(metrics=m["units"]["vm"]),
            lambda m: m["provisioning"]["artifacts"]["disk"].update(backing_path="/tmp/x"),
        )
        for mutate in mutations:
            candidate = ready_mapping()
            mutate(candidate)
            with self.subTest(candidate=candidate), self.assertRaises(core.Refused):
                core.instance_from_mapping(candidate)

    def test_legacy_noble_base_remains_readable_without_migration(self):
        mapping = ready_mapping()
        legacy_sha, legacy = next(iter(core.LEGACY_BASE_IMAGES.items()))
        mapping["base"] = {
            "source_sha256": legacy_sha,
            "manifest_sha256": legacy["manifest_sha256"],
        }
        unchanged = copy.deepcopy(mapping)
        self.assertEqual(core.validate_mapping(mapping), mapping)
        instance = core.instance_from_mapping(mapping)
        self.assertEqual(instance.base_path,
                         pathlib.Path("/var/lib/little-mester-vm/bases")
                         / legacy_sha / "base.qcow2")
        self.assertEqual(mapping, unchanged, "legacy metadata must not be migrated on read")
        pairs = core.mapping_schema()["properties"]["base"]["oneOf"]
        self.assertEqual(
            {(pair["properties"]["source_sha256"]["const"],
              pair["properties"]["manifest_sha256"]["const"]) for pair in pairs},
            {(source_sha, base["manifest_sha256"])
             for source_sha, base in core.APPROVED_BASE_IMAGES.items()})

    def test_state_transaction_and_provisioning_evidence_must_cohere(self):
        cases = []
        candidate = ready_mapping()
        candidate["provisioning"] = None
        cases.append(candidate)
        candidate = ready_mapping()
        candidate["state"] = "unprovisioned"
        cases.append(candidate)
        candidate = ready_mapping()
        candidate["state"] = "installing"
        cases.append(candidate)
        candidate = ready_mapping()
        candidate["state"] = "installing"
        candidate["transaction"] = {
            "schema_version": 2, "operation": "install", "transaction_id": str(uuid.uuid4()),
            "phase": "prepared", "mode": "fresh", "generation": "0" * 36 + "4a00",
            "unexpected": "key",
        }
        cases.append(candidate)
        candidate = ready_mapping()
        candidate["state"] = "resetting"
        candidate["transaction"] = {
            "schema_version": 2, "operation": "reset", "transaction_id": str(uuid.uuid4()),
            "phase": "prepared", "mode": "fresh", "generation": "0" * 36 + "4a00",
        }
        cases.append(candidate)
        for candidate in cases:
            with self.subTest(state=candidate["state"]), self.assertRaises(core.Refused):
                core.validate_mapping(candidate)

    def test_duplicate_json_keys_refuse(self):
        with self.assertRaisesRegex(core.Refused, "duplicate"):
            json.loads('{"schema_version":2,"schema_version":2}',
                       object_pairs_hook=core._reject_duplicate_pairs)

    def test_malformed_unhashable_transaction_operation_refuses_cleanly(self):
        mapping = ready_mapping()
        mapping["state"] = "installing"
        mapping["provisioning"] = None
        mapping["transaction"] = {"operation": [], "schema_version": 2}
        with self.assertRaises(core.Refused):
            core.validate_mapping(mapping)

    def test_unprovisioned_mapping_is_valid_but_not_startable(self):
        mapping = ready_mapping()
        mapping.update(state="unprovisioned", provisioning=None)
        self.assertEqual(core.validate_mapping(mapping)["state"], "unprovisioned")
        with self.assertRaisesRegex(core.Refused, "not ready"):
            core.instance_from_mapping(mapping, require_ready=True)

    def test_reset_journal_keeps_the_provisioning_generation_until_commit(self):
        mapping = ready_mapping()
        mapping["state"] = "resetting"
        mapping["transaction"] = {
            "schema_version": 2, "operation": "reset",
            "transaction_id": str(uuid.uuid4()), "phase": "moving-seed",
            "generation": mapping["provisioning"]["generation"],
        }
        self.assertEqual(core.validate_mapping(mapping)["state"], "resetting")
        invalid = copy.deepcopy(mapping)
        invalid["transaction"]["generation"] = str(uuid.uuid4())
        with self.assertRaisesRegex(core.Refused, "generation"):
            core.validate_mapping(invalid)

    def test_reprovision_journal_publishes_only_its_matching_staged_generation(self):
        mapping = ready_mapping()
        generation = str(uuid.uuid4())
        mapping.update(
            state="installing",
            transaction={
                "schema_version": 2, "operation": "install",
                "transaction_id": str(uuid.uuid4()), "phase": "staged",
                "mode": "reprovision", "generation": generation,
            },
            provisioning={"generation": generation,
                          "artifacts": mapping["provisioning"]["artifacts"]},
        )
        self.assertEqual(core.validate_mapping(mapping)["state"], "installing")
        invalid = copy.deepcopy(mapping)
        invalid["transaction"]["generation"] = str(uuid.uuid4())
        with self.assertRaisesRegex(core.Refused, "generation"):
            core.validate_mapping(invalid)
        fresh = copy.deepcopy(mapping)
        fresh["transaction"]["mode"] = "fresh"
        with self.assertRaisesRegex(core.Refused, "fresh installing"):
            core.validate_mapping(fresh)

    def test_remove_journal_retains_or_clears_only_the_matching_generation(self):
        mapping = ready_mapping()
        mapping["state"] = "removing"
        mapping["transaction"] = {
            "schema_version": 2, "operation": "remove",
            "transaction_id": str(uuid.uuid4()), "phase": "unit-removing-vm",
            "generation": mapping["provisioning"]["generation"],
            "source_state": "ready",
            "unit_files": {
                **{role: {"device": 1, "inode": 300 + index, "sha256": "e" * 64}
                   for index, role in enumerate(("vm", "proxy", "workspace", "metrics"))},
                "workspace_dropin": None,
            },
        }
        self.assertEqual(core.validate_mapping(mapping)["state"], "removing")
        invalid = copy.deepcopy(mapping)
        invalid["transaction"]["generation"] = None
        with self.assertRaisesRegex(core.Refused, "remove transaction"):
            core.validate_mapping(invalid)
        invalid = copy.deepcopy(mapping)
        invalid["transaction"]["unit_files"]["vm"]["inode"] = 0
        with self.assertRaisesRegex(core.Refused, "remove vm file evidence"):
            core.validate_mapping(invalid)
        invalid = copy.deepcopy(mapping)
        invalid["transaction"]["unit_files"]["vm"] = {"sha256": "e" * 64}
        with self.assertRaisesRegex(core.Refused, "unsupported field set"):
            core.validate_mapping(invalid)
        unprovisioned = copy.deepcopy(mapping)
        unprovisioned["provisioning"] = None
        unprovisioned["transaction"]["generation"] = None
        unprovisioned["transaction"]["source_state"] = "unprovisioned"
        self.assertEqual(core.validate_mapping(unprovisioned)["state"], "removing")

    def test_guest_local_remove_journals_do_not_claim_a_host_dropin(self):
        mapping = ready_mapping()
        mapping["workspace"] = {"kind": "guest-local"}
        mapping["state"] = "removing"
        mapping["transaction"] = {
            "schema_version": 2, "operation": "remove",
            "transaction_id": str(uuid.uuid4()), "phase": "unit-removing-vm",
            "generation": mapping["provisioning"]["generation"],
            "source_state": "ready",
            "unit_files": {
                **{role: {"device": 1, "inode": 400 + index, "sha256": "f" * 64}
                   for index, role in enumerate(("vm", "proxy", "workspace", "metrics"))},
                "workspace_dropin": None,
            },
        }
        self.assertEqual(core.validate_mapping(mapping)["state"], "removing")

        empty_install = copy.deepcopy(mapping)
        empty_install["provisioning"] = None
        empty_install["transaction"].update(
            phase="remove-preflight", generation=None, source_state="empty-install",
            unit_files={
                "vm": None, "proxy": None, "workspace": None, "metrics": None,
                "workspace_dropin": None,
            })
        self.assertEqual(core.validate_mapping(empty_install)["state"], "removing")

        assigned_without_dropin = copy.deepcopy(mapping)
        assigned_without_dropin["workspace"] = {
            "path": "/home/owner/work", "device": 1, "inode": 2, "mount_id": 3}
        with self.assertRaisesRegex(core.Refused, "drop-in identity"):
            core.validate_mapping(assigned_without_dropin)

    def test_workspace_must_be_a_canonical_absolute_path(self):
        for path in ("//tmp/work", "/tmp/../etc", "/tmp/./work", "/tmp/work/"):
            mapping = ready_mapping()
            mapping["workspace"] = {"path": path, "device": 1, "inode": 2, "mount_id": 3}
            with self.subTest(path=path), self.assertRaises(core.Refused):
                core.validate_mapping(mapping)

    def test_workspace_accepts_legacy_evidence_only_for_explicit_revalidation(self):
        mapping = ready_mapping()
        mapping["workspace"] = {
            "path": "/home/owner/work", "device": 54,
            "inode": 23823360, "mount_id": 210,
        }
        validated = core.validate_mapping(mapping)
        instance = core.instance_from_mapping(validated)
        self.assertEqual(instance.workspace_path, pathlib.Path("/home/owner/work"))
        self.assertEqual((instance.workspace_device, instance.workspace_inode,
                          instance.workspace_mount_id), (54, 23823360, 210))

    def test_workspace_native_identity_is_closed_and_contains_no_live_mount_ids(self):
        mapping = ready_mapping()
        mapping["workspace"] = {
            "path": "/home/owner/work",
            "identity": {
                "filesystem_uuid": "11" * 16,
                "subvolume_uuid": "22" * 16,
                "handle_type": 1,
                "handle": "01020304",
            },
        }
        instance = core.instance_from_mapping(mapping)
        self.assertEqual(instance.workspace_path, pathlib.Path("/home/owner/work"))
        self.assertIsNone(instance.workspace_device)
        self.assertIsNone(instance.workspace_inode)
        self.assertIsNone(instance.workspace_mount_id)

        for change in (
                {"device": 54},
                {"mount_id": 210},
                {"identity": {**mapping["workspace"]["identity"], "extra": True}},
                {"identity": {**mapping["workspace"]["identity"], "handle": "zz"}},
                {"identity": {**mapping["workspace"]["identity"],
                               "subvolume_uuid": "00" * 16}},
        ):
            invalid = copy.deepcopy(mapping)
            invalid["workspace"].update(change)
            with self.subTest(change=change), self.assertRaises(core.Refused):
                core.validate_mapping(invalid)

    def test_native_workspace_schema_and_parser_reject_same_malformed_vectors(self):
        if jsonschema is None:
            self.skipTest("optional jsonschema package is unavailable")
        validator = jsonschema.Draft202012Validator(core.mapping_schema())

        for changes, schema_accepts in (
                ({}, True),
                ({"filesystem_uuid": "00" * 16}, False),
                ({"subvolume_uuid": "00" * 16}, False),
                ({"filesystem_uuid": "11" * 16 + "\n"}, False),
                ({"subvolume_uuid": "22" * 16 + "\n"}, False),
                ({"handle": "01020304\n"}, False)):
            mapping = ready_mapping()
            identity = {
                "filesystem_uuid": "11" * 16,
                "subvolume_uuid": "22" * 16,
                "handle_type": 1,
                "handle": "01020304",
            }
            identity.update(changes)
            mapping["workspace"] = {
                "path": "/home/owner/work",
                "identity": identity,
            }
            self.assertEqual(validator.is_valid(mapping), schema_accepts)
            if schema_accepts:
                core.validate_mapping(mapping)
            else:
                with self.assertRaises(core.Refused):
                    core.validate_mapping(mapping)


if __name__ == "__main__":
    unittest.main()

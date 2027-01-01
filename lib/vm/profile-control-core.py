#!/usr/bin/env python3
"""Closed v2 profile mapping schema, parser, and protected instance loader."""

from __future__ import annotations

import fcntl
import grp
import importlib.util
import json
import os
import pathlib
import re
import stat
import struct
import sys
import uuid
from types import ModuleType

MAPPING_SCHEMA_VERSION = 2
RUNTIME_API_VERSION = 4
SUPPORTED_RUNTIME_API_VERSIONS = frozenset({2, 3, RUNTIME_API_VERSION})
HELPER_API_VERSION = 3
MAPPING_PATH_ROOT = pathlib.Path("/etc/little-mester-vm/profiles")
FIXED_LIB = pathlib.Path("/usr/lib/little-mester-vm")
APPROVED_BASE_IMAGE_URL = (
    "https://cloud-images.ubuntu.com/releases/resolute/release-20261129/"
    "ubuntu-26.04-server-cloudimg-amd64.img")
APPROVED_BASE_IMAGE_SHA256 = (
    "28e6cfe70a195c262710462f8047639f7948b48adcb4a3f1417fe1a53850ab6d")
APPROVED_BASE_VIRTUAL_SIZE = 3_758_096_384
APPROVED_BASE_FORMAT = "qcow2"
# Keep the prior immutable base readable for already-installed profiles. New
# installs use Resolute; no existing overlay or pinned runtime is migrated.
LEGACY_BASE_IMAGES = {
    "04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94": {
        "url": "https://cloud-images.ubuntu.com/releases/noble/release-20261017/"
        "ubuntu-24.04-server-cloudimg-amd64.img",
        "virtual_size": 3_758_096_384,
        "format": "qcow2",
        "manifest_sha256": "670b4e0e97ac81c4f7b684819cd7fece4d4bb20cc5bfc7dd983b4e21df6ca0bc",
    },
}
APPROVED_BASE_IMAGES = {
    **LEGACY_BASE_IMAGES,
    APPROVED_BASE_IMAGE_SHA256: {
        "url": APPROVED_BASE_IMAGE_URL,
        "virtual_size": APPROVED_BASE_VIRTUAL_SIZE,
        "format": APPROVED_BASE_FORMAT,
        "manifest_sha256": "67bb4b2bf4653317bb193e0996c19c6e36b84bda7a4b385a82697fe07884bad0",
    },
}
PROFILE_OVERLAY_SIZE = 64 * 1024**3
PROFILE_QCOW_MAGIC = 0x514649FB
PROFILE_QCOW_BACKING_FORMAT = 0xE2792ACA
PROFILE_QCOW_FEATURE_TABLE = 0x6803F857
PROFILE_QCOW_CLUSTER_SIZE = 65536
PROFILE_QCOW_HEADER_LENGTH = 112
PROFILE_QCOW_FEATURES = (
    (0, 0, "dirty bit"),
    (0, 1, "corrupt bit"),
    (0, 2, "external data file"),
    (0, 3, "compression type"),
    (0, 4, "extended L2 entries"),
    (1, 0, "lazy refcounts"),
    (2, 0, "bitmaps"),
    (2, 1, "raw external data"),
)
MAX_MAPPING_BYTES = 64 * 1024
SHA40 = r"^[0-9a-f]{40}$"
SHA256 = r"^[0-9a-f]{64}$"
UUID = r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
PROFILE_NAME = r"^[a-z][a-z0-9-]{0,31}$"


class Refused(RuntimeError):
    """A profile mapping or protected profile object failed closed validation."""


def _object(properties: dict, required: tuple[str, ...]) -> dict:
    return {
        "type": "object", "additionalProperties": False,
        "properties": properties, "required": list(required),
    }


def mapping_schema() -> dict:
    """Return the machine-readable closed mapping schema used by the parser."""
    # v2 profile mappings predate reboot-safe artifact pins and contain durable
    # st_dev/st_ino snapshots. Keep those shapes readable, but new records use
    # only content/geometry pins; filesystem device numbers are not persistent
    # identities across host boots.
    legacy_artifact_identity = _object({
        "device": {"type": "integer", "minimum": 1},
        "inode": {"type": "integer", "minimum": 1},
    }, ("device", "inode"))
    artifact_identity = {"oneOf": [legacy_artifact_identity, _object({}, ())]}
    legacy_hashed_artifact = _object({
        "device": {"type": "integer", "minimum": 1},
        "inode": {"type": "integer", "minimum": 1},
        "sha256": {"type": "string", "pattern": SHA256},
    }, ("device", "inode", "sha256"))
    hashed_artifact = {"oneOf": [
        legacy_hashed_artifact,
        _object({"sha256": {"type": "string", "pattern": SHA256}}, ("sha256",)),
    ]}
    removal_file_identity = legacy_hashed_artifact
    provision = _object({
        "generation": {"type": "string", "pattern": UUID},
        "artifacts": _object({
            "disk": {"oneOf": [
                _object({
                    "device": {"type": "integer", "minimum": 1},
                    "inode": {"type": "integer", "minimum": 1},
                    "virtual_size": {"const": 68719476736},
                    "allocated_bytes": {"type": "integer", "minimum": 1,
                                        "maximum": 68719476735},
                }, ("device", "inode", "virtual_size", "allocated_bytes")),
                _object({
                    "virtual_size": {"const": 68719476736},
                    "allocated_bytes": {"type": "integer", "minimum": 1,
                                        "maximum": 68719476735},
                }, ("virtual_size", "allocated_bytes")),
            ]},
            "seed": hashed_artifact,
            "host_private": artifact_identity,
            "host_public": hashed_artifact,
            "client_private": artifact_identity,
            "client_public": hashed_artifact,
            "known_hosts": hashed_artifact,
        }, ("disk", "seed", "host_private", "host_public", "client_private",
            "client_public", "known_hosts")),
    }, ("generation", "artifacts"))
    approved_bases = _object({
        "source_sha256": {"enum": sorted(APPROVED_BASE_IMAGES)},
        "manifest_sha256": {
            "enum": sorted({base["manifest_sha256"]
                            for base in APPROVED_BASE_IMAGES.values()}),
        },
    }, ("source_sha256", "manifest_sha256"))
    approved_bases["oneOf"] = [
        {"properties": {
            "source_sha256": {"const": source_sha256},
            "manifest_sha256": {"const": base["manifest_sha256"]},
        }}
        for source_sha256, base in sorted(APPROVED_BASE_IMAGES.items())
    ]
    transaction_common = {
        "schema_version": {"const": 2},
        "transaction_id": {"type": "string", "pattern": UUID},
        "phase": {"type": "string", "minLength": 1, "maxLength": 48,
                   "pattern": r"^[a-z][a-z0-9-]*$"},
    }
    transaction = {"oneOf": [
        _object({**transaction_common,
                 "operation": {"const": "install"},
                 "mode": {"enum": ["fresh", "reprovision"]},
                 "generation": {"type": "string", "pattern": UUID}},
                ("schema_version", "operation", "transaction_id", "phase", "mode", "generation")),
        _object({**transaction_common,
                 "operation": {"const": "reset"},
                 "generation": {"type": "string", "pattern": UUID}},
                ("schema_version", "operation", "transaction_id", "phase", "generation")),
        _object({**transaction_common,
                 "operation": {"const": "remove"},
                 "cleanup_disk_identity": _object({
                     "device": {"type": "integer", "minimum": 0},
                     "inode": {"type": "integer", "minimum": 1},
                 }, ("device", "inode")),
                 "generation": {"type": ["string", "null"], "pattern": UUID},
                 "source_state": {"enum": ["ready", "unprovisioned", "empty-install"]},
                 "unit_files": _object({
                     **{role: {"oneOf": [removal_file_identity, {"type": "null"}]}
                        for role in ("vm", "proxy", "workspace", "metrics")},
                     "workspace_dropin": {"oneOf": [removal_file_identity, {"type": "null"}]},
                 }, ("vm", "proxy", "workspace", "metrics", "workspace_dropin"))},
                ("schema_version", "operation", "transaction_id", "phase", "generation",
                 "source_state", "unit_files")),
    ]}
    identity = _object({
        "name": {"type": "string", "pattern": r"^[a-z][a-z0-9-]{0,31}$"},
        "uid": {"type": "integer", "minimum": 1, "maximum": 999},
        "gid": {"type": "integer", "minimum": 1, "maximum": 999},
    }, ("name", "uid", "gid"))
    workspace_path = {"type": "string", "minLength": 1, "maxLength": 4096,
                      "pattern": r"^/[^\x00\r\n]*$"}
    native_workspace_identity = _object({
        "filesystem_uuid": {
            "type": "string", "pattern": r"^(?!0+$)(?:[0-9a-f]{2}){8,16}(?![\s\S])",
        },
        "subvolume_uuid": {
            "oneOf": [{"type": "null"},
                      {"type": "string", "pattern": r"^(?!0+$)[0-9a-f]{32}(?![\s\S])"}],
        },
        "handle_type": {"type": "integer", "minimum": 1, "maximum": 2147483647},
        "handle": {"type": "string", "pattern": r"^(?:[0-9a-f]{2}){1,128}(?![\s\S])"},
    }, ("filesystem_uuid", "subvolume_uuid", "handle_type", "handle"))
    workspace = {
        "oneOf": [
            {"type": "null"},
            # Guest-local workspace mode is explicitly tagged. Null continues
            # to mean that a host workspace has not yet been assigned.
            _object({"kind": {"const": "guest-local"}}, ("kind",)),
            # Schema-2 records created by earlier helpers are readable only so
            # an owner can explicitly revalidate them through `up --dir --reassign`.
            _object({
                "path": workspace_path,
                "device": {"type": "integer", "minimum": 1},
                "inode": {"type": "integer", "minimum": 1},
                "mount_id": {"type": "integer", "minimum": 1},
            }, ("path", "device", "inode", "mount_id")),
            _object({
                "path": workspace_path,
                "identity": native_workspace_identity,
            }, ("path", "identity")),
        ],
    }
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://little-mester.invalid/vm/profile-mapping-v2.schema.json",
        "title": "Little Mester protected VM profile mapping v2",
        "type": "object", "additionalProperties": False,
        "required": ["schema_version", "name", "owner_uid", "state", "transaction",
                     "runtime", "base", "resources", "accounts", "units", "workspace",
                     "provisioning"],
        "properties": {
            "schema_version": {"const": MAPPING_SCHEMA_VERSION},
            "name": {"type": "string", "pattern": PROFILE_NAME},
            "owner_uid": {"type": "integer", "minimum": 1, "maximum": 4294967294},
            "state": {"enum": ["installing", "ready", "unprovisioned", "resetting", "removing"]},
            "transaction": {"oneOf": [{"type": "null"}, transaction]},
            "runtime": _object({
                "sha": {"type": "string", "pattern": SHA40},
                "manifest_sha256": {"type": "string", "pattern": SHA256},
                "helper_api": {"const": HELPER_API_VERSION},
                "runtime_api": {"enum": sorted(SUPPORTED_RUNTIME_API_VERSIONS)},
            }, ("sha", "manifest_sha256", "helper_api", "runtime_api")),
            "base": approved_bases,
            "resources": _object({
                "cpus": {"type": "integer", "minimum": 1, "maximum": 16},
                "memory_mib": {"type": "integer", "minimum": 256, "maximum": 65536},
                "ssh_port": {"type": "integer", "minimum": 22223, "maximum": 23220},
            }, ("cpus", "memory_mib", "ssh_port")),
            "accounts": _object({"vm": identity, "proxy": identity, "workspace": identity},
                                ("vm", "proxy")),
            "units": _object({
                "vm": {"type": "string", "pattern": r"^[A-Za-z0-9_.@:-]+\.service$"},
                "proxy": {"type": "string", "pattern": r"^[A-Za-z0-9_.@:-]+\.service$"},
                "workspace": {"type": "string", "pattern": r"^[A-Za-z0-9_.@:-]+\.service$"},
                "metrics": {"type": "string", "pattern": r"^[A-Za-z0-9_.@:-]+\.service$"},
            }, ("vm", "proxy", "workspace", "metrics")),
            "workspace": workspace,
            "provisioning": {"oneOf": [{"type": "null"}, provision]},
        },
    }


def _reject_duplicate_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise Refused("profile mapping contains a duplicate JSON key")
        result[key] = value
    return result


def _exact_object(value: object, keys: set[str], label: str) -> dict:
    if not isinstance(value, dict) or set(value) != keys:
        raise Refused(f"profile mapping {label} has an unknown or missing field")
    return value


def _integer(value: object, low: int, high: int, label: str) -> int:
    if type(value) is not int or not low <= value <= high:
        raise Refused(f"profile mapping {label} is outside its validated range")
    return value


def _sha(value: object, length: int, label: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(rf"[0-9a-f]{{{length}}}", value):
        raise Refused(f"profile mapping {label} is malformed")
    return value


def _uuid(value: object, label: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(UUID, value):
        raise Refused(f"profile mapping {label} is malformed")
    try:
        if str(uuid.UUID(value)) != value:
            raise ValueError
    except (ValueError, TypeError, AttributeError) as error:
        raise Refused(f"profile mapping {label} is malformed") from error
    return value


def _approved_base_digest() -> str:
    """Return the signed common policy's immutable approved-base identity."""
    return APPROVED_BASE_IMAGE_SHA256


def _pread_exact(fd: int, size: int, offset: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < size:
        block = os.pread(fd, size - len(chunks), offset + len(chunks))
        if not block:
            raise Refused("profile overlay header is truncated")
        chunks.extend(block)
    return bytes(chunks)


def _profile_feature_table() -> bytes:
    table = bytearray()
    for feature_type, bit, name in PROFILE_QCOW_FEATURES:
        encoded = name.encode("ascii")
        if len(encoded) > 46:
            raise AssertionError("fixed qcow2 feature label exceeds its field")
        table.extend(bytes((feature_type, bit)))
        table.extend(encoded)
        table.extend(b"\0" * (46 - len(encoded)))
    return bytes(table)


def inspect_profile_overlay_fd(fd: int, *, expected_base: str,
                               expected_identity: tuple[int, int] | None = None,
                               expected_uid: int | None = None) -> dict[str, int | str]:
    """Inspect the approved profile qcow2 v3 overlay using only an open FD.

    This fixed-helper copy intentionally has no provisioning/runtime dependency:
    it never launches a tool or opens/resolves the backing path. Read-only
    callers may supply O_RDONLY; QEMU callers retain their O_RDWR descriptor.
    Callers retain their operation lock and perform the path/inode checks before
    opening it.
    """
    if type(fd) is not int or fd < 0:
        raise Refused("profile overlay descriptor is invalid")
    if (not isinstance(expected_base, str) or not expected_base.startswith("/")
            or os.path.realpath(expected_base) != expected_base
            or any(character in expected_base for character in ("\0", "\n", "\r"))):
        raise Refused("approved profile base path is not canonical")
    backing_bytes = expected_base.encode("utf-8", errors="strict")
    if not backing_bytes or len(backing_bytes) > 4096:
        raise Refused("approved profile base path exceeds its fixed bound")
    try:
        info = os.fstat(fd)
        descriptor_flags = fcntl.fcntl(fd, fcntl.F_GETFL)
        access_mode = descriptor_flags & os.O_ACCMODE
    except OSError as error:
        raise Refused("profile overlay descriptor is unavailable") from error
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != 0o600
            or access_mode not in (os.O_RDONLY, os.O_RDWR)
            or descriptor_flags & getattr(os, "O_PATH", 0)
            or (expected_uid is not None and info.st_uid != expected_uid)
            or (expected_identity is not None
                and (info.st_dev, info.st_ino) != expected_identity)
            or info.st_size < PROFILE_QCOW_CLUSTER_SIZE):
        raise Refused("profile overlay descriptor identity, owner, mode, or sparse allocation is invalid")

    header = _pread_exact(fd, PROFILE_QCOW_HEADER_LENGTH, 0)
    fields = struct.unpack(">IIQI I Q I I Q Q I I Q Q Q Q I I", header[:104])
    (magic, version, backing_offset, backing_length, cluster_bits, virtual_size,
     crypt_method, l1_size, l1_offset, refcount_table_offset,
     refcount_table_clusters, snapshots, snapshots_offset, incompatible,
     compatible, autoclear, refcount_order, header_length) = fields
    cluster_size = 1 << cluster_bits if cluster_bits < 32 else 0
    if (any(header[104:PROFILE_QCOW_HEADER_LENGTH])
            or magic != PROFILE_QCOW_MAGIC or version != 3
            or cluster_size != PROFILE_QCOW_CLUSTER_SIZE
            or virtual_size != PROFILE_OVERLAY_SIZE or crypt_method != 0
            or snapshots != 0 or snapshots_offset != 0
            or incompatible != 0 or compatible != 0 or autoclear != 0
            or refcount_order != 4 or header_length != PROFILE_QCOW_HEADER_LENGTH
            or l1_size <= 0 or l1_size > 1_048_576
            or l1_offset < cluster_size or l1_offset % cluster_size != 0
            or refcount_table_offset < cluster_size
            or refcount_table_offset % cluster_size != 0
            or refcount_table_clusters < 1 or refcount_table_clusters > 1024
            or l1_offset + l1_size * 8 > info.st_size
            or refcount_table_offset + refcount_table_clusters * cluster_size > info.st_size
            or not (l1_offset + l1_size * 8 <= refcount_table_offset
                    or l1_offset >= refcount_table_offset + refcount_table_clusters * cluster_size)
            or backing_length != len(backing_bytes)):
        raise Refused("profile overlay qcow2 header has unsupported geometry or features")

    expected_feature_table = _profile_feature_table()
    position = header_length
    saw_format = False
    saw_feature_table = False
    terminated = False
    while position + 8 <= backing_offset:
        extension_header = _pread_exact(fd, 8, position)
        extension_magic, extension_length = struct.unpack(">II", extension_header)
        position += 8
        if extension_magic == 0:
            if extension_length != 0:
                raise Refused("profile overlay has a malformed qcow2 extension terminator")
            terminated = True
            break
        if extension_length > PROFILE_QCOW_CLUSTER_SIZE or position + extension_length > backing_offset:
            raise Refused("profile overlay qcow2 extension exceeds its fixed bounds")
        payload = _pread_exact(fd, extension_length, position)
        padded_length = (extension_length + 7) & ~7
        padding = _pread_exact(fd, padded_length - extension_length, position + extension_length)
        if any(padding):
            raise Refused("profile overlay qcow2 extension has nonzero padding")
        position += padded_length
        if extension_magic == PROFILE_QCOW_BACKING_FORMAT:
            if saw_format or payload != b"qcow2":
                raise Refused("profile overlay backing-format extension is invalid")
            saw_format = True
        elif extension_magic == PROFILE_QCOW_FEATURE_TABLE:
            if saw_feature_table or payload != expected_feature_table:
                raise Refused("profile overlay feature table is unknown or unsupported")
            saw_feature_table = True
        else:
            raise Refused("profile overlay contains an unsupported qcow2 extension")
    if (not terminated or position != backing_offset or not saw_format or not saw_feature_table
            or backing_offset + backing_length > info.st_size):
        raise Refused("profile overlay qcow2 extension/backing layout is unsupported")
    recorded_base = _pread_exact(fd, backing_length, backing_offset)
    if recorded_base != backing_bytes:
        raise Refused("profile overlay backing reference does not match the approved base")

    return {
        "device": info.st_dev,
        "inode": info.st_ino,
        "virtual_size": virtual_size,
        "allocated_bytes": info.st_blocks * 512,
        "backing_file": expected_base,
    }


def _validate_artifact_identity(value: object, label: str, *, digest: bool) -> None:
    if type(value) is not dict:
        raise Refused(f"{label} must be an object")
    fields = set(value)
    legacy_keys = {"device", "inode", *(('sha256',) if digest else ())}
    current_keys = {"sha256"} if digest else set()
    if fields not in (legacy_keys, current_keys):
        raise Refused(f"{label} has an unsupported field set")
    record = value
    if fields == legacy_keys:
        _integer(record["device"], 1, 2**63 - 1, f"{label} device")
        _integer(record["inode"], 1, 2**63 - 1, f"{label} inode")
    if digest:
        _sha(record["sha256"], 64, f"{label} digest")


def validate_mapping(value: object, *, expected_name: str | None = None,
                     expected_owner_uid: int | None = None,
                     require_ready: bool = False) -> dict:
    """Validate closed v2 shape plus parser-only cross-field invariants."""
    record = _exact_object(value, {
        "schema_version", "name", "owner_uid", "state", "transaction", "runtime",
        "base", "resources", "accounts", "units", "workspace", "provisioning",
    }, "root")
    if type(record["schema_version"]) is not int or record["schema_version"] != MAPPING_SCHEMA_VERSION:
        raise Refused("profile mapping schema version is unsupported; no migration is attempted")
    name = record["name"]
    if not isinstance(name, str) or not re.fullmatch(PROFILE_NAME, name):
        raise Refused("profile mapping name is invalid")
    if expected_name is not None and name != expected_name:
        raise Refused("profile mapping name does not match its protected directory")
    owner_uid = _integer(record["owner_uid"], 1, 2**32 - 2, "owner UID")
    if expected_owner_uid is not None and owner_uid != expected_owner_uid:
        raise Refused("profile mapping belongs to a different enrolled owner")
    if record["state"] not in ("installing", "ready", "unprovisioned", "resetting", "removing"):
        raise Refused("profile mapping lifecycle state is unsupported")

    runtime = _exact_object(record["runtime"],
                            {"sha", "manifest_sha256", "helper_api", "runtime_api"}, "runtime")
    _sha(runtime["sha"], 40, "runtime SHA")
    _sha(runtime["manifest_sha256"], 64, "runtime manifest digest")
    if (type(runtime["helper_api"]) is not int or runtime["helper_api"] != HELPER_API_VERSION
            or type(runtime["runtime_api"]) is not int
            or runtime["runtime_api"] not in SUPPORTED_RUNTIME_API_VERSIONS):
        raise Refused("profile runtime/helper API is incompatible")

    base = _exact_object(record["base"], {"source_sha256", "manifest_sha256"}, "base")
    _sha(base["source_sha256"], 64, "base source SHA-256")
    _sha(base["manifest_sha256"], 64, "base manifest digest")
    if base["source_sha256"] not in APPROVED_BASE_IMAGES:
        raise Refused("profile mapping selects an unapproved base image")
    if (base["manifest_sha256"]
            != APPROVED_BASE_IMAGES[base["source_sha256"]]["manifest_sha256"]):
        raise Refused("profile mapping base manifest differs from its immutable source identity")
    resources = _exact_object(record["resources"], {"cpus", "memory_mib", "ssh_port"}, "resources")
    _integer(resources["cpus"], 1, 16, "CPU allocation")
    _integer(resources["memory_mib"], 256, 65536, "memory allocation")
    ssh_port = _integer(resources["ssh_port"], 22223, 23220, "SSH port")
    if (ssh_port - 22223) % 3:
        raise Refused("profile SSH port is not the start of a reserved three-port block")

    accounts = record["accounts"]
    if (not isinstance(accounts, dict)
            or set(accounts) not in ({"vm", "proxy"}, {"vm", "proxy", "workspace"})):
        raise Refused("profile mapping accounts has an unknown or missing field")
    account_roles = ("vm", "proxy", "workspace") if "workspace" in accounts else ("vm", "proxy")
    for role in account_roles:
        identity = _exact_object(accounts[role], {"name", "uid", "gid"}, f"{role} account")
        if not isinstance(identity["name"], str) or not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}",
                                                                       identity["name"]):
            raise Refused(f"profile {role} account name is invalid")
        _integer(identity["uid"], 1, 999, f"{role} UID")
        _integer(identity["gid"], 1, 999, f"{role} GID")
    if (len({account["uid"] for account in accounts.values()}) != len(account_roles)
            or len({account["gid"] for account in accounts.values()}) != len(account_roles)
            or record["owner_uid"] in {account["uid"] for account in accounts.values()}):
        raise Refused("profile service OS identities must be distinct from each other and owner")

    units = _exact_object(record["units"], {"vm", "proxy", "workspace", "metrics"}, "units")
    if any(not isinstance(unit, str) or not re.fullmatch(r"[A-Za-z0-9_.@:-]+\.service", unit)
           for unit in units.values()):
        raise Refused("profile unit name is invalid")
    if len(set(units.values())) != 4:
        raise Refused("profile unit names must be distinct")

    workspace = record["workspace"]
    host_workspace_assigned = False
    if workspace is not None:
        if not isinstance(workspace, dict):
            raise Refused("profile workspace observation is malformed")
        workspace_keys = set(workspace)
        if workspace_keys == {"kind"}:
            if workspace["kind"] != "guest-local":
                raise Refused("profile workspace kind is unsupported")
            if "workspace" not in accounts:
                raise Refused("guest-local profile has no protected workspace identity")
            workspace = None
        elif workspace_keys not in (
                {"path", "device", "inode", "mount_id"}, {"path", "identity"}):
            raise Refused("profile workspace observation has an unknown or missing field")
        else:
            host_workspace_assigned = True
        if workspace is None:
            pass
        else:
            path = workspace["path"]
            if (not isinstance(path, str) or not path.startswith("/")
                    or path.startswith("//")
                    or any(character in path for character in "\0\r\n")
                    or str(pathlib.PurePosixPath(path)) != path
                    or ".." in pathlib.PurePosixPath(path).parts):
                raise Refused("profile workspace observation is not an absolute safe path")
            if set(workspace) == {"path", "device", "inode", "mount_id"}:
                for key in ("device", "inode", "mount_id"):
                    _integer(workspace[key], 1, 2**63 - 1, f"workspace {key}")
            else:
                identity = _exact_object(workspace["identity"], {
                    "filesystem_uuid", "subvolume_uuid", "handle_type", "handle",
                }, "native workspace identity")
                filesystem_uuid = identity["filesystem_uuid"]
                if (not isinstance(filesystem_uuid, str)
                        or re.fullmatch(r"(?:[0-9a-f]{2}){8,16}", filesystem_uuid) is None
                        or not any(bytes.fromhex(filesystem_uuid))):
                    raise Refused("profile workspace filesystem UUID is malformed")
                subvolume_uuid = identity["subvolume_uuid"]
                if subvolume_uuid is not None and (
                        not isinstance(subvolume_uuid, str)
                        or re.fullmatch(r"[0-9a-f]{32}", subvolume_uuid) is None
                        or not any(bytes.fromhex(subvolume_uuid))):
                    raise Refused("profile workspace Btrfs subvolume UUID is malformed")
                _integer(identity["handle_type"], 1, 2**31 - 1,
                         "workspace native file-handle type")
                handle = identity["handle"]
                if (not isinstance(handle, str)
                        or re.fullmatch(r"(?:[0-9a-f]{2}){1,128}", handle) is None):
                    raise Refused("profile workspace native file handle is malformed")

    transaction = record["transaction"]
    if transaction is not None:
        if not isinstance(transaction, dict):
            raise Refused("profile transaction is malformed")
        operation = transaction.get("operation")
        if not isinstance(operation, str):
            raise Refused("profile transaction operation is malformed")
        transaction_keys = {
            "install": {"schema_version", "operation", "transaction_id", "phase", "mode", "generation"},
            "reset": {"schema_version", "operation", "transaction_id", "phase", "generation"},
            "remove": {"schema_version", "operation", "transaction_id", "phase",
                       "generation", "source_state", "unit_files"},
        }.get(operation)
        if transaction_keys is None:
            raise Refused("profile transaction operation is unsupported")
        if operation == "remove" and "cleanup_disk_identity" in transaction:
            transaction_keys = {*transaction_keys, "cleanup_disk_identity"}
        transaction = _exact_object(transaction, transaction_keys, "transaction")
        if type(transaction["schema_version"]) is not int or transaction["schema_version"] != 2:
            raise Refused("profile transaction schema version is unsupported")
        _uuid(transaction["transaction_id"], "transaction ID")
        phase = transaction["phase"]
        if (not isinstance(phase, str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,47}", phase)):
            raise Refused("profile transaction phase is malformed")
        if operation == "install" and transaction["mode"] not in ("fresh", "reprovision"):
            raise Refused("profile transaction install mode is unsupported")
        if transaction["generation"] is not None:
            _uuid(transaction["generation"], "transaction generation")
        if operation == "remove":
            if "cleanup_disk_identity" in transaction:
                cleanup_disk = _exact_object(
                    transaction["cleanup_disk_identity"], {"device", "inode"},
                    "remove cleanup disk identity")
                _integer(cleanup_disk["device"], 0, 2**63 - 1,
                         "remove cleanup disk device")
                _integer(cleanup_disk["inode"], 1, 2**63 - 1,
                         "remove cleanup disk inode")
            unit_files = _exact_object(transaction["unit_files"], {
                "vm", "proxy", "workspace", "metrics", "workspace_dropin",
            }, "remove unit-file evidence")
            for role, identity in unit_files.items():
                if identity is not None:
                    if type(identity) is not dict or set(identity) != {
                            "device", "inode", "sha256"}:
                        raise Refused(f"remove {role} file evidence has an unsupported field set")
                    _validate_artifact_identity(
                        identity, f"remove {role} file evidence", digest=True)

    state = record["state"]
    provisioning = record["provisioning"]
    if provisioning is not None:
        provisioning = _exact_object(provisioning, {"generation", "artifacts"}, "provisioning")
        _uuid(provisioning["generation"], "provisioning generation")
        artifacts = _exact_object(provisioning["artifacts"], {
            "disk", "seed", "host_private", "host_public", "client_private",
            "client_public", "known_hosts",
        }, "provisioning artifacts")
        disk_value = artifacts["disk"]
        if type(disk_value) is not dict or set(disk_value) not in (
                {"device", "inode", "virtual_size", "allocated_bytes"},
                {"virtual_size", "allocated_bytes"}):
            raise Refused("disk evidence has an unsupported field set")
        disk = disk_value
        if "device" in disk:
            _integer(disk["device"], 1, 2**63 - 1, "disk device")
            _integer(disk["inode"], 1, 2**63 - 1, "disk inode")
        if type(disk["virtual_size"]) is not int or disk["virtual_size"] != 64 * 1024**3:
            raise Refused("profile disk virtual capacity is invalid")
        _integer(disk["allocated_bytes"], 1, 64 * 1024**3 - 1, "disk allocated size")
        _validate_artifact_identity(artifacts["seed"], "seed evidence", digest=True)
        _validate_artifact_identity(artifacts["host_private"], "host private key evidence", digest=False)
        _validate_artifact_identity(artifacts["host_public"], "host public key evidence", digest=True)
        _validate_artifact_identity(artifacts["client_private"], "client private key evidence", digest=False)
        _validate_artifact_identity(artifacts["client_public"], "client public key evidence", digest=True)
        _validate_artifact_identity(artifacts["known_hosts"], "known-host evidence", digest=True)

    if (state == "ready" and (transaction is not None or provisioning is None)
            or state == "unprovisioned" and (transaction is not None or provisioning is not None)
            or state == "installing" and (transaction is None or transaction["operation"] != "install")
            or state == "resetting" and (transaction is None or transaction["operation"] != "reset"
                                          or provisioning is None)
            or state == "removing" and (transaction is None or transaction["operation"] != "remove")):
        raise Refused("profile mapping state, transaction, and provisioning evidence disagree")
    if state == "installing" and transaction["generation"] is None:
        raise Refused("install transaction has no durable provisioning-generation ID")
    if state == "installing":
        mode = transaction.get("mode")
        if mode == "fresh" and provisioning is not None:
            raise Refused("fresh installing mapping cannot publish provisioning evidence")
        if mode == "reprovision" and provisioning is not None:
            if transaction["generation"] != provisioning["generation"]:
                raise Refused("reprovision transaction does not identify its staged generation")
    if state == "resetting" and transaction["generation"] != provisioning["generation"]:
        raise Refused("reset transaction does not identify the retained provisioning generation")
    if state == "removing":
        current_generation = None if provisioning is None else provisioning["generation"]
        if transaction["generation"] != current_generation:
            raise Refused("remove transaction does not identify the retained provisioning generation")
        source_state = transaction["source_state"]
        unit_files = transaction["unit_files"]
        unit_identities = [unit_files[role] for role in ("vm", "proxy", "workspace", "metrics")]
        if source_state == "empty-install":
            if (provisioning is not None or host_workspace_assigned
                    or any(identity is not None for identity in unit_files.values())):
                raise Refused("empty-install removal journal contains unexpected owned artifacts")
        else:
            if source_state not in ("ready", "unprovisioned"):
                raise Refused("remove transaction source state is unsupported")
            if any(identity is None for identity in unit_identities):
                raise Refused("remove transaction is missing generated unit-file identity evidence")
            if (source_state == "ready" and provisioning is None
                    or source_state == "unprovisioned" and provisioning is not None):
                raise Refused("remove transaction source state disagrees with provisioning evidence")
            if (host_workspace_assigned
                    != (unit_files["workspace_dropin"] is not None)):
                raise Refused("remove transaction workspace drop-in identity disagrees with assignment")
    if require_ready and (state != "ready" or transaction is not None or provisioning is None):
        raise Refused("profile is not ready for VM execution")
    return record


def _instance_policy() -> ModuleType:
    path = pathlib.Path(__file__).with_name("vm-instance.py")
    spec = importlib.util.spec_from_file_location("profile_control_vm_instance", path)
    if spec is None or spec.loader is None:
        raise Refused("fixed VM instance descriptor is unavailable")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def instance_from_mapping(value: object, *, expected_name: str | None = None,
                          expected_owner_uid: int | None = None,
                          require_ready: bool = False) -> object:
    record = validate_mapping(value, expected_name=expected_name,
                              expected_owner_uid=expected_owner_uid,
                              require_ready=require_ready)
    policy = _instance_policy()
    accounts = record["accounts"]
    units = record["units"]
    workspace = record["workspace"]
    workspace_mode = ("guest-local" if isinstance(workspace, dict)
                      and workspace.get("kind") == "guest-local" else "host-assigned")
    try:
        instance = policy.Instance.profile(
            name=record["name"], owner_uid=record["owner_uid"],
            runtime_sha=record["runtime"]["sha"],
            vm_uid=accounts["vm"]["uid"], vm_gid=accounts["vm"]["gid"],
            proxy_uid=accounts["proxy"]["uid"], proxy_gid=accounts["proxy"]["gid"],
            workspace_uid=(accounts["workspace"]["uid"] if "workspace" in accounts else None),
            workspace_gid=(accounts["workspace"]["gid"] if "workspace" in accounts else None),
            base_source_sha256=record["base"]["source_sha256"],
            base_manifest_sha256=record["base"]["manifest_sha256"],
            ssh_port=record["resources"]["ssh_port"],
            cpus=record["resources"]["cpus"], memory_mib=record["resources"]["memory_mib"],
            workspace_path=(workspace["path"] if isinstance(workspace, dict)
                            and "path" in workspace else None),
            workspace_device=(None if workspace is None else workspace.get("device")),
            workspace_inode=(None if workspace is None else workspace.get("inode")),
            workspace_mount_id=(None if workspace is None else workspace.get("mount_id")),
            workspace_mode=workspace_mode)
    except policy.InvalidInstance as error:
        raise Refused("profile mapping cannot derive a safe instance identity") from error
    expected = {
        "vm_user": accounts["vm"]["name"], "proxy_user": accounts["proxy"]["name"],
        "vm_unit": units["vm"], "proxy_unit": units["proxy"],
        "workspace_unit": units["workspace"], "metrics_unit": units["metrics"],
    }
    if "workspace" in accounts:
        expected["workspace_user"] = accounts["workspace"]["name"]
    for field, value in expected.items():
            if getattr(instance, field) != value:
                raise Refused(f"profile mapping {field.replace('_', ' ')} is not its derived identity")
    return instance


def _check_protected_directory(path: pathlib.Path, *, mode: int,
                               gid: int = 0) -> os.stat_result:
    try:
        info = os.lstat(path)
    except OSError as error:
        raise Refused("protected profile mapping directory is unavailable") from error
    if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid != 0 or info.st_gid != gid or stat.S_IMODE(info.st_mode) != mode):
        raise Refused("protected profile mapping directory has unsafe identity or mode")
    return info


def load_mapping(name: str, *, expected_owner_uid: int | None = None,
                 require_ready: bool = False) -> tuple[dict, object]:
    """Read one root-protected mapping without following its final path."""
    policy = _instance_policy()
    if not isinstance(name, str) or not re.fullmatch(policy.PROFILE_NAME, name) or name in policy.RESERVED_NAMES:
        raise Refused("profile selector is outside its allowed grammar")
    root = MAPPING_PATH_ROOT
    try:
        control_gid = grp.getgrnam("lm-vm-control").gr_gid
    except KeyError as error:
        raise Refused("fixed profile control group is unavailable") from error
    _check_protected_directory(root.parent, mode=0o750, gid=control_gid)
    _check_protected_directory(root, mode=0o700)
    profile_dir = root / name
    _check_protected_directory(profile_dir, mode=0o700)
    path = profile_dir / "profile.json"
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as error:
        raise Refused("protected profile mapping file is unavailable") from error
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                or info.st_size <= 0 or info.st_size > MAX_MAPPING_BYTES):
            raise Refused("protected profile mapping file has unsafe identity, mode, or size")
        payload = bytearray()
        while block := os.read(fd, min(8192, MAX_MAPPING_BYTES + 1 - len(payload))):
            payload.extend(block)
            if len(payload) > MAX_MAPPING_BYTES:
                raise Refused("protected profile mapping exceeds its size limit")
    finally:
        os.close(fd)
    try:
        record = json.loads(payload, object_pairs_hook=_reject_duplicate_pairs)
    except (UnicodeError, json.JSONDecodeError) as error:
        raise Refused("protected profile mapping is malformed JSON") from error
    record = validate_mapping(record, expected_name=name,
                              expected_owner_uid=expected_owner_uid,
                              require_ready=require_ready)
    return record, instance_from_mapping(record, expected_name=name,
                                         expected_owner_uid=expected_owner_uid,
                                         require_ready=require_ready)


def atomic_write_mapping(path: pathlib.Path, value: dict, *,
                         expected_existing: tuple[int, int] | None = None) -> None:
    """Publish validated secret-free mapping bytes by same-directory replace."""
    record = validate_mapping(value)
    instance_from_mapping(record)
    if path != MAPPING_PATH_ROOT / record["name"] / "profile.json":
        raise Refused("profile mapping publication path is not derived from its identity")
    if os.geteuid() != 0:
        raise Refused("profile mapping publication is root-only")
    directory = path.parent
    _check_protected_directory(directory, mode=0o700)
    payload = (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode()
    if len(payload) > MAX_MAPPING_BYTES:
        raise Refused("profile mapping exceeds its size limit")
    temp_name = f".profile-{uuid.uuid4().hex}.tmp"
    directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        try:
            current = os.stat("profile.json", dir_fd=directory_fd, follow_symlinks=False)
        except FileNotFoundError:
            current = None
        if expected_existing is None:
            if current is not None:
                raise Refused("preserving pre-existing profile mapping")
        elif (current is None or not stat.S_ISREG(current.st_mode)
              or stat.S_ISLNK(current.st_mode) or current.st_uid != 0 or current.st_gid != 0
              or stat.S_IMODE(current.st_mode) != 0o600 or current.st_nlink != 1
              or (current.st_dev, current.st_ino) != expected_existing):
            raise Refused("profile mapping identity changed before atomic update")
        fd = os.open(temp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600, dir_fd=directory_fd)
        try:
            view = memoryview(payload)
            while view:
                count = os.write(fd, view)
                if count <= 0:
                    raise Refused("profile mapping write made no progress")
                view = view[count:]
            os.fchown(fd, 0, 0)
            os.fchmod(fd, 0o600)
            os.fsync(fd)
        finally:
            os.close(fd)
        if expected_existing is None:
            os.link(temp_name, "profile.json", src_dir_fd=directory_fd,
                    dst_dir_fd=directory_fd, follow_symlinks=False)
            os.unlink(temp_name, dir_fd=directory_fd)
        else:
            os.replace(temp_name, "profile.json", src_dir_fd=directory_fd,
                       dst_dir_fd=directory_fd)
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)


if __name__ == "__main__" and sys.argv[1:] == ["--schema-json"]:
    print(json.dumps(mapping_schema(), sort_keys=True, indent=2))
